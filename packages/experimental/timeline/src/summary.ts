// Auxiliary-call mechanism adapted from kermanx/dsh-progress-check (MIT).
import type { AuxiliarySlot } from '@deepseek-ai/dsh-auxiliary-model'
import type { Context } from '@deepseek-ai/cordis'
import { BlockAssembler } from '@deepseek-ai/dsh-llm'
import { ZodError } from 'zod'
import type { Config } from './config.ts'
import type { IntervalReport, StoredRequest, Summary } from './records.ts'
import { languageInstruction, outputLanguage } from './policy.ts'
import { parseSummary, reportStyle } from './prompt.ts'

declare module '@deepseek-ai/dsh-llm/types' {
  interface LlmRequestPurposeMap {
    'timeline-report': true
  }
}

interface SummaryInput {
  draft: IntervalReport
  slot: AuxiliarySlot
  request: StoredRequest
  children: readonly IntervalReport[]
  previous: Summary | undefined
  settings: Pick<Config, 'language' | 'uiLanguage' | 'levelPrompts' | 'summaryPrompt' | 'maxResponseBytes' | 'reportMaxTokens' | 'reportProvider' | 'reportModel' | 'reportReasoningEffort' | 'maxInputChars'>
  record: (request: StoredRequest) => Promise<void>
}

const COMPACT_BLOCK_MAX_CHARS = 1400

function truncateText(text: string, limit: number): string {
  if (text.length <= limit) return text
  const head = Math.max(64, Math.floor(limit * 0.65))
  const tail = Math.max(32, limit - head - 32)
  const omitted = text.length - head - tail
  if (omitted <= 0) return text.slice(0, limit)
  return `${text.slice(0, head)}\n...[truncated ${omitted} chars]...\n${text.slice(text.length - tail)}`
}

function estimatePayloadChars(system: string | undefined, messages: StoredRequest['messages']): number {
  let total = system ? system.length : 0
  for (const message of messages) {
    try {
      total += JSON.stringify(message).length
    } catch {
      total += 512
    }
  }
  return total
}

function renderMessageDigest(message: StoredRequest['messages'][number], blockLimit: number): string | undefined {
  const role = String((message as { role?: unknown }).role ?? 'unknown')
  const rawContent = (message as { content?: unknown }).content
  if (typeof rawContent === 'string') {
    const trimmed = rawContent.trim()
    return trimmed ? `[${role}]\n${truncateText(trimmed, blockLimit)}` : undefined
  }
  if (!Array.isArray(rawContent)) return undefined
  const lines: string[] = []
  for (const block of rawContent) {
    if (!block || typeof block !== 'object') continue
    const typed = block as Record<string, unknown>
    if (typed.type === 'reasoning') continue
    if (typed.type === 'image' || typed.type === 'file') {
      lines.push(`[${String(typed.type)} omitted]`)
    } else if (typed.type === 'text' && typeof typed.text === 'string') {
      const trimmed = typed.text.trim()
      if (trimmed) lines.push(truncateText(trimmed, blockLimit))
    } else if (typed.type === 'tool-call') {
      const name = String(typed.name ?? 'tool')
      const args = typeof typed.arguments === 'string' ? truncateText(typed.arguments, Math.min(blockLimit, 400)) : ''
      lines.push(`tool_call ${name}(${args})`)
    } else if (typed.type === 'tool-result') {
      const serialized = typeof typed.content === 'string' ? typed.content : JSON.stringify(typed.content ?? '')
      lines.push(`tool_result: ${truncateText(serialized, blockLimit)}`)
    }
  }
  if (lines.length === 0) return undefined
  return `[${role}]\n${lines.join('\n')}`
}

function fitMessagesToBudget(
  system: string | undefined,
  messages: StoredRequest['messages'],
  maxInputChars: number,
  reservedQuestionChars: number,
  forceDigest: boolean,
  fallbackSystem: string,
): { system: string | undefined; messages: StoredRequest['messages']; compacted: boolean } {
  const budget = Math.max(4000, maxInputChars - reservedQuestionChars)
  if (!forceDigest && estimatePayloadChars(system, messages) <= budget) {
    return { system, messages, compacted: false }
  }
  // When compacting or routing to a separate report model, render a provider-agnostic
  // plain-text transcript digest so tool_call/tool_result pairs and provider replayState
  // never trigger 400 schema errors on the target model.
  const digestBudget = Math.max(2000, budget - fallbackSystem.length - 256)
  const blockLimit = Math.min(COMPACT_BLOCK_MAX_CHARS, Math.max(300, Math.floor(digestBudget / 16)))
  const entries = messages
    .map((msg, idx) => ({ idx, role: String((msg as { role?: unknown }).role ?? ''), text: renderMessageDigest(msg, blockLimit) }))
    .filter((entry): entry is { idx: number; role: string; text: string } => entry.text !== undefined)

  const firstUser = entries.find(entry => entry.role === 'user')
  const headText = firstUser ? `Opening user message:\n${firstUser.text}` : ''
  let used = headText.length + 128
  const tailTexts: string[] = []
  for (let i = entries.length - 1; i >= 0; i -= 1) {
    const entry = entries[i]
    if (entry === undefined) continue
    if (firstUser && entry.idx === firstUser.idx) continue
    const piece = entry.text
    if (used + piece.length + 2 > digestBudget && tailTexts.length > 0) break
    tailTexts.push(piece)
    used += piece.length + 2
  }
  tailTexts.reverse()
  const omittedCount = Math.max(0, entries.length - (firstUser ? 1 : 0) - tailTexts.length)
  const sections = [
    'Session transcript digest (bounded for Timeline report):',
    ...(headText ? [headText] : []),
    ...(omittedCount > 0 ? [`[... ${omittedCount} earlier messages omitted to fit context budget ...]`] : []),
    ...tailTexts,
  ]
  const digestText = truncateText(sections.join('\n\n'), digestBudget)
  return {
    system: fallbackSystem,
    messages: [{ role: 'user', content: [{ type: 'text', text: digestText }] }] as StoredRequest['messages'],
    compacted: true,
  }
}

/**
 * Query and validate one tool-free report, recording each request before dispatch.
 * @param llm - the model service used to generate the report.
 * @param input - input to validate.
 * @param signal - cancellation signal for this operation.
 * @returns the validated model report.
 */
export async function summarizeReport(
  llm: Context['llm'],
  input: SummaryInput,
  signal: AbortSignal,
): Promise<Summary> {
  const { draft, request: snapshot, children, previous, settings, record } = input
  const override = settings.reportProvider && settings.reportModel
    ? { provider: settings.reportProvider, model: settings.reportModel }
    : undefined
  const hasModelOverride = override !== undefined
  const resolvedSlot = override !== undefined
    ? undefined
    : await input.slot.resolve({ provider: snapshot.provider, model: snapshot.model }, signal)
  const model = resolvedSlot?.route ?? override ?? { provider: snapshot.provider, model: snapshot.model }
  const route = {
    ...model,
    purpose: 'timeline-report' as const,
    ...(snapshot.sessionId === undefined ? {} : { sessionId: snapshot.sessionId }),
  }
  const language = outputLanguage(settings.language, settings.uiLanguage)
  const extra = settings.levelPrompts[draft.level]?.trim()
  const style = language === undefined ? reportStyle : `${reportStyle}\n\n${languageInstruction(language)}`
  const question = (
    `Write a Timeline report for ${new Date(draft.start).toISOString()} to ${new Date(draft.end).toISOString()}.\n` +
    (children.length === 0
      ? 'Report changes supported by the available record for this period. Use earlier work as background.\n\n'
      : 'Use the completed child reports as evidence for this period.\n\n') +
    `Reporting focus:\n${settings.summaryPrompt}${extra ? `\n\nLevel guidance:\n${extra}` : ''}\n\n` +
    (children.length === 0 ? `${style}\n\n` : '') +
    (children.length === 0
      ? previous === undefined
        ? ''
        : `Previous summary (for comparison only):\n${JSON.stringify(previous)}`
      : 'Combine these completed child reports:\n' +
        JSON.stringify(
          children.map(item => ({
            start: new Date(item.start).toISOString(),
            end: new Date(item.end).toISOString(),
            summary: item.summary,
          })),
        ))
  ).trimEnd()
  const questionMessage = { role: 'user' as const, content: [{ type: 'text' as const, text: question }] }
  const buildBaseRequest = (maxChars: number): StoredRequest => {
    if (children.length > 0) {
      return {
        ...route,
        system: style,
        messages: [questionMessage],
      }
    }
    const fitted = fitMessagesToBudget(
      typeof snapshot.system === 'string' ? snapshot.system : undefined,
      snapshot.messages,
      maxChars,
      question.length + 512,
      hasModelOverride && (route.provider !== snapshot.provider || route.model !== snapshot.model),
      style,
    )
    return {
      ...route,
      ...(typeof fitted.system === 'string' ? { system: fitted.system } : {}),
      messages: [...fitted.messages, questionMessage],
    }
  }
  const query = async (
    requestForBudget: StoredRequest | ((modelContextWindow: number | undefined, attemptBudget?: number) => StoredRequest),
    allowContextRetry = false,
  ): Promise<string> => {
    const runOnce = async (budgetOverride?: number): Promise<string> => {
      // The report envelope owns its controls; only its message prefix comes from the main task.
      signal.throwIfAborted()
      let modelContextWindow: number | undefined
      const prepared = await llm.prepareCall(
        model,
        signal,
        (controls, info) => {
          const cw = (info as { contextWindow?: number }).contextWindow
          if (typeof cw === 'number' && Number.isFinite(cw) && cw > 0) modelContextWindow = cw
          if (resolvedSlot !== undefined) {
            return {
              ...resolvedSlot.configure(controls, info),
              maxTokens: Math.min(info.defaultMaxTokens ?? settings.reportMaxTokens, settings.reportMaxTokens),
            }
          }
          const requested = settings.reportReasoningEffort
          const effort = info.reasoning?.efforts.find(item => item.id === requested)?.id
          if (requested !== undefined && effort === undefined)
            throw new Error(`Timeline report model ${route.model} does not support reasoning effort "${requested}".`)
          return {
            ...(effort === undefined ? {} : { reasoningEffort: effort }),
            maxTokens: Math.min(info.defaultMaxTokens ?? settings.reportMaxTokens, settings.reportMaxTokens),
          }
        },
      )
      signal.throwIfAborted()
      const req = typeof requestForBudget === 'function'
        ? requestForBudget(modelContextWindow, budgetOverride)
        : requestForBudget
      const resolved = { ...req, ...prepared.config }
      await record(resolved)
      signal.throwIfAborted()
      const assembler = new BlockAssembler()
      const blockBytes = new Map<number, number>()
      let bytes = 0
      let finished = false
      for await (const chunk of prepared.stream({ ...resolved, signal })) {
        signal.throwIfAborted()
        if (finished) throw new Error('Timeline summary emitted data after its terminal finish')
        // Count content bytes, not JSON framing repeated for each tiny stream delta.
        if (chunk.type === 'text-delta' || chunk.type === 'reasoning-delta') {
          const size = Buffer.byteLength(chunk.text, 'utf8')
          bytes += size
          blockBytes.set(chunk.index, (blockBytes.get(chunk.index) ?? 0) + size)
        } else if (
          chunk.type === 'block-end' &&
          (chunk.block.type === 'text' || chunk.block.type === 'reasoning')
        ) {
          const size = Buffer.byteLength(chunk.block.text, 'utf8')
          bytes += Math.max(0, size - (blockBytes.get(chunk.index) ?? 0))
          blockBytes.set(chunk.index, size)
        } else bytes += Buffer.byteLength(JSON.stringify(chunk), 'utf8')
        if (bytes > settings.maxResponseBytes) throw new Error('Timeline response exceeded maxResponseBytes')
        if (
          chunk.type === 'tool-call-delta' ||
          (chunk.type === 'block-start' && chunk.blockType === 'tool-call') ||
          (chunk.type === 'block-end' && chunk.block.type === 'tool-call')
        )
          throw new Error('Timeline summaries cannot call tools')
        assembler.push(chunk)
        if (chunk.type === 'finish') finished = true
      }
      signal.throwIfAborted()
      if (assembler.finish.kind === 'error' || assembler.finish.kind === 'aborted') {
        const { code, message } = assembler.finish.failure
        if (
          allowContextRetry &&
          budgetOverride === undefined &&
          code === 'CONTEXT_WINDOW_EXCEEDED' &&
          typeof requestForBudget === 'function'
        ) {
          const fallbackBudget = Math.max(8000, Math.floor(resolveInputBudget(modelContextWindow) * 0.5))
          return runOnce(fallbackBudget)
        }
        throw new Error(`Timeline summary failed with ${code}: ${message}`)
      }
      if (!finished || assembler.finish.kind !== 'stop')
        throw new Error(`Timeline summary did not finish normally (finished=${finished}, finishKind=${assembler.finish.kind})`)
      return assembler
        .blocks()
        .filter(block => block.type === 'text')
        .map(block => block.text)
        .join('')
    }
    return runOnce()
  }
  const resolveInputBudget = (modelContextWindow: number | undefined): number => {
    const configured = settings.maxInputChars ?? 160000
    if (modelContextWindow === undefined) return configured
    return Math.min(configured, Math.max(8000, Math.floor(modelContextWindow * 1.8)))
  }
  const text = await query(
    (modelContextWindow, budgetOverride) => buildBaseRequest(budgetOverride ?? resolveInputBudget(modelContextWindow)),
    children.length === 0,
  )
  try {
    return parseSummary(text, language)
  } catch (error: unknown) {
    // One format-only repair shares this operation's timeout and concurrency slot.
    // It needs the draft, not another copy of the main conversation or tool history.
    const issue =
      error instanceof ZodError
        ? error.issues.map(({ path, message }) => `${path.join('.')}: ${message}`).join('\n')
        : String(error)
    const rewritten = await query({
      ...route,
      system: style,
      messages: [
        {
          role: 'user',
          content: [
            {
              type: 'text',
              text: `Repair the draft to meet the format and writing rules. Preserve its specific results, evidence, and context. Use only facts and actions from the draft.\n\nValidation issue:\n${issue}\n\nDraft (data):\n${JSON.stringify(text)}`,
            },
          ],
        },
      ],
    })
    try {
      return parseSummary(rewritten, language)
    } catch (cause: unknown) {
      throw new Error('The report did not meet the summary writing rules.', { cause })
    }
  }
}
