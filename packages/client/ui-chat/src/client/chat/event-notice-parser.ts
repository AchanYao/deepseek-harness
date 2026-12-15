/**
 * First-class built-in parsers and normalizers for `turn-trigger` and `context`
 * event notices. Strips model-facing protocol frames for human reading while
 * preserving verbatim raw text for audit and raw-view inspection.
 */
import type { SessionListState } from '@deepseek-ai/dsh-api-session-controller/client'
import type { SessionId } from '@deepseek-ai/dsh-session/types'
import type { SubagentAddress } from '@deepseek-ai/dsh-subagent/client'
import type { StateDotState, TagTone } from '@deepseek-ai/dsh-client-ui-primitives/client'
import type { KnownContextForm } from '@deepseek-ai/dsh-client-ui-conversation/client'
import type {
  EventNoticeIcon, EventNoticeMetadataItem, EventNoticeModel, EventNoticeRole, EventNoticeTarget,
} from '../contract/event-notice.ts'
import type { ChatViewSlotProps } from '../contract/slots.ts'
import type { ContextMessageNode } from '../contract/snapshot.ts'
import { formatMessageClock } from './message-chrome.ts'
import { turnTriggerDetails } from './turn-trigger.ts'

type Translate = ChatViewSlotProps['t']

/** Single-line summary character cap for the collapsed bar. */
const SUMMARY_MAX_CHARS = 140

/** Default maximum lines shown in desktop HoverCard previews. */
export const HOVER_PREVIEW_MAX_LINES = 8

/** Default character cap for desktop HoverCard previews. */
export const HOVER_PREVIEW_MAX_CHARS = 640

/** Result-delivery guidance appended by `withResultDeliveryGuidance` on agent messages. */
const RESULT_DELIVERY_GUIDANCE_RE = /\n*\s*Your final answer is delivered automatically if your parent is still online\.[\s\S]*$/u

/** Leading settlement boilerplate emitted by `createSettlementMessage`. */
const SUBAGENT_SETTLED_HEADER_RE = new RegExp(
  [
    '^Background subagent(?:\\s+(.+?))?\\s+(?:',
    'finished(?:\\s+and will do no further work unless you send it more|\\.\\s*It cannot receive follow-up messages)?\\.?|',
    'was stopped before it finished\\.?|',
    'ran out of room before it finished\\.?|',
    'declined the task\\.?|',
    'failed before it finished\\.?|',
    'ended abnormally\\s*\\([^)]*\\)\\s*before it finished\\.?',
    ')\\s*',
  ].join(''),
  'iu',
)

/** Leading sender frame emitted by `createAgentMessage` / `tool-session-control` / team relays. */
const AGENT_MESSAGE_PREFIX_RE = /^(?:Agent\s+(.+?)\s+sent a message:|Session\s+([^\s:]+)\s+sent a message:|Team message from\s+(.+?):)\s*/u

/** Completion notice emitted by `tool-jobs` (`inlineCompletionNotice` / `fitCompletionNotice`). */
const TOOL_JOB_HEADER_RE = /^background job\s+(\S+)\s+\(([^:]+):\s*(.+?)\)\s+finished\s+\[([^\]]+)\]\.?\s*/iu

/** Standard UUID or `session-<uuid>` detector to avoid exposing bare UUIDs as display titles. */
const UUID_LIKE_RE = /^(?:session-)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu

/** Resolved display information for a referenced Session or child subagent. */
export interface ResolvedSessionInfo {
  readonly sessionId: SessionId
  readonly label: string
  readonly subagentMode?: SubagentAddress['mode'] | undefined
  readonly isDirectChild: boolean
  readonly resolvedFromStore: boolean
}

/** One parsed schedule reminder item. */
export interface ParsedScheduleItem {
  readonly scheduleId: string | null
  readonly occurrenceAt: string | null
  readonly prompt: string
}

/** Aggregate presentation data for a collapsed batch of consecutive turn triggers. */
export interface EventNoticeBatchSummary {
  readonly count: number
  readonly stateDot?: StateDotState | undefined
  readonly icon: EventNoticeIcon
  readonly title: string
  readonly statusTags: readonly { readonly label: string; readonly tone: TagTone }[]
  readonly summary: string
  readonly time: number | undefined
  readonly previewItems: readonly {
    readonly stateDot?: StateDotState | undefined
    readonly icon: EventNoticeIcon
    readonly entity: string
    readonly statusLabel?: string | undefined
    readonly statusTone?: TagTone | undefined
    readonly summary?: string | undefined
  }[]
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null
}

function readString(record: Record<string, unknown> | null, key: string): string | null {
  if (record === null) return null
  const value = record[key]
  return typeof value === 'string' && value.length > 0 ? value : null
}

function safeJsonParse(raw: string): unknown {
  try {
    return JSON.parse(raw)
  } catch (error) {
    void error
    return undefined
  }
}

/**
 * Recognize opaque Session identifiers for display.
 * @param value - candidate identifier, ignoring surrounding whitespace.
 * @returns whether it matches a UUID with an optional `session-` prefix, case-insensitively.
 */
export function isUuidLike(value: string): boolean {
  return UUID_LIKE_RE.test(value.trim())
}

/**
 * Shorten an unresolved Session identifier for display.
 * @param sessionId - identifier to show when no Session name is available.
 * @returns the trimmed identifier, or for UUID-like values, `#` and the first eight characters
 * after removing a literal `session-` prefix.
 */
export function compactSessionIdentifier(sessionId: string): string {
  const trimmed = sessionId.trim()
  if (!isUuidLike(trimmed)) return trimmed
  const bare = trimmed.startsWith('session-') ? trimmed.slice('session-'.length) : trimmed
  return `#${bare.slice(0, 8)}`
}

/**
 * Flatten durable message text for notice parsing.
 * @param content - message blocks in their original order.
 * @returns text blocks joined without separators, or an empty string if there are none.
 */
export function joinContentText(content: ContextMessageNode['content']): string {
  let result = ''
  for (const block of content) {
    if (block.type === 'text') result += block.text
  }
  return result
}

/** Extract individual non-empty text block strings preserving original boundaries. */
function textBlocksOf(content: ContextMessageNode['content']): string[] {
  const blocks: string[] = []
  for (const block of content) {
    if (block.type === 'text' && block.text.length > 0) blocks.push(block.text)
  }
  return blocks
}

/**
 * Strip outer `<system-reminder>...</system-reminder>` wrapper tags for clean
 * human reading while leaving inner content intact.
 * @param text - raw model-facing text.
 * @returns stripped text and whether any outer wrapper was removed.
 */
export function stripSystemReminder(text: string): { readonly text: string; readonly stripped: boolean } {
  const trimmed = text.trim()
  if (!trimmed.includes('<system-reminder>')) return { text, stripped: false }
  const blockRe = /<system-reminder>\s*([\s\S]*?)\s*<\/system-reminder>/giu
  const matches: string[] = []
  let remainder = ''
  let lastIndex = 0
  for (const match of trimmed.matchAll(blockRe)) {
    const start = match.index
    remainder += trimmed.slice(lastIndex, start)
    matches.push((match[1] ?? '').trim())
    lastIndex = start + match[0].length
  }
  remainder += trimmed.slice(lastIndex)
  if (matches.length === 0) {
    // Handle truncated/unclosed `<system-reminder>` prefix cleanly.
    if (/^<system-reminder>\s*/iu.test(trimmed)) {
      return { text: trimmed.replace(/^<system-reminder>\s*/iu, '').trim(), stripped: true }
    }
    return { text, stripped: false }
  }
  const rest = remainder.trim()
  const parts = matches.filter(part => part.length > 0)
  if (rest.length > 0) parts.push(rest)
  return { text: parts.join('\n\n'), stripped: true }
}

/**
 * Collapse Markdown or multiline prose into a clean single-line collapsed-bar summary.
 * @param text - already protocol-stripped text.
 * @param maxLength - maximum output length before ellipsis.
 * @returns single-line summary, or undefined when blank.
 */
export function extractSingleLineSummary(text: string, maxLength = SUMMARY_MAX_CHARS): string | undefined {
  const { text: unwrapped } = stripSystemReminder(text)
  const lines = unwrapped.split(/\r?\n/u)
  let picked = ''
  for (const rawLine of lines) {
    let line = rawLine.trim()
    if (line === '' || line.startsWith('```') || /^---+$/.test(line) || /^===+$/.test(line)) continue
    // Strip leading Markdown block syntax and inline emphasis markers cleanly.
    line = line
      .replace(/^#{1,6}\s+/u, '')
      .replace(/^>\s+/u, '')
      .replace(/^[-*+]\s+/u, '')
      .replace(/^\d+\.\s+/u, '')
      .replace(/`([^`]+)`/gu, '$1')
      .replace(/\*\*([^*]+)\*\*/gu, '$1')
      .replace(/__([^_]+)__/gu, '$1')
      .replace(/\[([^\]]+)\]\([^)]+\)/gu, '$1')
      .replace(/\s+/gu, ' ')
      .trim()
    if (line !== '') {
      picked = line
      break
    }
  }
  if (picked === '') return undefined
  if (picked.length <= maxLength) return picked
  return `${picked.slice(0, maxLength - 1).trimEnd()}…`
}

/**
 * Extract a bounded multi-line excerpt for desktop HoverCard previews (6–8 lines).
 * @param text - cleaned reading text.
 * @param maxLines - line cap (default 8).
 * @param maxChars - character cap (default 640).
 * @returns bounded preview text.
 */
export function extractPreviewExcerpt(
  text: string,
  maxLines = HOVER_PREVIEW_MAX_LINES,
  maxChars = HOVER_PREVIEW_MAX_CHARS,
): string {
  const trimmed = text.trim()
  if (trimmed === '') return ''
  const lines = trimmed.split(/\r?\n/u)
  const slicedLines = lines.slice(0, maxLines)
  let joined = slicedLines.join('\n')
  const clippedByLines = lines.length > maxLines
  if (joined.length > maxChars) {
    joined = `${joined.slice(0, maxChars).trimEnd()}…`
  } else if (clippedByLines) {
    joined = `${joined.trimEnd()}\n…`
  }
  return joined
}

function asAddressableSubagentMode(mode: unknown): SubagentAddress['mode'] | undefined {
  if (mode === 'one-shot' || mode === 'continuable' || mode === 'unknown') return mode
  return undefined
}

/**
 * Resolve a referenced Session ID to its readable title and optional subagent mode
 * from `useSessions` state and the current Session's `subagentCatalog` projection.
 * @param targetId - referenced Session ID.
 * @param currentSessionId - current viewed Session ID.
 * @param sessions - live Session list state, when available.
 * @returns resolved display label and subagent routing metadata, or null if absent.
 */
export function resolveSessionInfo(
  targetId: string | null,
  currentSessionId: SessionId | undefined,
  sessions: SessionListState | undefined,
): ResolvedSessionInfo | null {
  if (targetId === null || targetId === '') return null
  const sessionId = targetId as SessionId
  const parentProjection = currentSessionId === undefined
    ? undefined
    : sessions?.projectionsBySession[currentSessionId]
  const catalog = parentProjection?.state === 'ready' ? parentProjection.values.subagentCatalog : undefined
  const catalogEntry = catalog?.find(entry => entry.id === sessionId)
  const summary = sessions?.byId[sessionId]
  const catalogLabel = catalogEntry !== undefined && 'label' in catalogEntry && typeof catalogEntry.label === 'string' && catalogEntry.label.trim() !== ''
    ? catalogEntry.label.trim()
    : undefined
  const summaryTitle = summary?.displayTitle.trim() || summary?.title?.trim() || undefined
  const subagentMode = catalogEntry === undefined ? undefined : asAddressableSubagentMode(catalogEntry.mode)
  if (catalogLabel !== undefined) {
    return { sessionId, label: catalogLabel, subagentMode, isDirectChild: true, resolvedFromStore: true }
  }
  if (summaryTitle !== undefined) {
    return { sessionId, label: summaryTitle, subagentMode, isDirectChild: catalogEntry !== undefined, resolvedFromStore: true }
  }
  return {
    sessionId,
    label: compactSessionIdentifier(sessionId),
    subagentMode,
    isDirectChild: catalogEntry !== undefined,
    resolvedFromStore: false,
  }
}

/** Map a subagent `stopReason` to its semantic `StateDot`, `TagTone`, and localized status label. */
function subagentOutcomeStatus(reason: unknown, t: Translate): {
  readonly stateDot?: StateDotState | undefined
  readonly statusLabel?: string | undefined
  readonly statusTone?: TagTone | undefined
} {
  if (typeof reason !== 'string' || reason === '') return {}
  switch (reason) {
    case 'completed':
      return { stateDot: 'done', statusLabel: t('eventNotice.status.completed'), statusTone: 'success' }
    case 'aborted':
      return { stateDot: 'warning', statusLabel: t('eventNotice.status.aborted'), statusTone: 'warning' }
    case 'error':
      return { stateDot: 'error', statusLabel: t('eventNotice.status.failed'), statusTone: 'danger' }
    case 'max-tokens':
      return { stateDot: 'warning', statusLabel: t('eventNotice.status.maxTokens'), statusTone: 'warning' }
    case 'refusal':
      return { stateDot: 'warning', statusLabel: t('eventNotice.status.refusal'), statusTone: 'warning' }
    default:
      return { stateDot: 'error', statusLabel: t('eventNotice.status.abnormal'), statusTone: 'danger' }
  }
}

/** Strip `createSettlementMessage` boilerplate and extract optional child name + clean body. */
function parseSubagentSettledContent(content: ContextMessageNode['content'], t: Translate): {
  readonly extractedName: string | undefined
  readonly markdown: string
  readonly summaryFallback: string | undefined
  readonly stripped: boolean
} {
  const blocks = textBlocksOf(content)
  const rawJoined = joinContentText(content)
  let extractedName: string | undefined
  let stripped = false
  let summaryFallback: string | undefined

  if (blocks.length > 1) {
    const remaining: string[] = []
    let index = 0
    const first = blocks[0] ?? ''
    const headerMatch = SUBAGENT_SETTLED_HEADER_RE.exec(first)
    if (headerMatch !== null) {
      stripped = true
      const candidate = headerMatch[1]?.trim()
      if (candidate !== undefined && candidate !== '' && !isUuidLike(candidate)) extractedName = candidate
      const restOfFirst = first.slice(headerMatch[0].length).trim()
      if (restOfFirst !== '') remaining.push(restOfFirst)
      index = 1
    }
    while (index < blocks.length) {
      const block = blocks[index] ?? ''
      const trimmed = block.trim()
      if (/^Its closing message:$/iu.test(trimmed)) {
        stripped = true
        index += 1
        continue
      }
      if (/^Its closing message:\s*/iu.test(trimmed)) {
        stripped = true
        const after = trimmed.replace(/^Its closing message:\s*/iu, '').trim()
        if (after !== '') remaining.push(after)
        index += 1
        continue
      }
      if (/^It sent you a message just before finishing, so its closing message is omitted\.?$/iu.test(trimmed)) {
        stripped = true
        summaryFallback = t('eventNotice.summary.omittedClosing')
        index += 1
        continue
      }
      if (/^It left no closing message\.?$/iu.test(trimmed)) {
        stripped = true
        summaryFallback = t('eventNotice.summary.noClosing')
        index += 1
        continue
      }
      remaining.push(block)
      index += 1
    }
    if (stripped) {
      const cleaned = remaining.join('\n\n').trim()
      return { extractedName, markdown: cleaned || summaryFallback || '', summaryFallback, stripped: true }
    }
  }

  // Single-block or historical flattened notice.
  let text = rawJoined.trim()
  const headerMatch = SUBAGENT_SETTLED_HEADER_RE.exec(text)
  if (headerMatch !== null) {
    stripped = true
    const candidate = headerMatch[1]?.trim()
    if (candidate !== undefined && candidate !== '' && !isUuidLike(candidate)) extractedName = candidate
    text = text.slice(headerMatch[0].length).trim()
  }
  if (/^Its closing message:\s*/iu.test(text)) {
    stripped = true
    text = text.replace(/^Its closing message:\s*/iu, '').trim()
  } else if (/^It sent you a message just before finishing, so its closing message is omitted\.?/iu.test(text)) {
    stripped = true
    summaryFallback = t('eventNotice.summary.omittedClosing')
    text = text.replace(/^It sent you a message just before finishing, so its closing message is omitted\.?\s*/iu, '').trim()
  } else if (/^It left no closing message\.?/iu.test(text)) {
    stripped = true
    summaryFallback = t('eventNotice.summary.noClosing')
    text = text.replace(/^It left no closing message\.?\s*/iu, '').trim()
  }
  const markdown = stripped ? (text || summaryFallback || '') : rawJoined
  return { extractedName, markdown, summaryFallback, stripped }
}

function scheduleClock(item: ParsedScheduleItem, t: Translate): string | undefined {
  if (item.occurrenceAt === null) return undefined
  const instant = Date.parse(item.occurrenceAt)
  return Number.isFinite(instant) ? formatMessageClock(instant, t) : undefined
}

/**
 * Parse a single schedule reminder or a batch for display.
 * @param rawText - wire text starting with `[SCHEDULE REMINDER]` or `[SCHEDULE REMINDER BATCH]`.
 * @returns reminders in source order, or null for unrecognized text, a missing prompt,
 * or an empty or malformed batch.
 */
export function parseScheduleContent(rawText: string): readonly ParsedScheduleItem[] | null {
  const trimmed = rawText.trim()
  if (trimmed.startsWith('[SCHEDULE REMINDER BATCH]')) {
    const match = /^reminders_json:\s*(.+)$/mu.exec(trimmed)
    if (match === null) return null
    const parsed = safeJsonParse(match[1] ?? '')
    if (!Array.isArray(parsed) || parsed.length === 0) return null
    const items: ParsedScheduleItem[] = []
    for (const entry of parsed) {
      const rec = asRecord(entry)
      if (rec === null) return null
      const prompt = readString(rec, 'reminder_prompt')
      if (prompt === null) return null
      items.push({
        scheduleId: readString(rec, 'schedule_id'),
        occurrenceAt: readString(rec, 'occurrence_at'),
        prompt,
      })
    }
    return items
  }
  if (trimmed.startsWith('[SCHEDULE REMINDER]')) {
    const idMatch = /^schedule_id_json:\s*(.+)$/mu.exec(trimmed)
    const atMatch = /^occurrence_at:\s*(.+)$/mu.exec(trimmed)
    const promptJsonMatch = /^reminder_prompt_json:\s*(.+)$/mu.exec(trimmed)
    const parsedId = idMatch === null ? undefined : safeJsonParse(idMatch[1] ?? '')
    const scheduleId = typeof parsedId === 'string' && parsedId.length > 0 ? parsedId : null
    const occurrenceAt = atMatch === null ? null : (atMatch[1]?.trim() || null)
    if (promptJsonMatch !== null) {
      const parsedPrompt = safeJsonParse(promptJsonMatch[1] ?? '')
      if (typeof parsedPrompt === 'string') {
        return [{ scheduleId, occurrenceAt, prompt: parsedPrompt }]
      }
    }
    const plainMatch = /^reminder_prompt:\s*([\s\S]+)$/mu.exec(trimmed)
    if (plainMatch !== null) {
      return [{ scheduleId, occurrenceAt, prompt: (plainMatch[1] ?? '').trim() }]
    }
  }
  return null
}

/** Strip agent/session/team message wire prefixes and trailing delivery guidance. */
function parseAgentMessageContent(content: ContextMessageNode['content']): {
  readonly extractedSender: string | undefined
  readonly markdown: string
  readonly stripped: boolean
} {
  const blocks = textBlocksOf(content)
  const rawJoined = joinContentText(content)
  let extractedSender: string | undefined
  let stripped = false

  let working: string
  if (blocks.length > 1) {
    const first = blocks[0] ?? ''
    const prefixMatch = AGENT_MESSAGE_PREFIX_RE.exec(first)
    const restBlocks = [...blocks]
    if (prefixMatch !== null) {
      stripped = true
      const rawName = (prefixMatch[1] ?? prefixMatch[2] ?? prefixMatch[3] ?? '').trim()
      if (rawName !== '' && !isUuidLike(rawName)) extractedSender = rawName
      const tail = first.slice(prefixMatch[0].length)
      if (tail.trim() !== '') restBlocks[0] = tail
      else restBlocks.shift()
    }
    // Check trailing block for result-delivery guidance.
    const last = restBlocks.at(-1)
    if (last !== undefined && RESULT_DELIVERY_GUIDANCE_RE.test(last)) {
      stripped = true
      const trimmedLast = last.replace(RESULT_DELIVERY_GUIDANCE_RE, '').trimEnd()
      if (trimmedLast === '') restBlocks.pop()
      else restBlocks[restBlocks.length - 1] = trimmedLast
    }
    working = stripped ? restBlocks.join('\n').trim() : rawJoined
  } else {
    working = rawJoined
    const prefixMatch = AGENT_MESSAGE_PREFIX_RE.exec(working)
    if (prefixMatch !== null) {
      stripped = true
      const rawName = (prefixMatch[1] ?? prefixMatch[2] ?? prefixMatch[3] ?? '').trim()
      if (rawName !== '' && !isUuidLike(rawName)) extractedSender = rawName
      working = working.slice(prefixMatch[0].length)
    }
    if (RESULT_DELIVERY_GUIDANCE_RE.test(working)) {
      stripped = true
      working = working.replace(RESULT_DELIVERY_GUIDANCE_RE, '')
    }
    working = stripped ? working.trim() : rawJoined
  }
  const unwrapped = stripSystemReminder(working)
  return {
    extractedSender,
    markdown: unwrapped.text,
    stripped: stripped || unwrapped.stripped,
  }
}

/** Parse `tool-jobs` status line and completion output boilerplate. */
function parseToolJobStatus(text: string, t: Translate): {
  readonly stateDot?: StateDotState | undefined
  readonly statusLabel?: string | undefined
  readonly statusTone?: TagTone | undefined
} {
  const lower = text.toLowerCase()
  if (lower.includes('status: failed') || lower.includes('failed')) {
    return { stateDot: 'error', statusLabel: t('eventNotice.status.failed'), statusTone: 'danger' }
  }
  if (lower.includes('status: killed') || lower.includes('killed') || lower.includes('aborted')) {
    return { stateDot: 'warning', statusLabel: t('eventNotice.status.aborted'), statusTone: 'warning' }
  }
  if (lower.includes('status: completed') || lower.includes('completed')) {
    return { stateDot: 'done', statusLabel: t('eventNotice.status.completed'), statusTone: 'success' }
  }
  return {}
}

function jobSummary(kind: string, label: string, t: Translate): string {
  switch (kind) {
    case 'bash': return `${t('eventNotice.job.bash')}: ${label}`
    case 'pwsh': return `${t('eventNotice.job.pwsh')}: ${label}`
    case 'workflow': return `${t('eventNotice.job.workflow')}: ${label}`
    case 'pty-send': return `${t('eventNotice.job.terminal')}: ${label}`
    default: return label
  }
}

function parseToolJobNotice(
  node: ContextMessageNode,
  role: EventNoticeRole,
  t: Translate,
): EventNoticeModel {
  const source = asRecord(node.source)
  const rawText = joinContentText(node.content)
  const sourceSummary = readString(source, 'summary')
  const headerMatch = TOOL_JOB_HEADER_RE.exec(rawText.trim())
  const statusInfo = parseToolJobStatus(headerMatch?.[4] ?? sourceSummary ?? '', t)

  let summary: string | undefined
  let markdown = rawText
  let stripped = false
  if (headerMatch !== null) {
    stripped = true
    const jobKind = (headerMatch[2] ?? '').trim()
    const jobLabel = (headerMatch[3] ?? '').trim()
    summary = jobSummary(jobKind, jobLabel, t)
    const tail = rawText.trim().slice(headerMatch[0].length).trim()
    if (/^Output:\s*/iu.test(tail)) {
      markdown = tail.replace(/^Output:\s*/iu, '')
    } else if (/^No new output\.?$/iu.test(tail)) {
      markdown = t('eventNotice.summary.noOutput')
    } else {
      markdown = tail || rawText
    }
  } else if (sourceSummary !== null) {
    const detail = sourceSummary.replace(/\s*\[status:[^\]]+\]\s*$/iu, '').trim()
    const parts = /^(\S+)\s+(.+)$/su.exec(detail)
    summary = parts === null ? detail : jobSummary(parts[1] ?? '', parts[2] ?? detail, t)
    const unwrapped = stripSystemReminder(rawText)
    markdown = unwrapped.text
    stripped = unwrapped.stripped
  } else {
    const unwrapped = stripSystemReminder(rawText)
    markdown = unwrapped.text
    stripped = unwrapped.stripped
    summary = extractSingleLineSummary(markdown)
  }

  const entity = role === 'turn-trigger' ? t('message.trigger.job') : t('eventNotice.source.job')
  return {
    sourceKind: 'tool-jobs',
    stateDot: statusInfo.stateDot,
    icon: 'job',
    entity,
    statusLabel: statusInfo.statusLabel,
    statusTone: statusInfo.statusTone,
    summary,
    time: role === 'turn-trigger' ? node.time : undefined,
    markdown,
    rawText,
    hasReadableView: stripped || markdown !== rawText,
    renderedForm: sourceSummary !== null && node.form === 'notice' ? 'notice' : null,
    expandable: true,
  }
}

/** Map a known context `source.kind` to a localized human-readable source name. */
function readableSourceName(
  kind: string | null,
  form: KnownContextForm | null,
  producer: ContextMessageNode['producer'],
  t: Translate,
): { readonly entity: string; readonly icon: EventNoticeIcon } {
  if (producer.role === 'recall' || kind === 'session-reference' || form === 'recall') {
    return { entity: t('message.contextRecall'), icon: 'recall' }
  }
  switch (kind) {
    case 'agent-instructions':
      return { entity: t('eventNotice.source.instructions'), icon: 'instructions' }
    case 'skill-catalog':
      return { entity: t('eventNotice.source.catalog'), icon: 'catalog' }
    case 'skill-invocation':
      return { entity: t('eventNotice.source.skillInvocation'), icon: 'catalog' }
    case 'runtime-context':
      return { entity: t('eventNotice.source.snapshot'), icon: 'snapshot' }
    case 'subagent-settled':
      return { entity: t('eventNotice.source.subagent'), icon: 'subagent' }
    case 'agent-message':
      return { entity: t('eventNotice.status.agentMessage'), icon: 'agent' }
    case 'team-message':
      return { entity: t('eventNotice.status.teamMessage'), icon: 'team' }
    case 'schedule':
      return { entity: t('message.trigger.schedule'), icon: 'schedule' }
    case 'tool-jobs':
      return { entity: t('eventNotice.source.job'), icon: 'job' }
    default:
      break
  }
  switch (form) {
    case 'instructions':
      return { entity: t('eventNotice.source.instructions'), icon: 'instructions' }
    case 'catalog':
      return { entity: t('eventNotice.source.catalog'), icon: 'catalog' }
    case 'snapshot':
      return { entity: t('eventNotice.source.snapshot'), icon: 'snapshot' }
    case 'notice':
      return { entity: producer.label ?? t('eventNotice.source.notice'), icon: 'notice' }
    case 'relay':
      return { entity: t('eventNotice.source.relay'), icon: 'agent' }
    default:
      return {
        entity: producer.label ?? t('message.contextInjection'),
        icon: 'context',
      }
  }
}

/** Derive a concise single-line summary and status badge for structured context forms. */
function structuredContextSummary(
  form: KnownContextForm | null,
  source: Record<string, unknown> | null,
  rawText: string,
  t: Translate,
): {
  readonly renderedForm: KnownContextForm | null
  readonly summary: string | undefined
  readonly statusLabel?: string | undefined
  readonly statusTone?: TagTone | undefined
} {
  if (form === 'instructions') {
    const list = source?.['changes']
    if (Array.isArray(list)) {
      const paths: string[] = []
      let valid = list.length > 0
      for (const item of list) {
        const rec = asRecord(item)
        const path = readString(rec, 'path')
        const action = readString(rec, 'action')
        if (path === null || (action !== 'set' && action !== 'replace' && action !== 'remove')) {
          valid = false
          break
        }
        if (!paths.includes(path)) paths.push(path)
      }
      if (valid && paths.length > 0) {
        const baseline = source?.['baseline'] === true
        return {
          renderedForm: 'instructions',
          summary: paths.join(', '),
          statusLabel: baseline
            ? t('message.context.instructions.loaded')
            : t('eventNotice.summary.filesCount', { count: paths.length }),
          statusTone: baseline ? 'neutral' : 'info',
        }
      }
    }
  }
  if (form === 'catalog') {
    const list = source?.['entries']
    if (Array.isArray(list)) {
      const names: string[] = []
      let valid = true
      for (const item of list) {
        const rec = asRecord(item)
        const name = readString(rec, 'name')
        const description = rec === null ? undefined : rec['description']
        if (name === null || typeof description !== 'string') {
          valid = false
          break
        }
        names.push(name)
      }
      if (valid) {
        const update = source?.['update'] === true
        let preview: string
        if (names.length === 0) preview = t('eventNotice.summary.catalogEmpty')
        else if (names.length <= 3) preview = names.join(', ')
        else preview = `${names.slice(0, 3).join(', ')}…`
        return {
          renderedForm: 'catalog',
          summary: preview,
          statusLabel: update
            ? t('message.context.catalog.replaced')
            : t('eventNotice.summary.catalogCount', { count: names.length }),
          statusTone: update ? 'info' : 'neutral',
        }
      }
    }
  }
  if (form === 'snapshot') {
    const list = source?.['sections']
    if (Array.isArray(list)) {
      const names: string[] = []
      let valid = list.length > 0
      for (const item of list) {
        const rec = asRecord(item)
        const name = readString(rec, 'name')
        const text = rec === null ? undefined : rec['text']
        if (name === null || typeof text !== 'string') {
          valid = false
          break
        }
        names.push(name)
      }
      if (valid && names.length > 0) {
        return {
          renderedForm: 'snapshot',
          summary: names.join(', '),
          statusLabel: t('eventNotice.summary.sectionsCount', { count: names.length }),
          statusTone: 'neutral',
        }
      }
    }
  }
  if (form === 'notice') {
    const noticeSummary = readString(source, 'summary')
    if (noticeSummary !== null) {
      return { renderedForm: 'notice', summary: noticeSummary }
    }
  }
  if (form === 'recall') {
    const list = source?.['references']
    if (Array.isArray(list)) {
      const labels: string[] = []
      let truncated = false
      let valid = list.length > 0
      for (const item of list) {
        const rec = asRecord(item)
        const label = readString(rec, 'label')
        const retained = rec === null ? undefined : rec['retainedMessages']
        const omitted = rec === null ? undefined : rec['omittedMessages']
        const isTruncated = rec === null ? undefined : rec['truncated']
        if (label === null || typeof retained !== 'number' || typeof omitted !== 'number' || typeof isTruncated !== 'boolean') {
          valid = false
          break
        }
        labels.push(label)
        if (isTruncated) truncated = true
      }
      if (valid && labels.length > 0) {
        return {
          renderedForm: 'recall',
          summary: labels.join(', '),
          statusLabel: truncated
            ? t('message.context.recall.truncated')
            : t('eventNotice.summary.recallsCount', { count: labels.length }),
          statusTone: truncated ? 'warning' : 'neutral',
        }
      }
    }
  }
  return {
    renderedForm: null,
    summary: extractSingleLineSummary(rawText),
  }
}

function cardPhase(action: string | null, phase: string | null, t: Translate): string {
  if (phase === 'dismissed') return t('eventNotice.card.dismissed')
  if (action !== 'cos_action' && action !== 'create_personalized_page' && action !== 'enable_official_plugin') {
    return t('eventNotice.card.updated')
  }
  switch (phase) {
    case 'running':
    case 'creating':
    case 'installing': return t('row.running')
    case 'failed': return t('eventNotice.status.failed')
    case 'unconfirmed':
    case 'interrupted': return t('eventNotice.card.check')
    case 'done':
    case 'enabled':
    case 'installed': return t('eventNotice.status.completed')
    default: return t('eventNotice.card.updated')
  }
}

// The last line is the producer's filtered JSON array. Never present the guidance
// above it, free-form error payloads, or the proposal's execution arguments.
function actionCardNotice(source: Record<string, unknown> | null, rawText: string, t: Translate): EventNoticeModel {
  const text = stripSystemReminder(rawText).text.trim()
  const updates = safeJsonParse(text.slice(text.lastIndexOf('\n') + 1))
  const anchors = source?.['cards']
  const fallback = t('eventNotice.card.updated')
  const cards = (Array.isArray(updates) ? updates : []).map((value: unknown, index) => {
    const update = asRecord(value)
    const anchor = Array.isArray(anchors) ? asRecord(anchors[index]) : null
    const turn = anchor?.['turn']
    const phase = readString(update, 'phase')
    const title = readString(update, 'title')?.trim()
    const data = phase === 'dismissed' ? null : asRecord(update?.['data'])
    const results = asRecord(data?.['results'])
    const skipped = data?.['supersededIds']
    const skippedIds = new Set(Array.isArray(skipped) ? skipped.filter((id): id is string => typeof id === 'string') : [])
    const names = new Map<string, string | null>()
    const items = anchor?.['items']
    if (Array.isArray(items)) {
      for (const item of items) {
        const entry = asRecord(item)
        const id = readString(entry, 'id')
        if (id) names.set(id, readString(entry, 'label'))
      }
    }
    const ids = new Set([...names.keys(), ...Object.keys(results ?? {}), ...skippedIds])
    const lines: string[] = []
    let completed = 0
    let failed = 0
    let omitted = 0
    let number = 0
    for (const id of ids) {
      number++
      const result = results && Object.hasOwn(results, id) ? asRecord(results[id]) : null
      let status: string
      if (result?.['ok'] === true) {
        completed++
        status = t('eventNotice.card.executed')
      } else if (skippedIds.has(id)) {
        omitted++
        status = t('eventNotice.card.skipped')
      } else if (result?.['ok'] === false) {
        failed++
        status = t('row.failed')
      } else continue
      const name = readString(result, 'title') ?? names.get(id) ?? readString(result, 'identifier')
        ?? t('eventNotice.card.item', { number })
      lines.push(`${status} · ${name}`)
    }
    let status = cardPhase(readString(update, 'action'), phase, t)
    const reportedDone = data?.['completedCount']
    const reportedFailed = data?.['failedCount']
    if (!results && typeof reportedDone === 'number' && Number.isSafeInteger(reportedDone) && reportedDone >= 0
      && typeof reportedFailed === 'number' && Number.isSafeInteger(reportedFailed) && reportedFailed >= 0) {
      completed = reportedDone
      failed = reportedFailed
    }
    if (completed + failed + omitted > 0) {
      const counts = t('eventNotice.card.counts', { completed, failed, skipped: omitted })
      status = phase === 'running' || phase === 'unconfirmed' ? `${status} · ${counts}` : counts
    }
    return {
      heading: title ? t('eventNotice.card.heading', { title, status }) : status,
      lines,
      cardId: readString(anchor, 'cardId'),
      turn: typeof turn === 'number' && Number.isSafeInteger(turn) && turn >= 0 ? turn : null,
    }
  })
  const first = cards[0]?.heading ?? fallback
  const summary = cards.length > 1 ? t('eventNotice.summary.andMore', { first, count: cards.length }) : first
  return {
    sourceKind: 'action-cards', icon: 'notice', entity: t('eventNotice.card.source'), summary,
    cardUpdates: cards, renderedForm: 'notice', rawText, hasReadableView: true,
    markdown: cards.flatMap(card => [card.heading, ...card.lines]).join('\n') || fallback,
  }
}

/**
 * Normalize any durable `turn-trigger` or `context` node into the unified
 * `EventNoticeModel` using first-class built-in parsers and live Session lookup.
 * @param params - role, durable node, locale translator, and optional Session lookup context.
 * @returns normalized model ready for `EventNoticeView` or chain plugins.
 */
export function buildEventNoticeModel(params: {
  readonly role: EventNoticeRole
  readonly node: ContextMessageNode
  readonly t: Translate
  readonly currentSessionId?: SessionId | undefined
  readonly sessions?: SessionListState | undefined
}): EventNoticeModel {
  const { role, node, t, currentSessionId, sessions } = params
  const source = asRecord(node.source)
  const kind = readString(source, 'kind')
  const rawText = joinContentText(node.content)

  if (kind === 'action-cards') return actionCardNotice(source, rawText, t)

  // 1. Compact continuation receipt (`retry` with empty content).
  if (role === 'turn-trigger') {
    const triggerDetails = turnTriggerDetails(node)
    if (triggerDetails.compact) {
      return {
        sourceKind: kind,
        icon: 'continue',
        compact: true,
        entity: t(triggerDetails.title),
        rawText,
        expandable: false,
      }
    }
  }

  // 2. Tool addition/removal updates inside `context`.
  if (role === 'context' && node.content.length > 0
    && node.content.every(block => block.type === 'tool-addition' || block.type === 'tool-removal')) {
    const added = node.content.flatMap(block => block.type === 'tool-addition' ? [block.toolName] : [])
    const removed = node.content.flatMap(block => block.type === 'tool-removal' ? [block.toolName] : [])
    const single = node.content[0]
    if (node.content.length === 1 && single !== undefined) {
      const label = t(
        single.type === 'tool-addition' ? 'message.toolAdded' : 'message.toolRemoved',
        { name: single.toolName },
      )
      return {
        sourceKind: kind,
        icon: 'tools',
        entity: label,
        rawText: label,
        expandable: false,
      }
    }
    let toolSummary: string
    if (added.length > 0 && removed.length > 0) {
      toolSummary = t('message.toolsChanged', { added: added.length, removed: removed.length })
    } else if (added.length > 0) {
      toolSummary = t('message.toolsAddedCount', { count: added.length })
    } else {
      toolSummary = t('message.toolsRemovedCount', { count: removed.length })
    }
    return {
      sourceKind: kind,
      icon: 'tools',
      entity: t('message.toolsUpdated'),
      summary: toolSummary,
      rawText: [
        ...added.length > 0 ? [t('message.toolsAdded', { names: added.join(', ') })] : [],
        ...removed.length > 0 ? [t('message.toolsRemoved', { names: removed.join(', ') })] : [],
      ].join('\n'),
      expandable: true,
    }
  }

  // 3. First-class parser: `subagent-settled`.
  if (kind === 'subagent-settled') {
    const senderSessionId = readString(source, 'senderSessionId')
    const resolved = resolveSessionInfo(senderSessionId, currentSessionId, sessions)
    const outcome = subagentOutcomeStatus(source?.['stopReason'], t)
    const parsed = parseSubagentSettledContent(node.content, t)

    let entity: string
    if (resolved !== null && resolved.resolvedFromStore) {
      entity = resolved.label
    } else if (parsed.extractedName !== undefined) {
      entity = parsed.extractedName
    } else if (outcome.statusLabel !== undefined) {
      entity = t('eventNotice.source.subagent')
    } else {
      entity = t('message.trigger.subagent')
    }

    const summary = extractSingleLineSummary(parsed.markdown) ?? parsed.summaryFallback
    let target: EventNoticeTarget | undefined
    if (resolved !== null) {
      const fallbackMode = currentSessionId !== undefined ? 'unknown' : undefined
      target = {
        sessionId: resolved.sessionId,
        parentSessionId: currentSessionId,
        subagentMode: resolved.subagentMode ?? fallbackMode,
        label: entity,
        preferAside: true,
      }
    }
    const metadata: EventNoticeMetadataItem[] = []
    if (resolved?.subagentMode !== undefined && resolved.subagentMode !== 'unknown') {
      const mode = resolved.subagentMode === 'one-shot' ? 'eventNotice.mode.oneShot' : 'eventNotice.mode.continuable'
      metadata.push({ label: t('eventNotice.meta.mode'), value: t(mode) })
    }

    return {
      sourceKind: 'subagent-settled',
      stateDot: outcome.stateDot,
      icon: 'subagent',
      entity,
      statusLabel: outcome.statusLabel,
      statusTone: outcome.statusTone,
      summary,
      time: role === 'turn-trigger' ? node.time : undefined,
      markdown: parsed.markdown,
      rawText,
      hasReadableView: parsed.stripped || parsed.markdown !== rawText,
      metadata: metadata.length > 0 ? metadata : undefined,
      target,
      renderedForm: readString(source, 'summary') !== null && node.form === 'notice' ? 'notice' : null,
      expandable: true,
    }
  }

  // 4. First-class parser: `agent-message` (and generic `relay` form).
  if (kind === 'agent-message' || (node.form === 'relay' && readString(source, 'senderSessionId') !== null)) {
    const senderSessionId = readString(source, 'senderSessionId')
    const resolved = resolveSessionInfo(senderSessionId, currentSessionId, sessions)
    const parsed = parseAgentMessageContent(node.content)

    let entity: string
    let hasSpecificSender = false
    if (resolved !== null && resolved.resolvedFromStore) {
      entity = resolved.label
      hasSpecificSender = true
    } else if (parsed.extractedSender !== undefined) {
      entity = parsed.extractedSender
      hasSpecificSender = true
    } else if (kind === 'agent-message') {
      entity = role === 'turn-trigger' ? t('message.trigger.agent') : t('eventNotice.status.agentMessage')
    } else {
      entity = t('eventNotice.source.relay')
    }

    let target: EventNoticeTarget | undefined
    if (resolved !== null) {
      target = {
        sessionId: resolved.sessionId,
        parentSessionId: currentSessionId,
        subagentMode: resolved.subagentMode,
        label: hasSpecificSender ? entity : resolved.label,
        preferAside: resolved.isDirectChild,
      }
    }

    const metadata: EventNoticeMetadataItem[] = []
    if (resolved !== null) {
      metadata.push({
        label: t('eventNotice.meta.sender'),
        value: hasSpecificSender ? entity : resolved.label,
        target,
      })
    }

    return {
      sourceKind: kind,
      icon: 'agent',
      entity,
      statusLabel: hasSpecificSender ? t('eventNotice.status.agentMessage') : undefined,
      statusTone: hasSpecificSender ? 'info' : undefined,
      summary: extractSingleLineSummary(parsed.markdown),
      time: role === 'turn-trigger' ? node.time : undefined,
      markdown: parsed.markdown,
      rawText,
      hasReadableView: parsed.stripped || parsed.markdown !== rawText,
      metadata: metadata.length > 0 ? metadata : undefined,
      target,
      renderedForm: senderSessionId !== null && node.form === 'relay' ? 'relay' : null,
      expandable: true,
    }
  }

  // 5. First-class parser: `schedule`.
  if (kind === 'schedule') {
    const items = parseScheduleContent(rawText)
    const first = items?.[0]
    const fallback = t('message.trigger.schedule')
    const time = role === 'turn-trigger' ? node.time : undefined
    if (items === null || first === undefined) {
      const unwrapped = stripSystemReminder(rawText)
      const title = unwrapped.text.startsWith('[SCHEDULE CHANGE]')
        ? /^schedule_title_json:\s*(.+)$/mu.exec(unwrapped.text)
        : null
      const parsedTitle = title === null ? null : safeJsonParse(title[1] ?? '')
      return {
        sourceKind: 'schedule',
        icon: 'schedule',
        entity: fallback,
        summary: readString(source, 'scheduleTitle')?.trim() || (typeof parsedTitle === 'string' ? parsedTitle.trim() : undefined),
        time,
        markdown: unwrapped.text,
        rawText,
        hasReadableView: unwrapped.stripped,
        expandable: true,
      }
    }

    const titles = asRecord(source?.['scheduleTitles'])
    const singleTitle = items.length === 1 ? readString(source, 'scheduleTitle') : null
    const titleOf = (item: ParsedScheduleItem): string => {
      const title = item.scheduleId === null ? null : readString(titles, item.scheduleId)
      return (title ?? singleTitle)?.trim().replace(/\s+/gu, ' ') || fallback
    }
    const entity = titleOf(first)
    const occurrence = scheduleClock(first, t)
    const summary = occurrence === undefined || (time !== undefined && occurrence === formatMessageClock(time, t))
      ? undefined
      : `${t('eventNotice.meta.occurrenceAt')} ${occurrence}`
    const notice = {
      sourceKind: 'schedule', icon: 'schedule', entity, summary, time, rawText,
      statusTone: 'info', hasReadableView: true, expandable: true,
    } as const
    if (items.length === 1) {
      const metadata: EventNoticeMetadataItem[] = []
      if (first.scheduleId !== null) {
        metadata.push({ label: t('eventNotice.meta.scheduleId'), value: first.scheduleId })
      }
      if (occurrence !== undefined) {
        metadata.push({ label: t('eventNotice.meta.occurrenceAt'), value: occurrence })
      }
      return {
        ...notice,
        statusLabel: t('eventNotice.status.scheduled'),
        markdown: first.prompt,
        metadata,
      }
    }
    const markdown = items.map((item, idx) => {
      const title = titleOf(item).replace(/[\\`*_\[\]<>~]/gu, '\\$&')
      const clock = scheduleClock(item, t)
      const heading = clock === undefined ? title : `${title} · ${clock}`
      return `### ${idx + 1}. ${heading}\n\n${item.prompt}`
    }).join('\n\n---\n\n')
    return {
      ...notice,
      statusLabel: t('eventNotice.schedule.batchCount', { count: items.length }),
      markdown,
    }
  }

  // 6. First-class parser: `tool-jobs`.
  if (kind === 'tool-jobs') {
    return parseToolJobNotice(node, role, t)
  }

  // 7. First-class parser: `team-message`.
  if (kind === 'team-message') {
    const senderId = readString(source, 'senderId')
    const senderName = readString(source, 'senderName')
    const resolved = resolveSessionInfo(senderId, currentSessionId, sessions)
    const parsed = parseAgentMessageContent(node.content)

    let entity: string
    let hasSender = false
    if (resolved !== null && resolved.resolvedFromStore) {
      entity = resolved.label
      hasSender = true
    } else if (senderName !== null && !isUuidLike(senderName)) {
      entity = senderName
      hasSender = true
    } else if (parsed.extractedSender !== undefined) {
      entity = parsed.extractedSender
      hasSender = true
    } else {
      entity = t('message.trigger.team')
    }

    let target: EventNoticeTarget | undefined
    if (resolved !== null) {
      target = {
        sessionId: resolved.sessionId,
        parentSessionId: currentSessionId,
        subagentMode: resolved.subagentMode,
        label: hasSender ? entity : resolved.label,
        preferAside: resolved.isDirectChild,
      }
    }

    return {
      sourceKind: 'team-message',
      icon: 'team',
      entity,
      statusLabel: hasSender ? t('eventNotice.status.teamMessage') : undefined,
      statusTone: hasSender ? 'info' : undefined,
      summary: extractSingleLineSummary(parsed.markdown),
      time: role === 'turn-trigger' ? node.time : undefined,
      markdown: parsed.markdown,
      rawText,
      hasReadableView: parsed.stripped || parsed.markdown !== rawText,
      target,
      expandable: true,
    }
  }

  // 8. Remaining `turn-trigger` kinds (`goal`, `webhook`/`github`, `cordis-host-runner`, `retry`, custom).
  if (role === 'turn-trigger') {
    const details = turnTriggerDetails(node)
    const unwrapped = stripSystemReminder(rawText)
    return {
      sourceKind: kind,
      icon: details.icon,
      entity: t(details.title),
      summary: extractSingleLineSummary(unwrapped.text),
      time: node.time,
      markdown: unwrapped.text,
      rawText,
      hasReadableView: unwrapped.stripped,
      expandable: true,
    }
  }

  // 9. General `context` forms (`instructions`, `catalog`, `snapshot`, `notice`, `recall`, `skill-invocation`, `opaque`).
  const sourceDisplay = readableSourceName(kind, node.form, node.producer, t)
  const structured = structuredContextSummary(node.form, source, rawText, t)
  const unwrapped = stripSystemReminder(rawText)
  const skillSummary = kind === 'skill-invocation' ? readString(source, 'name') ?? undefined : undefined

  return {
    sourceKind: kind,
    icon: sourceDisplay.icon,
    entity: sourceDisplay.entity,
    statusLabel: structured.statusLabel,
    statusTone: structured.statusTone,
    summary: skillSummary ?? structured.summary,
    markdown: unwrapped.text,
    rawText,
    hasReadableView: unwrapped.stripped || structured.renderedForm !== null,
    renderedForm: structured.renderedForm,
    expandable: true,
  }
}

/**
 * Aggregate 2+ consecutive same-turn `turn-trigger` nodes into one collapsed
 * batch header model and HoverCard item summary list.
 * @param nodes - consecutive non-compact `turn-trigger` nodes in the same Turn.
 * @param t - Chat locale translator.
 * @param currentSessionId - viewed Session ID.
 * @param sessions - live Session list state.
 * @returns batch presentation summary.
 */
export function summarizeEventNoticeBatch(
  nodes: readonly ContextMessageNode[],
  t: Translate,
  currentSessionId?: SessionId,
  sessions?: SessionListState,
): EventNoticeBatchSummary {
  const models = nodes.map(node => buildEventNoticeModel({
    role: 'turn-trigger', node, t, currentSessionId, sessions,
  }))
  const allSubagents = models.length > 0 && models.every(model => model.sourceKind === 'subagent-settled')

  let completedCount = 0
  let failedCount = 0
  let stoppedCount = 0
  for (const model of models) {
    if (model.stateDot === 'error') failedCount += 1
    else if (model.stateDot === 'warning') stoppedCount += 1
    else if (model.stateDot === 'done') completedCount += 1
  }

  let stateDot: StateDotState | undefined
  if (failedCount > 0) stateDot = 'error'
  else if (stoppedCount > 0) stateDot = 'warning'
  else if (completedCount > 0 && completedCount === models.length) stateDot = 'done'

  const statusTags: { readonly label: string; readonly tone: TagTone }[] = []
  if (completedCount > 0) statusTags.push({ label: t('eventNotice.batch.completedCount', { count: completedCount }), tone: 'success' })
  if (failedCount > 0) statusTags.push({ label: t('eventNotice.batch.failedCount', { count: failedCount }), tone: 'danger' })
  if (stoppedCount > 0) statusTags.push({ label: t('eventNotice.batch.stoppedCount', { count: stoppedCount }), tone: 'warning' })
  if (statusTags.length === 0) {
    statusTags.push({ label: t('eventNotice.status.batch', { count: models.length }), tone: 'neutral' })
  }

  const title = allSubagents
    ? t('eventNotice.batch.subagentsTitle', { count: models.length })
    : t('eventNotice.batch.title', { count: models.length })

  const entities = models.map(model => model.entity).filter((value, index, list) => value !== '' && list.indexOf(value) === index)
  const sep = t('message.referenceSeparator')
  const summary = entities.length <= 3
    ? entities.join(sep)
    : t('eventNotice.summary.andMore', { first: entities.slice(0, 2).join(sep), count: models.length })

  const latestTime = nodes.reduce<number | undefined>((max, node) => {
    if (typeof node.time !== 'number') return max
    return max === undefined || node.time > max ? node.time : max
  }, undefined)

  return {
    count: models.length,
    stateDot,
    icon: allSubagents ? 'subagent' : 'notice',
    title,
    statusTags,
    summary,
    time: latestTime,
    previewItems: models.slice(0, HOVER_PREVIEW_MAX_LINES).map(model => ({
      stateDot: model.stateDot,
      icon: model.icon,
      entity: model.entity,
      statusLabel: model.statusLabel,
      statusTone: model.statusTone,
      summary: model.summary,
    })),
  }
}
