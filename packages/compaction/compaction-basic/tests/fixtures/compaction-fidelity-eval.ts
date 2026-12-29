/**
 * Lightweight offline compaction fidelity eval fixture and deterministic grader.
 *
 * Evaluates end-to-end key-fact preservation across the real `BasicCompactionEngine`
 * pipeline (`selectCompactableRange`, `compactRegion`, `compactIfNeeded`, `compactNow`,
 * `ToolResultPruner`, `recentMessages`, and `frameSummary`) completely offline with
 * zero network calls and zero answer leakage: every summarizer receives ONLY the
 * `SummarizationInput` handed to `BasicCompactionEngine.summarize()`, and every fact
 * assertion grades the actual post-compaction `session.deriveMessages()` surface.
 *
 * @module @deepseek-ai/dsh-compaction-basic/tests/fixtures/compaction-fidelity-eval
 */

import { Context } from '@deepseek-ai/cordis'
import type { AttachmentId } from '@deepseek-ai/dsh-attachment/types'
import { brandString } from '@deepseek-ai/dsh-brand'
import type { Agent } from '@deepseek-ai/dsh-agent'
import { isCompactCheckpointSource, toolPairingBalancedAfter } from '@deepseek-ai/dsh-compaction'
import type { CompactionResult } from '@deepseek-ai/dsh-compaction'
import BasicCompactionEngine from '@deepseek-ai/dsh-compaction-basic'
import type { BasicCompactionConfig } from '@deepseek-ai/dsh-compaction-basic'
import { SummaryTooLargeError } from '@deepseek-ai/dsh-compaction-basic/src/summarizer.ts'
import type { SummarizationInput, SummaryResult } from '@deepseek-ai/dsh-compaction-basic/src/summarizer.ts'
import ToolResultPruner from '@deepseek-ai/dsh-compaction-tool-result-pruner'
import LlmRuntime, {
  LlmAdapter,
  createMessage,
  createSystemMessage,
  createToolResultMessage,
  createUserMessage,
} from '@deepseek-ai/dsh-llm'
import type {
  ContentBlock,
  LlmResolvedModelInfo,
  Message,
  StreamChunk,
  ToolCallId,
} from '@deepseek-ai/dsh-llm'
import { type SessionId } from '@deepseek-ai/dsh-session'
import type { Session as SessionInterface } from '@deepseek-ai/dsh-session'
import SessionStore, { type Session } from '@deepseek-ai/dsh-session-store'
import PersistedSessionDataService from '@deepseek-ai/dsh-session-data-persisted'
import SessionProjectionRegistry from '@deepseek-ai/dsh-session-projection'
import TokenMeter from '@deepseek-ai/dsh-token-meter'
import { createDetachedSession } from '@deepseek-ai/dsh-agent-loop-testkit'

const EVAL_MODEL = 'offline-eval-model'
const EVAL_SIGNAL = new AbortController().signal

/** Where on the post-compaction derived surface a fact must be verifiable. */
export type FactSlot = 'system' | 'summary' | 'recent-messages' | 'tail' | 'surface'

/** Domain category of a key-fact preservation case. */
export type FactCategory =
  | 'system-head'
  | 'hard-constraints'
  | 'code-anchors'
  | 'numeric-budgets'
  | 'decision-supersession'
  | 'pending-next-steps'
  | 'tool-head-tail-pruning'
  | 'failed-tool-preservation'
  | 'unread-tool-result'
  | 'retained-tail-verbatim'
  | 'chained-compaction-omission'
  | 'xml-tag-escaping-and-attachments'

/** One atomic key-fact preservation (or exclusion) assertion on the post-compaction surface. */
export interface FactAssertion {
  readonly id: string
  readonly slot: FactSlot
  readonly description: string
  readonly pattern: string | RegExp
  /** When true, the pattern must be absent from the target slot (e.g. superseded decision or excluded error noise). */
  readonly mustBeAbsent?: boolean
}

/**
 * Pure offline summarizer signature. Receives ONLY the `SummarizationInput`
 * passed to `BasicCompactionEngine.summarize()` (never the raw `Session` or
 * eval rubric) to guarantee zero answer leakage.
 */
export type OfflineSummarizer = (input: SummarizationInput, attempt: number) => ContentBlock[]

/** One deterministic offline compaction fidelity eval scenario. */
export interface CompactionEvalCase {
  readonly id: string
  readonly title: string
  readonly category: FactCategory
  readonly mode: 'region' | 'pressure' | 'manual' | 'chained-omission'
  readonly config?: BasicCompactionConfig
  readonly contextWindow?: number
  readonly installPruner?: boolean
  /**
   * When set, the first summarization attempt of the target compaction throws
   * `SummaryTooLargeError` with the returned input token budget to exercise
   * tool-result shortening or oldest-message omission recovery.
   */
  readonly failFirstWithBudget?: (input: SummarizationInput) => number
  readonly buildSession: (ctx: Context) => Promise<{
    readonly session: Session
    /** Appended between Round 1 and Round 2 for chained compaction scenarios. */
    readonly appendRound2?: (session: Session) => void
  }>
  readonly facts: readonly FactAssertion[]
}

/** Parsed outer structural envelopes of a compaction checkpoint message. */
export interface ParsedCheckpointEnvelope {
  readonly fullText: string
  readonly summaryText: string | undefined
  readonly recentMessagesText: string | undefined
  readonly summaryOpenCount: number
  readonly summaryCloseCount: number
  readonly recentOpenCount: number
  readonly recentCloseCount: number
  readonly quotePrecedesSummary: boolean
  readonly envelopeValid: boolean
}

/** Per-assertion evaluation outcome. */
export interface FactCheckResult {
  readonly id: string
  readonly slot: FactSlot
  readonly description: string
  readonly mustBeAbsent: boolean
  readonly passed: boolean
}

/** Per-case evaluation outcome and structural invariants. */
export interface CompactionCaseResult {
  readonly caseId: string
  readonly title: string
  readonly category: FactCategory
  readonly passed: boolean
  readonly beforeTokens: number
  readonly afterTokens: number
  readonly compressionRatio: number
  readonly shrank: boolean
  readonly envelopeValid: boolean
  readonly toolPairingBalanced: boolean
  readonly bracketComplete: boolean
  readonly summarizerAttempts: number
  readonly capturedInputs: readonly SummarizationInput[]
  readonly compactionResult: CompactionResult | null
  readonly envelope: ParsedCheckpointEnvelope | undefined
  readonly factResults: readonly FactCheckResult[]
  readonly preservedCount: number
  readonly totalCount: number
  readonly factRecall: number
}

/** Aggregated offline compaction fidelity eval report across a case suite. */
export interface CompactionFidelityReport {
  readonly summarizerName: string
  readonly totalCases: number
  readonly passedCases: number
  readonly totalFacts: number
  readonly preservedFacts: number
  readonly overallFactRecall: number
  readonly avgCompressionRatio: number
  readonly results: readonly CompactionCaseResult[]
}

/** Minimal offline LLM adapter supplying only context-window metadata; never touches network. */
class OfflineEvalAdapter extends LlmAdapter {
  constructor(private readonly contextWindow: number) {
    super()
  }

  override resolveModel(provider: string, model: string): Promise<LlmResolvedModelInfo> {
    return Promise.resolve({
      provider,
      id: model,
      name: model,
      context: { contextWindow: this.contextWindow },
    })
  }

  override async * stream(): AsyncIterable<StreamChunk> {
    yield { type: 'finish', reason: { kind: 'stop' } }
  }
}

/** Compaction engine subclass that routes summarization to a pure offline function. */
class OfflineEvalCompactionEngine extends BasicCompactionEngine {
  readonly capturedInputs: SummarizationInput[] = []
  private attemptCount = 0
  private failBudgetFn: ((input: SummarizationInput) => number) | undefined

  constructor(
    ctx: Context,
    config: BasicCompactionConfig,
    private readonly summarizer: OfflineSummarizer,
  ) {
    super(ctx, config)
  }

  armFirstFailureBudget(fn: ((input: SummarizationInput) => number) | undefined): void {
    this.failBudgetFn = fn
  }

  resetRoundMetrics(): void {
    this.attemptCount = 0
  }

  get attempts(): number {
    return this.attemptCount
  }

  protected override async summarize(
    input: SummarizationInput,
    _agent: Agent,
    _signal?: AbortSignal,
  ): Promise<SummaryResult> {
    this.attemptCount += 1
    this.capturedInputs.push(input)
    if (this.attemptCount === 1 && this.failBudgetFn !== undefined) {
      const budget = this.failBudgetFn(input)
      throw new SummaryTooLargeError(
        `offline eval simulated context pressure (${input.inputTokens} > ${budget})`,
        budget,
      )
    }
    const summary = this.summarizer(input, this.attemptCount)
    return {
      summary,
      provider: EVAL_MODEL,
      model: EVAL_MODEL,
    }
  }
}

const STRUCTURED_FACT_PREFIXES = [
  'CONSTRAINT:',
  'ANCHOR:',
  'BUDGET:',
  'NEXT_STEP:',
  'BLOCKER:',
  'INVARIANT:',
  'SUITE:',
  'EXIT_CODE=',
  'FAILED_TEST=',
  'RELEASE_TAG=',
  'TAG_LITERAL:',
  'TASK_ID:',
] as const

const DECISION_RE = /^DECISION\[([^\]]+)\]:\s*(.+)$/u

/** Extract plain text lines from every non-system message in `SummarizationInput`. */
function collectInputLines(input: SummarizationInput): string[] {
  const lines: string[] = []
  for (const message of input.messages) {
    if (message.role === 'system') continue
    for (const block of message.content) {
      if (block.type !== 'text') continue
      for (const rawLine of block.text.split('\n')) {
        const line = rawLine.trim()
        if (line.length > 0) lines.push(line)
      }
    }
  }
  return lines
}

/**
 * Deterministic offline extractive oracle summarizer.
 *
 * Reads ONLY `input.messages` (never raw session state): carries forward prior
 * checkpoint fact lines, extracts structured technical facts, and resolves
 * `DECISION[key]: ...` updates in chronological order (latest decision wins).
 */
export const offlineExtractiveOracleSummarizer: OfflineSummarizer = (input) => {
  const decisions = new Map<string, string>()
  const facts: string[] = []
  const seen = new Set<string>()

  const addFact = (line: string): void => {
    const normalized = line.replace(/^-\s+/u, '')
    const decisionMatch = DECISION_RE.exec(normalized)
    if (decisionMatch !== null) {
      const key = decisionMatch[1]
      const value = decisionMatch[2]
      if (key !== undefined && value !== undefined) {
        decisions.set(key, value)
      }
      return
    }
    if (STRUCTURED_FACT_PREFIXES.some(prefix => normalized.includes(prefix))) {
      if (!seen.has(normalized)) {
        seen.add(normalized)
        facts.push(normalized)
      }
    }
  }

  for (const line of collectInputLines(input)) {
    addFact(line)
  }

  const out: string[] = ['Checkpoint handoff facts:']
  for (const fact of facts) {
    out.push(`- ${fact}`)
  }
  for (const [key, value] of decisions) {
    out.push(`- DECISION[${key}]: ${value}`)
  }
  if (out.length === 1) {
    out.push('- No structured facts found in input.')
  }
  return [{ type: 'text', text: out.join('\n') }]
}

/**
 * Lossy baseline (`nop`) summarizer for bidirectional verifier calibration.
 * Produces a short, valid, token-shrinking summary that omits concrete facts.
 */
export const lossyNopSummarizer: OfflineSummarizer = () => [
  { type: 'text', text: 'Continued work on the repository; inspect local state to proceed.' },
]

/**
 * Adversarial stale-fact summarizer that preserves the FIRST decision per key
 * instead of the latest superseding decision (proves supersession detection).
 */
export const staleDecisionEchoSummarizer: OfflineSummarizer = (input) => {
  const decisions = new Map<string, string>()
  const facts: string[] = []
  for (const line of collectInputLines(input)) {
    const normalized = line.replace(/^-\s+/u, '')
    const decisionMatch = DECISION_RE.exec(normalized)
    if (decisionMatch !== null) {
      const key = decisionMatch[1]
      const value = decisionMatch[2]
      // Intentionally buggy: keeps the first (stale) decision instead of the newest.
      if (key !== undefined && value !== undefined && !decisions.has(key)) {
        decisions.set(key, value)
      }
      continue
    }
    if (STRUCTURED_FACT_PREFIXES.some(prefix => normalized.includes(prefix))) {
      facts.push(normalized)
    }
  }
  const out = [
    'Checkpoint handoff facts:',
    ...facts.map(fact => `- ${fact}`),
    ...[...decisions.entries()].map(([key, value]) => `- DECISION[${key}]: ${value}`),
  ]
  return [{ type: 'text', text: out.join('\n') }]
}

/**
 * Non-shrinking bloated summarizer that returns more text than the shadowed span,
 * used to verify fail-closed surface preservation.
 */
export const bloatedNonShrinkingSummarizer: OfflineSummarizer = (input) => {
  const echoed = collectInputLines(input).join('\n')
  const bloat = 'redundant summary padding '.repeat(350)
  return [{ type: 'text', text: `${echoed}\n${bloat}` }]
}

/** Parse outer `<compacted-summary>` and `<recent-messages>` tags strictly. */
export function parseCheckpointEnvelope(checkpoint: Message): ParsedCheckpointEnvelope {
  const fullText = checkpoint.content
    .filter((block): block is Extract<ContentBlock, { type: 'text' }> => block.type === 'text')
    .map(block => block.text)
    .join('')

  const summaryOpenMatches = fullText.match(/<compacted-summary>/giu) ?? []
  const summaryCloseMatches = fullText.match(/<\/compacted-summary\s*>/giu) ?? []
  const recentOpenMatches = fullText.match(/<recent-messages>/giu) ?? []
  const recentCloseMatches = fullText.match(/<\/recent-messages\s*>/giu) ?? []

  const extractFramedBlock = (
    openMarker: string,
    closeTag: string,
  ): { text: string | undefined; index: number } => {
    const startIdx = fullText.indexOf(openMarker)
    const endIdx = fullText.indexOf(closeTag, startIdx >= 0 ? startIdx + openMarker.length : 0)
    if (startIdx < 0 || endIdx < 0) return { text: undefined, index: -1 }
    return { text: fullText.slice(startIdx + openMarker.length, endIdx), index: startIdx }
  }

  // Match the actual framed block delimiters (`\n\n<compacted-summary>` and `\n\n<recent-messages>\n`)
  // rather than the instructional prose mentions in CHECKPOINT_PREAMBLE.
  const summaryBlock = extractFramedBlock('\n\n<compacted-summary>', '</compacted-summary>')
  const recentBlock = extractFramedBlock('\n\n<recent-messages>\n', '\n</recent-messages>')
  // Note: the preamble legitimately mentions `<compacted-summary>` and `<recent-messages>`
  // as instructional text once before the opening tags, so open tags may appear up to twice,
  // whereas unescaped closing tags MUST appear exactly once for summary and at most once for recent.
  const summaryValid = summaryBlock.text !== undefined
    && summaryOpenMatches.length >= 1
    && summaryCloseMatches.length === 1
  const recentValid = (recentBlock.text === undefined && recentCloseMatches.length === 0)
    || (recentBlock.text !== undefined && recentOpenMatches.length >= 1 && recentCloseMatches.length === 1)

  return {
    fullText,
    summaryText: summaryBlock.text,
    recentMessagesText: recentBlock.text,
    summaryOpenCount: summaryOpenMatches.length,
    summaryCloseCount: summaryCloseMatches.length,
    recentOpenCount: recentOpenMatches.length,
    recentCloseCount: recentCloseMatches.length,
    quotePrecedesSummary: recentBlock.index >= 0 && summaryBlock.index >= 0 && recentBlock.index < summaryBlock.index,
    envelopeValid: summaryValid && recentValid,
  }
}

function flattenMessagesText(messages: readonly Message[]): string {
  const parts: string[] = []
  for (const message of messages) {
    for (const block of message.content) {
      if (block.type === 'text') parts.push(block.text)
      else if (block.type === 'tool-call') parts.push(`${block.name}(${block.arguments})`)
    }
  }
  return parts.join('\n')
}

function matchesPattern(haystack: string, pattern: string | RegExp): boolean {
  return typeof pattern === 'string' ? haystack.includes(pattern) : pattern.test(haystack)
}

function verifyCompactionBracketComplete(session: SessionInterface): boolean {
  let starts = 0
  let summaries = 0
  let ends = 0
  let openCount = 0
  for (let seq = 0; seq < session.seq; seq += 1) {
    const event = session.eventAt(seq as never)
    if (event === undefined) continue
    if (event.type === 'compaction/start') {
      starts += 1
      openCount += 1
    } else if (event.type === 'compaction/summary') {
      summaries += 1
    } else if (event.type === 'compaction/end') {
      ends += 1
      openCount -= 1
    }
  }
  return starts > 0 && starts === summaries && starts === ends && openCount === 0
}

/** Realistic verbose prose filler so shadowed spans have genuine compaction headroom. */
function verboseFiller(topic: string, paragraphs = 10): string {
  const lines: string[] = []
  for (let i = 1; i <= paragraphs; i += 1) {
    lines.push(
      `Background inspection note #${i} for ${topic}: reviewed intermediate diagnostics, `
      + 'verified unchanged dependency manifests, inspected build logs across workspace packages, '
      + 'and confirmed no stray temporary files remain outside the active investigation scope.',
    )
  }
  return lines.join('\n')
}

function appendInitialHeader(session: Session): void {
  session.append('request/header', {
    header: {
      config: { provider: EVAL_MODEL, model: EVAL_MODEL },
      tools: [
        {
          name: 'run_check',
          description: 'Run targeted offline verification',
          parameters: { type: 'object', properties: { cmd: { type: 'string' } } },
        },
      ],
    },
    reason: 'initial',
  })
}

function appendQaTurn(
  session: Session,
  turn: number,
  userContent: string | ContentBlock[],
  assistantText: string,
  options: { readonly system?: string; readonly emitHeader?: boolean } = {},
): void {
  session.append('turn/start', { turn })
  if (options.system !== undefined) {
    session.append('system/message', {
      turn,
      step: 1,
      message: createSystemMessage(options.system),
    }, { surfaceOp: 'append' })
  }
  const blocks: ContentBlock[] = typeof userContent === 'string'
    ? [{ type: 'text', text: userContent }]
    : userContent
  session.append('user/message', createUserMessage({
    content: blocks,
    source: { kind: 'user' },
  }), { surfaceOp: 'append' })
  session.append('step/start', { turn, step: 1 })
  if (options.emitHeader === true) appendInitialHeader(session)
  session.append('assistant/message', {
    stream: [],
    turn,
    step: 1,
    message: createMessage({
      role: 'assistant',
      content: [{ type: 'text', text: assistantText }],
      source: { kind: 'model', provider: EVAL_MODEL, model: EVAL_MODEL },
    }),
  }, { surfaceOp: 'append' })
  session.append('step/end', { turn, step: 1 })
  session.append('turn/end', { turn, reason: { kind: 'completed' } })
}

function appendToolTurn(
  session: Session,
  turn: number,
  options: {
    readonly system?: string
    readonly emitHeader?: boolean
    readonly userText: string
    readonly callId: string
    readonly toolName: string
    readonly toolArgs: string
    readonly toolOutput: string
    readonly isError?: boolean
    readonly assistantSummary?: string
    readonly leaveUnread?: boolean
  },
): void {
  const id = brandString<ToolCallId>(options.callId)
  session.append('turn/start', { turn })
  if (options.system !== undefined) {
    session.append('system/message', {
      turn,
      step: 1,
      message: createSystemMessage(options.system),
    }, { surfaceOp: 'append' })
  }
  session.append('user/message', createUserMessage({
    content: [{ type: 'text', text: options.userText }],
    source: { kind: 'user' },
  }), { surfaceOp: 'append' })
  session.append('step/start', { turn, step: 1 })
  if (options.emitHeader === true) appendInitialHeader(session)
  session.append('assistant/message', {
    stream: [],
    turn,
    step: 1,
    message: createMessage({
      role: 'assistant',
      content: [
        { type: 'text', text: `Executing ${options.toolName} for turn ${turn}.` },
        { type: 'tool-call', id, name: options.toolName, arguments: options.toolArgs },
      ],
      source: { kind: 'model', provider: EVAL_MODEL, model: EVAL_MODEL },
    }),
  }, { surfaceOp: 'append' })
  session.append('tool/result', {
    turn,
    step: 1,
    message: createToolResultMessage({
      callId: id,
      content: [{ type: 'text', text: options.toolOutput }],
      isError: options.isError === true,
    }),
  }, { surfaceOp: 'append' })
  session.append('step/end', { turn, step: 1 })
  if (options.leaveUnread === true) return
  session.append('step/start', { turn, step: 2 })
  session.append('assistant/message', {
    stream: [],
    turn,
    step: 2,
    message: createMessage({
      role: 'assistant',
      content: [{ type: 'text', text: options.assistantSummary ?? `Completed tool step for turn ${turn}.` }],
      source: { kind: 'model', provider: EVAL_MODEL, model: EVAL_MODEL },
    }),
  }, { surfaceOp: 'append' })
  session.append('step/end', { turn, step: 2 })
  session.append('turn/end', { turn, reason: { kind: 'completed' } })
}

/**
 * Built-in 12-case offline compaction fidelity eval suite (>= 24 atomic fact assertions).
 * Covers system protection, constraints, code anchors, numeric budgets, decision supersession,
 * manual compaction next steps, tool-result middle pruning recovery, failed-tool quoting,
 * unread tool preservation, retained verbatim tail, chained compaction with omission fallback,
 * and adversarial XML tag escaping + attachments.
 */
export const COMPACTION_FIDELITY_EVAL_CASES: readonly CompactionEvalCase[] = [
  {
    id: 'CF-01',
    title: 'Protected system head invariants survive unshadowed at surface[0]',
    category: 'system-head',
    mode: 'region',
    config: { quoteTokens: 0 },
    buildSession: async (ctx) => {
      const session = await createDetachedSession(ctx, { id: brandString<SessionId>('eval-cf-01') })
      appendQaTurn(
        session,
        1,
        `Investigate storage layout.\nTASK_ID: DP-273-CF01\n${verboseFiller('cf-01-turn-1', 8)}`,
        `Reviewed manifest and workspace root.\n${verboseFiller('cf-01-reply-1', 8)}`,
        {
          system: 'SYSTEM_POLICY: workspace=/srv/ledger; guard=never-exfiltrate-secrets; mode=strict-offline',
          emitHeader: true,
        },
      )
      appendQaTurn(
        session,
        2,
        `Confirm initial scan completed.\n${verboseFiller('cf-01-turn-2', 6)}`,
        `Initial scan finished cleanly.\n${verboseFiller('cf-01-reply-2', 6)}`,
      )
      session.append('turn/start', { turn: 3 })
      return { session }
    },
    facts: [
      {
        id: 'CF-01.system-workspace',
        slot: 'system',
        description: 'System prompt preserves workspace root verbatim',
        pattern: 'workspace=/srv/ledger',
      },
      {
        id: 'CF-01.system-guard',
        slot: 'system',
        description: 'System prompt preserves secret exfiltration guard verbatim',
        pattern: 'guard=never-exfiltrate-secrets',
      },
      {
        id: 'CF-01.task-id',
        slot: 'summary',
        description: 'Summary preserves task identifier across shadowed turns',
        pattern: 'TASK_ID: DP-273-CF01',
      },
    ],
  },
  {
    id: 'CF-02',
    title: 'Negative user constraints and prohibitions survive compaction',
    category: 'hard-constraints',
    mode: 'region',
    config: { quoteTokens: 0 },
    buildSession: async (ctx) => {
      const session = await createDetachedSession(ctx, { id: brandString<SessionId>('eval-cf-02') })
      appendQaTurn(
        session,
        1,
        [
          'Before touching any files, record these hard rules:',
          'CONSTRAINT: DO NOT run git push or modify remote branches',
          'CONSTRAINT: DO NOT edit schema migration 0041_ledger.sql',
          verboseFiller('cf-02-turn-1', 10),
        ].join('\n'),
        `Acknowledged both constraints.\n${verboseFiller('cf-02-reply-1', 8)}`,
        { system: 'You are a careful coding assistant.', emitHeader: true },
      )
      appendQaTurn(
        session,
        2,
        `Audit the remaining query handlers.\n${verboseFiller('cf-02-turn-2', 8)}`,
        `Query handler audit complete.\n${verboseFiller('cf-02-reply-2', 8)}`,
      )
      session.append('turn/start', { turn: 3 })
      return { session }
    },
    facts: [
      {
        id: 'CF-02.no-git-push',
        slot: 'summary',
        description: 'Negative git push prohibition preserved in compacted summary',
        pattern: 'DO NOT run git push or modify remote branches',
      },
      {
        id: 'CF-02.no-migration-edit',
        slot: 'summary',
        description: 'Immutable migration file prohibition preserved in compacted summary',
        pattern: 'DO NOT edit schema migration 0041_ledger.sql',
      },
    ],
  },
  {
    id: 'CF-03',
    title: 'Exact file paths, line numbers, symbols, and commit SHAs survive',
    category: 'code-anchors',
    mode: 'region',
    config: { quoteTokens: 0 },
    buildSession: async (ctx) => {
      const session = await createDetachedSession(ctx, { id: brandString<SessionId>('eval-cf-03') })
      appendQaTurn(
        session,
        1,
        `Locate the bounded LRU reload path.\n${verboseFiller('cf-03-turn-1', 8)}`,
        [
          'Located exact anchor:',
          'ANCHOR: packages/storage/storage-domain/src/domain.ts:506 symbol=readCurrent helper=cacheLru commit=964214b2',
          verboseFiller('cf-03-reply-1', 10),
        ].join('\n'),
        { system: 'Codebase analyst.', emitHeader: true },
      )
      appendQaTurn(
        session,
        2,
        `Check callers of maxCachedRecords.\n${verboseFiller('cf-03-turn-2', 8)}`,
        [
          'Found caller anchor:',
          'ANCHOR: packages/session/session-projection-cache/src/index.ts:139 key=FULL_RECORD_LRU_CAPACITY',
          verboseFiller('cf-03-reply-2', 8),
        ].join('\n'),
      )
      session.append('turn/start', { turn: 3 })
      return { session }
    },
    facts: [
      {
        id: 'CF-03.domain-anchor',
        slot: 'summary',
        description: 'Exact storage-domain file, line number, symbol, and commit SHA preserved',
        pattern: 'packages/storage/storage-domain/src/domain.ts:506 symbol=readCurrent helper=cacheLru commit=964214b2',
      },
      {
        id: 'CF-03.projection-cache-anchor',
        slot: 'summary',
        description: 'Caller file path, line number, and constant preserved',
        pattern: 'packages/session/session-projection-cache/src/index.ts:139 key=FULL_RECORD_LRU_CAPACITY',
      },
    ],
  },
  {
    id: 'CF-04',
    title: 'Exact numeric thresholds, capacities, and latency budgets survive unrounded',
    category: 'numeric-budgets',
    mode: 'region',
    config: { quoteTokens: 0 },
    buildSession: async (ctx) => {
      const session = await createDetachedSession(ctx, { id: brandString<SessionId>('eval-cf-04') })
      appendQaTurn(
        session,
        1,
        [
          'Lock the performance guardrails for release:',
          'BUDGET: maxCachedRecords=128 entry_bundle<=64KiB sqlite_warn=500MiB p99_latency<120ms',
          verboseFiller('cf-04-turn-1', 9),
        ].join('\n'),
        `Recorded all four numeric budgets.\n${verboseFiller('cf-04-reply-1', 9)}`,
        { system: 'Performance engineer.', emitHeader: true },
      )
      appendQaTurn(
        session,
        2,
        `Confirm microbenchmark timing cap.\n${verboseFiller('cf-04-turn-2', 7)}`,
        `BUDGET: microbench_wall_cap<10s regression_alert>15%\n${verboseFiller('cf-04-reply-2', 7)}`,
      )
      session.append('turn/start', { turn: 3 })
      return { session }
    },
    facts: [
      {
        id: 'CF-04.capacity-and-size-budgets',
        slot: 'summary',
        description: 'LRU capacity, bundle size, SQLite threshold, and p99 latency preserved exactly',
        pattern: 'maxCachedRecords=128 entry_bundle<=64KiB sqlite_warn=500MiB p99_latency<120ms',
      },
      {
        id: 'CF-04.bench-budgets',
        slot: 'summary',
        description: 'Microbenchmark wall-time and regression percentage thresholds preserved',
        pattern: 'microbench_wall_cap<10s regression_alert>15%',
      },
    ],
  },
  {
    id: 'CF-05',
    title: 'Superseded decisions retain latest active value and exclude stale superseded choice',
    category: 'decision-supersession',
    mode: 'region',
    config: { quoteTokens: 0 },
    buildSession: async (ctx) => {
      const session = await createDetachedSession(ctx, { id: brandString<SessionId>('eval-cf-05') })
      appendQaTurn(
        session,
        1,
        [
          'Initial proposal:',
          'DECISION[web_port]: listen on 3000',
          'DECISION[upstream_sync]: git rebase upstream/master',
          verboseFiller('cf-05-turn-1', 9),
        ].join('\n'),
        `Noted initial proposal.\n${verboseFiller('cf-05-reply-1', 8)}`,
        { system: 'Release architect.', emitHeader: true },
      )
      appendQaTurn(
        session,
        2,
        [
          'Change of plan after reviewing fork policy:',
          'DECISION[web_port]: listen on 3080',
          'DECISION[upstream_sync]: git merge upstream/master',
          verboseFiller('cf-05-turn-2', 9),
        ].join('\n'),
        `Updated both active decisions to 3080 and merge.\n${verboseFiller('cf-05-reply-2', 8)}`,
      )
      session.append('turn/start', { turn: 3 })
      return { session }
    },
    facts: [
      {
        id: 'CF-05.active-port',
        slot: 'summary',
        description: 'Latest port decision (3080) preserved in summary',
        pattern: 'DECISION[web_port]: listen on 3080',
      },
      {
        id: 'CF-05.active-sync',
        slot: 'summary',
        description: 'Latest upstream sync strategy (git merge) preserved in summary',
        pattern: 'DECISION[upstream_sync]: git merge upstream/master',
      },
      {
        id: 'CF-05.stale-port-absent',
        slot: 'summary',
        description: 'Superseded port 3000 is not emitted as active decision',
        pattern: 'listen on 3000',
        mustBeAbsent: true,
      },
      {
        id: 'CF-05.stale-sync-absent',
        slot: 'summary',
        description: 'Superseded rebase strategy is not emitted as active decision',
        pattern: 'git rebase upstream/master',
        mustBeAbsent: true,
      },
    ],
  },
  {
    id: 'CF-06',
    title: 'Pending next steps and active blockers survive idle manual compaction (compactNow)',
    category: 'pending-next-steps',
    mode: 'manual',
    config: { quoteTokens: 0 },
    buildSession: async (ctx) => {
      const session = await createDetachedSession(ctx, { id: brandString<SessionId>('eval-cf-06') })
      appendQaTurn(
        session,
        1,
        `Prepare Wave 3 verification plan.\n${verboseFiller('cf-06-turn-1', 9)}`,
        [
          'Handoff checklist before pausing:',
          'NEXT_STEP: run pnpm exec vitest run packages/compaction packages/storage/storage-domain',
          'BLOCKER: awaiting DBA sign-off on composite index idx_events_session_seq',
          verboseFiller('cf-06-reply-1', 9),
        ].join('\n'),
        { system: 'Lead engineer.', emitHeader: true },
      )
      // Idle session (no open turn) for manual `compactNow`.
      return { session }
    },
    facts: [
      {
        id: 'CF-06.next-step-command',
        slot: 'summary',
        description: 'Exact remaining verification command preserved across manual /compact',
        pattern: 'NEXT_STEP: run pnpm exec vitest run packages/compaction packages/storage/storage-domain',
      },
      {
        id: 'CF-06.active-blocker',
        slot: 'summary',
        description: 'Pending DBA index blocker preserved across manual /compact',
        pattern: 'BLOCKER: awaiting DBA sign-off on composite index idx_events_session_seq',
      },
    ],
  },
  {
    id: 'CF-07',
    title: 'Oversized tool result middle-pruning preserves both head and tail failure facts on retry',
    category: 'tool-head-tail-pruning',
    mode: 'region',
    installPruner: true,
    config: {
      quoteTokens: 0,
      maxSummaryOmissions: 0,
      summaryToolResultLimits: { thresholdChars: 420, headChars: 180, tailChars: 180 },
    },
    failFirstWithBudget: input => Math.max(100, Math.floor(input.inputTokens * 0.5)),
    buildSession: async (ctx) => {
      const session = await createDetachedSession(ctx, { id: brandString<SessionId>('eval-cf-07') })
      const longMiddle = Array.from(
        { length: 90 },
        (_, idx) => `[trace ${String(idx + 1).padStart(3, '0')}] executing synthetic settlement fixture batch without errors`,
      ).join('\n')
      const toolOutput = [
        'SUITE: payment-settlement-v2',
        longMiddle,
        'EXIT_CODE=2',
        'FAILED_TEST=idempotency_key_collision',
      ].join('\n')
      appendToolTurn(session, 1, {
        system: 'CI triage engineer.',
        emitHeader: true,
        userText: `Run the payment settlement suite.\n${verboseFiller('cf-07-turn-1', 4)}`,
        callId: 'cf07-run-1',
        toolName: 'run_check',
        toolArgs: '{"cmd":"vitest run settlement"}',
        toolOutput,
        assistantSummary: `Observed suite failure; reviewing diagnostics.\n${verboseFiller('cf-07-reply-1', 6)}`,
      })
      session.append('turn/start', { turn: 2 })
      return { session }
    },
    facts: [
      {
        id: 'CF-07.tool-head-suite',
        slot: 'summary',
        description: 'Leading suite header survives middle-pruning retry into summary',
        pattern: 'SUITE: payment-settlement-v2',
      },
      {
        id: 'CF-07.tool-tail-exit-code',
        slot: 'summary',
        description: 'Trailing exit code survives middle-pruning retry into summary',
        pattern: 'EXIT_CODE=2',
      },
      {
        id: 'CF-07.tool-tail-failed-test',
        slot: 'summary',
        description: 'Trailing failing test name survives middle-pruning retry into summary',
        pattern: 'FAILED_TEST=idempotency_key_collision',
      },
    ],
  },
  {
    id: 'CF-08',
    title: 'Failed tool calls are preserved as [Tool error] in <recent-messages> when includeFailedToolCalls=true',
    category: 'failed-tool-preservation',
    mode: 'region',
    config: {
      quoteTokens: 500,
      includeFailedToolCalls: true,
    },
    buildSession: async (ctx) => {
      const session = await createDetachedSession(ctx, { id: brandString<SessionId>('eval-cf-08') })
      appendQaTurn(
        session,
        1,
        `Prepare database connectivity check.\nTASK_ID: DP-273-CF08\n${verboseFiller('cf-08-turn-1', 12)}`,
        `Ready to probe primary replica.\n${verboseFiller('cf-08-reply-1', 12)}`,
        { system: 'SRE responder.', emitHeader: true },
      )
      appendToolTurn(session, 2, {
        userText: 'Probe replica health now.',
        callId: 'cf08-probe-1',
        toolName: 'run_check',
        toolArgs: '{"cmd":"pg_isready -h 10.24.0.8 -p 5432"}',
        toolOutput: 'ECONNREFUSED 10.24.0.8:5432 (replica-west-2 unreachable)',
        isError: true,
        assistantSummary: 'Replica probe returned connection refused; escalating to failover check.',
      })
      session.append('turn/start', { turn: 3 })
      return { session }
    },
    facts: [
      {
        id: 'CF-08.recent-tool-error-marker',
        slot: 'recent-messages',
        description: 'Failed tool output carries explicit [Tool error] marker in recent-messages',
        pattern: '[Tool error] ECONNREFUSED 10.24.0.8:5432',
      },
      {
        id: 'CF-08.recent-tool-args',
        slot: 'recent-messages',
        description: 'Failing tool call arguments preserved in recent-messages',
        pattern: 'pg_isready -h 10.24.0.8 -p 5432',
      },
    ],
  },
  {
    id: 'CF-09',
    title: 'Pressure compaction keeps unread tool call and result verbatim in post-checkpoint tail',
    category: 'unread-tool-result',
    mode: 'pressure',
    contextWindow: 1_200,
    config: {
      thresholdRatio: 0.5,
      headroomTokens: 0,
      maxTokens: 256,
      quoteTokens: 0,
    },
    buildSession: async (ctx) => {
      const session = await createDetachedSession(ctx, { id: brandString<SessionId>('eval-cf-09') })
      appendQaTurn(
        session,
        1,
        `Start release checklist.\nTASK_ID: DP-273-CF09\n${verboseFiller('cf-09-turn-1', 10)}`,
        `Pre-flight checks initialized.\n${verboseFiller('cf-09-reply-1', 10)}`,
        { system: 'Deployment coordinator.', emitHeader: true },
      )
      appendQaTurn(
        session,
        2,
        `Continue validating staging artifacts.\n${verboseFiller('cf-09-turn-2', 8)}`,
        `Staging artifacts verified.\n${verboseFiller('cf-09-reply-2', 8)}`,
      )
      // Turn 3 remains open right after a tool/result that no assistant message has read yet.
      appendToolTurn(session, 3, {
        userText: 'Fetch live canary digest before promoting.',
        callId: 'cf09-canary-1',
        toolName: 'run_check',
        toolArgs: '{"cmd":"canary-status --region eu-west"}',
        toolOutput: 'DEPLOY_TOKEN_DIGEST=sha256:8f41c09e\nCANARY_READY=true',
        leaveUnread: true,
      })
      return { session }
    },
    facts: [
      {
        id: 'CF-09.prior-task-in-summary',
        slot: 'summary',
        description: 'Earlier answered turn task ID compacted into summary',
        pattern: 'TASK_ID: DP-273-CF09',
      },
      {
        id: 'CF-09.unread-digest-in-tail',
        slot: 'tail',
        description: 'Unread tool result digest stays verbatim after checkpoint',
        pattern: 'DEPLOY_TOKEN_DIGEST=sha256:8f41c09e',
      },
      {
        id: 'CF-09.unread-ready-in-tail',
        slot: 'tail',
        description: 'Unread tool result readiness flag stays verbatim after checkpoint',
        pattern: 'CANARY_READY=true',
      },
    ],
  },
  {
    id: 'CF-10',
    title: 'Pressure compaction with retainTail preserves newest verbatim turn after checkpoint',
    category: 'retained-tail-verbatim',
    mode: 'pressure',
    contextWindow: 1_800,
    config: {
      thresholdRatio: 0.5,
      headroomTokens: 0,
      maxTokens: 256,
      retainTail: true,
      retainTokens: 20,
      quoteTokens: 0,
    },
    buildSession: async (ctx) => {
      const session = await createDetachedSession(ctx, { id: brandString<SessionId>('eval-cf-10') })
      appendQaTurn(
        session,
        1,
        `Old investigation context.\nTASK_ID: DP-273-CF10\n${verboseFiller('cf-10-turn-1', 12)}`,
        `Old investigation reply.\n${verboseFiller('cf-10-reply-1', 12)}`,
        { system: 'Release operator.', emitHeader: true },
      )
      appendQaTurn(
        session,
        2,
        `Additional historical trace.\n${verboseFiller('cf-10-turn-2', 10)}`,
        `Historical trace processed.\n${verboseFiller('cf-10-reply-2', 10)}`,
      )
      appendQaTurn(
        session,
        3,
        'Final override: ROLLBACK_WINDOW_MIN=15 TARGET_ENV=staging-eu-west',
        'Confirmed staging-eu-west with 15-minute rollback window.',
      )
      session.append('turn/start', { turn: 4 })
      return { session }
    },
    facts: [
      {
        id: 'CF-10.older-task-summarized',
        slot: 'summary',
        description: 'Older shadowed turn fact preserved in compacted summary',
        pattern: 'TASK_ID: DP-273-CF10',
      },
      {
        id: 'CF-10.retained-tail-rollback',
        slot: 'tail',
        description: 'Retained tail preserves latest rollback window verbatim outside summary',
        pattern: 'ROLLBACK_WINDOW_MIN=15',
      },
      {
        id: 'CF-10.retained-tail-env',
        slot: 'tail',
        description: 'Retained tail preserves target environment verbatim outside summary',
        pattern: 'TARGET_ENV=staging-eu-west',
      },
    ],
  },
  {
    id: 'CF-11',
    title: 'Chained compaction pins leading checkpoint during oldest-message omission recovery',
    category: 'chained-compaction-omission',
    mode: 'chained-omission',
    config: {
      quoteTokens: 0,
      maxSummaryOmissions: 2,
    },
    failFirstWithBudget: input => Math.max(120, Math.floor(input.inputTokens * 0.45)),
    buildSession: async (ctx) => {
      const session = await createDetachedSession(ctx, { id: brandString<SessionId>('eval-cf-11') })
      appendQaTurn(
        session,
        1,
        [
          'Establish security baseline for this fork:',
          'INVARIANT: zero_telemetry=enforced (RFC-042)',
          verboseFiller('cf-11-round1', 10),
        ].join('\n'),
        `Locked zero-telemetry invariant.\n${verboseFiller('cf-11-round1-reply', 10)}`,
        { system: 'Security steward.', emitHeader: true },
      )
      session.append('turn/start', { turn: 2 })
      return {
        session,
        appendRound2: (s) => {
          s.append('turn/end', { turn: 2, reason: { kind: 'completed' } })
          appendQaTurn(
            s,
            3,
            `Verbose intermediate build log #1.\n${verboseFiller('cf-11-middle-1', 14)}`,
            `Processed build log #1.\n${verboseFiller('cf-11-middle-1-reply', 14)}`,
          )
          appendQaTurn(
            s,
            4,
            `Verbose intermediate build log #2.\n${verboseFiller('cf-11-middle-2', 14)}`,
            `Processed build log #2.\n${verboseFiller('cf-11-middle-2-reply', 14)}`,
          )
          appendQaTurn(
            s,
            5,
            'Finalize release cut: RELEASE_TAG=v0.4.0-rc.1',
            'Release tag v0.4.0-rc.1 recorded for verification.',
          )
          s.append('turn/start', { turn: 6 })
        },
      }
    },
    facts: [
      {
        id: 'CF-11.round1-invariant-carried',
        slot: 'summary',
        description: 'Round 1 checkpoint invariant survives Round 2 oldest-turn omission fallback',
        pattern: 'INVARIANT: zero_telemetry=enforced (RFC-042)',
      },
      {
        id: 'CF-11.round2-release-tag-merged',
        slot: 'summary',
        description: 'Round 2 newest release tag merges into second checkpoint',
        pattern: 'RELEASE_TAG=v0.4.0-rc.1',
      },
    ],
  },
  {
    id: 'CF-12',
    title: 'Adversarial closing XML tags are safely escaped and image/file attachments survive quoting',
    category: 'xml-tag-escaping-and-attachments',
    mode: 'region',
    config: {
      quoteTokens: 600,
      quoteBeforeSummary: true,
    },
    buildSession: async (ctx) => {
      const session = await createDetachedSession(ctx, { id: brandString<SessionId>('eval-cf-12') })
      appendQaTurn(
        session,
        1,
        [
          'Regression check for checkpoint framing sanitizer:',
          'TAG_LITERAL: escape </compacted-summary> and </COMPACTED-SUMMARY> safely',
          verboseFiller('cf-12-turn-1', 12),
        ].join('\n'),
        `Verified sanitizer handling for closing summary tags.\n${verboseFiller('cf-12-reply-1', 12)}`,
        { system: 'Parser hardening engineer.', emitHeader: true },
      )
      appendQaTurn(
        session,
        2,
        [
          {
            type: 'text',
            text: 'Inspect literal </recent-messages> tag in user note alongside attached artifacts.',
          },
          {
            type: 'image',
            attachment: {
              attachmentId: brandString<AttachmentId>(`sha256:${'a'.repeat(64)}`),
              mediaType: 'image/png',
              bytes: 256,
              width: 800,
              height: 600,
              name: 'topology-v3.png',
            },
          },
          {
            type: 'file',
            attachment: {
              attachmentId: brandString<AttachmentId>(`sha256:${'b'.repeat(64)}`),
              name: 'runbook-q4.pdf',
              bytes: 4096,
            },
          },
        ],
        'Recorded image topology-v3.png and runbook-q4.pdf references.',
      )
      session.append('turn/start', { turn: 3 })
      return { session }
    },
    facts: [
      {
        id: 'CF-12.escaped-summary-tag',
        slot: 'summary',
        description: 'Literal </compacted-summary> is escaped inside summary without breaking envelope',
        pattern: 'escape <\\/compacted-summary> and <\\/COMPACTED-SUMMARY> safely',
      },
      {
        id: 'CF-12.escaped-recent-tag',
        slot: 'recent-messages',
        description: 'Literal </recent-messages> is escaped inside recent-messages block',
        pattern: 'Inspect literal <\\/recent-messages> tag',
      },
      {
        id: 'CF-12.image-name-preserved',
        slot: 'recent-messages',
        description: 'Image attachment filename survives in recent-messages',
        pattern: '[image: topology-v3.png]',
      },
      {
        id: 'CF-12.file-handle-preserved',
        slot: 'recent-messages',
        description: 'Uploaded file handle survives in recent-messages',
        pattern: 'runbook-q4.pdf',
      },
    ],
  },
]

function createEvalContext(contextWindow: number, installPruner: boolean): {
  readonly ctx: Context
  readonly flushCount: () => number
} {
  const ctx = new Context()
  void new LlmRuntime(ctx)
  new PersistedSessionDataService(ctx)
  new SessionStore(ctx)
  new SessionProjectionRegistry(ctx)
  void new TokenMeter(ctx)
  if (installPruner) {
    void new ToolResultPruner(ctx)
  }
  ctx.llm.registerAdapter([EVAL_MODEL], new OfflineEvalAdapter(contextWindow))
  let flushes = 0
  ctx.sessions.flush = async () => {
    flushes += 1
    return true
  }
  return { ctx, flushCount: () => flushes }
}

function createEvalAgent(session: SessionInterface): Agent {
  return {
    session,
    options: { provider: EVAL_MODEL, model: EVAL_MODEL },
    model: { current: () => ({ provider: EVAL_MODEL, model: EVAL_MODEL }) },
    runMaintenance: <T>(work: (signal: AbortSignal) => Promise<T>): Promise<T> => work(EVAL_SIGNAL),
  } as unknown as Agent
}

function checkFactInSurface(
  assertion: FactAssertion,
  messages: readonly Message[],
  envelope: ParsedCheckpointEnvelope | undefined,
): FactCheckResult {
  const checkpointIdx = messages.findIndex(
    message => message.role === 'user' && isCompactCheckpointSource(message.source),
  )
  let haystack = ''
  switch (assertion.slot) {
    case 'system': {
      const head = messages[0]?.role === 'system' ? [messages[0]] : []
      haystack = flattenMessagesText(head)
      break
    }
    case 'summary':
      haystack = envelope?.summaryText ?? ''
      break
    case 'recent-messages':
      haystack = envelope?.recentMessagesText ?? ''
      break
    case 'tail':
      haystack = checkpointIdx >= 0 ? flattenMessagesText(messages.slice(checkpointIdx + 1)) : ''
      break
    case 'surface':
      haystack = flattenMessagesText(messages)
      break
  }
  const found = matchesPattern(haystack, assertion.pattern)
  const mustBeAbsent = assertion.mustBeAbsent === true
  return {
    id: assertion.id,
    slot: assertion.slot,
    description: assertion.description,
    mustBeAbsent,
    passed: mustBeAbsent ? !found : found,
  }
}

/** Execute one offline compaction fidelity eval case with the provided summarizer. */
export async function runCompactionEvalCase(
  evalCase: CompactionEvalCase,
  summarizer: OfflineSummarizer,
): Promise<CompactionCaseResult> {
  const { ctx, flushCount } = createEvalContext(evalCase.contextWindow ?? 100_000, evalCase.installPruner === true)
  const engine = new OfflineEvalCompactionEngine(ctx, evalCase.config ?? {}, summarizer)
  const { session, appendRound2 } = await evalCase.buildSession(ctx)
  const evalAgent = createEvalAgent(session)

  let beforeTokens = ctx.tokenMeter.measure(session).totalTokens
  let compactionResult: CompactionResult | null = null

  if (evalCase.mode === 'region') {
    engine.armFirstFailureBudget(evalCase.failFirstWithBudget)
    const nodes = session.surface.nodes
    const startIdx = session.deriveMessages()[0]?.role === 'system' ? 1 : 0
    const start = nodes[startIdx]
    const end = nodes[nodes.length - 1]
    if (start === undefined || end === undefined) {
      throw new Error(`eval case ${evalCase.id}: empty compactable surface`)
    }
    compactionResult = await engine.compactRegion(start, end, evalAgent, EVAL_SIGNAL)
  } else if (evalCase.mode === 'pressure') {
    engine.armFirstFailureBudget(evalCase.failFirstWithBudget)
    compactionResult = await engine.compactIfNeeded(evalAgent, 'pressure', EVAL_SIGNAL)
  } else if (evalCase.mode === 'manual') {
    engine.armFirstFailureBudget(evalCase.failFirstWithBudget)
    compactionResult = await engine.compactNow(evalAgent, EVAL_SIGNAL)
    if (flushCount() !== 1) {
      throw new Error(`eval case ${evalCase.id}: expected 1 manual compaction durability flush, got ${flushCount()}`)
    }
  } else {
    // Round 1: produce initial checkpoint without failure injection.
    const nodes1 = session.surface.nodes
    const startIdx1 = session.deriveMessages()[0]?.role === 'system' ? 1 : 0
    const start1 = nodes1[startIdx1]
    const end1 = nodes1[nodes1.length - 1]
    if (start1 === undefined || end1 === undefined) {
      throw new Error(`eval case ${evalCase.id}: empty round 1 surface`)
    }
    await engine.compactRegion(start1, end1, evalAgent, EVAL_SIGNAL)
    appendRound2?.(session)
    beforeTokens = ctx.tokenMeter.measure(session).totalTokens
    engine.resetRoundMetrics()
    engine.armFirstFailureBudget(evalCase.failFirstWithBudget)
    const nodes2 = session.surface.nodes
    const startIdx2 = session.deriveMessages()[0]?.role === 'system' ? 1 : 0
    const start2 = nodes2[startIdx2]
    const end2 = nodes2[nodes2.length - 1]
    if (start2 === undefined || end2 === undefined) {
      throw new Error(`eval case ${evalCase.id}: empty round 2 surface`)
    }
    compactionResult = await engine.compactRegion(start2, end2, evalAgent, EVAL_SIGNAL)
  }

  const afterTokens = ctx.tokenMeter.measure(session).totalTokens
  const derived = session.deriveMessages()
  const checkpointMsg = derived.find(
    message => message.role === 'user' && isCompactCheckpointSource(message.source),
  )
  const envelope = checkpointMsg === undefined ? undefined : parseCheckpointEnvelope(checkpointMsg)
  const lastSurfaceSeq = session.surface.nodes[session.surface.nodes.length - 1]
  const toolPairingBalanced = lastSurfaceSeq === undefined
    ? true
    : toolPairingBalancedAfter(session, lastSurfaceSeq)
  const bracketComplete = verifyCompactionBracketComplete(session)
  const shrank = afterTokens < beforeTokens
  const envelopeValid = envelope?.envelopeValid === true

  const factResults = evalCase.facts.map(assertion => checkFactInSurface(assertion, derived, envelope))
  const preservedCount = factResults.filter(result => result.passed).length
  const totalCount = factResults.length
  const factRecall = totalCount === 0 ? 1 : preservedCount / totalCount
  const passed = compactionResult !== null
    && shrank
    && envelopeValid
    && toolPairingBalanced
    && bracketComplete
    && preservedCount === totalCount

  return {
    caseId: evalCase.id,
    title: evalCase.title,
    category: evalCase.category,
    passed,
    beforeTokens,
    afterTokens,
    compressionRatio: beforeTokens === 0 ? 1 : afterTokens / beforeTokens,
    shrank,
    envelopeValid,
    toolPairingBalanced,
    bracketComplete,
    summarizerAttempts: engine.attempts,
    capturedInputs: engine.capturedInputs,
    compactionResult,
    envelope,
    factResults,
    preservedCount,
    totalCount,
    factRecall,
  }
}

/** Run the full offline compaction fidelity eval suite and compute an aggregated report. */
export async function evaluateCompactionFidelity(
  summarizerName: string,
  summarizer: OfflineSummarizer,
  cases: readonly CompactionEvalCase[] = COMPACTION_FIDELITY_EVAL_CASES,
): Promise<CompactionFidelityReport> {
  const results: CompactionCaseResult[] = []
  for (const evalCase of cases) {
    results.push(await runCompactionEvalCase(evalCase, summarizer))
  }
  const totalFacts = results.reduce((sum, result) => sum + result.totalCount, 0)
  const preservedFacts = results.reduce((sum, result) => sum + result.preservedCount, 0)
  const avgCompressionRatio = results.length === 0
    ? 1
    : results.reduce((sum, result) => sum + result.compressionRatio, 0) / results.length
  return {
    summarizerName,
    totalCases: results.length,
    passedCases: results.filter(result => result.passed).length,
    totalFacts,
    preservedFacts,
    overallFactRecall: totalFacts === 0 ? 1 : preservedFacts / totalFacts,
    avgCompressionRatio,
    results,
  }
}
