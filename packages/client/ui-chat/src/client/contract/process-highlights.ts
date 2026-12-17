import type { ObservableSnapshot } from '@deepseek-ai/dsh-client-store'
import type { ToolCallBlock } from '@deepseek-ai/dsh-client-ui-conversation/client'
import type { SessionId } from '@deepseek-ai/dsh-session/types'
import type { ChatNode } from './chat-nodes.ts'
import type { OpenFileOptions } from './slots.ts'

/** Visual emphasis tone of one collapsed-bar highlight chip. */
export type ProcessHighlightTone = 'error' | 'warning' | 'accent' | 'neutral'

/** Ordering tier for highlights (lower number surfaces first). */
export type ProcessHighlightPriority = 0 | 1 | 2 | 3

/** Semantic icon family rendered inside a highlight chip. */
export type ProcessHighlightIcon =
  | 'error' | 'warning' | 'shield' | 'edit' | 'github' | 'board' | 'sync' | 'agent'
  | 'message' | 'terminal' | 'schedule' | 'memory' | 'retry' | 'bell' | 'compaction' | 'tool'

/** Non-tool Chat node kinds scanned inside collapsible Turn and Process groups. */
export type ProcessHighlightNodeKind = 'context' | 'model-retry' | 'compaction'

/** Non-tool Chat node eligible for collapsed-bar highlight extraction. */
export type ProcessHighlightNode = ChatNode<ProcessHighlightNodeKind>

/** Host capabilities passed when a user activates a highlight chip. */
export interface ProcessHighlightActionContext {
  readonly sessionId?: SessionId | undefined
  readonly openFile: (path: string, options?: OpenFileOptions) => void
  readonly revealCall: (callId: string) => void
  readonly revealNode?: ((nodeKey: string) => void) | undefined
}

/** One high-signal summary chip surfaced on a collapsed Turn, Process group, or Program call bar. */
export interface ProcessHighlight {
  readonly id: string
  readonly dedupeKey: string
  readonly priority: ProcessHighlightPriority
  readonly tone: ProcessHighlightTone
  readonly label: string
  readonly detail?: string | undefined
  readonly callId?: string | undefined
  readonly nodeKey?: string | undefined
  readonly icon?: ProcessHighlightIcon | undefined
  readonly filePath?: string | undefined
  readonly onActivate?: ((ctx: ProcessHighlightActionContext) => void) | undefined
}

/** Context supplied to a registered tool highlight extractor. */
export interface ProcessHighlightInput {
  readonly toolName: string
  readonly block: ToolCallBlock
  readonly locale: 'zh' | 'en'
  readonly cwd?: string | undefined
  readonly home?: string | undefined
}

/** Pure extractor returning zero or more highlights for a single tool call block. */
export type ToolHighlightExtractor = (
  input: ProcessHighlightInput,
) => ProcessHighlight | readonly ProcessHighlight[] | null | undefined

/** Context supplied to a registered non-tool process node highlight extractor. */
export interface ProcessNodeHighlightInput {
  readonly kind: ProcessHighlightNodeKind
  readonly node: ProcessHighlightNode
  readonly locale: 'zh' | 'en'
  readonly cwd?: string | undefined
  readonly home?: string | undefined
}

/** Pure extractor returning zero or more highlights for a single collapsed non-tool Chat node. */
export type NodeHighlightExtractor = (
  input: ProcessNodeHighlightInput,
) => ProcessHighlight | readonly ProcessHighlight[] | null | undefined

/** Combined tool and non-tool sources inside one collapsible process window. */
export interface ProcessHighlightSource {
  readonly blocks?: readonly ToolCallBlock[] | undefined
  readonly nodes?: readonly ProcessHighlightNode[] | undefined
  readonly turnEndReason?: string | undefined
}

/** Extraction options shared across Turn, Process group, and Program call surfaces. */
export interface ProcessHighlightExtractOptions {
  /** Same-Turn evidence for retries outside a Process group. Only the supplied group emits highlights. */
  readonly turnBlocks?: readonly ToolCallBlock[] | undefined
  readonly locale: 'zh' | 'en'
  readonly cwd?: string | undefined
  readonly home?: string | undefined
}

/** Extensible registry that extracts high-signal highlights from collapsed tool calls and process nodes. */
export interface ChatToolHighlights {
  /**
   * Add highlights to collapsed Chat bars for matching tool calls.
   * @param toolName Exact tool name or `'*'` for all named tools. An empty name is ignored.
   * @param extractor Pure function called for each matching block. If it throws, its results are omitted.
   * @returns Idempotent disposer that removes only this registration.
   */
  register(toolName: string, extractor: ToolHighlightExtractor): () => void
  /**
   * Add highlights to collapsed Chat bars for matching non-tool process nodes.
   * @param nodeKind Exact non-tool node kind (`'context' | 'model-retry' | 'compaction'`) or `'*'`.
   * @param extractor Pure function called for each matching node. If it throws, its results are omitted.
   * @returns Idempotent disposer that removes only this registration.
   */
  registerNode(nodeKind: ProcessHighlightNodeKind | '*', extractor: NodeHighlightExtractor): () => void
  /**
   * Combine built-in highlights with contributions from registered extractors for tool calls only.
   * @param blocks Tool call trees to scan, including nested calls.
   * @param options Locale and optional working and home directories for display paths.
   * @returns One highlight per deduplication key, in priority order up to the display limit.
   */
  extract(blocks: readonly ToolCallBlock[], options: ProcessHighlightExtractOptions): readonly ProcessHighlight[]
  /**
   * Combine built-in and registered highlights across tool calls, non-tool process nodes, and Turn end state.
   * @param source Tool call trees, collapsed non-tool nodes, and optional Turn end reason.
   * @param options Locale and optional working and home directories for display paths.
   * @returns One highlight per deduplication key, in priority order up to the display limit.
   */
  extractProcess(source: ProcessHighlightSource, options: ProcessHighlightExtractOptions): readonly ProcessHighlight[]
  /** Monotonic revision incremented when extractors are registered or removed. */
  readonly revision: ObservableSnapshot<number>
}

declare module '@deepseek-ai/cordis' {
  interface Context {
    /** Client-side registry of high-signal tool highlights for collapsed Chat bars. */
    chatToolHighlights: ChatToolHighlights
  }
}
