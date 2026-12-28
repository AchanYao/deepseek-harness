/** Observable contiguous Session event window consumed by domain assemblers. */
import { notifySubscribers, type ObservableSnapshot } from '@deepseek-ai/dsh-client-store'
import type { LlmAttemptId, StreamChunk } from '@deepseek-ai/dsh-llm/types'
import type { SessionEvent } from '@deepseek-ai/dsh-session/types'

/** Client-only live chunk presentation; `seq` orders the transient row between durable Session seqs. */
export interface AssistantLiveChunkEvent {
  readonly type: 'assistant/live-chunk'
  readonly seq: number
  readonly time: number
  readonly data: {
    readonly attemptId: LlmAttemptId
    readonly turn: number
    readonly step: number
    readonly chunk: StreamChunk
  }
}

/** Current durable Session event or one client-only live chunk presentation. */
export type SessionEventLike = SessionEvent | AssistantLiveChunkEvent

/** Client history entry retaining its coarse transport discriminator. */
export type SessionEventLikeEntry =
  | { readonly type: 'event'; readonly event: SessionEvent }
  | { readonly type: 'transient'; readonly event: AssistantLiveChunkEvent }

/** Scalar live entry accepted by append-only Client paths. */
export type SessionLiveEventEntry = Extract<SessionEventLikeEntry, { readonly type: 'event' }>
/** Durable Assistant event that atomically supersedes one attempt's transient rows. */
export interface SessionAssistantSettlementEntry {
  readonly type: 'event'
  readonly event: SessionEvent<'assistant/message'> | SessionEvent<'assistant/attempt'>
}
/** Client-only Assistant frame admitted outside durable cursor algebra. */
export type SessionTransientEventEntry = Extract<SessionEventLikeEntry, { readonly type: 'transient' }>

interface EventWindowSummary {
  readonly length: number
  readonly hasTransient: boolean
  readonly maxSeq: number
}

interface EventWindowLeaf extends EventWindowSummary {
  readonly kind: 'leaf'
  readonly entries: readonly SessionEventLikeEntry[]
}

interface EventWindowConcat extends EventWindowSummary {
  readonly kind: 'concat'
  readonly left: EventWindowNode
  readonly right: EventWindowNode
}

type EventWindowNode = EventWindowLeaf | EventWindowConcat

function leaf(entries: readonly SessionEventLikeEntry[]): EventWindowLeaf {
  let maxSeq = -Infinity
  let hasTransient = false
  for (const entry of entries) {
    maxSeq = Math.max(maxSeq, entry.event.seq)
    hasTransient ||= entry.type === 'transient'
  }
  return { kind: 'leaf', entries, length: entries.length, hasTransient, maxSeq }
}

function page(entries: readonly SessionEventLikeEntry[]): EventWindowNode {
  const all = leaf(entries)
  if (!all.hasTransient) return all
  const start = entries.findIndex(entry => entry.type === 'transient')
  if (start === 0) return all
  return concat(leaf(entries.slice(0, start)), leaf(entries.slice(start)))
}

function concat(left: EventWindowNode, right: EventWindowNode): EventWindowNode {
  if (left.length === 0) return right
  if (right.length === 0) return left
  return {
    kind: 'concat', left, right,
    length: left.length + right.length,
    hasTransient: left.hasTransient || right.hasTransient,
    maxSeq: Math.max(left.maxSeq, right.maxSeq),
  }
}

// Coalesce small durable tails at settlement, never on the live append path.
function appendBlock(prefix: EventWindowNode, block: EventWindowNode): EventWindowNode {
  while (prefix.kind === 'concat' && prefix.right.length <= block.length) {
    const previous = prefix.right
    if (previous.length + block.length <= 64 && !block.hasTransient && !previous.hasTransient) {
      block = leaf([...materialize(previous), ...materialize(block)])
    } else {
      block = concat(previous, block)
    }
    prefix = prefix.left
  }
  return concat(prefix, block)
}

function settle(
  node: EventWindowNode,
  attemptId: LlmAttemptId,
  entry?: SessionAssistantSettlementEntry,
): EventWindowNode {
  const pending = [node]
  let result: EventWindowNode = leaf([])
  while (pending.length > 0) {
    const current = pending.pop() as EventWindowNode
    if (!current.hasTransient && (entry === undefined || current.maxSeq <= entry.event.seq)) {
      result = appendBlock(result, current)
      continue
    }
    if (current.kind === 'concat') {
      pending.push(current.right, current.left)
      continue
    }
    let block = current
    if (current.hasTransient) {
      const retained = current.entries.filter(candidate => (
        candidate.type !== 'transient' || candidate.event.data.attemptId !== attemptId
      ))
      if (retained.length === 0) continue
      block = leaf(retained)
    }
    if (entry !== undefined && block.maxSeq > entry.event.seq) {
      const seq = entry.event.seq
      const index = block.entries.findIndex(candidate => candidate.event.seq > seq)
      const entries = block.entries.slice()
      entries.splice(index, 0, entry)
      // Inserting before a larger seq preserves the block's maximum.
      block = { ...block, entries, length: entries.length }
      entry = undefined
    }
    result = appendBlock(result, block)
  }
  return entry === undefined ? result : appendBlock(result, leaf([entry]))
}

function materialize(node: EventWindowNode): readonly SessionEventLikeEntry[] {
  if (node.kind === 'leaf') return node.entries
  const entries = new Array<SessionEventLikeEntry>(node.length)
  const pending: EventWindowNode[] = [node]
  let index = 0
  while (pending.length > 0) {
    const current = pending.pop() as EventWindowNode
    if (current.kind === 'concat') {
      pending.push(current.right, current.left)
      continue
    }
    for (const entry of current.entries) {
      entries[index] = entry
      index += 1
    }
  }
  return entries
}

function windowSnapshot(
  node: EventWindowNode,
  hasMore: boolean,
  revision: number,
  change: SessionEventChange,
): SessionEventWindow {
  let entries: readonly SessionEventLikeEntry[] | undefined
  return {
    get entries() {
      entries ??= materialize(node)
      return entries
    },
    hasMore,
    revision,
    change,
  }
}

/** Exact delta that produced the latest event-window revision. */
export type SessionEventChange =
  | { readonly kind: 'replace'; readonly entries: readonly SessionEventLikeEntry[] }
  | { readonly kind: 'prepend'; readonly entries: readonly SessionEventLikeEntry[] }
  | { readonly kind: 'append'; readonly entries: readonly SessionEventLikeEntry[] }
  | {
    readonly kind: 'settle-assistant'
    readonly attemptId: LlmAttemptId
    readonly entry?: SessionAssistantSettlementEntry
  }

/** Current contiguous event window and its latest synchronous delta. */
export interface SessionEventWindow {
  readonly entries: readonly SessionEventLikeEntry[]
  readonly hasMore: boolean
  readonly revision: number
  readonly change: SessionEventChange
}

/** Conversation-facing event source exposed by one Session binding. */
export type SessionEventSource = ObservableSnapshot<SessionEventWindow>

/** Session-owned event feed; every accepted window mutation publishes synchronously. */
export class MutableSessionEventSource implements SessionEventSource {
  private readonly listeners = new Set<() => void>()
  private window: EventWindowNode = leaf([])
  private snapshot: SessionEventWindow = windowSnapshot(
    this.window,
    false,
    0,
    { kind: 'replace', entries: [] },
  )

  /** @returns the cached event-window snapshot. */
  getSnapshot(): SessionEventWindow { return this.snapshot }

  /**
   * Subscribe to synchronous window publication.
   * @param listener - invalidation callback.
   * @returns unsubscribe function.
   */
  subscribe(listener: () => void): () => void {
    this.listeners.add(listener)
    return () => { this.listeners.delete(listener) }
  }

  /**
   * Replace the complete contiguous window.
   * @param entries - complete window.
   * @param hasMore - whether older history remains.
   */
  replace(entries: readonly SessionEventLikeEntry[], hasMore: boolean): void {
    this.window = page(entries)
    this.publish(hasMore, { kind: 'replace', entries })
  }

  /**
   * Prepend one older contiguous page.
   * @param entries - newly loaded older entries.
   * @param hasMore - whether still older history remains.
   */
  prepend(entries: readonly SessionEventLikeEntry[], hasMore: boolean): void {
    this.window = concat(page(entries), this.window)
    this.publish(hasMore, { kind: 'prepend', entries })
  }

  /**
   * Append one contiguous live entry.
   * @param entry - live tail entry.
   */
  append(entry: SessionEventLikeEntry): void {
    const entries = [entry]
    this.window = concat(this.window, leaf(entries))
    this.publish(this.snapshot.hasMore, {
      kind: 'append',
      entries,
    })
  }

  /**
   * Replace one attempt's transient rows with its committed durable settlement.
   * @param attemptId - process-local attempt whose live rows are now redundant.
   * @param entry - durable settlement committed for that attempt.
   */
  settleAssistant(attemptId: LlmAttemptId, entry?: SessionAssistantSettlementEntry): void {
    this.window = settle(this.window, attemptId, entry)
    this.publish(this.snapshot.hasMore, {
      kind: 'settle-assistant',
      attemptId,
      ...(entry === undefined ? {} : { entry }),
    })
  }

  private publish(
    hasMore: boolean,
    change: SessionEventChange,
  ): void {
    this.snapshot = windowSnapshot(this.window, hasMore, this.snapshot.revision + 1, change)
    notifySubscribers(this.listeners, '[session-controller] event feed')
  }
}
