/** Live Session projection state with reconnect baselines. */

import type { Context } from '@deepseek-ai/cordis'
import { Deque } from '@deepseek-ai/dsh-deque'
import type { SessionProjectionMap } from '@deepseek-ai/dsh-session-projection'
import type {
  Session, SessionId,
} from '@deepseek-ai/dsh-session'
import type {
  SessionControlBaseline,
  SessionControlFrame,
  SessionProjectionBaseline,
  SessionProjectionUpdate,
  SessionProjectionValue,
  SessionProjectionValues,
} from './types.ts'

/** Maximum uncoalesced projection frames buffered for one slow control stream before coalescing by (sessionId, key). */
const COALESCE_HIGH_WATER_MARK = 64

/** Transient non-summary projection keys required on the global control stream for instant inbox echo reconciliation. */
const CONTROL_ALWAYS_KEYS: ReadonlySet<keyof SessionProjectionMap> = new Set(['admitting'])

function controlStreamKeys(
  summaryKeys: ReadonlySet<keyof SessionProjectionMap>,
): Set<keyof SessionProjectionMap> {
  const keys = new Set(summaryKeys)
  for (const key of CONTROL_ALWAYS_KEYS) keys.add(key)
  return keys
}

/** Owns the Host-wide Session control stream. */
export class SessionControlController {
  private readonly streams = new Set<ControlQueue>()

  /** @param ctx - Host context carrying live Agent and projection services. */
  constructor(private readonly ctx: Context) {
    ctx.sessionProjections.onEventChanged((session, changes, seq) => {
      if (this.streams.size === 0) return
      const streamKeys = controlStreamKeys(this.ctx.sessionProjections.summaryKeys())
      const allSummary = changes.every(change => streamKeys.has(change.key))
      const summaryChanges = allSummary ? changes : changes.filter(change => streamKeys.has(change.key))
      const fullFrame: SessionControlFrame = {
        type: 'projection',
        sessionId: session.id,
        seq,
        // Every projection definition validates its value before change publication.
        changes: changes as SessionProjectionUpdate['changes'],
      }
      const summaryFrame: SessionControlFrame | undefined = summaryChanges.length === 0
        ? undefined
        : allSummary
          ? fullFrame
          : {
            type: 'projection',
            sessionId: session.id,
            seq,
            changes: summaryChanges as SessionProjectionUpdate['changes'],
          }
      for (const stream of this.streams) {
        if (stream.includesDetail(session.id)) {
          stream.push(fullFrame)
        } else if (summaryFrame !== undefined) {
          stream.push(summaryFrame)
        }
      }
    })
    ctx.effect(() => () => {
      for (const stream of this.streams) stream.end()
      this.streams.clear()
    }, 'session-controller.control')
  }

  /**
   * Open one generation of Host-wide live control state.
   * @param signal - Remote stream cancellation.
   * @param includeDetailFor - Optional predicate for Sessions whose detail projections this consumer actively follows.
   * @returns one complete summary baseline followed by live replacement frames.
   */
  async *control(
    signal: AbortSignal,
    includeDetailFor?: (sessionId: SessionId) => boolean,
  ): AsyncIterable<SessionControlFrame> {
    signal.throwIfAborted()
    const queue = new ControlQueue(includeDetailFor)
    this.streams.add(queue)
    try {
      yield { type: 'baseline', value: this.baseline() }
      yield* queue.iterate(signal)
    } finally {
      this.streams.delete(queue)
      queue.end()
    }
  }

  private baseline(): SessionControlBaseline {
    const sessions = this.ctx.sessions.list()
    return {
      projections: this.projectionBaseline(sessions),
    }
  }

  private projectionBaseline(
    sessions: readonly Session[],
  ): Readonly<Record<SessionId, SessionProjectionBaseline>> {
    const streamKeys = controlStreamKeys(this.ctx.sessionProjections.summaryKeys())
    const blocks = Object.create(null) as Record<SessionId, SessionProjectionBaseline>
    for (const session of sessions) {
      const snapshot = this.ctx.sessionProjections.getProjections(session, streamKeys)
      // A unit stopped by a failed transition fails the baseline as its own fold did.
      if ('error' in snapshot) throw snapshot.error
      blocks[session.id] = {
        asOfSeq: snapshot.asOfSeq,
        // Every projection definition validates its value before snapshot publication.
        values: snapshot.values as SessionProjectionValues,
      }
    }
    return blocks
  }
}

interface CoalescedProjectionEntry {
  seq: number
  readonly changes: Map<string, SessionProjectionValue>
}

class ControlQueue {
  private readonly buffer = new Deque<SessionControlFrame>()
  private readonly coalesced = new Map<SessionId, CoalescedProjectionEntry>()
  private wake: (() => void) | undefined
  private done = false

  constructor(private readonly includeDetailFor?: (sessionId: SessionId) => boolean) {}

  includesDetail(sessionId: SessionId): boolean {
    return this.includeDetailFor?.(sessionId) === true
  }

  push(frame: SessionControlFrame): void {
    if (this.done) return
    if (frame.type === 'projection' && (this.coalesced.size > 0 || this.buffer.size >= COALESCE_HIGH_WATER_MARK)) {
      let pending = this.coalesced.get(frame.sessionId)
      if (pending === undefined) {
        pending = { seq: frame.seq, changes: new Map() }
        this.coalesced.set(frame.sessionId, pending)
      }
      if (frame.seq >= pending.seq) {
        pending.seq = frame.seq
        for (const change of frame.changes) {
          pending.changes.set(change.key, change.val)
        }
      }
    } else {
      this.buffer.pushBack(frame)
    }
    const wake = this.wake
    this.wake = undefined
    wake?.()
  }

  end(): void {
    if (this.done) return
    this.done = true
    const wake = this.wake
    this.wake = undefined
    wake?.()
  }

  private popNext(): SessionControlFrame | undefined {
    const buffered = this.buffer.popFront()
    if (buffered !== undefined) return buffered
    const next = this.coalesced.entries().next()
    if (next.done) return undefined
    const [sessionId, entry] = next.value
    this.coalesced.delete(sessionId)
    return {
      type: 'projection',
      sessionId,
      seq: entry.seq,
      changes: [...entry.changes].map(([key, val]) => ({ key, val })),
    }
  }

  async *iterate(signal: AbortSignal): AsyncIterable<SessionControlFrame> {
    const onAbort = (): void => { this.end() }
    signal.addEventListener('abort', onAbort, { once: true })
    try {
      while (!this.done && !signal.aborted) {
        const frame = this.popNext()
        if (frame !== undefined) {
          yield frame
          continue
        }
        await new Promise<void>((resolve) => { this.wake = resolve })
      }
      while (!signal.aborted) {
        const frame = this.popNext()
        if (frame === undefined) break
        yield frame
      }
    } finally {
      signal.removeEventListener('abort', onAbort)
      this.end()
    }
  }
}
