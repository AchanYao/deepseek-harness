/**
 * Append-Only Turn WAL keyed strictly by `(sessionId, leaseEpoch, seq)`.
 *
 * Explicitly rejects multi-peer CRDT convergence (`syncModel: 'append_only_turn_wal'`,
 * `crdtEnabled: false`). Enforces single active writer per epoch, rejects stale/fenced
 * epochs with `WAL_EPOCH_STALE`, enforces contiguous monotonic `seq` continuity, and
 * idempotently deduplicates retransmitted `(sessionId, leaseEpoch, seq)` records without
 * dropping or duplicating committed turns.
 *
 * @module @deepseek-ai/dsh-session-lease/turn-wal
 */

import {
  parseLeaseEpoch,
  type LeaseEpoch,
  type SessionWalEntry,
  type TurnWalSyncCursor,
  type WalAckFrame,
  type WalAppendFrame,
} from '@deepseek-ai/dsh-daemon-protocol'

/** Single committed record in the Append-Only Turn WAL keyed by `(sessionId, leaseEpoch, seq)`. */
export interface TurnWalRecord {
  /** Target session identifier. */
  readonly sessionId: string
  /** Strictly monotonic session `leaseEpoch` producing this turn record. */
  readonly leaseEpoch: LeaseEpoch
  /** Strictly monotonic per-`(sessionId, leaseEpoch)` sequence number (`>= 1`). */
  readonly seq: number
  /** Event creation timestamp in Unix milliseconds. */
  readonly tsMs: number
  /** Serialized session turn/event payload JSON. */
  readonly eventJson: string
  /** Optional writer identity (`'master'` or `MachineId`) verified against active epoch owner. */
  readonly writerId?: string
}

/** Error codes returned when a WAL append is rejected. */
export type TurnWalRejectCode =
  | 'WAL_EPOCH_STALE'
  | 'WAL_NON_CONTIGUOUS_SEQ'
  | 'WAL_NOT_ACTIVE_OWNER'

/** Discriminated outcome returned by {@link TurnWalStore.append}. */
export type TurnWalAppendResult =
  | {
    readonly ok: true
    readonly status: 'appended' | 'duplicate'
    readonly ackSeq: number
    readonly leaseEpoch: LeaseEpoch
    readonly record: TurnWalRecord
  }
  | {
    readonly ok: false
    readonly status: 'rejected'
    readonly code: TurnWalRejectCode
    readonly message: string
    readonly ackSeq: number
    readonly expectedEpoch?: LeaseEpoch
    readonly expectedSeq?: number
  }

/** Epoch ownership snapshot enforced by {@link TurnWalStore} for one session. */
export interface TurnWalEpochOwnership {
  /** Current authoritative `leaseEpoch` for the session. */
  readonly leaseEpoch: LeaseEpoch
  /** Authorized writer identifier (`'master'` or `MachineId`), or `null` when suspended/fenced. */
  readonly activeWriter: string | null
  /** Whether the session is currently fenced/suspended (rejects all appends). */
  readonly fenced: boolean
}

/** Optional filter parameters for {@link TurnWalStore.drain}. */
export interface TurnWalDrainOptions {
  /** Include only records from `leaseEpoch >= fromEpoch`. */
  readonly fromEpoch?: number
  /** When filtering a single epoch, include only records with `seq > afterSeq`. */
  readonly afterSeq?: number
}

interface SessionWalBucket {
  activeEpoch: LeaseEpoch
  activeWriter: string | null
  fenced: boolean
  /** Committed records in strict `(leaseEpoch ASC, seq ASC)` commit order. */
  readonly committed: TurnWalRecord[]
  /** Highest contiguous seq committed per epoch. */
  readonly cursorByEpoch: Map<number, number>
  /** Deduplication map keyed by `${leaseEpoch}:${seq}`. */
  readonly recordByKey: Map<string, TurnWalRecord>
  /** Last committed global record count / ack sequence for sync cursor reporting. */
  totalCommitted: number
}

function makeKey(leaseEpoch: number, seq: number): string {
  return `${leaseEpoch}:${seq}`
}

/** Explicit non-CRDT Turn WAL synchronization model tag. */
export type TurnWalSyncModel = 'append_only_turn_wal'

/**
 * Append-Only Turn WAL store enforcing `(sessionId, leaseEpoch, seq)` idempotency,
 * per-epoch contiguous ordering, and active-epoch fencing without CRDT merging.
 */
export class TurnWalStore {
  /** Explicit non-CRDT sync model marker. */
  readonly syncModel: TurnWalSyncModel = 'append_only_turn_wal'
  /** Structural invariant: multi-peer CRDT convergence is explicitly disabled. */
  readonly crdtEnabled: boolean = false

  readonly #sessions = new Map<string, SessionWalBucket>()

  #getOrCreateBucket(sessionId: string): SessionWalBucket {
    let bucket = this.#sessions.get(sessionId)
    if (bucket === undefined) {
      const zeroEpoch = parseLeaseEpoch(0)
      if (zeroEpoch === null) {
        throw new Error('Invariant violation: epoch 0 must be a valid LeaseEpoch.')
      }
      bucket = {
        activeEpoch: zeroEpoch,
        activeWriter: 'master',
        fenced: false,
        committed: [],
        cursorByEpoch: new Map<number, number>(),
        recordByKey: new Map<string, TurnWalRecord>(),
        totalCommitted: 0,
      }
      this.#sessions.set(sessionId, bucket)
    }
    return bucket
  }

  /**
   * Set the active authoritative `leaseEpoch` and writer for `sessionId`, un-fencing appends
   * strictly for that epoch. Rejects epoch regressions to preserve monotonicity.
   * @param sessionId - Target session identifier.
   * @param leaseEpoch - Monotonic `leaseEpoch` (`>= current activeEpoch`).
   * @param activeWriter - Active writer ID (`'master'` or `MachineId`), or `null` to suspend writes.
   */
  setActiveEpoch(sessionId: string, leaseEpoch: LeaseEpoch, activeWriter: string | null = 'master'): void {
    const bucket = this.#getOrCreateBucket(sessionId)
    if (leaseEpoch < bucket.activeEpoch) {
      return
    }
    bucket.activeEpoch = leaseEpoch
    bucket.activeWriter = activeWriter
    bucket.fenced = activeWriter === null
  }

  /**
   * Fence a session so all incoming WAL appends (including from `fencedEpoch` or any older epoch)
   * are immediately rejected with `WAL_EPOCH_STALE` until `setActiveEpoch` advances to a newer epoch.
   * @param sessionId - Target session identifier.
   * @param fencedEpoch - Optional epoch being fenced.
   */
  fenceSession(sessionId: string, fencedEpoch?: LeaseEpoch): void {
    const bucket = this.#getOrCreateBucket(sessionId)
    if (fencedEpoch !== undefined && fencedEpoch > bucket.activeEpoch) {
      bucket.activeEpoch = fencedEpoch
    }
    bucket.activeWriter = null
    bucket.fenced = true
  }

  /**
   * Inspect the current epoch ownership and fence status tracked for `sessionId`.
   * @param sessionId - Target session identifier.
   * @returns Current {@link TurnWalEpochOwnership}.
   */
  getSessionOwnership(sessionId: string): TurnWalEpochOwnership {
    const bucket = this.#getOrCreateBucket(sessionId)
    return {
      leaseEpoch: bucket.activeEpoch,
      activeWriter: bucket.activeWriter,
      fenced: bucket.fenced,
    }
  }

  /**
   * Return the highest committed contiguous `seq` for `(sessionId, leaseEpoch)`.
   * @param sessionId - Target session identifier.
   * @param leaseEpoch - Target epoch (defaults to current active epoch).
   * @returns Committed sequence cursor (`0` if none committed yet in that epoch).
   */
  getAckSeq(sessionId: string, leaseEpoch?: number): number {
    const bucket = this.#sessions.get(sessionId)
    if (bucket === undefined) return 0
    const targetEpoch = leaseEpoch ?? bucket.activeEpoch
    return bucket.cursorByEpoch.get(targetEpoch) ?? 0
  }

  /**
   * Append one {@link TurnWalRecord} keyed by `(sessionId, leaseEpoch, seq)`:
   * - Rejects fenced sessions or `record.leaseEpoch !== currentActiveEpoch` with `WAL_EPOCH_STALE`.
   * - Rejects mismatched writer IDs with `WAL_NOT_ACTIVE_OWNER`.
   * - Deduplicates already committed `(sessionId, leaseEpoch, seq)` idempotently (`status: 'duplicate'`).
   * - Enforces strict contiguous `seq === currentEpochCursor + 1` (`WAL_NON_CONTIGUOUS_SEQ`).
   * @param record - Candidate turn WAL record.
   * @returns Discriminated {@link TurnWalAppendResult}.
   */
  append(record: TurnWalRecord): TurnWalAppendResult {
    const bucket = this.#getOrCreateBucket(record.sessionId)
    const epochCursor = bucket.cursorByEpoch.get(record.leaseEpoch) ?? 0

    if (bucket.fenced || record.leaseEpoch !== bucket.activeEpoch) {
      return {
        ok: false,
        status: 'rejected',
        code: 'WAL_EPOCH_STALE',
        message: bucket.fenced
          ? `Session ${record.sessionId} is currently fenced at epoch ${bucket.activeEpoch}; WAL append rejected.`
          : `Stale WAL leaseEpoch ${record.leaseEpoch} (active epoch is ${bucket.activeEpoch}).`,
        ackSeq: bucket.cursorByEpoch.get(bucket.activeEpoch) ?? 0,
        expectedEpoch: bucket.activeEpoch,
      }
    }

    if (
      bucket.activeWriter !== null
      && record.writerId !== undefined
      && record.writerId !== bucket.activeWriter
    ) {
      return {
        ok: false,
        status: 'rejected',
        code: 'WAL_NOT_ACTIVE_OWNER',
        message: `Writer ${record.writerId} is not the active owner (${bucket.activeWriter}) for session ${record.sessionId}.`,
        ackSeq: epochCursor,
        expectedEpoch: bucket.activeEpoch,
      }
    }

    if (!Number.isSafeInteger(record.seq) || record.seq < 1) {
      return {
        ok: false,
        status: 'rejected',
        code: 'WAL_NON_CONTIGUOUS_SEQ',
        message: `WAL sequence number must be a positive integer (received ${record.seq}).`,
        ackSeq: epochCursor,
        expectedSeq: epochCursor + 1,
      }
    }

    // Idempotent deduplication for retransmitted (sessionId, leaseEpoch, seq).
    const key = makeKey(record.leaseEpoch, record.seq)
    const existing = bucket.recordByKey.get(key)
    if (existing !== undefined) {
      return {
        ok: true,
        status: 'duplicate',
        ackSeq: epochCursor,
        leaseEpoch: record.leaseEpoch,
        record: existing,
      }
    }

    const expectedSeq = epochCursor + 1
    if (record.seq !== expectedSeq) {
      return {
        ok: false,
        status: 'rejected',
        code: 'WAL_NON_CONTIGUOUS_SEQ',
        message: `Expected contiguous WAL seq ${expectedSeq} for epoch ${record.leaseEpoch}, received ${record.seq}.`,
        ackSeq: epochCursor,
        expectedSeq,
      }
    }

    const committedRecord: TurnWalRecord = {
      sessionId: record.sessionId,
      leaseEpoch: record.leaseEpoch,
      seq: record.seq,
      tsMs: record.tsMs,
      eventJson: record.eventJson,
      ...(record.writerId !== undefined ? { writerId: record.writerId } : {}),
    }

    bucket.committed.push(committedRecord)
    bucket.recordByKey.set(key, committedRecord)
    bucket.cursorByEpoch.set(record.leaseEpoch, record.seq)
    bucket.totalCommitted += 1

    return {
      ok: true,
      status: 'appended',
      ackSeq: record.seq,
      leaseEpoch: record.leaseEpoch,
      record: committedRecord,
    }
  }

  /**
   * Process an inbound wire {@link WalAppendFrame} (including optional contiguous `entries[]`)
   * and produce the matching {@link WalAckFrame} durability response.
   * @param frame - Wire `wal_append` frame received from a `worker_leased` daemon.
   * @param writerId - Optional authenticated sender machine identifier.
   * @returns Wire {@link WalAckFrame}.
   */
  handleWalAppendFrame(frame: WalAppendFrame, writerId?: string): WalAckFrame {
    const primaryEpoch = parseLeaseEpoch(frame.leaseEpoch)
    if (primaryEpoch === null) {
      return {
        type: 'wal_ack',
        sessionId: frame.sessionId,
        leaseEpoch: frame.leaseEpoch,
        seq: this.getAckSeq(frame.sessionId),
        ok: false,
        reason: 'stale_lease_epoch',
      }
    }

    const toProcess: SessionWalEntry[] = [
      {
        seq: frame.seq,
        leaseEpoch: primaryEpoch,
        tsMs: frame.tsMs,
        eventJson: frame.eventJson,
      },
      ...(frame.entries ?? []),
    ]

    let lastAckSeq = this.getAckSeq(frame.sessionId, frame.leaseEpoch)
    for (const entry of toProcess) {
      const outcome = this.append({
        sessionId: frame.sessionId,
        leaseEpoch: entry.leaseEpoch,
        seq: entry.seq,
        tsMs: entry.tsMs,
        eventJson: entry.eventJson,
        ...(writerId !== undefined ? { writerId } : {}),
      })
      if (!outcome.ok) {
        const reason = outcome.code === 'WAL_NON_CONTIGUOUS_SEQ'
          ? 'non_contiguous_seq'
          : outcome.code === 'WAL_NOT_ACTIVE_OWNER'
            ? 'session_not_leased'
            : 'stale_lease_epoch'
        return {
          type: 'wal_ack',
          sessionId: frame.sessionId,
          leaseEpoch: frame.leaseEpoch,
          seq: outcome.ackSeq,
          ok: false,
          reason,
          ...(outcome.expectedSeq !== undefined ? { expectedSeq: outcome.expectedSeq } : {}),
        }
      }
      lastAckSeq = outcome.ackSeq
    }

    return {
      type: 'wal_ack',
      sessionId: frame.sessionId,
      leaseEpoch: frame.leaseEpoch,
      seq: lastAckSeq,
      ok: true,
    }
  }

  /**
   * Drain committed Turn WAL records for `sessionId` in strict `(leaseEpoch ASC, seq ASC)` order.
   * @param sessionId - Target session identifier.
   * @param options - Optional `fromEpoch` and `afterSeq` range filter.
   * @returns Ordered snapshot of unique committed {@link TurnWalRecord}s.
   */
  drain(sessionId: string, options: TurnWalDrainOptions = {}): readonly TurnWalRecord[] {
    const bucket = this.#sessions.get(sessionId)
    if (bucket === undefined) return []

    const filtered = bucket.committed.filter((rec) => {
      if (options.fromEpoch !== undefined && rec.leaseEpoch < options.fromEpoch) return false
      if (options.afterSeq !== undefined) {
        if (options.fromEpoch !== undefined && rec.leaseEpoch === options.fromEpoch && rec.seq <= options.afterSeq) {
          return false
        }
        if (options.fromEpoch === undefined && rec.seq <= options.afterSeq) {
          return false
        }
      }
      return true
    })

    return filtered.sort((a, b) => (a.leaseEpoch !== b.leaseEpoch ? a.leaseEpoch - b.leaseEpoch : a.seq - b.seq))
  }

  /**
   * Build a protocol-level {@link TurnWalSyncCursor} snapshot (`crdtEnabled: false`).
   * @param sessionId - Target session identifier.
   * @returns Current {@link TurnWalSyncCursor}.
   */
  getSyncCursor(sessionId: string): TurnWalSyncCursor {
    const bucket = this.#sessions.get(sessionId)
    const lastAckSeq = bucket !== undefined ? (bucket.cursorByEpoch.get(bucket.activeEpoch) ?? 0) : 0
    return {
      syncModel: 'append_only_turn_wal',
      crdtEnabled: false,
      sessionId,
      lastAckSeq,
      offlineQueueDepth: 0,
    }
  }
}
