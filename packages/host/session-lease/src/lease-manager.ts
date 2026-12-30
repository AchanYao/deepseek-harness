/**
 * Authoritative dual-mode `SessionLeaseManager` implementing the formally verified
 * `master_owned <-> handoff_pending <-> worker_leased <-> fencing` FSM
 * (`DualModeSessionLease.tla`).
 *
 * Guarantees:
 * - Strictly monotonic `leaseEpoch` across handoffs and fencing reclaims.
 * - Single active writer per epoch (`master` in `worker` mode, or one `runner` daemon).
 * - Synchronous `<1ms` server-side `LlmProxyLease` revocation upon entering `fencing`.
 * - Bounded `<= 10s` external `StepCredentialLease` revocation before reclaiming `master_owned`.
 * - Immediate rejection (`WAL_EPOCH_STALE`) of stale/fenced Turn WAL appends and idempotent
 *   deduplication of `(sessionId, leaseEpoch, seq)` retransmissions.
 *
 * @module @deepseek-ai/dsh-session-lease/lease-manager
 */

import {
  parseLeaseEpoch,
  type CoreDisposer,
  type LeaseEpoch,
  type LlmProxyLease,
  type MachineId,
  type SessionLeaseState,
  type SessionWalEntry,
  type WalAckFrame,
  type WalAppendFrame,
  type WalDrainResult,
} from '@deepseek-ai/dsh-daemon-protocol'
import { SessionLeaseError } from './errors.ts'
import {
  LlmProxyLeaseStore,
  type LlmProxyLeaseStoreOptions,
  type RevokeSessionLeasesResult,
} from './llm-proxy.ts'
import {
  StepCredentialLeaseManager,
  type IssueStepCredentialInput,
  type IssuedStepCredential,
  type SessionStepCredentialRevokeSummary,
  type StepCredentialLeaseManagerOptions,
} from './step-credentials.ts'
import {
  TurnWalStore,
  type TurnWalAppendResult,
  type TurnWalDrainOptions,
  type TurnWalRecord,
} from './turn-wal.ts'

/** Default handoff timeout window when `deadlineMs` is not explicitly supplied (30s). */
export const DEFAULT_HANDOFF_TIMEOUT_MS = 30_000 as const

/** Allowed fencing reasons aligned with `SessionLeaseState` (`fencing` branch). */
export type SessionLeaseFenceReason =
  | 'normal_return'
  | 'heartbeat_timeout'
  | 'machine_revoked'
  | 'operator_reclaim'

/** Configuration options for {@link SessionLeaseManager}. */
export interface SessionLeaseManagerOptions {
  /** Optional custom {@link LlmProxyLeaseStore} instance (created automatically if omitted). */
  readonly llmProxy?: LlmProxyLeaseStore
  /** Optional options used when constructing the internal {@link LlmProxyLeaseStore}. */
  readonly llmProxyOptions?: LlmProxyLeaseStoreOptions
  /** Optional custom {@link StepCredentialLeaseManager} instance (created automatically if omitted). */
  readonly stepCredentials?: StepCredentialLeaseManager
  /** Optional options used when constructing the internal {@link StepCredentialLeaseManager}. */
  readonly stepCredentialOptions?: StepCredentialLeaseManagerOptions
  /** Optional custom {@link TurnWalStore} instance (created automatically if omitted). */
  readonly turnWal?: TurnWalStore
  /** Default handoff deadline duration in milliseconds when omitted on `beginHandoff`. */
  readonly defaultHandoffTimeoutMs?: number
  /** Optional wall clock override (defaults to `Date.now`). */
  readonly now?: () => number
}

/** Optional overrides accepted by {@link SessionLeaseManager.activateLease}. */
export interface ActivateLeaseOptions {
  /** Optional TTL in milliseconds for the minted `LlmProxyLease` token. */
  readonly llmLeaseTtlMs?: number
}

/** Result returned by {@link SessionLeaseManager.activateLease}. */
export interface ActivatedWorkerLease {
  /** Active `worker_leased` state snapshot. */
  readonly state: Extract<SessionLeaseState, { readonly state: 'worker_leased' }>
  /** Minted `LlmProxyLease` metadata record. */
  readonly llmProxyLease: LlmProxyLease
  /** Signed bearer token to present to the Hub LLM lease proxy (`Authorization: Bearer ...`). */
  readonly llmLeaseToken: string
}

/** Result returned by {@link SessionLeaseManager.fenceLease}. */
export interface FenceLeaseResult {
  /** Final reclaimed `master_owned` state with strictly bumped `leaseEpoch`. */
  readonly state: Extract<SessionLeaseState, { readonly state: 'master_owned' }>
  /** Fenced epoch whose tokens and WAL writes were invalidated. */
  readonly fencedEpoch: LeaseEpoch
  /** Newly bumped `master_owned` epoch (`fencedEpoch + 1`). */
  readonly nextEpoch: LeaseEpoch
  /** Fencing reason recorded during the transition. */
  readonly reason: SessionLeaseFenceReason
  /** Synchronous `<1ms` LLM proxy token revocation metrics. */
  readonly llmRevoke: RevokeSessionLeasesResult
  /** Bounded `<= 10s` step credential revocation summary. */
  readonly stepCredRevoke: SessionStepCredentialRevokeSummary
}

/** Event emitted whenever a session transitions across `SessionLeaseState` phases. */
export interface SessionLeaseTransitionEvent {
  /** Session identifier that transitioned. */
  readonly sessionId: string
  /** Previous lease state before this transition. */
  readonly previousState: SessionLeaseState
  /** Committed new lease state. */
  readonly nextState: SessionLeaseState
  /** Unix timestamp (ms) of the transition. */
  readonly tsMs: number
}

function requireValidLeaseEpoch(value: number): LeaseEpoch {
  const branded = parseLeaseEpoch(value)
  if (branded === null) {
    throw new SessionLeaseError('LEASE_EPOCH_STALE', `Invalid leaseEpoch: ${value}`)
  }
  return branded
}

function getStateEpoch(state: SessionLeaseState): LeaseEpoch {
  switch (state.state) {
    case 'master_owned':
      return state.leaseEpoch
    case 'handoff_pending':
      return state.pendingLeaseEpoch
    case 'worker_leased':
      return state.leaseEpoch
    case 'fencing':
      return state.fencedLeaseEpoch
  }
}

/**
 * Dual-mode `SessionLeaseManager` driving `master_owned <-> handoff_pending <-> worker_leased <-> fencing`,
 * millisecond `LlmProxyLease` revocation, memory-only `StepCredentialLease` management, and
 * idempotent Append-Only Turn WAL ingestion.
 */
export class SessionLeaseManager {
  readonly #llmProxy: LlmProxyLeaseStore
  readonly #stepCredentials: StepCredentialLeaseManager
  readonly #turnWal: TurnWalStore
  readonly #defaultHandoffTimeoutMs: number
  readonly #now: () => number
  readonly #states = new Map<string, SessionLeaseState>()
  readonly #listeners = new Set<(event: SessionLeaseTransitionEvent) => void>()

  /**
   * Create a new {@link SessionLeaseManager}.
   * @param options - Optional sub-store instances, timeout bounds, and clock override.
   */
  constructor(options: SessionLeaseManagerOptions = {}) {
    this.#now = options.now ?? (() => Date.now())
    this.#defaultHandoffTimeoutMs = options.defaultHandoffTimeoutMs ?? DEFAULT_HANDOFF_TIMEOUT_MS
    this.#llmProxy = options.llmProxy ?? new LlmProxyLeaseStore({
      now: this.#now,
      ...options.llmProxyOptions,
    })
    this.#stepCredentials = options.stepCredentials ?? new StepCredentialLeaseManager({
      now: this.#now,
      ...options.stepCredentialOptions,
    })
    this.#turnWal = options.turnWal ?? new TurnWalStore()
  }

  /** Underlying {@link LlmProxyLeaseStore} enforcing O(1) millisecond token revocation. */
  get llmProxy(): LlmProxyLeaseStore {
    return this.#llmProxy
  }

  /** Underlying {@link StepCredentialLeaseManager} managing memory-only step credentials. */
  get stepCredentials(): StepCredentialLeaseManager {
    return this.#stepCredentials
  }

  /** Underlying {@link TurnWalStore} enforcing idempotent `(sessionId, leaseEpoch, seq)` ordering. */
  get turnWal(): TurnWalStore {
    return this.#turnWal
  }

  /**
   * Read the current {@link SessionLeaseState} for `sessionId`.
   * Sessions without prior transitions default to `master_owned` at `leaseEpoch = 0`.
   * @param sessionId - Target session identifier.
   * @returns Current authoritative {@link SessionLeaseState}.
   */
  getLeaseState(sessionId: string): SessionLeaseState {
    const existing = this.#states.get(sessionId)
    if (existing !== undefined) return existing
    const zeroEpoch = requireValidLeaseEpoch(0)
    const initial: SessionLeaseState = {
      state: 'master_owned',
      sessionId,
      leaseEpoch: zeroEpoch,
      lastSyncedWalSeq: 0,
    }
    this.#states.set(sessionId, initial)
    this.#turnWal.setActiveEpoch(sessionId, zeroEpoch, 'master')
    this.#llmProxy.syncSessionEpoch(sessionId, zeroEpoch, null, false)
    return initial
  }

  /**
   * List all tracked session lease snapshots, optionally filtered by state name.
   * @param stateFilter - Optional lease state filter.
   * @returns Array of matching {@link SessionLeaseState} records.
   */
  listLeaseStates(stateFilter?: SessionLeaseState['state']): readonly SessionLeaseState[] {
    const out: SessionLeaseState[] = []
    for (const state of this.#states.values()) {
      if (stateFilter === undefined || state.state === stateFilter) {
        out.push(state)
      }
    }
    return out
  }

  /**
   * Subscribe to all committed {@link SessionLeaseTransitionEvent} transitions.
   * @param listener - Callback invoked synchronously after each state transition.
   * @returns Disposer function removing the subscription.
   */
  subscribe(listener: (event: SessionLeaseTransitionEvent) => void): CoreDisposer {
    this.#listeners.add(listener)
    return () => {
      this.#listeners.delete(listener)
    }
  }

  /**
   * Initiate handoff from `master_owned` to a `runner`-capable daemon (`machineId`):
   * bumps `leaseEpoch` to `leaseEpoch + 1`, suspends writes during `handoff_pending`,
   * and returns the new `handoff_pending` state.
   * @param sessionId - Target session identifier.
   * @param machineId - Target `runner`-capable daemon machine identifier.
   * @param deadlineMs - Optional absolute Unix ms deadline (defaults to `now + defaultHandoffTimeoutMs`).
   * @returns Committed `handoff_pending` {@link SessionLeaseState}.
   */
  beginHandoff(
    sessionId: string,
    machineId: MachineId,
    deadlineMs?: number,
  ): Extract<SessionLeaseState, { readonly state: 'handoff_pending' }> {
    const current = this.getLeaseState(sessionId)
    if (current.state !== 'master_owned') {
      throw new SessionLeaseError(
        'LEASE_INVALID_TRANSITION',
        `Cannot begin handoff for session ${sessionId} from state "${current.state}"; expected "master_owned".`,
      )
    }

    const nowMs = this.#now()
    const resolvedDeadlineMs = deadlineMs ?? (nowMs + this.#defaultHandoffTimeoutMs)
    if (resolvedDeadlineMs <= nowMs) {
      throw new SessionLeaseError(
        'LEASE_HANDOFF_EXPIRED',
        `Handoff deadline (${resolvedDeadlineMs}) must be strictly in the future (now=${nowMs}).`,
      )
    }

    const pendingLeaseEpoch = requireValidLeaseEpoch(current.leaseEpoch + 1)
    const nextState: Extract<SessionLeaseState, { readonly state: 'handoff_pending' }> = {
      state: 'handoff_pending',
      sessionId,
      targetMachineId: machineId,
      pendingLeaseEpoch,
      initiatedAtMs: nowMs,
      deadlineMs: resolvedDeadlineMs,
    }

    // Suspend active writers while handoff is in progress (`activeHolder = NONE`).
    this.#turnWal.fenceSession(sessionId, pendingLeaseEpoch)
    this.#llmProxy.syncSessionEpoch(sessionId, pendingLeaseEpoch, null, false)
    this.#commitState(sessionId, current, nextState, nowMs)
    return nextState
  }

  /**
   * Complete handoff once the target `runner` daemon confirms readiness at `leaseEpoch`.
   * Transitions `handoff_pending -> worker_leased`, mints a fenced `LlmProxyLease` + bearer token,
   * and binds Turn WAL write ownership strictly to `(machineId, leaseEpoch)`.
   * @param sessionId - Target session identifier.
   * @param machineId - Confirming daemon machine identifier.
   * @param leaseEpoch - Exact pending `leaseEpoch` being activated.
   * @param options - Optional LLM proxy lease TTL override.
   * @returns Activated `worker_leased` state, `LlmProxyLease`, and bearer token.
   */
  activateLease(
    sessionId: string,
    machineId: MachineId,
    leaseEpoch: LeaseEpoch | number,
    options: ActivateLeaseOptions = {},
  ): ActivatedWorkerLease {
    const current = this.getLeaseState(sessionId)
    if (current.state !== 'handoff_pending') {
      throw new SessionLeaseError(
        'LEASE_INVALID_TRANSITION',
        `Cannot activate lease for session ${sessionId} from state "${current.state}"; expected "handoff_pending".`,
      )
    }
    if (current.targetMachineId !== machineId) {
      throw new SessionLeaseError(
        'LEASE_HOLDER_MISMATCH',
        `Handoff target mismatch for session ${sessionId}: expected ${current.targetMachineId}, got ${machineId}.`,
      )
    }
    const brandedEpoch = requireValidLeaseEpoch(leaseEpoch)
    if (brandedEpoch !== current.pendingLeaseEpoch) {
      throw new SessionLeaseError(
        'LEASE_EPOCH_STALE',
        `Handoff epoch mismatch for session ${sessionId}: expected ${current.pendingLeaseEpoch}, got ${brandedEpoch}.`,
      )
    }

    const nowMs = this.#now()
    if (nowMs >= current.deadlineMs) {
      throw new SessionLeaseError(
        'LEASE_HANDOFF_EXPIRED',
        `Handoff deadline for session ${sessionId} expired at ${current.deadlineMs} (now=${nowMs}).`,
      )
    }

    const issued = this.#llmProxy.issueLease({
      sessionId,
      machineId,
      leaseEpoch: brandedEpoch,
      ...(options.llmLeaseTtlMs !== undefined ? { ttlMs: options.llmLeaseTtlMs } : {}),
    })

    const nextState: Extract<SessionLeaseState, { readonly state: 'worker_leased' }> = {
      state: 'worker_leased',
      sessionId,
      ownerMachineId: machineId,
      leaseEpoch: brandedEpoch,
      llmProxyLease: issued.lease,
      lastAckWalSeq: this.#turnWal.getAckSeq(sessionId, brandedEpoch),
      leasedAtMs: nowMs,
    }

    this.#turnWal.setActiveEpoch(sessionId, brandedEpoch, machineId)
    this.#commitState(sessionId, current, nextState, nowMs)

    return {
      state: nextState,
      llmProxyLease: issued.lease,
      llmLeaseToken: issued.rawToken,
    }
  }

  /**
   * Fence a leased or handoff-pending session (on stall, heartbeat loss, machine revoke,
   * operator reclaim, or normal return):
   * 1. **Synchronously (<1ms, before any `await`)**: transitions to `fencing`, revokes every
   *    `LlmProxyLease` for `sessionId` so any in-flight/stale LLM request immediately gets `401`,
   *    and fences Turn WAL appends for `fencedEpoch`.
   * 2. **Awaits bounded (`<= 10s`) revocation** of all active memory-only `StepCredentialLease`s.
   * 3. **Reclaims `master_owned`** with strictly incremented `leaseEpoch = fencedEpoch + 1`.
   * @param sessionId - Target session identifier.
   * @param reason - Authoritative fencing reason.
   * @returns Detailed {@link FenceLeaseResult} including final `master_owned` state and metrics.
   */
  async fenceLease(
    sessionId: string,
    reason: SessionLeaseFenceReason,
  ): Promise<FenceLeaseResult> {
    const current = this.getLeaseState(sessionId)
    if (current.state === 'master_owned') {
      throw new SessionLeaseError(
        'LEASE_INVALID_TRANSITION',
        `Session ${sessionId} is already master_owned at epoch ${current.leaseEpoch}; nothing to fence.`,
      )
    }

    const nowMs = this.#now()
    const fencedEpoch = getStateEpoch(current)
    const fencedMachineId: MachineId = current.state === 'worker_leased'
      ? current.ownerMachineId
      : current.state === 'handoff_pending'
        ? current.targetMachineId
        : current.fencedMachineId

    // Step 1 (SYNCHRONOUS): revoke all LLM proxy tokens (<1ms) and fence Turn WAL BEFORE any await.
    const llmRevoke = this.#llmProxy.revokeSessionLeases(sessionId, {
      upToEpoch: fencedEpoch,
      nowMs,
    })
    this.#turnWal.fenceSession(sessionId, fencedEpoch)

    const fencingState: Extract<SessionLeaseState, { readonly state: 'fencing' }> = {
      state: 'fencing',
      sessionId,
      fencedMachineId,
      fencedLeaseEpoch: fencedEpoch,
      tokenRevokedAtMs: llmRevoke.revokedAtMs,
      reason,
      fencingStartedAtMs: nowMs,
    }
    this.#commitState(sessionId, current, fencingState, nowMs)

    // Step 2: revoke all active step-scoped external credential leases within <= 10s SLA.
    const stepCredRevoke = await this.#stepCredentials.revokeForSession(sessionId, {
      upToEpoch: fencedEpoch,
      reason: `lease_fenced:${reason}`,
    })

    // Step 3: bump leaseEpoch strictly and reclaim master_owned ("worker" mode).
    const nextEpoch = requireValidLeaseEpoch(fencedEpoch + 1)
    const reclaimAtMs = this.#now()
    const reclaimedState: Extract<SessionLeaseState, { readonly state: 'master_owned' }> = {
      state: 'master_owned',
      sessionId,
      leaseEpoch: nextEpoch,
      lastSyncedWalSeq: this.#turnWal.getAckSeq(sessionId, fencedEpoch),
    }

    this.#llmProxy.syncSessionEpoch(sessionId, nextEpoch, null, false)
    this.#turnWal.setActiveEpoch(sessionId, nextEpoch, 'master')
    this.#commitState(sessionId, fencingState, reclaimedState, reclaimAtMs)

    return {
      state: reclaimedState,
      fencedEpoch,
      nextEpoch,
      reason,
      llmRevoke,
      stepCredRevoke,
    }
  }

  /**
   * Immediately fence every session currently leased or handing off to `machineId`
   * (e.g. when a machine is revoked with WS close `4403` or disconnects permanently).
   * @param machineId - Target machine identifier to fence.
   * @param reason - Fencing reason (defaults to `'machine_revoked'`).
   * @returns Array of {@link FenceLeaseResult} for all affected sessions.
   */
  async fenceMachineSessions(
    machineId: MachineId,
    reason: SessionLeaseFenceReason = 'machine_revoked',
  ): Promise<readonly FenceLeaseResult[]> {
    // Synchronously revoke all LLM proxy tokens for this machine first.
    this.#llmProxy.revokeMachineLeases(machineId)

    const affectedSessionIds: string[] = []
    for (const [sessionId, state] of this.#states.entries()) {
      const isOwnedByMachine = (state.state === 'worker_leased' && state.ownerMachineId === machineId)
        || (state.state === 'handoff_pending' && state.targetMachineId === machineId)
      if (isOwnedByMachine) {
        affectedSessionIds.push(sessionId)
      }
    }
    return Promise.all(affectedSessionIds.map(sid => this.fenceLease(sid, reason)))
  }

  /**
   * Issue a memory-only step-scoped external credential lease bound strictly to the session's
   * active non-fenced epoch. Rejects issuance during `handoff_pending` or `fencing`.
   * @param input - Step credential parameters (excluding `leaseEpoch`, bound automatically).
   * @returns Issued memory-only {@link IssuedStepCredential}.
   */
  issueStepCredential(
    input: Omit<IssueStepCredentialInput, 'leaseEpoch'>,
  ): IssuedStepCredential {
    const current = this.getLeaseState(input.sessionId)
    if (current.state !== 'master_owned' && current.state !== 'worker_leased') {
      throw new SessionLeaseError(
        'LEASE_INVALID_TRANSITION',
        `Cannot issue step credential while session ${input.sessionId} is in "${current.state}" state.`,
      )
    }
    return this.#stepCredentials.issue({
      ...input,
      leaseEpoch: current.leaseEpoch,
    })
  }

  /**
   * Append a single {@link TurnWalRecord} against the session's active lease epoch.
   * Rejects stale/fenced epochs with `WAL_EPOCH_STALE` and deduplicates identical
   * `(sessionId, leaseEpoch, seq)` entries idempotently.
   * @param record - Turn WAL record to commit.
   * @returns Discriminated {@link TurnWalAppendResult}.
   */
  appendWal(record: TurnWalRecord): TurnWalAppendResult {
    this.getLeaseState(record.sessionId)
    const outcome = this.#turnWal.append(record)
    if (outcome.ok) {
      const current = this.#states.get(record.sessionId)
      if (current?.state === 'worker_leased' && outcome.ackSeq > current.lastAckWalSeq) {
        this.#states.set(record.sessionId, { ...current, lastAckWalSeq: outcome.ackSeq })
      } else if (current?.state === 'master_owned' && outcome.ackSeq > current.lastSyncedWalSeq) {
        this.#states.set(record.sessionId, { ...current, lastSyncedWalSeq: outcome.ackSeq })
      }
    }
    return outcome
  }

  /**
   * Idempotently drain a batch of contiguous {@link SessionWalEntry} records from an active
   * `worker_leased` machine (implements `CoreSessionLeaseService.drainWalEntries`).
   * @param sessionId - Target session identifier.
   * @param machineId - Sending daemon machine identifier.
   * @param entries - Ordered batch of WAL entries to commit.
   * @returns Discriminated {@link WalDrainResult}.
   */
  drainWalEntries(
    sessionId: string,
    machineId: MachineId,
    entries: readonly SessionWalEntry[],
  ): WalDrainResult {
    const current = this.getLeaseState(sessionId)
    if (current.state !== 'worker_leased' || current.ownerMachineId !== machineId) {
      return {
        ok: false,
        reason: 'session_not_leased',
      }
    }

    let ackedUpToSeq = current.lastAckWalSeq
    for (const entry of entries) {
      const res = this.appendWal({
        sessionId,
        leaseEpoch: entry.leaseEpoch,
        seq: entry.seq,
        tsMs: entry.tsMs,
        eventJson: entry.eventJson,
        writerId: machineId,
      })
      if (!res.ok) {
        if (res.code === 'WAL_NON_CONTIGUOUS_SEQ') {
          return {
            ok: false,
            reason: 'non_contiguous_seq',
            ...(res.expectedSeq !== undefined ? { expectedSeq: res.expectedSeq } : {}),
          }
        }
        return {
          ok: false,
          reason: res.code === 'WAL_NOT_ACTIVE_OWNER' ? 'session_not_leased' : 'stale_lease_epoch',
        }
      }
      if (res.ackSeq > ackedUpToSeq) ackedUpToSeq = res.ackSeq
    }

    return { ok: true, ackedUpToSeq }
  }

  /**
   * Process an inbound wire {@link WalAppendFrame} from a `worker_leased` daemon and return a {@link WalAckFrame}.
   * @param frame - Wire `wal_append` frame.
   * @param machineId - Authenticated sender machine identifier.
   * @returns Wire {@link WalAckFrame}.
   */
  handleWalAppendFrame(frame: WalAppendFrame, machineId: MachineId): WalAckFrame {
    const current = this.getLeaseState(frame.sessionId)
    if (current.state !== 'worker_leased' || current.ownerMachineId !== machineId) {
      return {
        type: 'wal_ack',
        sessionId: frame.sessionId,
        leaseEpoch: frame.leaseEpoch,
        seq: this.#turnWal.getAckSeq(frame.sessionId),
        ok: false,
        reason: 'session_not_leased',
      }
    }
    const ack = this.#turnWal.handleWalAppendFrame(frame, machineId)
    if (ack.ok && ack.seq > current.lastAckWalSeq) {
      this.#states.set(frame.sessionId, { ...current, lastAckWalSeq: ack.seq })
    }
    return ack
  }

  /**
   * Drain committed Turn WAL records for `sessionId` in strict `(leaseEpoch ASC, seq ASC)` order.
   * @param sessionId - Target session identifier.
   * @param options - Optional range filters.
   * @returns Ordered unique committed {@link TurnWalRecord}s.
   */
  drainWal(sessionId: string, options?: TurnWalDrainOptions): readonly TurnWalRecord[] {
    return this.#turnWal.drain(sessionId, options)
  }

  #commitState(
    sessionId: string,
    previousState: SessionLeaseState,
    nextState: SessionLeaseState,
    tsMs: number,
  ): void {
    this.#states.set(sessionId, nextState)
    const event: SessionLeaseTransitionEvent = {
      sessionId,
      previousState,
      nextState,
      tsMs,
    }
    for (const listener of [...this.#listeners]) {
      listener(event)
    }
  }
}
