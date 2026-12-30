/**
 * Cordis plugin entry for `@deepseek-ai/dsh-session-lease`.
 *
 * Registers Core Seam #4 (`ctx.sessionLease` via {@link CordisSessionLeaseService}) on Cordis
 * `Context`, exposing the dual-mode `SessionLeaseManager`, millisecond-revocation
 * `LlmProxyLeaseStore`, memory-only `StepCredentialLeaseManager`, and idempotent
 * Append-Only `TurnWalStore`.
 *
 * @module @deepseek-ai/dsh-session-lease
 */

import { Service, type Context } from '@deepseek-ai/cordis'
import type {
  CoreDisposer,
  CoreSessionLeaseService,
  LeaseEpoch,
  LlmProxyLease,
  MachineId,
  SessionLeaseState,
  SessionWalEntry,
  WalAckFrame,
  WalAppendFrame,
  WalDrainResult,
} from '@deepseek-ai/dsh-daemon-protocol'
import z from '@deepseek-ai/schemastery'
import {
  DEFAULT_HANDOFF_TIMEOUT_MS,
  SessionLeaseManager,
  type ActivateLeaseOptions,
  type ActivatedWorkerLease,
  type FenceLeaseResult,
  type SessionLeaseFenceReason,
  type SessionLeaseManagerOptions,
  type SessionLeaseTransitionEvent,
} from './lease-manager.ts'
import {
  DEFAULT_LLM_PROXY_LEASE_TTL_MS,
  type LlmProxyLeaseStore,
} from './llm-proxy.ts'
import type {
  IssueStepCredentialInput,
  IssuedStepCredential,
  StepCredentialLeaseManager,
} from './step-credentials.ts'
import type {
  TurnWalAppendResult,
  TurnWalDrainOptions,
  TurnWalRecord,
  TurnWalStore,
} from './turn-wal.ts'

export {
  SESSION_LEASE_ERROR_CODES,
  SessionLeaseError,
} from './errors.ts'
export type {
  SessionLeaseErrorCode,
} from './errors.ts'

export {
  DEFAULT_LLM_PROXY_LEASE_TTL_MS,
  LLM_PROXY_TOKEN_PREFIX,
  LlmProxyLeaseStore,
  startLlmLeaseProxyServer,
} from './llm-proxy.ts'
export type {
  IssueLlmProxyLeaseInput,
  IssuedLlmProxyLease,
  LlmLeaseProxyServerHandle,
  LlmLeaseProxyServerOptions,
  LlmProxyLeaseStoreOptions,
  LlmProxyVerifyRejectCode,
  RevokeSessionLeasesResult,
  VerifyLlmProxyTokenResult,
} from './llm-proxy.ts'

export {
  createDefaultNmemEnvScrub,
  scrubAndInjectMemoryEnv,
  StepCredentialLeaseManager,
} from './step-credentials.ts'
export type {
  IssueStepCredentialInput,
  IssuedStepCredential,
  SessionStepCredentialRevokeSummary,
  StepCredentialAccessResult,
  StepCredentialLeaseManagerOptions,
  StepCredentialRevokeCallback,
  StepCredentialRevokeOutcome,
} from './step-credentials.ts'

export {
  TurnWalStore,
} from './turn-wal.ts'
export type {
  TurnWalAppendResult,
  TurnWalDrainOptions,
  TurnWalEpochOwnership,
  TurnWalRecord,
  TurnWalRejectCode,
} from './turn-wal.ts'

export {
  DEFAULT_HANDOFF_TIMEOUT_MS,
  SessionLeaseManager,
} from './lease-manager.ts'
export type {
  ActivateLeaseOptions,
  ActivatedWorkerLease,
  FenceLeaseResult,
  SessionLeaseFenceReason,
  SessionLeaseManagerOptions,
  SessionLeaseTransitionEvent,
} from './lease-manager.ts'

declare module '@deepseek-ai/cordis' {
  interface Context {
    /** Cloud Hub dual-mode session lease, LLM proxy revocation, step credentials, and Turn WAL service. */
    sessionLease: CordisSessionLeaseService
  }
}

/** Configuration options for the `@deepseek-ai/dsh-session-lease` Cordis plugin. */
export interface Config {
  /** Whether to register `ctx.sessionLease` (defaults to `true`). */
  readonly enabled?: boolean
  /** Default handoff timeout window in milliseconds (defaults to `30_000`). */
  readonly defaultHandoffTimeoutMs?: number
  /** Default `LlmProxyLease` token TTL in milliseconds (defaults to `900_000`). */
  readonly defaultLlmLeaseTtlMs?: number
  /** Bounded external step-credential revocation timeout in milliseconds (`<= 10_000`). */
  readonly stepCredentialRevokeTimeoutMs?: number
}

/** Runtime configuration schema for `@deepseek-ai/dsh-session-lease`. */
export const Config: z<Config> = z.object({
  enabled: z.boolean().default(true),
  defaultHandoffTimeoutMs: z.number().default(DEFAULT_HANDOFF_TIMEOUT_MS),
  defaultLlmLeaseTtlMs: z.number().default(DEFAULT_LLM_PROXY_LEASE_TTL_MS),
  stepCredentialRevokeTimeoutMs: z.number().default(10_000),
})

/** Cordis plugin name. */
export const name = 'session-lease'

/**
 * Cordis service wrapper installing {@link SessionLeaseManager} as `ctx.sessionLease`
 * and implementing Core Seam #4 ({@link CoreSessionLeaseService}).
 */
export class CordisSessionLeaseService extends Service implements CoreSessionLeaseService {
  readonly #manager: SessionLeaseManager

  /**
   * Create and mount `ctx.sessionLease` on a Cordis context.
   * @param ctx - Cordis context owning the service lifecycle.
   * @param options - Optional underlying {@link SessionLeaseManagerOptions}.
   */
  constructor(ctx: Context, options: SessionLeaseManagerOptions = {}) {
    super(ctx, 'sessionLease')
    this.#manager = new SessionLeaseManager(options)
  }

  /** Underlying standalone {@link SessionLeaseManager}. */
  get manager(): SessionLeaseManager {
    return this.#manager
  }

  /** Underlying {@link LlmProxyLeaseStore}. */
  get llmProxy(): LlmProxyLeaseStore {
    return this.#manager.llmProxy
  }

  /** Underlying {@link StepCredentialLeaseManager}. */
  get stepCredentials(): StepCredentialLeaseManager {
    return this.#manager.stepCredentials
  }

  /** Underlying {@link TurnWalStore}. */
  get turnWal(): TurnWalStore {
    return this.#manager.turnWal
  }

  /**
   * Read the current {@link SessionLeaseState} for `sessionId`.
   * @param sessionId - Target session identifier.
   * @returns Current authoritative {@link SessionLeaseState}.
   */
  getLeaseState(sessionId: string): SessionLeaseState {
    return this.#manager.getLeaseState(sessionId)
  }

  /**
   * Begin handing a `master_owned` session to a target `runner`-capable machine.
   * @param sessionId - Target session identifier.
   * @param targetMachineId - Target `runner` daemon machine identifier.
   * @param deadlineMs - Handoff deadline timestamp in Unix ms.
   * @returns Promise resolving to the `handoff_pending` {@link SessionLeaseState}.
   */
  beginHandoff(sessionId: string, targetMachineId: MachineId, deadlineMs: number): Promise<SessionLeaseState> {
    return Promise.resolve(this.#manager.beginHandoff(sessionId, targetMachineId, deadlineMs))
  }

  /**
   * Complete handoff and mint a fenced {@link LlmProxyLease} (Core Seam #4 contract).
   * @param sessionId - Target session identifier.
   * @param machineId - Confirming worker machine identifier.
   * @param leaseEpoch - Pending `leaseEpoch` being activated.
   * @returns Promise resolving to the minted {@link LlmProxyLease}.
   */
  activateWorkerLease(sessionId: string, machineId: MachineId, leaseEpoch: LeaseEpoch): Promise<LlmProxyLease> {
    const activated = this.#manager.activateLease(sessionId, machineId, leaseEpoch)
    return Promise.resolve(activated.llmProxyLease)
  }

  /**
   * Complete handoff and return both the `worker_leased` state and signed `llmLeaseToken`.
   * @param sessionId - Target session identifier.
   * @param machineId - Confirming worker machine identifier.
   * @param leaseEpoch - Pending `leaseEpoch` being activated.
   * @param options - Optional LLM proxy lease TTL override.
   * @returns {@link ActivatedWorkerLease} containing lease metadata and raw bearer token.
   */
  activateLeaseWithToken(
    sessionId: string,
    machineId: MachineId,
    leaseEpoch: LeaseEpoch | number,
    options?: ActivateLeaseOptions,
  ): ActivatedWorkerLease {
    return this.#manager.activateLease(sessionId, machineId, leaseEpoch, options)
  }

  /**
   * Idempotently append contiguous WAL events from the active leased worker.
   * @param sessionId - Target session identifier.
   * @param machineId - Active worker machine identifier.
   * @param entries - Contiguous batch of WAL entries.
   * @returns Promise resolving to {@link WalDrainResult}.
   */
  drainWalEntries(
    sessionId: string,
    machineId: MachineId,
    entries: readonly SessionWalEntry[],
  ): Promise<WalDrainResult> {
    return Promise.resolve(this.#manager.drainWalEntries(sessionId, machineId, entries))
  }

  /**
   * Fence a leased worker, immediately revoke its `LlmProxyLease` in `<1ms`, revoke
   * step credentials within `<= 10s`, and reclaim `master_owned` with bumped `leaseEpoch`.
   * @param sessionId - Target session identifier.
   * @param reason - Fencing reason.
   * @returns Promise resolving to the reclaimed `master_owned` {@link SessionLeaseState}.
   */
  async fenceAndReclaim(
    sessionId: string,
    reason: SessionLeaseFenceReason,
  ): Promise<SessionLeaseState> {
    const result = await this.#manager.fenceLease(sessionId, reason)
    return result.state
  }

  /**
   * Fence a leased worker and return full revocation latency metrics alongside the reclaimed state.
   * @param sessionId - Target session identifier.
   * @param reason - Fencing reason.
   * @returns Detailed {@link FenceLeaseResult}.
   */
  fenceLease(sessionId: string, reason: SessionLeaseFenceReason): Promise<FenceLeaseResult> {
    return this.#manager.fenceLease(sessionId, reason)
  }

  /**
   * Immediately fence every session currently leased or handing off to `machineId`.
   * @param machineId - Revoked or lost machine identifier.
   * @param reason - Fencing reason (defaults to `'machine_revoked'`).
   * @returns Array of {@link FenceLeaseResult} outcomes.
   */
  fenceMachineSessions(
    machineId: MachineId,
    reason: SessionLeaseFenceReason = 'machine_revoked',
  ): Promise<readonly FenceLeaseResult[]> {
    return this.#manager.fenceMachineSessions(machineId, reason)
  }

  /**
   * Issue a memory-only step-scoped external credential lease bound to the session's active epoch.
   * @param input - Step credential parameters.
   * @returns Issued memory-only {@link IssuedStepCredential}.
   */
  issueStepCredential(input: Omit<IssueStepCredentialInput, 'leaseEpoch'>): IssuedStepCredential {
    return this.#manager.issueStepCredential(input)
  }

  /**
   * Append one {@link TurnWalRecord} against the session's active epoch.
   * @param record - Candidate Turn WAL record.
   * @returns Discriminated {@link TurnWalAppendResult}.
   */
  appendWal(record: TurnWalRecord): TurnWalAppendResult {
    return this.#manager.appendWal(record)
  }

  /**
   * Process an inbound wire {@link WalAppendFrame} and produce a {@link WalAckFrame}.
   * @param frame - Wire `wal_append` frame.
   * @param machineId - Authenticated sender machine identifier.
   * @returns Wire {@link WalAckFrame}.
   */
  handleWalAppendFrame(frame: WalAppendFrame, machineId: MachineId): WalAckFrame {
    return this.#manager.handleWalAppendFrame(frame, machineId)
  }

  /**
   * Drain committed Turn WAL records for `sessionId` in strict `(leaseEpoch ASC, seq ASC)` order.
   * @param sessionId - Target session identifier.
   * @param options - Optional range filters.
   * @returns Ordered committed {@link TurnWalRecord}s.
   */
  drainWal(sessionId: string, options?: TurnWalDrainOptions): readonly TurnWalRecord[] {
    return this.#manager.drainWal(sessionId, options)
  }

  /**
   * Subscribe to committed session lease transitions.
   * @param listener - Callback receiving every {@link SessionLeaseTransitionEvent}.
   * @returns Synchronous unsubscribe disposer.
   */
  subscribe(listener: (event: SessionLeaseTransitionEvent) => void): CoreDisposer {
    return this.#manager.subscribe(listener)
  }
}

/**
 * Cordis plugin entrypoint registering `ctx.sessionLease`.
 * @param ctx - Cordis context.
 * @param config - Plugin configuration.
 */
export function apply(ctx: Context, config: Config = {}): void {
  if (config.enabled === false) return
  ctx.plugin(CordisSessionLeaseService, {
    ...(config.defaultHandoffTimeoutMs !== undefined
      ? { defaultHandoffTimeoutMs: config.defaultHandoffTimeoutMs }
      : {}),
    ...(config.defaultLlmLeaseTtlMs !== undefined
      ? { llmProxyOptions: { defaultTtlMs: config.defaultLlmLeaseTtlMs } }
      : {}),
    ...(config.stepCredentialRevokeTimeoutMs !== undefined
      ? { stepCredentialOptions: { revokeTimeoutMs: config.stepCredentialRevokeTimeoutMs } }
      : {}),
  })
}
