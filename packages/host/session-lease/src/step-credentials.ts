/**
 * Memory-only step-scoped external credential lease manager (`StepCredentialLeaseManager`)
 * enforcing `persistence: 'memory_only_no_disk'`, bounded revocation latency
 * (`<= 10_000ms` via `STEP_CREDENTIAL_MAX_REVOKE_LATENCY_MS`), strict `(sessionId, stepId, leaseEpoch)`
 * binding, and `NMEM_AGENT_ID` environment scrubbing before verified agent-ID injection.
 *
 * @module @deepseek-ai/dsh-session-lease/step-credentials
 */

import { randomBytes } from 'node:crypto'
import { performance } from 'node:perf_hooks'
import { brandString } from '@deepseek-ai/dsh-brand'
import {
  DEFAULT_SCRUBBED_MEMORY_ENV_KEYS,
  STEP_CREDENTIAL_MAX_REVOKE_LATENCY_MS,
  type LeaseEpoch,
  type NmemEnvScrub,
  type StepCredentialLease,
  type StepCredentialLeaseId,
} from '@deepseek-ai/dsh-daemon-protocol'
import { SessionLeaseError } from './errors.ts'

/** Asynchronous revocation hook invoked when a step finishes or its session lease is fenced. */
export type StepCredentialRevokeCallback = (
  lease: StepCredentialLease,
  reason: string,
) => Promise<void> | void

/** Input accepted by {@link StepCredentialLeaseManager.issue}. */
export interface IssueStepCredentialInput {
  /** Session identifier owning this step. */
  readonly sessionId: string
  /** Step identifier this credential lease is scoped to. */
  readonly stepId: string
  /** Authoritative session `leaseEpoch` this lease is fenced to. */
  readonly leaseEpoch: LeaseEpoch
  /** External credential provider name (e.g. `github`, `npm`, `cloud`). */
  readonly provider: string
  /** Target subprocess environment variable name injected strictly in memory. */
  readonly envVarName: string
  /** Fine-grained scopes granted for this single step. */
  readonly scopes: readonly string[]
  /** Credential lifetime in milliseconds (`> 0`). */
  readonly ttlMs: number
  /** Ephemeral secret value held strictly in memory (never written to disk). */
  readonly secretValue: string
  /** Optional provider revocation callback invoked on step completion or lease fence (`<= 10s`). */
  readonly onRevoke?: StepCredentialRevokeCallback
}

/** Result returned by {@link StepCredentialLeaseManager.issue}. */
export interface IssuedStepCredential {
  /** Protocol-level metadata record (`persistence: 'memory_only_no_disk'`). */
  readonly lease: StepCredentialLease
  /** Owning session identifier. */
  readonly sessionId: string
  /** Bound session `leaseEpoch`. */
  readonly leaseEpoch: LeaseEpoch
  /** Ephemeral secret value kept strictly in memory. */
  readonly secretValue: string
}

/** Result returned by {@link StepCredentialLeaseManager.getSecretForStep}. */
export type StepCredentialAccessResult =
  | {
    readonly ok: true
    readonly lease: StepCredentialLease
    readonly secretValue: string
  }
  | {
    readonly ok: false
    readonly code: 'STEP_CREDENTIAL_INVALID' | 'STEP_CREDENTIAL_REVOKED' | 'STEP_CREDENTIAL_EXPIRED' | 'LEASE_EPOCH_STALE'
    readonly message: string
  }

/** Outcome of revoking a single step-scoped external credential lease. */
export interface StepCredentialRevokeOutcome {
  /** Revoked lease identifier. */
  readonly leaseId: StepCredentialLeaseId
  /** Step identifier that owned the lease. */
  readonly stepId: string
  /** Session identifier that owned the lease. */
  readonly sessionId: string
  /** Epoch bound to this credential lease. */
  readonly leaseEpoch: LeaseEpoch
  /** Unix timestamp (ms) when revocation finished. */
  readonly revokedAtMs: number
  /** Measured revocation latency in milliseconds. */
  readonly latencyMs: number
  /** Whether revocation completed within `STEP_CREDENTIAL_MAX_REVOKE_LATENCY_MS` (`<= 10_000ms`). */
  readonly withinSla: boolean
  /** Whether the external `onRevoke` callback exceeded the revocation timeout budget. */
  readonly timedOut: boolean
  /** Optional sanitized error message if `onRevoke` threw. */
  readonly error?: string
}

/** Aggregate revocation summary returned by {@link StepCredentialLeaseManager.revokeForSession}. */
export interface SessionStepCredentialRevokeSummary {
  /** Session identifier revoked. */
  readonly sessionId: string
  /** Total active step credentials revoked. */
  readonly revokedCount: number
  /** Worst-case revocation latency across all revoked credentials in milliseconds. */
  readonly maxLatencyMs: number
  /** `true` when every revoked credential finished within `<= 10_000ms` without timeout. */
  readonly allWithinSla: boolean
  /** Per-lease revocation outcomes. */
  readonly outcomes: readonly StepCredentialRevokeOutcome[]
}

/** Configuration options for {@link StepCredentialLeaseManager}. */
export interface StepCredentialLeaseManagerOptions {
  /** Optional clock override (defaults to `Date.now`). */
  readonly now?: () => number
  /** Optional revocation callback timeout cap (clamped to `<= STEP_CREDENTIAL_MAX_REVOKE_LATENCY_MS`). */
  readonly revokeTimeoutMs?: number
}

interface ActiveStepCredentialRecord {
  readonly sessionId: string
  readonly leaseEpoch: LeaseEpoch
  readonly lease: StepCredentialLease
  secretValue: string | null
  revoked: boolean
  readonly onRevoke?: StepCredentialRevokeCallback
}

/**
 * Construct a default {@link NmemEnvScrub} directive that unconditionally includes
 * `DEFAULT_SCRUBBED_MEMORY_ENV_KEYS` (`NMEM_AGENT_ID`) plus any extra scrub keys.
 * @param injectNmemAgentId - Verified Hub-bound `NMEM_AGENT_ID` to inject, if any.
 * @param extraScrubKeys - Additional ambient environment variable keys to scrub.
 * @returns Normalized {@link NmemEnvScrub} directive.
 */
export function createDefaultNmemEnvScrub(
  injectNmemAgentId?: string,
  extraScrubKeys: readonly string[] = [],
): NmemEnvScrub {
  const uniqueKeys = new Set<string>([...DEFAULT_SCRUBBED_MEMORY_ENV_KEYS, ...extraScrubKeys])
  return {
    scrubKeys: [...uniqueKeys],
    ...(injectNmemAgentId !== undefined && injectNmemAgentId.length > 0
      ? { injectNmemAgentId }
      : {}),
  }
}

/**
 * Scrub inherited external memory environment variables (always including `NMEM_AGENT_ID`
 * from `DEFAULT_SCRUBBED_MEMORY_ENV_KEYS` plus `nmemEnvScrub.scrubKeys`) before injecting
 * only the Hub-verified `nmemEnvScrub.injectNmemAgentId` and optional step credential.
 * Never persists any secret or environment mapping to disk.
 * @param baseEnv - Inherited process environment map.
 * @param nmemEnvScrub - Memory env scrubbing and verified injection directive.
 * @param extraEnv - Optional caller-supplied environment overrides (also scrubbed).
 * @param stepCredential - Optional active memory-only step credential to inject.
 * @returns Fresh sanitized environment record safe to pass to child processes.
 */
export function scrubAndInjectMemoryEnv(
  baseEnv: Readonly<Record<string, string | undefined>>,
  nmemEnvScrub: NmemEnvScrub,
  extraEnv?: Readonly<Record<string, string>>,
  stepCredential?: Pick<IssuedStepCredential, 'lease' | 'secretValue'>,
): Record<string, string> {
  const scrubSet = new Set<string>([
    ...DEFAULT_SCRUBBED_MEMORY_ENV_KEYS,
    ...nmemEnvScrub.scrubKeys,
  ])

  const sanitized: Record<string, string> = {}
  for (const [key, value] of Object.entries(baseEnv)) {
    if (value === undefined || scrubSet.has(key)) continue
    sanitized[key] = value
  }
  if (extraEnv !== undefined) {
    for (const [key, value] of Object.entries(extraEnv)) {
      if (scrubSet.has(key)) continue
      sanitized[key] = value
    }
  }

  if (nmemEnvScrub.injectNmemAgentId !== undefined && nmemEnvScrub.injectNmemAgentId.length > 0) {
    sanitized['NMEM_AGENT_ID'] = nmemEnvScrub.injectNmemAgentId
  }

  if (stepCredential !== undefined) {
    sanitized[stepCredential.lease.envVarName] = stepCredential.secretValue
  }

  return sanitized
}

/**
 * Manages memory-only step-scoped external credential leases (`persistence: 'memory_only_no_disk'`)
 * bound to `(sessionId, stepId, leaseEpoch)` with deterministic revocation within `<= 10_000ms`
 * on step end or lease fencing.
 */
export class StepCredentialLeaseManager {
  readonly #now: () => number
  readonly #revokeTimeoutMs: number
  readonly #records = new Map<StepCredentialLeaseId, ActiveStepCredentialRecord>()

  /**
   * Create a new {@link StepCredentialLeaseManager}.
   * @param options - Optional clock and bounded revocation timeout overrides.
   */
  constructor(options: StepCredentialLeaseManagerOptions = {}) {
    this.#now = options.now ?? (() => Date.now())
    const requestedTimeout = options.revokeTimeoutMs ?? STEP_CREDENTIAL_MAX_REVOKE_LATENCY_MS
    this.#revokeTimeoutMs = Math.max(1, Math.min(requestedTimeout, STEP_CREDENTIAL_MAX_REVOKE_LATENCY_MS))
  }

  /**
   * Issue a new memory-only step-scoped external credential lease bound to `(sessionId, stepId, leaseEpoch)`.
   * @param input - Step binding, provider, target env var, TTL, secret value, and optional revoke callback.
   * @returns Issued lease metadata and in-memory secret handle.
   */
  issue(input: IssueStepCredentialInput): IssuedStepCredential {
    if (input.sessionId.trim().length === 0) {
      throw new SessionLeaseError('STEP_CREDENTIAL_INVALID', 'sessionId must be non-empty.')
    }
    if (input.stepId.trim().length === 0) {
      throw new SessionLeaseError('STEP_CREDENTIAL_INVALID', 'stepId must be non-empty.')
    }
    if (input.envVarName.trim().length === 0 || input.envVarName.includes('=')) {
      throw new SessionLeaseError('STEP_CREDENTIAL_INVALID', `Invalid envVarName: ${input.envVarName}`)
    }
    if (input.provider.trim().length === 0) {
      throw new SessionLeaseError('STEP_CREDENTIAL_INVALID', 'provider must be non-empty.')
    }
    if (!Number.isFinite(input.ttlMs) || input.ttlMs <= 0) {
      throw new SessionLeaseError('STEP_CREDENTIAL_INVALID', 'Step credential ttlMs must be positive.')
    }
    if (input.secretValue.length === 0) {
      throw new SessionLeaseError('STEP_CREDENTIAL_INVALID', 'Step credential secretValue must be non-empty.')
    }

    const issuedAtMs = this.#now()
    const leaseId = brandString<StepCredentialLeaseId>(`scl_${randomBytes(12).toString('hex')}`)
    const lease: StepCredentialLease = {
      leaseId,
      provider: input.provider,
      envVarName: input.envVarName,
      scopes: [...input.scopes],
      stepId: input.stepId,
      issuedAtMs,
      expiresAtMs: issuedAtMs + input.ttlMs,
      maxRevokeLatencyMs: STEP_CREDENTIAL_MAX_REVOKE_LATENCY_MS,
      persistence: 'memory_only_no_disk',
    }

    this.#records.set(leaseId, {
      sessionId: input.sessionId,
      leaseEpoch: input.leaseEpoch,
      lease,
      secretValue: input.secretValue,
      revoked: false,
      ...(input.onRevoke !== undefined ? { onRevoke: input.onRevoke } : {}),
    })

    return {
      lease,
      sessionId: input.sessionId,
      leaseEpoch: input.leaseEpoch,
      secretValue: input.secretValue,
    }
  }

  /**
   * Read an active step credential secret strictly if unrevoked, unexpired, and matching
   * both `expectedSessionId` and `expectedLeaseEpoch`.
   * @param leaseId - Step credential lease identifier.
   * @param expectedSessionId - Current session identifier.
   * @param expectedLeaseEpoch - Current active session `leaseEpoch`.
   * @param nowMs - Optional reference timestamp in Unix ms.
   * @returns Validated secret access result or structured denial.
   */
  getSecretForStep(
    leaseId: StepCredentialLeaseId,
    expectedSessionId: string,
    expectedLeaseEpoch: LeaseEpoch,
    nowMs: number = this.#now(),
  ): StepCredentialAccessResult {
    const rec = this.#records.get(leaseId)
    if (rec === undefined) {
      return {
        ok: false,
        code: 'STEP_CREDENTIAL_INVALID',
        message: `Step credential lease ${leaseId} not found.`,
      }
    }
    if (rec.revoked || rec.secretValue === null) {
      return {
        ok: false,
        code: 'STEP_CREDENTIAL_REVOKED',
        message: `Step credential lease ${leaseId} has been revoked.`,
      }
    }
    if (rec.sessionId !== expectedSessionId) {
      return {
        ok: false,
        code: 'STEP_CREDENTIAL_INVALID',
        message: `Step credential lease ${leaseId} does not belong to session ${expectedSessionId}.`,
      }
    }
    if (rec.leaseEpoch !== expectedLeaseEpoch) {
      return {
        ok: false,
        code: 'LEASE_EPOCH_STALE',
        message: `Step credential lease ${leaseId} epoch ${rec.leaseEpoch} does not match active epoch ${expectedLeaseEpoch}.`,
      }
    }
    if (nowMs >= rec.lease.expiresAtMs) {
      rec.revoked = true
      rec.secretValue = null
      return {
        ok: false,
        code: 'STEP_CREDENTIAL_EXPIRED',
        message: `Step credential lease ${leaseId} has expired.`,
      }
    }
    return {
      ok: true,
      lease: rec.lease,
      secretValue: rec.secretValue,
    }
  }

  /**
   * Revoke one step credential lease: synchronously marks it revoked and clears the in-memory
   * secret before invoking its optional `onRevoke` callback bounded by `<= 10_000ms`.
   * @param leaseId - Target step credential lease identifier.
   * @param reason - Concise revocation reason (e.g. `step_completed`, `lease_fenced`).
   * @returns Structured revocation outcome including measured latency and SLA compliance.
   */
  async revokeLease(leaseId: StepCredentialLeaseId, reason: string = 'step_completed'): Promise<StepCredentialRevokeOutcome> {
    const rec = this.#records.get(leaseId)
    if (rec === undefined) {
      throw new SessionLeaseError('STEP_CREDENTIAL_INVALID', `Step credential lease ${leaseId} not found.`)
    }

    const started = performance.now()
    // Synchronously invalidate and wipe secret memory BEFORE awaiting external revocation callback.
    const alreadyRevoked = rec.revoked
    rec.revoked = true
    rec.secretValue = null

    let timedOut = false
    let errorMsg: string | undefined

    if (!alreadyRevoked && rec.onRevoke !== undefined) {
      let timer: ReturnType<typeof setTimeout> | undefined
      try {
        const outcome = await Promise.race<'done' | 'timeout'>([
          Promise.resolve(rec.onRevoke(rec.lease, reason)).then(() => 'done'),
          new Promise<'timeout'>((resolveTimeout) => {
            timer = setTimeout(() => {
              resolveTimeout('timeout')
            }, this.#revokeTimeoutMs)
          }),
        ])
        timedOut = outcome === 'timeout'
      } catch (err: unknown) {
        errorMsg = err instanceof Error ? err.message : String(err)
      } finally {
        if (timer !== undefined) clearTimeout(timer)
      }
    }

    const latencyMs = performance.now() - started
    const withinSla = !timedOut && latencyMs <= STEP_CREDENTIAL_MAX_REVOKE_LATENCY_MS
    return {
      leaseId: rec.lease.leaseId,
      stepId: rec.lease.stepId,
      sessionId: rec.sessionId,
      leaseEpoch: rec.leaseEpoch,
      revokedAtMs: this.#now(),
      latencyMs,
      withinSla,
      timedOut,
      ...(errorMsg !== undefined ? { error: errorMsg } : {}),
    }
  }

  /**
   * Revoke all active step credentials bound to `(sessionId, stepId)`.
   * @param sessionId - Target session identifier.
   * @param stepId - Completed or cancelled step identifier.
   * @param reason - Concise revocation reason.
   * @returns Array of revocation outcomes.
   */
  async revokeByStep(
    sessionId: string,
    stepId: string,
    reason: string = 'step_completed',
  ): Promise<readonly StepCredentialRevokeOutcome[]> {
    const matchingIds: StepCredentialLeaseId[] = []
    for (const [id, rec] of this.#records.entries()) {
      if (!rec.revoked && rec.sessionId === sessionId && rec.lease.stepId === stepId) {
        matchingIds.push(id)
      }
    }
    return Promise.all(matchingIds.map(id => this.revokeLease(id, reason)))
  }

  /**
   * Revoke all active step credentials belonging to `sessionId` (optionally up to `upToEpoch`).
   * Clears every in-memory secret synchronously before awaiting external `onRevoke` callbacks
   * in parallel under the `<= 10_000ms` SLA.
   * @param sessionId - Target session identifier.
   * @param options - Optional epoch ceiling and revocation reason.
   * @returns Aggregate {@link SessionStepCredentialRevokeSummary}.
   */
  async revokeForSession(
    sessionId: string,
    options: { readonly upToEpoch?: number; readonly reason?: string } = {},
  ): Promise<SessionStepCredentialRevokeSummary> {
    const matchingIds: StepCredentialLeaseId[] = []
    for (const [id, rec] of this.#records.entries()) {
      if (rec.revoked || rec.sessionId !== sessionId) continue
      if (options.upToEpoch !== undefined && rec.leaseEpoch > options.upToEpoch) continue
      matchingIds.push(id)
    }

    const reason = options.reason ?? 'lease_fenced'
    const outcomes = await Promise.all(matchingIds.map(id => this.revokeLease(id, reason)))
    let maxLatencyMs = 0
    let allWithinSla = true
    for (const outcome of outcomes) {
      if (outcome.latencyMs > maxLatencyMs) maxLatencyMs = outcome.latencyMs
      if (!outcome.withinSla) allWithinSla = false
    }

    return {
      sessionId,
      revokedCount: outcomes.length,
      maxLatencyMs,
      allWithinSla,
      outcomes,
    }
  }

  /**
   * List currently active (unrevoked, unexpired) step credential metadata records.
   * Secret values are never exposed by this inspection API.
   * @param sessionId - Optional session identifier filter.
   * @returns Snapshot of active {@link StepCredentialLease} metadata records.
   */
  listActive(sessionId?: string): readonly StepCredentialLease[] {
    const nowMs = this.#now()
    const out: StepCredentialLease[] = []
    for (const rec of this.#records.values()) {
      if (rec.revoked) continue
      if (nowMs >= rec.lease.expiresAtMs) continue
      if (sessionId !== undefined && rec.sessionId !== sessionId) continue
      out.push(rec.lease)
    }
    return out
  }
}
