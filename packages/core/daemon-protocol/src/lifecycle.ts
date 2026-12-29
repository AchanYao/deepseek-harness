/**
 * Ephemeral sandbox lifecycle (`SandboxProviderContract`, `EphemeralSandboxState`),
 * dual-mode session lease state machine (`SessionLeaseState`), immutable signed
 * `DaemonCapsuleManifest` self-upgrade contract, OS autostart specification, and
 * `dsh daemon doctor` diagnostic contracts.
 *
 * @module @deepseek-ai/dsh-daemon-protocol/lifecycle
 */

import { brandNumber, type BrandedNumber } from '@deepseek-ai/dsh-brand'
import type {
  DaemonArch,
  DaemonPlatform,
  Ed25519PublicKeyB64,
  Ed25519SignatureB64Url,
  MachineId,
  Sha256Hex,
} from './transport.ts'

/** Strictly positive monotonic destroy fence epoch (`>= 1`) for ephemeral cloud sandboxes. */
export type DestroyEpoch = BrandedNumber<'DestroyEpoch'>

/** Strictly monotonic non-negative lease epoch (`>= 0`) for dual-mode `runner` handoff. */
export type LeaseEpoch = BrandedNumber<'LeaseEpoch'>

/** Required log retention window for rotating `dshd` JSONL logs (7 days). */
export const DAEMON_LOG_RETENTION_DAYS = 7 as const

/** Default glibc `MALLOC_ARENA_MAX` cap applied to Linux `dshd` services. */
export const DAEMON_GLIBC_MALLOC_ARENA_MAX = 2 as const

/**
 * Zero-touch environment contract injected into ephemeral cloud sandboxes (E2B / Modal / Daytona / Docker / Fly).
 * `dshd run` reads and immediately scrubs `DSH_JOIN_TOKEN` from `process.env` before starting work.
 */
export interface EphemeralJoinEnv {
  /** Authoritative Cloud Hub HTTPS origin (or independent relay URL). */
  readonly DSH_HUB_URL: `https://${string}`
  /** 5-minute single-use Ed25519-signed ephemeral token (`dshj_v1_...`), scrubbed on boot. */
  readonly DSH_JOIN_TOKEN: `dshj_v1_${string}`
  /** Locked runtime mode prohibiting RPC mutation of ephemeral lifecycle settings. */
  readonly DSH_DAEMON_MODE: 'ephemeral'
  /** Container-local self-termination safeguard in seconds preventing orphaned billing VMs. */
  readonly DSH_IDLE_SHUTDOWN_SEC: `${number}`
  /** Optional comma-separated machine tags (e.g. `sandbox,linux,ephemeral`). */
  readonly DSH_MACHINE_TAGS?: string
}

/** Provider-assigned handle referencing one live ephemeral cloud sandbox instance. */
export interface SandboxProviderRef {
  /** Registered sandbox provider identifier (e.g. `docker`, `e2b`, `modal`, `daytona`, `fly`). */
  readonly providerId: string
  /** Provider-native container or VM instance identifier. */
  readonly instanceId: string
  /** Optional cloud region identifier. */
  readonly region?: string
}

/** Specification passed by Cloud Hub to a {@link SandboxProviderContract} to boot an ephemeral `dshd-lite` VM. */
export interface SandboxCreateSpec {
  /** Hub-preallocated machine identifier bound inside `joinEnv.DSH_JOIN_TOKEN`. */
  readonly machineId: MachineId
  /** Monotonic destroy fence epoch bound inside `joinEnv.DSH_JOIN_TOKEN`. */
  readonly destroyEpoch: DestroyEpoch
  /** Container or VM image reference carrying preinstalled `dshd-lite`. */
  readonly imageRef: string
  /** Zero-touch environment variables injected into the container PID 1. */
  readonly joinEnv: EphemeralJoinEnv
  /** Idle duration in milliseconds before pausing/sleeping to stop billing. */
  readonly idleSleepMs: number
  /** Hard lifetime cap in milliseconds before unconditional patch harvest and destruction. */
  readonly ttlMs: number
  /** Optional CPU allocation in millicores. */
  readonly cpuMillis?: number
  /** Optional memory limit in MiB. */
  readonly memoryMiB?: number
  /** Optional provider metadata labels. */
  readonly labels?: Readonly<Record<string, string>>
}

/**
 * Thin `SandboxProvider` extension contract mounted on Cloud Hub `ctx.daemonRegistry`.
 * Providers only manage VM lifecycle; all execution flows uniformly through `dshd`.
 */
export interface SandboxProviderContract {
  /** Stable unique provider identifier. */
  readonly providerId: string
  /** Whether this provider supports pause/resume for `idleSleep` cost savings. */
  readonly supportsPauseResume: boolean
  /** Provision and boot a new sandbox container/VM with the provided `EphemeralJoinEnv`. */
  create(spec: SandboxCreateSpec): Promise<SandboxProviderRef>
  /** Pause an idle sandbox without destroying its filesystem state. */
  pause?(ref: SandboxProviderRef, destroyEpoch: DestroyEpoch): Promise<void>
  /** Resume a previously paused sandbox instance. */
  resume?(ref: SandboxProviderRef, destroyEpoch: DestroyEpoch): Promise<void>
  /** Unconditionally destroy a sandbox instance fenced by `destroyEpoch`. */
  destroy(ref: SandboxProviderRef, destroyEpoch: DestroyEpoch): Promise<void>
  /** Inspect provider-side running/paused status for orphan reconciliation. */
  inspect(ref: SandboxProviderRef): Promise<{ readonly running: boolean; readonly paused: boolean }>
}

/**
 * Discriminated union tracking the full lifecycle of an ephemeral cloud sandbox.
 * Enforces `DestroyEpochMonotonicFence` and guarantees terminal archival with zero ghost hosts.
 */
export type EphemeralSandboxState =
  | {
    readonly state: 'provisioning'
    readonly machineId: MachineId
    readonly providerRef?: SandboxProviderRef
    readonly destroyEpoch: DestroyEpoch
    readonly idleSleepMs: number
    readonly ttlMs: number
    readonly createdAtMs: number
  }
  | {
    readonly state: 'online'
    readonly machineId: MachineId
    readonly providerRef: SandboxProviderRef
    readonly destroyEpoch: DestroyEpoch
    readonly idleSleepMs: number
    readonly ttlMs: number
    readonly lastActivityAtMs: number
    readonly expiresAtMs: number
  }
  | {
    readonly state: 'idle_sleeping'
    readonly machineId: MachineId
    readonly providerRef: SandboxProviderRef
    readonly destroyEpoch: DestroyEpoch
    readonly idleSleepMs: number
    readonly ttlMs: number
    readonly sleptAtMs: number
    readonly expiresAtMs: number
  }
  | {
    readonly state: 'harvesting'
    readonly machineId: MachineId
    readonly providerRef: SandboxProviderRef
    readonly destroyEpoch: DestroyEpoch
    readonly reason: 'idle_ttl' | 'task_complete' | 'manual_destroy' | 'preempted'
    readonly startedAtMs: number
  }
  | {
    readonly state: 'archived'
    readonly machineId: MachineId
    readonly providerRef?: SandboxProviderRef
    readonly destroyEpoch: DestroyEpoch
    readonly archivedAtMs: number
    readonly patchArtifactUri?: string
    readonly finalHeadSha?: string
  }

/** Short-lived Hub LLM proxy credential issued exclusively to an active `worker_leased` session. */
export interface LlmProxyLease {
  /** Unique LLM proxy lease token identifier (for millisecond-grade server-side revocation). */
  readonly leaseId: string
  /** Session identifier bound to this lease. */
  readonly sessionId: string
  /** Worker machine authorized to present this lease. */
  readonly machineId: MachineId
  /** Exact session `leaseEpoch` this credential is fenced to. */
  readonly leaseEpoch: LeaseEpoch
  /** Issuance timestamp in Unix milliseconds. */
  readonly issuedAtMs: number
  /** Expiration timestamp in Unix milliseconds. */
  readonly expiresAtMs: number
  /** Whether Cloud Hub has revoked this lease. */
  readonly revoked: boolean
}

/**
 * Discriminated union for Phase 4 dual-mode session ownership (`master_owned | handoff_pending | worker_leased | fencing`).
 * Enforces `SingleActiveWriter`, `MonotonicEpochStrict`, and `ActiveTokenRevocationBeforeReclaim`.
 */
export type SessionLeaseState =
  | {
    readonly state: 'master_owned'
    readonly sessionId: string
    readonly leaseEpoch: LeaseEpoch
    readonly lastSyncedWalSeq: number
  }
  | {
    readonly state: 'handoff_pending'
    readonly sessionId: string
    readonly targetMachineId: MachineId
    readonly pendingLeaseEpoch: LeaseEpoch
    readonly initiatedAtMs: number
    readonly deadlineMs: number
  }
  | {
    readonly state: 'worker_leased'
    readonly sessionId: string
    readonly ownerMachineId: MachineId
    readonly leaseEpoch: LeaseEpoch
    readonly llmProxyLease: LlmProxyLease
    readonly lastAckWalSeq: number
    readonly leasedAtMs: number
  }
  | {
    readonly state: 'fencing'
    readonly sessionId: string
    readonly fencedMachineId: MachineId
    readonly fencedLeaseEpoch: LeaseEpoch
    /** Must be populated before transitioning back to `master_owned` (`ActiveTokenRevocationBeforeReclaim`). */
    readonly tokenRevokedAtMs?: number
    readonly reason: 'normal_return' | 'heartbeat_timeout' | 'machine_revoked' | 'operator_reclaim'
    readonly fencingStartedAtMs: number
  }

/** Atomic daemon self-upgrade scheduling policy. */
export type DaemonUpgradePolicy = 'when-idle' | 'immediate' | 'manual' | 'disabled'

/** Mandatory failure-handling strategy on post-switch health probe failure. */
export type DaemonUpgradeRollbackPolicy = 'rollback-stop'

/**
 * Signed release manifest for immutable `dshd` Worker capsules managed by a fixed watchdog shell.
 * Guarantees SHA-256 + Ed25519 verification, `when-idle` / `rollback-stop`, no silent downgrade,
 * and zero disruption to the detached `dshd-pty` v10 process pool.
 */
export interface DaemonCapsuleManifest {
  /** Manifest schema version. */
  readonly schemaVersion: 1
  /** Target capsule semantic version (e.g. `0.4.1`). */
  readonly version: string
  /** Release distribution channel. */
  readonly channel: 'stable' | 'beta' | 'nightly'
  /** Minimum wire protocol version compatible with this capsule. */
  readonly minSupportedProtocol: number
  /** Fixed watchdog shell version required to supervise this immutable capsule. */
  readonly watchdogShellVersion: string
  /** Target host OS platform. */
  readonly platform: DaemonPlatform
  /** Target CPU architecture. */
  readonly arch: DaemonArch
  /** Binary build flavor (`full` for personal machines, `lite` for headless cloud sandboxes). */
  readonly flavor: 'full' | 'lite'
  /** HTTPS download URL for the immutable worker capsule artifact. */
  readonly capsuleUrl: `https://${string}`
  /** Lowercase 64-character SHA-256 checksum of the capsule archive. */
  readonly capsuleSha256Hex: Sha256Hex
  /** Exact artifact size in bytes. */
  readonly capsuleSizeBytes: number
  /** Ed25519 release signature over the canonical manifest digest. */
  readonly releaseSignatureB64Url: Ed25519SignatureB64Url
  /** Pinned release-signing Ed25519 public key. */
  readonly releaseSignerPubB64: Ed25519PublicKeyB64
  /** Detached `dshd-pty` process pool version preserved across `dshd-core` restarts. */
  readonly detachedPtyPoolVersion: 10
  /** Structural prohibition against silent downgrades. */
  readonly allowSilentDowngrade: false
  /** Scheduled switch policy (`when-idle` default for persistent nodes). */
  readonly upgradePolicy: DaemonUpgradePolicy
  /** Failed health probe triggers rollback and halts retry loops (`rollback-stop`). */
  readonly rollbackPolicy: DaemonUpgradeRollbackPolicy
  /** Release publication timestamp in Unix milliseconds. */
  readonly publishedAtMs: number
}

/** Discriminated state machine for watchdog-managed atomic capsule self-upgrades. */
export type DaemonUpgradeState =
  | { readonly phase: 'idle'; readonly activeVersion: string }
  | { readonly phase: 'downloading'; readonly activeVersion: string; readonly targetVersion: string }
  | { readonly phase: 'verifying'; readonly activeVersion: string; readonly targetVersion: string }
  | {
    readonly phase: 'waiting_idle'
    readonly activeVersion: string
    readonly stagedVersion: string
    readonly activeTurns: number
    readonly activeJobs: number
  }
  | { readonly phase: 'switching'; readonly fromVersion: string; readonly toVersion: string; readonly startedAtMs: number }
  | {
    readonly phase: 'rolled_back_stopped'
    readonly restoredVersion: string
    readonly failedVersion: string
    readonly reason: string
    readonly rolledBackAtMs: number
  }

/** Native OS user-service manager targeted by `dsh daemon install`. */
export type DaemonAutostartManager =
  | 'launchctl_bootstrap_gui'
  | 'systemd_user'
  | 'windows_scheduled_task'

/**
 * Cross-platform OS autostart and process-hygiene contract for `dshd`.
 * Enforces `publishOwnedFile(O_EXCL)`, `sha256(dir)` profile isolation, modern `launchctl bootstrap gui/$(id -u)`
 * / `systemd --user`, glibc malloc arena cap, 7-day rotating logs, and zero pairing tokens in unit files.
 */
export interface DaemonAutostartSpec {
  /** Native OS service manager (`launchctl bootstrap gui/$(id -u)` on macOS, `systemd --user` on Linux). */
  readonly manager: DaemonAutostartManager
  /** Atomic file creation strategy preventing overwrite of user-edited service definitions. */
  readonly publishStrategy: 'publish_owned_file_o_excl'
  /** `sha256(dataDir)` profile isolation hash scoped into service labels and unit filenames. */
  readonly profileIsolationHash: Sha256Hex
  /** Linux glibc `MALLOC_ARENA_MAX` cap mitigating RSS fragmentation. */
  readonly glibcMallocArenaMax: number
  /** Rotating JSONL log retention window in days (`7`). */
  readonly logRetentionDays: typeof DAEMON_LOG_RETENTION_DAYS
  /** Structural invariant: pairing tokens MUST NEVER be persisted into plist/systemd unit files. */
  readonly embedPairingTokenInUnitFile: false
  /** Whether Linux `loginctl enable-linger` is required/enabled for headless user sessions. */
  readonly systemdLingerEnabled?: boolean
}

/** Individual diagnostic check item emitted by `dsh daemon doctor`. */
export interface DaemonDoctorCheck {
  /** Stable diagnostic check identifier (e.g. `watchdog.signature`, `ipc.permissions`, `systemd.linger`). */
  readonly id: string
  /** Severity outcome. */
  readonly status: 'ok' | 'warn' | 'fail'
  /** Concise human-readable finding. */
  readonly message: string
  /** Optional concrete remediation command or hint. */
  readonly remediation?: string
}

/** Structured diagnostic report emitted by `dsh daemon doctor`. */
export interface DaemonDoctorReport {
  /** Overall health summary (`fail` if any check fails, `warn` if any warns, else `ok`). */
  readonly overall: 'ok' | 'warn' | 'fail'
  /** Timestamp (Unix ms) when diagnostics completed. */
  readonly checkedAtMs: number
  /** Ordered list of diagnostic check outcomes. */
  readonly checks: readonly DaemonDoctorCheck[]
}

/** Result of evaluating a candidate capsule upgrade against the running daemon version. */
export type UpgradeEligibilityResult =
  | { readonly allowed: true; readonly fromVersion: string; readonly toVersion: string }
  | { readonly allowed: false; readonly reason: 'invalid_semver' | 'same_version' | 'downgrade_forbidden' }

const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/u

interface ParsedSemver {
  readonly major: number
  readonly minor: number
  readonly patch: number
  readonly prerelease: string | undefined
}

function parseSemver(version: string): ParsedSemver | null {
  const match = SEMVER_RE.exec(version)
  if (match === null) return null
  const majorStr = match[1]
  const minorStr = match[2]
  const patchStr = match[3]
  if (majorStr === undefined || minorStr === undefined || patchStr === undefined) return null
  const major = Number.parseInt(majorStr, 10)
  const minor = Number.parseInt(minorStr, 10)
  const patch = Number.parseInt(patchStr, 10)
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) return null
  return { major, minor, patch, prerelease: match[4] }
}

function compareSemver(left: ParsedSemver, right: ParsedSemver): -1 | 0 | 1 {
  if (left.major !== right.major) return left.major < right.major ? -1 : 1
  if (left.minor !== right.minor) return left.minor < right.minor ? -1 : 1
  if (left.patch !== right.patch) return left.patch < right.patch ? -1 : 1
  if (left.prerelease === right.prerelease) return 0
  if (left.prerelease === undefined) return 1
  if (right.prerelease === undefined) return -1
  return left.prerelease < right.prerelease ? -1 : 1
}

/**
 * Validate and brand a strictly positive safe integer as a `DestroyEpoch`.
 * @param value - Candidate destroy epoch number (`>= 1`).
 * @returns Branded `DestroyEpoch`, or `null` when invalid.
 */
export function parseDestroyEpoch(value: number): DestroyEpoch | null {
  if (!Number.isSafeInteger(value) || value < 1) return null
  return brandNumber<DestroyEpoch>(value)
}

/**
 * Validate and brand a non-negative safe integer as a `LeaseEpoch`.
 * @param value - Candidate lease epoch number (`>= 0`).
 * @returns Branded `LeaseEpoch`, or `null` when invalid.
 */
export function parseLeaseEpoch(value: number): LeaseEpoch | null {
  if (!Number.isSafeInteger(value) || value < 0) return null
  return brandNumber<LeaseEpoch>(value)
}

/**
 * Check whether an ephemeral sandbox join request's `destroyEpoch` matches the live
 * Hub fence (`DestroyEpochMonotonicFence`). Stale epochs are rejected with `4409`.
 * @param expectedEpoch - Current authoritative `DestroyEpoch` on Cloud Hub.
 * @param incomingEpoch - `destroyEpoch` carried by the connecting ephemeral daemon.
 * @returns `true` only when `incomingEpoch === expectedEpoch`.
 */
export function isDestroyEpochFresh(expectedEpoch: DestroyEpoch, incomingEpoch: number): boolean {
  return Number.isSafeInteger(incomingEpoch) && incomingEpoch === expectedEpoch
}

/**
 * Pure deterministic upgrade eligibility check enforcing no silent downgrades.
 * @param currentVersion - Currently running `dshd` semantic version.
 * @param manifest - Verified target {@link DaemonCapsuleManifest}.
 * @returns Whether upgrading from `currentVersion` to `manifest.version` is permitted.
 */
export function evaluateCapsuleUpgradeEligibility(
  currentVersion: string,
  manifest: Pick<DaemonCapsuleManifest, 'version'>,
): UpgradeEligibilityResult {
  const current = parseSemver(currentVersion)
  const target = parseSemver(manifest.version)
  if (current === null || target === null) {
    return { allowed: false, reason: 'invalid_semver' }
  }
  const cmp = compareSemver(current, target)
  if (cmp === 0) return { allowed: false, reason: 'same_version' }
  if (cmp > 0) return { allowed: false, reason: 'downgrade_forbidden' }
  return { allowed: true, fromVersion: currentVersion, toVersion: manifest.version }
}
