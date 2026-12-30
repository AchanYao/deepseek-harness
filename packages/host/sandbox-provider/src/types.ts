/**
 * Core lifecycle, archive-barrier, adapter, and daemon-registry seam types
 * for `@deepseek-ai/dsh-sandbox-provider`.
 *
 * Aligns directly with `EphemeralSandboxLifecycle.tla` and `@deepseek-ai/dsh-daemon-protocol`.
 *
 * @module @deepseek-ai/dsh-sandbox-provider/types
 */

import type {
  CoreDisposer,
  DaemonPermission,
  DestroyEpoch,
  EphemeralJoinEnv,
  EphemeralSandboxState,
  MachineId,
  MachineNode,
  PairingTokenId,
  SandboxProviderContract,
  SandboxProviderRef,
  Sha256Hex,
} from '@deepseek-ai/dsh-daemon-protocol'
import type {
  IssueStorePairingTokenInput,
  StoreIssuedPairingToken,
} from '@deepseek-ai/dsh-daemon-registry'

/** Alias matching the protocol `SandboxProviderContract` seam. */
export type SandboxProvider = SandboxProviderContract

/**
 * Manager lifecycle states aligned to `EphemeralSandboxLifecycle.tla`:
 * `provisioning` -> `running` <-> `sleeping` -> `archiving` -> `destroyed`.
 */
export type SandboxLifecycleState =
  | 'provisioning'
  | 'running'
  | 'sleeping'
  | 'archiving'
  | 'destroyed'

/** Ephemeral join token state tracked per sandbox (TLA+ `NoTokenReuseAfterDestroy`). */
export type EphemeralTokenState = 'issued' | 'consumed' | 'expired' | 'invalidated'

/** Underlying cloud VM / container billing state tracked per sandbox. */
export type SandboxVmStatus = 'running' | 'paused' | 'destroyed'

/** Trigger reason recorded when entering the `archiving` -> `destroyed` teardown barrier. */
export type SandboxDestroyReason = 'idle_ttl' | 'task_complete' | 'manual_destroy' | 'preempted'

/** Result returned by a patch export callback or adapter during the pre-destroy archive barrier. */
export interface ExportedSandboxPatch {
  /** Unified git diff patch text (empty string when workspace has no uncommitted diffs). */
  readonly patch: string
  /** Optional git HEAD commit SHA captured at harvest time. */
  readonly headSha?: string | null
  /** Optional workspace path harvested. */
  readonly workspacePath?: string
}

/** Durable archive artifact written to Hub storage BEFORE underlying sandbox destruction. */
export interface SandboxPatchArchive {
  /** Sandbox identifier. */
  readonly sandboxId: string
  /** Preallocated ephemeral machine identifier. */
  readonly machineId: MachineId
  /** Monotonic destroy fence epoch assigned when teardown began. */
  readonly destroyEpoch: DestroyEpoch
  /** Absolute path to the persisted `.patch` file on Hub storage. */
  readonly patchFilePath: string
  /** Absolute path to the JSON metadata sidecar file on Hub storage. */
  readonly metadataFilePath: string
  /** Lowercase 64-char SHA-256 hex digest of the persisted `.patch` bytes. */
  readonly sha256Hex: Sha256Hex
  /** Size in bytes of the persisted `.patch` artifact. */
  readonly sizeBytes: number
  /** Whether uncommitted workspace changes were present. */
  readonly hasDirtyChanges: boolean
  /** Optional git HEAD SHA observed when harvesting. */
  readonly headSha?: string | null
  /** Teardown trigger reason. */
  readonly reason: SandboxDestroyReason
  /** Unix millisecond timestamp when the archive barrier completed. */
  readonly archivedAtMs: number
  /** Unix millisecond timestamp after which this archive artifact may be pruned. */
  readonly expiresAtMs: number
}

/**
 * Extended provider adapter contract building on {@link SandboxProviderContract}.
 * All adapters manage ONLY container/VM lifecycle and inject `DSH_JOIN_TOKEN`
 * so every sandbox joins Cloud Hub uniformly as a paired `dshd` node.
 */
export interface SandboxProviderAdapter extends SandboxProviderContract {
  /** Optional availability probe (e.g. `docker info` or API key check). */
  isAvailable?(): Promise<boolean>
  /** Convenience alias matching `pause` for `idleSleep` hibernation by instance ID. */
  sleep?(providerInstanceId: string, destroyEpoch?: DestroyEpoch): Promise<void>
  /** Convenience alias matching `resume` for waking an idle sandbox by instance ID. */
  wake?(providerInstanceId: string, destroyEpoch?: DestroyEpoch): Promise<void>
  /** Optional adapter-local fallback for exporting a workspace diff patch before teardown. */
  exportPatch?(ref: SandboxProviderRef): Promise<ExportedSandboxPatch | null>
}

/**
 * Minimal Cloud Hub daemon-registry surface consumed by {@link EphemeralSandboxManager}.
 * Satisfied directly by both `DaemonBroker` and `CordisDaemonRegistryService`.
 */
export interface SandboxDaemonRegistryBackend {
  /** Issue a Hub-signed pairing token (specifically `kind: 'ephemeral'` with 5-minute TTL). */
  issuePairingToken(
    input: Omit<Extract<IssueStorePairingTokenInput, { readonly kind: 'ephemeral' }>, 'hubUrl'> & {
      readonly hubUrl?: string
    },
  ): StoreIssuedPairingToken
  /** Return the current Hub origin URL if configured. */
  getHubUrl?(): string
  /** Look up one registered machine node by `MachineId`. */
  getMachine(machineId: MachineId): MachineNode | undefined
  /** Invoke an Execution World RPC (e.g. `worktree.diffPatch` / `git.diff`) on an online daemon. */
  invoke?(
    machineId: MachineId,
    method: string,
    params: Readonly<Record<string, unknown>>,
    opts?: { readonly timeoutMs?: number },
  ): Promise<unknown>
  /** Register a thin {@link SandboxProviderContract} on the registry. */
  registerSandboxProvider?(provider: SandboxProviderContract): CoreDisposer
  /** Revoke a paired machine and optionally tombstone its `destroyEpoch`. */
  revokeMachine(machineId: MachineId, reason?: string, destroyEpoch?: number): Promise<void>
  /** Optional direct tombstone hook when provided by a custom registry implementation. */
  recordDestroyEpoch?(machineId: MachineId, destroyEpoch: number): void
  /** Optional underlying `DaemonRegistryStore` handle for token revocation and epoch tombstoning. */
  readonly store?: {
    revokeToken(tokenId: string): boolean
    recordDestroyEpochTombstone(machineId: MachineId, destroyEpoch: number): void
    getDestroyEpochTombstone(machineId: MachineId): number | undefined
  }
}

/** Custom patch export callback invoked during the pre-destroy archive barrier. */
export type SandboxPatchExporter = (
  record: Readonly<SandboxInstanceRecord>,
) => Promise<ExportedSandboxPatch | null>

/** Full immutable snapshot of an ephemeral sandbox managed by {@link EphemeralSandboxManager}. */
export interface SandboxInstanceRecord {
  /** Unique manager-assigned sandbox identifier (`sbx_<hex>`). */
  readonly sandboxId: string
  /** Hub-preallocated ephemeral machine identifier (`mch_<id>`). */
  readonly machineId: MachineId
  /** Provider adapter identifier (e.g. `docker`, `computesdk`, `e2b`, `local-process`). */
  readonly providerId: string
  /** Provider-native container / VM / process reference once spawned. */
  readonly providerRef?: SandboxProviderRef
  /** Current lifecycle state (`provisioning | running | sleeping | archiving | destroyed`). */
  readonly state: SandboxLifecycleState
  /** Underlying VM / container billing state (`running | paused | destroyed`). */
  readonly vmStatus: SandboxVmStatus
  /** Whether this sandbox should appear in the Cloud Hub active machines sidebar. */
  readonly inActiveSidebar: boolean
  /** Current monotonic destroy fence epoch (`>= 1`). */
  readonly destroyEpoch: DestroyEpoch
  /** Previous destroy epoch (strictly `<= destroyEpoch`, invariant `DestroyEpochMonotonicFence`). */
  readonly prevDestroyEpoch: DestroyEpoch
  /** Destroy epoch passed to the provider `destroy()` call once teardown reaches provider destroy. */
  readonly providerDestroyEpoch?: DestroyEpoch
  /** Single-use 5-minute ephemeral join token ID. */
  readonly joinTokenId: PairingTokenId
  /** Ephemeral join token consumption / invalidation state. */
  readonly tokenState: EphemeralTokenState
  /** Total times the ephemeral join token was consumed (invariant `<= 1`). */
  readonly tokenConsumeCount: number
  /** Container / VM image or template reference. */
  readonly imageRef: string
  /** Remote workspace path inside the sandbox used during patch harvest. */
  readonly workspacePath: string
  /** Idle duration in milliseconds before automatic `idleSleep`. */
  readonly idleSleepMs: number
  /** Hard sandbox lifetime cap in milliseconds before unconditional archive + destroy. */
  readonly ttlMs: number
  /** Unix ms creation timestamp. */
  readonly createdAtMs: number
  /** Unix ms timestamp of the latest recorded activity. */
  readonly lastActivityAtMs: number
  /** Unix ms timestamp when hard TTL expires. */
  readonly expiresAtMs: number
  /** Unix ms timestamp when sandbox entered `sleeping`, if currently sleeping. */
  readonly sleptAtMs?: number
  /** Unix ms timestamp when archive + destroy completed, if terminal. */
  readonly destroyedAtMs?: number
  /** Number of times this sandbox woke from `sleeping` back to `running`. */
  readonly wakeCount: number
  /** Active in-memory step-scoped external credential lease IDs (never persisted to disk). */
  readonly activeLeaseIds: readonly string[]
  /** Cumulative count of step-scoped leases issued for this sandbox. */
  readonly leasesIssued: number
  /** Cumulative count of step-scoped leases revoked for this sandbox. */
  readonly leasesRevoked: number
  /** Whether the pre-destroy archive barrier has completed. */
  readonly archiveBarrierDone: boolean
  /** Durable `.patch` archive record once the archive barrier completes. */
  readonly archive?: SandboxPatchArchive
  /** Terminal destroy trigger reason once teardown starts. */
  readonly destroyReason?: SandboxDestroyReason
  /** Optional provider metadata labels. */
  readonly labels?: Readonly<Record<string, string>>
}

/** Input specification for spawning a new ephemeral sandbox via {@link EphemeralSandboxManager.createSandbox}. */
export interface EphemeralSandboxSpec {
  /** Provider adapter ID (defaults to manager's `defaultProviderId`). */
  readonly providerId?: string
  /** Container image or cloud template reference carrying `dshd-lite`. */
  readonly imageRef?: string
  /** Optional explicit preallocated `MachineId` (auto-generated `mch_sbx_<hex>` when omitted). */
  readonly machineId?: MachineId
  /** Optional explicit Hub origin URL override. */
  readonly hubUrl?: string
  /** Remote workspace directory harvested during archive barrier (default `/workspace`). */
  readonly workspacePath?: string
  /** Idle timeout in milliseconds before automatic `idleSleep` (default `300_000`). */
  readonly idleSleepMs?: number
  /** Hard lifetime TTL in milliseconds before archive + destroy (default `3_600_000`). */
  readonly ttlMs?: number
  /** Optional CPU allocation in millicores. */
  readonly cpuMillis?: number
  /** Optional memory limit in MiB. */
  readonly memoryMiB?: number
  /** Machine routing tags injected via `DSH_MACHINE_TAGS`. */
  readonly tags?: readonly string[]
  /** Permission ceiling embedded in the 5-minute ephemeral `DSH_JOIN_TOKEN`. */
  readonly permissionCeiling?: readonly DaemonPermission[]
  /** Optional metadata labels passed to the provider adapter. */
  readonly labels?: Readonly<Record<string, string>>
  /** Optional per-sandbox patch exporter callback override. */
  readonly exportPatch?: SandboxPatchExporter
}

/** Event emitted on every committed sandbox lifecycle transition. */
export interface SandboxLifecycleEvent {
  /** Sandbox identifier. */
  readonly sandboxId: string
  /** Ephemeral machine identifier. */
  readonly machineId: MachineId
  /** Previous lifecycle state (`null` on initial creation). */
  readonly previousState: SandboxLifecycleState | null
  /** New committed lifecycle state. */
  readonly state: SandboxLifecycleState
  /** Current monotonic destroy epoch. */
  readonly destroyEpoch: DestroyEpoch
  /** Event timestamp in Unix milliseconds. */
  readonly timestampMs: number
  /** Optional archive record when transitioning out of `archiving`. */
  readonly archive?: SandboxPatchArchive
}

/** Outcome of validating a join or reconnect attempt against the monotonic `destroyEpoch` fence. */
export type SandboxJoinValidationResult =
  | { readonly ok: true; readonly sandboxId: string; readonly machineId: MachineId; readonly destroyEpoch: DestroyEpoch }
  | {
    readonly ok: false
    readonly code: 'DESTROY_EPOCH_STALE' | 'TOKEN_EXPIRED' | 'TOKEN_REUSED' | 'SANDBOX_NOT_FOUND'
    readonly message: string
    readonly expectedEpoch?: DestroyEpoch
    readonly tombstoneEpoch?: number
  }

/**
 * Convert an internal {@link SandboxInstanceRecord} into the canonical
 * `@deepseek-ai/dsh-daemon-protocol` {@link EphemeralSandboxState} union.
 * @param record - Managed sandbox snapshot.
 * @returns Protocol-level {@link EphemeralSandboxState}.
 */
export function toProtocolSandboxState(record: SandboxInstanceRecord): EphemeralSandboxState {
  if (record.state === 'provisioning') {
    return {
      state: 'provisioning',
      machineId: record.machineId,
      ...(record.providerRef !== undefined ? { providerRef: record.providerRef } : {}),
      destroyEpoch: record.destroyEpoch,
      idleSleepMs: record.idleSleepMs,
      ttlMs: record.ttlMs,
      createdAtMs: record.createdAtMs,
    }
  }
  if (record.state === 'running' && record.providerRef !== undefined) {
    return {
      state: 'online',
      machineId: record.machineId,
      providerRef: record.providerRef,
      destroyEpoch: record.destroyEpoch,
      idleSleepMs: record.idleSleepMs,
      ttlMs: record.ttlMs,
      lastActivityAtMs: record.lastActivityAtMs,
      expiresAtMs: record.expiresAtMs,
    }
  }
  if (record.state === 'sleeping' && record.providerRef !== undefined) {
    return {
      state: 'idle_sleeping',
      machineId: record.machineId,
      providerRef: record.providerRef,
      destroyEpoch: record.destroyEpoch,
      idleSleepMs: record.idleSleepMs,
      ttlMs: record.ttlMs,
      sleptAtMs: record.sleptAtMs ?? record.lastActivityAtMs,
      expiresAtMs: record.expiresAtMs,
    }
  }
  if (record.state === 'archiving' && record.providerRef !== undefined) {
    return {
      state: 'harvesting',
      machineId: record.machineId,
      providerRef: record.providerRef,
      destroyEpoch: record.destroyEpoch,
      reason: record.destroyReason ?? 'manual_destroy',
      startedAtMs: record.destroyedAtMs ?? Date.now(),
    }
  }
  return {
    state: 'archived',
    machineId: record.machineId,
    ...(record.providerRef !== undefined ? { providerRef: record.providerRef } : {}),
    destroyEpoch: record.destroyEpoch,
    archivedAtMs: record.archive?.archivedAtMs ?? record.destroyedAtMs ?? Date.now(),
    ...(record.archive !== undefined ? { patchArtifactUri: `file://${record.archive.patchFilePath}` } : {}),
    ...(record.archive?.headSha !== undefined && record.archive.headSha !== null
      ? { finalHeadSha: record.archive.headSha }
      : {}),
  }
}

/**
 * Helper converting an {@link EphemeralJoinEnv} (plus optional local loopback URL override)
 * into a clean string environment dictionary for provider spawn calls.
 * Contains ONLY ephemeral join variables — never parent host secrets.
 * @param joinEnv - Structured {@link EphemeralJoinEnv}.
 * @param overrideHubUrl - Optional explicit Hub URL override (e.g. local loopback `http://127.0.0.1:<port>`).
 * @returns Clean environment key-value map.
 */
export function buildEphemeralEnvMap(
  joinEnv: EphemeralJoinEnv,
  overrideHubUrl?: string,
): Readonly<Record<string, string>> {
  return {
    DSH_HUB_URL: overrideHubUrl ?? joinEnv.DSH_HUB_URL,
    DSH_JOIN_TOKEN: joinEnv.DSH_JOIN_TOKEN,
    DSH_DAEMON_MODE: joinEnv.DSH_DAEMON_MODE,
    DSH_IDLE_SHUTDOWN_SEC: joinEnv.DSH_IDLE_SHUTDOWN_SEC,
    ...(joinEnv.DSH_MACHINE_TAGS !== undefined ? { DSH_MACHINE_TAGS: joinEnv.DSH_MACHINE_TAGS } : {}),
  }
}
