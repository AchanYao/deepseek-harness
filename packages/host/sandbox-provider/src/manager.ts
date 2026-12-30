/**
 * Ephemeral sandbox lifecycle manager (`EphemeralSandboxManager`) implementing the
 * `@deepseek-ai/dsh-daemon-protocol` {@link SandboxProviderContract} seam with exact
 * alignment to `EphemeralSandboxLifecycle.tla`:
 * - States: `provisioning` -> `running` <-> `sleeping` (`idleSleep`) -> `archiving` -> `destroyed`
 * - Zero-touch ephemeral join via 5-minute single-use `DSH_JOIN_TOKEN` (no baked secrets)
 * - In-memory step-scoped external credential leases revoked before teardown
 * - Mandatory pre-destroy `.patch` archive barrier with SHA-256 digest & TTL
 * - Monotonic `destroyEpoch` fence & Hub tombstone rejecting stale joins with `DESTROY_EPOCH_STALE`
 *
 * @module @deepseek-ai/dsh-sandbox-provider/manager
 */

import { randomBytes } from 'node:crypto'
import { existsSync } from 'node:fs'
import { chmod, mkdir, readdir, rename, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { brandString } from '@deepseek-ai/dsh-brand'
import {
  assertSafeHubOrigin,
  isDestroyEpochFresh,
  PAIRING_TOKEN_TTL_MS,
  parseDestroyEpoch,
  sha256Hex,
  type CoreDisposer,
  type DestroyEpoch,
  type EphemeralJoinEnv,
  type MachineId,
  type PairingTokenId,
  type SandboxCreateSpec,
  type SandboxProviderContract,
  type SandboxProviderRef,
} from '@deepseek-ai/dsh-daemon-protocol'
import { SANDBOX_PROVIDER_ERROR_CODES, SandboxProviderError } from './errors.ts'
import type {
  EphemeralSandboxSpec,
  EphemeralTokenState,
  ExportedSandboxPatch,
  SandboxDaemonRegistryBackend,
  SandboxDestroyReason,
  SandboxInstanceRecord,
  SandboxJoinValidationResult,
  SandboxLifecycleEvent,
  SandboxLifecycleState,
  SandboxPatchArchive,
  SandboxPatchExporter,
  SandboxProviderAdapter,
  SandboxVmStatus,
} from './types.ts'

/** Default ephemeral sandbox idle sleep threshold (5 minutes). */
export const DEFAULT_SANDBOX_IDLE_SLEEP_MS = 300_000 as const

/** Default ephemeral sandbox hard TTL before archive + destroy (1 hour). */
export const DEFAULT_SANDBOX_TTL_MS = 3_600_000 as const

/** Default `.patch` archive retention TTL on Cloud Hub storage (7 days). */
export const DEFAULT_ARCHIVE_TTL_MS = 7 * 24 * 60 * 60 * 1_000

/** Default ephemeral container image reference carrying `dshd-lite`. */
export const DEFAULT_SANDBOX_IMAGE_REF = 'dsh-dshd-lite:latest' as const

/** Default workspace root path inside an ephemeral sandbox. */
export const DEFAULT_SANDBOX_WORKSPACE_PATH = '/workspace' as const

/** Configuration options for {@link EphemeralSandboxManager}. */
export interface EphemeralSandboxManagerOptions {
  /** Cloud Hub daemon registry / broker used for 5m `DSH_JOIN_TOKEN` issuance, RPC harvest, and epoch tombstones. */
  readonly daemonRegistry: SandboxDaemonRegistryBackend
  /** Default Hub origin URL embedded into ephemeral join tokens when `daemonRegistry.getHubUrl()` is unset. */
  readonly hubUrl?: string
  /** Directory storing pre-destroy `.patch` archives and JSON metadata sidecars (`0700`). */
  readonly archiveDir?: string
  /** Retention TTL for persisted `.patch` archives in milliseconds (default 7 days). */
  readonly archiveTtlMs?: number
  /** Default provider adapter ID used when `createSandbox()` omits `providerId`. */
  readonly defaultProviderId?: string
  /** Initial provider adapters to register immediately. */
  readonly adapters?: readonly SandboxProviderAdapter[]
  /** Default idle sleep threshold in milliseconds (default `300_000`). */
  readonly defaultIdleSleepMs?: number
  /** Default hard sandbox TTL in milliseconds (default `3_600_000`). */
  readonly defaultTtlMs?: number
  /** Bounded retries when a cloud provider `destroy()` call encounters transient failures (default `2`). */
  readonly maxDestroyRetries?: number
  /** Delay between transient destroy retries in milliseconds (default `250`). */
  readonly destroyRetryDelayMs?: number
  /** Timeout for remote `worktree.diffPatch` / `git.diff` harvest RPCs in milliseconds (default `15_000`). */
  readonly archiveRpcTimeoutMs?: number
  /** Optional custom patch exporter invoked during the pre-destroy archive barrier. */
  readonly patchExporter?: SandboxPatchExporter
  /** Optional hook invoked whenever an active step-scoped credential lease is revoked on teardown. */
  readonly onRevokeLease?: (sandboxId: string, leaseId: string) => Promise<void> | void
  /** Whether to allow loopback `http://127.0.0.1` Hub URLs for local E2E testing (default `true`). */
  readonly allowLoopbackHubUrl?: boolean
  /** Optional injectable wall-clock source for deterministic testing (default `Date.now`). */
  readonly now?: () => number
}

interface MutableSandboxEntry {
  readonly sandboxId: string
  readonly machineId: MachineId
  readonly providerId: string
  providerRef: SandboxProviderRef | undefined
  state: SandboxLifecycleState
  vmStatus: SandboxVmStatus
  inActiveSidebar: boolean
  destroyEpoch: DestroyEpoch
  prevDestroyEpoch: DestroyEpoch
  providerDestroyEpoch: DestroyEpoch | undefined
  readonly joinTokenId: PairingTokenId
  readonly joinTokenExpiresAtMs: number
  tokenState: EphemeralTokenState
  tokenConsumeCount: number
  readonly imageRef: string
  readonly workspacePath: string
  readonly idleSleepMs: number
  readonly ttlMs: number
  readonly createdAtMs: number
  lastActivityAtMs: number
  readonly expiresAtMs: number
  sleptAtMs: number | undefined
  destroyedAtMs: number | undefined
  wakeCount: number
  readonly activeLeases: Set<string>
  leasesIssued: number
  leasesRevoked: number
  archiveBarrierDone: boolean
  archive: SandboxPatchArchive | undefined
  destroyReason: SandboxDestroyReason | undefined
  readonly labels: Readonly<Record<string, string>> | undefined
  readonly exportPatch: SandboxPatchExporter | undefined
  teardownPromise: Promise<SandboxInstanceRecord> | undefined
}

function requireDestroyEpoch(value: number): DestroyEpoch {
  const parsed = parseDestroyEpoch(value)
  if (parsed === null) {
    throw new SandboxProviderError(
      SANDBOX_PROVIDER_ERROR_CODES.INVALID_CONFIGURATION,
      `Invalid destroyEpoch value: ${value}.`,
    )
  }
  return parsed
}

function toSnapshot(entry: MutableSandboxEntry): SandboxInstanceRecord {
  return {
    sandboxId: entry.sandboxId,
    machineId: entry.machineId,
    providerId: entry.providerId,
    ...(entry.providerRef !== undefined ? { providerRef: entry.providerRef } : {}),
    state: entry.state,
    vmStatus: entry.vmStatus,
    inActiveSidebar: entry.inActiveSidebar,
    destroyEpoch: entry.destroyEpoch,
    prevDestroyEpoch: entry.prevDestroyEpoch,
    ...(entry.providerDestroyEpoch !== undefined ? { providerDestroyEpoch: entry.providerDestroyEpoch } : {}),
    joinTokenId: entry.joinTokenId,
    tokenState: entry.tokenState,
    tokenConsumeCount: entry.tokenConsumeCount,
    imageRef: entry.imageRef,
    workspacePath: entry.workspacePath,
    idleSleepMs: entry.idleSleepMs,
    ttlMs: entry.ttlMs,
    createdAtMs: entry.createdAtMs,
    lastActivityAtMs: entry.lastActivityAtMs,
    expiresAtMs: entry.expiresAtMs,
    ...(entry.sleptAtMs !== undefined ? { sleptAtMs: entry.sleptAtMs } : {}),
    ...(entry.destroyedAtMs !== undefined ? { destroyedAtMs: entry.destroyedAtMs } : {}),
    wakeCount: entry.wakeCount,
    activeLeaseIds: [...entry.activeLeases],
    leasesIssued: entry.leasesIssued,
    leasesRevoked: entry.leasesRevoked,
    archiveBarrierDone: entry.archiveBarrierDone,
    ...(entry.archive !== undefined ? { archive: entry.archive } : {}),
    ...(entry.destroyReason !== undefined ? { destroyReason: entry.destroyReason } : {}),
    ...(entry.labels !== undefined ? { labels: entry.labels } : {}),
  }
}

async function writeAtomicPrivateFile(filePath: string, content: string | Buffer): Promise<void> {
  const tmpPath = `${filePath}.${randomBytes(6).toString('hex')}.tmp`
  await writeFile(tmpPath, content, { mode: 0o600 })
  await chmod(tmpPath, 0o600)
  await rename(tmpPath, filePath)
}

function extractPatchFromRpcResult(value: unknown, workspacePath: string): ExportedSandboxPatch | null {
  if (typeof value === 'string') {
    return { patch: value, headSha: null, workspacePath }
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return null
  }
  const rec = value as Record<string, unknown>
  const patchVal = rec['patch'] ?? rec['diff'] ?? rec['stdout']
  if (typeof patchVal !== 'string') return null
  const headVal = rec['headSha']
  return {
    patch: patchVal,
    headSha: typeof headVal === 'string' ? headVal : null,
    workspacePath,
  }
}

function assertPreDestroyInvariants(entry: MutableSandboxEntry): void {
  if (!entry.archiveBarrierDone || entry.activeLeases.size !== 0) {
    throw new SandboxProviderError(
      SANDBOX_PROVIDER_ERROR_CODES.ARCHIVE_BARRIER_FAILED,
      `Pre-destroy barrier invariant failed for sandbox "${entry.sandboxId}".`,
    )
  }
}

function sleepMs(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve()
  return new Promise<void>((resolveDelay) => {
    setTimeout(resolveDelay, ms)
  })
}

/**
 * Ephemeral Cloud Sandbox Lifecycle Manager implementing {@link SandboxProviderContract}.
 *
 * Guarantees all 5 safety invariants of `EphemeralSandboxLifecycle.tla`:
 * 1. `DestroyEpochMonotonicFence`: monotonic `destroyEpoch` bump & tombstone fencing on teardown.
 * 2. `ArchiveBeforeDestroy`: `.patch` artifact + SHA-256 metadata written to Hub before VM destroy.
 * 3. `CredentialsRevokedOnDestroy`: memory-only step leases revoked before VM destroy.
 * 4. `NoTokenReuseAfterDestroy`: 5m single-use `DSH_JOIN_TOKEN` invalidated on teardown, consumed <= 1x.
 * 5. `ArchivedVmDestroyed`: terminal `destroyed` state guarantees VM torn down & removed from sidebar.
 */
export class EphemeralSandboxManager implements SandboxProviderContract {
  /** Stable provider identifier when mounted directly as a {@link SandboxProviderContract}. */
  readonly providerId: string
  /** Whether the active default provider supports `idleSleep` pause/resume. */
  get supportsPauseResume(): boolean {
    const adapter = this.#defaultProviderId !== undefined
      ? this.#adapters.get(this.#defaultProviderId)
      : undefined
    return adapter?.supportsPauseResume ?? true
  }

  readonly #daemonRegistry: SandboxDaemonRegistryBackend
  readonly #hubUrl: string | undefined
  readonly #archiveDir: string
  readonly #archiveTtlMs: number
  readonly #defaultIdleSleepMs: number
  readonly #defaultTtlMs: number
  readonly #maxDestroyRetries: number
  readonly #destroyRetryDelayMs: number
  readonly #archiveRpcTimeoutMs: number
  readonly #patchExporter: SandboxPatchExporter | undefined
  readonly #onRevokeLease: ((sandboxId: string, leaseId: string) => Promise<void> | void) | undefined
  readonly #allowLoopbackHubUrl: boolean
  readonly #now: () => number

  #defaultProviderId: string | undefined
  readonly #adapters = new Map<string, SandboxProviderAdapter>()
  readonly #sandboxes = new Map<string, MutableSandboxEntry>()
  readonly #machineToSandbox = new Map<MachineId, string>()
  readonly #instanceToSandbox = new Map<string, string>()
  readonly #destroyTombstones = new Map<MachineId, DestroyEpoch>()
  readonly #archives = new Map<string, SandboxPatchArchive>()
  readonly #listeners = new Set<(event: SandboxLifecycleEvent) => void>()
  #reaperTimer: ReturnType<typeof setInterval> | null = null

  /**
   * Create a new {@link EphemeralSandboxManager}.
   * @param options - Registry backend, archive directory, provider adapters, and lifecycle tuning.
   */
  constructor(options: EphemeralSandboxManagerOptions) {
    this.#daemonRegistry = options.daemonRegistry
    this.#hubUrl = options.hubUrl
    this.#archiveDir = options.archiveDir ?? join(tmpdir(), 'dsh-sandbox-archives')
    this.#archiveTtlMs = options.archiveTtlMs ?? DEFAULT_ARCHIVE_TTL_MS
    this.#defaultIdleSleepMs = options.defaultIdleSleepMs ?? DEFAULT_SANDBOX_IDLE_SLEEP_MS
    this.#defaultTtlMs = options.defaultTtlMs ?? DEFAULT_SANDBOX_TTL_MS
    this.#maxDestroyRetries = Math.max(0, options.maxDestroyRetries ?? 2)
    this.#destroyRetryDelayMs = Math.max(0, options.destroyRetryDelayMs ?? 250)
    this.#archiveRpcTimeoutMs = options.archiveRpcTimeoutMs ?? 15_000
    this.#patchExporter = options.patchExporter
    this.#onRevokeLease = options.onRevokeLease
    this.#allowLoopbackHubUrl = options.allowLoopbackHubUrl ?? true
    this.#now = options.now ?? Date.now
    this.#defaultProviderId = options.defaultProviderId
    this.providerId = options.defaultProviderId ?? 'ephemeral-manager'

    if (options.adapters !== undefined) {
      for (const adapter of options.adapters) {
        this.registerAdapter(adapter)
      }
    }
  }

  /** Directory where durable pre-destroy `.patch` archives are stored. */
  get archiveDir(): string {
    return this.#archiveDir
  }

  /**
   * Register a thin {@link SandboxProviderAdapter} (e.g. `docker`, `computesdk`, `e2b`, `local-process`).
   * @param adapter - Provider adapter to mount.
   * @returns Synchronous disposer removing the adapter.
   */
  registerAdapter(adapter: SandboxProviderAdapter): CoreDisposer {
    this.#adapters.set(adapter.providerId, adapter)
    if (this.#defaultProviderId === undefined) {
      this.#defaultProviderId = adapter.providerId
    }
    return () => {
      if (this.#adapters.get(adapter.providerId) === adapter) {
        this.#adapters.delete(adapter.providerId)
      }
    }
  }

  /**
   * Look up a registered provider adapter by `providerId`.
   * @param providerId - Provider identifier.
   * @returns Registered adapter, or `undefined` if not found.
   */
  getAdapter(providerId: string): SandboxProviderAdapter | undefined {
    return this.#adapters.get(providerId)
  }

  /**
   * List all registered provider adapter identifiers.
   * @returns Read-only array of provider IDs.
   */
  listAdapterIds(): readonly string[] {
    return [...this.#adapters.keys()]
  }

  /**
   * Subscribe to committed sandbox lifecycle state transitions.
   * @param listener - Callback receiving {@link SandboxLifecycleEvent} updates.
   * @returns Synchronous unsubscribe disposer.
   */
  onLifecycleEvent(listener: (event: SandboxLifecycleEvent) => void): CoreDisposer {
    this.#listeners.add(listener)
    return () => {
      this.#listeners.delete(listener)
    }
  }

  #emitEvent(
    entry: MutableSandboxEntry,
    previousState: SandboxLifecycleState | null,
    timestampMs: number,
  ): void {
    const event: SandboxLifecycleEvent = {
      sandboxId: entry.sandboxId,
      machineId: entry.machineId,
      previousState,
      state: entry.state,
      destroyEpoch: entry.destroyEpoch,
      timestampMs,
      ...(entry.archive !== undefined ? { archive: entry.archive } : {}),
    }
    for (const listener of [...this.#listeners]) {
      listener(event)
    }
  }

  #resolveAdapter(providerId?: string): SandboxProviderAdapter {
    const targetId = providerId ?? this.#defaultProviderId
    if (targetId === undefined) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_NOT_FOUND,
        'No sandbox provider adapter is registered.',
      )
    }
    const adapter = this.#adapters.get(targetId)
    if (adapter === undefined) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_NOT_FOUND,
        `Sandbox provider adapter "${targetId}" is not registered.`,
      )
    }
    return adapter
  }

  #resolveHubUrl(override?: string): string {
    const raw = override ?? this.#hubUrl ?? this.#daemonRegistry.getHubUrl?.()
    if (raw === undefined || raw.trim().length === 0) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.INVALID_CONFIGURATION,
        'Hub URL must be configured on EphemeralSandboxManager or daemonRegistry before creating sandboxes.',
      )
    }
    assertSafeHubOrigin(raw, {
      allowLoopback: this.#allowLoopbackHubUrl,
      allowTailscale: true,
      allowPrivateLan: true,
    })
    return raw.trim()
  }

  #recordTombstone(machineId: MachineId, destroyEpoch: DestroyEpoch): void {
    const prev = this.#destroyTombstones.get(machineId) ?? 0
    const next = requireDestroyEpoch(Math.max(prev, destroyEpoch))
    this.#destroyTombstones.set(machineId, next)
    this.#daemonRegistry.recordDestroyEpoch?.(machineId, next)
    this.#daemonRegistry.store?.recordDestroyEpochTombstone(machineId, next)
  }

  /**
   * Read the highest recorded monotonic `destroyEpoch` tombstone for a machine.
   * @param machineId - Target ephemeral machine identifier.
   * @returns Recorded tombstone epoch, or `undefined` when none exists.
   */
  getDestroyEpochTombstone(machineId: MachineId): number | undefined {
    const local = this.#destroyTombstones.get(machineId)
    const remote = this.#daemonRegistry.store?.getDestroyEpochTombstone(machineId)
    if (local === undefined) return remote
    if (remote === undefined) return local
    return Math.max(local, remote)
  }

  /**
   * Provision a new ephemeral sandbox:
   * 1. Allocates a unique `sandboxId` and `machineId` at initial `destroyEpoch = 1`.
   * 2. Mints a 5-minute single-use `DSH_JOIN_TOKEN` via `daemonRegistry.issuePairingToken` (`kind: 'ephemeral'`).
   * 3. Injects ONLY `EphemeralJoinEnv` (`DSH_JOIN_TOKEN` + `DSH_HUB_URL`) into the provider adapter's `create()`.
   * 4. Records the sandbox in `provisioning` state.
   *
   * @param spec - Ephemeral sandbox launch specification.
   * @returns Snapshot of the newly created sandbox in `provisioning` state.
   */
  async createSandbox(spec: EphemeralSandboxSpec = {}): Promise<SandboxInstanceRecord> {
    const adapter = this.#resolveAdapter(spec.providerId)
    const hubUrl = this.#resolveHubUrl(spec.hubUrl)
    const nowMs = this.#now()
    const idleSleepMs = spec.idleSleepMs ?? this.#defaultIdleSleepMs
    const ttlMs = spec.ttlMs ?? this.#defaultTtlMs
    if (!Number.isFinite(idleSleepMs) || idleSleepMs <= 0 || !Number.isFinite(ttlMs) || ttlMs <= 0) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.INVALID_CONFIGURATION,
        'idleSleepMs and ttlMs must be positive finite numbers.',
      )
    }

    const sandboxId = `sbx_${randomBytes(10).toString('hex')}`
    const machineId = spec.machineId ?? brandString<MachineId>(`mch_sbx_${randomBytes(8).toString('hex')}`)
    const existingTombstone = this.getDestroyEpochTombstone(machineId)
    const initialEpoch = requireDestroyEpoch(existingTombstone !== undefined ? existingTombstone + 1 : 1)

    const tags = spec.tags !== undefined && spec.tags.length > 0
      ? [...spec.tags]
      : ['sandbox', 'ephemeral', adapter.providerId]

    // Mint 5-minute single-use ephemeral DSH_JOIN_TOKEN bound to (machineId, destroyEpoch).
    const issued = this.#daemonRegistry.issuePairingToken({
      kind: 'ephemeral',
      hubUrl,
      preallocatedMachineId: machineId,
      destroyEpoch: initialEpoch,
      ttlMs: PAIRING_TOKEN_TTL_MS.ephemeral,
      defaultTags: tags,
      ...(spec.permissionCeiling !== undefined ? { permissionCeiling: spec.permissionCeiling } : {}),
      originOptions: {
        allowLoopback: this.#allowLoopbackHubUrl,
        allowTailscale: true,
        allowPrivateLan: true,
      },
      nowMs,
    })

    if (!issued.token.startsWith('dshj_v1_')) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.JOIN_TOKEN_INVALID,
        'Issued ephemeral token did not carry the expected dshj_v1_ prefix.',
      )
    }

    const joinToken: `dshj_v1_${string}` = `dshj_v1_${issued.token.slice('dshj_v1_'.length)}`
    const dshHubUrl: `https://${string}` = hubUrl.startsWith('https://')
      ? `https://${hubUrl.slice('https://'.length)}`
      : 'https://loopback.dsh.local'
    const idleShutdownSec = Math.max(30, Math.ceil(ttlMs / 1_000))

    const joinEnv: EphemeralJoinEnv = {
      DSH_HUB_URL: dshHubUrl,
      DSH_JOIN_TOKEN: joinToken,
      DSH_DAEMON_MODE: 'ephemeral',
      DSH_IDLE_SHUTDOWN_SEC: `${idleShutdownSec}`,
      DSH_MACHINE_TAGS: tags.join(','),
    }

    const imageRef = spec.imageRef ?? DEFAULT_SANDBOX_IMAGE_REF
    const labels: Record<string, string> = {
      ...(spec.labels ?? {}),
      ...(!hubUrl.startsWith('https://') ? { 'dsh.hub_url': hubUrl } : {}),
    }

    const createSpec: SandboxCreateSpec = {
      machineId,
      destroyEpoch: initialEpoch,
      imageRef,
      joinEnv,
      idleSleepMs,
      ttlMs,
      ...(spec.cpuMillis !== undefined ? { cpuMillis: spec.cpuMillis } : {}),
      ...(spec.memoryMiB !== undefined ? { memoryMiB: spec.memoryMiB } : {}),
      ...(Object.keys(labels).length > 0 ? { labels } : {}),
    }

    const entry: MutableSandboxEntry = {
      sandboxId,
      machineId,
      providerId: adapter.providerId,
      providerRef: undefined,
      state: 'provisioning',
      vmStatus: 'running',
      inActiveSidebar: true,
      destroyEpoch: initialEpoch,
      prevDestroyEpoch: initialEpoch,
      providerDestroyEpoch: undefined,
      joinTokenId: issued.record.tokenId,
      joinTokenExpiresAtMs: issued.record.expiresAtMs,
      tokenState: 'issued',
      tokenConsumeCount: 0,
      imageRef,
      workspacePath: spec.workspacePath ?? DEFAULT_SANDBOX_WORKSPACE_PATH,
      idleSleepMs,
      ttlMs,
      createdAtMs: nowMs,
      lastActivityAtMs: nowMs,
      expiresAtMs: nowMs + ttlMs,
      sleptAtMs: undefined,
      destroyedAtMs: undefined,
      wakeCount: 0,
      activeLeases: new Set<string>(),
      leasesIssued: 0,
      leasesRevoked: 0,
      archiveBarrierDone: false,
      archive: undefined,
      destroyReason: undefined,
      labels: spec.labels,
      exportPatch: spec.exportPatch,
      teardownPromise: undefined,
    }

    this.#sandboxes.set(sandboxId, entry)
    this.#machineToSandbox.set(machineId, sandboxId)
    this.#emitEvent(entry, null, nowMs)

    try {
      const providerRef = await adapter.create(createSpec)
      entry.providerRef = providerRef
      this.#instanceToSandbox.set(`${providerRef.providerId}:${providerRef.instanceId}`, sandboxId)
      return toSnapshot(entry)
    } catch (error) {
      // Fail-closed: invalidate unused join token and fence epoch if spawn fails.
      if (entry.tokenState === 'issued') {
        entry.tokenState = 'invalidated'
        this.#daemonRegistry.store?.revokeToken(entry.joinTokenId)
      }
      const nextEpoch = requireDestroyEpoch(entry.destroyEpoch + 1)
      entry.prevDestroyEpoch = entry.destroyEpoch
      entry.destroyEpoch = nextEpoch
      entry.state = 'destroyed'
      entry.vmStatus = 'destroyed'
      entry.inActiveSidebar = false
      entry.destroyedAtMs = this.#now()
      this.#recordTombstone(machineId, nextEpoch)
      this.#emitEvent(entry, 'provisioning', entry.destroyedAtMs)
      throw error
    }
  }

  /**
   * Low-level {@link SandboxProviderContract.create} implementation forwarding to the configured adapter.
   * @param spec - Protocol-level {@link SandboxCreateSpec}.
   * @returns Provider-native {@link SandboxProviderRef}.
   */
  async create(spec: SandboxCreateSpec): Promise<SandboxProviderRef> {
    const adapter = this.#resolveAdapter()
    return adapter.create(spec)
  }

  /**
   * Validate an incoming ephemeral sandbox join or reconnect attempt against the monotonic
   * `destroyEpoch` fence and single-use join token invariants (`EphemeralSandboxLifecycle.tla`).
   * @param sandboxIdOrMachineId - Sandbox ID (`sbx_...`) or preallocated `MachineId` (`mch_...`).
   * @param incomingEpoch - `destroyEpoch` carried by the connecting daemon.
   * @param nowMs - Optional clock timestamp override.
   * @returns Discriminated {@link SandboxJoinValidationResult}.
   */
  validateJoinAttempt(
    sandboxIdOrMachineId: string,
    incomingEpoch: number,
    nowMs: number = this.#now(),
  ): SandboxJoinValidationResult {
    const entry = this.#findEntry(sandboxIdOrMachineId)
    if (entry === undefined) {
      const maybeTombstone = this.getDestroyEpochTombstone(brandString<MachineId>(sandboxIdOrMachineId))
      if (maybeTombstone !== undefined && incomingEpoch <= maybeTombstone) {
        return {
          ok: false,
          code: 'DESTROY_EPOCH_STALE',
          message: `Join epoch ${incomingEpoch} is fenced by tombstone ${maybeTombstone}.`,
          tombstoneEpoch: maybeTombstone,
        }
      }
      return {
        ok: false,
        code: 'SANDBOX_NOT_FOUND',
        message: `Sandbox "${sandboxIdOrMachineId}" does not exist.`,
      }
    }

    const tombstone = this.getDestroyEpochTombstone(entry.machineId)
    if (tombstone !== undefined && incomingEpoch <= tombstone) {
      return {
        ok: false,
        code: 'DESTROY_EPOCH_STALE',
        message: `Sandbox "${entry.sandboxId}" join epoch ${incomingEpoch} is fenced by tombstone ${tombstone}.`,
        expectedEpoch: entry.destroyEpoch,
        tombstoneEpoch: tombstone,
      }
    }

    if (entry.state === 'archiving' || entry.state === 'destroyed' || !isDestroyEpochFresh(entry.destroyEpoch, incomingEpoch)) {
      return {
        ok: false,
        code: 'DESTROY_EPOCH_STALE',
        message: `Sandbox "${entry.sandboxId}" rejected stale destroyEpoch ${incomingEpoch} (expected ${entry.destroyEpoch}).`,
        expectedEpoch: entry.destroyEpoch,
        ...(tombstone !== undefined ? { tombstoneEpoch: tombstone } : {}),
      }
    }

    if (entry.tokenState === 'expired' || (entry.tokenState === 'issued' && nowMs >= entry.joinTokenExpiresAtMs)) {
      entry.tokenState = 'expired'
      return {
        ok: false,
        code: 'TOKEN_EXPIRED',
        message: `Ephemeral join token for sandbox "${entry.sandboxId}" has expired.`,
      }
    }

    if (entry.tokenState !== 'issued' || entry.tokenConsumeCount >= 1 || entry.state !== 'provisioning') {
      return {
        ok: false,
        code: 'TOKEN_REUSED',
        message: `Ephemeral join token for sandbox "${entry.sandboxId}" has already been consumed or invalidated.`,
      }
    }

    return {
      ok: true,
      sandboxId: entry.sandboxId,
      machineId: entry.machineId,
      destroyEpoch: entry.destroyEpoch,
    }
  }

  /**
   * Transition a `provisioning` sandbox into `running` once its ephemeral `dshd` node enrolls,
   * enforcing single-use token consumption and the monotonic `destroyEpoch` fence.
   * @param sandboxIdOrMachineId - Sandbox ID or `MachineId`.
   * @param incomingEpoch - Optional `destroyEpoch` reported by the joining daemon (defaults to current epoch).
   * @returns Updated {@link SandboxInstanceRecord} in `running` state.
   */
  markRunning(sandboxIdOrMachineId: string, incomingEpoch?: number): SandboxInstanceRecord {
    const entry = this.#requireEntry(sandboxIdOrMachineId)
    const epochToCheck = incomingEpoch ?? entry.destroyEpoch
    const validation = this.validateJoinAttempt(entry.sandboxId, epochToCheck)
    if (!validation.ok) {
      const errCode = validation.code === 'DESTROY_EPOCH_STALE'
        ? SANDBOX_PROVIDER_ERROR_CODES.DESTROY_EPOCH_STALE
        : SANDBOX_PROVIDER_ERROR_CODES.JOIN_TOKEN_INVALID
      throw new SandboxProviderError(errCode, validation.message)
    }

    const nowMs = this.#now()
    const prev = entry.state
    entry.tokenState = 'consumed'
    entry.tokenConsumeCount += 1
    entry.state = 'running'
    entry.vmStatus = 'running'
    entry.lastActivityAtMs = nowMs
    this.#emitEvent(entry, prev, nowMs)
    return toSnapshot(entry)
  }

  /**
   * Record active task or RPC activity on a sandbox, resetting its `idleSleep` timer.
   * @param sandboxIdOrMachineId - Sandbox ID or `MachineId`.
   * @param nowMs - Optional activity timestamp override.
   * @returns Updated {@link SandboxInstanceRecord}.
   */
  recordActivity(sandboxIdOrMachineId: string, nowMs: number = this.#now()): SandboxInstanceRecord {
    const entry = this.#requireEntry(sandboxIdOrMachineId)
    if (entry.state === 'archiving' || entry.state === 'destroyed') {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.SANDBOX_ALREADY_DESTROYED,
        `Cannot record activity on sandbox "${entry.sandboxId}" in state "${entry.state}".`,
      )
    }
    entry.lastActivityAtMs = Math.max(entry.lastActivityAtMs, nowMs)
    return toSnapshot(entry)
  }

  /**
   * Acquire an in-memory step-scoped external credential lease for a `running` sandbox.
   * Leases are strictly memory-only (never persisted to disk) and block `idleSleep` until released.
   * @param sandboxId - Target sandbox ID.
   * @param leaseId - Optional caller-chosen lease identifier (auto-generated when omitted).
   * @returns Issued lease identifier.
   */
  acquireStepLease(sandboxId: string, leaseId?: string): string {
    const entry = this.#requireEntry(sandboxId)
    if (entry.state !== 'running') {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.INVALID_STATE_TRANSITION,
        `Cannot acquire step credential lease while sandbox "${sandboxId}" is in state "${entry.state}".`,
      )
    }
    const id = leaseId ?? `sl_${randomBytes(8).toString('hex')}`
    if (!entry.activeLeases.has(id)) {
      entry.activeLeases.add(id)
      entry.leasesIssued += 1
    }
    return id
  }

  /**
   * Release a previously acquired in-memory step-scoped credential lease.
   * @param sandboxId - Target sandbox ID.
   * @param leaseId - Lease identifier to revoke.
   * @returns `true` if the lease was active and revoked.
   */
  releaseStepLease(sandboxId: string, leaseId: string): boolean {
    const entry = this.#requireEntry(sandboxId)
    if (!entry.activeLeases.delete(leaseId)) return false
    entry.leasesRevoked += 1
    return true
  }

  /**
   * Hibernate a `running` sandbox into `sleeping` (`idleSleep`) via its provider adapter.
   * Refuses sleep while step-scoped external credential leases remain active (TLA+ `EnterIdleSleep`).
   * @param sandboxId - Target sandbox ID.
   * @returns Updated {@link SandboxInstanceRecord} in `sleeping` state.
   */
  async sleep(sandboxId: string): Promise<SandboxInstanceRecord> {
    const entry = this.#requireEntry(sandboxId)
    if (entry.state !== 'running') {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.INVALID_STATE_TRANSITION,
        `Cannot sleep sandbox "${sandboxId}" from state "${entry.state}".`,
      )
    }
    if (entry.activeLeases.size > 0) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.ACTIVE_LEASES_PENDING,
        `Cannot sleep sandbox "${sandboxId}" while ${entry.activeLeases.size} step credential lease(s) are active.`,
      )
    }
    if (entry.providerRef === undefined) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.INVALID_STATE_TRANSITION,
        `Sandbox "${sandboxId}" has no providerRef to pause.`,
      )
    }

    const adapter = this.#resolveAdapter(entry.providerId)
    if (!adapter.supportsPauseResume) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PAUSE_NOT_SUPPORTED,
        `Provider "${adapter.providerId}" does not support pause/resume.`,
      )
    }

    if (adapter.sleep !== undefined) {
      await adapter.sleep(entry.providerRef.instanceId, entry.destroyEpoch)
    } else if (adapter.pause !== undefined) {
      await adapter.pause(entry.providerRef, entry.destroyEpoch)
    } else {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PAUSE_NOT_SUPPORTED,
        `Provider "${adapter.providerId}" does not implement sleep or pause.`,
      )
    }

    const nowMs = this.#now()
    entry.state = 'sleeping'
    entry.vmStatus = 'paused'
    entry.sleptAtMs = nowMs
    this.#emitEvent(entry, 'running', nowMs)
    return toSnapshot(entry)
  }

  /**
   * Protocol {@link SandboxProviderContract.pause} implementation.
   * @param ref - Provider reference.
   * @param destroyEpoch - Current destroy epoch.
   */
  async pause(ref: SandboxProviderRef, destroyEpoch: DestroyEpoch): Promise<void> {
    const sandboxId = this.#instanceToSandbox.get(`${ref.providerId}:${ref.instanceId}`)
    if (sandboxId !== undefined) {
      await this.sleep(sandboxId)
      return
    }
    const adapter = this.#resolveAdapter(ref.providerId)
    if (adapter.pause !== undefined) {
      await adapter.pause(ref, destroyEpoch)
      return
    }
    if (adapter.sleep !== undefined) {
      await adapter.sleep(ref.instanceId, destroyEpoch)
      return
    }
    throw new SandboxProviderError(
      SANDBOX_PROVIDER_ERROR_CODES.PAUSE_NOT_SUPPORTED,
      `Provider "${ref.providerId}" does not support pause.`,
    )
  }

  /**
   * Wake a `sleeping` sandbox back to `running` via its provider adapter.
   * @param sandboxId - Target sandbox ID.
   * @returns Updated {@link SandboxInstanceRecord} in `running` state.
   */
  async wake(sandboxId: string): Promise<SandboxInstanceRecord> {
    const entry = this.#requireEntry(sandboxId)
    if (entry.state !== 'sleeping') {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.INVALID_STATE_TRANSITION,
        `Cannot wake sandbox "${sandboxId}" from state "${entry.state}".`,
      )
    }
    if (entry.providerRef === undefined) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.INVALID_STATE_TRANSITION,
        `Sandbox "${sandboxId}" has no providerRef to resume.`,
      )
    }

    const adapter = this.#resolveAdapter(entry.providerId)
    if (adapter.wake !== undefined) {
      await adapter.wake(entry.providerRef.instanceId, entry.destroyEpoch)
    } else if (adapter.resume !== undefined) {
      await adapter.resume(entry.providerRef, entry.destroyEpoch)
    } else {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PAUSE_NOT_SUPPORTED,
        `Provider "${adapter.providerId}" does not implement wake or resume.`,
      )
    }

    const nowMs = this.#now()
    entry.state = 'running'
    entry.vmStatus = 'running'
    entry.wakeCount += 1
    entry.lastActivityAtMs = nowMs
    entry.sleptAtMs = undefined
    this.#emitEvent(entry, 'sleeping', nowMs)
    return toSnapshot(entry)
  }

  /**
   * Protocol {@link SandboxProviderContract.resume} implementation.
   * @param ref - Provider reference.
   * @param destroyEpoch - Current destroy epoch.
   */
  async resume(ref: SandboxProviderRef, destroyEpoch: DestroyEpoch): Promise<void> {
    const sandboxId = this.#instanceToSandbox.get(`${ref.providerId}:${ref.instanceId}`)
    if (sandboxId !== undefined) {
      await this.wake(sandboxId)
      return
    }
    const adapter = this.#resolveAdapter(ref.providerId)
    if (adapter.resume !== undefined) {
      await adapter.resume(ref, destroyEpoch)
      return
    }
    if (adapter.wake !== undefined) {
      await adapter.wake(ref.instanceId, destroyEpoch)
      return
    }
    throw new SandboxProviderError(
      SANDBOX_PROVIDER_ERROR_CODES.PAUSE_NOT_SUPPORTED,
      `Provider "${ref.providerId}" does not support resume.`,
    )
  }

  /**
   * Destroy a managed sandbox enforcing the mandatory pre-destroy archive barrier,
   * step-lease revocation, and monotonic `destroyEpoch` tombstone fence.
   * @param sandboxId - Target sandbox ID (or `MachineId`).
   * @param reason - Optional teardown trigger reason (default `'manual_destroy'`).
   * @returns Terminal {@link SandboxInstanceRecord} in `destroyed` state with durable `.patch` archive.
   */
  destroy(sandboxId: string, reason?: SandboxDestroyReason): Promise<SandboxInstanceRecord>
  /**
   * Protocol {@link SandboxProviderContract.destroy} overload fenced by `destroyEpoch`.
   * @param ref - Provider reference.
   * @param destroyEpoch - Monotonic destroy fence epoch.
   */
  destroy(ref: SandboxProviderRef, destroyEpoch: DestroyEpoch): Promise<void>
  async destroy(
    target: string | SandboxProviderRef,
    reasonOrEpoch?: SandboxDestroyReason | DestroyEpoch,
  ): Promise<SandboxInstanceRecord | void> {
    if (typeof target !== 'string') {
      const mappedId = this.#instanceToSandbox.get(`${target.providerId}:${target.instanceId}`)
      if (mappedId !== undefined) {
        await this.#destroySandboxById(mappedId, 'manual_destroy')
        return
      }
      const adapter = this.#resolveAdapter(target.providerId)
      const epoch = typeof reasonOrEpoch === 'number' ? requireDestroyEpoch(reasonOrEpoch) : requireDestroyEpoch(1)
      await adapter.destroy(target, epoch)
      return
    }

    const reason: SandboxDestroyReason = typeof reasonOrEpoch === 'string' ? reasonOrEpoch : 'manual_destroy'
    return this.#destroySandboxById(target, reason)
  }

  async #destroySandboxById(
    sandboxIdOrMachineId: string,
    reason: SandboxDestroyReason,
  ): Promise<SandboxInstanceRecord> {
    const entry = this.#requireEntry(sandboxIdOrMachineId)
    if (entry.state === 'destroyed') {
      return toSnapshot(entry)
    }
    if (entry.teardownPromise !== undefined) {
      return entry.teardownPromise
    }

    const teardown = this.#runDestroyBarrier(entry, reason)
    entry.teardownPromise = teardown
    try {
      return await teardown
    } finally {
      entry.teardownPromise = undefined
    }
  }

  async #runDestroyBarrier(
    entry: MutableSandboxEntry,
    reason: SandboxDestroyReason,
  ): Promise<SandboxInstanceRecord> {
    const previousState = entry.state
    const startMs = this.#now()

    // Phase 1 (TLA+ BeginTeardown):
    // Atomically bump monotonic destroyEpoch, record tombstone, invalidate unused token, enter `archiving`.
    const nextEpoch = requireDestroyEpoch(entry.destroyEpoch + 1)
    entry.prevDestroyEpoch = entry.destroyEpoch
    entry.destroyEpoch = nextEpoch
    entry.destroyReason = reason
    if (entry.tokenState === 'issued') {
      entry.tokenState = 'invalidated'
      this.#daemonRegistry.store?.revokeToken(entry.joinTokenId)
    }
    this.#recordTombstone(entry.machineId, nextEpoch)
    entry.state = 'archiving'
    this.#emitEvent(entry, previousState, startMs)

    // Phase 2 (TLA+ CompleteArchiveBarrier):
    // Export uncommitted workspace diff as a `.patch` bundle and persist atomically to Hub archiveDir BEFORE destroy!
    const exported = await this.#harvestPatch(entry)
    const archive = await this.#persistPatchArchive(entry, exported, reason)
    entry.archive = archive
    entry.archiveBarrierDone = true
    this.#archives.set(entry.sandboxId, archive)

    // Phase 3 (TLA+ RevokeLeasesOnTeardown):
    // Revoke 100% of remaining memory-only step-scoped external credential leases BEFORE provider destroy!
    if (entry.activeLeases.size > 0) {
      const remaining = [...entry.activeLeases]
      for (const leaseId of remaining) {
        if (this.#onRevokeLease !== undefined) {
          await this.#onRevokeLease(entry.sandboxId, leaseId)
        }
        entry.activeLeases.delete(leaseId)
        entry.leasesRevoked += 1
      }
    }

    // Enforce Hub machine revocation with monotonic destroyEpoch tombstone before teardown.
    await this.#daemonRegistry.revokeMachine(
      entry.machineId,
      `sandbox_destroy:${reason}`,
      nextEpoch,
    )

    // Phase 4 (TLA+ EnterDestroying + ProviderDestroyTransientRetry + CompleteProviderDestroy):
    // Assert ArchiveBeforeDestroy & CredentialsRevokedOnDestroy invariants prior to cloud teardown.
    assertPreDestroyInvariants(entry)

    entry.providerDestroyEpoch = nextEpoch
    if (entry.providerRef !== undefined) {
      const adapter = this.#resolveAdapter(entry.providerId)
      await this.#destroyProviderWithRetry(adapter, entry.providerRef, nextEpoch)
    }

    const doneMs = this.#now()
    entry.vmStatus = 'destroyed'
    entry.state = 'destroyed'
    entry.inActiveSidebar = false
    entry.destroyedAtMs = doneMs
    this.#emitEvent(entry, 'archiving', doneMs)
    return toSnapshot(entry)
  }

  async #harvestPatch(entry: MutableSandboxEntry): Promise<ExportedSandboxPatch> {
    const snapshot = toSnapshot(entry)

    // 1. Explicit per-sandbox or manager-level patch exporter callback.
    const exporter = entry.exportPatch ?? this.#patchExporter
    if (exporter !== undefined) {
      const custom = await exporter(snapshot)
      if (custom !== null) return custom
    }

    // 2. Remote Execution World RPC (`worktree.diffPatch` with fallback to `git.diff`) when machine is online.
    const machine = this.#daemonRegistry.getMachine(entry.machineId)
    if (machine?.status === 'online' && this.#daemonRegistry.invoke !== undefined) {
      const rpcMethods: readonly {
        readonly method: string
        readonly params: Readonly<Record<string, unknown>>
      }[] = [
        { method: 'worktree.diffPatch', params: { worktreePath: entry.workspacePath, cwd: entry.workspacePath } },
        { method: 'git.diff', params: { cwd: entry.workspacePath } },
      ]
      for (const call of rpcMethods) {
        let res: unknown
        try {
          res = await this.#daemonRegistry.invoke(
            entry.machineId,
            call.method,
            call.params,
            { timeoutMs: this.#archiveRpcTimeoutMs },
          )
        } catch (_rpcErr) {
          // Try next harvest strategy (fallback RPC or adapter-local export).
          continue
        }
        const extracted = extractPatchFromRpcResult(res, entry.workspacePath)
        if (extracted !== null) return extracted
      }
    }

    // 3. Adapter-local fallback (e.g. LocalProcessSandboxAdapter reading its isolated git workspace).
    if (entry.providerRef !== undefined) {
      const adapter = this.#adapters.get(entry.providerId)
      if (adapter?.exportPatch !== undefined) {
        const localPatch = await adapter.exportPatch(entry.providerRef)
        if (localPatch !== null) return localPatch
      }
    }

    // 4. Clean empty patch fallback so teardown never stalls on an unreachable/uninitialized container.
    return {
      patch: '',
      headSha: null,
      workspacePath: entry.workspacePath,
    }
  }

  async #persistPatchArchive(
    entry: MutableSandboxEntry,
    exported: ExportedSandboxPatch,
    reason: SandboxDestroyReason,
  ): Promise<SandboxPatchArchive> {
    await mkdir(this.#archiveDir, { recursive: true, mode: 0o700 })
    await chmod(this.#archiveDir, 0o700)

    const archivedAtMs = this.#now()
    const expiresAtMs = archivedAtMs + this.#archiveTtlMs
    const stem = `${entry.sandboxId}-epoch${entry.destroyEpoch}`
    const patchFilePath = join(this.#archiveDir, `${stem}.patch`)
    const metadataFilePath = join(this.#archiveDir, `${stem}.meta.json`)

    const patchBuf = Buffer.from(exported.patch, 'utf8')
    const digest = sha256Hex(patchBuf)

    await writeAtomicPrivateFile(patchFilePath, patchBuf)

    const archive: SandboxPatchArchive = {
      sandboxId: entry.sandboxId,
      machineId: entry.machineId,
      destroyEpoch: entry.destroyEpoch,
      patchFilePath,
      metadataFilePath,
      sha256Hex: digest,
      sizeBytes: patchBuf.byteLength,
      hasDirtyChanges: patchBuf.byteLength > 0,
      ...(exported.headSha !== undefined ? { headSha: exported.headSha } : {}),
      reason,
      archivedAtMs,
      expiresAtMs,
    }

    await writeAtomicPrivateFile(metadataFilePath, `${JSON.stringify(archive, null, 2)}\n`)
    return archive
  }

  async #destroyProviderWithRetry(
    adapter: SandboxProviderAdapter,
    ref: SandboxProviderRef,
    destroyEpoch: DestroyEpoch,
  ): Promise<void> {
    let lastError: unknown
    for (let attempt = 0; attempt <= this.#maxDestroyRetries; attempt += 1) {
      try {
        await adapter.destroy(ref, destroyEpoch)
        return
      } catch (error) {
        lastError = error
        if (attempt < this.#maxDestroyRetries) {
          await sleepMs(this.#destroyRetryDelayMs * (attempt + 1))
        }
      }
    }
    throw new SandboxProviderError(
      SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
      `Provider "${adapter.providerId}" failed to destroy instance "${ref.instanceId}" after ${this.#maxDestroyRetries + 1} attempts.`,
      { cause: lastError },
    )
  }

  /**
   * Inspect live status of a sandbox instance via its registered provider adapter.
   * @param ref - Provider reference.
   * @returns Running and paused status flags.
   */
  async inspect(ref: SandboxProviderRef): Promise<{ readonly running: boolean; readonly paused: boolean }> {
    const adapter = this.#resolveAdapter(ref.providerId)
    return adapter.inspect(ref)
  }

  /**
   * Evaluate all managed sandboxes against `ttlMs` and `idleSleepMs`, automatically
   * sleeping idle `running` sandboxes and archiving+destroying expired sandboxes.
   * @param nowMs - Optional clock timestamp override.
   * @returns Lists of sandbox IDs transitioned to `sleeping` and `destroyed`.
   */
  async checkIdleAndTtl(
    nowMs: number = this.#now(),
  ): Promise<{ readonly slept: readonly string[]; readonly destroyed: readonly string[] }> {
    const slept: string[] = []
    const destroyed: string[] = []

    for (const entry of [...this.#sandboxes.values()]) {
      if (entry.state === 'archiving' || entry.state === 'destroyed') continue

      // Check hard TTL expiry first (unconditional archive + destroy).
      if (nowMs >= entry.expiresAtMs) {
        await this.#destroySandboxById(entry.sandboxId, 'idle_ttl')
        destroyed.push(entry.sandboxId)
        continue
      }

      // Check idleSleep for running sandboxes with zero active credential leases.
      if (
        entry.state === 'running'
        && entry.activeLeases.size === 0
        && (nowMs - entry.lastActivityAtMs) >= entry.idleSleepMs
      ) {
        const adapter = this.#adapters.get(entry.providerId)
        if (adapter?.supportsPauseResume === true) {
          await this.sleep(entry.sandboxId)
          slept.push(entry.sandboxId)
        }
      }
    }

    return { slept, destroyed }
  }

  /**
   * Start a background `.unref()`'d reaper polling `checkIdleAndTtl()` on a fixed interval.
   * @param intervalMs - Poll interval in milliseconds (default `15_000`).
   */
  startReaper(intervalMs: number = 15_000): void {
    this.stopReaper()
    const safeInterval = Math.max(50, intervalMs)
    this.#reaperTimer = setInterval(() => {
      void this.checkIdleAndTtl().catch(() => {
        // Reaper errors are isolated per tick so the timer keeps running.
      })
    }, safeInterval)
    this.#reaperTimer.unref()
  }

  /** Stop the background idle-sleep and TTL reaper timer, if running. */
  stopReaper(): void {
    if (this.#reaperTimer !== null) {
      clearInterval(this.#reaperTimer)
      this.#reaperTimer = null
    }
  }

  /**
   * Remove expired `.patch` archive files whose `expiresAtMs <= nowMs` from `archiveDir`.
   * @param nowMs - Optional clock timestamp override.
   * @returns Number of expired archives pruned.
   */
  async pruneExpiredArchives(nowMs: number = this.#now()): Promise<number> {
    let pruned = 0
    for (const [sandboxId, archive] of [...this.#archives.entries()]) {
      if (archive.expiresAtMs <= nowMs) {
        await rm(archive.patchFilePath, { force: true })
        await rm(archive.metadataFilePath, { force: true })
        this.#archives.delete(sandboxId)
        pruned += 1
      }
    }
    if (existsSync(this.#archiveDir)) {
      const files = await readdir(this.#archiveDir)
      for (const file of files) {
        if (!file.endsWith('.tmp')) continue
        await rm(join(this.#archiveDir, file), { force: true }).catch(() => {
          // Best-effort cleanup of stale staging files.
        })
      }
    }
    return pruned
  }

  /**
   * Look up a managed sandbox snapshot by `sandboxId` or `machineId`.
   * @param sandboxIdOrMachineId - Sandbox ID or `MachineId`.
   * @returns Immutable {@link SandboxInstanceRecord}, or `undefined` if unknown.
   */
  getSandbox(sandboxIdOrMachineId: string): SandboxInstanceRecord | undefined {
    const entry = this.#findEntry(sandboxIdOrMachineId)
    return entry !== undefined ? toSnapshot(entry) : undefined
  }

  /**
   * List all managed sandboxes, optionally filtered by lifecycle state or provider ID.
   * @param filter - Optional state / provider filter.
   * @returns Array of immutable {@link SandboxInstanceRecord} snapshots.
   */
  listSandboxes(filter?: {
    readonly state?: SandboxLifecycleState
    readonly providerId?: string
    readonly activeOnly?: boolean
  }): readonly SandboxInstanceRecord[] {
    const out: SandboxInstanceRecord[] = []
    for (const entry of this.#sandboxes.values()) {
      if (filter?.state !== undefined && entry.state !== filter.state) continue
      if (filter?.providerId !== undefined && entry.providerId !== filter.providerId) continue
      if (filter?.activeOnly === true && !entry.inActiveSidebar) continue
      out.push(toSnapshot(entry))
    }
    return out
  }

  /**
   * Retrieve the durable `.patch` archive metadata persisted for a destroyed sandbox.
   * Remains readable after teardown (TLA+ `hubArchiveReadable`).
   * @param sandboxId - Target sandbox ID.
   * @returns Persisted {@link SandboxPatchArchive}, or `undefined` if not archived.
   */
  getArchive(sandboxId: string): SandboxPatchArchive | undefined {
    return this.#archives.get(sandboxId)
  }

  /**
   * Stop the reaper and archive+destroy every non-terminal sandbox cleanly.
   * @returns Promise resolving once all sandboxes have been archived and torn down.
   */
  async dispose(): Promise<void> {
    this.stopReaper()
    const active = [...this.#sandboxes.values()].filter(
      entry => entry.state !== 'destroyed',
    )
    await Promise.allSettled(
      active.map(entry => this.#destroySandboxById(entry.sandboxId, 'preempted')),
    )
  }

  #findEntry(sandboxIdOrMachineId: string): MutableSandboxEntry | undefined {
    const direct = this.#sandboxes.get(sandboxIdOrMachineId)
    if (direct !== undefined) return direct
    const mapped = this.#machineToSandbox.get(brandString<MachineId>(sandboxIdOrMachineId))
    return mapped !== undefined ? this.#sandboxes.get(mapped) : undefined
  }

  #requireEntry(sandboxIdOrMachineId: string): MutableSandboxEntry {
    const entry = this.#findEntry(sandboxIdOrMachineId)
    if (entry === undefined) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.SANDBOX_NOT_FOUND,
        `Sandbox "${sandboxIdOrMachineId}" not found.`,
      )
    }
    return entry
  }
}
