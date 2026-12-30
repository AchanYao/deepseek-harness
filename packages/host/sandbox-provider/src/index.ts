/**
 * Cordis plugin entry for `@deepseek-ai/dsh-sandbox-provider`.
 *
 * Registers `ctx.sandboxProvider` ({@link CordisSandboxProviderService}) and automatically
 * mounts configured thin provider adapters (`docker`, `computesdk`, `e2b`, `local-process`)
 * onto `ctx.daemonRegistry` when available.
 *
 * @module @deepseek-ai/dsh-sandbox-provider
 */

import { Service, type Context } from '@deepseek-ai/cordis'
import z from '@deepseek-ai/schemastery'
import type {
  CoreDisposer,
  DestroyEpoch,
  MachineId,
  SandboxCreateSpec,
  SandboxProviderContract,
  SandboxProviderRef,
} from '@deepseek-ai/dsh-daemon-protocol'
import '@deepseek-ai/dsh-daemon-registry'
import {
  ComputeSdkSandboxAdapter,
  type ComputeSdkSandboxAdapterOptions,
} from './adapters/computesdk.ts'
import {
  DockerSandboxAdapter,
  type DockerSandboxAdapterOptions,
} from './adapters/docker.ts'
import {
  E2bSandboxAdapter,
  type E2bSandboxAdapterOptions,
} from './adapters/e2b.ts'
import {
  LocalProcessSandboxAdapter,
  type LocalProcessSandboxAdapterOptions,
} from './adapters/local-process.ts'
import {
  EphemeralSandboxManager,
  type EphemeralSandboxManagerOptions,
} from './manager.ts'
import type {
  EphemeralSandboxSpec,
  SandboxDestroyReason,
  SandboxInstanceRecord,
  SandboxJoinValidationResult,
  SandboxLifecycleEvent,
  SandboxLifecycleState,
  SandboxPatchArchive,
  SandboxProviderAdapter,
} from './types.ts'

export {
  ComputeSdkSandboxAdapter,
  DEFAULT_COMPUTESDK_API_URL,
  DEFAULT_DSHD_LITE_ENTRYPOINT,
} from './adapters/computesdk.ts'
export type { ComputeSdkSandboxAdapterOptions } from './adapters/computesdk.ts'
export {
  DEFAULT_DOCKER_DSHD_LITE_IMAGE,
  DockerSandboxAdapter,
} from './adapters/docker.ts'
export type {
  DockerCommandResult,
  DockerCommandRunner,
  DockerSandboxAdapterOptions,
} from './adapters/docker.ts'
export {
  DEFAULT_E2B_API_URL,
  E2bSandboxAdapter,
} from './adapters/e2b.ts'
export type { E2bSandboxAdapterOptions } from './adapters/e2b.ts'
export {
  LocalProcessSandboxAdapter,
} from './adapters/local-process.ts'
export type { LocalProcessSandboxAdapterOptions } from './adapters/local-process.ts'
export {
  SANDBOX_PROVIDER_ERROR_CODES,
  SandboxProviderError,
} from './errors.ts'
export type { SandboxProviderErrorCode } from './errors.ts'
export {
  DEFAULT_ARCHIVE_TTL_MS,
  DEFAULT_SANDBOX_IDLE_SLEEP_MS,
  DEFAULT_SANDBOX_IMAGE_REF,
  DEFAULT_SANDBOX_TTL_MS,
  DEFAULT_SANDBOX_WORKSPACE_PATH,
  EphemeralSandboxManager,
} from './manager.ts'
export type { EphemeralSandboxManagerOptions } from './manager.ts'
export {
  buildEphemeralEnvMap,
  toProtocolSandboxState,
} from './types.ts'
export type {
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
  SandboxProvider,
  SandboxProviderAdapter,
  SandboxVmStatus,
} from './types.ts'

declare module '@deepseek-ai/cordis' {
  interface Context {
    /** Cloud Hub ephemeral sandbox lifecycle manager and thin provider registry. */
    sandboxProvider: CordisSandboxProviderService
  }
}

/** Plugin configuration for `@deepseek-ai/dsh-sandbox-provider`. */
export interface Config {
  /** Whether to enable the sandbox provider service (default `true`). */
  readonly enabled?: boolean
  /** Default provider adapter identifier (`'docker'`, `'computesdk'`, `'e2b'`, or `'local-process'`). */
  readonly defaultProviderId?: string
  /** Optional explicit Cloud Hub origin URL override. */
  readonly hubUrl?: string
  /** Directory storing pre-destroy `.patch` archives (`0700`). */
  readonly archiveDir?: string
  /** Retention TTL for `.patch` archives in milliseconds (default 7 days). */
  readonly archiveTtlMs?: number
  /** Default idle sleep threshold in milliseconds (default `300_000`). */
  readonly defaultIdleSleepMs?: number
  /** Default hard sandbox TTL in milliseconds (default `3_600_000`). */
  readonly defaultTtlMs?: number
  /** Reaper poll interval in milliseconds (`0` disables automatic background reaper; default `15_000`). */
  readonly reaperIntervalMs?: number
  /** Optional Docker CLI adapter configuration. */
  readonly docker?: DockerSandboxAdapterOptions & { readonly enabled?: boolean }
  /** Optional ComputeSDK HTTP adapter configuration. */
  readonly computesdk?: ComputeSdkSandboxAdapterOptions & { readonly enabled?: boolean }
  /** Optional E2B REST adapter configuration. */
  readonly e2b?: E2bSandboxAdapterOptions & { readonly enabled?: boolean }
  /** Optional local-process adapter configuration. */
  readonly localProcess?: LocalProcessSandboxAdapterOptions & { readonly enabled?: boolean }
}

/** Runtime configuration schema for `@deepseek-ai/dsh-sandbox-provider`. */
export const Config: z<Config> = z.object({
  enabled: z.boolean().default(true),
  defaultProviderId: z.string(),
  hubUrl: z.string(),
  archiveDir: z.string(),
  archiveTtlMs: z.number(),
  defaultIdleSleepMs: z.number(),
  defaultTtlMs: z.number(),
  reaperIntervalMs: z.number().default(15_000),
  docker: z.object({
    enabled: z.boolean().default(true),
    dockerBinary: z.string(),
    defaultImageRef: z.string(),
    network: z.string(),
    hardened: z.boolean(),
    commandTimeoutMs: z.number(),
  }),
  computesdk: z.object({
    enabled: z.boolean().default(false),
    apiBaseUrl: z.string(),
    apiKeyEnv: z.string(),
    defaultTemplate: z.string(),
    region: z.string(),
    requestTimeoutMs: z.number(),
  }),
  e2b: z.object({
    enabled: z.boolean().default(false),
    apiBaseUrl: z.string(),
    apiKeyEnv: z.string(),
    defaultTemplateId: z.string(),
    requestTimeoutMs: z.number(),
  }),
  localProcess: z.object({
    enabled: z.boolean().default(false),
    dshdBinPath: z.string(),
    baseTempDir: z.string(),
    allowLoopback: z.boolean(),
    initGitRepo: z.boolean(),
    cleanupOnDestroy: z.boolean(),
  }),
})

/** Cordis plugin name. */
export const name = 'sandbox-provider'

/** Required Cordis service dependencies. */
export const inject = ['daemonRegistry'] as const

/** Cordis service wrapper installing {@link EphemeralSandboxManager} as `ctx.sandboxProvider`. */
export class CordisSandboxProviderService extends Service implements SandboxProviderContract {
  /** Underlying {@link EphemeralSandboxManager} instance. */
  readonly manager: EphemeralSandboxManager

  /**
   * Create and mount `ctx.sandboxProvider` on a Cordis context.
   * @param ctx - Cordis context owning service lifecycle.
   * @param manager - Configured {@link EphemeralSandboxManager}.
   */
  constructor(ctx: Context, manager: EphemeralSandboxManager) {
    super(ctx, 'sandboxProvider')
    this.manager = manager
    ctx.effect(() => async () => {
      await this.manager.dispose()
    }, 'sandbox-provider: dispose manager')
  }

  /** Stable provider identifier. */
  get providerId(): string {
    return this.manager.providerId
  }

  /** Whether the default adapter supports `idleSleep` pause/resume. */
  get supportsPauseResume(): boolean {
    return this.manager.supportsPauseResume
  }

  /**
   * Register a custom {@link SandboxProviderAdapter} (also mirrored onto `ctx.daemonRegistry`).
   * @param adapter - Provider adapter implementation.
   * @returns Synchronous disposer.
   */
  registerAdapter(adapter: SandboxProviderAdapter): CoreDisposer {
    const disposeLocal = this.manager.registerAdapter(adapter)
    const disposeRegistry = this.ctx.daemonRegistry.registerSandboxProvider(adapter)
    return () => {
      disposeRegistry()
      disposeLocal()
    }
  }

  /**
   * Look up a registered provider adapter by ID.
   * @param providerId - Provider identifier.
   * @returns Registered adapter or `undefined`.
   */
  getAdapter(providerId: string): SandboxProviderAdapter | undefined {
    return this.manager.getAdapter(providerId)
  }

  /**
   * Spawn a new ephemeral sandbox with zero-touch 5-minute `DSH_JOIN_TOKEN`.
   * @param spec - Ephemeral sandbox launch specification.
   * @returns Initial sandbox record in `provisioning` state.
   */
  createSandbox(spec?: EphemeralSandboxSpec): Promise<SandboxInstanceRecord> {
    return this.manager.createSandbox(spec)
  }

  /**
   * Transition a `provisioning` sandbox to `running` once enrolled.
   * @param sandboxIdOrMachineId - Sandbox ID or `MachineId`.
   * @param incomingEpoch - Optional destroy epoch reported on join.
   * @returns Updated sandbox record in `running` state.
   */
  markRunning(sandboxIdOrMachineId: string, incomingEpoch?: number): SandboxInstanceRecord {
    return this.manager.markRunning(sandboxIdOrMachineId, incomingEpoch)
  }

  /**
   * Validate an incoming join/reconnect attempt against the monotonic `destroyEpoch` fence.
   * @param sandboxIdOrMachineId - Sandbox ID or `MachineId`.
   * @param incomingEpoch - Candidate destroy epoch.
   * @returns Discriminated validation outcome.
   */
  validateJoinAttempt(sandboxIdOrMachineId: string, incomingEpoch: number): SandboxJoinValidationResult {
    return this.manager.validateJoinAttempt(sandboxIdOrMachineId, incomingEpoch)
  }

  /**
   * Record activity on a sandbox, resetting its `idleSleep` timer.
   * @param sandboxIdOrMachineId - Sandbox ID or `MachineId`.
   * @returns Updated sandbox record.
   */
  recordActivity(sandboxIdOrMachineId: string): SandboxInstanceRecord {
    return this.manager.recordActivity(sandboxIdOrMachineId)
  }

  /**
   * Pause a `running` sandbox into `sleeping` (`idleSleep`).
   * @param sandboxId - Target sandbox ID.
   * @returns Updated sandbox record in `sleeping` state.
   */
  sleep(sandboxId: string): Promise<SandboxInstanceRecord> {
    return this.manager.sleep(sandboxId)
  }

  /**
   * Wake a `sleeping` sandbox back into `running`.
   * @param sandboxId - Target sandbox ID.
   * @returns Updated sandbox record in `running` state.
   */
  wake(sandboxId: string): Promise<SandboxInstanceRecord> {
    return this.manager.wake(sandboxId)
  }

  /**
   * Look up a managed sandbox snapshot by ID or `MachineId`.
   * @param sandboxIdOrMachineId - Sandbox ID or `MachineId`.
   * @returns Sandbox snapshot or `undefined`.
   */
  getSandbox(sandboxIdOrMachineId: string): SandboxInstanceRecord | undefined {
    return this.manager.getSandbox(sandboxIdOrMachineId)
  }

  /**
   * List managed sandboxes with optional filtering.
   * @param filter - Optional state, provider, or sidebar filter.
   * @returns Array of sandbox snapshots.
   */
  listSandboxes(filter?: {
    readonly state?: SandboxLifecycleState
    readonly providerId?: string
    readonly activeOnly?: boolean
  }): readonly SandboxInstanceRecord[] {
    return this.manager.listSandboxes(filter)
  }

  /**
   * Read persisted `.patch` archive metadata for a destroyed sandbox.
   * @param sandboxId - Target sandbox ID.
   * @returns Durable archive metadata or `undefined`.
   */
  getArchive(sandboxId: string): SandboxPatchArchive | undefined {
    return this.manager.getArchive(sandboxId)
  }

  /**
   * Read the monotonic `destroyEpoch` tombstone for an ephemeral machine.
   * @param machineId - Target machine identifier.
   * @returns Tombstoned epoch or `undefined`.
   */
  getDestroyEpochTombstone(machineId: MachineId): number | undefined {
    return this.manager.getDestroyEpochTombstone(machineId)
  }

  /**
   * Subscribe to committed sandbox lifecycle state transitions.
   * @param listener - Lifecycle transition listener.
   * @returns Unsubscribe disposer.
   */
  onLifecycleEvent(listener: (event: SandboxLifecycleEvent) => void): CoreDisposer {
    return this.manager.onLifecycleEvent(listener)
  }

  /**
   * Protocol {@link SandboxProviderContract.create} pass-through.
   * @param spec - Protocol create specification.
   * @returns Provider-native sandbox reference.
   */
  create(spec: SandboxCreateSpec): Promise<SandboxProviderRef> {
    return this.manager.create(spec)
  }

  /**
   * Protocol {@link SandboxProviderContract.pause} pass-through.
   * @param ref - Provider reference.
   * @param destroyEpoch - Monotonic destroy epoch.
   */
  pause(ref: SandboxProviderRef, destroyEpoch: DestroyEpoch): Promise<void> {
    return this.manager.pause(ref, destroyEpoch)
  }

  /**
   * Protocol {@link SandboxProviderContract.resume} pass-through.
   * @param ref - Provider reference.
   * @param destroyEpoch - Monotonic destroy epoch.
   */
  resume(ref: SandboxProviderRef, destroyEpoch: DestroyEpoch): Promise<void> {
    return this.manager.resume(ref, destroyEpoch)
  }

  /**
   * Destroy a managed sandbox by ID with pre-destroy `.patch` archive barrier and epoch tombstone.
   * @param sandboxId - Target sandbox ID.
   * @param reason - Optional destroy trigger reason.
   * @returns Terminal sandbox record.
   */
  destroy(sandboxId: string, reason?: SandboxDestroyReason): Promise<SandboxInstanceRecord>
  /**
   * Protocol {@link SandboxProviderContract.destroy} overload.
   * @param ref - Provider reference.
   * @param destroyEpoch - Monotonic destroy epoch.
   */
  destroy(ref: SandboxProviderRef, destroyEpoch: DestroyEpoch): Promise<void>
  destroy(
    target: string | SandboxProviderRef,
    reasonOrEpoch?: SandboxDestroyReason | DestroyEpoch,
  ): Promise<SandboxInstanceRecord | void> {
    if (typeof target === 'string') {
      const reason: SandboxDestroyReason = typeof reasonOrEpoch === 'string' ? reasonOrEpoch : 'manual_destroy'
      return this.manager.destroy(target, reason)
    }
    return this.manager.destroy(target, reasonOrEpoch as DestroyEpoch)
  }

  /**
   * Protocol {@link SandboxProviderContract.inspect} pass-through.
   * @param ref - Provider reference.
   * @returns Running and paused status flags.
   */
  inspect(ref: SandboxProviderRef): Promise<{ readonly running: boolean; readonly paused: boolean }> {
    return this.manager.inspect(ref)
  }
}

/**
 * Load `@deepseek-ai/dsh-sandbox-provider`: register `ctx.sandboxProvider` backed by `ctx.daemonRegistry`,
 * mount enabled provider adapters onto `ctx.daemonRegistry`, and start the idle/TTL reaper.
 * @param ctx - Cordis context owning plugin lifecycle.
 * @param config - Optional sandbox provider and adapter configuration.
 */
export function apply(ctx: Context, config: Config = {}): void {
  if (config.enabled === false) return

  const adapters: SandboxProviderAdapter[] = []
  if (config.docker?.enabled !== false) {
    adapters.push(new DockerSandboxAdapter(config.docker))
  }
  if (config.computesdk?.enabled === true) {
    adapters.push(new ComputeSdkSandboxAdapter(config.computesdk))
  }
  if (config.e2b?.enabled === true) {
    adapters.push(new E2bSandboxAdapter(config.e2b))
  }
  if (config.localProcess?.enabled === true) {
    adapters.push(new LocalProcessSandboxAdapter(config.localProcess))
  }

  const managerOptions: EphemeralSandboxManagerOptions = {
    daemonRegistry: ctx.daemonRegistry,
    adapters,
    ...(config.defaultProviderId !== undefined ? { defaultProviderId: config.defaultProviderId } : {}),
    ...(config.hubUrl !== undefined ? { hubUrl: config.hubUrl } : {}),
    ...(config.archiveDir !== undefined ? { archiveDir: config.archiveDir } : {}),
    ...(config.archiveTtlMs !== undefined ? { archiveTtlMs: config.archiveTtlMs } : {}),
    ...(config.defaultIdleSleepMs !== undefined ? { defaultIdleSleepMs: config.defaultIdleSleepMs } : {}),
    ...(config.defaultTtlMs !== undefined ? { defaultTtlMs: config.defaultTtlMs } : {}),
  }

  const manager = new EphemeralSandboxManager(managerOptions)
  new CordisSandboxProviderService(ctx, manager)

  for (const adapter of adapters) {
    ctx.effect(
      () => ctx.daemonRegistry.registerSandboxProvider(adapter),
      `sandbox-provider: register ${adapter.providerId}`,
    )
  }

  const reaperIntervalMs = config.reaperIntervalMs ?? 15_000
  if (reaperIntervalMs > 0) {
    manager.startReaper(reaperIntervalMs)
    ctx.effect(() => () => {
      manager.stopReaper()
    }, 'sandbox-provider: stop reaper')
  }
}
