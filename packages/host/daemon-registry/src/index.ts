/**
 * Cordis plugin entry for `@deepseek-ai/dsh-daemon-registry`.
 *
 * Registers three first-class Cloud Hub Core platform services on Cordis `Context`:
 * - `ctx.daemonRegistry` ({@link CordisDaemonRegistryService})
 * - `ctx.dshFs` ({@link CordisDshFsService})
 * - `ctx.sessionLifecycle` ({@link CordisSessionLifecycleService})
 *
 * When `ctx.webServer` is mounted, automatically registers `/api/daemons` (required session auth)
 * and the `/api/daemon/ws` WebSocket upgrade carrier (authenticated inside Noise_NK + Ed25519).
 *
 * @module @deepseek-ai/dsh-daemon-registry
 */

import { Service, type Context } from '@deepseek-ai/cordis'
import type { WebAuthPolicy, WebAuthRequest } from '@deepseek-ai/dsh-host-webserver'
import z from '@deepseek-ai/schemastery'
import type {
  CoreDisposer,
  DaemonRegistryService,
  DirectAttachTicket,
  ExecutionPolicyEnvelope,
  ExecutionWorldRpcRequest,
  ExecutionWorldRpcResponse,
  ExecutionWorldRpcStreamEvent,
  IssuePolicyEnvelopeInput,
  MachineId,
  MachineNode,
  MachineNodeChangeEvent,
  MachineOnlineStatus,
  MintDirectAttachTicketInput,
  SandboxProviderContract,
} from '@deepseek-ai/dsh-daemon-protocol'
import {
  DAEMON_API_PREFIX,
  DAEMON_WS_PATH,
  DaemonBroker,
  type HeartbeatOptions,
  type InvokeRpcOptions,
} from './broker.ts'
import { CordisDshFsService, type DshFsConfig } from './dsh-fs.ts'
import { CordisSessionLifecycleService } from './session-lifecycle.ts'
import type {
  DaemonRegistryStore,
  IssueStorePairingTokenInput,
  PublicHubIdentity,
  StoredMachineRecord,
  StoreIssuedPairingToken,
} from './store.ts'

export {
  DAEMON_API_PREFIX,
  DAEMON_WS_PATH,
  DaemonBroker,
  STALE_EPOCH_CLOSE_CODE,
  startStandaloneBroker,
} from './broker.ts'
export type {
  DaemonBrokerOptions,
  HeartbeatOptions,
  InvokeRpcOptions,
  InvokeRpcPolicyOptions,
  StandaloneBrokerHandle,
  StandaloneBrokerOptions,
} from './broker.ts'
export {
  CordisDshFsService,
  DshFsHostService,
} from './dsh-fs.ts'
export type {
  DshFsConfig,
  DshFsService,
  ResolvedDshFsRoots,
} from './dsh-fs.ts'
export {
  DAEMON_REGISTRY_ERROR_CODES,
  DaemonRegistryError,
} from './errors.ts'
export type {
  DaemonRegistryErrorCode,
} from './errors.ts'
export {
  CordisSessionLifecycleService,
  SessionLifecycleHostService,
} from './session-lifecycle.ts'
export type {
  SessionLifecycleEvent,
  SessionLifecycleEventInput,
  SessionLifecycleEventKind,
  SessionLifecycleService,
} from './session-lifecycle.ts'
export {
  DaemonRegistryStore,
} from './store.ts'
export type {
  ClaimPairingTokenInput,
  ClaimPairingTokenResult,
  DaemonRegistryStoreOptions,
  HubIdentity,
  IssueStorePairingTokenInput,
  MachineSasState,
  PendingSasRecord,
  PublicHubIdentity,
  StoredMachineRecord,
  StoredPairingTokenRecord,
  StoreIssuedPairingToken,
  VerifyReconnectResult,
} from './store.ts'

declare module '@deepseek-ai/cordis' {
  interface Context {
    /** Cloud Hub paired daemon registry, WSS broker, and Execution World RPC client. */
    daemonRegistry: CordisDaemonRegistryService
    /** Hub-authoritative `dshfs://` filesystem governance and remote proxy service. */
    dshFs: CordisDshFsService
    /** Unified Cloud Hub session lifecycle state publisher and event stream. */
    sessionLifecycle: CordisSessionLifecycleService
  }
}

/** Plugin configuration for `@deepseek-ai/dsh-daemon-registry`. */
export interface Config {
  /** Whether to mount HTTP `/api/daemons/*` and WS `/api/daemon/ws` routes on `ctx.webServer` (default `true`). */
  readonly enabled?: boolean
  /** Optional persistent data directory for `0600` Hub keypairs and pairing state (omitted runs in-memory). */
  readonly dataDir?: string
  /** Optional explicit Hub identifier (`hub_<id>`). */
  readonly hubId?: string
  /** Optional advertised Hub origin URL (auto-populated from `ctx.webServer` when available). */
  readonly hubUrl?: string
  /** Optional DSH-FS area root overrides. */
  readonly dshFs?: DshFsConfig
  /** Optional heartbeat overrides (defaults strictly to `UNIFIED_HEARTBEAT_CONFIG`). */
  readonly heartbeat?: HeartbeatOptions
}

/** Runtime configuration schema for `@deepseek-ai/dsh-daemon-registry`. */
export const Config: z<Config> = z.object({
  enabled: z.boolean().default(true),
  dataDir: z.string(),
  hubId: z.string(),
  hubUrl: z.string(),
  dshFs: z.object({
    dshHome: z.string(),
    fsRoot: z.string(),
    roRoot: z.string(),
    runRoot: z.string(),
  }),
  heartbeat: z.object({
    pingIntervalMs: z.number(),
    pingTimeoutMs: z.number(),
    maxConsecutiveMisses: z.number(),
    wakeDriftGraceMs: z.number(),
    gracefulShutdownFenceMs: z.number(),
  }),
})

/** Cordis plugin name. */
export const name = 'daemon-registry'

/**
 * Determine HTTP admission policy for `/api/daemon/ws` upgrades.
 * Daemon carriers authenticate cryptographically inside Noise_NK + Ed25519 + credential verifier,
 * so non-upgrade requests are denied unconditionally and WebSocket upgrades pass directly into Noise_NK.
 */
function resolveDaemonUpgradePolicy(request: WebAuthRequest): WebAuthPolicy {
  return request.transport === 'upgrade' ? 'anonymous' : 'deny'
}

/** Cordis service wrapper installing {@link DaemonBroker} as `ctx.daemonRegistry`. */
export class CordisDaemonRegistryService extends Service implements DaemonRegistryService {
  /** Underlying {@link DaemonBroker} managing WSS carriers, epoch fencing, and RPC dispatch. */
  readonly broker: DaemonBroker

  /**
   * Create and install `ctx.daemonRegistry` on a Cordis context.
   * @param ctx - Cordis context owning the service lifecycle.
   * @param broker - Underlying broker instance.
   */
  constructor(ctx: Context, broker: DaemonBroker) {
    super(ctx, 'daemonRegistry')
    this.broker = broker
    ctx.effect(() => async () => {
      await this.broker.close()
    }, 'daemon-registry: close broker')
  }

  /** Underlying identity and pairing store. */
  get store(): DaemonRegistryStore {
    return this.broker.store
  }

  /**
   * Return the public-only Hub identity projection.
   * @returns Public Hub identity keys.
   */
  getPublicIdentity(): PublicHubIdentity {
    return this.broker.store.getPublicIdentity()
  }

  /**
   * Issue a Hub-signed pairing token (`dsh_pair_v1_`, `dsh_ak_v1_`, or ephemeral 5m join token).
   * @param input - Token issuance parameters.
   * @returns Signed token string (returned once) and verifier-only metadata record.
   */
  issuePairingToken(
    input: Omit<Extract<IssueStorePairingTokenInput, { readonly kind: 'persistent' }>, 'hubUrl'> & { readonly hubUrl?: string }
      | Omit<Extract<IssueStorePairingTokenInput, { readonly kind: 'ephemeral' }>, 'hubUrl'> & { readonly hubUrl?: string }
      | Omit<Extract<IssueStorePairingTokenInput, { readonly kind: 'headless_ci' }>, 'hubUrl'> & { readonly hubUrl?: string },
  ): StoreIssuedPairingToken {
    return this.broker.issuePairingToken(input)
  }

  /**
   * Confirm a machine's pending terminal + Web UI SAS code.
   * @param machineId - Target machine identifier.
   * @param expectedShortCode - Optional 64-bit 4x4 uppercase hex SAS short code to verify.
   * @returns Updated machine record.
   */
  confirmMachineSas(machineId: MachineId, expectedShortCode?: string): StoredMachineRecord {
    return this.broker.confirmMachineSas(machineId, expectedShortCode)
  }

  /**
   * Invoke an Execution World RPC over the active encrypted Noise_NK carrier.
   * @param machineId - Target paired machine identifier.
   * @param method - Execution World RPC method name.
   * @param params - Structured RPC parameters.
   * @param opts - Optional policy constraints, step lease, stream callback, timeout, and abort signal.
   * @returns Decoded RPC result payload.
   */
  invoke(
    machineId: MachineId,
    method: string,
    params: Readonly<Record<string, unknown>>,
    opts?: InvokeRpcOptions,
  ): Promise<unknown> {
    return this.broker.invoke(machineId, method, params, opts)
  }

  listMachines(filter?: {
    readonly status?: MachineOnlineStatus
    readonly tag?: string
  }): readonly MachineNode[] {
    return this.broker.listMachines(filter)
  }

  getMachine(machineId: MachineId): MachineNode | undefined {
    return this.broker.getMachine(machineId)
  }

  registerSandboxProvider(provider: SandboxProviderContract): CoreDisposer {
    return this.broker.registerSandboxProvider(provider)
  }

  getSandboxProvider(providerId: string): SandboxProviderContract | undefined {
    return this.broker.getSandboxProvider(providerId)
  }

  dispatchRpc(
    machineId: MachineId,
    request: ExecutionWorldRpcRequest,
    signal?: AbortSignal,
  ): Promise<ExecutionWorldRpcResponse> {
    return this.broker.dispatchRpc(machineId, request, signal)
  }

  openRpcStream(
    machineId: MachineId,
    request: ExecutionWorldRpcRequest,
    onEvent: (event: ExecutionWorldRpcStreamEvent) => void,
    signal?: AbortSignal,
  ): Promise<ExecutionWorldRpcResponse> {
    return this.broker.openRpcStream(machineId, request, onEvent, signal)
  }

  issuePolicyEnvelope(input: IssuePolicyEnvelopeInput): Promise<ExecutionPolicyEnvelope> {
    return this.broker.issuePolicyEnvelope(input)
  }

  mintDirectAttachTicket(input: MintDirectAttachTicketInput): Promise<DirectAttachTicket> {
    return this.broker.mintDirectAttachTicket(input)
  }

  revokeMachine(machineId: MachineId, reason?: string): Promise<void> {
    return this.broker.revokeMachine(machineId, reason)
  }

  onMachineChange(listener: (event: MachineNodeChangeEvent) => void): CoreDisposer {
    return this.broker.onMachineChange(listener)
  }
}

/**
 * Load `@deepseek-ai/dsh-daemon-registry`: register `ctx.dshFs`, `ctx.sessionLifecycle`,
 * and `ctx.daemonRegistry`, and attach `/api/daemons/*` + `/api/daemon/ws` to `ctx.webServer` when available.
 * @param ctx - Cordis context owning the plugin lifecycle.
 * @param config - Optional registry, DSH-FS, and heartbeat configuration.
 */
export function apply(ctx: Context, config: Config = {}): void {
  const dshFsService = new CordisDshFsService(ctx, config.dshFs)
  new CordisSessionLifecycleService(ctx)

  const broker = new DaemonBroker({
    storeOptions: {
      ...(config.dataDir !== undefined ? { dataDir: config.dataDir } : {}),
      ...(config.hubId !== undefined ? { hubId: config.hubId } : {}),
    },
    dshFs: dshFsService.host,
    ...(config.hubUrl !== undefined ? { hubUrl: config.hubUrl } : {}),
    ...(config.heartbeat !== undefined ? { heartbeat: config.heartbeat } : {}),
  })

  new CordisDaemonRegistryService(ctx, broker)

  if (config.enabled === false) return

  ctx.inject(['webServer'], (webCtx) => {
    if (config.hubUrl === undefined && webCtx.webServer.port !== undefined) {
      try {
        broker.setHubUrl(webCtx.webServer.getOrigin())
      } catch (_error) {
        // Ignore if bind address cannot be expressed as a URL origin.
      }
    }

    webCtx.effect(
      () => webCtx.webServer.register({
        kind: 'prefix',
        path: DAEMON_API_PREFIX,
        auth: 'required',
        handler: async (req, res) => {
          await broker.handleHttpRequest(req, res)
        },
      }),
      'daemon-registry: /api/daemons routes',
    )

    webCtx.effect(
      () => webCtx.webServer.registerUpgrade({
        path: DAEMON_WS_PATH,
        auth: resolveDaemonUpgradePolicy,
        handler: (req, socket, head) => {
          broker.handleUpgrade(req, socket, head)
        },
      }),
      'daemon-registry: /api/daemon/ws upgrade',
    )
  })
}
