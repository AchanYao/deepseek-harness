/**
 * The 6 minimal DSH Core platform seam interfaces for Cloud Hub + paired `dshd`:
 * 1. {@link DaemonRegistryService} (`ctx.daemonRegistry`)
 * 2. {@link CoreDshFsService} (`ctx.dshFs`)
 * 3. {@link CoreSessionLifecycleService} (`ctx.sessionLifecycle`)
 * 4. {@link CoreSessionLeaseService} (`ctx.sessionLease`)
 * 5. {@link CoreExecutionMiddleware} (`ctx.shell.interceptEnv`, `ctx.tools.useMiddleware`, `selectPanel`, `notices`)
 * 6. {@link RemoteEnvironmentResource} + {@link CoreWorkspaceEnvironmentService}
 *
 * Strictly zero circular coupling and zero business-workflow absorption into Core.
 *
 * @module @deepseek-ai/dsh-daemon-protocol/core-seams
 */

import type {
  DirectAttachScope,
  DirectAttachTicket,
  DshFsArea,
  ExecutionPolicyEnvelope,
  ExecutionWorldRpcCall,
  ExecutionWorldRpcRequest,
  ExecutionWorldRpcResponse,
  ExecutionWorldRpcStreamEvent,
  GrantTier,
  NmemEnvScrub,
  RemoteDshFsRequest,
  RemoteDshFsResponse,
  StepCredentialLease,
  WritableDshFsUri,
} from './execution-world.ts'
import type {
  DestroyEpoch,
  LeaseEpoch,
  LlmProxyLease,
  SandboxProviderContract,
  SessionLeaseState,
} from './lifecycle.ts'
import type {
  MachineId,
  MachineNode,
  MachineOnlineStatus,
} from './transport.ts'

/** Reusable teardown callback returned by Core seam subscriptions and registrations. */
export type CoreDisposer = () => void

/** Inputs required by {@link DaemonRegistryService.issuePolicyEnvelope}. */
export interface IssuePolicyEnvelopeInput {
  /** Target machine identifier. */
  readonly machineId: MachineId
  /** Session identifier owning this execution. */
  readonly sessionId: string
  /** Optional turn identifier narrowing policy lifetime. */
  readonly turnId?: string
  /** Authoritative grant tier. */
  readonly grantTier: GrantTier
  /** Remote workspace root on the target machine. */
  readonly workspaceRoot: string
  /** Permitted write path roots inside `workspaceRoot`. */
  readonly writePaths: readonly string[]
  /** Optional read-only path exclusions inside `workspaceRoot`. */
  readonly readOnlyPaths?: readonly string[]
  /** Whether child processes may access the network. */
  readonly allowNetwork: boolean
  /** Step-scoped external credential leases (memory-only, revoke <=10s). */
  readonly stepCredentialLeases?: readonly StepCredentialLease[]
  /** External memory env-scrubbing and targeted `NMEM_AGENT_ID` injection policy. */
  readonly nmemEnvScrub: NmemEnvScrub
  /** Policy validity duration in milliseconds. */
  readonly ttlMs: number
}

/** Inputs required by {@link DaemonRegistryService.mintDirectAttachTicket}. */
export interface MintDirectAttachTicketInput {
  /** Target machine identifier. */
  readonly machineId: MachineId
  /** Client session receiving this short-lived ticket. */
  readonly clientSessionId: string
  /** Current Hub authentication epoch for immediate revocation coupling. */
  readonly authEpoch: number
  /** Strictly scoped PTY or workspace-file target. */
  readonly scope: DirectAttachScope
  /** Ticket lifetime in milliseconds. */
  readonly ttlMs: number
}

/** Change notification emitted by {@link DaemonRegistryService}. */
export interface MachineNodeChangeEvent {
  /** Change category. */
  readonly kind: 'paired' | 'status_changed' | 'endpoint_switched' | 'revoked' | 'archived'
  /** Updated machine snapshot. */
  readonly machine: MachineNode
  /** Previous online status when `kind === 'status_changed'`. */
  readonly previousStatus?: MachineOnlineStatus
}

/**
 * Core Seam #1 (`ctx.daemonRegistry`):
 * Owns paired `MachineNode`s, multi-path connection pooling (outbound WSS + Tailscale),
 * Execution World RPC routing, `SandboxProviderContract` registration, `DirectAttachTicket`
 * minting, and Ed25519-signed `ExecutionPolicyEnvelope` issuance.
 */
export interface DaemonRegistryService {
  /** Return a snapshot of all registered machines matching optional filters. */
  listMachines(filter?: {
    readonly status?: MachineOnlineStatus
    readonly tag?: string
  }): readonly MachineNode[]
  /** Look up one registered machine by `MachineId`. */
  getMachine(machineId: MachineId): MachineNode | undefined
  /** Register a thin ephemeral `SandboxProviderContract` extension (returns disposer). */
  registerSandboxProvider(provider: SandboxProviderContract): CoreDisposer
  /** Look up a registered sandbox provider by `providerId`. */
  getSandboxProvider(providerId: string): SandboxProviderContract | undefined
  /** Dispatch a single request/response Execution World RPC to a paired `dshd` node. */
  dispatchRpc(
    machineId: MachineId,
    request: ExecutionWorldRpcRequest,
    signal?: AbortSignal,
  ): Promise<ExecutionWorldRpcResponse>
  /** Open a bidirectional or server-streaming Execution World RPC channel (PTY, subprocess, PTC, ACP). */
  openRpcStream(
    machineId: MachineId,
    request: ExecutionWorldRpcRequest,
    onEvent: (event: ExecutionWorldRpcStreamEvent) => void,
    signal?: AbortSignal,
  ): Promise<ExecutionWorldRpcResponse>
  /** Issue an Ed25519-signed {@link ExecutionPolicyEnvelope} for a scoped remote operation. */
  issuePolicyEnvelope(input: IssuePolicyEnvelopeInput): Promise<ExecutionPolicyEnvelope>
  /** Mint a short-lived Hub-signed {@link DirectAttachTicket} for 0-1 hop Client <-> `dshd` fast-path. */
  mintDirectAttachTicket(input: MintDirectAttachTicketInput): Promise<DirectAttachTicket>
  /** Revoke a machine, drop its active carrier with `4403`, and invalidate active tickets and leases. */
  revokeMachine(machineId: MachineId, reason?: string): Promise<void>
  /** Subscribe to machine online/status/endpoint/revocation updates. */
  onMachineChange(listener: (event: MachineNodeChangeEvent) => void): CoreDisposer
}

/** Validation outcome returned synchronously by a registered DSH-FS subpath handler. */
export type DshFsValidationOutcome =
  | { readonly ok: true }
  | {
    readonly ok: false
    readonly code: 'DSH_FS_VALIDATION_FAILED' | 'DSH_FS_CONFLICT' | 'DSH_FS_FORBIDDEN'
    readonly message: string
    readonly allowed?: readonly string[]
    readonly latestRev?: number
  }

/** Subpath governance registration accepted by {@link CoreDshFsService.registerSubpath}. */
export interface DshFsSubpathRegistration {
  /** Mounted DSH-FS area (`fs`, `ro`, or `run`). */
  readonly area: DshFsArea
  /** Relative subpath prefix governed by this registration (e.g. `board`, `roles`). */
  readonly subpath: string
  /** Optional synchronous write validator invoked before committing writes to this subpath. */
  readonly validateWrite?: (uri: WritableDshFsUri, content: string, expectedRev?: number) => DshFsValidationOutcome
  /** Optional commit hook invoked after atomic write acceptance. */
  readonly onCommit?: (uri: WritableDshFsUri, committedRev: number) => void
}

/**
 * Core Seam #2 (`ctx.dshFs`):
 * Enforces physical isolation across RW `~/.dsh/fs`, RO `~/.dsh/ro`, and `<run>`,
 * governs subpath registration with synchronous `validateWrite`/`commitWrite`, and serves
 * the remote `dshfs://` RPC proxy for all paired `dshd` daemons (zero validation bypass).
 */
export interface CoreDshFsService {
  /** Register a governed subpath handler (returns disposer). */
  registerSubpath(registration: DshFsSubpathRegistration): CoreDisposer
  /** Synchronously validate a proposed write against the owning subpath contract. */
  validateWrite(uri: WritableDshFsUri, content: string, expectedRev?: number): DshFsValidationOutcome
  /** Atomically commit a validated write and return its incremented revision. */
  commitWrite(uri: WritableDshFsUri, content: string, expectedRev?: number): Promise<{ readonly committedRev: number }>
  /** Handle an authenticated `dshfs://` remote request originating from a paired `dshd` node. */
  handleRemoteRequest(
    machineId: MachineId,
    sessionId: string,
    request: RemoteDshFsRequest,
  ): Promise<RemoteDshFsResponse>
}

/** Authoritative unified session lifecycle statuses published across Core and all plugins. */
export type CoreSessionLifecycleStatus =
  | 'idle'
  | 'running'
  | 'ready'
  | 'needs_attention'
  | 'queued_machine_offline'
  | 'worker_leased'

/** Snapshot record emitted by {@link CoreSessionLifecycleService}. */
export interface CoreSessionLifecycleRecord {
  /** Session identifier. */
  readonly sessionId: string
  /** Current authoritative lifecycle status. */
  readonly status: CoreSessionLifecycleStatus
  /** Bound target machine identifier, if remote/paired. */
  readonly machineId?: MachineId
  /** Optional short machine-readable reason or detail token. */
  readonly reason?: string
  /** Timestamp (Unix ms) of the last transition. */
  readonly updatedAtMs: number
}

/**
 * Core Seam #3 (`ctx.sessionLifecycle`):
 * Unified publisher and query surface for `idle | running | ready | needs_attention |
 * queued_machine_offline | worker_leased` session states.
 */
export interface CoreSessionLifecycleService {
  /** Read the current lifecycle record for a session. */
  getState(sessionId: string): CoreSessionLifecycleRecord | undefined
  /** Publish a committed session lifecycle transition. */
  publishTransition(
    sessionId: string,
    status: CoreSessionLifecycleStatus,
    metadata?: { readonly machineId?: MachineId; readonly reason?: string },
  ): CoreSessionLifecycleRecord
  /** List all sessions currently in a given lifecycle status. */
  listByStatus(status: CoreSessionLifecycleStatus): readonly CoreSessionLifecycleRecord[]
  /** Subscribe to lifecycle transition announcements (returns disposer). */
  subscribe(listener: (record: CoreSessionLifecycleRecord) => void): CoreDisposer
}

/** Single append-only Turn WAL entry drained idempotently from a `worker_leased` daemon back to Hub. */
export interface SessionWalEntry {
  /** Monotonic per-session sequence number (`>= 1`). */
  readonly seq: number
  /** Lease epoch that produced this entry (stale epochs are rejected). */
  readonly leaseEpoch: LeaseEpoch
  /** Event creation timestamp in Unix milliseconds. */
  readonly tsMs: number
  /** Serialized session event payload JSON. */
  readonly eventJson: string
}

/** Result of idempotently draining append-only WAL entries into Cloud Hub. */
export type WalDrainResult =
  | { readonly ok: true; readonly ackedUpToSeq: number }
  | { readonly ok: false; readonly reason: 'stale_lease_epoch' | 'non_contiguous_seq' | 'session_not_leased'; readonly expectedSeq?: number }

/**
 * Core Seam #4 (`ctx.sessionLease`, Phase 4 `runner` activation):
 * Drives the `master_owned <-> handoff_pending <-> worker_leased(leaseEpoch) <-> fencing`
 * state machine, short-lived `LlmProxyLease` issuance/revocation, and idempotent WAL replay.
 */
export interface CoreSessionLeaseService {
  /** Read the current lease state of a session. */
  getLeaseState(sessionId: string): SessionLeaseState
  /** Begin handing a `master_owned` session to a target `runner`-capable machine. */
  beginHandoff(sessionId: string, targetMachineId: MachineId, deadlineMs: number): Promise<SessionLeaseState>
  /** Complete handoff once the worker confirms readiness and mint its fenced `LlmProxyLease`. */
  activateWorkerLease(sessionId: string, machineId: MachineId, leaseEpoch: LeaseEpoch): Promise<LlmProxyLease>
  /** Idempotently append contiguous WAL events from the active leased worker. */
  drainWalEntries(sessionId: string, machineId: MachineId, entries: readonly SessionWalEntry[]): Promise<WalDrainResult>
  /** Fence a leased worker, immediately revoke its `LlmProxyLease`, and reclaim `master_owned`. */
  fenceAndReclaim(
    sessionId: string,
    reason: 'normal_return' | 'heartbeat_timeout' | 'machine_revoked' | 'operator_reclaim',
  ): Promise<SessionLeaseState>
}

/** Context supplied to a registered {@link ShellEnvInterceptor}. */
export interface ShellEnvInterceptContext {
  /** Session identifier spawning the subprocess. */
  readonly sessionId: string
  /** Target machine identifier, when executing on a paired `dshd`. */
  readonly machineId?: MachineId
  /** Working directory of the spawned command. */
  readonly cwd: string
  /** Mutable-overlay candidate environment entries to add or remove (`undefined` deletes a key). */
  readonly envOverrides: Record<string, string | undefined>
}

/** Formal per-session shell environment interceptor (`ctx.shell.interceptEnv`). */
export type ShellEnvInterceptor = (context: ShellEnvInterceptContext) => Promise<void> | void

/** Invocation context passed through formal tool execution middleware (`ctx.tools.useMiddleware`). */
export interface ToolMiddlewareContext {
  /** Session identifier executing the tool. */
  readonly sessionId: string
  /** Tool name being invoked. */
  readonly toolName: string
  /** Target machine identifier, when dispatched to `dshd`. */
  readonly machineId?: MachineId
  /** Optional underlying Execution World RPC call metadata. */
  readonly rpcCall?: ExecutionWorldRpcCall
}

/** Formal tool execution middleware (`ctx.tools.useMiddleware`). */
export type ToolExecutionMiddleware = (
  context: ToolMiddlewareContext,
  next: () => Promise<unknown>,
) => Promise<unknown>

/** Notice item published into the unified Core `notices` slot. */
export interface CoreNoticeItem {
  /** Unique notice identifier. */
  readonly id: string
  /** Visual severity level. */
  readonly severity: 'info' | 'warning' | 'error'
  /** Concise owner-facing title. */
  readonly title: string
  /** Optional concise detail text. */
  readonly detail?: string
  /** Optional panel deep-link target when the user clicks the notice. */
  readonly actionPanel?: {
    readonly panelId: string
    readonly params?: Readonly<Record<string, string | number | boolean>>
  }
}

/**
 * Core Seam #5 (`ctx.shell.interceptEnv` + `ctx.tools.useMiddleware` + parameterized
 * `ctx.layout.selectPanel(id, params)` + `notices` slot):
 * Eliminates external monkey-patches and ad-hoc bus shims across Hub plugins.
 */
export interface CoreExecutionMiddleware {
  /** Register a per-session shell environment interceptor (returns disposer). */
  interceptEnv(interceptor: ShellEnvInterceptor): CoreDisposer
  /** Register a formal tool execution middleware wrapper (returns disposer). */
  useToolMiddleware(middleware: ToolExecutionMiddleware): CoreDisposer
  /** Navigate to a UI panel with typed deep-link parameters. */
  selectPanel(panelId: string, params?: Readonly<Record<string, string | number | boolean>>): Promise<void> | void
  /** Publish a notice into the unified Core `notices` slot (returns disposer to dismiss). */
  publishNotice(notice: CoreNoticeItem): CoreDisposer
}

/**
 * Core Seam #6 (`RemoteEnvironmentResource`):
 * Remote-aware workspace environment descriptor eliminating Hub-local `stat()` / `mkdir(cwd)` assumptions.
 */
export type RemoteEnvironmentResource =
  | {
    readonly kind: 'daemon_dir'
    readonly machineId: MachineId
    readonly path: string
    readonly label?: string
  }
  | {
    readonly kind: 'ephemeral_sandbox'
    readonly machineId: MachineId
    readonly providerId: string
    readonly path: string
    readonly destroyEpoch: DestroyEpoch
    readonly label?: string
  }

/** Registry seam managing remote-aware {@link RemoteEnvironmentResource} bindings on Cloud Hub. */
export interface CoreWorkspaceEnvironmentService {
  /** Resolve the remote environment resource bound to a workspace identifier. */
  resolveEnvironment(workspaceId: string): RemoteEnvironmentResource | undefined
  /** List all registered remote environment resources, optionally filtered by `machineId`. */
  listEnvironments(machineId?: MachineId): readonly RemoteEnvironmentResource[]
  /** Bind a workspace identifier to a remote environment resource (returns disposer). */
  registerEnvironment(workspaceId: string, resource: RemoteEnvironmentResource): CoreDisposer
}

/**
 * Type guard verifying whether an unknown value is a valid {@link RemoteEnvironmentResource} shape.
 * @param value - Candidate value to inspect.
 * @returns `true` when `value` matches either `daemon_dir` or `ephemeral_sandbox`.
 */
export function isRemoteEnvironmentResource(value: unknown): value is RemoteEnvironmentResource {
  if (typeof value !== 'object' || value === null) return false
  const record = value as Record<string, unknown>
  if (typeof record['machineId'] !== 'string' || typeof record['path'] !== 'string') return false
  if (record['kind'] === 'daemon_dir') return true
  if (record['kind'] === 'ephemeral_sandbox') {
    return typeof record['providerId'] === 'string'
      && typeof record['destroyEpoch'] === 'number'
      && Number.isSafeInteger(record['destroyEpoch'])
      && record['destroyEpoch'] >= 1
  }
  return false
}
