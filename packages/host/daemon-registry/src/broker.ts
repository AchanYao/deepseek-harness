/**
 * Outbound WSS Broker, Noise_NK_25519_ChaChaPoly_SHA256 responder, single-active-carrier
 * monotonic epoch fencing + Make-Before-Break (MBB), unified heartbeat monitor,
 * Execution World RPC client, HTTP `/api/daemons/*` management routes, and standalone broker helper.
 *
 * Security invariants:
 * - Every WebSocket carrier completes Noise_NK before any application frame is processed.
 * - `auth_hello` verifies Ed25519 `proofSig` bound to the Noise handshake transcript hash.
 * - Pairing tokens enforce single-use atomic claim lock, anti-race `claimMac`, and verifier-only storage.
 * - Strictly monotonic `carrierEpoch` fencing prevents dual-active carriers; `mbb_abort`,
 *   `graceful_shutdown`, and `revoke` clear uncommitted `candidateEpoch` back to `0`.
 * - HTTP management routes live exclusively under `/api/daemons/*` and WS under `/api/daemon/ws`.
 *
 * @module @deepseek-ai/dsh-daemon-registry/broker
 */

import { randomBytes, randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import type { Duplex } from 'node:stream'
import { brandNumber, brandString } from '@deepseek-ai/dsh-brand'
import {
  createNoiseNKResponder,
  DAEMON_WS_CLOSE_CODES,
  decodeWireFrame,
  DEFAULT_SCRUBBED_MEMORY_ENV_KEYS,
  derivePairingSas,
  ed25519PublicKeyHexToB64,
  encodeWireFrame,
  isValidMachineId,
  parseCarrierEpoch,
  signAuthAckProof,
  signDirectAttachTicket,
  signExecutionPolicyEnvelope,
  UNIFIED_HEARTBEAT_CONFIG,
  verifyAuthHelloProof,
  x25519PublicKeyHexToB64,
  type AuthAckFrame,
  type AuthHelloFrame,
  type CarrierEpoch,
  type CoreDisposer,
  type DaemonRegistryService,
  type DirectAttachTicket,
  type DirectAttachTicketId,
  type DirectAttachTicketPayload,
  type ExecutionPolicyEnvelope,
  type ExecutionPolicyPayload,
  type ExecutionWorldRpcErrorCode,
  type ExecutionWorldRpcRequest,
  type ExecutionWorldRpcResponse,
  type ExecutionWorldRpcStreamEvent,
  type GracefulShutdownFrame,
  type GrantTier,
  type IssuePolicyEnvelopeInput,
  type MachineId,
  type MachineNode,
  type MachineNodeChangeEvent,
  type MachineOnlineStatus,
  type MbbAbortFrame,
  type MbbPromoteFrame,
  type MbbStageFrame,
  type MintDirectAttachTicketInput,
  type NoiseTransportSession,
  type PairingTokenId,
  type PingFrame,
  type PongFrame,
  type PtyWireFrame,
  type RemoteDshFsRequest,
  type RpcReqFrame,
  type RpcResFrame,
  type RpcStreamFrame,
  type SandboxProviderContract,
  type Sha256Hex,
  type StepCredentialLease,
  type TransportEndpoint,
  type WalAppendFrame,
  type WireFrame,
} from '@deepseek-ai/dsh-daemon-protocol'
import { WebSocketServer, type RawData, type WebSocket } from 'ws'
import type { DshFsHostService } from './dsh-fs.ts'
import { DaemonRegistryError } from './errors.ts'
import {
  DaemonRegistryStore,
  type DaemonRegistryStoreOptions,
  type IssueStorePairingTokenInput,
  type PendingSasRecord,
  type StoredMachineRecord,
  type StoreIssuedPairingToken,
} from './store.ts'

/** Canonical WebSocket upgrade pathname for outbound `dshd` carriers. */
export const DAEMON_WS_PATH = '/api/daemon/ws' as const

/** Canonical HTTP API prefix for Cloud Hub daemon management endpoints. */
export const DAEMON_API_PREFIX = '/api/daemons' as const

/** WebSocket close code used to fence stale or superseded carrier epochs (`4001`). */
export const STALE_EPOCH_CLOSE_CODE = DAEMON_WS_CLOSE_CODES.REPLACED

const DEFAULT_HANDSHAKE_TIMEOUT_MS = 15_000
const DEFAULT_RPC_TIMEOUT_MS = 30_000
const MAX_HTTP_BODY_BYTES = 1024 * 1024

/** Configurable heartbeat timing overrides (defaults strictly to {@link UNIFIED_HEARTBEAT_CONFIG}). */
export interface HeartbeatOptions {
  /** Ping emission cadence in milliseconds (default `10_000`). */
  readonly pingIntervalMs?: number
  /** Single ping-pong wait timeout in milliseconds (default `15_000`). */
  readonly pingTimeoutMs?: number
  /** Consecutive missed pongs before declaring carrier dead (default `2`). */
  readonly maxConsecutiveMisses?: number
  /** Event-loop/sleep wake-drift grace window in milliseconds (default `2_000`). */
  readonly wakeDriftGraceMs?: number
  /** Graceful shutdown drain fence duration in milliseconds (default `1_000`). */
  readonly gracefulShutdownFenceMs?: number
}

interface ResolvedHeartbeatConfig {
  readonly pingIntervalMs: number
  readonly pingTimeoutMs: number
  readonly maxConsecutiveMisses: number
  readonly wakeDriftGraceMs: number
  readonly gracefulShutdownFenceMs: number
}

/** High-level policy constraint inputs automatically signed into an {@link ExecutionPolicyEnvelope}. */
export interface InvokeRpcPolicyOptions {
  /** Session identifier owning this RPC call (defaults to `'hub-rpc'`). */
  readonly sessionId?: string
  /** Optional turn identifier narrowing policy lifetime. */
  readonly turnId?: string
  /** Authoritative grant tier (`read_only`, `workspace_write`, `edit_verify`, `full_access`). */
  readonly grantTier: GrantTier
  /** Remote workspace root path (defaults to `'/'`). */
  readonly workspaceRoot?: string
  /** Permitted write path roots inside `workspaceRoot`. */
  readonly writePaths?: readonly string[]
  /** Optional read-only path exclusions inside `workspaceRoot`. */
  readonly readOnlyPaths?: readonly string[]
  /** Optional Hub-authorized DSH-FS roots associated with this execution. */
  readonly dshFsRoots?: readonly string[]
  /** Optional explicit `NMEM_AGENT_ID` to inject after scrubbing inherited memory env keys. */
  readonly nmemAgentId?: string
  /** Whether child processes may access the network (default `false`). */
  readonly allowNetwork?: boolean
  /** Policy validity duration in milliseconds (default `60_000`). */
  readonly ttlMs?: number
  /** Optional step-scoped in-memory credential leases. */
  readonly stepCredentialLeases?: readonly StepCredentialLease[]
}

/** Options accepted by {@link DaemonBroker.invoke}. */
export interface InvokeRpcOptions {
  /** Pre-signed Hub {@link ExecutionPolicyEnvelope} to attach verbatim. */
  readonly policyEnvelope?: ExecutionPolicyEnvelope
  /** Policy constraints to sign automatically using the Hub Ed25519 identity key. */
  readonly policy?: InvokeRpcPolicyOptions
  /** Optional step-scoped external credential lease attached to `rpc_req`. */
  readonly stepLease?: StepCredentialLease
  /** Per-call RPC timeout in milliseconds (default `30_000`). */
  readonly timeoutMs?: number
  /** Optional cancellation signal aborting the in-flight RPC wait. */
  readonly signal?: AbortSignal
  /** Optional callback receiving incremental {@link RpcStreamFrame} chunks before terminal response. */
  readonly onStream?: (frame: RpcStreamFrame) => void
}

/** Options constructing a {@link DaemonBroker}. */
export interface DaemonBrokerOptions {
  /** Optional existing {@link DaemonRegistryStore}; created automatically if omitted. */
  readonly store?: DaemonRegistryStore
  /** Shorthand persistent data directory passed to {@link DaemonRegistryStore} when `store` is omitted. */
  readonly dataDir?: string
  /** Store configuration used when `store` is omitted. */
  readonly storeOptions?: DaemonRegistryStoreOptions
  /** Optional Hub {@link DshFsHostService} serving reverse `dshfs.*` RPCs from daemons. */
  readonly dshFs?: DshFsHostService
  /** Authoritative public/reachable Hub URL advertised in endpoints and default token issuance. */
  readonly hubUrl?: string
  /** Optional heartbeat overrides (defaults strictly to {@link UNIFIED_HEARTBEAT_CONFIG}). */
  readonly heartbeat?: HeartbeatOptions
  /** Handshake completion deadline in milliseconds (default `15_000`). */
  readonly handshakeTimeoutMs?: number
  /** Optional clock provider (defaults to `Date.now`). */
  readonly now?: () => number
}

/** Options launching a standalone HTTP + WSS Hub broker via {@link startStandaloneBroker}. */
export interface StandaloneBrokerOptions extends DaemonBrokerOptions {
  /** Concrete interface bind host (default `'127.0.0.1'`). */
  readonly host?: string
  /** Bind port (`0` selects an OS-assigned ephemeral port; default `0`). */
  readonly port?: number
}

/** Running standalone broker handle returned by {@link startStandaloneBroker}. */
export interface StandaloneBrokerHandle {
  /** Bound host address. */
  readonly host: string
  /** Bound TCP port. */
  readonly port: number
  /** Base HTTP origin URL (e.g. `http://127.0.0.1:54321`). */
  readonly url: string
  /** Full daemon WebSocket endpoint URL (`ws://127.0.0.1:<port>/api/daemon/ws`). */
  readonly wsUrl: string
  /** Underlying {@link DaemonBroker} instance. */
  readonly broker: DaemonBroker
  /** Underlying {@link DaemonRegistryStore} instance. */
  readonly store: DaemonRegistryStore
  /** Underlying `node:http` server. */
  readonly server: Server
  /** Gracefully stop the broker, close all carriers, and close the HTTP listener. */
  close(): Promise<void>
}

interface PendingRpcEntry {
  readonly id: string
  readonly resolve: (frame: RpcResFrame) => void
  readonly reject: (error: Error) => void
  readonly onStream?: (frame: RpcStreamFrame) => void
  readonly timer: ReturnType<typeof setTimeout>
  readonly abortCleanup?: () => void
}

interface CarrierConnection {
  readonly ws: WebSocket
  phase: 'noise_handshake' | 'awaiting_auth' | 'authenticated' | 'closed'
  session: NoiseTransportSession | undefined
  handshakeHashHex: Sha256Hex | undefined
  machineId: MachineId | undefined
  carrierId: string | undefined
  carrierEpoch: number
  handshakeTimer: ReturnType<typeof setTimeout> | undefined
  heartbeatInterval: ReturnType<typeof setInterval> | undefined
  pendingPingTimer: ReturnType<typeof setTimeout> | undefined
  pendingPingSeq: number | undefined
  pingSeq: number
  consecutiveMisses: number
  lastHeartbeatTickMs: number
  readonly pendingRpcs: Map<string, PendingRpcEntry>
  gracefulTimer: ReturnType<typeof setTimeout> | undefined
}

interface StagedCandidateState {
  readonly candidateCarrierId: string
  readonly candidateEpoch: number
  readonly endpointKind: TransportEndpoint['kind']
  carrier?: CarrierConnection
}

interface MachineCarrierSlot {
  active: CarrierConnection | undefined
  highestEpoch: number
  stagedCandidate: StagedCandidateState | undefined
  /** Uncommitted candidate epoch (`0` when no MBB candidate is staged). */
  candidateEpoch: number
}

function isObjectRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function rawDataToUint8Array(data: RawData): Uint8Array {
  if (Buffer.isBuffer(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
  }
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data)
  }
  if (Array.isArray(data)) {
    const merged = Buffer.concat(data)
    return new Uint8Array(merged.buffer, merged.byteOffset, merged.byteLength)
  }
  return new Uint8Array(data)
}

function toWssEndpoint(hubUrl: string): TransportEndpoint {
  const normalized = hubUrl.startsWith('wss://')
    ? hubUrl
    : hubUrl.startsWith('https://')
      ? `wss://${hubUrl.slice('https://'.length)}`
      : hubUrl.startsWith('http://')
        ? `wss://${hubUrl.slice('http://'.length)}`
        : `wss://${hubUrl}`
  return {
    kind: 'hub_wss',
    tier: 1,
    priority: 'tier_1b',
    url: normalized as `wss://${string}`,
  }
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  if (res.writableEnded) return
  const payload = JSON.stringify(body)
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': String(Buffer.byteLength(payload)),
  })
  res.end(payload)
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = []
  let total = 0
  for await (const chunk of req) {
    const rawChunk: unknown = chunk
    const buf = Buffer.isBuffer(rawChunk)
      ? rawChunk
      : typeof rawChunk === 'string'
        ? Buffer.from(rawChunk, 'utf8')
        : rawChunk instanceof Uint8Array
          ? Buffer.from(rawChunk)
          : Buffer.alloc(0)
    total += buf.byteLength
    if (total > MAX_HTTP_BODY_BYTES) {
      throw new DaemonRegistryError('POLICY_INVALID', 'Request body exceeds 1 MiB limit.')
    }
    chunks.push(buf)
  }
  if (total === 0) return {}
  const text = Buffer.concat(chunks).toString('utf8').trim()
  if (text.length === 0) return {}
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch (error) {
    throw new DaemonRegistryError('POLICY_INVALID', `Malformed JSON request body: ${error instanceof Error ? error.message : String(error)}`)
  }
  if (!isObjectRecord(parsed)) {
    throw new DaemonRegistryError('POLICY_INVALID', 'Request body must be a JSON object.')
  }
  return parsed
}

function parseRemoteDshFsRequest(method: string, params: Readonly<Record<string, unknown>>): RemoteDshFsRequest | null {
  const uri = params['uri']
  if (typeof uri !== 'string') return null
  if (method === 'dshfs.read') {
    const offset = typeof params['offset'] === 'number' ? params['offset'] : undefined
    const limit = typeof params['limit'] === 'number' ? params['limit'] : undefined
    return {
      method: 'dshfs.read',
      uri: uri as RemoteDshFsRequest['uri'],
      ...(offset !== undefined ? { offset } : {}),
      ...(limit !== undefined ? { limit } : {}),
    }
  }
  if (method === 'dshfs.list') {
    return { method: 'dshfs.list', uri: uri as RemoteDshFsRequest['uri'] }
  }
  if (method === 'dshfs.stat') {
    return { method: 'dshfs.stat', uri: uri as RemoteDshFsRequest['uri'] }
  }
  if (method === 'dshfs.write') {
    const content = params['content']
    const mode = params['mode']
    if (typeof content !== 'string') return null
    const normalizedMode = mode === 'create' || mode === 'update' || mode === 'patch' ? mode : 'update'
    const expectedRev = typeof params['expectedRev'] === 'number' ? params['expectedRev'] : undefined
    return {
      method: 'dshfs.write',
      uri: uri as Extract<RemoteDshFsRequest, { readonly method: 'dshfs.write' }>['uri'],
      content,
      mode: normalizedMode,
      ...(expectedRev !== undefined ? { expectedRev } : {}),
    }
  }
  return null
}

function mapRpcErrorCode(code: string): ExecutionWorldRpcErrorCode {
  switch (code) {
    case 'POLICY_SIGNATURE_INVALID':
    case 'POLICY_EXPIRED':
    case 'POLICY_DENIED':
    case 'NOT_FOUND':
    case 'VERSION_CONFLICT':
    case 'TIMEOUT':
    case 'CANCELLED':
    case 'UNSUPPORTED_CAPABILITY':
    case 'INTERNAL_ERROR':
      return code
    default:
      return 'INTERNAL_ERROR'
  }
}

/**
 * Cloud Hub outbound WSS broker, Noise_NK responder, single-active-carrier epoch fencer,
 * HTTP `/api/daemons/*` handler, and Execution World RPC client implementing {@link DaemonRegistryService}.
 */
export class DaemonBroker implements DaemonRegistryService {
  /** Backing identity, pairing token, and machine store. */
  readonly store: DaemonRegistryStore
  private readonly dshFs: DshFsHostService | undefined
  private readonly heartbeat: ResolvedHeartbeatConfig
  private readonly handshakeTimeoutMs: number
  private readonly now: () => number
  private hubUrl: string
  private readonly wss: WebSocketServer
  private readonly slots = new Map<MachineId, MachineCarrierSlot>()
  private readonly connections = new Set<CarrierConnection>()
  private readonly sandboxProviders = new Map<string, SandboxProviderContract>()
  private readonly changeListeners = new Set<(event: MachineNodeChangeEvent) => void>()
  private readonly ptyListeners = new Set<(machineId: MachineId, frame: PtyWireFrame) => void>()
  private readonly walListeners = new Set<(machineId: MachineId, frame: WalAppendFrame) => void>()

  /**
   * Create a new {@link DaemonBroker}.
   * @param options - Store, DSH-FS host, Hub URL, and heartbeat configuration.
   */
  constructor(options: DaemonBrokerOptions = {}) {
    this.now = options.now ?? (() => Date.now())
    const resolvedDataDir = options.storeOptions?.dataDir ?? options.dataDir
    this.store = options.store ?? new DaemonRegistryStore({
      ...options.storeOptions,
      ...(resolvedDataDir !== undefined ? { dataDir: resolvedDataDir } : {}),
      now: this.now,
    })
    this.dshFs = options.dshFs
    this.hubUrl = options.hubUrl ?? 'http://127.0.0.1:3080'
    this.handshakeTimeoutMs = options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS
    this.heartbeat = {
      pingIntervalMs: options.heartbeat?.pingIntervalMs ?? UNIFIED_HEARTBEAT_CONFIG.pingIntervalMs,
      pingTimeoutMs: options.heartbeat?.pingTimeoutMs ?? UNIFIED_HEARTBEAT_CONFIG.pingTimeoutMs,
      maxConsecutiveMisses: options.heartbeat?.maxConsecutiveMisses ?? UNIFIED_HEARTBEAT_CONFIG.maxConsecutiveMisses,
      wakeDriftGraceMs: options.heartbeat?.wakeDriftGraceMs ?? UNIFIED_HEARTBEAT_CONFIG.wakeDriftGraceMs,
      gracefulShutdownFenceMs: options.heartbeat?.gracefulShutdownFenceMs ?? UNIFIED_HEARTBEAT_CONFIG.gracefulShutdownFenceMs,
    }
    this.wss = new WebSocketServer({ noServer: true })

    // Hydrate highestCarrierEpoch slots from persisted records so stale epochs are fenced after restart.
    for (const record of this.store.listMachineRecords()) {
      this.slots.set(record.node.machineId, {
        active: undefined,
        highestEpoch: record.highestCarrierEpoch,
        stagedCandidate: undefined,
        candidateEpoch: 0,
      })
    }
  }

  /**
   * Update the advertised Hub URL (for example once an ephemeral port finishes binding).
   * @param url - Reachable Hub origin URL.
   */
  setHubUrl(url: string): void {
    this.hubUrl = url
  }

  /**
   * Return the current advertised Hub URL.
   * @returns Hub origin URL string.
   */
  getHubUrl(): string {
    return this.hubUrl
  }

  /**
   * Issue a Hub-signed pairing token (`dsh_pair_v1_`, `dsh_ak_v1_`, or ephemeral 5m join token).
   * @param input - Token parameters (`hubUrl` defaults to the broker's configured URL).
   * @returns Issued signed token string and verifier-only store record.
   */
  issuePairingToken(
    input: Omit<Extract<IssueStorePairingTokenInput, { readonly kind: 'persistent' }>, 'hubUrl'> & { readonly hubUrl?: string }
      | Omit<Extract<IssueStorePairingTokenInput, { readonly kind: 'ephemeral' }>, 'hubUrl'> & { readonly hubUrl?: string }
      | Omit<Extract<IssueStorePairingTokenInput, { readonly kind: 'headless_ci' }>, 'hubUrl'> & { readonly hubUrl?: string },
  ): StoreIssuedPairingToken {
    return this.store.issueToken({
      ...input,
      hubUrl: input.hubUrl ?? this.hubUrl,
    })
  }

  /**
   * Inspect a machine's uncommitted Make-Before-Break `candidateEpoch` (`0` when idle/aborted/fenced).
   * @param machineId - Target machine identifier.
   * @returns Current uncommitted candidate epoch (`0` if none).
   */
  getCandidateEpoch(machineId: MachineId): number {
    return this.slots.get(machineId)?.candidateEpoch ?? 0
  }

  /**
   * Confirm a paired machine's pending terminal + Web UI SAS code, enabling Execution World RPCs.
   * @param machineId - Target machine identifier.
   * @param expectedShortCode - Optional 64-bit 4x4 uppercase hex SAS short code to assert.
   * @returns Updated {@link StoredMachineRecord}.
   */
  confirmMachineSas(machineId: MachineId, expectedShortCode?: string): StoredMachineRecord {
    const record = this.store.confirmSas(machineId, expectedShortCode)
    this.emitMachineChange({ kind: 'status_changed', machine: record.node })
    return record
  }

  /**
   * Handle an incoming HTTP `Upgrade: websocket` request targeting `/api/daemon/ws`.
   * @param req - Incoming Node HTTP upgrade request.
   * @param socket - Underlying network socket.
   * @param head - First packet of the upgraded stream.
   */
  handleUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer): void {
    this.wss.handleUpgrade(req, socket, head, (ws) => {
      this.attachWebSocket(ws)
    })
  }

  /**
   * Handle Cloud Hub HTTP management requests under `/api/daemons/*`.
   * Returns `false` if the request path does not belong to `/api/daemons/*`.
   * @param req - Incoming HTTP request.
   * @param res - Outgoing HTTP response.
   * @returns `true` if handled, `false` otherwise.
   */
  async handleHttpRequest(req: IncomingMessage, res: ServerResponse): Promise<boolean> {
    const target = new URL(req.url ?? '/', 'http://localhost')
    const pathname = target.pathname
    if (pathname !== DAEMON_API_PREFIX && !pathname.startsWith(`${DAEMON_API_PREFIX}/`)) {
      return false
    }
    const method = (req.method ?? 'GET').toUpperCase()
    const subpath = pathname.slice(DAEMON_API_PREFIX.length)

    try {
      if (method === 'GET' && subpath === '/identity') {
        sendJson(res, 200, this.store.getPublicIdentity())
        return true
      }

      if (subpath === '/tokens') {
        if (method === 'GET') {
          sendJson(res, 200, { tokens: this.store.listTokens() })
          return true
        }
        if (method === 'POST') {
          const body = await readJsonBody(req)
          const kindRaw = body['kind']
          const kind = kindRaw === 'ephemeral' || kindRaw === 'headless_ci' ? kindRaw : 'persistent'
          const hubUrl = typeof body['hubUrl'] === 'string' ? body['hubUrl'] : this.hubUrl
          const ttlMs = typeof body['ttlMs'] === 'number' ? body['ttlMs'] : undefined
          const suggestedName = typeof body['suggestedName'] === 'string' ? body['suggestedName'] : undefined
          const defaultTags = Array.isArray(body['defaultTags'])
            ? body['defaultTags'].filter((tag): tag is string => typeof tag === 'string')
            : undefined

          let issued: StoreIssuedPairingToken
          if (kind === 'ephemeral') {
            const preallocatedMachineId = typeof body['preallocatedMachineId'] === 'string'
              ? body['preallocatedMachineId']
              : `mch_${randomBytes(8).toString('hex')}`
            const destroyEpoch = typeof body['destroyEpoch'] === 'number' ? body['destroyEpoch'] : 1
            issued = this.store.issueToken({
              kind: 'ephemeral',
              hubUrl,
              preallocatedMachineId,
              destroyEpoch,
              ...(ttlMs !== undefined ? { ttlMs } : {}),
              ...(suggestedName !== undefined ? { suggestedName } : {}),
              ...(defaultTags !== undefined ? { defaultTags } : {}),
            })
          } else if (kind === 'headless_ci') {
            const allowedTags = Array.isArray(body['allowedTags'])
              ? body['allowedTags'].filter((tag): tag is string => typeof tag === 'string')
              : undefined
            const replaceExisting = typeof body['replaceExisting'] === 'boolean' ? body['replaceExisting'] : undefined
            issued = this.store.issueToken({
              kind: 'headless_ci',
              hubUrl,
              ...(ttlMs !== undefined ? { ttlMs } : {}),
              ...(suggestedName !== undefined ? { suggestedName } : {}),
              ...(defaultTags !== undefined ? { defaultTags } : {}),
              ...(allowedTags !== undefined ? { allowedTags } : {}),
              ...(replaceExisting !== undefined ? { replaceExisting } : {}),
            })
          } else {
            const requireConfirm = typeof body['requireTerminalFingerprintConfirm'] === 'boolean'
              ? body['requireTerminalFingerprintConfirm']
              : true
            issued = this.store.issueToken({
              kind: 'persistent',
              hubUrl,
              requireTerminalFingerprintConfirm: requireConfirm,
              ...(ttlMs !== undefined ? { ttlMs } : {}),
              ...(suggestedName !== undefined ? { suggestedName } : {}),
              ...(defaultTags !== undefined ? { defaultTags } : {}),
            })
          }

          sendJson(res, 201, {
            token: issued.token,
            tokenId: issued.tokenId,
            kind: issued.payload.kind,
            expiresAtMs: issued.payload.expiresAtMs,
            record: issued.record,
          })
          return true
        }
        sendJson(res, 405, { error: 'Method Not Allowed' })
        return true
      }

      if (subpath.startsWith('/tokens/') && method === 'DELETE') {
        const tokenId = decodeURIComponent(subpath.slice('/tokens/'.length))
        const revoked = this.store.revokeToken(tokenId)
        if (!revoked) {
          sendJson(res, 404, { error: `Unknown pairing token "${tokenId}".` })
          return true
        }
        sendJson(res, 200, { ok: true, tokenId })
        return true
      }

      if (subpath === '/machines' && method === 'GET') {
        const statusParam = target.searchParams.get('status')
        const tagParam = target.searchParams.get('tag')
        const filter: { status?: MachineOnlineStatus; tag?: string } = {}
        if (
          statusParam === 'online'
          || statusParam === 'offline'
          || statusParam === 'draining'
          || statusParam === 'pending_pairing'
          || statusParam === 'revoked'
          || statusParam === 'archived'
        ) {
          filter.status = statusParam
        }
        if (tagParam !== null && tagParam.length > 0) {
          filter.tag = tagParam
        }
        const machines = this.listMachines(filter)
        const pendingSas: Record<string, PendingSasRecord> = {}
        for (const machine of machines) {
          const pending = this.store.getPendingSas(machine.machineId)
          if (pending !== undefined) pendingSas[machine.machineId] = pending
        }
        sendJson(res, 200, { machines, pendingSas })
        return true
      }

      if (subpath.startsWith('/machines/')) {
        const rest = subpath.slice('/machines/'.length)
        const parts = rest.split('/')
        const rawMachineId = decodeURIComponent(parts[0] ?? '')
        if (!isValidMachineId(rawMachineId)) {
          sendJson(res, 400, { error: `Invalid machineId "${rawMachineId}".` })
          return true
        }
        const action = parts[1]

        if (action === undefined && method === 'GET') {
          const record = this.store.getMachineRecord(rawMachineId)
          if (record === undefined) {
            sendJson(res, 404, { error: `Machine "${rawMachineId}" not found.` })
            return true
          }
          sendJson(res, 200, {
            machine: record.node,
            sasState: record.sasState,
            pendingSas: this.store.getPendingSas(rawMachineId) ?? null,
            revocationEpoch: record.revocationEpoch,
            candidateEpoch: this.getCandidateEpoch(rawMachineId),
          })
          return true
        }

        if (action === 'confirm-sas' && method === 'POST') {
          const body = await readJsonBody(req)
          const shortCode = typeof body['sasShortCode'] === 'string' ? body['sasShortCode'] : undefined
          const record = this.confirmMachineSas(rawMachineId, shortCode)
          sendJson(res, 200, { ok: true, machine: record.node, sasState: record.sasState })
          return true
        }

        if (action === 'revoke' && method === 'POST') {
          const body = await readJsonBody(req)
          const reason = typeof body['reason'] === 'string' ? body['reason'] : undefined
          const destroyEpoch = typeof body['destroyEpoch'] === 'number' ? body['destroyEpoch'] : undefined
          await this.revokeMachine(rawMachineId, reason, destroyEpoch)
          sendJson(res, 200, { ok: true, machineId: rawMachineId, status: 'revoked' })
          return true
        }

        if (action === 'rpc' && method === 'POST') {
          const body = await readJsonBody(req)
          const rpcMethod = body['method']
          if (typeof rpcMethod !== 'string' || rpcMethod.length === 0) {
            sendJson(res, 400, { error: 'RPC "method" must be a non-empty string.' })
            return true
          }
          const params = isObjectRecord(body['params']) ? body['params'] : {}
          const timeoutMs = typeof body['timeoutMs'] === 'number' ? body['timeoutMs'] : undefined
          const policyRaw = isObjectRecord(body['policy']) ? body['policy'] : undefined
          const grantTierRaw = policyRaw?.['grantTier']
          const policy: InvokeRpcPolicyOptions | undefined = policyRaw !== undefined
            && (grantTierRaw === 'read_only'
              || grantTierRaw === 'workspace_write'
              || grantTierRaw === 'edit_verify'
              || grantTierRaw === 'full_access')
            ? {
              grantTier: grantTierRaw,
              ...(typeof policyRaw['sessionId'] === 'string' ? { sessionId: policyRaw['sessionId'] } : {}),
              ...(typeof policyRaw['workspaceRoot'] === 'string' ? { workspaceRoot: policyRaw['workspaceRoot'] } : {}),
              ...(Array.isArray(policyRaw['writePaths'])
                ? { writePaths: policyRaw['writePaths'].filter((item): item is string => typeof item === 'string') }
                : {}),
              ...(typeof policyRaw['nmemAgentId'] === 'string' ? { nmemAgentId: policyRaw['nmemAgentId'] } : {}),
              ...(typeof policyRaw['allowNetwork'] === 'boolean' ? { allowNetwork: policyRaw['allowNetwork'] } : {}),
            }
            : undefined

          const result = await this.invoke(rawMachineId, rpcMethod, params, {
            ...(timeoutMs !== undefined ? { timeoutMs } : {}),
            ...(policy !== undefined ? { policy } : {}),
          })
          sendJson(res, 200, { ok: true, result })
          return true
        }
      }

      sendJson(res, 404, { error: `Unknown daemon management route: ${method} ${pathname}` })
      return true
    } catch (error) {
      if (error instanceof DaemonRegistryError) {
        const status = error.code === 'MACHINE_NOT_FOUND'
          ? 404
          : error.code === 'MACHINE_REVOKED'
            ? 403
            : error.code === 'SAS_PENDING' || error.code === 'CARRIER_FENCED'
              ? 409
              : error.code === 'MACHINE_OFFLINE'
                ? 503
                : error.code === 'RPC_TIMEOUT'
                  ? 504
                  : 400
        sendJson(res, status, { ok: false, code: error.code, error: error.message })
        return true
      }
      sendJson(res, 500, { ok: false, error: error instanceof Error ? error.message : String(error) })
      return true
    }
  }

  /**
   * Return a snapshot of all registered machines matching optional status and tag filters.
   * @param filter - Optional status and tag predicates.
   * @returns Matching {@link MachineNode} snapshots.
   */
  listMachines(filter?: {
    readonly status?: MachineOnlineStatus
    readonly tag?: string
  }): readonly MachineNode[] {
    const out: MachineNode[] = []
    for (const record of this.store.listMachineRecords()) {
      if (filter?.status !== undefined && record.node.status !== filter.status) continue
      if (filter?.tag !== undefined && !record.node.tags.includes(filter.tag)) continue
      out.push(record.node)
    }
    return out
  }

  /**
   * Look up a registered machine snapshot by `MachineId`.
   * @param machineId - Target machine identifier.
   * @returns Machine snapshot, or `undefined` when not registered.
   */
  getMachine(machineId: MachineId): MachineNode | undefined {
    return this.store.getMachineRecord(machineId)?.node
  }

  /**
   * Register an ephemeral {@link SandboxProviderContract} extension.
   * @param provider - Sandbox provider contract to register.
   * @returns Synchronous disposer removing the provider.
   */
  registerSandboxProvider(provider: SandboxProviderContract): CoreDisposer {
    this.sandboxProviders.set(provider.providerId, provider)
    return () => {
      if (this.sandboxProviders.get(provider.providerId) === provider) {
        this.sandboxProviders.delete(provider.providerId)
      }
    }
  }

  /**
   * Look up a registered {@link SandboxProviderContract} by provider ID.
   * @param providerId - Provider identifier.
   * @returns Registered provider contract, or `undefined` when absent.
   */
  getSandboxProvider(providerId: string): SandboxProviderContract | undefined {
    return this.sandboxProviders.get(providerId)
  }

  /**
   * Issue an Ed25519-signed {@link ExecutionPolicyEnvelope} using the Hub identity private key.
   * @param input - Policy bounds, workspace root, allowed write paths, and memory scrub policy.
   * @returns Signed {@link ExecutionPolicyEnvelope}.
   */
  async issuePolicyEnvelope(input: IssuePolicyEnvelopeInput): Promise<ExecutionPolicyEnvelope> {
    const identity = this.store.getIdentity()
    const issuedAtMs = this.now()
    const payload: ExecutionPolicyPayload = {
      v: 1,
      policyId: `pol_${randomBytes(12).toString('hex')}`,
      hubId: identity.hubId,
      machineId: input.machineId,
      sessionId: input.sessionId,
      ...(input.turnId !== undefined ? { turnId: input.turnId } : {}),
      grantTier: input.grantTier,
      workspaceRoot: input.workspaceRoot,
      writePaths: [...input.writePaths],
      ...(input.readOnlyPaths !== undefined ? { readOnlyPaths: [...input.readOnlyPaths] } : {}),
      allowNetwork: input.allowNetwork,
      stepCredentialLeases: [...(input.stepCredentialLeases ?? [])],
      nmemEnvScrub: {
        scrubKeys: [...new Set([...DEFAULT_SCRUBBED_MEMORY_ENV_KEYS, ...input.nmemEnvScrub.scrubKeys])],
        ...(input.nmemEnvScrub.injectNmemAgentId !== undefined
          ? { injectNmemAgentId: input.nmemEnvScrub.injectNmemAgentId }
          : {}),
      },
      issuedAtMs,
      expiresAtMs: issuedAtMs + Math.max(1_000, input.ttlMs),
    }
    return Promise.resolve(signExecutionPolicyEnvelope(payload, identity.ed25519.privateKeyPem))
  }

  /**
   * Mint a short-lived Hub-signed {@link DirectAttachTicket} scoped strictly to one PTY or workspace root.
   * @param input - Machine ID, client session ID, Hub auth epoch, scope, and TTL.
   * @returns Signed {@link DirectAttachTicket}.
   */
  async mintDirectAttachTicket(input: MintDirectAttachTicketInput): Promise<DirectAttachTicket> {
    const record = this.store.getMachineRecord(input.machineId)
    if (record === undefined) {
      throw new DaemonRegistryError('MACHINE_NOT_FOUND', `Machine "${input.machineId}" is not registered.`)
    }
    if (record.node.status === 'revoked' || record.revocationEpoch > 0) {
      throw new DaemonRegistryError('MACHINE_REVOKED', `Machine "${input.machineId}" has been revoked.`)
    }
    if (record.sasState === 'pending') {
      throw new DaemonRegistryError('SAS_PENDING', `Machine "${input.machineId}" requires SAS confirmation before direct attach.`)
    }

    const identity = this.store.getIdentity()
    const issuedAtMs = this.now()
    const payload: DirectAttachTicketPayload = {
      v: 1,
      ticketId: brandString<DirectAttachTicketId>(`dat_${randomBytes(12).toString('hex')}`),
      hubId: identity.hubId,
      machineId: input.machineId,
      authEpoch: input.authEpoch,
      clientSessionId: input.clientSessionId,
      scope: input.scope,
      allowedEndpoints: ['local_ipc', 'tailscale_direct', 'lan_direct'],
      issuedAtMs,
      expiresAtMs: issuedAtMs + Math.max(1_000, input.ttlMs),
    }
    return Promise.resolve(signDirectAttachTicket(payload, identity.ed25519.privateKeyPem))
  }

  /**
   * Invoke an arbitrary Execution World RPC method over a machine's active Noise_NK carrier.
   * Enforces revocation, SAS confirmation, and online status checks, and automatically signs
   * an {@link ExecutionPolicyEnvelope} when policy constraints are supplied.
   * @param machineId - Target paired machine identifier.
   * @param method - Execution World RPC method name (e.g. `fs.read`, `subprocess.exec`, `git.probeFact`).
   * @param params - Structured JSON-serializable RPC parameters.
   * @param opts - Optional pre-signed or declarative policy, step lease, stream callback, timeout, and abort signal.
   * @returns Decoded `RpcResFrame.result` payload.
   * @throws {@link DaemonRegistryError} with `MACHINE_NOT_FOUND`, `MACHINE_REVOKED`, `SAS_PENDING`,
   *   `MACHINE_OFFLINE`, `CARRIER_FENCED`, `RPC_TIMEOUT`, or `RPC_REMOTE_ERROR`.
   */
  async invoke(
    machineId: MachineId,
    method: string,
    params: Readonly<Record<string, unknown>>,
    opts: InvokeRpcOptions = {},
  ): Promise<unknown> {
    const carrier = this.requireCallableCarrier(machineId)
    let policyEnvelope = opts.policyEnvelope
    if (policyEnvelope === undefined && opts.policy !== undefined) {
      const p = opts.policy
      policyEnvelope = await this.issuePolicyEnvelope({
        machineId,
        sessionId: p.sessionId ?? 'hub-rpc',
        ...(p.turnId !== undefined ? { turnId: p.turnId } : {}),
        grantTier: p.grantTier,
        workspaceRoot: p.workspaceRoot ?? '/',
        writePaths: p.writePaths ?? [],
        ...(p.readOnlyPaths !== undefined ? { readOnlyPaths: p.readOnlyPaths } : {}),
        allowNetwork: p.allowNetwork ?? false,
        ...(p.stepCredentialLeases !== undefined ? { stepCredentialLeases: p.stepCredentialLeases } : {}),
        nmemEnvScrub: {
          scrubKeys: [...DEFAULT_SCRUBBED_MEMORY_ENV_KEYS],
          ...(p.nmemAgentId !== undefined ? { injectNmemAgentId: p.nmemAgentId } : {}),
        },
        ttlMs: p.ttlMs ?? 60_000,
      })
    }

    const requestId = `rpc_${randomUUID()}`
    const timeoutMs = opts.timeoutMs ?? DEFAULT_RPC_TIMEOUT_MS
    const deadlineMs = this.now() + timeoutMs
    const frame: RpcReqFrame = {
      type: 'rpc_req',
      id: requestId,
      method,
      params,
      ...(policyEnvelope !== undefined ? { policyEnvelope } : {}),
      ...(opts.stepLease !== undefined ? { stepLease: opts.stepLease } : {}),
      deadlineMs,
      carrierEpoch: carrier.carrierEpoch,
    }

    const response = await this.sendRpcFrame(carrier, frame, timeoutMs, opts.signal, opts.onStream)
    if (!response.ok) {
      throw new DaemonRegistryError(
        'RPC_REMOTE_ERROR',
        response.error?.message ?? `Remote RPC "${method}" failed on "${machineId}".`,
      )
    }
    return response.result
  }

  /**
   * Dispatch a typed {@link ExecutionWorldRpcRequest} implementing {@link DaemonRegistryService.dispatchRpc}.
   * @param machineId - Target paired machine identifier.
   * @param request - Typed Execution World RPC request with signed policy envelope.
   * @param signal - Optional cancellation signal.
   * @returns Typed {@link ExecutionWorldRpcResponse}.
   */
  async dispatchRpc(
    machineId: MachineId,
    request: ExecutionWorldRpcRequest,
    signal?: AbortSignal,
  ): Promise<ExecutionWorldRpcResponse> {
    const carrier = this.requireCallableCarrier(machineId)
    const frame: RpcReqFrame = {
      type: 'rpc_req',
      id: request.requestId,
      method: request.method,
      params: request.params,
      policyEnvelope: request.policyEnvelope,
      deadlineMs: this.now() + DEFAULT_RPC_TIMEOUT_MS,
      carrierEpoch: carrier.carrierEpoch,
    }
    const res = await this.sendRpcFrame(carrier, frame, DEFAULT_RPC_TIMEOUT_MS, signal)
    if (!res.ok) {
      return {
        ok: false,
        requestId: request.requestId,
        error: {
          code: mapRpcErrorCode(res.error?.code ?? 'INTERNAL_ERROR'),
          message: res.error?.message ?? 'Remote RPC failed.',
          retryable: false,
        },
      }
    }
    return {
      ok: true,
      requestId: request.requestId,
      result: {
        kind: 'json',
        payloadJson: JSON.stringify(res.result ?? null),
      },
    }
  }

  /**
   * Open a streaming Execution World RPC channel implementing {@link DaemonRegistryService.openRpcStream}.
   * @param machineId - Target paired machine identifier.
   * @param request - Typed Execution World RPC request with signed policy envelope.
   * @param onEvent - Callback invoked for each streamed event chunk.
   * @param signal - Optional cancellation signal.
   * @returns Terminal {@link ExecutionWorldRpcResponse}.
   */
  async openRpcStream(
    machineId: MachineId,
    request: ExecutionWorldRpcRequest,
    onEvent: (event: ExecutionWorldRpcStreamEvent) => void,
    signal?: AbortSignal,
  ): Promise<ExecutionWorldRpcResponse> {
    const carrier = this.requireCallableCarrier(machineId)
    const frame: RpcReqFrame = {
      type: 'rpc_req',
      id: request.requestId,
      method: request.method,
      params: request.params,
      policyEnvelope: request.policyEnvelope,
      deadlineMs: this.now() + DEFAULT_RPC_TIMEOUT_MS,
      carrierEpoch: carrier.carrierEpoch,
    }
    const res = await this.sendRpcFrame(carrier, frame, DEFAULT_RPC_TIMEOUT_MS, signal, (streamFrame) => {
      if (streamFrame.done) {
        onEvent({ kind: 'stream_end', requestId: request.requestId, reason: 'completed' })
        return
      }
      if (streamFrame.binaryBase64 !== undefined) {
        onEvent({
          kind: 'subprocess_output',
          requestId: request.requestId,
          channel: 'stdout',
          chunk: Buffer.from(streamFrame.binaryBase64, 'base64'),
          seq: streamFrame.seq,
        })
        return
      }
      if (isObjectRecord(streamFrame.chunk) && typeof streamFrame.chunk['kind'] === 'string') {
        onEvent(streamFrame.chunk as ExecutionWorldRpcStreamEvent)
      }
    })
    if (!res.ok) {
      return {
        ok: false,
        requestId: request.requestId,
        error: {
          code: mapRpcErrorCode(res.error?.code ?? 'INTERNAL_ERROR'),
          message: res.error?.message ?? 'Remote RPC stream failed.',
          retryable: false,
        },
      }
    }
    return {
      ok: true,
      requestId: request.requestId,
      result: {
        kind: 'json',
        payloadJson: JSON.stringify(res.result ?? null),
      },
    }
  }

  /**
   * Revoke a paired machine, drop its active and staged carriers with close code `4403`,
   * reset any uncommitted `candidateEpoch` to `0`, and reject in-flight RPCs with `MACHINE_REVOKED`.
   * @param machineId - Target machine identifier.
   * @param reason - Optional revocation reason recorded in the store.
   * @param destroyEpoch - Optional ephemeral destroy fence epoch to tombstone.
   */
  async revokeMachine(machineId: MachineId, reason?: string, destroyEpoch?: number): Promise<void> {
    const updated = this.store.revokeMachine(machineId, reason, destroyEpoch)
    const slot = this.slots.get(machineId)
    if (slot !== undefined) {
      slot.candidateEpoch = 0
      const staged = slot.stagedCandidate?.carrier
      slot.stagedCandidate = undefined
      if (staged !== undefined) {
        this.closeCarrier(
          staged,
          DAEMON_WS_CLOSE_CODES.REVOKED,
          'Machine revoked',
          new DaemonRegistryError('MACHINE_REVOKED', `Machine "${machineId}" was revoked.`),
        )
      }
      const active = slot.active
      slot.active = undefined
      if (active !== undefined) {
        this.closeCarrier(
          active,
          DAEMON_WS_CLOSE_CODES.REVOKED,
          'Machine revoked',
          new DaemonRegistryError('MACHINE_REVOKED', `Machine "${machineId}" was revoked.`),
        )
      }
    }
    if (updated !== undefined) {
      this.emitMachineChange({ kind: 'revoked', machine: updated.node })
    }
    await Promise.resolve()
  }

  /**
   * Subscribe to machine lifecycle, status, endpoint, and revocation notifications.
   * @param listener - Callback invoked on machine state changes.
   * @returns Synchronous unsubscribe disposer.
   */
  onMachineChange(listener: (event: MachineNodeChangeEvent) => void): CoreDisposer {
    this.changeListeners.add(listener)
    return () => {
      this.changeListeners.delete(listener)
    }
  }

  /**
   * Subscribe to inbound binary `pty_frame` payloads received over encrypted daemon carriers.
   * @param listener - Callback receiving `(machineId, frame)`.
   * @returns Synchronous unsubscribe disposer.
   */
  onPtyFrame(listener: (machineId: MachineId, frame: PtyWireFrame) => void): CoreDisposer {
    this.ptyListeners.add(listener)
    return () => {
      this.ptyListeners.delete(listener)
    }
  }

  /**
   * Subscribe to inbound `wal_append` frames received from `worker_leased` daemons.
   * @param listener - Callback receiving `(machineId, frame)`.
   * @returns Synchronous unsubscribe disposer.
   */
  onWalAppend(listener: (machineId: MachineId, frame: WalAppendFrame) => void): CoreDisposer {
    this.walListeners.add(listener)
    return () => {
      this.walListeners.delete(listener)
    }
  }

  /**
   * Close all active/staged carriers, timers, and the underlying `WebSocketServer`.
   * @returns Promise resolving once the broker has drained cleanly.
   */
  async close(): Promise<void> {
    for (const conn of [...this.connections]) {
      this.closeCarrier(
        conn,
        1001,
        'Hub shutting down',
        new DaemonRegistryError('MACHINE_OFFLINE', 'Cloud Hub broker is shutting down.'),
      )
    }
    for (const slot of this.slots.values()) {
      slot.active = undefined
      slot.stagedCandidate = undefined
      slot.candidateEpoch = 0
    }
    await new Promise<void>((resolve) => {
      this.wss.close(() => { resolve() })
    })
  }

  private emitMachineChange(event: MachineNodeChangeEvent): void {
    for (const listener of [...this.changeListeners]) {
      listener(event)
    }
  }

  private getOrCreateSlot(machineId: MachineId, persistedHighestEpoch: number): MachineCarrierSlot {
    let slot = this.slots.get(machineId)
    if (slot === undefined) {
      slot = {
        active: undefined,
        highestEpoch: persistedHighestEpoch,
        stagedCandidate: undefined,
        candidateEpoch: 0,
      }
      this.slots.set(machineId, slot)
    } else if (persistedHighestEpoch > slot.highestEpoch) {
      slot.highestEpoch = persistedHighestEpoch
    }
    return slot
  }

  private requireCallableCarrier(machineId: MachineId): CarrierConnection {
    const record = this.store.getMachineRecord(machineId)
    if (record === undefined) {
      throw new DaemonRegistryError('MACHINE_NOT_FOUND', `Machine "${machineId}" is not registered.`)
    }
    if (record.node.status === 'revoked' || record.revocationEpoch > 0) {
      throw new DaemonRegistryError('MACHINE_REVOKED', `Machine "${machineId}" has been revoked.`)
    }
    if (record.sasState === 'pending') {
      throw new DaemonRegistryError('SAS_PENDING', `Machine "${machineId}" is awaiting SAS confirmation.`)
    }
    const slot = this.slots.get(machineId)
    const active = slot?.active
    if (active === undefined || active.phase !== 'authenticated' || active.ws.readyState !== active.ws.OPEN) {
      throw new DaemonRegistryError('MACHINE_OFFLINE', `Machine "${machineId}" is currently offline.`)
    }
    return active
  }

  private sendEncryptedFrame(conn: CarrierConnection, frame: WireFrame): void {
    if (conn.session === undefined || conn.ws.readyState !== conn.ws.OPEN) {
      throw new DaemonRegistryError('MACHINE_OFFLINE', 'Cannot send frame on closed or unestablished carrier.')
    }
    const encoded = encodeWireFrame(frame)
    const ciphertext = conn.session.encrypt(encoded)
    conn.ws.send(ciphertext, { binary: true })
  }

  private sendRpcFrame(
    conn: CarrierConnection,
    frame: RpcReqFrame,
    timeoutMs: number,
    signal?: AbortSignal,
    onStream?: (frame: RpcStreamFrame) => void,
  ): Promise<RpcResFrame> {
    if (signal?.aborted) {
      return Promise.reject(new DaemonRegistryError('CARRIER_FENCED', 'RPC aborted before dispatch.'))
    }
    return new Promise<RpcResFrame>((resolve, reject) => {
      const cleanup = (): void => {
        const entry = conn.pendingRpcs.get(frame.id)
        if (entry !== undefined) {
          clearTimeout(entry.timer)
          entry.abortCleanup?.()
          conn.pendingRpcs.delete(frame.id)
        }
      }
      const timer = setTimeout(() => {
        cleanup()
        reject(new DaemonRegistryError('RPC_TIMEOUT', `RPC "${frame.method}" timed out after ${String(timeoutMs)}ms.`))
      }, timeoutMs)

      let abortCleanup: (() => void) | undefined
      if (signal !== undefined) {
        const onAbort = (): void => {
          cleanup()
          reject(new DaemonRegistryError('CARRIER_FENCED', `RPC "${frame.method}" aborted by caller signal.`))
        }
        signal.addEventListener('abort', onAbort, { once: true })
        abortCleanup = () => {
          signal.removeEventListener('abort', onAbort)
        }
      }

      conn.pendingRpcs.set(frame.id, {
        id: frame.id,
        resolve: (resFrame) => {
          cleanup()
          resolve(resFrame)
        },
        reject: (err) => {
          cleanup()
          reject(err)
        },
        ...(onStream !== undefined ? { onStream } : {}),
        timer,
        ...(abortCleanup !== undefined ? { abortCleanup } : {}),
      })

      try {
        this.sendEncryptedFrame(conn, frame)
      } catch (error) {
        cleanup()
        reject(error instanceof Error ? error : new Error(String(error)))
      }
    })
  }

  private attachWebSocket(ws: WebSocket): void {
    const conn: CarrierConnection = {
      ws,
      phase: 'noise_handshake',
      session: undefined,
      handshakeHashHex: undefined,
      machineId: undefined,
      carrierId: undefined,
      carrierEpoch: 0,
      handshakeTimer: undefined,
      heartbeatInterval: undefined,
      pendingPingTimer: undefined,
      pendingPingSeq: undefined,
      pingSeq: 0,
      consecutiveMisses: 0,
      lastHeartbeatTickMs: this.now(),
      pendingRpcs: new Map(),
      gracefulTimer: undefined,
    }
    this.connections.add(conn)

    conn.handshakeTimer = setTimeout(() => {
      if (conn.phase !== 'authenticated') {
        this.closeCarrier(conn, 1008, 'Noise/auth handshake timed out')
      }
    }, this.handshakeTimeoutMs)

    ws.on('message', (data: RawData) => {
      void this.onCarrierMessage(conn, rawDataToUint8Array(data))
    })

    ws.on('close', () => {
      this.onCarrierClosed(conn)
    })

    ws.on('error', () => {
      this.onCarrierClosed(conn)
    })
  }

  private async onCarrierMessage(conn: CarrierConnection, bytes: Uint8Array): Promise<void> {
    if (conn.phase === 'closed') return

    if (conn.phase === 'noise_handshake') {
      try {
        const identity = this.store.getIdentity()
        const responder = createNoiseNKResponder({
          staticPrivateKeyDer: identity.x25519.privateKeyDer,
          staticPublicKeyHex: identity.x25519.publicKeyHex,
        })
        responder.readMessage1(bytes)
        const msg2 = responder.writeMessage2()
        conn.session = msg2.session
        conn.handshakeHashHex = msg2.handshakeHashHex
        conn.phase = 'awaiting_auth'
        conn.ws.send(msg2.message, { binary: true })
      } catch (_error) {
        this.closeCarrier(conn, DAEMON_WS_CLOSE_CODES.KEY_PIN_MISMATCH, 'Noise_NK handshake failed')
      }
      return
    }

    if (conn.session === undefined) {
      this.closeCarrier(conn, 1002, 'Missing Noise_NK session')
      return
    }

    let frame: WireFrame
    try {
      const plaintext = conn.session.decrypt(bytes)
      frame = decodeWireFrame(plaintext)
    } catch (_error) {
      this.closeCarrier(conn, 1002, 'Invalid encrypted WireFrame')
      return
    }

    if (conn.phase === 'awaiting_auth') {
      if (frame.type !== 'auth_hello') {
        this.closeCarrier(conn, 1002, 'Expected auth_hello as first encrypted frame')
        return
      }
      this.handleAuthHello(conn, frame)
      return
    }

    await this.handleAuthenticatedFrame(conn, frame)
  }

  private sendAuthAckAndClose(
    conn: CarrierConnection,
    machineId: string,
    carrierEpoch: number,
    activeCarrierId: string,
    errorCode: string,
    errorMessage: string,
    closeCode: number,
  ): void {
    try {
      const identity = this.store.getIdentity()
      const handshakeHashHex = conn.handshakeHashHex ?? brandString<Sha256Hex>('0'.repeat(64))
      const hubProofSig = signAuthAckProof(identity.ed25519.privateKeyPem, {
        handshakeHashHex,
        machineId,
        hubId: identity.hubId,
        carrierEpoch,
      })
      const ack: AuthAckFrame = {
        type: 'auth_ack',
        ok: false,
        machineId,
        hubId: identity.hubId,
        hubEd25519PubHex: identity.ed25519.publicKeyHex,
        carrierEpoch,
        activeCarrierId,
        errorCode,
        errorMessage,
        hubProofSig,
      }
      this.sendEncryptedFrame(conn, ack)
    } catch (_error) {
      // Ignore send error on closing socket.
    }
    this.closeCarrier(conn, closeCode, errorMessage)
  }

  private handleAuthHello(conn: CarrierConnection, frame: AuthHelloFrame): void {
    const handshakeHashHex = conn.handshakeHashHex
    if (handshakeHashHex === undefined) {
      this.closeCarrier(conn, 1002, 'Missing Noise_NK transcript hash')
      return
    }

    if (!isValidMachineId(frame.machineId)) {
      this.sendAuthAckAndClose(
        conn,
        frame.machineId,
        frame.carrierEpoch,
        frame.carrierId,
        'KEY_PIN_MISMATCH',
        `Invalid machineId "${frame.machineId}".`,
        DAEMON_WS_CLOSE_CODES.KEY_PIN_MISMATCH,
      )
      return
    }
    const machineId: MachineId = frame.machineId

    const parsedEpoch = parseCarrierEpoch(frame.carrierEpoch)
    if (parsedEpoch === null) {
      this.sendAuthAckAndClose(
        conn,
        machineId,
        frame.carrierEpoch,
        frame.carrierId,
        'CARRIER_FENCED',
        'carrierEpoch must be a positive safe integer.',
        STALE_EPOCH_CLOSE_CODE,
      )
      return
    }

    // Verify daemon Ed25519 proof signature bound to the Noise_NK handshake transcript hash.
    const proofValid = verifyAuthHelloProof(
      frame.daemonEd25519PubHex,
      {
        handshakeHashHex,
        machineId,
        carrierEpoch: parsedEpoch,
      },
      frame.proofSig,
    )
    if (!proofValid) {
      this.sendAuthAckAndClose(
        conn,
        machineId,
        parsedEpoch,
        frame.carrierId,
        'KEY_PIN_MISMATCH',
        'Daemon Ed25519 auth_hello proof signature verification failed.',
        DAEMON_WS_CLOSE_CODES.KEY_PIN_MISMATCH,
      )
      return
    }

    if (frame.mode === 'pair') {
      this.handlePairAuthHello(conn, frame, machineId, parsedEpoch, handshakeHashHex)
      return
    }

    this.handleReconnectAuthHello(conn, frame, machineId, parsedEpoch, handshakeHashHex)
  }

  private handlePairAuthHello(
    conn: CarrierConnection,
    frame: AuthHelloFrame,
    machineId: MachineId,
    carrierEpoch: CarrierEpoch,
    handshakeHashHex: Sha256Hex,
  ): void {
    const identity = this.store.getIdentity()
    if (frame.tokenId === undefined || frame.claimMac === undefined || frame.claimNonce === undefined) {
      this.sendAuthAckAndClose(
        conn,
        machineId,
        carrierEpoch,
        frame.carrierId,
        'PAIRING_TOKEN_INVALID',
        'Pairing auth_hello requires tokenId, claimMac, and claimNonce.',
        DAEMON_WS_CLOSE_CODES.KEY_PIN_MISMATCH,
      )
      return
    }

    const claim = this.store.claimPairingToken({
      tokenId: frame.tokenId,
      machineId,
      daemonPubHex: frame.daemonEd25519PubHex,
      claimMac: frame.claimMac,
      claimNonce: frame.claimNonce,
      ...(frame.credentialSecret !== undefined ? { credentialSecret: frame.credentialSecret } : {}),
      ...(frame.destroyEpoch !== undefined ? { destroyEpoch: frame.destroyEpoch } : {}),
    })
    if (!claim.ok) {
      const closeCode = claim.errorCode === 'DESTROY_EPOCH_STALE'
        ? DAEMON_WS_CLOSE_CODES.DESTROY_EPOCH_STALE
        : DAEMON_WS_CLOSE_CODES.KEY_PIN_MISMATCH
      this.sendAuthAckAndClose(conn, machineId, carrierEpoch, frame.carrierId, claim.errorCode, claim.message, closeCode)
      return
    }

    const existingRecord = this.store.getMachineRecord(machineId)
    const slot = this.getOrCreateSlot(machineId, existingRecord?.highestCarrierEpoch ?? 0)
    if (carrierEpoch <= slot.highestEpoch) {
      this.sendAuthAckAndClose(
        conn,
        machineId,
        carrierEpoch,
        slot.active?.carrierId ?? frame.carrierId,
        'CARRIER_FENCED',
        `Stale carrierEpoch ${String(carrierEpoch)} <= active epoch ${String(slot.highestEpoch)}.`,
        STALE_EPOCH_CLOSE_CODE,
      )
      return
    }

    const sas = derivePairingSas({
      hubId: identity.hubId,
      tokenId: frame.tokenId,
      machineId,
      daemonPubHex: frame.daemonEd25519PubHex,
      noiseHandshakeHashHex: handshakeHashHex,
    })

    const nowMs = this.now()
    const noiseStaticPubHex = frame.daemonNoiseStaticPubHex ?? frame.daemonEd25519PubHex
    const tags = [...new Set([...claim.record.defaultTags, ...(frame.profile.tags ?? [])])]
    const node: MachineNode = {
      machineId,
      label: frame.profile.label ?? claim.record.suggestedName ?? frame.profile.hostname,
      lifecycle: claim.record.kind === 'ephemeral' ? 'ephemeral' : 'persistent',
      status: 'online',
      carrierEpoch,
      daemonEd25519PubB64: ed25519PublicKeyHexToB64(frame.daemonEd25519PubHex),
      daemonNoiseStaticPubB64: x25519PublicKeyHexToB64(noiseStaticPubHex),
      platform: frame.profile.platform,
      arch: frame.profile.arch,
      daemonVersion: frame.profile.daemonVersion,
      protocolVersion: frame.profile.protocolVersion,
      tags,
      capabilities: frame.capabilities,
      activeEndpoint: toWssEndpoint(this.hubUrl),
      candidateEndpoints: [],
      pairedAtMs: nowMs,
      lastSeenAtMs: nowMs,
      ...(frame.destroyEpoch !== undefined ? { destroyEpoch: frame.destroyEpoch } : {}),
    }

    const requiresSas = claim.record.requireTerminalFingerprintConfirm
    const stored: StoredMachineRecord = {
      node,
      daemonEd25519PubHex: frame.daemonEd25519PubHex.toLowerCase(),
      daemonNoiseStaticPubHex: noiseStaticPubHex.toLowerCase(),
      credentialVerifier: claim.machineCredentialVerifier,
      sasState: requiresSas ? 'pending' : 'confirmed',
      revocationEpoch: 0,
      highestCarrierEpoch: carrierEpoch,
      permissionCeiling: [...claim.record.permissionCeiling],
    }
    this.store.saveMachine(stored)

    if (requiresSas) {
      this.store.recordPendingSas({
        machineId,
        tokenId: brandString<PairingTokenId>(frame.tokenId),
        daemonEd25519PubHex: stored.daemonEd25519PubHex,
        noiseHandshakeHashHex: handshakeHashHex,
        sasShortCode: sas.shortCode,
        sasSha256: sas.fullSha256,
        createdAtMs: nowMs,
      })
    }

    this.promoteActiveCarrier(slot, conn, machineId, frame.carrierId, carrierEpoch)

    const hubProofSig = signAuthAckProof(identity.ed25519.privateKeyPem, {
      handshakeHashHex,
      machineId,
      hubId: identity.hubId,
      carrierEpoch,
    })
    const ack: AuthAckFrame = {
      type: 'auth_ack',
      ok: true,
      machineId,
      hubId: identity.hubId,
      hubEd25519PubHex: identity.ed25519.publicKeyHex,
      carrierEpoch,
      sasShortCode: sas.shortCode,
      sasSha256: sas.fullSha256,
      activeCarrierId: frame.carrierId,
      hubProofSig,
    }
    this.sendEncryptedFrame(conn, ack)
    this.emitMachineChange({ kind: 'paired', machine: stored.node })
  }

  private handleReconnectAuthHello(
    conn: CarrierConnection,
    frame: AuthHelloFrame,
    machineId: MachineId,
    carrierEpoch: CarrierEpoch,
    handshakeHashHex: Sha256Hex,
  ): void {
    const identity = this.store.getIdentity()
    const verified = this.store.verifyReconnect(
      machineId,
      frame.daemonEd25519PubHex,
      frame.credentialSecret,
      frame.destroyEpoch,
    )
    if (!verified.ok) {
      const closeCode = verified.errorCode === 'MACHINE_REVOKED'
        ? DAEMON_WS_CLOSE_CODES.REVOKED
        : verified.errorCode === 'DESTROY_EPOCH_STALE'
          ? DAEMON_WS_CLOSE_CODES.DESTROY_EPOCH_STALE
          : DAEMON_WS_CLOSE_CODES.KEY_PIN_MISMATCH
      this.sendAuthAckAndClose(conn, machineId, carrierEpoch, frame.carrierId, verified.errorCode, verified.message, closeCode)
      return
    }

    const slot = this.getOrCreateSlot(machineId, verified.record.highestCarrierEpoch)

    // Strict Single-Active-Carrier Epoch Fencing: reject any epoch <= highest committed epoch.
    if (carrierEpoch <= slot.highestEpoch) {
      this.sendAuthAckAndClose(
        conn,
        machineId,
        carrierEpoch,
        slot.active?.carrierId ?? frame.carrierId,
        'CARRIER_FENCED',
        `Stale carrierEpoch ${String(carrierEpoch)} rejected (active epoch ${String(slot.highestEpoch)}).`,
        STALE_EPOCH_CLOSE_CODE,
      )
      return
    }

    // Check whether this reconnect opens a staged Make-Before-Break candidate carrier.
    const staged = slot.stagedCandidate
    if (
      staged !== undefined
      && staged.candidateCarrierId === frame.carrierId
      && staged.candidateEpoch === carrierEpoch
    ) {
      this.clearHandshakeTimer(conn)
      conn.phase = 'authenticated'
      conn.machineId = machineId
      conn.carrierId = frame.carrierId
      conn.carrierEpoch = carrierEpoch
      staged.carrier = conn
      const hubProofSig = signAuthAckProof(identity.ed25519.privateKeyPem, {
        handshakeHashHex,
        machineId,
        hubId: identity.hubId,
        carrierEpoch,
      })
      const ack: AuthAckFrame = {
        type: 'auth_ack',
        ok: true,
        machineId,
        hubId: identity.hubId,
        hubEd25519PubHex: identity.ed25519.publicKeyHex,
        carrierEpoch,
        activeCarrierId: slot.active?.carrierId ?? frame.carrierId,
        hubProofSig,
      }
      this.sendEncryptedFrame(conn, ack)
      return
    }

    const previousStatus = verified.record.node.status
    this.promoteActiveCarrier(slot, conn, machineId, frame.carrierId, carrierEpoch)
    const updated = this.store.updateMachineStatus(machineId, 'online', {
      carrierEpoch,
      lastSeenAtMs: this.now(),
      activeEndpoint: toWssEndpoint(this.hubUrl),
    })

    const hubProofSig = signAuthAckProof(identity.ed25519.privateKeyPem, {
      handshakeHashHex,
      machineId,
      hubId: identity.hubId,
      carrierEpoch,
    })
    const ack: AuthAckFrame = {
      type: 'auth_ack',
      ok: true,
      machineId,
      hubId: identity.hubId,
      hubEd25519PubHex: identity.ed25519.publicKeyHex,
      carrierEpoch,
      activeCarrierId: frame.carrierId,
      hubProofSig,
    }
    this.sendEncryptedFrame(conn, ack)
    if (updated !== undefined) {
      this.emitMachineChange({ kind: 'status_changed', machine: updated.node, previousStatus })
    }
  }

  private promoteActiveCarrier(
    slot: MachineCarrierSlot,
    nextConn: CarrierConnection,
    machineId: MachineId,
    carrierId: string,
    carrierEpoch: CarrierEpoch,
  ): void {
    this.clearHandshakeTimer(nextConn)
    const previous = slot.active

    // Clear any uncommitted staged candidate when superseding directly.
    if (slot.stagedCandidate !== undefined && slot.stagedCandidate.carrier !== nextConn) {
      const oldStaged = slot.stagedCandidate.carrier
      slot.stagedCandidate = undefined
      slot.candidateEpoch = 0
      if (oldStaged !== undefined) {
        this.closeCarrier(oldStaged, STALE_EPOCH_CLOSE_CODE, 'Staged candidate superseded')
      }
    } else {
      slot.stagedCandidate = undefined
      slot.candidateEpoch = 0
    }

    nextConn.phase = 'authenticated'
    nextConn.machineId = machineId
    nextConn.carrierId = carrierId
    nextConn.carrierEpoch = carrierEpoch
    slot.active = nextConn
    slot.highestEpoch = carrierEpoch
    this.startHeartbeat(nextConn)

    if (previous !== undefined && previous !== nextConn) {
      this.closeCarrier(
        previous,
        STALE_EPOCH_CLOSE_CODE,
        'Superseded by higher carrierEpoch',
        new DaemonRegistryError('CARRIER_FENCED', `Carrier for "${machineId}" was replaced by epoch ${String(carrierEpoch)}.`),
      )
    }
  }

  private async handleAuthenticatedFrame(conn: CarrierConnection, frame: WireFrame): Promise<void> {
    const machineId = conn.machineId
    if (machineId === undefined) return

    switch (frame.type) {
      case 'ping':
        this.handlePing(conn, machineId, frame)
        return
      case 'pong':
        this.handlePong(conn, machineId, frame)
        return
      case 'mbb_stage':
        this.handleMbbStage(conn, machineId, frame)
        return
      case 'mbb_promote':
        this.handleMbbPromote(conn, machineId, frame)
        return
      case 'mbb_abort':
        this.handleMbbAbort(machineId, frame)
        return
      case 'graceful_shutdown':
        this.handleGracefulShutdown(conn, machineId, frame)
        return
      case 'rpc_res': {
        const pending = conn.pendingRpcs.get(frame.id)
        if (pending !== undefined) {
          pending.resolve(frame)
        }
        return
      }
      case 'rpc_stream': {
        const pending = conn.pendingRpcs.get(frame.id)
        if (pending?.onStream !== undefined) {
          pending.onStream(frame)
        }
        return
      }
      case 'rpc_req':
        await this.handleInboundReverseRpc(conn, machineId, frame)
        return
      case 'pty_frame':
        for (const listener of [...this.ptyListeners]) {
          listener(machineId, frame)
        }
        return
      case 'wal_append':
        for (const listener of [...this.walListeners]) {
          listener(machineId, frame)
        }
        return
      default:
        return
    }
  }

  private handlePing(conn: CarrierConnection, machineId: MachineId, frame: PingFrame): void {
    const nowMs = this.now()
    this.store.updateMachineStatus(machineId, 'online', { lastSeenAtMs: nowMs })
    const pong: PongFrame = {
      type: 'pong',
      seq: frame.seq,
      sentAtMs: frame.sentAtMs,
      echoedAtMs: nowMs,
      carrierEpoch: conn.carrierEpoch,
    }
    try {
      this.sendEncryptedFrame(conn, pong)
    } catch (_error) {
      // Ignore send failure on closing carrier.
    }
  }

  private handlePong(conn: CarrierConnection, machineId: MachineId, frame: PongFrame): void {
    if (conn.pendingPingSeq === frame.seq && conn.pendingPingTimer !== undefined) {
      clearTimeout(conn.pendingPingTimer)
      conn.pendingPingTimer = undefined
      conn.pendingPingSeq = undefined
    }
    conn.consecutiveMisses = 0
    const nowMs = this.now()
    const rttMs = Math.max(0, nowMs - frame.sentAtMs)
    this.store.updateMachineStatus(machineId, 'online', { rttMs, lastSeenAtMs: nowMs })
  }

  private handleMbbStage(conn: CarrierConnection, machineId: MachineId, frame: MbbStageFrame): void {
    const slot = this.slots.get(machineId)
    if (slot === undefined || slot.active !== conn) return
    if (frame.currentCarrierEpoch !== conn.carrierEpoch) return
    if (!Number.isSafeInteger(frame.nextCarrierEpoch) || frame.nextCarrierEpoch <= slot.highestEpoch) return

    if (slot.stagedCandidate?.carrier !== undefined) {
      this.closeCarrier(slot.stagedCandidate.carrier, STALE_EPOCH_CLOSE_CODE, 'Previous MBB candidate replaced')
    }
    slot.stagedCandidate = {
      candidateCarrierId: frame.candidateCarrierId,
      candidateEpoch: frame.nextCarrierEpoch,
      endpointKind: frame.endpointKind,
    }
    slot.candidateEpoch = frame.nextCarrierEpoch
  }

  private handleMbbPromote(conn: CarrierConnection, machineId: MachineId, frame: MbbPromoteFrame): void {
    const slot = this.slots.get(machineId)
    if (slot === undefined) return
    const staged = slot.stagedCandidate
    if (
      staged === undefined
      || staged.candidateCarrierId !== frame.promotedCarrierId
      || staged.candidateEpoch !== frame.carrierEpoch
    ) {
      return
    }
    const candidateConn = staged.carrier ?? (conn.carrierId === frame.promotedCarrierId ? conn : undefined)
    if (candidateConn === undefined || candidateConn.phase !== 'authenticated') return

    const promotedEpoch = brandNumber<CarrierEpoch>(frame.carrierEpoch)
    this.promoteActiveCarrier(slot, candidateConn, machineId, frame.promotedCarrierId, promotedEpoch)
    const updated = this.store.updateMachineStatus(machineId, 'online', {
      carrierEpoch: promotedEpoch,
      lastSeenAtMs: this.now(),
    })
    if (updated !== undefined) {
      this.emitMachineChange({ kind: 'endpoint_switched', machine: updated.node })
    }
  }

  private handleMbbAbort(machineId: MachineId, frame: MbbAbortFrame): void {
    const slot = this.slots.get(machineId)
    if (slot === undefined) return
    const staged = slot.stagedCandidate
    if (staged !== undefined && staged.candidateCarrierId === frame.candidateCarrierId) {
      const stagedConn = staged.carrier
      slot.stagedCandidate = undefined
      slot.candidateEpoch = 0
      if (stagedConn !== undefined) {
        this.closeCarrier(stagedConn, 1000, `MBB aborted: ${frame.reason}`)
      }
    } else {
      slot.stagedCandidate = undefined
      slot.candidateEpoch = 0
    }
  }

  private handleGracefulShutdown(conn: CarrierConnection, machineId: MachineId, frame: GracefulShutdownFrame): void {
    const slot = this.slots.get(machineId)
    if (slot === undefined) return
    // Always clear uncommitted candidate epoch back to 0 on graceful shutdown.
    if (slot.stagedCandidate?.carrier !== undefined) {
      this.closeCarrier(slot.stagedCandidate.carrier, 1000, 'Graceful shutdown')
    }
    slot.stagedCandidate = undefined
    slot.candidateEpoch = 0

    if (slot.active !== conn) return
    const previousStatus = this.store.getMachineRecord(machineId)?.node.status
    const draining = this.store.updateMachineStatus(machineId, 'draining', { lastSeenAtMs: this.now() })
    if (draining !== undefined) {
      this.emitMachineChange({
        kind: 'status_changed',
        machine: draining.node,
        ...(previousStatus !== undefined ? { previousStatus } : {}),
      })
    }

    const fenceMs = Math.max(0, Math.min(frame.fenceMs, this.heartbeat.gracefulShutdownFenceMs))
    if (conn.gracefulTimer !== undefined) clearTimeout(conn.gracefulTimer)
    conn.gracefulTimer = setTimeout(() => {
      this.closeCarrier(
        conn,
        1000,
        `Graceful shutdown: ${frame.reason}`,
        new DaemonRegistryError('MACHINE_OFFLINE', `Machine "${machineId}" shut down gracefully (${frame.reason}).`),
      )
    }, fenceMs)
  }

  private async handleInboundReverseRpc(conn: CarrierConnection, machineId: MachineId, frame: RpcReqFrame): Promise<void> {
    if (frame.method.startsWith('dshfs.')) {
      if (this.dshFs === undefined) {
        this.sendReverseRpcError(conn, frame.id, 'UNSUPPORTED_CAPABILITY', 'Hub DSH-FS service is not mounted.')
        return
      }
      const parsed = parseRemoteDshFsRequest(frame.method, frame.params)
      if (parsed === null) {
        this.sendReverseRpcError(conn, frame.id, 'POLICY_DENIED', `Invalid remote DSH-FS request payload for "${frame.method}".`)
        return
      }
      const sessionId = typeof frame.params['sessionId'] === 'string' ? frame.params['sessionId'] : ''
      const dshFsRes = await this.dshFs.handleRemoteRequest(machineId, sessionId, parsed)
      const resFrame: RpcResFrame = dshFsRes.ok
        ? { type: 'rpc_res', id: frame.id, ok: true, result: dshFsRes }
        : {
          type: 'rpc_res',
          id: frame.id,
          ok: false,
          error: {
            code: dshFsRes.code,
            message: dshFsRes.message,
            details: dshFsRes,
          },
        }
      try {
        this.sendEncryptedFrame(conn, resFrame)
      } catch (_error) {
        // Carrier closed before reverse response could be written.
      }
      return
    }
    this.sendReverseRpcError(conn, frame.id, 'UNSUPPORTED_CAPABILITY', `Unsupported reverse RPC method "${frame.method}".`)
  }

  private sendReverseRpcError(conn: CarrierConnection, id: string, code: string, message: string): void {
    const resFrame: RpcResFrame = {
      type: 'rpc_res',
      id,
      ok: false,
      error: { code, message },
    }
    try {
      this.sendEncryptedFrame(conn, resFrame)
    } catch (_error) {
      // Carrier closed before response could be written.
    }
  }

  private startHeartbeat(conn: CarrierConnection): void {
    this.stopHeartbeat(conn)
    conn.lastHeartbeatTickMs = this.now()
    conn.consecutiveMisses = 0

    conn.heartbeatInterval = setInterval(() => {
      if (conn.phase !== 'authenticated' || conn.ws.readyState !== conn.ws.OPEN) {
        this.stopHeartbeat(conn)
        return
      }
      const nowMs = this.now()
      const elapsed = nowMs - conn.lastHeartbeatTickMs
      conn.lastHeartbeatTickMs = nowMs
      const wakeDriftDetected = elapsed > this.heartbeat.pingIntervalMs + this.heartbeat.wakeDriftGraceMs
      const timeoutMs = wakeDriftDetected
        ? this.heartbeat.pingTimeoutMs + this.heartbeat.wakeDriftGraceMs
        : this.heartbeat.pingTimeoutMs

      conn.pingSeq += 1
      const seq = conn.pingSeq
      conn.pendingPingSeq = seq
      const ping: PingFrame = {
        type: 'ping',
        seq,
        sentAtMs: nowMs,
        carrierEpoch: conn.carrierEpoch,
      }
      try {
        this.sendEncryptedFrame(conn, ping)
      } catch (_error) {
        this.closeCarrier(conn, 1001, 'Failed sending heartbeat ping')
        return
      }

      if (conn.pendingPingTimer !== undefined) clearTimeout(conn.pendingPingTimer)
      conn.pendingPingTimer = setTimeout(() => {
        if (conn.pendingPingSeq !== seq) return
        conn.consecutiveMisses += 1
        if (conn.consecutiveMisses >= this.heartbeat.maxConsecutiveMisses) {
          this.closeCarrier(
            conn,
            1001,
            'Heartbeat timeout',
            new DaemonRegistryError('MACHINE_OFFLINE', 'Daemon carrier missed consecutive heartbeats.'),
          )
        }
      }, timeoutMs)
    }, this.heartbeat.pingIntervalMs)
  }

  private stopHeartbeat(conn: CarrierConnection): void {
    if (conn.heartbeatInterval !== undefined) {
      clearInterval(conn.heartbeatInterval)
      conn.heartbeatInterval = undefined
    }
    if (conn.pendingPingTimer !== undefined) {
      clearTimeout(conn.pendingPingTimer)
      conn.pendingPingTimer = undefined
    }
    if (conn.gracefulTimer !== undefined) {
      clearTimeout(conn.gracefulTimer)
      conn.gracefulTimer = undefined
    }
  }

  private clearHandshakeTimer(conn: CarrierConnection): void {
    if (conn.handshakeTimer !== undefined) {
      clearTimeout(conn.handshakeTimer)
      conn.handshakeTimer = undefined
    }
  }

  private rejectAllPendingRpcs(conn: CarrierConnection, error: Error): void {
    for (const pending of [...conn.pendingRpcs.values()]) {
      pending.reject(error)
    }
    conn.pendingRpcs.clear()
  }

  private closeCarrier(conn: CarrierConnection, code: number, reason: string, rpcError?: Error): void {
    this.clearHandshakeTimer(conn)
    this.stopHeartbeat(conn)
    conn.phase = 'closed'
    this.rejectAllPendingRpcs(
      conn,
      rpcError ?? new DaemonRegistryError('MACHINE_OFFLINE', `Daemon carrier closed (${String(code)}: ${reason}).`),
    )
    if (conn.ws.readyState === conn.ws.OPEN || conn.ws.readyState === conn.ws.CONNECTING) {
      try {
        conn.ws.close(code, reason)
      } catch (_error) {
        conn.ws.terminate()
      }
    }
    this.onCarrierClosed(conn)
  }

  private onCarrierClosed(conn: CarrierConnection): void {
    this.clearHandshakeTimer(conn)
    this.stopHeartbeat(conn)
    conn.phase = 'closed'
    this.connections.delete(conn)
    this.rejectAllPendingRpcs(conn, new DaemonRegistryError('MACHINE_OFFLINE', 'Daemon carrier disconnected.'))

    const machineId = conn.machineId
    if (machineId === undefined) return
    const slot = this.slots.get(machineId)
    if (slot === undefined) return

    if (slot.stagedCandidate?.carrier === conn) {
      slot.stagedCandidate = undefined
      slot.candidateEpoch = 0
    }
    if (slot.active === conn) {
      slot.active = undefined
      const record = this.store.getMachineRecord(machineId)
      if (record !== undefined && record.node.status !== 'revoked' && record.node.status !== 'archived') {
        const previousStatus = record.node.status
        const updated = this.store.updateMachineStatus(machineId, 'offline', { lastSeenAtMs: this.now() })
        if (updated !== undefined && previousStatus !== 'offline') {
          this.emitMachineChange({ kind: 'status_changed', machine: updated.node, previousStatus })
        }
      }
    }
  }
}

/**
 * Boot a lightweight standalone Cloud Hub HTTP + WSS broker using the exact production
 * {@link DaemonBroker} implementation (zero mocks) for local E2E verification or isolated hosting.
 * @param options - Bind host/port, store directory, DSH-FS host, and heartbeat overrides.
 * @returns Running {@link StandaloneBrokerHandle} with bound URLs and `close()`.
 */
export async function startStandaloneBroker(options: StandaloneBrokerOptions = {}): Promise<StandaloneBrokerHandle> {
  const host = options.host ?? '127.0.0.1'
  const port = options.port ?? 0
  const broker = new DaemonBroker(options)

  const server = createServer((req, res) => {
    void broker.handleHttpRequest(req, res).then((handled) => {
      if (!handled && !res.writableEnded) {
        sendJson(res, 404, { error: 'Not Found' })
      }
    }).catch((error: unknown) => {
      if (!res.writableEnded) {
        sendJson(res, 500, { error: error instanceof Error ? error.message : String(error) })
      }
    })
  })

  server.on('upgrade', (req, socket, head) => {
    const target = new URL(req.url ?? '/', 'http://localhost')
    if (target.pathname !== DAEMON_WS_PATH) {
      socket.destroy()
      return
    }
    broker.handleUpgrade(req, socket, head)
  })

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, host, () => {
      server.off('error', reject)
      resolve()
    })
  })

  const address = server.address() as AddressInfo
  const urlHost = host.includes(':') ? `[${host}]` : host
  const url = `http://${urlHost}:${String(address.port)}`
  const wsUrl = `ws://${urlHost}:${String(address.port)}${DAEMON_WS_PATH}`
  if (options.hubUrl === undefined) {
    broker.setHubUrl(url)
  }

  return {
    host,
    port: address.port,
    url,
    wsUrl,
    broker,
    store: broker.store,
    server,
    async close(): Promise<void> {
      await broker.close()
      await new Promise<void>((resolve) => {
        server.close(() => { resolve() })
        server.closeAllConnections()
      })
    },
  }
}
