/**
 * Electron main-process coordinator for 0ms local Direct-Attach (`utilityProcess` +
 * `MessagePortMain` -> local `dshd` Unix `0600` socket) and cross-environment
 * fast-path endpoint resolver (local Unix IPC in Electron, Tailscale MagicDNS WSS
 * in Web, transparent Hub proxy fallback).
 *
 * Electron primitives (`utilityProcess`, `MessageChannelMain`) are lazily imported
 * at attach time so this module stays 100% testable in plain Node.js and compatible
 * with mocked Electron unit tests.
 *
 * @module @deepseek-ai/dsh-desktop/direct-attach
 */

import { randomBytes } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import {
  resolveDefaultLocalDshdSocketPath,
  verifyDirectAttachTicketLocal,
  type DirectAttachTicket,
} from './direct-attach-worker.ts'

/** IPC message channel on which Electron transfers the direct-attach `MessagePort` to the renderer. */
export const DIRECT_ATTACH_PORT_CHANNEL = 'dsh:direct-attach-port' as const

const DNS_LABEL_PATTERN = '[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'
const TAILSCALE_HOST_RE = new RegExp(`^${DNS_LABEL_PATTERN}(?:\\.${DNS_LABEL_PATTERN})*$`, 'u')

/** Options supplied to {@link resolveDirectAttachEndpoint}. */
export interface ResolveDirectAttachEndpointOptions {
  /** Whether the client runs inside native Electron Desktop (enables Tier 0 local Unix IPC). */
  readonly isElectron: boolean
  /** Local `dshd` Unix `0600` socket path when running on the same host as the daemon. */
  readonly localSocketPath?: string
  /** Optional local daemon `machineId`; if provided, must match `ticket.payload.machineId` for Tier 0 IPC. */
  readonly localMachineId?: string
  /** Optional Tailscale MagicDNS hostname (e.g. `macbook-pro.tailnet.ts.net`) for Tier 1A WSS fast path. */
  readonly tailscaleHost?: string
  /** Optional explicit HTTPS/WSS port for Tailscale MagicDNS endpoint (defaults to standard `443`). */
  readonly tailscalePort?: number
  /** Optional Cloud Hub proxy WebSocket/HTTP fallback URL. */
  readonly hubProxyUrl?: string
  /** Optional clock override in Unix milliseconds (defaults to `Date.now()`). */
  readonly nowMs?: number
}

/** Resolved direct-attach transport plan returned by {@link resolveDirectAttachEndpoint}. */
export type DirectAttachEndpointResolution =
  | {
    readonly mode: 'local_ipc'
    readonly transport: 'unix_socket'
    readonly socketPath: string
    readonly estimatedRttMs: 0
    readonly fallbackToHubProxy: true
  }
  | {
    readonly mode: 'tailscale_wss'
    readonly transport: 'wss'
    readonly host: string
    readonly url: string
    readonly fallbackToHubProxy: true
  }
  | {
    readonly mode: 'hub_proxy'
    readonly transport: 'hub_relay'
    readonly url?: string
    readonly reason: string
  }
  | {
    readonly mode: 'rejected'
    readonly reason: 'ticket_expired' | 'malformed_ticket'
    readonly message: string
  }

/**
 * Select the optimal fast-path transport endpoint for a Hub-signed {@link DirectAttachTicket}:
 * 1. Tier 0 local Unix `0600` IPC when running inside Electron Desktop against the local `dshd`.
 * 2. Tier 1A Tailscale MagicDNS `wss://<host>/direct-attach` when available and permitted by the ticket.
 * 3. Transparent fallback to Cloud Hub proxy when direct endpoints are unavailable or disallowed.
 *
 * @param ticket - Hub-signed short-lived {@link DirectAttachTicket}.
 * @param options - Runtime environment and candidate endpoint hints.
 * @returns Structured {@link DirectAttachEndpointResolution}.
 */
export function resolveDirectAttachEndpoint(
  ticket: DirectAttachTicket,
  options: ResolveDirectAttachEndpointOptions,
): DirectAttachEndpointResolution {
  const nowMs = options.nowMs ?? Date.now()
  const basic = verifyDirectAttachTicketLocal(ticket, { nowMs, requireLocalIpc: false })
  if (!basic.ok) {
    return {
      mode: 'rejected',
      reason: basic.reason === 'expired' ? 'ticket_expired' : 'malformed_ticket',
      message: basic.message,
    }
  }
  const payload = basic.payload

  // Tier 0: Electron Desktop -> local dshd Unix 0600 IPC (0ms WAN round-trip).
  const trimmedSocket = options.localSocketPath?.trim()
  const localMachineMatches = options.localMachineId === undefined || options.localMachineId === payload.machineId
  if (
    options.isElectron
    && trimmedSocket !== undefined
    && trimmedSocket.length > 0
    && localMachineMatches
    && payload.allowedEndpoints.includes('local_ipc')
  ) {
    return {
      mode: 'local_ipc',
      transport: 'unix_socket',
      socketPath: trimmedSocket,
      estimatedRttMs: 0,
      fallbackToHubProxy: true,
    }
  }

  // Tier 1A: Tailscale MagicDNS WSS (works in both HTTPS Web browsers without Mixed Content and Electron).
  const trimmedTailscaleHost = options.tailscaleHost?.trim().replace(/\.$/u, '')
  if (
    trimmedTailscaleHost !== undefined
    && trimmedTailscaleHost.length > 0
    && trimmedTailscaleHost.length <= 253
    && TAILSCALE_HOST_RE.test(trimmedTailscaleHost)
    && payload.allowedEndpoints.includes('tailscale_direct')
  ) {
    const portSuffix = options.tailscalePort !== undefined
      && Number.isSafeInteger(options.tailscalePort)
      && options.tailscalePort > 0
      && options.tailscalePort <= 65_535
      && options.tailscalePort !== 443
      ? `:${String(options.tailscalePort)}`
      : ''
    return {
      mode: 'tailscale_wss',
      transport: 'wss',
      host: trimmedTailscaleHost,
      url: `wss://${trimmedTailscaleHost}${portSuffix}/direct-attach`,
      fallbackToHubProxy: true,
    }
  }

  return {
    mode: 'hub_proxy',
    transport: 'hub_relay',
    ...(options.hubProxyUrl !== undefined ? { url: options.hubProxyUrl } : {}),
    reason: options.isElectron
      ? 'local_ipc_and_tailscale_unavailable'
      : 'tailscale_direct_unavailable',
  }
}

/** Minimal `WebContents` contract needed to transfer a direct-attach `MessagePortMain` and observe lifecycle. */
export interface DirectAttachWebContentsLike {
  /** Stable Electron WebContents numeric ID. */
  readonly id: number
  /** Whether this WebContents has already been destroyed. */
  isDestroyed(): boolean
  /** Transfer a `MessagePortMain` to the renderer frame. */
  postMessage(channel: string, message: unknown, transfer?: Electron.MessagePortMain[]): void
  /** Observe renderer destruction or crash for automatic cleanup. */
  once(event: 'destroyed' | 'render-process-gone', listener: () => void): unknown
  off?(event: 'destroyed' | 'render-process-gone', listener: () => void): unknown
}

/** Minimal Electron `MessageChannelMain` shape (also injectable in tests). */
export interface DirectAttachMessageChannelLike {
  readonly port1: Electron.MessagePortMain
  readonly port2: Electron.MessagePortMain
}

/** Minimal Electron `UtilityProcess` shape (also injectable in tests). */
export interface DirectAttachUtilityProcessLike {
  postMessage(message: unknown, transfer?: Electron.MessagePortMain[]): void
  kill(): boolean
  on(event: 'exit', listener: (code: number) => void): unknown
  on(event: 'message', listener: (message: unknown) => void): unknown
}

/** Request payload accepted by {@link DesktopDirectAttachCoordinator.attach}. */
export interface DirectAttachRequest {
  /** Hub-signed short-lived {@link DirectAttachTicket}. */
  readonly ticket: DirectAttachTicket
  /** Optional explicit local Unix `0600` socket path override. */
  readonly socketPath?: string
  /** Optional pinned Hub Ed25519 public key (64 hex chars) for local signature verification. */
  readonly hubEd25519PubHex?: string
}

/** Metadata returned to the renderer when a direct-attach session is opened. */
export interface DirectAttachSessionHandle {
  /** Unique direct-attach session identifier. */
  readonly sessionId: string
  /** Bound Hub ticket identifier. */
  readonly ticketId: string
  /** Target local machine identifier. */
  readonly machineId: string
  /** Resolved local Unix `0600` socket path. */
  readonly socketPath: string
  /** Ticket expiration timestamp in Unix milliseconds. */
  readonly expiresAtMs: number
}

/** Injectable dependencies for {@link DesktopDirectAttachCoordinator}. */
export interface DesktopDirectAttachCoordinatorOptions {
  /** Path to the bundled `direct-attach-worker.js` script forked by `utilityProcess`. */
  readonly workerEntryPath?: string
  /** Optional factory overriding Electron `new MessageChannelMain()`. */
  readonly createMessageChannel?: () => Promise<DirectAttachMessageChannelLike> | DirectAttachMessageChannelLike
  /** Optional factory overriding Electron `utilityProcess.fork(...)`. */
  readonly forkUtilityProcess?: (modulePath: string) => Promise<DirectAttachUtilityProcessLike> | DirectAttachUtilityProcessLike
  /** Optional clock override in Unix milliseconds. */
  readonly now?: () => number
}

interface ActiveDirectAttachSession {
  readonly sessionId: string
  readonly webContentsId: number
  readonly ticketId: string
  readonly authEpoch: number
  readonly expiryTimer: ReturnType<typeof setTimeout>
  readonly detachListeners: () => void
}

async function defaultCreateMessageChannel(): Promise<DirectAttachMessageChannelLike> {
  const electron = await import('electron')
  return new electron.MessageChannelMain()
}

async function defaultForkUtilityProcess(modulePath: string): Promise<DirectAttachUtilityProcessLike> {
  const electron = await import('electron')
  return electron.utilityProcess.fork(modulePath, [], {
    serviceName: 'dsh-direct-attach-worker',
  })
}

/**
 * Coordinates Electron `utilityProcess` reuse, `MessageChannelMain` creation, port transfer
 * to both the direct-attach worker and renderer `WebContents`, and automatic teardown on
 * ticket expiry, window/renderer destruction, or `authEpoch` revocation.
 */
export class DesktopDirectAttachCoordinator {
  readonly #options: DesktopDirectAttachCoordinatorOptions
  readonly #workerEntryPath: string
  readonly #sessions = new Map<string, ActiveDirectAttachSession>()
  #worker: DirectAttachUtilityProcessLike | null = null
  #minAuthEpoch = 0
  #disposed = false

  /**
   * Create a new {@link DesktopDirectAttachCoordinator}.
   * @param options - Optional worker entry path and testable Electron factory overrides.
   */
  constructor(options: DesktopDirectAttachCoordinatorOptions = {}) {
    this.#options = options
    this.#workerEntryPath = options.workerEntryPath
      ?? fileURLToPath(new URL('./direct-attach-worker.js', import.meta.url))
  }

  /** Number of currently active direct-attach bridges tracked by this coordinator. */
  get activeSessionCount(): number {
    return this.#sessions.size
  }

  /**
   * Open a 0ms local direct-attach bridge for `webContents` using a Hub-signed {@link DirectAttachTicket},
   * transferring one `MessagePortMain` to the renderer on {@link DIRECT_ATTACH_PORT_CHANNEL} and the
   * paired port to the shared `utilityProcess` worker.
   *
   * @param webContents - Target renderer `WebContents` authorized to receive the fast-path port.
   * @param request - Direct-attach ticket and optional socket/key overrides.
   * @returns Metadata handle describing the opened direct-attach session.
   */
  async attach(
    webContents: DirectAttachWebContentsLike,
    request: DirectAttachRequest,
  ): Promise<DirectAttachSessionHandle> {
    if (this.#disposed) {
      throw new Error('Desktop direct-attach coordinator is disposed.')
    }
    if (webContents.isDestroyed()) {
      throw new Error('Cannot attach direct-attach port to a destroyed WebContents.')
    }

    const nowFn = this.#options.now ?? Date.now
    const nowMs = nowFn()
    const check = verifyDirectAttachTicketLocal(request.ticket, {
      ...(request.hubEd25519PubHex === undefined ? {} : { hubEd25519PubHex: request.hubEd25519PubHex }),
      minAuthEpoch: this.#minAuthEpoch,
      nowMs,
      requireLocalIpc: true,
    })
    if (!check.ok) {
      throw new Error(`DirectAttachTicket rejected (${check.reason}): ${check.message}`)
    }

    const socketPath = request.socketPath?.trim() || resolveDefaultLocalDshdSocketPath()
    const sessionId = `da_${randomBytes(12).toString('hex')}`
    const worker = await this.#ensureWorker()
    const channelFactory = this.#options.createMessageChannel ?? defaultCreateMessageChannel
    const channel = await channelFactory()

    if (this.#isDisposed() || webContents.isDestroyed()) {
      channel.port1.close()
      channel.port2.close()
      throw new Error('Direct-attach cancelled because window or coordinator closed.')
    }

    const ttlMs = Math.max(1, request.ticket.payload.expiresAtMs - nowFn())
    const expiryTimer = setTimeout(() => {
      this.detach(sessionId, 'ticket_expired')
    }, ttlMs)
    expiryTimer.unref()

    const onRendererGone = (): void => {
      this.detach(sessionId, 'renderer_closed')
    }
    webContents.once('destroyed', onRendererGone)
    webContents.once('render-process-gone', onRendererGone)

    const session: ActiveDirectAttachSession = {
      sessionId,
      webContentsId: webContents.id,
      ticketId: request.ticket.payload.ticketId,
      authEpoch: request.ticket.payload.authEpoch,
      expiryTimer,
      detachListeners: () => {
        webContents.off?.('destroyed', onRendererGone)
        webContents.off?.('render-process-gone', onRendererGone)
      },
    }
    this.#sessions.set(sessionId, session)

    // Transfer port1 to the isolated utilityProcess worker.
    worker.postMessage({
      type: 'attach',
      sessionId,
      ticket: request.ticket,
      socketPath,
      ...(request.hubEd25519PubHex === undefined ? {} : { hubEd25519PubHex: request.hubEd25519PubHex }),
      minAuthEpoch: this.#minAuthEpoch,
    }, [channel.port1])

    // Transfer port2 straight to the renderer WebContents for 0ms direct PTY / local RPC streaming.
    webContents.postMessage(DIRECT_ATTACH_PORT_CHANNEL, {
      sessionId,
      ticketId: request.ticket.payload.ticketId,
      machineId: request.ticket.payload.machineId,
      scope: request.ticket.payload.scope,
      socketPath,
      expiresAtMs: request.ticket.payload.expiresAtMs,
    }, [channel.port2])

    return {
      sessionId,
      ticketId: request.ticket.payload.ticketId,
      machineId: request.ticket.payload.machineId,
      socketPath,
      expiresAtMs: request.ticket.payload.expiresAtMs,
    }
  }

  /**
   * Close one active direct-attach session and instruct the worker to tear down its Unix socket.
   * @param sessionId - Session identifier returned by {@link attach}.
   * @param reason - Optional close reason for diagnostics.
   * @returns `true` if the session was active and closed.
   */
  detach(sessionId: string, reason = 'detached'): boolean {
    const existing = this.#sessions.get(sessionId)
    if (existing === undefined) return false
    this.#sessions.delete(sessionId)
    clearTimeout(existing.expiryTimer)
    existing.detachListeners()
    this.#worker?.postMessage({ type: 'detach', sessionId, reason })
    return true
  }

  /**
   * Immediately revoke and tear down every active direct-attach session minted under an
   * `authEpoch` older than `minAuthEpoch`, and raise the coordinator's epoch floor.
   * @param minAuthEpoch - New minimum active Hub `authEpoch`.
   * @returns Count of active direct-attach sessions revoked.
   */
  revokeAuthEpoch(minAuthEpoch: number): number {
    if (!Number.isSafeInteger(minAuthEpoch) || minAuthEpoch < 0) return 0
    if (minAuthEpoch > this.#minAuthEpoch) {
      this.#minAuthEpoch = minAuthEpoch
    }
    this.#worker?.postMessage({ type: 'revoke_auth_epoch', minAuthEpoch: this.#minAuthEpoch })
    let revoked = 0
    for (const [sessionId, session] of [...this.#sessions]) {
      if (session.authEpoch < this.#minAuthEpoch) {
        this.#sessions.delete(sessionId)
        clearTimeout(session.expiryTimer)
        session.detachListeners()
        revoked += 1
      }
    }
    return revoked
  }

  /** Tear down all active direct-attach sessions and terminate the shared `utilityProcess` worker. */
  dispose(): void {
    if (this.#disposed) return
    this.#disposed = true
    for (const [sessionId, session] of [...this.#sessions]) {
      this.#sessions.delete(sessionId)
      clearTimeout(session.expiryTimer)
      session.detachListeners()
    }
    const worker = this.#worker
    this.#worker = null
    if (worker !== null) {
      try {
        worker.postMessage({ type: 'shutdown' })
      } catch (_err) {
        // Ignore IPC errors on exiting utilityProcess.
      }
      worker.kill()
    }
  }

  #isDisposed(): boolean {
    return this.#disposed
  }

  async #ensureWorker(): Promise<DirectAttachUtilityProcessLike> {
    if (this.#worker !== null) return this.#worker
    const forkFactory = this.#options.forkUtilityProcess ?? defaultForkUtilityProcess
    const spawned = await forkFactory(this.#workerEntryPath)
    spawned.on('message', (rawMsg: unknown) => {
      if (typeof rawMsg !== 'object' || rawMsg === null) return
      const msg = rawMsg as { readonly type?: unknown; readonly sessionId?: unknown }
      if ((msg.type === 'session_closed' || msg.type === 'attach_error') && typeof msg.sessionId === 'string') {
        const existing = this.#sessions.get(msg.sessionId)
        if (existing !== undefined) {
          this.#sessions.delete(msg.sessionId)
          clearTimeout(existing.expiryTimer)
          existing.detachListeners()
        }
      }
    })
    spawned.on('exit', () => {
      if (this.#worker === spawned) {
        this.#worker = null
        for (const [sessionId, session] of [...this.#sessions]) {
          this.#sessions.delete(sessionId)
          clearTimeout(session.expiryTimer)
          session.detachListeners()
        }
      }
    })
    this.#worker = spawned
    return spawned
  }
}
