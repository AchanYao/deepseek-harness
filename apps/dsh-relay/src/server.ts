/**
 * Standalone zero-DB blind E2EE WebSocket relay server (`DshRelayServer` / `startRelayServer`).
 *
 * Security & operational properties:
 * - Zero database & zero Noise/Ed25519 keys: forwards opaque binary `Noise_NK` ciphertexts
 *   verbatim between one `hub` peer and one `daemon` peer per stateless `rt-*` route.
 * - Real source read-pause TCP backpressure: monitors destination `ws.bufferedAmount` against
 *   `highWaterMarkBytes` (default 256 KiB) / `lowWaterMarkBytes` (default 64 KiB) and invokes
 *   `sourceSocket.pause()` / `sourceSocket.resume()` directly on the underlying `Duplex` socket.
 * - cgroup v2 / RSS OOM hysteresis eviction (`evictHighRatio = 0.85`, `recoverLowRatio = 0.70`)
 *   evicting highest-buffered / oldest idle routes with close code `1013` (or `4029`).
 * - Exposes `GET /healthz` returning JSON relay & memory pressure metrics.
 *
 * @module @deepseek-ai/dsh-relay/server
 */

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import type { Duplex } from 'node:stream'
import { WebSocket, WebSocketServer, type RawData } from 'ws'
import {
  DAEMON_WS_CLOSE_CODES,
  FRAME_MUX_CONFIG,
  type RouteId,
} from '@deepseek-ai/dsh-daemon-protocol'
import {
  authenticateRelayUpgrade,
  type RelayAuthOptions,
  type RelayPeerRole,
} from './auth.ts'
import {
  DEFAULT_EVICT_HIGH_RATIO,
  DEFAULT_RECOVER_LOW_RATIO,
  RelayMemoryGuard,
  selectEvictionCandidate,
  type EvictionCandidate,
  type MemoryPressureSnapshot,
  type RelayMemoryGuardOptions,
} from './memory-guard.ts'

/** Default high-water mark triggering source read-pause TCP backpressure (`256 KiB`). */
export const DEFAULT_HIGH_WATER_MARK_BYTES = 256 * 1024

/** Default low-water mark resuming paused source reads (`64 KiB`). */
export const DEFAULT_LOW_WATER_MARK_BYTES = 64 * 1024

/** Default WebSocket close code sent when evicting a route under OOM memory pressure (`1013` Try Again Later). */
export const DEFAULT_OOM_EVICTION_CLOSE_CODE = 1013 as const

/** Alternative custom WebSocket close code for rate/memory-pressure eviction (`4029`). */
export const OVERLOAD_EVICTION_CLOSE_CODE = 4029 as const

/** Configuration options for {@link DshRelayServer} and {@link startRelayServer}. */
export interface RelayServerOptions {
  /** Bind host (default `'127.0.0.1'`). */
  readonly host?: string
  /** Bind port (`0` allocates an ephemeral OS port; default `8443`). */
  readonly port?: number
  /** Maximum permitted single WebSocket frame size in bytes (default `FRAME_MUX_CONFIG.maxRelayMessageBytes` = 32 MiB). */
  readonly maxMessageBytes?: number
  /** Destination buffer ceiling in bytes that pauses source socket reads (default `256 KiB`). */
  readonly highWaterMarkBytes?: number
  /** Destination buffer floor in bytes that resumes paused source socket reads (default `64 KiB`). */
  readonly lowWaterMarkBytes?: number
  /** Periodic backpressure resume poll interval in milliseconds while paused (default `25`). */
  readonly backpressurePollIntervalMs?: number
  /** Periodic memory guard sampling interval in milliseconds (`0` disables background timer; default `1_000`). */
  readonly memoryCheckIntervalMs?: number
  /** Close code sent to evicted routes under OOM pressure (`1013` or `4029`; default `1013`). */
  readonly evictionCloseCode?: 1013 | 4029
  /** Maximum routes evicted per memory-guard sweep pass (default `32`). */
  readonly maxEvictionsPerSweep?: number
  /** Memory limit override in bytes for cgroup/RSS OOM guard. */
  readonly memoryLimitBytes?: number
  /** High-water memory ratio triggering eviction (default `0.85`). */
  readonly evictHighRatio?: number
  /** Low-water memory ratio stopping eviction (default `0.70`). */
  readonly recoverLowRatio?: number
  /** Optional custom memory usage sampler in bytes (for deterministic OOM hysteresis verification). */
  readonly readMemoryUsageBytes?: () => number
  /** Optional authentication configuration (unset in standard zero-DB mode). */
  readonly auth?: RelayAuthOptions
  /** Optional wall-clock override (default `Date.now`). */
  readonly now?: () => number
}

/** Runtime health & traffic metrics served by `GET /healthz` and {@link DshRelayServer.getMetrics}. */
export interface RelayHealthMetrics {
  /** Always `true` when the HTTP/WS listener is healthy (`false` while shutting down). */
  readonly ok: boolean
  /** Number of routes with at least one connected peer. */
  readonly activeRoutes: number
  /** Total number of active WebSocket peer connections (`<= activeRoutes * 2`). */
  readonly activeConnections: number
  /** Cumulative raw opaque payload bytes forwarded across all routes. */
  readonly bytesForwarded: number
  /** Current total buffered bytes across all destination sockets and bounded pending queues. */
  readonly bufferedBytes: number
  /** Cumulative routes evicted due to memory pressure. */
  readonly evictions: number
  /** Cumulative times source read-pause TCP backpressure was engaged. */
  readonly backpressurePauses: number
  /** Number of peers currently read-paused due to destination backpressure. */
  readonly pausedPeers: number
  /** Latest cgroup v2 / RSS memory pressure snapshot. */
  readonly memoryPressure: MemoryPressureSnapshot
}

interface PendingFrame {
  readonly payload: Buffer
  readonly isBinary: boolean
}

interface RelayPeer {
  readonly routeId: RouteId
  readonly role: RelayPeerRole
  readonly epoch: number
  readonly ws: WebSocket
  readonly socket: Duplex
  readPaused: boolean
  resumeTimer: ReturnType<typeof setInterval> | null
  drainHandler: (() => void) | null
  readonly connectedAtMs: number
  lastActivityAtMs: number
}

interface RelayRouteSlot {
  readonly routeId: RouteId
  hub: RelayPeer | null
  daemon: RelayPeer | null
  /** Bounded pending frames sent by `hub` while waiting for `daemon` to attach. */
  pendingForDaemon: PendingFrame[]
  pendingForDaemonBytes: number
  /** Bounded pending frames sent by `daemon` while waiting for `hub` to attach. */
  pendingForHub: PendingFrame[]
  pendingForHubBytes: number
  lastActivityAtMs: number
}

function rawDataToBuffer(data: RawData): Buffer {
  if (Buffer.isBuffer(data)) return data
  if (Array.isArray(data)) return Buffer.concat(data)
  return Buffer.from(data)
}

function writeHttpRejection(
  socket: Duplex,
  statusCode: number,
  reason: string,
  extraHeaders?: Readonly<Record<string, string>>,
): void {
  if (socket.destroyed) return
  const body = JSON.stringify({ ok: false, error: reason })
  const headerLines = [
    `HTTP/1.1 ${statusCode} ${reason}`,
    'Content-Type: application/json; charset=utf-8',
    `Content-Length: ${Buffer.byteLength(body)}`,
    'Connection: close',
  ]
  if (extraHeaders !== undefined) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      headerLines.push(`${k}: ${v}`)
    }
  }
  socket.write(`${headerLines.join('\r\n')}\r\n\r\n${body}`)
  socket.destroy()
}

function peerBufferedBytes(peer: RelayPeer | null): number {
  if (peer === null || peer.ws.readyState !== WebSocket.OPEN) return 0
  return Math.max(peer.ws.bufferedAmount, peer.socket.writableLength)
}

/**
 * Standalone zero-DB blind WebSocket relay server forwarding opaque `Noise_NK` binary frames.
 */
export class DshRelayServer {
  readonly #host: string
  readonly #requestedPort: number
  readonly #maxMessageBytes: number
  readonly #highWaterMarkBytes: number
  readonly #lowWaterMarkBytes: number
  readonly #backpressurePollIntervalMs: number
  readonly #memoryCheckIntervalMs: number
  readonly #evictionCloseCode: 1013 | 4029
  readonly #maxEvictionsPerSweep: number
  readonly #authOptions: RelayAuthOptions
  readonly #now: () => number
  readonly #memoryGuard: RelayMemoryGuard

  readonly #httpServer: Server
  readonly #wss: WebSocketServer
  readonly #routes = new Map<RouteId, RelayRouteSlot>()

  #listening = false
  #closing = false
  #boundHost: string
  #boundPort: number
  #bytesForwarded = 0
  #evictions = 0
  #backpressurePauses = 0
  #memoryTimer: ReturnType<typeof setInterval> | null = null

  /**
   * Construct a {@link DshRelayServer} (call {@link start} to bind the listener).
   * @param options - Bind address, backpressure watermarks, and OOM hysteresis tuning.
   */
  constructor(options: RelayServerOptions = {}) {
    this.#host = options.host ?? '127.0.0.1'
    this.#requestedPort = options.port ?? 8443
    this.#maxMessageBytes = options.maxMessageBytes ?? FRAME_MUX_CONFIG.maxRelayMessageBytes
    this.#highWaterMarkBytes = Math.max(1_024, options.highWaterMarkBytes ?? DEFAULT_HIGH_WATER_MARK_BYTES)
    this.#lowWaterMarkBytes = Math.min(
      Math.max(256, options.lowWaterMarkBytes ?? DEFAULT_LOW_WATER_MARK_BYTES),
      this.#highWaterMarkBytes,
    )
    this.#backpressurePollIntervalMs = Math.max(5, options.backpressurePollIntervalMs ?? 25)
    this.#memoryCheckIntervalMs = options.memoryCheckIntervalMs ?? 1_000
    this.#evictionCloseCode = options.evictionCloseCode ?? DEFAULT_OOM_EVICTION_CLOSE_CODE
    this.#maxEvictionsPerSweep = Math.max(1, options.maxEvictionsPerSweep ?? 32)
    this.#authOptions = options.auth ?? {}
    this.#now = options.now ?? Date.now
    this.#boundHost = this.#host
    this.#boundPort = this.#requestedPort

    const guardOptions: RelayMemoryGuardOptions = {
      evictHighRatio: options.evictHighRatio ?? DEFAULT_EVICT_HIGH_RATIO,
      recoverLowRatio: options.recoverLowRatio ?? DEFAULT_RECOVER_LOW_RATIO,
      ...(options.memoryLimitBytes !== undefined ? { memoryLimitBytes: options.memoryLimitBytes } : {}),
      ...(options.readMemoryUsageBytes !== undefined ? { readMemoryUsageBytes: options.readMemoryUsageBytes } : {}),
      now: this.#now,
    }
    this.#memoryGuard = new RelayMemoryGuard(guardOptions)

    this.#wss = new WebSocketServer({
      noServer: true,
      maxPayload: this.#maxMessageBytes,
    })

    this.#httpServer = createServer((req, res) => {
      this.#handleHttpRequest(req, res)
    })

    this.#httpServer.on('upgrade', (req, socket, head) => {
      this.#handleUpgrade(req, socket, head)
    })
  }

  /** Bound listen host. */
  get host(): string {
    return this.#boundHost
  }

  /** Bound listen port (resolved ephemeral port when configured with `port: 0`). */
  get port(): number {
    return this.#boundPort
  }

  /** Base HTTP URL (`http://<host>:<port>`). */
  get httpUrl(): string {
    return `http://${this.#boundHost}:${this.#boundPort}`
  }

  /** Base WebSocket URL (`ws://<host>:<port>`). */
  get wsUrl(): string {
    return `ws://${this.#boundHost}:${this.#boundPort}`
  }

  /**
   * Bind the HTTP + WebSocket listener and start the periodic memory pressure guard.
   * @returns Promise resolving once the server is accepting connections.
   */
  async start(): Promise<void> {
    if (this.#listening) return
    await new Promise<void>((resolveListen, rejectListen) => {
      const onError = (err: Error): void => {
        this.#httpServer.off('listening', onListening)
        rejectListen(err)
      }
      const onListening = (): void => {
        this.#httpServer.off('error', onError)
        const addr = this.#httpServer.address()
        if (addr !== null && typeof addr === 'object') {
          const info: AddressInfo = addr
          this.#boundHost = info.address === '::' ? '127.0.0.1' : info.address
          this.#boundPort = info.port
        }
        this.#listening = true
        resolveListen()
      }
      this.#httpServer.once('error', onError)
      this.#httpServer.once('listening', onListening)
      this.#httpServer.listen(this.#requestedPort, this.#host)
    })

    if (this.#memoryCheckIntervalMs > 0) {
      this.#memoryTimer = setInterval(() => {
        this.evaluateMemoryPressure()
      }, this.#memoryCheckIntervalMs)
      this.#memoryTimer.unref()
    }
  }

  /**
   * Stop the relay server, close all active WebSocket peers cleanly (`1001 Going Away`),
   * and release the HTTP listener.
   * @returns Promise resolving once all sockets and timers have drained.
   */
  async close(): Promise<void> {
    if (this.#closing) return
    this.#closing = true
    if (this.#memoryTimer !== null) {
      clearInterval(this.#memoryTimer)
      this.#memoryTimer = null
    }

    for (const route of [...this.#routes.values()]) {
      this.#teardownRoute(route, 1001, 'Relay shutting down')
    }
    this.#routes.clear()

    await new Promise<void>((resolveWss) => {
      this.#wss.close(() => { resolveWss() })
    })

    if (this.#listening) {
      await new Promise<void>((resolveHttp) => {
        this.#httpServer.close(() => { resolveHttp() })
      })
      this.#listening = false
    }
  }

  /**
   * Inspect live relay metrics (matching the JSON payload served by `GET /healthz`).
   * @returns Fresh {@link RelayHealthMetrics} snapshot.
   */
  getMetrics(): RelayHealthMetrics {
    let activeConnections = 0
    let bufferedBytes = 0
    let pausedPeers = 0

    for (const route of this.#routes.values()) {
      bufferedBytes += route.pendingForDaemonBytes + route.pendingForHubBytes
      if (route.hub !== null) {
        activeConnections += 1
        bufferedBytes += peerBufferedBytes(route.hub)
        if (route.hub.readPaused) pausedPeers += 1
      }
      if (route.daemon !== null) {
        activeConnections += 1
        bufferedBytes += peerBufferedBytes(route.daemon)
        if (route.daemon.readPaused) pausedPeers += 1
      }
    }

    return {
      ok: this.#listening && !this.#closing,
      activeRoutes: this.#routes.size,
      activeConnections,
      bytesForwarded: this.#bytesForwarded,
      bufferedBytes,
      evictions: this.#evictions,
      backpressurePauses: this.#backpressurePauses,
      pausedPeers,
      memoryPressure: this.#memoryGuard.sample(),
    }
  }

  /**
   * Sample cgroup v2 / RSS memory pressure and deterministically evict routes while the
   * hysteresis latch is active (`ratio >= evictHighRatio` until `ratio <= recoverLowRatio`).
   * @returns Evicted route IDs and the post-sweep {@link MemoryPressureSnapshot}.
   */
  evaluateMemoryPressure(): {
    readonly evictedRouteIds: readonly RouteId[]
    readonly snapshot: MemoryPressureSnapshot
  } {
    const evictedRouteIds: RouteId[] = []
    let snapshot = this.#memoryGuard.sample()

    let sweeps = 0
    while (snapshot.evicting && this.#routes.size > 0 && sweeps < this.#maxEvictionsPerSweep) {
      const candidates: EvictionCandidate[] = []
      for (const route of this.#routes.values()) {
        candidates.push({
          routeId: route.routeId,
          bufferedBytes:
            route.pendingForDaemonBytes
            + route.pendingForHubBytes
            + peerBufferedBytes(route.hub)
            + peerBufferedBytes(route.daemon),
          lastActivityAtMs: route.lastActivityAtMs,
        })
      }
      const victim = selectEvictionCandidate(candidates)
      if (victim === null) break
      const slot = this.#routes.get(victim.routeId as RouteId)
      if (slot === undefined) break

      this.#teardownRoute(slot, this.#evictionCloseCode, 'Memory pressure eviction')
      this.#routes.delete(slot.routeId)
      this.#evictions += 1
      evictedRouteIds.push(slot.routeId)
      sweeps += 1

      snapshot = this.#memoryGuard.sample()
    }

    return { evictedRouteIds, snapshot }
  }

  /**
   * Re-evaluate backpressure pause/resume state across all active routes.
   * Useful for deterministic testing alongside real socket `drain` events.
   */
  evaluateBackpressure(): void {
    for (const route of this.#routes.values()) {
      if (route.hub !== null) {
        this.#syncBackpressureState(route.hub, route.daemon, route.pendingForDaemonBytes)
      }
      if (route.daemon !== null) {
        this.#syncBackpressureState(route.daemon, route.hub, route.pendingForHubBytes)
      }
    }
  }

  #handleHttpRequest(req: IncomingMessage, res: ServerResponse): void {
    const rawUrl = req.url ?? '/'
    let pathname = '/'
    try {
      pathname = new URL(rawUrl, 'http://relay.local').pathname
    } catch (_urlErr) {
      res.writeHead(400, { 'content-type': 'application/json; charset=utf-8' })
      res.end(JSON.stringify({ ok: false, error: 'Malformed URL' }))
      return
    }

    if (req.method === 'GET' && pathname === '/healthz') {
      const metrics = this.getMetrics()
      res.writeHead(metrics.ok ? 200 : 503, {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
      })
      res.end(JSON.stringify(metrics))
      return
    }

    res.writeHead(404, { 'content-type': 'application/json; charset=utf-8' })
    res.end(JSON.stringify({ ok: false, error: 'Not Found' }))
  }

  #handleUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer): void {
    if (this.#closing) {
      writeHttpRejection(socket, 503, 'Service Unavailable')
      return
    }

    // Refuse new connections immediately when cgroup v2 / RSS OOM hysteresis is active.
    const pressure = this.#memoryGuard.sample()
    if (pressure.evicting) {
      writeHttpRejection(socket, 503, 'Memory Pressure', { 'Retry-After': '5' })
      return
    }

    const auth = authenticateRelayUpgrade(req, this.#authOptions)
    if (!auth.ok) {
      writeHttpRejection(socket, auth.statusCode, auth.code)
      return
    }

    // Check epoch replacement guard BEFORE completing WebSocket upgrade so stale epochs cannot evict active peers.
    const existingRoute = this.#routes.get(auth.routeId)
    const existingPeer = existingRoute !== undefined
      ? (auth.role === 'hub' ? existingRoute.hub : existingRoute.daemon)
      : null
    if (existingPeer !== null && auth.epoch <= existingPeer.epoch) {
      writeHttpRejection(socket, 409, 'STALE_EPOCH')
      return
    }

    this.#wss.handleUpgrade(req, socket, head, (ws) => {
      this.#attachPeer(auth.routeId, auth.role, auth.epoch, ws, socket)
    })
  }

  #attachPeer(
    routeId: RouteId,
    role: RelayPeerRole,
    epoch: number,
    ws: WebSocket,
    socket: Duplex,
  ): void {
    const nowMs = this.#now()
    let route = this.#routes.get(routeId)
    if (route === undefined) {
      route = {
        routeId,
        hub: null,
        daemon: null,
        pendingForDaemon: [],
        pendingForDaemonBytes: 0,
        pendingForHub: [],
        pendingForHubBytes: 0,
        lastActivityAtMs: nowMs,
      }
      this.#routes.set(routeId, route)
    }

    // Evict stale peer occupying the same (routeId, role) slot with strictly lower epoch.
    const prevPeer = role === 'hub' ? route.hub : route.daemon
    if (prevPeer !== null) {
      if (epoch <= prevPeer.epoch) {
        ws.close(DAEMON_WS_CLOSE_CODES.REPLACED, 'Stale epoch')
        return
      }
      this.#detachPeerCleanup(prevPeer)
      if (prevPeer.ws.readyState === WebSocket.OPEN || prevPeer.ws.readyState === WebSocket.CONNECTING) {
        prevPeer.ws.close(DAEMON_WS_CLOSE_CODES.REPLACED, 'Replaced by newer epoch')
      }
    }

    const peer: RelayPeer = {
      routeId,
      role,
      epoch,
      ws,
      socket,
      readPaused: false,
      resumeTimer: null,
      drainHandler: null,
      connectedAtMs: nowMs,
      lastActivityAtMs: nowMs,
    }

    if (role === 'hub') {
      route.hub = peer
    } else {
      route.daemon = peer
    }
    route.lastActivityAtMs = nowMs

    // Flush any bounded frames queued by the opposite peer while waiting for this peer to attach.
    this.#flushPendingFor(route, peer)

    // Blind E2EE forwarding: pass raw opaque bytes straight to the opposite peer without ever inspecting payload!
    ws.on('message', (data, isBinary) => {
      this.#handleIncomingFrame(route, peer, data, isBinary)
    })

    ws.on('close', () => {
      this.#handlePeerClosed(route, peer)
    })

    ws.on('error', () => {
      this.#handlePeerClosed(route, peer)
    })
  }

  #handleIncomingFrame(
    route: RelayRouteSlot,
    source: RelayPeer,
    data: RawData,
    isBinary: boolean,
  ): void {
    const payload = rawDataToBuffer(data)
    if (payload.byteLength > this.#maxMessageBytes) {
      source.ws.close(1009, 'Message Too Big')
      return
    }

    const nowMs = this.#now()
    source.lastActivityAtMs = nowMs
    route.lastActivityAtMs = nowMs

    const dest = source.role === 'hub' ? route.daemon : route.hub
    if (dest !== null && dest.ws.readyState === WebSocket.OPEN) {
      dest.ws.send(payload, { binary: isBinary })
      this.#bytesForwarded += payload.byteLength
      dest.lastActivityAtMs = nowMs
      this.#syncBackpressureState(source, dest, 0)
      return
    }

    // Opposite peer not connected yet: keep a strictly bounded pending queue capped at highWaterMarkBytes.
    if (source.role === 'hub') {
      route.pendingForDaemon.push({ payload, isBinary })
      route.pendingForDaemonBytes += payload.byteLength
      this.#syncBackpressureState(source, null, route.pendingForDaemonBytes)
    } else {
      route.pendingForHub.push({ payload, isBinary })
      route.pendingForHubBytes += payload.byteLength
      this.#syncBackpressureState(source, null, route.pendingForHubBytes)
    }
  }

  #flushPendingFor(route: RelayRouteSlot, newlyAttached: RelayPeer): void {
    const queue = newlyAttached.role === 'daemon' ? route.pendingForDaemon : route.pendingForHub
    const sender = newlyAttached.role === 'daemon' ? route.hub : route.daemon
    if (queue.length === 0) return

    while (queue.length > 0 && newlyAttached.ws.readyState === WebSocket.OPEN) {
      const frame = queue.shift()
      if (frame === undefined) break
      if (newlyAttached.role === 'daemon') {
        route.pendingForDaemonBytes = Math.max(0, route.pendingForDaemonBytes - frame.payload.byteLength)
      } else {
        route.pendingForHubBytes = Math.max(0, route.pendingForHubBytes - frame.payload.byteLength)
      }
      newlyAttached.ws.send(frame.payload, { binary: frame.isBinary })
      this.#bytesForwarded += frame.payload.byteLength
    }

    if (sender !== null) {
      const remainingPending = newlyAttached.role === 'daemon'
        ? route.pendingForDaemonBytes
        : route.pendingForHubBytes
      this.#syncBackpressureState(sender, newlyAttached, remainingPending)
    }
  }

  #syncBackpressureState(source: RelayPeer, dest: RelayPeer | null, pendingQueueBytes: number): void {
    if (source.ws.readyState !== WebSocket.OPEN) return
    const queuedBytes = peerBufferedBytes(dest) + pendingQueueBytes

    if (!source.readPaused && queuedBytes >= this.#highWaterMarkBytes) {
      source.readPaused = true
      this.#backpressurePauses += 1
      source.socket.pause()
      this.#scheduleBackpressureResumeCheck(source, dest)
      return
    }

    if (source.readPaused && queuedBytes <= this.#lowWaterMarkBytes) {
      this.#resumeSourceReads(source)
    }
  }

  #scheduleBackpressureResumeCheck(source: RelayPeer, dest: RelayPeer | null): void {
    this.#clearBackpressureWaiters(source)

    const check = (): void => {
      if (!source.readPaused || source.ws.readyState !== WebSocket.OPEN) {
        this.#clearBackpressureWaiters(source)
        return
      }
      const route = this.#routes.get(source.routeId)
      if (route === undefined) {
        this.#resumeSourceReads(source)
        return
      }
      const currentDest = source.role === 'hub' ? route.daemon : route.hub
      const pendingBytes = source.role === 'hub' ? route.pendingForDaemonBytes : route.pendingForHubBytes
      const queued = peerBufferedBytes(currentDest) + pendingBytes
      if (queued <= this.#lowWaterMarkBytes) {
        this.#resumeSourceReads(source)
      }
    }

    if (dest !== null && !dest.socket.destroyed) {
      source.drainHandler = check
      dest.socket.on('drain', check)
    }

    source.resumeTimer = setInterval(check, this.#backpressurePollIntervalMs)
    source.resumeTimer.unref()
  }

  #clearBackpressureWaiters(source: RelayPeer): void {
    if (source.resumeTimer !== null) {
      clearInterval(source.resumeTimer)
      source.resumeTimer = null
    }
    if (source.drainHandler !== null) {
      const route = this.#routes.get(source.routeId)
      const dest = route !== undefined ? (source.role === 'hub' ? route.daemon : route.hub) : null
      if (dest !== null) {
        dest.socket.off('drain', source.drainHandler)
      }
      source.drainHandler = null
    }
  }

  #resumeSourceReads(source: RelayPeer): void {
    this.#clearBackpressureWaiters(source)
    if (!source.readPaused) return
    source.readPaused = false
    if (!source.socket.destroyed) {
      source.socket.resume()
    }
  }

  #detachPeerCleanup(peer: RelayPeer): void {
    this.#clearBackpressureWaiters(peer)
    const wasPaused = peer.readPaused
    peer.readPaused = false
    if (wasPaused && !peer.socket.destroyed) {
      peer.socket.resume()
    }
  }

  #handlePeerClosed(route: RelayRouteSlot, peer: RelayPeer): void {
    this.#detachPeerCleanup(peer)
    if (peer.role === 'hub' && route.hub === peer) {
      route.hub = null
      route.pendingForHub = []
      route.pendingForHubBytes = 0
      if (route.daemon !== null && route.daemon.readPaused) {
        this.#syncBackpressureState(route.daemon, null, route.pendingForHubBytes)
      }
    } else if (peer.role === 'daemon' && route.daemon === peer) {
      route.daemon = null
      route.pendingForDaemon = []
      route.pendingForDaemonBytes = 0
      if (route.hub !== null && route.hub.readPaused) {
        this.#syncBackpressureState(route.hub, null, route.pendingForDaemonBytes)
      }
    }

    if (route.hub === null && route.daemon === null) {
      this.#routes.delete(route.routeId)
    }
  }

  #teardownRoute(route: RelayRouteSlot, closeCode: number, reason: string): void {
    route.pendingForDaemon = []
    route.pendingForDaemonBytes = 0
    route.pendingForHub = []
    route.pendingForHubBytes = 0

    for (const peer of [route.hub, route.daemon]) {
      if (peer === null) continue
      this.#detachPeerCleanup(peer)
      if (peer.ws.readyState === WebSocket.OPEN || peer.ws.readyState === WebSocket.CONNECTING) {
        peer.ws.close(closeCode, reason)
      }
    }
    route.hub = null
    route.daemon = null
  }
}

/**
 * Convenience helper constructing and starting a standalone zero-DB {@link DshRelayServer}.
 * @param options - Optional host, port, backpressure, and memory-guard configuration.
 * @returns Started {@link DshRelayServer} instance ready to accept connections.
 */
export async function startRelayServer(options: RelayServerOptions = {}): Promise<DshRelayServer> {
  const server = new DshRelayServer(options)
  await server.start()
  return server
}
