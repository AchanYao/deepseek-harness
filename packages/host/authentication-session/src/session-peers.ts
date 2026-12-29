/**
 * Tracks live Cordis PeerScopes and active upgraded WebSockets per authenticated session
 * so logout, remote termination, and expiration sever active connections immediately.
 * @module @deepseek-ai/dsh-host-authentication-session/session-peers
 */

import type { Duplex } from 'node:stream'
import type { Context } from '@deepseek-ai/cordis'
import type { PeerId, PeerScope } from '@deepseek-ai/dsh-client-connection'
import type { ActiveSessionRecord } from './session-store.ts'

const MAX_TIMEOUT_MS = 2_147_483_647

interface LiveSessionEntry {
  readonly publicId: string
  readonly username: string
  readonly peer: PeerScope
  readonly sockets: Set<Duplex>
  expiresAt: number
  timer: NodeJS.Timeout | undefined
  closing: Promise<void> | undefined
}

/** Public session identity bound to an admitted PeerScope. */
export interface PeerSessionIdentity {
  readonly publicId: string
  readonly username: string
}

/**
 * Coordinates runtime PeerScopes, active upgraded sockets, and expiration timers per session.
 */
export class SessionPeers {
  private readonly byPublicId = new Map<string, LiveSessionEntry>()
  private readonly byPeerId = new Map<PeerId, LiveSessionEntry>()
  private readonly ownedPeers = new WeakSet<PeerScope>()
  private disposed = false

  /**
   * @param ctx - Plugin scope owning created PeerScopes.
   * @param closeTimeoutMs - Maximum time to await graceful Peer disposal on revocation.
   * @param onSessionExpired - Optional callback invoked when a live session hits its deadline.
   */
  constructor(
    private readonly ctx: Context,
    private readonly closeTimeoutMs: number,
    private readonly onSessionExpired?: (publicId: string) => void,
  ) {}

  /**
   * Obtain or lazily create the live PeerScope for a verified SQLite session record.
   * @param session - Authoritative active session record.
   * @returns Live PeerScope admitted for this request, or undefined if disposed.
   */
  admit(session: ActiveSessionRecord): PeerScope | undefined {
    if (this.disposed) return undefined
    const deadline = Math.min(session.idleExpiresAt, session.absoluteExpiresAt)
    const existing = this.byPublicId.get(session.publicId)
    if (deadline <= Date.now()) {
      if (existing !== undefined) {
        void this.handleExpired(existing)
      } else {
        this.onSessionExpired?.(session.publicId)
      }
      return undefined
    }
    if (existing !== undefined) {
      if (existing.closing === undefined && !existing.peer.signal.aborted) {
        if (deadline !== existing.expiresAt) {
          existing.expiresAt = deadline
          this.armTimer(existing)
        }
        return existing.peer
      }
      void this.teardownEntry(existing)
    }
    const peer = this.ctx.connection.createPeer({ principal: { kind: 'owner' } })
    this.ownedPeers.add(peer)
    const entry: LiveSessionEntry = {
      publicId: session.publicId,
      username: session.username,
      peer,
      sockets: new Set(),
      expiresAt: deadline,
      timer: undefined,
      closing: undefined,
    }
    this.byPublicId.set(session.publicId, entry)
    this.byPeerId.set(peer.id, entry)
    this.armTimer(entry)
    return peer
  }

  /**
   * Report whether a PeerScope was created and admitted by this session tracker.
   * Remains true even after revocation or teardown so upgrade middleware fails closed.
   * @param peer - Candidate admitted PeerScope.
   * @returns True if this SessionPeers instance originally minted the peer.
   */
  isSessionPeer(peer: PeerScope): boolean {
    return this.ownedPeers.has(peer)
  }

  /**
   * Resolve the session identity associated with an admitted PeerScope.
   * @param peerId - Admitted Peer identifier.
   * @returns Public session id and username, or undefined for revoked, aborted, or non-session peers.
   */
  sessionForPeer(peerId: PeerId): PeerSessionIdentity | undefined {
    const entry = this.byPeerId.get(peerId)
    if (entry === undefined || entry.closing !== undefined || entry.peer.signal.aborted) return undefined
    return { publicId: entry.publicId, username: entry.username }
  }

  /**
   * Track an upgraded WebSocket transport under its owning session for immediate kill on revocation.
   * Destroys the socket and returns false when the peer is no longer live or this tracker is disposed.
   * @param peer - Admitted PeerScope for the upgrade.
   * @param socket - Underlying duplex stream.
   * @returns True when the socket was attached to a live session peer; false when destroyed/rejected.
   */
  attachSocket(peer: PeerScope, socket: Duplex): boolean {
    if (socket.destroyed) return false
    const entry = this.byPeerId.get(peer.id)
    if (entry === undefined || entry.closing !== undefined || entry.peer.signal.aborted || this.disposed) {
      socket.destroy()
      return false
    }
    entry.sockets.add(socket)
    const detach = (): void => {
      entry.sockets.delete(socket)
      socket.off('close', detach)
      socket.off('error', detach)
    }
    socket.once('close', detach)
    socket.once('error', detach)
    return true
  }

  /**
   * Immediately sever active transports and dispose live PeerScopes for the revoked session ids.
   * @param publicIds - Session public identifiers already removed from SQLite.
   */
  async revoke(publicIds: readonly string[]): Promise<void> {
    const tasks: Promise<void>[] = []
    for (const publicId of publicIds) {
      const entry = this.byPublicId.get(publicId)
      if (entry !== undefined) {
        tasks.push(this.teardownEntry(entry))
      }
    }
    if (tasks.length > 0) {
      await Promise.allSettled(tasks)
    }
  }

  /**
   * Dispose every live session peer and destroy all tracked WebSocket transports on plugin unload.
   */
  async disposeAll(): Promise<void> {
    if (this.disposed) return
    this.disposed = true
    const entries = [...this.byPublicId.values()]
    await Promise.allSettled(entries.map(entry => this.teardownEntry(entry)))
    this.byPublicId.clear()
    this.byPeerId.clear()
  }

  private armTimer(entry: LiveSessionEntry): void {
    if (entry.timer !== undefined) {
      clearTimeout(entry.timer)
      entry.timer = undefined
    }
    const remaining = entry.expiresAt - Date.now()
    if (remaining <= 0) {
      void this.handleExpired(entry)
      return
    }
    const delay = Math.min(remaining, MAX_TIMEOUT_MS)
    entry.timer = setTimeout(() => {
      entry.timer = undefined
      if (entry.closing !== undefined || this.byPublicId.get(entry.publicId) !== entry) return
      if (entry.expiresAt - Date.now() > 0) {
        this.armTimer(entry)
        return
      }
      void this.handleExpired(entry)
    }, delay)
    entry.timer.unref()
  }

  private async handleExpired(entry: LiveSessionEntry): Promise<void> {
    if (entry.closing !== undefined) return
    if (this.byPublicId.get(entry.publicId) !== entry) return
    this.onSessionExpired?.(entry.publicId)
    await this.teardownEntry(entry)
  }

  private teardownEntry(entry: LiveSessionEntry): Promise<void> {
    if (entry.closing !== undefined) return entry.closing
    if (entry.timer !== undefined) {
      clearTimeout(entry.timer)
      entry.timer = undefined
    }
    if (this.byPublicId.get(entry.publicId) === entry) {
      this.byPublicId.delete(entry.publicId)
    }
    if (this.byPeerId.get(entry.peer.id) === entry) {
      this.byPeerId.delete(entry.peer.id)
    }

    for (const socket of [...entry.sockets]) {
      socket.destroy()
    }
    entry.sockets.clear()

    const disposal = entry.peer.dispose().catch((error: unknown) => {
      this.ctx.logger.warn('authentication-session: peer disposal failed', error)
    })
    let timeoutHandle: NodeJS.Timeout | undefined
    const deadline = new Promise<void>((resolve) => {
      timeoutHandle = setTimeout(resolve, this.closeTimeoutMs)
      timeoutHandle.unref()
    })
    entry.closing = Promise.race([disposal, deadline]).finally(() => {
      if (timeoutHandle !== undefined) clearTimeout(timeoutHandle)
    })
    return entry.closing
  }
}
