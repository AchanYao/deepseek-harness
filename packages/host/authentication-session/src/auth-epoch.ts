/**
 * Account-scoped `authEpoch` revocation controller and validation hooks.
 * Bumping `authEpoch` immediately invalidates stale sessions and notifies registered
 * subscribers (such as `daemon-registry` / `DirectAttachTicket` validators) to fence
 * active tickets and leases minted under prior epochs.
 * @module @deepseek-ai/dsh-host-authentication-session/auth-epoch
 */

import type {
  AuthEpochBumpReason,
  AuthEpochChangeEvent,
  AuthEpochChangeListener,
} from './types.ts'

/** Minimal session-store contract consumed by {@link AuthEpochController}. */
export interface AuthEpochBackingStore {
  /** Read the current persisted monotonic authEpoch for a user. */
  getAuthEpoch(username: string): number
  /** Atomically increment the persisted monotonic authEpoch for a user. */
  bumpAuthEpoch(
    username: string,
    options?: {
      readonly keepPublicId?: string
      readonly reason?: AuthEpochBumpReason
      readonly nowMs?: number
    },
  ): AuthEpochChangeEvent
  /** Validate whether a user's current authEpoch still matches `expectedEpoch`. */
  validateAuthEpoch(username: string, expectedEpoch: number): boolean
  /** Validate whether an active session still exists and matches `expectedEpoch`. */
  validateSessionAuthEpoch(publicId: string, expectedEpoch: number): boolean
  /** Subscribe to authEpoch changes emitted by the backing store. */
  onAuthEpochChange(listener: AuthEpochChangeListener): () => void
}

/** Result of validating a `DirectAttachTicket` or external lease against the active `authEpoch`. */
export type AuthEpochTicketValidationResult =
  | { readonly ok: true; readonly authEpoch: number }
  | {
    readonly ok: false
    readonly reason: 'session_inactive_or_epoch_revoked' | 'invalid_epoch'
    readonly message: string
  }

/**
 * Host controller exposing `authEpoch` reads, monotonic bumps, revocation hooks,
 * and `DirectAttachTicket` epoch validation for cross-plugin integration.
 */
export class AuthEpochController {
  private readonly listeners = new Set<AuthEpochChangeListener>()
  private readonly unsubscribeStore: () => void

  /**
   * Bind an {@link AuthEpochController} to a backing {@link AuthEpochBackingStore}.
   * @param store - Persistent session store tracking monotonic per-user epochs.
   * @param onEpochBumped - Optional internal hook invoked whenever an epoch bump occurs.
   */
  constructor(
    private readonly store: AuthEpochBackingStore,
    private readonly onEpochBumped?: (event: AuthEpochChangeEvent) => void,
  ) {
    this.unsubscribeStore = this.store.onAuthEpochChange((event) => {
      this.onEpochBumped?.(event)
      for (const listener of [...this.listeners]) {
        try {
          listener(event)
        } catch (_err) {
          // Observer errors must not abort epoch revocation fan-out.
        }
      }
    })
  }

  /**
   * Return the current monotonic `authEpoch` for a user account (`0` before first bump).
   * @param username - Normalized account username.
   * @returns Non-negative integer auth epoch.
   */
  getEpoch(username: string): number {
    return this.store.getAuthEpoch(username)
  }

  /**
   * Monotonically increment a user's `authEpoch`, immediately invalidating stale sessions
   * and broadcasting {@link AuthEpochChangeEvent} to all registered listeners.
   * @param username - Normalized account username.
   * @param options - Optional kept session ID and revocation reason metadata.
   * @returns Emitted {@link AuthEpochChangeEvent}.
   */
  bumpEpoch(
    username: string,
    options: {
      readonly keepPublicId?: string
      readonly reason?: AuthEpochBumpReason
      readonly nowMs?: number
    } = {},
  ): AuthEpochChangeEvent {
    return this.store.bumpAuthEpoch(username, options)
  }

  /**
   * Check whether a user's current `authEpoch` still matches `expectedEpoch`.
   * @param username - Normalized account username.
   * @param expectedEpoch - Epoch bound into a session, challenge, or ticket.
   * @returns `true` only when `expectedEpoch` is valid and equals the live epoch.
   */
  validateUserEpoch(username: string, expectedEpoch: number): boolean {
    return this.store.validateAuthEpoch(username, expectedEpoch)
  }

  /**
   * Validate a `DirectAttachTicket` (or external lease) binding `(clientSessionId, authEpoch)`
   * against the live session store and current user `authEpoch`.
   * @param clientSessionId - Public session identifier bound into the ticket.
   * @param ticketAuthEpoch - `authEpoch` integer embedded in the ticket payload.
   * @returns Structured {@link AuthEpochTicketValidationResult}.
   */
  validateDirectAttachTicketEpoch(
    clientSessionId: string,
    ticketAuthEpoch: number,
  ): AuthEpochTicketValidationResult {
    if (!Number.isSafeInteger(ticketAuthEpoch) || ticketAuthEpoch < 0) {
      return {
        ok: false,
        reason: 'invalid_epoch',
        message: 'Ticket authEpoch must be a non-negative safe integer.',
      }
    }
    if (clientSessionId.trim().length === 0 || !this.store.validateSessionAuthEpoch(clientSessionId, ticketAuthEpoch)) {
      return {
        ok: false,
        reason: 'session_inactive_or_epoch_revoked',
        message: 'Client session is inactive or its authEpoch has been revoked.',
      }
    }
    return { ok: true, authEpoch: ticketAuthEpoch }
  }

  /**
   * Register a revocation callback fired synchronously on every monotonic `authEpoch` bump.
   * @param listener - Callback receiving {@link AuthEpochChangeEvent}.
   * @returns Unsubscribe disposer function.
   */
  onChange(listener: AuthEpochChangeListener): () => void {
    this.listeners.add(listener)
    return () => {
      this.listeners.delete(listener)
    }
  }

  /** Release all listeners and detach from the backing store. */
  dispose(): void {
    this.unsubscribeStore()
    this.listeners.clear()
  }
}
