/**
 * Bounded dual-dimension brute-force login rate limiter and short-lived 2FA challenge tracker.
 * @module @deepseek-ai/dsh-host-authentication-session/rate-limiter
 */

import { createHash, randomBytes } from 'node:crypto'

interface FailureBucket {
  attempts: number[]
  lockedUntil: number
}

/** Pending step-2 TOTP challenge created only after primary password verification succeeded. */
export interface PendingTotpChallenge {
  readonly username: string
  readonly ipAddress: string
  readonly userAgent: string
  readonly passwordChangedAt?: number
  readonly authEpoch?: number
  readonly expiresAt: number
  attempts: number
}

/** Pending TOTP enrollment secret bound to one authenticated session. */
export interface PendingTotpSetup {
  readonly username: string
  readonly sessionId: string
  readonly secret: string
  readonly issuer: string
  readonly expiresAt: number
}

/** Default maximum entries retained per rate-limit dimension (IP and username). */
export const DEFAULT_RATE_LIMIT_MAX_BUCKETS = 10_000

const CHALLENGE_TTL_MS = 5 * 60 * 1000
const CHALLENGE_MAX_ATTEMPTS = 5
const SETUP_TTL_MS = 10 * 60 * 1000
const MAX_PENDING_CHALLENGES = 1024
const MAX_PENDING_SETUPS = 1024

function hashChallengeToken(token: string): string {
  return createHash('sha256').update('dsh-totp-challenge-v1\0').update(token).digest('hex')
}

/**
 * Bounded dual-dimension (IP and username) sliding-window brute-force limiter.
 * Enforces a hard memory ceiling while preserving active lockouts against random-key flooding.
 */
export class LoginRateLimiter {
  private readonly ipBuckets = new Map<string, FailureBucket>()
  private readonly userBuckets = new Map<string, FailureBucket>()

  /**
   * @param maxFailures - Maximum failures permitted within windowMs before lockout.
   * @param windowMs - Sliding failure observation window in milliseconds.
   * @param lockoutMs - Lockout duration in milliseconds once maxFailures is reached.
   * @param maxBuckets - Maximum retained entries per map (IP and username independently).
   */
  constructor(
    private readonly maxFailures: number,
    private readonly windowMs: number,
    private readonly lockoutMs: number,
    private readonly maxBuckets = DEFAULT_RATE_LIMIT_MAX_BUCKETS,
  ) {}

  /**
   * Check whether either the client IP or normalized username is currently locked out.
   * @param ip - Remote IP address.
   * @param username - Normalized username (may be undefined if syntactically invalid).
   * @param nowMs - Reference timestamp.
   * @returns Remaining lockout seconds when blocked, or 0 when permitted.
   */
  checkBlocked(ip: string, username: string | undefined, nowMs = Date.now()): number {
    const ipRetry = this.bucketRetryAfter(this.ipBuckets, ip, nowMs)
    const userRetry = username === undefined ? 0 : this.bucketRetryAfter(this.userBuckets, username, nowMs)
    return Math.max(ipRetry, userRetry)
  }

  /**
   * Record one failed authentication attempt for both IP and username dimensions.
   * @param ip - Remote IP address.
   * @param username - Normalized username when present.
   * @param nowMs - Reference timestamp.
   */
  recordFailure(ip: string, username: string | undefined, nowMs = Date.now()): void {
    this.touchFailure(this.ipBuckets, ip, nowMs)
    if (username !== undefined) {
      this.touchFailure(this.userBuckets, username, nowMs)
    }
  }

  /**
   * Clear accumulated failure records after a successful full login.
   * @param ip - Remote IP address.
   * @param username - Authenticated username.
   */
  recordSuccess(ip: string, username: string): void {
    this.ipBuckets.delete(ip)
    this.userBuckets.delete(username)
  }

  /**
   * Purge expired failure windows and expired lockouts from both maps.
   * @param nowMs - Reference timestamp.
   */
  prune(nowMs = Date.now()): void {
    this.pruneMap(this.ipBuckets, nowMs)
    this.pruneMap(this.userBuckets, nowMs)
  }

  /** Clear all tracked buckets on plugin unload. */
  clear(): void {
    this.ipBuckets.clear()
    this.userBuckets.clear()
  }

  /**
   * Current retained entry counts for diagnostics and tests.
   * @returns Active IP and username bucket map sizes.
   */
  stats(): { readonly ipBuckets: number; readonly userBuckets: number } {
    return {
      ipBuckets: this.ipBuckets.size,
      userBuckets: this.userBuckets.size,
    }
  }

  private bucketRetryAfter(map: Map<string, FailureBucket>, key: string, nowMs: number): number {
    const bucket = map.get(key)
    if (bucket === undefined) return 0
    if (bucket.lockedUntil > nowMs) {
      return Math.max(1, Math.ceil((bucket.lockedUntil - nowMs) / 1000))
    }
    const cutoff = nowMs - this.windowMs
    bucket.attempts = bucket.attempts.filter(ts => ts > cutoff)
    if (bucket.attempts.length === 0) {
      map.delete(key)
    }
    return 0
  }

  private touchFailure(map: Map<string, FailureBucket>, key: string, nowMs: number): void {
    const cutoff = nowMs - this.windowMs
    const existing = map.get(key)
    if (existing === undefined && map.size >= this.maxBuckets) {
      this.evictForCapacity(map, nowMs)
    }
    const bucket = existing ?? { attempts: [], lockedUntil: 0 }
    bucket.attempts = bucket.attempts.filter(ts => ts > cutoff)
    bucket.attempts.push(nowMs)
    if (bucket.attempts.length >= this.maxFailures) {
      bucket.lockedUntil = nowMs + this.lockoutMs
      bucket.attempts = []
    }
    // Refresh insertion order so hot keys stay newest while one-shot probes evict first.
    map.delete(key)
    map.set(key, bucket)
  }

  private pruneMap(map: Map<string, FailureBucket>, nowMs: number): void {
    const cutoff = nowMs - this.windowMs
    for (const [key, bucket] of map) {
      if (bucket.lockedUntil > nowMs) continue
      bucket.attempts = bucket.attempts.filter(ts => ts > cutoff)
      if (bucket.attempts.length === 0) {
        map.delete(key)
      }
    }
  }

  private evictForCapacity(map: Map<string, FailureBucket>, nowMs: number): void {
    this.pruneMap(map, nowMs)
    if (map.size < this.maxBuckets) return
    // Prefer evicting the oldest unlocked bucket so random-key flooding cannot clear active lockouts.
    for (const [key, bucket] of map) {
      if (bucket.lockedUntil <= nowMs) {
        map.delete(key)
        return
      }
    }
    // Every retained key is actively locked: evict the soonest-expiring lockout to preserve the memory cap.
    let victimKey: string | undefined
    let earliestLock = Number.POSITIVE_INFINITY
    for (const [key, bucket] of map) {
      if (bucket.lockedUntil < earliestLock) {
        earliestLock = bucket.lockedUntil
        victimKey = key
      }
    }
    if (victimKey !== undefined) {
      map.delete(victimKey)
    }
  }
}

/**
 * In-memory manager for single-use 2FA login challenges and pending TOTP setups.
 */
export class TotpFlowStore {
  private readonly challenges = new Map<string, PendingTotpChallenge>()
  private readonly verifyingChallenges = new Set<string>()
  private readonly pendingSetups = new Map<string, PendingTotpSetup>()

  /**
   * Mint a short-lived challenge token after password verification succeeded.
   * @param input - Verified user, credential generation metadata, and transport metadata.
   * @returns Opaque challenge token and expiration timestamp.
   */
  createChallenge(input: {
    readonly username: string
    readonly ipAddress: string
    readonly userAgent: string
    readonly passwordChangedAt?: number
    readonly authEpoch?: number
    readonly nowMs?: number
  }): { readonly token: string; readonly expiresAt: number } {
    const now = input.nowMs ?? Date.now()
    this.prune(now)
    if (this.challenges.size >= MAX_PENDING_CHALLENGES) {
      const oldest = this.challenges.keys().next().value
      if (oldest !== undefined) {
        this.challenges.delete(oldest)
        this.verifyingChallenges.delete(oldest)
      }
    }
    const token = randomBytes(32).toString('base64url')
    const expiresAt = now + CHALLENGE_TTL_MS
    this.challenges.set(hashChallengeToken(token), {
      username: input.username,
      ipAddress: input.ipAddress,
      userAgent: input.userAgent,
      ...(input.passwordChangedAt === undefined ? {} : { passwordChangedAt: input.passwordChangedAt }),
      ...(input.authEpoch === undefined ? {} : { authEpoch: input.authEpoch }),
      expiresAt,
      attempts: 0,
    })
    return { token, expiresAt }
  }

  /**
   * Look up a valid pending challenge bound to the caller's IP address.
   * @param token - Candidate challenge token.
   * @param ipAddress - Caller IP address that must match challenge creation.
   * @param nowMs - Reference timestamp.
   * @returns Challenge record, or undefined if absent, expired, or IP-mismatched.
   */
  getChallenge(token: string, ipAddress: string, nowMs = Date.now()): PendingTotpChallenge | undefined {
    const key = hashChallengeToken(token)
    const entry = this.challenges.get(key)
    if (entry === undefined) return undefined
    if (entry.expiresAt <= nowMs || entry.ipAddress !== ipAddress) {
      if (entry.expiresAt <= nowMs) {
        this.challenges.delete(key)
        this.verifyingChallenges.delete(key)
      }
      return undefined
    }
    return entry
  }

  /**
   * Exclusively claim a valid pending challenge for one in-flight 2FA verification attempt.
   * Prevents concurrent requests sharing a challenge token from bypassing single-use semantics
   * or burning secondary factors in parallel.
   * @param token - Candidate challenge token.
   * @param ipAddress - Caller IP address that must match challenge creation.
   * @param nowMs - Reference timestamp.
   * @returns Claimed challenge record, or undefined if absent, expired, IP-mismatched, or already verifying.
   */
  beginChallengeVerification(
    token: string,
    ipAddress: string,
    nowMs = Date.now(),
  ): PendingTotpChallenge | undefined {
    const key = hashChallengeToken(token)
    const entry = this.challenges.get(key)
    if (entry === undefined) return undefined
    if (entry.expiresAt <= nowMs) {
      this.challenges.delete(key)
      this.verifyingChallenges.delete(key)
      return undefined
    }
    if (entry.ipAddress !== ipAddress || this.verifyingChallenges.has(key)) {
      return undefined
    }
    this.verifyingChallenges.add(key)
    return entry
  }

  /**
   * Release an in-flight verification claim so a failed attempt below the retry cap may retry sequentially.
   * @param token - Pending challenge token.
   * @param expectedEntry - Optional entry reference to avoid clearing an unrelated token record.
   */
  endChallengeVerification(token: string, expectedEntry?: PendingTotpChallenge): void {
    const key = hashChallengeToken(token)
    if (expectedEntry !== undefined) {
      const current = this.challenges.get(key)
      if (current !== undefined && current !== expectedEntry) return
    }
    this.verifyingChallenges.delete(key)
  }

  /**
   * Increment failed TOTP attempt count and invalidate the challenge once exhausted.
   * @param token - Pending challenge token.
   * @returns True if the challenge has been exhausted and deleted.
   */
  recordChallengeFailure(token: string): boolean {
    const key = hashChallengeToken(token)
    const entry = this.challenges.get(key)
    if (entry === undefined) return true
    entry.attempts += 1
    if (entry.attempts >= CHALLENGE_MAX_ATTEMPTS) {
      this.challenges.delete(key)
      this.verifyingChallenges.delete(key)
      return true
    }
    return false
  }

  /**
   * Atomically consume a pending challenge token at most once upon successful 2FA verification.
   * @param token - Pending challenge token.
   * @param ipAddress - Optional caller IP address that must match challenge creation.
   * @param nowMs - Reference timestamp.
   * @param expectedEntry - Optional exact challenge entry reference expected to still be active.
   * @returns True if this call consumed a valid active challenge; false if absent, expired, or already invalidated.
   */
  consumeChallenge(
    token: string,
    ipAddress?: string,
    nowMs = Date.now(),
    expectedEntry?: PendingTotpChallenge,
  ): boolean {
    const key = hashChallengeToken(token)
    const entry = this.challenges.get(key)
    if (entry === undefined) {
      this.verifyingChallenges.delete(key)
      return false
    }
    if (entry.expiresAt <= nowMs) {
      this.challenges.delete(key)
      this.verifyingChallenges.delete(key)
      return false
    }
    if (ipAddress !== undefined && entry.ipAddress !== ipAddress) {
      return false
    }
    if (expectedEntry !== undefined && entry !== expectedEntry) {
      return false
    }
    this.challenges.delete(key)
    this.verifyingChallenges.delete(key)
    return true
  }

  /**
   * Invalidate all pending step-2 TOTP login challenges belonging to a user account.
   * Called on password rotation, mass session revocation, and TOTP disablement.
   * @param username - Normalized account username.
   * @returns Number of invalidated pending challenges.
   */
  clearChallengesForUser(username: string): number {
    let cleared = 0
    for (const [key, entry] of this.challenges) {
      if (entry.username === username) {
        this.challenges.delete(key)
        this.verifyingChallenges.delete(key)
        cleared += 1
      }
    }
    return cleared
  }

  /**
   * Store a pending TOTP enrollment secret bound to one authenticated session.
   * @param input - Username, active session publicId, generated secret, and issuer.
   * @returns Pending setup expiration timestamp.
   */
  setPendingSetup(input: {
    readonly username: string
    readonly sessionId: string
    readonly secret: string
    readonly issuer: string
    readonly nowMs?: number
  }): number {
    const now = input.nowMs ?? Date.now()
    this.prune(now)
    if (!this.pendingSetups.has(input.sessionId) && this.pendingSetups.size >= MAX_PENDING_SETUPS) {
      const oldest = this.pendingSetups.keys().next().value
      if (oldest !== undefined) this.pendingSetups.delete(oldest)
    }
    const expiresAt = now + SETUP_TTL_MS
    this.pendingSetups.delete(input.sessionId)
    this.pendingSetups.set(input.sessionId, {
      username: input.username,
      sessionId: input.sessionId,
      secret: input.secret,
      issuer: input.issuer,
      expiresAt,
    })
    return expiresAt
  }

  /**
   * Retrieve a non-expired pending TOTP setup for the authenticated session.
   * @param sessionId - Current session publicId.
   * @param username - Current authenticated username.
   * @param nowMs - Reference timestamp.
   * @returns Active pending setup, or undefined if missing or expired.
   */
  getPendingSetup(sessionId: string, username: string, nowMs = Date.now()): PendingTotpSetup | undefined {
    const entry = this.pendingSetups.get(sessionId)
    if (entry === undefined) return undefined
    if (entry.expiresAt <= nowMs || entry.username !== username) {
      if (entry.expiresAt <= nowMs) this.pendingSetups.delete(sessionId)
      return undefined
    }
    return entry
  }

  /**
   * Clear any pending TOTP setup tied to a session (on confirm or session revocation).
   * @param sessionId - Session publicId.
   */
  clearPendingSetup(sessionId: string): void {
    this.pendingSetups.delete(sessionId)
  }

  /**
   * Clear all pending TOTP setups belonging to a user account.
   * @param username - Normalized account username.
   * @returns Number of invalidated pending setups.
   */
  clearPendingSetupsForUser(username: string): number {
    let cleared = 0
    for (const [key, entry] of this.pendingSetups) {
      if (entry.username === username) {
        this.pendingSetups.delete(key)
        cleared += 1
      }
    }
    return cleared
  }

  /**
   * Purge expired login challenges and pending TOTP setups.
   * @param nowMs - Reference timestamp.
   */
  prune(nowMs = Date.now()): void {
    for (const [key, entry] of this.challenges) {
      if (entry.expiresAt <= nowMs) {
        this.challenges.delete(key)
        this.verifyingChallenges.delete(key)
      }
    }
    for (const [key, entry] of this.pendingSetups) {
      if (entry.expiresAt <= nowMs) this.pendingSetups.delete(key)
    }
  }

  /** Clear all in-memory challenges and setups on plugin unload. */
  clearAll(): void {
    this.challenges.clear()
    this.verifyingChallenges.clear()
    this.pendingSetups.clear()
  }
}
