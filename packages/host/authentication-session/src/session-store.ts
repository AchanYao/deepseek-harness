/**
 * SQLite-backed server-authoritative opaque session store using Node's built-in node:sqlite.
 * Only SHA-256 digests of raw session tokens are persisted; unlimited parallel sessions are allowed.
 * @module @deepseek-ai/dsh-host-authentication-session/session-store
 */

import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import type {
  AuthEpochBumpReason,
  AuthEpochChangeEvent,
  AuthEpochChangeListener,
  PasskeyAlgorithm,
  PasskeySummary,
  SessionSummary,
} from './types.ts'
import { deriveDeviceLabel, sanitizeUserAgent } from './device-label.ts'

const SESSIONS_DB_FILE = 'sessions.sqlite'
const TOKEN_BYTES = 32
const LAST_SEEN_TOUCH_INTERVAL_MS = 60_000
const TOTP_STEP_RETENTION_MS = 24 * 60 * 60 * 1000

/** Verified active session record returned by SQLite lookup. */
export interface ActiveSessionRecord {
  readonly publicId: string
  readonly username: string
  readonly authEpoch: number
  readonly passkeyId?: string
  readonly createdAt: number
  readonly lastSeenAt: number
  readonly idleExpiresAt: number
  readonly absoluteExpiresAt: number
  readonly ipAddress: string
  readonly userAgent: string
  readonly deviceLabel: string
}

/** Persisted WebAuthn passkey credential record stored in SQLite. */
export interface StoredPasskeyRecord {
  readonly credentialId: string
  readonly username: string
  readonly publicKeySpki: string
  readonly algorithm: PasskeyAlgorithm
  readonly signCount: number
  readonly label: string
  readonly transports: readonly string[]
  readonly authEpoch: number
  readonly createdAt: number
  readonly lastUsedAt: number | null
}

/** Parameters supplied when registering a verified WebAuthn passkey credential. */
export interface RegisterPasskeyInput {
  readonly credentialId: string
  readonly username: string
  readonly publicKeySpki: string
  readonly algorithm: PasskeyAlgorithm
  readonly signCount: number
  readonly label: string
  readonly transports?: readonly string[]
  readonly authEpoch: number
  readonly nowMs?: number
}

/** Parameters supplied when minting a new session. */
export interface IssueSessionInput {
  readonly username: string
  readonly ipAddress: string
  readonly userAgent: string
  readonly authEpoch?: number
  readonly passkeyId?: string
  readonly nowMs?: number
}

/** Newly minted session with its single-exposure raw cookie token. */
export interface IssuedSession {
  readonly token: string
  readonly session: ActiveSessionRecord
}

/**
 * Hash a raw opaque session token with domain separation before storing or querying SQLite.
 * @param token - Raw base64url session token from the cookie.
 * @returns Hex-encoded SHA-256 digest.
 */
export function hashSessionToken(token: string): string {
  return createHash('sha256').update('dsh-session-v1\0').update(token).digest('hex')
}

function parseSessionRow(raw: Record<string, unknown> | undefined): ActiveSessionRecord | undefined {
  if (raw === undefined) return undefined
  if (
    typeof raw.public_id !== 'string'
    || typeof raw.username !== 'string'
    || typeof raw.created_at !== 'number'
    || typeof raw.last_seen_at !== 'number'
    || typeof raw.idle_expires_at !== 'number'
    || typeof raw.absolute_expires_at !== 'number'
    || typeof raw.ip_address !== 'string'
    || typeof raw.user_agent !== 'string'
    || typeof raw.device_label !== 'string'
  ) {
    return undefined
  }
  const authEpoch = typeof raw.auth_epoch === 'number' && Number.isSafeInteger(raw.auth_epoch) ? raw.auth_epoch : 0
  const passkeyId = typeof raw.passkey_id === 'string' && raw.passkey_id.length > 0 ? raw.passkey_id : undefined
  return {
    publicId: raw.public_id,
    username: raw.username,
    authEpoch,
    ...(passkeyId === undefined ? {} : { passkeyId }),
    createdAt: raw.created_at,
    lastSeenAt: raw.last_seen_at,
    idleExpiresAt: raw.idle_expires_at,
    absoluteExpiresAt: raw.absolute_expires_at,
    ipAddress: raw.ip_address,
    userAgent: raw.user_agent,
    deviceLabel: raw.device_label,
  }
}

function parsePasskeyRow(raw: Record<string, unknown> | undefined): StoredPasskeyRecord | undefined {
  if (raw === undefined) return undefined
  if (
    typeof raw.credential_id !== 'string'
    || typeof raw.username !== 'string'
    || typeof raw.public_key_spki !== 'string'
    || (raw.algorithm !== -7 && raw.algorithm !== -8)
    || typeof raw.sign_count !== 'number'
    || typeof raw.label !== 'string'
    || typeof raw.auth_epoch !== 'number'
    || typeof raw.created_at !== 'number'
  ) {
    return undefined
  }
  let transports: string[] = []
  if (typeof raw.transports === 'string') {
    try {
      const parsed: unknown = JSON.parse(raw.transports)
      if (Array.isArray(parsed)) {
        transports = parsed.filter((item): item is string => typeof item === 'string')
      }
    } catch (_err) {
      transports = []
    }
  }
  const lastUsedAt = typeof raw.last_used_at === 'number' ? raw.last_used_at : null
  return {
    credentialId: raw.credential_id,
    username: raw.username,
    publicKeySpki: raw.public_key_spki,
    algorithm: raw.algorithm,
    signCount: raw.sign_count,
    label: raw.label,
    transports,
    authEpoch: raw.auth_epoch,
    createdAt: raw.created_at,
    lastUsedAt,
  }
}

function toPasskeySummary(record: StoredPasskeyRecord): PasskeySummary {
  return {
    credentialId: record.credentialId,
    label: record.label,
    algorithm: record.algorithm,
    signCount: record.signCount,
    transports: record.transports,
    authEpoch: record.authEpoch,
    createdAt: record.createdAt,
    lastUsedAt: record.lastUsedAt,
  }
}

function parsePublicIdRows(rows: readonly Record<string, unknown>[]): string[] {
  const ids: string[] = []
  for (const row of rows) {
    if (typeof row.public_id === 'string') ids.push(row.public_id)
  }
  return ids
}

/**
 * Authoritative SQLite session persistence and TOTP anti-replay ledger.
 */
export class SessionStore {
  private readonly db: DatabaseSync
  private readonly authEpochListeners = new Set<AuthEpochChangeListener>()
  private closed = false

  /**
   * Open or initialize the SQLite session store under dataDir with strict file permissions.
   * @param dataDir - Directory holding sessions.sqlite.
   * @param idleTimeoutMs - Sliding idle expiration window in milliseconds.
   * @param maxAgeMs - Hard absolute expiration ceiling in milliseconds.
   */
  constructor(
    readonly dataDir: string,
    readonly idleTimeoutMs: number,
    readonly maxAgeMs: number,
  ) {
    mkdirSync(dataDir, { recursive: true, mode: 0o700 })
    if (process.platform !== 'win32') {
      chmodSync(dataDir, 0o700)
    }
    const dbPath = join(dataDir, SESSIONS_DB_FILE)
    this.db = new DatabaseSync(dbPath)
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        public_id TEXT UNIQUE NOT NULL,
        username TEXT NOT NULL,
        auth_epoch INTEGER NOT NULL DEFAULT 0,
        passkey_id TEXT,
        created_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        idle_expires_at INTEGER NOT NULL,
        absolute_expires_at INTEGER NOT NULL,
        ip_address TEXT NOT NULL,
        user_agent TEXT NOT NULL,
        device_label TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_sessions_username ON sessions(username);
      CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(idle_expires_at, absolute_expires_at);
      CREATE TABLE IF NOT EXISTS totp_used_steps (
        username TEXT NOT NULL,
        step INTEGER NOT NULL,
        used_at INTEGER NOT NULL,
        PRIMARY KEY (username, step)
      );
      CREATE TABLE IF NOT EXISTS user_auth_epochs (
        username TEXT PRIMARY KEY,
        auth_epoch INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS passkeys (
        credential_id TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        public_key_spki TEXT NOT NULL,
        algorithm INTEGER NOT NULL,
        sign_count INTEGER NOT NULL DEFAULT 0,
        label TEXT NOT NULL,
        transports TEXT NOT NULL DEFAULT '[]',
        auth_epoch INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        last_used_at INTEGER
      );
      CREATE INDEX IF NOT EXISTS idx_passkeys_username ON passkeys(username);
    `)
    this.migrateSessionColumns()
    if (process.platform !== 'win32') {
      chmodSync(dbPath, 0o600)
    }
    this.pruneExpired()
  }

  private migrateSessionColumns(): void {
    const columns = this.db.prepare('PRAGMA table_info(sessions)').all()
    const names = new Set<string>()
    for (const col of columns) {
      if (typeof col.name === 'string') names.add(col.name)
    }
    if (!names.has('auth_epoch')) {
      this.db.exec('ALTER TABLE sessions ADD COLUMN auth_epoch INTEGER NOT NULL DEFAULT 0')
    }
    if (!names.has('passkey_id')) {
      this.db.exec('ALTER TABLE sessions ADD COLUMN passkey_id TEXT')
    }
  }

  /**
   * Issue a brand-new opaque session without capping concurrent parallel sessions.
   * @param input - Account name and client transport metadata.
   * @returns Raw cookie token and persisted session record.
   */
  createSession(input: IssueSessionInput): IssuedSession {
    this.assertOpen()
    const now = input.nowMs ?? Date.now()
    const token = randomBytes(TOKEN_BYTES).toString('base64url')
    const tokenHash = hashSessionToken(token)
    const publicId = randomUUID()
    const authEpoch = input.authEpoch ?? this.getAuthEpoch(input.username)
    const passkeyId = input.passkeyId
    const absoluteExpiresAt = now + this.maxAgeMs
    const idleExpiresAt = Math.min(now + this.idleTimeoutMs, absoluteExpiresAt)
    const userAgent = sanitizeUserAgent(input.userAgent)
    const deviceLabel = deriveDeviceLabel(userAgent)
    const ipAddress = input.ipAddress.trim() || 'unknown'

    this.db.prepare(`
      INSERT INTO sessions (
        token_hash, public_id, username, auth_epoch, passkey_id, created_at, last_seen_at,
        idle_expires_at, absolute_expires_at, ip_address, user_agent, device_label
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      tokenHash,
      publicId,
      input.username,
      authEpoch,
      passkeyId ?? null,
      now,
      now,
      idleExpiresAt,
      absoluteExpiresAt,
      ipAddress,
      userAgent,
      deviceLabel,
    )

    return {
      token,
      session: {
        publicId,
        username: input.username,
        authEpoch,
        ...(passkeyId === undefined ? {} : { passkeyId }),
        createdAt: now,
        lastSeenAt: now,
        idleExpiresAt,
        absoluteExpiresAt,
        ipAddress,
        userAgent,
        deviceLabel,
      },
    }
  }

  /**
   * Verify a raw session cookie against SQLite, enforcing idle, absolute, and `authEpoch` validity.
   * @param token - Raw opaque session token from Cookie.
   * @param nowMs - Optional reference timestamp for deterministic checks.
   * @returns Active session record, or undefined when missing, expired, or stale-epoch.
   */
  verifyToken(token: string, nowMs = Date.now()): ActiveSessionRecord | undefined {
    if (this.closed) return undefined
    const tokenHash = hashSessionToken(token)
    const raw = this.db.prepare(`
      SELECT public_id, username, auth_epoch, passkey_id, created_at, last_seen_at,
             idle_expires_at, absolute_expires_at, ip_address, user_agent, device_label
      FROM sessions
      WHERE token_hash = ?
    `).get(tokenHash)
    const record = parseSessionRow(raw)
    if (record === undefined) return undefined
    if (
      record.idleExpiresAt <= nowMs
      || record.absoluteExpiresAt <= nowMs
      || record.authEpoch < this.getAuthEpoch(record.username)
    ) {
      this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash)
      return undefined
    }
    const nextIdle = Math.min(nowMs + this.idleTimeoutMs, record.absoluteExpiresAt)
    if (nowMs - record.lastSeenAt >= LAST_SEEN_TOUCH_INTERVAL_MS) {
      this.db.prepare(`
        UPDATE sessions SET last_seen_at = ?, idle_expires_at = ?
        WHERE token_hash = ?
      `).run(nowMs, nextIdle, tokenHash)
      return {
        ...record,
        lastSeenAt: nowMs,
        idleExpiresAt: nextIdle,
      }
    }
    return record
  }

  /**
   * Fetch one active session by its public management identifier, enforcing `authEpoch`.
   * @param publicId - Public session identifier.
   * @param nowMs - Reference timestamp.
   * @returns Active session record, or undefined if missing, expired, or stale-epoch.
   */
  getByPublicId(publicId: string, nowMs = Date.now()): ActiveSessionRecord | undefined {
    if (this.closed) return undefined
    const raw = this.db.prepare(`
      SELECT public_id, username, auth_epoch, passkey_id, created_at, last_seen_at,
             idle_expires_at, absolute_expires_at, ip_address, user_agent, device_label
      FROM sessions
      WHERE public_id = ? AND idle_expires_at > ? AND absolute_expires_at > ?
    `).get(publicId, nowMs, nowMs)
    const record = parseSessionRow(raw)
    if (record === undefined) return undefined
    if (record.authEpoch < this.getAuthEpoch(record.username)) {
      this.db.prepare('DELETE FROM sessions WHERE public_id = ?').run(publicId)
      return undefined
    }
    return record
  }

  /**
   * List active non-expired sessions for a user (or all users when username is omitted).
   * @param options - Optional username filter, current session id marker, and timestamp.
   * @returns Ordered session summaries with current session first.
   */
  listSessions(options: {
    readonly username?: string
    readonly currentPublicId?: string
    readonly nowMs?: number
  } = {}): SessionSummary[] {
    this.assertOpen()
    const now = options.nowMs ?? Date.now()
    const rawRows = options.username === undefined
      ? this.db.prepare(`
        SELECT public_id, username, auth_epoch, passkey_id, created_at, last_seen_at,
               idle_expires_at, absolute_expires_at, ip_address, user_agent, device_label
        FROM sessions
        WHERE idle_expires_at > ? AND absolute_expires_at > ?
        ORDER BY last_seen_at DESC, created_at DESC
      `).all(now, now)
      : this.db.prepare(`
        SELECT public_id, username, auth_epoch, passkey_id, created_at, last_seen_at,
               idle_expires_at, absolute_expires_at, ip_address, user_agent, device_label
        FROM sessions
        WHERE username = ? AND idle_expires_at > ? AND absolute_expires_at > ?
        ORDER BY last_seen_at DESC, created_at DESC
      `).all(options.username, now, now)

    const summaries: SessionSummary[] = []
    for (const raw of rawRows) {
      const record = parseSessionRow(raw)
      if (record === undefined) continue
      if (record.authEpoch < this.getAuthEpoch(record.username)) continue
      summaries.push({
        id: record.publicId,
        username: record.username,
        current: options.currentPublicId !== undefined && record.publicId === options.currentPublicId,
        createdAt: record.createdAt,
        lastSeenAt: record.lastSeenAt,
        idleExpiresAt: record.idleExpiresAt,
        absoluteExpiresAt: record.absoluteExpiresAt,
        ipAddress: record.ipAddress,
        deviceLabel: record.deviceLabel,
        userAgent: record.userAgent,
      })
    }
    return summaries.sort((a, b) => Number(b.current) - Number(a.current) || b.lastSeenAt - a.lastSeenAt)
  }

  /**
   * Atomically delete one session by its raw cookie token.
   * @param token - Raw opaque session token.
   * @returns Revoked session's publicId, or undefined if none matched.
   */
  revokeByToken(token: string): string | undefined {
    this.assertOpen()
    const tokenHash = hashSessionToken(token)
    const row = this.db.prepare('SELECT public_id FROM sessions WHERE token_hash = ?').get(tokenHash)
    if (row === undefined || typeof row.public_id !== 'string') return undefined
    this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash)
    return row.public_id
  }

  /**
   * Atomically delete one session by publicId, optionally scoped to an owner username.
   * @param publicId - Public session identifier to revoke.
   * @param username - Optional account name restriction for user-initiated revocation.
   * @returns True when a matching session row was deleted.
   */
  revokeByPublicId(publicId: string, username?: string): boolean {
    this.assertOpen()
    const result = username === undefined
      ? this.db.prepare('DELETE FROM sessions WHERE public_id = ?').run(publicId)
      : this.db.prepare('DELETE FROM sessions WHERE public_id = ? AND username = ?').run(publicId, username)
    return Number(result.changes) > 0
  }

  /**
   * Atomically delete all sessions for a user except an optional excluded publicId.
   * @param username - Account name whose sessions will be revoked.
   * @param exceptPublicId - Optional session id to keep alive.
   * @returns Public identifiers of all deleted sessions.
   */
  revokeForUser(username: string, exceptPublicId?: string): string[] {
    this.assertOpen()
    const rows = exceptPublicId === undefined
      ? this.db.prepare('SELECT public_id FROM sessions WHERE username = ?').all(username)
      : this.db.prepare('SELECT public_id FROM sessions WHERE username = ? AND public_id != ?').all(username, exceptPublicId)
    const ids = parsePublicIdRows(rows)
    if (ids.length === 0) return []
    if (exceptPublicId === undefined) {
      this.db.prepare('DELETE FROM sessions WHERE username = ?').run(username)
    } else {
      this.db.prepare('DELETE FROM sessions WHERE username = ? AND public_id != ?').run(username, exceptPublicId)
    }
    return ids
  }

  /**
   * Atomically delete every session across all users.
   * @returns Public identifiers of all deleted sessions.
   */
  revokeAll(): string[] {
    this.assertOpen()
    const rows = this.db.prepare('SELECT public_id FROM sessions').all()
    const ids = parsePublicIdRows(rows)
    if (ids.length > 0) {
      this.db.prepare('DELETE FROM sessions').run()
    }
    return ids
  }

  /**
   * Atomically record a consumed TOTP step to prevent replay within the validity window.
   * @param username - Account name authenticating with TOTP.
   * @param step - Verified integer TOTP step.
   * @param nowMs - Reference timestamp.
   * @returns True if this step had not been used before and was claimed; false on replay.
   */
  consumeTotpStep(username: string, step: number, nowMs = Date.now()): boolean {
    this.assertOpen()
    this.db.prepare('DELETE FROM totp_used_steps WHERE used_at < ?').run(nowMs - TOTP_STEP_RETENTION_MS)
    const maxRow = this.db.prepare('SELECT MAX(step) AS max_step FROM totp_used_steps WHERE username = ?').get(username)
    if (maxRow !== undefined && typeof maxRow.max_step === 'number' && step <= maxRow.max_step) {
      return false
    }
    const inserted = this.db.prepare(
      'INSERT OR IGNORE INTO totp_used_steps (username, step, used_at) VALUES (?, ?, ?)',
    ).run(username, step, nowMs)
    return Number(inserted.changes) > 0
  }

  /**
   * Clear recorded TOTP steps for a user after disabling two-factor authentication.
   * @param username - Account name whose TOTP secret was removed.
   */
  clearTotpSteps(username: string): void {
    this.assertOpen()
    this.db.prepare('DELETE FROM totp_used_steps WHERE username = ?').run(username)
  }

  /**
   * Remove expired sessions and stale TOTP anti-replay records.
   * @param nowMs - Reference timestamp.
   * @returns Number of expired sessions purged.
   */
  pruneExpired(nowMs = Date.now()): number {
    if (this.closed) return 0
    const res = this.db.prepare(
      'DELETE FROM sessions WHERE idle_expires_at <= ? OR absolute_expires_at <= ?',
    ).run(nowMs, nowMs)
    this.db.prepare('DELETE FROM totp_used_steps WHERE used_at < ?').run(nowMs - TOTP_STEP_RETENTION_MS)
    return Number(res.changes)
  }

  /**
   * Read the persisted monotonic `authEpoch` for an account (`0` if never bumped).
   * @param username - Normalized account username.
   * @returns Non-negative integer auth epoch.
   */
  getAuthEpoch(username: string): number {
    if (this.closed) return 0
    const row = this.db.prepare('SELECT auth_epoch FROM user_auth_epochs WHERE username = ?').get(username)
    if (row === undefined || typeof row.auth_epoch !== 'number') return 0
    return row.auth_epoch
  }

  /**
   * Atomically advance a user's monotonic `authEpoch`, invalidate all stale sessions,
   * optionally promote one explicitly kept session to the new epoch, and fire change hooks.
   * @param username - Normalized account username.
   * @param options - Optional kept session ID, bump reason, and timestamp.
   * @returns Emitted {@link AuthEpochChangeEvent}.
   */
  bumpAuthEpoch(
    username: string,
    options: {
      readonly keepPublicId?: string
      readonly reason?: AuthEpochBumpReason
      readonly nowMs?: number
    } = {},
  ): AuthEpochChangeEvent {
    this.assertOpen()
    const now = options.nowMs ?? Date.now()
    const previousEpoch = this.getAuthEpoch(username)
    const nextEpoch = previousEpoch + 1
    this.db.prepare(`
      INSERT INTO user_auth_epochs (username, auth_epoch, updated_at)
      VALUES (?, ?, ?)
      ON CONFLICT(username) DO UPDATE SET auth_epoch = excluded.auth_epoch, updated_at = excluded.updated_at
    `).run(username, nextEpoch, now)

    if (options.keepPublicId !== undefined) {
      this.db.prepare(
        'UPDATE sessions SET auth_epoch = ? WHERE public_id = ? AND username = ?',
      ).run(nextEpoch, options.keepPublicId, username)
    }

    const staleRows = this.db.prepare(
      'SELECT public_id FROM sessions WHERE username = ? AND auth_epoch < ?',
    ).all(username, nextEpoch)
    const revokedSessionIds = parsePublicIdRows(staleRows)
    if (revokedSessionIds.length > 0) {
      this.db.prepare('DELETE FROM sessions WHERE username = ? AND auth_epoch < ?').run(username, nextEpoch)
    }

    const event: AuthEpochChangeEvent = {
      username,
      previousEpoch,
      authEpoch: nextEpoch,
      reason: options.reason ?? 'explicit_bump',
      revokedSessionIds,
      bumpedAt: now,
    }
    for (const listener of [...this.authEpochListeners]) {
      try {
        listener(event)
      } catch (_err) {
        // Listener errors must never block revocation persistence.
      }
    }
    return event
  }

  /**
   * Check whether a user's live `authEpoch` matches `expectedEpoch`.
   * @param username - Normalized account username.
   * @param expectedEpoch - Epoch snapshot to validate.
   * @returns `true` only when `expectedEpoch` is valid and equals the live epoch.
   */
  validateAuthEpoch(username: string, expectedEpoch: number): boolean {
    if (this.closed || !Number.isSafeInteger(expectedEpoch) || expectedEpoch < 0) return false
    return this.getAuthEpoch(username) === expectedEpoch
  }

  /**
   * Validate that a session is active and bound to the live `authEpoch` matching `expectedEpoch`.
   * Suitable for `DirectAttachTicket` and external lease admission checks.
   * @param publicId - Public session identifier.
   * @param expectedEpoch - Epoch bound into the ticket or lease.
   * @returns `true` only when the session is live and matches `expectedEpoch`.
   */
  validateSessionAuthEpoch(publicId: string, expectedEpoch: number): boolean {
    if (this.closed || !Number.isSafeInteger(expectedEpoch) || expectedEpoch < 0) return false
    const session = this.getByPublicId(publicId)
    if (session === undefined) return false
    return session.authEpoch === expectedEpoch && this.getAuthEpoch(session.username) === expectedEpoch
  }

  /**
   * Register a callback invoked synchronously whenever `bumpAuthEpoch` advances an account epoch.
   * @param listener - Callback receiving {@link AuthEpochChangeEvent}.
   * @returns Unsubscribe disposer function.
   */
  onAuthEpochChange(listener: AuthEpochChangeListener): () => void {
    this.authEpochListeners.add(listener)
    return () => {
      this.authEpochListeners.delete(listener)
    }
  }

  /**
   * Persist a newly verified WebAuthn passkey credential in SQLite.
   * @param input - Verified credential metadata and canonical SPKI public key.
   * @returns Stored {@link StoredPasskeyRecord}, or `undefined` if `credentialId` already exists.
   */
  registerPasskey(input: RegisterPasskeyInput): StoredPasskeyRecord | undefined {
    this.assertOpen()
    const now = input.nowMs ?? Date.now()
    const transports = [...(input.transports ?? [])]
    const result = this.db.prepare(`
      INSERT OR IGNORE INTO passkeys (
        credential_id, username, public_key_spki, algorithm, sign_count,
        label, transports, auth_epoch, created_at, last_used_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
    `).run(
      input.credentialId,
      input.username,
      input.publicKeySpki,
      input.algorithm,
      input.signCount,
      input.label,
      JSON.stringify(transports),
      input.authEpoch,
      now,
    )
    if (Number(result.changes) === 0) return undefined
    return {
      credentialId: input.credentialId,
      username: input.username,
      publicKeySpki: input.publicKeySpki,
      algorithm: input.algorithm,
      signCount: input.signCount,
      label: input.label,
      transports,
      authEpoch: input.authEpoch,
      createdAt: now,
      lastUsedAt: null,
    }
  }

  /**
   * Look up a registered WebAuthn passkey by its base64url `credentialId`.
   * @param credentialId - Base64url credential identifier.
   * @returns Stored passkey record, or `undefined` if absent.
   */
  getPasskey(credentialId: string): StoredPasskeyRecord | undefined {
    if (this.closed) return undefined
    const raw = this.db.prepare(`
      SELECT credential_id, username, public_key_spki, algorithm, sign_count,
             label, transports, auth_epoch, created_at, last_used_at
      FROM passkeys
      WHERE credential_id = ?
    `).get(credentialId)
    return parsePasskeyRow(raw)
  }

  /**
   * List registered passkey summaries, optionally filtered to one account username.
   * @param username - Optional normalized account username filter.
   * @returns Ordered passkey summaries newest-first.
   */
  listPasskeys(username?: string): PasskeySummary[] {
    this.assertOpen()
    const rows = username === undefined
      ? this.db.prepare(`
        SELECT credential_id, username, public_key_spki, algorithm, sign_count,
               label, transports, auth_epoch, created_at, last_used_at
        FROM passkeys
        ORDER BY created_at DESC
      `).all()
      : this.db.prepare(`
        SELECT credential_id, username, public_key_spki, algorithm, sign_count,
               label, transports, auth_epoch, created_at, last_used_at
        FROM passkeys
        WHERE username = ?
        ORDER BY created_at DESC
      `).all(username)
    const summaries: PasskeySummary[] = []
    for (const row of rows) {
      const parsed = parsePasskeyRow(row)
      if (parsed !== undefined) summaries.push(toPasskeySummary(parsed))
    }
    return summaries
  }

  /**
   * Atomically advance a passkey's monotonic `signCount` using compare-and-swap semantics.
   * Prevents concurrent assertion replay races even under parallel login requests.
   * @param credentialId - Base64url credential identifier.
   * @param previousSignCount - Counter observed prior to signature verification.
   * @param nextSignCount - Verified counter from the new assertion.
   * @param nowMs - Optional reference timestamp for `last_used_at`.
   * @returns `true` if the counter update succeeded; `false` if a concurrent login won the race.
   */
  updatePasskeySignCount(
    credentialId: string,
    previousSignCount: number,
    nextSignCount: number,
    nowMs = Date.now(),
  ): boolean {
    this.assertOpen()
    if ((previousSignCount > 0 || nextSignCount > 0) && nextSignCount <= previousSignCount) {
      return false
    }
    const result = this.db.prepare(`
      UPDATE passkeys
      SET sign_count = ?, last_used_at = ?
      WHERE credential_id = ?
        AND sign_count = ?
    `).run(nextSignCount, nowMs, credentialId, previousSignCount)
    return Number(result.changes) > 0
  }

  /**
   * Delete one registered passkey credential scoped to `username`.
   * @param credentialId - Base64url credential identifier to delete.
   * @param username - Owner account username.
   * @returns `true` when a matching passkey row was removed.
   */
  deletePasskey(credentialId: string, username: string): boolean {
    this.assertOpen()
    const result = this.db.prepare(
      'DELETE FROM passkeys WHERE credential_id = ? AND username = ?',
    ).run(credentialId, username)
    return Number(result.changes) > 0
  }

  /**
   * Atomically delete all active sessions minted by a specific passkey credential.
   * @param credentialId - Base64url credential identifier.
   * @param username - Owner account username.
   * @returns Public identifiers of all deleted sessions.
   */
  revokeByPasskeyId(credentialId: string, username: string): string[] {
    this.assertOpen()
    const rows = this.db.prepare(
      'SELECT public_id FROM sessions WHERE username = ? AND passkey_id = ?',
    ).all(username, credentialId)
    const ids = parsePublicIdRows(rows)
    if (ids.length > 0) {
      this.db.prepare('DELETE FROM sessions WHERE username = ? AND passkey_id = ?').run(username, credentialId)
    }
    return ids
  }

  /** Close the underlying SQLite handle cleanly. */
  close(): void {
    if (this.closed) return
    this.closed = true
    this.authEpochListeners.clear()
    this.db.close()
  }

  private assertOpen(): void {
    if (this.closed) throw new Error('authentication-session: session store is closed')
  }
}
