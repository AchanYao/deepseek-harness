/**
 * SQLite-backed server-authoritative opaque session store using Node's built-in node:sqlite.
 * Only SHA-256 digests of raw session tokens are persisted; unlimited parallel sessions are allowed.
 * @module @deepseek-ai/dsh-host-authentication-session/session-store
 */

import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import type { SessionSummary } from './types.ts'
import { deriveDeviceLabel, sanitizeUserAgent } from './device-label.ts'

const SESSIONS_DB_FILE = 'sessions.sqlite'
const TOKEN_BYTES = 32
const LAST_SEEN_TOUCH_INTERVAL_MS = 60_000
const TOTP_STEP_RETENTION_MS = 24 * 60 * 60 * 1000

/** Verified active session record returned by SQLite lookup. */
export interface ActiveSessionRecord {
  readonly publicId: string
  readonly username: string
  readonly createdAt: number
  readonly lastSeenAt: number
  readonly idleExpiresAt: number
  readonly absoluteExpiresAt: number
  readonly ipAddress: string
  readonly userAgent: string
  readonly deviceLabel: string
}

/** Parameters supplied when minting a new session. */
export interface IssueSessionInput {
  readonly username: string
  readonly ipAddress: string
  readonly userAgent: string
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
  return {
    publicId: raw.public_id,
    username: raw.username,
    createdAt: raw.created_at,
    lastSeenAt: raw.last_seen_at,
    idleExpiresAt: raw.idle_expires_at,
    absoluteExpiresAt: raw.absolute_expires_at,
    ipAddress: raw.ip_address,
    userAgent: raw.user_agent,
    deviceLabel: raw.device_label,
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
    `)
    if (process.platform !== 'win32') {
      chmodSync(dbPath, 0o600)
    }
    this.pruneExpired()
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
    const absoluteExpiresAt = now + this.maxAgeMs
    const idleExpiresAt = Math.min(now + this.idleTimeoutMs, absoluteExpiresAt)
    const userAgent = sanitizeUserAgent(input.userAgent)
    const deviceLabel = deriveDeviceLabel(userAgent)
    const ipAddress = input.ipAddress.trim() || 'unknown'

    this.db.prepare(`
      INSERT INTO sessions (
        token_hash, public_id, username, created_at, last_seen_at,
        idle_expires_at, absolute_expires_at, ip_address, user_agent, device_label
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      tokenHash,
      publicId,
      input.username,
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
   * Verify a raw session cookie against SQLite, enforcing idle and absolute expiration.
   * @param token - Raw opaque session token from Cookie.
   * @param nowMs - Optional reference timestamp for deterministic checks.
   * @returns Active session record, or undefined when missing or expired.
   */
  verifyToken(token: string, nowMs = Date.now()): ActiveSessionRecord | undefined {
    if (this.closed) return undefined
    const tokenHash = hashSessionToken(token)
    const raw = this.db.prepare(`
      SELECT public_id, username, created_at, last_seen_at,
             idle_expires_at, absolute_expires_at, ip_address, user_agent, device_label
      FROM sessions
      WHERE token_hash = ?
    `).get(tokenHash)
    const record = parseSessionRow(raw)
    if (record === undefined) return undefined
    if (record.idleExpiresAt <= nowMs || record.absoluteExpiresAt <= nowMs) {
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
   * Fetch one active session by its public management identifier.
   * @param publicId - Public session identifier.
   * @param nowMs - Reference timestamp.
   * @returns Active session record, or undefined if missing or expired.
   */
  getByPublicId(publicId: string, nowMs = Date.now()): ActiveSessionRecord | undefined {
    if (this.closed) return undefined
    const raw = this.db.prepare(`
      SELECT public_id, username, created_at, last_seen_at,
             idle_expires_at, absolute_expires_at, ip_address, user_agent, device_label
      FROM sessions
      WHERE public_id = ? AND idle_expires_at > ? AND absolute_expires_at > ?
    `).get(publicId, nowMs, nowMs)
    return parseSessionRow(raw)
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
        SELECT public_id, username, created_at, last_seen_at,
               idle_expires_at, absolute_expires_at, ip_address, user_agent, device_label
        FROM sessions
        WHERE idle_expires_at > ? AND absolute_expires_at > ?
        ORDER BY last_seen_at DESC, created_at DESC
      `).all(now, now)
      : this.db.prepare(`
        SELECT public_id, username, created_at, last_seen_at,
               idle_expires_at, absolute_expires_at, ip_address, user_agent, device_label
        FROM sessions
        WHERE username = ? AND idle_expires_at > ? AND absolute_expires_at > ?
        ORDER BY last_seen_at DESC, created_at DESC
      `).all(options.username, now, now)

    const summaries: SessionSummary[] = []
    for (const raw of rawRows) {
      const record = parseSessionRow(raw)
      if (record === undefined) continue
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

  /** Close the underlying SQLite handle cleanly. */
  close(): void {
    if (this.closed) return
    this.closed = true
    this.db.close()
  }

  private assertOpen(): void {
    if (this.closed) throw new Error('authentication-session: session store is closed')
  }
}
