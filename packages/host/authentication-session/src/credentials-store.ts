/**
 * File-backed user credentials store with 0600 permissions, scrypt password hashes,
 * and AES-256-GCM encrypted TOTP secrets.
 * @module @deepseek-ai/dsh-host-authentication-session/credentials-store
 */

import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { chmod, mkdir, readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { withFileLock, writeFileAtomic } from '@deepseek-ai/dsh-atomic-write'
import { resolveDshHome } from '@deepseek-ai/dsh-home-paths'
import {
  burnDummyPasswordCheck,
  DEFAULT_MIN_PASSWORD_LENGTH,
  hashPassword,
  normalizeUsername,
  validatePasswordStrength,
  verifyPassword,
  type ScryptPasswordHash,
} from './password.ts'
import { generateRecoveryCodes, matchRecoveryCodeHash, TOTP_DIGITS, TOTP_PERIOD_SECONDS } from './totp.ts'

const CREDENTIALS_FILE = 'credentials.json'
const KEY_FILE = 'auth.key'
const STORE_VERSION = 1
const ENCRYPTED_SECRET_PREFIX = 'v1:'
const KEY_BYTES = 32
const IV_BYTES = 12
const AUTH_TAG_BYTES = 16

/** Encrypted TOTP record persisted inside credentials.json. */
export interface StoredTotpConfig {
  readonly enabled: true
  readonly encryptedSecret: string
  readonly issuer: string
  readonly digits: number
  readonly periodSeconds: number
  readonly enabledAt: number
  readonly recoveryCodeHashes: readonly string[]
}

/** One persisted user account record. */
export interface StoredUserRecord {
  readonly username: string
  readonly passwordHash: ScryptPasswordHash
  readonly totp?: StoredTotpConfig
  readonly createdAt: number
  readonly updatedAt: number
  readonly passwordChangedAt: number
}

interface CredentialsDocument {
  readonly version: 1
  readonly users: Record<string, StoredUserRecord>
}

/** Redacted user summary safe for CLI and diagnostic status output. */
export interface UserStatusSummary {
  readonly username: string
  readonly totpEnabled: boolean
  readonly remainingRecoveryCodes: number
  readonly createdAt: number
  readonly passwordChangedAt: number
}

/**
 * Resolve the default directory storing authentication credentials and session SQLite DB.
 * @param configuredDir - Explicit plugin config or CLI override directory.
 * @returns Absolute path to the auth storage directory.
 */
export function resolveAuthDataDir(configuredDir?: string): string {
  if (configuredDir !== undefined && configuredDir.trim().length > 0) {
    return configuredDir.trim()
  }
  const envDir = process.env.DSH_AUTH_DIR?.trim()
  if (envDir !== undefined && envDir.length > 0) {
    return envDir
  }
  return join(resolveDshHome(), 'auth')
}

async function ensureSecureDir(dir: string): Promise<void> {
  await mkdir(dir, { recursive: true, mode: 0o700 })
  try {
    await chmod(dir, 0o700)
  } catch (error) {
    // Best-effort POSIX permission hardening; Windows ignores Unix mode bits.
    if (process.platform !== 'win32') throw error
  }
}

async function writeSecureFile(path: string, content: string): Promise<void> {
  await writeFileAtomic(path, content, { mode: 0o600 })
  try {
    await chmod(path, 0o600)
  } catch (error) {
    // Best-effort POSIX permission hardening; Windows ignores Unix mode bits.
    if (process.platform !== 'win32') throw error
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isScryptHash(value: unknown): value is ScryptPasswordHash {
  if (!isRecord(value)) return false
  return value.algorithm === 'scrypt'
    && typeof value.N === 'number'
    && typeof value.r === 'number'
    && typeof value.p === 'number'
    && typeof value.keyLen === 'number'
    && typeof value.salt === 'string'
    && typeof value.hash === 'string'
}

function isStoredTotp(value: unknown): value is StoredTotpConfig {
  if (!isRecord(value)) return false
  return value.enabled === true
    && typeof value.encryptedSecret === 'string'
    && value.encryptedSecret.startsWith(ENCRYPTED_SECRET_PREFIX)
    && typeof value.issuer === 'string'
    && typeof value.digits === 'number'
    && typeof value.periodSeconds === 'number'
    && typeof value.enabledAt === 'number'
    && Array.isArray(value.recoveryCodeHashes)
    && value.recoveryCodeHashes.every(item => typeof item === 'string')
}

function parseDocument(raw: string): CredentialsDocument {
  const parsed: unknown = JSON.parse(raw)
  if (!isRecord(parsed) || parsed.version !== STORE_VERSION || !isRecord(parsed.users)) {
    throw new Error('authentication-session: credentials.json has an invalid format')
  }
  const users: Record<string, StoredUserRecord> = {}
  for (const [key, value] of Object.entries(parsed.users)) {
    if (!isRecord(value)) {
      throw new Error(`authentication-session: invalid user record for ${JSON.stringify(key)}`)
    }
    const username = typeof value.username === 'string' ? normalizeUsername(value.username) : undefined
    if (username === undefined || username !== key || !isScryptHash(value.passwordHash)
      || typeof value.createdAt !== 'number' || typeof value.updatedAt !== 'number'
      || typeof value.passwordChangedAt !== 'number') {
      throw new Error(`authentication-session: corrupt user record for ${JSON.stringify(key)}`)
    }
    if (value.totp !== undefined && !isStoredTotp(value.totp)) {
      throw new Error(`authentication-session: corrupt TOTP record for ${JSON.stringify(key)}`)
    }
    users[username] = {
      username,
      passwordHash: value.passwordHash,
      ...(value.totp === undefined ? {} : { totp: value.totp }),
      createdAt: value.createdAt,
      updatedAt: value.updatedAt,
      passwordChangedAt: value.passwordChangedAt,
    }
  }
  return { version: STORE_VERSION, users }
}

/**
 * Manages persisted user credentials and encrypted TOTP secrets on local disk.
 */
export class CredentialsStore {
  private readonly credentialsPath: string
  private readonly keyPath: string

  /**
   * @param dataDir - Directory holding credentials.json and auth.key.
   * @param minPasswordLength - Minimum password character count enforced on writes.
   */
  constructor(
    readonly dataDir: string,
    private readonly minPasswordLength = DEFAULT_MIN_PASSWORD_LENGTH,
  ) {
    this.credentialsPath = join(dataDir, CREDENTIALS_FILE)
    this.keyPath = join(dataDir, KEY_FILE)
  }

  private async readDocument(): Promise<CredentialsDocument> {
    let raw: string
    try {
      raw = await readFile(this.credentialsPath, 'utf8')
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
        return { version: STORE_VERSION, users: {} }
      }
      throw error
    }
    return parseDocument(raw)
  }

  private async writeDocument(doc: CredentialsDocument): Promise<void> {
    await ensureSecureDir(this.dataDir)
    await writeSecureFile(this.credentialsPath, JSON.stringify(doc, null, 2) + '\n')
  }

  private async readExistingKey(): Promise<Buffer | undefined> {
    try {
      const encoded = (await readFile(this.keyPath, 'utf8')).trim()
      const key = Buffer.from(encoded, 'base64url')
      if (key.byteLength !== KEY_BYTES) {
        throw new Error('authentication-session: auth.key has an invalid length')
      }
      return key
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined
      throw error
    }
  }

  private async loadOrCreateEncryptionKey(): Promise<Buffer> {
    await ensureSecureDir(this.dataDir)
    const existing = await this.readExistingKey()
    if (existing !== undefined) return existing
    return withFileLock(this.keyPath, async () => {
      const locked = await this.readExistingKey()
      if (locked !== undefined) return locked
      const key = randomBytes(KEY_BYTES)
      await writeSecureFile(this.keyPath, key.toString('base64url') + '\n')
      return key
    })
  }

  private async encryptSecret(plaintext: string): Promise<string> {
    const key = await this.loadOrCreateEncryptionKey()
    const iv = randomBytes(IV_BYTES)
    const cipher = createCipheriv('aes-256-gcm', key, iv)
    const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
    const tag = cipher.getAuthTag()
    return `${ENCRYPTED_SECRET_PREFIX}${iv.toString('base64url')}:${tag.toString('base64url')}:${ciphertext.toString('base64url')}`
  }

  private async decryptSecret(envelope: string): Promise<string> {
    if (!envelope.startsWith(ENCRYPTED_SECRET_PREFIX)) {
      throw new Error('authentication-session: unsupported encrypted TOTP secret envelope')
    }
    const parts = envelope.slice(ENCRYPTED_SECRET_PREFIX.length).split(':')
    if (parts.length !== 3) {
      throw new Error('authentication-session: malformed encrypted TOTP secret envelope')
    }
    const [ivB64, tagB64, ctB64] = parts
    const key = await this.loadOrCreateEncryptionKey()
    const iv = Buffer.from(ivB64 ?? '', 'base64url')
    const tag = Buffer.from(tagB64 ?? '', 'base64url')
    const ciphertext = Buffer.from(ctB64 ?? '', 'base64url')
    if (iv.byteLength !== IV_BYTES || tag.byteLength !== AUTH_TAG_BYTES) {
      throw new Error('authentication-session: invalid encrypted TOTP metadata')
    }
    const decipher = createDecipheriv('aes-256-gcm', key, iv)
    decipher.setAuthTag(tag)
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8')
  }

  /**
   * Check whether at least one user account has been configured.
   * @returns True when at least one user exists; false triggers Fail-Closed login refusal.
   */
  async hasUsers(): Promise<boolean> {
    const doc = await this.readDocument()
    return Object.keys(doc.users).length > 0
  }

  /**
   * List redacted summaries of all configured accounts.
   * @returns Sorted user status records without hashes or secrets.
   */
  async listUsers(): Promise<UserStatusSummary[]> {
    const doc = await this.readDocument()
    return Object.values(doc.users)
      .sort((a, b) => a.username.localeCompare(b.username))
      .map(user => ({
        username: user.username,
        totpEnabled: user.totp?.enabled === true,
        remainingRecoveryCodes: user.totp?.recoveryCodeHashes.length ?? 0,
        createdAt: user.createdAt,
        passwordChangedAt: user.passwordChangedAt,
      }))
  }

  /**
   * Read one user record by normalized username.
   * @param rawUsername - Untrusted or normalized username.
   * @returns Stored user record, or undefined if absent.
   */
  async getUser(rawUsername: string): Promise<StoredUserRecord | undefined> {
    const username = normalizeUsername(rawUsername)
    if (username === undefined) return undefined
    const doc = await this.readDocument()
    return doc.users[username]
  }

  /**
   * Create a new user or replace an existing user's password with a validated scrypt hash.
   * @param rawUsername - Target account username.
   * @param password - New plaintext password.
   * @returns Normalized username and whether an existing account was updated.
   */
  async upsertUser(rawUsername: string, password: string): Promise<{
    readonly username: string
    readonly updated: boolean
  }> {
    const username = normalizeUsername(rawUsername)
    if (username === undefined) {
      throw new Error('Invalid username: use 2-64 lowercase letters, digits, dots, underscores, or hyphens starting with a letter or digit.')
    }
    const strengthError = validatePasswordStrength(password, this.minPasswordLength)
    if (strengthError !== undefined) {
      throw new Error(strengthError)
    }
    const passwordHash = await hashPassword(password)
    await ensureSecureDir(this.dataDir)
    return withFileLock(this.credentialsPath, async () => {
      const doc = await this.readDocument()
      const existing = doc.users[username]
      const now = Date.now()
      const passwordChangedAt = existing === undefined
        ? now
        : Math.max(now, existing.passwordChangedAt + 1)
      const next: CredentialsDocument = {
        version: STORE_VERSION,
        users: {
          ...doc.users,
          [username]: {
            username,
            passwordHash,
            ...(existing?.totp === undefined ? {} : { totp: existing.totp }),
            createdAt: existing?.createdAt ?? now,
            updatedAt: now,
            passwordChangedAt,
          },
        },
      }
      await this.writeDocument(next)
      return { username, updated: existing !== undefined }
    })
  }

  /**
   * Remove a user account from credentials.json.
   * @param rawUsername - Target account username.
   * @returns True when the user existed and was removed.
   */
  async deleteUser(rawUsername: string): Promise<boolean> {
    const username = normalizeUsername(rawUsername)
    if (username === undefined) return false
    await ensureSecureDir(this.dataDir)
    return withFileLock(this.credentialsPath, async () => {
      const doc = await this.readDocument()
      if (!(username in doc.users)) return false
      const users: Record<string, StoredUserRecord> = {}
      for (const [key, value] of Object.entries(doc.users)) {
        if (key !== username) users[key] = value
      }
      await this.writeDocument({ version: STORE_VERSION, users })
      return true
    })
  }

  /**
   * Verify username and password with timing equalization for absent users.
   * @param rawUsername - Untrusted username input.
   * @param password - Untrusted password input.
   * @returns Matched stored user record, or undefined when authentication fails.
   */
  async verifyUserPassword(rawUsername: string, password: string): Promise<StoredUserRecord | undefined> {
    const username = normalizeUsername(rawUsername)
    const doc = await this.readDocument()
    const record = username === undefined ? undefined : doc.users[username]
    if (record === undefined) {
      await burnDummyPasswordCheck(password)
      return undefined
    }
    const valid = await verifyPassword(password, record.passwordHash)
    return valid ? record : undefined
  }

  /**
   * Decrypt a user's active TOTP Base32 secret for server-side verification only.
   * @param record - Stored user record with enabled TOTP config.
   * @returns Plaintext Base32 secret, or undefined when TOTP is not enabled.
   */
  async readTotpSecret(record: StoredUserRecord): Promise<string | undefined> {
    if (record.totp === undefined) return undefined
    return this.decryptSecret(record.totp.encryptedSecret)
  }

  /**
   * Persist verified TOTP enrollment and generate single-use recovery codes.
   * @param rawUsername - Target account username.
   * @param secretBase32 - Verified Base32 TOTP secret.
   * @param issuer - Issuer name stored with the TOTP record.
   * @returns Single-use plaintext recovery codes displayed once to the user.
   */
  async enableTotp(
    rawUsername: string,
    secretBase32: string,
    issuer: string,
  ): Promise<readonly string[]> {
    const username = normalizeUsername(rawUsername)
    if (username === undefined) throw new Error('Invalid username')
    const { codes, hashes } = generateRecoveryCodes()
    await ensureSecureDir(this.dataDir)
    await withFileLock(this.credentialsPath, async () => {
      const doc = await this.readDocument()
      const existing = doc.users[username]
      if (existing === undefined) throw new Error('User not found')
      const encryptedSecret = await this.encryptSecret(secretBase32)
      const now = Date.now()
      await this.writeDocument({
        version: STORE_VERSION,
        users: {
          ...doc.users,
          [username]: {
            ...existing,
            updatedAt: now,
            totp: {
              enabled: true,
              encryptedSecret,
              issuer,
              digits: TOTP_DIGITS,
              periodSeconds: TOTP_PERIOD_SECONDS,
              enabledAt: now,
              recoveryCodeHashes: hashes,
            },
          },
        },
      })
    })
    return codes
  }

  /**
   * Atomically verify and consume one single-use recovery code.
   * @param rawUsername - Target account username.
   * @param candidateCode - User-supplied recovery code.
   * @returns True when a matching unconsumed recovery code was found and burned.
   */
  async consumeRecoveryCode(rawUsername: string, candidateCode: string): Promise<boolean> {
    const username = normalizeUsername(rawUsername)
    if (username === undefined) return false
    await ensureSecureDir(this.dataDir)
    return withFileLock(this.credentialsPath, async () => {
      const doc = await this.readDocument()
      const existing = doc.users[username]
      if (existing?.totp === undefined) return false
      const idx = matchRecoveryCodeHash(candidateCode, existing.totp.recoveryCodeHashes)
      if (idx === -1) return false
      const remaining = existing.totp.recoveryCodeHashes.filter((_, i) => i !== idx)
      await this.writeDocument({
        version: STORE_VERSION,
        users: {
          ...doc.users,
          [username]: {
            ...existing,
            updatedAt: Date.now(),
            totp: {
              ...existing.totp,
              recoveryCodeHashes: remaining,
            },
          },
        },
      })
      return true
    })
  }

  /**
   * Disable TOTP two-factor authentication for an account.
   * @param rawUsername - Target account username.
   * @returns True when TOTP was enabled and has now been disabled.
   */
  async disableTotp(rawUsername: string): Promise<boolean> {
    const username = normalizeUsername(rawUsername)
    if (username === undefined) return false
    await ensureSecureDir(this.dataDir)
    return withFileLock(this.credentialsPath, async () => {
      const doc = await this.readDocument()
      const existing = doc.users[username]
      if (existing?.totp === undefined) return false
      const { totp: _removed, ...rest } = existing
      await this.writeDocument({
        version: STORE_VERSION,
        users: {
          ...doc.users,
          [username]: {
            ...rest,
            updatedAt: Date.now(),
          },
        },
      })
      return true
    })
  }
}
