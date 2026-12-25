/**
 * Password policy validation and constant-time scrypt hashing.
 * @module @deepseek-ai/dsh-host-authentication-session/password
 */

import { randomBytes, scrypt, timingSafeEqual, type ScryptOptions } from 'node:crypto'

function deriveScrypt(
  password: string,
  salt: Buffer,
  keyLen: number,
  options: ScryptOptions,
): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    scrypt(password, salt, keyLen, options, (error, derivedKey) => {
      if (error !== null) reject(error)
      else resolve(derivedKey)
    })
  })
}

/** Default scrypt work factor N (2^15, ~32 MiB memory cost). */
const SCRYPT_N = 32_768
/** Default scrypt block size r. */
const SCRYPT_R = 8
/** Default scrypt parallelization p. */
const SCRYPT_P = 1
/** Derived key length in bytes. */
const SCRYPT_KEY_LENGTH = 32
/** Salt length in bytes. */
const SCRYPT_SALT_BYTES = 16
/** Maximum scrypt memory ceiling in bytes (64 MiB). */
const SCRYPT_MAXMEM = 64 * 1024 * 1024
/** Hard upper bound on accepted password UTF-8 bytes to prevent KDF DoS. */
export const MAX_PASSWORD_BYTES = 256
/** Default minimum character count enforced when setting or changing passwords. */
export const DEFAULT_MIN_PASSWORD_LENGTH = 12

/** Persisted scrypt password hash record. */
export interface ScryptPasswordHash {
  readonly algorithm: 'scrypt'
  readonly N: number
  readonly r: number
  readonly p: number
  readonly keyLen: number
  readonly salt: string
  readonly hash: string
}

const USERNAME_PATTERN = /^[a-z0-9][a-z0-9._-]{1,63}$/u

/**
 * Normalize and validate an account username.
 * @param raw - Untrusted username text.
 * @returns Lowercase trimmed username, or undefined when invalid.
 */
export function normalizeUsername(raw: string): string | undefined {
  const normalized = raw.trim().toLowerCase()
  return USERNAME_PATTERN.test(normalized) ? normalized : undefined
}

/**
 * Validate password strength and size bounds before hashing.
 * @param password - Candidate plaintext password.
 * @param minLength - Required minimum character count.
 * @returns Descriptive validation failure message, or undefined when accepted.
 */
export function validatePasswordStrength(
  password: string,
  minLength = DEFAULT_MIN_PASSWORD_LENGTH,
): string | undefined {
  if (typeof password !== 'string' || password.length === 0) {
    return 'Password must not be empty.'
  }
  const byteLength = Buffer.byteLength(password, 'utf8')
  if (byteLength > MAX_PASSWORD_BYTES) {
    return `Password must not exceed ${String(MAX_PASSWORD_BYTES)} bytes.`
  }
  if (password.length < minLength) {
    return `Password must be at least ${String(minLength)} characters long.`
  }
  const hasLower = /[a-z]/u.test(password)
  const hasUpper = /[A-Z]/u.test(password)
  const hasDigit = /[0-9]/u.test(password)
  const hasSymbol = /[^A-Za-z0-9]/u.test(password)
  const classes = Number(hasLower) + Number(hasUpper) + Number(hasDigit) + Number(hasSymbol)
  if (classes < 2) {
    return 'Password must mix at least two character classes (lowercase, uppercase, digits, or symbols).'
  }
  return undefined
}

/**
 * Derive a salted scrypt hash record for storage.
 * @param password - Validated plaintext password.
 * @returns Serialized scrypt parameters, salt, and derived key digest.
 */
export async function hashPassword(password: string): Promise<ScryptPasswordHash> {
  const salt = randomBytes(SCRYPT_SALT_BYTES)
  const derived = await deriveScrypt(password, salt, SCRYPT_KEY_LENGTH, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  })
  return {
    algorithm: 'scrypt',
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    keyLen: SCRYPT_KEY_LENGTH,
    salt: salt.toString('base64url'),
    hash: derived.toString('base64url'),
  }
}

/**
 * Verify a candidate password against a stored scrypt record in constant time.
 * @param password - Candidate plaintext password.
 * @param stored - Stored scrypt hash record.
 * @returns True only when the derived key matches the stored digest.
 */
export async function verifyPassword(password: string, stored: ScryptPasswordHash): Promise<boolean> {
  if (typeof password !== 'string' || Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES) {
    return false
  }
  const salt = Buffer.from(stored.salt, 'base64url')
  const expected = Buffer.from(stored.hash, 'base64url')
  if (salt.byteLength < 8 || expected.byteLength !== stored.keyLen || stored.keyLen < 16 || stored.keyLen > 64) {
    return false
  }
  const derived = await deriveScrypt(password, salt, stored.keyLen, {
    N: stored.N,
    r: stored.r,
    p: stored.p,
    maxmem: SCRYPT_MAXMEM,
  })
  return derived.byteLength === expected.byteLength && timingSafeEqual(derived, expected)
}

/** Fixed dummy scrypt parameters burned on unknown-username logins to prevent timing enumeration. */
const DUMMY_SALT = Buffer.from('00112233445566778899aabbccddeeff', 'hex')

/**
 * Perform an equivalent-cost scrypt derivation when a username is absent to mask existence timing.
 * @param password - Candidate password supplied in the login attempt.
 */
export async function burnDummyPasswordCheck(password: string): Promise<void> {
  const safeInput = typeof password === 'string' && Buffer.byteLength(password, 'utf8') <= MAX_PASSWORD_BYTES
    ? password
    : 'invalid-length-placeholder'
  await deriveScrypt(safeInput, DUMMY_SALT, SCRYPT_KEY_LENGTH, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  })
}
