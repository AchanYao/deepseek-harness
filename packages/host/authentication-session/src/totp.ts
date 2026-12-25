/**
 * RFC 6238 TOTP (SHA-1, 6 digits, 30-second window) and single-use recovery code helpers.
 * @module @deepseek-ai/dsh-host-authentication-session/totp
 */

import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
const TOTP_SECRET_BYTES = 20
/** Default TOTP step length in seconds. */
export const TOTP_PERIOD_SECONDS = 30
/** Default TOTP numeric code length. */
export const TOTP_DIGITS = 6
/** Number of one-time recovery codes generated on TOTP enrollment. */
const RECOVERY_CODE_COUNT = 8
/** Random bytes per recovery code (80 bits of entropy, formatted in 4-character hex groups). */
const RECOVERY_CODE_BYTES = 10

/**
 * Encode raw bytes to unpadded RFC 4648 Base32 uppercase text.
 * @param input - Arbitrary secret bytes.
 * @returns Uppercase Base32 string without padding.
 */
export function encodeBase32(input: Uint8Array): string {
  let bits = 0
  let value = 0
  let output = ''
  for (const byte of input) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      output += BASE32_ALPHABET.charAt((value >>> (bits - 5)) & 31)
      bits -= 5
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET.charAt((value << (5 - bits)) & 31)
  }
  return output
}

/**
 * Decode RFC 4648 Base32 text (ignoring optional spaces, hyphens, and padding).
 * @param input - Base32-encoded secret.
 * @returns Decoded bytes, or undefined when the input contains invalid symbols.
 */
export function decodeBase32(input: string): Buffer | undefined {
  const cleaned = input.replace(/[\s=-]+/gu, '').toUpperCase()
  if (cleaned.length === 0) return undefined
  let bits = 0
  let value = 0
  const bytes: number[] = []
  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch)
    if (idx === -1) return undefined
    value = (value << 5) | idx
    bits += 5
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }
  return Buffer.from(bytes)
}

/**
 * Generate a fresh 160-bit Base32 TOTP secret.
 * @returns Uppercase unpadded Base32 secret.
 */
export function generateTotpSecret(): string {
  return encodeBase32(randomBytes(TOTP_SECRET_BYTES))
}

/**
 * Compute one RFC 4226 / RFC 6238 TOTP code for a specific time step.
 * @param secretBase32 - Base32 shared secret.
 * @param step - Integer time counter (Math.floor(nowMs / (periodSeconds * 1000))).
 * @param digits - Output digit count (default 6).
 * @returns Zero-padded numeric TOTP code.
 */
export function computeTotpAtStep(
  secretBase32: string,
  step: number,
  digits = TOTP_DIGITS,
): string {
  const key = decodeBase32(secretBase32)
  if (key === undefined || key.byteLength === 0) {
    throw new Error('totp: invalid base32 secret')
  }
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(step), 0)
  const digest = createHmac('sha1', key).update(counter).digest()
  const offset = (digest.at(-1) ?? 0) & 0x0f
  const binary =
    (((digest[offset] ?? 0) & 0x7f) << 24)
    | (((digest[offset + 1] ?? 0) & 0xff) << 16)
    | (((digest[offset + 2] ?? 0) & 0xff) << 8)
    | ((digest[offset + 3] ?? 0) & 0xff)
  const mod = 10 ** digits
  return String(binary % mod).padStart(digits, '0')
}

/**
 * Verify a user-supplied TOTP code within [-window, +window] steps around nowMs.
 * Returns the matched step so the caller can enforce monotonic single-use anti-replay.
 * @param secretBase32 - Base32 shared secret.
 * @param code - Candidate numeric code.
 * @param options - Optional clock timestamp, period, digits, and skew window.
 * @returns Matched integer time step, or undefined when verification fails.
 */
export function verifyTotpCode(
  secretBase32: string,
  code: string,
  options: {
    readonly nowMs?: number | undefined
    readonly periodSeconds?: number | undefined
    readonly digits?: number | undefined
    readonly window?: number | undefined
  } = {},
): number | undefined {
  const digits = options.digits ?? TOTP_DIGITS
  const periodSeconds = options.periodSeconds ?? TOTP_PERIOD_SECONDS
  const window = options.window ?? 1
  const normalized = code.replace(/[\s-]+/gu, '')
  if (!new RegExp(`^[0-9]{${String(digits)}}$`, 'u').test(normalized)) {
    return undefined
  }
  const nowMs = options.nowMs ?? Date.now()
  const currentStep = Math.floor(nowMs / (periodSeconds * 1000))
  const supplied = Buffer.from(normalized, 'utf8')
  let matchedStep: number | undefined
  for (let delta = -window; delta <= window; delta += 1) {
    const step = currentStep + delta
    if (step < 0) continue
    const expected = Buffer.from(computeTotpAtStep(secretBase32, step, digits), 'utf8')
    if (expected.byteLength === supplied.byteLength && timingSafeEqual(supplied, expected)) {
      matchedStep = step
    }
  }
  return matchedStep
}

/**
 * Build a standard otpauth://totp URI for authenticator app enrollment.
 * @param options - Issuer name, account label, and Base32 secret.
 * @returns Formatted otpauth URI string.
 */
export function buildOtpAuthUri(options: {
  readonly issuer: string
  readonly accountName: string
  readonly secret: string
  readonly periodSeconds?: number
  readonly digits?: number
}): string {
  const issuer = options.issuer.trim() || 'DeepSeek Harness'
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(options.accountName)}`
  const params = new URLSearchParams({
    secret: options.secret,
    issuer,
    algorithm: 'SHA1',
    digits: String(options.digits ?? TOTP_DIGITS),
    period: String(options.periodSeconds ?? TOTP_PERIOD_SECONDS),
  })
  return `otpauth://totp/${label}?${params.toString()}`
}

/**
 * Hash a recovery code after stripping formatting punctuation and uppercasing.
 * @param code - Plaintext recovery code.
 * @returns Hex-encoded SHA-256 digest prefixed with domain separation.
 */
export function hashRecoveryCode(code: string): string {
  const canonical = code.replace(/[\s-]+/gu, '').toUpperCase()
  return createHash('sha256').update('dsh-auth-recovery-v1\0').update(canonical).digest('hex')
}

/**
 * Generate a fresh batch of single-use recovery codes along with their SHA-256 digests.
 * @param count - Number of codes to generate (default 8).
 * @returns Plaintext codes to show once and hashed codes to persist.
 */
export function generateRecoveryCodes(count = RECOVERY_CODE_COUNT): {
  readonly codes: readonly string[]
  readonly hashes: readonly string[]
} {
  const codes: string[] = []
  const hashes: string[] = []
  for (let i = 0; i < count; i += 1) {
    const hex = randomBytes(RECOVERY_CODE_BYTES).toString('hex').toUpperCase()
    const formatted = `${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}`
    codes.push(formatted)
    hashes.push(hashRecoveryCode(formatted))
  }
  return { codes, hashes }
}

/**
 * Match a candidate recovery code against stored SHA-256 digests in constant time.
 * @param code - Candidate recovery code.
 * @param storedHashes - Remaining unconsumed SHA-256 digests.
 * @returns Index of the matching hash, or -1 if no hash matches.
 */
export function matchRecoveryCodeHash(code: string, storedHashes: readonly string[]): number {
  const canonical = code.replace(/[\s-]+/gu, '').toUpperCase()
  if (!/^[A-F0-9]{20}$/u.test(canonical)) return -1
  const candidate = Buffer.from(hashRecoveryCode(canonical), 'hex')
  let found = -1
  for (let i = 0; i < storedHashes.length; i += 1) {
    const stored = Buffer.from(storedHashes[i] ?? '', 'hex')
    if (stored.byteLength === candidate.byteLength && timingSafeEqual(candidate, stored)) {
      found = i
    }
  }
  return found
}
