/**
 * Pure Node.js (`node:crypto`) WebAuthn / Passkey ceremony primitives.
 * Supports ES256 (P-256 / COSE -7) and EdDSA (Ed25519 / COSE -8) registration and
 * assertion verification, COSE and SPKI public key parsing, single-use TTL challenge
 * management, origin and `rpIdHash` binding, and monotonic `signCount` checking
 * with zero external npm dependencies.
 * @module @deepseek-ai/dsh-host-authentication-session/webauthn
 */

import {
  createHash,
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  verify,
  type JsonWebKey,
  type KeyObject,
} from 'node:crypto'
import type {
  PasskeyAlgorithm,
  PasskeyCredentialDescriptor,
  PasskeyLoginOptionsResponse,
  PasskeyRegistrationOptionsResponse,
} from './types.ts'

/** COSE algorithm identifier for ECDSA with SHA-256 over P-256 (`ES256`). */
export const COSE_ALG_ES256 = -7 as const
/** COSE algorithm identifier for EdDSA over Ed25519 (`Ed25519`). */
export const COSE_ALG_EDDSA = -8 as const

/** Default WebAuthn ceremony challenge lifetime (5 minutes). */
export const DEFAULT_PASSKEY_CHALLENGE_TTL_MS = 5 * 60 * 1000
/** Default maximum concurrent pending WebAuthn challenges held in memory. */
export const DEFAULT_PASSKEY_MAX_CHALLENGES = 2048

const CHALLENGE_BYTES = 32
const MIN_AUTH_DATA_BYTES = 37
const RP_ID_HASH_BYTES = 32
const AAGUID_BYTES = 16
const MAX_CBOR_DEPTH = 16
const MAX_CBOR_ITEMS = 256
const MAX_PASSKEY_LABEL_LENGTH = 64
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/u

/** WebAuthn `authenticatorData` flag bitmasks. */
export const WEBAUTHN_FLAGS = {
  /** User Present (`UP`, bit 0). */
  USER_PRESENT: 0x01,
  /** User Verified (`UV`, bit 2). */
  USER_VERIFIED: 0x04,
  /** Backup Eligibility (`BE`, bit 3). */
  BACKUP_ELIGIBLE: 0x08,
  /** Backup State (`BS`, bit 4). */
  BACKUP_STATE: 0x10,
  /** Attested Credential Data Included (`AT`, bit 6). */
  ATTESTED_CREDENTIAL_DATA: 0x40,
  /** Extension Data Included (`ED`, bit 7). */
  EXTENSION_DATA: 0x80,
} as const

/** Supported ceremony purpose bound to each single-use challenge. */
export type PasskeyChallengePurpose = 'register' | 'login'

/** Single-use pending WebAuthn ceremony challenge stored server-side. */
export interface PendingPasskeyChallenge {
  /** Base64url-encoded 256-bit random challenge string. */
  readonly challenge: string
  /** Ceremony type (`register` or `login`). */
  readonly purpose: PasskeyChallengePurpose
  /** Relying Party ID bound to this ceremony. */
  readonly rpId: string
  /** Allowed exact origins accepted in `clientDataJSON.origin`. */
  readonly expectedOrigins: readonly string[]
  /** Account username bound to registration or username-hinted login. */
  readonly username?: string
  /** Authenticated session ID for registration ceremonies. */
  readonly sessionId?: string
  /** User `authEpoch` snapshot captured when registration options were issued. */
  readonly authEpoch?: number
  /** Expiration timestamp in Unix milliseconds. */
  readonly expiresAt: number
}

/** Parsed fields from WebAuthn `clientDataJSON`. */
export interface ParsedClientData {
  /** Ceremony type (`webauthn.create` or `webauthn.get`). */
  readonly type: string
  /** Base64url challenge echoed by the authenticator. */
  readonly challenge: string
  /** Origin string observed by the browser/client. */
  readonly origin: string
  /** Optional cross-origin flag; must not be `true`. */
  readonly crossOrigin?: boolean
}

/** Parsed attested credential data embedded in registration `authenticatorData`. */
export interface ParsedAttestedCredentialData {
  /** 16-byte authenticator AAGUID. */
  readonly aaguid: Buffer
  /** Raw credential identifier bytes. */
  readonly credentialId: Buffer
  /** Base64url-encoded credential identifier. */
  readonly credentialIdB64Url: string
  /** Raw CBOR-encoded COSE public key bytes. */
  readonly cosePublicKeyBytes: Buffer
}

/** Parsed WebAuthn `authenticatorData` structure. */
export interface ParsedAuthenticatorData {
  /** 32-byte SHA-256 hash of the RP ID. */
  readonly rpIdHash: Buffer
  /** Raw authenticator flags byte. */
  readonly flags: number
  /** Whether the User Present (`UP`) flag bit is set. */
  readonly userPresent: boolean
  /** Whether the User Verified (`UV`) flag bit is set. */
  readonly userVerified: boolean
  /** Whether attested credential data (`AT`) is present. */
  readonly attestedCredentialDataIncluded: boolean
  /** Unsigned 32-bit signature counter. */
  readonly signCount: number
  /** Optional attested credential data present during registration. */
  readonly attestedCredentialData?: ParsedAttestedCredentialData
}

/** Normalized canonical public key parsed from COSE or SPKI DER input. */
export interface NormalizedPasskeyPublicKey {
  /** Canonical ASN.1 SPKI DER bytes encoded as unpadded base64url. */
  readonly publicKeySpkiB64Url: string
  /** Verified COSE algorithm (`-7` ES256 or `-8` Ed25519). */
  readonly algorithm: PasskeyAlgorithm
  /** Validated Node.js `KeyObject`. */
  readonly keyObject: KeyObject
}

/** Input accepted by {@link verifyPasskeyRegistration}. */
export interface VerifyPasskeyRegistrationInput {
  /** Pending challenge previously consumed from {@link PasskeyChallengeStore}. */
  readonly expectedChallenge: PendingPasskeyChallenge
  /** Optional base64url credential ID supplied by the client. */
  readonly credentialId?: string
  /** Base64url-encoded UTF-8 `clientDataJSON` bytes. */
  readonly clientDataJSON: string
  /** Optional base64url-encoded CBOR `attestationObject` (`{ fmt, authData, attStmt }`). */
  readonly attestationObject?: string
  /** Optional base64url-encoded `authenticatorData` (used when `attestationObject` is omitted). */
  readonly authenticatorData?: string
  /** Optional base64url-encoded ASN.1 SPKI DER public key (from `getPublicKey()`). */
  readonly publicKeySpki?: string
  /** Optional base64url-encoded COSE public key map bytes. */
  readonly publicKeyCose?: string
  /** Optional COSE algorithm hint (`-7` or `-8`). */
  readonly publicKeyAlgorithm?: number
  /** Optional authenticator transport hints. */
  readonly transports?: readonly string[]
  /** Require `UV` (User Verified) flag bit when `true`; defaults to `false`. */
  readonly requireUserVerification?: boolean
}

/** Result of {@link verifyPasskeyRegistration}. */
export type VerifyPasskeyRegistrationResult =
  | {
    readonly ok: true
    readonly credentialId: string
    readonly publicKeySpki: string
    readonly algorithm: PasskeyAlgorithm
    readonly signCount: number
    readonly transports: readonly string[]
  }
  | {
    readonly ok: false
    readonly code: string
    readonly message: string
  }

/** Input accepted by {@link verifyPasskeyAssertion}. */
export interface VerifyPasskeyAssertionInput {
  /** Pending challenge previously consumed from {@link PasskeyChallengeStore}. */
  readonly expectedChallenge: PendingPasskeyChallenge
  /** Base64url-encoded UTF-8 `clientDataJSON` bytes. */
  readonly clientDataJSON: string
  /** Base64url-encoded `authenticatorData` bytes. */
  readonly authenticatorData: string
  /** Base64url-encoded signature bytes (ASN.1 DER for ES256, raw 64B for Ed25519). */
  readonly signature: string
  /** Stored canonical SPKI DER public key (base64url). */
  readonly storedPublicKeySpki: string
  /** Stored COSE algorithm (`-7` ES256 or `-8` Ed25519). */
  readonly storedAlgorithm: PasskeyAlgorithm
  /** Previously recorded monotonic `signCount`. */
  readonly storedSignCount: number
  /** Require `UV` (User Verified) flag bit when `true`; defaults to `false`. */
  readonly requireUserVerification?: boolean
}

/** Result of {@link verifyPasskeyAssertion}. */
export type VerifyPasskeyAssertionResult =
  | {
    readonly ok: true
    readonly newSignCount: number
    readonly userVerified: boolean
  }
  | {
    readonly ok: false
    readonly code: string
    readonly message: string
  }

/**
 * Decode an unpadded or padded base64url string into a `Buffer`.
 * @param input - Candidate base64url string.
 * @returns Decoded `Buffer`, or `undefined` if input is empty or syntactically invalid.
 */
export function decodeBase64Url(input: string): Buffer | undefined {
  const trimmed = input.trim().replace(/=+$/u, '')
  if (trimmed.length === 0 || !BASE64URL_RE.test(trimmed)) return undefined
  const decoded = Buffer.from(trimmed, 'base64url')
  if (decoded.byteLength === 0) return undefined
  return decoded
}

/**
 * Sanitize an optional user-supplied passkey label into a bounded printable string.
 * @param rawLabel - Untrusted label input.
 * @returns Clean non-empty label capped at 64 characters.
 */
export function sanitizePasskeyLabel(rawLabel: unknown): string {
  if (typeof rawLabel !== 'string') return 'Passkey'
  const cleaned = rawLabel.replace(/[\u0000-\u001f\u007f]/gu, ' ').replace(/\s+/gu, ' ').trim()
  if (cleaned.length === 0) return 'Passkey'
  return cleaned.slice(0, MAX_PASSKEY_LABEL_LENGTH)
}

/**
 * Normalize optional WebAuthn authenticator transport labels.
 * @param rawTransports - Untrusted transports value.
 * @returns Deduplicated array of known transport strings.
 */
export function sanitizePasskeyTransports(rawTransports: unknown): string[] {
  if (!Array.isArray(rawTransports)) return []
  const allowed = new Set(['usb', 'nfc', 'ble', 'smart-card', 'hybrid', 'internal'])
  const result: string[] = []
  const seen = new Set<string>()
  for (const item of rawTransports) {
    if (typeof item !== 'string') continue
    const lower = item.trim().toLowerCase()
    if (!allowed.has(lower) || seen.has(lower)) continue
    seen.add(lower)
    result.push(lower)
  }
  return result
}

function timingSafeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8')
  const bufB = Buffer.from(b, 'utf8')
  if (bufA.byteLength !== bufB.byteLength) return false
  return timingSafeEqual(bufA, bufB)
}

// ============================================================================
// Bounded Minimal CBOR Decoder (RFC 8949 subset for WebAuthn attestation & COSE)
// ============================================================================

type CborValue =
  | number
  | string
  | Buffer
  | boolean
  | null
  | CborValue[]
  | Map<number | string, CborValue>

interface CborDecodeResult {
  readonly value: CborValue
  readonly nextOffset: number
}

function readCborUint(buf: Buffer, offset: number, additional: number): { readonly val: number; readonly nextOffset: number } {
  if (additional < 24) return { val: additional, nextOffset: offset }
  if (additional === 24) {
    if (offset + 1 > buf.byteLength) throw new RangeError('Truncated CBOR 1-byte uint')
    return { val: buf.readUInt8(offset), nextOffset: offset + 1 }
  }
  if (additional === 25) {
    if (offset + 2 > buf.byteLength) throw new RangeError('Truncated CBOR 2-byte uint')
    return { val: buf.readUInt16BE(offset), nextOffset: offset + 2 }
  }
  if (additional === 26) {
    if (offset + 4 > buf.byteLength) throw new RangeError('Truncated CBOR 4-byte uint')
    return { val: buf.readUInt32BE(offset), nextOffset: offset + 4 }
  }
  if (additional === 27) {
    if (offset + 8 > buf.byteLength) throw new RangeError('Truncated CBOR 8-byte uint')
    const big = buf.readBigUInt64BE(offset)
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError('CBOR uint exceeds safe integer')
    return { val: Number(big), nextOffset: offset + 8 }
  }
  throw new RangeError(`Unsupported CBOR additional info: ${String(additional)}`)
}

function decodeCborItem(buf: Buffer, startOffset: number, depth: number): CborDecodeResult {
  if (depth > MAX_CBOR_DEPTH) throw new RangeError('CBOR nesting depth exceeded')
  if (startOffset >= buf.byteLength) throw new RangeError('Unexpected end of CBOR buffer')
  const initial = buf[startOffset] ?? 0
  const major = initial >>> 5
  const additional = initial & 0x1f
  let offset = startOffset + 1

  switch (major) {
    case 0: {
      const { val, nextOffset } = readCborUint(buf, offset, additional)
      return { value: val, nextOffset }
    }
    case 1: {
      const { val, nextOffset } = readCborUint(buf, offset, additional)
      return { value: -1 - val, nextOffset }
    }
    case 2: {
      const { val: length, nextOffset } = readCborUint(buf, offset, additional)
      if (nextOffset + length > buf.byteLength) throw new RangeError('Truncated CBOR byte string')
      return { value: buf.subarray(nextOffset, nextOffset + length), nextOffset: nextOffset + length }
    }
    case 3: {
      const { val: length, nextOffset } = readCborUint(buf, offset, additional)
      if (nextOffset + length > buf.byteLength) throw new RangeError('Truncated CBOR text string')
      return { value: buf.subarray(nextOffset, nextOffset + length).toString('utf8'), nextOffset: nextOffset + length }
    }
    case 4: {
      const { val: count, nextOffset } = readCborUint(buf, offset, additional)
      if (count > MAX_CBOR_ITEMS) throw new RangeError('CBOR array exceeds item ceiling')
      offset = nextOffset
      const arr: CborValue[] = []
      for (let i = 0; i < count; i += 1) {
        const elem = decodeCborItem(buf, offset, depth + 1)
        arr.push(elem.value)
        offset = elem.nextOffset
      }
      return { value: arr, nextOffset: offset }
    }
    case 5: {
      const { val: count, nextOffset } = readCborUint(buf, offset, additional)
      if (count > MAX_CBOR_ITEMS) throw new RangeError('CBOR map exceeds item ceiling')
      offset = nextOffset
      const map = new Map<number | string, CborValue>()
      for (let i = 0; i < count; i += 1) {
        const keyRes = decodeCborItem(buf, offset, depth + 1)
        const valRes = decodeCborItem(buf, keyRes.nextOffset, depth + 1)
        if (typeof keyRes.value !== 'number' && typeof keyRes.value !== 'string') {
          throw new TypeError('CBOR map key must be integer or text string')
        }
        map.set(keyRes.value, valRes.value)
        offset = valRes.nextOffset
      }
      return { value: map, nextOffset: offset }
    }
    case 7: {
      if (additional === 20) return { value: false, nextOffset: offset }
      if (additional === 21) return { value: true, nextOffset: offset }
      if (additional === 22 || additional === 23) return { value: null, nextOffset: offset }
      throw new RangeError(`Unsupported CBOR simple/float value: ${String(additional)}`)
    }
    default:
      throw new RangeError(`Unsupported CBOR major type: ${String(major)}`)
  }
}

// ============================================================================
// Public Key Parsing (COSE & SPKI -> Canonical SPKI DER + COSE Algorithm)
// ============================================================================

/**
 * Parse and validate an ASN.1 SPKI DER public key for ES256 (P-256) or Ed25519.
 * @param spkiBytes - Raw DER-encoded SPKI bytes.
 * @param expectedAlgorithm - Optional COSE algorithm constraint (`-7` or `-8`).
 * @returns Normalized key material, or `undefined` when unsupported or malformed.
 */
export function parseSpkiPasskeyPublicKey(
  spkiBytes: Uint8Array,
  expectedAlgorithm?: number,
): NormalizedPasskeyPublicKey | undefined {
  try {
    const keyObject = createPublicKey({
      key: Buffer.from(spkiBytes.buffer, spkiBytes.byteOffset, spkiBytes.byteLength),
      format: 'der',
      type: 'spki',
    })
    let algorithm: PasskeyAlgorithm
    if (keyObject.asymmetricKeyType === 'ec') {
      if (keyObject.asymmetricKeyDetails?.namedCurve !== 'prime256v1') return undefined
      algorithm = COSE_ALG_ES256
    } else if (keyObject.asymmetricKeyType === 'ed25519') {
      algorithm = COSE_ALG_EDDSA
    } else {
      return undefined
    }
    if (expectedAlgorithm !== undefined && expectedAlgorithm !== algorithm) {
      return undefined
    }
    const canonicalDer = keyObject.export({ format: 'der', type: 'spki' })
    return {
      publicKeySpkiB64Url: Buffer.from(canonicalDer).toString('base64url'),
      algorithm,
      keyObject,
    }
  } catch (_err) {
    return undefined
  }
}

/**
 * Parse a CBOR-encoded COSE_Key (RFC 8152) supporting ES256 (`kty=2, alg=-7, crv=1`)
 * and Ed25519 (`kty=1, alg=-8, crv=6`) into a canonical SPKI DER public key.
 * @param coseBytes - Raw CBOR COSE_Key bytes.
 * @returns Normalized key material, or `undefined` if unsupported or malformed.
 */
export function parseCosePasskeyPublicKey(coseBytes: Uint8Array): NormalizedPasskeyPublicKey | undefined {
  let decoded: CborDecodeResult
  try {
    decoded = decodeCborItem(Buffer.from(coseBytes.buffer, coseBytes.byteOffset, coseBytes.byteLength), 0, 0)
  } catch (_err) {
    return undefined
  }
  if (!(decoded.value instanceof Map)) return undefined
  const cose = decoded.value
  const kty = cose.get(1)
  const alg = cose.get(3)
  const crv = cose.get(-1)

  try {
    // EC2 P-256 (ES256)
    if (kty === 2 && alg === COSE_ALG_ES256 && crv === 1) {
      const x = cose.get(-2)
      const y = cose.get(-3)
      if (!Buffer.isBuffer(x) || !Buffer.isBuffer(y) || x.byteLength !== 32 || y.byteLength !== 32) {
        return undefined
      }
      const jwk: JsonWebKey = {
        kty: 'EC',
        crv: 'P-256',
        x: x.toString('base64url'),
        y: y.toString('base64url'),
      }
      const keyObject = createPublicKey({ key: jwk, format: 'jwk' })
      const canonicalDer = keyObject.export({ format: 'der', type: 'spki' })
      return {
        publicKeySpkiB64Url: Buffer.from(canonicalDer).toString('base64url'),
        algorithm: COSE_ALG_ES256,
        keyObject,
      }
    }

    // OKP Ed25519 (EdDSA)
    if (kty === 1 && alg === COSE_ALG_EDDSA && crv === 6) {
      const x = cose.get(-2)
      if (!Buffer.isBuffer(x) || x.byteLength !== 32) return undefined
      const jwk: JsonWebKey = {
        kty: 'OKP',
        crv: 'Ed25519',
        x: x.toString('base64url'),
      }
      const keyObject = createPublicKey({ key: jwk, format: 'jwk' })
      const canonicalDer = keyObject.export({ format: 'der', type: 'spki' })
      return {
        publicKeySpkiB64Url: Buffer.from(canonicalDer).toString('base64url'),
        algorithm: COSE_ALG_EDDSA,
        keyObject,
      }
    }
  } catch (_err) {
    return undefined
  }
  return undefined
}

// ============================================================================
// WebAuthn clientDataJSON & authenticatorData Parsing
// ============================================================================

/**
 * Parse and validate base64url-encoded WebAuthn `clientDataJSON`.
 * @param clientDataJsonB64Url - Base64url-encoded UTF-8 JSON bytes.
 * @returns Raw decoded bytes and parsed clientData fields, or `undefined` when malformed.
 */
export function parseClientDataJson(
  clientDataJsonB64Url: string,
): { readonly rawBytes: Buffer; readonly parsed: ParsedClientData } | undefined {
  const rawBytes = decodeBase64Url(clientDataJsonB64Url)
  if (rawBytes === undefined) return undefined
  let obj: unknown
  try {
    obj = JSON.parse(rawBytes.toString('utf8'))
  } catch (_err) {
    return undefined
  }
  if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) return undefined
  const record = obj as Record<string, unknown>
  if (typeof record.type !== 'string' || typeof record.challenge !== 'string' || typeof record.origin !== 'string') {
    return undefined
  }
  if (record.crossOrigin !== undefined && typeof record.crossOrigin !== 'boolean') {
    return undefined
  }
  return {
    rawBytes,
    parsed: {
      type: record.type,
      challenge: record.challenge,
      origin: record.origin,
      ...(record.crossOrigin === undefined ? {} : { crossOrigin: record.crossOrigin }),
    },
  }
}

/**
 * Parse raw WebAuthn `authenticatorData` bytes (and optional attested credential data).
 * @param authDataBytes - Raw `authenticatorData` buffer (`>= 37` bytes).
 * @returns Parsed {@link ParsedAuthenticatorData}, or `undefined` when malformed/truncated.
 */
export function parseAuthenticatorData(authDataBytes: Uint8Array): ParsedAuthenticatorData | undefined {
  const buf = Buffer.from(authDataBytes.buffer, authDataBytes.byteOffset, authDataBytes.byteLength)
  if (buf.byteLength < MIN_AUTH_DATA_BYTES) return undefined

  const rpIdHash = Buffer.from(buf.subarray(0, RP_ID_HASH_BYTES))
  const flags = buf[RP_ID_HASH_BYTES] ?? 0
  const signCount = buf.readUInt32BE(RP_ID_HASH_BYTES + 1)
  const userPresent = (flags & WEBAUTHN_FLAGS.USER_PRESENT) !== 0
  const userVerified = (flags & WEBAUTHN_FLAGS.USER_VERIFIED) !== 0
  const attestedCredentialDataIncluded = (flags & WEBAUTHN_FLAGS.ATTESTED_CREDENTIAL_DATA) !== 0

  let attestedCredentialData: ParsedAttestedCredentialData | undefined
  if (attestedCredentialDataIncluded) {
    let offset = MIN_AUTH_DATA_BYTES
    if (offset + AAGUID_BYTES + 2 > buf.byteLength) return undefined
    const aaguid = Buffer.from(buf.subarray(offset, offset + AAGUID_BYTES))
    offset += AAGUID_BYTES
    const credIdLen = buf.readUInt16BE(offset)
    offset += 2
    if (credIdLen === 0 || offset + credIdLen >= buf.byteLength) return undefined
    const credentialId = Buffer.from(buf.subarray(offset, offset + credIdLen))
    offset += credIdLen
    // Decode the COSE key CBOR item to locate its exact byte boundary.
    let coseDecoded: CborDecodeResult
    try {
      coseDecoded = decodeCborItem(buf, offset, 0)
    } catch (_err) {
      return undefined
    }
    const cosePublicKeyBytes = Buffer.from(buf.subarray(offset, coseDecoded.nextOffset))
    attestedCredentialData = {
      aaguid,
      credentialId,
      credentialIdB64Url: credentialId.toString('base64url'),
      cosePublicKeyBytes,
    }
  }

  return {
    rpIdHash,
    flags,
    userPresent,
    userVerified,
    attestedCredentialDataIncluded,
    signCount,
    ...(attestedCredentialData === undefined ? {} : { attestedCredentialData }),
  }
}

/**
 * Constant-time verify that `rpIdHash` matches `SHA-256(expectedRpId)`.
 * @param rpIdHash - 32-byte `rpIdHash` extracted from `authenticatorData`.
 * @param expectedRpId - Expected Relying Party ID string.
 * @returns `true` only when the 32-byte SHA-256 digests match.
 */
export function verifyRpIdHash(rpIdHash: Uint8Array, expectedRpId: string): boolean {
  if (rpIdHash.byteLength !== RP_ID_HASH_BYTES) return false
  const expected = createHash('sha256').update(expectedRpId, 'utf8').digest()
  return timingSafeEqual(rpIdHash, expected)
}

function verifyClientDataFields(
  parsed: ParsedClientData,
  expectedType: 'webauthn.create' | 'webauthn.get',
  expectedChallenge: PendingPasskeyChallenge,
): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly message: string } {
  if (parsed.type !== expectedType) {
    return { ok: false, code: 'INVALID_CLIENT_DATA_TYPE', message: `Expected clientData type "${expectedType}".` }
  }
  if (parsed.crossOrigin === true) {
    return { ok: false, code: 'CROSS_ORIGIN_REJECTED', message: 'Cross-origin WebAuthn ceremonies are not permitted.' }
  }
  if (!timingSafeEqualStrings(parsed.challenge, expectedChallenge.challenge)) {
    return { ok: false, code: 'CHALLENGE_MISMATCH', message: 'WebAuthn challenge does not match.' }
  }
  const normalizedOrigin = parsed.origin.trim()
  if (!expectedChallenge.expectedOrigins.some(allowed => timingSafeEqualStrings(allowed, normalizedOrigin))) {
    return { ok: false, code: 'ORIGIN_MISMATCH', message: 'WebAuthn origin is not authorized for this host.' }
  }
  return { ok: true }
}

/**
 * Verify a WebAuthn passkey registration response (`webauthn.create`).
 * Accepts either a CBOR `attestationObject` or explicit `authenticatorData` + `publicKeySpki`/`publicKeyCose`.
 * @param input - Client registration response and expected challenge context.
 * @returns Verified credential metadata ready for persistence, or structured failure.
 */
export function verifyPasskeyRegistration(input: VerifyPasskeyRegistrationInput): VerifyPasskeyRegistrationResult {
  const clientData = parseClientDataJson(input.clientDataJSON)
  if (clientData === undefined) {
    return { ok: false, code: 'INVALID_CLIENT_DATA', message: 'Malformed clientDataJSON.' }
  }
  const clientCheck = verifyClientDataFields(clientData.parsed, 'webauthn.create', input.expectedChallenge)
  if (!clientCheck.ok) return clientCheck

  let authDataBytes: Buffer | undefined
  if (typeof input.attestationObject === 'string' && input.attestationObject.trim().length > 0) {
    const attBytes = decodeBase64Url(input.attestationObject)
    if (attBytes === undefined) {
      return { ok: false, code: 'INVALID_ATTESTATION', message: 'Malformed attestationObject base64url.' }
    }
    let decodedAtt: CborDecodeResult
    try {
      decodedAtt = decodeCborItem(attBytes, 0, 0)
    } catch (_err) {
      return { ok: false, code: 'INVALID_ATTESTATION', message: 'Malformed attestationObject CBOR.' }
    }
    if (!(decodedAtt.value instanceof Map)) {
      return { ok: false, code: 'INVALID_ATTESTATION', message: 'attestationObject must be a CBOR map.' }
    }
    const rawAuthData = decodedAtt.value.get('authData')
    if (!Buffer.isBuffer(rawAuthData)) {
      return { ok: false, code: 'INVALID_ATTESTATION', message: 'attestationObject missing authData bytes.' }
    }
    authDataBytes = rawAuthData
  } else if (typeof input.authenticatorData === 'string' && input.authenticatorData.trim().length > 0) {
    authDataBytes = decodeBase64Url(input.authenticatorData)
  }

  if (authDataBytes === undefined) {
    return { ok: false, code: 'MISSING_AUTH_DATA', message: 'attestationObject or authenticatorData is required.' }
  }

  const parsedAuthData = parseAuthenticatorData(authDataBytes)
  if (parsedAuthData === undefined) {
    return { ok: false, code: 'INVALID_AUTH_DATA', message: 'Malformed authenticatorData.' }
  }
  if (!verifyRpIdHash(parsedAuthData.rpIdHash, input.expectedChallenge.rpId)) {
    return { ok: false, code: 'RP_ID_MISMATCH', message: 'Authenticator rpIdHash does not match this host.' }
  }
  if (!parsedAuthData.userPresent) {
    return { ok: false, code: 'USER_NOT_PRESENT', message: 'Authenticator did not assert user presence.' }
  }
  if (input.requireUserVerification === true && !parsedAuthData.userVerified) {
    return { ok: false, code: 'USER_NOT_VERIFIED', message: 'Authenticator did not assert user verification.' }
  }

  let normalizedKey: NormalizedPasskeyPublicKey | undefined
  if (parsedAuthData.attestedCredentialData !== undefined) {
    normalizedKey = parseCosePasskeyPublicKey(parsedAuthData.attestedCredentialData.cosePublicKeyBytes)
  }
  if (normalizedKey === undefined && typeof input.publicKeyCose === 'string') {
    const coseBuf = decodeBase64Url(input.publicKeyCose)
    if (coseBuf !== undefined) normalizedKey = parseCosePasskeyPublicKey(coseBuf)
  }
  if (normalizedKey === undefined && typeof input.publicKeySpki === 'string') {
    const spkiBuf = decodeBase64Url(input.publicKeySpki)
    if (spkiBuf !== undefined) normalizedKey = parseSpkiPasskeyPublicKey(spkiBuf, input.publicKeyAlgorithm)
  }

  if (normalizedKey === undefined) {
    return {
      ok: false,
      code: 'UNSUPPORTED_PUBLIC_KEY',
      message: 'Passkey public key must be ES256 (P-256) or Ed25519 in COSE or SPKI format.',
    }
  }

  const attestedCredId = parsedAuthData.attestedCredentialData?.credentialIdB64Url
  const suppliedCredId = typeof input.credentialId === 'string' && input.credentialId.trim().length > 0
    ? input.credentialId.trim().replace(/=+$/u, '')
    : undefined
  if (suppliedCredId !== undefined && !BASE64URL_RE.test(suppliedCredId)) {
    return { ok: false, code: 'INVALID_CREDENTIAL_ID', message: 'Credential ID must be valid base64url.' }
  }
  if (attestedCredId !== undefined && suppliedCredId !== undefined && attestedCredId !== suppliedCredId) {
    return { ok: false, code: 'CREDENTIAL_ID_MISMATCH', message: 'Supplied credential ID does not match attested credential data.' }
  }
  const credentialId = attestedCredId ?? suppliedCredId
  if (credentialId === undefined || credentialId.length === 0 || credentialId.length > 1024) {
    return { ok: false, code: 'INVALID_CREDENTIAL_ID', message: 'A valid passkey credential ID is required.' }
  }

  return {
    ok: true,
    credentialId,
    publicKeySpki: normalizedKey.publicKeySpkiB64Url,
    algorithm: normalizedKey.algorithm,
    signCount: parsedAuthData.signCount,
    transports: sanitizePasskeyTransports(input.transports),
  }
}

/**
 * Verify a WebAuthn passkey login assertion (`webauthn.get`):
 * validates `clientDataJSON`, `rpIdHash`, `UP`/`UV` flags, monotonic `signCount`,
 * and cryptographic ES256 (P-256) or Ed25519 signature over `authenticatorData || SHA-256(clientDataJSON)`.
 * @param input - Client assertion response and stored credential state.
 * @returns Verified assertion outcome with new `signCount`, or structured failure.
 */
export function verifyPasskeyAssertion(input: VerifyPasskeyAssertionInput): VerifyPasskeyAssertionResult {
  const clientData = parseClientDataJson(input.clientDataJSON)
  if (clientData === undefined) {
    return { ok: false, code: 'INVALID_CLIENT_DATA', message: 'Malformed clientDataJSON.' }
  }
  const clientCheck = verifyClientDataFields(clientData.parsed, 'webauthn.get', input.expectedChallenge)
  if (!clientCheck.ok) return clientCheck

  const authDataBytes = decodeBase64Url(input.authenticatorData)
  if (authDataBytes === undefined) {
    return { ok: false, code: 'INVALID_AUTH_DATA', message: 'Malformed authenticatorData base64url.' }
  }
  const parsedAuthData = parseAuthenticatorData(authDataBytes)
  if (parsedAuthData === undefined) {
    return { ok: false, code: 'INVALID_AUTH_DATA', message: 'Malformed authenticatorData.' }
  }
  if (!verifyRpIdHash(parsedAuthData.rpIdHash, input.expectedChallenge.rpId)) {
    return { ok: false, code: 'RP_ID_MISMATCH', message: 'Authenticator rpIdHash does not match this host.' }
  }
  if (!parsedAuthData.userPresent) {
    return { ok: false, code: 'USER_NOT_PRESENT', message: 'Authenticator did not assert user presence.' }
  }
  if (input.requireUserVerification === true && !parsedAuthData.userVerified) {
    return { ok: false, code: 'USER_NOT_VERIFIED', message: 'Authenticator did not assert user verification.' }
  }

  // WebAuthn Level 2 §7.2 step 17: if either counter is non-zero, new signCount must strictly increase.
  if ((input.storedSignCount > 0 || parsedAuthData.signCount > 0) && parsedAuthData.signCount <= input.storedSignCount) {
    return {
      ok: false,
      code: 'PASSKEY_SIGN_COUNT_INVALID',
      message: 'Passkey signature counter did not advance monotonically.',
    }
  }

  const sigBytes = decodeBase64Url(input.signature)
  if (sigBytes === undefined) {
    return { ok: false, code: 'INVALID_SIGNATURE', message: 'Malformed passkey signature encoding.' }
  }
  const spkiBytes = decodeBase64Url(input.storedPublicKeySpki)
  if (spkiBytes === undefined) {
    return { ok: false, code: 'INVALID_STORED_KEY', message: 'Stored passkey public key is corrupted.' }
  }
  const key = parseSpkiPasskeyPublicKey(spkiBytes, input.storedAlgorithm)
  if (key === undefined) {
    return { ok: false, code: 'INVALID_STORED_KEY', message: 'Stored passkey public key failed validation.' }
  }

  const clientDataHash = createHash('sha256').update(clientData.rawBytes).digest()
  const signedPayload = Buffer.concat([authDataBytes, clientDataHash])

  let signatureValid = false
  try {
    if (key.algorithm === COSE_ALG_ES256) {
      signatureValid = verify('sha256', signedPayload, { key: key.keyObject, dsaEncoding: 'der' }, sigBytes)
    } else {
      signatureValid = verify(null, signedPayload, key.keyObject, sigBytes)
    }
  } catch (_err) {
    signatureValid = false
  }

  if (!signatureValid) {
    return { ok: false, code: 'INVALID_PASSKEY_SIGNATURE', message: 'Passkey cryptographic signature verification failed.' }
  }

  return {
    ok: true,
    newSignCount: parsedAuthData.signCount,
    userVerified: parsedAuthData.userVerified,
  }
}

// ============================================================================
// Single-Use TTL Passkey Challenge Store & Option Builders
// ============================================================================

/**
 * Bounded, TTL-enforced, single-use challenge store defending WebAuthn registration
 * and login ceremonies against replay and memory exhaustion.
 */
export class PasskeyChallengeStore {
  private readonly entries = new Map<string, PendingPasskeyChallenge>()

  /**
   * @param ttlMs - Challenge lifetime in milliseconds (defaults to 5 minutes).
   * @param maxEntries - Maximum retained concurrent challenges (defaults to 2048).
   */
  constructor(
    readonly ttlMs: number = DEFAULT_PASSKEY_CHALLENGE_TTL_MS,
    readonly maxEntries: number = DEFAULT_PASSKEY_MAX_CHALLENGES,
  ) {}

  /**
   * Issue and store a fresh 256-bit single-use WebAuthn challenge.
   * @param input - Ceremony metadata bound to the issued challenge.
   * @returns Persisted {@link PendingPasskeyChallenge}.
   */
  create(input: {
    readonly purpose: PasskeyChallengePurpose
    readonly rpId: string
    readonly expectedOrigins: readonly string[]
    readonly username?: string
    readonly sessionId?: string
    readonly authEpoch?: number
    readonly nowMs?: number
  }): PendingPasskeyChallenge {
    const now = input.nowMs ?? Date.now()
    this.prune(now)
    if (this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value
      if (oldestKey !== undefined) this.entries.delete(oldestKey)
    }
    const challenge = randomBytes(CHALLENGE_BYTES).toString('base64url')
    const entry: PendingPasskeyChallenge = {
      challenge,
      purpose: input.purpose,
      rpId: input.rpId,
      expectedOrigins: [...input.expectedOrigins],
      ...(input.username === undefined ? {} : { username: input.username }),
      ...(input.sessionId === undefined ? {} : { sessionId: input.sessionId }),
      ...(input.authEpoch === undefined ? {} : { authEpoch: input.authEpoch }),
      expiresAt: now + this.ttlMs,
    }
    this.entries.set(challenge, entry)
    return entry
  }

  /**
   * Atomically look up and burn a single-use challenge so it can never be replayed.
   * @param challenge - Candidate challenge string from `clientDataJSON`.
   * @param expectedPurpose - Expected ceremony purpose (`register` or `login`).
   * @param nowMs - Optional reference timestamp.
   * @returns The consumed challenge, or `undefined` if unknown, expired, or wrong purpose.
   */
  consume(
    challenge: string,
    expectedPurpose: PasskeyChallengePurpose,
    nowMs = Date.now(),
  ): PendingPasskeyChallenge | undefined {
    const entry = this.entries.get(challenge)
    if (entry === undefined) return undefined
    // Delete unconditionally before returning to guarantee strict single-use semantics.
    this.entries.delete(challenge)
    if (entry.expiresAt <= nowMs || entry.purpose !== expectedPurpose) return undefined
    return entry
  }

  /**
   * Remove all pending challenges belonging to a specific user (e.g. on `authEpoch` bump).
   * @param username - Account username whose pending ceremonies should be invalidated.
   */
  clearForUser(username: string): void {
    for (const [key, entry] of this.entries) {
      if (entry.username === username) this.entries.delete(key)
    }
  }

  /**
   * Remove all pending registration challenges bound to a revoked session.
   * @param sessionId - Revoked public session identifier.
   */
  clearForSession(sessionId: string): void {
    for (const [key, entry] of this.entries) {
      if (entry.sessionId === sessionId) this.entries.delete(key)
    }
  }

  /**
   * Prune all expired challenges.
   * @param nowMs - Optional reference timestamp.
   */
  prune(nowMs = Date.now()): void {
    for (const [key, entry] of this.entries) {
      if (entry.expiresAt <= nowMs) this.entries.delete(key)
    }
  }

  /** Clear every pending challenge on shutdown. */
  clearAll(): void {
    this.entries.clear()
  }
}

/**
 * Build standard WebAuthn `PublicKeyCredentialCreationOptions` JSON for passkey registration.
 * @param input - Challenge, RP metadata, user identity, and existing credentials to exclude.
 * @returns JSON-serializable {@link PasskeyRegistrationOptionsResponse}.
 */
export function buildPasskeyRegistrationOptions(input: {
  readonly challenge: PendingPasskeyChallenge
  readonly rpName: string
  readonly username: string
  readonly excludeCredentials: readonly PasskeyCredentialDescriptor[]
  readonly authenticatorAttachment?: 'platform' | 'cross-platform'
}): PasskeyRegistrationOptionsResponse {
  const userId = Buffer.from(`dsh-user:${input.username}`, 'utf8').toString('base64url')
  return {
    challenge: input.challenge.challenge,
    rp: {
      id: input.challenge.rpId,
      name: input.rpName,
    },
    user: {
      id: userId,
      name: input.username,
      displayName: input.username,
    },
    pubKeyCredParams: [
      { type: 'public-key', alg: COSE_ALG_ES256 },
      { type: 'public-key', alg: COSE_ALG_EDDSA },
    ],
    timeout: Math.max(1000, input.challenge.expiresAt - Date.now()),
    attestation: 'none',
    excludeCredentials: input.excludeCredentials,
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'preferred',
      ...(input.authenticatorAttachment === undefined ? {} : { authenticatorAttachment: input.authenticatorAttachment }),
    },
    expiresAt: input.challenge.expiresAt,
  }
}

/**
 * Build standard WebAuthn `PublicKeyCredentialRequestOptions` JSON for passkey login.
 * @param input - Challenge and optional allowed credentials list.
 * @returns JSON-serializable {@link PasskeyLoginOptionsResponse}.
 */
export function buildPasskeyLoginOptions(input: {
  readonly challenge: PendingPasskeyChallenge
  readonly allowCredentials: readonly PasskeyCredentialDescriptor[]
}): PasskeyLoginOptionsResponse {
  return {
    challenge: input.challenge.challenge,
    rpId: input.challenge.rpId,
    timeout: Math.max(1000, input.challenge.expiresAt - Date.now()),
    userVerification: 'preferred',
    allowCredentials: input.allowCredentials,
    expiresAt: input.challenge.expiresAt,
  }
}
