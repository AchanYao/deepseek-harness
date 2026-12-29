/**
 * Pure Node.js (`node:crypto`) cryptographic runtime for DSH Cloud Hub and paired `dshd` daemons:
 * - Ed25519 & X25519 key generation, raw 32-byte ASN.1 SPKI/PKCS8 conversion, signing, and verification
 * - Self-describing pairing token issuance, SSRF origin guard, offline Ed25519 verification,
 *   anti-race `claimMac`, and constant-time SHA-256 credential verifier helpers
 * - Domain-separated 64-bit 4x4 uppercase hex SAS fingerprint derivation
 * - Real `Noise_NK_25519_ChaChaPoly_SHA256` handshake and directional AEAD transport cipher
 * - Deterministic `canonicalJson` and Ed25519-signed `ExecutionPolicyEnvelope` / `DirectAttachTicket`
 * - Relay bearer token and stateless `rt-*` preimage authorization helpers
 *
 * @module @deepseek-ai/dsh-daemon-protocol/crypto
 */

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  randomBytes,
  sign,
  timingSafeEqual,
  verify,
  type KeyObject,
} from 'node:crypto'
import { brandString } from '@deepseek-ai/dsh-brand'
import type {
  DirectAttachTicket,
  DirectAttachTicketPayload,
  ExecutionPolicyEnvelope,
  ExecutionPolicyPayload,
} from './execution-world.ts'
import {
  CLAIM_MAC_DOMAIN,
  PAIRING_TOKEN_PREFIXES,
  PAIRING_TOKEN_TTL_MS,
  formatSasShortCode,
  isValidHubId,
  isValidPairingTokenId,
  type CredentialVerifierHash,
  type DaemonPermission,
  type DirectTailscaleHint,
  type HubId,
  type PairingRelayBootstrap,
  type PairingTokenId,
} from './pairing.ts'
import {
  NOISE_PROTOCOL_NAME,
  RELAY_PREIMAGE_PREFIX,
  RELAY_ROUTE_DOMAIN,
  isValidMachineId,
  parseRelayBearerPreimage,
  type Ed25519PublicKeyB64,
  type Ed25519SignatureB64Url,
  type MachineId,
  type RouteAuthV1,
  type RouteId,
  type Sha256Hex,
  type X25519PublicKeyB64,
} from './transport.ts'

// RFC 8410 ASN.1 DER prefixes for 32-byte raw Ed25519 / X25519 keys.
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex')
const X25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex')

const RAW_KEY_BYTES = 32
const ED25519_SIG_BYTES = 64
const AEAD_TAG_BYTES = 16
const NOISE_NONCE_BYTES = 12
const MAX_NOISE_NONCE = 0xffff_ffff_ffff_ffffn

const HEX_64_RE = /^[0-9a-fA-F]{64}$/u
const HEX_EVEN_RE = /^(?:[0-9a-fA-F]{2})+$/u
const B64URL_RE = /^[A-Za-z0-9_-]+$/u
const URL_IN_TOKEN_RE = /^(?:https?|wss?):\/\/|[?&#]token=/iu
const WHITESPACE_RE = /\s/u

const EXECUTION_POLICY_SIGN_DOMAIN = 'dsh-execution-policy-v1\0'
const DIRECT_ATTACH_TICKET_SIGN_DOMAIN = 'dsh-direct-attach-ticket-v1\0'

/** Domain separator used by {@link derivePairingSas} for pairing SAS derivation. */
export const PAIRING_SAS_DOMAIN = 'dsh-pairing-sas-v1' as const

/** Alternative self-describing prefix accepted for 5-minute ephemeral sandbox tokens. */
export const EPHEMERAL_TOKEN_ALIAS_PREFIX = 'dsh_ephemeral_v1_' as const

/** Default TTL (30 days) for headless CI API key pairing tokens (`dsh_ak_v1_`). */
export const HEADLESS_CI_DEFAULT_TTL_MS = 2_592_000_000 as const

const DEFAULT_PERMISSION_CEILING: readonly DaemonPermission[] = [
  'fs.read',
  'fs.write',
  'subprocess.exec',
  'sandbox.run',
  'git.read',
  'git.write',
  'worktree.manage',
  'pty.attach',
  'lsp.run',
  'mcp.stdio',
  'ptc.eval',
  'jobs.manage',
  'acp.run',
]

const BLOCKED_METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.internal',
  'instance-data',
])

const BASE32_LOWER_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567'

/** Generated Ed25519 signing/identity keypair. */
export interface Ed25519KeyPair {
  /** Lowercase 64-character hex encoding of the raw 32-byte Ed25519 public key. */
  readonly publicKeyHex: string
  /** PKCS#8 PEM-encoded Ed25519 private key. */
  readonly privateKeyPem: string
  /** ASN.1 SPKI DER-encoded Ed25519 public key (44 bytes). */
  readonly publicKeySpkiDer: Buffer
}

/** Generated X25519 Diffie-Hellman keypair for `Noise_NK`. */
export interface X25519KeyPair {
  /** Lowercase 64-character hex encoding of the raw 32-byte X25519 public key. */
  readonly publicKeyHex: string
  /** PKCS#8 DER-encoded X25519 private key. */
  readonly privateKeyDer: Buffer
}

/** Options controlling {@link assertSafeHubOrigin} SSRF validation. */
export interface SafeHubOriginOptions {
  /** Allow loopback targets (`localhost`, `127.0.0.0/8`, `::1`), including plain HTTP/WS for local E2E (default `true`). */
  readonly allowLoopback?: boolean
  /** Allow Tailscale CGNAT (`100.64.0.0/10`) and Tailscale ULA IPv6 (`fd7a:115c:a1e0::/48`) (default `true`). */
  readonly allowTailscale?: boolean
  /** Allow RFC1918 private LAN ranges (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`) (default `false`). */
  readonly allowPrivateLan?: boolean
  /** Optional authoritative expected Hub URL; when provided, hostname, effective port, and TLS tier must match. */
  readonly expectedOrigin?: string
}

/** Signed pairing token payload common fields (allows loopback/Tailscale HTTP URLs for local E2E). */
export interface SignedPairingTokenBase {
  /** Protocol schema version. */
  readonly v: 1
  /** Unique token identifier (`jtk_<hex>`). */
  readonly tokenId: PairingTokenId
  /** Issuance timestamp in Unix milliseconds. */
  readonly issuedAtMs: number
  /** Hard expiration timestamp in Unix milliseconds. */
  readonly expiresAtMs: number
  /** Authoritative Hub identifier (`hub_<id>`). */
  readonly hubId: HubId
  /** Authoritative Hub origin URL validated by {@link assertSafeHubOrigin}. */
  readonly hubUrl: string
  /** Pinned Hub X25519 static public key (base64, 32 bytes). */
  readonly hubNoiseStaticPubB64: X25519PublicKeyB64
  /** Pinned Hub Ed25519 verification key (base64, 32 bytes). */
  readonly hubVerifyEd25519PubB64: Ed25519PublicKeyB64
  /** Optional Tailscale direct bootstrap hint. */
  readonly directTailscaleHint?: DirectTailscaleHint
  /** Optional stateless `dsh-relay` bootstrap parameters. */
  readonly relay?: PairingRelayBootstrap
  /** Optional suggested machine display label. */
  readonly suggestedName?: string
  /** Default tags assigned to the machine upon registration. */
  readonly defaultTags: readonly string[]
  /** Maximum permission ceiling granted to this machine. */
  readonly permissionCeiling: readonly DaemonPermission[]
  /** Transient credential secret carried inside the signed token for Hub verifier proof (never stored plaintext by Hub). */
  readonly credentialSecret?: string
}

/** Signed payload for a 30-minute single-use persistent pairing token (`dsh_pair_v1_`). */
export interface SignedPersistentPairingPayload extends SignedPairingTokenBase {
  /** Discriminator for persistent interactive pairing. */
  readonly kind: 'persistent'
  /** Persistent pairing tokens are strictly single-use. */
  readonly singleUse: true
  /** Whether terminal + Web UI SAS confirmation is required. */
  readonly requireTerminalFingerprintConfirm: boolean
}

/** Signed payload for a 5-minute single-use ephemeral sandbox join token (`dshj_v1_` / `dsh_ephemeral_v1_`). */
export interface SignedEphemeralPairingPayload extends SignedPairingTokenBase {
  /** Discriminator for ephemeral sandbox join. */
  readonly kind: 'ephemeral'
  /** Ephemeral join tokens are strictly single-use. */
  readonly singleUse: true
  /** Ephemeral sandboxes join non-interactively without SAS prompt. */
  readonly requireTerminalFingerprintConfirm: false
  /** Preallocated Hub `MachineId` bound to this ephemeral instance. */
  readonly preallocatedMachineId: MachineId
  /** Monotonic destroy fence epoch preventing post-destroy late joins. */
  readonly destroyEpoch: number
}

/** Signed payload for a reusable headless CI automation token (`dsh_ak_v1_`). */
export interface SignedHeadlessCiPairingPayload extends SignedPairingTokenBase {
  /** Discriminator for headless CI automation key. */
  readonly kind: 'headless_ci'
  /** Headless CI keys may register multiple machines within expiry. */
  readonly singleUse: false
  /** Headless CI joins non-interactively without SAS prompt. */
  readonly requireTerminalFingerprintConfirm: false
  /** Stable key identifier for audit and revocation (`dak_<id>`). */
  readonly keyId: `dak_${string}`
  /** Allowed tag set this CI key may attach to spawned machines. */
  readonly allowedTags: readonly string[]
  /** Whether re-joining with an existing machine label replaces the prior registration. */
  readonly replaceExisting: boolean
}

/** Discriminated union of all signed pairing token payloads produced and verified by `crypto.ts`. */
export type SignedPairingTokenPayload =
  | SignedPersistentPairingPayload
  | SignedEphemeralPairingPayload
  | SignedHeadlessCiPairingPayload

/** Common fields accepted by {@link issuePairingToken}. */
export interface IssuePairingTokenBaseInput {
  /** Authoritative Cloud Hub identifier (`hub_<id>`). */
  readonly hubId: string
  /** Authoritative Hub origin URL validated by {@link assertSafeHubOrigin}. */
  readonly hubUrl: string
  /** Hub static X25519 public key as 64-char hex (alternative to `hubNoiseStaticPubB64`). */
  readonly hubNoiseStaticPubHex?: string
  /** Hub static X25519 public key as base64 (alternative to `hubNoiseStaticPubHex`). */
  readonly hubNoiseStaticPubB64?: string
  /** Optional explicit token identifier (`jtk_<hex>`); auto-generated when omitted. */
  readonly tokenId?: string
  /** Optional issuance timestamp in Unix milliseconds (defaults to `Date.now()`). */
  readonly nowMs?: number
  /** Optional TTL in milliseconds (defaults to 30m persistent, 5m ephemeral, 30d CI). */
  readonly ttlMs?: number
  /** Optional Tailscale direct bootstrap hint. */
  readonly directTailscaleHint?: DirectTailscaleHint
  /** Optional stateless `dsh-relay` bootstrap parameters. */
  readonly relay?: PairingRelayBootstrap
  /** Optional suggested machine display label. */
  readonly suggestedName?: string
  /** Optional default machine tags. */
  readonly defaultTags?: readonly string[]
  /** Optional permission ceiling (defaults to full non-GUI execution permissions). */
  readonly permissionCeiling?: readonly DaemonPermission[]
  /** Optional SSRF origin guard overrides. */
  readonly originOptions?: SafeHubOriginOptions
}

/** Input union accepted by {@link issuePairingToken}. */
export type IssuePairingTokenInput =
  | (IssuePairingTokenBaseInput & {
    readonly kind: 'persistent'
    readonly requireTerminalFingerprintConfirm?: boolean
  })
  | (IssuePairingTokenBaseInput & {
    readonly kind: 'ephemeral'
    readonly preallocatedMachineId: string
    readonly destroyEpoch: number
    readonly ephemeralPrefix?: typeof PAIRING_TOKEN_PREFIXES.EPHEMERAL_JOIN | typeof EPHEMERAL_TOKEN_ALIAS_PREFIX
  })
  | (IssuePairingTokenBaseInput & {
    readonly kind: 'headless_ci'
    readonly keyId?: `dak_${string}`
    readonly allowedTags?: readonly string[]
    readonly replaceExisting?: boolean
  })

/** Result returned by {@link issuePairingToken}. */
export interface IssuedPairingToken {
  /** Complete self-describing signed token string (`<prefix><payloadB64Url>.<sigB64Url>`). */
  readonly token: string
  /** Unique token identifier (`jtk_<hex>`). */
  readonly tokenId: PairingTokenId
  /** Canonical signed payload embedded in the token. */
  readonly payload: SignedPairingTokenPayload
  /** Plaintext credential secret delivered inside the token (Hub MUST NOT persist this). */
  readonly credentialSecret: string
  /** SHA-256 hex verifier hash persisted by Hub for `timingSafeEqual` verification. */
  readonly credentialVerifier: CredentialVerifierHash
}

/** Options accepted by {@link parseAndVerifyPairingTokenOffline}. */
export interface VerifyPairingTokenOfflineOptions {
  /** Reference Unix timestamp in milliseconds for expiry verification (defaults to `Date.now()`). */
  readonly nowMs?: number
  /** Optional SSRF origin guard overrides. */
  readonly originOptions?: SafeHubOriginOptions
}

/** Rejection reasons emitted by {@link parseAndVerifyPairingTokenOffline}. */
export type OfflinePairingTokenRejectReason =
  | 'empty_token'
  | 'token_in_url_forbidden'
  | 'whitespace_forbidden'
  | 'unknown_prefix'
  | 'malformed_encoding'
  | 'malformed_payload'
  | 'unsupported_version'
  | 'ssrf_origin_rejected'
  | 'hub_key_mismatch'
  | 'invalid_signature'
  | 'expired'

/** Discriminated result returned by {@link parseAndVerifyPairingTokenOffline}. */
export type OfflinePairingTokenVerifyResult =
  | {
    readonly ok: true
    readonly kind: SignedPairingTokenPayload['kind']
    readonly prefix: string
    readonly payload: SignedPairingTokenPayload
    readonly signatureB64Url: Ed25519SignatureB64Url
    readonly hubEd25519PubHex: string
    readonly hubNoiseStaticPubHex: string
    readonly hubOrigin: string
    readonly credentialSecret?: string
  }
  | {
    readonly ok: false
    readonly reason: OfflinePairingTokenRejectReason
    readonly message: string
  }

/** Structured fields bound into an anti-race pairing `claimMac`. */
export interface ClaimMacInput {
  /** Pairing token identifier being claimed (`jtk_<hex>`). */
  readonly tokenId: string
  /** Claiming machine identifier (`mch_<id>`). */
  readonly machineId: string
  /** Claiming daemon raw 32-byte Ed25519 public key (64 hex chars). */
  readonly daemonPubHex: string
  /** Per-attempt CSPRNG nonce string. */
  readonly nonce: string
}

/** Structured inputs bound into {@link derivePairingSas}. */
export interface DerivePairingSasInput {
  /** Authoritative Hub identifier (`hub_<id>`). */
  readonly hubId: string
  /** Pairing token identifier (`jtk_<hex>`). */
  readonly tokenId: string
  /** Machine identifier (`mch_<id>`). */
  readonly machineId: string
  /** Daemon raw 32-byte Ed25519 public key (64 hex chars). */
  readonly daemonPubHex: string
  /** `Noise_NK` handshake transcript hash (64 hex chars). */
  readonly noiseHandshakeHashHex: string
}

/** Derived terminal + Web UI pairing SAS fingerprint. */
export interface DerivedPairingSas {
  /** 64-bit 4x4 uppercase hex short code (e.g. `A91F-44C0-7B3E-91D2`). */
  readonly shortCode: string
  /** Full 64-character lowercase SHA-256 hex digest. */
  readonly fullSha256: Sha256Hex
  /** Alias matching {@link SasFingerprintDisplay.fullSha256Hex}. */
  readonly fullSha256Hex: Sha256Hex
  /** Default UI display presentation mode. */
  readonly displayDefault: 'short_code_64bit_4x4'
}

/** Established directional AEAD transport session produced by `Noise_NK_25519_ChaChaPoly_SHA256`. */
export interface NoiseTransportSession {
  /** Final 32-byte handshake transcript hash `h` (64 lowercase hex chars). */
  readonly handshakeHashHex: Sha256Hex
  /** Encrypt a transport message with the monotonic outbound nonce and optional AAD. */
  encrypt(plaintext: Uint8Array, aad?: Uint8Array): Uint8Array
  /** Decrypt and authenticate a transport message with the monotonic inbound nonce and optional AAD. */
  decrypt(ciphertext: Uint8Array, aad?: Uint8Array): Uint8Array
  /** Return the next outbound AEAD nonce counter. */
  getSendNonce(): bigint
  /** Return the next inbound AEAD nonce counter. */
  getRecvNonce(): bigint
}

/** Options accepted by {@link createNoiseNKInitiator}. */
export interface NoiseNKInitiatorOptions {
  /** Responder's pinned static X25519 public key (64 hex chars). */
  readonly responderStaticPubHex: string
  /** Optional Noise handshake prologue bound into `h` before pre-messages. */
  readonly prologue?: Uint8Array | string
}

/** Completed handshake step returned by initiator `readMessage2`. */
export interface NoiseInitiatorReadMessage2Result {
  /** Decrypted message-2 handshake payload. */
  readonly payload: Uint8Array
  /** Established directional transport cipher session. */
  readonly session: NoiseTransportSession
  /** Final handshake transcript hash `h` (64 lowercase hex chars). */
  readonly handshakeHashHex: Sha256Hex
}

/** Stateful `Noise_NK_25519_ChaChaPoly_SHA256` initiator handshake handle. */
export interface NoiseNKInitiator {
  /** Write Noise_NK message 1 (`-> e, es`) optionally carrying an encrypted payload. */
  writeMessage1(payload?: Uint8Array): Uint8Array
  /** Process Noise_NK message 2 (`<- e, ee`) and establish the directional transport session. */
  readMessage2(msg2: Uint8Array): NoiseInitiatorReadMessage2Result
}

/** Options accepted by {@link createNoiseNKResponder}. */
export interface NoiseNKResponderOptions {
  /** Responder's PKCS#8 DER-encoded static X25519 private key. */
  readonly staticPrivateKeyDer: Uint8Array
  /** Responder's raw 32-byte static X25519 public key (64 hex chars). */
  readonly staticPublicKeyHex: string
  /** Optional Noise handshake prologue bound into `h` before pre-messages. */
  readonly prologue?: Uint8Array | string
}

/** Completed handshake step returned by responder `writeMessage2`. */
export interface NoiseResponderWriteMessage2Result {
  /** Wire bytes of Noise_NK message 2 (`<- e, ee`). */
  readonly message: Uint8Array
  /** Established directional transport cipher session. */
  readonly session: NoiseTransportSession
  /** Final handshake transcript hash `h` (64 lowercase hex chars). */
  readonly handshakeHashHex: Sha256Hex
}

/** Stateful `Noise_NK_25519_ChaChaPoly_SHA256` responder handshake handle. */
export interface NoiseNKResponder {
  /** Process Noise_NK message 1 (`-> e, es`) and decrypt its payload. */
  readMessage1(msg1: Uint8Array): { readonly payload: Uint8Array }
  /** Write Noise_NK message 2 (`<- e, ee`) and establish the directional transport session. */
  writeMessage2(payload?: Uint8Array): NoiseResponderWriteMessage2Result
}

/** Verification outcome returned by {@link verifyExecutionPolicyEnvelope}. */
export type PolicyEnvelopeVerifyResult =
  | { readonly ok: true; readonly payload: ExecutionPolicyPayload }
  | {
    readonly ok: false
    readonly reason: 'invalid_signature' | 'signer_mismatch' | 'expired' | 'malformed_payload'
    readonly message: string
  }

/** Verification outcome returned by {@link verifyDirectAttachTicket}. */
export type DirectAttachTicketVerifyResult =
  | { readonly ok: true; readonly payload: DirectAttachTicketPayload }
  | {
    readonly ok: false
    readonly reason: 'invalid_signature' | 'expired' | 'malformed_payload'
    readonly message: string
  }

/** Generated relay bearer token and its Hub/Relay-stored SHA-256 verifier hash. */
export interface RelayTokenBundle {
  /** Bearer token string (`rt-...`). */
  readonly token: `rt-${string}`
  /** Associated relay route identifier. */
  readonly routeId: string
  /** SHA-256 verifier hash of `token` for constant-time admission checks. */
  readonly verifierHash: Sha256Hex
}

function toBuffer(data: Uint8Array | string): Buffer {
  if (typeof data === 'string') return Buffer.from(data, 'utf8')
  return Buffer.from(data.buffer, data.byteOffset, data.byteLength)
}

function assertRawKeyHex(hex: string, label: string): Buffer {
  if (!HEX_64_RE.test(hex)) {
    throw new RangeError(`${label} must be a 64-character hexadecimal 32-byte key.`)
  }
  return Buffer.from(hex, 'hex')
}

function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0
  for (const byte of bytes) acc |= byte
  return acc === 0
}

function encodeLengthPrefixedUtf8(value: string): Buffer {
  const bytes = Buffer.from(value, 'utf8')
  const header = Buffer.allocUnsafe(4)
  header.writeUInt32BE(bytes.byteLength, 0)
  return Buffer.concat([header, bytes])
}

/**
 * Compute a lowercase 64-character hexadecimal SHA-256 digest.
 * @param data - Input bytes or UTF-8 string.
 * @returns Branded lowercase `Sha256Hex` digest.
 */
export function sha256Hex(data: Uint8Array | string): Sha256Hex {
  const digest = createHash('sha256').update(toBuffer(data)).digest('hex')
  return brandString<Sha256Hex>(digest)
}

/**
 * Constant-time comparison of two hexadecimal strings using `node:crypto.timingSafeEqual`.
 * Returns `false` if either input is not valid even-length hex or byte lengths differ.
 * @param a - First hex string.
 * @param b - Second hex string.
 * @returns `true` only when both inputs decode to identical byte sequences.
 */
export function timingSafeEqualHex(a: string, b: string): boolean {
  if (!HEX_EVEN_RE.test(a) || !HEX_EVEN_RE.test(b)) return false
  const bufA = Buffer.from(a, 'hex')
  const bufB = Buffer.from(b, 'hex')
  if (bufA.byteLength !== bufB.byteLength) return false
  return timingSafeEqual(bufA, bufB)
}

/**
 * Compute a lowercase 64-character hexadecimal HMAC-SHA256 authentication tag.
 * @param key - HMAC secret key bytes or UTF-8 string.
 * @param data - Authenticated payload bytes or UTF-8 string.
 * @returns Branded lowercase `Sha256Hex` MAC tag.
 */
export function hmacSha256Hex(key: Uint8Array | string, data: Uint8Array | string): Sha256Hex {
  const digest = createHmac('sha256', toBuffer(key)).update(toBuffer(data)).digest('hex')
  return brandString<Sha256Hex>(digest)
}

/**
 * Convert a raw 32-byte Ed25519 public key (64 hex chars) into a Node `KeyObject` via ASN.1 SPKI framing.
 * @param publicKeyHex - 64-character hexadecimal Ed25519 public key.
 * @returns Node `KeyObject` suitable for `node:crypto.verify`.
 */
export function ed25519PublicKeyFromHex(publicKeyHex: string): KeyObject {
  const raw = assertRawKeyHex(publicKeyHex, 'Ed25519 public key')
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  })
}

/**
 * Extract the raw 32-byte Ed25519 public key (64 lowercase hex chars) from a Node `KeyObject`.
 * @param publicKey - Node Ed25519 public `KeyObject`.
 * @returns Lowercase 64-character hexadecimal public key.
 */
export function ed25519PublicKeyToHex(publicKey: KeyObject): string {
  const der = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }))
  if (der.byteLength !== ED25519_SPKI_PREFIX.byteLength + RAW_KEY_BYTES
    || !der.subarray(0, ED25519_SPKI_PREFIX.byteLength).equals(ED25519_SPKI_PREFIX)) {
    throw new TypeError('KeyObject is not a valid Ed25519 SPKI public key.')
  }
  return der.subarray(ED25519_SPKI_PREFIX.byteLength).toString('hex')
}

/**
 * Convert a 64-char hex Ed25519 public key to branded standard base64 (`Ed25519PublicKeyB64`).
 * @param publicKeyHex - 64-character hexadecimal Ed25519 public key.
 * @returns Branded `Ed25519PublicKeyB64`.
 */
export function ed25519PublicKeyHexToB64(publicKeyHex: string): Ed25519PublicKeyB64 {
  const raw = assertRawKeyHex(publicKeyHex, 'Ed25519 public key')
  return brandString<Ed25519PublicKeyB64>(raw.toString('base64'))
}

/**
 * Convert a base64-encoded 32-byte Ed25519 public key into 64 lowercase hex chars.
 * @param publicKeyB64 - Base64-encoded 32-byte Ed25519 public key.
 * @returns Lowercase 64-character hexadecimal public key.
 */
export function ed25519PublicKeyB64ToHex(publicKeyB64: string): string {
  const raw = Buffer.from(publicKeyB64, 'base64')
  if (raw.byteLength !== RAW_KEY_BYTES) {
    throw new RangeError(`Ed25519 base64 public key must decode to 32 bytes, received ${raw.byteLength}.`)
  }
  return raw.toString('hex')
}

/**
 * Convert a raw 32-byte X25519 public key (64 hex chars) into a Node `KeyObject` via ASN.1 SPKI framing.
 * @param publicKeyHex - 64-character hexadecimal X25519 public key.
 * @returns Node `KeyObject` suitable for `node:crypto.diffieHellman`.
 */
export function x25519PublicKeyFromHex(publicKeyHex: string): KeyObject {
  const raw = assertRawKeyHex(publicKeyHex, 'X25519 public key')
  if (isAllZero(raw)) {
    throw new RangeError('X25519 public key must not be the all-zero low-order point.')
  }
  return createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  })
}

/**
 * Extract the raw 32-byte X25519 public key (64 lowercase hex chars) from a Node `KeyObject`.
 * @param publicKey - Node X25519 public `KeyObject`.
 * @returns Lowercase 64-character hexadecimal public key.
 */
export function x25519PublicKeyToHex(publicKey: KeyObject): string {
  const der = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }))
  if (der.byteLength !== X25519_SPKI_PREFIX.byteLength + RAW_KEY_BYTES
    || !der.subarray(0, X25519_SPKI_PREFIX.byteLength).equals(X25519_SPKI_PREFIX)) {
    throw new TypeError('KeyObject is not a valid X25519 SPKI public key.')
  }
  return der.subarray(X25519_SPKI_PREFIX.byteLength).toString('hex')
}

/**
 * Convert a 64-char hex X25519 public key to branded standard base64 (`X25519PublicKeyB64`).
 * @param publicKeyHex - 64-character hexadecimal X25519 public key.
 * @returns Branded `X25519PublicKeyB64`.
 */
export function x25519PublicKeyHexToB64(publicKeyHex: string): X25519PublicKeyB64 {
  const raw = assertRawKeyHex(publicKeyHex, 'X25519 public key')
  return brandString<X25519PublicKeyB64>(raw.toString('base64'))
}

/**
 * Convert a base64-encoded 32-byte X25519 public key into 64 lowercase hex chars.
 * @param publicKeyB64 - Base64-encoded 32-byte X25519 public key.
 * @returns Lowercase 64-character hexadecimal public key.
 */
export function x25519PublicKeyB64ToHex(publicKeyB64: string): string {
  const raw = Buffer.from(publicKeyB64, 'base64')
  if (raw.byteLength !== RAW_KEY_BYTES) {
    throw new RangeError(`X25519 base64 public key must decode to 32 bytes, received ${raw.byteLength}.`)
  }
  return raw.toString('hex')
}

/**
 * Import a raw 32-byte X25519 private scalar as a Node `KeyObject` via ASN.1 PKCS#8 framing.
 * @param rawPrivateKey - 32-byte raw X25519 private key scalar.
 * @returns Node `KeyObject` suitable for `node:crypto.diffieHellman`.
 */
export function x25519PrivateKeyFromRaw(rawPrivateKey: Uint8Array): KeyObject {
  if (rawPrivateKey.byteLength !== RAW_KEY_BYTES) {
    throw new RangeError(`Raw X25519 private key must be 32 bytes, received ${rawPrivateKey.byteLength}.`)
  }
  return createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, toBuffer(rawPrivateKey)]),
    format: 'der',
    type: 'pkcs8',
  })
}

/**
 * Import a PKCS#8 DER-encoded X25519 private key as a Node `KeyObject`.
 * @param privateKeyDer - PKCS#8 DER bytes.
 * @returns Node `KeyObject` suitable for `node:crypto.diffieHellman`.
 */
export function x25519PrivateKeyFromDer(privateKeyDer: Uint8Array): KeyObject {
  const key = createPrivateKey({
    key: toBuffer(privateKeyDer),
    format: 'der',
    type: 'pkcs8',
  })
  if (key.asymmetricKeyType !== 'x25519') {
    throw new TypeError(`Expected x25519 PKCS#8 private key, received ${String(key.asymmetricKeyType)}.`)
  }
  return key
}

/**
 * Generate a fresh Ed25519 keypair for Hub or daemon identity signing.
 * @returns Raw 32-byte hex public key, PKCS#8 PEM private key, and SPKI DER public key buffer.
 */
export function generateEd25519KeyPair(): Ed25519KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const publicKeySpkiDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }))
  const privateKeyPem = String(privateKey.export({ format: 'pem', type: 'pkcs8' }))
  const publicKeyHex = ed25519PublicKeyToHex(publicKey)
  return {
    publicKeyHex,
    privateKeyPem,
    publicKeySpkiDer,
  }
}

/**
 * Generate a fresh X25519 keypair for `Noise_NK` static or ephemeral Diffie-Hellman exchange.
 * @returns Raw 32-byte hex public key and PKCS#8 DER private key buffer.
 */
export function generateX25519KeyPair(): X25519KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync('x25519')
  const privateKeyDer = Buffer.from(privateKey.export({ format: 'der', type: 'pkcs8' }))
  const publicKeyHex = x25519PublicKeyToHex(publicKey)
  return {
    publicKeyHex,
    privateKeyDer,
  }
}

/**
 * Sign arbitrary bytes or UTF-8 text with an Ed25519 private key and return an unpadded base64url signature.
 * @param privateKeyPem - PKCS#8 PEM-encoded Ed25519 private key (or `KeyObject`).
 * @param payload - Message bytes or UTF-8 string to sign.
 * @returns Unpadded base64url-encoded 64-byte Ed25519 signature.
 */
export function ed25519Sign(
  privateKeyPem: string | KeyObject,
  payload: Uint8Array | string,
): Ed25519SignatureB64Url {
  const key = typeof privateKeyPem === 'string'
    ? createPrivateKey(privateKeyPem)
    : privateKeyPem
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new TypeError(`Expected ed25519 private key, received ${String(key.asymmetricKeyType)}.`)
  }
  const sig = sign(null, toBuffer(payload), key)
  return brandString<Ed25519SignatureB64Url>(sig.toString('base64url'))
}

/**
 * Verify an unpadded base64url Ed25519 signature against a raw 32-byte hex public key.
 * Fails closed (`false`) on malformed keys, malformed signatures, or signature mismatch.
 * @param publicKeyHex - 64-character hexadecimal Ed25519 public key.
 * @param payload - Signed message bytes or UTF-8 string.
 * @param sigB64Url - Unpadded base64url-encoded 64-byte Ed25519 signature.
 * @returns `true` only when the cryptographic signature is valid.
 */
export function ed25519Verify(
  publicKeyHex: string,
  payload: Uint8Array | string,
  sigB64Url: string,
): boolean {
  if (!HEX_64_RE.test(publicKeyHex) || !B64URL_RE.test(sigB64Url)) return false
  try {
    const sigBuf = Buffer.from(sigB64Url, 'base64url')
    if (sigBuf.byteLength !== ED25519_SIG_BYTES) return false
    const pubKey = ed25519PublicKeyFromHex(publicKeyHex)
    return verify(null, toBuffer(payload), pubKey, sigBuf)
  } catch (_verifyErr) {
    return false
  }
}

/**
 * Produce deterministic, sorted-key canonical JSON suitable for Ed25519 signatures.
 * Omits object properties whose value is `undefined` and rejects circular object graphs.
 * @param value - Any JSON-serializable value.
 * @returns Canonical UTF-8 JSON string with recursively sorted object keys.
 */
export function canonicalJson(value: unknown): string {
  const seen = new Set<object>()

  const serialize = (node: unknown): string => {
    if (node === null) return 'null'
    if (typeof node === 'boolean') return node ? 'true' : 'false'
    if (typeof node === 'number') {
      if (!Number.isFinite(node)) return 'null'
      return Object.is(node, -0) ? '0' : JSON.stringify(node)
    }
    if (typeof node === 'string') return JSON.stringify(node)
    if (typeof node === 'bigint') {
      throw new TypeError('canonicalJson cannot serialize bigint values.')
    }
    if (Array.isArray(node)) {
      if (seen.has(node)) throw new TypeError('canonicalJson detected a circular reference.')
      seen.add(node)
      const items = node.map((entry: unknown) => (entry === undefined ? 'null' : serialize(entry)))
      seen.delete(node)
      return `[${items.join(',')}]`
    }
    if (typeof node === 'object') {
      if (seen.has(node)) throw new TypeError('canonicalJson detected a circular reference.')
      seen.add(node)
      const record = node as Record<string, unknown>
      const keys = Object.keys(record).sort()
      const pairs: string[] = []
      for (const key of keys) {
        const entry = record[key]
        if (entry === undefined || typeof entry === 'function' || typeof entry === 'symbol') continue
        pairs.push(`${JSON.stringify(key)}:${serialize(entry)}`)
      }
      seen.delete(node)
      return `{${pairs.join(',')}}`
    }
    return 'null'
  }

  return serialize(value)
}

function parseIpv4Octets(host: string): readonly [number, number, number, number] | null {
  const parts = host.split('.')
  if (parts.length !== 4) return null
  const octets: number[] = []
  for (const part of parts) {
    if (!/^\d{1,3}$/u.test(part)) return null
    const num = Number.parseInt(part, 10)
    if (num < 0 || num > 255) return null
    octets.push(num)
  }
  const [a, b, c, d] = octets
  if (a === undefined || b === undefined || c === undefined || d === undefined) return null
  return [a, b, c, d]
}

function extractMappedIpv4FromIpv6(rawIpv6: string): readonly [number, number, number, number] | null {
  const lower = rawIpv6.toLowerCase()
  const dotted = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/u.exec(lower)
  if (dotted !== null && dotted[1] !== undefined) {
    return parseIpv4Octets(dotted[1])
  }
  const hexGroups = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/u.exec(lower)
  if (hexGroups !== null && hexGroups[1] !== undefined && hexGroups[2] !== undefined) {
    const hi = Number.parseInt(hexGroups[1], 16)
    const lo = Number.parseInt(hexGroups[2], 16)
    return [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff]
  }
  return null
}

function classifyIpv4(octets: readonly [number, number, number, number]): 'blocked' | 'loopback' | 'tailscale' | 'private_lan' | 'public' {
  const [a, b] = octets
  // Unspecified 0.0.0.0/8 and link-local / cloud metadata 169.254.0.0/16 are ALWAYS blocked.
  if (a === 0 || (a === 169 && b === 254)) return 'blocked'
  // Loopback 127.0.0.0/8.
  if (a === 127) return 'loopback'
  // Tailscale CGNAT 100.64.0.0/10 (100.64.0.0 - 100.127.255.255).
  if (a === 100 && b >= 64 && b <= 127) return 'tailscale'
  // RFC1918 private LAN ranges.
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return 'private_lan'
  return 'public'
}

function classifyHost(hostname: string): 'blocked' | 'loopback' | 'tailscale' | 'private_lan' | 'public' {
  const lower = hostname.toLowerCase()
  if (BLOCKED_METADATA_HOSTS.has(lower)) return 'blocked'
  if (lower === 'localhost' || lower.endsWith('.localhost')) return 'loopback'

  if (lower.startsWith('[') && lower.endsWith(']')) {
    const bare = lower.slice(1, -1)
    if (bare === '::1' || bare === '0:0:0:0:0:0:0:1') return 'loopback'
    if (bare === '::' || bare === '0:0:0:0:0:0:0:0') return 'blocked'
    const mapped = extractMappedIpv4FromIpv6(bare)
    if (mapped !== null) return classifyIpv4(mapped)
    // Link-local fe80::/10 (fe80..febf).
    if (/^fe[89ab][0-9a-f]:/u.test(bare)) return 'blocked'
    // Tailscale IPv6 ULA fd7a:115c:a1e0::/48.
    if (bare.startsWith('fd7a:115c:a1e0:')) return 'tailscale'
    // Generic IPv6 ULA fc00::/7.
    if (/^f[cd][0-9a-f]{2}:/u.test(bare)) return 'private_lan'
    return 'public'
  }

  const ipv4 = parseIpv4Octets(lower)
  if (ipv4 !== null) return classifyIpv4(ipv4)
  return 'public'
}

function effectivePort(url: URL): string {
  if (url.port !== '') return url.port
  return (url.protocol === 'https:' || url.protocol === 'wss:') ? '443' : '80'
}

/**
 * Validate a Cloud Hub URL against SSRF and origin-spoofing attacks before any network contact.
 * - Rejects non-HTTP(S)/WS(S) schemes (e.g. `file://`, `ftp://`, `javascript:`).
 * - Rejects embedded userinfo (`user:pass@...`).
 * - Always rejects link-local / cloud metadata / unspecified addresses (`169.254.169.254`, `fe80::/10`, `0.0.0.0`, `::`, IPv4-mapped IPv6).
 * - Allows loopback (`localhost`, `127.0.0.1`, `[::1]`) and Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) for self-hosted & local E2E.
 * - Requires TLS (`https:` / `wss:`) for public hosts and rejects RFC1918 private LAN IPs unless explicitly enabled.
 * @param hubUrl - Candidate Hub URL string.
 * @param options - Optional SSRF policy and expected origin constraints.
 * @returns Validated `URL` instance.
 */
export function assertSafeHubOrigin(hubUrl: string, options: SafeHubOriginOptions = {}): URL {
  let parsed: URL
  try {
    parsed = new URL(hubUrl)
  } catch (_err) {
    throw new Error(`Invalid Hub URL: ${hubUrl}`)
  }

  const isSecureScheme = parsed.protocol === 'https:' || parsed.protocol === 'wss:'
  const isPlainScheme = parsed.protocol === 'http:' || parsed.protocol === 'ws:'
  if (!isSecureScheme && !isPlainScheme) {
    throw new Error(`Unsupported Hub URL scheme "${parsed.protocol}"; only http(s) and ws(s) are permitted.`)
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error('Hub URL must not contain embedded userinfo credentials.')
  }
  if (parsed.hostname === '') {
    throw new Error('Hub URL must include a non-empty hostname.')
  }

  const allowLoopback = options.allowLoopback ?? true
  const allowTailscale = options.allowTailscale ?? true
  const allowPrivateLan = options.allowPrivateLan ?? false

  const classification = classifyHost(parsed.hostname)
  if (classification === 'blocked') {
    throw new Error(`Hub URL host "${parsed.hostname}" is blocked by SSRF metadata/link-local guard.`)
  }
  if (classification === 'loopback' && !allowLoopback) {
    throw new Error(`Hub URL loopback host "${parsed.hostname}" is disallowed by SSRF policy.`)
  }
  if (classification === 'tailscale' && !allowTailscale) {
    throw new Error(`Hub URL Tailscale host "${parsed.hostname}" is disallowed by SSRF policy.`)
  }
  if (classification === 'private_lan' && !allowPrivateLan) {
    throw new Error(`Hub URL private LAN host "${parsed.hostname}" is disallowed by SSRF policy.`)
  }
  if (classification === 'public' && isPlainScheme) {
    throw new Error(`Public Hub URL "${parsed.hostname}" must use https:// or wss://.`)
  }

  if (options.expectedOrigin !== undefined) {
    let expected: URL
    try {
      expected = new URL(options.expectedOrigin)
    } catch (_err) {
      throw new Error(`Invalid expected Hub origin: ${options.expectedOrigin}`)
    }
    const expectedSecure = expected.protocol === 'https:' || expected.protocol === 'wss:'
    if (expectedSecure && !isSecureScheme) {
      throw new Error('Hub URL scheme downgrade from TLS to plaintext is forbidden.')
    }
    if (parsed.hostname.toLowerCase() !== expected.hostname.toLowerCase()
      || effectivePort(parsed) !== effectivePort(expected)) {
      throw new Error(`Hub URL origin "${parsed.host}" does not match expected origin "${expected.host}".`)
    }
  }

  return parsed
}

/**
 * Derive the SHA-256 verifier hash stored by Cloud Hub for a daemon credential secret.
 * Cloud Hub MUST persist only this verifier hash and never the plaintext credential secret.
 * @param credentialSecret - Plaintext daemon credential secret.
 * @returns Branded lowercase 64-character SHA-256 `CredentialVerifierHash` (compatible with `Sha256Hex`).
 */
export function deriveCredentialVerifier(credentialSecret: string): Sha256Hex {
  if (credentialSecret.length === 0) {
    throw new RangeError('credentialSecret must not be empty.')
  }
  return sha256Hex(credentialSecret)
}

/**
 * Verify a candidate daemon credential secret against a Hub-stored SHA-256 verifier hash
 * using constant-time comparison (`timingSafeEqual`).
 * @param credentialSecret - Candidate plaintext credential secret presented by a daemon.
 * @param storedVerifier - Hub-stored 64-character lowercase SHA-256 hex verifier hash.
 * @returns `true` only when `SHA256(credentialSecret)` matches `storedVerifier`.
 */
export function verifyCredentialSecret(credentialSecret: string, storedVerifier: string): boolean {
  if (credentialSecret.length === 0) return false
  const derived = deriveCredentialVerifier(credentialSecret)
  return timingSafeEqualHex(derived, storedVerifier)
}

function buildClaimMacBytes(input: ClaimMacInput): Buffer {
  return Buffer.concat([
    encodeLengthPrefixedUtf8(CLAIM_MAC_DOMAIN),
    encodeLengthPrefixedUtf8(input.tokenId),
    encodeLengthPrefixedUtf8(input.machineId),
    encodeLengthPrefixedUtf8(input.daemonPubHex.toLowerCase()),
    encodeLengthPrefixedUtf8(input.nonce),
  ])
}

/**
 * Compute an anti-race pairing `claimMac` binding `(tokenId, machineId, daemonPubHex, nonce)`
 * under the pairing credential verifier or secret via HMAC-SHA256.
 * @param credentialVerifierOrSecret - Shared HMAC key (typically `credentialVerifier` or `credentialSecret`).
 * @param input - Structured claim binding tuple.
 * @returns Lowercase 64-character hexadecimal HMAC-SHA256 tag (`Sha256Hex`).
 */
export function computeClaimMac(
  credentialVerifierOrSecret: string,
  input: ClaimMacInput,
): Sha256Hex {
  if (credentialVerifierOrSecret.length === 0) {
    throw new RangeError('credentialVerifierOrSecret must not be empty.')
  }
  return hmacSha256Hex(credentialVerifierOrSecret, buildClaimMacBytes(input))
}

/**
 * Verify an anti-race pairing `claimMac` using constant-time comparison (`timingSafeEqual`).
 * @param credentialVerifierOrSecret - Shared HMAC key used to compute the expected tag.
 * @param input - Structured claim binding tuple.
 * @param claimMacHex - Candidate 64-character hexadecimal MAC tag.
 * @returns `true` only when the MAC matches in constant time.
 */
export function verifyClaimMac(
  credentialVerifierOrSecret: string,
  input: ClaimMacInput,
  claimMacHex: string,
): boolean {
  if (credentialVerifierOrSecret.length === 0) return false
  const expected = computeClaimMac(credentialVerifierOrSecret, input)
  return timingSafeEqualHex(expected, claimMacHex)
}

function resolveNoiseStaticPubB64(input: IssuePairingTokenBaseInput): X25519PublicKeyB64 {
  if (input.hubNoiseStaticPubHex !== undefined) {
    return x25519PublicKeyHexToB64(input.hubNoiseStaticPubHex)
  }
  if (input.hubNoiseStaticPubB64 !== undefined) {
    const hex = x25519PublicKeyB64ToHex(input.hubNoiseStaticPubB64)
    return x25519PublicKeyHexToB64(hex)
  }
  throw new RangeError('issuePairingToken requires either hubNoiseStaticPubHex or hubNoiseStaticPubB64.')
}

function prefixForTokenKind(input: IssuePairingTokenInput): string {
  if (input.kind === 'persistent') return PAIRING_TOKEN_PREFIXES.PERSISTENT
  if (input.kind === 'headless_ci') return PAIRING_TOKEN_PREFIXES.HEADLESS_API_KEY
  return input.ephemeralPrefix ?? PAIRING_TOKEN_PREFIXES.EPHEMERAL_JOIN
}

function defaultTtlForKind(kind: IssuePairingTokenInput['kind']): number {
  if (kind === 'persistent') return PAIRING_TOKEN_TTL_MS.persistent
  if (kind === 'ephemeral') return PAIRING_TOKEN_TTL_MS.ephemeral
  return HEADLESS_CI_DEFAULT_TTL_MS
}

/**
 * Mint an Ed25519-signed, self-describing pairing token (`dsh_pair_v1_`, `dsh_ak_v1_`, or `dshj_v1_` / `dsh_ephemeral_v1_`)
 * along with its transient `credentialSecret` and Hub-storable SHA-256 `credentialVerifier`.
 * @param input - Pairing token specification.
 * @param hubEd25519PrivateKeyPem - Hub PKCS#8 PEM-encoded Ed25519 signing key.
 * @returns Signed token string, token ID, canonical payload, credential secret, and SHA-256 verifier hash.
 */
export function issuePairingToken(
  input: IssuePairingTokenInput,
  hubEd25519PrivateKeyPem: string,
): IssuedPairingToken {
  if (!isValidHubId(input.hubId)) {
    throw new RangeError(`Invalid hubId "${input.hubId}"; expected hub_<id>.`)
  }
  assertSafeHubOrigin(input.hubUrl, input.originOptions)

  const privKey = createPrivateKey(hubEd25519PrivateKeyPem)
  if (privKey.asymmetricKeyType !== 'ed25519') {
    throw new TypeError(`Expected ed25519 Hub signing key, received ${String(privKey.asymmetricKeyType)}.`)
  }
  const hubPubHex = ed25519PublicKeyToHex(createPublicKey(privKey))
  const hubVerifyEd25519PubB64 = ed25519PublicKeyHexToB64(hubPubHex)
  const hubNoiseStaticPubB64 = resolveNoiseStaticPubB64(input)

  const rawTokenId = input.tokenId ?? `jtk_${randomBytes(16).toString('hex')}`
  if (!isValidPairingTokenId(rawTokenId)) {
    throw new RangeError(`Invalid tokenId "${rawTokenId}"; expected jtk_<16..64 hex chars>.`)
  }
  const tokenId = brandString<PairingTokenId>(rawTokenId)

  const issuedAtMs = input.nowMs ?? Date.now()
  const ttlMs = input.ttlMs ?? defaultTtlForKind(input.kind)
  if (!Number.isFinite(issuedAtMs) || !Number.isFinite(ttlMs) || ttlMs <= 0) {
    throw new RangeError('Pairing token issuedAtMs and ttlMs must be positive finite numbers.')
  }
  const expiresAtMs = issuedAtMs + ttlMs

  const credentialSecret = `dshc_v1_${randomBytes(32).toString('base64url')}`
  const credentialVerifier = brandString<CredentialVerifierHash>(deriveCredentialVerifier(credentialSecret))

  const base: SignedPairingTokenBase = {
    v: 1,
    tokenId,
    issuedAtMs,
    expiresAtMs,
    hubId: brandString<HubId>(input.hubId),
    hubUrl: input.hubUrl,
    hubNoiseStaticPubB64,
    hubVerifyEd25519PubB64,
    ...(input.directTailscaleHint !== undefined ? { directTailscaleHint: input.directTailscaleHint } : {}),
    ...(input.relay !== undefined ? { relay: input.relay } : {}),
    ...(input.suggestedName !== undefined ? { suggestedName: input.suggestedName } : {}),
    defaultTags: [...(input.defaultTags ?? [])],
    permissionCeiling: [...(input.permissionCeiling ?? DEFAULT_PERMISSION_CEILING)],
    credentialSecret,
  }

  let payload: SignedPairingTokenPayload
  if (input.kind === 'persistent') {
    payload = {
      ...base,
      kind: 'persistent',
      singleUse: true,
      requireTerminalFingerprintConfirm: input.requireTerminalFingerprintConfirm ?? true,
    }
  } else if (input.kind === 'ephemeral') {
    if (!isValidMachineId(input.preallocatedMachineId)) {
      throw new RangeError(`Invalid preallocatedMachineId "${input.preallocatedMachineId}"; expected mch_<id>.`)
    }
    if (!Number.isSafeInteger(input.destroyEpoch) || input.destroyEpoch < 1) {
      throw new RangeError('Ephemeral pairing token destroyEpoch must be a positive safe integer.')
    }
    payload = {
      ...base,
      kind: 'ephemeral',
      singleUse: true,
      requireTerminalFingerprintConfirm: false,
      preallocatedMachineId: brandString<MachineId>(input.preallocatedMachineId),
      destroyEpoch: input.destroyEpoch,
    }
  } else {
    const keyId: `dak_${string}` = input.keyId ?? `dak_${randomBytes(12).toString('hex')}`
    payload = {
      ...base,
      kind: 'headless_ci',
      singleUse: false,
      requireTerminalFingerprintConfirm: false,
      keyId,
      allowedTags: [...(input.allowedTags ?? input.defaultTags ?? [])],
      replaceExisting: input.replaceExisting ?? false,
    }
  }

  const prefix = prefixForTokenKind(input)
  const payloadB64Url = Buffer.from(canonicalJson(payload), 'utf8').toString('base64url')
  const sigB64Url = ed25519Sign(privKey, `${prefix}${payloadB64Url}`)
  const token = `${prefix}${payloadB64Url}.${sigB64Url}`

  return {
    token,
    tokenId,
    payload,
    credentialSecret,
    credentialVerifier,
  }
}

function matchSignedTokenPrefix(
  trimmed: string,
): { readonly prefix: string; readonly expectedKind: SignedPairingTokenPayload['kind'] } | null {
  if (trimmed.startsWith(PAIRING_TOKEN_PREFIXES.PERSISTENT)) {
    return { prefix: PAIRING_TOKEN_PREFIXES.PERSISTENT, expectedKind: 'persistent' }
  }
  if (trimmed.startsWith(PAIRING_TOKEN_PREFIXES.HEADLESS_API_KEY)) {
    return { prefix: PAIRING_TOKEN_PREFIXES.HEADLESS_API_KEY, expectedKind: 'headless_ci' }
  }
  if (trimmed.startsWith(PAIRING_TOKEN_PREFIXES.EPHEMERAL_JOIN)) {
    return { prefix: PAIRING_TOKEN_PREFIXES.EPHEMERAL_JOIN, expectedKind: 'ephemeral' }
  }
  if (trimmed.startsWith(EPHEMERAL_TOKEN_ALIAS_PREFIX)) {
    return { prefix: EPHEMERAL_TOKEN_ALIAS_PREFIX, expectedKind: 'ephemeral' }
  }
  return null
}

const VALID_PERMISSIONS: ReadonlySet<string> = new Set<DaemonPermission>([
  'fs.read',
  'fs.write',
  'subprocess.exec',
  'sandbox.run',
  'git.read',
  'git.write',
  'worktree.manage',
  'pty.attach',
  'lsp.run',
  'mcp.stdio',
  'ptc.eval',
  'jobs.manage',
  'acp.run',
  'desktop.gui',
])

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((entry: unknown) => typeof entry === 'string')
}

function parsePermissionArray(value: unknown): DaemonPermission[] | null {
  if (!isStringArray(value)) return null
  const out: DaemonPermission[] = []
  for (const item of value) {
    if (!VALID_PERMISSIONS.has(item)) return null
    out.push(item as DaemonPermission)
  }
  return out
}

function parseOptionalTailscaleHint(value: unknown): DirectTailscaleHint | undefined | null {
  if (value === undefined) return undefined
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null
  const rec = value as Record<string, unknown>
  if (typeof rec['tailscaleIp'] !== 'string' || typeof rec['port'] !== 'number' || !Number.isSafeInteger(rec['port'])) {
    return null
  }
  return { tailscaleIp: rec['tailscaleIp'], port: rec['port'] }
}

function parseOptionalRelayBootstrap(value: unknown): PairingRelayBootstrap | undefined | null {
  if (value === undefined) return undefined
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null
  const rec = value as Record<string, unknown>
  if (typeof rec['relayUrl'] !== 'string'
    || !rec['relayUrl'].startsWith('wss://')
    || typeof rec['routeId'] !== 'string'
    || typeof rec['routeSecretB64Url'] !== 'string') {
    return null
  }
  return {
    relayUrl: rec['relayUrl'] as `wss://${string}`,
    routeId: brandString<RouteId>(rec['routeId']),
    routeSecretB64Url: rec['routeSecretB64Url'],
  }
}

function validateParsedPairingPayload(
  raw: unknown,
  expectedKind: SignedPairingTokenPayload['kind'],
): {
  readonly ok: true
  readonly payload: SignedPairingTokenPayload
  readonly hubEd25519PubHex: string
  readonly hubNoiseStaticPubHex: string
}
  | { readonly ok: false; readonly reason: 'unsupported_version' | 'malformed_payload'; readonly message: string } {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, reason: 'malformed_payload', message: 'Pairing token payload must be a JSON object.' }
  }
  const obj = raw as Record<string, unknown>
  if (obj['v'] !== 1) {
    return { ok: false, reason: 'unsupported_version', message: `Unsupported pairing token schema version: ${String(obj['v'])}.` }
  }
  if (obj['kind'] !== expectedKind) {
    return {
      ok: false,
      reason: 'malformed_payload',
      message: `Pairing token kind "${String(obj['kind'])}" does not match prefix kind "${expectedKind}".`,
    }
  }
  if (typeof obj['tokenId'] !== 'string' || !isValidPairingTokenId(obj['tokenId'])) {
    return { ok: false, reason: 'malformed_payload', message: 'Pairing token payload contains an invalid tokenId.' }
  }
  if (typeof obj['hubId'] !== 'string' || !isValidHubId(obj['hubId'])) {
    return { ok: false, reason: 'malformed_payload', message: 'Pairing token payload contains an invalid hubId.' }
  }
  if (typeof obj['hubUrl'] !== 'string' || obj['hubUrl'].length === 0) {
    return { ok: false, reason: 'malformed_payload', message: 'Pairing token payload is missing hubUrl.' }
  }
  if (typeof obj['issuedAtMs'] !== 'number' || !Number.isFinite(obj['issuedAtMs'])
    || typeof obj['expiresAtMs'] !== 'number' || !Number.isFinite(obj['expiresAtMs'])
    || obj['expiresAtMs'] <= obj['issuedAtMs']) {
    return { ok: false, reason: 'malformed_payload', message: 'Pairing token timestamps are invalid.' }
  }
  if (typeof obj['hubVerifyEd25519PubB64'] !== 'string' || typeof obj['hubNoiseStaticPubB64'] !== 'string') {
    return { ok: false, reason: 'malformed_payload', message: 'Pairing token is missing pinned Hub public keys.' }
  }
  if (!isStringArray(obj['defaultTags'])) {
    return { ok: false, reason: 'malformed_payload', message: 'Pairing token defaultTags must be a string array.' }
  }
  const permissionCeiling = parsePermissionArray(obj['permissionCeiling'])
  if (permissionCeiling === null) {
    return { ok: false, reason: 'malformed_payload', message: 'Pairing token permissionCeiling contains invalid permissions.' }
  }
  const directTailscaleHint = parseOptionalTailscaleHint(obj['directTailscaleHint'])
  if (directTailscaleHint === null) {
    return { ok: false, reason: 'malformed_payload', message: 'Pairing token directTailscaleHint is malformed.' }
  }
  const relay = parseOptionalRelayBootstrap(obj['relay'])
  if (relay === null) {
    return { ok: false, reason: 'malformed_payload', message: 'Pairing token relay bootstrap is malformed.' }
  }
  if (obj['suggestedName'] !== undefined && typeof obj['suggestedName'] !== 'string') {
    return { ok: false, reason: 'malformed_payload', message: 'Pairing token suggestedName must be a string.' }
  }
  if (obj['credentialSecret'] !== undefined && typeof obj['credentialSecret'] !== 'string') {
    return { ok: false, reason: 'malformed_payload', message: 'Pairing token credentialSecret must be a string.' }
  }

  let hubEd25519PubHex: string
  let hubNoiseStaticPubHex: string
  try {
    hubEd25519PubHex = ed25519PublicKeyB64ToHex(obj['hubVerifyEd25519PubB64'])
    hubNoiseStaticPubHex = x25519PublicKeyB64ToHex(obj['hubNoiseStaticPubB64'])
  } catch (_keyErr) {
    return { ok: false, reason: 'malformed_payload', message: 'Pairing token Hub public keys are malformed.' }
  }

  const base: SignedPairingTokenBase = {
    v: 1,
    tokenId: brandString<PairingTokenId>(obj['tokenId']),
    issuedAtMs: obj['issuedAtMs'],
    expiresAtMs: obj['expiresAtMs'],
    hubId: brandString<HubId>(obj['hubId']),
    hubUrl: obj['hubUrl'],
    hubNoiseStaticPubB64: x25519PublicKeyHexToB64(hubNoiseStaticPubHex),
    hubVerifyEd25519PubB64: ed25519PublicKeyHexToB64(hubEd25519PubHex),
    ...(directTailscaleHint !== undefined ? { directTailscaleHint } : {}),
    ...(relay !== undefined ? { relay } : {}),
    ...(obj['suggestedName'] !== undefined ? { suggestedName: obj['suggestedName'] } : {}),
    defaultTags: obj['defaultTags'],
    permissionCeiling,
    ...(obj['credentialSecret'] !== undefined ? { credentialSecret: obj['credentialSecret'] } : {}),
  }

  let payload: SignedPairingTokenPayload
  if (expectedKind === 'persistent') {
    if (obj['singleUse'] !== true || typeof obj['requireTerminalFingerprintConfirm'] !== 'boolean') {
      return { ok: false, reason: 'malformed_payload', message: 'Invalid persistent pairing token fields.' }
    }
    payload = {
      ...base,
      kind: 'persistent',
      singleUse: true,
      requireTerminalFingerprintConfirm: obj['requireTerminalFingerprintConfirm'],
    }
  } else if (expectedKind === 'ephemeral') {
    if (obj['singleUse'] !== true
      || obj['requireTerminalFingerprintConfirm'] !== false
      || typeof obj['preallocatedMachineId'] !== 'string'
      || !isValidMachineId(obj['preallocatedMachineId'])
      || typeof obj['destroyEpoch'] !== 'number'
      || !Number.isSafeInteger(obj['destroyEpoch'])
      || obj['destroyEpoch'] < 1) {
      return { ok: false, reason: 'malformed_payload', message: 'Invalid ephemeral pairing token fields.' }
    }
    payload = {
      ...base,
      kind: 'ephemeral',
      singleUse: true,
      requireTerminalFingerprintConfirm: false,
      preallocatedMachineId: brandString<MachineId>(obj['preallocatedMachineId']),
      destroyEpoch: obj['destroyEpoch'],
    }
  } else {
    if (obj['singleUse'] !== false
      || obj['requireTerminalFingerprintConfirm'] !== false
      || typeof obj['keyId'] !== 'string'
      || !obj['keyId'].startsWith('dak_')
      || !isStringArray(obj['allowedTags'])
      || typeof obj['replaceExisting'] !== 'boolean') {
      return { ok: false, reason: 'malformed_payload', message: 'Invalid headless CI pairing token fields.' }
    }
    payload = {
      ...base,
      kind: 'headless_ci',
      singleUse: false,
      requireTerminalFingerprintConfirm: false,
      keyId: obj['keyId'] as `dak_${string}`,
      allowedTags: obj['allowedTags'],
      replaceExisting: obj['replaceExisting'],
    }
  }

  return {
    ok: true,
    payload,
    hubEd25519PubHex,
    hubNoiseStaticPubHex,
  }
}

/**
 * Parse and cryptographically verify a signed pairing token completely offline BEFORE any network contact.
 * Checks token grammar, prefix-to-kind binding, SSRF origin safety via {@link assertSafeHubOrigin},
 * optional expected Hub Ed25519 key pin, Ed25519 signature, and hard expiry.
 * @param rawToken - Raw token string read from `--stdin-token` or `DSH_JOIN_TOKEN`.
 * @param expectedHubEd25519PubHex - Optional pinned 64-char hex Hub Ed25519 public key to enforce.
 * @param options - Optional clock and SSRF origin verification options.
 * @returns Discriminated offline verification result.
 */
export function parseAndVerifyPairingTokenOffline(
  rawToken: string,
  expectedHubEd25519PubHex?: string,
  options: VerifyPairingTokenOfflineOptions = {},
): OfflinePairingTokenVerifyResult {
  const trimmed = rawToken.trim()
  if (trimmed.length === 0) {
    return { ok: false, reason: 'empty_token', message: 'Pairing token must not be empty.' }
  }
  if (URL_IN_TOKEN_RE.test(trimmed)) {
    return { ok: false, reason: 'token_in_url_forbidden', message: 'Pairing tokens must never be embedded in URLs or query strings.' }
  }
  if (WHITESPACE_RE.test(trimmed)) {
    return { ok: false, reason: 'whitespace_forbidden', message: 'Pairing token must not contain embedded whitespace.' }
  }

  const matched = matchSignedTokenPrefix(trimmed)
  if (matched === null) {
    return { ok: false, reason: 'unknown_prefix', message: 'Unsupported pairing token prefix.' }
  }

  const body = trimmed.slice(matched.prefix.length)
  const dotIdx = body.indexOf('.')
  if (dotIdx <= 0 || dotIdx !== body.lastIndexOf('.')) {
    return { ok: false, reason: 'malformed_encoding', message: 'Signed pairing token must have <payloadB64Url>.<sigB64Url> structure.' }
  }
  const payloadB64Url = body.slice(0, dotIdx)
  const sigB64Url = body.slice(dotIdx + 1)
  if (!B64URL_RE.test(payloadB64Url) || !B64URL_RE.test(sigB64Url)) {
    return { ok: false, reason: 'malformed_encoding', message: 'Pairing token segments must be unpadded base64url.' }
  }

  let decodedJson: unknown
  try {
    decodedJson = JSON.parse(Buffer.from(payloadB64Url, 'base64url').toString('utf8'))
  } catch (_jsonErr) {
    return { ok: false, reason: 'malformed_payload', message: 'Pairing token payload is not valid JSON.' }
  }

  const validated = validateParsedPairingPayload(decodedJson, matched.expectedKind)
  if (!validated.ok) return validated

  let verifiedUrl: URL
  try {
    verifiedUrl = assertSafeHubOrigin(validated.payload.hubUrl, options.originOptions)
  } catch (originErr) {
    return {
      ok: false,
      reason: 'ssrf_origin_rejected',
      message: originErr instanceof Error ? originErr.message : 'Hub origin failed SSRF verification.',
    }
  }

  let verifyKeyHex = validated.hubEd25519PubHex
  if (expectedHubEd25519PubHex !== undefined) {
    if (!timingSafeEqualHex(validated.hubEd25519PubHex, expectedHubEd25519PubHex)) {
      return {
        ok: false,
        reason: 'hub_key_mismatch',
        message: 'Pairing token hubVerifyEd25519PubB64 does not match expected pinned Hub Ed25519 public key.',
      }
    }
    verifyKeyHex = expectedHubEd25519PubHex.toLowerCase()
  }

  const signedMessage = `${matched.prefix}${payloadB64Url}`
  if (!ed25519Verify(verifyKeyHex, signedMessage, sigB64Url)) {
    return {
      ok: false,
      reason: 'invalid_signature',
      message: 'Pairing token Ed25519 signature verification failed.',
    }
  }

  const nowMs = options.nowMs ?? Date.now()
  if (nowMs >= validated.payload.expiresAtMs) {
    return {
      ok: false,
      reason: 'expired',
      message: 'Pairing token has expired.',
    }
  }

  return {
    ok: true,
    kind: validated.payload.kind,
    prefix: matched.prefix,
    payload: validated.payload,
    signatureB64Url: brandString<Ed25519SignatureB64Url>(sigB64Url),
    hubEd25519PubHex: verifyKeyHex,
    hubNoiseStaticPubHex: validated.hubNoiseStaticPubHex,
    hubOrigin: verifiedUrl.origin,
    ...(validated.payload.credentialSecret !== undefined ? { credentialSecret: validated.payload.credentialSecret } : {}),
  }
}

/**
 * Derive the domain-separated 64-bit 4x4 uppercase hex SAS fingerprint and full SHA-256 digest
 * binding `(hubId, tokenId, machineId, daemonPubHex, noiseHandshakeHashHex)`.
 * @param input - Verified pairing SAS binding tuple.
 * @returns Formatted 4x4 short code (`XXXX-XXXX-XXXX-XXXX`) and full SHA-256 digest.
 */
export function derivePairingSas(input: DerivePairingSasInput): DerivedPairingSas {
  const fields = [
    PAIRING_SAS_DOMAIN,
    input.hubId,
    input.tokenId,
    input.machineId,
    input.daemonPubHex.toLowerCase(),
    input.noiseHandshakeHashHex.toLowerCase(),
  ]
  for (const field of fields) {
    if (field.includes('\0')) {
      throw new RangeError('SAS input fields must not contain NUL bytes.')
    }
  }
  if (!HEX_64_RE.test(input.daemonPubHex)) {
    throw new RangeError('daemonPubHex must be a 64-character hexadecimal Ed25519 public key.')
  }
  if (!HEX_64_RE.test(input.noiseHandshakeHashHex)) {
    throw new RangeError('noiseHandshakeHashHex must be a 64-character hexadecimal SHA-256 digest.')
  }

  const preimage = fields.join('\0')
  const fullSha256 = sha256Hex(preimage)
  const formatted = formatSasShortCode(fullSha256)
  return {
    shortCode: formatted.shortCode,
    fullSha256,
    fullSha256Hex: formatted.fullSha256Hex,
    displayDefault: formatted.displayDefault,
  }
}

// ============================================================================
// Real Noise_NK_25519_ChaChaPoly_SHA256 Handshake & Transport Cipher (Rev. 34)
// ============================================================================

function noiseHash(data: Buffer): Buffer {
  return createHash('sha256').update(data).digest()
}

function noiseHmac(key: Buffer, data: Buffer): Buffer {
  return createHmac('sha256', key).update(data).digest()
}

function noiseHkdf2(chainingKey: Buffer, inputKeyMaterial: Buffer): readonly [Buffer, Buffer] {
  const tempKey = noiseHmac(chainingKey, inputKeyMaterial)
  const out1 = noiseHmac(tempKey, Buffer.from([0x01]))
  const out2 = noiseHmac(tempKey, Buffer.concat([out1, Buffer.from([0x02])]))
  tempKey.fill(0)
  return [out1, out2]
}

function buildNoiseNonce(counter: bigint): Buffer {
  if (counter < 0n || counter >= MAX_NOISE_NONCE) {
    throw new RangeError('Noise AEAD nonce counter exhausted; rekey or reconnect required.')
  }
  const nonce = Buffer.alloc(NOISE_NONCE_BYTES)
  // First 4 bytes remain zero; bytes 4..11 carry 64-bit unsigned little-endian counter.
  nonce.writeBigUInt64LE(counter, 4)
  return nonce
}

function chachaPolyEncrypt(key: Buffer, counter: bigint, aad: Buffer, plaintext: Buffer): Buffer {
  const nonce = buildNoiseNonce(counter)
  const cipher = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: AEAD_TAG_BYTES })
  if (aad.byteLength > 0) {
    cipher.setAAD(aad, { plaintextLength: plaintext.byteLength })
  }
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const tag = cipher.getAuthTag()
  return Buffer.concat([ciphertext, tag])
}

function chachaPolyDecrypt(key: Buffer, counter: bigint, aad: Buffer, ciphertextWithTag: Buffer): Buffer {
  if (ciphertextWithTag.byteLength < AEAD_TAG_BYTES) {
    throw new Error('Noise AEAD ciphertext is shorter than the 16-byte Poly1305 authentication tag.')
  }
  const nonce = buildNoiseNonce(counter)
  const bodyLen = ciphertextWithTag.byteLength - AEAD_TAG_BYTES
  const ciphertext = ciphertextWithTag.subarray(0, bodyLen)
  const tag = ciphertextWithTag.subarray(bodyLen)
  const decipher = createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: AEAD_TAG_BYTES })
  decipher.setAuthTag(tag)
  if (aad.byteLength > 0) {
    decipher.setAAD(aad, { plaintextLength: ciphertext.byteLength })
  }
  return Buffer.concat([decipher.update(ciphertext), decipher.final()])
}

function x25519ComputeDh(privateKey: KeyObject, publicKey: KeyObject): Buffer {
  const shared = diffieHellman({ privateKey, publicKey })
  if (shared.byteLength !== RAW_KEY_BYTES || isAllZero(shared)) {
    throw new Error('Weak X25519 Diffie-Hellman shared secret rejected.')
  }
  return shared
}

class NoiseCipherState {
  #key: Buffer | null = null
  #nonce = 0n

  constructor(key: Buffer | null = null) {
    this.#key = key !== null ? Buffer.from(key) : null
  }

  initializeKey(key: Buffer | null): void {
    if (this.#key !== null) this.#key.fill(0)
    this.#key = key !== null ? Buffer.from(key) : null
    this.#nonce = 0n
  }

  getNonce(): bigint {
    return this.#nonce
  }

  encryptWithAd(ad: Buffer, plaintext: Buffer): Buffer {
    if (this.#key === null) return Buffer.from(plaintext)
    const out = chachaPolyEncrypt(this.#key, this.#nonce, ad, plaintext)
    this.#nonce += 1n
    return out
  }

  decryptWithAd(ad: Buffer, ciphertext: Buffer): Buffer {
    if (this.#key === null) return Buffer.from(ciphertext)
    const out = chachaPolyDecrypt(this.#key, this.#nonce, ad, ciphertext)
    this.#nonce += 1n
    return out
  }

  zeroize(): void {
    if (this.#key !== null) {
      this.#key.fill(0)
      this.#key = null
    }
  }
}

class NoiseSymmetricState {
  #cipher = new NoiseCipherState()
  #ck: Buffer
  #h: Buffer

  constructor(protocolName: string) {
    const nameBytes = Buffer.from(protocolName, 'utf8')
    this.#h = nameBytes.byteLength <= RAW_KEY_BYTES
      ? Buffer.concat([nameBytes, Buffer.alloc(RAW_KEY_BYTES - nameBytes.byteLength)])
      : noiseHash(nameBytes)
    this.#ck = Buffer.from(this.#h)
  }

  mixKey(ikm: Buffer): void {
    const [nextCk, tempK] = noiseHkdf2(this.#ck, ikm)
    this.#ck.fill(0)
    this.#ck = nextCk
    this.#cipher.initializeKey(tempK)
    tempK.fill(0)
  }

  mixHash(data: Buffer): void {
    this.#h = noiseHash(Buffer.concat([this.#h, data]))
  }

  encryptAndHash(plaintext: Buffer): Buffer {
    const ciphertext = this.#cipher.encryptWithAd(this.#h, plaintext)
    this.mixHash(ciphertext)
    return ciphertext
  }

  decryptAndHash(ciphertext: Buffer): Buffer {
    const plaintext = this.#cipher.decryptWithAd(this.#h, ciphertext)
    this.mixHash(ciphertext)
    return plaintext
  }

  getHandshakeHashHex(): Sha256Hex {
    return brandString<Sha256Hex>(this.#h.toString('hex'))
  }

  split(): readonly [NoiseCipherState, NoiseCipherState] {
    const [k1, k2] = noiseHkdf2(this.#ck, Buffer.alloc(0))
    const c1 = new NoiseCipherState(k1)
    const c2 = new NoiseCipherState(k2)
    k1.fill(0)
    k2.fill(0)
    this.#ck.fill(0)
    this.#cipher.zeroize()
    return [c1, c2]
  }
}

function createTransportSession(
  handshakeHashHex: Sha256Hex,
  sendCipher: NoiseCipherState,
  recvCipher: NoiseCipherState,
): NoiseTransportSession {
  return {
    handshakeHashHex,
    encrypt(plaintext: Uint8Array, aad?: Uint8Array): Uint8Array {
      const adBuf = aad !== undefined ? toBuffer(aad) : Buffer.alloc(0)
      return sendCipher.encryptWithAd(adBuf, toBuffer(plaintext))
    },
    decrypt(ciphertext: Uint8Array, aad?: Uint8Array): Uint8Array {
      const adBuf = aad !== undefined ? toBuffer(aad) : Buffer.alloc(0)
      return recvCipher.decryptWithAd(adBuf, toBuffer(ciphertext))
    },
    getSendNonce(): bigint {
      return sendCipher.getNonce()
    },
    getRecvNonce(): bigint {
      return recvCipher.getNonce()
    },
  }
}

/**
 * Create a `Noise_NK_25519_ChaChaPoly_SHA256` initiator handshake state machine.
 * Initiator knows responder's static X25519 public key ahead of time (`<- s`).
 * @param options - Responder pinned static public key and optional prologue.
 * @returns Stateful {@link NoiseNKInitiator} supporting `writeMessage1` then `readMessage2`.
 */
export function createNoiseNKInitiator(options: NoiseNKInitiatorOptions): NoiseNKInitiator {
  const responderStaticRaw = assertRawKeyHex(options.responderStaticPubHex, 'responderStaticPubHex')
  const responderStaticPub = x25519PublicKeyFromHex(options.responderStaticPubHex)

  const symmetric = new NoiseSymmetricState(NOISE_PROTOCOL_NAME)
  symmetric.mixHash(options.prologue !== undefined ? toBuffer(options.prologue) : Buffer.alloc(0))
  // NK pre-message: <- s
  symmetric.mixHash(responderStaticRaw)

  let phase: 'init' | 'msg1_sent' | 'established' = 'init'
  let localEphemeralPriv: KeyObject | null = null

  return {
    writeMessage1(payload?: Uint8Array): Uint8Array {
      if (phase !== 'init') {
        throw new Error(`Noise_NK initiator writeMessage1 invalid in phase "${phase}".`)
      }
      const eph = generateX25519KeyPair()
      localEphemeralPriv = x25519PrivateKeyFromDer(eph.privateKeyDer)
      const ePubRaw = Buffer.from(eph.publicKeyHex, 'hex')

      // -> e
      symmetric.mixHash(ePubRaw)
      // -> es
      const sharedEs = x25519ComputeDh(localEphemeralPriv, responderStaticPub)
      symmetric.mixKey(sharedEs)
      sharedEs.fill(0)

      const ct = symmetric.encryptAndHash(payload !== undefined ? toBuffer(payload) : Buffer.alloc(0))
      phase = 'msg1_sent'
      return Buffer.concat([ePubRaw, ct])
    },

    readMessage2(msg2: Uint8Array): NoiseInitiatorReadMessage2Result {
      if (phase !== 'msg1_sent' || localEphemeralPriv === null) {
        throw new Error(`Noise_NK initiator readMessage2 invalid in phase "${phase}".`)
      }
      const buf = toBuffer(msg2)
      if (buf.byteLength < RAW_KEY_BYTES + AEAD_TAG_BYTES) {
        throw new Error('Noise_NK message 2 is truncated.')
      }

      const rePubRaw = buf.subarray(0, RAW_KEY_BYTES)
      const rePub = x25519PublicKeyFromHex(rePubRaw.toString('hex'))
      // <- e
      symmetric.mixHash(rePubRaw)
      // <- ee
      const sharedEe = x25519ComputeDh(localEphemeralPriv, rePub)
      symmetric.mixKey(sharedEe)
      sharedEe.fill(0)

      const payload = symmetric.decryptAndHash(buf.subarray(RAW_KEY_BYTES))
      const handshakeHashHex = symmetric.getHandshakeHashHex()
      const [c1, c2] = symmetric.split()
      localEphemeralPriv = null
      phase = 'established'

      return {
        payload,
        handshakeHashHex,
        session: createTransportSession(handshakeHashHex, c1, c2),
      }
    },
  }
}

/**
 * Create a `Noise_NK_25519_ChaChaPoly_SHA256` responder handshake state machine.
 * Responder holds its static X25519 keypair matching the pre-shared static public key (`<- s`).
 * @param options - Responder static X25519 keypair and optional prologue.
 * @returns Stateful {@link NoiseNKResponder} supporting `readMessage1` then `writeMessage2`.
 */
export function createNoiseNKResponder(options: NoiseNKResponderOptions): NoiseNKResponder {
  const staticPriv = x25519PrivateKeyFromDer(options.staticPrivateKeyDer)
  const derivedPubHex = x25519PublicKeyToHex(createPublicKey(staticPriv))
  if (!timingSafeEqualHex(derivedPubHex, options.staticPublicKeyHex)) {
    throw new Error('Responder staticPublicKeyHex does not match staticPrivateKeyDer.')
  }
  const staticPubRaw = assertRawKeyHex(options.staticPublicKeyHex, 'staticPublicKeyHex')

  const symmetric = new NoiseSymmetricState(NOISE_PROTOCOL_NAME)
  symmetric.mixHash(options.prologue !== undefined ? toBuffer(options.prologue) : Buffer.alloc(0))
  // NK pre-message: <- s
  symmetric.mixHash(staticPubRaw)

  let phase: 'init' | 'msg1_received' | 'established' = 'init'
  let remoteEphemeralPub: KeyObject | null = null

  return {
    readMessage1(msg1: Uint8Array): { readonly payload: Uint8Array } {
      if (phase !== 'init') {
        throw new Error(`Noise_NK responder readMessage1 invalid in phase "${phase}".`)
      }
      const buf = toBuffer(msg1)
      if (buf.byteLength < RAW_KEY_BYTES + AEAD_TAG_BYTES) {
        throw new Error('Noise_NK message 1 is truncated.')
      }

      const rePubRaw = buf.subarray(0, RAW_KEY_BYTES)
      const rePub = x25519PublicKeyFromHex(rePubRaw.toString('hex'))
      // -> e
      symmetric.mixHash(rePubRaw)
      // -> es
      const sharedEs = x25519ComputeDh(staticPriv, rePub)
      symmetric.mixKey(sharedEs)
      sharedEs.fill(0)

      const payload = symmetric.decryptAndHash(buf.subarray(RAW_KEY_BYTES))
      remoteEphemeralPub = rePub
      phase = 'msg1_received'
      return { payload }
    },

    writeMessage2(payload?: Uint8Array): NoiseResponderWriteMessage2Result {
      if (phase !== 'msg1_received' || remoteEphemeralPub === null) {
        throw new Error(`Noise_NK responder writeMessage2 invalid in phase "${phase}".`)
      }

      const eph = generateX25519KeyPair()
      const localEphPriv = x25519PrivateKeyFromDer(eph.privateKeyDer)
      const ePubRaw = Buffer.from(eph.publicKeyHex, 'hex')

      // <- e
      symmetric.mixHash(ePubRaw)
      // <- ee
      const sharedEe = x25519ComputeDh(localEphPriv, remoteEphemeralPub)
      symmetric.mixKey(sharedEe)
      sharedEe.fill(0)

      const ct = symmetric.encryptAndHash(payload !== undefined ? toBuffer(payload) : Buffer.alloc(0))
      const handshakeHashHex = symmetric.getHandshakeHashHex()
      const [c1, c2] = symmetric.split()
      remoteEphemeralPub = null
      phase = 'established'

      return {
        message: Buffer.concat([ePubRaw, ct]),
        handshakeHashHex,
        // Responder transmits with c2 and receives with c1.
        session: createTransportSession(handshakeHashHex, c2, c1),
      }
    },
  }
}

// ============================================================================
// Signed ExecutionPolicyEnvelope & DirectAttachTicket
// ============================================================================

/**
 * Sign an {@link ExecutionPolicyPayload} with Cloud Hub's Ed25519 private key.
 * @param payload - Execution policy payload to sign.
 * @param hubEd25519PrivateKeyPem - Hub PKCS#8 PEM-encoded Ed25519 private key.
 * @returns Signed {@link ExecutionPolicyEnvelope}.
 */
export function signExecutionPolicyEnvelope(
  payload: ExecutionPolicyPayload,
  hubEd25519PrivateKeyPem: string,
): ExecutionPolicyEnvelope {
  const privKey = createPrivateKey(hubEd25519PrivateKeyPem)
  if (privKey.asymmetricKeyType !== 'ed25519') {
    throw new TypeError(`Expected ed25519 private key, received ${String(privKey.asymmetricKeyType)}.`)
  }
  const hubPubHex = ed25519PublicKeyToHex(createPublicKey(privKey))
  const signerHubEd25519PubB64 = ed25519PublicKeyHexToB64(hubPubHex)
  const signatureB64Url = ed25519Sign(privKey, `${EXECUTION_POLICY_SIGN_DOMAIN}${canonicalJson(payload)}`)
  return {
    payload,
    signerHubEd25519PubB64,
    signatureB64Url,
  }
}

function hasValidVersionAndTimestamps(rawEnvelope: unknown): boolean {
  if (typeof rawEnvelope !== 'object' || rawEnvelope === null) return false
  const env = rawEnvelope as Record<string, unknown>
  const payload = env['payload']
  if (typeof payload !== 'object' || payload === null) return false
  const rec = payload as Record<string, unknown>
  return rec['v'] === 1
    && typeof rec['issuedAtMs'] === 'number'
    && Number.isFinite(rec['issuedAtMs'])
    && typeof rec['expiresAtMs'] === 'number'
    && Number.isFinite(rec['expiresAtMs'])
}

/**
 * Verify an {@link ExecutionPolicyEnvelope} against the daemon's pinned Hub Ed25519 public key and clock.
 * @param envelope - Signed policy envelope received from Cloud Hub.
 * @param hubEd25519PubHex - Pinned 64-character hex Hub Ed25519 public key.
 * @param nowMs - Optional Unix timestamp in milliseconds for expiry verification (defaults to `Date.now()`).
 * @returns Discriminated {@link PolicyEnvelopeVerifyResult}.
 */
export function verifyExecutionPolicyEnvelope(
  envelope: ExecutionPolicyEnvelope,
  hubEd25519PubHex: string,
  nowMs: number = Date.now(),
): PolicyEnvelopeVerifyResult {
  if (!hasValidVersionAndTimestamps(envelope)) {
    return { ok: false, reason: 'malformed_payload', message: 'ExecutionPolicyEnvelope has missing payload, version, or timestamps.' }
  }

  let envelopeSignerHex: string
  try {
    envelopeSignerHex = ed25519PublicKeyB64ToHex(envelope.signerHubEd25519PubB64)
  } catch (_err) {
    return { ok: false, reason: 'signer_mismatch', message: 'ExecutionPolicyEnvelope signerHubEd25519PubB64 is malformed.' }
  }
  if (!timingSafeEqualHex(envelopeSignerHex, hubEd25519PubHex)) {
    return { ok: false, reason: 'signer_mismatch', message: 'ExecutionPolicyEnvelope signer key does not match pinned Hub key.' }
  }

  const signingMessage = `${EXECUTION_POLICY_SIGN_DOMAIN}${canonicalJson(envelope.payload)}`
  if (!ed25519Verify(hubEd25519PubHex, signingMessage, envelope.signatureB64Url)) {
    return { ok: false, reason: 'invalid_signature', message: 'ExecutionPolicyEnvelope Ed25519 signature verification failed.' }
  }

  if (nowMs >= envelope.payload.expiresAtMs) {
    return { ok: false, reason: 'expired', message: 'ExecutionPolicyEnvelope has expired.' }
  }

  return { ok: true, payload: envelope.payload }
}

/**
 * Sign a short-lived {@link DirectAttachTicketPayload} with Cloud Hub's Ed25519 private key.
 * @param payload - Scoped direct-attach ticket payload to sign.
 * @param hubEd25519PrivateKeyPem - Hub PKCS#8 PEM-encoded Ed25519 private key.
 * @returns Signed {@link DirectAttachTicket}.
 */
export function signDirectAttachTicket(
  payload: DirectAttachTicketPayload,
  hubEd25519PrivateKeyPem: string,
): DirectAttachTicket {
  const signatureB64Url = ed25519Sign(
    hubEd25519PrivateKeyPem,
    `${DIRECT_ATTACH_TICKET_SIGN_DOMAIN}${canonicalJson(payload)}`,
  )
  return {
    payload,
    signatureB64Url,
  }
}

/**
 * Verify a {@link DirectAttachTicket} against the pinned Hub Ed25519 public key and clock.
 * @param ticket - Signed direct-attach ticket presented by a client.
 * @param hubEd25519PubHex - Pinned 64-character hex Hub Ed25519 public key.
 * @param nowMs - Optional Unix timestamp in milliseconds for expiry verification (defaults to `Date.now()`).
 * @returns Discriminated {@link DirectAttachTicketVerifyResult}.
 */
export function verifyDirectAttachTicket(
  ticket: DirectAttachTicket,
  hubEd25519PubHex: string,
  nowMs: number = Date.now(),
): DirectAttachTicketVerifyResult {
  if (!hasValidVersionAndTimestamps(ticket)) {
    return { ok: false, reason: 'malformed_payload', message: 'DirectAttachTicket has missing payload, version, or timestamps.' }
  }

  const signingMessage = `${DIRECT_ATTACH_TICKET_SIGN_DOMAIN}${canonicalJson(ticket.payload)}`
  if (!ed25519Verify(hubEd25519PubHex, signingMessage, ticket.signatureB64Url)) {
    return { ok: false, reason: 'invalid_signature', message: 'DirectAttachTicket Ed25519 signature verification failed.' }
  }

  if (nowMs >= ticket.payload.expiresAtMs) {
    return { ok: false, reason: 'expired', message: 'DirectAttachTicket has expired.' }
  }

  return { ok: true, payload: ticket.payload }
}

// ============================================================================
// Relay Preimage Auth Helpers
// ============================================================================

function encodeLowerBase32Unpadded(bytes: Uint8Array): string {
  let bits = 0
  let value = 0
  let out = ''
  for (const byte of bytes) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      bits -= 5
      out += BASE32_LOWER_ALPHABET[(value >>> bits) & 0x1f] ?? ''
    }
  }
  if (bits > 0) {
    out += BASE32_LOWER_ALPHABET[(value << (5 - bits)) & 0x1f] ?? ''
  }
  return out
}

/**
 * Mint an opaque `rt-*` relay bearer token and its SHA-256 verifier hash for relay admission.
 * @param routeId - Target route identifier.
 * @returns Relay token (`rt-...`), route identifier, and SHA-256 verifier hash.
 */
export function createRelayToken(routeId: string): RelayTokenBundle {
  const trimmed = routeId.trim()
  if (trimmed.length === 0 || WHITESPACE_RE.test(trimmed)) {
    throw new RangeError('routeId must be a non-empty string without whitespace.')
  }
  const secret = randomBytes(RAW_KEY_BYTES).toString('base64url')
  const token: `rt-${string}` = trimmed.startsWith('rt-')
    ? `${trimmed as `rt-${string}`}.${secret}`
    : `rt-${trimmed}.${secret}`
  const verifierHash = sha256Hex(token)
  return {
    token,
    routeId: trimmed,
    verifierHash,
  }
}

/**
 * Verify a raw `Authorization: Bearer rt-...` header or bare `rt-...` token against an expected SHA-256 verifier hash.
 * @param rawBearer - Full `Authorization` header value or bare `rt-...` relay token.
 * @param expectedVerifierHash - Stored 64-character SHA-256 hex verifier hash.
 * @returns `true` only when the token hashes to `expectedVerifierHash` in constant time.
 */
export function verifyRelayToken(rawBearer: string, expectedVerifierHash: string): boolean {
  const trimmed = rawBearer.trim()
  const token = trimmed.startsWith('Bearer ') ? trimmed.slice('Bearer '.length).trim() : trimmed
  if (!token.startsWith('rt-') || token.length <= 3) return false
  return timingSafeEqualHex(sha256Hex(token), expectedVerifierHash)
}

/**
 * Derive a stateless `RouteAuthV1` preimage bundle matching the `dsh-relay` admission contract:
 * `routeId = "rt-" || lowerBase32Unpadded(SHA256("dsh-relay-route/1" || secret32B))`.
 * @param secretBytes - Optional 32-byte route secret (auto-generated via CSPRNG when omitted).
 * @returns Complete {@link RouteAuthV1} route identifier and bearer preimage.
 */
export function deriveStatelessRelayRouteAuth(secretBytes?: Uint8Array): RouteAuthV1 {
  const secret = secretBytes !== undefined ? toBuffer(secretBytes) : randomBytes(RAW_KEY_BYTES)
  if (secret.byteLength !== RAW_KEY_BYTES) {
    throw new RangeError(`Stateless relay route secret must be 32 bytes, received ${secret.byteLength}.`)
  }
  const digest = createHash('sha256')
    .update(Buffer.from(RELAY_ROUTE_DOMAIN, 'utf8'))
    .update(secret)
    .digest()
  const routeId = brandString<RouteId>(`rt-${encodeLowerBase32Unpadded(digest)}`)
  const bearerPreimage: `preimage.v1.${string}` = `${RELAY_PREIMAGE_PREFIX}${secret.toString('base64url')}`
  return {
    v: 1,
    routeId,
    derivationDomain: RELAY_ROUTE_DOMAIN,
    bearerPreimage,
  }
}

/**
 * Verify a stateless `dsh-relay` `Authorization: Bearer preimage.v1.<43-b64url>` header against a `routeId`.
 * @param routeId - Target `rt-<52 lower-base32>` route identifier.
 * @param rawBearerOrPreimage - Full `Authorization` header or bare `preimage.v1.<secret>` token.
 * @returns `true` only when the preimage hashes to `routeId` in constant time.
 */
export function verifyStatelessRelayPreimage(routeId: string, rawBearerOrPreimage: string): boolean {
  const parsed = parseRelayBearerPreimage(rawBearerOrPreimage)
  if (parsed === null) return false
  const secret = Buffer.from(parsed.secretB64Url, 'base64url')
  if (secret.byteLength !== RAW_KEY_BYTES) return false
  const derived = deriveStatelessRelayRouteAuth(secret)
  const expectedBuf = Buffer.from(routeId, 'utf8')
  const actualBuf = Buffer.from(derived.routeId, 'utf8')
  if (expectedBuf.byteLength !== actualBuf.byteLength) return false
  return timingSafeEqual(expectedBuf, actualBuf)
}
