/**
 * Pairing token schemas (`PairingTokenV1`), self-describing token prefix dispatcher
 * (`dsh_pair_v1_` / `dsh_ak_v1_` / `DSH_JOIN_TOKEN`), anti-race `ClaimMacPayload`,
 * Hub SHA-256 `CredentialVerifierHash`, same-origin SSRF validation, and
 * domain-separated 64-bit 4x4 uppercase hex SAS fingerprint utilities.
 *
 * @module @deepseek-ai/dsh-daemon-protocol/pairing
 */

import { brandString, type Branded } from '@deepseek-ai/dsh-brand'
import {
  isValidMachineId,
  isValidSha256Hex,
  type Ed25519PublicKeyB64,
  type Ed25519SignatureB64Url,
  type MachineId,
  type RouteId,
  type Sha256Hex,
  type X25519PublicKeyB64,
} from './transport.ts'

/** Nominal identifier for a single-owner self-hosted DSH Cloud Hub (`hub_<id>`). */
export type HubId = Branded<'HubId'>

/** Nominal identifier for a single-use pairing token (`jtk_<hex>`). */
export type PairingTokenId = Branded<'PairingTokenId'>

/**
 * Hub-stored lowercase 64-character SHA-256 verifier hash of a daemon credential.
 * Cloud Hub MUST store only this hash and compare exclusively with `timingSafeEqual`.
 */
export type CredentialVerifierHash = Branded<'CredentialVerifierHash'>

/** Self-describing pairing token prefixes supported by the `dsh daemon join` dispatcher. */
export const PAIRING_TOKEN_PREFIXES = {
  /** 30-minute single-use persistent machine pairing token. */
  PERSISTENT: 'dsh_pair_v1_',
  /** Headless CI / automation API key token. */
  HEADLESS_API_KEY: 'dsh_ak_v1_',
  /** 5-minute single-use ephemeral sandbox join token carried via `DSH_JOIN_TOKEN`. */
  EPHEMERAL_JOIN: 'dshj_v1_',
} as const

/** Environment variable carrying 5-minute ephemeral sandbox tokens (scrubbed on daemon boot). */
export const PAIRING_TOKEN_ENV_VAR = 'DSH_JOIN_TOKEN' as const

/** Primary interactive CLI channel (`dsh daemon join --stdin-token`) preventing shell history / `ps` argv leaks. */
export const PAIRING_PRIMARY_CLI_FLAG = '--stdin-token' as const

/** Authoritative pairing token TTL bounds in milliseconds. */
export const PAIRING_TOKEN_TTL_MS = {
  /** 30 minutes for persistent machine pairing (`dsh_pair_v1_`). */
  persistent: 1_800_000,
  /** 5 minutes for zero-touch ephemeral cloud sandboxes (`DSH_JOIN_TOKEN` / `dshj_v1_`). */
  ephemeral: 300_000,
} as const

/** Domain separator for anti-race `claimMac` computation. */
export const CLAIM_MAC_DOMAIN = 'dsh-daemon-claim-mac/v1' as const

/** Domain separator for terminal SAS fingerprint derivation. */
export const SAS_DOMAIN_SEPARATOR = 'dsh-sas-v1' as const

/**
 * Architectural security invariants enforced on pairing tokens and trust root.
 * Single-owner self-hosted Cloud Hub is the trust root (multi-tenant workspace E2EE is rejected).
 */
export const PAIRING_SECURITY_INVARIANTS = {
  trustModel: 'single_owner_self_hosted_hub',
  workspaceMultiTenantE2ee: false,
  requireOfflineEd25519VerifyBeforeNetwork: true,
  hubCredentialStorage: 'sha256_verifier_only',
  hubVerifierComparison: 'timing_safe_equal',
  forbidTokenInUrl: true,
  forbidTokenInUnitFiles: true,
} as const

/**
 * Permitted input channels for delivering a pairing token to `dshd`.
 * URL query strings, CLI argv tokens, and OS unit files are structurally excluded.
 */
export type PairingTokenInputChannel = 'stdin_token' | 'env_dsh_join_token'

/** Fine-grained capability permissions bounded by `PairingTokenV1.permissionCeiling`. */
export type DaemonPermission =
  | 'fs.read'
  | 'fs.write'
  | 'subprocess.exec'
  | 'sandbox.run'
  | 'git.read'
  | 'git.write'
  | 'worktree.manage'
  | 'pty.attach'
  | 'lsp.run'
  | 'mcp.stdio'
  | 'ptc.eval'
  | 'jobs.manage'
  | 'acp.run'
  | 'desktop.gui'

/** Optional Tailnet bootstrap hint enabling immediate Tier 1A direct connectivity. */
export interface DirectTailscaleHint {
  /** Hub Tailscale IPv4 (`100.64.0.0/10`) or ULA IPv6 address. */
  readonly tailscaleIp: string
  /** Hub daemon listener port on the Tailnet interface. */
  readonly port: number
}

/** Optional stateless `dsh-relay` bootstrap parameters embedded in a pairing token. */
export interface PairingRelayBootstrap {
  /** Relay WebSocket endpoint (`wss://...`). */
  readonly relayUrl: `wss://${string}`
  /** Derived stateless `rt-*` route identifier. */
  readonly routeId: RouteId
  /** Unpadded 43-char base64url route preimage secret. */
  readonly routeSecretB64Url: string
}

/** Common fields shared by all `PairingTokenV1` payload variants. */
export interface PairingTokenBaseV1 {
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
  /** Authoritative Hub HTTPS origin (`https://...`); subject to same-origin SSRF verification. */
  readonly hubUrl: `https://${string}`
  /** Pinned Hub X25519 static public key for `Noise_NK`. */
  readonly hubNoiseStaticPubB64: X25519PublicKeyB64
  /** Pinned Hub Ed25519 verification key for offline signature and policy envelope checks. */
  readonly hubVerifyEd25519PubB64: Ed25519PublicKeyB64
  /** Optional Tailscale direct bootstrap hint. */
  readonly directTailscaleHint?: DirectTailscaleHint
  /** Optional blind `dsh-relay` bootstrap route. */
  readonly relay?: PairingRelayBootstrap
  /** Optional suggested machine label. */
  readonly suggestedName?: string
  /** Default tags assigned on successful registration. */
  readonly defaultTags: readonly string[]
  /** Maximum permission ceiling permitted for this machine. */
  readonly permissionCeiling: readonly DaemonPermission[]
}

/** 30-minute single-use persistent machine pairing payload (`dsh_pair_v1_`). */
export interface PersistentPairingTokenV1 extends PairingTokenBaseV1 {
  /** Discriminator for persistent interactive pairing. */
  readonly kind: 'persistent'
  /** Persistent pairing tokens are strictly single-use. */
  readonly singleUse: true
  /** Whether terminal SAS confirmation is required (defaults to `true`). */
  readonly requireTerminalFingerprintConfirm: boolean
}

/** 5-minute single-use zero-touch ephemeral cloud sandbox payload (`DSH_JOIN_TOKEN` / `dshj_v1_`). */
export interface EphemeralPairingTokenV1 extends PairingTokenBaseV1 {
  /** Discriminator for zero-touch ephemeral sandbox join. */
  readonly kind: 'ephemeral'
  /** Ephemeral join tokens are strictly single-use. */
  readonly singleUse: true
  /** Ephemeral sandboxes run non-interactively and MUST NOT block on terminal SAS prompt. */
  readonly requireTerminalFingerprintConfirm: false
  /** Preallocated Hub `MachineId` bound to this ephemeral instance. */
  readonly preallocatedMachineId: MachineId
  /** Monotonic destroy fence epoch preventing post-destroy late joins. */
  readonly destroyEpoch: number
}

/** Headless CI / automation API key pairing payload (`dsh_ak_v1_`). */
export interface HeadlessApiKeyTokenV1 extends PairingTokenBaseV1 {
  /** Discriminator for headless CI / automation key bootstrap. */
  readonly kind: 'headless_ci'
  /** Reusable within expiry and key revocation bounds. */
  readonly singleUse: false
  /** Headless CI runs non-interactively without terminal SAS confirmation. */
  readonly requireTerminalFingerprintConfirm: false
  /** Stable key identifier for audit and revocation (`dak_<id>`). */
  readonly keyId: `dak_${string}`
  /** Allowed tag set this CI key may attach to spawned machines. */
  readonly allowedTags: readonly string[]
  /** Whether re-joining with an existing machine label replaces the prior registration. */
  readonly replaceExisting: boolean
}

/**
 * Discriminated union of all version-1 pairing token payloads.
 * Illegal states (such as ephemeral tokens missing `destroyEpoch` or requiring interactive SAS) are unrepresentable.
 */
export type PairingTokenV1 =
  | PersistentPairingTokenV1
  | EphemeralPairingTokenV1
  | HeadlessApiKeyTokenV1

/**
 * Signed token verification state enforcing offline Ed25519 signature verification
 * BEFORE any outbound network connection is opened.
 */
export type PairingTokenVerificationState =
  | {
    readonly status: 'unverified'
    readonly rawPayloadB64Url: string
    readonly signatureB64Url: Ed25519SignatureB64Url
  }
  | {
    readonly status: 'verified_offline'
    readonly payload: PairingTokenV1
    readonly signatureB64Url: Ed25519SignatureB64Url
    readonly verifiedAtMs: number
  }
  | {
    readonly status: 'rejected_offline'
    readonly reason:
      | 'invalid_signature'
      | 'expired'
      | 'malformed_payload'
      | 'ssrf_origin_mismatch'
      | 'unsupported_version'
  }

/** Error codes returned by the deterministic pairing token prefix dispatcher. */
export type PairingTokenDispatchErrorCode =
  | 'empty_token'
  | 'token_in_url_forbidden'
  | 'whitespace_forbidden'
  | 'unknown_prefix'
  | 'missing_ed25519_signature'
  | 'malformed_encoding'

/** Discriminated result of parsing a raw pairing token string via {@link dispatchPairingToken}. */
export type PairingTokenDispatchResult =
  | {
    readonly ok: true
    readonly kind: 'persistent'
    readonly prefix: typeof PAIRING_TOKEN_PREFIXES.PERSISTENT
    readonly channel: PairingTokenInputChannel
    readonly ttlMs: typeof PAIRING_TOKEN_TTL_MS.persistent
    readonly requiresOfflineEd25519Verify: true
    readonly payloadB64Url: string
    readonly signatureB64Url: Ed25519SignatureB64Url
  }
  | {
    readonly ok: true
    readonly kind: 'headless_ci'
    readonly prefix: typeof PAIRING_TOKEN_PREFIXES.HEADLESS_API_KEY
    readonly channel: PairingTokenInputChannel
    readonly requiresOfflineEd25519Verify: false
    readonly keySecret: string
  }
  | {
    readonly ok: true
    readonly kind: 'ephemeral'
    readonly prefix: typeof PAIRING_TOKEN_PREFIXES.EPHEMERAL_JOIN
    readonly envVar: typeof PAIRING_TOKEN_ENV_VAR
    readonly channel: PairingTokenInputChannel
    readonly ttlMs: typeof PAIRING_TOKEN_TTL_MS.ephemeral
    readonly requiresOfflineEd25519Verify: true
    readonly payloadB64Url: string
    readonly signatureB64Url: Ed25519SignatureB64Url
  }
  | {
    readonly ok: false
    readonly code: PairingTokenDispatchErrorCode
    readonly message: string
  }

/**
 * Anti-race claim MAC payload bound to the active Noise handshake and daemon keys
 * so a leaked pairing token cannot be preemptively claimed by an attacker mid-handshake.
 */
export interface ClaimMacPayload {
  /** Fixed domain separator (`dsh-daemon-claim-mac/v1`). */
  readonly domain: typeof CLAIM_MAC_DOMAIN
  /** Target Cloud Hub identifier. */
  readonly hubId: HubId
  /** Single-use pairing token identifier being claimed. */
  readonly tokenId: PairingTokenId
  /** Claiming machine identifier. */
  readonly machineId: MachineId
  /** Claiming daemon Ed25519 public key. */
  readonly daemonEd25519PubB64: Ed25519PublicKeyB64
  /** Claiming daemon X25519 static Noise public key. */
  readonly daemonNoiseStaticPubB64: X25519PublicKeyB64
  /** SHA-256 transcript hash of the active `Noise_NK` handshake. */
  readonly noiseHandshakeHashHex: Sha256Hex
  /** Client claim timestamp in Unix milliseconds. */
  readonly claimedAtMs: number
  /** Single-use CSPRNG nonce encoded as base64url. */
  readonly nonceB64Url: string
}

/** Wire envelope pairing a {@link ClaimMacPayload} with its computed MAC hex digest. */
export interface ClaimMacEnvelope {
  /** Structured claim fields covered by the MAC. */
  readonly payload: ClaimMacPayload
  /** Hex-encoded SHA-256 MAC tag. */
  readonly macHex: Sha256Hex
}

/** Hub-side persisted verifier entry (never stores plaintext secrets). */
export interface CredentialVerifierRecord {
  /** Digest algorithm (SHA-256). */
  readonly algorithm: 'sha256'
  /** Lowercase 64-char SHA-256 hex digest of the issued daemon credential. */
  readonly verifierHash: CredentialVerifierHash
  /** Required constant-time verification primitive. */
  readonly compareMode: 'timing_safe_equal'
  /** Creation timestamp in Unix milliseconds. */
  readonly createdAtMs: number
  /** Optional revocation timestamp in Unix milliseconds. */
  readonly revokedAtMs?: number
}

/**
 * Canonical inputs bound into the domain-separated SHA-256 terminal SAS fingerprint:
 * `(hubId, tokenId, machineId, daemonPub, noiseHandshakeHash)`.
 */
export interface SasBindingInput {
  /** Authoritative Cloud Hub identifier. */
  readonly hubId: HubId
  /** Pairing token identifier being redeemed. */
  readonly tokenId: PairingTokenId
  /** Machine identifier being paired. */
  readonly machineId: MachineId
  /** Daemon Ed25519 public key (base64). */
  readonly daemonPub: Ed25519PublicKeyB64
  /** `Noise_NK` handshake transcript hash (64-char lowercase hex). */
  readonly noiseHandshakeHash: Sha256Hex
}

/** Formatted SAS fingerprint for terminal and Web UI visual confirmation. */
export interface SasFingerprintDisplay {
  /** Default display: 64-bit 4x4 uppercase hex short code (e.g. `A91F-44C0-7B3E-91D2`). */
  readonly shortCode: string
  /** Collapsible full 64-character lowercase SHA-256 digest. */
  readonly fullSha256Hex: Sha256Hex
  /** Default UI presentation mode. */
  readonly displayDefault: 'short_code_64bit_4x4'
}

/** Discriminated state machine for terminal + Web UI SAS confirmation. */
export type SasVerificationState =
  | {
    readonly status: 'pending_confirmation'
    readonly fingerprint: SasFingerprintDisplay
    readonly expiresAtMs: number
  }
  | {
    readonly status: 'confirmed'
    readonly fingerprint: SasFingerprintDisplay
    readonly confirmedAtMs: number
    readonly confirmedBy: 'dual_terminal_and_web' | 'cli_yes_and_web'
  }
  | {
    readonly status: 'rejected'
    readonly reason: 'sas_mismatch' | 'expired' | 'cancelled' | 'key_pin_mismatch'
    readonly rejectedAtMs: number
  }
  | {
    readonly status: 'bypassed_ephemeral'
    readonly machineId: MachineId
    readonly destroyEpoch: number
  }

const HUB_ID_RE = /^hub_[a-z0-9][a-z0-9_-]{3,63}$/u
const TOKEN_ID_RE = /^jtk_[0-9a-f]{16,64}$/u
const B64URL_RE = /^[A-Za-z0-9_-]+$/u
const SAS_SHORT_CODE_RE = /^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/u
const URL_SCHEME_OR_QUERY_RE = /^(?:https?|wss?):\/\/|[?&#]token=/iu
const WHITESPACE_RE = /\s/u
const UTF8_ENCODER = new TextEncoder()

/**
 * Validate whether a string matches the `hub_<id>` Hub identifier grammar.
 * @param value - Candidate Hub ID string.
 * @returns `true` when valid.
 */
export function isValidHubId(value: string): value is HubId {
  return HUB_ID_RE.test(value)
}

/**
 * Validate whether a string matches the `jtk_<hex>` pairing token identifier grammar.
 * @param value - Candidate token ID string.
 * @returns `true` when valid.
 */
export function isValidPairingTokenId(value: string): value is PairingTokenId {
  return TOKEN_ID_RE.test(value)
}

/**
 * Validate whether a string is a valid 64-char lowercase hex SHA-256 `CredentialVerifierHash`.
 * @param value - Candidate verifier hash string.
 * @returns `true` when `value` is a valid `CredentialVerifierHash`.
 */
export function isValidCredentialVerifierHash(value: string): value is CredentialVerifierHash {
  return isValidSha256Hex(value)
}

/**
 * Brand a validated SHA-256 verifier hash string.
 * @param value - Candidate lowercase 64-char hex digest.
 * @returns Branded `CredentialVerifierHash`, or `null` if invalid.
 */
export function parseCredentialVerifierHash(value: string): CredentialVerifierHash | null {
  return isValidCredentialVerifierHash(value) ? brandString<CredentialVerifierHash>(value) : null
}

function splitSignedTokenBody(
  body: string,
): { readonly ok: true; readonly payloadB64Url: string; readonly signatureB64Url: Ed25519SignatureB64Url }
  | { readonly ok: false; readonly code: 'missing_ed25519_signature' | 'malformed_encoding'; readonly message: string } {
  const parts = body.split('.')
  if (parts.length !== 2) {
    return {
      ok: false,
      code: 'missing_ed25519_signature',
      message: 'Signed pairing tokens must carry <base64urlPayload>.<base64urlEd25519Sig> for offline verification.',
    }
  }
  const [payloadB64Url, sig] = parts
  if (
    payloadB64Url === undefined
    || sig === undefined
    || payloadB64Url.length < 16
    || sig.length < 64
    || !B64URL_RE.test(payloadB64Url)
    || !B64URL_RE.test(sig)
  ) {
    return {
      ok: false,
      code: 'malformed_encoding',
      message: 'Pairing token payload or Ed25519 signature is not valid unpadded base64url.',
    }
  }
  return {
    ok: true,
    payloadB64Url,
    signatureB64Url: brandString<Ed25519SignatureB64Url>(sig),
  }
}

/**
 * Self-describing pairing token prefix dispatcher.
 * Supports `dsh_pair_v1_` (30m persistent), `dsh_ak_v1_` (headless CI), and `dshj_v1_` (5m ephemeral via `DSH_JOIN_TOKEN`).
 * Rejects URLs, query parameters, and tokens missing mandatory offline Ed25519 signature envelopes.
 * @param rawToken - Raw token read from `--stdin-token` or `DSH_JOIN_TOKEN`.
 * @param channel - Input channel used to deliver the token (defaults to `'stdin_token'`).
 * @returns Discriminated dispatch result suitable for offline verification before network I/O.
 */
export function dispatchPairingToken(
  rawToken: string,
  channel: PairingTokenInputChannel = 'stdin_token',
): PairingTokenDispatchResult {
  const trimmed = rawToken.trim()
  if (trimmed.length === 0) {
    return {
      ok: false,
      code: 'empty_token',
      message: 'Pairing token must not be empty.',
    }
  }
  if (URL_SCHEME_OR_QUERY_RE.test(trimmed)) {
    return {
      ok: false,
      code: 'token_in_url_forbidden',
      message: 'Pairing tokens must never be embedded in URLs or query strings.',
    }
  }
  if (WHITESPACE_RE.test(trimmed)) {
    return {
      ok: false,
      code: 'whitespace_forbidden',
      message: 'Pairing token must not contain embedded whitespace.',
    }
  }

  if (trimmed.startsWith(PAIRING_TOKEN_PREFIXES.PERSISTENT)) {
    const body = trimmed.slice(PAIRING_TOKEN_PREFIXES.PERSISTENT.length)
    const split = splitSignedTokenBody(body)
    if (!split.ok) return split
    return {
      ok: true,
      kind: 'persistent',
      prefix: PAIRING_TOKEN_PREFIXES.PERSISTENT,
      channel,
      ttlMs: PAIRING_TOKEN_TTL_MS.persistent,
      requiresOfflineEd25519Verify: true,
      payloadB64Url: split.payloadB64Url,
      signatureB64Url: split.signatureB64Url,
    }
  }

  if (trimmed.startsWith(PAIRING_TOKEN_PREFIXES.EPHEMERAL_JOIN)) {
    const body = trimmed.slice(PAIRING_TOKEN_PREFIXES.EPHEMERAL_JOIN.length)
    const split = splitSignedTokenBody(body)
    if (!split.ok) return split
    return {
      ok: true,
      kind: 'ephemeral',
      prefix: PAIRING_TOKEN_PREFIXES.EPHEMERAL_JOIN,
      envVar: PAIRING_TOKEN_ENV_VAR,
      channel,
      ttlMs: PAIRING_TOKEN_TTL_MS.ephemeral,
      requiresOfflineEd25519Verify: true,
      payloadB64Url: split.payloadB64Url,
      signatureB64Url: split.signatureB64Url,
    }
  }

  if (trimmed.startsWith(PAIRING_TOKEN_PREFIXES.HEADLESS_API_KEY)) {
    const keySecret = trimmed.slice(PAIRING_TOKEN_PREFIXES.HEADLESS_API_KEY.length)
    if (keySecret.length < 24 || !B64URL_RE.test(keySecret)) {
      return {
        ok: false,
        code: 'malformed_encoding',
        message: 'Headless API key token body must be at least 24 base64url characters.',
      }
    }
    return {
      ok: true,
      kind: 'headless_ci',
      prefix: PAIRING_TOKEN_PREFIXES.HEADLESS_API_KEY,
      channel,
      requiresOfflineEd25519Verify: false,
      keySecret,
    }
  }

  return {
    ok: false,
    code: 'unknown_prefix',
    message: `Unsupported pairing token prefix; expected ${PAIRING_TOKEN_PREFIXES.PERSISTENT}, ${PAIRING_TOKEN_PREFIXES.HEADLESS_API_KEY}, or ${PAIRING_TOKEN_PREFIXES.EPHEMERAL_JOIN}.`,
  }
}

/**
 * Dispatch an ephemeral sandbox token directly from an environment map (`DSH_JOIN_TOKEN`).
 * @param env - Process environment snapshot containing `DSH_JOIN_TOKEN`.
 * @returns Dispatch result tagged with the `'env_dsh_join_token'` channel.
 */
export function dispatchPairingTokenFromEnv(
  env: Readonly<Record<string, string | undefined>>,
): PairingTokenDispatchResult {
  const raw = env[PAIRING_TOKEN_ENV_VAR]
  if (raw === undefined) {
    return {
      ok: false,
      code: 'empty_token',
      message: `Environment variable ${PAIRING_TOKEN_ENV_VAR} is not set.`,
    }
  }
  return dispatchPairingToken(raw, 'env_dsh_join_token')
}

/**
 * Pure same-origin SSRF guard for pairing and daemon WebSocket endpoints.
 * Requires TLS (`https:` or `wss:`), forbids embedded credentials (`userinfo@`),
 * and verifies exact hostname + effective port equality with the expected Hub origin.
 * @param expectedHubUrl - Authoritative `https://` Hub URL pinned in the signed token.
 * @param candidateUrl - Target `https://` or `wss://` URL to verify before dialing.
 * @returns `true` only when `candidateUrl` shares the exact TLS origin of `expectedHubUrl`.
 */
export function isSameOriginHubUrl(expectedHubUrl: string, candidateUrl: string): boolean {
  let expected: URL
  let candidate: URL
  try {
    expected = new URL(expectedHubUrl)
    candidate = new URL(candidateUrl)
  } catch (_invalidUrl) {
    return false
  }
  if (expected.protocol !== 'https:') return false
  if (candidate.protocol !== 'https:' && candidate.protocol !== 'wss:') return false
  if (expected.username !== '' || expected.password !== '') return false
  if (candidate.username !== '' || candidate.password !== '') return false
  const expectedPort = expected.port === '' ? '443' : expected.port
  const candidatePort = candidate.port === '' ? '443' : candidate.port
  return expected.hostname.toLowerCase() === candidate.hostname.toLowerCase()
    && expectedPort === candidatePort
}

function encodeLengthPrefixedUtf8(field: string): Uint8Array {
  const bytes = UTF8_ENCODER.encode(field)
  const out = new Uint8Array(4 + bytes.length)
  const view = new DataView(out.buffer)
  view.setUint32(0, bytes.length, false)
  out.set(bytes, 4)
  return out
}

/**
 * Build the deterministic, length-prefixed, domain-separated preimage bytes for
 * SHA-256 SAS fingerprint computation binding `(hubId, tokenId, machineId, daemonPub, noiseHandshakeHash)`.
 * Callers hash the returned bytes with SHA-256 and pass the digest to {@link formatSasShortCode}.
 * @param input - Verified SAS binding tuple.
 * @returns Canonical byte sequence safe against delimiter-collision ambiguity.
 */
export function buildSasPreimage(input: SasBindingInput): Uint8Array {
  if (!isValidHubId(input.hubId)) {
    throw new RangeError('Invalid hubId for SAS preimage; expected hub_<id>.')
  }
  if (!isValidPairingTokenId(input.tokenId)) {
    throw new RangeError('Invalid tokenId for SAS preimage; expected jtk_<hex>.')
  }
  if (!isValidMachineId(input.machineId)) {
    throw new RangeError('Invalid machineId for SAS preimage; expected mch_<id>.')
  }
  if (!isValidSha256Hex(input.noiseHandshakeHash)) {
    throw new RangeError('noiseHandshakeHash must be a 64-character lowercase hex SHA-256 digest.')
  }
  const chunks: readonly Uint8Array[] = [
    encodeLengthPrefixedUtf8(SAS_DOMAIN_SEPARATOR),
    encodeLengthPrefixedUtf8(input.hubId),
    encodeLengthPrefixedUtf8(input.tokenId),
    encodeLengthPrefixedUtf8(input.machineId),
    encodeLengthPrefixedUtf8(input.daemonPub),
    encodeLengthPrefixedUtf8(input.noiseHandshakeHash),
  ]
  let totalLength = 0
  for (const chunk of chunks) totalLength += chunk.length
  const combined = new Uint8Array(totalLength)
  let offset = 0
  for (const chunk of chunks) {
    combined.set(chunk, offset)
    offset += chunk.length
  }
  return combined
}

/**
 * Format a 32-byte SHA-256 digest (bytes or 64-char hex) into the authoritative
 * 64-bit 4x4 uppercase hex SAS short code (e.g. `A91F-44C0-7B3E-91D2`) plus full 64-char SHA-256.
 * @param digest - 32-byte `Uint8Array` or 64-character hex SHA-256 digest of {@link buildSasPreimage}.
 * @returns Formatted {@link SasFingerprintDisplay}.
 */
export function formatSasShortCode(digest: Sha256Hex | Uint8Array): SasFingerprintDisplay {
  let fullHex: string
  if (typeof digest === 'string') {
    const normalized = digest.toLowerCase()
    if (!isValidSha256Hex(normalized)) {
      throw new RangeError('SAS digest string must be a 64-character hexadecimal SHA-256 value.')
    }
    fullHex = normalized
  } else {
    if (digest.byteLength !== 32) {
      throw new RangeError(`SAS digest bytes must be exactly 32 bytes, received ${digest.byteLength}.`)
    }
    let hex = ''
    for (const byte of digest) {
      hex += byte.toString(16).padStart(2, '0')
    }
    fullHex = hex
  }
  const lead16Upper = fullHex.slice(0, 16).toUpperCase()
  const shortCode = `${lead16Upper.slice(0, 4)}-${lead16Upper.slice(4, 8)}-${lead16Upper.slice(8, 12)}-${lead16Upper.slice(12, 16)}`
  return {
    shortCode,
    fullSha256Hex: brandString<Sha256Hex>(fullHex),
    displayDefault: 'short_code_64bit_4x4',
  }
}

/**
 * Validate whether a string matches the 64-bit 4x4 uppercase hex SAS short-code grammar (`XXXX-XXXX-XXXX-XXXX`).
 * @param code - Candidate SAS short code string.
 * @returns `true` when `code` matches `^[0-9A-F]{4}(-[0-9A-F]{4}){3}$`.
 */
export function isValidSasShortCode(code: string): boolean {
  return SAS_SHORT_CODE_RE.test(code)
}
