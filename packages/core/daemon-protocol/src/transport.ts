/**
 * Transport primitives, machine identity, multi-path endpoint selection,
 * `rt-*` stateless relay preimage authorization, Noise_NK handshake state,
 * unified heartbeat/backoff constants, and RTT hysteresis switching contracts
 * for DSH Cloud Hub and paired `dshd` daemons.
 *
 * @module @deepseek-ai/dsh-daemon-protocol/transport
 */

import { brandNumber, brandString, type Branded, type BrandedNumber } from '@deepseek-ai/dsh-brand'

/** Nominal identifier for a paired or ephemeral `dshd` machine (`mch_<id>`). */
export type MachineId = Branded<'MachineId'>

/** Strictly positive monotonic carrier connection epoch (`>= 1`). */
export type CarrierEpoch = BrandedNumber<'CarrierEpoch'>

/** Stateless blind-relay route identifier (`rt-<52 lower-base32 chars>`). */
export type RouteId = Branded<'RouteId'>

/** Base64-encoded 32-byte Ed25519 public key. */
export type Ed25519PublicKeyB64 = Branded<'Ed25519PublicKeyB64'>

/** Base64-encoded 32-byte X25519 static or ephemeral public key. */
export type X25519PublicKeyB64 = Branded<'X25519PublicKeyB64'>

/** Base64url-encoded 64-byte Ed25519 signature (unpadded). */
export type Ed25519SignatureB64Url = Branded<'Ed25519SignatureB64Url'>

/** Lowercase 64-character hexadecimal SHA-256 digest. */
export type Sha256Hex = Branded<'Sha256Hex'>

/** Supported daemon operating system platforms. */
export type DaemonPlatform = 'darwin' | 'linux' | 'win32'

/** Supported daemon CPU architectures. */
export type DaemonArch = 'arm64' | 'x64'

/** Execution tiers a `dshd` node may advertise. */
export type DaemonExecutionTier = 'exec' | 'runner'

/** Native OS process-confinement backend detected on a `dshd` host. */
export type DaemonSandboxCapability = 'seatbelt' | 'bwrap_landlock' | 'windows_acl' | 'none'

/** Lifecycle persistence category of a registered machine. */
export type MachineLifecycleKind = 'persistent' | 'ephemeral'

/** Authoritative Hub-tracked online state of a `MachineNode`. */
export type MachineOnlineStatus =
  | 'pending_pairing'
  | 'online'
  | 'offline'
  | 'draining'
  | 'revoked'
  | 'archived'

/** Canonical Noise handshake suite pinned end-to-end across all network carriers. */
export const NOISE_PROTOCOL_NAME = 'Noise_NK_25519_ChaChaPoly_SHA256' as const

/** Domain separator used to derive stateless `rt-*` relay route identifiers. */
export const RELAY_ROUTE_DOMAIN = 'dsh-relay-route/1' as const

/** Bearer preimage prefix required by stateless `dsh-relay` admission. */
export const RELAY_PREIMAGE_PREFIX = 'preimage.v1.' as const

/** Application-layer heartbeat ping interval in milliseconds (10s). */
export const HEARTBEAT_PING_INTERVAL_MS = 10_000 as const

/** Single heartbeat ping timeout in milliseconds (15s). */
export const HEARTBEAT_PING_TIMEOUT_MS = 15_000 as const

/** Consecutive missed heartbeat pings before declaring carrier loss (2 misses). */
export const HEARTBEAT_MAX_CONSECUTIVE_MISSES = 2 as const

/** Effective heartbeat failure timeout in milliseconds (`15_000 * 2 = 30_000`). */
export const HEARTBEAT_EFFECTIVE_TIMEOUT_MS = 30_000 as const

/** Wake-from-sleep timer drift grace window in milliseconds (2,000ms). */
export const HEARTBEAT_WAKE_DRIFT_GRACE_MS = 2_000 as const

/** Number of fast re-verification probes triggered after a wake-drift event. */
export const HEARTBEAT_WAKE_REVERIFY_ROUNDS = 2 as const

/** Interval between fast wake-drift re-verification probes in milliseconds. */
export const HEARTBEAT_WAKE_REVERIFY_INTERVAL_MS = 5_000 as const

/** Minimum reconnect backoff delay in milliseconds (500ms). */
export const RECONNECT_BACKOFF_MIN_MS = 500 as const

/** Maximum reconnect backoff delay in milliseconds (30s). */
export const RECONNECT_BACKOFF_MAX_MS = 30_000 as const

/** Inclusive lower bound of reconnect jitter multiplier (`[0.75, 1.25)`). */
export const RECONNECT_JITTER_MIN_FACTOR = 0.75 as const

/** Exclusive upper bound of reconnect jitter multiplier (`[0.75, 1.25)`). */
export const RECONNECT_JITTER_MAX_FACTOR = 1.25 as const

/** Graceful shutdown drain fence duration in milliseconds (1,000ms). */
export const GRACEFUL_SHUTDOWN_FENCE_MS = 1_000 as const

/** Rolling active-carrier RTT baseline window in milliseconds (60s). */
export const RTT_HYSTERESIS_WINDOW_MS = 60_000 as const

/** Absolute minimum RTT advantage in milliseconds required to switch carriers. */
export const RTT_HYSTERESIS_MIN_DELTA_MS = 40 as const

/** Relative minimum RTT improvement ratio (`35%`) required to switch carriers. */
export const RTT_HYSTERESIS_MIN_IMPROVEMENT_RATIO = 0.35 as const

/** Consecutive winning probes required before Make-Before-Break carrier switch. */
export const RTT_HYSTERESIS_CONSECUTIVE_WINS = 3 as const

/** Initial standby-endpoint health probe interval in milliseconds (120s). */
export const STANDBY_PROBE_MIN_INTERVAL_MS = 120_000 as const

/** Maximum backed-off standby-endpoint probe interval in milliseconds (30m). */
export const STANDBY_PROBE_MAX_INTERVAL_MS = 1_800_000 as const

/** Unified heartbeat, wake-drift, reconnect, and graceful shutdown constants. */
export const UNIFIED_HEARTBEAT_CONFIG = {
  pingIntervalMs: HEARTBEAT_PING_INTERVAL_MS,
  pingTimeoutMs: HEARTBEAT_PING_TIMEOUT_MS,
  maxConsecutiveMisses: HEARTBEAT_MAX_CONSECUTIVE_MISSES,
  effectiveTimeoutMs: HEARTBEAT_EFFECTIVE_TIMEOUT_MS,
  wakeDriftGraceMs: HEARTBEAT_WAKE_DRIFT_GRACE_MS,
  wakeReverifyRounds: HEARTBEAT_WAKE_REVERIFY_ROUNDS,
  wakeReverifyIntervalMs: HEARTBEAT_WAKE_REVERIFY_INTERVAL_MS,
  reconnectBackoffMinMs: RECONNECT_BACKOFF_MIN_MS,
  reconnectBackoffMaxMs: RECONNECT_BACKOFF_MAX_MS,
  reconnectJitterMinFactor: RECONNECT_JITTER_MIN_FACTOR,
  reconnectJitterMaxFactor: RECONNECT_JITTER_MAX_FACTOR,
  gracefulShutdownFenceMs: GRACEFUL_SHUTDOWN_FENCE_MS,
} as const

/** Configuration for RTT hysteresis Make-Before-Break transport switching. */
export interface RttHysteresisConfig {
  /** Rolling active-path minimum RTT observation window in milliseconds. */
  readonly windowMs: number
  /** Absolute minimum RTT improvement in milliseconds (`max(minDeltaMs, activeMin * minImprovementRatio)`). */
  readonly minDeltaMs: number
  /** Relative minimum RTT improvement ratio (`0.35` = 35%). */
  readonly minImprovementRatio: number
  /** Consecutive winning probe rounds required to commit a switch. */
  readonly consecutiveWins: number
  /** Initial standby probe interval in milliseconds. */
  readonly standbyProbeMinIntervalMs: number
  /** Upper bound for exponential standby probe backoff in milliseconds. */
  readonly standbyProbeMaxIntervalMs: number
}

/** Authoritative RTT hysteresis switching defaults (`60_000ms`, `max(40ms, 35%)`, 3 consecutive wins). */
export const RTT_HYSTERESIS_CONFIG: RttHysteresisConfig = {
  windowMs: RTT_HYSTERESIS_WINDOW_MS,
  minDeltaMs: RTT_HYSTERESIS_MIN_DELTA_MS,
  minImprovementRatio: RTT_HYSTERESIS_MIN_IMPROVEMENT_RATIO,
  consecutiveWins: RTT_HYSTERESIS_CONSECUTIVE_WINS,
  standbyProbeMinIntervalMs: STANDBY_PROBE_MIN_INTERVAL_MS,
  standbyProbeMaxIntervalMs: STANDBY_PROBE_MAX_INTERVAL_MS,
}

/** Frame multiplexing and AEAD record bounds shared across every transport carrier. */
export const FRAME_MUX_CONFIG = {
  compressionThresholdBytes: 1_024,
  compressionAlgorithm: 'deflate-raw',
  disableCompressionOnLoopback: true,
  chunkFrameOpcode: 0x31,
  maxLogicalMessageBytes: 104_857_600,
  maxRelayMessageBytes: 33_554_432,
  protectedRecordMaxBytes: 65_535,
} as const

/** WebSocket close codes used by Hub and `dsh-relay` to enforce fencing and revocation. */
export const DAEMON_WS_CLOSE_CODES = {
  /** Superseded by a strictly higher `CarrierEpoch` from the same machine. */
  REPLACED: 4001,
  /** Machine identity or Ed25519 key pin failed verification. */
  KEY_PIN_MISMATCH: 4401,
  /** Machine was explicitly revoked; daemon MUST NOT auto-reconnect. */
  REVOKED: 4403,
  /** Ephemeral sandbox joined with a stale `destroyEpoch`; non-retryable. */
  DESTROY_EPOCH_STALE: 4409,
  /** Protocol version below Hub minimum supported version. */
  PROTOCOL_UNSUPPORTED: 4426,
} as const

/**
 * Stateless `rt-*` route admission contract for Phase 3 blind `dsh-relay`.
 * Derived as `"rt-" || lowerBase32Unpadded(SHA256("dsh-relay-route/1" || secret32B))`.
 */
export interface RouteAuthV1 {
  /** Schema version marker. */
  readonly v: 1
  /** Derived stateless route ID (`rt-<52 lowercase base32 chars>`). */
  readonly routeId: RouteId
  /** Domain separator bound into the SHA-256 route derivation. */
  readonly derivationDomain: typeof RELAY_ROUTE_DOMAIN
  /** Authorization bearer preimage (`preimage.v1.<43-b64url>`). */
  readonly bearerPreimage: `preimage.v1.${string}`
}

/**
 * Discriminated union of all supported transport endpoints across Tier 0 and Tier 1.
 * Tailscale replaces Iroh QUIC; Desktop local fast-path uses OS IPC (zero `127.0.0.1` port).
 */
export type TransportEndpoint =
  | {
    readonly kind: 'local_ipc'
    readonly tier: 0
    readonly transport: 'unix_0600_socket' | 'win_128bit_named_pipe'
    readonly address: string
    /** Electron Desktop bridges renderer traffic via `utilityProcess + MessagePortMain -> Unix 0600 IPC`. */
    readonly electronBridge?: 'utility_process_message_port_main'
    /** POSIX `sun_path` bound (<103 bytes on macOS) when `transport === 'unix_0600_socket'`. */
    readonly maxSocketPathBytes?: 103
    /** Local IPC upgrades immediately and never adaptively degrades to a network path. */
    readonly neverDegradeToNetwork: true
  }
  | {
    readonly kind: 'tailscale_direct'
    readonly tier: 1
    readonly priority: 'tier_1a'
    readonly ip: string
    readonly port: number
    /** Tailscale MagicDNS hostname used for Web browser WSS fast-path without Mixed Content errors. */
    readonly magicDnsHost?: string
    readonly browserFastPathWssUrl?: `wss://${string}`
    readonly interfaceName?: string
  }
  | {
    readonly kind: 'lan_direct'
    readonly tier: 1
    readonly priority: 'tier_1a'
    readonly ip: string
    readonly port: number
    readonly tlsFingerprintSha256?: Sha256Hex
  }
  | {
    readonly kind: 'hub_wss'
    readonly tier: 1
    readonly priority: 'tier_1b'
    readonly url: `wss://${string}`
  }
  | {
    readonly kind: 'public_relay_rt'
    readonly tier: 1
    readonly priority: 'tier_1c'
    readonly relayUrl: `wss://${string}`
    readonly routeAuth: RouteAuthV1
  }

/**
 * Discriminated union modeling the end-to-end `Noise_NK_25519_ChaChaPoly_SHA256`
 * + Ed25519 mutual-pinning handshake state machine (no legacy NaCl downgrade surface).
 */
export type NoiseNKHandshakeState =
  | {
    readonly phase: 'init'
    readonly pattern: typeof NOISE_PROTOCOL_NAME
    readonly role: 'initiator' | 'responder'
    readonly remoteStaticX25519PubB64: X25519PublicKeyB64
    readonly localEphemeralX25519PubB64?: X25519PublicKeyB64
  }
  | {
    readonly phase: 'e_es_sent'
    readonly pattern: typeof NOISE_PROTOCOL_NAME
    readonly role: 'initiator'
    readonly localEphemeralX25519PubB64: X25519PublicKeyB64
    readonly remoteStaticX25519PubB64: X25519PublicKeyB64
  }
  | {
    readonly phase: 'ee_received'
    readonly pattern: typeof NOISE_PROTOCOL_NAME
    readonly role: 'initiator' | 'responder'
    readonly noiseHandshakeHashHex: Sha256Hex
    readonly awaitingEd25519IdentityChallenge: true
  }
  | {
    readonly phase: 'established'
    readonly pattern: typeof NOISE_PROTOCOL_NAME
    readonly carrierEpoch: CarrierEpoch
    readonly noiseHandshakeHashHex: Sha256Hex
    readonly peerEd25519PubB64: Ed25519PublicKeyB64
    readonly txNonce: bigint
    readonly rxNonce: bigint
    readonly establishedAtMs: number
  }
  | {
    readonly phase: 'failed'
    readonly reason:
      | 'weak_x25519_key'
      | 'invalid_handshake_frame'
      | 'ed25519_pin_mismatch'
      | 'timeout'
      | 'closed'
    readonly failedAtMs: number
  }

/** Capability advertisement snapshot reported by a paired `dshd` node. */
export interface MachineCapabilities {
  /** Supported execution tiers (`exec` always present; `runner` opt-in). */
  readonly executionTiers: readonly DaemonExecutionTier[]
  /** Native OS process-confinement backend available on this machine. */
  readonly sandbox: DaemonSandboxCapability
  /** Locally detected ACP CLI engines (e.g. `claude-code`, `pi`, `grok`, `codex`). */
  readonly detectedAcpEngines: readonly string[]
  /** Whether optional desktop GUI / browser-use capabilities are compiled and enabled. */
  readonly hasDesktopGui: boolean
  /** Whether detached `dshd-pty` v10 pool is active. */
  readonly supportsDetachedPtyV10: boolean
  /** Whether local Node VM PTC/codemode batching is enabled. */
  readonly supportsLocalPtc: boolean
}

/**
 * Lightweight Append-Only Turn WAL + offline queue cursor.
 * Explicitly rejects multi-peer CRDT synchronization in favor of monotonic `(sessionId, lastAckSeq)`.
 */
export interface TurnWalSyncCursor {
  /** Synchronization model identifier (CRDT is explicitly disallowed). */
  readonly syncModel: 'append_only_turn_wal'
  /** Explicitly encodes that CRDT state convergence is rejected. */
  readonly crdtEnabled: false
  /** Target session identifier. */
  readonly sessionId: string
  /** Highest contiguous sequence number durably acknowledged by Cloud Hub. */
  readonly lastAckSeq: number
  /** Number of locally buffered offline turn entries pending replay on reconnect. */
  readonly offlineQueueDepth: number
}

/** Hub-authoritative registry record for a paired persistent or ephemeral `dshd` node. */
export interface MachineNode {
  /** Unique machine identifier (`mch_<id>`). */
  readonly machineId: MachineId
  /** Human-readable display label (e.g. `macbook-pro`, `gpu-box`). */
  readonly label: string
  /** Persistence class (`persistent` or `ephemeral`). */
  readonly lifecycle: MachineLifecycleKind
  /** Current online/fencing/revocation status. */
  readonly status: MachineOnlineStatus
  /** Active monotonic carrier epoch (`>= 1`). */
  readonly carrierEpoch: CarrierEpoch
  /** Pinned Ed25519 identity key of this daemon. */
  readonly daemonEd25519PubB64: Ed25519PublicKeyB64
  /** Pinned X25519 static Noise key of this daemon. */
  readonly daemonNoiseStaticPubB64: X25519PublicKeyB64
  /** Host OS platform. */
  readonly platform: DaemonPlatform
  /** Host CPU architecture. */
  readonly arch: DaemonArch
  /** Running `dshd` semantic version string. */
  readonly daemonVersion: string
  /** Negotiated wire protocol version. */
  readonly protocolVersion: number
  /** User- and system-assigned machine routing tags. */
  readonly tags: readonly string[]
  /** Advertised execution-world capabilities. */
  readonly capabilities: MachineCapabilities
  /** Currently selected active transport endpoint, if online. */
  readonly activeEndpoint?: TransportEndpoint
  /** Standby candidate endpoints available for Make-Before-Break probing. */
  readonly candidateEndpoints: readonly TransportEndpoint[]
  /** Measured active carrier RTT in milliseconds, if online. */
  readonly rttMs?: number
  /** Timestamp (Unix ms) when pairing completed. */
  readonly pairedAtMs: number
  /** Timestamp (Unix ms) of the latest verified heartbeat or frame. */
  readonly lastSeenAtMs: number
  /** Monotonic destroy fence epoch (present for `ephemeral` sandboxes). */
  readonly destroyEpoch?: number
}

/** Parsed representation of a valid stateless `dsh-relay` bearer preimage. */
export interface ParsedRelayBearerPreimage {
  /** Complete preimage token (`preimage.v1.<43-b64url>`). */
  readonly token: `preimage.v1.${string}`
  /** Unpadded 43-character base64url encoding of the 32-byte route secret. */
  readonly secretB64Url: string
}

const MACHINE_ID_RE = /^mch_[a-z0-9][a-z0-9_-]{3,63}$/u
const SHA256_HEX_RE = /^[0-9a-f]{64}$/u
// 32-byte SHA-256 encoded in unpadded RFC 4648 lowercase base32 = ceil(256 / 5) = 52 chars.
const RELAY_ROUTE_ID_RE = /^rt-[a-z2-7]{52}$/u
// 32-byte secret encoded in unpadded base64url = ceil(256 / 6) = 43 chars.
const RELAY_PREIMAGE_SECRET_RE = /^[A-Za-z0-9_-]{43}$/u

/**
 * Validate whether a string conforms to the `mch_<id>` machine identifier grammar.
 * @param value - Candidate machine identifier string.
 * @returns `true` when `value` is a valid `MachineId`.
 */
export function isValidMachineId(value: string): value is MachineId {
  return MACHINE_ID_RE.test(value)
}

/**
 * Brand a validated machine identifier string as `MachineId`.
 * @param value - Candidate machine identifier (`mch_<id>`).
 * @returns Branded `MachineId`.
 */
export function parseMachineId(value: string): MachineId | null {
  return isValidMachineId(value) ? brandString<MachineId>(value) : null
}

/**
 * Validate whether a string is a lowercase 64-character SHA-256 hex digest.
 * @param value - Candidate hex digest.
 * @returns `true` when `value` is a valid `Sha256Hex`.
 */
export function isValidSha256Hex(value: string): value is Sha256Hex {
  return SHA256_HEX_RE.test(value)
}

/**
 * Validate and brand a strictly positive safe integer as a `CarrierEpoch`.
 * @param value - Candidate carrier epoch number.
 * @returns Branded `CarrierEpoch`, or `null` when invalid.
 */
export function parseCarrierEpoch(value: number): CarrierEpoch | null {
  if (!Number.isSafeInteger(value) || value < 1) return null
  return brandNumber<CarrierEpoch>(value)
}

/**
 * Return the next strictly greater `CarrierEpoch`.
 * @param current - Current active carrier epoch.
 * @returns Incremented `CarrierEpoch`.
 */
export function nextCarrierEpoch(current: CarrierEpoch): CarrierEpoch {
  return brandNumber<CarrierEpoch>(current + 1)
}

/**
 * Validate whether a string matches the stateless `rt-<52 lower-base32>` relay route format.
 * Rejects legacy `srv_*` identifiers and malformed lengths.
 * @param value - Candidate route ID string.
 * @returns `true` when `value` is a valid `RouteId`.
 */
export function isValidRelayRouteId(value: string): value is RouteId {
  return RELAY_ROUTE_ID_RE.test(value)
}

/**
 * Parse and validate a `RouteId` from an untrusted string.
 * @param value - Candidate route ID string.
 * @returns Branded `RouteId`, or `null` if invalid.
 */
export function parseRelayRouteId(value: string): RouteId | null {
  return isValidRelayRouteId(value) ? brandString<RouteId>(value) : null
}

/**
 * Parse a `dsh-relay` `Authorization: Bearer preimage.v1.<43-b64url>` header or raw preimage token.
 * @param rawHeaderOrToken - Full `Authorization` header value or bare `preimage.v1.<secret>` token.
 * @returns Parsed preimage parts, or `null` if malformed.
 */
export function parseRelayBearerPreimage(rawHeaderOrToken: string): ParsedRelayBearerPreimage | null {
  const trimmed = rawHeaderOrToken.trim()
  const bearerPrefix = 'Bearer '
  const token = trimmed.startsWith(bearerPrefix)
    ? trimmed.slice(bearerPrefix.length).trim()
    : trimmed
  if (!token.startsWith(RELAY_PREIMAGE_PREFIX)) return null
  const secretB64Url = token.slice(RELAY_PREIMAGE_PREFIX.length)
  if (!RELAY_PREIMAGE_SECRET_RE.test(secretB64Url)) return null
  return {
    token: `${RELAY_PREIMAGE_PREFIX}${secretB64Url}`,
    secretB64Url,
  }
}

/**
 * Compute deterministic reconnect backoff delay clamped to `[500ms, 30_000ms]`
 * with multiplicative jitter in `[0.75, 1.25)`.
 * @param attempt - Zero-based reconnect attempt counter (`>= 0`).
 * @param randomUnit - Caller-supplied uniform random float in `[0, 1)`.
 * @returns Reconnect delay in rounded milliseconds.
 */
export function computeReconnectDelayMs(attempt: number, randomUnit: number): number {
  const safeAttempt = Number.isFinite(attempt) && attempt > 0 ? Math.floor(attempt) : 0
  const clampedUnit = Number.isFinite(randomUnit)
    ? Math.min(Math.max(randomUnit, 0), 1 - Number.EPSILON)
    : 0
  const exponential = RECONNECT_BACKOFF_MIN_MS * (2 ** Math.min(safeAttempt, 16))
  const capped = Math.min(exponential, RECONNECT_BACKOFF_MAX_MS)
  const jitterSpan = RECONNECT_JITTER_MAX_FACTOR - RECONNECT_JITTER_MIN_FACTOR
  const jitterFactor = RECONNECT_JITTER_MIN_FACTOR + (clampedUnit * jitterSpan)
  return Math.round(capped * jitterFactor)
}

/**
 * Evaluate whether a standby transport candidate satisfies RTT hysteresis switching criteria:
 * `activeMinRttMs - candidateRttMs >= max(minDeltaMs, activeMinRttMs * minImprovementRatio)`
 * for at least `consecutiveWins` consecutive probe rounds.
 * @param activeMinRttMs - Rolling minimum RTT of the active transport over the hysteresis window.
 * @param candidateRttMs - Latest probed RTT of the standby transport candidate.
 * @param consecutiveWins - Count of consecutive probe rounds in which the candidate satisfied the delta.
 * @param config - Hysteresis thresholds (defaults to {@link RTT_HYSTERESIS_CONFIG}).
 * @returns `true` when Make-Before-Break switching should proceed.
 */
export function shouldSwitchTransportCandidate(
  activeMinRttMs: number,
  candidateRttMs: number,
  consecutiveWins: number,
  config: RttHysteresisConfig = RTT_HYSTERESIS_CONFIG,
): boolean {
  if (!Number.isFinite(activeMinRttMs) || !Number.isFinite(candidateRttMs)) return false
  if (activeMinRttMs < 0 || candidateRttMs < 0) return false
  if (!Number.isSafeInteger(consecutiveWins) || consecutiveWins < config.consecutiveWins) return false
  const requiredGain = Math.max(config.minDeltaMs, activeMinRttMs * config.minImprovementRatio)
  return (activeMinRttMs - candidateRttMs) >= requiredGain
}
