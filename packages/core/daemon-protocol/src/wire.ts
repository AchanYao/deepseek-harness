/**
 * Multiplexed binary/JSON wire frame codecs, mutual Ed25519 handshake proof helpers,
 * detached `dshd-pty` v10 9-byte binary frame encoding/decoding, and streaming
 * length-prefixed Unix domain socket IPC framing for DSH Cloud Hub and `dshd`.
 *
 * @module @deepseek-ai/dsh-daemon-protocol/wire
 */

import { createHash } from 'node:crypto'
import { brandString } from '@deepseek-ai/dsh-brand'
import {
  ed25519Sign,
  ed25519Verify,
} from './crypto.ts'
import type { SessionWalEntry } from './core-seams.ts'
import {
  PTY_V10_HEADER_BYTES,
  PTY_V10_PROTOCOL_VERSION,
  STEP_CREDENTIAL_MAX_REVOKE_LATENCY_MS,
  type ExecutionPolicyEnvelope,
  type ExecutionPolicyPayload,
  type NmemEnvScrub,
  type StepCredentialLease,
  type StepCredentialLeaseId,
} from './execution-world.ts'
import type { HubId } from './pairing.ts'
import {
  FRAME_MUX_CONFIG,
  type DaemonArch,
  type DaemonExecutionTier,
  type DaemonPlatform,
  type Ed25519PublicKeyB64,
  type Ed25519SignatureB64Url,
  type MachineCapabilities,
  type MachineId,
  type TransportEndpoint,
} from './transport.ts'

const WIRE_TAG_JSON = 0x01
const WIRE_TAG_PTY_BINARY = 0x02

const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true })

const AUTH_HELLO_PROOF_DOMAIN = 'dsh-auth-hello-v1'
const AUTH_ACK_PROOF_DOMAIN = 'dsh-auth-ack-v1'

const LENGTH_PREFIX_BYTES = 4
const PTY_ENVELOPE_MIN_BYTES = 1 + 2 + 8 + PTY_V10_HEADER_BYTES
const DEFAULT_HIGH_WATER_MARK_BYTES = 4 * 1024 * 1024

/** Wire-level `dshd-pty` v10 binary frame kind codes encoded in header byte 1 (`kind: u8`). */
export const PTY_V10_FRAME_KINDS = {
  /** Terminal stdout/stderr output chunk (`dshd` -> Hub/Client). */
  DATA: 1,
  /** Terminal resize event carrying JSON/binary cols & rows payload. */
  RESIZE: 2,
  /** Flow-control credit grant replenishing the 256 KiB credit window. */
  CREDIT_GRANT: 3,
  /** Terminal process exit notification carrying exit code / signal payload. */
  EXIT: 4,
  /** PTY stream keepalive ping. */
  PING: 5,
  /** PTY stream keepalive pong. */
  PONG: 6,
  /** Terminal stdin input chunk (Hub/Client -> `dshd`). */
  STDIN: 7,
} as const

/** Numeric PTY v10 frame kind union (`1..7`). */
export type PtyV10FrameKind = (typeof PTY_V10_FRAME_KINDS)[keyof typeof PTY_V10_FRAME_KINDS]

const VALID_PTY_V10_KINDS = new Set<number>(Object.values(PTY_V10_FRAME_KINDS))

/** Host profile metadata announced by `dshd` in {@link AuthHelloFrame}. */
export interface DaemonHostProfile {
  /** Hostname reported by the daemon host OS. */
  readonly hostname: string
  /** Operating system platform (`darwin`, `linux`, `win32`). */
  readonly platform: DaemonPlatform
  /** CPU architecture (`arm64`, `x64`). */
  readonly arch: DaemonArch
  /** Semantic version of the running `dshd` binary. */
  readonly daemonVersion: string
  /** Wire protocol version supported by the daemon. */
  readonly protocolVersion: number
  /** Optional user-friendly machine label. */
  readonly label?: string
  /** Optional machine routing tags. */
  readonly tags?: readonly string[]
}

/**
 * Daemon -> Hub authentication and mutual Ed25519 pin proof frame sent inside Noise_NK transport.
 * `proofSig` signs `buildAuthHelloProofMessage(handshakeHashHex, machineId, carrierEpoch)`.
 */
export interface AuthHelloFrame {
  /** Frame discriminator. */
  readonly type: 'auth_hello'
  /** Target or preallocated machine identifier (`mch_<id>`). */
  readonly machineId: string
  /** Raw 32-byte daemon Ed25519 public key (64 hex chars). */
  readonly daemonEd25519PubHex: string
  /** Optional raw 32-byte daemon static X25519 public key (64 hex chars). */
  readonly daemonNoiseStaticPubHex?: string
  /** Strictly positive monotonic carrier connection epoch. */
  readonly carrierEpoch: number
  /** Authentication flow mode (`pair` for initial enrollment, `reconnect` for pinned machines). */
  readonly mode: 'pair' | 'reconnect'
  /** Pairing token identifier (`jtk_<hex>`) when `mode === 'pair'`. */
  readonly tokenId?: string
  /** Anti-race HMAC-SHA256 claim MAC when `mode === 'pair'`. */
  readonly claimMac?: string
  /** Nonce used to compute `claimMac` when `mode === 'pair'`. */
  readonly claimNonce?: string
  /** Daemon credential secret presented inside encrypted Noise_NK for Hub verifier check. */
  readonly credentialSecret?: string
  /** Unique identifier of the physical transport carrier opening this session. */
  readonly carrierId: string
  /** Advertised execution-world capabilities. */
  readonly capabilities: MachineCapabilities
  /** Host OS/version/tag profile snapshot. */
  readonly profile: DaemonHostProfile
  /** Monotonic destroy fence epoch required for ephemeral sandboxes. */
  readonly destroyEpoch?: number
  /** Ed25519 signature over `(handshakeHashHex, machineId, carrierEpoch)`. */
  readonly proofSig: string
}

/** Hub -> Daemon authentication acknowledgement and Hub mutual Ed25519 pin proof frame. */
export interface AuthAckFrame {
  /** Frame discriminator. */
  readonly type: 'auth_ack'
  /** Whether authentication and epoch fencing succeeded. */
  readonly ok: boolean
  /** Confirmed machine identifier (`mch_<id>`). */
  readonly machineId: string
  /** Authoritative Cloud Hub identifier (`hub_<id>`). */
  readonly hubId: string
  /** Raw 32-byte Hub Ed25519 public key (64 hex chars). */
  readonly hubEd25519PubHex: string
  /** Accepted monotonic carrier epoch. */
  readonly carrierEpoch: number
  /** Derived 64-bit 4x4 uppercase hex SAS short code during interactive pairing. */
  readonly sasShortCode?: string
  /** Derived full 64-char SHA-256 SAS digest during interactive pairing. */
  readonly sasSha256?: string
  /** Currently active carrier identifier recognized by Hub. */
  readonly activeCarrierId: string
  /** Optional machine-readable error code when `ok === false`. */
  readonly errorCode?: string
  /** Optional diagnostic message when `ok === false`. */
  readonly errorMessage?: string
  /** Hub Ed25519 signature over `(handshakeHashHex, machineId, hubId, carrierEpoch)`. */
  readonly hubProofSig: string
}

/** Make-Before-Break candidate carrier staging frame initiating a lossless path switch. */
export interface MbbStageFrame {
  /** Frame discriminator. */
  readonly type: 'mbb_stage'
  /** Machine identifier performing carrier switching. */
  readonly machineId: string
  /** Identifier of the candidate standby carrier being staged. */
  readonly candidateCarrierId: string
  /** Currently active carrier epoch prior to promotion. */
  readonly currentCarrierEpoch: number
  /** Next strictly higher carrier epoch proposed for the candidate carrier. */
  readonly nextCarrierEpoch: number
  /** Candidate transport endpoint kind. */
  readonly endpointKind: TransportEndpoint['kind']
  /** Optional measured candidate RTT in milliseconds. */
  readonly measuredRttMs?: number
}

/** Make-Before-Break atomic promotion frame committing traffic to the staged candidate carrier. */
export interface MbbPromoteFrame {
  /** Frame discriminator. */
  readonly type: 'mbb_promote'
  /** Machine identifier committing the carrier switch. */
  readonly machineId: string
  /** Newly promoted active carrier identifier. */
  readonly promotedCarrierId: string
  /** Optional superseded carrier identifier to drain and close. */
  readonly previousCarrierId?: string
  /** Newly active monotonic carrier epoch. */
  readonly carrierEpoch: number
  /** Optional last acknowledged stream sequence prior to promotion. */
  readonly lastAckSeq?: number
}

/** Make-Before-Break abort frame cancelling a staged candidate carrier promotion. */
export interface MbbAbortFrame {
  /** Frame discriminator. */
  readonly type: 'mbb_abort'
  /** Machine identifier aborting candidate staging. */
  readonly machineId: string
  /** Candidate carrier identifier being aborted. */
  readonly candidateCarrierId: string
  /** Carrier epoch associated with the aborted switch. */
  readonly carrierEpoch: number
  /** Concise reason for aborting Make-Before-Break promotion. */
  readonly reason: string
}

/** Unified application-layer heartbeat ping frame. */
export interface PingFrame {
  /** Frame discriminator. */
  readonly type: 'ping'
  /** Monotonic heartbeat sequence number. */
  readonly seq: number
  /** Sender timestamp in Unix milliseconds. */
  readonly sentAtMs: number
  /** Active carrier connection epoch. */
  readonly carrierEpoch: number
}

/** Unified application-layer heartbeat pong frame. */
export interface PongFrame {
  /** Frame discriminator. */
  readonly type: 'pong'
  /** Echoed heartbeat sequence number from the corresponding `ping`. */
  readonly seq: number
  /** Original `sentAtMs` echoed from the corresponding `ping`. */
  readonly sentAtMs: number
  /** Optional responder timestamp in Unix milliseconds. */
  readonly echoedAtMs?: number
  /** Active carrier connection epoch. */
  readonly carrierEpoch: number
}

/** Structured wire RPC error object embedded in {@link RpcResFrame}. */
export interface WireRpcError {
  /** Machine-readable error classification code. */
  readonly code: string
  /** Human-readable diagnostic error message. */
  readonly message: string
  /** Optional structured error details. */
  readonly details?: unknown
}

/** Multiplexed RPC request frame sent across the encrypted carrier. */
export interface RpcReqFrame {
  /** Frame discriminator. */
  readonly type: 'rpc_req'
  /** Unique per-carrier RPC correlation identifier. */
  readonly id: string
  /** Target RPC method name (e.g. `fs.read`, `git.probeFact`, `pty.spawn`). */
  readonly method: string
  /** Structured JSON-serializable RPC parameters. */
  readonly params: Readonly<Record<string, unknown>>
  /** Optional Ed25519-signed execution policy envelope enforced by `dshd`. */
  readonly policyEnvelope?: ExecutionPolicyEnvelope
  /** Optional step-scoped in-memory external credential lease. */
  readonly stepLease?: StepCredentialLease
  /** Optional absolute RPC deadline timestamp in Unix milliseconds. */
  readonly deadlineMs?: number
  /** Active carrier connection epoch. */
  readonly carrierEpoch: number
}

/** Multiplexed RPC terminal response frame. */
export interface RpcResFrame {
  /** Frame discriminator. */
  readonly type: 'rpc_res'
  /** Matching RPC correlation identifier from {@link RpcReqFrame.id}. */
  readonly id: string
  /** Whether the RPC completed successfully. */
  readonly ok: boolean
  /** Structured RPC return value when `ok === true`. */
  readonly result?: unknown
  /** Structured RPC error payload when `ok === false`. */
  readonly error?: WireRpcError
}

/** Multiplexed streaming RPC chunk frame (subprocess output, ACP events, job logs, PTC callbacks). */
export interface RpcStreamFrame {
  /** Frame discriminator. */
  readonly type: 'rpc_stream'
  /** Matching RPC correlation identifier from {@link RpcReqFrame.id}. */
  readonly id: string
  /** Monotonic chunk sequence number within this RPC stream (`>= 0`). */
  readonly seq: number
  /** Whether this chunk terminates the stream. */
  readonly done: boolean
  /** Optional JSON-serializable structured stream chunk. */
  readonly chunk?: unknown
  /** Optional base64-encoded binary chunk payload. */
  readonly binaryBase64?: string
}

/**
 * Decoded `dshd-pty` v10 9-byte binary header plus payload
 * (`version(u8=10) | kind(u8) | flags(u8) | sessionIdHash(u16) | payloadLen(u32)`).
 */
export interface PtyV10BinaryFrame {
  /** Fixed PTY v10 protocol version (`10`). */
  readonly version: typeof PTY_V10_PROTOCOL_VERSION
  /** Wire frame kind code ({@link PTY_V10_FRAME_KINDS}). */
  readonly kind: PtyV10FrameKind
  /** Bitfield flags byte (`0..255`). */
  readonly flags: number
  /** Deterministic 16-bit session hash (`0..65535`). */
  readonly sessionIdHash: number
  /** Raw payload bytes of length `payloadLen`. */
  readonly payload: Uint8Array
}

/** Input accepted by {@link encodePtyV10Frame}. */
export interface EncodePtyV10FrameInput {
  /** Wire frame kind code ({@link PTY_V10_FRAME_KINDS}). */
  readonly kind: PtyV10FrameKind
  /** Optional flags byte (`0..255`, defaults to `0`). */
  readonly flags?: number
  /** 16-bit session identifier hash (`0..65535`). */
  readonly sessionIdHash: number
  /** Raw payload bytes. */
  readonly payload: Uint8Array
}

/** Multiplexed binary PTY v10 wire frame carrying a complete 9-byte-headed PTY frame with zero base64 overhead. */
export interface PtyWireFrame {
  /** Frame discriminator. */
  readonly type: 'pty_frame'
  /** Target detached PTY session identifier. */
  readonly ptyId: string
  /** Active carrier connection epoch. */
  readonly carrierEpoch: number
  /** Complete PTY v10 binary frame (`9-byte header + payload`), encoded via {@link encodePtyV10Frame}. */
  readonly frameBytes: Uint8Array
}

/** Append-Only Turn WAL entry transmission frame (`worker_leased` daemon -> Cloud Hub). */
export interface WalAppendFrame {
  /** Frame discriminator. */
  readonly type: 'wal_append'
  /** Target session identifier. */
  readonly sessionId: string
  /** Monotonic session lease epoch producing this WAL append. */
  readonly leaseEpoch: number
  /** Monotonic per-session WAL sequence number (`>= 1`). */
  readonly seq: number
  /** Event timestamp in Unix milliseconds. */
  readonly tsMs: number
  /** Serialized session event JSON payload. */
  readonly eventJson: string
  /** Optional contiguous batch of additional WAL entries. */
  readonly entries?: readonly SessionWalEntry[]
}

/** Append-Only Turn WAL durability acknowledgement frame (Cloud Hub -> `worker_leased` daemon). */
export interface WalAckFrame {
  /** Frame discriminator. */
  readonly type: 'wal_ack'
  /** Target session identifier. */
  readonly sessionId: string
  /** Session lease epoch acknowledged or fenced. */
  readonly leaseEpoch: number
  /** Highest contiguous sequence number acknowledged by Cloud Hub. */
  readonly seq: number
  /** Whether the append was accepted durably. */
  readonly ok: boolean
  /** Optional rejection reason when `ok === false`. */
  readonly reason?: 'stale_lease_epoch' | 'non_contiguous_seq' | 'session_not_leased'
  /** Optional next expected sequence number on non-contiguous rejection. */
  readonly expectedSeq?: number
}

/** Graceful carrier drain / shutdown fence frame. */
export interface GracefulShutdownFrame {
  /** Frame discriminator. */
  readonly type: 'graceful_shutdown'
  /** Active carrier connection epoch being gracefully closed. */
  readonly carrierEpoch: number
  /** Drain fence duration in milliseconds (e.g. `1_000ms`). */
  readonly fenceMs: number
  /** Concise shutdown reason (e.g. `upgrade_when_idle`, `service_stop`, `hub_restart`). */
  readonly reason: string
}

/** Complete discriminated union of all multiplexed frames transported over encrypted Noise_NK carriers. */
export type WireFrame =
  | AuthHelloFrame
  | AuthAckFrame
  | MbbStageFrame
  | MbbPromoteFrame
  | MbbAbortFrame
  | PingFrame
  | PongFrame
  | RpcReqFrame
  | RpcResFrame
  | RpcStreamFrame
  | PtyWireFrame
  | WalAppendFrame
  | WalAckFrame
  | GracefulShutdownFrame

/** Input tuple bound into a daemon `auth_hello` Ed25519 mutual pin proof. */
export interface AuthHelloProofInput {
  /** Established `Noise_NK` handshake transcript hash (64 hex chars). */
  readonly handshakeHashHex: string
  /** Daemon machine identifier (`mch_<id>`). */
  readonly machineId: string
  /** Monotonic carrier connection epoch. */
  readonly carrierEpoch: number
}

/** Input tuple bound into a Hub `auth_ack` Ed25519 mutual pin proof. */
export interface AuthAckProofInput {
  /** Established `Noise_NK` handshake transcript hash (64 hex chars). */
  readonly handshakeHashHex: string
  /** Authenticated daemon machine identifier (`mch_<id>`). */
  readonly machineId: string
  /** Authoritative Cloud Hub identifier (`hub_<id>`). */
  readonly hubId: string
  /** Accepted monotonic carrier connection epoch. */
  readonly carrierEpoch: number
}

/** Options configuring {@link LengthPrefixedFrameDecoder} bounds and backpressure thresholds. */
export interface LengthPrefixedDecoderOptions {
  /** Maximum permitted single frame payload size in bytes (defaults to `FRAME_MUX_CONFIG.maxLogicalMessageBytes`). */
  readonly maxFrameBytes?: number
  /** High-water mark in buffered bytes at which `isBackpressured` turns `true` (defaults to 4 MiB). */
  readonly highWaterMarkBytes?: number
  /** Hard ceiling on total unread buffered bytes before throwing a backpressure overflow error. */
  readonly maxBufferedBytes?: number
}

/**
 * Build the canonical domain-separated proof message signed by `dshd` in {@link AuthHelloFrame.proofSig}.
 * @param input - Handshake hash, machine ID, and carrier epoch tuple.
 * @returns Canonical UTF-8 signing message.
 */
export function buildAuthHelloProofMessage(input: AuthHelloProofInput): string {
  return `${AUTH_HELLO_PROOF_DOMAIN}\0${input.handshakeHashHex.toLowerCase()}\0${input.machineId}\0${String(input.carrierEpoch)}`
}

/**
 * Sign the daemon `auth_hello` mutual pin proof over `(handshakeHashHex, machineId, carrierEpoch)`.
 * @param daemonEd25519PrivateKeyPem - Daemon PKCS#8 PEM-encoded Ed25519 private key.
 * @param input - Handshake hash, machine ID, and carrier epoch tuple.
 * @returns Unpadded base64url Ed25519 signature.
 */
export function signAuthHelloProof(
  daemonEd25519PrivateKeyPem: string,
  input: AuthHelloProofInput,
): Ed25519SignatureB64Url {
  return ed25519Sign(daemonEd25519PrivateKeyPem, buildAuthHelloProofMessage(input))
}

/**
 * Verify a daemon `auth_hello` mutual pin proof signature against the daemon's Ed25519 public key.
 * @param daemonEd25519PubHex - 64-character hexadecimal daemon Ed25519 public key.
 * @param input - Handshake hash, machine ID, and carrier epoch tuple.
 * @param proofSig - Candidate unpadded base64url Ed25519 signature.
 * @returns `true` only when the signature verifies cryptographically.
 */
export function verifyAuthHelloProof(
  daemonEd25519PubHex: string,
  input: AuthHelloProofInput,
  proofSig: string,
): boolean {
  return ed25519Verify(daemonEd25519PubHex, buildAuthHelloProofMessage(input), proofSig)
}

/**
 * Build the canonical domain-separated proof message signed by Cloud Hub in {@link AuthAckFrame.hubProofSig}.
 * @param input - Handshake hash, machine ID, hub ID, and carrier epoch tuple.
 * @returns Canonical UTF-8 signing message.
 */
export function buildAuthAckProofMessage(input: AuthAckProofInput): string {
  return `${AUTH_ACK_PROOF_DOMAIN}\0${input.handshakeHashHex.toLowerCase()}\0${input.machineId}\0${input.hubId}\0${String(input.carrierEpoch)}`
}

/**
 * Sign the Hub `auth_ack` mutual pin proof over `(handshakeHashHex, machineId, hubId, carrierEpoch)`.
 * @param hubEd25519PrivateKeyPem - Hub PKCS#8 PEM-encoded Ed25519 private key.
 * @param input - Handshake hash, machine ID, hub ID, and carrier epoch tuple.
 * @returns Unpadded base64url Ed25519 signature.
 */
export function signAuthAckProof(
  hubEd25519PrivateKeyPem: string,
  input: AuthAckProofInput,
): Ed25519SignatureB64Url {
  return ed25519Sign(hubEd25519PrivateKeyPem, buildAuthAckProofMessage(input))
}

/**
 * Verify a Hub `auth_ack` mutual pin proof signature against the pinned Hub Ed25519 public key.
 * @param hubEd25519PubHex - 64-character hexadecimal Hub Ed25519 public key.
 * @param input - Handshake hash, machine ID, hub ID, and carrier epoch tuple.
 * @param hubProofSig - Candidate unpadded base64url Ed25519 signature.
 * @returns `true` only when the signature verifies cryptographically.
 */
export function verifyAuthAckProof(
  hubEd25519PubHex: string,
  input: AuthAckProofInput,
  hubProofSig: string,
): boolean {
  return ed25519Verify(hubEd25519PubHex, buildAuthAckProofMessage(input), hubProofSig)
}

/**
 * Derive a deterministic 16-bit unsigned session hash (`0..65535`) for PTY v10 headers.
 * @param sessionId - PTY session identifier string.
 * @returns Unsigned 16-bit integer derived from SHA-256 of `sessionId`.
 */
export function hashPtySessionId(sessionId: string): number {
  const digest = createHash('sha256').update(sessionId, 'utf8').digest()
  return digest.readUInt16BE(0)
}

/**
 * Encode a detached `dshd-pty` v10 9-byte binary frame:
 * `version(u8=10) | kind(u8) | flags(u8) | sessionIdHash(u16 BE) | payloadLen(u32 BE) | payload`.
 * @param input - PTY v10 frame header fields and raw payload bytes.
 * @returns Binary frame buffer (`9 + payload.byteLength` bytes).
 */
export function encodePtyV10Frame(input: EncodePtyV10FrameInput): Uint8Array {
  if (!VALID_PTY_V10_KINDS.has(input.kind)) {
    throw new RangeError(`Invalid PTY v10 frame kind: ${String(input.kind)}.`)
  }
  const flags = input.flags ?? 0
  if (!Number.isSafeInteger(flags) || flags < 0 || flags > 0xff) {
    throw new RangeError(`PTY v10 flags must be an unsigned 8-bit integer (0..255), received ${String(flags)}.`)
  }
  if (!Number.isSafeInteger(input.sessionIdHash) || input.sessionIdHash < 0 || input.sessionIdHash > 0xffff) {
    throw new RangeError(`PTY v10 sessionIdHash must be an unsigned 16-bit integer (0..65535), received ${String(input.sessionIdHash)}.`)
  }
  const payloadLen = input.payload.byteLength
  if (payloadLen > FRAME_MUX_CONFIG.maxLogicalMessageBytes) {
    throw new RangeError(`PTY v10 payload exceeds maximum frame size (${FRAME_MUX_CONFIG.maxLogicalMessageBytes} bytes).`)
  }

  const out = Buffer.allocUnsafe(PTY_V10_HEADER_BYTES + payloadLen)
  out[0] = PTY_V10_PROTOCOL_VERSION
  out[1] = input.kind
  out[2] = flags
  out.writeUInt16BE(input.sessionIdHash, 3)
  out.writeUInt32BE(payloadLen, 5)
  out.set(input.payload, PTY_V10_HEADER_BYTES)
  return out
}

/**
 * Decode and validate a detached `dshd-pty` v10 9-byte binary frame.
 * Rejects truncated frames, unsupported versions, unknown frame kinds, and length mismatches.
 * @param bytes - Raw PTY v10 binary frame bytes.
 * @returns Decoded {@link PtyV10BinaryFrame} with an isolated copy of the payload bytes.
 */
export function decodePtyV10Frame(bytes: Uint8Array): PtyV10BinaryFrame {
  if (bytes.byteLength < PTY_V10_HEADER_BYTES) {
    throw new RangeError(`PTY v10 frame requires at least ${PTY_V10_HEADER_BYTES} bytes, received ${bytes.byteLength}.`)
  }
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const version = buf[0]
  if (version !== PTY_V10_PROTOCOL_VERSION) {
    throw new RangeError(`Unsupported PTY frame version ${String(version)}; expected ${PTY_V10_PROTOCOL_VERSION}.`)
  }
  const kind = buf[1]
  if (kind === undefined || !VALID_PTY_V10_KINDS.has(kind)) {
    throw new RangeError(`Unknown PTY v10 frame kind: ${String(kind)}.`)
  }
  const flags = buf[2]
  if (flags === undefined) {
    throw new RangeError('PTY v10 frame header is truncated.')
  }
  const sessionIdHash = buf.readUInt16BE(3)
  const payloadLen = buf.readUInt32BE(5)
  if (bytes.byteLength !== PTY_V10_HEADER_BYTES + payloadLen) {
    throw new RangeError(
      `PTY v10 payloadLen (${payloadLen}) does not match frame byte length (${bytes.byteLength - PTY_V10_HEADER_BYTES}).`,
    )
  }
  const payload = bytes.slice(PTY_V10_HEADER_BYTES)
  return {
    version: PTY_V10_PROTOCOL_VERSION,
    kind: kind as PtyV10FrameKind,
    flags,
    sessionIdHash,
    payload,
  }
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function assertStringField(rec: Record<string, unknown>, key: string, frameType: string): string {
  const val = rec[key]
  if (typeof val !== 'string') {
    throw new TypeError(`WireFrame "${frameType}" field "${key}" must be a string.`)
  }
  return val
}

function assertFiniteNumberField(rec: Record<string, unknown>, key: string, frameType: string): number {
  const val = rec[key]
  if (typeof val !== 'number' || !Number.isFinite(val)) {
    throw new TypeError(`WireFrame "${frameType}" field "${key}" must be a finite number.`)
  }
  return val
}

function assertBooleanField(rec: Record<string, unknown>, key: string, frameType: string): boolean {
  const val = rec[key]
  if (typeof val !== 'boolean') {
    throw new TypeError(`WireFrame "${frameType}" field "${key}" must be a boolean.`)
  }
  return val
}

function assertOptionalStringField(rec: Record<string, unknown>, key: string, frameType: string): string | undefined {
  const val = rec[key]
  if (val === undefined) return undefined
  if (typeof val !== 'string') {
    throw new TypeError(`WireFrame "${frameType}" optional field "${key}" must be a string.`)
  }
  return val
}

function assertOptionalFiniteNumberField(rec: Record<string, unknown>, key: string, frameType: string): number | undefined {
  const val = rec[key]
  if (val === undefined) return undefined
  if (typeof val !== 'number' || !Number.isFinite(val)) {
    throw new TypeError(`WireFrame "${frameType}" optional field "${key}" must be a finite number.`)
  }
  return val
}

function parseStringArray(val: unknown, fieldPath: string): readonly string[] {
  if (!Array.isArray(val) || !val.every((entry: unknown) => typeof entry === 'string')) {
    throw new TypeError(`WireFrame field "${fieldPath}" must be an array of strings.`)
  }
  return val
}

function parseMachineCapabilities(val: unknown): MachineCapabilities {
  if (!isPlainRecord(val)) {
    throw new TypeError('WireFrame "auth_hello" field "capabilities" must be an object.')
  }
  const rawTiers = parseStringArray(val['executionTiers'], 'auth_hello.capabilities.executionTiers')
  const executionTiers: DaemonExecutionTier[] = []
  for (const tier of rawTiers) {
    if (tier !== 'exec' && tier !== 'runner') {
      throw new TypeError(`Invalid executionTier "${tier}" in auth_hello capabilities.`)
    }
    executionTiers.push(tier)
  }
  const sandbox = assertStringField(val, 'sandbox', 'auth_hello.capabilities')
  if (sandbox !== 'seatbelt' && sandbox !== 'bwrap_landlock' && sandbox !== 'windows_acl' && sandbox !== 'none') {
    throw new TypeError(`Invalid sandbox capability "${sandbox}" in auth_hello capabilities.`)
  }
  return {
    executionTiers,
    sandbox,
    detectedAcpEngines: parseStringArray(val['detectedAcpEngines'], 'auth_hello.capabilities.detectedAcpEngines'),
    hasDesktopGui: assertBooleanField(val, 'hasDesktopGui', 'auth_hello.capabilities'),
    supportsDetachedPtyV10: assertBooleanField(val, 'supportsDetachedPtyV10', 'auth_hello.capabilities'),
    supportsLocalPtc: assertBooleanField(val, 'supportsLocalPtc', 'auth_hello.capabilities'),
  }
}

function parseDaemonHostProfile(val: unknown): DaemonHostProfile {
  if (!isPlainRecord(val)) {
    throw new TypeError('WireFrame "auth_hello" field "profile" must be an object.')
  }
  const platform = assertStringField(val, 'platform', 'auth_hello.profile')
  if (platform !== 'darwin' && platform !== 'linux' && platform !== 'win32') {
    throw new TypeError(`Invalid platform "${platform}" in auth_hello profile.`)
  }
  const arch = assertStringField(val, 'arch', 'auth_hello.profile')
  if (arch !== 'arm64' && arch !== 'x64') {
    throw new TypeError(`Invalid arch "${arch}" in auth_hello profile.`)
  }
  const label = assertOptionalStringField(val, 'label', 'auth_hello.profile')
  const tags = val['tags'] !== undefined ? parseStringArray(val['tags'], 'auth_hello.profile.tags') : undefined
  return {
    hostname: assertStringField(val, 'hostname', 'auth_hello.profile'),
    platform,
    arch,
    daemonVersion: assertStringField(val, 'daemonVersion', 'auth_hello.profile'),
    protocolVersion: assertFiniteNumberField(val, 'protocolVersion', 'auth_hello.profile'),
    ...(label !== undefined ? { label } : {}),
    ...(tags !== undefined ? { tags } : {}),
  }
}

function parseStepCredentialLease(val: unknown, fieldPath: string): StepCredentialLease {
  if (!isPlainRecord(val)) {
    throw new TypeError(`WireFrame field "${fieldPath}" must be an object.`)
  }
  const maxRevokeLatencyMs = assertFiniteNumberField(val, 'maxRevokeLatencyMs', fieldPath)
  if (maxRevokeLatencyMs !== STEP_CREDENTIAL_MAX_REVOKE_LATENCY_MS) {
    throw new TypeError(`WireFrame field "${fieldPath}.maxRevokeLatencyMs" must equal ${STEP_CREDENTIAL_MAX_REVOKE_LATENCY_MS}.`)
  }
  const persistence = assertStringField(val, 'persistence', fieldPath)
  if (persistence !== 'memory_only_no_disk') {
    throw new TypeError(`WireFrame field "${fieldPath}.persistence" must equal "memory_only_no_disk".`)
  }
  return {
    leaseId: brandString<StepCredentialLeaseId>(assertStringField(val, 'leaseId', fieldPath)),
    provider: assertStringField(val, 'provider', fieldPath),
    envVarName: assertStringField(val, 'envVarName', fieldPath),
    scopes: parseStringArray(val['scopes'], `${fieldPath}.scopes`),
    stepId: assertStringField(val, 'stepId', fieldPath),
    issuedAtMs: assertFiniteNumberField(val, 'issuedAtMs', fieldPath),
    expiresAtMs: assertFiniteNumberField(val, 'expiresAtMs', fieldPath),
    maxRevokeLatencyMs: STEP_CREDENTIAL_MAX_REVOKE_LATENCY_MS,
    persistence: 'memory_only_no_disk',
  }
}

function parseNmemEnvScrub(val: unknown): NmemEnvScrub {
  if (!isPlainRecord(val)) {
    throw new TypeError('WireFrame policyEnvelope.payload.nmemEnvScrub must be an object.')
  }
  const injectNmemAgentId = assertOptionalStringField(val, 'injectNmemAgentId', 'rpc_req.policyEnvelope.nmemEnvScrub')
  return {
    scrubKeys: parseStringArray(val['scrubKeys'], 'rpc_req.policyEnvelope.nmemEnvScrub.scrubKeys'),
    ...(injectNmemAgentId !== undefined ? { injectNmemAgentId } : {}),
  }
}

function parseExecutionPolicyEnvelope(val: unknown): ExecutionPolicyEnvelope {
  if (!isPlainRecord(val)) {
    throw new TypeError('WireFrame "rpc_req" optional field "policyEnvelope" must be an object.')
  }
  const rawPayload = val['payload']
  if (!isPlainRecord(rawPayload)) {
    throw new TypeError('WireFrame policyEnvelope field "payload" must be an object.')
  }
  if (rawPayload['v'] !== 1) {
    throw new TypeError('WireFrame policyEnvelope.payload.v must equal 1.')
  }
  const grantTier = assertStringField(rawPayload, 'grantTier', 'rpc_req.policyEnvelope.payload')
  if (grantTier !== 'read_only'
    && grantTier !== 'workspace_write'
    && grantTier !== 'edit_verify'
    && grantTier !== 'full_access') {
    throw new TypeError(`Invalid grantTier "${grantTier}" in policyEnvelope.`)
  }
  const turnId = assertOptionalStringField(rawPayload, 'turnId', 'rpc_req.policyEnvelope.payload')
  const readOnlyPaths = rawPayload['readOnlyPaths'] !== undefined
    ? parseStringArray(rawPayload['readOnlyPaths'], 'rpc_req.policyEnvelope.payload.readOnlyPaths')
    : undefined
  const rawLeases = rawPayload['stepCredentialLeases']
  if (!Array.isArray(rawLeases)) {
    throw new TypeError('WireFrame policyEnvelope.payload.stepCredentialLeases must be an array.')
  }
  const stepCredentialLeases = rawLeases.map((entry: unknown, idx: number) =>
    parseStepCredentialLease(entry, `rpc_req.policyEnvelope.payload.stepCredentialLeases[${idx}]`),
  )
  const payload: ExecutionPolicyPayload = {
    v: 1,
    policyId: assertStringField(rawPayload, 'policyId', 'rpc_req.policyEnvelope.payload'),
    hubId: brandString<HubId>(assertStringField(rawPayload, 'hubId', 'rpc_req.policyEnvelope.payload')),
    machineId: brandString<MachineId>(assertStringField(rawPayload, 'machineId', 'rpc_req.policyEnvelope.payload')),
    sessionId: assertStringField(rawPayload, 'sessionId', 'rpc_req.policyEnvelope.payload'),
    ...(turnId !== undefined ? { turnId } : {}),
    grantTier,
    workspaceRoot: assertStringField(rawPayload, 'workspaceRoot', 'rpc_req.policyEnvelope.payload'),
    writePaths: parseStringArray(rawPayload['writePaths'], 'rpc_req.policyEnvelope.payload.writePaths'),
    ...(readOnlyPaths !== undefined ? { readOnlyPaths } : {}),
    allowNetwork: assertBooleanField(rawPayload, 'allowNetwork', 'rpc_req.policyEnvelope.payload'),
    stepCredentialLeases,
    nmemEnvScrub: parseNmemEnvScrub(rawPayload['nmemEnvScrub']),
    issuedAtMs: assertFiniteNumberField(rawPayload, 'issuedAtMs', 'rpc_req.policyEnvelope.payload'),
    expiresAtMs: assertFiniteNumberField(rawPayload, 'expiresAtMs', 'rpc_req.policyEnvelope.payload'),
  }
  return {
    payload,
    signerHubEd25519PubB64: brandString<Ed25519PublicKeyB64>(
      assertStringField(val, 'signerHubEd25519PubB64', 'rpc_req.policyEnvelope'),
    ),
    signatureB64Url: brandString<Ed25519SignatureB64Url>(
      assertStringField(val, 'signatureB64Url', 'rpc_req.policyEnvelope'),
    ),
  }
}

function validateWireRpcError(val: unknown): WireRpcError | undefined {
  if (val === undefined) return undefined
  if (!isPlainRecord(val)) {
    throw new TypeError('WireFrame "rpc_res" field "error" must be an object.')
  }
  return {
    code: assertStringField(val, 'code', 'rpc_res.error'),
    message: assertStringField(val, 'message', 'rpc_res.error'),
    ...(val['details'] !== undefined ? { details: val['details'] } : {}),
  }
}

function validateJsonWireFrame(raw: unknown): WireFrame {
  if (!isPlainRecord(raw)) {
    throw new TypeError('Decoded wire frame JSON must be an object.')
  }
  const type = raw['type']
  if (typeof type !== 'string') {
    throw new TypeError('WireFrame is missing string discriminator "type".')
  }

  switch (type) {
    case 'auth_hello': {
      const mode = assertStringField(raw, 'mode', 'auth_hello')
      if (mode !== 'pair' && mode !== 'reconnect') {
        throw new TypeError(`WireFrame "auth_hello" has invalid mode "${mode}".`)
      }
      const capabilities = parseMachineCapabilities(raw['capabilities'])
      const profile = parseDaemonHostProfile(raw['profile'])
      const daemonNoiseStaticPubHex = assertOptionalStringField(raw, 'daemonNoiseStaticPubHex', 'auth_hello')
      const tokenId = assertOptionalStringField(raw, 'tokenId', 'auth_hello')
      const claimMac = assertOptionalStringField(raw, 'claimMac', 'auth_hello')
      const claimNonce = assertOptionalStringField(raw, 'claimNonce', 'auth_hello')
      const credentialSecret = assertOptionalStringField(raw, 'credentialSecret', 'auth_hello')
      const destroyEpoch = assertOptionalFiniteNumberField(raw, 'destroyEpoch', 'auth_hello')
      return {
        type: 'auth_hello',
        machineId: assertStringField(raw, 'machineId', 'auth_hello'),
        daemonEd25519PubHex: assertStringField(raw, 'daemonEd25519PubHex', 'auth_hello'),
        ...(daemonNoiseStaticPubHex !== undefined ? { daemonNoiseStaticPubHex } : {}),
        carrierEpoch: assertFiniteNumberField(raw, 'carrierEpoch', 'auth_hello'),
        mode,
        ...(tokenId !== undefined ? { tokenId } : {}),
        ...(claimMac !== undefined ? { claimMac } : {}),
        ...(claimNonce !== undefined ? { claimNonce } : {}),
        ...(credentialSecret !== undefined ? { credentialSecret } : {}),
        carrierId: assertStringField(raw, 'carrierId', 'auth_hello'),
        capabilities,
        profile,
        ...(destroyEpoch !== undefined ? { destroyEpoch } : {}),
        proofSig: assertStringField(raw, 'proofSig', 'auth_hello'),
      }
    }
    case 'auth_ack': {
      const sasShortCode = assertOptionalStringField(raw, 'sasShortCode', 'auth_ack')
      const sasSha256 = assertOptionalStringField(raw, 'sasSha256', 'auth_ack')
      const errorCode = assertOptionalStringField(raw, 'errorCode', 'auth_ack')
      const errorMessage = assertOptionalStringField(raw, 'errorMessage', 'auth_ack')
      return {
        type: 'auth_ack',
        ok: assertBooleanField(raw, 'ok', 'auth_ack'),
        machineId: assertStringField(raw, 'machineId', 'auth_ack'),
        hubId: assertStringField(raw, 'hubId', 'auth_ack'),
        hubEd25519PubHex: assertStringField(raw, 'hubEd25519PubHex', 'auth_ack'),
        carrierEpoch: assertFiniteNumberField(raw, 'carrierEpoch', 'auth_ack'),
        ...(sasShortCode !== undefined ? { sasShortCode } : {}),
        ...(sasSha256 !== undefined ? { sasSha256 } : {}),
        activeCarrierId: assertStringField(raw, 'activeCarrierId', 'auth_ack'),
        ...(errorCode !== undefined ? { errorCode } : {}),
        ...(errorMessage !== undefined ? { errorMessage } : {}),
        hubProofSig: assertStringField(raw, 'hubProofSig', 'auth_ack'),
      }
    }
    case 'mbb_stage': {
      const endpointKind = assertStringField(raw, 'endpointKind', 'mbb_stage')
      if (endpointKind !== 'local_ipc'
        && endpointKind !== 'tailscale_direct'
        && endpointKind !== 'lan_direct'
        && endpointKind !== 'hub_wss'
        && endpointKind !== 'public_relay_rt') {
        throw new TypeError(`WireFrame "mbb_stage" has invalid endpointKind "${endpointKind}".`)
      }
      const measuredRttMs = assertOptionalFiniteNumberField(raw, 'measuredRttMs', 'mbb_stage')
      return {
        type: 'mbb_stage',
        machineId: assertStringField(raw, 'machineId', 'mbb_stage'),
        candidateCarrierId: assertStringField(raw, 'candidateCarrierId', 'mbb_stage'),
        currentCarrierEpoch: assertFiniteNumberField(raw, 'currentCarrierEpoch', 'mbb_stage'),
        nextCarrierEpoch: assertFiniteNumberField(raw, 'nextCarrierEpoch', 'mbb_stage'),
        endpointKind,
        ...(measuredRttMs !== undefined ? { measuredRttMs } : {}),
      }
    }
    case 'mbb_promote': {
      const previousCarrierId = assertOptionalStringField(raw, 'previousCarrierId', 'mbb_promote')
      const lastAckSeq = assertOptionalFiniteNumberField(raw, 'lastAckSeq', 'mbb_promote')
      return {
        type: 'mbb_promote',
        machineId: assertStringField(raw, 'machineId', 'mbb_promote'),
        promotedCarrierId: assertStringField(raw, 'promotedCarrierId', 'mbb_promote'),
        ...(previousCarrierId !== undefined ? { previousCarrierId } : {}),
        carrierEpoch: assertFiniteNumberField(raw, 'carrierEpoch', 'mbb_promote'),
        ...(lastAckSeq !== undefined ? { lastAckSeq } : {}),
      }
    }
    case 'mbb_abort':
      return {
        type: 'mbb_abort',
        machineId: assertStringField(raw, 'machineId', 'mbb_abort'),
        candidateCarrierId: assertStringField(raw, 'candidateCarrierId', 'mbb_abort'),
        carrierEpoch: assertFiniteNumberField(raw, 'carrierEpoch', 'mbb_abort'),
        reason: assertStringField(raw, 'reason', 'mbb_abort'),
      }
    case 'ping':
      return {
        type: 'ping',
        seq: assertFiniteNumberField(raw, 'seq', 'ping'),
        sentAtMs: assertFiniteNumberField(raw, 'sentAtMs', 'ping'),
        carrierEpoch: assertFiniteNumberField(raw, 'carrierEpoch', 'ping'),
      }
    case 'pong': {
      const echoedAtMs = assertOptionalFiniteNumberField(raw, 'echoedAtMs', 'pong')
      return {
        type: 'pong',
        seq: assertFiniteNumberField(raw, 'seq', 'pong'),
        sentAtMs: assertFiniteNumberField(raw, 'sentAtMs', 'pong'),
        ...(echoedAtMs !== undefined ? { echoedAtMs } : {}),
        carrierEpoch: assertFiniteNumberField(raw, 'carrierEpoch', 'pong'),
      }
    }
    case 'rpc_req': {
      if (!isPlainRecord(raw['params'])) {
        throw new TypeError('WireFrame "rpc_req" field "params" must be an object.')
      }
      const policyEnvelope = raw['policyEnvelope'] !== undefined
        ? parseExecutionPolicyEnvelope(raw['policyEnvelope'])
        : undefined
      const stepLease = raw['stepLease'] !== undefined
        ? parseStepCredentialLease(raw['stepLease'], 'rpc_req.stepLease')
        : undefined
      const deadlineMs = assertOptionalFiniteNumberField(raw, 'deadlineMs', 'rpc_req')
      return {
        type: 'rpc_req',
        id: assertStringField(raw, 'id', 'rpc_req'),
        method: assertStringField(raw, 'method', 'rpc_req'),
        params: raw['params'],
        ...(policyEnvelope !== undefined ? { policyEnvelope } : {}),
        ...(stepLease !== undefined ? { stepLease } : {}),
        ...(deadlineMs !== undefined ? { deadlineMs } : {}),
        carrierEpoch: assertFiniteNumberField(raw, 'carrierEpoch', 'rpc_req'),
      }
    }
    case 'rpc_res': {
      const error = validateWireRpcError(raw['error'])
      return {
        type: 'rpc_res',
        id: assertStringField(raw, 'id', 'rpc_res'),
        ok: assertBooleanField(raw, 'ok', 'rpc_res'),
        ...(raw['result'] !== undefined ? { result: raw['result'] } : {}),
        ...(error !== undefined ? { error } : {}),
      }
    }
    case 'rpc_stream': {
      const binaryBase64 = assertOptionalStringField(raw, 'binaryBase64', 'rpc_stream')
      return {
        type: 'rpc_stream',
        id: assertStringField(raw, 'id', 'rpc_stream'),
        seq: assertFiniteNumberField(raw, 'seq', 'rpc_stream'),
        done: assertBooleanField(raw, 'done', 'rpc_stream'),
        ...(raw['chunk'] !== undefined ? { chunk: raw['chunk'] } : {}),
        ...(binaryBase64 !== undefined ? { binaryBase64 } : {}),
      }
    }
    case 'wal_append': {
      if (raw['entries'] !== undefined && !Array.isArray(raw['entries'])) {
        throw new TypeError('WireFrame "wal_append" optional field "entries" must be an array.')
      }
      return {
        type: 'wal_append',
        sessionId: assertStringField(raw, 'sessionId', 'wal_append'),
        leaseEpoch: assertFiniteNumberField(raw, 'leaseEpoch', 'wal_append'),
        seq: assertFiniteNumberField(raw, 'seq', 'wal_append'),
        tsMs: assertFiniteNumberField(raw, 'tsMs', 'wal_append'),
        eventJson: assertStringField(raw, 'eventJson', 'wal_append'),
        ...(raw['entries'] !== undefined ? { entries: raw['entries'] as readonly SessionWalEntry[] } : {}),
      }
    }
    case 'wal_ack': {
      const reason = assertOptionalStringField(raw, 'reason', 'wal_ack')
      if (reason !== undefined
        && reason !== 'stale_lease_epoch'
        && reason !== 'non_contiguous_seq'
        && reason !== 'session_not_leased') {
        throw new TypeError(`WireFrame "wal_ack" has invalid reason "${reason}".`)
      }
      const expectedSeq = assertOptionalFiniteNumberField(raw, 'expectedSeq', 'wal_ack')
      return {
        type: 'wal_ack',
        sessionId: assertStringField(raw, 'sessionId', 'wal_ack'),
        leaseEpoch: assertFiniteNumberField(raw, 'leaseEpoch', 'wal_ack'),
        seq: assertFiniteNumberField(raw, 'seq', 'wal_ack'),
        ok: assertBooleanField(raw, 'ok', 'wal_ack'),
        ...(reason !== undefined ? { reason } : {}),
        ...(expectedSeq !== undefined ? { expectedSeq } : {}),
      }
    }
    case 'graceful_shutdown':
      return {
        type: 'graceful_shutdown',
        carrierEpoch: assertFiniteNumberField(raw, 'carrierEpoch', 'graceful_shutdown'),
        fenceMs: assertFiniteNumberField(raw, 'fenceMs', 'graceful_shutdown'),
        reason: assertStringField(raw, 'reason', 'graceful_shutdown'),
      }
    default:
      throw new TypeError(`Unsupported WireFrame type "${type}".`)
  }
}

/**
 * Encode a typed {@link WireFrame} into binary bytes suitable for encryption inside `Noise_NK` transport.
 * Control/RPC/WAL frames are prefixed with tag `0x01` + UTF-8 JSON; `pty_frame` uses tag `0x02`
 * binary framing (`[0x02][ptyIdLen:u16][ptyId][carrierEpoch:u64][ptyV10Bytes]`) with zero base64 overhead.
 * @param frame - Typed wire frame to serialize.
 * @returns Encoded frame bytes bounded by `FRAME_MUX_CONFIG.maxLogicalMessageBytes`.
 */
export function encodeWireFrame(frame: WireFrame): Uint8Array {
  if (frame.type === 'pty_frame') {
    // Validate the embedded PTY v10 9-byte binary frame before framing.
    decodePtyV10Frame(frame.frameBytes)
    if (!Number.isSafeInteger(frame.carrierEpoch) || frame.carrierEpoch < 0) {
      throw new RangeError(`pty_frame carrierEpoch must be a non-negative safe integer, received ${String(frame.carrierEpoch)}.`)
    }
    const ptyIdBytes = Buffer.from(frame.ptyId, 'utf8')
    if (ptyIdBytes.byteLength === 0 || ptyIdBytes.byteLength > 0xffff) {
      throw new RangeError('pty_frame ptyId UTF-8 byte length must be within 1..65535.')
    }
    const totalLength = 1 + 2 + ptyIdBytes.byteLength + 8 + frame.frameBytes.byteLength
    if (totalLength > FRAME_MUX_CONFIG.maxLogicalMessageBytes) {
      throw new RangeError(`Encoded pty_frame exceeds maximum size (${FRAME_MUX_CONFIG.maxLogicalMessageBytes} bytes).`)
    }
    const out = Buffer.allocUnsafe(totalLength)
    out[0] = WIRE_TAG_PTY_BINARY
    out.writeUInt16BE(ptyIdBytes.byteLength, 1)
    ptyIdBytes.copy(out, 3)
    out.writeBigUInt64BE(BigInt(frame.carrierEpoch), 3 + ptyIdBytes.byteLength)
    out.set(frame.frameBytes, 3 + ptyIdBytes.byteLength + 8)
    return out
  }

  const jsonBytes = Buffer.from(JSON.stringify(frame), 'utf8')
  const totalLength = 1 + jsonBytes.byteLength
  if (totalLength > FRAME_MUX_CONFIG.maxLogicalMessageBytes) {
    throw new RangeError(`Encoded WireFrame exceeds maximum size (${FRAME_MUX_CONFIG.maxLogicalMessageBytes} bytes).`)
  }
  const out = Buffer.allocUnsafe(totalLength)
  out[0] = WIRE_TAG_JSON
  jsonBytes.copy(out, 1)
  return out
}

/**
 * Decode and validate binary wire bytes produced by {@link encodeWireFrame}.
 * @param bytes - Decrypted transport frame bytes.
 * @returns Validated typed {@link WireFrame}.
 */
export function decodeWireFrame(bytes: Uint8Array): WireFrame {
  if (bytes.byteLength === 0) {
    throw new RangeError('Cannot decode empty WireFrame buffer.')
  }
  if (bytes.byteLength > FRAME_MUX_CONFIG.maxLogicalMessageBytes) {
    throw new RangeError(`WireFrame exceeds maximum size (${FRAME_MUX_CONFIG.maxLogicalMessageBytes} bytes).`)
  }

  const tag = bytes[0]
  if (tag === WIRE_TAG_JSON) {
    const jsonText = UTF8_DECODER.decode(bytes.subarray(1))
    const parsed: unknown = JSON.parse(jsonText)
    return validateJsonWireFrame(parsed)
  }

  if (tag === WIRE_TAG_PTY_BINARY) {
    if (bytes.byteLength < PTY_ENVELOPE_MIN_BYTES) {
      throw new RangeError('Truncated binary pty_frame envelope.')
    }
    const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    const ptyIdLen = buf.readUInt16BE(1)
    if (ptyIdLen === 0 || 3 + ptyIdLen + 8 + PTY_V10_HEADER_BYTES > bytes.byteLength) {
      throw new RangeError('Invalid or truncated pty_frame ptyId length.')
    }
    const ptyId = UTF8_DECODER.decode(buf.subarray(3, 3 + ptyIdLen))
    const epochBigInt = buf.readBigUInt64BE(3 + ptyIdLen)
    const carrierEpoch = Number(epochBigInt)
    if (!Number.isSafeInteger(carrierEpoch)) {
      throw new RangeError('pty_frame carrierEpoch exceeds JavaScript safe integer range.')
    }
    const frameBytes = bytes.slice(3 + ptyIdLen + 8)
    decodePtyV10Frame(frameBytes)
    return {
      type: 'pty_frame',
      ptyId,
      carrierEpoch,
      frameBytes,
    }
  }

  throw new RangeError(`Unknown WireFrame tag byte: 0x${(tag ?? 0).toString(16)}.`)
}

/**
 * Wrap a binary payload in a 4-byte unsigned big-endian length prefix for streaming Unix domain socket IPC.
 * @param payload - Payload bytes to frame.
 * @returns Newly allocated `Buffer` (`[len:u32 BE][payload]`).
 */
export function encodeLengthPrefixed(payload: Uint8Array): Buffer {
  if (payload.byteLength > FRAME_MUX_CONFIG.maxLogicalMessageBytes) {
    throw new RangeError(`Length-prefixed payload exceeds maximum size (${FRAME_MUX_CONFIG.maxLogicalMessageBytes} bytes).`)
  }
  const out = Buffer.allocUnsafe(LENGTH_PREFIX_BYTES + payload.byteLength)
  out.writeUInt32BE(payload.byteLength, 0)
  out.set(payload, LENGTH_PREFIX_BYTES)
  return out
}

/**
 * Streaming 4-byte big-endian length-prefixed frame decoder for Unix domain sockets and named pipes.
 * Handles arbitrary chunk splits, coalesced multi-frame chunks, strict max-frame bounds, and
 * high-water-mark backpressure signaling without quadratic buffer copying.
 */
export class LengthPrefixedFrameDecoder {
  readonly #maxFrameBytes: number
  readonly #highWaterMarkBytes: number
  readonly #maxBufferedBytes: number
  #chunks: Uint8Array[] = []
  #headOffset = 0
  #totalBuffered = 0
  #pendingFrameLength: number | null = null

  /**
   * Create a new streaming length-prefixed frame decoder.
   * @param options - Optional maximum frame size and backpressure watermarks.
   */
  constructor(options: LengthPrefixedDecoderOptions = {}) {
    this.#maxFrameBytes = options.maxFrameBytes ?? FRAME_MUX_CONFIG.maxLogicalMessageBytes
    this.#highWaterMarkBytes = options.highWaterMarkBytes ?? DEFAULT_HIGH_WATER_MARK_BYTES
    this.#maxBufferedBytes = options.maxBufferedBytes ?? (this.#maxFrameBytes + LENGTH_PREFIX_BYTES)
    if (!Number.isSafeInteger(this.#maxFrameBytes) || this.#maxFrameBytes < 1) {
      throw new RangeError('maxFrameBytes must be a positive safe integer.')
    }
    if (!Number.isSafeInteger(this.#highWaterMarkBytes) || this.#highWaterMarkBytes < 1) {
      throw new RangeError('highWaterMarkBytes must be a positive safe integer.')
    }
    if (!Number.isSafeInteger(this.#maxBufferedBytes) || this.#maxBufferedBytes < this.#maxFrameBytes + LENGTH_PREFIX_BYTES) {
      throw new RangeError('maxBufferedBytes must be at least maxFrameBytes + 4.')
    }
  }

  /** Total unread bytes currently queued in the decoder waiting for frame completion. */
  get bufferedBytes(): number {
    return this.#totalBuffered
  }

  /** `true` when buffered unread bytes meet or exceed the configured high-water mark for stream backpressure. */
  get isBackpressured(): boolean {
    return this.#totalBuffered >= this.#highWaterMarkBytes
  }

  /**
   * Feed an arbitrary incoming socket chunk and extract zero or more complete framed payloads.
   * @param chunk - Next chunk read from the stream transport.
   * @returns Array of complete payload `Uint8Array` frames decoded from the stream so far.
   */
  push(chunk: Uint8Array): Uint8Array[] {
    if (chunk.byteLength === 0) return []
    if (this.#totalBuffered + chunk.byteLength > this.#maxBufferedBytes) {
      this.reset()
      throw new RangeError(
        `LengthPrefixedFrameDecoder backpressure overflow: buffered bytes exceed ${this.#maxBufferedBytes}.`,
      )
    }

    this.#chunks.push(chunk)
    this.#totalBuffered += chunk.byteLength

    const frames: Uint8Array[] = []
    while (true) {
      if (this.#pendingFrameLength === null) {
        if (this.#totalBuffered < LENGTH_PREFIX_BYTES) break
        const headerBytes = this.#consume(LENGTH_PREFIX_BYTES)
        const frameLength = (
          ((headerBytes[0] ?? 0) * 0x1000000)
          + (((headerBytes[1] ?? 0) << 16) | ((headerBytes[2] ?? 0) << 8) | (headerBytes[3] ?? 0))
        )
        if (frameLength > this.#maxFrameBytes) {
          this.reset()
          throw new RangeError(
            `Incoming frame length (${frameLength}) exceeds maxFrameBytes (${this.#maxFrameBytes}).`,
          )
        }
        this.#pendingFrameLength = frameLength
      }

      if (this.#totalBuffered < this.#pendingFrameLength) break
      const payload = this.#consume(this.#pendingFrameLength)
      this.#pendingFrameLength = null
      frames.push(payload)
    }

    return frames
  }

  /** Discard all buffered partial state and reset the decoder to its initial idle state. */
  reset(): void {
    this.#chunks = []
    this.#headOffset = 0
    this.#totalBuffered = 0
    this.#pendingFrameLength = null
  }

  #consume(count: number): Uint8Array {
    if (count === 0) return new Uint8Array(0)
    const out = new Uint8Array(count)
    let written = 0
    while (written < count) {
      const head = this.#chunks[0]
      if (head === undefined) {
        throw new Error('LengthPrefixedFrameDecoder internal underflow.')
      }
      const available = head.byteLength - this.#headOffset
      const take = Math.min(available, count - written)
      out.set(head.subarray(this.#headOffset, this.#headOffset + take), written)
      written += take
      this.#headOffset += take
      this.#totalBuffered -= take
      if (this.#headOffset >= head.byteLength) {
        this.#chunks.shift()
        this.#headOffset = 0
      }
    }
    return out
  }
}
