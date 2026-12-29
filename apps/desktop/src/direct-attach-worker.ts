/**
 * Zero-latency local Direct-Attach worker bridging a renderer `MessagePort` directly
 * to a local `dshd` Unix `0600` domain socket (`dshd.sock` / `pty-v10.sock`) with zero
 * Cloud Hub WAN round-trips.
 *
 * Designed to run both inside Electron `utilityProcess.fork(...)` (receiving transferred
 * `MessagePortMain` handles via `process.parentPort`) and directly in plain Node.js
 * for deterministic integration checks. Uses only Node built-in modules.
 *
 * @module @deepseek-ai/dsh-desktop/direct-attach-worker
 */

import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto'
import { lstat } from 'node:fs/promises'
import { createConnection, type Socket } from 'node:net'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'

/** Detached `dshd-pty` v10 protocol version number. */
export const PTY_V10_PROTOCOL_VERSION = 10 as const
/** Detached `dshd-pty` v10 fixed binary header size in bytes (9 bytes). */
export const PTY_V10_HEADER_BYTES = 9 as const
/** Tag byte used on local IPC sockets to wrap raw 9-byte PTY v10 binary frames. */
export const LOCAL_IPC_TAG_PTY_V10 = 0x02 as const

/** Wire-level `dshd-pty` v10 binary frame kind codes matching `@deepseek-ai/dsh-daemon-protocol`. */
export const PTY_V10_FRAME_KINDS = {
  /** Terminal stdout/stderr output chunk (`dshd` -> Client). */
  DATA: 1,
  /** Terminal resize event carrying cols & rows payload. */
  RESIZE: 2,
  /** Flow-control credit grant replenishing the 256 KiB window. */
  CREDIT_GRANT: 3,
  /** Terminal process exit notification. */
  EXIT: 4,
  /** PTY keepalive ping. */
  PING: 5,
  /** PTY keepalive pong. */
  PONG: 6,
  /** Terminal stdin input chunk (Client -> `dshd`). */
  STDIN: 7,
} as const

/** Numeric PTY v10 frame kind union (`1..7`). */
export type PtyV10FrameKind = (typeof PTY_V10_FRAME_KINDS)[keyof typeof PTY_V10_FRAME_KINDS]

const VALID_PTY_V10_KINDS = new Set<number>(Object.values(PTY_V10_FRAME_KINDS))
const LENGTH_PREFIX_BYTES = 4
const MAX_FRAME_BYTES = 32 * 1024 * 1024
const DEFAULT_HIGH_WATER_MARK_BYTES = 4 * 1024 * 1024
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')
const HEX_64_RE = /^[0-9a-fA-F]{64}$/u
const B64URL_RE = /^[A-Za-z0-9_-]+$/u
const DIRECT_ATTACH_TICKET_SIGN_DOMAIN = 'dsh-direct-attach-ticket-v1\0'

/** Scoped target authorized by a Hub-signed {@link DirectAttachTicket}. */
export type DirectAttachScope =
  | {
    readonly kind: 'pty'
    readonly ptyId: string
  }
  | {
    readonly kind: 'workspace_files'
    readonly workspaceRoot: string
    readonly readOnly: boolean
  }

/** Allowed direct-attach fast-path endpoint kinds. */
export type DirectAttachAllowedEndpoint = 'local_ipc' | 'tailscale_direct' | 'lan_direct'

/** Signed payload inside a short-lived {@link DirectAttachTicket}. */
export interface DirectAttachTicketPayload {
  /** Schema version marker (`1`). */
  readonly v: 1
  /** Unique ticket identifier (`dat_<id>`). */
  readonly ticketId: string
  /** Issuing Cloud Hub identifier (`hub_<id>`). */
  readonly hubId: string
  /** Target machine identifier (`mch_<id>`). */
  readonly machineId: string
  /** Hub `authEpoch` bound to this ticket; bumping revokes active bridges. */
  readonly authEpoch: number
  /** Client session authorized to redeem this ticket. */
  readonly clientSessionId: string
  /** Strictly scoped PTY or workspace-file target. */
  readonly scope: DirectAttachScope
  /** Fast-path endpoints permitted by the Hub. */
  readonly allowedEndpoints: readonly DirectAttachAllowedEndpoint[]
  /** Ticket issuance timestamp in Unix milliseconds. */
  readonly issuedAtMs: number
  /** Ticket expiration timestamp in Unix milliseconds. */
  readonly expiresAtMs: number
}

/** Hub-signed short-lived ticket upgrading Client <-> local `dshd` transport to 0ms IPC. */
export interface DirectAttachTicket {
  /** Scoped authorization payload. */
  readonly payload: DirectAttachTicketPayload
  /** Hub Ed25519 signature over canonical JSON of `payload`. */
  readonly signatureB64Url: string
}

/** Input fields encoded into a 9-byte-headed PTY v10 binary frame. */
export interface EncodePtyV10FrameInput {
  /** Numeric PTY v10 frame kind (`1..7`). */
  readonly kind: PtyV10FrameKind
  /** Optional 8-bit frame flags (defaults to `0`). */
  readonly flags?: number
  /** Deterministic 16-bit hash of the PTY session ID (`0..65535`). */
  readonly sessionIdHash: number
  /** Raw payload bytes for this frame. */
  readonly payload: Uint8Array
}

/** Decoded PTY v10 binary frame with parsed header fields and payload slice. */
export interface DecodedPtyV10Frame {
  /** Fixed protocol version (`10`). */
  readonly version: typeof PTY_V10_PROTOCOL_VERSION
  /** Numeric PTY v10 frame kind (`1..7`). */
  readonly kind: PtyV10FrameKind
  /** 8-bit frame flags. */
  readonly flags: number
  /** 16-bit session ID hash. */
  readonly sessionIdHash: number
  /** Payload length in bytes. */
  readonly payloadLength: number
  /** Raw payload bytes. */
  readonly payload: Uint8Array
}

/** Minimal bidirectional port interface satisfied by both Electron `MessagePortMain` and Node `MessagePort`. */
export interface DirectAttachPortLike {
  /** Post a structured message to the peer port. */
  postMessage(message: unknown): void
  /** Register an event listener (`message` / `close`). */
  on(event: 'message', listener: (eventOrData: unknown) => void): unknown
  on(event: 'close', listener: () => void): unknown
  /** Optional explicit start method required by Electron `MessagePortMain`. */
  start?(): void
  /** Close the port and release resources. */
  close(): void
}

/** Options configuring {@link DirectAttachBridge}. */
export interface DirectAttachBridgeOptions {
  /** Hub-signed short-lived direct-attach ticket. */
  readonly ticket: DirectAttachTicket
  /** Target local `dshd` Unix `0600` socket path (defaults to `~/.dsh/daemon/dshd.sock`). */
  readonly socketPath?: string
  /** Optional pinned Hub Ed25519 public key (64 hex chars) for local signature verification. */
  readonly hubEd25519PubHex?: string
  /** Optional minimum non-revoked `authEpoch` enforced locally. */
  readonly minAuthEpoch?: number
  /** Optional clock override in Unix milliseconds (defaults to `Date.now`). */
  readonly now?: () => number
  /** Optional socket connection timeout in milliseconds (defaults to 3000ms). */
  readonly connectTimeoutMs?: number
  /** Optional callback invoked when the bridge closes. */
  readonly onClosed?: (reason: string) => void
}

/** Result of verifying local Unix socket `0600` permissions and OS user ownership. */
export type LocalSocketPermissionCheck =
  | { readonly ok: true; readonly socketPath: string; readonly mode: number; readonly uid: number }
  | { readonly ok: false; readonly code: string; readonly message: string }

/** Result of verifying a {@link DirectAttachTicket} before opening a local IPC socket. */
export type LocalTicketCheckResult =
  | { readonly ok: true; readonly payload: DirectAttachTicketPayload }
  | { readonly ok: false; readonly reason: string; readonly message: string }

/**
 * Resolve the default local `dshd` control/direct-attach socket path (`$DSH_DAEMON_HOME/dshd.sock`
 * or `~/.dsh/daemon/dshd.sock`).
 * @param overrideBaseDir - Optional explicit daemon home directory override.
 * @returns Normalized absolute socket path.
 */
export function resolveDefaultLocalDshdSocketPath(overrideBaseDir?: string): string {
  if (overrideBaseDir !== undefined && overrideBaseDir.trim().length > 0) {
    return join(resolve(overrideBaseDir), 'dshd.sock')
  }
  const envHome = process.env['DSH_DAEMON_HOME']
  if (envHome !== undefined && envHome.trim().length > 0) {
    return join(resolve(envHome), 'dshd.sock')
  }
  return join(homedir(), '.dsh', 'daemon', 'dshd.sock')
}

/**
 * Compute deterministic sorted-key canonical JSON matching `@deepseek-ai/dsh-daemon-protocol`.
 * @param value - JSON-serializable input value.
 * @returns Deterministic canonical JSON string.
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
    if (typeof node === 'bigint') throw new TypeError('canonicalJson cannot serialize bigint values.')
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

function verifyEd25519Hex(publicKeyHex: string, payload: string, sigB64Url: string): boolean {
  if (!HEX_64_RE.test(publicKeyHex) || !B64URL_RE.test(sigB64Url)) return false
  try {
    const sigBuf = Buffer.from(sigB64Url, 'base64url')
    if (sigBuf.byteLength !== 64) return false
    const spkiDer = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKeyHex, 'hex')])
    const pubKey = createPublicKey({ key: spkiDer, format: 'der', type: 'spki' })
    return verify(null, Buffer.from(payload, 'utf8'), pubKey, sigBuf)
  } catch (_err) {
    return false
  }
}

/**
 * Validate a {@link DirectAttachTicket} locally for expiry, `local_ipc` permission,
 * optional `authEpoch` floor, and optional Hub Ed25519 signature verification.
 * @param ticket - Candidate Hub-signed direct-attach ticket.
 * @param options - Verification constraints (`hubEd25519PubHex`, `minAuthEpoch`, `nowMs`).
 * @returns Discriminated {@link LocalTicketCheckResult}.
 */
export function verifyDirectAttachTicketLocal(
  ticket: DirectAttachTicket,
  options: {
    readonly hubEd25519PubHex?: string
    readonly minAuthEpoch?: number
    readonly nowMs?: number
    readonly requireLocalIpc?: boolean
  } = {},
): LocalTicketCheckResult {
  const payload = ticket.payload as Partial<DirectAttachTicketPayload> | undefined
  if (
    payload === undefined
    || payload.v !== 1
    || typeof payload.ticketId !== 'string'
    || payload.ticketId.length === 0
    || typeof payload.machineId !== 'string'
    || payload.machineId.length === 0
    || typeof payload.hubId !== 'string'
    || payload.hubId.length === 0
    || typeof payload.authEpoch !== 'number'
    || !Number.isSafeInteger(payload.authEpoch)
    || payload.authEpoch < 0
    || typeof payload.issuedAtMs !== 'number'
    || typeof payload.expiresAtMs !== 'number'
    || !Number.isFinite(payload.issuedAtMs)
    || !Number.isFinite(payload.expiresAtMs)
    || payload.expiresAtMs < payload.issuedAtMs
    || !Array.isArray(payload.allowedEndpoints)
  ) {
    return { ok: false, reason: 'malformed_payload', message: 'DirectAttachTicket payload is malformed.' }
  }

  if (options.requireLocalIpc !== false && !payload.allowedEndpoints.includes('local_ipc')) {
    return { ok: false, reason: 'endpoint_not_allowed', message: 'DirectAttachTicket does not permit local_ipc.' }
  }

  const nowMs = options.nowMs ?? Date.now()
  if (nowMs >= payload.expiresAtMs) {
    return { ok: false, reason: 'expired', message: 'DirectAttachTicket has expired.' }
  }

  if (options.minAuthEpoch !== undefined && payload.authEpoch < options.minAuthEpoch) {
    return {
      ok: false,
      reason: 'auth_epoch_revoked',
      message: `DirectAttachTicket authEpoch (${String(payload.authEpoch)}) is older than minimum active epoch (${String(options.minAuthEpoch)}).`,
    }
  }

  if (options.hubEd25519PubHex !== undefined) {
    const signingMessage = `${DIRECT_ATTACH_TICKET_SIGN_DOMAIN}${canonicalJson(ticket.payload)}`
    if (!verifyEd25519Hex(options.hubEd25519PubHex, signingMessage, ticket.signatureB64Url)) {
      return { ok: false, reason: 'invalid_signature', message: 'DirectAttachTicket Ed25519 signature verification failed.' }
    }
  }

  return { ok: true, payload: ticket.payload }
}

/**
 * Verify that a local `dshd` Unix domain socket exists, is a real socket (not a symlink),
 * is owned by the current OS user, and restricts permissions strictly to `0600` (no group/other bits).
 * @param socketPath - Absolute path to the target Unix domain socket.
 * @returns Discriminated {@link LocalSocketPermissionCheck}.
 */
export async function verifyLocalSocketPermissions(socketPath: string): Promise<LocalSocketPermissionCheck> {
  const absPath = resolve(socketPath)
  if (process.platform === 'win32') {
    return { ok: true, socketPath: absPath, mode: 0o600, uid: 0 }
  }
  let stats
  try {
    stats = await lstat(absPath)
  } catch (error: unknown) {
    const code = (error as NodeJS.ErrnoException).code ?? 'STAT_FAILED'
    return { ok: false, code, message: `Local daemon socket unavailable at ${absPath}: ${code}` }
  }
  if (stats.isSymbolicLink()) {
    return { ok: false, code: 'SYMLINK_REJECTED', message: `Refusing to connect to symlinked socket: ${absPath}` }
  }
  if (!stats.isSocket()) {
    return { ok: false, code: 'NOT_A_SOCKET', message: `Path is not a Unix domain socket: ${absPath}` }
  }
  const perms = stats.mode & 0o777
  if ((perms & 0o077) !== 0) {
    return {
      ok: false,
      code: 'INSECURE_PERMISSIONS',
      message: `Local daemon socket permissions 0${perms.toString(8)} are too permissive; expected 0600.`,
    }
  }
  const currentUid = typeof process.getuid === 'function' ? process.getuid() : stats.uid
  if (stats.uid !== currentUid) {
    return {
      ok: false,
      code: 'OWNER_MISMATCH',
      message: `Local daemon socket UID (${String(stats.uid)}) does not match current user UID (${String(currentUid)}).`,
    }
  }
  return { ok: true, socketPath: absPath, mode: perms, uid: stats.uid }
}

/**
 * Derive a deterministic 16-bit unsigned session hash (`0..65535`) for PTY v10 binary headers.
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
 * @param input - PTY v10 frame header fields and payload bytes.
 * @returns Newly allocated binary frame (`9 + payload.byteLength` bytes).
 */
export function encodePtyV10Frame(input: EncodePtyV10FrameInput): Uint8Array {
  if (!VALID_PTY_V10_KINDS.has(input.kind)) {
    throw new RangeError(`Invalid PTY v10 frame kind: ${String(input.kind)}.`)
  }
  const flags = input.flags ?? 0
  if (!Number.isSafeInteger(flags) || flags < 0 || flags > 0xff) {
    throw new RangeError(`PTY v10 flags must be 0..255, received ${String(flags)}.`)
  }
  if (!Number.isSafeInteger(input.sessionIdHash) || input.sessionIdHash < 0 || input.sessionIdHash > 0xffff) {
    throw new RangeError(`PTY v10 sessionIdHash must be 0..65535, received ${String(input.sessionIdHash)}.`)
  }
  const out = Buffer.allocUnsafe(PTY_V10_HEADER_BYTES + input.payload.byteLength)
  out[0] = PTY_V10_PROTOCOL_VERSION
  out[1] = input.kind
  out[2] = flags
  out.writeUInt16BE(input.sessionIdHash, 3)
  out.writeUInt32BE(input.payload.byteLength, 5)
  out.set(input.payload, PTY_V10_HEADER_BYTES)
  return out
}

/**
 * Decode and validate a detached `dshd-pty` v10 9-byte binary frame.
 * @param bytes - Raw frame bytes (`>= 9` bytes).
 * @returns Decoded {@link DecodedPtyV10Frame}.
 */
export function decodePtyV10Frame(bytes: Uint8Array): DecodedPtyV10Frame {
  if (bytes.byteLength < PTY_V10_HEADER_BYTES) {
    throw new RangeError(`Truncated PTY v10 frame (${String(bytes.byteLength)} bytes).`)
  }
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const version = buf[0]
  if (version !== PTY_V10_PROTOCOL_VERSION) {
    throw new RangeError(`Unsupported PTY frame version: ${String(version)}.`)
  }
  const kind = buf[1] ?? 0
  if (!VALID_PTY_V10_KINDS.has(kind)) {
    throw new RangeError(`Unsupported PTY v10 frame kind: ${String(kind)}.`)
  }
  const flags = buf[2] ?? 0
  const sessionIdHash = buf.readUInt16BE(3)
  const payloadLength = buf.readUInt32BE(5)
  if (PTY_V10_HEADER_BYTES + payloadLength !== bytes.byteLength) {
    throw new RangeError(
      `PTY v10 payloadLength (${String(payloadLength)}) does not match frame size (${String(bytes.byteLength)}).`,
    )
  }
  return {
    version: PTY_V10_PROTOCOL_VERSION,
    kind: kind as PtyV10FrameKind,
    flags,
    sessionIdHash,
    payloadLength,
    payload: bytes.slice(PTY_V10_HEADER_BYTES),
  }
}

/**
 * Wrap a payload in a 4-byte unsigned big-endian length prefix for Unix socket IPC.
 * @param payload - Payload bytes to frame.
 * @returns Framed buffer `[len:u32 BE][payload]`.
 */
export function encodeLengthPrefixed(payload: Uint8Array): Buffer {
  if (payload.byteLength > MAX_FRAME_BYTES) {
    throw new RangeError(`Frame exceeds max size (${String(MAX_FRAME_BYTES)} bytes).`)
  }
  const out = Buffer.allocUnsafe(LENGTH_PREFIX_BYTES + payload.byteLength)
  out.writeUInt32BE(payload.byteLength, 0)
  out.set(payload, LENGTH_PREFIX_BYTES)
  return out
}

/**
 * Streaming 4-byte big-endian length-prefixed frame decoder for Unix sockets.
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
   * Create a streaming length-prefixed frame decoder.
   * @param options - Optional maximum frame size and backpressure watermarks.
   */
  constructor(options: {
    readonly maxFrameBytes?: number
    readonly highWaterMarkBytes?: number
    readonly maxBufferedBytes?: number
  } = {}) {
    this.#maxFrameBytes = options.maxFrameBytes ?? MAX_FRAME_BYTES
    this.#highWaterMarkBytes = options.highWaterMarkBytes ?? DEFAULT_HIGH_WATER_MARK_BYTES
    this.#maxBufferedBytes = options.maxBufferedBytes ?? (this.#maxFrameBytes + LENGTH_PREFIX_BYTES)
  }

  /** Total unread buffered bytes awaiting frame completion. */
  get bufferedBytes(): number {
    return this.#totalBuffered
  }

  /** `true` when unread buffered bytes exceed the configured high-water mark. */
  get isBackpressured(): boolean {
    return this.#totalBuffered >= this.#highWaterMarkBytes
  }

  /**
   * Feed an incoming stream chunk and return zero or more decoded complete frames.
   * @param chunk - Raw chunk received from a Unix socket.
   * @returns Complete decoded frame payloads.
   */
  push(chunk: Uint8Array): Uint8Array[] {
    if (chunk.byteLength === 0) return []
    if (this.#totalBuffered + chunk.byteLength > this.#maxBufferedBytes) {
      this.reset()
      throw new RangeError('LengthPrefixedFrameDecoder buffer ceiling exceeded.')
    }
    this.#chunks.push(chunk)
    this.#totalBuffered += chunk.byteLength
    const frames: Uint8Array[] = []
    while (true) {
      if (this.#pendingFrameLength === null) {
        if (this.#totalBuffered < LENGTH_PREFIX_BYTES) break
        const header = this.#consume(LENGTH_PREFIX_BYTES)
        const length = (
          ((header[0] ?? 0) * 0x1000000)
          + (((header[1] ?? 0) << 16) | ((header[2] ?? 0) << 8) | (header[3] ?? 0))
        )
        if (length > this.#maxFrameBytes) {
          this.reset()
          throw new RangeError(`Incoming frame length (${String(length)}) exceeds maxFrameBytes.`)
        }
        this.#pendingFrameLength = length
      }
      if (this.#totalBuffered < this.#pendingFrameLength) break
      frames.push(this.#consume(this.#pendingFrameLength))
      this.#pendingFrameLength = null
    }
    return frames
  }

  /** Reset buffered decoder state. */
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
      if (head === undefined) throw new Error('LengthPrefixedFrameDecoder internal underflow.')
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

function unwrapPortMessage(eventOrData: unknown): unknown {
  if (
    typeof eventOrData === 'object'
    && eventOrData !== null
    && 'data' in eventOrData
    && 'ports' in eventOrData
    && Array.isArray((eventOrData as { readonly ports?: unknown }).ports)
  ) {
    return (eventOrData as { readonly data: unknown }).data
  }
  return eventOrData
}

function toUint8Array(value: unknown): Uint8Array | undefined {
  if (value instanceof Uint8Array) return value
  if (value instanceof ArrayBuffer) return new Uint8Array(value)
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
  return undefined
}

/**
 * Active zero-latency bridge connecting one transferred `MessagePort` directly to a local
 * `dshd` Unix `0600` IPC socket with ticket verification, PTY v10 binary framing, local RPC
 * forwarding, expiry enforcement, and immediate `authEpoch` revocation teardown.
 */
export class DirectAttachBridge {
  readonly #port: DirectAttachPortLike
  readonly #options: DirectAttachBridgeOptions
  readonly #socketPath: string
  readonly #decoder = new LengthPrefixedFrameDecoder()
  readonly #sessionIdHash: number
  #socket: Socket | null = null
  #expiryTimer: ReturnType<typeof setTimeout> | null = null
  #closed = false

  /**
   * Create a new {@link DirectAttachBridge} bound to a `MessagePort` and {@link DirectAttachTicket}.
   * @param port - Transferred Electron `MessagePortMain` or Node `MessagePort`.
   * @param options - Ticket, socket path, verification constraints, and lifecycle hooks.
   */
  constructor(port: DirectAttachPortLike, options: DirectAttachBridgeOptions) {
    this.#port = port
    this.#options = options
    this.#socketPath = resolve(options.socketPath ?? resolveDefaultLocalDshdSocketPath())
    this.#sessionIdHash = options.ticket.payload.scope.kind === 'pty'
      ? hashPtySessionId(options.ticket.payload.scope.ptyId)
      : 0
  }

  /** `authEpoch` bound into this bridge's {@link DirectAttachTicket}. */
  get authEpoch(): number {
    return this.#options.ticket.payload.authEpoch
  }

  /** Ticket identifier associated with this bridge. */
  get ticketId(): string {
    return this.#options.ticket.payload.ticketId
  }

  /** Whether this bridge has already closed. */
  get closed(): boolean {
    return this.#closed
  }

  /**
   * Verify ticket & socket `0600` ownership, connect to the local `dshd` Unix socket,
   * present the Hub-signed `DirectAttachTicket`, and start bidirectional `MessagePort` pumping.
   * @returns Promise resolving once the local IPC socket is connected and ticket hello is queued.
   */
  async start(): Promise<void> {
    const nowFn = this.#options.now ?? Date.now
    const ticketCheck = verifyDirectAttachTicketLocal(this.#options.ticket, {
      ...(this.#options.hubEd25519PubHex === undefined ? {} : { hubEd25519PubHex: this.#options.hubEd25519PubHex }),
      ...(this.#options.minAuthEpoch === undefined ? {} : { minAuthEpoch: this.#options.minAuthEpoch }),
      nowMs: nowFn(),
      requireLocalIpc: true,
    })
    if (!ticketCheck.ok) {
      this.#port.postMessage({ type: 'error', code: ticketCheck.reason, message: ticketCheck.message })
      this.close(`ticket_rejected:${ticketCheck.reason}`)
      throw new Error(ticketCheck.message)
    }

    const permCheck = await verifyLocalSocketPermissions(this.#socketPath)
    if (!permCheck.ok) {
      this.#port.postMessage({ type: 'error', code: permCheck.code, message: permCheck.message })
      this.close(`socket_rejected:${permCheck.code}`)
      throw new Error(permCheck.message)
    }

    const socket = await this.#connectSocket(this.#socketPath, this.#options.connectTimeoutMs ?? 3000)
    if (this.#closed) {
      socket.destroy()
      return
    }
    this.#socket = socket

    const ttlRemainingMs = Math.max(1, this.#options.ticket.payload.expiresAtMs - nowFn())
    this.#expiryTimer = setTimeout(() => {
      this.close('ticket_expired')
    }, ttlRemainingMs)
    this.#expiryTimer.unref()

    // Present the Hub-signed DirectAttachTicket as the very first framed control handshake.
    const hello = {
      id: `dat_hello_${randomBytes(6).toString('hex')}`,
      op: 'direct_attach',
      type: 'direct_attach_hello',
      protocolVersion: PTY_V10_PROTOCOL_VERSION,
      ticket: this.#options.ticket,
    }
    socket.write(encodeLengthPrefixed(Buffer.from(JSON.stringify(hello), 'utf8')))

    socket.on('data', (chunk: Buffer) => {
      this.#handleSocketData(chunk)
    })
    socket.on('close', () => {
      this.close('socket_closed')
    })
    socket.on('error', (error: Error) => {
      if (!this.#closed) {
        this.#port.postMessage({ type: 'error', code: 'socket_error', message: error.message })
        this.close('socket_error')
      }
    })

    this.#port.on('message', (eventOrData) => {
      this.#handlePortMessage(unwrapPortMessage(eventOrData))
    })
    this.#port.on('close', () => {
      this.close('port_closed')
    })
    this.#port.start?.()

    this.#port.postMessage({
      type: 'ready',
      ticketId: this.#options.ticket.payload.ticketId,
      machineId: this.#options.ticket.payload.machineId,
      scope: this.#options.ticket.payload.scope,
      socketPath: this.#socketPath,
      expiresAtMs: this.#options.ticket.payload.expiresAtMs,
    })
  }

  /**
   * Immediately close the bridge, tear down the local Unix socket, notify the renderer port,
   * and clear any expiry timer. Idempotent.
   * @param reason - Concise close reason transmitted to the renderer port.
   */
  close(reason = 'closed'): void {
    if (this.#closed) return
    this.#closed = true
    if (this.#expiryTimer !== null) {
      clearTimeout(this.#expiryTimer)
      this.#expiryTimer = null
    }
    if (this.#socket !== null) {
      this.#socket.destroy()
      this.#socket = null
    }
    try {
      this.#port.postMessage({ type: 'closed', reason })
    } catch (_err) {
      // Port may already be detached or closed.
    }
    try {
      this.#port.close()
    } catch (_err) {
      // Ignore already-closed port errors.
    }
    this.#options.onClosed?.(reason)
  }

  #connectSocket(socketPath: string, timeoutMs: number): Promise<Socket> {
    return new Promise<Socket>((resolveConnect, rejectConnect) => {
      const sock = createConnection(socketPath)
      let settled = false
      const timer = setTimeout(() => {
        if (settled) return
        settled = true
        sock.destroy()
        rejectConnect(new Error(`Timed out connecting to local dshd socket ${socketPath}`))
      }, timeoutMs)
      timer.unref()

      sock.once('connect', () => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        resolveConnect(sock)
      })
      sock.once('error', (error: Error) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        sock.destroy()
        rejectConnect(error)
      })
    })
  }

  #handleSocketData(chunk: Buffer): void {
    if (this.#closed) return
    let frames: Uint8Array[]
    try {
      frames = this.#decoder.push(chunk)
    } catch (error: unknown) {
      this.#port.postMessage({
        type: 'error',
        code: 'frame_decode_error',
        message: error instanceof Error ? error.message : String(error),
      })
      this.close('frame_decode_error')
      return
    }
    for (const frame of frames) {
      if (frame.byteLength === 0) continue
      // Support both tagged `[0x02][9B-pty-v10]` frames and raw `[0x0a][...]` 9B-pty-v10 frames.
      const maybeTaggedPty = frame[0] === LOCAL_IPC_TAG_PTY_V10 && frame.byteLength >= 1 + PTY_V10_HEADER_BYTES
      const maybeRawPty = frame[0] === PTY_V10_PROTOCOL_VERSION && frame.byteLength >= PTY_V10_HEADER_BYTES
      if (maybeTaggedPty || maybeRawPty) {
        const ptyBytes = maybeTaggedPty ? frame.subarray(1) : frame
        try {
          const decoded = decodePtyV10Frame(ptyBytes)
          this.#port.postMessage({
            type: 'pty_v10',
            frame: decoded,
            frameBytes: ptyBytes,
          })
          continue
        } catch (_err) {
          // Fall through to JSON parser if byte prefix was coincidental.
        }
      }
      try {
        const parsed: unknown = JSON.parse(Buffer.from(frame).toString('utf8'))
        this.#port.postMessage({ type: 'control', payload: parsed })
      } catch (_err) {
        this.#port.postMessage({ type: 'binary', data: frame })
      }
    }
  }

  #handlePortMessage(message: unknown): void {
    if (this.#closed || this.#socket === null || this.#socket.destroyed) return
    if (typeof message !== 'object' || message === null || Array.isArray(message)) return
    const record = message as Record<string, unknown>
    const msgType = record.type

    if (msgType === 'close') {
      const reason = typeof record.reason === 'string' ? record.reason : 'renderer_closed'
      this.close(reason)
      return
    }

    if (msgType === 'pty_v10') {
      const rawBytes = toUint8Array(record.frameBytes)
      if (rawBytes !== undefined) {
        // Validate PTY v10 frame structure before emitting onto local socket.
        decodePtyV10Frame(rawBytes)
        this.#socket.write(encodeLengthPrefixed(rawBytes))
        return
      }
      const kind = typeof record.kind === 'number' ? record.kind : PTY_V10_FRAME_KINDS.STDIN
      const payloadBytes = toUint8Array(record.payload)
        ?? (typeof record.data === 'string' ? Buffer.from(record.data, 'utf8') : new Uint8Array(0))
      const frame = encodePtyV10Frame({
        kind: kind as PtyV10FrameKind,
        flags: typeof record.flags === 'number' ? record.flags : 0,
        sessionIdHash: typeof record.sessionIdHash === 'number' ? record.sessionIdHash : this.#sessionIdHash,
        payload: payloadBytes,
      })
      this.#socket.write(encodeLengthPrefixed(frame))
      return
    }

    if (msgType === 'pty_stdin') {
      const payload = toUint8Array(record.data)
        ?? (typeof record.data === 'string' ? Buffer.from(record.data, 'utf8') : new Uint8Array(0))
      const frame = encodePtyV10Frame({
        kind: PTY_V10_FRAME_KINDS.STDIN,
        sessionIdHash: this.#sessionIdHash,
        payload,
      })
      this.#socket.write(encodeLengthPrefixed(frame))
      return
    }

    if (msgType === 'pty_resize') {
      const cols = typeof record.cols === 'number' ? record.cols : 80
      const rows = typeof record.rows === 'number' ? record.rows : 24
      const frame = encodePtyV10Frame({
        kind: PTY_V10_FRAME_KINDS.RESIZE,
        sessionIdHash: this.#sessionIdHash,
        payload: Buffer.from(JSON.stringify({ cols, rows }), 'utf8'),
      })
      this.#socket.write(encodeLengthPrefixed(frame))
      return
    }

    if (msgType === 'rpc') {
      const method = typeof record.method === 'string' ? record.method : ''
      const params = typeof record.params === 'object' && record.params !== null && !Array.isArray(record.params)
        ? record.params
        : {}
      const id = typeof record.id === 'string' ? record.id : `rpc_${randomBytes(6).toString('hex')}`
      const rpcEnvelope = {
        id,
        op: 'direct_attach',
        ticket: this.#options.ticket,
        rpc: { method, params },
      }
      this.#socket.write(encodeLengthPrefixed(Buffer.from(JSON.stringify(rpcEnvelope), 'utf8')))
    }
  }
}

/**
 * Create and start a {@link DirectAttachBridge} bound to a `MessagePort` and local `dshd` Unix socket.
 * Works identically in plain Node.js and inside Electron `utilityProcess`.
 * @param port - Transferred `MessagePort` communicating with the renderer/caller.
 * @param options - Direct-attach ticket, socket path, and verification options.
 * @returns Active {@link DirectAttachBridge}.
 */
export async function createDirectAttachBridge(
  port: DirectAttachPortLike,
  options: DirectAttachBridgeOptions,
): Promise<DirectAttachBridge> {
  const bridge = new DirectAttachBridge(port, options)
  await bridge.start()
  return bridge
}

// ============================================================================
// Electron utilityProcess Bootstrap (auto-activated only when process.parentPort exists)
// ============================================================================

interface ElectronParentPortLike {
  on(event: 'message', listener: (event: { readonly data: unknown; readonly ports: readonly DirectAttachPortLike[] }) => void): void
  postMessage(message: unknown): void
}

interface WorkerAttachCommand {
  readonly type: 'attach'
  readonly sessionId: string
  readonly ticket: DirectAttachTicket
  readonly socketPath?: string
  readonly hubEd25519PubHex?: string
  readonly minAuthEpoch?: number
}

interface WorkerDetachCommand {
  readonly type: 'detach'
  readonly sessionId: string
  readonly reason?: string
}

interface WorkerRevokeEpochCommand {
  readonly type: 'revoke_auth_epoch'
  readonly minAuthEpoch: number
}

interface WorkerShutdownCommand {
  readonly type: 'shutdown'
}

type WorkerControlCommand =
  | WorkerAttachCommand
  | WorkerDetachCommand
  | WorkerRevokeEpochCommand
  | WorkerShutdownCommand

/**
 * Install the control loop on an Electron `utilityProcess` `parentPort` to multiplex
 * multiple direct-attach sessions over isolated `MessagePortMain` channels.
 * @param parentPort - Electron `process.parentPort` handle.
 * @returns Cleanup callback closing all active bridges.
 */
export function attachUtilityProcessParentPort(parentPort: ElectronParentPortLike): () => void {
  const bridges = new Map<string, DirectAttachBridge>()
  let minAuthEpoch = 0

  parentPort.on('message', (event) => {
    const cmd = event.data as Partial<WorkerControlCommand> | null | undefined
    if (typeof cmd !== 'object' || cmd === null || typeof cmd.type !== 'string') return

    if (cmd.type === 'attach' && typeof cmd.sessionId === 'string' && cmd.ticket !== undefined) {
      const sessionId = cmd.sessionId
      const port = event.ports[0]
      if (port === undefined) {
        parentPort.postMessage({ type: 'attach_error', sessionId, message: 'Missing transferred MessagePort.' })
        return
      }
      const existing = bridges.get(sessionId)
      if (existing !== undefined) {
        existing.close('replaced')
        bridges.delete(sessionId)
      }
      const effectiveMinEpoch = Math.max(minAuthEpoch, cmd.minAuthEpoch ?? 0)
      const bridge = new DirectAttachBridge(port, {
        ticket: cmd.ticket,
        ...(cmd.socketPath === undefined ? {} : { socketPath: cmd.socketPath }),
        ...(cmd.hubEd25519PubHex === undefined ? {} : { hubEd25519PubHex: cmd.hubEd25519PubHex }),
        minAuthEpoch: effectiveMinEpoch,
        onClosed: (reason) => {
          if (bridges.get(sessionId) === bridge) bridges.delete(sessionId)
          parentPort.postMessage({ type: 'session_closed', sessionId, reason })
        },
      })
      bridges.set(sessionId, bridge)
      void bridge.start().then(() => {
        parentPort.postMessage({ type: 'attach_ready', sessionId })
      }, (error: unknown) => {
        bridges.delete(sessionId)
        parentPort.postMessage({
          type: 'attach_error',
          sessionId,
          message: error instanceof Error ? error.message : String(error),
        })
      })
      return
    }

    if (cmd.type === 'detach' && typeof cmd.sessionId === 'string') {
      const bridge = bridges.get(cmd.sessionId)
      if (bridge !== undefined) {
        bridges.delete(cmd.sessionId)
        bridge.close(cmd.reason ?? 'detached')
      }
      return
    }

    if (cmd.type === 'revoke_auth_epoch' && typeof cmd.minAuthEpoch === 'number') {
      if (cmd.minAuthEpoch > minAuthEpoch) minAuthEpoch = cmd.minAuthEpoch
      for (const [sessionId, bridge] of [...bridges]) {
        if (bridge.authEpoch < minAuthEpoch) {
          bridges.delete(sessionId)
          bridge.close('auth_epoch_revoked')
        }
      }
      return
    }

    if (cmd.type === 'shutdown') {
      for (const [sessionId, bridge] of [...bridges]) {
        bridges.delete(sessionId)
        bridge.close('worker_shutdown')
      }
    }
  })

  return () => {
    for (const [sessionId, bridge] of [...bridges]) {
      bridges.delete(sessionId)
      bridge.close('worker_disposed')
    }
  }
}

const maybeParentPort = Reflect.get(process, 'parentPort') as ElectronParentPortLike | undefined
if (maybeParentPort !== undefined && typeof maybeParentPort.on === 'function') {
  attachUtilityProcessParentPort(maybeParentPort)
}
