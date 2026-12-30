/**
 * Outbound WSS connector (`Noise_NK_25519_ChaChaPoly_SHA256` + Ed25519 mutual pinning),
 * Tailscale `100.64.0.0/10` detection, 60s RTT hysteresis + Make-Before-Break carrier switching,
 * unified heartbeat with wake drift grace, exponential backoff with jitter, 1000ms graceful
 * shutdown fence, and local `0600` Unix control / `DirectAttachTicket`-verified IPC server.
 *
 * @module @deepseek-ai/dsh-dshd/connector
 */

import { randomBytes } from 'node:crypto'
import { existsSync } from 'node:fs'
import { chmod, unlink } from 'node:fs/promises'
import { createServer, type Server, type Socket } from 'node:net'
import { hostname, networkInterfaces } from 'node:os'
import WebSocket from 'ws'
import {
  assertSafeHubOrigin,
  computeClaimMac,
  computeReconnectDelayMs,
  createNoiseNKInitiator,
  DAEMON_WS_CLOSE_CODES,
  decodeWireFrame,
  derivePairingSas,
  encodeLengthPrefixed,
  encodeWireFrame,
  GRACEFUL_SHUTDOWN_FENCE_MS,
  LengthPrefixedFrameDecoder,
  RTT_HYSTERESIS_CONFIG,
  shouldSwitchTransportCandidate,
  signAuthHelloProof,
  UNIFIED_HEARTBEAT_CONFIG,
  verifyAuthAckProof,
  verifyDirectAttachTicket,
  type AuthAckFrame,
  type AuthHelloFrame,
  type DaemonArch,
  type DaemonHostProfile,
  type DaemonPlatform,
  type DerivedPairingSas,
  type DirectAttachTicket,
  type MachineCapabilities,
  type NoiseTransportSession,
  type PtyWireFrame,
  type RpcReqFrame,
  type RpcResFrame,
  type RttHysteresisConfig,
  type SafeHubOriginOptions,
  type TransportEndpoint,
  type WalAckFrame,
  type WalAppendFrame,
  type WireFrame,
} from '@deepseek-ai/dsh-daemon-protocol'
import {
  probeSandboxCapability,
  type ExecutionWorldRouter,
} from './execution-world/index.ts'
import type { AttachedPtyHandle, PtyClient } from './pty-client.ts'
import {
  detectAcpEngines,
  type DaemonRuntimeProfile,
} from './runner/index.ts'
import {
  ensureSecureDir,
  resolveProfilePaths,
  type DaemonIdentityRecord,
  type HubPinRecord,
  type RotatingLogger,
} from './storage.ts'

/** Canonical Cloud Hub daemon WebSocket path (never legacy anonymous routes). */
export const DAEMON_WS_PATH = '/api/daemon/ws' as const

/** Current wire protocol version announced by `dshd`. */
export const DAEMON_PROTOCOL_VERSION = 1 as const

/** Current semantic version of `dshd`. */
export const DSHD_VERSION = '0.4.0-rc.1' as const

/** Detected Tailscale interface address (`100.64.0.0/10` or `fd7a:115c:a1e0::/48`). */
export interface TailscaleInterfaceInfo {
  /** OS network interface name (e.g. `utun4`, `tailscale0`). */
  readonly interfaceName: string
  /** IPv4 or IPv6 Tailscale address. */
  readonly address: string
  /** Address family. */
  readonly family: 'IPv4' | 'IPv6'
}

/**
 * Detect active local Tailscale interfaces in RFC 6598 CGNAT (`100.64.0.0/10`)
 * or Tailscale IPv6 ULA (`fd7a:115c:a1e0::/48`).
 * @returns Array of detected {@link TailscaleInterfaceInfo} addresses.
 */
export function detectTailscaleInterfaces(): readonly TailscaleInterfaceInfo[] {
  const ifaces = networkInterfaces()
  const found: TailscaleInterfaceInfo[] = []
  for (const [name, entries] of Object.entries(ifaces)) {
    if (entries === undefined) continue
    for (const entry of entries) {
      if (entry.internal) continue
      if (entry.family === 'IPv4') {
        const octets = entry.address.split('.').map(part => Number.parseInt(part, 10))
        if (octets.length === 4 && octets[0] === 100 && (octets[1] ?? -1) >= 64 && (octets[1] ?? 999) <= 127) {
          found.push({ interfaceName: name, address: entry.address, family: 'IPv4' })
        }
      } else if (entry.address.toLowerCase().startsWith('fd7a:115c:a1e0:')) {
        found.push({ interfaceName: name, address: entry.address, family: 'IPv6' })
      }
    }
  }
  return found
}

/** Build the WebSocket URL (`wss://<hubHost>/api/daemon/ws`) enforcing same-origin safety. */
export function buildDaemonWsUrl(hubUrl: string, originOptions: SafeHubOriginOptions = {}): string {
  const parsed = assertSafeHubOrigin(hubUrl, originOptions)
  const wsProtocol = parsed.protocol === 'http:' ? 'ws:' : 'wss:'
  return `${wsProtocol}//${parsed.host}${DAEMON_WS_PATH}`
}

/** Configurable heartbeat parameters (defaults to {@link UNIFIED_HEARTBEAT_CONFIG}). */
export interface HeartbeatTimingConfig {
  /** Ping send interval in milliseconds (`10_000` default). */
  readonly pingIntervalMs: number
  /** Single-ping pong timeout in milliseconds (`15_000` default). */
  readonly pingTimeoutMs: number
  /** Consecutive missed pings before declaring link dead (`2` default). */
  readonly maxConsecutiveMisses: number
  /** Wake-from-sleep clock drift grace threshold in milliseconds (`2_000` default). */
  readonly wakeDriftGraceMs: number
  /** Graceful shutdown fence wait duration in milliseconds (`1_000` default). */
  readonly gracefulShutdownFenceMs: number
}

/** Candidate carrier RTT sample tracked by {@link TransportRttTracker}. */
export interface CandidateRttState {
  /** Candidate transport identifier or URL. */
  readonly candidateId: string
  /** Transport endpoint kind. */
  readonly endpointKind: TransportEndpoint['kind']
  /** Most recently measured RTT in milliseconds. */
  readonly lastRttMs: number
  /** Consecutive measurement wins beating the active 60s minimum RTT. */
  readonly consecutiveWins: number
}

/**
 * Tracks active carrier minimum RTT over the 60-second hysteresis window and evaluates
 * candidate switching via `shouldSwitchTransportCandidate` from `@deepseek-ai/dsh-daemon-protocol`.
 */
export class TransportRttTracker {
  readonly #config: RttHysteresisConfig
  readonly #activeSamples: { readonly tsMs: number; readonly rttMs: number }[] = []
  readonly #candidates = new Map<string, { endpointKind: TransportEndpoint['kind']; lastRttMs: number; wins: number }>()

  /**
   * Create a new {@link TransportRttTracker}.
   * @param config - Optional RTT hysteresis configuration (defaults to {@link RTT_HYSTERESIS_CONFIG}).
   */
  constructor(config: RttHysteresisConfig = RTT_HYSTERESIS_CONFIG) {
    this.#config = config
  }

  /**
   * Record an RTT sample from the currently active carrier and prune entries outside the 60s window.
   * @param rttMs - Measured round-trip latency in milliseconds.
   * @param nowMs - Sample timestamp in Unix milliseconds.
   */
  recordActiveRtt(rttMs: number, nowMs: number = Date.now()): void {
    this.#activeSamples.push({ tsMs: nowMs, rttMs })
    const cutoff = nowMs - this.#config.windowMs
    while (this.#activeSamples.length > 0 && (this.#activeSamples[0]?.tsMs ?? nowMs) < cutoff) {
      this.#activeSamples.shift()
    }
  }

  /**
   * Compute the minimum active RTT observed within the hysteresis window, or `null` if unsampled.
   * @param nowMs - Current timestamp in Unix milliseconds.
   * @returns Minimum RTT in ms, or `null`.
   */
  getActiveMinRttMs(nowMs: number = Date.now()): number | null {
    const cutoff = nowMs - this.#config.windowMs
    let min: number | null = null
    for (const sample of this.#activeSamples) {
      if (sample.tsMs < cutoff) continue
      if (min === null || sample.rttMs < min) min = sample.rttMs
    }
    return min
  }

  /**
   * Record a candidate path RTT probe and report whether Make-Before-Break promotion should trigger.
   * @param candidateId - Unique candidate identifier or endpoint URL.
   * @param endpointKind - Candidate endpoint kind.
   * @param candidateRttMs - Measured candidate RTT in ms.
   * @param nowMs - Reference timestamp in Unix ms.
   * @returns `{ shouldSwitch, state }` evaluation result.
   */
  recordCandidateProbe(
    candidateId: string,
    endpointKind: TransportEndpoint['kind'],
    candidateRttMs: number,
    nowMs: number = Date.now(),
  ): { readonly shouldSwitch: boolean; readonly state: CandidateRttState } {
    const activeMin = this.getActiveMinRttMs(nowMs)
    const prev = this.#candidates.get(candidateId)
    let wins = prev?.wins ?? 0

    if (activeMin !== null) {
      const delta = activeMin - candidateRttMs
      const ratio = activeMin > 0 ? delta / activeMin : 0
      if (delta >= this.#config.minDeltaMs && ratio >= this.#config.minImprovementRatio) {
        wins += 1
      } else {
        wins = 0
      }
    }

    this.#candidates.set(candidateId, { endpointKind, lastRttMs: candidateRttMs, wins })
    const shouldSwitch = activeMin !== null
      && shouldSwitchTransportCandidate(activeMin, candidateRttMs, wins, this.#config)
    return {
      shouldSwitch,
      state: {
        candidateId,
        endpointKind,
        lastRttMs: candidateRttMs,
        consecutiveWins: wins,
      },
    }
  }

  /** Reset active and candidate RTT histories after a Make-Before-Break promotion. */
  reset(): void {
    this.#activeSamples.length = 0
    this.#candidates.clear()
  }
}

/** Connection lifecycle state exposed by {@link DaemonConnector}. */
export type ConnectorStatus =
  | 'idle'
  | 'connecting'
  | 'connected'
  | 'reconnecting'
  | 'revoked'
  | 'halted'
  | 'stopped'

/** Snapshot of live connector health and transport telemetry. */
export interface ConnectorSnapshot {
  /** Current connection status. */
  readonly status: ConnectorStatus
  /** Active carrier identifier, if connected. */
  readonly carrierId: string | null
  /** Active monotonic carrier epoch. */
  readonly carrierEpoch: number
  /** Active transport URL. */
  readonly activeUrl: string | null
  /** Latest measured active RTT in milliseconds, if available. */
  readonly lastRttMs: number | null
  /** Detected local Tailscale interfaces (`100.64.0.0/10`). */
  readonly tailscaleInterfaces: readonly TailscaleInterfaceInfo[]
  /** Last terminal stop or close reason, if any. */
  readonly lastError: string | null
}

/** Pairing handshake parameters for initial `mode: 'pair'` enrollment. */
export interface PairingHandshakeInput {
  /** Pairing token identifier (`jtk_<hex>`). */
  readonly tokenId: string
  /** Credential secret carried in signed pairing token (or ephemeral join secret). */
  readonly credentialSecret: string
  /** Optional destroy epoch for ephemeral cloud sandboxes. */
  readonly destroyEpoch?: number
  /** Optional callback receiving derived 64-bit 4x4 hex SAS before accepting pairing. */
  readonly onSasVerify?: (sas: DerivedPairingSas, ack: AuthAckFrame) => Promise<boolean> | boolean
}

/** Options configuring {@link DaemonConnector}. */
export interface DaemonConnectorOptions {
  /** Daemon profile directory. */
  readonly profileDir: string
  /** Persistent daemon Ed25519 + X25519 identity. */
  readonly identity: DaemonIdentityRecord
  /** Pinned Cloud Hub configuration (`hubId`, `hubUrl`, pinned pubkeys, `credentialSecret`). */
  readonly hubPin: HubPinRecord
  /** Execution World router serving incoming `rpc_req` frames. */
  readonly router: ExecutionWorldRouter
  /** Optional detached PTY client for streaming `pty_frame` multiplexing. */
  readonly ptyClient?: PtyClient
  /** Rotating daemon logger. */
  readonly logger?: RotatingLogger
  /** Optional origin validation overrides (e.g. `allowLoopback: true` for local/E2E hubs). */
  readonly originOptions?: SafeHubOriginOptions
  /** Optional heartbeat timing overrides (defaults to {@link UNIFIED_HEARTBEAT_CONFIG}). */
  readonly heartbeat?: Partial<HeartbeatTimingConfig>
  /** Optional callback fired whenever `carrierEpoch` advances so callers can persist it. */
  readonly onEpochAdvance?: (epoch: number) => Promise<void> | void
  /** Optional callback fired when Hub revokes the machine (`4403`). */
  readonly onRevoked?: (reason: string) => Promise<void> | void
  /** Optional runtime profile advertised during Noise_NK capability negotiation (`'worker'` | `'runner'`). */
  readonly profile?: DaemonRuntimeProfile
  /** Optional callback fired when Cloud Hub acknowledges or rejects a `wal_append` frame. */
  readonly onWalAck?: (frame: WalAckFrame) => void
}

interface ActiveCarrier {
  readonly carrierId: string
  readonly carrierEpoch: number
  readonly url: string
  readonly ws: WebSocket
  readonly session: NoiseTransportSession
  readonly handshakeHashHex: string
  readonly ack: AuthAckFrame
}

interface OpenedNoiseCarrier {
  readonly carrierId: string
  readonly carrierEpoch: number
  readonly url: string
  readonly ws: WebSocket
  readonly session: NoiseTransportSession
  readonly handshakeHashHex: string
  readonly ack: AuthAckFrame
  readonly sas?: DerivedPairingSas
  /**
   * Synchronously detach the post-`auth_ack` buffering listener and return any raw
   * encrypted WebSocket frames that arrived before transport binding in FIFO order.
   */
  readonly takeBufferedFrames: () => WebSocket.RawData[]
}

function resolvePlatform(): DaemonPlatform {
  if (process.platform === 'darwin' || process.platform === 'linux' || process.platform === 'win32') {
    return process.platform
  }
  return 'linux'
}

function resolveArch(): DaemonArch {
  return process.arch === 'arm64' ? 'arm64' : 'x64'
}

/**
 * Perform a one-shot Noise_NK + Ed25519 mutual-pinning handshake against a Cloud Hub `/api/daemon/ws`
 * endpoint (used by both `dsh daemon join` initial pairing and persistent {@link DaemonConnector} connects).
 * @param options - Identity, Hub keys/URL, epoch, and optional pairing metadata.
 * @returns Opened authenticated carrier with Noise session, verified `AuthAckFrame`, and derived SAS (on pair).
 */
export async function openAuthenticatedNoiseCarrier(options: {
  readonly url: string
  readonly identity: DaemonIdentityRecord
  readonly hubId: string
  readonly hubEd25519PubHex: string
  readonly hubNoisePubHex: string
  readonly carrierEpoch: number
  readonly carrierId?: string
  readonly label?: string
  readonly tags?: readonly string[]
  readonly credentialSecret: string
  readonly destroyEpoch?: number
  readonly pairing?: PairingHandshakeInput
  readonly handshakeTimeoutMs?: number
  readonly profile?: DaemonRuntimeProfile
  readonly detectedAcpEngines?: readonly string[]
}): Promise<OpenedNoiseCarrier> {
  const carrierId = options.carrierId ?? `car_${randomBytes(6).toString('hex')}`
  const initiator = createNoiseNKInitiator({ responderStaticPubHex: options.hubNoisePubHex })
  const sandbox = await probeSandboxCapability()
  const effectiveProfile: DaemonRuntimeProfile = options.profile
    ?? (process.env['DSH_DAEMON_PROFILE'] === 'runner' ? 'runner' : 'worker')
  const isRunner = effectiveProfile === 'runner'
  const detectedAcpEngines = options.detectedAcpEngines !== undefined
    ? options.detectedAcpEngines
    : isRunner
      ? (await detectAcpEngines()).filter(engine => engine.available).map(engine => engine.engineId)
      : []
  const capabilities: MachineCapabilities = {
    executionTiers: isRunner ? ['exec', 'runner'] : ['exec'],
    sandbox,
    detectedAcpEngines,
    hasDesktopGui: process.platform === 'darwin',
    supportsDetachedPtyV10: true,
    supportsLocalPtc: true,
  }
  const profile: DaemonHostProfile = {
    hostname: hostname(),
    platform: resolvePlatform(),
    arch: resolveArch(),
    daemonVersion: DSHD_VERSION,
    protocolVersion: DAEMON_PROTOCOL_VERSION,
    ...(options.label !== undefined ? { label: options.label } : {}),
    ...(options.tags !== undefined ? { tags: options.tags } : {}),
  }

  const timeoutMs = Math.max(2_000, options.handshakeTimeoutMs ?? 15_000)

  return new Promise<OpenedNoiseCarrier>((resolvePromise, rejectPromise) => {
    const ws = new WebSocket(options.url)
    let phase: 'noise_msg2' | 'auth_ack' | 'done' = 'noise_msg2'
    let noiseSession: NoiseTransportSession | undefined
    let handshakeHashHex = ''
    let settled = false
    const bufferedPostAuthFrames: WebSocket.RawData[] = []
    let bufferAttached = false

    const onBufferedMessage = (rawData: WebSocket.RawData): void => {
      bufferedPostAuthFrames.push(rawData)
    }

    const detachBufferListener = (): void => {
      if (!bufferAttached) return
      bufferAttached = false
      ws.off('message', onBufferedMessage)
    }

    const takeBufferedFrames = (): WebSocket.RawData[] => {
      detachBufferListener()
      if (bufferedPostAuthFrames.length === 0) return []
      return bufferedPostAuthFrames.splice(0, bufferedPostAuthFrames.length)
    }

    const fail = (err: Error): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      ws.off('message', onMessage)
      detachBufferListener()
      bufferedPostAuthFrames.length = 0
      ws.terminate()
      rejectPromise(err)
    }

    const timer = setTimeout(() => {
      fail(new Error(`Noise_NK + auth handshake timed out after ${timeoutMs}ms (${options.url}).`))
    }, timeoutMs)
    timer.unref()

    ws.once('error', (err) => {
      fail(err instanceof Error ? err : new Error(String(err)))
    })

    ws.once('close', (code, reasonBuf) => {
      detachBufferListener()
      if (!settled) {
        const reasonText = reasonBuf.toString('utf8')
        fail(new Error(`Hub closed WebSocket during handshake (code=${code}${reasonText ? `: ${reasonText}` : ''}).`))
      }
    })

    ws.once('open', () => {
      try {
        const msg1 = initiator.writeMessage1()
        ws.send(msg1)
      } catch (err: unknown) {
        fail(err instanceof Error ? err : new Error(String(err)))
      }
    })

    const onMessage = (rawData: WebSocket.RawData): void => {
      const bytes = Buffer.isBuffer(rawData)
        ? rawData
        : Array.isArray(rawData)
          ? Buffer.concat(rawData)
          : Buffer.from(rawData)

      if (phase === 'noise_msg2') {
        try {
          const completed = initiator.readMessage2(bytes)
          noiseSession = completed.session
          handshakeHashHex = completed.handshakeHashHex
          phase = 'auth_ack'

          const proofSig = signAuthHelloProof(options.identity.ed25519PrivateKeyPem, {
            handshakeHashHex,
            machineId: options.identity.machineId,
            carrierEpoch: options.carrierEpoch,
          })

          let hello: AuthHelloFrame
          if (options.pairing !== undefined) {
            const pairDestroyEpoch = options.pairing.destroyEpoch ?? options.destroyEpoch
            const claimNonce = randomBytes(16).toString('base64url')
            const claimMac = computeClaimMac(options.pairing.credentialSecret, {
              tokenId: options.pairing.tokenId,
              machineId: options.identity.machineId,
              daemonPubHex: options.identity.ed25519PubHex,
              nonce: claimNonce,
            })
            hello = {
              type: 'auth_hello',
              machineId: options.identity.machineId,
              daemonEd25519PubHex: options.identity.ed25519PubHex,
              daemonNoiseStaticPubHex: options.identity.noisePubHex,
              carrierEpoch: options.carrierEpoch,
              mode: 'pair',
              tokenId: options.pairing.tokenId,
              claimMac,
              claimNonce,
              credentialSecret: options.pairing.credentialSecret,
              carrierId,
              capabilities,
              profile,
              ...(pairDestroyEpoch !== undefined ? { destroyEpoch: pairDestroyEpoch } : {}),
              proofSig,
            }
          } else {
            hello = {
              type: 'auth_hello',
              machineId: options.identity.machineId,
              daemonEd25519PubHex: options.identity.ed25519PubHex,
              daemonNoiseStaticPubHex: options.identity.noisePubHex,
              carrierEpoch: options.carrierEpoch,
              mode: 'reconnect',
              credentialSecret: options.credentialSecret,
              carrierId,
              capabilities,
              profile,
              ...(options.destroyEpoch !== undefined ? { destroyEpoch: options.destroyEpoch } : {}),
              proofSig,
            }
          }

          const encoded = encodeWireFrame(hello)
          const encrypted = noiseSession.encrypt(encoded)
          ws.send(encrypted)
        } catch (err: unknown) {
          fail(err instanceof Error ? err : new Error(String(err)))
        }
        return
      }

      if (phase === 'auth_ack' && noiseSession !== undefined) {
        try {
          const plaintext = noiseSession.decrypt(bytes)
          const frame = decodeWireFrame(plaintext)
          if (frame.type !== 'auth_ack') {
            fail(new Error(`Expected auth_ack frame during handshake, received "${frame.type}".`))
            return
          }
          if (!frame.ok) {
            fail(new Error(`Hub rejected auth_hello (${frame.errorCode ?? 'AUTH_FAILED'}): ${frame.errorMessage ?? 'unknown'}`))
            return
          }
          if (frame.hubId !== options.hubId) {
            fail(new Error(`Hub ID mismatch: expected "${options.hubId}", received "${frame.hubId}".`))
            return
          }
          if (frame.hubEd25519PubHex.toLowerCase() !== options.hubEd25519PubHex.toLowerCase()) {
            fail(new Error('Hub Ed25519 public key mismatch against pinned key.'))
            return
          }
          const verified = verifyAuthAckProof(
            options.hubEd25519PubHex,
            {
              handshakeHashHex,
              machineId: frame.machineId,
              hubId: frame.hubId,
              carrierEpoch: frame.carrierEpoch,
            },
            frame.hubProofSig,
          )
          if (!verified) {
            fail(new Error('Hub auth_ack Ed25519 proof signature verification failed.'))
            return
          }

          let derivedSas: DerivedPairingSas | undefined
          if (options.pairing !== undefined) {
            derivedSas = derivePairingSas({
              hubId: frame.hubId,
              tokenId: options.pairing.tokenId,
              machineId: frame.machineId,
              daemonPubHex: options.identity.ed25519PubHex,
              noiseHandshakeHashHex: handshakeHashHex,
            })
            if (frame.sasShortCode !== undefined && frame.sasShortCode !== derivedSas.shortCode) {
              fail(
                new Error(`Pairing SAS mismatch: daemon=${derivedSas.shortCode}, hub=${frame.sasShortCode}.`),
              )
              return
            }
          }

          // Synchronously swap the handshake listener for a post-auth FIFO frame buffer so
          // frames pushed immediately by Hub after auth_ack (e.g. synchronous auto-wake rpc_req)
          // are never dropped during async SAS confirmation or hub-pin.json persistence.
          phase = 'done'
          ws.off('message', onMessage)
          bufferAttached = true
          ws.on('message', onBufferedMessage)

          const finishAccept = (): void => {
            if (settled) return
            settled = true
            clearTimeout(timer)
            resolvePromise({
              carrierId,
              carrierEpoch: frame.carrierEpoch,
              url: options.url,
              ws,
              session: noiseSession as NoiseTransportSession,
              handshakeHashHex,
              ack: frame,
              ...(derivedSas !== undefined ? { sas: derivedSas } : {}),
              takeBufferedFrames,
            })
          }

          if (options.pairing?.onSasVerify !== undefined && derivedSas !== undefined) {
            void Promise.resolve(options.pairing.onSasVerify(derivedSas, frame)).then(
              (accepted) => {
                if (!accepted) {
                  fail(new Error('Pairing aborted: SAS fingerprint was not confirmed by operator.'))
                  return
                }
                finishAccept()
              },
              (err: unknown) => {
                fail(err instanceof Error ? err : new Error(String(err)))
              },
            )
            return
          }

          finishAccept()
        } catch (err: unknown) {
          fail(err instanceof Error ? err : new Error(String(err)))
        }
      }
    }

    ws.on('message', onMessage)
  })
}

/**
 * Persistent outbound WSS connector managing Noise_NK encryption, Make-Before-Break path
 * migration, unified heartbeat + wake drift grace, reconnect backoff, and graceful shutdown fencing.
 */
export class DaemonConnector {
  readonly #options: DaemonConnectorOptions
  readonly #heartbeat: HeartbeatTimingConfig
  readonly #rttTracker = new TransportRttTracker()
  #status: ConnectorStatus = 'idle'
  #carrierEpoch: number
  #active: ActiveCarrier | null = null
  #reconnectAttempt = 0
  #reconnectTimer: ReturnType<typeof setTimeout> | null = null
  #pingTimer: ReturnType<typeof setInterval> | null = null
  #pingTimeoutTimer: ReturnType<typeof setTimeout> | null = null
  #pingSeq = 0
  #consecutiveMisses = 0
  #lastTickMs = 0
  #lastRttMs: number | null = null
  #lastError: string | null = null
  #stopping = false

  /**
   * Create a new {@link DaemonConnector}.
   * @param options - Identity, Hub pin, Execution World router, and optional heartbeat tuning.
   */
  constructor(options: DaemonConnectorOptions) {
    this.#options = options
    this.#carrierEpoch = Math.max(0, options.hubPin.carrierEpoch)
    this.#heartbeat = {
      pingIntervalMs: options.heartbeat?.pingIntervalMs ?? UNIFIED_HEARTBEAT_CONFIG.pingIntervalMs,
      pingTimeoutMs: options.heartbeat?.pingTimeoutMs ?? UNIFIED_HEARTBEAT_CONFIG.pingTimeoutMs,
      maxConsecutiveMisses: options.heartbeat?.maxConsecutiveMisses ?? UNIFIED_HEARTBEAT_CONFIG.maxConsecutiveMisses,
      wakeDriftGraceMs: options.heartbeat?.wakeDriftGraceMs ?? UNIFIED_HEARTBEAT_CONFIG.wakeDriftGraceMs,
      gracefulShutdownFenceMs: options.heartbeat?.gracefulShutdownFenceMs ?? GRACEFUL_SHUTDOWN_FENCE_MS,
    }
  }

  /** RTT hysteresis tracker evaluating candidate transport promotions. */
  get rttTracker(): TransportRttTracker {
    return this.#rttTracker
  }

  /**
   * Inspect live connector telemetry snapshot.
   * @returns Current {@link ConnectorSnapshot}.
   */
  getSnapshot(): ConnectorSnapshot {
    return {
      status: this.#status,
      carrierId: this.#active?.carrierId ?? null,
      carrierEpoch: this.#carrierEpoch,
      activeUrl: this.#active?.url ?? null,
      lastRttMs: this.#lastRttMs,
      tailscaleInterfaces: detectTailscaleInterfaces(),
      lastError: this.#lastError,
    }
  }

  /**
   * Start the outbound WSS connection loop to Cloud Hub `/api/daemon/ws`.
   * @returns Promise resolving once the first connection attempt finishes or transitions to reconnect loop.
   */
  async start(): Promise<void> {
    this.#stopping = false
    if (this.#options.hubPin.revoked === true) {
      this.#status = 'revoked'
      this.#lastError = 'Machine pairing is marked revoked; re-pair with `dsh daemon join --stdin-token`.'
      return
    }
    await this.#connectOnce()
  }

  /**
   * Perform a lossless Make-Before-Break carrier promotion (`mbb_stage` -> `mbb_promote` / `mbb_abort`)
   * onto a lower-latency candidate transport (e.g. Tailscale Direct or LAN direct).
   * @param candidateUrl - Target `wss://` or `ws://` candidate URL.
   * @param endpointKind - Candidate endpoint classification.
   * @param measuredRttMs - Optional measured candidate RTT in milliseconds.
   * @returns `true` when promotion succeeded, `false` if aborted.
   */
  async stageAndPromoteCandidate(
    candidateUrl: string,
    endpointKind: TransportEndpoint['kind'],
    measuredRttMs?: number,
  ): Promise<boolean> {
    const previous = this.#active
    if (previous === null) return false

    const nextEpoch = this.#carrierEpoch + 1
    const candidateId = `mbb_${randomBytes(5).toString('hex')}`

    await this.#sendFrameAsync(previous, {
      type: 'mbb_stage',
      machineId: this.#options.identity.machineId,
      candidateCarrierId: candidateId,
      currentCarrierEpoch: previous.carrierEpoch,
      nextCarrierEpoch: nextEpoch,
      endpointKind,
      ...(measuredRttMs !== undefined ? { measuredRttMs } : {}),
    })

    try {
      const opened = await openAuthenticatedNoiseCarrier({
        url: candidateUrl,
        identity: this.#options.identity,
        hubId: this.#options.hubPin.hubId,
        hubEd25519PubHex: this.#options.hubPin.hubEd25519PubHex,
        hubNoisePubHex: this.#options.hubPin.hubNoisePubHex,
        carrierEpoch: nextEpoch,
        carrierId: candidateId,
        ...(this.#options.hubPin.label !== undefined ? { label: this.#options.hubPin.label } : {}),
        tags: this.#options.hubPin.tags,
        credentialSecret: this.#options.hubPin.credentialSecret,
        ...(this.#options.hubPin.destroyEpoch !== undefined ? { destroyEpoch: this.#options.hubPin.destroyEpoch } : {}),
        ...(this.#options.profile !== undefined ? { profile: this.#options.profile } : {}),
      })

      this.#carrierEpoch = opened.carrierEpoch
      if (this.#options.onEpochAdvance !== undefined) {
        await this.#options.onEpochAdvance(this.#carrierEpoch)
      }

      if (opened.ws.readyState !== WebSocket.OPEN) {
        opened.takeBufferedFrames()
        throw new Error('Make-Before-Break candidate carrier closed before bind.')
      }

      const promoted: ActiveCarrier = {
        carrierId: opened.carrierId,
        carrierEpoch: opened.carrierEpoch,
        url: opened.url,
        ws: opened.ws,
        session: opened.session,
        handshakeHashHex: opened.handshakeHashHex,
        ack: opened.ack,
      }

      this.#bindActiveCarrier(promoted, opened.takeBufferedFrames)
      await this.#sendFrameAsync(promoted, {
        type: 'mbb_promote',
        machineId: this.#options.identity.machineId,
        promotedCarrierId: promoted.carrierId,
        previousCarrierId: previous.carrierId,
        carrierEpoch: promoted.carrierEpoch,
      })

      this.#rttTracker.reset()
      previous.ws.close(1000, 'mbb_promoted')
      void this.#options.logger?.info('transport', 'Make-Before-Break carrier promoted', {
        promotedCarrierId: promoted.carrierId,
        previousCarrierId: previous.carrierId,
        carrierEpoch: promoted.carrierEpoch,
        endpointKind,
      })
      return true
    } catch (error: unknown) {
      const reason = error instanceof Error ? error.message : String(error)
      if (this.#active === previous) {
        this.#sendFrame(previous, {
          type: 'mbb_abort',
          machineId: this.#options.identity.machineId,
          candidateCarrierId: candidateId,
          carrierEpoch: nextEpoch,
          reason,
        })
      }
      void this.#options.logger?.warn('transport', `Make-Before-Break aborted: ${reason}`)
      return false
    }
  }

  /**
   * Gracefully stop the outbound connector using the `1000ms` shutdown fence (`graceful_shutdown` frame),
   * waiting briefly for in-flight RPCs without touching detached `dshd-pty` sessions.
   * @param reason - Concise shutdown reason announced to Cloud Hub.
   * @returns Promise resolving once the carrier is closed cleanly.
   */
  async stop(reason = 'service_stop'): Promise<void> {
    this.#stopping = true
    this.#status = 'stopped'
    this.#clearTimers()

    const current = this.#active
    this.#active = null
    if (current !== null && current.ws.readyState === WebSocket.OPEN) {
      const fenceMs = this.#heartbeat.gracefulShutdownFenceMs
      try {
        this.#sendFrame(current, {
          type: 'graceful_shutdown',
          carrierEpoch: current.carrierEpoch,
          fenceMs,
          reason,
        })
      } catch (_sendErr) {
        // Ignore send errors on closing socket.
      }

      const deadline = Date.now() + fenceMs
      while (this.#options.router.inFlightCount > 0 && Date.now() < deadline) {
        await new Promise<void>((r) => {
          setTimeout(r, 25)
        })
      }
      current.ws.close(1000, reason)
    }
  }

  /**
   * Send a multiplexed binary PTY v10 wire frame over the active encrypted Noise_NK carrier.
   * @param frame - Complete {@link PtyWireFrame}.
   */
  sendPtyFrame(frame: PtyWireFrame): void {
    if (this.#active === null) {
      throw new Error('Cannot send pty_frame while disconnected from Cloud Hub.')
    }
    this.#sendFrame(this.#active, frame)
  }

  /**
   * Transmit an Append-Only Turn WAL frame (`wal_append`) over the active Noise_NK carrier.
   * Returns `false` if no active carrier is connected (caller retains record for replay).
   * @param frame - Complete {@link WalAppendFrame}.
   * @returns `true` if queued onto an open Noise_NK carrier, `false` otherwise.
   */
  sendWalAppend(frame: WalAppendFrame): boolean {
    if (this.#active === null || this.#active.ws.readyState !== WebSocket.OPEN) {
      return false
    }
    this.#sendFrame(this.#active, frame)
    return true
  }

  async #connectOnce(): Promise<void> {
    if (this.#stopping) return
    this.#status = this.#reconnectAttempt === 0 ? 'connecting' : 'reconnecting'
    this.#carrierEpoch += 1
    const attemptEpoch = this.#carrierEpoch

    const targetUrl = buildDaemonWsUrl(this.#options.hubPin.hubUrl, this.#options.originOptions)
    try {
      const opened = await openAuthenticatedNoiseCarrier({
        url: targetUrl,
        identity: this.#options.identity,
        hubId: this.#options.hubPin.hubId,
        hubEd25519PubHex: this.#options.hubPin.hubEd25519PubHex,
        hubNoisePubHex: this.#options.hubPin.hubNoisePubHex,
        carrierEpoch: attemptEpoch,
        ...(this.#options.hubPin.label !== undefined ? { label: this.#options.hubPin.label } : {}),
        tags: this.#options.hubPin.tags,
        credentialSecret: this.#options.hubPin.credentialSecret,
        ...(this.#options.hubPin.destroyEpoch !== undefined ? { destroyEpoch: this.#options.hubPin.destroyEpoch } : {}),
        ...(this.#options.profile !== undefined ? { profile: this.#options.profile } : {}),
      })

      if (this.#isStopping()) {
        opened.takeBufferedFrames()
        opened.ws.close(1000, 'stopped_during_connect')
        return
      }

      this.#reconnectAttempt = 0
      this.#lastError = null
      this.#carrierEpoch = opened.carrierEpoch
      if (this.#options.onEpochAdvance !== undefined) {
        await this.#options.onEpochAdvance(this.#carrierEpoch)
      }

      if (this.#isStopping()) {
        opened.takeBufferedFrames()
        opened.ws.close(1000, 'stopped_during_connect')
        return
      }

      if (opened.ws.readyState !== WebSocket.OPEN) {
        opened.takeBufferedFrames()
        throw new Error('Hub carrier closed before transport frame listener could bind.')
      }

      this.#bindActiveCarrier({
        carrierId: opened.carrierId,
        carrierEpoch: opened.carrierEpoch,
        url: opened.url,
        ws: opened.ws,
        session: opened.session,
        handshakeHashHex: opened.handshakeHashHex,
        ack: opened.ack,
      }, opened.takeBufferedFrames)
      void this.#options.logger?.info('transport', 'Connected to Cloud Hub over Noise_NK WSS', {
        carrierId: opened.carrierId,
        carrierEpoch: opened.carrierEpoch,
        hubId: opened.ack.hubId,
      })
    } catch (error: unknown) {
      this.#lastError = error instanceof Error ? error.message : String(error)
      void this.#options.logger?.warn('transport', `Hub connection attempt failed: ${this.#lastError}`)
      this.#scheduleReconnect()
    }
  }

  #bindActiveCarrier(carrier: ActiveCarrier, takeBufferedFrames?: () => WebSocket.RawData[]): void {
    this.#active = carrier
    this.#status = 'connected'
    this.#consecutiveMisses = 0
    this.#startHeartbeat(carrier)

    const handleRawMessage = (rawData: WebSocket.RawData): void => {
      if (this.#active !== carrier || carrier.ws.readyState !== WebSocket.OPEN) return
      const bytes = Buffer.isBuffer(rawData)
        ? rawData
        : Array.isArray(rawData)
          ? Buffer.concat(rawData)
          : Buffer.from(rawData)
      try {
        const plain = carrier.session.decrypt(bytes)
        const frame = decodeWireFrame(plain)
        void this.#handleFrame(carrier, frame)
      } catch (err: unknown) {
        this.#lastError = err instanceof Error ? err.message : String(err)
        carrier.ws.close(1002, 'frame_decode_error')
      }
    }

    const bufferedFrames = takeBufferedFrames !== undefined ? takeBufferedFrames() : []
    carrier.ws.on('message', handleRawMessage)

    carrier.ws.once('close', (code: number, reasonBuf: Buffer) => {
      if (this.#active !== carrier) return
      this.#active = null
      this.#clearHeartbeatTimers()
      const reason = reasonBuf.toString('utf8')

      if (this.#stopping) return

      if (code === DAEMON_WS_CLOSE_CODES.REVOKED) {
        this.#status = 'revoked'
        this.#lastError = `Revoked by Cloud Hub (code=${code}${reason ? `: ${reason}` : ''}).`
        void this.#options.logger?.error('transport', this.#lastError)
        if (this.#options.onRevoked !== undefined) {
          void this.#options.onRevoked(this.#lastError)
        }
        return
      }
      if (
        code === DAEMON_WS_CLOSE_CODES.KEY_PIN_MISMATCH
        || code === DAEMON_WS_CLOSE_CODES.DESTROY_EPOCH_STALE
        || code === DAEMON_WS_CLOSE_CODES.PROTOCOL_UNSUPPORTED
      ) {
        this.#status = 'halted'
        this.#lastError = `Halted by Cloud Hub close code=${code}${reason ? `: ${reason}` : ''}.`
        void this.#options.logger?.error('transport', this.#lastError)
        return
      }

      this.#lastError = `Hub carrier closed (code=${code}${reason ? `: ${reason}` : ''}).`
      this.#scheduleReconnect()
    })

    carrier.ws.once('error', (err: Error) => {
      if (this.#active !== carrier) return
      this.#lastError = err.message
    })

    // Drain any post-auth_ack frames queued while awaiting onEpochAdvance in strict FIFO order.
    for (const buffered of bufferedFrames) {
      handleRawMessage(buffered)
    }
  }

  async #handleFrame(carrier: ActiveCarrier, frame: WireFrame): Promise<void> {
    switch (frame.type) {
      case 'ping': {
        this.#sendFrame(carrier, {
          type: 'pong',
          seq: frame.seq,
          sentAtMs: frame.sentAtMs,
          echoedAtMs: Date.now(),
          carrierEpoch: carrier.carrierEpoch,
        })
        return
      }
      case 'pong': {
        if (this.#pingTimeoutTimer !== null) {
          clearTimeout(this.#pingTimeoutTimer)
          this.#pingTimeoutTimer = null
        }
        this.#consecutiveMisses = 0
        const rtt = Math.max(0, Date.now() - frame.sentAtMs)
        this.#lastRttMs = rtt
        this.#rttTracker.recordActiveRtt(rtt)
        return
      }
      case 'rpc_req': {
        await this.#handleRpcRequest(carrier, frame)
        return
      }
      case 'wal_ack': {
        this.#options.onWalAck?.(frame)
        return
      }
      case 'graceful_shutdown': {
        void this.#options.logger?.info('transport', `Hub initiated graceful shutdown: ${frame.reason}`)
        return
      }
      default:
        return
    }
  }

  async #handleRpcRequest(carrier: ActiveCarrier, req: RpcReqFrame): Promise<void> {
    const outcome = await this.#options.router.dispatchRpc({
      method: req.method,
      params: req.params,
      ...(req.policyEnvelope !== undefined ? { policyEnvelope: req.policyEnvelope } : {}),
      ...(req.stepLease !== undefined ? { stepLease: req.stepLease } : {}),
    })
    const resFrame: RpcResFrame = outcome.ok
      ? { type: 'rpc_res', id: req.id, ok: true, result: outcome.result }
      : { type: 'rpc_res', id: req.id, ok: false, error: outcome.error }
    if (this.#active === carrier && carrier.ws.readyState === WebSocket.OPEN) {
      this.#sendFrame(carrier, resFrame)
    }
  }

  #sendFrame(carrier: ActiveCarrier, frame: WireFrame): void {
    if (carrier.ws.readyState !== WebSocket.OPEN) return
    const plaintext = encodeWireFrame(frame)
    const ciphertext = carrier.session.encrypt(plaintext)
    carrier.ws.send(ciphertext)
  }

  async #sendFrameAsync(carrier: ActiveCarrier, frame: WireFrame): Promise<void> {
    if (carrier.ws.readyState !== WebSocket.OPEN) {
      throw new Error('Cannot send wire frame on closed carrier.')
    }
    const plaintext = encodeWireFrame(frame)
    const ciphertext = carrier.session.encrypt(plaintext)
    await new Promise<void>((resolveSend, rejectSend) => {
      carrier.ws.send(ciphertext, (err?: Error | null) => {
        if (err !== undefined && err !== null) {
          rejectSend(err)
          return
        }
        resolveSend()
      })
    })
  }

  #startHeartbeat(carrier: ActiveCarrier): void {
    this.#clearHeartbeatTimers()
    this.#lastTickMs = Date.now()

    this.#pingTimer = setInterval(() => {
      if (this.#active !== carrier || this.#stopping) return
      const now = Date.now()
      const elapsed = now - this.#lastTickMs
      this.#lastTickMs = now

      // Detect laptop sleep/wake drift and grant wake re-verification grace before failing link.
      if (elapsed > this.#heartbeat.pingIntervalMs + this.#heartbeat.wakeDriftGraceMs) {
        this.#consecutiveMisses = 0
        void this.#options.logger?.info('transport', 'System wake drift detected; resetting heartbeat miss counter', {
          elapsedMs: elapsed,
        })
      }

      this.#pingSeq += 1
      const seq = this.#pingSeq
      this.#sendFrame(carrier, {
        type: 'ping',
        seq,
        sentAtMs: now,
        carrierEpoch: carrier.carrierEpoch,
      })

      if (this.#pingTimeoutTimer !== null) clearTimeout(this.#pingTimeoutTimer)
      this.#pingTimeoutTimer = setTimeout(() => {
        if (this.#active !== carrier) return
        this.#consecutiveMisses += 1
        if (this.#consecutiveMisses >= this.#heartbeat.maxConsecutiveMisses) {
          this.#lastError = `Heartbeat timeout after ${this.#consecutiveMisses} missed pings.`
          carrier.ws.terminate()
        }
      }, this.#heartbeat.pingTimeoutMs)
      this.#pingTimeoutTimer.unref()
    }, this.#heartbeat.pingIntervalMs)
    this.#pingTimer.unref()
  }

  #scheduleReconnect(): void {
    if (this.#stopping) return
    if (this.#reconnectTimer !== null) clearTimeout(this.#reconnectTimer)
    this.#status = 'reconnecting'
    const delayMs = computeReconnectDelayMs(this.#reconnectAttempt, Math.random())
    this.#reconnectAttempt += 1
    this.#reconnectTimer = setTimeout(() => {
      this.#reconnectTimer = null
      void this.#connectOnce()
    }, delayMs)
    this.#reconnectTimer.unref()
  }

  #isStopping(): boolean {
    return this.#stopping
  }

  #clearHeartbeatTimers(): void {
    if (this.#pingTimer !== null) {
      clearInterval(this.#pingTimer)
      this.#pingTimer = null
    }
    if (this.#pingTimeoutTimer !== null) {
      clearTimeout(this.#pingTimeoutTimer)
      this.#pingTimeoutTimer = null
    }
  }

  #clearTimers(): void {
    this.#clearHeartbeatTimers()
    if (this.#reconnectTimer !== null) {
      clearTimeout(this.#reconnectTimer)
      this.#reconnectTimer = null
    }
  }
}

/** Control or Direct-Attach request over `<profileDir>/dshd.sock` (`0600`). */
export type LocalIpcRequest =
  | { readonly id: string; readonly op: 'ping' }
  | { readonly id: string; readonly op: 'status' }
  | { readonly id: string; readonly op: 'drain_info' }
  | { readonly id: string; readonly op: 'graceful_stop'; readonly reason?: string }
  | {
    readonly id: string
    readonly op: 'mbb_switch'
    readonly candidateUrl: string
    readonly endpointKind: TransportEndpoint['kind']
    readonly measuredRttMs?: number
  }
  | {
    readonly id: string
    readonly op: 'direct_attach'
    readonly ticket: DirectAttachTicket
    readonly rpc?: { readonly method: string; readonly params: Readonly<Record<string, unknown>> }
    readonly ptyAction?: 'snapshot' | 'write' | 'resize'
    readonly ptyData?: string
    readonly cols?: number
    readonly rows?: number
  }

/** Options configuring {@link LocalControlIpcServer}. */
export interface LocalControlIpcOptions {
  /** Profile directory owning `<profileDir>/dshd.sock`. */
  readonly profileDir: string
  /** Daemon identity. */
  readonly identity: DaemonIdentityRecord
  /** Optional Hub pin supplying `hubEd25519PubHex` for `DirectAttachTicket` verification. */
  readonly getHubPin: () => HubPinRecord | null
  /** Live connector status callback. */
  readonly getStatus: () => Record<string, unknown>
  /** Drain status callback for watchdog `when-idle` upgrades. */
  readonly getDrainInfo: () => { readonly activeTurns: number; readonly activeJobs: number; readonly idle: boolean }
  /** Callback invoked on local `graceful_stop`. */
  readonly onGracefulStop: (reason: string) => Promise<void>
  /** Optional callback triggering Make-Before-Break carrier promotion (`mbb_stage` -> `mbb_promote`). */
  readonly onMbbSwitch?: (
    candidateUrl: string,
    endpointKind: TransportEndpoint['kind'],
    measuredRttMs?: number,
  ) => Promise<boolean>
  /** Execution World router serving verified local Direct-Attach `fs` requests at 0ms. */
  readonly router: ExecutionWorldRouter
  /** Detached PTY client serving verified local Direct-Attach `pty` requests at 0ms. */
  readonly ptyClient?: PtyClient
}

/**
 * Local Unix `0600` control and zero-latency Direct-Attach IPC server (`<profileDir>/dshd.sock`).
 * Verifies Hub Ed25519-signed {@link DirectAttachTicket}s before bridging local PTY or FS access.
 */
export class LocalControlIpcServer {
  readonly #options: LocalControlIpcOptions
  readonly #socketPath: string
  #server: Server | null = null

  /**
   * Create a new {@link LocalControlIpcServer}.
   * @param options - Profile paths, verifier callbacks, and local Execution World/PTY handles.
   */
  constructor(options: LocalControlIpcOptions) {
    this.#options = options
    this.#socketPath = resolveProfilePaths(options.profileDir).controlSocketPath
  }

  /** Absolute path to `<profileDir>/dshd.sock`. */
  get socketPath(): string {
    return this.#socketPath
  }

  /**
   * Start listening on `<profileDir>/dshd.sock` with strict `0600` permissions.
   * @returns Promise resolving once ready for connections.
   */
  async start(): Promise<void> {
    await ensureSecureDir(this.#options.profileDir, 0o700)
    if (existsSync(this.#socketPath)) {
      await unlink(this.#socketPath).catch(() => undefined)
    }

    const server = createServer((socket) => {
      this.#handleSocket(socket)
    })
    this.#server = server

    await new Promise<void>((resolveListen, rejectListen) => {
      server.once('error', rejectListen)
      server.listen(this.#socketPath, () => {
        server.off('error', rejectListen)
        resolveListen()
      })
    })
    await chmod(this.#socketPath, 0o600)
  }

  /**
   * Stop listening and remove `<profileDir>/dshd.sock`.
   * @returns Promise resolving once closed.
   */
  async stop(): Promise<void> {
    const srv = this.#server
    this.#server = null
    if (srv !== null) {
      await new Promise<void>((resolveClose) => {
        srv.close(() => {
          resolveClose()
        })
      })
    }
    await unlink(this.#socketPath).catch(() => undefined)
  }

  #handleSocket(socket: Socket): void {
    const decoder = new LengthPrefixedFrameDecoder()
    const attachedHandles: AttachedPtyHandle[] = []

    socket.on('data', (chunk: Buffer) => {
      let frames: Uint8Array[]
      try {
        frames = decoder.push(chunk)
      } catch (_err) {
        socket.destroy()
        return
      }
      for (const frame of frames) {
        void this.#handleFrame(socket, frame)
      }
    })

    const cleanup = (): void => {
      for (const handle of attachedHandles) {
        void handle.detach().catch(() => undefined)
      }
      attachedHandles.length = 0
    }
    socket.on('close', cleanup)
    socket.on('error', cleanup)
  }

  async #handleFrame(socket: Socket, frame: Uint8Array): Promise<void> {
    let req: LocalIpcRequest
    try {
      req = JSON.parse(Buffer.from(frame).toString('utf8')) as LocalIpcRequest
    } catch (_err) {
      return
    }
    const sendReply = (ok: boolean, result?: unknown, error?: string): void => {
      if (socket.destroyed) return
      const payload = Buffer.from(JSON.stringify({
        id: req.id,
        ok,
        ...(result !== undefined ? { result } : {}),
        ...(error !== undefined ? { error } : {}),
      }), 'utf8')
      socket.write(encodeLengthPrefixed(payload))
    }

    try {
      switch (req.op) {
        case 'ping':
          sendReply(true, { pong: true, pid: process.pid, machineId: this.#options.identity.machineId })
          return
        case 'status':
          sendReply(true, this.#options.getStatus())
          return
        case 'drain_info':
          sendReply(true, this.#options.getDrainInfo())
          return
        case 'graceful_stop':
          sendReply(true, { stopping: true })
          void this.#options.onGracefulStop(req.reason ?? 'local_ipc_stop')
          return
        case 'mbb_switch': {
          if (this.#options.onMbbSwitch === undefined) {
            sendReply(false, undefined, 'Make-Before-Break carrier switching is unavailable.')
            return
          }
          const promoted = await this.#options.onMbbSwitch(
            req.candidateUrl,
            req.endpointKind,
            req.measuredRttMs,
          )
          sendReply(true, { promoted, status: this.#options.getStatus() })
          return
        }
        case 'direct_attach': {
          const hubPin = this.#options.getHubPin()
          if (hubPin === null) {
            sendReply(false, undefined, 'Daemon is not paired with a Cloud Hub; cannot verify DirectAttachTicket.')
            return
          }
          const verified = verifyDirectAttachTicket(req.ticket, hubPin.hubEd25519PubHex)
          if (!verified.ok) {
            sendReply(false, undefined, `DirectAttachTicket rejected (${verified.reason}): ${verified.message}`)
            return
          }
          const ticketPayload = verified.payload
          if (ticketPayload.hubId !== hubPin.hubId || ticketPayload.machineId !== this.#options.identity.machineId) {
            sendReply(false, undefined, 'DirectAttachTicket hubId or machineId does not match this daemon.')
            return
          }
          if (!ticketPayload.allowedEndpoints.includes('local_ipc')) {
            sendReply(false, undefined, 'DirectAttachTicket does not permit local_ipc endpoint.')
            return
          }

          switch (ticketPayload.scope.kind) {
            case 'pty': {
              if (this.#options.ptyClient === undefined) {
                sendReply(false, undefined, 'Detached PTY v10 pool is unavailable.')
                return
              }
              const targetPtyId = ticketPayload.scope.ptyId
              if (req.ptyAction === 'write') {
                const res = await this.#options.ptyClient.write(targetPtyId, req.ptyData ?? '')
                sendReply(true, res)
                return
              }
              if (req.ptyAction === 'resize') {
                const res = await this.#options.ptyClient.resize(targetPtyId, req.cols ?? 80, req.rows ?? 24)
                sendReply(true, res)
                return
              }
              const snap = await this.#options.ptyClient.snapshot(targetPtyId)
              sendReply(true, snap)
              return
            }
            case 'workspace_files': {
              if (req.rpc === undefined || !req.rpc.method.startsWith('fs.')) {
                sendReply(false, undefined, 'Direct-attach workspace_files scope requires an fs.* RPC payload.')
                return
              }
              const writeMethods = new Set(['fs.write', 'fs.writeFile', 'fs.mkdir', 'fs.rm', 'fs.rename'])
              if (ticketPayload.scope.readOnly && writeMethods.has(req.rpc.method)) {
                sendReply(false, undefined, 'DirectAttachTicket workspace_files scope is read-only.')
                return
              }
              const outcome = await this.#options.router.dispatchRpc({
                method: req.rpc.method,
                params: req.rpc.params,
              })
              if (outcome.ok) {
                sendReply(true, outcome.result)
              } else {
                sendReply(false, undefined, `${outcome.error.code}: ${outcome.error.message}`)
              }
              return
            }
          }
          return
        }
        default:
          sendReply(false, undefined, 'Unsupported local IPC operation.')
      }
    } catch (error: unknown) {
      sendReply(false, undefined, error instanceof Error ? error.message : String(error))
    }
  }
}
