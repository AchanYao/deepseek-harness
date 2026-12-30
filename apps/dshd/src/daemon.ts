/**
 * High-level `dshd-core` daemon runtime (`DaemonCore`) and offline-verified pairing
 * workflow (`performDaemonJoin`) orchestrating storage, policy enforcement, Execution World
 * RPCs, detached `dshd-pty` v10 pool, outbound Noise_NK WSS connector, and local `0600` IPC.
 *
 * @module @deepseek-ai/dsh-dshd/daemon
 */

import { unlink } from 'node:fs/promises'
import { createConnection } from 'node:net'
import {
  encodeLengthPrefixed,
  LengthPrefixedFrameDecoder,
  PAIRING_TOKEN_ENV_VAR,
  parseAndVerifyPairingTokenOffline,
  type AuthAckFrame,
  type DerivedPairingSas,
  type SafeHubOriginOptions,
} from '@deepseek-ai/dsh-daemon-protocol'
import {
  buildDaemonWsUrl,
  DaemonConnector,
  detectTailscaleInterfaces,
  DSHD_VERSION,
  LocalControlIpcServer,
  openAuthenticatedNoiseCarrier,
  type HeartbeatTimingConfig,
} from './connector.ts'
import { ExecutionWorldRouter, type RouterCapabilitiesSummary } from './execution-world/index.ts'
import { PtyClient } from './pty-client.ts'
import type {
  AcpTurnWalRecord,
  DaemonRuntimeProfile,
  ReverseMcpHubHandler,
} from './runner/index.ts'
import {
  loadHubPin,
  loadOrCreateIdentity,
  publishOwnedFile,
  resolveProfileDir,
  resolveProfilePaths,
  RotatingLogger,
  saveHubPin,
  type DaemonIdentityRecord,
  type HubPinRecord,
} from './storage.ts'

/** Options for {@link performDaemonJoin}. */
export interface PerformDaemonJoinOptions {
  /** Profile directory where `identity.json` and `hub-pin.json` (`0600`) will be stored. */
  readonly profileDir: string
  /** Raw pairing token read from `--stdin-token` or `DSH_JOIN_TOKEN` (never CLI argv). */
  readonly rawToken: string
  /** Optional machine label override. */
  readonly label?: string
  /** Optional comma-parsed tags overriding token defaults. */
  readonly tags?: readonly string[]
  /** Optional expected Hub Ed25519 public key pin (64 hex chars). */
  readonly expectedHubEd25519PubHex?: string
  /** Optional origin validation overrides (e.g. `allowLoopback: true` for local dev/E2E). */
  readonly originOptions?: SafeHubOriginOptions
  /** Optional interactive SAS confirmation callback (`true` to approve, `false` to abort). */
  readonly onSasPrompt?: (sas: DerivedPairingSas, ack: AuthAckFrame) => Promise<boolean> | boolean
}

/** Result returned by {@link performDaemonJoin} after pairing and persisting `hub-pin.json` (`0600`). */
export interface PerformDaemonJoinResult {
  /** Persisted daemon identity. */
  readonly identity: DaemonIdentityRecord
  /** Persisted Hub pin record (`0600`). */
  readonly hubPin: HubPinRecord
  /** Derived 64-bit 4x4 uppercase hex SAS fingerprint + full SHA-256. */
  readonly sas?: DerivedPairingSas
  /** Hub-side SAS gate. `SAS_PENDING` still needs Cloud Hub confirmation. */
  readonly hubSasState: 'SAS_PENDING' | 'confirmed'
  /** Verified Hub `auth_ack` frame. */
  readonly ack: AuthAckFrame
}

/**
 * Execute the full fail-closed daemon pairing flow:
 * 1. Offline Ed25519 signature + expiry + SSRF origin verification BEFORE opening any socket.
 * 2. Load or generate `identity.json` (`0600`).
 * 3. Noise_NK + anti-race `claimMac` + Ed25519 mutual proof handshake against `/api/daemon/ws`.
 * 4. Verify matching 64-bit 4x4 hex SAS fingerprint (and optional operator confirmation).
 * 5. Atomically persist `hub-pin.json` (`0600`).
 * @param options - Pairing token, profile directory, and optional SAS confirmation callback.
 * @returns Verified {@link PerformDaemonJoinResult}.
 */
export async function performDaemonJoin(options: PerformDaemonJoinOptions): Promise<PerformDaemonJoinResult> {
  const verified = parseAndVerifyPairingTokenOffline(
    options.rawToken,
    options.expectedHubEd25519PubHex,
    options.originOptions !== undefined ? { originOptions: options.originOptions } : undefined,
  )
  if (!verified.ok) {
    throw new Error(`Offline pairing token verification failed (${verified.reason}): ${verified.message}`)
  }

  const profileDir = resolveProfileDir(options.profileDir)
  const preallocatedMachineId = verified.payload.kind === 'ephemeral'
    ? verified.payload.preallocatedMachineId
    : undefined
  const identity = await loadOrCreateIdentity(profileDir, {
    ...(preallocatedMachineId !== undefined ? { preallocatedMachineId } : {}),
  })

  const credentialSecret = verified.credentialSecret ?? verified.payload.credentialSecret
  if (credentialSecret === undefined || credentialSecret.length === 0) {
    throw new Error('Pairing token is missing credential secret material required for claimMac authentication.')
  }

  const label = options.label ?? verified.payload.suggestedName
  const tags = options.tags !== undefined && options.tags.length > 0
    ? options.tags
    : verified.payload.defaultTags
  const destroyEpoch = verified.payload.kind === 'ephemeral'
    ? verified.payload.destroyEpoch
    : undefined

  const wsUrl = buildDaemonWsUrl(verified.hubOrigin, options.originOptions)
  const opened = await openAuthenticatedNoiseCarrier({
    url: wsUrl,
    identity,
    hubId: verified.payload.hubId,
    hubEd25519PubHex: verified.hubEd25519PubHex,
    hubNoisePubHex: verified.hubNoiseStaticPubHex,
    carrierEpoch: 1,
    ...(label !== undefined ? { label } : {}),
    tags,
    credentialSecret,
    pairing: {
      tokenId: verified.payload.tokenId,
      credentialSecret,
      ...(destroyEpoch !== undefined ? { destroyEpoch } : {}),
      ...(verified.payload.requireTerminalFingerprintConfirm && options.onSasPrompt !== undefined
        ? { onSasVerify: options.onSasPrompt }
        : {}),
    },
  })

  // Close initial pairing carrier cleanly; persistent daemon run reconnects with pinned credentials.
  opened.ws.close(1000, 'pairing_complete')

  const hubPin: HubPinRecord = {
    v: 1,
    machineId: identity.machineId,
    hubId: verified.payload.hubId,
    hubUrl: verified.hubOrigin,
    hubEd25519PubHex: verified.hubEd25519PubHex,
    hubNoisePubHex: verified.hubNoiseStaticPubHex,
    credentialSecret,
    carrierEpoch: opened.carrierEpoch,
    mode: verified.payload.kind,
    pairedAtMs: Date.now(),
    ...(label !== undefined ? { label } : {}),
    tags,
    ...(verified.payload.directTailscaleHint !== undefined
      ? { directTailscaleHint: verified.payload.directTailscaleHint }
      : {}),
    ...(destroyEpoch !== undefined ? { destroyEpoch } : {}),
  }
  await saveHubPin(profileDir, hubPin)

  return {
    identity,
    hubPin,
    ...(opened.sas !== undefined ? { sas: opened.sas } : {}),
    hubSasState: verified.payload.requireTerminalFingerprintConfirm ? 'SAS_PENDING' : 'confirmed',
    ack: opened.ack,
  }
}

/** Options configuring {@link DaemonCore}. */
export interface DaemonCoreOptions {
  /** Profile directory for daemon state, logs, and sockets. */
  readonly profileDir: string
  /** Optional fallback workspace root when running local/unpaired RPCs. */
  readonly defaultWorkspaceRoot?: string
  /** Whether incoming Execution World RPCs require a valid Hub-signed `ExecutionPolicyEnvelope`. */
  readonly enforcePolicyEnvelope?: boolean
  /** Optional origin validation overrides (e.g. `allowLoopback: true` in E2E). */
  readonly originOptions?: SafeHubOriginOptions
  /** Optional heartbeat timing overrides. */
  readonly heartbeat?: Partial<HeartbeatTimingConfig>
  /** When `true`, skip outbound WSS connector even if paired (for local IPC testing). */
  readonly localOnly?: boolean
  /** Runtime profile (`'worker'` default, `'runner'` activates `capabilities.acp = true`). */
  readonly profile?: DaemonRuntimeProfile
  /** Optional callback receiving emitted runner Turn WAL records. */
  readonly onWalEntry?: (record: AcpTurnWalRecord) => Promise<void> | void
  /** Optional Hub bridge handler servicing loopback Reverse MCP Proxy JSON-RPC calls. */
  readonly onReverseMcpCall?: ReverseMcpHubHandler
}

/** Runtime supervisor for `dshd-core` combining all daemon subsystems cleanly. */
export class DaemonCore {
  readonly #options: DaemonCoreOptions
  readonly #profile: DaemonRuntimeProfile
  readonly #profileDir: string
  readonly #logger: RotatingLogger
  readonly #ptyClient: PtyClient
  #identity: DaemonIdentityRecord | null = null
  #hubPin: HubPinRecord | null = null
  #router: ExecutionWorldRouter | null = null
  #connector: DaemonConnector | null = null
  #ipcServer: LocalControlIpcServer | null = null
  #startedAtMs = 0

  /**
   * Create a new {@link DaemonCore}.
   * @param options - Profile, policy, and connector configuration.
   */
  constructor(options: DaemonCoreOptions) {
    const paths = resolveProfilePaths(options.profileDir)
    this.#options = options
    this.#profile = options.profile ?? (process.env['DSH_DAEMON_PROFILE'] === 'runner' ? 'runner' : 'worker')
    this.#profileDir = paths.profileDir
    this.#logger = new RotatingLogger(paths.logsDir)
    this.#ptyClient = new PtyClient({ profileDir: paths.profileDir, autoSpawn: true })
  }

  /** Configured runtime profile (`worker` or `runner`). */
  get profile(): DaemonRuntimeProfile {
    return this.#profile
  }

  /** Advertised runtime capabilities (`capabilities.acp === true` when profile is `'runner'`). */
  get capabilities(): RouterCapabilitiesSummary {
    return {
      profile: this.#profile,
      acp: this.#profile === 'runner',
      executionTiers: this.#profile === 'runner' ? ['exec', 'runner'] : ['exec'],
    }
  }

  /** Detached PTY v10 pool client owned by this core instance. */
  get ptyClient(): PtyClient {
    return this.#ptyClient
  }

  /** Execution World RPC router once started. */
  get router(): ExecutionWorldRouter | null {
    return this.#router
  }

  /** Outbound WSS connector once started and paired. */
  get connector(): DaemonConnector | null {
    return this.#connector
  }

  /**
   * Boot `dshd-core`, consuming any ephemeral `DSH_JOIN_TOKEN` env var (and scrubbing it immediately),
   * publishing `dshd.pid`, opening `<profileDir>/dshd.sock` (`0600`), and connecting to Cloud Hub if paired.
   * @returns Promise resolving once core services are up.
   */
  async start(): Promise<void> {
    this.#startedAtMs = Date.now()
    const paths = resolveProfilePaths(this.#profileDir)

    // Zero-touch ephemeral sandbox bootstrap: read & immediately delete DSH_JOIN_TOKEN from process.env!
    const ephemeralEnvToken = process.env[PAIRING_TOKEN_ENV_VAR]
    if (ephemeralEnvToken !== undefined && ephemeralEnvToken.trim().length > 0) {
      Reflect.deleteProperty(process.env, PAIRING_TOKEN_ENV_VAR)
      const joined = await performDaemonJoin({
        profileDir: this.#profileDir,
        rawToken: ephemeralEnvToken,
        ...(this.#options.originOptions !== undefined ? { originOptions: this.#options.originOptions } : {}),
      })
      this.#identity = joined.identity
      this.#hubPin = joined.hubPin
      await this.#logger.info('core', 'Completed zero-touch ephemeral pairing via DSH_JOIN_TOKEN', {
        machineId: joined.identity.machineId,
        hubId: joined.hubPin.hubId,
      })
    } else {
      this.#identity = await loadOrCreateIdentity(this.#profileDir)
      this.#hubPin = await loadHubPin(this.#profileDir)
    }

    const identity = this.#identity
    const hubPin = this.#hubPin

    this.#router = new ExecutionWorldRouter({
      profileDir: this.#profileDir,
      machineId: identity.machineId,
      profile: this.#profile,
      ...(hubPin !== null ? { hubEd25519PubHex: hubPin.hubEd25519PubHex } : {}),
      enforcePolicyEnvelope: this.#options.enforcePolicyEnvelope ?? (hubPin !== null),
      ...(this.#options.defaultWorkspaceRoot !== undefined
        ? { defaultWorkspaceRoot: this.#options.defaultWorkspaceRoot }
        : {}),
      ptyClient: this.#ptyClient,
      ...(this.#options.onReverseMcpCall !== undefined ? { onReverseMcpCall: this.#options.onReverseMcpCall } : {}),
      onWalEntry: async (record) => {
        this.#connector?.sendWalAppend({
          type: 'wal_append',
          sessionId: record.sessionId,
          leaseEpoch: record.leaseEpoch,
          seq: record.seq,
          tsMs: record.tsMs,
          eventJson: record.eventJson,
        })
        if (this.#options.onWalEntry !== undefined) {
          await this.#options.onWalEntry(record)
        }
      },
    })

    if (hubPin !== null && this.#options.localOnly !== true) {
      this.#connector = new DaemonConnector({
        profileDir: this.#profileDir,
        identity,
        hubPin,
        router: this.#router,
        ptyClient: this.#ptyClient,
        logger: this.#logger,
        profile: this.#profile,
        ...(this.#options.originOptions !== undefined ? { originOptions: this.#options.originOptions } : {}),
        ...(this.#options.heartbeat !== undefined ? { heartbeat: this.#options.heartbeat } : {}),
        onEpochAdvance: async (epoch) => {
          if (this.#hubPin !== null) {
            this.#hubPin = { ...this.#hubPin, carrierEpoch: epoch }
            await saveHubPin(this.#profileDir, this.#hubPin)
          }
        },
        onRevoked: async () => {
          if (this.#hubPin !== null) {
            this.#hubPin = { ...this.#hubPin, revoked: true }
            await saveHubPin(this.#profileDir, this.#hubPin)
          }
        },
      })
      await this.#connector.start()
    }

    this.#ipcServer = new LocalControlIpcServer({
      profileDir: this.#profileDir,
      identity,
      getHubPin: () => this.#hubPin,
      getStatus: () => this.getStatus(),
      getDrainInfo: () => {
        const activeTurns = this.#router?.inFlightCount ?? 0
        const activeJobs = this.#router?.activeJobCount ?? 0
        return { activeTurns, activeJobs, idle: activeTurns === 0 && activeJobs === 0 }
      },
      onGracefulStop: async (reason) => {
        await this.stop(reason)
      },
      onMbbSwitch: async (candidateUrl, endpointKind, measuredRttMs) => {
        if (this.#connector === null) return false
        return this.#connector.stageAndPromoteCandidate(candidateUrl, endpointKind, measuredRttMs)
      },
      router: this.#router,
      ptyClient: this.#ptyClient,
    })
    await this.#ipcServer.start()

    await publishOwnedFile(
      paths.daemonPidPath,
      `${JSON.stringify({
        pid: process.pid,
        machineId: identity.machineId,
        profileDir: this.#profileDir,
        version: DSHD_VERSION,
        startedAtMs: this.#startedAtMs,
      }, null, 2)}\n`,
      0o600,
    )
    await this.#logger.info('core', 'dshd-core started', {
      pid: process.pid,
      machineId: identity.machineId,
      paired: hubPin !== null,
    })
  }

  /**
   * Build a serializable status snapshot for `dsh daemon status` and local IPC queries.
   * @returns Structured runtime status dictionary.
   */
  getStatus(): Record<string, unknown> {
    return {
      running: true,
      pid: process.pid,
      version: DSHD_VERSION,
      profile: this.#profile,
      capabilities: this.capabilities,
      profileDir: this.#profileDir,
      startedAtMs: this.#startedAtMs,
      machineId: this.#identity?.machineId ?? null,
      paired: this.#hubPin !== null,
      revoked: this.#hubPin?.revoked === true,
      hubId: this.#hubPin?.hubId ?? null,
      hubUrl: this.#hubPin?.hubUrl ?? null,
      connector: this.#connector?.getSnapshot() ?? {
        status: 'idle',
        carrierId: null,
        carrierEpoch: this.#hubPin?.carrierEpoch ?? 0,
        activeUrl: null,
        lastRttMs: null,
        tailscaleInterfaces: detectTailscaleInterfaces(),
        lastError: null,
      },
      activeRpcs: this.#router?.inFlightCount ?? 0,
      activeJobs: this.#router?.activeJobCount ?? 0,
      activeAcpInstances: this.#router?.acpRunner.activeInstanceCount ?? 0,
    }
  }

  /**
   * Gracefully stop `dshd-core` (1000ms shutdown fence, clean up jobs/LSP/IPC)
   * while intentionally leaving the detached `dshd-pty` process pool alive!
   * @param reason - Concise shutdown reason.
   * @returns Promise resolving once shutdown finishes.
   */
  async stop(reason = 'service_stop'): Promise<void> {
    const paths = resolveProfilePaths(this.#profileDir)
    if (this.#connector !== null) {
      await this.#connector.stop(reason)
      this.#connector = null
    }
    if (this.#ipcServer !== null) {
      await this.#ipcServer.stop()
      this.#ipcServer = null
    }
    if (this.#router !== null) {
      await this.#router.shutdown()
      this.#router = null
    }
    // Close our socket to dshd-pty WITHOUT shutting down the detached PTY host!
    this.#ptyClient.close()
    await unlink(paths.daemonPidPath).catch(() => undefined)
    await this.#logger.info('core', `dshd-core stopped (${reason})`)
  }
}

/**
 * Send a single control RPC to a running local `dshd-core` over `<profileDir>/dshd.sock` (`0600`).
 * @param profileDir - Target profile directory.
 * @param payload - Local IPC request object (`op`, etc.).
 * @param timeoutMs - Request timeout in milliseconds (defaults to 3000ms).
 * @returns Parsed `result` object from `dshd-core`, or `null` if socket is unreachable.
 */
export async function queryLocalDaemonIpc(
  profileDir: string,
  payload: Record<string, unknown>,
  timeoutMs = 3_000,
): Promise<Record<string, unknown> | null> {
  const socketPath = resolveProfilePaths(profileDir).controlSocketPath
  return new Promise<Record<string, unknown> | null>((resolvePromise, rejectPromise) => {
    const sock = createConnection(socketPath)
    const decoder = new LengthPrefixedFrameDecoder()
    let settled = false
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      sock.destroy()
      rejectPromise(new Error(`Timed out querying local dshd IPC (${socketPath}).`))
    }, timeoutMs)
    timer.unref()

    sock.once('error', () => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      sock.destroy()
      resolvePromise(null)
    })

    sock.once('connect', () => {
      const req = { id: `cli_${Date.now()}`, ...payload }
      sock.write(encodeLengthPrefixed(Buffer.from(JSON.stringify(req), 'utf8')))
    })

    sock.on('data', (chunk: Buffer) => {
      let frames: Uint8Array[]
      try {
        frames = decoder.push(chunk)
      } catch (_err) {
        return
      }
      const first = frames[0]
      if (first === undefined || settled) return
      settled = true
      clearTimeout(timer)
      sock.destroy()
      try {
        const res = JSON.parse(Buffer.from(first).toString('utf8')) as {
          readonly ok?: boolean
          readonly result?: Record<string, unknown>
          readonly error?: string
        }
        if (res.ok === true) {
          resolvePromise(res.result ?? {})
        } else {
          rejectPromise(new Error(res.error ?? 'Local daemon IPC returned error.'))
        }
      } catch (err: unknown) {
        rejectPromise(err instanceof Error ? err : new Error(String(err)))
      }
    })
  })
}
