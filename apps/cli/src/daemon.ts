/**
 * Lody-style `dsh daemon <subcommand>` CLI controller integrated into `@deepseek-ai/dsh`.
 * Supports: `install`, `start`, `stop`, `restart`, `status`, `logs`, `upgrade`,
 * `join`, `unpair`, `doctor`, `run`, and `attach` with `--profile-dir` / `--data-dir`
 * isolation, zero-argv-leak `--stdin-token` / `DSH_JOIN_TOKEN` pairing, offline Ed25519
 * verification before network I/O, 64-bit 4x4 uppercase hex SAS confirmation, and `0600`
 * atomic state persistence.
 *
 * @module @deepseek-ai/dsh/daemon
 */

import { execFile, spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { constants, existsSync } from 'node:fs'
import {
  chmod,
  lstat,
  mkdir,
  open,
  readdir,
  readFile,
  rename,
  stat,
  unlink,
} from 'node:fs/promises'
import { createConnection } from 'node:net'
import { homedir, hostname, networkInterfaces, userInfo } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { stderr, stdin, stdout } from 'node:process'
import { createInterface } from 'node:readline/promises'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import WebSocket from 'ws'
import {
  assertSafeHubOrigin,
  canonicalJson,
  computeClaimMac,
  createNoiseNKInitiator,
  DAEMON_GLIBC_MALLOC_ARENA_MAX,
  DAEMON_LOG_RETENTION_DAYS,
  decodeWireFrame,
  derivePairingSas,
  ed25519PublicKeyB64ToHex,
  ed25519PublicKeyFromHex,
  ed25519PublicKeyHexToB64,
  ed25519Verify,
  encodeLengthPrefixed,
  encodeWireFrame,
  EPHEMERAL_TOKEN_ALIAS_PREFIX,
  evaluateCapsuleUpgradeEligibility,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  isValidHubId,
  isValidMachineId,
  isValidSha256Hex,
  LengthPrefixedFrameDecoder,
  PAIRING_TOKEN_ENV_VAR,
  PAIRING_TOKEN_PREFIXES,
  parseAndVerifyPairingTokenOffline,
  sha256Hex,
  signAuthHelloProof,
  verifyAuthAckProof,
  x25519PublicKeyFromHex,
  x25519PublicKeyHexToB64,
  type AuthAckFrame,
  type AuthHelloFrame,
  type DaemonCapsuleManifest,
  type DaemonDoctorCheck,
  type DaemonDoctorReport,
  type DerivedPairingSas,
  type MachineCapabilities,
  type NoiseTransportSession,
} from '@deepseek-ai/dsh-daemon-protocol'

const execFileAsync = promisify(execFile)

const DAEMON_WS_PATH = '/api/daemon/ws'
const DAEMON_VERSION = '0.4.0-rc.1'
const LOG_FILE_RE = /^dshd-(\d{4}-\d{2}-\d{2})\.log$/u

const RAW_SECRET_PREFIXES: readonly string[] = [
  PAIRING_TOKEN_PREFIXES.PERSISTENT,
  PAIRING_TOKEN_PREFIXES.EPHEMERAL_JOIN,
  PAIRING_TOKEN_PREFIXES.HEADLESS_API_KEY,
  EPHEMERAL_TOKEN_ALIAS_PREFIX,
]

interface StoredIdentity {
  readonly v: 1
  readonly machineId: string
  readonly ed25519PubHex: string
  readonly ed25519PubB64: string
  readonly ed25519PrivateKeyPem: string
  readonly noisePubHex: string
  readonly noisePubB64: string
  readonly noisePrivateKeyDerB64: string
  readonly createdAtMs: number
}

interface StoredHubPin {
  readonly v: 1
  readonly machineId: string
  readonly hubId: string
  readonly hubUrl: string
  readonly hubEd25519PubHex: string
  readonly hubNoisePubHex: string
  readonly credentialSecret: string
  readonly carrierEpoch: number
  readonly mode: 'persistent' | 'ephemeral' | 'headless_ci'
  readonly pairedAtMs: number
  readonly label?: string
  readonly tags: readonly string[]
  readonly destroyEpoch?: number
  readonly revoked?: boolean
}

function printDaemonUsage(): void {
  stdout.write([
    'Usage: dsh daemon <command> [options]',
    '',
    'Commands:',
    '  install            Register user service (launchctl bootstrap gui/$(id -u) / systemd --user)',
    '  start              Start the installed dshd daemon service',
    '  stop               Stop the dshd-core daemon service (preserves detached dshd-pty terminals)',
    '  restart            Restart dshd-core without disrupting active detached dshd-pty terminals',
    '  status             Show pairing state, Hub pin, Tailscale interfaces, and active PTY/job counts',
    '  logs               Print recent rotating JSONL daemon logs (--lines N, --component <name>)',
    '  upgrade            Verify signed immutable capsule manifest + artifact (rejects downgrade)',
    '  join               Pair with Cloud Hub via --stdin-token or DSH_JOIN_TOKEN (zero argv leak)',
    '  unpair             Remove local Hub pin (pass --purge-state to also remove identity.json)',
    '  doctor             Verify profile permissions, identity, Hub pin, PTY socket, Tailscale, logs',
    '  run                Run dshd-core in the foreground (supports DSH_JOIN_TOKEN ephemeral mode)',
    '  attach <ptyId>     Attach directly to a local detached dshd-pty v10 session',
    '',
    'Options:',
    '  --profile-dir <dir>, --data-dir <dir>  Isolated daemon profile directory',
    '  --stdin-token                          Read pairing token safely from stdin',
    '  --name <label>                         Human-friendly machine label',
    '  --tags <a,b>                           Comma-separated machine tags',
    '  --yes                                  Non-interactive SAS confirmation',
    '  --json                                 Emit structured JSON output',
    '  -h, --help                             Show this help',
    '',
  ].join('\n'))
}

function getFlagValue(args: readonly string[], names: readonly string[]): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] ?? ''
    for (const name of names) {
      if (arg === name && args[i + 1] !== undefined) return args[i + 1]
      if (arg.startsWith(`${name}=`)) return arg.slice(name.length + 1)
    }
  }
  return undefined
}

function hasFlag(args: readonly string[], names: readonly string[]): boolean {
  return args.some(arg => names.includes(arg))
}

function hasRawSecretInArgs(args: readonly string[]): boolean {
  for (const arg of args) {
    if (arg === '--token' || arg.startsWith('--token=') || arg === '--join' || arg.startsWith('--join=')) {
      return true
    }
    for (const prefix of RAW_SECRET_PREFIXES) {
      if (arg.startsWith(prefix) || arg.includes(`=${prefix}`)) return true
    }
  }
  return false
}

function resolveProfileDir(override?: string): string {
  if (override !== undefined && override.trim().length > 0) return resolve(override)
  const envHome = process.env['DSH_DAEMON_HOME']
  if (envHome !== undefined && envHome.trim().length > 0) return resolve(envHome)
  return join(homedir(), '.dsh', 'daemon')
}

async function publishOwnedFileAtomic(
  targetPath: string,
  content: string,
  mode = 0o600,
  rejectOverwriteIfDifferent = false,
): Promise<void> {
  const absTarget = resolve(targetPath)
  await mkdir(dirname(absTarget), { recursive: true })
  const payload = Buffer.from(content, 'utf8')

  try {
    const st = await lstat(absTarget)
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new Error(`Refusing to overwrite non-regular or symlink file: ${absTarget}`)
    }
    if (rejectOverwriteIfDifferent) {
      const existing = await readFile(absTarget)
      if (!existing.equals(payload)) {
        throw new Error(`Existing file differs from managed content and was preserved: ${absTarget}`)
      }
      await chmod(absTarget, mode)
      return
    }
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
  }

  const tmpPath = `${absTarget}.tmp-${process.pid}-${randomBytes(10).toString('hex')}`
  let handle: Awaited<ReturnType<typeof open>> | undefined
  try {
    handle = await open(tmpPath, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, mode)
    await handle.writeFile(payload)
    await handle.chmod(mode)
    await handle.sync()
    await handle.close()
    handle = undefined
    await rename(tmpPath, absTarget)
  } catch (err: unknown) {
    if (handle !== undefined) await handle.close().catch(() => undefined)
    await unlink(tmpPath).catch(() => undefined)
    throw err
  }
}

async function loadJsonIfExists<T>(filePath: string): Promise<T | null> {
  try {
    const raw = await readFile(filePath, 'utf8')
    return JSON.parse(raw) as T
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

async function loadOrCreateIdentity(profileDir: string, preallocatedMachineId?: string): Promise<StoredIdentity> {
  await mkdir(profileDir, { recursive: true, mode: 0o700 })
  await chmod(profileDir, 0o700)
  const identityPath = join(profileDir, 'identity.json')
  const existing = await loadJsonIfExists<StoredIdentity>(identityPath)
  if (existing !== null) {
    if (preallocatedMachineId !== undefined && existing.machineId !== preallocatedMachineId) {
      const updated: StoredIdentity = { ...existing, machineId: preallocatedMachineId }
      await publishOwnedFileAtomic(identityPath, `${JSON.stringify(updated, null, 2)}\n`, 0o600)
      return updated
    }
    return existing
  }
  const ed = generateEd25519KeyPair()
  const noise = generateX25519KeyPair()
  const machineId = preallocatedMachineId ?? `mch_${randomBytes(8).toString('hex')}`
  const created: StoredIdentity = {
    v: 1,
    machineId,
    ed25519PubHex: ed.publicKeyHex,
    ed25519PubB64: ed25519PublicKeyHexToB64(ed.publicKeyHex),
    ed25519PrivateKeyPem: ed.privateKeyPem,
    noisePubHex: noise.publicKeyHex,
    noisePubB64: x25519PublicKeyHexToB64(noise.publicKeyHex),
    noisePrivateKeyDerB64: noise.privateKeyDer.toString('base64'),
    createdAtMs: Date.now(),
  }
  await publishOwnedFileAtomic(identityPath, `${JSON.stringify(created, null, 2)}\n`, 0o600)
  return created
}

function detectTailscaleAddresses(): readonly string[] {
  const ifaces = networkInterfaces()
  const found: string[] = []
  for (const [name, list] of Object.entries(ifaces)) {
    if (list === undefined) continue
    for (const entry of list) {
      if (entry.internal) continue
      if (entry.family === 'IPv4') {
        const octets = entry.address.split('.').map(part => Number.parseInt(part, 10))
        if (octets.length === 4 && octets[0] === 100 && (octets[1] ?? -1) >= 64 && (octets[1] ?? 999) <= 127) {
          found.push(`${name}=${entry.address}`)
        }
      }
    }
  }
  return found
}

function extractLoaderExecArgv(execArgv: readonly string[]): string[] {
  const out: string[] = []
  for (let i = 0; i < execArgv.length; i += 1) {
    const arg = execArgv[i] ?? ''
    if (arg === '--import' || arg === '--loader' || arg === '--conditions' || arg === '-C') {
      const next = execArgv[i + 1]
      if (next !== undefined) {
        out.push(arg, next)
        i += 1
      }
    } else if (
      arg.startsWith('--import=')
      || arg.startsWith('--loader=')
      || arg.startsWith('--conditions=')
      || arg.startsWith('--experimental-')
    ) {
      out.push(arg)
    }
  }
  return out
}

function resolveDshdInvocation(): { readonly command: string; readonly prefixArgs: readonly string[] } {
  const envBin = process.env['DSH_DSHD_BIN']
  if (envBin !== undefined && envBin.trim().length > 0 && existsSync(envBin)) {
    return { command: envBin, prefixArgs: [] }
  }
  const localBin = join(homedir(), '.local', 'bin', 'dshd')
  if (existsSync(localBin)) {
    return { command: localBin, prefixArgs: [] }
  }
  const hereDir = dirname(fileURLToPath(import.meta.url))
  const workspaceBuilt = resolve(hereDir, '../../dshd/lib/bin.js')
  if (existsSync(workspaceBuilt)) {
    return { command: process.execPath, prefixArgs: [workspaceBuilt] }
  }
  const workspaceTs = resolve(hereDir, '../../dshd/src/bin.ts')
  if (existsSync(workspaceTs)) {
    const loaderArgs = extractLoaderExecArgv(process.execArgv)
    if (!loaderArgs.some(arg => arg.includes('tsx'))) {
      loaderArgs.push('--import', 'tsx/esm')
    }
    return { command: process.execPath, prefixArgs: [...loaderArgs, workspaceTs] }
  }
  return { command: 'dshd', prefixArgs: [] }
}

async function readStdinToken(): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of stdin) {
    if (typeof chunk === 'string') chunks.push(Buffer.from(chunk, 'utf8'))
    else if (Buffer.isBuffer(chunk)) chunks.push(chunk)
  }
  return Buffer.concat(chunks).toString('utf8').trim()
}

async function queryUnixJsonIpc(socketPath: string, payload: Record<string, unknown>): Promise<Record<string, unknown> | null> {
  return new Promise<Record<string, unknown> | null>((resolvePromise) => {
    const sock = createConnection(socketPath)
    const decoder = new LengthPrefixedFrameDecoder()
    let settled = false
    const done = (value: Record<string, unknown> | null): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      sock.destroy()
      resolvePromise(value)
    }
    const timer = setTimeout(() => {
      done(null)
    }, 2_000)
    timer.unref()

    sock.once('error', () => {
      done(null)
    })
    sock.once('connect', () => {
      const req = { id: `dsh_${Date.now()}`, ...payload }
      sock.write(encodeLengthPrefixed(Buffer.from(JSON.stringify(req), 'utf8')))
    })
    sock.on('data', (chunk: Buffer) => {
      try {
        const frames = decoder.push(chunk)
        const first = frames[0]
        if (first === undefined) return
        const parsed = JSON.parse(Buffer.from(first).toString('utf8')) as {
          readonly ok?: boolean
          readonly result?: Record<string, unknown>
        }
        done(parsed.ok === true ? (parsed.result ?? {}) : null)
      } catch (_err) {
        done(null)
      }
    })
  })
}

async function queryPtyList(ptySocketPath: string): Promise<number> {
  return new Promise<number>((resolvePromise) => {
    const sock = createConnection(ptySocketPath)
    const decoder = new LengthPrefixedFrameDecoder()
    let settled = false
    const done = (count: number): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      sock.destroy()
      resolvePromise(count)
    }
    const timer = setTimeout(() => {
      done(-1)
    }, 1_500)
    timer.unref()

    sock.once('error', () => {
      done(-1)
    })
    sock.once('connect', () => {
      const jsonBytes = Buffer.from(JSON.stringify({ id: `pty_${Date.now()}`, op: 'list' }), 'utf8')
      const tagged = Buffer.allocUnsafe(1 + jsonBytes.byteLength)
      tagged[0] = 0x01
      jsonBytes.copy(tagged, 1)
      sock.write(encodeLengthPrefixed(tagged))
    })
    sock.on('data', (chunk: Buffer) => {
      try {
        const frames = decoder.push(chunk)
        const first = frames[0]
        if (first === undefined || first[0] !== 0x01) return
        const parsed = JSON.parse(Buffer.from(first.subarray(1)).toString('utf8')) as {
          readonly ok?: boolean
          readonly result?: { readonly sessions?: readonly unknown[] }
        }
        done(parsed.ok === true ? (parsed.result?.sessions?.length ?? 0) : -1)
      } catch (_err) {
        done(-1)
      }
    })
  })
}

async function performPairingHandshake(options: {
  readonly wsUrl: string
  readonly identity: StoredIdentity
  readonly hubId: string
  readonly hubEd25519PubHex: string
  readonly hubNoisePubHex: string
  readonly tokenId: string
  readonly credentialSecret: string
  readonly label?: string
  readonly tags: readonly string[]
  readonly destroyEpoch?: number
}): Promise<{ readonly ack: AuthAckFrame; readonly sas: DerivedPairingSas }> {
  const initiator = createNoiseNKInitiator({ responderStaticPubHex: options.hubNoisePubHex })
  const carrierId = `car_${randomBytes(6).toString('hex')}`
  const platform = process.platform === 'darwin' || process.platform === 'linux' || process.platform === 'win32'
    ? process.platform
    : 'linux'
  const arch = process.arch === 'arm64' ? 'arm64' : 'x64'
  const capabilities: MachineCapabilities = {
    executionTiers: ['exec', 'runner'],
    sandbox: platform === 'darwin' ? 'seatbelt' : platform === 'linux' ? 'bwrap_landlock' : 'windows_acl',
    detectedAcpEngines: [],
    hasDesktopGui: platform === 'darwin',
    supportsDetachedPtyV10: true,
    supportsLocalPtc: true,
  }

  return new Promise<{ readonly ack: AuthAckFrame; readonly sas: DerivedPairingSas }>((resolvePromise, rejectPromise) => {
    const ws = new WebSocket(options.wsUrl)
    let session: NoiseTransportSession | undefined
    let handshakeHashHex = ''
    let settled = false

    const fail = (err: Error): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      ws.terminate()
      rejectPromise(err)
    }
    const timer = setTimeout(() => {
      fail(new Error(`Timed out completing Noise_NK pairing handshake with ${options.wsUrl}.`))
    }, 15_000)
    timer.unref()

    ws.once('error', (err) => {
      fail(err instanceof Error ? err : new Error(String(err)))
    })
    ws.once('close', (code, reasonBuf) => {
      if (!settled) {
        fail(new Error(`Hub closed WebSocket during pairing (code=${code}: ${reasonBuf.toString('utf8')}).`))
      }
    })
    ws.once('open', () => {
      try {
        ws.send(initiator.writeMessage1())
      } catch (err: unknown) {
        fail(err instanceof Error ? err : new Error(String(err)))
      }
    })

    ws.on('message', (rawData: WebSocket.RawData) => {
      const bytes = Buffer.isBuffer(rawData)
        ? rawData
        : Array.isArray(rawData)
          ? Buffer.concat(rawData)
          : Buffer.from(rawData)
      if (session === undefined) {
        try {
          const done = initiator.readMessage2(bytes)
          session = done.session
          handshakeHashHex = done.handshakeHashHex
          const claimNonce = randomBytes(16).toString('base64url')
          const claimMac = computeClaimMac(options.credentialSecret, {
            tokenId: options.tokenId,
            machineId: options.identity.machineId,
            daemonPubHex: options.identity.ed25519PubHex,
            nonce: claimNonce,
          })
          const proofSig = signAuthHelloProof(options.identity.ed25519PrivateKeyPem, {
            handshakeHashHex,
            machineId: options.identity.machineId,
            carrierEpoch: 1,
          })
          const hello: AuthHelloFrame = {
            type: 'auth_hello',
            machineId: options.identity.machineId,
            daemonEd25519PubHex: options.identity.ed25519PubHex,
            daemonNoiseStaticPubHex: options.identity.noisePubHex,
            carrierEpoch: 1,
            mode: 'pair',
            tokenId: options.tokenId,
            claimMac,
            claimNonce,
            credentialSecret: options.credentialSecret,
            carrierId,
            capabilities,
            profile: {
              hostname: hostname(),
              platform,
              arch,
              daemonVersion: DAEMON_VERSION,
              protocolVersion: 1,
              ...(options.label !== undefined ? { label: options.label } : {}),
              tags: options.tags,
            },
            ...(options.destroyEpoch !== undefined ? { destroyEpoch: options.destroyEpoch } : {}),
            proofSig,
          }
          ws.send(session.encrypt(encodeWireFrame(hello)))
        } catch (err: unknown) {
          fail(err instanceof Error ? err : new Error(String(err)))
        }
        return
      }

      try {
        const frame = decodeWireFrame(session.decrypt(bytes))
        if (frame.type !== 'auth_ack') {
          fail(new Error(`Expected auth_ack, got ${frame.type}.`))
          return
        }
        if (!frame.ok) {
          fail(new Error(`Hub rejected pairing (${frame.errorCode ?? 'AUTH_FAILED'}): ${frame.errorMessage ?? 'unknown'}`))
          return
        }
        if (frame.hubId !== options.hubId || frame.hubEd25519PubHex.toLowerCase() !== options.hubEd25519PubHex.toLowerCase()) {
          fail(new Error('Hub identity or Ed25519 public key did not match signed pairing token pin.'))
          return
        }
        const okProof = verifyAuthAckProof(
          options.hubEd25519PubHex,
          { handshakeHashHex, machineId: frame.machineId, hubId: frame.hubId, carrierEpoch: frame.carrierEpoch },
          frame.hubProofSig,
        )
        if (!okProof) {
          fail(new Error('Hub auth_ack Ed25519 proof signature is invalid.'))
          return
        }
        const sas = derivePairingSas({
          hubId: frame.hubId,
          tokenId: options.tokenId,
          machineId: frame.machineId,
          daemonPubHex: options.identity.ed25519PubHex,
          noiseHandshakeHashHex: handshakeHashHex,
        })
        if (frame.sasShortCode !== undefined && frame.sasShortCode !== sas.shortCode) {
          fail(new Error(`SAS mismatch: local=${sas.shortCode} vs hub=${frame.sasShortCode}.`))
          return
        }
        settled = true
        clearTimeout(timer)
        ws.close(1000, 'pairing_complete')
        resolvePromise({ ack: frame, sas })
      } catch (err: unknown) {
        fail(err instanceof Error ? err : new Error(String(err)))
      }
    })
  })
}

async function handleJoinCommand(args: readonly string[], profileDir: string, jsonOutput: boolean): Promise<number> {
  if (hasRawSecretInArgs(args)) {
    stderr.write(
      'error: refusing pairing token passed on CLI arguments to avoid shell history / ps argv leaks.\n'
      + 'Use `dsh daemon join --stdin-token` (stdin pipe) or set `DSH_JOIN_TOKEN` for ephemeral sandboxes.\n',
    )
    return 2
  }

  let rawToken = ''
  if (hasFlag(args, ['--stdin-token'])) {
    rawToken = await readStdinToken()
  } else {
    const envVal = process.env[PAIRING_TOKEN_ENV_VAR]
    if (envVal !== undefined && envVal.trim().length > 0) {
      rawToken = envVal.trim()
      Reflect.deleteProperty(process.env, PAIRING_TOKEN_ENV_VAR)
    } else {
      stderr.write(
        'error: missing pairing token. Provide `--stdin-token` (pipe token to stdin) or set `DSH_JOIN_TOKEN`.\n',
      )
      return 2
    }
  }

  const allowLoopback = hasFlag(args, ['--allow-loopback'])
  const originOptions = { allowLoopback, allowTailscale: true, allowPrivateLan: true }
  const expectedHubPub = getFlagValue(args, ['--hub-pub'])

  // Mandatory offline Ed25519 + expiry + SSRF verification BEFORE touching the network.
  const verified = parseAndVerifyPairingTokenOffline(rawToken, expectedHubPub, { originOptions })
  if (!verified.ok) {
    stderr.write(`error: offline pairing token verification failed (${verified.reason}): ${verified.message}\n`)
    return 1
  }

  const preallocatedMachineId = verified.payload.kind === 'ephemeral'
    ? verified.payload.preallocatedMachineId
    : undefined
  const identity = await loadOrCreateIdentity(profileDir, preallocatedMachineId)
  const credentialSecret = verified.credentialSecret ?? verified.payload.credentialSecret
  if (credentialSecret === undefined || credentialSecret.length === 0) {
    stderr.write('error: verified pairing token is missing credential secret material.\n')
    return 1
  }

  const label = getFlagValue(args, ['--name']) ?? verified.payload.suggestedName
  const tagsRaw = getFlagValue(args, ['--tags'])
  const tags = tagsRaw !== undefined
    ? tagsRaw.split(',').map(t => t.trim()).filter(t => t.length > 0)
    : verified.payload.defaultTags
  const destroyEpoch = verified.payload.kind === 'ephemeral' ? verified.payload.destroyEpoch : undefined

  const parsedOrigin = assertSafeHubOrigin(verified.hubOrigin, originOptions)
  const wsProto = parsedOrigin.protocol === 'http:' ? 'ws:' : 'wss:'
  const wsUrl = `${wsProto}//${parsedOrigin.host}${DAEMON_WS_PATH}`

  const { ack, sas } = await performPairingHandshake({
    wsUrl,
    identity,
    hubId: verified.payload.hubId,
    hubEd25519PubHex: verified.hubEd25519PubHex,
    hubNoisePubHex: verified.hubNoiseStaticPubHex,
    tokenId: verified.payload.tokenId,
    credentialSecret,
    ...(label !== undefined ? { label } : {}),
    tags,
    ...(destroyEpoch !== undefined ? { destroyEpoch } : {}),
  })

  const autoYes = hasFlag(args, ['--yes', '-y'])
  if (verified.payload.requireTerminalFingerprintConfirm && !autoYes && stdin.isTTY) {
    stdout.write(`Cloud Hub:       ${verified.hubOrigin} (${verified.payload.hubId})\n`)
    stdout.write(`SAS Short Code:  ${sas.shortCode}\n`)
    stdout.write(`Full SHA-256:    ${sas.fullSha256Hex}\n`)
    const rl = createInterface({ input: stdin, output: stdout })
    try {
      const answer = await rl.question('Confirm this SAS matches your Cloud Hub Web UI [y/N]: ')
      if (answer.trim().toLowerCase() !== 'y' && answer.trim().toLowerCase() !== 'yes') {
        stderr.write('Pairing cancelled by operator.\n')
        return 1
      }
    } finally {
      rl.close()
    }
  }

  const hubPin: StoredHubPin = {
    v: 1,
    machineId: identity.machineId,
    hubId: verified.payload.hubId,
    hubUrl: verified.hubOrigin,
    hubEd25519PubHex: verified.hubEd25519PubHex,
    hubNoisePubHex: verified.hubNoiseStaticPubHex,
    credentialSecret,
    carrierEpoch: ack.carrierEpoch,
    mode: verified.payload.kind,
    pairedAtMs: Date.now(),
    ...(label !== undefined ? { label } : {}),
    tags,
    ...(destroyEpoch !== undefined ? { destroyEpoch } : {}),
  }
  const hubPinPath = join(profileDir, 'hub-pin.json')
  await publishOwnedFileAtomic(hubPinPath, `${JSON.stringify(hubPin, null, 2)}\n`, 0o600)

  const hubSasState = verified.payload.requireTerminalFingerprintConfirm ? 'SAS_PENDING' as const : 'confirmed' as const
  if (jsonOutput) {
    stdout.write(`${JSON.stringify({
      ok: true,
      machineId: identity.machineId,
      hubId: hubPin.hubId,
      hubUrl: hubPin.hubUrl,
      mode: hubPin.mode,
      sasState: hubSasState,
      ...(hubSasState === 'SAS_PENDING'
        ? { hubConfirmation: 'Confirm the 64-bit 4x4 hex SAS in Cloud Hub → Machines before this machine can attach. Local --yes does not confirm the Hub.' }
        : {}),
      sas,
      hubPinPath,
    }, null, 2)}\n`)
  } else {
    stdout.write(`Paired machine ${identity.machineId} with ${hubPin.hubUrl} (${hubPin.hubId})\n`)
    stdout.write(`  SAS Short Code: ${sas.shortCode}\n`)
    stdout.write(`  Full SHA-256:   ${sas.fullSha256Hex}\n`)
    stdout.write(`  Pinned State:   ${hubPinPath} (0600)\n`)
    if (hubSasState === 'SAS_PENDING') {
      stdout.write('Hub status: SAS_PENDING\n')
      stdout.write(`  SAS Short Code: ${sas.shortCode} (64-bit 4x4 hex)\n`)
      stdout.write('  Confirm this exact code in Cloud Hub → Machines.\n')
      stdout.write('  Local --yes does not confirm the Hub. Until you confirm, the machine cannot run Hub work.\n')
    }
  }
  return 0
}

function renderServiceUnit(profileDir: string): {
  readonly manager: 'launchctl_bootstrap_gui' | 'systemd_user'
  readonly label: string
  readonly unitPath: string
  readonly content: string
} {
  const short12 = sha256Hex(profileDir).slice(0, 12)
  const dshd = resolveDshdInvocation()
  const argv = [dshd.command, ...dshd.prefixArgs, 'run', '--profile-dir', profileDir]
  const home = homedir()

  if (process.platform === 'darwin') {
    const label = `me.dsh.dshd.${short12}`
    const unitPath = join(home, 'Library', 'LaunchAgents', `${label}.plist`)
    const xmlEscape = (val: string): string => val
      .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;').replaceAll("'", '&apos;')
    const content = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
      '<plist version="1.0">',
      '<dict>',
      '  <key>Label</key>',
      `  <string>${xmlEscape(label)}</string>`,
      '  <key>ProgramArguments</key>',
      '  <array>',
      ...argv.map(arg => `    <string>${xmlEscape(arg)}</string>`),
      '  </array>',
      '  <key>EnvironmentVariables</key>',
      '  <dict>',
      '    <key>DSH_DAEMON_HOME</key>',
      `    <string>${xmlEscape(profileDir)}</string>`,
      '  </dict>',
      '  <key>RunAtLoad</key>',
      '  <true/>',
      '  <key>KeepAlive</key>',
      '  <dict><key>SuccessfulExit</key><false/></dict>',
      '  <key>ThrottleInterval</key>',
      '  <integer>10</integer>',
      '  <key>StandardOutPath</key>',
      '  <string>/dev/null</string>',
      '  <key>StandardErrorPath</key>',
      '  <string>/dev/null</string>',
      '</dict>',
      '</plist>',
      '',
    ].join('\n')
    return { manager: 'launchctl_bootstrap_gui', label, unitPath, content }
  }

  const label = `dshd-${short12}.service`
  const unitPath = join(home, '.config', 'systemd', 'user', label)
  const quote = (val: string): string => `"${val.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`
  const content = [
    '[Unit]',
    `Description=DeepSeek Harness Daemon (${short12})`,
    'After=network-online.target',
    'Wants=network-online.target',
    '',
    '[Service]',
    'Type=simple',
    `ExecStart=${argv.map(quote).join(' ')}`,
    `Environment=DSH_DAEMON_HOME=${quote(profileDir)}`,
    `Environment=MALLOC_ARENA_MAX=${DAEMON_GLIBC_MALLOC_ARENA_MAX}`,
    'Restart=on-failure',
    'RestartSec=10',
    '',
    '[Install]',
    'WantedBy=default.target',
    '',
  ].join('\n')
  return { manager: 'systemd_user', label, unitPath, content }
}

async function handleDoctorCommand(profileDir: string, jsonOutput: boolean): Promise<number> {
  const checks: DaemonDoctorCheck[] = []
  const identityPath = join(profileDir, 'identity.json')
  const hubPinPath = join(profileDir, 'hub-pin.json')
  const ptySocketPath = join(profileDir, 'pty', 'pty-v10.sock')
  const logsDir = join(profileDir, 'logs')

  try {
    const dirStat = await stat(profileDir)
    const ok = (dirStat.mode & 0o077) === 0
    checks.push({
      id: 'profile.permissions',
      status: ok ? 'ok' : 'fail',
      message: `Profile directory ${profileDir} mode 0${(dirStat.mode & 0o777).toString(8)}.`,
      ...(ok ? {} : { remediation: `chmod 700 "${profileDir}"` }),
    })
  } catch (_err) {
    checks.push({
      id: 'profile.permissions',
      status: 'warn',
      message: `Profile directory ${profileDir} not initialized yet.`,
    })
  }

  const identity = await loadJsonIfExists<StoredIdentity>(identityPath).catch(() => null)
  if (identity === null) {
    checks.push({ id: 'identity.integrity', status: 'warn', message: 'identity.json not created yet.' })
  } else {
    try {
      ed25519PublicKeyFromHex(identity.ed25519PubHex)
      x25519PublicKeyFromHex(identity.noisePubHex)
      if (!isValidMachineId(identity.machineId)) throw new Error('invalid machineId')
      const fStat = await stat(identityPath)
      const permsOk = (fStat.mode & 0o077) === 0
      checks.push({
        id: 'identity.integrity',
        status: permsOk ? 'ok' : 'fail',
        message: `Identity ${identity.machineId} valid (mode 0${(fStat.mode & 0o777).toString(8)}).`,
      })
    } catch (err: unknown) {
      checks.push({
        id: 'identity.integrity',
        status: 'fail',
        message: `Identity invalid: ${err instanceof Error ? err.message : String(err)}`,
      })
    }
  }

  const pin = await loadJsonIfExists<StoredHubPin>(hubPinPath).catch(() => null)
  if (pin === null) {
    checks.push({ id: 'hub_pin.integrity', status: 'warn', message: 'Unpaired (hub-pin.json missing).' })
  } else {
    const keysOk = isValidHubId(pin.hubId) && isValidSha256Hex(pin.hubEd25519PubHex) && isValidSha256Hex(pin.hubNoisePubHex)
    checks.push({
      id: 'hub_pin.integrity',
      status: keysOk && pin.revoked !== true ? 'ok' : 'fail',
      message: pin.revoked === true
        ? `Pairing to ${pin.hubUrl} is revoked.`
        : `Pinned to ${pin.hubUrl} (${pin.hubId}).`,
    })
  }

  const ptyCount = await queryPtyList(ptySocketPath)
  checks.push({
    id: 'pty.socket',
    status: ptyCount >= 0 ? 'ok' : 'warn',
    message: ptyCount >= 0
      ? `dshd-pty v10 socket reachable (${ptyCount} active session(s)).`
      : 'dshd-pty v10 socket not currently running.',
  })

  const tsAddrs = detectTailscaleAddresses()
  checks.push({
    id: 'network.tailscale',
    status: tsAddrs.length > 0 ? 'ok' : 'warn',
    message: tsAddrs.length > 0
      ? `Tailscale interfaces: ${tsAddrs.join(', ')}`
      : 'No Tailscale 100.64.0.0/10 interface detected.',
  })

  const logFiles = await readdir(logsDir).then(files => files.filter(f => LOG_FILE_RE.test(f))).catch(() => [])
  checks.push({
    id: 'logs.rotation',
    status: 'ok',
    message: `${logFiles.length} rotating log file(s) (${DAEMON_LOG_RETENTION_DAYS}-day retention).`,
  })

  let overall: DaemonDoctorReport['overall'] = 'ok'
  for (const check of checks) {
    if (check.status === 'fail') {
      overall = 'fail'
      break
    }
    if (check.status === 'warn') overall = 'warn'
  }
  const report: DaemonDoctorReport = { overall, checkedAtMs: Date.now(), checks }

  if (jsonOutput) {
    stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  } else {
    stdout.write(`dsh daemon doctor overall=${report.overall}\n`)
    for (const check of report.checks) {
      stdout.write(`  [${check.status.toUpperCase()}] ${check.id}: ${check.message}\n`)
    }
  }
  return overall === 'fail' ? 1 : 0
}

async function delegateToDshdBinary(subcommand: string, args: readonly string[]): Promise<number> {
  const spec = resolveDshdInvocation()
  return new Promise<number>((resolveExit) => {
    const child = spawn(spec.command, [...spec.prefixArgs, subcommand, ...args], {
      stdio: 'inherit',
      env: process.env,
    })
    child.once('error', (err) => {
      stderr.write(`dsh daemon: failed to launch dshd (${spec.command}): ${err.message}\n`)
      resolveExit(1)
    })
    child.once('exit', (code) => {
      resolveExit(code ?? 1)
    })
  })
}

/**
 * Execute `dsh daemon <subcommand> [options]`.
 * @param argv - Subcommand and option arguments following `dsh daemon`.
 * @returns Exit code (`0` on success, non-zero on error).
 */
export async function runDaemonCli(argv: readonly string[]): Promise<number> {
  const subcommand = argv[0]
  if (subcommand === undefined || subcommand === '-h' || subcommand === '--help') {
    printDaemonUsage()
    return 0
  }
  const rest = argv.slice(1)
  if (hasFlag(rest, ['-h', '--help'])) {
    printDaemonUsage()
    return 0
  }

  const profileDir = resolveProfileDir(getFlagValue(rest, ['--profile-dir', '--data-dir']))
  const jsonOutput = hasFlag(rest, ['--json'])

  try {
    switch (subcommand) {
      case 'join':
        return await handleJoinCommand(rest, profileDir, jsonOutput)

      case 'install': {
        if (hasRawSecretInArgs(rest)) {
          stderr.write(
            'error: refusing raw pairing token in `dsh daemon install` arguments.\n'
            + 'Install the service first, then pipe your token to `dsh daemon join --stdin-token`.\n',
          )
          return 2
        }
        const unit = renderServiceUnit(profileDir)
        await publishOwnedFileAtomic(unit.unitPath, unit.content, 0o600, true)
        const dryRun = hasFlag(rest, ['--dry-run'])
        if (!dryRun) {
          if (unit.manager === 'launchctl_bootstrap_gui') {
            const uid = typeof process.getuid === 'function' ? process.getuid() : 501
            const domain = `gui/${uid}`
            await execFileAsync('launchctl', ['bootout', `${domain}/${unit.label}`]).catch(() => undefined)
            await execFileAsync('launchctl', ['bootstrap', domain, unit.unitPath])
          } else {
            await execFileAsync('systemctl', ['--user', 'daemon-reload'])
            await execFileAsync('systemctl', ['--user', 'enable', '--now', unit.label])
            if (hasFlag(rest, ['--linger'])) {
              await execFileAsync('loginctl', ['enable-linger', userInfo().username]).catch(() => undefined)
            }
          }
        }
        stdout.write(`Installed ${unit.manager} service "${unit.label}" (${unit.unitPath})\n`)
        return 0
      }

      case 'start':
      case 'stop':
      case 'restart': {
        const unit = renderServiceUnit(profileDir)
        const dryRun = hasFlag(rest, ['--dry-run'])
        if (!dryRun) {
          if (unit.manager === 'launchctl_bootstrap_gui') {
            const uid = typeof process.getuid === 'function' ? process.getuid() : 501
            const domain = `gui/${uid}`
            const target = `${domain}/${unit.label}`
            if (subcommand === 'start') {
              await execFileAsync('launchctl', ['bootstrap', domain, unit.unitPath]).catch(() => undefined)
              await execFileAsync('launchctl', ['kickstart', target])
            } else if (subcommand === 'stop') {
              await execFileAsync('launchctl', ['bootout', target]).catch(() => undefined)
            } else {
              await execFileAsync('launchctl', ['kickstart', '-k', target])
            }
          } else {
            await execFileAsync('systemctl', ['--user', subcommand, unit.label])
          }
        }
        stdout.write(`Executed daemon ${subcommand} for ${unit.label}\n`)
        return 0
      }

      case 'status': {
        const identity = await loadJsonIfExists<StoredIdentity>(join(profileDir, 'identity.json')).catch(() => null)
        const hubPin = await loadJsonIfExists<StoredHubPin>(join(profileDir, 'hub-pin.json')).catch(() => null)
        const live = await queryUnixJsonIpc(join(profileDir, 'dshd.sock'), { op: 'status' })
        const ptyCount = await queryPtyList(join(profileDir, 'pty', 'pty-v10.sock'))
        const payload = {
          running: live !== null,
          version: DAEMON_VERSION,
          profileDir,
          machineId: identity?.machineId ?? null,
          paired: hubPin !== null,
          revoked: hubPin?.revoked === true,
          hubId: hubPin?.hubId ?? null,
          hubUrl: hubPin?.hubUrl ?? null,
          tailscaleInterfaces: detectTailscaleAddresses(),
          activePtySessions: Math.max(0, ptyCount),
          ...(live !== null ? { live } : {}),
        }
        if (jsonOutput) {
          stdout.write(`${JSON.stringify(payload, null, 2)}\n`)
        } else {
          const state = hubPin === null ? 'unpaired' : (hubPin.revoked === true ? 'revoked' : 'paired')
          stdout.write(`dsh daemon ${DAEMON_VERSION} (${live !== null ? 'running' : 'stopped'})\n`)
          stdout.write(`  Profile:  ${profileDir}\n`)
          stdout.write(`  State:    ${state}\n`)
          stdout.write(`  Machine:  ${identity?.machineId ?? 'uninitialized'}\n`)
          stdout.write(`  Hub:      ${hubPin !== null ? `${hubPin.hubUrl} (${hubPin.hubId})` : 'none'}\n`)
          stdout.write(`  PTY Pool: ${ptyCount >= 0 ? `${ptyCount} active session(s)` : 'offline'}\n`)
        }
        return 0
      }

      case 'logs': {
        const linesRaw = getFlagValue(rest, ['--lines', '-n'])
        const limit = Math.max(1, linesRaw !== undefined ? Number.parseInt(linesRaw, 10) : 100)
        const component = getFlagValue(rest, ['--component'])
        const logsDir = join(profileDir, 'logs')
        const files = await readdir(logsDir).then(list => list.filter(f => LOG_FILE_RE.test(f)).sort()).catch(() => [])
        const collected: string[] = []
        for (let idx = files.length - 1; idx >= 0 && collected.length < limit; idx -= 1) {
          const fileName = files[idx]
          if (fileName === undefined) continue
          const raw = await readFile(join(logsDir, fileName), 'utf8').catch(() => '')
          const fileLines = raw.split('\n').filter(line => line.trim().length > 0)
          for (let j = fileLines.length - 1; j >= 0 && collected.length < limit; j -= 1) {
            const line = fileLines[j]
            if (line === undefined) continue
            if (component !== undefined) {
              try {
                const parsed = JSON.parse(line) as { readonly component?: unknown }
                if (parsed.component !== component) continue
              } catch (_err) {
                continue
              }
            }
            collected.push(line)
          }
        }
        collected.reverse()
        for (const line of collected) stdout.write(`${line}\n`)
        return 0
      }

      case 'upgrade': {
        const manifestPath = getFlagValue(rest, ['--manifest'])
        const capsulePath = getFlagValue(rest, ['--capsule'])
        const signerPub = getFlagValue(rest, ['--signer-pub'])
        if (manifestPath === undefined || capsulePath === undefined) {
          stderr.write('Usage: dsh daemon upgrade --manifest <manifest.json> --capsule <artifact> [--signer-pub <hex>]\n')
          return 2
        }
        const manifest = JSON.parse(await readFile(manifestPath, 'utf8')) as DaemonCapsuleManifest
        const elig = evaluateCapsuleUpgradeEligibility(DAEMON_VERSION, manifest)
        if (!elig.allowed) {
          stderr.write(`error: capsule upgrade rejected (${elig.reason}).\n`)
          return 1
        }
        const signerHex = ed25519PublicKeyB64ToHex(manifest.releaseSignerPubB64)
        if (signerPub !== undefined && signerHex.toLowerCase() !== signerPub.toLowerCase()) {
          stderr.write('error: capsule manifest signer key does not match --signer-pub.\n')
          return 1
        }
        const { releaseSignatureB64Url: _sig, ...signable } = manifest
        if (!ed25519Verify(signerHex, canonicalJson(signable), manifest.releaseSignatureB64Url)) {
          stderr.write('error: capsule manifest Ed25519 signature verification failed.\n')
          return 1
        }
        const artifactBytes = await readFile(capsulePath)
        const actualSha = sha256Hex(artifactBytes)
        if (artifactBytes.byteLength !== manifest.capsuleSizeBytes || actualSha !== manifest.capsuleSha256Hex.toLowerCase()) {
          stderr.write('error: capsule artifact SHA-256 or byte-size verification failed.\n')
          return 1
        }
        stdout.write(`Verified signed capsule ${manifest.version} (sha256=${actualSha}).\n`)
        return 0
      }

      case 'unpair': {
        await queryUnixJsonIpc(join(profileDir, 'dshd.sock'), { op: 'graceful_stop', reason: 'unpair' })
        await unlink(join(profileDir, 'hub-pin.json')).catch((err: unknown) => {
          if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
        })
        if (hasFlag(rest, ['--purge-state'])) {
          await unlink(join(profileDir, 'identity.json')).catch((err: unknown) => {
            if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
          })
        }
        stdout.write(`Unpaired daemon profile under ${profileDir} (workspace repositories untouched).\n`)
        return 0
      }

      case 'doctor':
        return await handleDoctorCommand(profileDir, jsonOutput)

      case 'run':
      case 'attach':
        return await delegateToDshdBinary(subcommand, rest)

      default:
        stderr.write(`dsh daemon: unknown subcommand "${subcommand}". Run "dsh daemon --help" for usage.\n`)
        return 2
    }
  } catch (error: unknown) {
    stderr.write(`dsh daemon error: ${error instanceof Error ? error.message : String(error)}\n`)
    return 1
  }
}
