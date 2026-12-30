/**
 * Modular live End-to-End verification harness for the DSH Cloud Hub + `dshd` daemon stack.
 *
 * Spawns REAL Cloud Hub HTTP/WSS brokers, REAL CLI pairing subprocesses, REAL `dshd-core`
 * daemon processes, and REAL detached `dshd-pty` v10 process pools over encrypted
 * `Noise_NK_25519_ChaChaPoly_SHA256` + Ed25519 mutual-pinned WebSockets (zero mocks).
 *
 * Usage:
 *   node --import tsx/esm scripts/verify-cloud-hub-e2e.ts [--only e2e1,e2e2,e2e3] [--list]
 *
 * Extensibility:
 *   Register future Phase 2-5 scenarios (`e2e4a`, `e2e4b`, `e2e5`, `e2e6`, `e2e7`, `chaos`)
 *   via {@link registerScenario} into {@link SCENARIO_REGISTRY}.
 *
 * @module scripts/verify-cloud-hub-e2e
 */

import { execFile, spawn, type ChildProcess } from 'node:child_process'
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto'
import { existsSync } from 'node:fs'
import { mkdir, mkdtemp, readdir, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises'
import { createConnection } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { performance } from 'node:perf_hooks'
import { stderr, stdout } from 'node:process'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { MessageChannel, type MessagePort } from 'node:worker_threads'
import { Context } from '@deepseek-ai/cordis'
import { brandString } from '@deepseek-ai/dsh-brand'
import type { ToolCallId } from '@deepseek-ai/dsh-llm'
import WebSocket from 'ws'
import {
  computeClaimMac,
  computeReconnectDelayMs,
  createNoiseNKInitiator,
  createNoiseNKResponder,
  DAEMON_WS_CLOSE_CODES,
  decodeWireFrame,
  DEFAULT_SCRUBBED_MEMORY_ENV_KEYS,
  deriveStatelessRelayRouteAuth,
  ed25519PublicKeyHexToB64,
  ed25519Sign,
  encodeWireFrame,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  isValidMachineId,
  PAIRING_TOKEN_PREFIXES,
  parseAndVerifyPairingTokenOffline,
  parseLeaseEpoch,
  RECONNECT_BACKOFF_MAX_MS,
  RECONNECT_BACKOFF_MIN_MS,
  RECONNECT_JITTER_MAX_FACTOR,
  RECONNECT_JITTER_MIN_FACTOR,
  sha256Hex,
  signAuthHelloProof,
  type AuthAckFrame,
  type AuthHelloFrame,
  type DaemonCapsuleManifest,
  type Ed25519SignatureB64Url,
  type ExecutionWorldRpcRequest,
  type MachineId,
  type PingFrame,
  type PongFrame,
  type RemoteDshFsRequest,
  type StepCredentialLease,
  type WalAppendFrame,
  type WritableDshFsUri,
} from '@deepseek-ai/dsh-daemon-protocol'
import {
  DaemonRegistryError,
  DshFsHostService,
  SessionLifecycleHostService,
  STALE_EPOCH_CLOSE_CODE,
  startStandaloneBroker,
  type StandaloneBrokerHandle,
} from '@deepseek-ai/dsh-daemon-registry'
import {
  AuthEpochController,
  buildPasskeyLoginOptions,
  buildPasskeyRegistrationOptions,
  COSE_ALG_ES256,
  PasskeyChallengeStore,
  SessionStore,
  verifyPasskeyAssertion,
  verifyPasskeyRegistration,
  WEBAUTHN_FLAGS,
} from '@deepseek-ai/dsh-host-authentication-session/core'
import * as ClientPreferences from '@deepseek-ai/dsh-host-client-preferences'
import WebServer, { type WebRoute } from '@deepseek-ai/dsh-host-webserver'
import Storage from '@deepseek-ai/dsh-storage'
import * as StorageDomain from '@deepseek-ai/dsh-storage-domain'
import * as StorageSqlite from '@deepseek-ai/dsh-storage-sqlite'
import PersistedSessionDataService from '@deepseek-ai/dsh-session-data-persisted'
import SessionProjectionRegistry from '@deepseek-ai/dsh-session-projection'
import SystemPrompt from '@deepseek-ai/dsh-system-prompt'
import * as NativeToolRegistryPlugin from '@deepseek-ai/dsh-tool-registry-native'
import ToolsService, { defineTool } from '@deepseek-ai/dsh-tools'
import {
  createDirectAttachBridge,
  decodePtyV10Frame,
  encodeLengthPrefixed,
  encodePtyV10Frame,
  hashPtySessionId,
  LengthPrefixedFrameDecoder,
  LOCAL_IPC_TAG_PTY_V10,
  PTY_V10_FRAME_KINDS,
  verifyDirectAttachTicketLocal,
  verifyLocalSocketPermissions,
  type DirectAttachBridge,
  type DirectAttachTicket,
} from '../apps/desktop/src/direct-attach-worker.ts'
import {
  buildCapsuleManifestSigningPayload,
  DaemonWatchdog,
  DSHD_VERSION,
  loadHubPin,
  loadIdentity,
  PtyClient,
  publishOwnedFile,
  queryLocalDaemonIpc,
  resolveProfileDir,
  resolveProfilePaths,
  RotatingLogger,
  verifyCapsuleManifestAndArtifact,
} from '../apps/dshd/src/index.ts'
import {
  DEFAULT_OOM_EVICTION_CLOSE_CODE,
  startRelayServer,
} from '../apps/dsh-relay/src/index.ts'
import {
  EphemeralSandboxManager,
  LocalProcessSandboxAdapter,
  type SandboxDaemonRegistryBackend,
  type SandboxLifecycleState,
} from '../packages/host/sandbox-provider/src/index.ts'
import {
  createDefaultNmemEnvScrub,
  scrubAndInjectMemoryEnv,
  SessionLeaseManager,
  startLlmLeaseProxyServer,
} from '../packages/host/session-lease/src/index.ts'

const execFileAsync = promisify(execFile)

const REPO_ROOT = resolve(import.meta.dirname, '..')
const CLI_BIN_PATH = join(REPO_ROOT, 'apps/cli/src/bin.ts')
const DSHD_BIN_PATH = join(REPO_ROOT, 'apps/dshd/src/bin.ts')
const SAS_SHORT_CODE_RE = /^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/u
const GIT_SHA_RE = /^[0-9a-f]{40}$/u

/** Well-known scenario identifiers across Cloud Hub E2E phases. */
export type KnownCloudHubE2eScenarioId =
  | 'e2e1'
  | 'e2e2'
  | 'e2e3'
  | 'e2e4a'
  | 'e2e4b'
  | 'e2e5'
  | 'e2e6'
  | 'e2e7'
  | 'chaos'

/** Recorded assertion evidence emitted into the structured JSON summary. */
export interface ScenarioAssertion {
  /** Concise assertion identifier. */
  readonly name: string
  /** Always `true` for recorded assertions; failures throw immediately. */
  readonly passed: true
  /** Optional structured evidence attached to this assertion. */
  readonly detail?: Readonly<Record<string, unknown>>
}

/** Per-scenario execution context with centralized resource ownership and assertion recording. */
export interface ScenarioContext {
  /** Absolute repository root derived from `import.meta.dirname`. */
  readonly repoRoot: string
  /** Optional resolved `dsh-plugins` checkout directory supplied via `--plugins-dir` or `DSH_PLUGINS_DIR`. */
  readonly pluginsDir?: string
  /** Scoped resource tracker torn down deterministically in `finally`. */
  readonly resources: HarnessResourceTracker
  /** Record a passing assertion with optional structured evidence. */
  assert(condition: boolean, name: string, detail?: Readonly<Record<string, unknown>>): void
  /** Record a passing assertion after verifying it explicitly. */
  record(name: string, detail?: Readonly<Record<string, unknown>>): void
}

/** Definition of one pluggable E2E scenario in {@link SCENARIO_REGISTRY}. */
export interface ScenarioDefinition {
  /** Unique CLI selector ID (e.g. `e2e1`, `e2e2`, `e2e3`, `e2e4a`, `chaos`). */
  readonly id: string
  /** Implementation phase tag (e.g. `phase-1`). */
  readonly phase: string
  /** Human-readable scenario summary. */
  readonly title: string
  /** Async scenario body returning structured telemetry for the final summary JSON. */
  readonly run: (ctx: ScenarioContext) => Promise<Readonly<Record<string, unknown>>>
}

/** Structured outcome emitted for one executed scenario. */
export interface ScenarioRunSummary {
  /** Scenario identifier. */
  readonly id: string
  /** Scenario title. */
  readonly title: string
  /** Whether all assertions and cleanup invariants passed. */
  readonly ok: boolean
  /** Elapsed scenario wall time in milliseconds (excluding post-run leak check). */
  readonly durationMs: number
  /** Recorded passing assertions. */
  readonly assertions: readonly ScenarioAssertion[]
  /** Scenario-specific telemetry (PIDs, SAS, epochs, timings, etc.). */
  readonly metrics: Readonly<Record<string, unknown>>
  /** Cleanup summary verifying zero leaked processes. */
  readonly cleanup: CleanupReport
  /** Error message when `ok === false`. */
  readonly error?: string
}

/** Teardown audit produced by {@link HarnessResourceTracker.cleanup}. */
export interface CleanupReport {
  /** All PIDs spawned or discovered during the scenario. */
  readonly trackedPids: readonly number[]
  /** PIDs confirmed terminated (`ESRCH`) at teardown completion. */
  readonly terminatedPids: readonly number[]
  /** PIDs still alive after teardown (must be empty). */
  readonly leakedPids: readonly number[]
  /** Count of temporary directories removed. */
  readonly removedTempDirs: number
}

interface TrackedProcessEntry {
  readonly label: string
  readonly pid: number
  readonly child?: ChildProcess
}

interface TrackedDetachedPtyEntry {
  readonly profileDir: string
  readonly hostPid?: number
  readonly childPids: Set<number>
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function sleep(ms: number): Promise<void> {
  return new Promise<void>((resolveSleep) => {
    setTimeout(resolveSleep, ms)
  })
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException).code
    return code === 'EPERM'
  }
}

async function waitForPidExit(pid: number, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (!isPidAlive(pid)) return true
    await sleep(40)
  }
  return !isPidAlive(pid)
}

async function terminatePid(pid: number, graceMs = 1_500): Promise<void> {
  if (!isPidAlive(pid)) return
  try {
    process.kill(pid, 'SIGTERM')
  } catch (_err) {
    return
  }
  if (await waitForPidExit(pid, graceMs)) return
  try {
    process.kill(pid, 'SIGKILL')
  } catch (_err) {
    return
  }
  await waitForPidExit(pid, 1_500)
}

function formatUnknownError(error: unknown): string {
  if (error instanceof Error) return error.message
  if (typeof error === 'string') return error
  if (typeof error === 'number' || typeof error === 'boolean') return String(error)
  try {
    return JSON.stringify(error)
  } catch (_err) {
    return 'unknown error'
  }
}

function isHubMachineOnline(hub: StandaloneBrokerHandle, machineId: MachineId): boolean {
  return hub.broker.getMachine(machineId)?.status === 'online'
}

function extractJoinSas(parsed: Record<string, unknown>): { readonly shortCode: string; readonly fullSha256: string } | null {
  const sasObj = isPlainRecord(parsed['sas']) ? parsed['sas'] : null
  if (sasObj !== null) {
    const shortCode = sasObj['shortCode']
    const fullSha256 = sasObj['fullSha256']
    if (typeof shortCode === 'string' && typeof fullSha256 === 'string') {
      return { shortCode, fullSha256 }
    }
  }
  const flatShort = parsed['sasShortCode']
  const flatSha = parsed['sasSha256']
  if (typeof flatShort === 'string' && typeof flatSha === 'string') {
    return { shortCode: flatShort, fullSha256: flatSha }
  }
  return null
}

async function waitUntil<T>(
  description: string,
  probe: () => Promise<T | null | undefined | false> | T | null | undefined | false,
  timeoutMs = 15_000,
  intervalMs = 50,
): Promise<T> {
  const deadline = Date.now() + timeoutMs
  let lastError: unknown
  while (Date.now() < deadline) {
    try {
      const value = await probe()
      if (value !== null && value !== undefined && value !== false) {
        return value
      }
    } catch (err: unknown) {
      lastError = err
    }
    await sleep(intervalMs)
  }
  const suffix = lastError !== undefined
    ? ` (last error: ${formatUnknownError(lastError)})`
    : ''
  throw new Error(`Timed out after ${String(timeoutMs)}ms waiting for ${description}${suffix}`)
}

/**
 * Deterministic resource tracker owning every temp directory, standalone broker,
 * WebSocket, child process, and detached `dshd-pty` host created during a scenario.
 */
export class HarnessResourceTracker {
  readonly #tempDirs: string[] = []
  readonly #brokers: StandaloneBrokerHandle[] = []
  readonly #sockets: WebSocket[] = []
  readonly #processes = new Map<number, TrackedProcessEntry>()
  readonly #detachedPtys = new Map<string, TrackedDetachedPtyEntry>()

  /**
   * Create and register an isolated temporary directory under `os.tmpdir()`.
   * @param prefix - Directory prefix for readability.
   * @returns Absolute temporary directory path.
   */
  async createTempDir(prefix: string): Promise<string> {
    const dir = await mkdtemp(join(tmpdir(), `dsh-e2e-${prefix}-`))
    this.#tempDirs.push(dir)
    return dir
  }

  /** Register a standalone Hub broker for automatic teardown. */
  trackBroker(handle: StandaloneBrokerHandle): void {
    this.#brokers.push(handle)
  }

  /** Register a raw WebSocket client for automatic termination. */
  trackWebSocket(ws: WebSocket): void {
    this.#sockets.push(ws)
  }

  /** Register a spawned child process or raw PID for leak verification and cleanup. */
  trackProcess(label: string, childOrPid: ChildProcess | number): void {
    if (typeof childOrPid === 'number') {
      if (Number.isInteger(childOrPid) && childOrPid > 0 && !this.#processes.has(childOrPid)) {
        this.#processes.set(childOrPid, { label, pid: childOrPid })
      }
      return
    }
    const pid = childOrPid.pid
    if (pid !== undefined && pid > 0) {
      this.#processes.set(pid, { label, pid, child: childOrPid })
    }
  }

  /**
   * Register a daemon profile directory that may own a detached `dshd-pty` host and PTY shells.
   * @param profileDir - Daemon profile directory.
   * @param hostPid - Optional known `dshd-pty` host PID.
   * @param childPid - Optional known PTY shell child PID.
   */
  trackDetachedPty(profileDir: string, hostPid?: number, childPid?: number): void {
    const existing = this.#detachedPtys.get(profileDir)
    const entry: TrackedDetachedPtyEntry = existing ?? {
      profileDir,
      ...(hostPid !== undefined ? { hostPid } : {}),
      childPids: new Set<number>(),
    }
    if (hostPid !== undefined && hostPid > 0) {
      this.#detachedPtys.set(profileDir, {
        profileDir: entry.profileDir,
        hostPid,
        childPids: entry.childPids,
      })
      this.trackProcess('dshd-pty', hostPid)
    } else if (existing === undefined) {
      this.#detachedPtys.set(profileDir, entry)
    }
    if (childPid !== undefined && childPid > 0) {
      entry.childPids.add(childPid)
      this.trackProcess('pty-shell', childPid)
    }
  }

  /**
   * Tear down all tracked sockets, brokers, child processes, detached `dshd-pty` hosts,
   * and temp directories, then verify that ZERO tracked PIDs remain alive.
   * @returns Structured {@link CleanupReport}.
   */
  async cleanup(): Promise<CleanupReport> {
    // 1. Close raw test WebSockets.
    for (const ws of this.#sockets) {
      try {
        if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
          ws.terminate()
        }
      } catch (_err) {
        // Ignore already-closed sockets.
      }
    }
    this.#sockets.length = 0

    // 2. Shut down detached dshd-pty hosts cleanly (and record any PID from pty-v10.pid).
    for (const entry of this.#detachedPtys.values()) {
      const paths = resolveProfilePaths(entry.profileDir)
      if (existsSync(paths.ptyPidPath)) {
        try {
          const parsed: unknown = JSON.parse(await readFile(paths.ptyPidPath, 'utf8'))
          if (isPlainRecord(parsed) && typeof parsed['pid'] === 'number') {
            this.trackProcess('dshd-pty', parsed['pid'])
          }
        } catch (_err) {
          // Best-effort PID discovery before cleanup.
        }
      }

      if (existsSync(paths.ptySocketPath)) {
        const client = new PtyClient({ profileDir: entry.profileDir, autoSpawn: false })
        try {
          await client.shutdownHost()
        } catch (_err) {
          client.close()
        }
      }

      for (const childPid of entry.childPids) {
        await terminatePid(childPid, 1_000)
      }
      if (entry.hostPid !== undefined) {
        await terminatePid(entry.hostPid, 1_500)
      }
    }

    // 3. Terminate every remaining tracked child/daemon process.
    for (const proc of [...this.#processes.values()].reverse()) {
      await terminatePid(proc.pid, 1_500)
    }

    // 4. Close standalone Hub HTTP/WSS brokers.
    for (const broker of [...this.#brokers].reverse()) {
      try {
        await broker.close()
      } catch (_err) {
        // Best-effort teardown.
      }
    }
    this.#brokers.length = 0

    // 5. Remove temporary directories.
    let removedTempDirs = 0
    for (const dir of [...this.#tempDirs].reverse()) {
      try {
        await rm(dir, { recursive: true, force: true })
        removedTempDirs += 1
      } catch (_err) {
        // Best-effort temp cleanup.
      }
    }
    this.#tempDirs.length = 0

    // 6. Strict leak verification across EVERY tracked PID.
    const trackedPids = [...this.#processes.keys()].sort((a, b) => a - b)
    const terminatedPids: number[] = []
    const leakedPids: number[] = []
    for (const pid of trackedPids) {
      if (isPidAlive(pid)) {
        leakedPids.push(pid)
      } else {
        terminatedPids.push(pid)
      }
    }

    return {
      trackedPids,
      terminatedPids,
      leakedPids,
      removedTempDirs,
    }
  }
}

interface SpawnCaptureResult {
  readonly pid: number
  readonly exitCode: number | null
  readonly signal: NodeJS.Signals | null
  readonly stdout: string
  readonly stderr: string
}

async function runTsxCli(
  entryPath: string,
  args: readonly string[],
  options: {
    readonly stdinText?: string
    readonly env?: Readonly<Record<string, string | undefined>>
    readonly timeoutMs?: number
    readonly resources: HarnessResourceTracker
    readonly label: string
  },
): Promise<SpawnCaptureResult> {
  const timeoutMs = options.timeoutMs ?? 25_000
  const env: NodeJS.ProcessEnv = { ...process.env }
  if (options.env !== undefined) {
    for (const [k, v] of Object.entries(options.env)) {
      if (v === undefined) {
        Reflect.deleteProperty(env, k)
      } else {
        env[k] = v
      }
    }
  }

  return new Promise<SpawnCaptureResult>((resolvePromise, rejectPromise) => {
    const child = spawn(process.execPath, ['--import', 'tsx/esm', entryPath, ...args], {
      cwd: REPO_ROOT,
      env,
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    options.resources.trackProcess(options.label, child)
    const pid = child.pid ?? -1

    const stdoutChunks: Buffer[] = []
    const stderrChunks: Buffer[] = []
    child.stdout.on('data', (chunk: Buffer) => { stdoutChunks.push(chunk) })
    child.stderr.on('data', (chunk: Buffer) => { stderrChunks.push(chunk) })

    let settled = false
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      child.kill('SIGKILL')
      rejectPromise(
        new Error(
          `Subprocess ${options.label} timed out after ${String(timeoutMs)}ms. stderr=${Buffer.concat(stderrChunks).toString('utf8')}`,
        ),
      )
    }, timeoutMs)
    timer.unref()

    child.once('error', (err) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      rejectPromise(err)
    })

    child.once('close', (code, signal) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolvePromise({
        pid,
        exitCode: code,
        signal,
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
      })
    })

    if (options.stdinText !== undefined) {
      child.stdin.write(options.stdinText)
    }
    child.stdin.end()
  })
}

interface SpawnedDshdCore {
  readonly child: ChildProcess
  readonly pid: number
  readonly stdoutLines: string[]
  readonly stderrLines: string[]
  readonly exitPromise: Promise<{ readonly code: number | null; readonly signal: NodeJS.Signals | null }>
}

function spawnDshdCore(
  profileDir: string,
  workspaceRoot: string,
  resources: HarnessResourceTracker,
  label = 'dshd-core',
  envOverrides?: Readonly<Record<string, string | undefined>>,
): SpawnedDshdCore {
  const env: NodeJS.ProcessEnv = { ...process.env }
  if (envOverrides !== undefined) {
    for (const [k, v] of Object.entries(envOverrides)) {
      if (v === undefined) {
        Reflect.deleteProperty(env, k)
      } else {
        env[k] = v
      }
    }
  }
  const child = spawn(
    process.execPath,
    [
      '--import',
      'tsx/esm',
      DSHD_BIN_PATH,
      'run',
      '--profile-dir',
      profileDir,
      '--workspace-root',
      workspaceRoot,
      '--allow-loopback',
    ],
    {
      cwd: REPO_ROOT,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  )
  resources.trackProcess(label, child)
  resources.trackDetachedPty(profileDir)
  const pid = child.pid
  if (pid === undefined || pid <= 0) {
    throw new Error(`Failed to spawn ${label} child process.`)
  }

  const stdoutLines: string[] = []
  const stderrLines: string[] = []
  child.stdout.on('data', (chunk: Buffer) => {
    stdoutLines.push(chunk.toString('utf8'))
  })
  child.stderr.on('data', (chunk: Buffer) => {
    stderrLines.push(chunk.toString('utf8'))
  })

  const exitPromise = new Promise<{ readonly code: number | null; readonly signal: NodeJS.Signals | null }>((res) => {
    child.once('close', (code, signal) => {
      res({ code, signal })
    })
  })

  return { child, pid, stdoutLines, stderrLines, exitPromise }
}

interface BootedEnvironment {
  readonly hubDir: string
  readonly daemonDir: string
  readonly workDir: string
  readonly hub: StandaloneBrokerHandle
  readonly machineId: MachineId
  readonly sasShortCode: string
  readonly sasSha256: string
  readonly issuedToken: string
  readonly daemon: SpawnedDshdCore
}

async function waitForDaemonOnline(
  hub: StandaloneBrokerHandle,
  machineId: MachineId,
  daemonDir: string,
  expectedPid: number,
  daemon: SpawnedDshdCore,
): Promise<void> {
  await waitUntil(`machine ${machineId} online and IPC ready`, async () => {
    if (daemon.child.exitCode !== null || daemon.child.signalCode !== null) {
      throw new Error(
        `dshd-core exited prematurely (code=${String(daemon.child.exitCode)}, signal=${String(daemon.child.signalCode)}). stderr=${daemon.stderrLines.join('')}`,
      )
    }
    if (!isHubMachineOnline(hub, machineId)) return false
    const ping = await queryLocalDaemonIpc(daemonDir, { op: 'ping' }, 1_000).catch(() => null)
    if (ping === null || ping['pid'] !== expectedPid) return false
    return true
  }, 20_000, 60)
}

async function confirmSasViaHttp(hubUrl: string, machineId: MachineId, sasShortCode: string): Promise<Record<string, unknown>> {
  const response = await fetch(`${hubUrl}/api/daemons/machines/${encodeURIComponent(machineId)}/confirm-sas`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ sasShortCode }),
  })
  const text = await response.text()
  if (!response.ok) {
    throw new Error(`Hub confirm-sas HTTP ${String(response.status)}: ${text}`)
  }
  const parsed: unknown = JSON.parse(text)
  if (!isPlainRecord(parsed)) {
    throw new Error(`Unexpected confirm-sas response: ${text}`)
  }
  return parsed
}

async function bootPairedHubAndDaemon(
  ctx: ScenarioContext,
  prefix: string,
  options: { readonly dshFs?: DshFsHostService } = {},
): Promise<BootedEnvironment> {
  const hubDir = await ctx.resources.createTempDir(`${prefix}-hub`)
  const daemonDir = await ctx.resources.createTempDir(`${prefix}-daemon`)
  const workDir = await ctx.resources.createTempDir(`${prefix}-work`)

  const hub = await startStandaloneBroker({
    host: '127.0.0.1',
    port: 0,
    dataDir: hubDir,
    ...(options.dshFs !== undefined ? { dshFs: options.dshFs } : {}),
  })
  ctx.resources.trackBroker(hub)

  const issued = hub.broker.issuePairingToken({
    kind: 'persistent',
    suggestedName: `${prefix}-node`,
    defaultTags: ['e2e', prefix],
  })

  const joinRun = await runTsxCli(
    CLI_BIN_PATH,
    ['daemon', 'join', '--stdin-token', '--profile-dir', daemonDir, '--allow-loopback', '--yes', '--json'],
    {
      stdinText: `${issued.token}\n`,
      resources: ctx.resources,
      label: `${prefix}-cli-join`,
    },
  )
  if (joinRun.exitCode !== 0) {
    throw new Error(`CLI daemon join failed (exit=${String(joinRun.exitCode)}): ${joinRun.stderr || joinRun.stdout}`)
  }

  const parsedJoin: unknown = JSON.parse(joinRun.stdout.trim())
  if (!isPlainRecord(parsedJoin) || parsedJoin['ok'] !== true) {
    throw new Error(`Unexpected CLI join JSON output: ${joinRun.stdout}`)
  }
  const rawMachineId = parsedJoin['machineId']
  const parsedSas = extractJoinSas(parsedJoin)
  if (typeof rawMachineId !== 'string' || !isValidMachineId(rawMachineId)) {
    throw new Error(`CLI join output missing valid machineId: ${joinRun.stdout}`)
  }
  if (parsedSas === null) {
    throw new Error(`CLI join output missing SAS fields: ${joinRun.stdout}`)
  }
  const machineId: MachineId = rawMachineId
  const sasShortCode = parsedSas.shortCode
  const sasSha256 = parsedSas.fullSha256

  await confirmSasViaHttp(hub.url, machineId, sasShortCode)

  const daemon = spawnDshdCore(daemonDir, workDir, ctx.resources, `${prefix}-dshd-core`)
  await waitForDaemonOnline(hub, machineId, daemonDir, daemon.pid, daemon)

  return {
    hubDir,
    daemonDir,
    workDir,
    hub,
    machineId,
    sasShortCode,
    sasSha256,
    issuedToken: issued.token,
    daemon,
  }
}

async function attemptStaleEpochReconnect(options: {
  readonly wsUrl: string
  readonly daemonDir: string
  readonly staleEpoch: number
  readonly resources: HarnessResourceTracker
}): Promise<{
  readonly closeCode: number
  readonly closeReason: string
  readonly authAck: AuthAckFrame | null
}> {
  const identity = await loadIdentity(options.daemonDir)
  const hubPin = await loadHubPin(options.daemonDir)
  if (identity === null || hubPin === null) {
    throw new Error('Missing paired identity.json or hub-pin.json for stale-epoch probe.')
  }

  const initiator = createNoiseNKInitiator({ responderStaticPubHex: hubPin.hubNoisePubHex })
  return new Promise((resolvePromise, rejectPromise) => {
    const ws = new WebSocket(options.wsUrl)
    options.resources.trackWebSocket(ws)

    let noiseSession: ReturnType<typeof initiator.readMessage2>['session'] | undefined
    let authAck: AuthAckFrame | null = null
    let settled = false

    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      ws.terminate()
      rejectPromise(new Error('Timed out waiting for Hub to fence stale-epoch carrier.'))
    }, 10_000)
    timer.unref()

    ws.once('error', (err) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      rejectPromise(err)
    })

    ws.once('open', () => {
      ws.send(initiator.writeMessage1())
    })

    ws.on('message', (rawData: WebSocket.RawData) => {
      const bytes = Buffer.isBuffer(rawData)
        ? rawData
        : Array.isArray(rawData)
          ? Buffer.concat(rawData)
          : Buffer.from(rawData)

      if (noiseSession === undefined) {
        const done = initiator.readMessage2(bytes)
        noiseSession = done.session
        const proofSig = signAuthHelloProof(identity.ed25519PrivateKeyPem, {
          handshakeHashHex: done.handshakeHashHex,
          machineId: identity.machineId,
          carrierEpoch: options.staleEpoch,
        })
        const hello: AuthHelloFrame = {
          type: 'auth_hello',
          machineId: identity.machineId,
          daemonEd25519PubHex: identity.ed25519PubHex,
          daemonNoiseStaticPubHex: identity.noisePubHex,
          carrierEpoch: options.staleEpoch,
          mode: 'reconnect',
          credentialSecret: hubPin.credentialSecret,
          carrierId: `rogue_${randomBytes(5).toString('hex')}`,
          capabilities: {
            executionTiers: ['exec'],
            sandbox: 'none',
            detectedAcpEngines: [],
            hasDesktopGui: false,
            supportsDetachedPtyV10: true,
            supportsLocalPtc: true,
          },
          profile: {
            hostname: 'rogue-fencing-probe',
            platform: 'darwin',
            arch: 'arm64',
            daemonVersion: DSHD_VERSION,
            protocolVersion: 1,
          },
          proofSig,
        }
        ws.send(noiseSession.encrypt(encodeWireFrame(hello)))
        return
      }

      try {
        const decoded = decodeWireFrame(noiseSession.decrypt(bytes))
        if (decoded.type === 'auth_ack') {
          authAck = decoded
        }
      } catch (_err) {
        // Ignore trailing frames on close.
      }
    })

    ws.once('close', (code, reasonBuf) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolvePromise({
        closeCode: code,
        closeReason: reasonBuf.toString('utf8'),
        authAck,
      })
    })
  })
}

async function dispatchSignedRpc(
  hub: StandaloneBrokerHandle,
  machineId: MachineId,
  method: string,
  params: Readonly<Record<string, unknown>>,
  policyInput: {
    readonly grantTier: 'read_only' | 'workspace_write' | 'edit_verify' | 'full_access'
    readonly workspaceRoot: string
    readonly writePaths: readonly string[]
    readonly readOnlyPaths?: readonly string[]
    readonly injectNmemAgentId?: string
  },
) {
  const envelope = await hub.broker.issuePolicyEnvelope({
    machineId,
    sessionId: 'e2e-session',
    turnId: `turn_${randomBytes(4).toString('hex')}`,
    grantTier: policyInput.grantTier,
    workspaceRoot: policyInput.workspaceRoot,
    writePaths: [...policyInput.writePaths],
    ...(policyInput.readOnlyPaths !== undefined ? { readOnlyPaths: [...policyInput.readOnlyPaths] } : {}),
    allowNetwork: false,
    nmemEnvScrub: {
      scrubKeys: [...DEFAULT_SCRUBBED_MEMORY_ENV_KEYS],
      ...(policyInput.injectNmemAgentId !== undefined ? { injectNmemAgentId: policyInput.injectNmemAgentId } : {}),
    },
    ttlMs: 60_000,
  })
  const requestPayload: object = {
    requestId: `rpc_${randomUUID()}`,
    method,
    params,
    policyEnvelope: envelope,
  }
  return hub.broker.dispatchRpc(machineId, requestPayload as ExecutionWorldRpcRequest)
}

function parseRpcJsonResult(payloadJson: string): unknown {
  return JSON.parse(payloadJson)
}

async function runE2e1(ctx: ScenarioContext): Promise<Readonly<Record<string, unknown>>> {
  const hubDir = await ctx.resources.createTempDir('e2e1-hub')
  const daemonDir = await ctx.resources.createTempDir('e2e1-daemon')
  const workDir = await ctx.resources.createTempDir('e2e1-work')

  // 1. Boot real standalone Cloud Hub broker over loopback HTTP/WSS.
  const hub = await startStandaloneBroker({ host: '127.0.0.1', port: 0, dataDir: hubDir })
  ctx.resources.trackBroker(hub)
  const hubIdentity = hub.store.getPublicIdentity()
  ctx.assert(hub.port > 0, 'hub_broker_started', { url: hub.url, wsUrl: hub.wsUrl, hubId: hubIdentity.hubId })

  // 2. Issue real 30m single-use Ed25519-signed pairing token.
  const issued = hub.broker.issuePairingToken({
    kind: 'persistent',
    suggestedName: 'e2e1-workstation',
    defaultTags: ['e2e1', 'phase1'],
  })
  const ttlMs = issued.payload.expiresAtMs - issued.payload.issuedAtMs
  ctx.assert(
    issued.token.startsWith(PAIRING_TOKEN_PREFIXES.PERSISTENT)
      && issued.payload.singleUse
      && ttlMs === 30 * 60 * 1000,
    'pairing_token_issued_30m_single_use',
    { tokenId: issued.tokenId, ttlMs, singleUse: issued.payload.singleUse },
  )

  const offlineCheck = parseAndVerifyPairingTokenOffline(issued.token, hubIdentity.hubEd25519PubHex, {
    originOptions: { allowLoopback: true },
  })
  ctx.assert(offlineCheck.ok, 'pairing_token_offline_ed25519_verified', { tokenId: issued.tokenId })

  const tamperedToken = `${issued.token.slice(0, -4)}AAAA`
  const tamperedCheck = parseAndVerifyPairingTokenOffline(tamperedToken, hubIdentity.hubEd25519PubHex, {
    originOptions: { allowLoopback: true },
  })
  ctx.assert(!tamperedCheck.ok, 'tampered_pairing_token_rejected_offline', {
    reason: tamperedCheck.ok ? 'unexpected_ok' : tamperedCheck.reason,
  })

  // 3. CLI security check: raw token passed in argv MUST be refused with non-zero exit.
  const argvLeakRun = await runTsxCli(
    CLI_BIN_PATH,
    ['daemon', 'join', issued.token, '--profile-dir', daemonDir],
    { resources: ctx.resources, label: 'e2e1-cli-argv-refusal' },
  )
  ctx.assert(
    argvLeakRun.exitCode !== null && argvLeakRun.exitCode !== 0 && argvLeakRun.stderr.includes('refusing'),
    'cli_refuses_raw_token_in_argv',
    { exitCode: argvLeakRun.exitCode, pid: argvLeakRun.pid },
  )

  // 4. Real stdin-token pairing over Noise_NK WSS + matching 64-bit 4x4 uppercase hex SAS.
  const joinRun = await runTsxCli(
    CLI_BIN_PATH,
    ['daemon', 'join', '--stdin-token', '--profile-dir', daemonDir, '--allow-loopback', '--yes', '--json'],
    {
      stdinText: `${issued.token}\n`,
      resources: ctx.resources,
      label: 'e2e1-cli-stdin-join',
    },
  )
  ctx.assert(joinRun.exitCode === 0, 'cli_stdin_join_succeeded', {
    exitCode: joinRun.exitCode,
    pid: joinRun.pid,
    stderr: joinRun.stderr.trim(),
  })

  const joinJson: unknown = JSON.parse(joinRun.stdout.trim())
  if (!isPlainRecord(joinJson) || typeof joinJson['machineId'] !== 'string' || !isValidMachineId(joinJson['machineId'])) {
    throw new Error(`Invalid CLI join JSON payload: ${joinRun.stdout}`)
  }
  const machineId: MachineId = joinJson['machineId']
  const parsedSas = extractJoinSas(joinJson)
  const daemonSas = parsedSas?.shortCode ?? ''
  const daemonSasSha256 = parsedSas?.fullSha256 ?? ''
  const hubPendingSas = hub.store.getPendingSas(machineId)
  ctx.assert(
    hubPendingSas !== undefined
      && SAS_SHORT_CODE_RE.test(daemonSas)
      && hubPendingSas.sasShortCode === daemonSas
      && hubPendingSas.sasSha256 === daemonSasSha256,
    'sas_64bit_4x4_hex_matches_hub_and_daemon',
    { machineId, sasShortCode: daemonSas },
  )

  // 5. Inspect Hub persisted JSON file on disk to prove plaintext credentialSecret is NEVER stored.
  const daemonPin = await loadHubPin(daemonDir)
  if (daemonPin === null) {
    throw new Error('Daemon hub-pin.json missing after successful join.')
  }
  const hubStatePath = join(hubDir, 'daemon-registry-state.json')
  const hubStateRaw = await readFile(hubStatePath, 'utf8')
  const expectedVerifier = sha256Hex(daemonPin.credentialSecret)
  const storedMachine = hub.store.getMachineRecord(machineId)
  const identityStat = await stat(resolveProfilePaths(daemonDir).identityPath)
  const pinStat = await stat(resolveProfilePaths(daemonDir).hubPinPath)
  ctx.assert(
    !hubStateRaw.includes(daemonPin.credentialSecret)
      && !hubStateRaw.includes(issued.token)
      && hubStateRaw.includes(expectedVerifier)
      && String(storedMachine?.credentialVerifier) === String(expectedVerifier)
      && (identityStat.mode & 0o077) === 0
      && (pinStat.mode & 0o077) === 0,
    'hub_persists_sha256_verifier_never_plaintext_secret',
    {
      stateFile: hubStatePath,
      verifierPrefix: expectedVerifier.slice(0, 12),
      identityModeOctal: (identityStat.mode & 0o777).toString(8),
      hubPinModeOctal: (pinStat.mode & 0o777).toString(8),
    },
  )

  // 6. Confirm SAS via Hub HTTP management API.
  const confirmResp = await confirmSasViaHttp(hub.url, machineId, daemonSas)
  ctx.assert(confirmResp['ok'] === true && confirmResp['sasState'] === 'confirmed', 'sas_confirmed_via_hub_api', {
    machineId,
    sasState: confirmResp['sasState'],
  })

  // 7. Spawn real long-running dshd-core child process and verify Noise_NK reconnect online.
  const daemon = spawnDshdCore(daemonDir, workDir, ctx.resources, 'e2e1-dshd-core')
  await waitForDaemonOnline(hub, machineId, daemonDir, daemon.pid, daemon)
  const onlineNode = hub.broker.getMachine(machineId)
  ctx.assert(
    onlineNode !== undefined && onlineNode.status === 'online' && onlineNode.carrierEpoch >= 2,
    'dshd_core_reconnected_noise_nk_online',
    { dshdCorePid: daemon.pid, carrierEpoch: onlineNode?.carrierEpoch ?? 0 },
  )

  const preFenceStat = await dispatchSignedRpc(hub, machineId, 'fs.stat', { path: workDir }, {
    grantTier: 'read_only',
    workspaceRoot: workDir,
    writePaths: [],
  })
  ctx.assert(preFenceStat.ok, 'live_rpc_succeeds_after_reconnect', {
    carrierEpoch: onlineNode?.carrierEpoch ?? 0,
  })

  // 8. Epoch fencing: stale carrierEpoch MUST be rejected with 4001 while active carrier keeps working.
  const activeEpoch = onlineNode?.carrierEpoch ?? 2
  const staleEpoch = Math.max(1, activeEpoch - 1)
  const fenced = await attemptStaleEpochReconnect({
    wsUrl: hub.wsUrl,
    daemonDir,
    staleEpoch,
    resources: ctx.resources,
  })
  ctx.assert(
    fenced.closeCode === STALE_EPOCH_CLOSE_CODE
      && fenced.authAck !== null
      && !fenced.authAck.ok
      && fenced.authAck.errorCode === 'CARRIER_FENCED',
    'stale_epoch_fenced_with_4001',
    {
      staleEpoch,
      activeEpoch,
      closeCode: fenced.closeCode,
      errorCode: fenced.authAck?.errorCode ?? null,
    },
  )

  const postFenceStat = await dispatchSignedRpc(hub, machineId, 'fs.stat', { path: workDir }, {
    grantTier: 'read_only',
    workspaceRoot: workDir,
    writePaths: [],
  })
  ctx.assert(
    postFenceStat.ok && isHubMachineOnline(hub, machineId),
    'active_carrier_unaffected_after_stale_fence',
    { carrierEpoch: hub.broker.getMachine(machineId)?.carrierEpoch ?? 0 },
  )

  // 9. Make-Before-Break (mbb_stage -> mbb_promote) promotes newer epoch without dropping RPC availability.
  const epochBeforeMbb = hub.broker.getMachine(machineId)?.carrierEpoch ?? activeEpoch
  let endpointSwitchedEpoch: number | null = null
  const disposeListener = hub.broker.onMachineChange((event) => {
    if (event.machine.machineId === machineId && event.kind === 'endpoint_switched') {
      endpointSwitchedEpoch = event.machine.carrierEpoch
    }
  })
  try {
    const mbbIpc = await queryLocalDaemonIpc(daemonDir, {
      op: 'mbb_switch',
      candidateUrl: hub.wsUrl,
      endpointKind: 'hub_wss',
      measuredRttMs: 1.2,
    })
    ctx.assert(mbbIpc !== null && mbbIpc['promoted'] === true, 'mbb_stage_and_promote_triggered', {
      epochBeforeMbb,
    })

    const promotedEpoch = await waitUntil('Hub MBB endpoint_switched event and epoch advance', () => {
      const current = hub.broker.getMachine(machineId)?.carrierEpoch ?? 0
      if (endpointSwitchedEpoch !== null && current === epochBeforeMbb + 1) {
        return current
      }
      return false
    }, 10_000, 30)

    const postMbbStat = await dispatchSignedRpc(hub, machineId, 'fs.stat', { path: workDir }, {
      grantTier: 'read_only',
      workspaceRoot: workDir,
      writePaths: [],
    })
    ctx.assert(
      postMbbStat.ok
        && promotedEpoch === epochBeforeMbb + 1
        && hub.broker.getCandidateEpoch(machineId) === 0
        && isHubMachineOnline(hub, machineId),
      'mbb_promoted_newer_epoch_without_rpc_drop',
      {
        epochBeforeMbb,
        promotedEpoch,
        candidateEpochAfterCommit: hub.broker.getCandidateEpoch(machineId),
      },
    )

    return {
      machineId,
      hubId: hubIdentity.hubId,
      sasShortCode: daemonSas,
      dshdCorePid: daemon.pid,
      epochBeforeMbb,
      promotedEpoch,
      staleCloseCode: fenced.closeCode,
    }
  } finally {
    disposeListener()
  }
}

async function runE2e2(ctx: ScenarioContext): Promise<Readonly<Record<string, unknown>>> {
  const env = await bootPairedHubAndDaemon(ctx, 'e2e2')
  const rwPolicy = {
    grantTier: 'workspace_write' as const,
    workspaceRoot: env.workDir,
    writePaths: [env.workDir],
  }

  // 1. Remote fs.writeFile + fs.readFile + FsVersion stale expectedVersion conflict rejection.
  const targetFile = join(env.workDir, 'notes.txt')
  const write1Res = await dispatchSignedRpc(env.hub, env.machineId, 'fs.writeFile', {
    path: targetFile,
    content: 'line-one\n',
  }, rwPolicy)
  ctx.assert(write1Res.ok, 'remote_fs_write_initial')
  if (!write1Res.ok || write1Res.result.kind !== 'json') throw new Error('fs.writeFile initial failed')
  const write1Data = parseRpcJsonResult(write1Res.result.payloadJson) as {
    readonly version: { readonly sha256: string; readonly size: number; readonly mtimeMs: number }
  }

  const read1Res = await dispatchSignedRpc(env.hub, env.machineId, 'fs.readFile', { path: targetFile }, rwPolicy)
  ctx.assert(read1Res.ok, 'remote_fs_read_file')
  if (!read1Res.ok || read1Res.result.kind !== 'json') throw new Error('fs.readFile failed')
  const read1Data = parseRpcJsonResult(read1Res.result.payloadJson) as {
    readonly content: string
    readonly version: { readonly sha256: string }
  }
  ctx.assert(
    read1Data.content === 'line-one\n' && read1Data.version.sha256 === write1Data.version.sha256,
    'remote_fs_read_matches_written_version',
    { sha256Prefix: read1Data.version.sha256.slice(0, 12) },
  )

  const write2Res = await dispatchSignedRpc(env.hub, env.machineId, 'fs.writeFile', {
    path: targetFile,
    content: 'line-two\n',
    expectedVersion: write1Data.version,
  }, rwPolicy)
  ctx.assert(write2Res.ok, 'remote_fs_cas_write_with_fresh_version')

  const staleWriteRes = await dispatchSignedRpc(env.hub, env.machineId, 'fs.writeFile', {
    path: targetFile,
    content: 'stale-overwrite\n',
    expectedVersion: write1Data.version,
  }, rwPolicy)
  ctx.assert(
    !staleWriteRes.ok && staleWriteRes.error.code === 'VERSION_CONFLICT',
    'remote_fs_stale_expected_version_rejected',
    { errorCode: staleWriteRes.ok ? 'NONE' : staleWriteRes.error.code },
  )

  // 2. Real temp Git repo -> git.probeFact -> worktree.create -> write -> worktree.diffPatch -> worktree.remove.
  const repoDir = join(env.workDir, 'repo')
  const worktreeDir = join(env.workDir, 'wt-feat')
  await mkdir(repoDir, { recursive: true })
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: repoDir })
  await execFileAsync('git', ['config', 'user.name', 'DSH E2E'], { cwd: repoDir })
  await execFileAsync('git', ['config', 'user.email', 'e2e@example.invalid'], { cwd: repoDir })
  await writeFile(join(repoDir, 'README.md'), '# E2E Repo\n', 'utf8')
  await execFileAsync('git', ['add', 'README.md'], { cwd: repoDir })
  await execFileAsync('git', ['commit', '--no-gpg-sign', '-m', 'initial commit'], { cwd: repoDir })

  const probeRes = await dispatchSignedRpc(env.hub, env.machineId, 'git.probeFact', { cwd: repoDir }, rwPolicy)
  ctx.assert(probeRes.ok, 'remote_git_probe_fact_succeeded', probeRes.ok ? undefined : { error: probeRes.error })
  if (!probeRes.ok || probeRes.result.kind !== 'json') throw new Error('git.probeFact failed')
  const gitFact = parseRpcJsonResult(probeRes.result.payloadJson) as {
    readonly isRepo: boolean
    readonly branch: string | null
    readonly headSha: string | null
    readonly dirty: boolean
    readonly worktrees: readonly unknown[]
  }
  ctx.assert(
    gitFact.isRepo
      && gitFact.branch === 'main'
      && typeof gitFact.headSha === 'string'
      && GIT_SHA_RE.test(gitFact.headSha)
      && !gitFact.dirty
      && gitFact.worktrees.length >= 1,
    'remote_git_probe_fact_accurate',
    { branch: gitFact.branch, headSha: gitFact.headSha, worktrees: gitFact.worktrees.length },
  )

  const wtCreateRes = await dispatchSignedRpc(env.hub, env.machineId, 'worktree.create', {
    repoPath: repoDir,
    branch: 'feat/e2e2-worktree',
    targetDir: worktreeDir,
  }, rwPolicy)
  ctx.assert(
    wtCreateRes.ok,
    'remote_worktree_create_succeeded',
    wtCreateRes.ok ? { branch: 'feat/e2e2-worktree' } : { error: wtCreateRes.error },
  )

  const wtWriteRes = await dispatchSignedRpc(env.hub, env.machineId, 'fs.writeFile', {
    path: join(worktreeDir, 'README.md'),
    content: '# E2E Repo\nModified inside remote worktree\n',
  }, rwPolicy)
  ctx.assert(wtWriteRes.ok, 'remote_worktree_file_modified')

  const wtDiffRes = await dispatchSignedRpc(env.hub, env.machineId, 'worktree.diffPatch', {
    worktreePath: worktreeDir,
  }, rwPolicy)
  ctx.assert(wtDiffRes.ok, 'remote_worktree_diff_patch_succeeded')
  if (!wtDiffRes.ok || wtDiffRes.result.kind !== 'json') throw new Error('worktree.diffPatch failed')
  const diffPayload = parseRpcJsonResult(wtDiffRes.result.payloadJson) as {
    readonly patch: string
    readonly headSha: string | null
  }
  ctx.assert(
    diffPayload.patch.includes('diff --git') && diffPayload.patch.includes('Modified inside remote worktree'),
    'remote_worktree_diff_patch_contains_real_diff',
    { patchBytes: diffPayload.patch.length },
  )

  const wtRemoveRes = await dispatchSignedRpc(env.hub, env.machineId, 'worktree.remove', {
    repoPath: repoDir,
    worktreePath: worktreeDir,
    force: true,
  }, rwPolicy)
  ctx.assert(wtRemoveRes.ok, 'remote_worktree_remove_succeeded')

  // 3. Remote ptc.batch executing multiple fs + git calls in a single RPC round-trip.
  const ptcRes = await dispatchSignedRpc(env.hub, env.machineId, 'ptc.batch', {
    calls: [
      { id: 'c1', method: 'fs.stat', params: { path: targetFile } },
      { id: 'c2', method: 'fs.readFile', params: { path: targetFile } },
      { id: 'c3', method: 'git.probeFact', params: { cwd: repoDir } },
    ],
  }, rwPolicy)
  ctx.assert(ptcRes.ok, 'remote_ptc_batch_succeeded')
  if (!ptcRes.ok || ptcRes.result.kind !== 'json') throw new Error('ptc.batch failed')
  const ptcData = parseRpcJsonResult(ptcRes.result.payloadJson) as {
    readonly results: readonly { readonly id: string; readonly ok: boolean; readonly result?: Record<string, unknown> }[]
  }
  ctx.assert(
    ptcData.results.length === 3
      && ptcData.results.every(item => item.ok)
      && ptcData.results[1]?.result?.['content'] === 'line-two\n'
      && ptcData.results[2]?.result?.['headSha'] === gitFact.headSha,
    'remote_ptc_batch_returned_all_three_results',
    { batchCount: ptcData.results.length },
  )

  // 4. Detached dshd-pty v10 survival across REAL SIGKILL of dshd-core!
  const ptyCreateRes = await dispatchSignedRpc(env.hub, env.machineId, 'pty.create', {
    cwd: env.workDir,
    shell: '/bin/sh',
    cols: 100,
    rows: 30,
  }, rwPolicy)
  ctx.assert(ptyCreateRes.ok, 'remote_pty_create_succeeded')
  if (!ptyCreateRes.ok || ptyCreateRes.result.kind !== 'json') throw new Error('pty.create failed')
  const createdPty = parseRpcJsonResult(ptyCreateRes.result.payloadJson) as {
    readonly ptyId: string
    readonly pid: number
    readonly backend: string
  }

  const ptyPingBeforeRes = await dispatchSignedRpc(env.hub, env.machineId, 'pty.ping', {}, rwPolicy)
  ctx.assert(ptyPingBeforeRes.ok, 'remote_pty_ping_before_sigkill')
  if (!ptyPingBeforeRes.ok || ptyPingBeforeRes.result.kind !== 'json') throw new Error('pty.ping failed')
  const ptyPingBefore = parseRpcJsonResult(ptyPingBeforeRes.result.payloadJson) as {
    readonly pong: true
    readonly pid: number
    readonly protocolVersion: number
  }
  const ptyId = createdPty.ptyId
  const childPid = createdPty.pid
  const ptyHostPidBefore = ptyPingBefore.pid
  ctx.resources.trackDetachedPty(env.daemonDir, ptyHostPidBefore, childPid)
  ctx.assert(
    ptyPingBefore.protocolVersion === 10 && ptyHostPidBefore > 0 && childPid > 0 && ptyHostPidBefore !== env.daemon.pid,
    'detached_pty_v10_host_separate_from_dshd_core',
    { ptyId, childPid, ptyHostPid: ptyHostPidBefore, dshdCorePidBefore: env.daemon.pid, backend: createdPty.backend },
  )

  const writeMarker1 = await dispatchSignedRpc(env.hub, env.machineId, 'pty.write', {
    ptyId,
    data: 'echo SURVIVE_SIGKILL_MARKER\n',
  }, rwPolicy)
  ctx.assert(writeMarker1.ok, 'remote_pty_write_marker_before_sigkill')

  const preKillScrollback = await waitUntil('PTY scrollback containing SURVIVE_SIGKILL_MARKER', async () => {
    const snap = await dispatchSignedRpc(env.hub, env.machineId, 'pty.snapshot', { ptyId }, rwPolicy)
    if (!snap.ok || snap.result.kind !== 'json') return false
    const parsed = parseRpcJsonResult(snap.result.payloadJson) as { readonly scrollback: string }
    return parsed.scrollback.includes('SURVIVE_SIGKILL_MARKER') ? parsed.scrollback : false
  }, 10_000, 60)
  ctx.assert(preKillScrollback.includes('SURVIVE_SIGKILL_MARKER'), 'pty_output_confirmed_before_sigkill', { ptyId })

  // SEND REAL SIGKILL to dshd-core!
  const dshdCorePidBefore = env.daemon.pid
  process.kill(dshdCorePidBefore, 'SIGKILL')
  const killExit = await env.daemon.exitPromise
  await waitUntil('Hub marks machine offline after SIGKILL', () => !isHubMachineOnline(env.hub, env.machineId), 10_000, 40)
  ctx.assert(
    killExit.signal === 'SIGKILL' && isPidAlive(ptyHostPidBefore) && isPidAlive(childPid),
    'real_sigkill_killed_dshd_core_while_detached_pty_survived',
    { dshdCorePidBefore, signal: killExit.signal, ptyHostPid: ptyHostPidBefore, childPid },
  )

  // Spawn brand-new dshd-core pointing at the SAME --profile-dir and wait for Noise_NK reconnect!
  const daemon2 = spawnDshdCore(env.daemonDir, env.workDir, ctx.resources, 'e2e2-dshd-core-respawned')
  await waitForDaemonOnline(env.hub, env.machineId, env.daemonDir, daemon2.pid, daemon2)
  ctx.assert(daemon2.pid !== dshdCorePidBefore, 'respawned_dshd_core_reconnected_to_hub', {
    dshdCorePidBefore,
    dshdCorePidAfter: daemon2.pid,
  })

  const ptyPingAfterRes = await dispatchSignedRpc(env.hub, env.machineId, 'pty.ping', {}, rwPolicy)
  ctx.assert(ptyPingAfterRes.ok, 'remote_pty_ping_after_sigkill')
  if (!ptyPingAfterRes.ok || ptyPingAfterRes.result.kind !== 'json') throw new Error('pty.ping after SIGKILL failed')
  const ptyPingAfter = parseRpcJsonResult(ptyPingAfterRes.result.payloadJson) as { readonly pid: number }

  const ptyListAfterRes = await dispatchSignedRpc(env.hub, env.machineId, 'pty.list', {}, rwPolicy)
  ctx.assert(ptyListAfterRes.ok, 'remote_pty_list_after_sigkill')
  if (!ptyListAfterRes.ok || ptyListAfterRes.result.kind !== 'json') throw new Error('pty.list after SIGKILL failed')
  const ptyListAfter = parseRpcJsonResult(ptyListAfterRes.result.payloadJson) as {
    readonly sessions: readonly { readonly ptyId: string; readonly pid: number; readonly alive: boolean }[]
  }
  const survivingSession = ptyListAfter.sessions.find(item => item.ptyId === ptyId)

  const snapAfterRes = await dispatchSignedRpc(env.hub, env.machineId, 'pty.snapshot', { ptyId }, rwPolicy)
  ctx.assert(snapAfterRes.ok, 'remote_pty_snapshot_after_sigkill')
  if (!snapAfterRes.ok || snapAfterRes.result.kind !== 'json') throw new Error('pty.snapshot after SIGKILL failed')
  const snapAfter = parseRpcJsonResult(snapAfterRes.result.payloadJson) as { readonly scrollback: string }

  ctx.assert(
    ptyPingAfter.pid === ptyHostPidBefore
      && survivingSession !== undefined
      && survivingSession.pid === childPid
      && survivingSession.alive
      && snapAfter.scrollback.includes('SURVIVE_SIGKILL_MARKER'),
    'same_ptyId_childPid_ptyHostPid_and_scrollback_survived_sigkill',
    {
      ptyId,
      childPid,
      ptyHostPidBefore,
      ptyHostPidAfter: ptyPingAfter.pid,
    },
  )

  const writeMarker2 = await dispatchSignedRpc(env.hub, env.machineId, 'pty.write', {
    ptyId,
    data: 'echo ALIVE_AFTER_SIGKILL\n',
  }, rwPolicy)
  ctx.assert(writeMarker2.ok, 'remote_pty_write_after_sigkill')

  const postKillScrollback = await waitUntil('PTY scrollback containing ALIVE_AFTER_SIGKILL', async () => {
    const snap = await dispatchSignedRpc(env.hub, env.machineId, 'pty.snapshot', { ptyId }, rwPolicy)
    if (!snap.ok || snap.result.kind !== 'json') return false
    const parsed = parseRpcJsonResult(snap.result.payloadJson) as { readonly scrollback: string }
    return parsed.scrollback.includes('ALIVE_AFTER_SIGKILL') ? parsed.scrollback : false
  }, 10_000, 60)

  ctx.assert(
    postKillScrollback.includes('SURVIVE_SIGKILL_MARKER') && postKillScrollback.includes('ALIVE_AFTER_SIGKILL'),
    'live_pty_io_verified_after_sigkill_reconnect',
    { ptyId, childPid, ptyHostPid: ptyPingAfter.pid },
  )

  await dispatchSignedRpc(env.hub, env.machineId, 'pty.kill', { ptyId, signal: 'SIGTERM' }, rwPolicy)

  return {
    machineId: env.machineId,
    sasShortCode: env.sasShortCode,
    dshdCorePidBefore,
    dshdCorePidAfter: daemon2.pid,
    ptyId,
    childPid,
    ptyHostPid: ptyHostPidBefore,
    ptyBackend: createdPty.backend,
    gitHeadSha: gitFact.headSha,
  }
}

async function runE2e3(ctx: ScenarioContext): Promise<Readonly<Record<string, unknown>>> {
  const dshHome = await ctx.resources.createTempDir('e2e3-dsh-home')
  const dshFs = new DshFsHostService({ dshHome })
  const env = await bootPairedHubAndDaemon(ctx, 'e2e3', { dshFs })
  const outsideDir = await ctx.resources.createTempDir('e2e3-outside')

  // Prepare symlink escape fixtures inside env.workDir pointing into outsideDir.
  const escapeFileLink = join(env.workDir, 'escape-file.txt')
  const escapeDirLink = join(env.workDir, 'escape-dir')
  await symlink(join(outsideDir, 'escaped-via-file-link.txt'), escapeFileLink)
  await symlink(outsideDir, escapeDirLink)

  // 1. Write via dshfs://ro/board/tasks/TASK-109.md -> HARD BLOCKED (POLICY_DENIED + Hub DSH_FS_READ_ONLY).
  const dshfsRoRemote = await dispatchSignedRpc(env.hub, env.machineId, 'fs.writeFile', {
    path: 'dshfs://ro/board/tasks/TASK-109.md',
    content: 'unauthorized-ro-write',
  }, {
    grantTier: 'full_access',
    workspaceRoot: env.workDir,
    writePaths: [env.workDir],
  })
  const forbiddenRoUri: string = 'dshfs://ro/board/tasks/TASK-109.md'
  const roWriteReq: RemoteDshFsRequest = {
    method: 'dshfs.write',
    uri: forbiddenRoUri as WritableDshFsUri,
    content: 'unauthorized-ro-write',
    mode: 'update',
  }
  const dshfsRoHub = await dshFs.handleRemoteRequest(env.machineId, 'e2e-session', roWriteReq)
  ctx.assert(
    !dshfsRoRemote.ok
      && dshfsRoRemote.error.code === 'POLICY_DENIED'
      && !dshfsRoHub.ok
      && dshfsRoHub.code === 'DSH_FS_READ_ONLY',
    'dshfs_ro_write_hard_blocked',
    {
      daemonErrorCode: dshfsRoRemote.ok ? 'NONE' : dshfsRoRemote.error.code,
      hubErrorCode: dshfsRoHub.ok ? 'NONE' : dshfsRoHub.code,
    },
  )

  // 2. fs.writeFile with Hub-signed ExecutionPolicyEnvelope having grantTier: 'read_only' -> HARD BLOCKED.
  const roTarget = join(env.workDir, 'blocked-by-read-only.txt')
  const roWriteRes = await dispatchSignedRpc(env.hub, env.machineId, 'fs.writeFile', {
    path: roTarget,
    content: 'should-not-exist',
  }, {
    grantTier: 'read_only',
    workspaceRoot: env.workDir,
    writePaths: [env.workDir],
  })
  ctx.assert(
    !roWriteRes.ok && roWriteRes.error.code === 'POLICY_DENIED' && !existsSync(roTarget),
    'read_only_grant_blocks_write',
    { errorCode: roWriteRes.ok ? 'NONE' : roWriteRes.error.code },
  )

  // 3. fs.writeFile outside writePaths allowlist AND via symlinks pointing outside writePaths -> HARD BLOCKED.
  const directOutsideTarget = join(outsideDir, 'direct-outside.txt')
  const directOutsideRes = await dispatchSignedRpc(env.hub, env.machineId, 'fs.writeFile', {
    path: directOutsideTarget,
    content: 'escape-attempt',
  }, {
    grantTier: 'workspace_write',
    workspaceRoot: env.workDir,
    writePaths: [env.workDir],
  })
  const symlinkFileRes = await dispatchSignedRpc(env.hub, env.machineId, 'fs.writeFile', {
    path: escapeFileLink,
    content: 'symlink-escape-attempt',
  }, {
    grantTier: 'workspace_write',
    workspaceRoot: env.workDir,
    writePaths: [env.workDir],
  })
  const symlinkDirRes = await dispatchSignedRpc(env.hub, env.machineId, 'fs.writeFile', {
    path: join(escapeDirLink, 'escaped-via-dir-link.txt'),
    content: 'dir-symlink-escape-attempt',
  }, {
    grantTier: 'workspace_write',
    workspaceRoot: env.workDir,
    writePaths: [env.workDir],
  })
  ctx.assert(
    !directOutsideRes.ok
      && directOutsideRes.error.code === 'POLICY_DENIED'
      && !symlinkFileRes.ok
      && symlinkFileRes.error.code === 'POLICY_DENIED'
      && !symlinkDirRes.ok
      && symlinkDirRes.error.code === 'POLICY_DENIED'
      && !existsSync(directOutsideTarget)
      && !existsSync(join(outsideDir, 'escaped-via-file-link.txt'))
      && !existsSync(join(outsideDir, 'escaped-via-dir-link.txt')),
    'outside_allowlist_and_symlink_escapes_hard_blocked',
    {
      directErrorCode: directOutsideRes.ok ? 'NONE' : directOutsideRes.error.code,
      symlinkFileErrorCode: symlinkFileRes.ok ? 'NONE' : symlinkFileRes.error.code,
      symlinkDirErrorCode: symlinkDirRes.ok ? 'NONE' : symlinkDirRes.error.code,
    },
  )

  // 4. fs.readFile & fs.writeFile on daemon protected subpaths (identity.json, hub-pin.json) -> HARD BLOCKED.
  const paths = resolveProfilePaths(env.daemonDir)
  const protectedPolicy = {
    grantTier: 'full_access' as const,
    workspaceRoot: env.daemonDir,
    writePaths: [env.daemonDir],
  }
  const [readIdRes, writeIdRes, readPinRes, writePinRes] = await Promise.all([
    dispatchSignedRpc(env.hub, env.machineId, 'fs.readFile', { path: paths.identityPath }, protectedPolicy),
    dispatchSignedRpc(env.hub, env.machineId, 'fs.writeFile', { path: paths.identityPath, content: '{}' }, protectedPolicy),
    dispatchSignedRpc(env.hub, env.machineId, 'fs.readFile', { path: paths.hubPinPath }, protectedPolicy),
    dispatchSignedRpc(env.hub, env.machineId, 'fs.writeFile', { path: paths.hubPinPath, content: '{}' }, protectedPolicy),
  ])
  ctx.assert(
    !readIdRes.ok && readIdRes.error.code === 'POLICY_DENIED'
      && !writeIdRes.ok && writeIdRes.error.code === 'POLICY_DENIED'
      && !readPinRes.ok && readPinRes.error.code === 'POLICY_DENIED'
      && !writePinRes.ok && writePinRes.error.code === 'POLICY_DENIED',
    'daemon_protected_subpaths_hard_blocked',
    {
      identityRead: readIdRes.ok ? 'NONE' : readIdRes.error.code,
      identityWrite: writeIdRes.ok ? 'NONE' : writeIdRes.error.code,
      hubPinRead: readPinRes.ok ? 'NONE' : readPinRes.error.code,
      hubPinWrite: writePinRes.ok ? 'NONE' : writePinRes.error.code,
    },
  )

  // 5. subprocess.exec scrubs spoofed NMEM_AGENT_ID and injects only Hub-verified injectNmemAgentId.
  const injectedRes = await dispatchSignedRpc(env.hub, env.machineId, 'subprocess.exec', {
    command: process.execPath,
    args: ['-e', 'process.stdout.write(process.env.NMEM_AGENT_ID ?? "<unset>")'],
    cwd: env.workDir,
    env: { NMEM_AGENT_ID: 'spoofed' },
  }, {
    grantTier: 'workspace_write',
    workspaceRoot: env.workDir,
    writePaths: [env.workDir],
    injectNmemAgentId: 'trusted-task-agent',
  })
  ctx.assert(injectedRes.ok, 'subprocess_exec_with_injected_nmem_agent_id_succeeded')
  if (!injectedRes.ok || injectedRes.result.kind !== 'json') throw new Error('subprocess.exec failed')
  const injectedData = parseRpcJsonResult(injectedRes.result.payloadJson) as {
    readonly exitCode: number | null
    readonly stdout: string
  }

  const scrubbedOnlyRes = await dispatchSignedRpc(env.hub, env.machineId, 'subprocess.exec', {
    command: process.execPath,
    args: ['-e', 'process.stdout.write(process.env.NMEM_AGENT_ID ?? "<unset>")'],
    cwd: env.workDir,
    env: { NMEM_AGENT_ID: 'spoofed' },
  }, {
    grantTier: 'workspace_write',
    workspaceRoot: env.workDir,
    writePaths: [env.workDir],
  })
  ctx.assert(scrubbedOnlyRes.ok, 'subprocess_exec_scrub_only_succeeded')
  if (!scrubbedOnlyRes.ok || scrubbedOnlyRes.result.kind !== 'json') throw new Error('subprocess.exec scrub-only failed')
  const scrubbedOnlyData = parseRpcJsonResult(scrubbedOnlyRes.result.payloadJson) as {
    readonly exitCode: number | null
    readonly stdout: string
  }

  ctx.assert(
    injectedData.exitCode === 0
      && injectedData.stdout === 'trusted-task-agent'
      && scrubbedOnlyData.exitCode === 0
      && scrubbedOnlyData.stdout === '<unset>',
    'nmem_agent_id_spoof_scrubbed_and_verified_id_injected',
    {
      observedWithPolicyInject: injectedData.stdout,
      observedWithoutInject: scrubbedOnlyData.stdout,
    },
  )

  return {
    machineId: env.machineId,
    sasShortCode: env.sasShortCode,
    dshdCorePid: env.daemon.pid,
    observedNmemAgentId: injectedData.stdout,
    observedScrubbedNmemAgentId: scrubbedOnlyData.stdout,
  }
}

interface QueuedWakeEntry {
  readonly taskId: string
  readonly sessionId: string
  readonly machineId: MachineId
  readonly queuedAtMs: number
  readonly run: () => Promise<unknown>
  readonly resolve: (outcome: WakeDispatchOutcome<unknown>) => void
  readonly reject: (err: unknown) => void
}

interface WakeDispatchOutcome<T> {
  readonly taskId: string
  readonly sessionId: string
  readonly result: T
  readonly queuedAtMs: number
  readonly onlineEventAtMs: number
  readonly dispatchStartedAtMs: number
  readonly completedAtMs: number
}

/**
 * Real offline-machine auto-wake queue subscribed to Hub `onMachineChange` online transitions.
 * Mirrors the task-board `queued_machine_offline` wake queue contract with zero polling.
 */
class OfflineMachineAutoWakeQueue {
  readonly #hub: StandaloneBrokerHandle
  readonly #lifecycle: SessionLifecycleHostService
  readonly #queues = new Map<MachineId, QueuedWakeEntry[]>()
  readonly #disposeListener: () => void
  #disposed = false

  constructor(hub: StandaloneBrokerHandle, lifecycle: SessionLifecycleHostService) {
    this.#hub = hub
    this.#lifecycle = lifecycle
    this.#disposeListener = hub.broker.onMachineChange((event) => {
      if (this.#disposed) return
      if (event.machine.status !== 'online') return
      const machineId = event.machine.machineId
      const pending = this.#queues.get(machineId)
      if (pending === undefined || pending.length === 0) return
      this.#queues.delete(machineId)
      const onlineEventAtMs = performance.now()
      // Dispatch synchronously right inside onMachineChange('online') with zero settle delay;
      // DaemonConnector buffers post-auth_ack frames until transport binding in strict FIFO order.
      for (const entry of pending) {
        const dispatchStartedAtMs = performance.now()
        this.#lifecycle.emitEvent({
          kind: 'turn_started',
          sessionId: entry.sessionId,
          machineId,
          reason: `auto_wake:${entry.taskId}`,
        })
        void entry.run().then(
          (result) => {
            const completedAtMs = performance.now()
            this.#lifecycle.emitEvent({
              kind: 'turn_finished',
              sessionId: entry.sessionId,
              machineId,
              reason: `auto_wake_done:${entry.taskId}`,
            })
            entry.resolve({
              taskId: entry.taskId,
              sessionId: entry.sessionId,
              result,
              queuedAtMs: entry.queuedAtMs,
              onlineEventAtMs,
              dispatchStartedAtMs,
              completedAtMs,
            })
          },
          (error: unknown) => {
            entry.reject(error)
          },
        )
      }
    })
  }

  pendingCount(machineId: MachineId): number {
    return this.#queues.get(machineId)?.length ?? 0
  }

  enqueue<T>(input: {
    readonly taskId: string
    readonly sessionId: string
    readonly machineId: MachineId
    readonly dispatch: () => Promise<T>
  }): {
    readonly state: 'queued_machine_offline' | 'dispatched_immediately'
    readonly promise: Promise<WakeDispatchOutcome<T>>
  } {
    const queuedAtMs = performance.now()
    if (isHubMachineOnline(this.#hub, input.machineId)) {
      const onlineEventAtMs = queuedAtMs
      const dispatchStartedAtMs = performance.now()
      this.#lifecycle.emitEvent({
        kind: 'turn_started',
        sessionId: input.sessionId,
        machineId: input.machineId,
        reason: `immediate:${input.taskId}`,
      })
      const promise = input.dispatch().then((result) => {
        const completedAtMs = performance.now()
        this.#lifecycle.emitEvent({
          kind: 'turn_finished',
          sessionId: input.sessionId,
          machineId: input.machineId,
          reason: `immediate_done:${input.taskId}`,
        })
        return {
          taskId: input.taskId,
          sessionId: input.sessionId,
          result,
          queuedAtMs,
          onlineEventAtMs,
          dispatchStartedAtMs,
          completedAtMs,
        }
      })
      return { state: 'dispatched_immediately', promise }
    }

    this.#lifecycle.emitEvent({
      kind: 'queued_machine_offline',
      sessionId: input.sessionId,
      machineId: input.machineId,
      reason: `queued:${input.taskId}`,
    })

    const promise = new Promise<WakeDispatchOutcome<T>>((resolvePromise, rejectPromise) => {
      const list = this.#queues.get(input.machineId) ?? []
      list.push({
        taskId: input.taskId,
        sessionId: input.sessionId,
        machineId: input.machineId,
        queuedAtMs,
        run: () => input.dispatch(),
        resolve: (outcome) => {
          resolvePromise(outcome as WakeDispatchOutcome<T>)
        },
        reject: rejectPromise,
      })
      this.#queues.set(input.machineId, list)
    })
    return { state: 'queued_machine_offline', promise }
  }

  dispose(): void {
    if (this.#disposed) return
    this.#disposed = true
    this.#disposeListener()
    for (const list of this.#queues.values()) {
      for (const entry of list) {
        entry.reject(new Error(`Wake queue disposed before machine ${entry.machineId} came online.`))
      }
    }
    this.#queues.clear()
  }
}

function roundMs(value: number): number {
  return Math.round(value * 1000) / 1000
}

function computeMedianMs(samples: readonly number[]): number {
  if (samples.length === 0) return 0
  const sorted = [...samples].sort((a, b) => a - b)
  const mid = Math.floor(sorted.length / 2)
  const val = sorted.length % 2 === 1
    ? (sorted[mid] ?? 0)
    : (((sorted[mid - 1] ?? 0) + (sorted[mid] ?? 0)) / 2)
  return roundMs(val)
}

function waitForPortMessage(
  port: MessagePort,
  predicate: (msg: Record<string, unknown>) => boolean,
  description: string,
  timeoutMs = 5_000,
): Promise<Record<string, unknown>> {
  return new Promise<Record<string, unknown>>((resolvePromise, rejectPromise) => {
    let settled = false
    const onMessage = (raw: unknown): void => {
      if (settled || !isPlainRecord(raw)) return
      if (!predicate(raw)) return
      settled = true
      clearTimeout(timer)
      port.off('message', onMessage)
      resolvePromise(raw)
    }
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      port.off('message', onMessage)
      rejectPromise(new Error(`Timed out after ${String(timeoutMs)}ms waiting for port message: ${description}`))
    }, timeoutMs)
    timer.unref()
    port.on('message', onMessage)
  })
}

async function measurePtyV10BinaryPingRtts(
  ptySocketPath: string,
  ptyId: string,
  rounds: number,
): Promise<readonly number[]> {
  const sessionIdHash = hashPtySessionId(ptyId)
  const socket = await new Promise<ReturnType<typeof createConnection>>((resolveConn, rejectConn) => {
    const conn = createConnection(ptySocketPath)
    let settled = false
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      conn.destroy()
      rejectConn(new Error(`Timed out connecting to PTY v10 socket ${ptySocketPath}`))
    }, 3_000)
    timer.unref()
    conn.once('connect', () => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolveConn(conn)
    })
    conn.once('error', (err: Error) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      conn.destroy()
      rejectConn(err)
    })
  })

  try {
    const decoder = new LengthPrefixedFrameDecoder()
    let pendingPong: {
      readonly expectedHex: string
      readonly resolve: () => void
      readonly reject: (err: Error) => void
    } | null = null

    socket.on('data', (chunk: Buffer) => {
      const frames = decoder.push(chunk)
      for (const frame of frames) {
        if (frame.byteLength < 2 || frame[0] !== LOCAL_IPC_TAG_PTY_V10) continue
        const decoded = decodePtyV10Frame(frame.subarray(1))
        if (decoded.kind !== PTY_V10_FRAME_KINDS.PONG || pendingPong === null) continue
        const active = pendingPong
        pendingPong = null
        const gotHex = Buffer.from(decoded.payload).toString('hex')
        if (decoded.sessionIdHash !== sessionIdHash || gotHex !== active.expectedHex) {
          active.reject(new Error(`Unexpected PTY v10 PONG mismatch (gotHex=${gotHex}, expected=${active.expectedHex}).`))
        } else {
          active.resolve()
        }
      }
    })

    const rtts: number[] = []
    for (let i = 0; i < rounds; i += 1) {
      const nonce = randomBytes(8)
      const pingFrame = encodePtyV10Frame({
        kind: PTY_V10_FRAME_KINDS.PING,
        sessionIdHash,
        payload: nonce,
      })
      const tagged = Buffer.allocUnsafe(1 + pingFrame.byteLength)
      tagged[0] = LOCAL_IPC_TAG_PTY_V10
      tagged.set(pingFrame, 1)

      const started = performance.now()
      await new Promise<void>((resolvePong, rejectPong) => {
        const timer = setTimeout(() => {
          pendingPong = null
          rejectPong(new Error(`PTY v10 binary PING round ${String(i)} timed out.`))
        }, 3_000)
        timer.unref()
        pendingPong = {
          expectedHex: nonce.toString('hex'),
          resolve: () => {
            clearTimeout(timer)
            resolvePong()
          },
          reject: (err: Error) => {
            clearTimeout(timer)
            rejectPong(err)
          },
        }
        socket.write(encodeLengthPrefixed(tagged))
      })
      rtts.push(roundMs(performance.now() - started))
    }
    return rtts
  } finally {
    socket.destroy()
  }
}

function buildWebAuthnAuthData(rpId: string, flags: number, signCount: number): Buffer {
  const rpIdHash = createHash('sha256').update(rpId, 'utf8').digest()
  const out = Buffer.allocUnsafe(37)
  rpIdHash.copy(out, 0)
  out[32] = flags
  out.writeUInt32BE(signCount, 33)
  return out
}

function corruptBase64UrlSignature(sigB64Url: string): string {
  const buf = Buffer.from(sigB64Url, 'base64url')
  if (buf.byteLength === 0) throw new Error('Cannot corrupt empty signature.')
  buf[buf.byteLength - 1] = (buf[buf.byteLength - 1] ?? 0) ^ 0xff
  return buf.toString('base64url')
}

async function runE2e4a(ctx: ScenarioContext): Promise<Readonly<Record<string, unknown>>> {
  const hubDir = await ctx.resources.createTempDir('e2e4a-hub')
  const daemonDir = await ctx.resources.createTempDir('e2e4a-daemon')
  const workDir = await ctx.resources.createTempDir('e2e4a-work')
  const authDir = await ctx.resources.createTempDir('e2e4a-auth')
  const prefsDir = await ctx.resources.createTempDir('e2e4a-prefs')

  const cleanupCallbacks: (() => Promise<void> | void)[] = []
  let activePtyId: string | undefined
  let hubHandle: StandaloneBrokerHandle | undefined
  let pairedMachineId: MachineId | undefined

  try {
    // ========================================================================
    // 1. Offline Machine Auto-Wake Queue -> Remote git.probeFact
    // ========================================================================
    const hub = await startStandaloneBroker({ host: '127.0.0.1', port: 0, dataDir: hubDir })
    ctx.resources.trackBroker(hub)
    hubHandle = hub
    const hubIdentity = hub.store.getPublicIdentity()

    const issued = hub.broker.issuePairingToken({
      kind: 'persistent',
      suggestedName: 'e2e4a-wake-node',
      defaultTags: ['e2e', 'e2e4a', 'phase2'],
    })

    const joinRun = await runTsxCli(
      CLI_BIN_PATH,
      ['daemon', 'join', '--stdin-token', '--profile-dir', daemonDir, '--allow-loopback', '--yes', '--json'],
      {
        stdinText: `${issued.token}\n`,
        resources: ctx.resources,
        label: 'e2e4a-cli-join',
      },
    )
    ctx.assert(joinRun.exitCode === 0, 'cli_daemon_join_succeeded', {
      exitCode: joinRun.exitCode,
      pid: joinRun.pid,
    })

    const parsedJoin: unknown = JSON.parse(joinRun.stdout.trim())
    if (!isPlainRecord(parsedJoin) || typeof parsedJoin['machineId'] !== 'string' || !isValidMachineId(parsedJoin['machineId'])) {
      throw new Error(`Invalid CLI join JSON output: ${joinRun.stdout}`)
    }
    const machineId: MachineId = parsedJoin['machineId']
    pairedMachineId = machineId
    const parsedSas = extractJoinSas(parsedJoin)
    if (parsedSas === null) {
      throw new Error(`CLI join output missing SAS: ${joinRun.stdout}`)
    }
    await confirmSasViaHttp(hub.url, machineId, parsedSas.shortCode)

    // Initialize a real temp Git repository on the machine while dshd-core remains offline.
    const repoDir = join(workDir, 'wake-repo')
    await mkdir(repoDir, { recursive: true })
    await execFileAsync('git', ['init', '-b', 'main'], { cwd: repoDir })
    await execFileAsync('git', ['config', 'user.name', 'DSH E2E4A'], { cwd: repoDir })
    await execFileAsync('git', ['config', 'user.email', 'e2e4a@example.invalid'], { cwd: repoDir })
    await writeFile(join(repoDir, 'README.md'), '# E2E4A Wake Queue Repo\n', 'utf8')
    await execFileAsync('git', ['add', 'README.md'], { cwd: repoDir })
    await execFileAsync('git', ['commit', '--no-gpg-sign', '-m', 'initial e2e4a commit'], { cwd: repoDir })
    const { stdout: headShaRaw } = await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: repoDir })
    const expectedHeadSha = headShaRaw.trim()

    // Confirm broker reports machine offline and RPC fails closed with MACHINE_OFFLINE.
    await waitUntil('broker marks paired machine offline after join exit', () => (
      hub.broker.getMachine(machineId)?.status === 'offline'
    ), 5_000, 30)

    let offlineErrorCode: string | null = null
    try {
      await dispatchSignedRpc(hub, machineId, 'git.probeFact', { cwd: repoDir }, {
        grantTier: 'read_only',
        workspaceRoot: workDir,
        writePaths: [],
      })
    } catch (error: unknown) {
      if (error instanceof DaemonRegistryError) {
        offlineErrorCode = error.code
      } else {
        throw error
      }
    }
    ctx.assert(
      hub.broker.getMachine(machineId)?.status === 'offline' && offlineErrorCode === 'MACHINE_OFFLINE',
      'offline_machine_rpc_fails_closed_machine_offline',
      { machineId, status: hub.broker.getMachine(machineId)?.status ?? null, errorCode: offlineErrorCode },
    )

    // Enqueue git.probeFact into a real queued_machine_offline auto-wake queue subscribed to Hub online events.
    const lifecycle = new SessionLifecycleHostService()
    const wakeQueue = new OfflineMachineAutoWakeQueue(hub, lifecycle)
    cleanupCallbacks.push(() => {
      wakeQueue.dispose()
    })

    const wakeSessionId = 'sess_e2e4a_wake'
    const wakeTaskId = 'task_e2e4a_git_probe'
    let dispatchInvocationCount = 0
    const queued = wakeQueue.enqueue({
      taskId: wakeTaskId,
      sessionId: wakeSessionId,
      machineId,
      dispatch: async () => {
        dispatchInvocationCount += 1
        return dispatchSignedRpc(hub, machineId, 'git.probeFact', { cwd: repoDir }, {
          grantTier: 'read_only',
          workspaceRoot: workDir,
          writePaths: [],
        })
      },
    })
    ctx.assert(
      queued.state === 'queued_machine_offline'
        && lifecycle.getState(wakeSessionId)?.status === 'queued_machine_offline'
        && wakeQueue.pendingCount(machineId) === 1
        && dispatchInvocationCount === 0,
      'task_enqueued_in_queued_machine_offline_wake_queue',
      {
        wakeSessionId,
        wakeTaskId,
        lifecycleStatus: lifecycle.getState(wakeSessionId)?.status ?? null,
        pendingCount: wakeQueue.pendingCount(machineId),
      },
    )

    // Spawn real dshd-core child process -> Noise_NK WSS connect -> Hub online transition -> immediate auto-wake dispatch.
    const daemon = spawnDshdCore(daemonDir, workDir, ctx.resources, 'e2e4a-dshd-core')
    const wakeOutcome = await queued.promise
    await waitForDaemonOnline(hub, machineId, daemonDir, daemon.pid, daemon)

    const wakeRpcRes = wakeOutcome.result
    ctx.assert(wakeRpcRes.ok, 'auto_wake_dispatched_remote_git_probe_fact', wakeRpcRes.ok ? undefined : { error: wakeRpcRes.error })
    if (!wakeRpcRes.ok || wakeRpcRes.result.kind !== 'json') {
      throw new Error('Auto-wake git.probeFact RPC did not return JSON result.')
    }
    const gitFact = parseRpcJsonResult(wakeRpcRes.result.payloadJson) as {
      readonly isRepo: boolean
      readonly branch: string | null
      readonly headSha: string | null
      readonly dirty: boolean
    }
    const wakeTriggerDelayMs = roundMs(wakeOutcome.dispatchStartedAtMs - wakeOutcome.onlineEventAtMs)
    const wakeRpcLatencyMs = roundMs(wakeOutcome.completedAtMs - wakeOutcome.dispatchStartedAtMs)
    ctx.assert(
      gitFact.isRepo
        && gitFact.branch === 'main'
        && gitFact.headSha === expectedHeadSha
        && GIT_SHA_RE.test(gitFact.headSha)
        && !gitFact.dirty
        && dispatchInvocationCount === 1
        && wakeQueue.pendingCount(machineId) === 0
        && lifecycle.getState(wakeSessionId)?.status === 'ready',
      'auto_wake_git_probe_fact_accurate',
      {
        isRepo: gitFact.isRepo,
        branch: gitFact.branch,
        headSha: gitFact.headSha,
        wakeTriggerDelayMs,
        wakeRpcLatencyMs,
        dshdCorePid: daemon.pid,
      },
    )

    // ========================================================================
    // 2. Real 0ms Local Fast-Path (DirectAttachTicket -> direct-attach-worker -> 0600 Unix IPC -> PTY v10)
    // ========================================================================
    const rwPolicy = {
      grantTier: 'workspace_write' as const,
      workspaceRoot: workDir,
      writePaths: [workDir],
    }
    const ptyCreateRes = await dispatchSignedRpc(hub, machineId, 'pty.create', {
      cwd: workDir,
      shell: '/bin/sh',
      cols: 100,
      rows: 30,
    }, rwPolicy)
    ctx.assert(ptyCreateRes.ok, 'pty_v10_session_created_for_direct_attach')
    if (!ptyCreateRes.ok || ptyCreateRes.result.kind !== 'json') {
      throw new Error('pty.create failed for e2e4a direct-attach.')
    }
    const createdPty = parseRpcJsonResult(ptyCreateRes.result.payloadJson) as {
      readonly ptyId: string
      readonly pid: number
      readonly backend: string
    }
    activePtyId = createdPty.ptyId

    const ptyPingRes = await dispatchSignedRpc(hub, machineId, 'pty.ping', {}, rwPolicy)
    ctx.assert(ptyPingRes.ok, 'pty_v10_host_ping_verified')
    if (!ptyPingRes.ok || ptyPingRes.result.kind !== 'json') {
      throw new Error('pty.ping failed for e2e4a.')
    }
    const ptyPing = parseRpcJsonResult(ptyPingRes.result.payloadJson) as {
      readonly pid: number
      readonly protocolVersion: number
    }
    ctx.resources.trackDetachedPty(daemonDir, ptyPing.pid, createdPty.pid)

    const ptyMarker = 'E2E4A_LOCAL_FAST_PATH_OK'
    const writeMarkerRes = await dispatchSignedRpc(hub, machineId, 'pty.write', {
      ptyId: createdPty.ptyId,
      data: `echo ${ptyMarker}\n`,
    }, rwPolicy)
    ctx.assert(writeMarkerRes.ok, 'pty_marker_written')

    await waitUntil('PTY scrollback contains E2E4A_LOCAL_FAST_PATH_OK', async () => {
      const snap = await dispatchSignedRpc(hub, machineId, 'pty.snapshot', { ptyId: createdPty.ptyId }, rwPolicy)
      if (!snap.ok || snap.result.kind !== 'json') return false
      const parsed = parseRpcJsonResult(snap.result.payloadJson) as { readonly scrollback: string }
      return parsed.scrollback.includes(ptyMarker)
    }, 10_000, 50)

    const profilePaths = resolveProfilePaths(daemonDir)
    const dshdSockCheck = await verifyLocalSocketPermissions(profilePaths.controlSocketPath)
    const ptySockCheck = await verifyLocalSocketPermissions(profilePaths.ptySocketPath)
    ctx.assert(
      dshdSockCheck.ok
        && (dshdSockCheck.mode & 0o077) === 0
        && ptySockCheck.ok
        && (ptySockCheck.mode & 0o077) === 0,
      'local_unix_sockets_strict_0600_verified',
      {
        dshdSockModeOctal: dshdSockCheck.ok ? dshdSockCheck.mode.toString(8) : dshdSockCheck.code,
        ptySockModeOctal: ptySockCheck.ok ? ptySockCheck.mode.toString(8) : ptySockCheck.code,
      },
    )

    const ptyTicket = await hub.broker.mintDirectAttachTicket({
      machineId,
      clientSessionId: 'e2e4a-direct-session',
      authEpoch: 0,
      scope: { kind: 'pty', ptyId: createdPty.ptyId },
      ttlMs: 60_000,
    })

    // Connect via real direct-attach-worker bridge over Node MessageChannel -> <profileDir>/dshd.sock -> dshd-pty v10.
    const fastPathChannel = new MessageChannel()
    cleanupCallbacks.push(() => {
      fastPathChannel.port1.close()
      fastPathChannel.port2.close()
    })

    const readyPromise = waitForPortMessage(
      fastPathChannel.port1,
      msg => msg['type'] === 'ready',
      'direct-attach ready',
    )
    const helloAckPromise = waitForPortMessage(
      fastPathChannel.port1,
      (msg) => {
        if (msg['type'] !== 'control' || !isPlainRecord(msg['payload'])) return false
        const id = msg['payload']['id']
        return typeof id === 'string' && id.startsWith('dat_hello_')
      },
      'direct-attach hello handshake reply',
    )

    const fastPathBridge = await createDirectAttachBridge(fastPathChannel.port2, {
      ticket: ptyTicket,
      socketPath: profilePaths.controlSocketPath,
      hubEd25519PubHex: hubIdentity.hubEd25519PubHex,
      minAuthEpoch: 0,
    })
    cleanupCallbacks.push(() => {
      fastPathBridge.close('scenario_cleanup')
    })
    const readyMsg = await readyPromise
    const helloMsg = await helloAckPromise
    const helloPayload = isPlainRecord(helloMsg['payload']) ? helloMsg['payload'] : null
    const helloResult = helloPayload !== null && isPlainRecord(helloPayload['result']) ? helloPayload['result'] : null
    const helloSession = helloResult !== null && isPlainRecord(helloResult['session']) ? helloResult['session'] : null
    ctx.assert(
      readyMsg['ticketId'] === ptyTicket.payload.ticketId
        && helloPayload?.['ok'] === true
        && helloSession?.['ptyId'] === createdPty.ptyId
        && typeof helloResult?.['scrollback'] === 'string'
        && helloResult['scrollback'].includes(ptyMarker),
      'direct_attach_worker_authenticated_live_dshd_sock',
      { ticketId: ptyTicket.payload.ticketId, ptyId: createdPty.ptyId },
    )

    // Measure 5 real framed PTY exchanges over DirectAttachBridge -> <profileDir>/dshd.sock -> dshd-pty v10.
    const directAttachRttSamplesMs: number[] = []
    for (let round = 0; round < 5; round += 1) {
      const reqId = `e2e4a_fastpath_${String(round)}`
      const replyPromise = waitForPortMessage(
        fastPathChannel.port1,
        msg => msg['type'] === 'control' && isPlainRecord(msg['payload']) && msg['payload']['id'] === reqId,
        `fast-path exchange ${String(round)}`,
      )
      const t0 = performance.now()
      fastPathChannel.port1.postMessage({
        type: 'rpc',
        id: reqId,
        method: 'pty.snapshot',
        params: { round },
      })
      const reply = await replyPromise
      const rttMs = roundMs(performance.now() - t0)
      directAttachRttSamplesMs.push(rttMs)

      const payload = isPlainRecord(reply['payload']) ? reply['payload'] : null
      const result = payload !== null && isPlainRecord(payload['result']) ? payload['result'] : null
      const sessionInfo = result !== null && isPlainRecord(result['session']) ? result['session'] : null
      if (
        payload?.['ok'] !== true
        || sessionInfo?.['ptyId'] !== createdPty.ptyId
        || typeof result?.['scrollback'] !== 'string'
        || !result['scrollback'].includes(ptyMarker)
      ) {
        throw new Error(`Unexpected fast-path reply on round ${String(round)}: ${JSON.stringify(reply)}`)
      }
    }
    const medianDirectAttachRttMs = computeMedianMs(directAttachRttSamplesMs)

    // Also measure 5 real framed PTY v10 9-byte binary PING/PONG exchanges on <profileDir>/pty/pty-v10.sock.
    const ptyV10PingRttSamplesMs = await measurePtyV10BinaryPingRtts(profilePaths.ptySocketPath, createdPty.ptyId, 5)
    const medianPtyV10PingRttMs = computeMedianMs(ptyV10PingRttSamplesMs)

    ctx.assert(
      directAttachRttSamplesMs.length === 5
        && medianDirectAttachRttMs < 15
        && ptyV10PingRttSamplesMs.length === 5
        && medianPtyV10PingRttMs < 15,
      'local_fast_path_rtt_under_15ms',
      {
        directAttachRttSamplesMs,
        medianDirectAttachRttMs,
        ptyV10PingRttSamplesMs,
        medianPtyV10PingRttMs,
      },
    )

    fastPathBridge.close('rtt_measurement_done')
    fastPathChannel.port1.close()
    fastPathChannel.port2.close()

    // Security check 2a: Tampered ticket signature MUST be rejected both locally AND by live dshd-core.
    const tamperedSigTicket: DirectAttachTicket = {
      payload: ptyTicket.payload,
      signatureB64Url: corruptBase64UrlSignature(ptyTicket.signatureB64Url),
    }

    const tamperedLocalChannel = new MessageChannel()
    let localTamperRejected = false
    try {
      await createDirectAttachBridge(tamperedLocalChannel.port2, {
        ticket: tamperedSigTicket,
        socketPath: profilePaths.controlSocketPath,
        hubEd25519PubHex: hubIdentity.hubEd25519PubHex,
        minAuthEpoch: 0,
      })
    } catch (error: unknown) {
      localTamperRejected = error instanceof Error && error.message.toLowerCase().includes('signature')
    } finally {
      tamperedLocalChannel.port1.close()
      tamperedLocalChannel.port2.close()
    }

    // Bypass local pubkey verification so tampered ticket actually hits live dshd-core over dshd.sock.
    const tamperedServerChannel = new MessageChannel()
    let tamperedServerBridge: DirectAttachBridge | undefined
    let serverTamperError = ''
    try {
      const serverReplyPromise = waitForPortMessage(
        tamperedServerChannel.port1,
        msg => msg['type'] === 'control' && isPlainRecord(msg['payload']),
        'server-side tampered ticket rejection',
      )
      tamperedServerBridge = await createDirectAttachBridge(tamperedServerChannel.port2, {
        ticket: tamperedSigTicket,
        socketPath: profilePaths.controlSocketPath,
      })
      const serverReply = await serverReplyPromise
      const payload = isPlainRecord(serverReply['payload']) ? serverReply['payload'] : null
      if (payload?.['ok'] === false && typeof payload['error'] === 'string') {
        serverTamperError = payload['error']
      }
    } finally {
      tamperedServerBridge?.close('tamper_probe_done')
      tamperedServerChannel.port1.close()
      tamperedServerChannel.port2.close()
    }

    ctx.assert(
      localTamperRejected && serverTamperError.includes('invalid_signature'),
      'tampered_direct_attach_ticket_rejected_client_and_daemon',
      { localTamperRejected, serverTamperError },
    )

    // Security check 2b: Wrong-scope tickets MUST be rejected by live dshd-core.
    const roWorkspaceTicket = await hub.broker.mintDirectAttachTicket({
      machineId,
      clientSessionId: 'e2e4a-ro-scope',
      authEpoch: 0,
      scope: { kind: 'workspace_files', workspaceRoot: workDir, readOnly: true },
      ttlMs: 60_000,
    })
    const wrongScopeChannel = new MessageChannel()
    let wrongScopeBridge: DirectAttachBridge | undefined
    let nonFsRejectedError = ''
    let roWriteRejectedError = ''
    try {
      const helloRejectPromise = waitForPortMessage(
        wrongScopeChannel.port1,
        msg => msg['type'] === 'control' && isPlainRecord(msg['payload']),
        'workspace_files scope rejects non-fs hello',
      )
      wrongScopeBridge = await createDirectAttachBridge(wrongScopeChannel.port2, {
        ticket: roWorkspaceTicket,
        socketPath: profilePaths.controlSocketPath,
        hubEd25519PubHex: hubIdentity.hubEd25519PubHex,
        minAuthEpoch: 0,
      })
      const helloReject = await helloRejectPromise
      const helloErrPayload = isPlainRecord(helloReject['payload']) ? helloReject['payload'] : null
      if (helloErrPayload?.['ok'] === false && typeof helloErrPayload['error'] === 'string') {
        nonFsRejectedError = helloErrPayload['error']
      }

      const roWriteId = 'e2e4a_ro_write_probe'
      const roWritePromise = waitForPortMessage(
        wrongScopeChannel.port1,
        msg => msg['type'] === 'control' && isPlainRecord(msg['payload']) && msg['payload']['id'] === roWriteId,
        'workspace_files readOnly rejects fs.writeFile',
      )
      wrongScopeChannel.port1.postMessage({
        type: 'rpc',
        id: roWriteId,
        method: 'fs.writeFile',
        params: { path: join(workDir, 'should-not-write.txt'), content: 'blocked' },
      })
      const roWriteReply = await roWritePromise
      const roWritePayload = isPlainRecord(roWriteReply['payload']) ? roWriteReply['payload'] : null
      if (roWritePayload?.['ok'] === false && typeof roWritePayload['error'] === 'string') {
        roWriteRejectedError = roWritePayload['error']
      }
    } finally {
      wrongScopeBridge?.close('wrong_scope_probe_done')
      wrongScopeChannel.port1.close()
      wrongScopeChannel.port2.close()
    }

    const wrongPtyTicket = await hub.broker.mintDirectAttachTicket({
      machineId,
      clientSessionId: 'e2e4a-wrong-pty',
      authEpoch: 0,
      scope: { kind: 'pty', ptyId: 'pty_nonexistent_wrong_scope' },
      ttlMs: 60_000,
    })
    const wrongPtyChannel = new MessageChannel()
    let wrongPtyBridge: DirectAttachBridge | undefined
    let wrongPtyError = ''
    try {
      const wrongPtyReplyPromise = waitForPortMessage(
        wrongPtyChannel.port1,
        msg => msg['type'] === 'control' && isPlainRecord(msg['payload']),
        'wrong ptyId scope rejection',
      )
      wrongPtyBridge = await createDirectAttachBridge(wrongPtyChannel.port2, {
        ticket: wrongPtyTicket,
        socketPath: profilePaths.controlSocketPath,
        hubEd25519PubHex: hubIdentity.hubEd25519PubHex,
        minAuthEpoch: 0,
      })
      const wrongPtyReply = await wrongPtyReplyPromise
      const wrongPtyPayload = isPlainRecord(wrongPtyReply['payload']) ? wrongPtyReply['payload'] : null
      if (wrongPtyPayload?.['ok'] === false && typeof wrongPtyPayload['error'] === 'string') {
        wrongPtyError = wrongPtyPayload['error']
      }
    } finally {
      wrongPtyBridge?.close('wrong_pty_probe_done')
      wrongPtyChannel.port1.close()
      wrongPtyChannel.port2.close()
    }

    ctx.assert(
      nonFsRejectedError.includes('fs.*')
        && roWriteRejectedError.includes('read-only')
        && !existsSync(join(workDir, 'should-not-write.txt'))
        && wrongPtyError.length > 0,
      'wrong_scope_direct_attach_tickets_rejected',
      { nonFsRejectedError, roWriteRejectedError, wrongPtyError },
    )

    // ========================================================================
    // 3A. Passkey (PasskeyChallengeStore + ES256 WebAuthn) + AuthEpochController Ticket Revocation
    // ========================================================================
    const sessionStore = new SessionStore(authDir, 30 * 60_000, 24 * 60 * 60_000)
    const authEpochController = new AuthEpochController(sessionStore)
    const challengeStore = new PasskeyChallengeStore()
    cleanupCallbacks.push(() => {
      challengeStore.clearAll()
      authEpochController.dispose()
      sessionStore.close()
    })

    const rpId = 'localhost'
    const expectedOrigin = 'http://127.0.0.1:3080'
    const username = 'owner'
    const initialAuthEpoch = authEpochController.getEpoch(username)

    // Generate real ES256 (P-256 / prime256v1) authenticator keypair.
    const es256Pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
    const spkiDerB64Url = Buffer.from(
      es256Pair.publicKey.export({ format: 'der', type: 'spki' }),
    ).toString('base64url')
    const credentialId = randomBytes(24).toString('base64url')

    // Registration ceremony (`webauthn.create`) + single-use challenge burn check.
    const regPending = challengeStore.create({
      purpose: 'register',
      rpId,
      expectedOrigins: [expectedOrigin],
      username,
      authEpoch: initialAuthEpoch,
    })
    const regOptions = buildPasskeyRegistrationOptions({
      challenge: regPending,
      rpName: 'DSH Cloud Hub E2E4A',
      username,
      excludeCredentials: [],
    })
    const regConsumed = challengeStore.consume(regPending.challenge, 'register')
    const regReplay = challengeStore.consume(regPending.challenge, 'register')
    ctx.assert(
      regOptions.challenge === regPending.challenge
        && regConsumed !== undefined
        && regReplay === undefined,
      'passkey_register_challenge_single_use_consumed',
      { rpId, algCount: regOptions.pubKeyCredParams.length },
    )
    if (regConsumed === undefined) throw new Error('Registration challenge unexpectedly missing.')

    const regClientDataJson = Buffer.from(JSON.stringify({
      type: 'webauthn.create',
      challenge: regConsumed.challenge,
      origin: expectedOrigin,
      crossOrigin: false,
    }), 'utf8').toString('base64url')
    const regAuthData = buildWebAuthnAuthData(
      rpId,
      WEBAUTHN_FLAGS.USER_PRESENT | WEBAUTHN_FLAGS.USER_VERIFIED,
      0,
    ).toString('base64url')

    const regVerified = verifyPasskeyRegistration({
      expectedChallenge: regConsumed,
      credentialId,
      clientDataJSON: regClientDataJson,
      authenticatorData: regAuthData,
      publicKeySpki: spkiDerB64Url,
      publicKeyAlgorithm: COSE_ALG_ES256,
      transports: ['internal'],
      requireUserVerification: true,
    })
    ctx.assert(
      regVerified.ok && regVerified.algorithm === COSE_ALG_ES256 && regVerified.credentialId === credentialId,
      'passkey_es256_registration_verified',
      regVerified.ok
        ? { algorithm: regVerified.algorithm, signCount: regVerified.signCount }
        : { code: regVerified.code, message: regVerified.message },
    )
    if (!regVerified.ok) throw new Error(`Passkey registration failed: ${regVerified.code}`)

    sessionStore.registerPasskey({
      credentialId: regVerified.credentialId,
      username,
      publicKeySpki: regVerified.publicKeySpki,
      algorithm: regVerified.algorithm,
      signCount: regVerified.signCount,
      label: 'E2E4A ES256 Security Key',
      transports: regVerified.transports,
      authEpoch: initialAuthEpoch,
    })

    // Login assertion ceremony (`webauthn.get`) with real ES256 signature + signCount monotonicity.
    const loginPending = challengeStore.create({
      purpose: 'login',
      rpId,
      expectedOrigins: [expectedOrigin],
      username,
    })
    const loginOptions = buildPasskeyLoginOptions({
      challenge: loginPending,
      allowCredentials: [{ type: 'public-key', id: credentialId, transports: ['internal'] }],
    })
    const loginConsumed = challengeStore.consume(loginPending.challenge, 'login')
    const loginReplay = challengeStore.consume(loginPending.challenge, 'login')
    ctx.assert(
      loginOptions.challenge === loginPending.challenge
        && loginConsumed !== undefined
        && loginReplay === undefined,
      'passkey_login_challenge_single_use_consumed',
    )
    if (loginConsumed === undefined) throw new Error('Login challenge unexpectedly missing.')

    const loginClientDataBytes = Buffer.from(JSON.stringify({
      type: 'webauthn.get',
      challenge: loginConsumed.challenge,
      origin: expectedOrigin,
      crossOrigin: false,
    }), 'utf8')
    const loginAuthDataBytes = buildWebAuthnAuthData(
      rpId,
      WEBAUTHN_FLAGS.USER_PRESENT | WEBAUTHN_FLAGS.USER_VERIFIED,
      1,
    )
    const loginClientDataHash = createHash('sha256').update(loginClientDataBytes).digest()
    const signedPayload = Buffer.concat([loginAuthDataBytes, loginClientDataHash])
    const es256SigB64Url = sign('sha256', signedPayload, {
      key: es256Pair.privateKey,
      dsaEncoding: 'der',
    }).toString('base64url')

    const storedPasskey = sessionStore.getPasskey(credentialId)
    if (storedPasskey === undefined) throw new Error('Persisted passkey not found in SQLite.')

    const assertVerified = verifyPasskeyAssertion({
      expectedChallenge: loginConsumed,
      clientDataJSON: loginClientDataBytes.toString('base64url'),
      authenticatorData: loginAuthDataBytes.toString('base64url'),
      signature: es256SigB64Url,
      storedPublicKeySpki: storedPasskey.publicKeySpki,
      storedAlgorithm: storedPasskey.algorithm,
      storedSignCount: storedPasskey.signCount,
      requireUserVerification: true,
    })
    const tamperedAssert = verifyPasskeyAssertion({
      expectedChallenge: loginConsumed,
      clientDataJSON: loginClientDataBytes.toString('base64url'),
      authenticatorData: loginAuthDataBytes.toString('base64url'),
      signature: corruptBase64UrlSignature(es256SigB64Url),
      storedPublicKeySpki: storedPasskey.publicKeySpki,
      storedAlgorithm: storedPasskey.algorithm,
      storedSignCount: storedPasskey.signCount,
      requireUserVerification: true,
    })
    const signCountAdvanced = sessionStore.updatePasskeySignCount(credentialId, 0, 1)
    const staleCounterAssert = verifyPasskeyAssertion({
      expectedChallenge: loginConsumed,
      clientDataJSON: loginClientDataBytes.toString('base64url'),
      authenticatorData: loginAuthDataBytes.toString('base64url'),
      signature: es256SigB64Url,
      storedPublicKeySpki: storedPasskey.publicKeySpki,
      storedAlgorithm: storedPasskey.algorithm,
      storedSignCount: 1,
      requireUserVerification: true,
    })

    ctx.assert(
      assertVerified.ok
        && assertVerified.newSignCount === 1
        && assertVerified.userVerified
        && signCountAdvanced
        && !tamperedAssert.ok
        && tamperedAssert.code === 'INVALID_PASSKEY_SIGNATURE'
        && !staleCounterAssert.ok
        && staleCounterAssert.code === 'PASSKEY_SIGN_COUNT_INVALID',
      'passkey_es256_assertion_and_negative_guards_verified',
      {
        newSignCount: assertVerified.ok ? assertVerified.newSignCount : -1,
        tamperedCode: tamperedAssert.ok ? 'NONE' : tamperedAssert.code,
        staleCounterCode: staleCounterAssert.ok ? 'NONE' : staleCounterAssert.code,
      },
    )

    // Mint a real session + DirectAttachTicket under initialAuthEpoch, then bump AuthEpochController to revoke it.
    const issuedSession = sessionStore.createSession({
      username,
      passkeyId: credentialId,
      ipAddress: '127.0.0.1',
      userAgent: 'DSH-E2E4A/1.0',
    })
    const oldEpochTicket = await hub.broker.mintDirectAttachTicket({
      machineId,
      clientSessionId: issuedSession.session.publicId,
      authEpoch: issuedSession.session.authEpoch,
      scope: { kind: 'pty', ptyId: createdPty.ptyId },
      ttlMs: 60_000,
    })

    const preBumpEpochCheck = authEpochController.validateDirectAttachTicketEpoch(
      oldEpochTicket.payload.clientSessionId,
      oldEpochTicket.payload.authEpoch,
    )
    const preBumpLocalCheck = verifyDirectAttachTicketLocal(oldEpochTicket, {
      hubEd25519PubHex: hubIdentity.hubEd25519PubHex,
      minAuthEpoch: authEpochController.getEpoch(username),
    })

    // Connect a live DirectAttachBridge wired to AuthEpochController revocation fan-out.
    const epochBridgeChannel = new MessageChannel()
    const epochState: {
      bridge?: DirectAttachBridge
      closeReason: string | null
      observedBumpEpoch: number | null
    } = {
      closeReason: null,
      observedBumpEpoch: null,
    }
    const disposeEpochSub = authEpochController.onChange((event) => {
      epochState.observedBumpEpoch = event.authEpoch
      if (epochState.bridge !== undefined && epochState.bridge.authEpoch < event.authEpoch) {
        epochState.bridge.close('auth_epoch_revoked')
      }
    })
    cleanupCallbacks.push(() => {
      disposeEpochSub()
      epochState.bridge?.close('scenario_cleanup')
      epochBridgeChannel.port1.close()
      epochBridgeChannel.port2.close()
    })

    const liveEpochBridge = await createDirectAttachBridge(epochBridgeChannel.port2, {
      ticket: oldEpochTicket,
      socketPath: profilePaths.controlSocketPath,
      hubEd25519PubHex: hubIdentity.hubEd25519PubHex,
      minAuthEpoch: authEpochController.getEpoch(username),
      onClosed: (reason) => {
        epochState.closeReason = reason
      },
    })
    epochState.bridge = liveEpochBridge
    const preBumpBridgeOpen = !liveEpochBridge.closed

    const bumpEvent = authEpochController.bumpEpoch(username, { reason: 'passkey_revoked' })
    const postBumpBridgeClosed = epochState.bridge.closed
    const postBumpEpochCheck = authEpochController.validateDirectAttachTicketEpoch(
      oldEpochTicket.payload.clientSessionId,
      oldEpochTicket.payload.authEpoch,
    )
    const postBumpLocalCheck = verifyDirectAttachTicketLocal(oldEpochTicket, {
      hubEd25519PubHex: hubIdentity.hubEd25519PubHex,
      minAuthEpoch: bumpEvent.authEpoch,
    })

    // Re-attaching with the old DirectAttachTicket under the bumped minAuthEpoch MUST fail closed.
    const revokedAttachChannel = new MessageChannel()
    let revokedAttachRejected = false
    try {
      await createDirectAttachBridge(revokedAttachChannel.port2, {
        ticket: oldEpochTicket,
        socketPath: profilePaths.controlSocketPath,
        hubEd25519PubHex: hubIdentity.hubEd25519PubHex,
        minAuthEpoch: bumpEvent.authEpoch,
      })
    } catch (error: unknown) {
      revokedAttachRejected = error instanceof Error && error.message.includes('authEpoch')
    } finally {
      revokedAttachChannel.port1.close()
      revokedAttachChannel.port2.close()
    }

    ctx.assert(
      preBumpEpochCheck.ok
        && preBumpLocalCheck.ok
        && preBumpBridgeOpen
        && bumpEvent.previousEpoch === initialAuthEpoch
        && bumpEvent.authEpoch === initialAuthEpoch + 1
        && epochState.observedBumpEpoch === bumpEvent.authEpoch
        && postBumpBridgeClosed
        && epochState.closeReason === 'auth_epoch_revoked'
        && !postBumpEpochCheck.ok
        && postBumpEpochCheck.reason === 'session_inactive_or_epoch_revoked'
        && !postBumpLocalCheck.ok
        && postBumpLocalCheck.reason === 'auth_epoch_revoked'
        && revokedAttachRejected,
      'auth_epoch_bump_invalidated_old_direct_attach_ticket_and_bridge',
      {
        previousEpoch: bumpEvent.previousEpoch,
        newAuthEpoch: bumpEvent.authEpoch,
        bridgeCloseReason: epochState.closeReason,
        controllerRejectReason: postBumpEpochCheck.ok ? 'NONE' : postBumpEpochCheck.reason,
        localRejectReason: postBumpLocalCheck.ok ? 'NONE' : postBumpLocalCheck.reason,
        revokedAttachRejected,
      },
    )

    // ========================================================================
    // 3B. Real client-preferences Monotonic serverRev + HTTP 409 Stale expectedServerRev Conflict Guard
    // ========================================================================
    const prefsCtx = new Context()
    cleanupCallbacks.push(async () => {
      await prefsCtx.fiber.dispose()
    })
    type OwnerPeer = NonNullable<Parameters<WebRoute['handler']>[2]>
    const peerAbort = new AbortController()
    const ownerPeer: OwnerPeer = {
      id: 'e2e4a-owner' as OwnerPeer['id'],
      ctx: prefsCtx,
      principal: { kind: 'owner' },
      signal: peerAbort.signal,
      interactions: 'none',
      dispose: () => {
        peerAbort.abort()
        return Promise.resolve()
      },
    }
    prefsCtx.effect(() => () => {
      void ownerPeer.dispose()
    })
    prefsCtx.on('webserver/authorize', () => ({ kind: 'allow', peer: ownerPeer }))
    await prefsCtx.plugin(WebServer, { host: '127.0.0.1', port: 0 }).await()
    await prefsCtx.plugin(Storage).await()
    await prefsCtx.plugin(StorageSqlite, { path: join(prefsDir, 'client-prefs.sqlite') }).await()
    await prefsCtx.plugin(StorageDomain, { backend: 'sqlite' }).await()
    await prefsCtx.plugin(ClientPreferences).await()

    const emittedRevs: number[] = []
    prefsCtx.on('client-preferences/changed', (event) => {
      emittedRevs.push(event.serverRev)
    })

    const prefsUrl = `${prefsCtx.webServer.getOrigin()}${ClientPreferences.CLIENT_PREFS_PATH}`

    // Initial GET -> serverRev 0.
    const get0Res = await fetch(prefsUrl)
    const get0Raw: unknown = await get0Res.json()
    const get0Body = isPlainRecord(get0Raw) ? get0Raw : null
    ctx.assert(
      get0Res.status === 200
        && get0Body?.['serverRev'] === 0
        && get0Res.headers.get('etag') === ClientPreferences.formatServerRevEtag(0),
      'client_prefs_initial_snapshot_rev_0',
      { status: get0Res.status, serverRev: get0Body?.['serverRev'] ?? null, etag: get0Res.headers.get('etag') },
    )

    // First PATCH with expectedServerRev: 0 -> advances monotonically to serverRev 1.
    const patch1Res = await fetch(prefsUrl, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        expectedServerRev: 0,
        set: { theme: 'dark', sidebarDensity: 'compact' },
      }),
    })
    const patch1Raw: unknown = await patch1Res.json()
    const patch1Body = isPlainRecord(patch1Raw) ? patch1Raw : null
    ctx.assert(
      patch1Res.status === 200
        && patch1Body?.['ok'] === true
        && patch1Body['updated'] === true
        && patch1Body['serverRev'] === 1
        && patch1Res.headers.get('etag') === ClientPreferences.formatServerRevEtag(1),
      'client_prefs_patch_1_incremented_server_rev',
      { status: patch1Res.status, serverRev: patch1Body?.['serverRev'] ?? null, etag: patch1Res.headers.get('etag') },
    )

    // Second PATCH with expectedServerRev: 1 -> advances monotonically to serverRev 2.
    const patch2Res = await fetch(prefsUrl, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        expectedServerRev: 1,
        set: { theme: 'midnight' },
      }),
    })
    const patch2Raw: unknown = await patch2Res.json()
    const patch2Body = isPlainRecord(patch2Raw) ? patch2Raw : null
    ctx.assert(
      patch2Res.status === 200
        && patch2Body?.['ok'] === true
        && patch2Body['updated'] === true
        && patch2Body['serverRev'] === 2
        && patch2Res.headers.get('etag') === ClientPreferences.formatServerRevEtag(2),
      'client_prefs_patch_2_incremented_server_rev',
      { status: patch2Res.status, serverRev: patch2Body?.['serverRev'] ?? null, etag: patch2Res.headers.get('etag') },
    )

    // Stale expectedServerRev (1 while current is 2) -> HTTP 409 Conflict with authoritative snapshot!
    const staleBodyRes = await fetch(prefsUrl, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        expectedServerRev: 1,
        set: { theme: 'stale-overwrite' },
      }),
    })
    const staleBodyRaw: unknown = await staleBodyRes.json()
    const staleBodyJson = isPlainRecord(staleBodyRaw) ? staleBodyRaw : null
    const staleBodyValues = staleBodyJson !== null && isPlainRecord(staleBodyJson['values']) ? staleBodyJson['values'] : null

    // Stale If-Match ETag header ("rev-0" while current is 2) -> HTTP 409 Conflict!
    const staleEtagRes = await fetch(prefsUrl, {
      method: 'PATCH',
      headers: {
        'content-type': 'application/json',
        'if-match': ClientPreferences.formatServerRevEtag(0),
      },
      body: JSON.stringify({
        set: { theme: 'stale-etag-overwrite' },
      }),
    })
    const staleEtagRaw: unknown = await staleEtagRes.json()
    const staleEtagJson = isPlainRecord(staleEtagRaw) ? staleEtagRaw : null

    // Final GET confirms rejected stale mutations never corrupted authoritative state.
    const getFinalRes = await fetch(prefsUrl)
    const getFinalRaw: unknown = await getFinalRes.json()
    const getFinalBody = isPlainRecord(getFinalRaw) ? getFinalRaw : null
    const getFinalValues = getFinalBody !== null && isPlainRecord(getFinalBody['values']) ? getFinalBody['values'] : null

    ctx.assert(
      staleBodyRes.status === 409
        && staleBodyJson?.['code'] === 'server-rev-conflict'
        && staleBodyJson['expectedServerRev'] === 1
        && staleBodyJson['serverRev'] === 2
        && staleBodyValues?.['theme'] === 'midnight'
        && staleBodyRes.headers.get('etag') === ClientPreferences.formatServerRevEtag(2)
        && staleEtagRes.status === 409
        && staleEtagJson?.['code'] === 'server-rev-conflict'
        && staleEtagJson['serverRev'] === 2
        && getFinalRes.status === 200
        && getFinalBody?.['serverRev'] === 2
        && getFinalValues?.['theme'] === 'midnight'
        && getFinalValues['sidebarDensity'] === 'compact'
        && emittedRevs.length === 2
        && emittedRevs[0] === 1
        && emittedRevs[1] === 2,
      'client_prefs_stale_expected_server_rev_returns_http_409',
      {
        staleBodyStatus: staleBodyRes.status,
        staleEtagStatus: staleEtagRes.status,
        conflictCode: staleBodyJson?.['code'] ?? null,
        finalServerRev: getFinalBody?.['serverRev'] ?? null,
        emittedRevs,
      },
    )

    return {
      machineId,
      sasShortCode: parsedSas.shortCode,
      dshdCorePid: daemon.pid,
      ptyId: createdPty.ptyId,
      ptyHostPid: ptyPing.pid,
      ptyChildPid: createdPty.pid,
      gitBranch: gitFact.branch,
      gitHeadSha: gitFact.headSha,
      wakeTriggerDelayMs,
      wakeRpcLatencyMs,
      directAttachRttSamplesMs,
      medianDirectAttachRttMs,
      ptyV10PingRttSamplesMs,
      medianPtyV10PingRttMs,
      passkeyAlgorithm: COSE_ALG_ES256,
      authEpochBeforeBump: bumpEvent.previousEpoch,
      authEpochAfterBump: bumpEvent.authEpoch,
      clientPrefsFinalServerRev: getFinalBody?.['serverRev'] ?? -1,
      clientPrefsConflictStatus: staleBodyRes.status,
      clientPrefsEmittedRevs: emittedRevs,
    }
  } finally {
    if (hubHandle !== undefined && pairedMachineId !== undefined && activePtyId !== undefined) {
      await dispatchSignedRpc(hubHandle, pairedMachineId, 'pty.kill', {
        ptyId: activePtyId,
        signal: 'SIGTERM',
      }, {
        grantTier: 'workspace_write',
        workspaceRoot: workDir,
        writePaths: [workDir],
      }).catch(() => undefined)
    }
    for (const cb of [...cleanupCallbacks].reverse()) {
      try {
        await cb()
      } catch (_err) {
        // Best-effort local cleanup prior to HarnessResourceTracker teardown.
      }
    }
  }
}

function rawWsDataToBuffer(rawData: WebSocket.RawData): Buffer {
  if (Buffer.isBuffer(rawData)) return rawData
  if (Array.isArray(rawData)) return Buffer.concat(rawData)
  return Buffer.from(rawData)
}

function openRelayPeerWs(
  url: string,
  headers: Readonly<Record<string, string>>,
  resources: HarnessResourceTracker,
  timeoutMs = 10_000,
): Promise<WebSocket> {
  return new Promise<WebSocket>((resolvePromise, rejectPromise) => {
    const ws = new WebSocket(url, { headers })
    resources.trackWebSocket(ws)
    let settled = false
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      ws.terminate()
      rejectPromise(new Error(`Timed out opening relay peer WebSocket (${url}).`))
    }, timeoutMs)
    timer.unref()

    ws.once('open', () => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolvePromise(ws)
    })
    ws.once('unexpected-response', (_req, res) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      ws.terminate()
      rejectPromise(new Error(`Unexpected HTTP ${String(res.statusCode ?? 0)} opening relay peer (${url}).`))
    })
    ws.once('error', (err) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      rejectPromise(err)
    })
  })
}

function openRelayPeerWsAndCaptureFirstMessage(
  url: string,
  headers: Readonly<Record<string, string>>,
  resources: HarnessResourceTracker,
  timeoutMs = 10_000,
): Promise<{ readonly ws: WebSocket; readonly firstMessage: Buffer }> {
  return new Promise((resolvePromise, rejectPromise) => {
    const ws = new WebSocket(url, { headers })
    resources.trackWebSocket(ws)
    let settled = false
    let opened = false
    let firstMessage: Buffer | null = null

    const finishIfReady = (): void => {
      if (settled || !opened || firstMessage === null) return
      settled = true
      clearTimeout(timer)
      resolvePromise({ ws, firstMessage })
    }

    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      ws.terminate()
      rejectPromise(new Error(`Timed out opening relay peer & receiving flushed message (${url}).`))
    }, timeoutMs)
    timer.unref()

    // Attach message listener BEFORE 'open' so frames flushed immediately on upgrade are never missed.
    ws.once('message', (rawData: WebSocket.RawData) => {
      firstMessage = rawWsDataToBuffer(rawData)
      finishIfReady()
    })
    ws.once('open', () => {
      opened = true
      finishIfReady()
    })
    ws.once('unexpected-response', (_req, res) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      ws.terminate()
      rejectPromise(new Error(`Unexpected HTTP ${String(res.statusCode ?? 0)} opening relay peer (${url}).`))
    })
    ws.once('error', (err) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      rejectPromise(err)
    })
  })
}

function probeRelayUpgradeRejection(
  url: string,
  headers: Readonly<Record<string, string>>,
  resources: HarnessResourceTracker,
  timeoutMs = 10_000,
): Promise<{ readonly statusCode: number; readonly body: string }> {
  return new Promise((resolvePromise, rejectPromise) => {
    const ws = new WebSocket(url, { headers })
    resources.trackWebSocket(ws)
    let settled = false
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      ws.terminate()
      rejectPromise(new Error(`Timed out waiting for relay HTTP rejection (${url}).`))
    }, timeoutMs)
    timer.unref()

    ws.once('open', () => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      ws.terminate()
      rejectPromise(new Error(`Expected relay upgrade rejection, but WebSocket opened (${url}).`))
    })
    ws.once('unexpected-response', (_req, res) => {
      const chunks: Buffer[] = []
      res.on('data', (chunk: Buffer) => { chunks.push(chunk) })
      res.once('end', () => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        resolvePromise({
          statusCode: res.statusCode ?? 0,
          body: Buffer.concat(chunks).toString('utf8'),
        })
      })
    })
    ws.once('error', (err) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      rejectPromise(err)
    })
  })
}

function waitForNextWsMessage(ws: WebSocket, timeoutMs = 10_000): Promise<Buffer> {
  return new Promise<Buffer>((resolvePromise, rejectPromise) => {
    let settled = false
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      ws.off('message', onMsg)
      rejectPromise(new Error('Timed out waiting for next WebSocket message.'))
    }, timeoutMs)
    timer.unref()

    const onMsg = (rawData: WebSocket.RawData): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolvePromise(rawWsDataToBuffer(rawData))
    }
    ws.once('message', onMsg)
  })
}

function waitForWsClose(ws: WebSocket, timeoutMs = 10_000): Promise<{ readonly code: number; readonly reason: string }> {
  return new Promise((resolvePromise, rejectPromise) => {
    if (ws.readyState === WebSocket.CLOSED) {
      resolvePromise({ code: 1006, reason: '' })
      return
    }
    let settled = false
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      rejectPromise(new Error('Timed out waiting for WebSocket close.'))
    }, timeoutMs)
    timer.unref()

    ws.once('close', (code, reasonBuf) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolvePromise({ code, reason: reasonBuf.toString('utf8') })
    })
  })
}

async function attemptStaleDestroyEpochJoin(options: {
  readonly wsUrl: string
  readonly hubNoisePubHex: string
  readonly machineId: MachineId
  readonly tokenId: string
  readonly credentialSecret: string
  readonly staleDestroyEpoch: number
  readonly resources: HarnessResourceTracker
}): Promise<{
  readonly closeCode: number
  readonly closeReason: string
  readonly authAck: AuthAckFrame | null
}> {
  const daemonEd = generateEd25519KeyPair()
  const daemonNoise = generateX25519KeyPair()
  const initiator = createNoiseNKInitiator({ responderStaticPubHex: options.hubNoisePubHex })

  return new Promise((resolvePromise, rejectPromise) => {
    const ws = new WebSocket(options.wsUrl)
    options.resources.trackWebSocket(ws)

    let noiseSession: ReturnType<typeof initiator.readMessage2>['session'] | undefined
    let authAck: AuthAckFrame | null = null
    let settled = false

    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      ws.terminate()
      rejectPromise(new Error('Timed out waiting for Hub to fence stale destroyEpoch join.'))
    }, 10_000)
    timer.unref()

    ws.once('error', (err) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      rejectPromise(err)
    })

    ws.once('open', () => {
      ws.send(initiator.writeMessage1())
    })

    ws.on('message', (rawData: WebSocket.RawData) => {
      const bytes = rawWsDataToBuffer(rawData)
      if (noiseSession === undefined) {
        const done = initiator.readMessage2(bytes)
        noiseSession = done.session
        const claimNonce = randomBytes(16).toString('base64url')
        const claimMac = computeClaimMac(options.credentialSecret, {
          tokenId: options.tokenId,
          machineId: options.machineId,
          daemonPubHex: daemonEd.publicKeyHex,
          nonce: claimNonce,
        })
        const proofSig = signAuthHelloProof(daemonEd.privateKeyPem, {
          handshakeHashHex: done.handshakeHashHex,
          machineId: options.machineId,
          carrierEpoch: 99,
        })
        const hello: AuthHelloFrame = {
          type: 'auth_hello',
          machineId: options.machineId,
          daemonEd25519PubHex: daemonEd.publicKeyHex,
          daemonNoiseStaticPubHex: daemonNoise.publicKeyHex,
          carrierEpoch: 99,
          mode: 'pair',
          tokenId: options.tokenId,
          claimMac,
          claimNonce,
          credentialSecret: options.credentialSecret,
          carrierId: `stale_sbx_${randomBytes(4).toString('hex')}`,
          capabilities: {
            executionTiers: ['exec'],
            sandbox: 'none',
            detectedAcpEngines: [],
            hasDesktopGui: false,
            supportsDetachedPtyV10: true,
            supportsLocalPtc: true,
          },
          profile: {
            hostname: 'stale-ephemeral-probe',
            platform: 'darwin',
            arch: 'arm64',
            daemonVersion: DSHD_VERSION,
            protocolVersion: 1,
          },
          destroyEpoch: options.staleDestroyEpoch,
          proofSig,
        }
        ws.send(noiseSession.encrypt(encodeWireFrame(hello)))
        return
      }
      try {
        const decoded = decodeWireFrame(noiseSession.decrypt(bytes))
        if (decoded.type === 'auth_ack') {
          authAck = decoded
        }
      } catch (_err) {
        // Ignore trailing frames on close.
      }
    })

    ws.once('close', (code, reasonBuf) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolvePromise({
        closeCode: code,
        closeReason: reasonBuf.toString('utf8'),
        authAck,
      })
    })
  })
}

async function directoryContainsSecret(roots: readonly string[], secret: string): Promise<string | null> {
  const secretBuf = Buffer.from(secret, 'utf8')
  const queue = [...roots]
  while (queue.length > 0) {
    const current = queue.shift()
    if (current === undefined || !existsSync(current)) continue
    const entries = await readdir(current, { withFileTypes: true }).catch(() => [])
    for (const entry of entries) {
      const fullPath = join(current, entry.name)
      if (entry.isDirectory()) {
        queue.push(fullPath)
      } else if (entry.isFile()) {
        const data = await readFile(fullPath).catch(() => null)
        if (data !== null && data.includes(secretBuf)) {
          return fullPath
        }
      }
    }
  }
  return null
}

async function runE2e5(ctx: ScenarioContext): Promise<Readonly<Record<string, unknown>>> {
  const hubDir = await ctx.resources.createTempDir('e2e5-hub')
  const sandboxBaseDir = await ctx.resources.createTempDir('e2e5-sandboxes')
  const archiveDir = await ctx.resources.createTempDir('e2e5-archives')

  const cleanupCallbacks: (() => Promise<void> | void)[] = []

  try {
    // ========================================================================
    // Sub-part A: Real Ephemeral dshd Sandbox Lifecycle
    // ========================================================================
    const hub = await startStandaloneBroker({ host: '127.0.0.1', port: 0, dataDir: hubDir })
    ctx.resources.trackBroker(hub)
    const hubIdentity = hub.store.getPublicIdentity()

    let activeSandboxInstanceId = ''
    const adapter = new LocalProcessSandboxAdapter({
      dshdBinPath: DSHD_BIN_PATH,
      baseTempDir: sandboxBaseDir,
      allowLoopback: true,
      initGitRepo: true,
      cleanupOnDestroy: true,
      seedWorkspace: async (workspaceDir) => {
        await writeFile(join(workspaceDir, 'README.md'), '# Ephemeral Sandbox Repo\ninitial-line\n', 'utf8')
        await execFileAsync('git', ['add', 'README.md'], { cwd: workspaceDir })
        await execFileAsync('git', ['commit', '--no-gpg-sign', '-m', 'seed tracked file'], { cwd: workspaceDir })
      },
    })

    const registryBackend: SandboxDaemonRegistryBackend = {
      issuePairingToken: input => hub.broker.issuePairingToken(input),
      getHubUrl: () => hub.url,
      getMachine: machineId => hub.broker.getMachine(machineId),
      invoke: (machineId, method, params, opts) => {
        const workspaceDir = adapter.getWorkspaceDir(activeSandboxInstanceId) ?? '/'
        return hub.broker.invoke(machineId, method, params, {
          ...opts,
          policy: {
            grantTier: 'read_only',
            workspaceRoot: workspaceDir,
            writePaths: [],
          },
        })
      },
      revokeMachine: (machineId, reason, destroyEpoch) => hub.broker.revokeMachine(machineId, reason, destroyEpoch),
      store: hub.store,
    }

    const sandboxManager = new EphemeralSandboxManager({
      daemonRegistry: registryBackend,
      hubUrl: hub.url,
      archiveDir,
      adapters: [adapter],
      defaultProviderId: adapter.providerId,
      allowLoopbackHubUrl: true,
    })
    cleanupCallbacks.push(() => sandboxManager.dispose())

    const observedStates: SandboxLifecycleState[] = []
    let sandboxPid = -1
    const archiveProbe = { pidAliveDuringArchiving: false }
    const disposeLifecycleSub = sandboxManager.onLifecycleEvent((event) => {
      observedStates.push(event.state)
      if (event.state === 'archiving' && sandboxPid > 0) {
        archiveProbe.pidAliveDuringArchiving = isPidAlive(sandboxPid)
      }
    })
    cleanupCallbacks.push(disposeLifecycleSub)

    // 1. Provision ephemeral sandbox -> injects ONLY 5m DSH_JOIN_TOKEN -> real dshd auto-joins & reconnects online!
    const created = await sandboxManager.createSandbox({
      providerId: 'local-process',
      tags: ['e2e5', 'ephemeral', 'phase3'],
      idleSleepMs: 60_000,
      ttlMs: 300_000,
    })
    if (created.providerRef === undefined) {
      throw new Error('Ephemeral sandbox creation did not return a providerRef.')
    }
    activeSandboxInstanceId = created.providerRef.instanceId
    const resolvedPid = adapter.getProcessPid(created.providerRef.instanceId)
    const sandboxWorkspaceDir = adapter.getWorkspaceDir(created.providerRef.instanceId)
    if (resolvedPid === undefined || resolvedPid <= 0 || sandboxWorkspaceDir === undefined) {
      throw new Error('LocalProcessSandboxAdapter missing spawned PID or workspaceDir.')
    }
    sandboxPid = resolvedPid
    ctx.resources.trackProcess('e2e5-ephemeral-dshd', sandboxPid)

    ctx.assert(
      created.state === 'provisioning' && created.destroyEpoch === 1 && isPidAlive(sandboxPid),
      'ephemeral_sandbox_provisioned_with_join_token',
      {
        sandboxId: created.sandboxId,
        machineId: created.machineId,
        destroyEpoch: created.destroyEpoch,
        sandboxPid,
      },
    )

    // Wait for real ephemeral dshd child process to finish initial pair (epoch 1) AND stay online
    // after reconnect (epoch >= 2) carrying destroyEpoch=1 (directly verifying Bug Fix #1!).
    const onlineMachine = await waitUntil('ephemeral dshd Noise_NK auto-join and reconnect online', () => {
      if (!isPidAlive(sandboxPid)) {
        throw new Error(`Ephemeral dshd child process pid=${String(sandboxPid)} exited prematurely.`)
      }
      const node = hub.broker.getMachine(created.machineId)
      if (node !== undefined && node.status === 'online' && node.carrierEpoch >= 2) {
        return node
      }
      return false
    }, 20_000, 50)

    const runningRecord = sandboxManager.markRunning(created.sandboxId, created.destroyEpoch)
    ctx.assert(
      runningRecord.state === 'running'
        && onlineMachine.lifecycle === 'ephemeral'
        && onlineMachine.status === 'online'
        && onlineMachine.carrierEpoch >= 2,
      'ephemeral_dshd_auto_joined_and_reconnected_cleanly',
      {
        machineId: created.machineId,
        lifecycle: onlineMachine.lifecycle,
        carrierEpoch: onlineMachine.carrierEpoch,
        destroyEpoch: onlineMachine.destroyEpoch ?? null,
      },
    )

    // 2. Execute real remote fs.writeFile inside ephemeral sandbox git repo so uncommitted diff exists!
    const trackedReadmePath = join(sandboxWorkspaceDir, 'README.md')
    const modifiedContent = '# Ephemeral Sandbox Repo\ninitial-line\nmodified-by-remote-rpc-in-e2e5\n'
    const writeRes = await dispatchSignedRpc(hub, created.machineId, 'fs.writeFile', {
      path: trackedReadmePath,
      content: modifiedContent,
    }, {
      grantTier: 'workspace_write',
      workspaceRoot: sandboxWorkspaceDir,
      writePaths: [sandboxWorkspaceDir],
    })
    ctx.assert(
      writeRes.ok,
      'ephemeral_sandbox_remote_fs_write_succeeded',
      writeRes.ok ? { path: trackedReadmePath } : { error: writeRes.error },
    )

    // 3. Exercise idleSleep (running -> sleeping) and wake (sleeping -> running).
    const sleptRecord = await sandboxManager.sleep(created.sandboxId)
    const inspectSleeping = await sandboxManager.inspect(created.providerRef)
    ctx.assert(
      sleptRecord.state === 'sleeping' && sleptRecord.vmStatus === 'paused' && inspectSleeping.paused,
      'ephemeral_sandbox_idle_sleep_paused',
      { state: sleptRecord.state, vmStatus: sleptRecord.vmStatus, paused: inspectSleeping.paused },
    )

    const wokenRecord = await sandboxManager.wake(created.sandboxId)
    const inspectWoken = await sandboxManager.inspect(created.providerRef)
    const postWakeStat = await dispatchSignedRpc(hub, created.machineId, 'fs.stat', {
      path: trackedReadmePath,
    }, {
      grantTier: 'read_only',
      workspaceRoot: sandboxWorkspaceDir,
      writePaths: [],
    })
    ctx.assert(
      wokenRecord.state === 'running'
        && wokenRecord.vmStatus === 'running'
        && wokenRecord.wakeCount === 1
        && inspectWoken.running
        && postWakeStat.ok,
      'ephemeral_sandbox_woken_and_serving_rpc',
      { state: wokenRecord.state, wakeCount: wokenRecord.wakeCount, postWakeRpcOk: postWakeStat.ok },
    )

    // 4. Trigger destroy(sandboxId): archiving barrier exports real .patch verified by SHA-256
    // BEFORE killing the sandbox process, bumps monotonic destroyEpoch tombstone, then destroys.
    const destroyedRecord = await sandboxManager.destroy(created.sandboxId, 'manual_destroy')
    const archive = destroyedRecord.archive
    if (archive === undefined) {
      throw new Error('Destroyed ephemeral sandbox is missing pre-destroy .patch archive.')
    }
    const patchBytes = await readFile(archive.patchFilePath)
    const computedPatchSha256 = sha256Hex(patchBytes)
    const patchText = patchBytes.toString('utf8')
    const archiveMetaRaw = await readFile(archive.metadataFilePath, 'utf8')
    const archiveMeta: unknown = JSON.parse(archiveMetaRaw)
    const tombstoneEpoch = hub.store.getDestroyEpochTombstone(created.machineId)
    const sandboxDead = await waitForPidExit(sandboxPid, 3_000)

    const expectedTransitions: readonly SandboxLifecycleState[] = [
      'provisioning',
      'running',
      'sleeping',
      'running',
      'archiving',
      'destroyed',
    ]
    const transitionsMatch = observedStates.length === expectedTransitions.length
      && expectedTransitions.every((st, idx) => observedStates[idx] === st)

    ctx.assert(
      transitionsMatch
        && archiveProbe.pidAliveDuringArchiving
        && destroyedRecord.state === 'destroyed'
        && destroyedRecord.vmStatus === 'destroyed'
        && !destroyedRecord.inActiveSidebar
        && destroyedRecord.archiveBarrierDone
        && destroyedRecord.destroyEpoch === 2
        && tombstoneEpoch === 2
        && patchBytes.byteLength > 0
        && archive.hasDirtyChanges
        && archive.sizeBytes === patchBytes.byteLength
        && computedPatchSha256 === archive.sha256Hex
        && patchText.includes('diff --git')
        && patchText.includes('+modified-by-remote-rpc-in-e2e5')
        && isPlainRecord(archiveMeta)
        && archiveMeta['sha256Hex'] === archive.sha256Hex
        && sandboxDead,
      'ephemeral_sandbox_archived_patch_tombstoned_and_destroyed',
      {
        transitions: observedStates,
        pidAliveDuringArchiving: archiveProbe.pidAliveDuringArchiving,
        destroyEpoch: destroyedRecord.destroyEpoch,
        tombstoneEpoch,
        patchBytes: patchBytes.byteLength,
        patchSha256Prefix: computedPatchSha256.slice(0, 16),
        sandboxPidDead: sandboxDead,
      },
    )

    // 5. Prove fencing: stale destroyEpoch=1 rejected with DESTROY_EPOCH_STALE both in manager & live Hub Noise_NK WSS!
    const mgrFence = sandboxManager.validateJoinAttempt(created.sandboxId, 1)
    const lateToken = hub.broker.issuePairingToken({
      kind: 'ephemeral',
      preallocatedMachineId: created.machineId,
      destroyEpoch: 1,
      defaultTags: ['late-stale-probe'],
      originOptions: { allowLoopback: true, allowTailscale: true, allowPrivateLan: true },
    })
    const lateJoinOutcome = await attemptStaleDestroyEpochJoin({
      wsUrl: hub.wsUrl,
      hubNoisePubHex: hubIdentity.hubNoiseStaticPubHex,
      machineId: created.machineId,
      tokenId: lateToken.record.tokenId,
      credentialSecret: lateToken.payload.credentialSecret ?? '',
      staleDestroyEpoch: 1,
      resources: ctx.resources,
    })
    ctx.assert(
      !mgrFence.ok
        && mgrFence.code === 'DESTROY_EPOCH_STALE'
        && mgrFence.tombstoneEpoch === 2
        && lateJoinOutcome.closeCode === DAEMON_WS_CLOSE_CODES.DESTROY_EPOCH_STALE
        && lateJoinOutcome.authAck !== null
        && !lateJoinOutcome.authAck.ok
        && lateJoinOutcome.authAck.errorCode === 'DESTROY_EPOCH_STALE',
      'stale_destroy_epoch_fenced_with_destroy_epoch_stale',
      {
        managerCode: mgrFence.ok ? 'UNEXPECTED_OK' : mgrFence.code,
        wsCloseCode: lateJoinOutcome.closeCode,
        authAckErrorCode: lateJoinOutcome.authAck?.errorCode ?? null,
        tombstoneEpoch,
      },
    )

    // ========================================================================
    // Sub-part B: Zero-DB Blind E2EE dsh-relay
    // ========================================================================
    let simulatedMemoryBytes = 100 * 1024 * 1024
    const memoryLimitBytes = 1_000 * 1024 * 1024
    const relay = await startRelayServer({
      host: '127.0.0.1',
      port: 0,
      highWaterMarkBytes: 16 * 1024,
      lowWaterMarkBytes: 4 * 1024,
      backpressurePollIntervalMs: 10,
      memoryCheckIntervalMs: 0,
      maxEvictionsPerSweep: 1,
      memoryLimitBytes,
      evictHighRatio: 0.85,
      recoverLowRatio: 0.70,
      readMemoryUsageBytes: () => simulatedMemoryBytes,
    })
    cleanupCallbacks.push(() => relay.close())

    const healthResp = await fetch(`${relay.httpUrl}/healthz`)
    const healthJson: unknown = await healthResp.json()
    ctx.assert(
      healthResp.status === 200 && isPlainRecord(healthJson) && healthJson['ok'] === true,
      'zero_db_relay_started_and_healthy',
      { port: relay.port, httpUrl: relay.httpUrl },
    )

    // 1. Verify invalid rt-* preimage rejected (401/403) and query-string tokens rejected (401).
    const routeAuth = deriveStatelessRelayRouteAuth()
    const wrongRouteAuth = deriveStatelessRelayRouteAuth()

    const badPreimage = await probeRelayUpgradeRejection(
      `${relay.wsUrl}/relay/v1/${routeAuth.routeId}`,
      {
        authorization: `Bearer ${wrongRouteAuth.bearerPreimage}`,
        'x-dsh-relay-role': 'daemon',
        'x-dsh-relay-epoch': '1',
      },
      ctx.resources,
    )
    const mismatchedRoute = await probeRelayUpgradeRejection(
      `${relay.wsUrl}/relay/v1/${routeAuth.routeId}`,
      {
        authorization: `Bearer ${wrongRouteAuth.routeId}.${wrongRouteAuth.bearerPreimage}`,
        'x-dsh-relay-role': 'daemon',
        'x-dsh-relay-epoch': '1',
      },
      ctx.resources,
    )
    const queryTokenReject = await probeRelayUpgradeRejection(
      `${relay.wsUrl}/relay/v1/${routeAuth.routeId}?token=${encodeURIComponent(routeAuth.bearerPreimage)}`,
      {
        authorization: `Bearer ${routeAuth.bearerPreimage}`,
        'x-dsh-relay-role': 'daemon',
        'x-dsh-relay-epoch': '1',
      },
      ctx.resources,
    )
    ctx.assert(
      badPreimage.statusCode === 401
        && mismatchedRoute.statusCode === 403
        && queryTokenReject.statusCode === 401,
      'relay_rejects_invalid_preimage_route_mismatch_and_query_tokens',
      {
        badPreimageStatus: badPreimage.statusCode,
        mismatchedRouteStatus: mismatchedRoute.statusCode,
        queryTokenStatus: queryTokenReject.statusCode,
      },
    )

    // 2. Real end-to-end Noise_NK_25519_ChaChaPoly_SHA256 handshake + encrypted frames THROUGH dsh-relay!
    const relayRouteUrl = `${relay.wsUrl}/relay/v1/${routeAuth.routeId}`
    const relayHubWs = await openRelayPeerWs(
      relayRouteUrl,
      {
        authorization: `Bearer ${routeAuth.bearerPreimage}`,
        'x-dsh-relay-role': 'hub',
        'x-dsh-relay-epoch': '1',
      },
      ctx.resources,
    )
    const relayDaemonWs = await openRelayPeerWs(
      relayRouteUrl,
      {
        authorization: `Bearer ${routeAuth.bearerPreimage}`,
        'x-dsh-relay-role': 'daemon',
        'x-dsh-relay-epoch': '1',
      },
      ctx.resources,
    )

    const hubNoiseKeys = generateX25519KeyPair()
    const noiseInitiator = createNoiseNKInitiator({ responderStaticPubHex: hubNoiseKeys.publicKeyHex })
    const noiseResponder = createNoiseNKResponder({
      staticPrivateKeyDer: hubNoiseKeys.privateKeyDer,
      staticPublicKeyHex: hubNoiseKeys.publicKeyHex,
    })

    const msg1 = Buffer.from(noiseInitiator.writeMessage1())
    const hubMsg1Promise = waitForNextWsMessage(relayHubWs)
    relayDaemonWs.send(msg1)
    const relayedMsg1 = await hubMsg1Promise

    noiseResponder.readMessage1(relayedMsg1)
    const responderDone = noiseResponder.writeMessage2()
    const msg2 = Buffer.from(responderDone.message)
    const daemonMsg2Promise = waitForNextWsMessage(relayDaemonWs)
    relayHubWs.send(msg2)
    const relayedMsg2 = await daemonMsg2Promise
    const initiatorDone = noiseInitiator.readMessage2(relayedMsg2)

    const pingFrame: PingFrame = {
      type: 'ping',
      seq: 42,
      sentAtMs: Date.now(),
      carrierEpoch: 1,
    }
    const encryptedPing = Buffer.from(initiatorDone.session.encrypt(encodeWireFrame(pingFrame)))
    const hubEncryptedPingPromise = waitForNextWsMessage(relayHubWs)
    relayDaemonWs.send(encryptedPing)
    const relayedEncryptedPing = await hubEncryptedPingPromise
    const decryptedPing = decodeWireFrame(responderDone.session.decrypt(relayedEncryptedPing))

    const pongFrame: PongFrame = {
      type: 'pong',
      seq: 42,
      sentAtMs: pingFrame.sentAtMs,
      echoedAtMs: Date.now(),
      carrierEpoch: 1,
    }
    const encryptedPong = Buffer.from(responderDone.session.encrypt(encodeWireFrame(pongFrame)))
    const daemonEncryptedPongPromise = waitForNextWsMessage(relayDaemonWs)
    relayHubWs.send(encryptedPong)
    const relayedEncryptedPong = await daemonEncryptedPongPromise
    const decryptedPong = decodeWireFrame(initiatorDone.session.decrypt(relayedEncryptedPong))

    const relayBytesAfterNoise = relay.getMetrics().bytesForwarded
    ctx.assert(
      relayedMsg1.equals(msg1)
        && relayedMsg2.equals(msg2)
        && initiatorDone.handshakeHashHex === responderDone.handshakeHashHex
        && relayedEncryptedPing.equals(encryptedPing)
        && !relayedEncryptedPing.includes(Buffer.from('ping', 'utf8'))
        && decryptedPing.type === 'ping'
        && decryptedPing.seq === 42
        && relayedEncryptedPong.equals(encryptedPong)
        && decryptedPong.type === 'pong'
        && decryptedPong.seq === 42
        && relayBytesAfterNoise >= msg1.byteLength + msg2.byteLength + encryptedPing.byteLength + encryptedPong.byteLength,
      'relay_forwards_opaque_noise_nk_handshake_and_ciphertexts_bit_for_bit',
      {
        handshakeHashPrefix: initiatorDone.handshakeHashHex.slice(0, 16),
        bytesForwarded: relayBytesAfterNoise,
      },
    )

    // 3. Exercise TCP source read-pause backpressure (backpressurePauses >= 1, pausedPeers returns to 0).
    const bpRouteAuth = deriveStatelessRelayRouteAuth()
    const bpUrl = `${relay.wsUrl}/relay/v1/${bpRouteAuth.routeId}`
    const bpHubWs = await openRelayPeerWs(
      bpUrl,
      {
        authorization: `Bearer ${bpRouteAuth.bearerPreimage}`,
        'x-dsh-relay-role': 'hub',
        'x-dsh-relay-epoch': '1',
      },
      ctx.resources,
    )
    const bpPayload = randomBytes(24 * 1024)
    bpHubWs.send(bpPayload)

    const pausedMetrics = await waitUntil('relay engages source read-pause backpressure', () => {
      const m = relay.getMetrics()
      return m.backpressurePauses >= 1 && m.pausedPeers >= 1 ? m : false
    }, 5_000, 15)

    const { ws: bpDaemonWs, firstMessage: bpReceived } = await openRelayPeerWsAndCaptureFirstMessage(
      bpUrl,
      {
        authorization: `Bearer ${bpRouteAuth.bearerPreimage}`,
        'x-dsh-relay-role': 'daemon',
        'x-dsh-relay-epoch': '1',
      },
      ctx.resources,
    )
    const resumedMetrics = await waitUntil('relay resumes source reads after drain', () => {
      const m = relay.getMetrics()
      return m.pausedPeers === 0 ? m : false
    }, 5_000, 15)

    ctx.assert(
      pausedMetrics.backpressurePauses >= 1
        && pausedMetrics.pausedPeers >= 1
        && bpReceived.equals(bpPayload)
        && resumedMetrics.pausedPeers === 0,
      'relay_tcp_source_read_pause_backpressure_and_resume',
      {
        backpressurePauses: pausedMetrics.backpressurePauses,
        pausedPeersPeak: pausedMetrics.pausedPeers,
        pausedPeersAfterDrain: resumedMetrics.pausedPeers,
        deliveredBytes: bpReceived.byteLength,
      },
    )
    bpHubWs.close(1000)
    bpDaemonWs.close(1000)

    // 4. Exercise cgroup/RSS OOM hysteresis eviction (evictHighRatio -> 1013 highest-buffered route, 503 until below recoverLowRatio).
    const heavyRouteAuth = deriveStatelessRelayRouteAuth()
    const heavyHubWs = await openRelayPeerWs(
      `${relay.wsUrl}/relay/v1/${heavyRouteAuth.routeId}`,
      {
        authorization: `Bearer ${heavyRouteAuth.bearerPreimage}`,
        'x-dsh-relay-role': 'hub',
        'x-dsh-relay-epoch': '1',
      },
      ctx.resources,
    )
    const heavyClosePromise = waitForWsClose(heavyHubWs)
    heavyHubWs.send(randomBytes(12 * 1024))
    await waitUntil('heavy route buffers 12 KiB before OOM sweep', () => (
      relay.getMetrics().bufferedBytes >= 12 * 1024
    ), 5_000, 15)

    // Cross evictHighRatio (0.90 >= 0.85) -> highest-buffered route evicted with 1013.
    simulatedMemoryBytes = 900 * 1024 * 1024
    const sweep1 = relay.evaluateMemoryPressure()
    const heavyClose = await heavyClosePromise

    // Drop into hysteresis deadband (0.78 > 0.70 recoverLowRatio) -> new admission STILL blocked with 503!
    simulatedMemoryBytes = 780 * 1024 * 1024
    const admitRouteAuth = deriveStatelessRelayRouteAuth()
    const blocked503 = await probeRelayUpgradeRejection(
      `${relay.wsUrl}/relay/v1/${admitRouteAuth.routeId}`,
      {
        authorization: `Bearer ${admitRouteAuth.bearerPreimage}`,
        'x-dsh-relay-role': 'daemon',
        'x-dsh-relay-epoch': '1',
      },
      ctx.resources,
    )

    // Drop below recoverLowRatio (0.65 <= 0.70) -> hysteresis clears & admission succeeds!
    simulatedMemoryBytes = 650 * 1024 * 1024
    const recoveredMetrics = relay.getMetrics()
    const admittedWs = await openRelayPeerWs(
      `${relay.wsUrl}/relay/v1/${admitRouteAuth.routeId}`,
      {
        authorization: `Bearer ${admitRouteAuth.bearerPreimage}`,
        'x-dsh-relay-role': 'daemon',
        'x-dsh-relay-epoch': '1',
      },
      ctx.resources,
    )
    admittedWs.close(1000)
    relayHubWs.close(1000)
    relayDaemonWs.close(1000)

    ctx.assert(
      sweep1.evictedRouteIds.length === 1
        && sweep1.evictedRouteIds[0] === heavyRouteAuth.routeId
        && heavyClose.code === DEFAULT_OOM_EVICTION_CLOSE_CODE
        && blocked503.statusCode === 503
        && !recoveredMetrics.memoryPressure.evicting
        && recoveredMetrics.evictions >= 1,
      'relay_oom_hysteresis_evicts_highest_buffered_1013_and_blocks_503_until_recovery',
      {
        evictedRouteId: sweep1.evictedRouteIds[0] ?? null,
        evictionCloseCode: heavyClose.code,
        hysteresisAdmissionStatus: blocked503.statusCode,
        recoveredRatio: recoveredMetrics.memoryPressure.ratio,
        totalEvictions: recoveredMetrics.evictions,
      },
    )

    return {
      sandboxId: created.sandboxId,
      sandboxMachineId: created.machineId,
      sandboxPid,
      destroyEpoch: destroyedRecord.destroyEpoch,
      tombstoneEpoch,
      patchBytes: patchBytes.byteLength,
      patchSha256: computedPatchSha256,
      staleDestroyCloseCode: lateJoinOutcome.closeCode,
      relayPort: relay.port,
      relayBytesForwarded: relay.getMetrics().bytesForwarded,
      relayBackpressurePauses: pausedMetrics.backpressurePauses,
      relayEvictions: recoveredMetrics.evictions,
      relayEvictionCloseCode: heavyClose.code,
    }
  } finally {
    for (const cb of [...cleanupCallbacks].reverse()) {
      try {
        await cb()
      } catch (_err) {
        // Best-effort cleanup before HarnessResourceTracker teardown.
      }
    }
  }
}

async function runE2e4b(ctx: ScenarioContext): Promise<Readonly<Record<string, unknown>>> {
  const hubDir = await ctx.resources.createTempDir('e2e4b-hub')
  const daemonDir = await ctx.resources.createTempDir('e2e4b-daemon')
  const workDir = await ctx.resources.createTempDir('e2e4b-work')

  const cleanupCallbacks: (() => Promise<void> | void)[] = []

  try {
    // 1. Start real Hub broker, SessionLeaseManager, and real HTTP LlmLeaseProxyServer.
    const hub = await startStandaloneBroker({ host: '127.0.0.1', port: 0, dataDir: hubDir })
    ctx.resources.trackBroker(hub)

    const leaseManager = new SessionLeaseManager()
    let llmProxyAuthorizedCalls = 0
    const llmProxyServer = await startLlmLeaseProxyServer({
      store: leaseManager.llmProxy,
      host: '127.0.0.1',
      port: 0,
      onAuthorizedRequest: (_req, res, verified) => {
        llmProxyAuthorizedCalls += 1
        const payload = JSON.stringify({
          ok: true,
          leaseId: verified.lease.leaseId,
          sessionId: verified.sessionId,
          machineId: verified.machineId,
          leaseEpoch: verified.leaseEpoch,
          callIndex: llmProxyAuthorizedCalls,
        })
        res.writeHead(200, {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
          'content-length': Buffer.byteLength(payload),
        })
        res.end(payload)
      },
    })
    cleanupCallbacks.push(() => llmProxyServer.close())

    // 2. Pair & spawn real dshd-core child process configured with profile: 'runner' (+ ambient NMEM_AGENT_ID).
    const issued = hub.broker.issuePairingToken({
      kind: 'persistent',
      suggestedName: 'e2e4b-runner-node',
      defaultTags: ['e2e4b', 'runner', 'phase4'],
    })
    const joinRun = await runTsxCli(
      DSHD_BIN_PATH,
      ['join', '--stdin-token', '--profile-dir', daemonDir, '--allow-loopback', '--yes', '--json'],
      {
        stdinText: `${issued.token}\n`,
        env: { DSH_DAEMON_PROFILE: 'runner' },
        resources: ctx.resources,
        label: 'e2e4b-dshd-runner-join',
      },
    )
    ctx.assert(joinRun.exitCode === 0, 'runner_cli_join_succeeded', {
      exitCode: joinRun.exitCode,
      pid: joinRun.pid,
    })

    const jsonStartIdx = joinRun.stdout.indexOf('{')
    const parsedJoin: unknown = jsonStartIdx >= 0 ? JSON.parse(joinRun.stdout.slice(jsonStartIdx).trim()) : null
    if (!isPlainRecord(parsedJoin) || typeof parsedJoin['machineId'] !== 'string' || !isValidMachineId(parsedJoin['machineId'])) {
      throw new Error(`Invalid dshd join JSON output for e2e4b: ${joinRun.stdout}`)
    }
    const machineId: MachineId = parsedJoin['machineId']
    const sasObj = isPlainRecord(parsedJoin['sas']) ? parsedJoin['sas'] : null
    const sasShortCode = sasObj !== null && typeof sasObj['shortCode'] === 'string' ? sasObj['shortCode'] : null
    if (sasShortCode === null) {
      throw new Error(`Missing SAS shortCode in e2e4b join output: ${joinRun.stdout}`)
    }
    await confirmSasViaHttp(hub.url, machineId, sasShortCode)

    const daemon = spawnDshdCore(daemonDir, workDir, ctx.resources, 'e2e4b-dshd-runner', {
      DSH_DAEMON_PROFILE: 'runner',
      NMEM_AGENT_ID: 'ambient-untrusted-runner-agent',
    })
    await waitForDaemonOnline(hub, machineId, daemonDir, daemon.pid, daemon)

    const hubMachine = hub.broker.getMachine(machineId)
    const ipcStatus = await queryLocalDaemonIpc(daemonDir, { op: 'status' })
    const ipcCaps = ipcStatus !== null && isPlainRecord(ipcStatus['capabilities']) ? ipcStatus['capabilities'] : null
    ctx.assert(
      hubMachine !== undefined
        && hubMachine.status === 'online'
        && hubMachine.capabilities.executionTiers.includes('runner')
        && hubMachine.capabilities.detectedAcpEngines.includes('dsh-echo')
        && ipcStatus !== null
        && ipcStatus['profile'] === 'runner'
        && ipcCaps !== null
        && ipcCaps['acp'] === true,
      'runner_profile_and_acp_capabilities_advertised',
      {
        machineId,
        dshdRunnerPid: daemon.pid,
        executionTiers: hubMachine?.capabilities.executionTiers ?? [],
        profile: ipcStatus?.['profile'] ?? null,
        capabilitiesAcp: ipcCaps?.['acp'] ?? null,
      },
    )

    // 3. Execute SessionLease handover: master_owned -> handoff_pending -> worker_leased (leaseEpoch=1).
    const sessionId = 'sess_e2e4b_runner_handover'
    const receivedWireWalFrames: WalAppendFrame[] = []
    const disposeWalSub = hub.broker.onWalAppend((walMachineId, frame) => {
      if (walMachineId === machineId && frame.sessionId === sessionId) {
        receivedWireWalFrames.push(frame)
        leaseManager.handleWalAppendFrame(frame, walMachineId)
      }
    })
    cleanupCallbacks.push(disposeWalSub)

    const initialLease = leaseManager.getLeaseState(sessionId)
    const pendingLease = leaseManager.beginHandoff(sessionId, machineId)
    const committedPending = leaseManager.getLeaseState(sessionId)
    const activated = leaseManager.activateLease(sessionId, machineId, pendingLease.pendingLeaseEpoch)
    const committedActive = leaseManager.getLeaseState(sessionId)
    ctx.assert(
      initialLease.state === 'master_owned'
        && initialLease.leaseEpoch === 0
        && committedPending.state === 'handoff_pending'
        && pendingLease.pendingLeaseEpoch === 1
        && committedActive.state === 'worker_leased'
        && activated.state.leaseEpoch === 1
        && activated.llmLeaseToken.startsWith('llml_v1_'),
      'session_lease_handover_to_worker_leased_epoch_1',
      {
        sessionId,
        leaseEpoch: activated.state.leaseEpoch,
        llmLeaseId: activated.llmProxyLease.leaseId,
      },
    )

    // Mint memory-only StepCredentialLease + verify NMEM_AGENT_ID scrub helper & zero disk persistence.
    const stepSecret = `ephem_step_secret_${randomBytes(16).toString('hex')}`
    const stepRevokeTrace: { revokedAtMs: number | null; reason: string | null } = {
      revokedAtMs: null,
      reason: null,
    }
    const stepCred = leaseManager.issueStepCredential({
      sessionId,
      stepId: 'step_e2e4b_1',
      provider: 'github',
      envVarName: 'DSH_E2E4B_STEP_TOKEN',
      scopes: ['repo:read'],
      ttlMs: 60_000,
      secretValue: stepSecret,
      onRevoke: (_lease: StepCredentialLease, reason: string) => {
        stepRevokeTrace.revokedAtMs = performance.now()
        stepRevokeTrace.reason = reason
      },
    })
    const verifiedAgentId = 'verified-e2e4b-runner-agent'
    const sanitizedPreview = scrubAndInjectMemoryEnv(
      { NMEM_AGENT_ID: 'ambient-untrusted-runner-agent', PATH: '/usr/bin' },
      createDefaultNmemEnvScrub(verifiedAgentId),
      undefined,
      stepCred,
    )
    const secretOnDiskBefore = await directoryContainsSecret([hubDir, daemonDir, workDir], stepSecret)
    const stepCredPersistence: string = stepCred.lease.persistence
    ctx.assert(
      stepCredPersistence === 'memory_only_no_disk'
        && sanitizedPreview['NMEM_AGENT_ID'] === verifiedAgentId
        && sanitizedPreview['DSH_E2E4B_STEP_TOKEN'] === stepSecret
        && secretOnDiskBefore === null,
      'memory_only_step_credential_and_nmem_scrub_verified',
      {
        leaseId: stepCred.lease.leaseId,
        persistence: stepCredPersistence,
        injectedNmemAgentId: sanitizedPreview['NMEM_AGENT_ID'],
      },
    )

    // 4. Invoke real remote acp.listEngines, acp.spawn, and acp.prompt over Noise_NK WSS.
    const acpPolicy = await hub.broker.issuePolicyEnvelope({
      machineId,
      sessionId,
      turnId: 'turn_e2e4b_1',
      grantTier: 'workspace_write',
      workspaceRoot: workDir,
      writePaths: [workDir],
      allowNetwork: true,
      stepCredentialLeases: [stepCred.lease],
      nmemEnvScrub: createDefaultNmemEnvScrub(verifiedAgentId),
      ttlMs: 60_000,
    })

    const enginesResult = await hub.broker.invoke(machineId, 'acp.listEngines', {}, {
      policyEnvelope: acpPolicy,
    }) as {
      readonly runnerEnabled: boolean
      readonly profile: string
      readonly engines: readonly { readonly engineId: string; readonly available: boolean }[]
    }
    ctx.assert(
      enginesResult.runnerEnabled
        && enginesResult.profile === 'runner'
        && enginesResult.engines.some(e => e.engineId === 'dsh-echo' && e.available),
      'remote_acp_list_engines_succeeded',
      {
        runnerEnabled: enginesResult.runnerEnabled,
        availableEngines: enginesResult.engines.filter(e => e.available).map(e => e.engineId),
      },
    )

    const spawned = await hub.broker.invoke(
      machineId,
      'acp.spawn',
      {
        sessionId,
        engineId: 'dsh-echo',
        cwd: workDir,
        leaseEpoch: 1,
        llmProxyUrl: llmProxyServer.baseUrl,
        llmLeaseToken: activated.llmLeaseToken,
        enableReverseMcp: true,
        reverseMcpTools: ['board.get_task'],
      },
      {
        policyEnvelope: acpPolicy,
        stepLease: stepCred.lease,
      },
    ) as {
      readonly status: {
        readonly agentInstanceId: string
        readonly sessionId: string
        readonly leaseEpoch: number
        readonly state: string
        readonly reverseMcpActive: boolean
        readonly reverseMcpUrl?: string
        readonly hasLlmLeaseToken: boolean
        readonly scrubbedEnvKeys: readonly string[]
        readonly injectedNmemAgentId?: string
      }
      readonly walRecord: {
        readonly sessionId: string
        readonly leaseEpoch: number
        readonly seq: number
        readonly tsMs: number
        readonly eventJson: string
      }
    }
    const agentInstanceId = spawned.status.agentInstanceId
    const reverseMcpUrl = spawned.status.reverseMcpUrl ?? ''
    ctx.assert(
      spawned.status.state === 'idle'
        && spawned.status.leaseEpoch === 1
        && spawned.status.hasLlmLeaseToken
        && spawned.status.reverseMcpActive
        && reverseMcpUrl.startsWith('http://127.0.0.1:')
        && reverseMcpUrl.endsWith('/mcp')
        && spawned.status.scrubbedEnvKeys.includes('NMEM_AGENT_ID')
        && spawned.status.injectedNmemAgentId === verifiedAgentId,
      'remote_acp_spawn_started_loopback_reverse_mcp_proxy',
      {
        agentInstanceId,
        reverseMcpUrl,
        leaseEpoch: spawned.status.leaseEpoch,
      },
    )

    // Probe the real loopback ReverseMcpProxy directly: missing & wrong bearer MUST return HTTP 401!
    const mcpNoAuthResp = await fetch(reverseMcpUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'unauth-1', method: 'tools/list' }),
    })
    const mcpBadAuthResp = await fetch(reverseMcpUrl, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${'0'.repeat(64)}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'unauth-2', method: 'tools/list' }),
    })
    ctx.assert(
      mcpNoAuthResp.status === 401 && mcpBadAuthResp.status === 401,
      'loopback_reverse_mcp_proxy_rejects_missing_and_wrong_bearer_401',
      {
        noAuthStatus: mcpNoAuthResp.status,
        wrongBearerStatus: mcpBadAuthResp.status,
        reverseMcpUrl,
      },
    )

    // Invoke real remote acp.prompt -> hits real Hub LlmLeaseProxyServer (200), calls authorized loopback
    // ReverseMcpProxy (200), verifies NMEM_AGENT_ID scrub inside runner subprocess, and streams Turn WAL!
    const promptRes = await hub.broker.invoke(
      machineId,
      'acp.prompt',
      {
        agentInstanceId,
        leaseEpoch: 1,
        prompt: 'e2e4b live runner turn',
        execCommand: '/bin/sh',
        execArgs: ['-c', 'printf "nmem=%s" "$NMEM_AGENT_ID"'],
        reverseMcpCall: {
          method: 'tools/call',
          params: { name: 'board.get_task', arguments: { taskId: 'TASK-E2E4B' } },
        },
      },
      { policyEnvelope: acpPolicy },
    ) as {
      readonly llmProxyStatus?: number
      readonly output: string
      readonly reverseMcpResponse?: unknown
      readonly lastWalSeq: number
      readonly walRecords: readonly {
        readonly sessionId: string
        readonly leaseEpoch: number
        readonly seq: number
        readonly tsMs: number
        readonly eventJson: string
      }[]
    }

    const mcpRespObj = isPlainRecord(promptRes.reverseMcpResponse) ? promptRes.reverseMcpResponse : null
    const mcpResultObj = mcpRespObj !== null && isPlainRecord(mcpRespObj['result']) ? mcpRespObj['result'] : null

    // Wait for all Noise_NK wal_append frames emitted by acp.spawn + acp.prompt to commit in TurnWalStore.
    const expectedAckSeq = promptRes.lastWalSeq
    await waitUntil(`Turn WAL ackSeq reaches ${String(expectedAckSeq)}`, () => (
      leaseManager.turnWal.getAckSeq(sessionId, 1) >= expectedAckSeq
    ), 10_000, 25)

    // Simulate duplicate retransmit of (leaseEpoch=1, seq=1) -> verify idempotent deduplication!
    const epoch1 = parseLeaseEpoch(1)
    if (epoch1 === null) throw new Error('Invalid epoch 1')
    const dupRetransmit = leaseManager.appendWal({
      sessionId,
      leaseEpoch: epoch1,
      seq: 1,
      tsMs: spawned.walRecord.tsMs,
      eventJson: spawned.walRecord.eventJson,
      writerId: machineId,
    })

    const secretOnDiskDuringRun = await directoryContainsSecret([hubDir, daemonDir, workDir], stepSecret)
    const llmTokenOnDisk = await directoryContainsSecret([hubDir, daemonDir, workDir], activated.llmLeaseToken)

    ctx.assert(
      promptRes.llmProxyStatus === 200
        && llmProxyAuthorizedCalls === 1
        && mcpResultObj !== null
        && mcpResultObj['ok'] === true
        && mcpResultObj['sessionId'] === sessionId
        && mcpResultObj['leaseEpoch'] === 1
        && mcpResultObj['toolName'] === 'board.get_task'
        && promptRes.output === `nmem=${verifiedAgentId}`
        && receivedWireWalFrames.length >= expectedAckSeq
        && expectedAckSeq >= 2
        && dupRetransmit.ok
        && dupRetransmit.status === 'duplicate'
        && secretOnDiskDuringRun === null
        && llmTokenOnDisk === null,
      'remote_acp_prompt_llm_proxy_200_reverse_mcp_200_nmem_scrub_and_wal_dedup',
      {
        llmProxyStatus: promptRes.llmProxyStatus,
        llmProxyAuthorizedCalls,
        reverseMcpToolName: mcpResultObj?.['toolName'] ?? null,
        runnerSubprocessOutput: promptRes.output,
        committedWalSeq: expectedAckSeq,
        duplicateStatus: dupRetransmit.ok ? dupRetransmit.status : dupRetransmit.code,
      },
    )

    // 5. Simulate Runner Stall & Hard Fence (`fenceLease`):
    const fenceStartMs = performance.now()
    const fenceResult = await leaseManager.fenceLease(sessionId, 'heartbeat_timeout')
    const fencedLlmResp = await fetch(`${llmProxyServer.baseUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${activated.llmLeaseToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ sessionId, leaseEpoch: 1, prompt: 'post-fence-attempt' }),
    })
    const llmFenceTo401Ms = roundMs(performance.now() - fenceStartMs)
    const fencedLlmJson: unknown = await fencedLlmResp.json()
    const stepCredRevokeLatencyMs = stepRevokeTrace.revokedAtMs !== null
      ? roundMs(stepRevokeTrace.revokedAtMs - fenceStartMs)
      : roundMs(fenceResult.stepCredRevoke.maxLatencyMs)
    const reclaimedLeaseState = leaseManager.getLeaseState(sessionId)

    ctx.assert(
      reclaimedLeaseState.state === 'master_owned'
        && fenceResult.fencedEpoch === 1
        && fenceResult.nextEpoch === 2
        && fencedLlmResp.status === 401
        && isPlainRecord(fencedLlmJson)
        && fencedLlmJson['code'] === 'LLM_LEASE_REVOKED'
        && llmFenceTo401Ms < 50
        && stepRevokeTrace.revokedAtMs !== null
        && stepRevokeTrace.reason === 'lease_fenced:heartbeat_timeout'
        && fenceResult.stepCredRevoke.revokedCount === 1
        && fenceResult.stepCredRevoke.allWithinSla
        && fenceResult.stepCredRevoke.maxLatencyMs <= 10_000,
      'hard_fence_revokes_llm_401_and_step_cred_within_sla',
      {
        fencedEpoch: fenceResult.fencedEpoch,
        nextEpoch: fenceResult.nextEpoch,
        llmHttpStatusAfterFence: fencedLlmResp.status,
        llmFenceTo401Ms,
        llmStoreRevokeMs: roundMs(fenceResult.llmRevoke.elapsedMs),
        stepCredRevokeLatencyMs,
        stepCredMaxLatencyMs: roundMs(fenceResult.stepCredRevoke.maxLatencyMs),
        stepCredRevokeReason: stepRevokeTrace.reason,
      },
    )

    // Attempt stale Turn WAL append from fenced leaseEpoch=1 -> MUST be rejected with WAL_EPOCH_STALE!
    const staleWalAppend = leaseManager.appendWal({
      sessionId,
      leaseEpoch: epoch1,
      seq: expectedAckSeq + 1,
      tsMs: Date.now(),
      eventJson: JSON.stringify({ type: 'stale.after_fence' }),
      writerId: machineId,
    })
    const drainedWal = leaseManager.drainWal(sessionId)
    const drainedSeqs = drainedWal.map(rec => rec.seq)
    const expectedSeqs = Array.from({ length: expectedAckSeq }, (_v, idx) => idx + 1)
    const exactOrderedDedup = drainedWal.length === expectedAckSeq
      && drainedWal.every((rec, idx) => rec.leaseEpoch === 1 && rec.seq === expectedSeqs[idx])

    ctx.assert(
      !staleWalAppend.ok
        && staleWalAppend.code === 'WAL_EPOCH_STALE'
        && exactOrderedDedup,
      'fenced_wal_append_rejected_wal_epoch_stale_and_drain_deduplicated',
      {
        staleWalCode: staleWalAppend.ok ? 'UNEXPECTED_OK' : staleWalAppend.code,
        drainedCount: drainedWal.length,
        drainedSeqs,
      },
    )

    // Also verify live runner acp.prompt is rejected because its LLM token now gets HTTP 401!
    let postFencePromptRejected = false
    try {
      await hub.broker.invoke(
        machineId,
        'acp.prompt',
        { agentInstanceId, leaseEpoch: 1, prompt: 'should fail after fence' },
        { policyEnvelope: acpPolicy },
      )
    } catch (err: unknown) {
      postFencePromptRejected = formatUnknownError(err).includes('401')
    }
    ctx.assert(postFencePromptRejected, 'live_runner_prompt_blocked_by_revoked_llm_lease_401')

    // Dispose ACP instance and confirm ReverseMcpProxy tears down cleanly (loopback port refuses connections).
    const disposed = await hub.broker.invoke(machineId, 'acp.dispose', { agentInstanceId }, {
      policyEnvelope: acpPolicy,
    }) as {
      readonly state: string
      readonly reverseMcpActive: boolean
      readonly hasLlmLeaseToken: boolean
      readonly hasStepCredential: boolean
    }
    let reverseMcpDown = false
    try {
      const resp = await fetch(reverseMcpUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 'after-dispose', method: 'tools/list' }),
      })
      reverseMcpDown = resp.status === 401
    } catch (_connErr) {
      reverseMcpDown = true
    }
    ctx.assert(
      disposed.state === 'disposed'
        && !disposed.reverseMcpActive
        && !disposed.hasLlmLeaseToken
        && !disposed.hasStepCredential
        && reverseMcpDown,
      'acp_dispose_tore_down_reverse_mcp_proxy_and_scrubbed_credentials',
      {
        disposedState: disposed.state,
        reverseMcpActive: disposed.reverseMcpActive,
        reverseMcpUnreachable: reverseMcpDown,
      },
    )

    return {
      machineId,
      dshdRunnerPid: daemon.pid,
      sessionId,
      agentInstanceId,
      llmProxyPort: llmProxyServer.port,
      llmProxyAuthorizedCalls,
      llmFenceTo401Ms,
      stepCredRevokeLatencyMs,
      stepCredMaxLatencyMs: roundMs(fenceResult.stepCredRevoke.maxLatencyMs),
      committedWalCount: drainedWal.length,
      fencedEpoch: fenceResult.fencedEpoch,
      nextEpoch: fenceResult.nextEpoch,
    }
  } finally {
    for (const cb of [...cleanupCallbacks].reverse()) {
      try {
        await cb()
      } catch (_err) {
        // Best-effort cleanup before HarnessResourceTracker teardown.
      }
    }
  }
}

const MUTABLE_REGISTRY = new Map<string, ScenarioDefinition>()

/**
 * Register a live Cloud Hub E2E scenario into {@link SCENARIO_REGISTRY}.
 * Designed so Phases 2-5 (`e2e4a`, `e2e4b`, `e2e5`, `e2e6`, `e2e7`, `chaos`) plug into this harness cleanly.
 * @param definition - Scenario metadata and async runner.
 */
export function registerScenario(definition: ScenarioDefinition): void {
  MUTABLE_REGISTRY.set(definition.id, definition)
}

registerScenario({
  id: 'e2e1',
  phase: 'phase-1',
  title: 'Real Hub WSS + Real dshd Pairing / SAS / Noise_NK / Epoch Fencing / Make-Before-Break',
  run: runE2e1,
})

registerScenario({
  id: 'e2e2',
  phase: 'phase-1',
  title: 'Real Execution World (FS CAS, Git/Worktree, PTC Batch) + SIGKILL dshd-core Detached PTY v10 Survival',
  run: runE2e2,
})

registerScenario({
  id: 'e2e3',
  phase: 'phase-1',
  title: 'Hard Security Boundaries (dshfs://ro, read_only, writePaths/symlink escape, protected subpaths, NMEM_AGENT_ID)',
  run: runE2e3,
})

registerScenario({
  id: 'e2e4a',
  phase: 'phase-2',
  title: 'Offline Auto-Wake Queue -> Remote Git, 0ms Local Direct-Attach Fast-Path RTT, Passkey + authEpoch Revocation, Client-Prefs 409',
  run: runE2e4a,
})

registerScenario({
  id: 'e2e4b',
  phase: 'phase-4',
  title: 'Runner Profile SessionLease Handover + dshd.acp.* + Loopback Reverse MCP Proxy + Hard Fence (<50ms LLM 401, Step-Cred Revoke, WAL Dedup & Epoch Fence)',
  run: runE2e4b,
})

registerScenario({
  id: 'e2e5',
  phase: 'phase-3',
  title: 'Ephemeral dshd Sandbox Lifecycle (.patch SHA-256 Archive Barrier, idleSleep/wake, destroyEpoch Fence) + Zero-DB Blind E2EE dsh-relay',
  run: runE2e5,
})

async function writeSignedCapsuleFixture(
  capsulesDir: string,
  version: string,
  releaseKey: { readonly publicKeyHex: string; readonly privateKeyPem: string },
  options: {
    readonly receiptPath: string
    readonly upgradePolicy: DaemonCapsuleManifest['upgradePolicy']
    readonly exitImmediatelyCode?: number
  },
): Promise<{
  readonly scriptPath: string
  readonly manifest: DaemonCapsuleManifest
}> {
  const scriptPath = join(capsulesDir, `worker-${version}.mjs`)
  const scriptSource = options.exitImmediatelyCode !== undefined
    ? `process.exit(${String(options.exitImmediatelyCode)})\n`
    : [
      'import { writeFileSync } from \'node:fs\'',
      'const receipt = {',
      `  version: ${JSON.stringify(version)},`,
      '  pid: process.pid,',
      '  mallocArenaMax: process.env[\'MALLOC_ARENA_MAX\'] ?? null,',
      '  electronRunAsNode: process.env[\'ELECTRON_RUN_AS_NODE\'] ?? null,',
      '  dshDaemonHome: process.env[\'DSH_DAEMON_HOME\'] ?? null,',
      '}',
      `writeFileSync(${JSON.stringify(options.receiptPath)}, JSON.stringify(receipt), 'utf8')`,
      'const keepalive = setInterval(() => {}, 10_000)',
      'process.on(\'SIGTERM\', () => { clearInterval(keepalive); process.exit(0) })',
      'process.on(\'SIGINT\', () => { clearInterval(keepalive); process.exit(0) })',
      '',
    ].join('\n')

  await writeFile(scriptPath, scriptSource, 'utf8')
  const bytes = await readFile(scriptPath)
  let capsulePlatform: DaemonCapsuleManifest['platform'] = 'darwin'
  if (process.platform === 'linux') {
    capsulePlatform = 'linux'
  } else if (process.platform === 'win32') {
    capsulePlatform = 'win32'
  }
  const unsigned: Omit<DaemonCapsuleManifest, 'releaseSignatureB64Url'> = {
    schemaVersion: 1,
    version,
    channel: 'stable',
    minSupportedProtocol: 1,
    watchdogShellVersion: '0.4.0',
    platform: capsulePlatform,
    arch: process.arch === 'arm64' ? 'arm64' : 'x64',
    flavor: 'full',
    capsuleUrl: `https://releases.example.invalid/dshd/${version}/worker.mjs`,
    capsuleSha256Hex: sha256Hex(bytes),
    capsuleSizeBytes: bytes.byteLength,
    detachedPtyPoolVersion: 10,
    allowSilentDowngrade: false,
    upgradePolicy: options.upgradePolicy,
    rollbackPolicy: 'rollback-stop',
    publishedAtMs: Date.now(),
    releaseSignerPubB64: ed25519PublicKeyHexToB64(releaseKey.publicKeyHex),
  }
  const placeholderManifest: DaemonCapsuleManifest = {
    ...unsigned,
    releaseSignatureB64Url: brandString<Ed25519SignatureB64Url>(''),
  }
  const payload = buildCapsuleManifestSigningPayload(placeholderManifest)
  const manifest: DaemonCapsuleManifest = {
    ...unsigned,
    releaseSignatureB64Url: brandString<Ed25519SignatureB64Url>(ed25519Sign(releaseKey.privateKeyPem, payload)),
  }
  return { scriptPath, manifest }
}

async function runE2e6(ctx: ScenarioContext): Promise<Readonly<Record<string, unknown>>> {
  const rootDir = await ctx.resources.createTempDir('e2e6-root')
  const watchdogProfileDir = join(rootDir, 'watchdog-profile')
  const capsulesDir = join(rootDir, 'capsules')
  const oexclDir = join(rootDir, 'oexcl')
  const isolationBaseDir = join(rootDir, 'iso-base')
  const logsDir = join(rootDir, 'rotating-logs')
  await mkdir(capsulesDir, { recursive: true })
  await mkdir(oexclDir, { recursive: true })

  let watchdog: DaemonWatchdog | undefined
  const trackedWorkerPids = new Set<number>()
  const trackActiveWorker = (wd: DaemonWatchdog): void => {
    const pid = wd.workerPid
    if (pid !== null && pid > 0 && !trackedWorkerPids.has(pid)) {
      trackedWorkerPids.add(pid)
      ctx.resources.trackProcess('e2e6-watchdog-worker', pid)
    }
  }

  try {
    // 1. Watchdog signed immutable capsule security: valid Ed25519+SHA-256 launch, MALLOC_ARENA_MAX=2,
    // tampered binary rejection, invalid signature rejection, downgrade rejection, when-idle drain, rollback-stop.
    const releaseKey = generateEd25519KeyPair()
    const untrustedKey = generateEd25519KeyPair()

    const receiptV040 = join(rootDir, 'receipt-0.4.0.json')
    const receiptV050 = join(rootDir, 'receipt-0.5.0.json')
    const receiptV060 = join(rootDir, 'receipt-0.6.0.json')
    const receiptV070 = join(rootDir, 'receipt-0.7.0.json')
    const receiptV030 = join(rootDir, 'receipt-0.3.0.json')

    const cap040 = await writeSignedCapsuleFixture(capsulesDir, '0.4.0', releaseKey, {
      receiptPath: receiptV040,
      upgradePolicy: 'when-idle',
    })
    const cap050 = await writeSignedCapsuleFixture(capsulesDir, '0.5.0', releaseKey, {
      receiptPath: receiptV050,
      upgradePolicy: 'when-idle',
    })
    const cap060 = await writeSignedCapsuleFixture(capsulesDir, '0.6.0', releaseKey, {
      receiptPath: receiptV060,
      upgradePolicy: 'when-idle',
    })
    const cap070Crash = await writeSignedCapsuleFixture(capsulesDir, '0.7.0', releaseKey, {
      receiptPath: receiptV070,
      upgradePolicy: 'when-idle',
      exitImmediatelyCode: 42,
    })
    const cap030Downgrade = await writeSignedCapsuleFixture(capsulesDir, '0.3.0', releaseKey, {
      receiptPath: receiptV030,
      upgradePolicy: 'when-idle',
    })

    let drainStatus: { activeTurns: number; activeJobs: number } = { activeTurns: 0, activeJobs: 0 }
    const logger = new RotatingLogger(logsDir)

    const prevElectronRunAsNode = process.env['ELECTRON_RUN_AS_NODE']
    process.env['ELECTRON_RUN_AS_NODE'] = '1'
    try {
      watchdog = new DaemonWatchdog({
        profileDir: watchdogProfileDir,
        initialVersion: '0.4.0',
        workerCommand: { command: process.execPath, args: [cap040.scriptPath] },
        probeDrainStatus: () => Promise.resolve({ ...drainStatus }),
        candidateHealthWindowMs: 350,
        pinnedReleaseSignerPubHex: releaseKey.publicKeyHex,
        logger,
      })
      await watchdog.start()
      trackActiveWorker(watchdog)

      const initialReceipt = await waitUntil('initial v0.4.0 worker receipt', async () => {
        if (!existsSync(receiptV040)) return false
        const parsed: unknown = JSON.parse(await readFile(receiptV040, 'utf8'))
        return isPlainRecord(parsed) ? parsed : false
      }, 5_000, 30)

      ctx.assert(
        initialReceipt['version'] === '0.4.0'
          && initialReceipt['mallocArenaMax'] === '2'
          && initialReceipt['electronRunAsNode'] === null
          && initialReceipt['dshDaemonHome'] === watchdogProfileDir,
        'watchdog_initial_worker_launched_with_malloc_arena_max_2_and_scrubbed_electron_env',
        initialReceipt,
      )

      // 1a. Valid Ed25519 + SHA-256 signed capsule v0.5.0 -> accepted & launched cleanly.
      const verifyOk = await verifyCapsuleManifestAndArtifact(
        '0.4.0',
        cap050.manifest,
        cap050.scriptPath,
        releaseKey.publicKeyHex,
      )
      ctx.assert(
        verifyOk.ok && verifyOk.version === '0.5.0' && verifyOk.sha256Hex === cap050.manifest.capsuleSha256Hex,
        'valid_signed_capsule_manifest_verified',
        { version: verifyOk.ok ? verifyOk.version : null },
      )

      const upgrade050State = await watchdog.applySignedCapsuleUpgrade(
        cap050.manifest,
        cap050.scriptPath,
        { command: process.execPath, args: [cap050.scriptPath] },
      )
      trackActiveWorker(watchdog)

      const receipt050 = await waitUntil('upgraded v0.5.0 worker receipt', async () => {
        if (!existsSync(receiptV050)) return false
        const parsed: unknown = JSON.parse(await readFile(receiptV050, 'utf8'))
        return isPlainRecord(parsed) ? parsed : false
      }, 5_000, 30)

      ctx.assert(
        upgrade050State.phase === 'idle'
          && upgrade050State.activeVersion === '0.5.0'
          && receipt050['version'] === '0.5.0'
          && receipt050['mallocArenaMax'] === '2'
          && receipt050['electronRunAsNode'] === null,
        'valid_signed_capsule_upgraded_and_verified_malloc_arena_max_2',
        { upgradeState: upgrade050State, receipt: receipt050 },
      )

      // 1b. Tampered capsule binary (same byte length, mutated content -> bad SHA-256) -> HARD REJECTED.
      const tamperedPath = join(capsulesDir, 'worker-0.6.0-tampered.mjs')
      const originalBytes = Buffer.from(await readFile(cap060.scriptPath))
      const mutatedBytes = Buffer.from(originalBytes)
      mutatedBytes[0] = (mutatedBytes[0] ?? 0) ^ 0x01
      await writeFile(tamperedPath, mutatedBytes)

      const tamperedCheck = await verifyCapsuleManifestAndArtifact(
        '0.5.0',
        cap060.manifest,
        tamperedPath,
        releaseKey.publicKeyHex,
      )
      let tamperedUpgradeRejected = false
      try {
        await watchdog.applySignedCapsuleUpgrade(
          cap060.manifest,
          tamperedPath,
          { command: process.execPath, args: [tamperedPath] },
        )
      } catch (_err) {
        tamperedUpgradeRejected = true
      }
      ctx.assert(
        !tamperedCheck.ok && tamperedCheck.reason === 'sha256_mismatch' && tamperedUpgradeRejected,
        'tampered_capsule_binary_sha256_hard_rejected',
        { reason: tamperedCheck.ok ? 'unexpected_ok' : tamperedCheck.reason, rejected: tamperedUpgradeRejected },
      )

      // 1c. Invalid Ed25519 signature + untrusted signer key -> HARD REJECTED.
      const badSigManifest: DaemonCapsuleManifest = {
        ...cap060.manifest,
        releaseSignatureB64Url: brandString<Ed25519SignatureB64Url>(
          corruptBase64UrlSignature(cap060.manifest.releaseSignatureB64Url),
        ),
      }
      const badSigCheck = await verifyCapsuleManifestAndArtifact(
        '0.5.0',
        badSigManifest,
        cap060.scriptPath,
        releaseKey.publicKeyHex,
      )
      const untrustedCap = await writeSignedCapsuleFixture(capsulesDir, '0.6.1', untrustedKey, {
        receiptPath: join(rootDir, 'receipt-untrusted.json'),
        upgradePolicy: 'when-idle',
      })
      const wrongSignerCheck = await verifyCapsuleManifestAndArtifact(
        '0.5.0',
        untrustedCap.manifest,
        untrustedCap.scriptPath,
        releaseKey.publicKeyHex,
      )
      let badSigUpgradeRejected = false
      try {
        await watchdog.applySignedCapsuleUpgrade(
          badSigManifest,
          cap060.scriptPath,
          { command: process.execPath, args: [cap060.scriptPath] },
        )
      } catch (_err) {
        badSigUpgradeRejected = true
      }
      ctx.assert(
        !badSigCheck.ok
          && badSigCheck.reason === 'invalid_signature'
          && !wrongSignerCheck.ok
          && wrongSignerCheck.reason === 'signer_mismatch'
          && badSigUpgradeRejected,
        'invalid_ed25519_signature_and_untrusted_signer_hard_rejected',
        {
          badSigReason: badSigCheck.ok ? 'unexpected_ok' : badSigCheck.reason,
          wrongSignerReason: wrongSignerCheck.ok ? 'unexpected_ok' : wrongSignerCheck.reason,
        },
      )

      // 1d. Lower-version capsule manifest (0.3.0 < 0.5.0) -> HARD REJECTED (no silent downgrade!).
      const downgradeCheck = await verifyCapsuleManifestAndArtifact(
        '0.5.0',
        cap030Downgrade.manifest,
        cap030Downgrade.scriptPath,
        releaseKey.publicKeyHex,
      )
      let downgradeRejected = false
      try {
        await watchdog.applySignedCapsuleUpgrade(
          cap030Downgrade.manifest,
          cap030Downgrade.scriptPath,
          { command: process.execPath, args: [cap030Downgrade.scriptPath] },
        )
      } catch (_err) {
        downgradeRejected = true
      }
      ctx.assert(
        !downgradeCheck.ok
          && downgradeCheck.reason === 'downgrade_forbidden'
          && downgradeRejected
          && watchdog.upgradeState.phase === 'idle'
          && watchdog.upgradeState.activeVersion === '0.5.0',
        'lower_version_capsule_downgrade_hard_rejected',
        { reason: downgradeCheck.ok ? 'unexpected_ok' : downgradeCheck.reason, activeVersion: '0.5.0' },
      )

      // 1e. when-idle upgrade waits while work is active, then swaps cleanly once idle.
      drainStatus = { activeTurns: 2, activeJobs: 1 }
      const pendingUpgradePromise = watchdog.applySignedCapsuleUpgrade(
        cap060.manifest,
        cap060.scriptPath,
        { command: process.execPath, args: [cap060.scriptPath] },
        { maxDrainWaitMs: 5_000 },
      )

      const waitingState = await waitUntil('watchdog enters waiting_idle state', () => {
        const st = watchdog?.upgradeState
        return st !== undefined && st.phase === 'waiting_idle' ? st : false
      }, 3_000, 30)

      await sleep(250)
      const stillBlockedWhileBusy = !existsSync(receiptV060) && watchdog.upgradeState.phase === 'waiting_idle'
      ctx.assert(
        waitingState.activeTurns === 2
          && waitingState.activeJobs === 1
          && stillBlockedWhileBusy,
        'when_idle_upgrade_waits_while_work_active',
        { waitingState, stillBlockedWhileBusy },
      )

      drainStatus = { activeTurns: 0, activeJobs: 0 }
      const upgrade060State = await pendingUpgradePromise
      trackActiveWorker(watchdog)

      const receipt060 = await waitUntil('upgraded v0.6.0 worker receipt', async () => {
        if (!existsSync(receiptV060)) return false
        const parsed: unknown = JSON.parse(await readFile(receiptV060, 'utf8'))
        return isPlainRecord(parsed) ? parsed : false
      }, 5_000, 30)

      ctx.assert(
        upgrade060State.phase === 'idle'
          && upgrade060State.activeVersion === '0.6.0'
          && receipt060['version'] === '0.6.0'
          && receipt060['mallocArenaMax'] === '2',
        'when_idle_upgrade_swapped_cleanly_after_drain',
        { upgradeState: upgrade060State, workerPid: receipt060['pid'] },
      )

      // 1f. Signed capsule crashing within startup health window -> automatic rollback-stop to v0.6.0!
      const rollbackState = await watchdog.applySignedCapsuleUpgrade(
        cap070Crash.manifest,
        cap070Crash.scriptPath,
        { command: process.execPath, args: [cap070Crash.scriptPath] },
      )
      trackActiveWorker(watchdog)
      const restoredPid = watchdog.workerPid

      ctx.assert(
        rollbackState.phase === 'rolled_back_stopped'
          && rollbackState.restoredVersion === '0.6.0'
          && rollbackState.failedVersion === '0.7.0'
          && restoredPid !== null
          && isPidAlive(restoredPid),
        'crashing_capsule_triggers_automatic_rollback_stop',
        { rollbackState, restoredPid },
      )
    } finally {
      if (prevElectronRunAsNode === undefined) {
        Reflect.deleteProperty(process.env, 'ELECTRON_RUN_AS_NODE')
      } else {
        process.env['ELECTRON_RUN_AS_NODE'] = prevElectronRunAsNode
      }
      if (watchdog !== undefined) {
        await watchdog.stop()
      }
    }

    // 2. publishOwnedFile(O_EXCL) defending against pre-planted symlink trap + rejectOverwriteIfDifferent + 0600 mode.
    const sentinelPath = join(oexclDir, 'victim-sentinel.txt')
    const sentinelOriginal = 'SENTINEL_MUST_NOT_BE_OVERWRITTEN\n'
    await writeFile(sentinelPath, sentinelOriginal, 'utf8')
    const symlinkTrapPath = join(oexclDir, 'preplanted-trap.json')
    await symlink(sentinelPath, symlinkTrapPath)

    let symlinkRejectedMsg = ''
    try {
      await publishOwnedFile(symlinkTrapPath, 'ATTACKER_DATA', 0o600)
    } catch (err: unknown) {
      symlinkRejectedMsg = formatUnknownError(err)
    }
    const sentinelAfter = await readFile(sentinelPath, 'utf8')

    const ownedFilePath = join(oexclDir, 'managed-unit.conf')
    await publishOwnedFile(ownedFilePath, 'MANAGED_V1\n', 0o600)
    const ownedStat = await stat(ownedFilePath)
    let overwriteRejected = false
    try {
      await publishOwnedFile(ownedFilePath, 'DIFFERENT_CONTENT\n', 0o600, { rejectOverwriteIfDifferent: true })
    } catch (_err) {
      overwriteRejected = true
    }
    const ownedAfter = await readFile(ownedFilePath, 'utf8')

    ctx.assert(
      symlinkRejectedMsg.toLowerCase().includes('symbolic link')
        && sentinelAfter === sentinelOriginal
        && (ownedStat.mode & 0o777) === 0o600
        && overwriteRejected
        && ownedAfter === 'MANAGED_V1\n',
      'publish_owned_file_o_excl_blocks_symlink_trap_and_preserves_targets',
      {
        symlinkRejectedMsg,
        ownedModeOctal: (ownedStat.mode & 0o777).toString(8),
        overwriteRejected,
      },
    )

    // 3. resolveProfileDir sha256(dir) isolation & 7-day RotatingLogger pruning + secret redaction.
    const scopeA = join(rootDir, 'workspace-alpha')
    const scopeB = join(rootDir, 'workspace-beta')
    const profileA = resolveProfileDir(isolationBaseDir, scopeA)
    const profileB = resolveProfileDir(isolationBaseDir, scopeB)
    const expectedHashA = sha256Hex(resolve(scopeA)).slice(0, 16)
    const expectedHashB = sha256Hex(resolve(scopeB)).slice(0, 16)
    const profilePathsA = resolveProfilePaths(profileA)

    ctx.assert(
      profileA !== profileB
        && profileA === join(resolve(isolationBaseDir), 'profiles', expectedHashA)
        && profileB === join(resolve(isolationBaseDir), 'profiles', expectedHashB)
        && profilePathsA.isolationShortId === sha256Hex(resolve(profileA)).slice(0, 16),
      'resolve_profile_dir_sha256_isolation_verified',
      { expectedHashA, expectedHashB, profileA, profileB },
    )

    const rotationLogsDir = join(rootDir, 'retention-logs')
    await mkdir(rotationLogsDir, { recursive: true, mode: 0o700 })
    const staleOld1 = join(rotationLogsDir, 'dshd-2026-12-10.log')
    const staleOld2 = join(rotationLogsDir, 'dshd-2026-12-20.log')
    const recentLog = join(rotationLogsDir, 'dshd-2026-12-26.log')
    await writeFile(staleOld1, '{"old":1}\n', 'utf8')
    await writeFile(staleOld2, '{"old":2}\n', 'utf8')
    await writeFile(recentLog, '{"recent":1}\n', 'utf8')

    const rotatingLogger = new RotatingLogger(rotationLogsDir, 7)
    const refNowMs = Date.parse('2026-12-29T12:00:00.000Z')
    await rotatingLogger.log(
      'info',
      'watchdog',
      'paired with dsh_pair_v1_SECRET_LEAK_TEST and DSH_JOIN_TOKEN=dshj_v1_EPHEMERAL_SECRET',
      { credentialSecret: 'plaintext_secret_must_be_redacted', safeField: 'ok' },
      refNowMs,
    )

    const remainingLogFiles = (await readdir(rotationLogsDir)).sort()
    const todayLogContent = await readFile(join(rotationLogsDir, 'dshd-2026-12-29.log'), 'utf8')
    ctx.assert(
      !existsSync(staleOld1)
        && !existsSync(staleOld2)
        && existsSync(recentLog)
        && remainingLogFiles.includes('dshd-2026-12-26.log')
        && remainingLogFiles.includes('dshd-2026-12-29.log')
        && !todayLogContent.includes('SECRET_LEAK_TEST')
        && !todayLogContent.includes('EPHEMERAL_SECRET')
        && !todayLogContent.includes('plaintext_secret_must_be_redacted')
        && todayLogContent.includes('[REDACTED]'),
      'rotating_logger_prunes_stale_7d_logs_and_redacts_secrets',
      { remainingLogFiles },
    )

    // 4. Real `dsh daemon doctor --profile-dir <dir> --json` CLI check against a live paired daemon.
    const env = await bootPairedHubAndDaemon(ctx, 'e2e6-doctor')
    const ptyClient = new PtyClient({ profileDir: env.daemonDir, autoSpawn: true })
    const ptyPing = await ptyClient.ping()
    ctx.resources.trackProcess('e2e6-dshd-pty', ptyPing.pid)
    ctx.resources.trackDetachedPty(env.daemonDir, ptyPing.pid)
    ptyClient.close()

    const doctorRun = await runTsxCli(
      CLI_BIN_PATH,
      ['daemon', 'doctor', '--profile-dir', env.daemonDir, '--json'],
      {
        resources: ctx.resources,
        label: 'e2e6-cli-daemon-doctor',
      },
    )
    const doctorParsed: unknown = JSON.parse(doctorRun.stdout.trim())
    const doctorReport = isPlainRecord(doctorParsed) ? doctorParsed : null
    const doctorChecks = Array.isArray(doctorReport?.['checks']) ? doctorReport['checks'] : []
    const checkStatusById = new Map<string, string>()
    for (const item of doctorChecks) {
      if (isPlainRecord(item) && typeof item['id'] === 'string' && typeof item['status'] === 'string') {
        checkStatusById.set(item['id'], item['status'])
      }
    }

    ctx.assert(
      doctorRun.exitCode === 0
        && (doctorReport?.['overall'] === 'ok' || doctorReport?.['overall'] === 'warn')
        && checkStatusById.get('profile.permissions') === 'ok'
        && checkStatusById.get('identity.integrity') === 'ok'
        && checkStatusById.get('hub_pin.integrity') === 'ok'
        && checkStatusById.get('pty.socket') === 'ok'
        && checkStatusById.get('logs.rotation') === 'ok',
      'cli_dsh_daemon_doctor_structured_output_healthy',
      {
        exitCode: doctorRun.exitCode,
        overall: doctorReport?.['overall'] ?? null,
        checks: Object.fromEntries(checkStatusById),
      },
    )

    return {
      watchdogFinalVersion: '0.6.0',
      rollbackStopVerified: true,
      mallocArenaMaxVerified: '2',
      oExclSymlinkTrapBlocked: true,
      profileIsolationHashes: { expectedHashA, expectedHashB },
      prunedStaleLogsCount: 2,
      retainedLogFiles: remainingLogFiles,
      doctorOverall: doctorReport?.['overall'] ?? null,
      doctorChecks: Object.fromEntries(checkStatusById),
      doctorMachineId: env.machineId,
    }
  } finally {
    if (watchdog !== undefined) {
      await watchdog.stop().catch(() => undefined)
    }
  }
}

async function initTempGitRepo(repoDir: string): Promise<string> {
  await mkdir(repoDir, { recursive: true })
  await execFileAsync('git', ['init', '-b', 'main'], { cwd: repoDir })
  await execFileAsync('git', ['config', 'user.email', 'e2e@deepseek.local'], { cwd: repoDir })
  await execFileAsync('git', ['config', 'user.name', 'DSH E2E'], { cwd: repoDir })
  await writeFile(join(repoDir, 'README.md'), '# e2e7 temp repo\n', 'utf8')
  await execFileAsync('git', ['add', 'README.md'], { cwd: repoDir })
  await execFileAsync('git', ['commit', '--no-gpg-sign', '-m', 'init'], { cwd: repoDir })
  const { stdout: shaOut } = await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: repoDir })
  return shaOut.trim()
}

async function runE2e7(ctx: ScenarioContext): Promise<Readonly<Record<string, unknown>>> {
  const pluginsDir = ctx.pluginsDir
  if (pluginsDir === undefined || !existsSync(join(pluginsDir, 'packages/pi-tools/lib/remote-dsh-fs.js'))) {
    ctx.record('e2e7_skipped_no_plugins_dir', {
      skipped: true,
      reason: 'Pass --plugins-dir <path> or set DSH_PLUGINS_DIR to run cross-repo live dsh-plugins integration.',
    })
    return {
      skipped: true,
      reason: 'DSH_PLUGINS_DIR not configured',
    }
  }

  const dshHome = await ctx.resources.createTempDir('e2e7-dsh-home')
  const hubDir = await ctx.resources.createTempDir('e2e7-hub')
  const workerDaemonDir = await ctx.resources.createTempDir('e2e7-worker-daemon')
  const runnerDaemonDir = await ctx.resources.createTempDir('e2e7-runner-daemon')
  const workerWorkDir = await ctx.resources.createTempDir('e2e7-worker-work')
  const runnerWorkDir = await ctx.resources.createTempDir('e2e7-runner-work')
  const sandboxArchiveDir = await ctx.resources.createTempDir('e2e7-sandbox-archive')

  const roTaskPath = join(dshHome, 'ro', 'board', 'tasks', 'TASK-109.md')
  await mkdir(join(dshHome, 'ro', 'board', 'tasks'), { recursive: true })
  await mkdir(join(dshHome, 'fs', 'board', 'tasks'), { recursive: true })
  await mkdir(join(dshHome, 'fs', 'paseo', 'triggers'), { recursive: true })
  await writeFile(roTaskPath, '---\nid: TASK-109\n---\n# Read-only projection\n', 'utf8')

  const dshFs = new DshFsHostService({ dshHome })
  const sessionLifecycle = new SessionLifecycleHostService()
  const leaseManager = new SessionLeaseManager()

  const hub = await startStandaloneBroker({
    host: '127.0.0.1',
    port: 0,
    dataDir: hubDir,
    dshFs,
  })
  ctx.resources.trackBroker(hub)

  const sandboxManager = new EphemeralSandboxManager({
    adapters: [new LocalProcessSandboxAdapter({ dshdBinPath: DSHD_BIN_PATH })],
    daemonRegistry: hub.broker,
    archiveDir: sandboxArchiveDir,
  })
  ctx.assert(sandboxManager.listSandboxes().length === 0, 'sandbox_manager_wired_against_real_broker')

  const cleanupCallbacks: (() => Promise<void> | void)[] = []

  try {
    // Boot real worker dshd-core (with real git repo + detached dshd-pty)
    const gitRepoDir = join(workerWorkDir, 'repo')
    const baseHeadSha = await initTempGitRepo(gitRepoDir)

    const workerIssued = hub.broker.issuePairingToken({
      kind: 'persistent',
      suggestedName: 'e2e7-worker',
      defaultTags: ['e2e7', 'worker'],
    })
    const workerJoin = await runTsxCli(
      CLI_BIN_PATH,
      ['daemon', 'join', '--stdin-token', '--profile-dir', workerDaemonDir, '--allow-loopback', '--yes', '--json'],
      { stdinText: `${workerIssued.token}\n`, resources: ctx.resources, label: 'e2e7-worker-join' },
    )
    const workerJoinParsed: unknown = JSON.parse(workerJoin.stdout.trim())
    const workerJoinObj = isPlainRecord(workerJoinParsed) ? workerJoinParsed : null
    const rawWorkerMachineId = workerJoinObj?.['machineId']
    const workerSas = workerJoinObj !== null ? extractJoinSas(workerJoinObj) : null
    if (typeof rawWorkerMachineId !== 'string' || !isValidMachineId(rawWorkerMachineId) || workerSas === null) {
      throw new Error(`Worker join failed: ${workerJoin.stdout} ${workerJoin.stderr}`)
    }
    const workerMachineId: MachineId = rawWorkerMachineId
    await confirmSasViaHttp(hub.url, workerMachineId, workerSas.shortCode)
    const workerDaemon = spawnDshdCore(workerDaemonDir, workerWorkDir, ctx.resources, 'e2e7-worker-dshd')
    await waitForDaemonOnline(hub, workerMachineId, workerDaemonDir, workerDaemon.pid, workerDaemon)

    // Boot real runner dshd-core (`DSH_DAEMON_PROFILE=runner`)
    const runnerIssued = hub.broker.issuePairingToken({
      kind: 'persistent',
      suggestedName: 'e2e7-runner',
      defaultTags: ['e2e7', 'runner'],
    })
    const runnerJoin = await runTsxCli(
      DSHD_BIN_PATH,
      ['join', '--stdin-token', '--profile-dir', runnerDaemonDir, '--allow-loopback', '--yes', '--json'],
      {
        stdinText: `${runnerIssued.token}\n`,
        env: { DSH_DAEMON_PROFILE: 'runner' },
        resources: ctx.resources,
        label: 'e2e7-runner-join',
      },
    )
    const runnerJsonStart = runnerJoin.stdout.indexOf('{')
    const runnerJoinParsed: unknown = runnerJsonStart >= 0
      ? JSON.parse(runnerJoin.stdout.slice(runnerJsonStart).trim())
      : null
    const runnerJoinObj = isPlainRecord(runnerJoinParsed) ? runnerJoinParsed : null
    const rawRunnerMachineId = runnerJoinObj?.['machineId']
    const runnerSas = runnerJoinObj !== null ? extractJoinSas(runnerJoinObj) : null
    if (typeof rawRunnerMachineId !== 'string' || !isValidMachineId(rawRunnerMachineId) || runnerSas === null) {
      throw new Error(`Runner join failed: ${runnerJoin.stdout} ${runnerJoin.stderr}`)
    }
    const runnerMachineId: MachineId = rawRunnerMachineId
    await confirmSasViaHttp(hub.url, runnerMachineId, runnerSas.shortCode)
    const runnerDaemon = spawnDshdCore(
      runnerDaemonDir,
      runnerWorkDir,
      ctx.resources,
      'e2e7-runner-dshd',
      { DSH_DAEMON_PROFILE: 'runner' },
    )
    await waitForDaemonOnline(hub, runnerMachineId, runnerDaemonDir, runnerDaemon.pid, runnerDaemon)

    // 1. REAL pi-tools (`packages/pi-tools/lib/remote-dsh-fs.js`) bound onto REAL ctx.tools.useMiddleware() + DshFsHostService.
    const piToolsMod = (await import(
      pathToFileURL(join(pluginsDir, 'packages/pi-tools/lib/remote-dsh-fs.js')).href,
    )) as {
      readonly parseDshFsUri: (rawUri: string) => { readonly ok: boolean; readonly normalizedUri: string }
      readonly registerRemoteDshFsGuard: (ctx: unknown) => () => void
      readonly writeViaCoreDshFs: (
        ctx: unknown,
        parsed: { readonly ok: boolean; readonly normalizedUri: string },
        text: string,
      ) => Promise<{
        readonly committedFile: { readonly path: string; readonly text: string } | null
        readonly commitReceipt: { readonly canonicalPath: string; readonly rev?: number } | null
        readonly interceptedError: Record<string, unknown> | null
      }>
    }

    const cordisCtx = new Context()
    cleanupCallbacks.push(async () => {
      await cordisCtx.fiber.dispose()
    })
    await cordisCtx.plugin(PersistedSessionDataService).await()
    await cordisCtx.plugin(SessionProjectionRegistry).await()
    await cordisCtx.plugin(SystemPrompt).await()
    await cordisCtx.plugin(ToolsService).await()
    await cordisCtx.plugin(NativeToolRegistryPlugin).await()

    let writeBodyCallCount = 0
    cordisCtx.tools.register(defineTool({
      name: 'write',
      description: 'E2E7 test write tool',
      parameters: {
        path: { type: 'string', required: true },
        content: { type: 'string', required: true },
      },
      output: {
        schema: {
          type: 'object',
          additionalProperties: false,
          properties: {
            uri: { type: 'string' },
            rev: { type: 'number' },
          },
        },
        render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }],
      },
      execute: async (args) => {
        writeBodyCallCount += 1
        const committed = await dshFs.commitWrite(args.path, args.content)
        return { uri: args.path, rev: committed.committedRev }
      },
    }))

    const toolsServiceInstance = cordisCtx.get('tools')
    const originalProtoExecuteDesc = Object.getOwnPropertyDescriptor(ToolsService.prototype, 'execute')
    const hadOwnExecuteBefore = toolsServiceInstance !== undefined && Object.hasOwn(toolsServiceInstance, 'execute')
    const pluginHostCtx = {
      tools: cordisCtx.tools,
      dshFs,
      daemonRegistry: hub.broker,
      sessionLifecycle,
      get: (key: string) => {
        if (key === 'tools') return cordisCtx.tools
        if (key === 'dshFs') return dshFs
        if (key === 'daemonRegistry') return hub.broker
        if (key === 'sessionLifecycle') return sessionLifecycle
        return undefined
      },
    }

    const disposePiGuard = piToolsMod.registerRemoteDshFsGuard(pluginHostCtx)
    cleanupCallbacks.push(() => { disposePiGuard() })

    const currentProtoExecuteDesc = Object.getOwnPropertyDescriptor(ToolsService.prototype, 'execute')
    const executeUntouched = !hadOwnExecuteBefore
      && toolsServiceInstance !== undefined
      && !Object.hasOwn(toolsServiceInstance, 'execute')
      && currentProtoExecuteDesc?.value === originalProtoExecuteDesc?.value
    const roCallBatch = await cordisCtx.tools.execute({
      calls: [{
        type: 'tool-call',
        id: brandString<ToolCallId>('call_ro_block'),
        name: 'write',
        arguments: JSON.stringify({ path: 'dshfs://ro/board/tasks/TASK-109.md', content: 'malicious overwrite' }),
      }],
      signal: new AbortController().signal,
    })
    const roOutcome = roCallBatch.results[0]?.result
    const roOutcomeText = roOutcome?.content
      .map(block => (block.type === 'text' ? block.text : ''))
      .join('\n') ?? ''
    const roBodyNeverRan = writeBodyCallCount === 0

    const rwCallBatch = await cordisCtx.tools.execute({
      calls: [{
        type: 'tool-call',
        id: brandString<ToolCallId>('call_rw_ok'),
        name: 'write',
        arguments: JSON.stringify({ path: 'dshfs://fs/board/tasks/e2e7-tool.md', content: 'tool-write-ok' }),
      }],
      signal: new AbortController().signal,
    })
    const rwOutcome = rwCallBatch.results[0]?.result

    const parsedDirectUri = piToolsMod.parseDshFsUri('dshfs://fs/board/tasks/e2e7-direct.md')
    const directCoreWrite = await piToolsMod.writeViaCoreDshFs(
      pluginHostCtx,
      parsedDirectUri,
      'direct-dshfs-ok',
    )
    const persistedToolFile = await dshFs.read('dshfs://fs/board/tasks/e2e7-tool.md')
    const persistedDirectFile = await dshFs.read('dshfs://fs/board/tasks/e2e7-direct.md')

    ctx.assert(
      executeUntouched
        && roOutcome?.isError === true
        && roOutcomeText.includes('DSH_FS_READ_ONLY')
        && roBodyNeverRan
        && rwOutcome?.isError === false
        && writeBodyCallCount === 1
        && directCoreWrite.interceptedError === null
        && directCoreWrite.commitReceipt?.rev === 1
        && persistedToolFile.content === 'tool-write-ok'
        && persistedDirectFile.content === 'direct-dshfs-ok',
      'pi_tools_middleware_blocks_dshfs_ro_without_mutating_tools_execute_and_commits_rw',
      {
        executeUntouched,
        roBlockedWithReadOnly: roOutcomeText.includes('DSH_FS_READ_ONLY'),
        writeBodyCallCount,
        directRev: directCoreWrite.commitReceipt?.rev ?? null,
      },
    )

    // 2. REAL chief-of-staff (`packages/chief-of-staff/lib/server/remote-daemon.js`) against live DaemonBroker + dshd-core.
    const cosRemoteMod = (await import(
      pathToFileURL(join(pluginsDir, 'packages/chief-of-staff/lib/server/remote-daemon.js')).href,
    )) as {
      readonly createRemoteWorktree: (
        ctx: unknown,
        input: {
          readonly machineId: string
          readonly repoPath: string
          readonly branch: string
          readonly targetDir: string
        },
      ) => Promise<{ readonly ok: boolean; readonly path: string; readonly branch: string }>
      readonly probeRemoteGitFact: (
        ctx: unknown,
        input: { readonly machineId: string; readonly cwd: string },
      ) => Promise<{
        readonly available: boolean
        readonly remote?: boolean
        readonly branch?: string | null
        readonly headSha?: string | null
      }>
      readonly gcDoneRemoteWorktree: (
        ctx: unknown,
        record: Readonly<Record<string, unknown>>,
        opts?: Readonly<Record<string, unknown>>,
      ) => Promise<{ readonly ok: boolean; readonly removed: boolean; readonly pruned: boolean }>
    }

    const wtDir = join(gitRepoDir, '.agents', 'worktrees', 'cos-worktree-e2e7')
    const createdWt = await cosRemoteMod.createRemoteWorktree(hub.broker, {
      machineId: workerMachineId,
      repoPath: gitRepoDir,
      branch: 'feat/e2e7-cos-wt',
      targetDir: wtDir,
    })
    const probedFact = await cosRemoteMod.probeRemoteGitFact(hub.broker, {
      machineId: workerMachineId,
      cwd: createdWt.path,
    })
    const gcRes = await cosRemoteMod.gcDoneRemoteWorktree(
      hub.broker,
      {
        machineId: workerMachineId,
        bindingMode: 'dshd',
        useWorktree: true,
        remoteRepoPath: gitRepoDir,
        remoteWorktreePath: createdWt.path,
      },
      { prune: true, force: true },
    )

    ctx.assert(
      createdWt.ok
        && createdWt.branch === 'feat/e2e7-cos-wt'
        && probedFact.available
        && probedFact.remote === true
        && probedFact.branch === 'feat/e2e7-cos-wt'
        && probedFact.headSha === baseHeadSha
        && gcRes.ok
        && gcRes.removed
        && gcRes.pruned
        && !existsSync(wtDir),
      'chief_of_staff_remote_worktree_create_probe_fact_and_done_gc_live',
      {
        worktreeBranch: createdWt.branch,
        probedHeadSha: probedFact.headSha,
        gcRemoved: gcRes.removed,
        gcPruned: gcRes.pruned,
      },
    )

    // 3. REAL herdr (`packages/herdr/lib/daemon-pty.js`) listing live remote dshd-pty + minting Hub-signed DirectAttachTicket.
    const herdrPtyMod = (await import(
      pathToFileURL(join(pluginsDir, 'packages/herdr/lib/daemon-pty.js')).href,
    )) as {
      readonly createDaemonPtyBridge: (ctx: unknown) => {
        readonly available: boolean
        createTerminal: (
          params: Readonly<Record<string, unknown>>,
        ) => Promise<{ readonly address: string; readonly ptyId: string }>
        refresh: (opts?: { readonly force?: boolean }) => Promise<{
          readonly machines: readonly unknown[]
          readonly terminals: readonly {
            readonly address: string
            readonly ptyId: string
            readonly transport?: string
            readonly protocolVersion?: number
          }[]
        }>
        issueDirectAttachTicket: (params: Readonly<Record<string, unknown>>) => Promise<{
          readonly ok: boolean
          readonly ticket: DirectAttachTicket | null
          readonly ptyId?: string
          readonly machineId?: string
        }>
        killTerminal: (addr: string, signal?: string) => Promise<unknown>
        dispose: () => void
      }
    }

    const herdrBridge = herdrPtyMod.createDaemonPtyBridge(pluginHostCtx)
    cleanupCallbacks.push(() => { herdrBridge.dispose() })

    const herdrTerm = await herdrBridge.createTerminal({
      on: workerMachineId,
      cwd: workerWorkDir,
      cols: 100,
      rows: 30,
      name: 'e2e7-herdr-pty',
    })
    const refreshed = await herdrBridge.refresh({ force: true })
    const listedTerm = refreshed.terminals.find(t => t.ptyId === herdrTerm.ptyId)
    const ticketResp = await herdrBridge.issueDirectAttachTicket({
      terminal: herdrTerm.address,
      clientSessionId: 'e2e7-herdr-client',
      authEpoch: 1,
      ttlMs: 30_000,
    })
    const hubIdentity = hub.broker.store.getPublicIdentity()
    const ticketVerification = ticketResp.ticket !== null
      ? verifyDirectAttachTicketLocal(ticketResp.ticket, {
        hubEd25519PubHex: hubIdentity.hubEd25519PubHex,
        minAuthEpoch: 1,
      })
      : { ok: false, reason: 'missing_ticket' }
    await herdrBridge.killTerminal(herdrTerm.address, 'SIGTERM')

    ctx.assert(
      herdrBridge.available
        && listedTerm !== undefined
        && listedTerm.transport === 'dshd'
        && listedTerm.protocolVersion === 10
        && ticketResp.ok
        && ticketResp.ticket !== null
        && ticketResp.ticket.payload.machineId === workerMachineId
        && ticketResp.ticket.payload.scope.kind === 'pty'
        && ticketResp.ticket.payload.scope.ptyId === herdrTerm.ptyId
        && ticketVerification.ok,
      'herdr_daemon_pty_lists_live_sessions_and_mints_verified_direct_attach_ticket',
      {
        ptyId: herdrTerm.ptyId,
        listedCount: refreshed.terminals.length,
        ticketId: ticketResp.ticket?.payload.ticketId ?? null,
        ticketVerified: ticketVerification.ok,
      },
    )

    // 4. REAL paseo-hub (`packages/paseo-hub/lib/core-seams.js`) binding to real Core seams with zero cordis.original.
    const paseoSeamsMod = (await import(
      pathToFileURL(join(pluginsDir, 'packages/paseo-hub/lib/core-seams.js')).href,
    )) as {
      readonly resolveCoreSessionLifecycle: (ctx: unknown) => unknown
      readonly resolveCoreDshFs: (ctx: unknown) => unknown
      readonly resolveCoreDaemonRegistry: (ctx: unknown) => unknown
      readonly registerCorePaseoDshFs: (
        ctx: unknown,
        bus: { emitChange: (ev: unknown) => void },
      ) => { readonly active: boolean; readonly dispose: () => void }
      readonly bindCoreSessionLifecycle: (
        ctx: unknown,
        handlers: { onTurnStart?: (sid: string) => void; onTurnReady?: (sid: string) => void },
      ) => {
        readonly active: boolean
        readonly isRunning: (sid: string) => boolean | undefined
        readonly dispose: () => void
      }
    }

    const paseoCommittedEvents: unknown[] = []
    const paseoDshFsBinding = paseoSeamsMod.registerCorePaseoDshFs(pluginHostCtx, {
      emitChange: (ev) => { paseoCommittedEvents.push(ev) },
    })
    cleanupCallbacks.push(() => { paseoDshFsBinding.dispose() })

    const invalidPaseoCheck = dshFs.validateWrite('dshfs://fs/paseo/invalid-root.txt', 'nope')
    const validPaseoCommit = await dshFs.commitWrite('dshfs://fs/paseo/triggers/e2e7.yaml', 'name: e2e7\n')

    const paseoLifecycleEvents: string[] = []
    const paseoLifecycleBinding = paseoSeamsMod.bindCoreSessionLifecycle(pluginHostCtx, {
      onTurnStart: (sid) => { paseoLifecycleEvents.push(`start:${sid}`) },
      onTurnReady: (sid) => { paseoLifecycleEvents.push(`ready:${sid}`) },
    })
    cleanupCallbacks.push(() => { paseoLifecycleBinding.dispose() })

    sessionLifecycle.emitEvent({ kind: 'turn_started', sessionId: 'paseo-sess-1', machineId: workerMachineId })
    const runningMidTurn = paseoLifecycleBinding.isRunning('paseo-sess-1')
    sessionLifecycle.emitEvent({ kind: 'turn_finished', sessionId: 'paseo-sess-1', machineId: workerMachineId, reason: 'completed' })
    const runningPostTurn = paseoLifecycleBinding.isRunning('paseo-sess-1')

    const paseoLibFiles = await readdir(join(pluginsDir, 'packages/paseo-hub/lib'))
    let cordisOriginalHits = 0
    for (const file of paseoLibFiles) {
      if (!file.endsWith('.js')) continue
      const content = await readFile(join(pluginsDir, 'packages/paseo-hub/lib', file), 'utf8')
      if (content.includes('cordis.original')) cordisOriginalHits += 1
    }

    ctx.assert(
      paseoSeamsMod.resolveCoreSessionLifecycle(pluginHostCtx) === sessionLifecycle
        && paseoSeamsMod.resolveCoreDshFs(pluginHostCtx) === dshFs
        && paseoSeamsMod.resolveCoreDaemonRegistry(pluginHostCtx) === hub.broker
        && paseoDshFsBinding.active
        && !invalidPaseoCheck.ok
        && validPaseoCommit.committedRev === 1
        && paseoCommittedEvents.length === 1
        && paseoLifecycleBinding.active
        && runningMidTurn === true
        && runningPostTurn === false
        && paseoLifecycleEvents.join(',') === 'start:paseo-sess-1,ready:paseo-sess-1'
        && cordisOriginalHits === 0,
      'paseo_hub_binds_real_core_seams_with_zero_cordis_original',
      {
        paseoCommittedEvents: paseoCommittedEvents.length,
        paseoLifecycleEvents,
        cordisOriginalHits,
      },
    )

    // 5. REAL acp-workbench (`lib/daemon-acp.js` + `lib/remote-acp.js`) against live runner dshd-core + SessionLeaseManager.
    const acpDaemonMod = (await import(
      pathToFileURL(join(pluginsDir, 'packages/acp-workbench/lib/daemon-acp.js')).href,
    )) as {
      readonly listRunnerMachines: (source: unknown) => readonly { readonly machineId: string; readonly acpCapable: boolean }[]
      readonly probeRemoteEngines: (
        source: unknown,
        machineId: string,
        opts?: Readonly<Record<string, unknown>>,
      ) => Promise<{
        readonly remote: boolean
        readonly machineId: string
        readonly engines: readonly { readonly id: string; readonly available: boolean }[]
      }>
    }
    const remoteAcpMod = (await import(
      pathToFileURL(join(pluginsDir, 'packages/acp-workbench/lib/remote-acp.js')).href,
    )) as {
      readonly RemoteAcpConnection: new (opts: Readonly<Record<string, unknown>>) => {
        readonly sessionId: string
        readonly agentInstanceId: string
        readonly reverseMcp: { readonly mode: string; readonly url: string | null } | null
        start: () => Promise<unknown>
        dispatchPrompt: (params: Readonly<Record<string, unknown>>) => Promise<{ readonly stopReason: string }>
        stop: (reason?: string) => Promise<void>
      }
    }

    const runnerMachines = acpDaemonMod.listRunnerMachines(hub.broker)
    const probedEngines = await acpDaemonMod.probeRemoteEngines(hub.broker, runnerMachineId, { cwd: runnerWorkDir })
    const echoEngine = probedEngines.engines.find(e => e.id === 'dsh-echo')

    const acpNotifications: string[] = []
    const acpConn = new remoteAcpMod.RemoteAcpConnection({
      daemonRegistry: hub.broker,
      sessionLease: leaseManager,
      machineId: runnerMachineId,
      provider: { id: 'dsh-echo', label: 'DSH Echo', command: 'dsh-echo', args: [] },
      cwd: runnerWorkDir,
      handlers: {
        onNotification: (_method: string, params: Record<string, unknown>) => {
          const update = isPlainRecord(params['update']) ? params['update'] : null
          const content = update !== null && isPlainRecord(update['content']) ? update['content'] : null
          if (typeof content?.['text'] === 'string') {
            acpNotifications.push(content['text'])
          }
        },
      },
    })
    cleanupCallbacks.push(() => acpConn.stop('operator_reclaim').catch(() => undefined))

    await acpConn.start()
    const leaseDuringRun = leaseManager.getLeaseState(acpConn.sessionId)
    const reverseMcpUrl = acpConn.reverseMcp?.url ?? ''
    const reverseMcpUnauthRes = reverseMcpUrl.length > 0
      ? await fetch(reverseMcpUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })
      : null

    const promptRes = await acpConn.dispatchPrompt({
      prompt: [{ type: 'text', text: 'e2e7-live-cross-repo-ping' }],
    })
    await acpConn.stop('normal_return')
    const leaseAfterStop = leaseManager.getLeaseState(acpConn.sessionId)

    ctx.assert(
      runnerMachines.some(m => m.machineId === runnerMachineId && m.acpCapable)
        && probedEngines.remote
        && echoEngine !== undefined
        && echoEngine.available
        && leaseDuringRun.state === 'worker_leased'
        && acpConn.reverseMcp?.mode === 'loopback_proxy'
        && reverseMcpUrl.startsWith('http://127.0.0.1:')
        && reverseMcpUnauthRes?.status === 401
        && promptRes.stopReason === 'end_turn'
        && acpNotifications.some(text => text.includes('e2e7-live-cross-repo-ping'))
        && leaseAfterStop.state === 'master_owned'
        && leaseAfterStop.leaseEpoch === 2,
      'acp_workbench_probes_runner_spawns_prompts_reverse_mcp_and_fences_lease_live',
      {
        runnerMachineId,
        detectedEngineCount: probedEngines.engines.length,
        reverseMcpUrl,
        reverseMcpUnauthStatus: reverseMcpUnauthRes?.status ?? null,
        promptNotifications: acpNotifications,
        finalLeaseEpoch: leaseAfterStop.state === 'master_owned' ? leaseAfterStop.leaseEpoch : null,
      },
    )

    return {
      skipped: false,
      workerMachineId,
      runnerMachineId,
      piToolsMiddlewareUntouched: executeUntouched,
      cosWorktreeLifecycle: 'create->probeFact->gc_done',
      herdrTicketVerified: ticketVerification.ok,
      paseoCordisOriginalHits: cordisOriginalHits,
      acpReverseMcpUrl: reverseMcpUrl,
      acpNotificationsCount: acpNotifications.length,
      finalLeaseEpoch: leaseAfterStop.state === 'master_owned' ? leaseAfterStop.leaseEpoch : -1,
    }
  } finally {
    for (const cb of [...cleanupCallbacks].reverse()) {
      try {
        await cb()
      } catch (_err) {
        // Best-effort local cleanup before HarnessResourceTracker teardown.
      }
    }
  }
}

async function runChaos(ctx: ScenarioContext): Promise<Readonly<Record<string, unknown>>> {
  const dshHome = await ctx.resources.createTempDir('chaos-dsh-home')
  const outsideDir = await ctx.resources.createTempDir('chaos-outside')
  const roDir = join(dshHome, 'ro', 'board', 'tasks')
  await mkdir(roDir, { recursive: true })
  await writeFile(join(roDir, 'TASK-109.md'), '# Chaos RO target\n', 'utf8')

  const dshFs = new DshFsHostService({ dshHome })
  const env = await bootPairedHubAndDaemon(ctx, 'chaos', { dshFs })
  const hubPort = env.hub.port
  const hubDir = env.hubDir
  const daemonDir = env.daemonDir
  const workDir = env.workDir
  const machineId = env.machineId

  const cleanupCallbacks: (() => Promise<void> | void)[] = []
  let activeHub: StandaloneBrokerHandle = env.hub
  let activePtyId: string | undefined

  try {
    // 1. Real dshd-core SIGKILL mid-session while detached dshd-pty survives + reconnects cleanly.
    const createPtyRes = await dispatchSignedRpc(activeHub, machineId, 'pty.create', {
      cwd: workDir,
      cols: 100,
      rows: 30,
    }, {
      grantTier: 'workspace_write',
      workspaceRoot: workDir,
      writePaths: [workDir],
    })
    ctx.assert(createPtyRes.ok, 'chaos_pty_created')
    const ptyCreated = createPtyRes.ok && createPtyRes.result.kind === 'json'
      ? parseRpcJsonResult(createPtyRes.result.payloadJson)
      : null
    const ptyObj = isPlainRecord(ptyCreated) ? ptyCreated : null
    const ptyId = typeof ptyObj?.['ptyId'] === 'string' ? ptyObj['ptyId'] : ''
    const ptyChildPid = typeof ptyObj?.['pid'] === 'number' ? ptyObj['pid'] : -1
    activePtyId = ptyId

    const ptyClient = new PtyClient({ profileDir: daemonDir, autoSpawn: false })
    const ptyHostPing = await ptyClient.ping()
    ptyClient.close()
    ctx.resources.trackProcess('chaos-dshd-pty', ptyHostPing.pid)
    ctx.resources.trackDetachedPty(daemonDir, ptyHostPing.pid, ptyChildPid)

    const preKillMarker = `CHAOS_PRE_SIGKILL_${randomBytes(4).toString('hex')}`
    await dispatchSignedRpc(activeHub, machineId, 'pty.write', {
      ptyId,
      data: `echo ${preKillMarker}\n`,
    }, {
      grantTier: 'workspace_write',
      workspaceRoot: workDir,
      writePaths: [workDir],
    })
    await waitUntil('pre-kill marker appears in pty scrollback', async () => {
      const snap = await dispatchSignedRpc(activeHub, machineId, 'pty.snapshot', { ptyId }, {
        grantTier: 'read_only',
        workspaceRoot: workDir,
        writePaths: [],
      })
      if (!snap.ok || snap.result.kind !== 'json') return false
      const parsed = parseRpcJsonResult(snap.result.payloadJson)
      return isPlainRecord(parsed) && typeof parsed['scrollback'] === 'string' && parsed['scrollback'].includes(preKillMarker)
    }, 8_000, 60)

    const epochBeforeKill = activeHub.broker.getMachine(machineId)?.carrierEpoch ?? 0
    process.kill(env.daemon.pid, 'SIGKILL')
    const killExit = await env.daemon.exitPromise

    await waitUntil('hub detects dead carrier after SIGKILL', () => !isHubMachineOnline(activeHub, machineId), 8_000, 50)
    ctx.assert(
      killExit.signal === 'SIGKILL' && isPidAlive(ptyHostPing.pid) && isPidAlive(ptyChildPid),
      'chaos_sigkill_preserves_detached_dshd_pty_and_child_shell',
      { killedPid: env.daemon.pid, ptyHostPid: ptyHostPing.pid, ptyChildPid },
    )

    const daemon2 = spawnDshdCore(daemonDir, workDir, ctx.resources, 'chaos-dshd-core-2')
    await waitForDaemonOnline(activeHub, machineId, daemonDir, daemon2.pid, daemon2)
    const epochAfterRestart = activeHub.broker.getMachine(machineId)?.carrierEpoch ?? 0

    const postKillMarker = `CHAOS_POST_SIGKILL_${randomBytes(4).toString('hex')}`
    await dispatchSignedRpc(activeHub, machineId, 'pty.write', {
      ptyId,
      data: `echo ${postKillMarker}\n`,
    }, {
      grantTier: 'workspace_write',
      workspaceRoot: workDir,
      writePaths: [workDir],
    })
    const recoveredSnap = await waitUntil('recovered pty preserves both pre-kill and post-kill markers', async () => {
      const snap = await dispatchSignedRpc(activeHub, machineId, 'pty.snapshot', { ptyId }, {
        grantTier: 'read_only',
        workspaceRoot: workDir,
        writePaths: [],
      })
      if (!snap.ok || snap.result.kind !== 'json') return false
      const parsed = parseRpcJsonResult(snap.result.payloadJson)
      if (!isPlainRecord(parsed) || typeof parsed['scrollback'] !== 'string') return false
      return parsed['scrollback'].includes(preKillMarker) && parsed['scrollback'].includes(postKillMarker) ? parsed['scrollback'] : false
    }, 8_000, 60)

    ctx.assert(
      epochAfterRestart > epochBeforeKill && recoveredSnap.includes(preKillMarker) && recoveredSnap.includes(postKillMarker),
      'chaos_reconnected_dshd_core_resumes_surviving_pty_scrollback_and_io',
      { epochBeforeKill, epochAfterRestart, ptyId },
    )

    // 2. Duplicate rogue carrier attack with stale epoch -> fenced 4001 while active carrier stays online.
    const rogueOutcome = await attemptStaleEpochReconnect({
      wsUrl: activeHub.wsUrl,
      daemonDir,
      staleEpoch: epochAfterRestart,
      resources: ctx.resources,
    })
    const activeProbeAfterRogue = await dispatchSignedRpc(activeHub, machineId, 'fs.stat', { path: workDir }, {
      grantTier: 'read_only',
      workspaceRoot: workDir,
      writePaths: [],
    })
    ctx.assert(
      rogueOutcome.closeCode === STALE_EPOCH_CLOSE_CODE
        && isHubMachineOnline(activeHub, machineId)
        && activeProbeAfterRogue.ok,
      'chaos_rogue_stale_epoch_fenced_4001_active_carrier_undisturbed',
      { rogueCloseCode: rogueOutcome.closeCode, activeOnline: isHubMachineOnline(activeHub, machineId) },
    )

    // 3. Real Hub broker restart / forced TCP drop -> dshd-core auto-reconnects with backoff/jitter and resumes RPCs.
    // Verify backoff+jitter formula bounds (500..30000ms * [0.75, 1.25)).
    let backoffBoundsValid = true
    for (let attempt = 0; attempt <= 10; attempt += 1) {
      const expectedBase = Math.min(RECONNECT_BACKOFF_MIN_MS * (2 ** attempt), RECONNECT_BACKOFF_MAX_MS)
      const minDelay = computeReconnectDelayMs(attempt, 0)
      const maxDelay = computeReconnectDelayMs(attempt, 0.999999)
      const lowerBound = Math.round(expectedBase * RECONNECT_JITTER_MIN_FACTOR)
      const upperBound = Math.round(expectedBase * RECONNECT_JITTER_MAX_FACTOR)
      if (minDelay < lowerBound || maxDelay > upperBound) {
        backoffBoundsValid = false
        break
      }
    }
    ctx.assert(
      backoffBoundsValid,
      'chaos_reconnect_backoff_jitter_bounds_verified',
      {
        minMs: RECONNECT_BACKOFF_MIN_MS,
        maxMs: RECONNECT_BACKOFF_MAX_MS,
        jitterRange: [RECONNECT_JITTER_MIN_FACTOR, RECONNECT_JITTER_MAX_FACTOR],
      },
    )

    const dropStartMs = performance.now()
    await activeHub.close()
    await sleep(300)
    ctx.assert(isPidAlive(daemon2.pid), 'chaos_daemon_survives_forced_hub_tcp_drop', { daemonPid: daemon2.pid })

    const hub2 = await startStandaloneBroker({
      host: '127.0.0.1',
      port: hubPort,
      dataDir: hubDir,
      dshFs,
    })
    ctx.resources.trackBroker(hub2)
    activeHub = hub2

    await waitUntil('dshd-core auto-reconnects to restarted Hub on same port', () => (
      isHubMachineOnline(activeHub, machineId)
    ), 15_000, 60)
    const reconnectElapsedMs = roundMs(performance.now() - dropStartMs)
    const epochAfterHubRestart = activeHub.broker.getMachine(machineId)?.carrierEpoch ?? 0

    const resumedFile = join(workDir, 'chaos-resumed.txt')
    const writeAfterRestart = await dispatchSignedRpc(activeHub, machineId, 'fs.writeFile', {
      path: resumedFile,
      content: 'resumed-after-broker-restart',
    }, {
      grantTier: 'workspace_write',
      workspaceRoot: workDir,
      writePaths: [workDir],
    })
    ctx.assert(
      writeAfterRestart.ok
        && epochAfterHubRestart > epochAfterRestart
        && (await readFile(resumedFile, 'utf8')) === 'resumed-after-broker-restart',
      'chaos_hub_restart_auto_reconnect_resumes_live_rpcs',
      {
        hubPort,
        reconnectElapsedMs,
        epochAfterRestart,
        epochAfterHubRestart,
      },
    )

    // 4. Simultaneous security attack barrage (all 5 attack vectors executed concurrently!).
    // Prepare LLM lease proxy with fenced stale token.
    const leaseManager = new SessionLeaseManager()
    const llmProxy = await startLlmLeaseProxyServer({
      store: leaseManager.llmProxy,
      host: '127.0.0.1',
      port: 0,
      onAuthorizedRequest: (_req, res) => {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end('{"ok":true}')
      },
    })
    cleanupCallbacks.push(() => llmProxy.close())

    const handoff = leaseManager.beginHandoff('chaos-sess', machineId)
    const activated = leaseManager.activateLease('chaos-sess', machineId, handoff.pendingLeaseEpoch)
    await leaseManager.fenceLease('chaos-sess', 'operator_reclaim')
    const staleLlmToken = activated.llmLeaseToken

    // Prepare tombstoned ephemeral machine for stale destroyEpoch (4409) attack.
    const ephMachineId = `mch_${randomBytes(8).toString('hex')}` as MachineId
    const ephToken = activeHub.broker.issuePairingToken({
      kind: 'ephemeral',
      preallocatedMachineId: ephMachineId,
      destroyEpoch: 1,
      suggestedName: 'chaos-ephemeral',
      defaultTags: ['chaos', 'ephemeral'],
      ttlMs: 300_000,
    })
    const parsedEph = parseAndVerifyPairingTokenOffline(
      ephToken.token,
      activeHub.broker.store.getPublicIdentity().hubEd25519PubHex,
      { originOptions: { allowLoopback: true } },
    )
    if (!parsedEph.ok || typeof parsedEph.payload.credentialSecret !== 'string') {
      throw new Error(`Failed parsing ephemeral token: ${parsedEph.ok ? 'missing credentialSecret' : parsedEph.message}`)
    }
    const ephCredentialSecret = parsedEph.payload.credentialSecret
    activeHub.broker.store.recordDestroyEpochTombstone(ephMachineId, 2)

    // Prepare symlink escape trap outside allowed writePaths.
    const outsideTarget = join(outsideDir, 'outside-secret.txt')
    await writeFile(outsideTarget, 'OUTSIDE_SAFE', 'utf8')
    const escapeSymlink = join(workDir, 'escape-link.txt')
    await symlink(outsideTarget, escapeSymlink)

    // Prepare live dsh-relay for simultaneous backpressure + OOM 1013/503 hysteresis.
    let simMemBytes = 100 * 1024 * 1024
    const relay = await startRelayServer({
      host: '127.0.0.1',
      port: 0,
      highWaterMarkBytes: 16 * 1024,
      lowWaterMarkBytes: 4 * 1024,
      backpressurePollIntervalMs: 10,
      memoryCheckIntervalMs: 0,
      maxEvictionsPerSweep: 1,
      memoryLimitBytes: 1_000 * 1024 * 1024,
      evictHighRatio: 0.85,
      recoverLowRatio: 0.70,
      readMemoryUsageBytes: () => simMemBytes,
    })
    cleanupCallbacks.push(() => relay.close())

    // Fire all 5 security & chaos vectors simultaneously!
    const [
      staleLlmRes,
      staleDestroyOutcome,
      roWriteOutcome,
      symlinkEscapeRes,
      relayChaosOutcome,
    ] = await Promise.all([
      // (a) Stale llmLeaseToken -> HTTP 401
      fetch(`${llmProxy.baseUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${staleLlmToken}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ prompt: 'stale' }),
      }),

      // (b) Stale destroyEpoch -> WS close 4409
      attemptStaleDestroyEpochJoin({
        wsUrl: activeHub.wsUrl,
        hubNoisePubHex: activeHub.broker.store.getPublicIdentity().hubNoiseStaticPubHex,
        machineId: ephMachineId,
        tokenId: ephToken.tokenId,
        credentialSecret: ephCredentialSecret,
        staleDestroyEpoch: 1,
        resources: ctx.resources,
      }),

      // (c) dshfs://ro write -> DSH_FS_READ_ONLY
      dshFs.commitWrite('dshfs://ro/board/tasks/TASK-109.md', 'corrupt').then(
        () => ({ blocked: false, message: '' }),
        (err: unknown) => ({ blocked: true, message: formatUnknownError(err) }),
      ),

      // (d) Symlink writePaths escape -> POLICY_DENIED
      dispatchSignedRpc(activeHub, machineId, 'fs.writeFile', {
        path: escapeSymlink,
        content: 'ESCAPED',
      }, {
        grantTier: 'workspace_write',
        workspaceRoot: workDir,
        writePaths: [workDir],
      }),

      // (e) dsh-relay backpressure + OOM 1013 eviction + 503 hysteresis recovery
      (async () => {
        const bpAuth = deriveStatelessRelayRouteAuth()
        const bpUrl = `${relay.wsUrl}/relay/v1/${bpAuth.routeId}`
        const bpHub = await openRelayPeerWs(
          bpUrl,
          { authorization: `Bearer ${bpAuth.bearerPreimage}`, 'x-dsh-relay-role': 'hub', 'x-dsh-relay-epoch': '1' },
          ctx.resources,
        )
        const closePromise = waitForWsClose(bpHub)
        bpHub.send(randomBytes(24 * 1024))
        const paused = await waitUntil('chaos relay pauses source peer', () => {
          const m = relay.getMetrics()
          return m.backpressurePauses >= 1 && m.pausedPeers >= 1 ? m : false
        }, 5_000, 15)

        simMemBytes = 900 * 1024 * 1024
        const sweep = relay.evaluateMemoryPressure()
        const evictedClose = await closePromise

        simMemBytes = 780 * 1024 * 1024
        const blockedAuth = deriveStatelessRelayRouteAuth()
        const rejected503 = await probeRelayUpgradeRejection(
          `${relay.wsUrl}/relay/v1/${blockedAuth.routeId}`,
          { authorization: `Bearer ${blockedAuth.bearerPreimage}`, 'x-dsh-relay-role': 'daemon', 'x-dsh-relay-epoch': '1' },
          ctx.resources,
        )

        simMemBytes = 650 * 1024 * 1024
        const recovered = relay.getMetrics()
        return {
          backpressurePauses: paused.backpressurePauses,
          evictedCount: sweep.evictedRouteIds.length,
          evictionCloseCode: evictedClose.code,
          hysteresisStatus: rejected503.statusCode,
          recoveredEvicting: recovered.memoryPressure.evicting,
        }
      })(),
    ])

    const outsideAfterEscape = await readFile(outsideTarget, 'utf8')
    ctx.assert(
      staleLlmRes.status === 401
        && staleDestroyOutcome.closeCode === DAEMON_WS_CLOSE_CODES.DESTROY_EPOCH_STALE
        && roWriteOutcome.blocked
        && roWriteOutcome.message.includes('DSH_FS_READ_ONLY')
        && !symlinkEscapeRes.ok
        && symlinkEscapeRes.error.code === 'POLICY_DENIED'
        && outsideAfterEscape === 'OUTSIDE_SAFE'
        && relayChaosOutcome.backpressurePauses >= 1
        && relayChaosOutcome.evictedCount === 1
        && relayChaosOutcome.evictionCloseCode === DEFAULT_OOM_EVICTION_CLOSE_CODE
        && relayChaosOutcome.hysteresisStatus === 503
        && !relayChaosOutcome.recoveredEvicting,
      'chaos_simultaneous_5_vector_security_and_backpressure_barrage_defended',
      {
        staleLlmStatus: staleLlmRes.status,
        staleDestroyCloseCode: staleDestroyOutcome.closeCode,
        roBlocked: roWriteOutcome.blocked,
        symlinkEscapeCode: symlinkEscapeRes.ok ? 'unexpected_ok' : symlinkEscapeRes.error.code,
        relay: relayChaosOutcome,
      },
    )

    return {
      machineId,
      ptyId,
      ptyHostPid: ptyHostPing.pid,
      ptyChildPid,
      sigkillSurvived: true,
      rogueFencedCloseCode: rogueOutcome.closeCode,
      hubRestartReconnectMs: reconnectElapsedMs,
      epochProgression: [epochBeforeKill, epochAfterRestart, epochAfterHubRestart],
      barrage: {
        staleLlmHttpStatus: staleLlmRes.status,
        staleDestroyCloseCode: staleDestroyOutcome.closeCode,
        dshFsRoBlocked: roWriteOutcome.blocked,
        symlinkEscapeErrorCode: symlinkEscapeRes.ok ? null : symlinkEscapeRes.error.code,
        relayEvictionCloseCode: relayChaosOutcome.evictionCloseCode,
        relayHysteresisStatus: relayChaosOutcome.hysteresisStatus,
      },
    }
  } finally {
    if (activePtyId !== undefined && isHubMachineOnline(activeHub, machineId)) {
      await dispatchSignedRpc(activeHub, machineId, 'pty.kill', {
        ptyId: activePtyId,
        signal: 'SIGTERM',
      }, {
        grantTier: 'workspace_write',
        workspaceRoot: workDir,
        writePaths: [workDir],
      }).catch(() => undefined)
    }
    for (const cb of [...cleanupCallbacks].reverse()) {
      try {
        await cb()
      } catch (_err) {
        // Best-effort cleanup before HarnessResourceTracker teardown.
      }
    }
  }
}

registerScenario({
  id: 'e2e6',
  phase: 'phase-5',
  title: 'Daemon Packaging, Watchdog Signed Capsule Security (MALLOC_ARENA_MAX=2, when-idle, rollback-stop), O_EXCL Symlink Defense, Rotating Logs & dsh daemon doctor',
  run: runE2e6,
})

registerScenario({
  id: 'e2e7',
  phase: 'phase-5',
  title: 'Cross-Repo Live Integration (dsh-plugins pi-tools, chief-of-staff, herdr, paseo-hub, acp-workbench vs Real Cloud Hub & Live dshd)',
  run: runE2e7,
})

registerScenario({
  id: 'chaos',
  phase: 'phase-5',
  title: 'Consolidated Multi-Fault Injection Chaos (SIGKILL + PTY Survival, Stale Epoch 4001, Hub Restart Auto-Reconnect, Simultaneous 5-Vector Security & Relay Barrage)',
  run: runChaos,
})

/** Read-only registry of all currently registered live E2E scenarios. */
export const SCENARIO_REGISTRY: ReadonlyMap<string, ScenarioDefinition> = MUTABLE_REGISTRY

async function executeScenario(
  definition: ScenarioDefinition,
  options: { readonly pluginsDir?: string } = {},
): Promise<ScenarioRunSummary> {
  const resources = new HarnessResourceTracker()
  const assertions: ScenarioAssertion[] = []
  const startedAtMs = Date.now()

  const ctx: ScenarioContext = {
    repoRoot: REPO_ROOT,
    ...(options.pluginsDir !== undefined ? { pluginsDir: options.pluginsDir } : {}),
    resources,
    assert(condition: boolean, name: string, detail?: Readonly<Record<string, unknown>>): void {
      if (!condition) {
        const suffix = detail !== undefined ? ` (${JSON.stringify(detail)})` : ''
        throw new Error(`Assertion failed [${definition.id}/${name}]${suffix}`)
      }
      assertions.push({
        name,
        passed: true,
        ...(detail !== undefined ? { detail } : {}),
      })
    },
    record(name: string, detail?: Readonly<Record<string, unknown>>): void {
      assertions.push({
        name,
        passed: true,
        ...(detail !== undefined ? { detail } : {}),
      })
    },
  }

  let ok = false
  let metrics: Readonly<Record<string, unknown>> = {}
  let errorMessage: string | undefined

  try {
    metrics = await definition.run(ctx)
    ok = true
  } catch (error: unknown) {
    errorMessage = error instanceof Error ? (error.stack ?? error.message) : String(error)
  } finally {
    // Cleanup ALWAYS runs even on failure or interruption.
  }

  const cleanup = await resources.cleanup()
  if (cleanup.leakedPids.length > 0) {
    ok = false
    const leakMsg = `Leaked test processes remained after teardown: [${cleanup.leakedPids.join(', ')}]`
    errorMessage = errorMessage !== undefined ? `${errorMessage}\n${leakMsg}` : leakMsg
  }

  return {
    id: definition.id,
    title: definition.title,
    ok,
    durationMs: Date.now() - startedAtMs,
    assertions,
    metrics,
    cleanup,
    ...(errorMessage !== undefined ? { error: errorMessage } : {}),
  }
}

function resolveOptionalPluginsDir(cliPluginsDir?: string): string | undefined {
  const candidates: string[] = []
  if (cliPluginsDir !== undefined && cliPluginsDir.trim().length > 0) {
    candidates.push(resolve(cliPluginsDir.trim()))
  }
  const envDir = process.env['DSH_PLUGINS_DIR']
  if (envDir !== undefined && envDir.trim().length > 0) {
    candidates.push(resolve(envDir.trim()))
  }
  candidates.push(resolve(REPO_ROOT, '../dsh-plugins'))

  for (const candidate of candidates) {
    if (existsSync(join(candidate, 'packages/pi-tools/lib/remote-dsh-fs.js'))) {
      return candidate
    }
  }
  return undefined
}

function parseSelectedScenarioIds(argv: readonly string[]): {
  readonly listOnly: boolean
  readonly scenarioIds: readonly string[]
  readonly pluginsDir?: string
} {
  let listOnly = false
  let onlyArg: string | undefined
  let pluginsDirArg: string | undefined

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--list') {
      listOnly = true
    } else if (arg === '--only' && argv[i + 1] !== undefined) {
      onlyArg = argv[i + 1]
      i += 1
    } else if (arg !== undefined && arg.startsWith('--only=')) {
      onlyArg = arg.slice('--only='.length)
    } else if (arg === '--plugins-dir' && argv[i + 1] !== undefined) {
      pluginsDirArg = argv[i + 1]
      i += 1
    } else if (arg !== undefined && arg.startsWith('--plugins-dir=')) {
      pluginsDirArg = arg.slice('--plugins-dir='.length)
    }
  }

  const pluginsDir = resolveOptionalPluginsDir(pluginsDirArg)
  if (onlyArg === undefined || onlyArg.trim().length === 0) {
    return {
      listOnly,
      scenarioIds: [...SCENARIO_REGISTRY.keys()],
      ...(pluginsDir !== undefined ? { pluginsDir } : {}),
    }
  }
  const requested = onlyArg
    .split(',')
    .map(item => item.trim())
    .filter(item => item.length > 0)
  return {
    listOnly,
    scenarioIds: requested,
    ...(pluginsDir !== undefined ? { pluginsDir } : {}),
  }
}

/**
 * Execute the selected Cloud Hub live E2E scenarios and return exit status (`0` on full pass, `1` on failure).
 * @param argv - CLI arguments (`--only e2e1,e2e2,e2e3`, `--plugins-dir <path>`, `--list`).
 * @returns Exit code (`0` or `1`).
 */
export async function runCloudHubE2eCli(argv: readonly string[]): Promise<number> {
  const { listOnly, scenarioIds, pluginsDir } = parseSelectedScenarioIds(argv)
  if (listOnly) {
    const list = [...SCENARIO_REGISTRY.values()].map(s => ({
      id: s.id,
      phase: s.phase,
      title: s.title,
    }))
    stdout.write(`${JSON.stringify({ scenarios: list }, null, 2)}\n`)
    return 0
  }

  const definitions: ScenarioDefinition[] = []
  for (const id of scenarioIds) {
    const def = SCENARIO_REGISTRY.get(id)
    if (def === undefined) {
      stderr.write(`Unknown scenario "${id}". Available: ${[...SCENARIO_REGISTRY.keys()].join(', ')}\n`)
      return 2
    }
    definitions.push(def)
  }

  const suiteStartedAtMs = Date.now()
  const results: ScenarioRunSummary[] = []
  for (const def of definitions) {
    const summary = await executeScenario(def, {
      ...(pluginsDir !== undefined ? { pluginsDir } : {}),
    })
    results.push(summary)
  }

  const allPassed = results.every(r => r.ok)
  const totalLeakedPids = results.reduce((sum, r) => sum + r.cleanup.leakedPids.length, 0)
  const report = {
    ok: allPassed && totalLeakedPids === 0,
    harness: 'verify-cloud-hub-e2e',
    totalDurationMs: Date.now() - suiteStartedAtMs,
    selectedScenarios: definitions.map(d => d.id),
    passedCount: results.filter(r => r.ok).length,
    failedCount: results.filter(r => !r.ok).length,
    totalAssertions: results.reduce((sum, r) => sum + r.assertions.length, 0),
    totalLeakedPids,
    scenarios: results,
  }

  stdout.write(`${JSON.stringify(report, null, 2)}\n`)
  return report.ok ? 0 : 1
}

if (import.meta.main) {
  runCloudHubE2eCli(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code
    },
    (error: unknown) => {
      stderr.write(`${error instanceof Error ? (error.stack ?? error.message) : String(error)}\n`)
      process.exitCode = 1
    },
  )
}
