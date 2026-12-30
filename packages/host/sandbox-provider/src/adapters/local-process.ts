/**
 * Real OS child-process ephemeral {@link SandboxProviderAdapter} spawning `apps/dshd/src/bin.ts`
 * inside an isolated temporary workspace with `DSH_JOIN_TOKEN` injected.
 *
 * Ideal for live multi-process E2E verification without requiring a Docker daemon.
 * Never leaks parent host API keys or long-lived secrets into the child process environment.
 *
 * @module @deepseek-ai/dsh-sandbox-provider/adapters/local-process
 */

import { execFile, spawn, type ChildProcess } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { existsSync } from 'node:fs'
import { mkdir, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import {
  GRACEFUL_SHUTDOWN_FENCE_MS,
  type DestroyEpoch,
  type SandboxCreateSpec,
  type SandboxProviderRef,
} from '@deepseek-ai/dsh-daemon-protocol'
import { SANDBOX_PROVIDER_ERROR_CODES, SandboxProviderError } from '../errors.ts'
import {
  buildEphemeralEnvMap,
  type ExportedSandboxPatch,
  type SandboxProviderAdapter,
} from '../types.ts'

const execFileAsync = promisify(execFile)

/** Configuration options for {@link LocalProcessSandboxAdapter}. */
export interface LocalProcessSandboxAdapterOptions {
  /** Path to `apps/dshd/src/bin.ts` (or compiled `apps/dshd/lib/bin.js`). Auto-detected in monorepo when omitted. */
  readonly dshdBinPath?: string
  /** Node executable path (default `process.execPath`). */
  readonly nodeExecutable?: string
  /** Base directory for isolated ephemeral sandbox temp workspaces (default `os.tmpdir()/dsh-sandboxes`). */
  readonly baseTempDir?: string
  /** Whether to pass `--allow-loopback` to `dshd run` for local Hub testing (default `true`). */
  readonly allowLoopback?: boolean
  /** Whether to initialize a clean git repo inside the isolated workspace on creation (default `false`). */
  readonly initGitRepo?: boolean
  /** Whether to delete the temp workspace directory on `destroy()` (default `true`). */
  readonly cleanupOnDestroy?: boolean
  /** Graceful SIGTERM drain window before SIGKILL escalation (default `1_000ms`). */
  readonly shutdownGraceMs?: number
  /** Optional hook to seed files inside the isolated workspace before spawning `dshd`. */
  readonly seedWorkspace?: (workspaceDir: string, spec: SandboxCreateSpec) => Promise<void>
}

interface LocalSandboxProcessEntry {
  readonly instanceId: string
  readonly rootDir: string
  readonly profileDir: string
  readonly workspaceDir: string
  readonly child: ChildProcess
  paused: boolean
  exited: boolean
  exitCode: number | null
  exitSignal: NodeJS.Signals | null
  readonly stderrTail: string[]
}

function resolveDefaultDshdBinPath(): string {
  const currentDir = dirname(fileURLToPath(import.meta.url))
  const candidates = [
    resolve(currentDir, '../../../../../apps/dshd/src/bin.ts'),
    resolve(currentDir, '../../../../../apps/dshd/lib/bin.js'),
    resolve(process.cwd(), 'apps/dshd/src/bin.ts'),
    resolve(process.cwd(), 'apps/dshd/lib/bin.js'),
  ]
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate
  }
  return candidates[0] ?? resolve(process.cwd(), 'apps/dshd/src/bin.ts')
}

function findNearestTsconfig(startFile: string): string | undefined {
  let dir = dirname(resolve(startFile))
  for (let i = 0; i < 8; i += 1) {
    const baseCfg = join(dir, 'tsconfig.base.json')
    if (existsSync(baseCfg)) return baseCfg
    const parent = dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  return undefined
}

function resolveTsxImportSpecifier(): string {
  try {
    return import.meta.resolve('tsx/esm')
  } catch (_resolveErr) {
    return 'tsx/esm'
  }
}

function buildMinimalSafeChildEnv(
  spec: SandboxCreateSpec,
  profileDir: string,
  workspaceDir: string,
  tsxTsconfigPath?: string,
): NodeJS.ProcessEnv {
  const overrideHubUrl = spec.labels?.['dsh.hub_url']
  const ephemeralEnv = buildEphemeralEnvMap(spec.joinEnv, overrideHubUrl)
  // Whitelist ONLY basic OS runtime variables + EphemeralJoinEnv. Never leak parent API keys/tokens!
  return {
    PATH: process.env['PATH'] ?? '/usr/local/bin:/usr/bin:/bin',
    HOME: profileDir,
    TMPDIR: join(profileDir, 'tmp'),
    LANG: process.env['LANG'] ?? 'C.UTF-8',
    NODE_ENV: process.env['NODE_ENV'] ?? 'production',
    MALLOC_ARENA_MAX: '2',
    DSH_WORKSPACE_ROOT: workspaceDir,
    ...(tsxTsconfigPath !== undefined ? { TSX_TSCONFIG_PATH: tsxTsconfigPath } : {}),
    ...ephemeralEnv,
  }
}

async function waitForChildExit(child: ChildProcess, timeoutMs: number): Promise<boolean> {
  if (child.exitCode !== null || child.signalCode !== null) return true
  return new Promise<boolean>((resolveWait) => {
    let settled = false
    const onExit = (): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolveWait(true)
    }
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      child.off('exit', onExit)
      resolveWait(false)
    }, timeoutMs)
    child.once('exit', onExit)
  })
}

async function initEmptyGitRepo(workspaceDir: string): Promise<void> {
  await execFileAsync('git', ['init', '-q'], { cwd: workspaceDir, timeout: 10_000 })
  await execFileAsync('git', ['config', 'user.email', 'sandbox@dsh.local'], { cwd: workspaceDir, timeout: 5_000 })
  await execFileAsync('git', ['config', 'user.name', 'DSH Sandbox'], { cwd: workspaceDir, timeout: 5_000 })
}

/**
 * Real OS child-process {@link SandboxProviderAdapter} spawning `dshd run` in an isolated temp workspace.
 */
export class LocalProcessSandboxAdapter implements SandboxProviderAdapter {
  /** Stable provider identifier (`'local-process'`). */
  readonly providerId: string = 'local-process'
  /** Supports POSIX `SIGSTOP` / `SIGCONT` pause and resume for `idleSleep`. */
  readonly supportsPauseResume: boolean = process.platform !== 'win32'

  readonly #dshdBinPath: string
  readonly #nodeExecutable: string
  readonly #baseTempDir: string
  readonly #allowLoopback: boolean
  readonly #initGitRepo: boolean
  readonly #cleanupOnDestroy: boolean
  readonly #shutdownGraceMs: number
  readonly #seedWorkspace: ((workspaceDir: string, spec: SandboxCreateSpec) => Promise<void>) | undefined
  readonly #processes = new Map<string, LocalSandboxProcessEntry>()

  /**
   * Construct a {@link LocalProcessSandboxAdapter}.
   * @param options - Binary location, temp workspace root, and isolation options.
   */
  constructor(options: LocalProcessSandboxAdapterOptions = {}) {
    this.#dshdBinPath = options.dshdBinPath ?? resolveDefaultDshdBinPath()
    this.#nodeExecutable = options.nodeExecutable ?? process.execPath
    this.#baseTempDir = options.baseTempDir ?? join(tmpdir(), 'dsh-ephemeral-sandboxes')
    this.#allowLoopback = options.allowLoopback ?? true
    this.#initGitRepo = options.initGitRepo ?? false
    this.#cleanupOnDestroy = options.cleanupOnDestroy ?? true
    this.#shutdownGraceMs = options.shutdownGraceMs ?? GRACEFUL_SHUTDOWN_FENCE_MS
    this.#seedWorkspace = options.seedWorkspace
  }

  /**
   * Check whether the resolved `dshd` entrypoint file exists on disk.
   * @returns `true` when `dshdBinPath` exists.
   */
  isAvailable(): Promise<boolean> {
    return Promise.resolve(existsSync(this.#dshdBinPath))
  }

  /**
   * Look up the isolated workspace directory of a spawned local-process sandbox.
   * @param instanceId - Local-process sandbox instance ID.
   * @returns Workspace directory path, or `undefined` if unknown.
   */
  getWorkspaceDir(instanceId: string): string | undefined {
    return this.#processes.get(instanceId)?.workspaceDir
  }

  /**
   * Look up the OS PID of a spawned local-process sandbox.
   * @param instanceId - Local-process sandbox instance ID.
   * @returns Process ID, or `undefined` if unavailable.
   */
  getProcessPid(instanceId: string): number | undefined {
    return this.#processes.get(instanceId)?.child.pid
  }

  /**
   * Spawn a real `dshd run` child process inside a fresh isolated temp workspace
   * with `DSH_JOIN_TOKEN` injected in the child environment.
   * @param spec - Sandbox creation specification.
   * @returns Provider reference for the spawned local process instance.
   */
  async create(spec: SandboxCreateSpec): Promise<SandboxProviderRef> {
    if (!existsSync(this.#dshdBinPath)) {
      throw new SandboxProviderError(
        SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_UNAVAILABLE,
        `dshd entrypoint not found at "${this.#dshdBinPath}".`,
      )
    }

    const instanceId = `lproc_${randomBytes(8).toString('hex')}`
    const rootDir = join(this.#baseTempDir, instanceId)
    const profileDir = join(rootDir, 'profile')
    const workspaceDir = join(rootDir, 'workspace')
    const childTmpDir = join(profileDir, 'tmp')

    await mkdir(profileDir, { recursive: true, mode: 0o700 })
    await mkdir(childTmpDir, { recursive: true, mode: 0o700 })
    await mkdir(workspaceDir, { recursive: true, mode: 0o755 })

    if (this.#initGitRepo) {
      await initEmptyGitRepo(workspaceDir)
    }
    if (this.#seedWorkspace !== undefined) {
      await this.#seedWorkspace(workspaceDir, spec)
    }

    const isTs = this.#dshdBinPath.endsWith('.ts')
    const tsxTsconfigPath = isTs ? findNearestTsconfig(this.#dshdBinPath) : undefined
    const args: string[] = []
    if (isTs) {
      args.push('--import', resolveTsxImportSpecifier())
    }
    args.push(
      this.#dshdBinPath,
      'run',
      '--profile-dir',
      profileDir,
      '--workspace-root',
      workspaceDir,
    )
    if (this.#allowLoopback) {
      args.push('--allow-loopback')
    }

    const child = spawn(this.#nodeExecutable, args, {
      cwd: workspaceDir,
      env: buildMinimalSafeChildEnv(spec, profileDir, workspaceDir, tsxTsconfigPath),
      stdio: ['ignore', 'pipe', 'pipe'],
    })

    const entry: LocalSandboxProcessEntry = {
      instanceId,
      rootDir,
      profileDir,
      workspaceDir,
      child,
      paused: false,
      exited: false,
      exitCode: null,
      exitSignal: null,
      stderrTail: [],
    }

    child.stderr.setEncoding('utf8')
    child.stderr.on('data', (chunk: string) => {
      entry.stderrTail.push(chunk)
      if (entry.stderrTail.length > 20) entry.stderrTail.shift()
    })
    child.on('exit', (code, signal) => {
      entry.exited = true
      entry.paused = false
      entry.exitCode = code
      entry.exitSignal = signal
    })

    this.#processes.set(instanceId, entry)

    await new Promise<void>((resolveSpawn, rejectSpawn) => {
      const onError = (err: Error): void => {
        child.off('spawn', onSpawn)
        rejectSpawn(
          new SandboxProviderError(
            SANDBOX_PROVIDER_ERROR_CODES.PROVIDER_OPERATION_FAILED,
            `Failed to spawn local dshd process: ${err.message}`,
            { cause: err },
          ),
        )
      }
      const onSpawn = (): void => {
        child.off('error', onError)
        resolveSpawn()
      }
      child.once('error', onError)
      child.once('spawn', onSpawn)
    })

    return {
      providerId: this.providerId,
      instanceId,
    }
  }

  /**
   * Pause the local sandbox process using POSIX `SIGSTOP`.
   * @param ref - Provider reference.
   * @param _destroyEpoch - Current destroy fence epoch.
   */
  async pause(ref: SandboxProviderRef, _destroyEpoch: DestroyEpoch): Promise<void> {
    await this.sleep(ref.instanceId, _destroyEpoch)
  }

  /**
   * Pause a local sandbox process by instance ID using POSIX `SIGSTOP`.
   * @param providerInstanceId - Local process instance ID.
   * @param _destroyEpoch - Optional destroy fence epoch.
   */
  sleep(providerInstanceId: string, _destroyEpoch?: DestroyEpoch): Promise<void> {
    if (!this.supportsPauseResume) {
      return Promise.reject(
        new SandboxProviderError(
          SANDBOX_PROVIDER_ERROR_CODES.PAUSE_NOT_SUPPORTED,
          'SIGSTOP pause is not supported on Windows.',
        ),
      )
    }
    const entry = this.#processes.get(providerInstanceId)
    if (entry === undefined || entry.exited || entry.child.pid === undefined) {
      return Promise.reject(
        new SandboxProviderError(
          SANDBOX_PROVIDER_ERROR_CODES.SANDBOX_NOT_FOUND,
          `Local sandbox process "${providerInstanceId}" is not running.`,
        ),
      )
    }
    if (!entry.paused) {
      entry.child.kill('SIGSTOP')
      entry.paused = true
    }
    return Promise.resolve()
  }

  /**
   * Resume a paused local sandbox process using POSIX `SIGCONT`.
   * @param ref - Provider reference.
   * @param _destroyEpoch - Current destroy fence epoch.
   */
  async resume(ref: SandboxProviderRef, _destroyEpoch: DestroyEpoch): Promise<void> {
    await this.wake(ref.instanceId, _destroyEpoch)
  }

  /**
   * Resume a paused local sandbox process by instance ID using POSIX `SIGCONT`.
   * @param providerInstanceId - Local process instance ID.
   * @param _destroyEpoch - Optional destroy fence epoch.
   */
  wake(providerInstanceId: string, _destroyEpoch?: DestroyEpoch): Promise<void> {
    if (!this.supportsPauseResume) {
      return Promise.reject(
        new SandboxProviderError(
          SANDBOX_PROVIDER_ERROR_CODES.PAUSE_NOT_SUPPORTED,
          'SIGCONT resume is not supported on Windows.',
        ),
      )
    }
    const entry = this.#processes.get(providerInstanceId)
    if (entry === undefined || entry.exited || entry.child.pid === undefined) {
      return Promise.reject(
        new SandboxProviderError(
          SANDBOX_PROVIDER_ERROR_CODES.SANDBOX_NOT_FOUND,
          `Local sandbox process "${providerInstanceId}" is not running.`,
        ),
      )
    }
    if (entry.paused) {
      entry.child.kill('SIGCONT')
      entry.paused = false
    }
    return Promise.resolve()
  }

  /**
   * Export uncommitted git changes directly from the isolated workspace directory as a `.patch` bundle.
   * Used as an archive-barrier fallback before process teardown.
   * @param ref - Provider reference.
   * @returns Exported unified diff patch and HEAD SHA, or `null` when workspace is not a git repo.
   */
  async exportPatch(ref: SandboxProviderRef): Promise<ExportedSandboxPatch | null> {
    const entry = this.#processes.get(ref.instanceId)
    if (entry === undefined || !existsSync(join(entry.workspaceDir, '.git'))) {
      return null
    }
    try {
      const headRes = await execFileAsync('git', ['rev-parse', '--verify', 'HEAD'], {
        cwd: entry.workspaceDir,
        timeout: 5_000,
      }).catch(() => null)
      const headSha = headRes !== null ? (headRes.stdout.trim() || null) : null
      const diffArgs = headSha !== null ? ['diff', '--binary', 'HEAD'] : ['diff', '--binary']
      const diffRes = await execFileAsync('git', diffArgs, {
        cwd: entry.workspaceDir,
        timeout: 10_000,
        maxBuffer: 16 * 1024 * 1024,
      })
      return {
        patch: diffRes.stdout,
        headSha,
        workspacePath: entry.workspaceDir,
      }
    } catch (_err) {
      return null
    }
  }

  /**
   * Terminate the local `dshd` child process cleanly (`SIGCONT` -> `SIGTERM` -> 1000ms fence -> `SIGKILL`)
   * and clean up its isolated temporary directory.
   * @param ref - Provider reference.
   * @param _destroyEpoch - Monotonic destroy fence epoch.
   */
  async destroy(ref: SandboxProviderRef, _destroyEpoch: DestroyEpoch): Promise<void> {
    const entry = this.#processes.get(ref.instanceId)
    if (entry === undefined) return

    if (!entry.exited && entry.child.pid !== undefined) {
      if (entry.paused && this.supportsPauseResume) {
        entry.paused = false
        try {
          entry.child.kill('SIGCONT')
        } catch (_sigErr) {
          // Process may have exited concurrently.
        }
      }
      try {
        entry.child.kill('SIGTERM')
      } catch (_termErr) {
        // Process already exited.
      }
      const exitedGracefully = await waitForChildExit(entry.child, this.#shutdownGraceMs)
      if (!exitedGracefully) {
        try {
          entry.child.kill('SIGKILL')
        } catch (_killErr) {
          // Process exited just before SIGKILL.
        }
        await waitForChildExit(entry.child, 2_000)
      }
    }

    this.#processes.delete(ref.instanceId)
    if (this.#cleanupOnDestroy) {
      await rm(entry.rootDir, { recursive: true, force: true }).catch(() => {
        // Best-effort temp directory cleanup.
      })
    }
  }

  /**
   * Inspect live status of a local-process sandbox.
   * @param ref - Provider reference.
   * @returns Running and paused booleans.
   */
  inspect(ref: SandboxProviderRef): Promise<{ readonly running: boolean; readonly paused: boolean }> {
    const entry = this.#processes.get(ref.instanceId)
    if (entry === undefined || entry.exited) {
      return Promise.resolve({ running: false, paused: false })
    }
    return Promise.resolve({
      running: !entry.paused,
      paused: entry.paused,
    })
  }
}
