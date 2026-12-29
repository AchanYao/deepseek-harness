/**
 * Execution World background daemon jobs manager (`jobs.spawn`/`jobs.start`, `jobs.list`,
 * `jobs.output`/`jobs.readOutput`, `jobs.kill`) with bounded output buffers, policy env scrubbing,
 * and clean termination on daemon shutdown.
 *
 * @module @deepseek-ai/dsh-dshd/execution-world/jobs
 */

import { spawn, type ChildProcess } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { assertPathAccess, buildSanitizedEnv } from '../policy.ts'
import { ExecutionWorldError, type ExecutionCallContext } from './errors.ts'

const MAX_JOB_BUFFER_BYTES = 2 * 1024 * 1024

/** Serializable summary of a managed background job. */
export interface DaemonJobInfo {
  /** Unique job identifier. */
  readonly jobId: string
  /** Command executed. */
  readonly command: string
  /** Argument vector. */
  readonly args: readonly string[]
  /** Canonical working directory. */
  readonly cwd: string
  /** OS child process ID, if assigned. */
  readonly pid: number | null
  /** Current lifecycle status. */
  readonly status: 'running' | 'exited' | 'killed'
  /** Process exit code once exited, or `null`. */
  readonly exitCode: number | null
  /** Terminating signal name, or `null`. */
  readonly signal: NodeJS.Signals | null
  /** Start timestamp in Unix milliseconds. */
  readonly startedAtMs: number
  /** End timestamp in Unix milliseconds once finished. */
  readonly finishedAtMs?: number
  /** Total cumulative bytes emitted on stdout+stderr. */
  readonly totalOutputBytes: number
}

/** Incremental output slice returned by `jobs.output` / `jobs.readOutput`. */
export interface DaemonJobOutputSlice {
  /** Target job identifier. */
  readonly jobId: string
  /** UTF-8 output chunk starting from requested cursor offset. */
  readonly output: string
  /** Next byte offset to pass on subsequent incremental reads. */
  readonly nextOffset: number
  /** Current job status. */
  readonly status: DaemonJobInfo['status']
  /** Whether older bytes prior to `cursorOffset` were trimmed from the ring buffer. */
  readonly trimmed: boolean
}

interface InternalJobState {
  readonly jobId: string
  readonly command: string
  readonly args: readonly string[]
  readonly cwd: string
  readonly child: ChildProcess
  readonly startedAtMs: number
  status: DaemonJobInfo['status']
  exitCode: number | null
  signal: NodeJS.Signals | null
  finishedAtMs?: number
  buffer: Buffer
  baseOffset: number
  totalBytes: number
}

/** Manages long-running background subprocesses inside `dshd`. */
export class DaemonJobManager {
  readonly #jobs = new Map<string, InternalJobState>()

  /** Count of currently running background jobs (used by watchdog `when-idle` drain). */
  get activeCount(): number {
    let count = 0
    for (const job of this.#jobs.values()) {
      if (job.status === 'running') count += 1
    }
    return count
  }

  /**
   * Spawn a managed background job after enforcing policy cwd checks and env scrubbing.
   * @param params - Command, args, optional `jobId`, `cwd`, and `env`.
   * @param ctx - Active execution call context.
   * @returns Initial {@link DaemonJobInfo}.
   */
  async spawnJob(
    params: {
      readonly jobId?: string
      readonly command: string
      readonly args?: readonly string[]
      readonly cwd?: string
      readonly env?: Readonly<Record<string, string>>
    },
    ctx: ExecutionCallContext,
  ): Promise<DaemonJobInfo> {
    if (params.command.trim().length === 0) {
      throw new ExecutionWorldError('POLICY_DENIED', 'jobs.spawn command must not be empty.')
    }
    const jobId = params.jobId ?? `job_${randomBytes(6).toString('hex')}`
    if (this.#jobs.has(jobId)) {
      throw new ExecutionWorldError('POLICY_DENIED', `Job "${jobId}" already exists.`)
    }

    const targetCwd = params.cwd ?? ctx.policy?.workspaceRoot ?? ctx.fallbackRoot ?? process.cwd()
    const cwdAccess = await assertPathAccess(targetCwd, 'read', {
      policy: ctx.policy,
      profileDir: ctx.profileDir,
      fallbackRoot: ctx.fallbackRoot,
    })
    const env = buildSanitizedEnv(process.env, {
      policy: ctx.policy,
      extraEnv: params.env,
      stepLease: ctx.stepLease,
      stepSecretValue: ctx.stepSecretValue,
    })

    const args = params.args ?? []
    const child = spawn(params.command, [...args], {
      cwd: cwdAccess.realPath,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })

    const state: InternalJobState = {
      jobId,
      command: params.command,
      args,
      cwd: cwdAccess.realPath,
      child,
      startedAtMs: Date.now(),
      status: 'running',
      exitCode: null,
      signal: null,
      buffer: Buffer.alloc(0),
      baseOffset: 0,
      totalBytes: 0,
    }
    this.#jobs.set(jobId, state)

    const appendOutput = (chunk: Buffer): void => {
      state.totalBytes += chunk.byteLength
      const combined = Buffer.concat([state.buffer, chunk])
      if (combined.byteLength > MAX_JOB_BUFFER_BYTES) {
        const drop = combined.byteLength - MAX_JOB_BUFFER_BYTES
        state.buffer = combined.subarray(drop)
        state.baseOffset += drop
      } else {
        state.buffer = combined
      }
    }

    child.stdout.on('data', (chunk: Buffer) => {
      appendOutput(chunk)
    })
    child.stderr.on('data', (chunk: Buffer) => {
      appendOutput(chunk)
    })
    child.on('exit', (code: number | null, signal: NodeJS.Signals | null) => {
      state.exitCode = code
      state.signal = signal
      state.finishedAtMs = Date.now()
      if (state.status === 'running') {
        state.status = signal !== null ? 'killed' : 'exited'
      }
    })
    child.on('error', (err: Error) => {
      appendOutput(Buffer.from(`[job error] ${err.message}\n`, 'utf8'))
      state.status = 'exited'
      state.exitCode = -1
      state.finishedAtMs = Date.now()
    })

    return this.#toInfo(state)
  }

  /**
   * List all tracked jobs (running and recently finished).
   * @returns Array of {@link DaemonJobInfo}.
   */
  listJobs(): readonly DaemonJobInfo[] {
    return Array.from(this.#jobs.values(), state => this.#toInfo(state))
  }

  /**
   * Read incremental buffered output from a job starting at `cursorOffset`.
   * @param params - `jobId`, optional `cursorOffset`, and optional `maxBytes`.
   * @returns Output slice and next cursor offset.
   */
  readOutput(params: {
    readonly jobId: string
    readonly cursorOffset?: number
    readonly maxBytes?: number
  }): DaemonJobOutputSlice {
    const state = this.#jobs.get(params.jobId)
    if (state === undefined) {
      throw new ExecutionWorldError('NOT_FOUND', `Unknown job "${params.jobId}".`)
    }
    const requestedOffset = Math.max(0, params.cursorOffset ?? 0)
    const trimmed = requestedOffset < state.baseOffset
    const effectiveOffset = Math.max(requestedOffset, state.baseOffset)
    const relStart = Math.min(state.buffer.byteLength, effectiveOffset - state.baseOffset)
    const maxBytes = Math.max(1, params.maxBytes ?? 262_144)
    const slice = state.buffer.subarray(relStart, relStart + maxBytes)
    return {
      jobId: state.jobId,
      output: slice.toString('utf8'),
      nextOffset: effectiveOffset + slice.byteLength,
      status: state.status,
      trimmed,
    }
  }

  /**
   * Terminate a running background job with the requested POSIX signal.
   * @param params - Target `jobId` and optional `signal` (defaults to `SIGTERM`).
   * @returns Updated {@link DaemonJobInfo}.
   */
  killJob(params: { readonly jobId: string; readonly signal?: 'SIGTERM' | 'SIGKILL' | 'SIGINT' }): DaemonJobInfo {
    const state = this.#jobs.get(params.jobId)
    if (state === undefined) {
      throw new ExecutionWorldError('NOT_FOUND', `Unknown job "${params.jobId}".`)
    }
    if (state.status === 'running') {
      state.status = 'killed'
      state.child.kill(params.signal ?? 'SIGTERM')
    }
    return this.#toInfo(state)
  }

  /**
   * Cleanly terminate all active background jobs during daemon shutdown.
   * @returns Promise resolving after termination signals have been sent and short grace wait elapsed.
   */
  async killAll(): Promise<void> {
    const running: InternalJobState[] = []
    for (const job of this.#jobs.values()) {
      if (job.status === 'running') {
        job.status = 'killed'
        job.child.kill('SIGTERM')
        running.push(job)
      }
    }
    if (running.length === 0) return
    await new Promise<void>((resolveWait) => {
      const timer = setTimeout(() => {
        for (const job of running) {
          if (job.child.exitCode === null && job.child.signalCode === null) {
            job.child.kill('SIGKILL')
          }
        }
        resolveWait()
      }, 300)
      timer.unref()
    })
  }

  #toInfo(state: InternalJobState): DaemonJobInfo {
    return {
      jobId: state.jobId,
      command: state.command,
      args: state.args,
      cwd: state.cwd,
      pid: state.child.pid ?? null,
      status: state.status,
      exitCode: state.exitCode,
      signal: state.signal,
      startedAtMs: state.startedAtMs,
      ...(state.finishedAtMs !== undefined ? { finishedAtMs: state.finishedAtMs } : {}),
      totalOutputBytes: state.totalBytes,
    }
  }
}
