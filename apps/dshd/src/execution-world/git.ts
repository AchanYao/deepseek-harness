/**
 * Execution World Git handlers with a 3-lane priority queue scheduler (`high`, `normal`, `background`)
 * preventing background git status storms from starving interactive operations, plus structured
 * `git.probeFact`, `git.status`, `git.diff`, `git.branches`, `git.checkout`, and `git.exec`.
 *
 * @module @deepseek-ai/dsh-dshd/execution-world/git
 */

import { existsSync } from 'node:fs'
import { join } from 'node:path'
import type { GitFactProbeResult, GitLanePriority } from '@deepseek-ai/dsh-daemon-protocol'
import { assertPathAccess } from '../policy.ts'
import { ExecutionWorldError, type ExecutionCallContext } from './errors.ts'
import { handleSubprocessExec } from './subprocess.ts'

interface QueuedTask<T> {
  readonly run: () => Promise<T>
  readonly resolve: (value: T) => void
  readonly reject: (reason: unknown) => void
}

/** Snapshot of queued and running Git operations across the three priority lanes. */
export interface GitLaneQueueMetrics {
  /** Number of currently running git operations. */
  readonly running: number
  /** Number of queued tasks per priority lane. */
  readonly queued: {
    readonly high: number
    readonly normal: number
    readonly background: number
  }
}

/**
 * 3-lane priority queue scheduler (`high` > `normal` > `background`) isolating interactive git
 * mutations and user queries from background status polling storms.
 */
export class GitLaneScheduler {
  readonly #maxConcurrency: number
  readonly #maxBackgroundConcurrency: number
  #running = 0
  #runningBackground = 0
  readonly #queues: Record<GitLanePriority, QueuedTask<unknown>[]> = {
    high: [],
    normal: [],
    background: [],
  }

  /**
   * Create a new {@link GitLaneScheduler}.
   * @param options - Concurrency bounds (`maxConcurrency` defaults to 2; `maxBackgroundConcurrency` defaults to 1).
   */
  constructor(options: { readonly maxConcurrency?: number; readonly maxBackgroundConcurrency?: number } = {}) {
    this.#maxConcurrency = Math.max(1, options.maxConcurrency ?? 2)
    this.#maxBackgroundConcurrency = Math.max(
      1,
      Math.min(options.maxBackgroundConcurrency ?? 1, this.#maxConcurrency),
    )
  }

  /**
   * Schedule an asynchronous git task on the specified priority lane.
   * @param priority - Lane priority (`'high'`, `'normal'`, or `'background'`).
   * @param task - Asynchronous operation to run when a slot opens.
   * @returns Promise resolving to the task's return value.
   */
  schedule<T>(priority: GitLanePriority, task: () => Promise<T>): Promise<T> {
    return new Promise<T>((resolvePromise, rejectPromise) => {
      this.#queues[priority].push({
        run: task,
        resolve: resolvePromise as (value: unknown) => void,
        reject: rejectPromise,
      })
      this.#pump()
    })
  }

  /**
   * Inspect current queue depths and running task count.
   * @returns Snapshot of {@link GitLaneQueueMetrics}.
   */
  getMetrics(): GitLaneQueueMetrics {
    return {
      running: this.#running,
      queued: {
        high: this.#queues.high.length,
        normal: this.#queues.normal.length,
        background: this.#queues.background.length,
      },
    }
  }

  #pickNext(): { readonly priority: GitLanePriority; readonly item: QueuedTask<unknown> } | null {
    if (this.#running >= this.#maxConcurrency) return null
    const highItem = this.#queues.high.shift()
    if (highItem !== undefined) return { priority: 'high', item: highItem }
    const normalItem = this.#queues.normal.shift()
    if (normalItem !== undefined) return { priority: 'normal', item: normalItem }
    if (this.#runningBackground < this.#maxBackgroundConcurrency) {
      const bgItem = this.#queues.background.shift()
      if (bgItem !== undefined) return { priority: 'background', item: bgItem }
    }
    return null
  }

  #pump(): void {
    while (true) {
      const next = this.#pickNext()
      if (next === null) return
      this.#running += 1
      if (next.priority === 'background') this.#runningBackground += 1

      void Promise.resolve()
        .then(() => next.item.run())
        .then(
          (value) => {
            this.#finish(next.priority)
            next.item.resolve(value)
          },
          (err: unknown) => {
            this.#finish(next.priority)
            next.item.reject(err)
          },
        )
    }
  }

  #finish(priority: GitLanePriority): void {
    this.#running = Math.max(0, this.#running - 1)
    if (priority === 'background') {
      this.#runningBackground = Math.max(0, this.#runningBackground - 1)
    }
    this.#pump()
  }
}

/** Worktree summary included in {@link ExtendedGitFactProbeResult}. */
export interface GitWorktreeEntry {
  /** Absolute worktree path. */
  readonly path: string
  /** Current HEAD commit SHA if available. */
  readonly headSha: string | null
  /** Short branch name if attached, or `null` when detached. */
  readonly branch: string | null
  /** Whether this worktree entry is bare. */
  readonly bare: boolean
}

/** Structured repository fact probe returned by `git.probeFact`. */
export interface ExtendedGitFactProbeResult extends GitFactProbeResult {
  /** Whether the queried `cwd` resides inside a Git work tree. */
  readonly isRepo: boolean
  /** Number of staged index modifications. */
  readonly stagedCount: number
  /** Number of unstaged working tree modifications. */
  readonly unstagedCount: number
  /** Number of untracked files. */
  readonly untrackedCount: number
  /** Remote `origin` URL when configured, or `null`. */
  readonly originUrl: string | null
  /** All registered worktrees for this repository. */
  readonly worktrees: readonly GitWorktreeEntry[]
}

/**
 * Parse `git worktree list --porcelain` output into structured entries.
 * @param stdout - Raw porcelain stdout from `git worktree list --porcelain`.
 * @returns Parsed array of {@link GitWorktreeEntry}.
 */
export function parseWorktreePorcelain(stdout: string): readonly GitWorktreeEntry[] {
  const entries: GitWorktreeEntry[] = []
  const blocks = stdout.trim().split(/\n\s*\n/u).filter(block => block.trim().length > 0)
  for (const block of blocks) {
    let path = ''
    let headSha: string | null = null
    let branch: string | null = null
    let bare = false
    for (const line of block.split('\n')) {
      if (line.startsWith('worktree ')) {
        path = line.slice('worktree '.length).trim()
      } else if (line.startsWith('HEAD ')) {
        headSha = line.slice('HEAD '.length).trim()
      } else if (line.startsWith('branch ')) {
        const ref = line.slice('branch '.length).trim()
        branch = ref.startsWith('refs/heads/') ? ref.slice('refs/heads/'.length) : ref
      } else if (line.trim() === 'bare') {
        bare = true
      }
    }
    if (path.length > 0) {
      entries.push({ path, headSha, branch, bare })
    }
  }
  return entries
}

async function runGitCommand(
  scheduler: GitLaneScheduler,
  cwd: string,
  args: readonly string[],
  priority: GitLanePriority,
  ctx: ExecutionCallContext,
  mode: 'read' | 'write' = 'read',
  timeoutMs = 30_000,
): Promise<{ readonly stdout: string; readonly stderr: string; readonly exitCode: number | null }> {
  const access = await assertPathAccess(cwd, mode, {
    policy: ctx.policy,
    profileDir: ctx.profileDir,
    fallbackRoot: ctx.fallbackRoot,
  })
  return scheduler.schedule(priority, async () => {
    const result = await handleSubprocessExec(
      {
        command: 'git',
        args,
        cwd: access.realPath,
        timeoutMs,
      },
      ctx,
    )
    return {
      stdout: result.stdout,
      stderr: result.stderr,
      exitCode: result.exitCode,
    }
  })
}

/**
 * Probe rich repository facts (`isRepo`, `repoRoot`, `branch`, `headSha`, `dirty`,
 * `stagedCount`, `unstagedCount`, `untrackedCount`, `ahead`, `behind`, `originUrl`, `worktrees`)
 * on the 3-lane scheduler.
 * @param scheduler - Shared {@link GitLaneScheduler}.
 * @param params - Directory (`cwd` or `repoPath`) and optional `priority`.
 * @param ctx - Active execution call context.
 * @returns Structured {@link ExtendedGitFactProbeResult}.
 */
export async function handleGitProbeFact(
  scheduler: GitLaneScheduler,
  params: { readonly cwd?: string; readonly repoPath?: string; readonly priority?: GitLanePriority },
  ctx: ExecutionCallContext,
): Promise<ExtendedGitFactProbeResult> {
  const targetDir = params.cwd ?? params.repoPath ?? ctx.policy?.workspaceRoot ?? ctx.fallbackRoot ?? process.cwd()
  const priority = params.priority ?? 'normal'

  const topLevel = await runGitCommand(
    scheduler,
    targetDir,
    ['rev-parse', '--show-toplevel', '--git-dir'],
    priority,
    ctx,
  )
  if (topLevel.exitCode !== 0) {
    return {
      isRepo: false,
      repoRoot: '',
      branch: null,
      headSha: null,
      dirty: false,
      stagedCount: 0,
      unstagedCount: 0,
      untrackedCount: 0,
      hasUntracked: false,
      mergeInProgress: false,
      ahead: 0,
      behind: 0,
      originUrl: null,
      worktrees: [],
    }
  }

  const topLines = topLevel.stdout.trim().split('\n')
  const repoRoot = (topLines[0] ?? '').trim()
  const gitDirRaw = (topLines[1] ?? '.git').trim()
  const gitDir = gitDirRaw.startsWith('/') ? gitDirRaw : join(repoRoot, gitDirRaw)

  const [statusRes, headRes, originRes, wtRes] = await Promise.all([
    runGitCommand(scheduler, repoRoot, ['status', '--porcelain=v2', '--branch'], priority, ctx),
    runGitCommand(scheduler, repoRoot, ['rev-parse', 'HEAD'], priority, ctx),
    runGitCommand(scheduler, repoRoot, ['remote', 'get-url', 'origin'], priority, ctx),
    runGitCommand(scheduler, repoRoot, ['worktree', 'list', '--porcelain'], priority, ctx),
  ])

  let branch: string | null = null
  let headSha: string | null = headRes.exitCode === 0 ? headRes.stdout.trim() || null : null
  let ahead = 0
  let behind = 0
  let stagedCount = 0
  let unstagedCount = 0
  let untrackedCount = 0

  for (const line of statusRes.stdout.split('\n')) {
    if (line.startsWith('# branch.head ')) {
      const val = line.slice('# branch.head '.length).trim()
      branch = val === '(detached)' ? null : val
    } else if (line.startsWith('# branch.oid ')) {
      const val = line.slice('# branch.oid '.length).trim()
      if (val !== '(initial)' && val.length > 0) headSha = val
    } else if (line.startsWith('# branch.ab ')) {
      const match = /\+(\d+)\s+-(\d+)/u.exec(line)
      if (match !== null) {
        ahead = Number.parseInt(match[1] ?? '0', 10)
        behind = Number.parseInt(match[2] ?? '0', 10)
      }
    } else if (line.startsWith('1 ') || line.startsWith('2 ') || line.startsWith('u ')) {
      const xy = line.slice(2, 4)
      const x = xy[0] ?? '.'
      const y = xy[1] ?? '.'
      if (x !== '.') stagedCount += 1
      if (y !== '.') unstagedCount += 1
    } else if (line.startsWith('? ')) {
      untrackedCount += 1
    }
  }

  const mergeInProgress = existsSync(join(gitDir, 'MERGE_HEAD'))
  const originUrl = originRes.exitCode === 0 ? (originRes.stdout.trim() || null) : null
  const worktrees = wtRes.exitCode === 0 ? parseWorktreePorcelain(wtRes.stdout) : []

  return {
    isRepo: true,
    repoRoot,
    branch,
    headSha,
    dirty: stagedCount > 0 || unstagedCount > 0 || untrackedCount > 0,
    stagedCount,
    unstagedCount,
    untrackedCount,
    hasUntracked: untrackedCount > 0,
    mergeInProgress,
    ahead,
    behind,
    originUrl,
    worktrees,
  }
}

/**
 * Execute `git status --porcelain=v1 -b`.
 * @param scheduler - Shared {@link GitLaneScheduler}.
 * @param params - Repository directory and optional priority.
 * @param ctx - Active execution call context.
 * @returns Raw status output and parsed changed lines.
 */
export async function handleGitStatus(
  scheduler: GitLaneScheduler,
  params: { readonly cwd?: string; readonly repoPath?: string; readonly priority?: GitLanePriority },
  ctx: ExecutionCallContext,
): Promise<{ readonly stdout: string; readonly lines: readonly string[] }> {
  const cwd = params.cwd ?? params.repoPath ?? ctx.policy?.workspaceRoot ?? ctx.fallbackRoot ?? process.cwd()
  const res = await runGitCommand(scheduler, cwd, ['status', '--porcelain=v1', '-b'], params.priority ?? 'background', ctx)
  if (res.exitCode !== 0) {
    throw new ExecutionWorldError('INTERNAL_ERROR', res.stderr.trim() || 'git status failed')
  }
  return {
    stdout: res.stdout,
    lines: res.stdout.split('\n').filter(line => line.length > 0),
  }
}

/**
 * Execute `git diff` (staged, unstaged, or against `baseRef`).
 * @param scheduler - Shared {@link GitLaneScheduler}.
 * @param params - Diff options.
 * @param ctx - Active execution call context.
 * @returns Unified diff text.
 */
export async function handleGitDiff(
  scheduler: GitLaneScheduler,
  params: {
    readonly cwd?: string
    readonly repoPath?: string
    readonly baseRef?: string
    readonly staged?: boolean
    readonly priority?: GitLanePriority
  },
  ctx: ExecutionCallContext,
): Promise<{ readonly diff: string }> {
  const cwd = params.cwd ?? params.repoPath ?? ctx.policy?.workspaceRoot ?? ctx.fallbackRoot ?? process.cwd()
  const args = ['diff']
  if (params.staged === true) args.push('--staged')
  if (params.baseRef !== undefined && params.baseRef.length > 0) args.push(params.baseRef)
  const res = await runGitCommand(scheduler, cwd, args, params.priority ?? 'normal', ctx)
  if (res.exitCode !== 0) {
    throw new ExecutionWorldError('INTERNAL_ERROR', res.stderr.trim() || 'git diff failed')
  }
  return { diff: res.stdout }
}

/**
 * List local (and optionally remote) Git branches.
 * @param scheduler - Shared {@link GitLaneScheduler}.
 * @param params - Repository directory and optional `all` / `priority`.
 * @param ctx - Active execution call context.
 * @returns Current branch name and branch list.
 */
export async function handleGitBranches(
  scheduler: GitLaneScheduler,
  params: {
    readonly cwd?: string
    readonly repoPath?: string
    readonly all?: boolean
    readonly priority?: GitLanePriority
  },
  ctx: ExecutionCallContext,
): Promise<{ readonly current: string | null; readonly branches: readonly string[] }> {
  const cwd = params.cwd ?? params.repoPath ?? ctx.policy?.workspaceRoot ?? ctx.fallbackRoot ?? process.cwd()
  const args = ['branch', '--format=%(HEAD) %(refname:short)']
  if (params.all === true) args.push('--all')
  const res = await runGitCommand(scheduler, cwd, args, params.priority ?? 'normal', ctx)
  if (res.exitCode !== 0) {
    throw new ExecutionWorldError('INTERNAL_ERROR', res.stderr.trim() || 'git branch failed')
  }
  let current: string | null = null
  const branches: string[] = []
  for (const line of res.stdout.split('\n')) {
    if (line.trim().length === 0) continue
    const isCurrent = line.startsWith('* ')
    const name = line.slice(2).trim()
    if (name.length > 0) {
      if (isCurrent) current = name
      branches.push(name)
    }
  }
  return { current, branches }
}

/**
 * Checkout an existing or new branch under write policy enforcement on the `high` lane.
 * @param scheduler - Shared {@link GitLaneScheduler}.
 * @param params - Repository directory, target `ref`, optional `create` flag.
 * @param ctx - Active execution call context.
 * @returns Command stdout/stderr.
 */
export async function handleGitCheckout(
  scheduler: GitLaneScheduler,
  params: {
    readonly cwd?: string
    readonly repoPath?: string
    readonly ref: string
    readonly create?: boolean
    readonly priority?: GitLanePriority
  },
  ctx: ExecutionCallContext,
): Promise<{ readonly stdout: string; readonly stderr: string }> {
  const cwd = params.cwd ?? params.repoPath ?? ctx.policy?.workspaceRoot ?? ctx.fallbackRoot ?? process.cwd()
  const args = params.create === true ? ['checkout', '-b', params.ref] : ['checkout', params.ref]
  const res = await runGitCommand(scheduler, cwd, args, params.priority ?? 'high', ctx, 'write')
  if (res.exitCode !== 0) {
    throw new ExecutionWorldError('INTERNAL_ERROR', res.stderr.trim() || 'git checkout failed')
  }
  return { stdout: res.stdout, stderr: res.stderr }
}

/**
 * Execute an arbitrary Git subcommand through the 3-lane scheduler with policy mode enforcement.
 * @param scheduler - Shared {@link GitLaneScheduler}.
 * @param params - Repository directory, `args`, optional `write` flag and `priority`.
 * @param ctx - Active execution call context.
 * @returns Captured stdout, stderr, and exitCode.
 */
export async function handleGitExec(
  scheduler: GitLaneScheduler,
  params: {
    readonly cwd?: string
    readonly repoPath?: string
    readonly args: readonly string[]
    readonly write?: boolean
    readonly priority?: GitLanePriority
    readonly timeoutMs?: number
  },
  ctx: ExecutionCallContext,
): Promise<{ readonly stdout: string; readonly stderr: string; readonly exitCode: number | null }> {
  const cwd = params.cwd ?? params.repoPath ?? ctx.policy?.workspaceRoot ?? ctx.fallbackRoot ?? process.cwd()
  return runGitCommand(
    scheduler,
    cwd,
    params.args,
    params.priority ?? 'normal',
    ctx,
    params.write === true ? 'write' : 'read',
    params.timeoutMs,
  )
}
