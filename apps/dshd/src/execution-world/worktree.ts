/**
 * Execution World Git worktree handlers (`worktree.list`, `worktree.create`, `worktree.remove`,
 * `worktree.prune`/`worktree.gc`, `worktree.diffPatch`) serialized through {@link GitLaneScheduler}.
 *
 * @module @deepseek-ai/dsh-dshd/execution-world/worktree
 */

import { assertPathAccess } from '../policy.ts'
import { ExecutionWorldError, type ExecutionCallContext } from './errors.ts'
import {
  handleGitExec,
  parseWorktreePorcelain,
  type GitLaneScheduler,
  type GitWorktreeEntry,
} from './git.ts'

/**
 * List all Git worktrees belonging to a repository.
 * @param scheduler - Shared {@link GitLaneScheduler}.
 * @param params - Target `repoPath` or `cwd`.
 * @param ctx - Active execution call context.
 * @returns Parsed list of {@link GitWorktreeEntry}.
 */
export async function handleWorktreeList(
  scheduler: GitLaneScheduler,
  params: { readonly repoPath?: string; readonly cwd?: string },
  ctx: ExecutionCallContext,
): Promise<{ readonly worktrees: readonly GitWorktreeEntry[] }> {
  const cwd = params.repoPath ?? params.cwd ?? ctx.policy?.workspaceRoot ?? ctx.fallbackRoot ?? process.cwd()
  const res = await handleGitExec(scheduler, { cwd, args: ['worktree', 'list', '--porcelain'], priority: 'normal' }, ctx)
  if (res.exitCode !== 0) {
    throw new ExecutionWorldError('INTERNAL_ERROR', res.stderr.trim() || 'git worktree list failed')
  }
  return { worktrees: parseWorktreePorcelain(res.stdout) }
}

/**
 * Create a new Git worktree at `targetDir` checked out to `branch` (optionally from `baseRef`).
 * @param scheduler - Shared {@link GitLaneScheduler}.
 * @param params - Worktree creation specification.
 * @param ctx - Active execution call context.
 * @returns Created worktree path and branch name.
 */
export async function handleWorktreeCreate(
  scheduler: GitLaneScheduler,
  params: {
    readonly repoPath?: string
    readonly cwd?: string
    readonly branch: string
    readonly baseRef?: string
    readonly targetDir: string
    readonly createBranch?: boolean
  },
  ctx: ExecutionCallContext,
): Promise<{ readonly targetDir: string; readonly branch: string; readonly stdout: string }> {
  const cwd = params.repoPath ?? params.cwd ?? ctx.policy?.workspaceRoot ?? ctx.fallbackRoot ?? process.cwd()
  const targetAccess = await assertPathAccess(params.targetDir, 'write', {
    policy: ctx.policy,
    profileDir: ctx.profileDir,
    fallbackRoot: ctx.fallbackRoot,
  })
  const args = ['worktree', 'add']
  if (params.createBranch !== false) {
    args.push('-b', params.branch, targetAccess.realPath)
    if (params.baseRef !== undefined && params.baseRef.length > 0) {
      args.push(params.baseRef)
    }
  } else {
    args.push(targetAccess.realPath, params.branch)
  }

  const res = await handleGitExec(scheduler, { cwd, args, write: true, priority: 'high' }, ctx)
  if (res.exitCode !== 0) {
    throw new ExecutionWorldError('INTERNAL_ERROR', res.stderr.trim() || 'git worktree add failed')
  }
  return {
    targetDir: targetAccess.realPath,
    branch: params.branch,
    stdout: res.stdout,
  }
}

/**
 * Remove an existing Git worktree.
 * @param scheduler - Shared {@link GitLaneScheduler}.
 * @param params - Repository path, worktree path, and optional `force` flag.
 * @param ctx - Active execution call context.
 * @returns Confirmation with canonical removed worktree path.
 */
export async function handleWorktreeRemove(
  scheduler: GitLaneScheduler,
  params: {
    readonly repoPath?: string
    readonly cwd?: string
    readonly worktreePath: string
    readonly force?: boolean
  },
  ctx: ExecutionCallContext,
): Promise<{ readonly worktreePath: string; readonly removed: true }> {
  const cwd = params.repoPath ?? params.cwd ?? ctx.policy?.workspaceRoot ?? ctx.fallbackRoot ?? process.cwd()
  const targetAccess = await assertPathAccess(params.worktreePath, 'write', {
    policy: ctx.policy,
    profileDir: ctx.profileDir,
    fallbackRoot: ctx.fallbackRoot,
  })
  const args = ['worktree', 'remove']
  if (params.force === true) args.push('--force')
  args.push(targetAccess.realPath)
  const res = await handleGitExec(scheduler, { cwd, args, write: true, priority: 'high' }, ctx)
  if (res.exitCode !== 0) {
    throw new ExecutionWorldError('INTERNAL_ERROR', res.stderr.trim() || 'git worktree remove failed')
  }
  return { worktreePath: targetAccess.realPath, removed: true }
}

/**
 * Prune stale Git worktree administrative metadata (`git worktree prune`).
 * @param scheduler - Shared {@link GitLaneScheduler}.
 * @param params - Target repository path.
 * @param ctx - Active execution call context.
 * @returns Prune command output.
 */
export async function handleWorktreePrune(
  scheduler: GitLaneScheduler,
  params: { readonly repoPath?: string; readonly cwd?: string },
  ctx: ExecutionCallContext,
): Promise<{ readonly pruned: true; readonly stdout: string }> {
  const cwd = params.repoPath ?? params.cwd ?? ctx.policy?.workspaceRoot ?? ctx.fallbackRoot ?? process.cwd()
  const res = await handleGitExec(
    scheduler,
    { cwd, args: ['worktree', 'prune', '--verbose'], write: true, priority: 'normal' },
    ctx,
  )
  if (res.exitCode !== 0) {
    throw new ExecutionWorldError('INTERNAL_ERROR', res.stderr.trim() || 'git worktree prune failed')
  }
  return { pruned: true, stdout: res.stdout }
}

/**
 * Export a unified diff patch from a worktree (covering staged + unstaged changes relative to `baseRef` or `HEAD`).
 * @param scheduler - Shared {@link GitLaneScheduler}.
 * @param params - Worktree path and optional `baseRef`.
 * @param ctx - Active execution call context.
 * @returns Exported unified patch string and current HEAD SHA.
 */
export async function handleWorktreeDiffPatch(
  scheduler: GitLaneScheduler,
  params: { readonly worktreePath?: string; readonly cwd?: string; readonly baseRef?: string },
  ctx: ExecutionCallContext,
): Promise<{ readonly patch: string; readonly headSha: string | null }> {
  const cwd = params.worktreePath ?? params.cwd ?? ctx.policy?.workspaceRoot ?? ctx.fallbackRoot ?? process.cwd()
  const diffArgs = ['diff', '--binary']
  if (params.baseRef !== undefined && params.baseRef.length > 0) {
    diffArgs.push(params.baseRef)
  } else {
    diffArgs.push('HEAD')
  }
  const [diffRes, headRes] = await Promise.all([
    handleGitExec(scheduler, { cwd, args: diffArgs, priority: 'normal' }, ctx),
    handleGitExec(scheduler, { cwd, args: ['rev-parse', 'HEAD'], priority: 'normal' }, ctx),
  ])
  if (diffRes.exitCode !== 0) {
    throw new ExecutionWorldError('INTERNAL_ERROR', diffRes.stderr.trim() || 'git diff failed')
  }
  return {
    patch: diffRes.stdout,
    headSha: headRes.exitCode === 0 ? (headRes.stdout.trim() || null) : null,
  }
}
