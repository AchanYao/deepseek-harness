/**
 * Minimal remote-daemon dispatch seam for `@deepseek-ai/dsh-shell`.
 *
 * Checks optional `ctx.daemonRegistry` when the active workspace/environment targets a remote
 * `machineId` and invokes `subprocess.*`, `git.*`, or `worktree.*` on the paired daemon.
 * When `machineId` is omitted or `ctx.daemonRegistry` is absent, returns `{ dispatched: false }`
 * so local shell executors run completely untouched.
 *
 * @module @deepseek-ai/dsh-shell/daemon-dispatch
 */

import type { Context } from '@deepseek-ai/cordis'

/** Minimal structural RPC invoker matching optional `ctx.daemonRegistry`. */
export interface DaemonShellRegistryLookup {
  /** Look up one registered machine snapshot. */
  getMachine(machineId: string): { readonly status: string } | undefined
  /** Invoke an Execution World RPC method on a paired daemon. */
  invoke(
    machineId: string,
    method: string,
    params: Readonly<Record<string, unknown>>,
    opts?: { readonly signal?: AbortSignal; readonly timeoutMs?: number },
  ): Promise<unknown>
}

/** Parameters for remote `subprocess.exec` dispatch over `ctx.daemonRegistry`. */
export interface DaemonSubprocessExecParams {
  /** Executable or shell binary to run on the remote daemon. */
  readonly command: string
  /** Argument vector passed to `command`. */
  readonly args: readonly string[]
  /** Remote working directory on the paired daemon. */
  readonly cwd: string
  /** Optional sanitized environment overlay (never mutates Hub `process.env`). */
  readonly env?: Readonly<Record<string, string>>
  /** Optional timeout in milliseconds. */
  readonly timeoutMs?: number
  /** Whether to stream stdout/stderr chunks incrementally. */
  readonly streamOutput?: boolean
}

/** Parameters for remote `git.*` dispatch over `ctx.daemonRegistry`. */
export interface DaemonGitRpcParams {
  /** Remote `git.*` method name. */
  readonly method: 'git.status' | 'git.diff' | 'git.patchExport' | 'git.probeFact'
  /** Remote repository path. */
  readonly repoPath: string
  /** Optional base ref for diff/patch export. */
  readonly baseRef?: string
  /** Optional staged diff toggle. */
  readonly staged?: boolean
  /** Git lane priority (defaults to `'normal'`). */
  readonly priority?: 'high' | 'normal' | 'background'
}

/** Parameters for remote `worktree.*` dispatch over `ctx.daemonRegistry`. */
export interface DaemonWorktreeRpcParams {
  /** Remote `worktree.*` method name. */
  readonly method: 'worktree.create' | 'worktree.list' | 'worktree.remove' | 'worktree.gc'
  /** Remote repository path. */
  readonly repoPath: string
  /** Optional branch name for `worktree.create`. */
  readonly branch?: string
  /** Optional base ref for `worktree.create`. */
  readonly baseRef?: string
  /** Optional target directory for `worktree.create`. */
  readonly targetDir?: string
  /** Optional worktree path for `worktree.remove`. */
  readonly worktreePath?: string
  /** Optional force removal flag for `worktree.remove`. */
  readonly force?: boolean
  /** Optional age threshold for `worktree.gc`. */
  readonly olderThanMs?: number
}

/** Discriminated result of a remote-daemon dispatch attempt. */
export type DaemonDispatchOutcome =
  | { readonly dispatched: false }
  | { readonly dispatched: true; readonly machineId: string; readonly result: unknown }

function getOptionalDaemonRegistry(ctx: Context): DaemonShellRegistryLookup | undefined {
  const candidate: unknown = ctx.get('daemonRegistry')
  if (
    typeof candidate !== 'object'
    || candidate === null
    || !('getMachine' in candidate)
    || typeof candidate.getMachine !== 'function'
    || !('invoke' in candidate)
    || typeof candidate.invoke !== 'function'
  ) {
    return undefined
  }
  return candidate as DaemonShellRegistryLookup
}

/**
 * Dispatch a `subprocess.exec` call to a paired daemon when `machineId` is set and
 * `ctx.daemonRegistry` is mounted; otherwise returns `{ dispatched: false }` for local fallthrough.
 * @param ctx - Cordis context to inspect.
 * @param machineId - Optional target paired machine identifier.
 * @param params - Remote subprocess execution parameters.
 * @param signal - Optional cancellation signal.
 * @returns Discriminated {@link DaemonDispatchOutcome}.
 */
export async function tryDispatchDaemonSubprocess(
  ctx: Context,
  machineId: string | undefined,
  params: DaemonSubprocessExecParams,
  signal?: AbortSignal,
): Promise<DaemonDispatchOutcome> {
  if (machineId === undefined || machineId.trim().length === 0) return { dispatched: false }
  const registry = getOptionalDaemonRegistry(ctx)
  if (registry === undefined) return { dispatched: false }
  const result = await registry.invoke(
    machineId,
    'subprocess.exec',
    {
      command: params.command,
      args: [...params.args],
      cwd: params.cwd,
      ...(params.env !== undefined ? { env: params.env } : {}),
      ...(params.timeoutMs !== undefined ? { timeoutMs: params.timeoutMs } : {}),
      streamOutput: params.streamOutput ?? false,
    },
    {
      ...(signal !== undefined ? { signal } : {}),
      ...(params.timeoutMs !== undefined ? { timeoutMs: params.timeoutMs } : {}),
    },
  )
  return { dispatched: true, machineId, result }
}

/**
 * Dispatch a `git.*` RPC call to a paired daemon when `machineId` is set and `ctx.daemonRegistry`
 * is mounted; otherwise returns `{ dispatched: false }`.
 * @param ctx - Cordis context to inspect.
 * @param machineId - Optional target paired machine identifier.
 * @param params - Remote Git RPC parameters.
 * @param signal - Optional cancellation signal.
 * @returns Discriminated {@link DaemonDispatchOutcome}.
 */
export async function tryDispatchDaemonGit(
  ctx: Context,
  machineId: string | undefined,
  params: DaemonGitRpcParams,
  signal?: AbortSignal,
): Promise<DaemonDispatchOutcome> {
  if (machineId === undefined || machineId.trim().length === 0) return { dispatched: false }
  const registry = getOptionalDaemonRegistry(ctx)
  if (registry === undefined) return { dispatched: false }
  const result = await registry.invoke(
    machineId,
    params.method,
    {
      repoPath: params.repoPath,
      priority: params.priority ?? 'normal',
      ...(params.baseRef !== undefined ? { baseRef: params.baseRef } : {}),
      ...(params.staged !== undefined ? { staged: params.staged } : {}),
    },
    signal !== undefined ? { signal } : undefined,
  )
  return { dispatched: true, machineId, result }
}

/**
 * Dispatch a `worktree.*` RPC call to a paired daemon when `machineId` is set and
 * `ctx.daemonRegistry` is mounted; otherwise returns `{ dispatched: false }`.
 * @param ctx - Cordis context to inspect.
 * @param machineId - Optional target paired machine identifier.
 * @param params - Remote worktree RPC parameters.
 * @param signal - Optional cancellation signal.
 * @returns Discriminated {@link DaemonDispatchOutcome}.
 */
export async function tryDispatchDaemonWorktree(
  ctx: Context,
  machineId: string | undefined,
  params: DaemonWorktreeRpcParams,
  signal?: AbortSignal,
): Promise<DaemonDispatchOutcome> {
  if (machineId === undefined || machineId.trim().length === 0) return { dispatched: false }
  const registry = getOptionalDaemonRegistry(ctx)
  if (registry === undefined) return { dispatched: false }
  const { method, ...rest } = params
  const result = await registry.invoke(
    machineId,
    method,
    rest,
    signal !== undefined ? { signal } : undefined,
  )
  return { dispatched: true, machineId, result }
}
