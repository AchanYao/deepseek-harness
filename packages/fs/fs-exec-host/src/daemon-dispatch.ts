/**
 * Minimal remote-daemon Execution World RPC dispatch seam for `@deepseek-ai/dsh-fs-exec-host`.
 *
 * Checks optional `ctx.daemonRegistry` when a caller targets a paired `dshd` `machineId`, routing
 * `fs.*`, `git.*`, and `worktree.*` calls over encrypted daemon RPC while leaving local/exec-host
 * paths untouched when `machineId` is omitted or `ctx.daemonRegistry` is absent.
 *
 * @module @deepseek-ai/dsh-fs-exec-host/daemon-dispatch
 */

import type { Context } from '@deepseek-ai/cordis'

/** Minimal structural RPC invoker matching `ctx.daemonRegistry.invoke`. */
export interface DaemonFsRpcInvoker {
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

/** Optional per-call RPC dispatch options. */
export interface DaemonFsRpcOptions {
  /** Cancellation signal forwarded to `ctx.daemonRegistry.invoke`. */
  readonly signal?: AbortSignal
  /** Optional RPC timeout in milliseconds. */
  readonly timeoutMs?: number
}

/** Bound remote daemon dispatcher exposing `fs.*`, `git.*`, and `worktree.*` RPC helpers. */
export interface RemoteDaemonFsClient {
  /** Target paired machine identifier. */
  readonly machineId: string
  /** Read UTF-8 file text on the remote daemon (`fs.read`). */
  read(
    params: { readonly path: string; readonly offsetLine?: number; readonly limitLines?: number },
    opts?: DaemonFsRpcOptions,
  ): Promise<unknown>
  /** Write UTF-8 file text on the remote daemon (`fs.write`). */
  write(
    params: { readonly path: string; readonly content: string; readonly expectedVersion?: unknown },
    opts?: DaemonFsRpcOptions,
  ): Promise<unknown>
  /** Stat a path on the remote daemon (`fs.stat`). */
  stat(params: { readonly path: string }, opts?: DaemonFsRpcOptions): Promise<unknown>
  /** List directory entries on the remote daemon (`fs.listDir`). */
  listDir(params: { readonly path: string; readonly limit?: number }, opts?: DaemonFsRpcOptions): Promise<unknown>
  /** Search file contents on the remote daemon (`fs.search`). */
  search(
    params: { readonly rootPath: string; readonly pattern: string; readonly glob?: string; readonly maxMatches?: number },
    opts?: DaemonFsRpcOptions,
  ): Promise<unknown>
  /** Apply a unified diff patch on the remote daemon (`fs.patch`). */
  patch(
    params: { readonly path: string; readonly unifiedDiff: string; readonly expectedVersion?: unknown },
    opts?: DaemonFsRpcOptions,
  ): Promise<unknown>
  /** Query remote Git status (`git.status`). */
  gitStatus(params: { readonly repoPath: string; readonly priority?: 'high' | 'normal' | 'background' }, opts?: DaemonFsRpcOptions): Promise<unknown>
  /** Query remote Git diff (`git.diff`). */
  gitDiff(
    params: { readonly repoPath: string; readonly baseRef?: string; readonly staged?: boolean; readonly priority?: 'high' | 'normal' | 'background' },
    opts?: DaemonFsRpcOptions,
  ): Promise<unknown>
  /** Probe authoritative Git receipt facts on the remote daemon (`git.probeFact`). */
  gitProbeFact(params: { readonly repoPath: string; readonly priority?: 'high' | 'normal' | 'background' }, opts?: DaemonFsRpcOptions): Promise<unknown>
  /** Create an isolated Git worktree on the remote daemon (`worktree.create`). */
  worktreeCreate(
    params: { readonly repoPath: string; readonly branch: string; readonly baseRef?: string; readonly targetDir: string },
    opts?: DaemonFsRpcOptions,
  ): Promise<unknown>
  /** List Git worktrees on the remote daemon (`worktree.list`). */
  worktreeList(params: { readonly repoPath: string }, opts?: DaemonFsRpcOptions): Promise<unknown>
  /** Remove a Git worktree on the remote daemon (`worktree.remove`). */
  worktreeRemove(
    params: { readonly repoPath: string; readonly worktreePath: string; readonly force?: boolean },
    opts?: DaemonFsRpcOptions,
  ): Promise<unknown>
}

function isDaemonFsRpcInvoker(value: unknown): value is DaemonFsRpcInvoker {
  return typeof value === 'object'
    && value !== null
    && 'getMachine' in value
    && typeof value.getMachine === 'function'
    && 'invoke' in value
    && typeof value.invoke === 'function'
}

/**
 * Look up optional `ctx.daemonRegistry` when mounted on `ctx`.
 * @param ctx - Cordis context to inspect.
 * @returns {@link DaemonFsRpcInvoker} when available, or `undefined` to fall through locally.
 */
export function getDaemonFsDispatcher(ctx: Context): DaemonFsRpcInvoker | undefined {
  const candidate: unknown = ctx.get('daemonRegistry')
  return isDaemonFsRpcInvoker(candidate) ? candidate : undefined
}

/**
 * Create a bound remote daemon filesystem/Git/worktree dispatcher when `machineId` is remote
 * and `ctx.daemonRegistry` is mounted. Returns `undefined` when local so callers fall through untouched.
 * @param ctx - Cordis context to inspect.
 * @param machineId - Optional target remote machine identifier; omitted/empty yields `undefined`.
 * @returns Bound {@link RemoteDaemonFsClient}, or `undefined` when local.
 */
export function createDaemonFsDispatch(ctx: Context, machineId: string | undefined): RemoteDaemonFsClient | undefined {
  if (machineId === undefined || machineId.trim().length === 0) return undefined
  const registry = getDaemonFsDispatcher(ctx)
  if (registry === undefined) return undefined

  const call = (method: string, params: Readonly<Record<string, unknown>>, opts?: DaemonFsRpcOptions): Promise<unknown> =>
    registry.invoke(machineId, method, params, opts)

  return {
    machineId,
    read: (params, opts) => call('fs.read', params, opts),
    write: (params, opts) => call('fs.write', params, opts),
    stat: (params, opts) => call('fs.stat', params, opts),
    listDir: (params, opts) => call('fs.listDir', params, opts),
    search: (params, opts) => call('fs.search', params, opts),
    patch: (params, opts) => call('fs.patch', params, opts),
    gitStatus: (params, opts) => call('git.status', { priority: 'normal', ...params }, opts),
    gitDiff: (params, opts) => call('git.diff', { priority: 'normal', ...params }, opts),
    gitProbeFact: (params, opts) => call('git.probeFact', { priority: 'normal', ...params }, opts),
    worktreeCreate: (params, opts) => call('worktree.create', params, opts),
    worktreeList: (params, opts) => call('worktree.list', params, opts),
    worktreeRemove: (params, opts) => call('worktree.remove', params, opts),
  }
}
