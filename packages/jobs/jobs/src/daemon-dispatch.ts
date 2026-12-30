/**
 * Minimal remote-daemon dispatch seam for `@deepseek-ai/dsh-jobs`.
 *
 * Routes `jobs.start`, `jobs.list`, `jobs.readOutput`, and `jobs.kill` to optional
 * `ctx.daemonRegistry` when a workspace/session targets a remote `machineId`, and returns
 * `undefined` when local so existing `JobRegistry` implementations stay untouched.
 *
 * @module @deepseek-ai/dsh-jobs/daemon-dispatch
 */

import type { Context } from '@deepseek-ai/cordis'

/** Minimal structural interface matching optional `ctx.daemonRegistry`. */
export interface DaemonJobsRegistryLookup {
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

/** Bound remote daemon background-jobs RPC dispatcher. */
export interface RemoteDaemonJobsDispatcher {
  /** Target paired machine identifier. */
  readonly machineId: string
  /** Start a background job on the remote daemon (`jobs.start`). */
  start(
    params: { readonly jobId: string; readonly command: string; readonly args: readonly string[]; readonly cwd: string },
    signal?: AbortSignal,
  ): Promise<unknown>
  /** List background jobs on the remote daemon (`jobs.list`). */
  list(signal?: AbortSignal): Promise<unknown>
  /** Read incremental job output from the remote daemon (`jobs.readOutput`). */
  readOutput(
    params: { readonly jobId: string; readonly cursorOffset: number; readonly maxBytes: number },
    signal?: AbortSignal,
  ): Promise<unknown>
  /** Kill a running job on the remote daemon (`jobs.kill`). */
  kill(params: { readonly jobId: string; readonly signal?: 'SIGTERM' | 'SIGKILL' }, signal?: AbortSignal): Promise<unknown>
}

function isDaemonJobsRegistryLookup(value: unknown): value is DaemonJobsRegistryLookup {
  return typeof value === 'object'
    && value !== null
    && 'getMachine' in value
    && typeof value.getMachine === 'function'
    && 'invoke' in value
    && typeof value.invoke === 'function'
}

/**
 * Resolve a remote daemon jobs dispatcher when `machineId` is set and optional `ctx.daemonRegistry`
 * is mounted; returns `undefined` when local so local job registries run untouched.
 * @param ctx - Cordis context to inspect.
 * @param machineId - Optional target paired machine identifier.
 * @returns Bound {@link RemoteDaemonJobsDispatcher}, or `undefined` when local.
 */
export function tryGetDaemonJobsDispatcher(
  ctx: Context,
  machineId: string | undefined,
): RemoteDaemonJobsDispatcher | undefined {
  if (machineId === undefined || machineId.trim().length === 0) return undefined
  const candidate: unknown = ctx.get('daemonRegistry')
  if (!isDaemonJobsRegistryLookup(candidate)) return undefined

  const call = (method: string, params: Readonly<Record<string, unknown>>, signal?: AbortSignal): Promise<unknown> =>
    candidate.invoke(machineId, method, params, signal !== undefined ? { signal } : undefined)

  return {
    machineId,
    start: (params, signal) => call('jobs.start', params, signal),
    list: signal => call('jobs.list', {}, signal),
    readOutput: (params, signal) => call('jobs.readOutput', params, signal),
    kill: (params, signal) => call('jobs.kill', { jobId: params.jobId, signal: params.signal ?? 'SIGTERM' }, signal),
  }
}
