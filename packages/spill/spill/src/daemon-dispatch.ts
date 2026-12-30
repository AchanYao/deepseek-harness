/**
 * Minimal remote-daemon spill dispatch seam for `@deepseek-ai/dsh-spill`.
 *
 * Routes `spill.readChunk`, `spill.stat`, and `spill.release` to optional `ctx.daemonRegistry`
 * when a spill artifact belongs to a remote paired `dshd` node, returning `undefined` when local
 * so existing `SpillStore` backends execute untouched.
 *
 * @module @deepseek-ai/dsh-spill/daemon-dispatch
 */

import type { Context } from '@deepseek-ai/cordis'

/** Minimal structural interface matching optional `ctx.daemonRegistry`. */
export interface DaemonSpillRegistryLookup {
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

/** Bound remote daemon spill artifact RPC dispatcher. */
export interface RemoteDaemonSpillDispatcher {
  /** Target paired machine identifier. */
  readonly machineId: string
  /** Read a bounded byte window of a remote spill artifact (`spill.readChunk`). */
  readChunk(
    params: { readonly spillId: string; readonly byteOffset: number; readonly maxBytes: number },
    signal?: AbortSignal,
  ): Promise<unknown>
  /** Stat a remote spill artifact (`spill.stat`). */
  stat(params: { readonly spillId: string }, signal?: AbortSignal): Promise<unknown>
  /** Release a remote spill artifact (`spill.release`). */
  release(params: { readonly spillId: string }, signal?: AbortSignal): Promise<unknown>
}

function isDaemonSpillRegistryLookup(value: unknown): value is DaemonSpillRegistryLookup {
  return typeof value === 'object'
    && value !== null
    && 'getMachine' in value
    && typeof value.getMachine === 'function'
    && 'invoke' in value
    && typeof value.invoke === 'function'
}

/**
 * Resolve a remote daemon spill dispatcher when `machineId` is set and optional
 * `ctx.daemonRegistry` is mounted; returns `undefined` when local so local spill stores run untouched.
 * @param ctx - Cordis context to inspect.
 * @param machineId - Optional target paired machine identifier.
 * @returns Bound {@link RemoteDaemonSpillDispatcher}, or `undefined` when local.
 */
export function tryGetDaemonSpillDispatcher(
  ctx: Context,
  machineId: string | undefined,
): RemoteDaemonSpillDispatcher | undefined {
  if (machineId === undefined || machineId.trim().length === 0) return undefined
  const candidate: unknown = ctx.get('daemonRegistry')
  if (!isDaemonSpillRegistryLookup(candidate)) return undefined

  const call = (method: string, params: Readonly<Record<string, unknown>>, signal?: AbortSignal): Promise<unknown> =>
    candidate.invoke(machineId, method, params, signal !== undefined ? { signal } : undefined)

  return {
    machineId,
    readChunk: (params, signal) => call('spill.readChunk', params, signal),
    stat: (params, signal) => call('spill.stat', params, signal),
    release: (params, signal) => call('spill.release', params, signal),
  }
}
