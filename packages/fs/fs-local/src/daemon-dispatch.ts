/**
 * Minimal remote-daemon filesystem routing hook for `@deepseek-ai/dsh-fs-local`.
 *
 * Allows callers with an active remote `machineId` to delegate `fs.*` calls to optional
 * `ctx.daemonRegistry`, falling through untouched to {@link LocalFileSystem} when local.
 *
 * @module @deepseek-ai/dsh-fs-local/daemon-dispatch
 */

import type { Context } from '@deepseek-ai/cordis'

/** Minimal structural interface matching optional `ctx.daemonRegistry`. */
export interface DaemonFsRegistryLookup {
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

/** Remote filesystem router bound to one paired daemon machine. */
export interface RemoteDaemonFileRouter {
  /** Target paired machine identifier. */
  readonly machineId: string
  /** Invoke a remote `fs.*` method on `machineId`. */
  invokeFs(
    method: 'fs.read' | 'fs.write' | 'fs.stat' | 'fs.listDir' | 'fs.search' | 'fs.patch',
    params: Readonly<Record<string, unknown>>,
    signal?: AbortSignal,
  ): Promise<unknown>
}

function isDaemonFsRegistryLookup(value: unknown): value is DaemonFsRegistryLookup {
  return typeof value === 'object'
    && value !== null
    && 'getMachine' in value
    && typeof value.getMachine === 'function'
    && 'invoke' in value
    && typeof value.invoke === 'function'
}

/**
 * Resolve a remote daemon filesystem router when `machineId` is present and optional
 * `ctx.daemonRegistry` is mounted; returns `undefined` so local filesystem calls fall through untouched.
 * @param ctx - Cordis context to inspect.
 * @param machineId - Optional target remote machine identifier.
 * @returns Bound {@link RemoteDaemonFileRouter}, or `undefined` when local.
 */
export function tryResolveDaemonFsRouter(
  ctx: Context,
  machineId: string | undefined,
): RemoteDaemonFileRouter | undefined {
  if (machineId === undefined || machineId.trim().length === 0) return undefined
  const candidate: unknown = ctx.get('daemonRegistry')
  if (!isDaemonFsRegistryLookup(candidate)) return undefined
  return {
    machineId,
    invokeFs(method, params, signal) {
      return candidate.invoke(machineId, method, params, signal !== undefined ? { signal } : undefined)
    },
  }
}
