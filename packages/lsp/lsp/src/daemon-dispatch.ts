/**
 * Minimal remote-daemon LSP dispatch seam for `@deepseek-ai/dsh-lsp`.
 *
 * When a query carries a remote `machineId` and optional `ctx.daemonRegistry` is mounted,
 * dispatches `lsp.request` to the paired daemon; otherwise returns `undefined` so local
 * extension-routed LSP providers execute untouched.
 *
 * @module @deepseek-ai/dsh-lsp/daemon-dispatch
 */

import type { Context } from '@deepseek-ai/cordis'
import type { LspQueryRequest, LspQueryResult } from './types.ts'

/** Minimal structural interface matching optional `ctx.daemonRegistry`. */
export interface DaemonLspRegistryLookup {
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

function isDaemonLspRegistryLookup(value: unknown): value is DaemonLspRegistryLookup {
  return typeof value === 'object'
    && value !== null
    && 'getMachine' in value
    && typeof value.getMachine === 'function'
    && 'invoke' in value
    && typeof value.invoke === 'function'
}

function isLspQueryResult(value: unknown): value is LspQueryResult {
  if (typeof value !== 'object' || value === null || !('kind' in value)) return false
  return value.kind === 'locations' || value.kind === 'hover'
}

/**
 * Attempt to execute an {@link LspQueryRequest} on a paired remote daemon via `ctx.daemonRegistry`.
 * Returns `undefined` when `machineId` is omitted or `ctx.daemonRegistry` is not mounted so local
 * LSP providers run untouched.
 * @param ctx - Cordis context to inspect.
 * @param machineId - Optional target paired machine identifier.
 * @param request - Normalized LSP semantic query.
 * @param signal - Optional cancellation signal.
 * @returns Normalized {@link LspQueryResult} from the remote daemon, or `undefined` to fall through locally.
 */
export async function tryDispatchDaemonLspQuery(
  ctx: Context,
  machineId: string | undefined,
  request: LspQueryRequest,
  signal?: AbortSignal,
): Promise<LspQueryResult | undefined> {
  if (machineId === undefined || machineId.trim().length === 0) return undefined
  const candidate: unknown = ctx.get('daemonRegistry')
  if (!isDaemonLspRegistryLookup(candidate)) return undefined

  const response = await candidate.invoke(
    machineId,
    'lsp.request',
    {
      serverId: request.workspaceRoot,
      lspMethod: request.operation,
      payloadJson: JSON.stringify({
        operation: request.operation,
        filePath: request.filePath,
        position: request.position,
        workspaceRoot: request.workspaceRoot,
      }),
    },
    signal !== undefined ? { signal } : undefined,
  )

  if (isLspQueryResult(response)) {
    return response
  }
  return { kind: 'hover', hover: null }
}
