/**
 * Local Programmatic Tool Calling (`ptc.batch`) executor collapsing N Execution World
 * RPC round-trips (multi-file reads/stats, git probes, etc.) into a single daemon-local batch.
 *
 * @module @deepseek-ai/dsh-dshd/execution-world/ptc
 */

import type { WireRpcError } from '@deepseek-ai/dsh-daemon-protocol'
import { ExecutionWorldError, toWireRpcError, type ExecutionCallContext } from './errors.ts'

const MAX_PTC_BATCH_CALLS = 128

/** Single sub-call entry inside a `ptc.batch` request. */
export interface PtcBatchCallItem {
  /** Caller-assigned correlation ID within the batch. */
  readonly id: string
  /** Target Execution World method name (nested `ptc.batch` is disallowed). */
  readonly method: string
  /** Method parameters object. */
  readonly params: Readonly<Record<string, unknown>>
}

/** Per-item outcome returned from `ptc.batch`. */
export interface PtcBatchItemResult {
  /** Matching sub-call ID. */
  readonly id: string
  /** Whether this sub-call succeeded. */
  readonly ok: boolean
  /** Method return value when `ok === true`. */
  readonly result?: unknown
  /** Structured error when `ok === false`. */
  readonly error?: WireRpcError
}

/** Input payload for `ptc.batch`. */
export interface PtcBatchParams {
  /** Ordered list of sub-calls to evaluate locally on `dshd`. */
  readonly calls: readonly PtcBatchCallItem[]
  /** When `true`, execute calls concurrently (bounded by `maxConcurrency`). */
  readonly parallel?: boolean
  /** Maximum parallel sub-calls when `parallel === true` (defaults to 8). */
  readonly maxConcurrency?: number
  /** When `true` in sequential mode, halt remaining calls after the first failure. */
  readonly stopOnError?: boolean
}

/** Aggregated result returned by `ptc.batch`. */
export interface PtcBatchResult {
  /** Ordered per-call results aligned with `params.calls`. */
  readonly results: readonly PtcBatchItemResult[]
  /** Total elapsed duration across the local batch in milliseconds. */
  readonly durationMs: number
  /** Count of succeeded sub-calls. */
  readonly succeeded: number
  /** Count of failed sub-calls. */
  readonly failed: number
}

/** Dispatch callback invoked by {@link handlePtcBatch} for each local sub-call. */
export type LocalRpcDispatcher = (
  method: string,
  params: Readonly<Record<string, unknown>>,
  ctx: ExecutionCallContext,
) => Promise<unknown>

/**
 * Execute a batch of Execution World RPC calls locally inside `dshd` in a single round-trip,
 * inheriting the caller's verified {@link ExecutionCallContext} and policy envelope.
 * @param params - Batch call specification.
 * @param ctx - Active verified execution call context.
 * @param dispatch - Local Execution World dispatcher.
 * @returns Aggregated {@link PtcBatchResult}.
 */
export async function handlePtcBatch(
  params: PtcBatchParams,
  ctx: ExecutionCallContext,
  dispatch: LocalRpcDispatcher,
): Promise<PtcBatchResult> {
  const rawCalls: unknown = params.calls
  if (!Array.isArray(rawCalls)) {
    throw new ExecutionWorldError('POLICY_DENIED', 'ptc.batch requires a calls array.')
  }
  if (params.calls.length > MAX_PTC_BATCH_CALLS) {
    throw new ExecutionWorldError(
      'POLICY_DENIED',
      `ptc.batch exceeds maximum batch size (${MAX_PTC_BATCH_CALLS} calls).`,
    )
  }

  const startedAt = Date.now()
  const runOne = async (call: PtcBatchCallItem): Promise<PtcBatchItemResult> => {
    if (call.method === 'ptc.batch' || call.method === 'ptc.evalBatch') {
      return {
        id: call.id,
        ok: false,
        error: { code: 'POLICY_DENIED', message: 'Nested ptc.batch calls are forbidden.' },
      }
    }
    try {
      const result = await dispatch(call.method, call.params, ctx)
      return { id: call.id, ok: true, result }
    } catch (error: unknown) {
      return { id: call.id, ok: false, error: toWireRpcError(error) }
    }
  }

  let results: PtcBatchItemResult[]
  if (params.parallel === true && params.stopOnError !== true) {
    const limit = Math.max(1, Math.min(params.maxConcurrency ?? 8, 16))
    results = new Array<PtcBatchItemResult>(params.calls.length)
    let cursor = 0
    const worker = async (): Promise<void> => {
      while (cursor < params.calls.length) {
        const index = cursor
        cursor += 1
        const call = params.calls[index]
        if (call !== undefined) {
          results[index] = await runOne(call)
        }
      }
    }
    const workers = Array.from({ length: Math.min(limit, params.calls.length) }, () => worker())
    await Promise.all(workers)
  } else {
    results = []
    for (const call of params.calls) {
      const item = await runOne(call)
      results.push(item)
      if (!item.ok && params.stopOnError === true) break
    }
  }

  let succeeded = 0
  let failed = 0
  for (const item of results) {
    if (item.ok) succeeded += 1
    else failed += 1
  }

  return {
    results,
    durationMs: Date.now() - startedAt,
    succeeded,
    failed,
  }
}
