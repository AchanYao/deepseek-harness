/**
 * Shared typed error and context helpers for `dshd` Execution World handlers.
 *
 * @module @deepseek-ai/dsh-dshd/execution-world/errors
 */

import type {
  ExecutionPolicyPayload,
  ExecutionWorldRpcErrorCode,
  StepCredentialLease,
  WireRpcError,
} from '@deepseek-ai/dsh-daemon-protocol'
import { PolicyViolationError } from '../policy.ts'

/** Structured error thrown by Execution World RPC handlers. */
export class ExecutionWorldError extends Error {
  /** Machine-readable Execution World error code. */
  readonly code: ExecutionWorldRpcErrorCode
  /** Whether the caller may safely retry the request. */
  readonly retryable: boolean
  /** Optional structured diagnostics. */
  readonly details?: unknown

  /**
   * Create a new {@link ExecutionWorldError}.
   * @param code - Structured error code.
   * @param message - Human-readable diagnostic message.
   * @param options - Optional retryability flag and structured details.
   */
  constructor(
    code: ExecutionWorldRpcErrorCode,
    message: string,
    options: { readonly retryable?: boolean; readonly details?: unknown } = {},
  ) {
    super(message)
    this.name = 'ExecutionWorldError'
    this.code = code
    this.retryable = options.retryable ?? false
    this.details = options.details
  }
}

/** Shared per-call execution context passed into every Execution World handler. */
export interface ExecutionCallContext {
  /** Absolute daemon profile directory used to enforce protected state boundaries. */
  readonly profileDir: string
  /** Optional verified Hub-signed policy payload governing this RPC call. */
  readonly policy?: ExecutionPolicyPayload
  /** Optional fallback workspace root when running without an explicit policy envelope. */
  readonly fallbackRoot?: string
  /** Optional step-scoped in-memory credential lease. */
  readonly stepLease?: StepCredentialLease
  /** Optional ephemeral secret value for `stepLease` (kept in memory only). */
  readonly stepSecretValue?: string
}

/**
 * Normalize any thrown value into a structured {@link WireRpcError}.
 * @param error - Unknown caught error value.
 * @returns Structured {@link WireRpcError} safe to serialize onto the wire.
 */
export function toWireRpcError(error: unknown): WireRpcError {
  if (error instanceof PolicyViolationError) {
    return {
      code: error.code,
      message: error.message,
    }
  }
  if (error instanceof ExecutionWorldError) {
    return {
      code: error.code,
      message: error.message,
      ...(error.details !== undefined ? { details: error.details } : {}),
    }
  }
  if (error instanceof Error) {
    const errno = (error as NodeJS.ErrnoException).code
    if (errno === 'ENOENT') {
      return { code: 'NOT_FOUND', message: error.message }
    }
    if (errno === 'EACCES' || errno === 'EPERM') {
      return { code: 'POLICY_DENIED', message: error.message }
    }
    return { code: 'INTERNAL_ERROR', message: error.message }
  }
  return { code: 'INTERNAL_ERROR', message: String(error) }
}
