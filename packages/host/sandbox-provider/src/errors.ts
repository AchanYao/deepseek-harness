/**
 * Typed error hierarchy for `@deepseek-ai/dsh-sandbox-provider`.
 *
 * @module @deepseek-ai/dsh-sandbox-provider/errors
 */

/** Stable machine-readable error codes emitted by {@link SandboxProviderError}. */
export const SANDBOX_PROVIDER_ERROR_CODES = {
  SANDBOX_NOT_FOUND: 'SANDBOX_NOT_FOUND',
  SANDBOX_ALREADY_DESTROYED: 'SANDBOX_ALREADY_DESTROYED',
  INVALID_STATE_TRANSITION: 'INVALID_STATE_TRANSITION',
  DESTROY_EPOCH_STALE: 'DESTROY_EPOCH_STALE',
  JOIN_TOKEN_INVALID: 'JOIN_TOKEN_INVALID',
  PROVIDER_NOT_FOUND: 'PROVIDER_NOT_FOUND',
  PROVIDER_UNAVAILABLE: 'PROVIDER_UNAVAILABLE',
  PROVIDER_OPERATION_FAILED: 'PROVIDER_OPERATION_FAILED',
  PAUSE_NOT_SUPPORTED: 'PAUSE_NOT_SUPPORTED',
  ACTIVE_LEASES_PENDING: 'ACTIVE_LEASES_PENDING',
  ARCHIVE_BARRIER_FAILED: 'ARCHIVE_BARRIER_FAILED',
  INVALID_CONFIGURATION: 'INVALID_CONFIGURATION',
} as const

/** Union of all {@link SandboxProviderError} error codes. */
export type SandboxProviderErrorCode =
  typeof SANDBOX_PROVIDER_ERROR_CODES[keyof typeof SANDBOX_PROVIDER_ERROR_CODES]

/** Typed error thrown by sandbox lifecycle operations and provider adapters. */
export class SandboxProviderError extends Error {
  /** Machine-readable error classification code. */
  readonly code: SandboxProviderErrorCode

  /**
   * Construct a typed {@link SandboxProviderError}.
   * @param code - Stable error code.
   * @param message - Concise human-readable error message (never includes secret tokens).
   * @param options - Optional standard Error options such as `cause`.
   */
  constructor(code: SandboxProviderErrorCode, message: string, options?: ErrorOptions) {
    super(message, options)
    this.name = 'SandboxProviderError'
    this.code = code
  }
}
