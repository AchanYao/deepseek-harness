/**
 * Typed error taxonomy for `@deepseek-ai/dsh-session-lease`.
 *
 * @module @deepseek-ai/dsh-session-lease/errors
 */

import { HarnessError } from '@deepseek-ai/dsh-error'

/** Stable machine-readable error codes emitted by the dual-mode session lease subsystem. */
export const SESSION_LEASE_ERROR_CODES = [
  'LEASE_INVALID_TRANSITION',
  'LEASE_EPOCH_STALE',
  'LEASE_HOLDER_MISMATCH',
  'LEASE_HANDOFF_EXPIRED',
  'LLM_LEASE_REVOKED',
  'LLM_LEASE_EXPIRED',
  'LLM_LEASE_INVALID',
  'STEP_CREDENTIAL_INVALID',
  'STEP_CREDENTIAL_EXPIRED',
  'STEP_CREDENTIAL_REVOKED',
  'STEP_CREDENTIAL_REVOKE_TIMEOUT',
  'WAL_EPOCH_STALE',
  'WAL_NON_CONTIGUOUS_SEQ',
  'WAL_NOT_ACTIVE_OWNER',
] as const

/** Union of all typed error codes raised by {@link SessionLeaseError}. */
export type SessionLeaseErrorCode = (typeof SESSION_LEASE_ERROR_CODES)[number]

/** Structured error thrown by dual-mode session lease, LLM proxy, step credential, and Turn WAL operations. */
export class SessionLeaseError extends HarnessError {
  /** Machine-readable session lease error code. */
  override readonly code: SessionLeaseErrorCode

  /**
   * Create a typed session lease error.
   * @param code - Stable machine-readable error code.
   * @param message - Actionable human-readable diagnostic message (secret-free).
   * @param options - Optional underlying cause.
   */
  constructor(code: SessionLeaseErrorCode, message: string, options?: ErrorOptions) {
    super(message, code, options)
    this.code = code
    this.name = 'SessionLeaseError'
  }
}
