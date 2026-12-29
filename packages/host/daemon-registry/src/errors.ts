/**
 * Typed error taxonomy for `@deepseek-ai/dsh-daemon-registry`.
 * @module @deepseek-ai/dsh-daemon-registry/errors
 */

import { HarnessError } from '@deepseek-ai/dsh-error'

/** Stable machine-readable error codes emitted by the Cloud Hub daemon registry and broker. */
export const DAEMON_REGISTRY_ERROR_CODES = [
  'MACHINE_NOT_FOUND',
  'MACHINE_OFFLINE',
  'MACHINE_REVOKED',
  'SAS_PENDING',
  'CARRIER_FENCED',
  'RPC_TIMEOUT',
  'RPC_REMOTE_ERROR',
  'PAIRING_TOKEN_INVALID',
  'CLAIM_MAC_INVALID',
  'DESTROY_EPOCH_STALE',
  'POLICY_INVALID',
] as const

/** Union of all typed error codes raised by {@link DaemonRegistryError}. */
export type DaemonRegistryErrorCode = (typeof DAEMON_REGISTRY_ERROR_CODES)[number]

/** Structured error thrown by Hub daemon registry operations and Execution World RPC calls. */
export class DaemonRegistryError extends HarnessError {
  /** Machine-readable registry error code. */
  override readonly code: DaemonRegistryErrorCode

  /**
   * Create a typed daemon registry error.
   * @param code - Stable machine-readable failure code.
   * @param message - Actionable human-readable diagnostic message.
   * @param options - Optional underlying cause.
   */
  constructor(code: DaemonRegistryErrorCode, message: string, options?: ErrorOptions) {
    super(message, code, options)
    this.code = code
    this.name = 'DaemonRegistryError'
  }
}
