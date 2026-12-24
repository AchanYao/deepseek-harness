/** Machine-routable `pwsh` tool failures. @module @deepseek-ai/dsh-tool-pwsh/error */

import { HarnessError } from '@deepseek-ai/dsh-llm'

/**
 * Every {@link PwshToolError} code:
 * - `PWSH_INVALID_CREDENTIAL_ENV` — the configured `credentialEnv` map names an invalid target variable or credential reference.
 * - `PWSH_CREDENTIAL_ENV_UNAVAILABLE` — a configured credential reference resolved to no non-empty value.
 */
export const PWSH_TOOL_ERROR_CODES = [
  'PWSH_INVALID_CREDENTIAL_ENV',
  'PWSH_CREDENTIAL_ENV_UNAVAILABLE',
] as const

/** One code from {@link PWSH_TOOL_ERROR_CODES}. */
export type PwshToolErrorCode = typeof PWSH_TOOL_ERROR_CODES[number]

/** Failure owned by the pwsh tool, carrying a stable {@link PwshToolErrorCode}. */
export class PwshToolError extends HarnessError {
  override readonly code: PwshToolErrorCode

  /**
   * @param message - actionable detail naming the affected variable or reference.
   * @param code - the failure class consumers route on.
   */
  constructor(message: string, code: PwshToolErrorCode) {
    super(message, code)
    this.name = 'PwshToolError'
    this.code = code
  }
}
