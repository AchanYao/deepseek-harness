/**
 * Shared authentication and session data types exchanged across host and client faces.
 * @module @deepseek-ai/dsh-host-authentication-session/types
 */

/** Public summary of one active server-side session returned to authenticated users. */
export interface SessionSummary {
  /** Opaque management identifier; never the raw session cookie value. */
  readonly id: string
  /** Authenticated account name owning this session. */
  readonly username: string
  /** Whether this record corresponds to the caller's current request cookie. */
  readonly current: boolean
  /** Unix epoch milliseconds when the session was issued. */
  readonly createdAt: number
  /** Unix epoch milliseconds of the most recent recorded activity. */
  readonly lastSeenAt: number
  /** Unix epoch milliseconds when the session expires if idle. */
  readonly idleExpiresAt: number
  /** Unix epoch milliseconds of the hard absolute session expiration. */
  readonly absoluteExpiresAt: number
  /** Remote IP observed when the session was issued. */
  readonly ipAddress: string
  /** Sanitized browser and operating system summary. */
  readonly deviceLabel: string
  /** Truncated User-Agent string captured at login. */
  readonly userAgent: string
}

/** Authenticated identity metadata returned by GET /api/auth/me. */
export interface AuthMeResponse {
  /** Authenticated username. */
  readonly username: string
  /** Public management identifier of the caller's active session. */
  readonly sessionId: string
  /** Whether TOTP two-factor authentication is currently enabled for this account. */
  readonly totpEnabled: boolean
  /** Unix epoch milliseconds when the current session was issued. */
  readonly createdAt: number
  /** Unix epoch milliseconds of the last recorded activity for the current session. */
  readonly lastSeenAt: number
  /** Unix epoch milliseconds when the current session expires if idle. */
  readonly idleExpiresAt: number
  /** Unix epoch milliseconds when the current session unconditionally expires. */
  readonly absoluteExpiresAt: number
}

/** Payload returned by GET /api/auth/sessions. */
export interface SessionListResponse {
  /** Active non-expired sessions owned by the caller, current session first. */
  readonly sessions: readonly SessionSummary[]
}

/** Result returned when initiating TOTP two-factor enrollment. */
export interface TotpSetupResponse {
  /** Base32 secret displayed once for manual entry in an authenticator app. */
  readonly secret: string
  /** Standard otpauth:// URI suitable for QR rendering. */
  readonly otpauthUri: string
  /** Issuer label embedded in the otpauth URI. */
  readonly issuer: string
  /** Account label embedded in the otpauth URI. */
  readonly accountName: string
  /** Unix epoch milliseconds when this pending setup expires. */
  readonly expiresAt: number
}

/** Result returned after confirming TOTP two-factor enrollment. */
export interface TotpConfirmResponse {
  /** Always true on successful enrollment. */
  readonly enabled: true
  /** Single-use recovery codes displayed once; only their SHA-256 digests are persisted. */
  readonly recoveryCodes: readonly string[]
}

/** Result returned after changing the current account's password. */
export interface PasswordChangeResponse {
  /** Always true when the password update succeeded. */
  readonly ok: true
  /** Number of sibling sessions terminated as part of the password change. */
  readonly revokedSessions: number
}

/** Structured error body emitted by authentication HTTP endpoints. */
export interface AuthErrorBody {
  /** Machine-readable authentication error code. */
  readonly code: string
  /** Actionable, non-enumerating error message. */
  readonly message: string
  /** Optional retry wait in seconds when rate limited. */
  readonly retryAfterSeconds?: number
}

/** Response returned by POST /auth/login or POST /auth/login/totp on success. */
export type LoginResponse =
  | {
    readonly status: 'authenticated'
    readonly session: {
      readonly id: string
      readonly username: string
      readonly createdAt: number
      readonly expiresAt: number
    }
  }
  | {
    readonly status: 'totp_required'
    readonly challengeToken: string
    readonly expiresAt: number
  }
