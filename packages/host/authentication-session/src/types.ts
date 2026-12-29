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
  /** Current monotonic account authentication epoch bound to sessions and tickets. */
  readonly authEpoch?: number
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

/** Supported WebAuthn COSE public-key algorithms (`-7` ES256 P-256, `-8` Ed25519). */
export type PasskeyAlgorithm = -7 | -8

/** Reason code recorded when an account's monotonic `authEpoch` is bumped. */
export type AuthEpochBumpReason =
  | 'password_changed'
  | 'revoke_others'
  | 'revoke_all'
  | 'passkey_revoked'
  | 'explicit_bump'

/** Event emitted whenever an account's monotonic `authEpoch` advances. */
export interface AuthEpochChangeEvent {
  /** Normalized account username whose epoch changed. */
  readonly username: string
  /** Previous monotonic epoch before the bump. */
  readonly previousEpoch: number
  /** New strictly higher monotonic epoch after the bump. */
  readonly authEpoch: number
  /** Cause of the epoch advancement. */
  readonly reason: AuthEpochBumpReason
  /** Public identifiers of sessions invalidated by this epoch bump. */
  readonly revokedSessionIds: readonly string[]
  /** Unix epoch milliseconds when the bump occurred. */
  readonly bumpedAt: number
}

/** Listener notified synchronously whenever an account's `authEpoch` bumps. */
export type AuthEpochChangeListener = (event: AuthEpochChangeEvent) => void

/** Public WebAuthn credential descriptor sent in registration/login options. */
export interface PasskeyCredentialDescriptor {
  /** Credential type (always `'public-key'`). */
  readonly type: 'public-key'
  /** Base64url-encoded credential identifier. */
  readonly id: string
  /** Optional authenticator transport hints. */
  readonly transports?: readonly string[]
}

/** Public summary of one registered passkey credential returned to authenticated users. */
export interface PasskeySummary {
  /** Base64url-encoded WebAuthn credential identifier. */
  readonly credentialId: string
  /** User-supplied passkey label (e.g. `'MacBook Touch ID'`). */
  readonly label: string
  /** COSE algorithm identifier (`-7` ES256 or `-8` Ed25519). */
  readonly algorithm: PasskeyAlgorithm
  /** Last verified monotonic authenticator signature counter. */
  readonly signCount: number
  /** Recorded authenticator transport hints. */
  readonly transports: readonly string[]
  /** Account `authEpoch` snapshot captured when this passkey was registered. */
  readonly authEpoch: number
  /** Unix epoch milliseconds when this passkey was registered. */
  readonly createdAt: number
  /** Unix epoch milliseconds of the most recent assertion login, or `null` if unused. */
  readonly lastUsedAt: number | null
}

/** WebAuthn `PublicKeyCredentialCreationOptions` JSON returned by POST /auth/passkeys/register/options. */
export interface PasskeyRegistrationOptionsResponse {
  /** Single-use base64url challenge string. */
  readonly challenge: string
  /** Relying Party identity descriptor. */
  readonly rp: {
    readonly id: string
    readonly name: string
  }
  /** User entity descriptor. */
  readonly user: {
    readonly id: string
    readonly name: string
    readonly displayName: string
  }
  /** Supported public-key credential algorithms (`ES256` and `Ed25519`). */
  readonly pubKeyCredParams: readonly { readonly type: 'public-key'; readonly alg: PasskeyAlgorithm }[]
  /** Ceremony timeout in milliseconds. */
  readonly timeout: number
  /** Attestation conveyance preference. */
  readonly attestation: 'none'
  /** Existing passkey credentials excluded from re-registration. */
  readonly excludeCredentials: readonly PasskeyCredentialDescriptor[]
  /** Authenticator selection hints. */
  readonly authenticatorSelection: {
    readonly residentKey: 'preferred'
    readonly userVerification: 'preferred'
    readonly authenticatorAttachment?: 'platform' | 'cross-platform'
  }
  /** Unix epoch milliseconds when the single-use challenge expires. */
  readonly expiresAt: number
}

/** Response returned by POST /auth/passkeys/register/verify on success. */
export interface PasskeyRegistrationVerifyResponse {
  /** Always `true` when registration succeeded. */
  readonly ok: true
  /** Persisted public summary of the newly registered passkey. */
  readonly passkey: PasskeySummary
}

/** WebAuthn `PublicKeyCredentialRequestOptions` JSON returned by POST /auth/passkeys/login/options. */
export interface PasskeyLoginOptionsResponse {
  /** Single-use base64url challenge string. */
  readonly challenge: string
  /** Relying Party identifier bound to the ceremony. */
  readonly rpId: string
  /** Ceremony timeout in milliseconds. */
  readonly timeout: number
  /** User verification requirement hint. */
  readonly userVerification: 'preferred'
  /** Candidate registered passkey credentials allowed for assertion. */
  readonly allowCredentials: readonly PasskeyCredentialDescriptor[]
  /** Unix epoch milliseconds when the single-use challenge expires. */
  readonly expiresAt: number
}

/** Payload returned by GET /auth/passkeys. */
export interface PasskeyListResponse {
  /** Registered passkeys belonging to the authenticated account. */
  readonly passkeys: readonly PasskeySummary[]
  /** Current monotonic account `authEpoch`. */
  readonly authEpoch: number
}

/** Payload returned by DELETE /auth/passkeys/:credentialId. */
export interface PasskeyDeleteResponse {
  /** Always `true` when deletion succeeded. */
  readonly ok: true
  /** Deleted credential identifier. */
  readonly credentialId: string
  /** New monotonic account `authEpoch` after revocation bump. */
  readonly authEpoch: number
  /** Count of sessions invalidated by the passkey revocation and `authEpoch` bump. */
  readonly revokedSessions: number
  /** Whether the caller's own current session was also terminated. */
  readonly currentRevoked: boolean
}
