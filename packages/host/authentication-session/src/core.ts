/**
 * Reusable host-side authentication primitives for CLI, tests, and tooling.
 * @module @deepseek-ai/dsh-host-authentication-session/core
 */

export { CredentialsStore, resolveAuthDataDir } from './credentials-store.ts'
export type { StoredTotpConfig, StoredUserRecord, UserStatusSummary } from './credentials-store.ts'
export { SessionStore, hashSessionToken } from './session-store.ts'
export type {
  ActiveSessionRecord,
  IssueSessionInput,
  IssuedSession,
  RegisterPasskeyInput,
  StoredPasskeyRecord,
} from './session-store.ts'
export { AuthEpochController } from './auth-epoch.ts'
export type { AuthEpochBackingStore, AuthEpochTicketValidationResult } from './auth-epoch.ts'
export {
  COSE_ALG_EDDSA,
  COSE_ALG_ES256,
  DEFAULT_PASSKEY_CHALLENGE_TTL_MS,
  DEFAULT_PASSKEY_MAX_CHALLENGES,
  PasskeyChallengeStore,
  WEBAUTHN_FLAGS,
  buildPasskeyLoginOptions,
  buildPasskeyRegistrationOptions,
  decodeBase64Url,
  parseAuthenticatorData,
  parseClientDataJson,
  parseCosePasskeyPublicKey,
  parseSpkiPasskeyPublicKey,
  sanitizePasskeyLabel,
  sanitizePasskeyTransports,
  verifyPasskeyAssertion,
  verifyPasskeyRegistration,
  verifyRpIdHash,
} from './webauthn.ts'
export type {
  NormalizedPasskeyPublicKey,
  ParsedAttestedCredentialData,
  ParsedAuthenticatorData,
  ParsedClientData,
  PasskeyChallengePurpose,
  PendingPasskeyChallenge,
  VerifyPasskeyAssertionInput,
  VerifyPasskeyAssertionResult,
  VerifyPasskeyRegistrationInput,
  VerifyPasskeyRegistrationResult,
} from './webauthn.ts'
export {
  buildOtpAuthUri,
  computeTotpAtStep,
  decodeBase32,
  encodeBase32,
  generateRecoveryCodes,
  generateTotpSecret,
  hashRecoveryCode,
  matchRecoveryCodeHash,
  TOTP_DIGITS,
  TOTP_PERIOD_SECONDS,
  verifyTotpCode,
} from './totp.ts'
export {
  DEFAULT_MAX_CONCURRENT_PASSWORD_CHECKS,
  DEFAULT_MAX_QUEUED_PASSWORD_CHECKS,
  DEFAULT_MIN_PASSWORD_LENGTH,
  MAX_PASSWORD_BYTES,
  PasswordWorkGate,
  PasswordWorkOverloadedError,
  hashPassword,
  normalizeUsername,
  validatePasswordStrength,
  verifyPassword,
} from './password.ts'
export type { ScryptPasswordHash } from './password.ts'
export {
  PLAIN_SESSION_COOKIE_NAME,
  SECURE_SESSION_COOKIE_NAME,
  buildClearSessionCookies,
  buildSessionSetCookie,
  parseCookiePairs,
  readSessionTokenFromCookie,
  sessionCookieName,
} from './cookies.ts'
export { DEFAULT_RATE_LIMIT_MAX_BUCKETS, LoginRateLimiter, TotpFlowStore } from './rate-limiter.ts'
export { deriveDeviceLabel, sanitizeUserAgent } from './device-label.ts'
export type * from './types.ts'
