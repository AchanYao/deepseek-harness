---
kind: package-reference
description: "Server-authoritative login, optional TOTP 2FA, logout, and SQLite session management for DSH Web."
---

# @deepseek-ai/dsh-host-authentication-session

English | [中文](README.zh.md)

## Summary

Authenticates DSH Web browsers with local username and strong password credentials (scrypt), optional RFC 6238 TOTP two-factor verification with one-time recovery codes, and SQLite-backed opaque sessions with unlimited parallel logins and instant revocation.

## Table of Contents

- [Use this package](#use-this-package)
- [Understand the implementation](#understand-the-implementation)
- [Further Exploration](#further-exploration)
- [Model Experience](#model-experience)
- [Known Limitations and Deferred Work](#known-limitations-and-deferred-work)
- [Dev Note](#dev-note)

-----

<a id="use-this-package"></a>
## Use this package

Mount `@deepseek-ai/dsh-host-authentication-session` as the sole Web `AuthenticationProvider` in `packages/bundle/web-app/cordis.patch.yml`. Before signing in, initialize at least one local account with `dsh auth set-user <username>`. Without any configured user, the server runs fail-closed and rejects all login attempts and protected requests.

| Field | Default | Meaning |
|---|---|---|
| `dataDir` | `$DSH_AUTH_DIR` or `~/.dsh/auth` | Directory storing `credentials.json`, `auth.key`, and `sessions.sqlite` (`0700` / `0600`) |
| `idleTimeoutHours` | `24` | Sliding idle expiration window in hours |
| `maxAgeDays` | `7` | Hard absolute session lifetime in days |
| `minPasswordLength` | `12` | Minimum password length enforced on creation and updates |
| `rateLimitMaxFailures` | `5` | Failed attempts per window before lockout |
| `rateLimitWindowMinutes` | `15` | Sliding failure window in minutes |
| `rateLimitLockoutMinutes` | `15` | Lockout duration in minutes |
| `rateLimitMaxBuckets` | `10000` | Maximum retained rate-limit buckets per dimension (IP and username) |
| `maxConcurrentPasswordChecks` | `4` | Maximum simultaneous scrypt derivations (~32 MiB native heap each) |
| `maxQueuedPasswordChecks` | `16` | Maximum queued password checks before rejecting excess traffic with HTTP 503 `AUTH_BUSY` |
| `totpIssuer` | `DeepSeek Harness` | Issuer label embedded in `otpauth://` URIs |
| `secureCookie` | `auto` | Emit `Secure` and `__Host-dsh-session` automatically on HTTPS, `always`, or `never` |
| `logoutCloseTimeoutMs` | `3000` | Maximum wait for graceful Peer teardown after session revocation |

-----

<a id="understand-the-implementation"></a>
## Understand the implementation

<details>
<summary>Implementation internals — click to expand</summary>

The host half registers the sole Web credential verifier on `connection:authentication`, renders a self-contained nonce-CSP login page at `/` (HTTP 401 when unauthenticated) and `/auth/login`, handles login and step-2 TOTP verification at `/auth/login` and `/auth/login/totp`, and exposes authenticated session management, logout, password change, and TOTP lifecycle routes exclusively under `/api/auth/*` (`auth: 'required'`). Only `SHA-256` digests of opaque 256-bit session tokens are stored in SQLite (`node:sqlite`). Revoking a session deletes its SQLite row first, then immediately destroys active WebSocket upgrades and disposes its `PeerScope`.

The client half registers the `security-sessions` Settings section and redirects the browser to `/` when a revoked session encounters HTTP 401.

</details>

-----

<a id="further-exploration"></a>
## Further Exploration

- [Connection](../../client/connection/README.md) — `ConnectionAuthentication` registration and Peer lifecycle.
- [Desktop authentication](../authentication-desktop/README.md) — private IPC authentication reserved for Electron Desktop.

<a id="model-experience"></a>
## Model Experience

None, as authentication introduces no model-visible input.

#### KV Cache effect

None; authentication does not modify model requests.

## Known Limitations and Deferred Work

<a id="known-limitations-and-deferred-work"></a>

- Rate limiting state lives in process memory; restarting the Host clears active lockout counters while persisted SQLite sessions and TOTP anti-replay steps remain intact.

<a id="dev-note"></a>
### Dev Note

<details>
<summary>Working context for maintainers — click to expand</summary>

None.

</details>
