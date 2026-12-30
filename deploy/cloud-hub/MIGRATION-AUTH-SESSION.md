# Migrating from Legacy `?token=` Deployments to `authentication-session`

This document records the Phase 0 audit of legacy `?token=` Web login scripts and explains how to migrate existing self-hosted deployments to `@deepseek-ai/dsh-host-authentication-session`.

## Audit summary

- **Core repository (`deepseek-harness`)**: Legacy launch-token authentication, remote-connection pairing UI, `?token=` URL exchange, QR login, and anonymous pairing routes are permanently deleted and continuously enforced by `pnpm run verify-fork`. The stale launch-token wording in [docs/user/guide/public-deployments.md](../../docs/user/guide/public-deployments.md) and [docs/user/guide/public-deployments.zh.md](../../docs/user/guide/public-deployments.zh.md) has been retired in favor of `authentication-session`.
- **Legacy `dsh-coolify` deployments (deprecated)**: Older Coolify wrapper repos instructed operators to scrape `https://<domain>/?token=...` from container stdout logs and parsed `?token=` in `bootstrap.mjs` to bootstrap companion services. That pattern is retired because `dsh --profile web` no longer emits or accepts URL query tokens.
- **Legacy `dsh-tenant` deployments (deprecated)**: Older tenant wrapper repos introduced an outer `runtime/gate.mjs` + `supervisor.mjs` cookie-exchange proxy specifically to hide `?token=` behind a password gate. Because `@deepseek-ai/dsh-host-authentication-session` now owns password verification (scrypt), optional RFC 6238 TOTP 2FA, SQLite session revocation, rate limiting, and fail-closed `503` enforcement natively inside DSH, the legacy `?token=` cookie-exchange proxy is obsolete.

## Why `?token=` URL authentication is retired

Embedding credentials or join tokens in query strings leaks secrets into browser history, `Referer` headers, reverse-proxy access logs, terminal scrollback, and process `argv`. Under the Cloud Hub security boundary, browser authentication uses `POST /auth/login` with server-authoritative `HttpOnly` session cookies, and future `dshd` daemon pairing reads tokens strictly via stdin (`dsh daemon join --stdin-token`) with offline Ed25519 signature verification rather than URL query parameters or unit files.

## Native `authentication-session` behavior

`@deepseek-ai/dsh-host-authentication-session` is mounted as the sole Web `AuthenticationProvider` in `packages/bundle/web-app/cordis.patch.yml` and hardened by [policy.overlay.yml](policy.overlay.yml):

| Control | Behavior |
|---|---|
| Unconfigured state | **Fail-closed (`HTTP 503`)**: `POST /auth/login` and all protected routes (`/api/*`, `/api/remote.mux`, `/plugins/*`, static assets) reject requests until at least one operator account is created with `dsh auth set-user <username>`. |
| Liveness probe | `GET /auth/login` returns `HTTP 200` with the sign-in or setup-required page, allowing container healthchecks without exposing protected routes. |
| Password verification | scrypt hashing with minimum length 12, bounded concurrent derivation queue (`503 AUTH_BUSY` on overload), and per-IP/per-user rate limiting (5 failures / 15 min window / 15 min lockout). |
| Second factor | Optional RFC 6238 TOTP 2FA with AES-256-GCM encrypted secrets (`auth.key`), one-time recovery codes, and replay tracking in `sessions.sqlite` (`totp_used_steps`). |
| Session revocation | Opaque tokens hashed in SQLite WAL (`$DSH_AUTH_DIR/sessions.sqlite`); supports instant per-session and global revocation via Web UI or `dsh auth revoke-all`. |

## Step-by-step migration

1. **Back up existing volumes before switching**: Snapshot your existing `/data/dsh` and `/data/home` volumes before stopping legacy `dsh-coolify` or `dsh-tenant` containers.
2. **Retire legacy `?token=` wrappers**: Remove `bootstrap.mjs` stdout `?token=` scrapers and retire `runtime/gate.mjs` / `supervisor.mjs` `?token=` cookie-exchange proxies. Switch to [docker-compose.yml](docker-compose.yml), [Caddyfile](Caddyfile), and [policy.overlay.yml](policy.overlay.yml).
3. **Preserve authoritative state and separate `/data/auth`**: Map existing DSH state (`fs/`, `sessions/`, `storages/`, `profiles/`) into `dsh_state` (`/data/dsh`), move or discard rebuildable `cache/` into `dsh_cache` (`/data/dsh/cache`), and provision a dedicated `0700` `dsh_auth` volume (`/data/auth`) for `credentials.json`, `auth.key`, and `sessions.sqlite`.
4. **Configure fail-closed environment variables**: Copy [.env.example](.env.example) to `.env` (`chmod 600 .env`), set `DSH_DOMAIN`, `DSH_PUBLIC_URL`, and `DSH_TRUSTED_HOSTS`, and confirm API keys are injected via env vars (`apiKeyEnv` references only).
5. **Start the Hub and verify fail-closed `503`**: Start the stack (`docker compose up -d`), confirm `GET /auth/login` returns `200`, and verify `POST /auth/login` returns `503` before account creation.
6. **Initialize the operator account and TOTP**: Run `docker compose exec dsh-hub node "$DSH_CLI_BIN" auth set-user <username>` (or pipe the password via `--password-stdin`), sign in at `https://<DSH_DOMAIN>/auth/login`, enable TOTP in **Settings -> Security**, and store recovery codes offline.
7. **Revoke or delete legacy secrets**: Remove obsolete `TENANT_SETUP_TOKEN`, `TENANT_ACCESS_TOKEN`, `TENANT_AUTH_SECRET`, and legacy launch-token environment variables from your secret manager and CI.
