# DSH Self-Hosted 24x7 Cloud Hub Deployment Stack

English | [中文](README.zh.md)

This directory contains a hardened, self-contained Docker Compose stack for running DeepSeek Harness (DSH) as a 24x7 single-owner Cloud Hub behind automatic TLS (Caddy) or a private Tailnet (Tailscale), with continuous SQLite WAL replication (Litestream) and atomic encrypted snapshots (`restic`).

## Trust model and architecture

- **Single-owner Cloud Hub as trust root**: All 43 external plugins, DSH-FS (`~/.dsh/fs`), session event logs, and LLM provider credentials stay on the hardened Hub. Paired `dshd` daemons connect outbound over WSS (`/api/daemon/ws`) using transport-layer Noise_NK with Ed25519 mutual pinning and never embed credentials in URLs or OS unit files.
- **Fail-closed Web authentication**: `@deepseek-ai/dsh-host-authentication-session` is the sole Web `AuthenticationProvider` and is locked via read-only [policy.overlay.yml](policy.overlay.yml). Until an operator account is created with `dsh auth set-user`, login attempts and protected routes fail closed with `HTTP 503`. See [MIGRATION-AUTH-SESSION.md](MIGRATION-AUTH-SESSION.md) if retiring legacy `?token=` deployments.
- **Four-volume state separation**: `dsh_auth` (`/data/auth`, `0700` credentials + `auth.key` + `sessions.sqlite`), `dsh_state` (`/data/dsh`, DSH-FS + JSONL/SQLite sessions + storages + profiles), `dsh_cache` (`/data/dsh/cache`, rebuildable FTS5 cache excluded from backups), and `dsh_home` (`/data/home`).
- **Concrete bind address**: `dsh --profile web` rejects wildcard addresses (`0.0.0.0` / `::`). [scripts/hub-entrypoint.sh](scripts/hub-entrypoint.sh) resolves the container's concrete non-loopback IPv4 on the private `dsh_net` bridge and never publishes port `3080` directly to the host.

## VPS sizing

Because builds, tests, and local repo tools execute on paired `dshd` machines, steady-state Hub RAM is typically 500 MB to 1.2 GB (pre-built container images pushed to your private registry avoid compiling on the VPS).

| Tier | Recommended spec | Target workload |
|---|---|---|
| Starter | 2 vCPU / 4 GB RAM / 40 GB NVMe | 1 Cloud Hub + 3-8 paired `dshd` nodes, pre-built container image |
| Recommended | 4 vCPU / 8 GB RAM / 80 GB NVMe | 1 Cloud Hub + 10-20 paired `dshd` nodes + ample FTS5/buffer cache + optional backup sidecars |
| Off-site backups | S3-compatible bucket (R2 / B2 / S3, 10-50 GB) | Litestream continuous SQLite WAL replication + hourly `restic` snapshots |

## Quickstart (1-command bringup)

1. Point an `A` / `AAAA` DNS record for `dsh.example.com` to your VPS and allow inbound TCP `80` and TCP/UDP `443` (skip public firewall rules if using Tailscale-only mode below).
2. Create a private `.env` file from [.env.example](.env.example):

```bash
cd deploy/cloud-hub
cp .env.example .env
chmod 600 .env
```

3. Edit `.env` to set `DSH_HUB_IMAGE`, `DSH_DOMAIN`, `DSH_PUBLIC_URL`, `DSH_TRUSTED_HOSTS`, and any LLM provider API keys (`DEEPSEEK_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`).
4. Validate Compose interpolation and start the stack:

```bash
docker compose --env-file .env config >/dev/null
docker compose up -d
```

5. Confirm fail-closed startup before initializing any user (`GET /auth/login` returns `200`; `POST /auth/login` returns `503`):

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://dsh.example.com/auth/login
curl -sS -o /dev/null -w '%{http_code}\n' -X POST https://dsh.example.com/auth/login -H 'content-type: application/json' -d '{}'
```

## Authentication and TOTP bootstrap

Create the initial operator account inside `dsh-hub` (minimum 12-character password; avoid passing secrets via shell history or `argv`):

```bash
# Interactive hidden password prompt:
docker compose exec -it dsh-hub node /app/apps/cli/lib/bin.js auth set-user admin

# Non-interactive stdin alternative (reads from a root-owned 0600 temp file, then removes it):
docker compose exec -T dsh-hub node /app/apps/cli/lib/bin.js auth set-user admin --password-stdin < ./admin.pass
```

Verify account status and enable RFC 6238 TOTP two-factor authentication:

```bash
docker compose exec dsh-hub node /app/apps/cli/lib/bin.js auth status
```

1. Open `https://dsh.example.com/auth/login` and sign in with the operator account.
2. Navigate to **Settings -> Security**, enroll an authenticator app via TOTP setup, and store the generated one-time recovery codes in an offline password manager.
3. Emergency CLI controls (run via `docker compose exec dsh-hub node /app/apps/cli/lib/bin.js auth ...`): `list-sessions`, `revoke-session <id>`, `revoke-all`, and `disable-totp <username>`.

## Deployment modes

### Mode A: Public Caddy auto-TLS (default)

Running `docker compose up -d` starts `dsh-hub` and `caddy`. [Caddyfile](Caddyfile) enforces a strict `Host` allowlist (`421 Misdirected Request` for mismatched hosts / DNS rebinding), sets HSTS and framing headers, and proxies `/api/remote.mux` and future `/api/daemon/ws` with `flush_interval -1` and zero idle timeouts so WebSocket frames and unified 10-second heartbeats stay alive. To restrict Web UI and `/api/*` admin calls to Tailnet clients while keeping `/api/daemon/ws` reachable, uncomment the `@non_tailnet_admin` block in [Caddyfile](Caddyfile).

### Mode B: Private Tailscale-only (zero public ports)

Keep ports `80` and `443` closed in the host firewall, set `TS_AUTHKEY` in `.env`, and set `DSH_PUBLIC_URL=https://dsh-cloud-hub.<your-tailnet>.ts.net` and `DSH_TRUSTED_HOSTS=dsh-cloud-hub.<your-tailnet>.ts.net`. Start only `dsh-hub` and the `tailscale` sidecar:

```bash
docker compose --profile tailscale up -d dsh-hub tailscale
```

[tailscale-serve.json](tailscale-serve.json) automatically serves HTTPS over Tailscale MagicDNS to `http://dsh-hub:3080` with Tailscale Funnel explicitly disabled (`AllowFunnel: false`).

### Mode C: Hybrid (Caddy public ingress + Tailscale sidecar)

List both domains in `DSH_TRUSTED_HOSTS` (for example `dsh.example.com,dsh-cloud-hub.<your-tailnet>.ts.net`), set `TS_AUTHKEY`, and start both public Caddy and the Tailscale sidecar (optionally combined with `--profile backup`):

```bash
docker compose --profile tailscale --profile backup up -d
```

## Backups and restore drills

- **Continuous SQLite WAL replication (Litestream)**: Configure `LITESTREAM_*` variables in `.env` and enable `--profile backup`. [litestream.yml](litestream.yml) replicates `/data/auth/sessions.sqlite` and optional `/data/dsh/sessions/sessions.sqlite` every 5 seconds with 7-day retention (`168h`) and excludes `/data/dsh/cache`.
- **Hourly atomic encrypted snapshots (`restic`)**: Configure `RESTIC_REPOSITORY`, `RESTIC_PASSWORD`, and S3 credentials in `.env`, then schedule `scripts/backup-restic.sh` via cron or a systemd timer (`24h / 14d / 8w` retention, SQLite `VACUUM INTO` / `.backup` atomic snapshots, `SHA256SUMS` manifest, `dsh/cache` excluded):

```bash
# Dry-run atomic staging and SHA256SUMS verification:
./scripts/backup-restic.sh --dry-run

# Live backup with 5% data-subset integrity verification:
./scripts/backup-restic.sh --verify

# Local directory test mode (no remote S3 required):
./scripts/backup-restic.sh --mode local --data-root ./test-data --local-dir /tmp/dsh-backup-test
./scripts/restore-drill.sh --local-dir /tmp/dsh-backup-test
```

- **Monthly non-destructive restore drill**: Run `./scripts/restore-drill.sh` (restores into an isolated `0700` temp dir without touching live volumes, verifies `SHA256SUMS`, SQLite `PRAGMA integrity_check`, `credentials.json`, 32-byte `auth.key`, JSONL session syntax, and `dsh/cache` exclusion).

## 72-hour burn-in and restore drill checklist

Complete every item before migrating daily workflows onto a new Cloud Hub:

- [ ] `docker compose ps` shows `dsh-hub` `healthy` for 72 consecutive hours with zero OOM kills or unexpected restarts (`docker inspect --format '{{.RestartCount}} {{.State.OOMKilled}}'`).
- [ ] Unauthenticated `GET /` returns `401`, wrong `Host` header against Caddy returns `421`, and `POST /auth/login` rate-limits after 5 failures.
- [ ] TOTP 2FA is active on the operator account and recovery codes are verified in offline storage.
- [ ] WebSocket multiplexing (`/api/remote.mux`) stays connected across browser reloads and mobile/laptop network transitions without proxy disconnects.
- [ ] Litestream logs show clean WAL snapshots arriving in S3/R2 for `/data/auth/sessions.sqlite`.
- [ ] `scripts/backup-restic.sh --verify` succeeds on schedule and `scripts/restore-drill.sh` exits `0` with measured RTO recorded.
- [ ] Rollback rehearsal to the previous pinned `DSH_HUB_IMAGE` digest completes cleanly.

## Rollback procedure

1. **Pin the previous image tag or digest**: Update `DSH_HUB_IMAGE` in `.env` to the last known-good immutable tag or `@sha256:...` digest and recreate only `dsh-hub`:

```bash
docker compose up -d --no-deps dsh-hub
docker compose ps dsh-hub
```

2. **Restore state if data corruption or a bad migration occurred**: Stop `dsh-hub` and `litestream`, verify the target snapshot with `./scripts/restore-drill.sh --snapshot <id> --keep-dir /tmp/dsh-restore`, copy verified `auth/`, `dsh/`, and `home/` back into the named volumes with UID/GID matching `DSH_UID:DSH_GID` and `0700` on `/data/auth`, and optionally replay Litestream point-in-time WAL (`litestream restore -config /etc/litestream.yml -timestamp <RFC3339> /data/auth/sessions.sqlite`).
3. **Restart and verify**: Bring the stack back up with `docker compose up -d`, confirm `dsh-hub` reaches `healthy`, check `dsh auth status`, and remove `/tmp/dsh-restore`.
