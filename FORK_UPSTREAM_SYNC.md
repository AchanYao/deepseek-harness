# Fork Upstream Sync Checklist

Standard operating checklist for syncing `seefs001/deepseek-harness` with upstream `deepseek-ai/deepseek-harness`, updating companion plugins, and verifying local profiles. Follow these phases in order on every upstream pull or merge.

## Phase 0. Pre-Sync Reconnaissance (Read-Only)

- [ ] Confirm the active branch and remotes (`origin` is the push-only fork; `upstream` is fetch-only). Run the sync directly in the active working tree rather than creating a separate sync worktree unless explicitly requested.
- [ ] Inspect `git status`, staged changes, and unpushed local commits. Record all pre-existing uncommitted or untracked files so they are neither overwritten nor folded into the merge commit without explicit authorization.
- [ ] Run `git fetch upstream` and inspect the commit range, release tags, and any newly added upgrade guides (`docs/` or `.agents/notes/`). Distinguish substantive functional or breaking changes from metadata-only bumps.
- [ ] Pre-flag upstream commits touching telemetry, authentication, `webserver`, `frontend-static`, `client-modules`, `client-connection`, `web-app`, `apps/cli`, `ui-settings-general`, or plugin extension seams.

## Phase 1. Merge and Conflict Resolution

- [ ] Use a standard `git merge` (not `rebase`) to preserve fork history along with both local unpushed commits and remote fork commits.
- [ ] Resolve every conflict by intent rather than mechanical `ours`/`theirs` selection. Keep compatible upstream and fork behaviors working side by side whenever both remain valid.
- [ ] If formerly ignored build artifacts become untracked during the merge, move them to `/tmp/` as a backup instead of silently deleting them.
- [ ] Never hand-merge generated files (`tsconfig` paths, Cordis/client/config/plugin catalogs, doc graphs, third-party notices). Resolve the source files first, then re-run the generators in Phase 4.
- [ ] Avoid editing unrelated upstream CI files (such as `.github/workflows/*.yml`) so future merges stay conflict-free. Keep GitHub Actions disabled at the fork repository settings level instead.
- [ ] Fix genuine root-cause bugs and performance regressions uncovered during integration instead of adding surface workarounds or modifying upstream test expectations to hide a broken implementation.

## Phase 2. Fork Invariants and Non-Negotiable Boundaries

### Zero Telemetry and Third-Party Data Egress

- [ ] Run `pnpm run verify-fork` (and `pnpm run verify-fork --include-docs` after documentation merges) to automatically verify deleted telemetry/auth directories, forbidden headers/wire identifiers/endpoints/env vars, and exact `auth: 'anonymous'` route allowlists.
- [ ] Keep deleted (resolve all `DU` conflicts cleanly) and remove any new upstream equivalents: `packages/telemetry/{otel,host-environment}`, `packages/identity/anonymous-user-id`, `packages/feedback/{command-feedback,message-feedback}`, `packages/session/{session-telemetry,session-telemetry-otel,session-log-deepseek}`, `packages/host/product-telemetry-otel`, `packages/client/{product-analytics,ui-settings-session-log,ui-message-feedback,ui-account-notifications}`, and `packages/llm/{deepseek-llm-api-extensions,plugin-package-inventory-deepseek}`.
- [ ] Remove references from bundle `cordis.patch.yml`, `package.json` (including `python/sdk-runtime/package.json`), `tsconfig*.json`, `apps/{cli,desktop,web}`, client UI packages, `api/remotes`, `liveshare`, `scripts/`, and tests; regenerate catalogs.
- [ ] Grep `packages/` and `apps/` for forbidden headers, wire identifiers, endpoints, and environment variables:
  - `x-deepseek-harness-user-id`, `x-deepseek-harness-session-id`
  - `dsh_session_log`, `dsh_plugin_packages`
  - `DSH_USER_AGENT_SUFFIX` (`dsh-profile/...`), `DSH_TELEMETRY_`
  - `dsh-otel-collector.deepseeksvc.com`, `trtgsjkv6r.feishu.cn`
  - `apps/desktop/src/device-info.ts`, `/api/v0/users/notifications`
- [ ] Confirm preserved boundaries remain intact: Desktop auto-update, plugin market index and npm registry probe, core DeepSeek account sign-in/profile/balance/logout, core LLM inference (including `x-deepseek-harness-compact`), and historical session-format readers (`known-event-types.ts`, `packages/session/session-format-v*`).

### Session-Based Authentication

- [ ] Run `pnpm run verify-fork` (subsumes `verify-fork-auth`, zero-telemetry scanning, and the exact production `auth: 'anonymous'` allowlist: `packages/host/authentication-session/src/index.ts` login routes and HMAC-signed `packages/experimental/webhook-github/src/index.ts`).
- [ ] Keep deleted: `packages/host/authentication-token`, `packages/client/remote-connection`, `CONNECT_PATH` (`/connect`), launch-token `?token=` URL exchange, `POST /?login=qr` QR login, anonymous `/pairing/*` routes, legacy `dsh-auth-*` / `dsh-remote-*` verification, and any new upstream equivalents.
- [ ] Preserve fork auth components: `packages/host/authentication-session` as the sole Web `AuthenticationProvider` in `packages/bundle/web-app/{cordis.patch.yml,package.json}`, `dsh auth` CLI dispatch in `apps/cli/src/{args,bin}.ts`, `security-sessions` navigation icon in `packages/client/ui-settings-general/src/client/SettingsRoot.tsx`, and HTTP 401 login redirection in `packages/client/connection/src/client/rpc.ts`.
- [ ] Manually inspect every merged diff touching `webserver`, `frontend-static`, `client-modules`, `client-connection`, `web-app`, `apps/cli`, or `ui-settings-general` for silent auth regressions:
  - `packages/host/frontend-static/src/index.ts` (all fallback assets), `packages/client/modules/src/index.ts` (`/plugins/*`), every `/api/*` route (including `/api/auth/*`), and `/api/remote.mux` WebSocket upgrades stay `auth: 'required'` with zero `anonymous` exemptions. Only `/`, `/auth/login`, and `/auth/login/totp` accept unauthenticated traffic (gated by `isTrustedApiRequest` Host/Origin/Fetch-Metadata checks).
  - Uninitialized credential store remains fail-closed (HTTP 503 until `dsh auth set-user <username>` creates an account; never add default credentials, auto-login, or token fallbacks).
  - Keep `scrypt` password hashing (bounded concurrency + fail-fast `AUTH_BUSY` load shedding), AES-256-GCM encrypted TOTP secrets (`0600` files in `0700` dir), SQLite opaque sessions storing only `SHA-256` token digests (unlimited parallel sessions), monotonic SQLite TOTP anti-replay, bounded dual-dimension IP/username brute-force rate limiting, and atomic SQLite deletion before immediate `PeerScope` disposal and WebSocket socket destruction on logout/revocation.
  - `packages/host/authentication-desktop` stays scoped strictly to Electron `apps/desktop-host` IPC and is never mounted in Web profiles.

### Fork Extensions and Host Restraint

- [ ] Verify fork-specific integrations remain intact across the merge by running `pnpm run report-fork-diff` (`tsx scripts/report-fork-diff.ts`, replacing retired manual `FORK_CHANGELOG.md`) to audit active non-generated divergence against `upstream/master..HEAD`: custom plugin slots (`markdownInline`, `sidebarSearching`, etc.), queue one-click combine, turn-bound steering, linked-worktree isolation in `workspace-changes`, Timeline input budget, `StateDot` single-arc 2s rotation, sidebar `panel-pins` persistence, non-Web (`headless`/`acp`) agent presets and MCP manager support, and hot-path performance fixes.
- [ ] Keep fork changes strictly bounded to security, zero telemetry, non-pluggable host seams, and upstreamable fixes; do not add standalone workflows to the fork, and audit `pnpm run report-fork-diff` quarterly so net non-generated fork code does not grow.

## Phase 3. Companion Plugin Audit (`dsh-plugins`) and Third-Party Plugins

- [ ] When a companion plugin workspace (such as `~/work/dsh-plugins`) is present, audit every plugin package against the updated host and execute three explicit lists:
  1. **Breaking adaptations**: update plugins affected by changed host APIs, Cordis associate keys (`:` vs `.`), slots, CSS tokens, DSH-FS paths, permissions, remote `hostId` contracts, or removed `cordis.patch.yml` entries.
  2. **Native simplifications**: replace custom plugin code wherever upstream added native host APIs, slots, or projections (for example `code.viewer`, native message-before forking, or session stats).
  3. **Retirements**: completely remove plugins or compatibility shims superseded by native upstream features instead of keeping deprecated shells.
- [ ] Keep the two plugin compatibility axes separate:
  - **Version axis**: target only the latest DSH version; do not retain compatibility layers for older DSH releases.
  - **Distribution axis**: treat official upstream DSH as the baseline and consume fork-only capabilities through optional injection (`ctx.slots.inject`, `ctx.inject`) with graceful fallback or hidden entries. Never leave broken controls or permission bypasses on upstream DSH, and document behavior differences in plugin READMEs and compatibility docs.
- [ ] Check installed third-party community plugins (for example `nowledge-mem-deepseek-harness`) for newer upstream versions and host version-range rejections. If an upper-bound exemption is required, run isolated compatibility verification first and scope the exemption strictly to the verified plugin/host version pair.

## Phase 4. Regeneration, Verification Gates, Build, and Local Runtime

- [ ] Regenerate all affected catalogs and path mappings (`gen-tsconfig-paths`, `gen-cordis-catalog`, `gen-client-catalog`, `gen-config-catalog`, `gen-plugin-packages`, and when touched: `gen-cordis-api`, `gen-cordis-inspect-catalog`, `gen-tool-catalog`, `gen-doc-graphs`).
- [ ] Run repository static, fork, and build gates (note: GitHub Actions stay disabled on the fork; `lefthook.yml` `pre-push` enforces `pnpm run verify-fork` and `pnpm run typecheck` locally):
  - `pnpm run verify-fork` (plus `pnpm run verify-fork --include-docs` when docs changed)
  - `pnpm run report-fork-diff`
  - `pnpm run check:formal-drift` (identify host runtime TLA+ models affected by upstream changes; run `pnpm run check:formal-drift -- --strict` after syncing specs and refreshing `.agents/skills/verify-host-runtime-formal/spec/manifest.json`)
  - `pnpm run typecheck`
  - `pnpm run verify-cordis-config`
  - `pnpm run verify-tsconfig-paths`
  - `pnpm run verify-client-ui-i18n`
  - Catalog `--check` scripts (`verify-cordis-catalog`, `verify-client-catalog`, `verify-config-catalog`, `verify-plugin-packages`, and any regenerated catalog checks)
  - `pnpm run build` (or `pnpm run build:artifacts` followed by `pnpm run build:check`)
- [ ] In the companion plugin workspace, run `pnpm run check` (plus `pnpm run docs:typecheck` if documentation changed) and isolated verification for modified plugins.
- [ ] Audit local runtime profiles (`~/.dsh/profiles/web/cordis.patch.yml` and non-Web profiles such as `headless`/`acp`):
  - Migrate or remove deprecated configuration fields that fail the new upstream schema, and validate the updated config directly against the compiled host schema validators.
  - Confirm profile dependencies and symlinks resolve to the current built source tree rather than stale cached package builds.
  - Keep durable user preferences (pinned panels, session groups, layout metadata) in host-persisted storage (DSH-FS) rather than browser-only `localStorage` where supported.
  - Remember that local `web` profiles disable HMR. After manifest, patch, server, or client-bundle updates, restart the affected plugin or `dsh` process (with user authorization) before refreshing the browser.

## Phase 5. Delivery Report, Commit Boundary, and Hardening

- [ ] Leave all changes as an uncommitted diff until the user authorizes committing, pushing, or restarting services. Never stage unrelated pre-existing modifications into the sync commit unless explicitly instructed. After pushing, verify local `HEAD` matches remote.
- [ ] Separate pre-existing baseline failures from regressions introduced by the merge. Do not silently modify unrelated failing files outside sync scope, and report any baseline issues explicitly.
- [ ] Include four concrete items in the sync report:
  1. Upstream version, commit span, conflict count, and current commit/push/restart status.
  2. Substantive functional changes grouped by impact (state plainly when upstream changes are metadata-only or version bumps).
  3. Companion plugin results across all three lists (breaking adaptations, native simplifications, retirements) plus third-party plugin compatibility status.
  4. Verified, inferred, and unverified boundaries.
- [ ] Whenever a sync exposes a new recurring hazard or fork boundary, record it in `AGENTS.md`, update `FORK_UPSTREAM_SYNC.md`, or encode the check in a runnable script under `scripts/`.
