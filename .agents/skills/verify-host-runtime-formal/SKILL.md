---
name: verify-host-runtime-formal
description: Formally verify host runtime and Cloud Hub/dshd async concurrency lifecycles in deepseek-harness with TLA+ (TLC 2.19) and SHA-256 drift checks. Use whenever editing authentication-session login/TOTP/SessionPeers, agent-loop turn/cancel/maintenance/teardown, session-controller idle reaper/resume, session-persistence-jsonl buffered writes/flock lease/close, subagent tree settlement/disposal, host-preferences cross-tab PATCH sync, daemon pairing/epoch handover, or ephemeral cloud sandbox lifecycle, or after merging upstream changes into those files.
---

# Verify Host Runtime Lifecycles (Formal)

Model-check async interleavings across six implemented host runtime subsystems plus two Phase-0 design-stage Cloud Hub / `dshd` models in `deepseek-harness` with TLA+ (`TLC Version 2.19`), keeping implemented models synchronized with source via 64-character lowercase SHA-256 digests in [spec/manifest.json](spec/manifest.json) (`models`) and tracking pre-implementation specifications under `pendingModels` until their runtime modules land.

Repository rule: track source drift strictly through [spec/manifest.json](spec/manifest.json) and [scripts/check-formal-drift.ts](../../../scripts/check-formal-drift.ts). Keep 7-to-40-character Git commit hashes and personal absolute paths out of `.tla`, `.cfg`, `.view.mjs`, `manifest.json`, and this document so `pnpm run verify-repository-references` and `pnpm run verify-md-links` stay green.

## 1. Check drift before and after edits

Run the drift checker whenever editing a covered file or after completing an upstream merge ([FORK_UPSTREAM_SYNC.md](../../../FORK_UPSTREAM_SYNC.md)):

```bash
pnpm run check:formal-drift
pnpm run check:formal-drift -- --strict
pnpm run check:formal-drift -- --model AuthSessionLifecycle --strict
pnpm run check:formal-drift -- --json
```

Default mode prints warnings (`DRIFT`, `MISSING_SOURCE`, `MISSING_SPEC`) and exits `0`, while rejecting malformed non-64-hex digests (`INVALID_DIGEST`) with exit `1`. Pass `--strict` before release sign-off, upstream-sync completion, or closing a refactor touching covered files so any drift or missing spec blocks with exit `1`.

## 2. Run TLC 2.19

Non-login subshells on macOS omit `mise` shims from `PATH`, so bare `java` invokes the macOS stub error. Resolve the `mise`-managed Temurin 25 runtime and `tla2tools.jar` explicitly:

```bash
JAVA="$(mise where java 2>/dev/null || echo ~/.local/share/mise/installs/java/temurin-25.0.5.1+2.0.LTS)/bin/java"
TLA_JAR="$(mise where http:tla2tools 2>/dev/null || echo ~/.local/share/mise/installs/http-tla2tools/1.7.4)/tla2tools.jar"

# Run one model
MODEL="AuthSessionLifecycle"
"$JAVA" -XX:+UseParallelGC -cp "$TLA_JAR" tlc2.TLC \
  -workers auto -cleanup -metadir "/tmp/tlc-${MODEL}" \
  -config ".agents/skills/verify-host-runtime-formal/spec/${MODEL}.cfg" \
  ".agents/skills/verify-host-runtime-formal/spec/${MODEL}.tla"

# Run all eight models (six implemented + two Phase-0 design-stage)
for model in \
  AuthSessionLifecycle \
  AgentLoopLifecycle \
  SessionControllerReaper \
  JsonlPersistenceLeaseAndClose \
  SubagentTreeLifecycle \
  HostPreferencesSync \
  DaemonPairingAndEpochHandover \
  EphemeralSandboxLifecycle; do
  "$JAVA" -XX:+UseParallelGC -cp "$TLA_JAR" tlc2.TLC \
    -workers auto -cleanup -metadir "/tmp/tlc-${model}" \
    -config ".agents/skills/verify-host-runtime-formal/spec/${model}.cfg" \
    ".agents/skills/verify-host-runtime-formal/spec/${model}.tla"
done
```

For visual statechart inspection, run `/statechart` against any `.agents/skills/verify-host-runtime-formal/spec/<Model>.{tla,cfg,view.mjs}` triplet with `--out /tmp/verify-<Model>` outside the repository and inspect `report.md` and `chart.mmd`. Keep `.cfg` alongside `.tla` (TLC fails with `ConfigFileException` when `-config` points outside the `.tla` directory).

Default `.cfg` files enforce every safety invariant and liveness property unweakened; all eight models (six implemented + two Phase-0 design-stage) pass TLC 2.19 with zero violations. When diagnosing a newly introduced regression, run TLC against a scratch `.cfg` in `/tmp/` only if you need the full state graph of the remaining passing invariants before fixing the violation.

Completion criterion for verification: every touched model finishes TLC 2.19 against its default `.cfg` with zero violations (or every newly found violation is classified via step 3 below).

## 3. Classify violations: real bug vs modeling error

Model every action and `await` split faithfully from the current unmodified source code. Whenever TLC reports an invariant or temporal violation:

1. Extract the shortest counterexample trace and map every step to its exact file and line range in `packages/`.
2. Write a minimal reproduction script outside the repository in `/tmp/formal-replay-<Model>/` using `tsx` or Node to drive the unmodified real module with deterministic pause hooks, fake sockets/stores, or controlled timers at those exact `await` boundaries.
3. **If the real module reproduces the broken state:** classify it as `CONFIRMED_PROD_BUG`. Preserve the failing invariant intact, record the shortest trace, source lines, replay script path, and observed failure output, and file or execute a dedicated product-code fix before re-verifying. Never weaken an invariant to force TLC green.
4. **If the real module blocks a transition the model allowed:** classify it as a modeling error, add the real source guard to the `.tla` action with its source reference, and re-run TLC.

## 4. Run mutation refutation

For every invariant that passes TLC, confirm it can catch a real regression rather than passing vacuously:

1. Copy the model to `/tmp/tlc-mutants-<Model>/` and introduce one targeted single-guard deletion per invariant (for example removing `keyVersion` verification, `activeReaps` waiting, or TOTP step consumption).
2. Run TLC 2.19 against the mutant and confirm it fails on the expected invariant with a concrete counterexample trace.
3. Delete the scratch mutant directory after recording the mutation check result.

## 5. Update models and refresh manifest after code changes

1. Run `pnpm run check:formal-drift` to identify every model whose `coveredFiles` changed.
2. Inspect the diffs for those files and update matching actions, guards, `await` splits, and labels in `.agents/skills/verify-host-runtime-formal/spec/<Model>.{tla,cfg,view.mjs}`.
3. Re-run TLC 2.19 (step 2) and mutation refutation (step 4) for every updated model.
4. Refresh the SHA-256 digests for verified models and confirm strict pass:

```bash
pnpm run check:formal-drift -- --update-manifest --model <Model>
pnpm run check:formal-drift -- --strict
```

Completion criterion: `pnpm run check:formal-drift -- --strict` exits `0`, and the baseline table below reflects the latest TLC state counts and mutation checks.

## Coverage matrix

All model files live under `.agents/skills/verify-host-runtime-formal/spec/<Model>.{tla,cfg}` (with optional `.view.mjs`). Exact covered file paths and SHA-256 digests for implemented models (`models`) and pre-implementation specs (`pendingModels`) are owned by [spec/manifest.json](spec/manifest.json).

| Model | Covered source files | Core safety and liveness invariants | User harm if broken |
| --- | --- | --- | --- |
| `AuthSessionLifecycle` | `packages/host/authentication-session/src/{index,session-peers,rate-limiter,credentials-store,session-store}.ts` | `SingleUseTotpChallenge`, `NoSessionAfterPasswordChangeFromOldAuth`, `RevokedSessionHasNoLivePeerOrSocket`, `PeerIdentityMatchesStore`, `RecoveryCodeAtMostOnce`, `EventuallyRevokedPeersClosed` | Concurrent TOTP replay mints duplicate sessions; old password login or pre-reset challenge mints sessions after password change or revoke-all; revoked peer keeps live WebSocket sockets or corrupts replacement peer entries. |
| `AgentLoopLifecycle` | `packages/core/agent-loop/src/{agent,index,inbox}.ts` | `TypeOK`, `AtMostOneActiveDriver`, `TurnStartEndBalanced`, `NoResourceReleaseWhileRunning`, `NoStrandedWakingInput`, `NoTurnStartAfterDisposed`, `NoAbortErasedByTurnContinue` | Sync `turn/end` cancel gets overwritten and spawns an unwanted turn; `turn/end` disposal leaves an uncancellable turn running and hangs `handle.dispose()`; teardown closes session storage while a turn still runs. |
| `SessionControllerReaper` | `packages/api/session-controller/src/{agent,commands}.ts`, `packages/core/agent-loop/src/agent.ts` | `TypeOK`, `ManagedEntriesAreLive`, `DisposedControllerClean`, `NeverReapRunningOrPinnedOrNextTurn`, `NeverReapMaintainedAgent`, `NeverReapQueuedNextStep`, `NoConcurrentReapAndResume`, `ResolveNeverReturnsReapingAgent` | Idle overflow reaper disposes an agent running compaction/maintenance or carrying queued `next-step` messages; `resolveAgent` returns an unpinned agent that gets reaped before admission; concurrent reap and resume collide on the session writer lock. |
| `JsonlPersistenceLeaseAndClose` | `packages/session/session-persistence-jsonl/src/{storage,index,lease}.ts` | `TypeOK`, `DurableSeqAndTornRepairSafe`, `CleanCloseDropsNoAcceptedEvent`, `OpenMaterializedExcludesExt`, `NoDiskWriteWithoutHeldKernelLease`, `NoWriteOrTimerAfterCloseRelease`, `ClosedHandleHoldsNoKernelLease` | Late `batchTimer` firing after `close()` writes without holding the kernel flock lease or leaks an orphaned flock lock permanently (`SessionAlreadyOwnedError`); transient I/O error or torn tail breaks sequence contiguity. |
| `SubagentTreeLifecycle` | `packages/subagent/subagent/src/{manager,activation}.ts`, `packages/subagent/tool-subagent-control/src/wait-agent.ts` | `PoolCapacityExact`, `SingleResidentPerChildId`, `ConsistentTerminalOutcome`, `NoDuplicateOrLostCompletionNotification`, `ChildIdleLockHeldThroughDisposal`, `NoIdleInboxParkingAfterTerminalFailure`, `DeliverToMemberTerminatesOrRejects` | `subagent/end`, parent notification, and `activation.result` disagree on `stopReason`; transient maintenance lock release exposes a disposing child to out-of-lock callers; slot capacity leaks or terminal error/blocked subagent stalls settlement. |
| `HostPreferencesSync` | `packages/client/store/src/client/host-preferences.ts`, `packages/host/client-preferences/src/index.ts` | `QuiescentHostMatchesLatestTabs`, `NoStaleRetryOverwrite`, `NoLostWriteOnPagehide`, `PendingCleanupEventuallyFlushed` | Out-of-order cross-tab `PATCH` rolls host preferences back while both tabs display newer values; crossing `BroadcastChannel` updates cancel both tabs' `pendingSet` into permanent 3-way divergence; `pagehide` during `flushing` drops dirty updates. |
| `DaemonPairingAndEpochHandover` *(Phase-0 design-stage)* | Planned: `packages/daemon-protocol/src/{pairing,transport}.ts`, `apps/dshd/src/{pairing,carrier}.ts`, `packages/host/daemon-registry/src/registry.ts` | `TypeOK`, `SingleActiveCarrierEpoch`, `PairingTokenSingleUse`, `ClaimMacNoRaceSteal`, `KeyPinMismatchFailClosed`, `MakeBeforeBreakNoReorder`, `GracefulShutdownFence`, `EventuallyShutdownTerminates` | Concurrent `claimMac` racer steals a pairing token or skips SAS confirmation; forged signature or Noise/Ed25519 key-pin mismatch activates a carrier; Make-Before-Break WSS <-> Tailscale handover drops or reorders frames or lets a late old-carrier close nuke the new epoch; stale carrier bypasses the 1000ms graceful shutdown fence. |
| `EphemeralSandboxLifecycle` *(Phase-0 design-stage)* | Planned: `packages/daemon-protocol/src/sandbox.ts`, `apps/dshd/src/sandbox-lifecycle.ts`, `packages/host/daemon-registry/src/sandbox-lifecycle.ts` | `TypeOK`, `DestroyEpochMonotonicFence`, `ArchiveBeforeDestroy`, `CredentialsRevokedOnDestroy`, `NoTokenReuseAfterDestroy`, `ArchivedVmDestroyed`, `NoOrphanedBillingVm` | Delayed `DSH_JOIN_TOKEN` enrollment races past TTL/owner destroy and resurrects a torn-down sandbox; VM destroy runs before patch archive or before step-scoped external credential leases are revoked; failed or stalled teardown leaves an orphaned billing cloud VM. |

## Baseline verification status (TLC 2.19 / Temurin 25)

Full state-graph counts below are verified with Temurin `25.0.5.1` LTS + `TLC Version 2.19` against each model's full unweakened default `.cfg` (all 54 invariants and liveness properties across 6 implemented + 2 Phase-0 design-stage models pass with zero violations; all 16 confirmed host bugs are fixed and 1 dead-code branch is removed).

| Model | States generated | Distinct states | Depth | Passing invariants / properties | Open findings |
| --- | ---: | ---: | ---: | --- | --- |
| `AuthSessionLifecycle` | 27,865 | 8,928 | 18 | 6/6 (`SingleUseTotpChallenge`, `NoSessionAfterPasswordChangeFromOldAuth`, `RevokedSessionHasNoLivePeerOrSocket`, `PeerIdentityMatchesStore`, `RecoveryCodeAtMostOnce`, `EventuallyRevokedPeersClosed`) | 0 (fixed `1A`, `1B`, `1C`, `1D`) |
| `AgentLoopLifecycle` | 1,854 | 585 | 14 | 7/7 (`TypeOK`, `AtMostOneActiveDriver`, `TurnStartEndBalanced`, `NoResourceReleaseWhileRunning`, `NoStrandedWakingInput`, `NoTurnStartAfterDisposed`, `NoAbortErasedByTurnContinue`) | 0 (fixed `AL-1`, `AL-2`) |
| `SessionControllerReaper` | 35,726 | 6,288 | 20 | 8/8 (`TypeOK`, `ManagedEntriesAreLive`, `DisposedControllerClean`, `NeverReapRunningOrPinnedOrNextTurn`, `NeverReapMaintainedAgent`, `NeverReapQueuedNextStep`, `NoConcurrentReapAndResume`, `ResolveNeverReturnsReapingAgent`) | 0 (fixed `SC-1`, `SC-2`, `SC-3`) |
| `JsonlPersistenceLeaseAndClose` | 768 | 430 | 14 | 7/7 (`TypeOK`, `DurableSeqAndTornRepairSafe`, `CleanCloseDropsNoAcceptedEvent`, `OpenMaterializedExcludesExt`, `NoDiskWriteWithoutHeldKernelLease`, `NoWriteOrTimerAfterCloseRelease`, `ClosedHandleHoldsNoKernelLease`) | 0 (fixed `JL-1`, `JL-2`) |
| `SubagentTreeLifecycle` | 1,948 | 1,098 | 17 | 7/7 (`PoolCapacityExact`, `SingleResidentPerChildId`, `ConsistentTerminalOutcome`, `NoDuplicateOrLostCompletionNotification`, `ChildIdleLockHeldThroughDisposal`, `NoIdleInboxParkingAfterTerminalFailure`, `DeliverToMemberTerminatesOrRejects`) | 0 (fixed `5A`, `5B`) |
| `HostPreferencesSync` | 13,438 | 5,328 | 18 | 4/4 (`QuiescentHostMatchesLatestTabs`, `NoStaleRetryOverwrite`, `NoLostWriteOnPagehide`, `PendingCleanupEventuallyFlushed`) | 0 (fixed `6A-1`, `6A-2`, `6C`; removed `6B`) |
| `DaemonPairingAndEpochHandover` *(design-stage)* | 154,722 | 40,722 | 27 | 8/8 (`TypeOK`, `SingleActiveCarrierEpoch`, `PairingTokenSingleUse`, `ClaimMacNoRaceSteal`, `KeyPinMismatchFailClosed`, `MakeBeforeBreakNoReorder`, `GracefulShutdownFence`, `EventuallyShutdownTerminates`) | 0 (Phase-0 pre-implementation spec) |
| `EphemeralSandboxLifecycle` *(design-stage)* | 1,384 | 694 | 16 | 7/7 (`TypeOK`, `DestroyEpochMonotonicFence`, `ArchiveBeforeDestroy`, `CredentialsRevokedOnDestroy`, `NoTokenReuseAfterDestroy`, `ArchivedVmDestroyed`, `NoOrphanedBillingVm`) | 0 (Phase-0 pre-implementation spec) |
| **Total (8 models)** | **237,705** | **64,073** | **14–27** | **54/54 passing** (43 domain safety + 5 `TypeOK` + 6 liveness) | **0 open (16/16 host bugs fixed + 1/1 dead code removed)** |

Mutation refutation summary: initial baseline verification killed 23/23 targeted single-guard mutants across the six implemented host models; post-fix guard verification killed an additional 32/32 mutants on their expected invariants (`AuthSessionLifecycle` 4/4 fix-guard mutants, `HostPreferencesSync` 4/4, `AgentLoopLifecycle` 6/6, `SessionControllerReaper` 8/8, and `JsonlPersistenceLeaseAndClose` + `SubagentTreeLifecycle` 10/10); Phase-0 design-stage verification killed 11/11 single-guard mutants (`DaemonPairingAndEpochHandover` 6/6 and `EphemeralSandboxLifecycle` 5/5).

## Resolved findings by ownership (0 open; 16 bugs fixed + 1 dead code removed)

All 16 `CONFIRMED_PROD_BUG` findings were fixed and verified against real-module replays and full unweakened `.cfg` TLC 2.19 runs, and the 1 `STATIC_DEAD_CODE` branch was removed. Preserve these guards when editing covered files or merging upstream updates via [FORK_UPSTREAM_SYNC.md](../../../FORK_UPSTREAM_SYNC.md).

### Fork-owned fixes (10 bugs fixed + 1 dead code removed)

| ID | Severity | Model & enforced invariant | Source files & ownership | Implemented fix |
| --- | :---: | --- | --- | --- |
| `1A` | P0 | `AuthSessionLifecycle` / `SingleUseTotpChallenge` | `packages/host/authentication-session/src/index.ts`, `rate-limiter.ts` (Fork `[A]`) | `TotpFlowStore.beginChallengeVerification()` exclusively claims a challenge during async 2FA checks (releasing via `endChallengeVerification()` on failure), and `consumeChallenge()` atomically verifies and deletes the entry returning boolean before session minting. |
| `1B` | P0 | `AuthSessionLifecycle` / `NoSessionAfterPasswordChangeFromOldAuth` | `packages/host/authentication-session/src/index.ts`, `rate-limiter.ts` (Fork `[A]`) | `/api/auth/password`, `/api/auth/sessions/revoke-all`, and `/api/auth/sessions/revoke-others` bump per-user `authEpoch` and call `totpFlows.clearChallengesForUser()`; `/auth/login/totp` re-checks `passwordChangedAt`, `authEpoch`, and atomic `consumeChallenge()` before creating a session. |
| `1C` | P0 | `AuthSessionLifecycle` / `NoSessionAfterPasswordChangeFromOldAuth` | `packages/host/authentication-session/src/index.ts`, `credentials-store.ts` (Fork `[A]`) | `CredentialsStore.upsertUser()` strictly increments `passwordChangedAt`, and `issueAuthenticatedResponse()` re-reads `credentials.getUser()` and verifies `passwordChangedAt` and `authEpoch` synchronously before `sessions.createSession()`. |
| `1D` | P0 | `AuthSessionLifecycle` / `RevokedSessionHasNoLivePeerOrSocket` | `packages/host/authentication-session/src/index.ts`, `session-peers.ts` (Fork `[A]`; interacts with `packages/host/webserver/src/index.ts`) | `SessionPeers` tracks minted scopes in `ownedPeers` (`isSessionPeer()`), `sessionForPeer()` rejects closing/aborted peers, and the `webserver/upgrade` hook destroys the socket and returns without calling `next()` whenever a session-owned peer is revoked, aborted, missing in SQLite, or fails `attachSocket()`. |
| `SC-1` | P1 | `SessionControllerReaper` / `NeverReapMaintainedAgent` | `packages/api/session-controller/src/agent.ts`, `packages/core/agent-loop/src/agent.ts` (Fork reaper `[M]`) | `ReactLoopAgent.maintaining` exposes active `phase.kind === 'maintenance'`, and `ApiSessionAgentController.canReap()` refuses to reap any agent currently in maintenance. |
| `SC-2` | P1 | `SessionControllerReaper` / `NeverReapQueuedNextStep` | `packages/api/session-controller/src/agent.ts` (Fork reaper `[M]`) | `canReap()` and `hasActiveSubagentDescendant()` check both `inbox.nextTurn` and `inbox.nextStep` so queued `inject()` work prevents idle/overflow eviction. |
| `SC-3` | P1 | `SessionControllerReaper` / `ResolveNeverReturnsReapingAgent` | `packages/api/session-controller/src/agent.ts`, `commands.ts` (Fork reaper/pin `[M]`) | `ApiSessionAgentController.withResolvedAgent()` holds an admission pin across agent resolution and callback execution (used by `SessionCommandController`), and direct `resolveAgent()` callers are protected across promise-resolution microtasks before entering `pinAdmission()`. |
| `6A-1` | P2 | `HostPreferencesSync` / `QuiescentHostMatchesLatestTabs` | `packages/client/store/src/client/host-preferences.ts`, `packages/host/client-preferences/src/index.ts` (Fork `[A]`) | Client mutations attach monotonic totally-ordered write stamps `{ ts, seq, tabId }` in PATCH `stamps`; `/api/client-prefs` compares per-key stamps under `writeChain` and skips stale mutations (`<= storedStamp`), preventing delayed PATCH rollbacks. |
| `6A-2` | P2 | `HostPreferencesSync` / `QuiescentHostMatchesLatestTabs` | `packages/client/store/src/client/host-preferences.ts` (Fork `[A]`) | `BroadcastChannel` updates include per-key `stamps`; `applyIncomingBroadcast()` compares incoming stamps against local `keyStamps` and ignores stale or unstamped broadcasts without deleting locally queued `pendingSet`/`pendingRemove`/`pendingCleanup`. |
| `6C` | P2 | `HostPreferencesSync` / `NoLostWriteOnPagehide` | `packages/client/store/src/client/host-preferences.ts` (Fork `[A]`) | `flushPending(state, 'unload')` tracks `inFlightFlushes` and bypasses the single-flight guard to immediately drain pending batches and dispatch `keepalive` PATCH requests on `pagehide` even while a normal flush is in flight. |
| `6B` | P3 (`STATIC_DEAD_CODE`) | `HostPreferencesSync` / `PendingCleanupEventuallyFlushed` | `packages/client/store/src/client/host-preferences.ts` (Fork `[A]`) | Removed the unreachable cleanup-only branch in `takeBatch()`; `requeueBatch()` structurally preserves `pendingCleanup <= pendingSet U pendingRemove`. |

### Upstream-owned local patches (6 bugs fixed)

These minimal patches target upstream-owned regions; keep them tracked against upstream during syncs in [FORK_UPSTREAM_SYNC.md](../../../FORK_UPSTREAM_SYNC.md) and drop each local hunk once upstream lands an equivalent fix.

| ID | Severity | Model & enforced invariant | Source files & ownership | Implemented fix |
| --- | :---: | --- | --- | --- |
| `JL-1` | P0 | `JsonlPersistenceLeaseAndClose` / `NoWriteOrTimerAfterCloseRelease` & `NoDiskWriteWithoutHeldKernelLease` | `packages/session/session-persistence-jsonl/src/storage.ts` (Upstream region) | `close()` sets `liveClosed = true`, clears `batchTimer` immediately after exiting its drain loop (covering drain failures), and clears `this.lease` before `lease.release()`; `enqueueLive()` stops arming `batchTimer` once `closing` starts and ignores calls after `liveClosed`, while `drainBuffered()` guards on `isLiveClosed()`. |
| `JL-2` | P0 | `JsonlPersistenceLeaseAndClose` / `ClosedHandleHoldsNoKernelLease` | `packages/session/session-persistence-jsonl/src/storage.ts` (Upstream region) | `ensureLease()` rejects when `isLiveClosed()` and immediately releases any newly acquired kernel lease if `liveClosed` flips across `await acquireWriteLease()`, preventing orphaned POSIX flock leaks on unmaterialized handles. |
| `AL-1` | P1 | `AgentLoopLifecycle` / `NoAbortErasedByTurnContinue` | `packages/core/agent-loop/src/agent.ts` (Upstream region) | `turn()` checks `signal.aborted` before replacing `phase.abort` after `turn/end`, so a synchronous `cancel({ keepInbox: true })` exits cleanly through `kick()` (preserving any post-cancel `wakeRequested` latch). |
| `AL-2` | P1 | `AgentLoopLifecycle` / `NoTurnStartAfterDisposed` | `packages/core/agent-loop/src/agent.ts` (Upstream region) | `turn()` checks `this.lifetimeSignal.aborted` both before `turn/start` and in the post-finally continuation check, so `turn/end` `handle.dispose()` exits to idle without opening a post-disposal turn even if `inbox.clear()` hits `Session.append` reentrancy. |
| `5A` | P1 | `SubagentTreeLifecycle` / `ConsistentTerminalOutcome` | `packages/subagent/subagent/src/manager.ts` (Upstream region) | `finishDisposal()` upgrades local `result.stopReason` to `'error'` whenever disposal `failure !== undefined` (regardless of inbox emptiness or prior `stopReason`), aligning `subagent/end`, parent `notifySettlement()`, and `activation.result`. |
| `5B` | P1 | `SubagentTreeLifecycle` / `ChildIdleLockHeldThroughDisposal` | `packages/subagent/subagent/src/manager.ts` (Upstream region) | `watchLocalSettlement()` and `selectWhileMaintained()` use `holdMaintenanceUntilDisposed()` to keep child `runMaintenance` held until `handle.dispose()` aborts the maintenance signal (or `close()` settles), blocking out-of-lock callers during disposal. |

## Scope, bounds, and omissions

- **`AuthSessionLifecycle`:** 1 user, 2 concurrent login flows (1 TOTP challenge, 2 distinct valid second-factor codes), 1 password change or revoke-all, up to 2 `LiveSessionEntry` generations on 1 `publicId`, and 1 concurrent WebSocket upgrade; omits multi-user rate-limiter LRU eviction and scrypt CPU timing.
- **`AgentLoopLifecycle`:** 1 agent, `MaxSends = 2` (`followup`/`steer`/`inject`), `MaxMaint = 1`, `MaxCancels = 1` (including synchronous `turn/end` re-entry), and 1 `dispose`; omits multi-tool parallel batch interiors, LLM token streaming chunks, and synchronous `agent/inbox/inserted` cancel re-entry (note `Session.append` forbids re-entrant `send()` inside `session/event`).
- **`SessionControllerReaper`:** 2 sessions (`s1`, `s2`) with `MaxIdleAgents = 1` and `MaxReaps = 1`, covering `resolve`, `withResolvedAgent`, `enterMaintenance`, `enqueue(nextTurn|nextStep)`, `pinAdmission`, `reapTimer`, `trackNewSession`, and controller `dispose`; omits blank-session metadata hydration beyond resume/create locking.
- **`JsonlPersistenceLeaseAndClose`:** 1 session across 3 initial states (unmaterialized `create()`, clean materialized `open()`, and materialized `open()` with pending torn-tail repair), 1 active writer handle (`enqueueLive`, `append`, `flush`, `close`, `batchTimerFire`), 1 competing writer (`ext`), `MaxEvents = 2`, `MaxIoFailures = 1`; omits JSONL format version upgrades and multi-generation compaction reads.
- **`SubagentTreeLifecycle`:** 1 parent and 1 child (`CAPACITY = 1`, up to 2 epochs for cold restore), covering `watchLocalSettlement`, `deliverToMember`, `interrupt`/`disposeScoped`, normal/error/blocked turn ends (verifying fork's `hasLocalTerminalFailure` fix), and `handle.dispose()` success/failure; omits external ACP/OAR subprocess transport internals.
- **`HostPreferencesSync`:** 1 preference key `k`, values `{v1, v2, deleted}`, 2 browser tabs exchanging write-stamped `{ ts, seq, tabId }` updates over async `BroadcastChannel`, up to 2 writes on Tab A and 1 write on Tab B, `MAX_RETRY = 1` for out-of-order or 5xx network responses, and 1 `pagehide` concurrent-flush `keepalive` drain; omits multi-key batching and cookie/localStorage hydration layout.
- **`DaemonPairingAndEpochHandover`:** 2 concurrent candidate daemons (`d1`, `d2`) across both `persistent` (30m, dual-side SAS gate) and `ephemeral` (5m, zero-touch) one-time tokens, offline Ed25519 signature gate, `claimMac` anti-race preemption, SHA-256 `credentialVerifier` storage only, 2 carriers (`hub_wss` <-> `tailscale_direct`), `MaxEpoch = 3`, `MaxFrames = 2`, revocation (`4403`), and the `1000ms` graceful shutdown fence (`1001`/`503`); omits RTT rolling-window arithmetic and wake-drift jitter distribution.
- **`EphemeralSandboxLifecycle`:** 1 ephemeral cloud sandbox `MachineNode` (`booting -> enrolled -> active -> idle_sleeping -> archiving -> destroying -> archived`), 5m single-use `DSH_JOIN_TOKEN` with env scrub, monotonic `destroyEpoch` fencing, `MaxWakes = 1`, `MaxLeases = 1` (memory-only step-scoped external credential leases revoked before destroy), `MaxLateJoins = 2`, `MaxDestroyRetries = 1`, and archive-before-destroy patch barrier; omits cloud-provider-specific HTTP retry backoff curves and multi-sandbox quota scheduling.
