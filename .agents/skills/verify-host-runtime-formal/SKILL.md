---
name: verify-host-runtime-formal
description: Formally verify host runtime async concurrency lifecycles in deepseek-harness with TLA+ (TLC 2.19) and SHA-256 drift checks. Use whenever editing authentication-session login/TOTP/SessionPeers, agent-loop turn/cancel/maintenance/teardown, session-controller idle reaper/resume, session-persistence-jsonl buffered writes/flock lease/close, subagent tree settlement/disposal, or host-preferences cross-tab PATCH sync, or after merging upstream changes into those files.
---

# Verify Host Runtime Lifecycles (Formal)

Model-check async interleavings across six stateful subsystems in `deepseek-harness` with TLA+ (`TLC Version 2.19`) and keep every model synchronized with source via 64-character lowercase SHA-256 digests in [spec/manifest.json](spec/manifest.json).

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

# Run all six models
for model in \
  AuthSessionLifecycle \
  AgentLoopLifecycle \
  SessionControllerReaper \
  JsonlPersistenceLeaseAndClose \
  SubagentTreeLifecycle \
  HostPreferencesSync; do
  "$JAVA" -XX:+UseParallelGC -cp "$TLA_JAR" tlc2.TLC \
    -workers auto -cleanup -metadir "/tmp/tlc-${model}" \
    -config ".agents/skills/verify-host-runtime-formal/spec/${model}.cfg" \
    ".agents/skills/verify-host-runtime-formal/spec/${model}.tla"
done
```

For visual statechart inspection, run `/statechart` against any `.agents/skills/verify-host-runtime-formal/spec/<Model>.{tla,cfg,view.mjs}` triplet with `--out /tmp/verify-<Model>` outside the repository and inspect `report.md` and `chart.mmd`. Keep `.cfg` alongside `.tla` (TLC fails with `ConfigFileException` when `-config` points outside the `.tla` directory).

Default `.cfg` files intentionally retain every `CONFIRMED_PROD_BUG` invariant unweakened, so TLC stops on the first unfixed violation; to inspect the full state graph of passing invariants before bugs are fixed, run TLC against a scratch `.cfg` in `/tmp/` containing only the passing subset.

Completion criterion for verification: every touched model finishes TLC with zero unexpected violations (or every violation is explicitly classified via step 3 below).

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

All model files live under `.agents/skills/verify-host-runtime-formal/spec/<Model>.{tla,cfg,view.mjs}`. Exact covered file paths and SHA-256 digests are owned by [spec/manifest.json](spec/manifest.json).

| Model | Covered source files | Core safety and liveness invariants | User harm if broken |
| --- | --- | --- | --- |
| `AuthSessionLifecycle` | `packages/host/authentication-session/src/{index,session-peers,rate-limiter,credentials-store,session-store}.ts` | `SingleUseTotpChallenge`, `NoSessionAfterPasswordChangeFromOldAuth`, `RevokedSessionHasNoLivePeerOrSocket`, `PeerIdentityMatchesStore`, `RecoveryCodeAtMostOnce`, `EventuallyRevokedPeersClosed` | Concurrent TOTP replay mints duplicate sessions; old password login or pre-reset challenge mints sessions after password change or revoke-all; revoked peer keeps live WebSocket sockets or corrupts replacement peer entries. |
| `AgentLoopLifecycle` | `packages/core/agent-loop/src/{agent,index,inbox}.ts` | `TypeOK`, `AtMostOneActiveDriver`, `TurnStartEndBalanced`, `NoResourceReleaseWhileRunning`, `NoStrandedWakingInput`, `NoTurnStartAfterDisposed`, `NoAbortErasedByTurnContinue` | Sync `turn/end` cancel gets overwritten and spawns an unwanted turn; `turn/end` disposal leaves an uncancellable turn running and hangs `handle.dispose()`; teardown closes session storage while a turn still runs. |
| `SessionControllerReaper` | `packages/api/session-controller/src/{agent,commands}.ts`, `packages/core/agent-loop/src/agent.ts` | `TypeOK`, `ManagedEntriesAreLive`, `DisposedControllerClean`, `NeverReapRunningOrPinnedOrNextTurn`, `NeverReapMaintainedAgent`, `NeverReapQueuedNextStep`, `NoConcurrentReapAndResume`, `ResolveNeverReturnsReapingAgent` | Idle overflow reaper disposes an agent running compaction/maintenance or carrying queued `next-step` messages; `resolveAgent` returns an unpinned agent that gets reaped before admission; concurrent reap and resume collide on the session writer lock. |
| `JsonlPersistenceLeaseAndClose` | `packages/session/session-persistence-jsonl/src/{storage,index,lease}.ts` | `TypeOK`, `DurableSeqAndTornRepairSafe`, `CleanCloseDropsNoAcceptedEvent`, `OpenMaterializedExcludesExt`, `NoDiskWriteWithoutHeldKernelLease`, `NoWriteOrTimerAfterCloseRelease`, `ClosedHandleHoldsNoKernelLease` | Late `batchTimer` firing after `close()` writes without holding the kernel flock lease or leaks an orphaned flock lock permanently (`SessionAlreadyOwnedError`); transient I/O error or torn tail breaks sequence contiguity. |
| `SubagentTreeLifecycle` | `packages/subagent/subagent/src/{manager,activation}.ts`, `packages/subagent/tool-subagent-control/src/wait-agent.ts` | `PoolCapacityExact`, `SingleResidentPerChildId`, `ConsistentTerminalOutcome`, `NoDuplicateOrLostCompletionNotification`, `ChildIdleLockHeldThroughDisposal`, `NoIdleInboxParkingAfterTerminalFailure`, `DeliverToMemberTerminatesOrRejects` | `subagent/end`, parent notification, and `activation.result` disagree on `stopReason`; transient maintenance lock release exposes a disposing child to out-of-lock callers; slot capacity leaks or terminal error/blocked subagent stalls settlement. |
| `HostPreferencesSync` | `packages/client/store/src/client/host-preferences.ts`, `packages/host/client-preferences/src/index.ts` | `QuiescentHostMatchesLatestTabs`, `NoStaleRetryOverwrite`, `NoLostWriteOnPagehide`, `PendingCleanupEventuallyFlushed` | Out-of-order cross-tab `PATCH` rolls host preferences back while both tabs display newer values; crossing `BroadcastChannel` updates cancel both tabs' `pendingSet` into permanent 3-way divergence; `pagehide` during `flushing` drops dirty updates. |

## Baseline verification status (TLC 2.19 / Temurin 25)

Full state-graph counts below are verified with Temurin `25.0.5.1` LTS + `TLC Version 2.19` over each model's passing-invariant subset (default `.cfg` files preserve all failing invariants unweakened). All 23 targeted single-guard mutation tests failed on their expected invariants (23/23 killed, 100%).

| Model | States generated | Distinct states | Depth | Mutation refutation | Passing invariants / properties | Unfixed confirmed findings |
| --- | ---: | ---: | ---: | :---: | --- | --- |
| `AuthSessionLifecycle` | 44,641 | 13,523 | 20 | 3/3 (100%) | `PeerIdentityMatchesStore`, `RecoveryCodeAtMostOnce`, `EventuallyRevokedPeersClosed` | 4 `CONFIRMED_PROD_BUG` (`1A`, `1B`, `1C`, `1D`) |
| `AgentLoopLifecycle` | 2,010 | 685 | 17 | 4/4 (100%) | `TypeOK`, `AtMostOneActiveDriver`, `TurnStartEndBalanced`, `NoResourceReleaseWhileRunning`, `NoStrandedWakingInput` | 2 `CONFIRMED_PROD_BUG` (`AL-1`, `AL-2`); fix-preview green (1,865 / 589 / d=13) |
| `SessionControllerReaper` | 249,103 | 44,934 | 23 | 6/6 (100%) | `TypeOK`, `ManagedEntriesAreLive`, `DisposedControllerClean`, `NeverReapRunningOrPinnedOrNextTurn`, `NoConcurrentReapAndResume` | 3 `CONFIRMED_PROD_BUG` (`SC-1`, `SC-2`, `SC-3`); fix-preview green (35,726 / 6,288) |
| `JsonlPersistenceLeaseAndClose` | 2,149 | 1,018 | 17 | 3/3 (100%) | `TypeOK`, `DurableSeqAndTornRepairSafe`, `CleanCloseDropsNoAcceptedEvent`, `OpenMaterializedExcludesExt` | 2 `CONFIRMED_PROD_BUG` (`JL-1`, `JL-2`); fix-preview green (840 / 475 / d=14) |
| `SubagentTreeLifecycle` | 2,574 | 1,421 | 18 | 5/5 (100%) | `PoolCapacityExact`, `SingleResidentPerChildId`, `NoDuplicateOrLostCompletionNotification`, `NoIdleInboxParkingAfterTerminalFailure` (verifies fork fix), `DeliverToMemberTerminatesOrRejects` | 2 `CONFIRMED_PROD_BUG` (`5A`, `5B`) |
| `HostPreferencesSync` | 14,642 | 5,646 | 17 | 2/2 (100%) | `NoStaleRetryOverwrite` (verifies `keyVersion` guard), `PendingCleanupEventuallyFlushed` | 3 `CONFIRMED_PROD_BUG` (`6A-1`, `6A-2`, `6C`) + 1 `STATIC_DEAD_CODE` (`6B`) |
| **Total (6 models)** | **315,119** | **67,227** | **17–23** | **23/23 (100%)** | 24 passing invariants/properties (21 safety/liveness + 3 `TypeOK`) | **16 `CONFIRMED_PROD_BUG` + 1 `STATIC_DEAD_CODE`** |

Mutation refutation summary: Phase 2A killed 13/13 mutants across `AgentLoopLifecycle` (4/4), `SessionControllerReaper` (6/6), and `JsonlPersistenceLeaseAndClose` (3/3); Phase 2B killed 10/10 mutants across `AuthSessionLifecycle` (`M1_PeerIdentity_BlindDeleteOnTeardown`, `M2_RecoveryCode_DropFileLock`, `M3_RevokedPeers_DropCloseTimeout`), `SubagentTreeLifecycle` (`M4_PoolCapacity_ForgetReleaseSlot`, `M5_SingleResident_SkipDisposedCleanup`, `M6_ParentNotice_DuplicateNotify`, `M7_NoIdleParking_RevertForkTerminalFailureFix`, `M8_DeliverLoop_StuckOnWaitClosing`), and `HostPreferencesSync` (`M9_StaleRetry_DropKeyVersionGuard`, `M10_PendingCleanup_SkipMarkMigrated`).

## Confirmed findings by ownership and severity (16 bugs + 1 dead code)

Every `CONFIRMED_PROD_BUG` below was reproduced against unmodified source modules under `/tmp/formal-replay-<Model>/`. Ownership is audited against `upstream/master..HEAD` so follow-up fixes separate fork-owned remediations from upstream core patches.

### Fork-owned findings (10 `CONFIRMED_PROD_BUG` + 1 `STATIC_DEAD_CODE`)

Fix directly in this repository; files are fork-only additions (`[A]`) or fork-added lifecycle guards (`[M]`), keeping upstream merge conflict risk minimal.

| ID | Severity | Model & violated invariant | Source lines & ownership | Root cause and replay evidence |
| --- | :---: | --- | --- | --- |
| `1A` | P0 | `AuthSessionLifecycle` / `SingleUseTotpChallenge` | `packages/host/authentication-session/src/index.ts:586-625`, `rate-limiter.ts:238-272` (Fork `[A]`) | `/auth/login/totp` reads non-consuming `getChallenge()` before `await getUser()` (L605) and `await verifySecondFactor()` (L611), then calls `void consumeChallenge()` (L623) without atomic check. Replay `REPLAY_1A` sends concurrent TOTP + recovery code on one `challengeToken`; both return `200` and mint 2 distinct session IDs. |
| `1B` | P0 | `AuthSessionLifecycle` / `NoSessionAfterPasswordChangeFromOldAuth` | `packages/host/authentication-session/src/index.ts:812-814,864-866`, `rate-limiter.ts:207-347` (Fork `[A]`) | `/api/auth/password` and `/api/auth/sessions/revoke-all` only clear `clearPendingSetup()`; `TotpFlowStore` has no per-user invalidation for pending TOTP challenges (valid up to 5 min). Replay `REPLAY_1B` completes `/auth/login/totp` with a pre-rotation `challengeToken` after password change + `keepCurrentSession: false` and gets `200` on `/api/auth/me`. |
| `1C` | P0 | `AuthSessionLifecycle` / `NoSessionAfterPasswordChangeFromOldAuth` | `packages/host/authentication-session/src/index.ts:526-559,854-866` (Fork `[A]`) | Concurrent `/auth/login` passes `verifyUserPassword` before password rotation and executes `issueAuthenticatedResponse` after `revokeForUser` without re-checking `passwordChangedAt`. Replay `REPLAY_1C` pauses at `readTotpSecret` across rotation + full revocation and still mints a `200` session accepted by `/api/auth/me`. |
| `1D` | P0 | `AuthSessionLifecycle` / `RevokedSessionHasNoLivePeerOrSocket` | `packages/host/authentication-session/src/index.ts:397-402`, `session-peers.ts:108-122` (Fork `[A]`; interacts with upstream `packages/host/webserver/src/index.ts:713-729`) | `webserver/upgrade` listener guards `peers.attachSocket(peer, socket)` with `peers.sessionForPeer(peer.id) !== undefined`. If revoked between `authorize()` and this listener, `sessionForPeer()` returns `undefined`, skipping `attachSocket` (and its `socket.destroy()` fallback) and calling `await next()`. Replay `REPLAY_1D` upgrades a revoked socket to HTTP 101 (`upgraded: true, serverSocketDestroyed: false, payload: "alive-after-revoke"`). |
| `SC-1` | P1 | `SessionControllerReaper` / `NeverReapMaintainedAgent` | `packages/api/session-controller/src/agent.ts:693` (Fork reaper `[M]`; interacts with upstream `packages/core/agent-loop/src/agent.ts:154-156`) | `ReactLoopAgent.status` returns `'idle'` during `phase.kind === 'maintenance'`; fork's `canReap()` only checks `agent.status !== 'idle'`, disposing active compaction/worktree/timeline maintenance on overflow/idle reap. Replay `Replay 3-1` observes `statusDuringMaint="idle"`, `reapingDuringMaint=true`, `maintAbortedReason={"kind":"disposed"}`. |
| `SC-2` | P1 | `SessionControllerReaper` / `NeverReapQueuedNextStep` | `packages/api/session-controller/src/agent.ts:695-696,719-721` (Fork reaper `[M]`) | `canReap()` and `hasActiveSubagentDescendant()` check `inbox.nextTurn.length > 0` but omit `inbox.nextStep.length > 0`. Overflow/idle reap disposes an idle agent holding `inject()` work and `teardown` cancels it. Replay `Replay 3-2` confirms `nextStepBefore=1`, `nextStepAfterResume=0`, `canceledSplices=1`. |
| `SC-3` | P1 | `SessionControllerReaper` / `ResolveNeverReturnsReapingAgent` | `packages/api/session-controller/src/agent.ts:251-275,673-680`, `commands.ts:416-464` (Fork reaper/pin `[M]`) | `resolveAgent()` returns an unpinned live agent and `evictOverflowIdle` prefers evicting unfollowed sessions regardless of freshly touched `lastActiveAt`; in the microtask window before `commands.ts` calls `pinAdmission()`, another session's `trackAgentHandle` evicts the agent. Replay `Replay 3-3` observes `hasReturnedAgent=true`, `isReapingAtPinTime=true`, `disposedDuringPin=true`. |
| `6A-1` | P2 | `HostPreferencesSync` / `QuiescentHostMatchesLatestTabs` | `packages/client/store/src/client/host-preferences.ts:220-253,443-490`, `packages/host/client-preferences/src/index.ts:227-269` (Fork `[A]`) | Host `PATCH` lacks per-key version/CAS checks; Tab A's delayed `PATCH(v1)` overwrites Tab B's committed `v2`, rolling host storage back to `v1` while both tabs display `v2`. Replay `REPLAY_6A1_OUT_OF_ORDER` confirms `hostBeforeLatePatch: "v2"`, `hostAfterLatePatch: "v1"`, `tabAVal: "v2"`, `tabBVal: "v2"`. |
| `6A-2` | P2 | `HostPreferencesSync` / `QuiescentHostMatchesLatestTabs` | `packages/client/store/src/client/host-preferences.ts:227-229,242-244` (Fork `[A]`) | Tab A writes `v1` and Tab B concurrently writes `v2`, and crossing `BroadcastChannel` messages arrive before the 150ms debounce fires; both tabs' `applyIncomingBroadcast` execute `state.pendingSet.delete(key)` (plus `pendingRemove`/`pendingCleanup`) and overwrite local `values`, sending zero `PATCH` requests to host and leaving permanent 3-way divergence (`Host=null`, `Tab A=v2`, `Tab B=v1`). TLC counterexample: `TabAWriteV1 -> TabASecondMutation -> TabBWriteV2 -> TabAReceiveBroadcast -> TabBReceiveBroadcast` (6 states; 5-state minimal trace without `TabASecondMutation` also reaches 3-way split); replay `REPLAY_6A_MUTUAL_CANCEL` confirms `hostVal: null, tabAVal: "v2", tabBVal: "v1"`. |
| `6C` | P2 | `HostPreferencesSync` / `NoLostWriteOnPagehide` | `packages/client/store/src/client/host-preferences.ts:454-457` (Fork `[A]`) | When `pagehide` calls `flushPending(state, 'unload')` while an earlier batch has `state.flushing === true`, it only sets `dirtyWhileFlushing = true` and returns without sending a `keepalive` fetch; unloading the tab permanently drops the new write. Replay `REPLAY_6C_PAGEHIDE` confirms `keepaliveFetchCount: 0, lostNewWriteOnPagehide: true`. |
| `6B` | P3 (`STATIC_DEAD_CODE`) | `HostPreferencesSync` / `PendingCleanupEventuallyFlushed` (holds on reachable states) | `packages/client/store/src/client/host-preferences.ts:398-404` vs `L453` (Fork `[A]`) | Sole caller `flushPending` returns early at L453 whenever `pendingSet.size === 0 && pendingRemove.size === 0`, making `takeBatch` L398-404's cleanup-only branch statically unreachable. Not a runtime hang because all reachable paths preserve `pendingCleanup <= pendingSet U pendingRemove`. |

### Upstream-owned findings (6 `CONFIRMED_PROD_BUG`)

Affected lines are identical to `upstream/master` (unmodified upstream files, or upstream regions outside fork hunks). Prefer reporting upstream first; if patched locally before upstream lands, keep patches minimal and track them in [FORK_UPSTREAM_SYNC.md](../../../FORK_UPSTREAM_SYNC.md).

| ID | Severity | Model & violated invariant | Source lines & ownership | Root cause and replay evidence |
| --- | :---: | --- | --- | --- |
| `JL-1` | P0 | `JsonlPersistenceLeaseAndClose` / `NoWriteOrTimerAfterCloseRelease` & `NoDiskWriteWithoutHeldKernelLease` | `packages/session/session-persistence-jsonl/src/storage.ts:246-261,279-286,308-319,357-359,368-371` (Upstream unmodified) | After `close()` exits its drain loop and awaits `chain` (L249) and `lease.release()` (L257) before `releaseHandle` (L261) detaches `tracker.writers`, `enqueueLive()` ignores `this.closing` and arms the 200ms `batchTimer`; `close()` leaves stale `this.lease` non-null, `drainBuffered()` calls `enqueueChain()` bypassing `assertOpen`, and drain failures (L241-244) leave `batchTimer` armed. Post-close timer writes to disk while a competing writer holds POSIX `session.lock`. Replay `Replay 4-1` observes `batchTimerStillArmedAfterClose=true` and an unleased write (`seq=1`) during competing lock ownership. |
| `JL-2` | P0 | `JsonlPersistenceLeaseAndClose` / `ClosedHandleHoldsNoKernelLease` | `packages/session/session-persistence-jsonl/src/storage.ts:249-261,279-286,357-359` (Upstream unmodified) | On an unmaterialized `create()` handle (`this.lease === undefined`), an `enqueueLive` during the same L249-L261 close window leaves `batchTimer` armed after detach; 200ms later `ensureLease()` acquires an orphan POSIX flock that is never released (repeat `close()` is memoized no-op), permanently failing future `open(id, 'write')` and cross-process locks with `SessionAlreadyOwnedError` until process exit. Replay `Replay 4-2` observes `leakedLeasePresent=true` and `SessionAlreadyOwnedError` on both reopen and flock. |
| `AL-1` | P1 | `AgentLoopLifecycle` / `NoAbortErasedByTurnContinue` | `packages/core/agent-loop/src/agent.ts:416-429` (Upstream lines; file only adds 4-line `canSteer` at L157) | Turn 1's `finally` synchronously calls `session.append('turn/end')`; if a listener calls `agent.cancel({ kind: 'user' }, { keepInbox: true })`, L424 only checks `inbox.hasPending` without checking `signal.aborted`, so L425 replaces `phase.abort = new AbortController()`, silently erasing the cancel and starting Turn 2. Replay `Replay 2-1` confirms `cancelCalled=true` yet 2 LLM calls and 2 `turn/start` events run (`remainingNextTurn=0`). |
| `AL-2` | P1 | `AgentLoopLifecycle` / `NoTurnStartAfterDisposed` | `packages/core/agent-loop/src/agent.ts:416-429`, `index.ts:268-275`, `packages/core/session-store/src/index.ts:472` (Upstream lines) | When a `turn/end` listener calls `handle.dispose()` with non-empty inbox, `teardown()` aborts `lifetimeSignal` and calls `machine.cancel({ kind: 'disposed' }, { keepInbox: false })`; `inbox.clear()` hits `Session.append` reentrancy guard (caught at `index.ts:270-272`), leaving inbox non-empty; L425 erases the disposed abort and starts an uncancellable Turn 2, hanging `handle.dispose()` at `await machine.whenIdle()`. Replay `Replay 2-2` confirms `turn2StartedAfterDispose=true`, `turn2AbortSignalWasAborted=false`, `disposeRaceResult="TIMED_OUT_HANG"`. |
| `5A` | P1 | `SubagentTreeLifecycle` / `ConsistentTerminalOutcome` | `packages/subagent/subagent/src/manager.ts:1312-1353` (Upstream lines; fork hunks only touch L47, L287, L556-578, L1269) | When a child finishes cleanly (`capturedStopReason = 'completed'`, empty inbox) but `await activation.handle.dispose()` throws (e.g. persistence `handle.close()` throws), L1334 only overwrites `result.stopReason` if inbox is non-empty; L1340 sets `subagent/end` to `'error'`, while L1341 sends `'completed'` to parent `notifySettlement()` and L1351 resolves `activation.result` as `'completed'`. Replay `REPLAY_5A` observes `endEventStopReason: "error"` vs `resultPromiseStopReason: "completed"` and parent completion notice. |
| `5B` | P1 | `SubagentTreeLifecycle` / `ChildIdleLockHeldThroughDisposal` | `packages/subagent/subagent/src/manager.ts:1231-1236` (Upstream lines) | `watchLocalSettlement` calls `runMaintenance(() => { done = this.close(...); return Promise.resolve() })`, immediately resolving the callback so child `phase` returns to `'idle'` while `finishDisposal` is still running `handle.dispose()`. Replay `REPLAY_5B` observes `observedStatusDuringDisposal: "idle"` and an out-of-lock `childAgent.runMaintenance(...)` succeeding mid-disposal. |

## Scope, bounds, and omissions

- **`AuthSessionLifecycle`:** 1 user, 2 concurrent login flows (1 TOTP challenge, 2 distinct valid second-factor codes), 1 password change or revoke-all, up to 2 `LiveSessionEntry` generations on 1 `publicId`, and 1 concurrent WebSocket upgrade; omits multi-user rate-limiter LRU eviction and scrypt CPU timing.
- **`AgentLoopLifecycle`:** 1 agent, `MaxSends = 2` (`followup`/`steer`/`inject`), `MaxMaint = 1`, `MaxCancels = 1` (including synchronous `turn/end` re-entry), and 1 `dispose`; omits multi-tool parallel batch interiors, LLM token streaming chunks, and synchronous `agent/inbox/inserted` cancel re-entry (note `Session.append` forbids re-entrant `send()` inside `session/event`).
- **`SessionControllerReaper`:** 2 sessions (`s1`, `s2`) with `MaxIdleAgents = 1` and `MaxReaps = 1`, covering `resolve`, `enterMaintenance`, `enqueue(nextTurn|nextStep)`, `pinAdmission`, `reapTimer`, `trackNewSession`, and controller `dispose`; omits blank-session metadata hydration beyond resume/create locking.
- **`JsonlPersistenceLeaseAndClose`:** 1 session across 3 initial states (unmaterialized `create()`, clean materialized `open()`, and materialized `open()` with pending torn-tail repair), 1 active writer handle (`enqueueLive`, `append`, `flush`, `close`, `batchTimerFire`), 1 competing writer (`ext`), `MaxEvents = 2`, `MaxIoFailures = 1`; omits JSONL format version upgrades and multi-generation compaction reads.
- **`SubagentTreeLifecycle`:** 1 parent and 1 child (`CAPACITY = 1`, up to 2 epochs for cold restore), covering `watchLocalSettlement`, `deliverToMember`, `interrupt`/`disposeScoped`, normal/error/blocked turn ends (verifying fork's `hasLocalTerminalFailure` fix), and `handle.dispose()` success/failure; omits external ACP/OAR subprocess transport internals.
- **`HostPreferencesSync`:** 1 preference key `k`, values `{v1, v2, deleted}`, 2 browser tabs over async `BroadcastChannel`, up to 2 writes on Tab A and 1 write on Tab B, `MAX_RETRY = 1` for out-of-order or 5xx network responses, and 1 `pagehide`; omits multi-key batching and cookie/localStorage hydration layout.
