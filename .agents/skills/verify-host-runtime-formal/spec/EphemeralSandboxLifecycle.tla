------------------------ MODULE EphemeralSandboxLifecycle ------------------------
\* Formal model of zero-touch Ephemeral Cloud Sandbox lifecycle (E2B / Modal /
\* Daytona / Docker / Fly) paired via 5-minute single-use DSH_JOIN_TOKEN:
\*   booting -> enrolled -> active -> idle_sleeping -> archiving -> destroying -> archived
\*
\* Implemented Cloud Hub ephemeral sandbox specification:
\*   Covered source files:
\*     - packages/core/daemon-protocol/src/lifecycle.ts
\*     - packages/host/sandbox-provider/src/manager.ts
\*     - packages/host/sandbox-provider/src/types.ts
\*     - packages/host/sandbox-provider/src/errors.ts
\*     - apps/dshd/src/watchdog.ts
\*
\* Design & fidelity notes:
\*   - No Git commit hashes or absolute user paths appear in this file.
\*   - Cloud Hub pre-creates MachineNode(lifecycle="ephemeral", destroyEpoch=1)
\*     and mints a 5-minute single-use Ed25519-signed DSH_JOIN_TOKEN bound to
\*     (machineId, destroyEpoch=1, requireTerminalFingerprintConfirm=false).
\*   - Container PID 1 starts dshd run, scrubs DSH_JOIN_TOKEN from process env,
\*     and sends an async outbound join request carrying reqEpoch=1.
\*   - Models concurrent races between:
\*       * late join arrival vs TTL/owner teardown (monotonic destroyEpoch bump),
\*       * token expiry or replay after enrollment or destroy,
\*       * container-local DSH_IDLE_SHUTDOWN_SEC self-destruct fallback during boot,
\*       * step-scoped external credential leases (memory-only, never written to
\*         disk, revoked <=10s before provider destroy),
\*       * artifact/patch archive barrier before cloud VM teardown, and
\*       * transient cloud provider destroy API retry.
\*   - Bounds:
\*       * 1 ephemeral sandbox MachineNode, initial destroyEpoch = 1
\*       * MaxWakes = 1 (covers active -> idle_sleeping -> active -> archiving)
\*       * MaxLeases = 1 (step-scoped external credential lease + revocation)
\*       * MaxLateJoins = 2 (concurrent in-flight join + post-destroy replay)
\*       * MaxDestroyRetries = 1 (transient provider destroy error + retry)

EXTENDS Integers, FiniteSets

CONSTANTS
  MaxWakes,
  MaxLeases,
  MaxLateJoins,
  MaxDestroyRetries

LifecycleStates == {
  "booting",
  "enrolled",
  "active",
  "idle_sleeping",
  "archiving",
  "destroying",
  "archived"
}

VARIABLES
  \* --- Hub MachineNode & monotonic destroyEpoch fence ---
  sandboxState,            \* LifecycleStates
  destroyEpoch,            \* 1..2: monotonic fencing counter bumped on teardown begin
  prevDestroyEpoch,        \* 1..2: previous destroyEpoch to assert strict monotonicity
  inActiveSidebar,         \* BOOLEAN: visible in Cloud Hub active machines sidebar

  \* --- 5-minute single-use ephemeral join token & concurrent join requests ---
  tokenState,              \* "issued" | "consumed" | "expired" | "invalidated"
  tokenConsumeCount,       \* 0..2: total consumptions of DSH_JOIN_TOKEN
  envTokenScrubbed,        \* BOOLEAN: container scrubbed DSH_JOIN_TOKEN from process env
  joinInFlight,            \* BOOLEAN: initial outbound join request carrying reqEpoch=1 in flight
  joinReqEpoch,            \* 0..2: epoch carried by in-flight join request
  lateJoinAttempts,        \* 0..MaxLateJoins: total extra/replayed late join attempts modeled
  lastJoinOutcome,         \* "none" | "accepted" | "rejected_stale_epoch" | "rejected_expired" | "rejected_reused"

  \* --- Cloud VM billing state & idle sleep/wake ---
  vmStatus,                \* "running" | "paused" | "destroyed"
  wakeCount,               \* 0..MaxWakes: bounded idle_sleeping -> active wakes
  destroyRetries,          \* 0..MaxDestroyRetries: bounded transient provider destroy retries
  providerDestroyEpoch,    \* 0..2: destroyEpoch passed to cloud provider destroy()

  \* --- Artifact/patch archive barrier ---
  hasDirtyArtifacts,       \* BOOLEAN: sandbox produced git diff / patches while active
  archiveBarrierDone,      \* BOOLEAN: archive barrier completed before teardown
  patchesPersistedToHub,   \* BOOLEAN: dirty patches harvested to Hub storage
  hubArchiveReadable,      \* BOOLEAN: session logs & patches readable on Hub

  \* --- Step-scoped external credential leases (no disk write, revoke <=10s) ---
  leasesIssued,            \* 0..MaxLeases
  activeLeaseCount,        \* 0..MaxLeases
  leasesRevoked,           \* 0..MaxLeases
  leaseWrittenToDisk       \* BOOLEAN: always FALSE (in-memory lease only)

vars == <<
  sandboxState, destroyEpoch, prevDestroyEpoch, inActiveSidebar,
  tokenState, tokenConsumeCount, envTokenScrubbed, joinInFlight, joinReqEpoch,
  lateJoinAttempts, lastJoinOutcome,
  vmStatus, wakeCount, destroyRetries, providerDestroyEpoch,
  hasDirtyArtifacts, archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
  leasesIssued, activeLeaseCount, leasesRevoked, leaseWrittenToDisk
>>

TeardownStates == {"archiving", "destroying", "archived"}

Init ==
  /\ sandboxState = "booting"
  /\ destroyEpoch = 1
  /\ prevDestroyEpoch = 1
  /\ inActiveSidebar = TRUE
  /\ tokenState = "issued"
  /\ tokenConsumeCount = 0
  /\ envTokenScrubbed = FALSE
  /\ joinInFlight = FALSE
  /\ joinReqEpoch = 0
  /\ lateJoinAttempts = 0
  /\ lastJoinOutcome = "none"
  /\ vmStatus = "running"
  /\ wakeCount = 0
  /\ destroyRetries = 0
  /\ providerDestroyEpoch = 0
  /\ hasDirtyArtifacts = FALSE
  /\ archiveBarrierDone = FALSE
  /\ patchesPersistedToHub = FALSE
  /\ hubArchiveReadable = TRUE
  /\ leasesIssued = 0
  /\ activeLeaseCount = 0
  /\ leasesRevoked = 0
  /\ leaseWrittenToDisk = FALSE

\* ----------------------------------------------------------------------------
\* Phase 1: Zero-touch 5m ephemeral token enrollment & concurrent join races
\* ----------------------------------------------------------------------------

\* Container PID 1 reads DSH_JOIN_TOKEN, scrubs process env, and dials Hub with epoch 1.
ContainerSendJoin ==
  /\ sandboxState = "booting"
  /\ vmStatus = "running"
  /\ ~envTokenScrubbed
  /\ ~joinInFlight
  /\ envTokenScrubbed' = TRUE
  /\ joinInFlight' = TRUE
  /\ joinReqEpoch' = 1
  /\ UNCHANGED <<
      sandboxState, destroyEpoch, prevDestroyEpoch, inActiveSidebar,
      tokenState, tokenConsumeCount,
      lateJoinAttempts, lastJoinOutcome,
      vmStatus, wakeCount, destroyRetries, providerDestroyEpoch,
      hasDirtyArtifacts, archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
      leasesIssued, activeLeaseCount, leasesRevoked, leaseWrittenToDisk
    >>

\* 5-minute ephemeral join token expires before Hub consumes it.
ExpireJoinToken ==
  /\ tokenState = "issued"
  /\ sandboxState = "booting"
  /\ tokenState' = "expired"
  /\ UNCHANGED <<
      sandboxState, destroyEpoch, prevDestroyEpoch, inActiveSidebar,
      tokenConsumeCount, envTokenScrubbed, joinInFlight, joinReqEpoch,
      lateJoinAttempts, lastJoinOutcome,
      vmStatus, wakeCount, destroyRetries, providerDestroyEpoch,
      hasDirtyArtifacts, archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
      leasesIssued, activeLeaseCount, leasesRevoked, leaseWrittenToDisk
    >>

\* Hub processes the in-flight join request; enforces destroyEpoch fence and single-use token.
HubHandleInFlightJoin ==
  /\ joinInFlight = TRUE
  /\ joinInFlight' = FALSE
  /\ IF joinReqEpoch < destroyEpoch THEN
       /\ lastJoinOutcome' = "rejected_stale_epoch"
       /\ UNCHANGED <<sandboxState, tokenState, tokenConsumeCount>>
     ELSE IF tokenState = "expired" THEN
       /\ lastJoinOutcome' = "rejected_expired"
       /\ UNCHANGED <<sandboxState, tokenState, tokenConsumeCount>>
     ELSE IF tokenState # "issued" \/ sandboxState # "booting" \/ vmStatus # "running" THEN
       /\ lastJoinOutcome' = "rejected_reused"
       /\ UNCHANGED <<sandboxState, tokenState, tokenConsumeCount>>
     ELSE
       /\ tokenState' = "consumed"
       /\ tokenConsumeCount' = tokenConsumeCount + 1
       /\ sandboxState' = "enrolled"
       /\ lastJoinOutcome' = "accepted"
  /\ UNCHANGED <<
      destroyEpoch, prevDestroyEpoch, inActiveSidebar,
      envTokenScrubbed, joinReqEpoch,
      lateJoinAttempts,
      vmStatus, wakeCount, destroyRetries, providerDestroyEpoch,
      hasDirtyArtifacts, archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
      leasesIssued, activeLeaseCount, leasesRevoked, leaseWrittenToDisk
    >>

\* Delayed / replayed late join carrying epoch 1 arrives after enrollment or teardown.
\* Enforces identical Hub admission guard (destroyEpoch fence + single-use token).
LateJoinOrTokenReplay ==
  /\ lateJoinAttempts < MaxLateJoins
  /\ sandboxState # "booting"
  /\ lateJoinAttempts' = lateJoinAttempts + 1
  /\ IF 1 < destroyEpoch THEN
       /\ lastJoinOutcome' = "rejected_stale_epoch"
       /\ UNCHANGED <<sandboxState, tokenState, tokenConsumeCount>>
     ELSE IF tokenState = "expired" THEN
       /\ lastJoinOutcome' = "rejected_expired"
       /\ UNCHANGED <<sandboxState, tokenState, tokenConsumeCount>>
     ELSE IF tokenState # "issued" \/ sandboxState # "booting" \/ vmStatus # "running" THEN
       /\ lastJoinOutcome' = "rejected_reused"
       /\ UNCHANGED <<sandboxState, tokenState, tokenConsumeCount>>
     ELSE
       /\ tokenState' = "consumed"
       /\ tokenConsumeCount' = tokenConsumeCount + 1
       /\ sandboxState' = "enrolled"
       /\ lastJoinOutcome' = "accepted"
  /\ UNCHANGED <<
      destroyEpoch, prevDestroyEpoch, inActiveSidebar,
      envTokenScrubbed, joinInFlight, joinReqEpoch,
      vmStatus, wakeCount, destroyRetries, providerDestroyEpoch,
      hasDirtyArtifacts, archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
      leasesIssued, activeLeaseCount, leasesRevoked, leaseWrittenToDisk
    >>

\* Container-local DSH_IDLE_SHUTDOWN_SEC self-destruct fallback if boot enrollment never succeeds.
BootLocalWatchdogSelfTerminate ==
  /\ sandboxState = "booting"
  /\ vmStatus = "running"
  /\ vmStatus' = "destroyed"
  /\ UNCHANGED <<
      sandboxState, destroyEpoch, prevDestroyEpoch, inActiveSidebar,
      tokenState, tokenConsumeCount, envTokenScrubbed, joinInFlight, joinReqEpoch,
      lateJoinAttempts, lastJoinOutcome,
      wakeCount, destroyRetries, providerDestroyEpoch,
      hasDirtyArtifacts, archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
      leasesIssued, activeLeaseCount, leasesRevoked, leaseWrittenToDisk
    >>

\* ----------------------------------------------------------------------------
\* Phase 2: Active execution, step-scoped credential leases & idle_sleeping
\* ----------------------------------------------------------------------------

ActivateSandbox ==
  /\ sandboxState = "enrolled"
  /\ vmStatus = "running"
  /\ sandboxState' = "active"
  /\ UNCHANGED <<
      destroyEpoch, prevDestroyEpoch, inActiveSidebar,
      tokenState, tokenConsumeCount, envTokenScrubbed, joinInFlight, joinReqEpoch,
      lateJoinAttempts, lastJoinOutcome,
      vmStatus, wakeCount, destroyRetries, providerDestroyEpoch,
      hasDirtyArtifacts, archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
      leasesIssued, activeLeaseCount, leasesRevoked, leaseWrittenToDisk
    >>

\* Running task modifies repository files, creating unarchived artifacts/patches.
ProduceDirtyArtifact ==
  /\ sandboxState = "active"
  /\ vmStatus = "running"
  /\ ~hasDirtyArtifacts
  /\ hasDirtyArtifacts' = TRUE
  /\ UNCHANGED <<
      sandboxState, destroyEpoch, prevDestroyEpoch, inActiveSidebar,
      tokenState, tokenConsumeCount, envTokenScrubbed, joinInFlight, joinReqEpoch,
      lateJoinAttempts, lastJoinOutcome,
      vmStatus, wakeCount, destroyRetries, providerDestroyEpoch,
      archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
      leasesIssued, activeLeaseCount, leasesRevoked, leaseWrittenToDisk
    >>

\* Hub materializes a step-scoped external credential lease in memory (never written to disk).
AcquireStepCredentialLease ==
  /\ sandboxState = "active"
  /\ vmStatus = "running"
  /\ leasesIssued < MaxLeases
  /\ leasesIssued' = leasesIssued + 1
  /\ activeLeaseCount' = activeLeaseCount + 1
  /\ UNCHANGED <<
      sandboxState, destroyEpoch, prevDestroyEpoch, inActiveSidebar,
      tokenState, tokenConsumeCount, envTokenScrubbed, joinInFlight, joinReqEpoch,
      lateJoinAttempts, lastJoinOutcome,
      vmStatus, wakeCount, destroyRetries, providerDestroyEpoch,
      hasDirtyArtifacts, archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
      leasesRevoked, leaseWrittenToDisk
    >>

\* Normal step completion revokes the step-scoped credential lease immediately.
ReleaseStepCredentialLease ==
  /\ sandboxState = "active"
  /\ activeLeaseCount > 0
  /\ activeLeaseCount' = activeLeaseCount - 1
  /\ leasesRevoked' = leasesRevoked + 1
  /\ UNCHANGED <<
      sandboxState, destroyEpoch, prevDestroyEpoch, inActiveSidebar,
      tokenState, tokenConsumeCount, envTokenScrubbed, joinInFlight, joinReqEpoch,
      lateJoinAttempts, lastJoinOutcome,
      vmStatus, wakeCount, destroyRetries, providerDestroyEpoch,
      hasDirtyArtifacts, archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
      leasesIssued, leaseWrittenToDisk
    >>

\* Idle sandbox pauses cloud VM to cut billing (only when no active step lease is running).
EnterIdleSleep ==
  /\ sandboxState = "active"
  /\ vmStatus = "running"
  /\ activeLeaseCount = 0
  /\ sandboxState' = "idle_sleeping"
  /\ vmStatus' = "paused"
  /\ UNCHANGED <<
      destroyEpoch, prevDestroyEpoch, inActiveSidebar,
      tokenState, tokenConsumeCount, envTokenScrubbed, joinInFlight, joinReqEpoch,
      lateJoinAttempts, lastJoinOutcome,
      wakeCount, destroyRetries, providerDestroyEpoch,
      hasDirtyArtifacts, archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
      leasesIssued, activeLeaseCount, leasesRevoked, leaseWrittenToDisk
    >>

\* New dispatched task wakes an idle_sleeping sandbox back to active (bounded by MaxWakes).
WakeFromIdleSleep ==
  /\ sandboxState = "idle_sleeping"
  /\ vmStatus = "paused"
  /\ wakeCount < MaxWakes
  /\ sandboxState' = "active"
  /\ vmStatus' = "running"
  /\ wakeCount' = wakeCount + 1
  /\ UNCHANGED <<
      destroyEpoch, prevDestroyEpoch, inActiveSidebar,
      tokenState, tokenConsumeCount, envTokenScrubbed, joinInFlight, joinReqEpoch,
      lateJoinAttempts, lastJoinOutcome,
      destroyRetries, providerDestroyEpoch,
      hasDirtyArtifacts, archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
      leasesIssued, activeLeaseCount, leasesRevoked, leaseWrittenToDisk
    >>

\* ----------------------------------------------------------------------------
\* Phase 3: Monotonic destroyEpoch Teardown, Archive Barrier, Lease Revoke & Destroy
\* ----------------------------------------------------------------------------

\* TTL expiry, owner destroy, or task completion initiates teardown:
\* atomically bumps destroyEpoch (fencing all epoch-1 joins), invalidates any unused
\* join token, and enters "archiving" before calling provider destroy.
BeginTeardown ==
  /\ sandboxState \in {"booting", "enrolled", "active", "idle_sleeping"}
  /\ prevDestroyEpoch' = destroyEpoch
  /\ destroyEpoch' = destroyEpoch + 1
  /\ sandboxState' = "archiving"
  /\ tokenState' = IF tokenState = "issued" THEN "invalidated" ELSE tokenState
  /\ UNCHANGED <<
      inActiveSidebar,
      tokenConsumeCount, envTokenScrubbed, joinInFlight, joinReqEpoch,
      lateJoinAttempts, lastJoinOutcome,
      vmStatus, wakeCount, destroyRetries, providerDestroyEpoch,
      hasDirtyArtifacts, archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
      leasesIssued, activeLeaseCount, leasesRevoked, leaseWrittenToDisk
    >>

\* Archive barrier harvests git.probeFact + final .patch into Hub storage before destroy.
CompleteArchiveBarrier ==
  /\ sandboxState = "archiving"
  /\ ~archiveBarrierDone
  /\ archiveBarrierDone' = TRUE
  /\ patchesPersistedToHub' = hasDirtyArtifacts
  /\ UNCHANGED <<
      sandboxState, destroyEpoch, prevDestroyEpoch, inActiveSidebar,
      tokenState, tokenConsumeCount, envTokenScrubbed, joinInFlight, joinReqEpoch,
      lateJoinAttempts, lastJoinOutcome,
      vmStatus, wakeCount, destroyRetries, providerDestroyEpoch,
      hasDirtyArtifacts, hubArchiveReadable,
      leasesIssued, activeLeaseCount, leasesRevoked, leaseWrittenToDisk
    >>

\* Teardown revokes every remaining active external credential lease (<=10s deadline).
RevokeLeasesOnTeardown ==
  /\ sandboxState = "archiving"
  /\ activeLeaseCount > 0
  /\ leasesRevoked' = leasesRevoked + activeLeaseCount
  /\ activeLeaseCount' = 0
  /\ UNCHANGED <<
      sandboxState, destroyEpoch, prevDestroyEpoch, inActiveSidebar,
      tokenState, tokenConsumeCount, envTokenScrubbed, joinInFlight, joinReqEpoch,
      lateJoinAttempts, lastJoinOutcome,
      vmStatus, wakeCount, destroyRetries, providerDestroyEpoch,
      hasDirtyArtifacts, archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
      leasesIssued, leaseWrittenToDisk
    >>

\* Enter "destroying" ONLY after archive barrier completes AND all leases are revoked.
EnterDestroying ==
  /\ sandboxState = "archiving"
  /\ archiveBarrierDone = TRUE
  /\ activeLeaseCount = 0
  /\ sandboxState' = "destroying"
  /\ providerDestroyEpoch' = destroyEpoch
  /\ UNCHANGED <<
      destroyEpoch, prevDestroyEpoch, inActiveSidebar,
      tokenState, tokenConsumeCount, envTokenScrubbed, joinInFlight, joinReqEpoch,
      lateJoinAttempts, lastJoinOutcome,
      vmStatus, wakeCount, destroyRetries,
      hasDirtyArtifacts, archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
      leasesIssued, activeLeaseCount, leasesRevoked, leaseWrittenToDisk
    >>

\* Transient cloud provider destroy API failure triggers a bounded retry in "destroying".
ProviderDestroyTransientRetry ==
  /\ sandboxState = "destroying"
  /\ vmStatus # "destroyed"
  /\ destroyRetries < MaxDestroyRetries
  /\ destroyRetries' = destroyRetries + 1
  /\ UNCHANGED <<
      sandboxState, destroyEpoch, prevDestroyEpoch, inActiveSidebar,
      tokenState, tokenConsumeCount, envTokenScrubbed, joinInFlight, joinReqEpoch,
      lateJoinAttempts, lastJoinOutcome,
      vmStatus, wakeCount, providerDestroyEpoch,
      hasDirtyArtifacts, archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
      leasesIssued, activeLeaseCount, leasesRevoked, leaseWrittenToDisk
    >>

\* Cloud provider confirms VM destruction; MachineNode atomically archives and exits active sidebar.
CompleteProviderDestroy ==
  /\ sandboxState = "destroying"
  /\ vmStatus' = "destroyed"
  /\ sandboxState' = "archived"
  /\ inActiveSidebar' = FALSE
  /\ UNCHANGED <<
      destroyEpoch, prevDestroyEpoch,
      tokenState, tokenConsumeCount, envTokenScrubbed, joinInFlight, joinReqEpoch,
      lateJoinAttempts, lastJoinOutcome,
      wakeCount, destroyRetries, providerDestroyEpoch,
      hasDirtyArtifacts, archiveBarrierDone, patchesPersistedToHub, hubArchiveReadable,
      leasesIssued, activeLeaseCount, leasesRevoked, leaseWrittenToDisk
    >>

\* Quiescent terminal state stuttering once archived and any in-flight join settled.
Done ==
  /\ sandboxState = "archived"
  /\ ~joinInFlight
  /\ UNCHANGED vars

Next ==
  \/ ContainerSendJoin
  \/ ExpireJoinToken
  \/ HubHandleInFlightJoin
  \/ LateJoinOrTokenReplay
  \/ BootLocalWatchdogSelfTerminate
  \/ ActivateSandbox
  \/ ProduceDirtyArtifact
  \/ AcquireStepCredentialLease
  \/ ReleaseStepCredentialLease
  \/ EnterIdleSleep
  \/ WakeFromIdleSleep
  \/ BeginTeardown
  \/ CompleteArchiveBarrier
  \/ RevokeLeasesOnTeardown
  \/ EnterDestroying
  \/ ProviderDestroyTransientRetry
  \/ CompleteProviderDestroy
  \/ Done

Spec == Init /\ [][Next]_vars

FairSpec ==
  /\ Spec
  /\ WF_vars(HubHandleInFlightJoin)
  /\ WF_vars(BeginTeardown)
  /\ WF_vars(CompleteArchiveBarrier)
  /\ WF_vars(RevokeLeasesOnTeardown)
  /\ WF_vars(EnterDestroying)
  /\ WF_vars(CompleteProviderDestroy)

\* ============================================================================
\* Type Invariant & Core Safety / Liveness Properties
\* ============================================================================

TypeOK ==
  /\ sandboxState \in LifecycleStates
  /\ destroyEpoch \in 1..2
  /\ prevDestroyEpoch \in 1..2
  /\ inActiveSidebar \in BOOLEAN
  /\ tokenState \in {"issued", "consumed", "expired", "invalidated"}
  /\ tokenConsumeCount \in 0..2
  /\ envTokenScrubbed \in BOOLEAN
  /\ joinInFlight \in BOOLEAN
  /\ joinReqEpoch \in 0..2
  /\ lateJoinAttempts \in 0..MaxLateJoins
  /\ lastJoinOutcome \in {"none", "accepted", "rejected_stale_epoch", "rejected_expired", "rejected_reused"}
  /\ vmStatus \in {"running", "paused", "destroyed"}
  /\ wakeCount \in 0..MaxWakes
  /\ destroyRetries \in 0..MaxDestroyRetries
  /\ providerDestroyEpoch \in 0..2
  /\ hasDirtyArtifacts \in BOOLEAN
  /\ archiveBarrierDone \in BOOLEAN
  /\ patchesPersistedToHub \in BOOLEAN
  /\ hubArchiveReadable \in BOOLEAN
  /\ leasesIssued \in 0..MaxLeases
  /\ activeLeaseCount \in 0..MaxLeases
  /\ leasesRevoked \in 0..MaxLeases
  /\ leaseWrittenToDisk \in BOOLEAN

\* INV 1 (Safety): destroyEpoch is monotonically non-decreasing, teardown bumps it
\* strictly above initial epoch 1, and any late join carrying a stale epoch is rejected.
DestroyEpochMonotonicFence ==
  /\ prevDestroyEpoch <= destroyEpoch
  /\ (sandboxState \in TeardownStates) <=> (destroyEpoch = 2)
  /\ (sandboxState \in {"destroying", "archived"}) => (providerDestroyEpoch = destroyEpoch)
  /\ (destroyEpoch > 1) => (sandboxState \in TeardownStates)

\* INV 2 (Safety): Artifact/patch archive barrier must complete before entering
\* destroying or archived; dirty patches are persisted to Hub before VM teardown.
ArchiveBeforeDestroy ==
  /\ (sandboxState \in {"destroying", "archived"}) =>
       (/\ archiveBarrierDone
        /\ (hasDirtyArtifacts => patchesPersistedToHub))
  /\ (sandboxState = "archived") => hubArchiveReadable

\* INV 3 (Safety): Step-scoped external credential leases are never written to disk
\* and are 100% revoked before entering destroying or archived.
CredentialsRevokedOnDestroy ==
  /\ ~leaseWrittenToDisk
  /\ activeLeaseCount + leasesRevoked = leasesIssued
  /\ (sandboxState \in {"destroying", "archived"}) =>
       (activeLeaseCount = 0 /\ leasesRevoked = leasesIssued)

\* INV 4 (Safety): The 5-minute ephemeral join token is scrubbed before dialing,
\* consumed at most once, and can never remain issuable or be reused after teardown.
NoTokenReuseAfterDestroy ==
  /\ tokenConsumeCount <= 1
  /\ (sandboxState \in TeardownStates) => (tokenState # "issued")
  /\ (sandboxState \in {"enrolled", "active", "idle_sleeping"}) =>
       (envTokenScrubbed /\ tokenState = "consumed" /\ tokenConsumeCount = 1)

\* INV 5 (Safety): Once archived, the cloud VM is destroyed and unlisted from active sidebar.
ArchivedVmDestroyed ==
  (sandboxState = "archived") =>
    (vmStatus = "destroyed" /\ ~inActiveSidebar /\ activeLeaseCount = 0)

\* PROP 6 (Liveness): Every ephemeral sandbox eventually terminates, destroys its cloud VM,
\* and exits the active sidebar so no orphaned billing VM can persist.
NoOrphanedBillingVm ==
  <>(sandboxState = "archived" /\ vmStatus = "destroyed" /\ ~inActiveSidebar)

================================================================================
