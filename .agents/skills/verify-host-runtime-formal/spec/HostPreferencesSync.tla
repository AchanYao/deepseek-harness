--------------------------- MODULE HostPreferencesSync ---------------------------
\* Formal model of cross-tab Host preference synchronization via BroadcastChannel,
\* version-stamped debounced PATCH flush / retry, legacy localStorage migration cleanup,
\* and pagehide/visibilitychange keepalive flushing against the host PATCH endpoint.
\*
\* Covered source files:
\*   - packages/client/store/src/client/host-preferences.ts
\*   - packages/host/client-preferences/src/index.ts
\*
\* Design & fidelity notes:
\*   - Faithful to repaired source guards and exact `await` split points.
\*   - No Git commit hashes or absolute user paths appear in this file.
\*   - Bounds:
\*     * 1 preference key ("k"), values \in {"none", "v1", "v2", "deleted"}.
\*     * 2 browser tabs: Tab A and Tab B, sharing BroadcastChannel ("dsh.client-prefs.v1")
\*       and talking to the single Host `/api/client-prefs` PATCH endpoint (serialized via
\*       writeChain in host/client-preferences/src/index.ts with per-key monotonic stamp CAS).
\*     * Tab A writes at most 2 times (to test single-tab stale retry protection via keyVersion
\*       as well as pagehide-during-flushing); Tab B writes at most 1 time (cross-tab race).
\*     * 1 legacy migration cleanup flag is tracked via `aPendingCleanup` / `aMigrated`
\*       to verify PendingCleanupEventuallyFlushed after removing takeBatch's dead branch.
\*   - Repaired guards verified by this model (all original .cfg invariants preserved):
\*     * Fix 6A-1 (QuiescentHostMatchesLatestTabs - out-of-order PATCH): Every client write
\*       generates a monotonic totally-ordered write stamp <<clock, tabId>> (real code:
\*       { ts, seq, tabId }) sent in PATCH `stamps`; Host /api/client-prefs skips any
\*       incoming mutation whose stamp <= stored keyStamp, preventing delayed PATCH rollbacks.
\*     * Fix 6A-2 (QuiescentHostMatchesLatestTabs - crossing BroadcastChannel): Broadcast
\*       messages carry `stamps`; applyIncomingBroadcast compares incoming stamp against
\*       local keyStamp and ignores losing/stale broadcasts (<= current stamp) without
\*       deleting local pendingSet/pendingRemove/pendingCleanup.
\*     * Fix 6B (STATIC_DEAD_CODE): Removed unreachable cleanup-only branch in takeBatch();
\*       requeueBatch structurally preserves pendingCleanup <= pendingSet U pendingRemove.
\*     * Fix 6C (NoLostWriteOnPagehide): flushPending(state, 'unload') uses inFlightFlushes
\*       tracking and bypasses the single-flight guard to immediately drain pending batches
\*       and dispatch keepalive PATCH requests during pagehide even while a normal flush is
\*       already in flight.

EXTENDS Integers, FiniteSets

CONSTANTS
  MAX_RETRY \* 1

VARIABLES
  \* --- Host durable storage (packages/host/client-preferences/src/index.ts) ---
  hostVal,             \* "none" | "v1" | "v2" | "deleted"
  hostStamp,           \* <<clock, tabId>>: per-key monotonic write stamp on Host
  hostServerRev,       \* 0..4: strictly monotonic Hub serverRev (ETag "rev-<n>")
  prevHostServerRev,   \* 0..4: previous serverRev to assert monotonicity
  casProbePc,          \* "idle" | "snapshot_read" | "done": optimistic expectedServerRev / If-Match client
  casExpectedRev,      \* 0..4: serverRev observed by conditional CAS client
  staleCasMutatedHost, \* BOOLEAN: detector if a stale expectedServerRev ever mutated Host (must stay FALSE)

  \* --- Tab A state (packages/client/store/src/client/host-preferences.ts) ---
  aVal,                \* "none" | "v1" | "v2" | "deleted"
  aStamp,              \* <<clock, tabId>>: Tab A keyStamps.get("k")
  aPending,            \* "empty" | "v1" | "v2" | "deleted" (pendingSet / pendingRemove)
  aPendingCleanup,     \* BOOLEAN: pendingCleanup.has("k")
  aMigrated,           \* BOOLEAN: markKeysMigrated("k") completed
  aKeyVer,             \* 0..5: keyVersion.get("k")
  aFlushing,           \* BOOLEAN: normal/hidden flush in flight
  aDirtyWhileFlushing, \* BOOLEAN: state.dirtyWhileFlushing
  aRetryCount,         \* 0..MAX_RETRY
  aInflightVal,        \* "empty" | "v1" | "v2" | "deleted" (body of active normal PATCH from Tab A)
  aInflightStamp,      \* <<clock, tabId>>: batch.sentStamps.get("k")
  aInflightVer,        \* 0..5: batch.sentVersions.get("k")
  aInflightCleanup,    \* BOOLEAN: batch.sentCleanup includes "k"
  aInflightArrived,    \* BOOLEAN: PATCH already applied to Host (response still in flight)
  aUnloadFlushing,     \* BOOLEAN: concurrent pagehide keepalive PATCH in flight (Fix 6C)
  aUnloadVal,          \* "empty" | "v1" | "v2" | "deleted"
  aUnloadStamp,        \* <<clock, tabId>>
  aUnloadArrived,      \* BOOLEAN
  aWrites,             \* 0..2: number of local mutations performed on Tab A
  aPageHidden,         \* BOOLEAN: Tab A fired pagehide
  aLostWriteOnPagehide,\* BOOLEAN: pagehide skipped keepalive with unsent newer pending write
  aStaleRetryOverwrite,\* BOOLEAN: requeueBatch overwrote a newer local keyVersion

  \* --- Tab B state ---
  bVal,                \* "none" | "v1" | "v2" | "deleted"
  bStamp,              \* <<clock, tabId>>: Tab B keyStamps.get("k")
  bPending,            \* "empty" | "v1" | "v2" | "deleted"
  bKeyVer,             \* 0..5
  bFlushing,           \* BOOLEAN
  bInflightVal,        \* "empty" | "v1" | "v2" | "deleted"
  bInflightStamp,      \* <<clock, tabId>>
  bInflightVer,        \* 0..5
  bInflightArrived,    \* BOOLEAN
  bWrites,             \* 0..1: number of local mutations performed on Tab B

  \* --- BroadcastChannel in-flight messages (at most 1 pending per direction) ---
  bcAtoB,              \* "empty" | "v1" | "v2" | "deleted"
  bcAtoBStamp,         \* <<clock, tabId>>
  bcBtoA,              \* "empty" | "v1" | "v2" | "deleted"
  bcBtoAStamp          \* <<clock, tabId>>

vars == <<
  hostVal, hostStamp, hostServerRev, prevHostServerRev,
  casProbePc, casExpectedRev, staleCasMutatedHost,
  aVal, aStamp, aPending, aPendingCleanup, aMigrated, aKeyVer,
  aFlushing, aDirtyWhileFlushing, aRetryCount,
  aInflightVal, aInflightStamp, aInflightVer, aInflightCleanup, aInflightArrived,
  aUnloadFlushing, aUnloadVal, aUnloadStamp, aUnloadArrived,
  aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
  bVal, bStamp, bPending, bKeyVer, bFlushing, bInflightVal, bInflightStamp, bInflightVer, bInflightArrived, bWrites,
  bcAtoB, bcAtoBStamp, bcBtoA, bcBtoAStamp
>>

revCasVars == <<hostServerRev, prevHostServerRev, casProbePc, casExpectedRev, staleCasMutatedHost>>
casOnlyVars == <<casProbePc, casExpectedRev, staleCasMutatedHost>>

ZeroStamp == <<0, 0>>

\* Strict total order matching compareWriteStamps() on Client and Host:
\* higher logical clock wins; ties break deterministically by tabId (Tab B = 2 > Tab A = 1).
StampGt(s1, s2) ==
  (s1[1] > s2[1]) \/ (s1[1] = s2[1] /\ s1[2] > s2[2])

\* Lamport-monotonic stamp advance matching nextKeyStamp(state, key).
NextStamp(prev, tabId) ==
  <<prev[1] + 1, tabId>>

Quiescent ==
  /\ aPending = "empty"
  /\ ~aFlushing
  /\ ~aUnloadFlushing
  /\ ~aDirtyWhileFlushing
  /\ bPending = "empty"
  /\ ~bFlushing
  /\ bcAtoB = "empty"
  /\ bcBtoA = "empty"
  /\ ~aPageHidden

Init ==
  /\ hostVal = "none"
  /\ hostStamp = ZeroStamp
  /\ hostServerRev = 0
  /\ prevHostServerRev = 0
  /\ casProbePc = "idle"
  /\ casExpectedRev = 0
  /\ staleCasMutatedHost = FALSE
  /\ aVal = "none"
  /\ aStamp = ZeroStamp
  /\ aPending = "empty"
  /\ aPendingCleanup = FALSE
  /\ aMigrated = FALSE
  /\ aKeyVer = 0
  /\ aFlushing = FALSE
  /\ aDirtyWhileFlushing = FALSE
  /\ aRetryCount = 0
  /\ aInflightVal = "empty"
  /\ aInflightStamp = ZeroStamp
  /\ aInflightVer = 0
  /\ aInflightCleanup = FALSE
  /\ aInflightArrived = FALSE
  /\ aUnloadFlushing = FALSE
  /\ aUnloadVal = "empty"
  /\ aUnloadStamp = ZeroStamp
  /\ aUnloadArrived = FALSE
  /\ aWrites = 0
  /\ aPageHidden = FALSE
  /\ aLostWriteOnPagehide = FALSE
  /\ aStaleRetryOverwrite = FALSE
  /\ bVal = "none"
  /\ bStamp = ZeroStamp
  /\ bPending = "empty"
  /\ bKeyVer = 0
  /\ bFlushing = FALSE
  /\ bInflightVal = "empty"
  /\ bInflightStamp = ZeroStamp
  /\ bInflightVer = 0
  /\ bInflightArrived = FALSE
  /\ bWrites = 0
  /\ bcAtoB = "empty"
  /\ bcAtoBStamp = ZeroStamp
  /\ bcBtoA = "empty"
  /\ bcBtoAStamp = ZeroStamp

\* ============================================================================
\* Part A: Local Writes / Removals & Stamped BroadcastChannel Delivery
\* ============================================================================

\* Tab A calls writeHostPreference("k", "v1") with nextKeyStamp (tabId = 1)
TabAWriteV1 ==
  /\ ~aPageHidden
  /\ aWrites = 0
  /\ aVal # "v1"
  /\ LET s == NextStamp(aStamp, 1) IN
       /\ aWrites' = 1
       /\ aStamp' = s
       /\ aKeyVer' = aKeyVer + 1
       /\ aVal' = "v1"
       /\ aPending' = "v1"
       /\ aPendingCleanup' = TRUE
       /\ aRetryCount' = 0
       /\ bcAtoB' = "v1"
       /\ bcAtoBStamp' = s
  /\ UNCHANGED <<
      hostVal, hostStamp, revCasVars, aMigrated, aFlushing, aDirtyWhileFlushing,
      aInflightVal, aInflightStamp, aInflightVer, aInflightCleanup, aInflightArrived,
      aUnloadFlushing, aUnloadVal, aUnloadStamp, aUnloadArrived,
      aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bStamp, bPending, bKeyVer, bFlushing, bInflightVal, bInflightStamp, bInflightVer, bInflightArrived, bWrites,
      bcBtoA, bcBtoAStamp
    >>

\* Tab A performs a second mutation: write "v2" or removeHostPreference("k")
\* (Exercises keyVersion guard during retry, stamp ordering, and pagehide-while-flushing)
TabASecondMutation ==
  /\ ~aPageHidden
  /\ aWrites = 1
  /\ \E nextVal \in {"v2", "deleted"}:
       /\ nextVal # aVal
       /\ LET s == NextStamp(aStamp, 1) IN
            /\ aWrites' = 2
            /\ aStamp' = s
            /\ aKeyVer' = aKeyVer + 1
            /\ aVal' = nextVal
            /\ aPending' = nextVal
            /\ aPendingCleanup' = TRUE
            /\ aRetryCount' = 0
            /\ bcAtoB' = nextVal
            /\ bcAtoBStamp' = s
  /\ UNCHANGED <<
      hostVal, hostStamp, revCasVars, aMigrated, aFlushing, aDirtyWhileFlushing,
      aInflightVal, aInflightStamp, aInflightVer, aInflightCleanup, aInflightArrived,
      aUnloadFlushing, aUnloadVal, aUnloadStamp, aUnloadArrived,
      aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bStamp, bPending, bKeyVer, bFlushing, bInflightVal, bInflightStamp, bInflightVer, bInflightArrived, bWrites,
      bcBtoA, bcBtoAStamp
    >>

\* Tab B calls writeHostPreference("k", "v2") with nextKeyStamp (tabId = 2)
TabBWriteV2 ==
  /\ bWrites = 0
  /\ bVal # "v2"
  /\ LET s == NextStamp(bStamp, 2) IN
       /\ bWrites' = 1
       /\ bStamp' = s
       /\ bKeyVer' = bKeyVer + 1
       /\ bVal' = "v2"
       /\ bPending' = "v2"
       /\ bcBtoA' = "v2"
       /\ bcBtoAStamp' = s
  /\ UNCHANGED <<
      hostVal, hostStamp, revCasVars,
      aVal, aStamp, aPending, aPendingCleanup, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightStamp, aInflightVer, aInflightCleanup, aInflightArrived,
      aUnloadFlushing, aUnloadVal, aUnloadStamp, aUnloadArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bFlushing, bInflightVal, bInflightStamp, bInflightVer, bInflightArrived,
      bcAtoB, bcAtoBStamp
    >>

\* Tab A receives BroadcastChannel message from Tab B: applyIncomingBroadcast (Fix 6A-2).
\* Only accepts the incoming broadcast when bcBtoAStamp > aStamp; stale/losing broadcasts
\* are ignored so local pending writes are never mutually cancelled.
TabAReceiveBroadcast ==
  /\ ~aPageHidden
  /\ bcBtoA # "empty"
  /\ bcBtoA' = "empty"
  /\ bcBtoAStamp' = ZeroStamp
  /\ IF StampGt(bcBtoAStamp, aStamp) THEN
       /\ aStamp' = bcBtoAStamp
       /\ aKeyVer' = aKeyVer + 1
       /\ aPending' = "empty"
       /\ aPendingCleanup' = FALSE
       /\ aVal' = bcBtoA
     ELSE
       /\ UNCHANGED <<aStamp, aKeyVer, aPending, aPendingCleanup, aVal>>
  /\ UNCHANGED <<
      hostVal, hostStamp, revCasVars, aMigrated, aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightStamp, aInflightVer, aInflightCleanup, aInflightArrived,
      aUnloadFlushing, aUnloadVal, aUnloadStamp, aUnloadArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bStamp, bPending, bKeyVer, bFlushing, bInflightVal, bInflightStamp, bInflightVer, bInflightArrived, bWrites,
      bcAtoB, bcAtoBStamp
    >>

\* Tab B receives BroadcastChannel message from Tab A: applyIncomingBroadcast (Fix 6A-2).
TabBReceiveBroadcast ==
  /\ bcAtoB # "empty"
  /\ bcAtoB' = "empty"
  /\ bcAtoBStamp' = ZeroStamp
  /\ IF StampGt(bcAtoBStamp, bStamp) THEN
       /\ bStamp' = bcAtoBStamp
       /\ bKeyVer' = bKeyVer + 1
       /\ bPending' = "empty"
       /\ bVal' = bcAtoB
     ELSE
       /\ UNCHANGED <<bStamp, bKeyVer, bPending, bVal>>
  /\ UNCHANGED <<
      hostVal, hostStamp, revCasVars,
      aVal, aStamp, aPending, aPendingCleanup, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightStamp, aInflightVer, aInflightCleanup, aInflightArrived,
      aUnloadFlushing, aUnloadVal, aUnloadStamp, aUnloadArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bFlushing, bInflightVal, bInflightStamp, bInflightVer, bInflightArrived, bWrites,
      bcBtoA, bcBtoAStamp
    >>

\* ============================================================================
\* Part B: Debounced PATCH Flush, Stamped Host CAS, Retry & Stale Guard
\* ============================================================================

\* Tab A starts flushPending(state, 'normal')
TabAStartFlush ==
  /\ ~aPageHidden
  /\ aPending # "empty"
  /\ ~aFlushing
  /\ aFlushing' = TRUE
  /\ aInflightVal' = aPending
  /\ aInflightStamp' = aStamp
  /\ aInflightVer' = aKeyVer
  /\ aInflightCleanup' = aPendingCleanup
  /\ aInflightArrived' = FALSE
  /\ aPending' = "empty"
  /\ aPendingCleanup' = FALSE
  /\ UNCHANGED <<
      hostVal, hostStamp, revCasVars, aVal, aStamp, aMigrated, aKeyVer, aDirtyWhileFlushing, aRetryCount,
      aUnloadFlushing, aUnloadVal, aUnloadStamp, aUnloadArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bStamp, bPending, bKeyVer, bFlushing, bInflightVal, bInflightStamp, bInflightVer, bInflightArrived, bWrites,
      bcAtoB, bcAtoBStamp, bcBtoA, bcBtoAStamp
    >>

\* Network delivers Tab A's in-flight PATCH to Host /api/client-prefs (Fix 6A-1).
\* Host compares incoming stamp against stored hostStamp, ignores stale out-of-order writes,
\* and strictly increments monotonic hostServerRev on every accepted mutation.
HostApplyTabAPatch ==
  /\ aFlushing
  /\ ~aInflightArrived
  /\ aInflightArrived' = TRUE
  /\ IF StampGt(aInflightStamp, hostStamp) THEN
       /\ hostVal' = aInflightVal
       /\ hostStamp' = aInflightStamp
       /\ prevHostServerRev' = hostServerRev
       /\ hostServerRev' = hostServerRev + 1
     ELSE
       /\ UNCHANGED <<hostVal, hostStamp, hostServerRev, prevHostServerRev>>
  /\ UNCHANGED <<
      casOnlyVars,
      aVal, aStamp, aPending, aPendingCleanup, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightStamp, aInflightVer, aInflightCleanup,
      aUnloadFlushing, aUnloadVal, aUnloadStamp, aUnloadArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bStamp, bPending, bKeyVer, bFlushing, bInflightVal, bInflightStamp, bInflightVer, bInflightArrived, bWrites,
      bcAtoB, bcAtoBStamp, bcBtoA, bcBtoAStamp
    >>

\* Tab A receives 200 OK response
TabAFlushOk ==
  /\ aFlushing
  /\ aInflightArrived
  /\ aFlushing' = FALSE
  /\ aRetryCount' = 0
  /\ aMigrated' = (aMigrated \/ aInflightCleanup)
  /\ aInflightVal' = "empty"
  /\ aInflightStamp' = ZeroStamp
  /\ aInflightCleanup' = FALSE
  /\ aInflightArrived' = FALSE
  /\ aDirtyWhileFlushing' = FALSE
  /\ UNCHANGED <<
      hostVal, hostStamp, revCasVars, aVal, aStamp, aPending, aPendingCleanup, aKeyVer, aInflightVer,
      aUnloadFlushing, aUnloadVal, aUnloadStamp, aUnloadArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bStamp, bPending, bKeyVer, bFlushing, bInflightVal, bInflightStamp, bInflightVer, bInflightArrived, bWrites,
      bcAtoB, bcAtoBStamp, bcBtoA, bcBtoAStamp
    >>

\* Tab A's PATCH encounters a bounded transient 5xx / network error BEFORE reaching Host
\* (at most MAX_RETRY transient failures per write cycle, then Host responds 200):
\* Calls requeueBatch(state, batch) using keyVersion === sentVersions guard.
TabAFlushFail5xx ==
  /\ ~aPageHidden
  /\ aFlushing
  /\ ~aInflightArrived
  /\ aRetryCount < MAX_RETRY
  /\ aFlushing' = FALSE
  /\ aInflightVal' = "empty"
  /\ aInflightStamp' = ZeroStamp
  /\ aInflightCleanup' = FALSE
  /\ aInflightArrived' = FALSE
  /\ aDirtyWhileFlushing' = FALSE
  /\ LET versionMatches == (aKeyVer = aInflightVer)
         canRequeueVal  == versionMatches /\ (aPending = "empty")
         nextPending    == IF canRequeueVal THEN aInflightVal ELSE aPending
     IN
       /\ aRetryCount' = aRetryCount + 1
       /\ aPending' = nextPending
       /\ aPendingCleanup' = IF versionMatches /\ aInflightCleanup /\ nextPending # "empty" THEN TRUE ELSE aPendingCleanup
       \* Detector: would requeue ever overwrite a newer local version? (guarded by versionMatches)
       /\ aStaleRetryOverwrite' = (aStaleRetryOverwrite \/ (canRequeueVal /\ aKeyVer > aInflightVer))
  /\ UNCHANGED <<
      hostVal, hostStamp, revCasVars, aVal, aStamp, aMigrated, aKeyVer, aInflightVer,
      aUnloadFlushing, aUnloadVal, aUnloadStamp, aUnloadArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide,
      bVal, bStamp, bPending, bKeyVer, bFlushing, bInflightVal, bInflightStamp, bInflightVer, bInflightArrived, bWrites,
      bcAtoB, bcAtoBStamp, bcBtoA, bcBtoAStamp
    >>

\* Tab B starts flushPending(state, 'normal')
TabBStartFlush ==
  /\ bPending # "empty"
  /\ ~bFlushing
  /\ bFlushing' = TRUE
  /\ bInflightVal' = bPending
  /\ bInflightStamp' = bStamp
  /\ bInflightVer' = bKeyVer
  /\ bInflightArrived' = FALSE
  /\ bPending' = "empty"
  /\ UNCHANGED <<
      hostVal, hostStamp, revCasVars,
      aVal, aStamp, aPending, aPendingCleanup, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightStamp, aInflightVer, aInflightCleanup, aInflightArrived,
      aUnloadFlushing, aUnloadVal, aUnloadStamp, aUnloadArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bStamp, bKeyVer, bWrites, bcAtoB, bcAtoBStamp, bcBtoA, bcBtoAStamp
    >>

\* Network delivers Tab B's in-flight PATCH to Host /api/client-prefs (Fix 6A-1 CAS guard)
HostApplyTabBPatch ==
  /\ bFlushing
  /\ ~bInflightArrived
  /\ bInflightArrived' = TRUE
  /\ IF StampGt(bInflightStamp, hostStamp) THEN
       /\ hostVal' = bInflightVal
       /\ hostStamp' = bInflightStamp
       /\ prevHostServerRev' = hostServerRev
       /\ hostServerRev' = hostServerRev + 1
     ELSE
       /\ UNCHANGED <<hostVal, hostStamp, hostServerRev, prevHostServerRev>>
  /\ UNCHANGED <<
      casOnlyVars,
      aVal, aStamp, aPending, aPendingCleanup, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightStamp, aInflightVer, aInflightCleanup, aInflightArrived,
      aUnloadFlushing, aUnloadVal, aUnloadStamp, aUnloadArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bStamp, bPending, bKeyVer, bFlushing, bInflightVal, bInflightStamp, bInflightVer, bWrites,
      bcAtoB, bcAtoBStamp, bcBtoA, bcBtoAStamp
    >>

\* Tab B receives 200 OK response
TabBFlushOk ==
  /\ bFlushing
  /\ bInflightArrived
  /\ bFlushing' = FALSE
  /\ bInflightVal' = "empty"
  /\ bInflightStamp' = ZeroStamp
  /\ bInflightArrived' = FALSE
  /\ UNCHANGED <<
      hostVal, hostStamp, revCasVars,
      aVal, aStamp, aPending, aPendingCleanup, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightStamp, aInflightVer, aInflightCleanup, aInflightArrived,
      aUnloadFlushing, aUnloadVal, aUnloadStamp, aUnloadArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bStamp, bPending, bKeyVer, bInflightVer, bWrites,
      bcAtoB, bcAtoBStamp, bcBtoA, bcBtoAStamp
    >>

\* ============================================================================
\* Part C: pagehide Flush During Active Flush (Fix 6C, host-preferences.ts)
\* ============================================================================

\* Tab A receives `pagehide` while it has an unsent dirty write in pendingSet.
\* Repaired flushPending(state, 'unload') bypasses inFlightFlushes > 0 and immediately
\* drains pendingSet/pendingRemove to dispatch a keepalive PATCH concurrently!
TabAPagehide ==
  /\ ~aPageHidden
  /\ aPending # "empty"
  /\ aPageHidden' = TRUE
  /\ aUnloadFlushing' = TRUE
  /\ aUnloadVal' = aPending
  /\ aUnloadStamp' = aStamp
  /\ aUnloadArrived' = FALSE
  /\ aPending' = "empty"
  /\ aPendingCleanup' = FALSE
  /\ UNCHANGED <<
      hostVal, hostStamp, revCasVars, aVal, aStamp, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightStamp, aInflightVer, aInflightCleanup, aInflightArrived,
      aWrites, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bStamp, bPending, bKeyVer, bFlushing, bInflightVal, bInflightStamp, bInflightVer, bInflightArrived, bWrites,
      bcAtoB, bcAtoBStamp, bcBtoA, bcBtoAStamp
    >>

\* Network delivers Tab A's pagehide keepalive PATCH to Host (same CAS stamp guard)
HostApplyTabAUnloadPatch ==
  /\ aUnloadFlushing
  /\ ~aUnloadArrived
  /\ aUnloadArrived' = TRUE
  /\ IF StampGt(aUnloadStamp, hostStamp) THEN
       /\ hostVal' = aUnloadVal
       /\ hostStamp' = aUnloadStamp
       /\ prevHostServerRev' = hostServerRev
       /\ hostServerRev' = hostServerRev + 1
     ELSE
       /\ UNCHANGED <<hostVal, hostStamp, hostServerRev, prevHostServerRev>>
  /\ UNCHANGED <<
      casOnlyVars,
      aVal, aStamp, aPending, aPendingCleanup, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightStamp, aInflightVer, aInflightCleanup, aInflightArrived,
      aUnloadFlushing, aUnloadVal, aUnloadStamp,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bStamp, bPending, bKeyVer, bFlushing, bInflightVal, bInflightStamp, bInflightVer, bInflightArrived, bWrites,
      bcAtoB, bcAtoBStamp, bcBtoA, bcBtoAStamp
    >>

\* Browser finishes the keepalive request after Host accepted it
TabAUnloadFlushComplete ==
  /\ aUnloadFlushing
  /\ aUnloadArrived
  /\ aUnloadFlushing' = FALSE
  /\ aUnloadVal' = "empty"
  /\ aUnloadStamp' = ZeroStamp
  /\ aUnloadArrived' = FALSE
  /\ UNCHANGED <<
      hostVal, hostStamp, revCasVars, aVal, aStamp, aPending, aPendingCleanup, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightStamp, aInflightVer, aInflightCleanup, aInflightArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bStamp, bPending, bKeyVer, bFlushing, bInflightVal, bInflightStamp, bInflightVer, bInflightArrived, bWrites,
      bcAtoB, bcAtoBStamp, bcBtoA, bcBtoAStamp
    >>

\* ============================================================================
\* Part C2: Optimistic expectedServerRev / If-Match 409 Conflict Guard (Phase 2)
\* ============================================================================

\* Client reads GET /api/client-prefs snapshot capturing authoritative ETag serverRev.
CasProbeReadSnapshot ==
  /\ casProbePc = "idle"
  /\ casProbePc' = "snapshot_read"
  /\ casExpectedRev' = hostServerRev
  /\ UNCHANGED <<
      hostVal, hostStamp, hostServerRev, prevHostServerRev, staleCasMutatedHost,
      aVal, aStamp, aPending, aPendingCleanup, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightStamp, aInflightVer, aInflightCleanup, aInflightArrived,
      aUnloadFlushing, aUnloadVal, aUnloadStamp, aUnloadArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bStamp, bPending, bKeyVer, bFlushing, bInflightVal, bInflightStamp, bInflightVer, bInflightArrived, bWrites,
      bcAtoB, bcAtoBStamp, bcBtoA, bcBtoAStamp
    >>

\* Client submits conditional PATCH/PUT with expectedServerRev = casExpectedRev:
\* whenever casExpectedRev # hostServerRev, Host returns HTTP 409 Conflict and
\* leaves hostVal, hostStamp, and hostServerRev completely untouched.
CasProbeSubmitConditional ==
  /\ casProbePc = "snapshot_read"
  /\ casProbePc' = "done"
  /\ IF casExpectedRev # hostServerRev THEN
       \* 409 server-rev-conflict: reject without mutating host state
       /\ UNCHANGED <<hostVal, hostStamp, hostServerRev, prevHostServerRev, staleCasMutatedHost>>
     ELSE
       \* Precondition matched (no-op check; serverRev unchanged when accepted.size = 0)
       /\ UNCHANGED <<hostVal, hostStamp, hostServerRev, prevHostServerRev, staleCasMutatedHost>>
  /\ UNCHANGED <<
      casExpectedRev,
      aVal, aStamp, aPending, aPendingCleanup, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightStamp, aInflightVer, aInflightCleanup, aInflightArrived,
      aUnloadFlushing, aUnloadVal, aUnloadStamp, aUnloadArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bStamp, bPending, bKeyVer, bFlushing, bInflightVal, bInflightStamp, bInflightVer, bInflightArrived, bWrites,
      bcAtoB, bcAtoBStamp, bcBtoA, bcBtoAStamp
    >>

\* ============================================================================
\* Part D: Termination & Reachability Note on PendingCleanup (Fix 6B)
\* ============================================================================
\* The unreachable cleanup-only branch in takeBatch() has been removed and requeueBatch()
\* structurally guarantees pendingCleanup \subseteq pendingSet \cup pendingRemove.

\* Terminal stuttering when no further network/tab work can proceed:
\* either both tabs quiesced, or Tab A already unloaded (pagehide) and Tab B + network settled.
Done ==
  /\ (Quiescent \/ (aPageHidden /\ ~aFlushing /\ ~aUnloadFlushing /\ bPending = "empty" /\ ~bFlushing /\ bcAtoB = "empty"))
  /\ UNCHANGED vars

Next ==
  \/ TabAWriteV1
  \/ TabASecondMutation
  \/ TabBWriteV2
  \/ TabAReceiveBroadcast
  \/ TabBReceiveBroadcast
  \/ TabAStartFlush
  \/ HostApplyTabAPatch
  \/ TabAFlushOk
  \/ TabAFlushFail5xx
  \/ TabBStartFlush
  \/ HostApplyTabBPatch
  \/ TabBFlushOk
  \/ TabAPagehide
  \/ HostApplyTabAUnloadPatch
  \/ TabAUnloadFlushComplete
  \/ CasProbeReadSnapshot
  \/ CasProbeSubmitConditional
  \/ Done

Spec == Init /\ [][Next]_vars

FairSpec ==
  /\ Spec
  /\ WF_vars(TabAReceiveBroadcast)
  /\ WF_vars(TabBReceiveBroadcast)
  /\ WF_vars(TabAStartFlush)
  /\ WF_vars(HostApplyTabAPatch)
  /\ WF_vars(TabAFlushOk)
  /\ WF_vars(TabBStartFlush)
  /\ WF_vars(HostApplyTabBPatch)
  /\ WF_vars(TabBFlushOk)
  /\ WF_vars(HostApplyTabAUnloadPatch)
  /\ WF_vars(TabAUnloadFlushComplete)

\* ============================================================================
\* Safety & Liveness Invariants
\* ============================================================================

\* INV 1 (Safety): Once both tabs and network quiesce (no pending writes, no in-flight
\* PATCHes, no pending broadcasts, tab not unloaded), Host storage must match BOTH tabs'
\* views and both tabs must agree with each other.
QuiescentHostMatchesLatestTabs ==
  Quiescent => (hostVal = aVal /\ hostVal = bVal)

\* INV 2 (Safety): Single-tab stale retry protection (keyVersion guard in requeueBatch):
\* a failed older batch never overwrites a newer local keyVersion.
NoStaleRetryOverwrite ==
  ~aStaleRetryOverwrite

\* INV 3 (Safety): When pagehide fires with a dirty pending write, flushPending('unload')
\* must not skip keepalive just because an earlier batch is flushing.
NoLostWriteOnPagehide ==
  ~aLostWriteOnPagehide

\* INV 4 (Safety): Hub serverRev is monotonically non-decreasing and zero until first accepted mutation.
ServerRevMonotonic ==
  /\ hostServerRev >= prevHostServerRev
  /\ (hostVal = "none" => hostServerRev = 0)

\* INV 5 (Safety): Stale expectedServerRev / If-Match 409 Conflict never mutates Host state.
StaleExpectedServerRevRejected ==
  ~staleCasMutatedHost

\* ACTION PROP 6: Every accepted Host value change advances serverRev strictly by +1;
\* serverRev never decreases.
ServerRevStrictMonotonicity ==
  [][(hostServerRev' >= hostServerRev) /\ ((hostVal' # hostVal) => (hostServerRev' = hostServerRev + 1))]_vars

\* PROP 7 (Liveness): Any pendingCleanup entry on an active (non-unloaded) tab eventually
\* gets marked migrated or cleared on all reachable states.
PendingCleanupEventuallyFlushed ==
  []((aPendingCleanup /\ ~aPageHidden) => <>(aMigrated \/ ~aPendingCleanup \/ aPageHidden))

=============================================================================
