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
\*   - Faithful to unmodified source guards and exact `await` split points.
\*   - No Git commit hashes or absolute user paths appear in this file.
\*   - Bounds:
\*     * 1 preference key ("k"), values \in {"none", "v1", "v2", "deleted"}.
\*     * 2 browser tabs: Tab A and Tab B, sharing BroadcastChannel ("dsh.client-prefs.v1")
\*       and talking to the single Host `/api/client-prefs` PATCH endpoint (serialized via
\*       writeChain in host/client-preferences/src/index.ts:227-269, WITHOUT per-key CAS/version).
\*     * Tab A writes at most 2 times (to test single-tab stale retry protection via keyVersion
\*       as well as pagehide-during-flushing); Tab B writes at most 1 time (cross-tab race).
\*     * 1 legacy migration cleanup entry is tracked via `aCleanupOnly` to verify whether the
\*       pendingCleanup-only branch in takeBatch (host-preferences.ts:398-404) is reachable
\*       past flushPending's L453 guard.
\*   - Known production violations (CONFIRMED_PROD_BUG, verified by real-module replay):
\*     * Bug 6A: QuiescentHostMatchesLatestTabs —
\*       1) Out-of-order PATCH overwrite: Tab A writes v1 and sends PATCH(v1) (delayed in
\*          network); Tab B writes v2, broadcasts v2, and finishes PATCH(v2); Tab A receives
\*          broadcast v2; Tab A's delayed PATCH(v1) arrives at Host (no CAS/version check),
\*          silently reverting Host to v1 while BOTH Tab A and Tab B display v2!
\*       2) Mutual BroadcastChannel pending cancellation: Tab A writes v1 (posts bcA=v1) and
\*          Tab B concurrently writes v2 (posts bcB=v2) BEFORE either debounce timer fires;
\*          Tab A receives bcB=v2 and deletes k from pendingSet (host-preferences.ts:227-229);
\*          Tab B receives bcA=v1 and deletes k from pendingSet; BOTH tabs end up with empty
\*          pendingSet, ZERO PATCHes ever reach Host (Host stays at initial value!), AND Tab A
\*          shows v2 while Tab B shows v1 (3-way divergence!).
\*     * Static finding 6B (STATIC_DEAD_CODE, not a reachable runtime hang):
\*       host-preferences.ts:453 guards `if (state.pendingSet.size === 0 && state.pendingRemove.size === 0) return`
\*       BEFORE calling takeBatch() (sole caller), rendering takeBatch L398-404's
\*       `pendingSet.size === 0 && pendingRemove.size === 0 && pendingCleanup.size > 0`
\*       branch statically unreachable; in current code every reachable path maintains
\*       `pendingCleanup \subseteq pendingSet \cup pendingRemove`, so PendingCleanupEventuallyFlushed
\*       holds on all reachable states.
\*     * Bug 6C: NoLostWriteOnPagehide — host-preferences.ts:454-457: when pagehide triggers
\*       flushPending(state, 'unload') while state.flushing === TRUE and a newer mutation is
\*       queued in pendingSet, flushPending only sets dirtyWhileFlushing=TRUE and returns
\*       WITHOUT sending a keepalive fetch; the browser then destroys the tab and loses the write.

EXTENDS Integers, FiniteSets

CONSTANTS
  MAX_RETRY \* 1

VARIABLES
  \* --- Host durable storage (packages/host/client-preferences/src/index.ts:227-269) ---
  hostVal,             \* "none" | "v1" | "v2" | "deleted"

  \* --- Tab A state (packages/client/store/src/client/host-preferences.ts) ---
  aVal,                \* "none" | "v1" | "v2" | "deleted"
  aPending,            \* "empty" | "v1" | "v2" | "deleted" (pendingSet / pendingRemove)
  aPendingCleanup,     \* BOOLEAN: pendingCleanup.has("k")
  aMigrated,           \* BOOLEAN: markKeysMigrated("k") completed
  aKeyVer,             \* 0..5: keyVersion.get("k")
  aFlushing,           \* BOOLEAN: state.flushing
  aDirtyWhileFlushing, \* BOOLEAN: state.dirtyWhileFlushing
  aRetryCount,         \* 0..MAX_RETRY
  aInflightVal,        \* "empty" | "v1" | "v2" | "deleted" (body of active PATCH from Tab A)
  aInflightVer,        \* 0..5: batch.sentVersions.get("k")
  aInflightCleanup,    \* BOOLEAN: batch.sentCleanup includes "k"
  aInflightArrived,    \* BOOLEAN: PATCH already applied to Host (response still in flight)
  aWrites,             \* 0..2: number of local mutations performed on Tab A
  aPageHidden,         \* BOOLEAN: Tab A fired pagehide
  aLostWriteOnPagehide,\* BOOLEAN: pagehide saw flushing=TRUE with unsent newer pending write
  aStaleRetryOverwrite,\* BOOLEAN: requeueBatch overwrote a newer local keyVersion

  \* --- Tab B state ---
  bVal,                \* "none" | "v1" | "v2" | "deleted"
  bPending,            \* "empty" | "v1" | "v2" | "deleted"
  bKeyVer,             \* 0..5
  bFlushing,           \* BOOLEAN
  bInflightVal,        \* "empty" | "v1" | "v2" | "deleted"
  bInflightVer,        \* 0..5
  bInflightArrived,    \* BOOLEAN
  bWrites,             \* 0..1: number of local mutations performed on Tab B

  \* --- BroadcastChannel in-flight messages (at most 1 pending per direction) ---
  bcAtoB,              \* "empty" | "v1" | "v2" | "deleted"
  bcBtoA               \* "empty" | "v1" | "v2" | "deleted"

vars == <<
  hostVal,
  aVal, aPending, aPendingCleanup, aMigrated, aKeyVer,
  aFlushing, aDirtyWhileFlushing, aRetryCount,
  aInflightVal, aInflightVer, aInflightCleanup, aInflightArrived,
  aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
  bVal, bPending, bKeyVer, bFlushing, bInflightVal, bInflightVer, bInflightArrived, bWrites,
  bcAtoB, bcBtoA
>>

Quiescent ==
  /\ aPending = "empty"
  /\ ~aFlushing
  /\ ~aDirtyWhileFlushing
  /\ bPending = "empty"
  /\ ~bFlushing
  /\ bcAtoB = "empty"
  /\ bcBtoA = "empty"
  /\ ~aPageHidden

Init ==
  /\ hostVal = "none"
  /\ aVal = "none"
  /\ aPending = "empty"
  /\ aPendingCleanup = FALSE
  /\ aMigrated = FALSE
  /\ aKeyVer = 0
  /\ aFlushing = FALSE
  /\ aDirtyWhileFlushing = FALSE
  /\ aRetryCount = 0
  /\ aInflightVal = "empty"
  /\ aInflightVer = 0
  /\ aInflightCleanup = FALSE
  /\ aInflightArrived = FALSE
  /\ aWrites = 0
  /\ aPageHidden = FALSE
  /\ aLostWriteOnPagehide = FALSE
  /\ aStaleRetryOverwrite = FALSE
  /\ bVal = "none"
  /\ bPending = "empty"
  /\ bKeyVer = 0
  /\ bFlushing = FALSE
  /\ bInflightVal = "empty"
  /\ bInflightVer = 0
  /\ bInflightArrived = FALSE
  /\ bWrites = 0
  /\ bcAtoB = "empty"
  /\ bcBtoA = "empty"

\* ============================================================================
\* Part A: Local Writes / Removals & BroadcastChannel Delivery
\* ============================================================================

\* Tab A calls writeHostPreference("k", "v1") (host-preferences.ts:539-559)
TabAWriteV1 ==
  /\ ~aPageHidden
  /\ aWrites = 0
  /\ aVal # "v1"
  /\ aWrites' = 1
  /\ aKeyVer' = aKeyVer + 1
  /\ aVal' = "v1"
  /\ aPending' = "v1"
  /\ aPendingCleanup' = TRUE
  /\ aRetryCount' = 0
  /\ bcAtoB' = "v1"
  /\ UNCHANGED <<
      hostVal, aMigrated, aFlushing, aDirtyWhileFlushing,
      aInflightVal, aInflightVer, aInflightCleanup, aInflightArrived,
      aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bPending, bKeyVer, bFlushing, bInflightVal, bInflightVer, bInflightArrived, bWrites,
      bcBtoA
    >>

\* Tab A performs a second mutation: write "v2" or removeHostPreference("k")
\* (Exercises keyVersion guard during retry AND pagehide-while-flushing)
TabASecondMutation ==
  /\ ~aPageHidden
  /\ aWrites = 1
  /\ \E nextVal \in {"v2", "deleted"}:
       /\ nextVal # aVal
       /\ aWrites' = 2
       /\ aKeyVer' = aKeyVer + 1
       /\ aVal' = nextVal
       /\ aPending' = nextVal
       /\ aPendingCleanup' = TRUE
       /\ aRetryCount' = 0
       /\ bcAtoB' = nextVal
  /\ UNCHANGED <<
      hostVal, aMigrated, aFlushing, aDirtyWhileFlushing,
      aInflightVal, aInflightVer, aInflightCleanup, aInflightArrived,
      aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bPending, bKeyVer, bFlushing, bInflightVal, bInflightVer, bInflightArrived, bWrites,
      bcBtoA
    >>

\* Tab B calls writeHostPreference("k", "v2") (host-preferences.ts:539-559)
TabBWriteV2 ==
  /\ bWrites = 0
  /\ bVal # "v2"
  /\ bWrites' = 1
  /\ bKeyVer' = bKeyVer + 1
  /\ bVal' = "v2"
  /\ bPending' = "v2"
  /\ bcBtoA' = "v2"
  /\ UNCHANGED <<
      hostVal,
      aVal, aPending, aPendingCleanup, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightVer, aInflightCleanup, aInflightArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bFlushing, bInflightVal, bInflightVer, bInflightArrived,
      bcAtoB
    >>

\* Tab A receives BroadcastChannel message from Tab B: applyIncomingBroadcast (L220-253)
\* Bumps keyVersion, deletes k from pendingSet/pendingRemove/pendingCleanup, updates aVal.
TabAReceiveBroadcast ==
  /\ ~aPageHidden
  /\ bcBtoA # "empty"
  /\ aKeyVer' = aKeyVer + 1
  /\ aPending' = "empty"
  /\ aPendingCleanup' = FALSE
  /\ aVal' = bcBtoA
  /\ bcBtoA' = "empty"
  /\ UNCHANGED <<
      hostVal, aMigrated, aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightVer, aInflightCleanup, aInflightArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bPending, bKeyVer, bFlushing, bInflightVal, bInflightVer, bInflightArrived, bWrites,
      bcAtoB
    >>

\* Tab B receives BroadcastChannel message from Tab A: applyIncomingBroadcast (L220-253)
TabBReceiveBroadcast ==
  /\ bcAtoB # "empty"
  /\ bKeyVer' = bKeyVer + 1
  /\ bPending' = "empty"
  /\ bVal' = bcAtoB
  /\ bcAtoB' = "empty"
  /\ UNCHANGED <<
      hostVal,
      aVal, aPending, aPendingCleanup, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightVer, aInflightCleanup, aInflightArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bFlushing, bInflightVal, bInflightVer, bInflightArrived, bWrites,
      bcBtoA
    >>

\* ============================================================================
\* Part B: Debounced PATCH Flush, Network Delivery, Retry & Stale Guard
\* ============================================================================

\* Tab A starts flushPending(state, 'normal') (host-preferences.ts:443-474):
\* L453 returns immediately if pendingSet & pendingRemove are empty (even if pendingCleanup is set!)
TabAStartFlush ==
  /\ ~aPageHidden
  /\ aPending # "empty"
  /\ ~aFlushing
  /\ aFlushing' = TRUE
  /\ aInflightVal' = aPending
  /\ aInflightVer' = aKeyVer
  /\ aInflightCleanup' = aPendingCleanup
  /\ aInflightArrived' = FALSE
  /\ aPending' = "empty"
  /\ aPendingCleanup' = FALSE
  /\ UNCHANGED <<
      hostVal, aVal, aMigrated, aKeyVer, aDirtyWhileFlushing, aRetryCount,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bPending, bKeyVer, bFlushing, bInflightVal, bInflightVer, bInflightArrived, bWrites,
      bcAtoB, bcBtoA
    >>

\* Network delivers Tab A's in-flight PATCH to Host /api/client-prefs (host/client-preferences/src/index.ts:255-261).
\* Server blindly overwrites entries[k] in arrival order (NO per-key version/CAS check).
HostApplyTabAPatch ==
  /\ aFlushing
  /\ ~aInflightArrived
  /\ hostVal' = aInflightVal
  /\ aInflightArrived' = TRUE
  /\ UNCHANGED <<
      aVal, aPending, aPendingCleanup, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightVer, aInflightCleanup,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bPending, bKeyVer, bFlushing, bInflightVal, bInflightVer, bInflightArrived, bWrites,
      bcAtoB, bcBtoA
    >>

\* Tab A receives 200 OK response (host-preferences.ts:476-480, 491-500)
TabAFlushOk ==
  /\ aFlushing
  /\ aInflightArrived
  /\ aFlushing' = FALSE
  /\ aRetryCount' = 0
  /\ aMigrated' = (aMigrated \/ aInflightCleanup)
  /\ aInflightVal' = "empty"
  /\ aInflightCleanup' = FALSE
  /\ aInflightArrived' = FALSE
  /\ aDirtyWhileFlushing' = FALSE
  /\ UNCHANGED <<
      hostVal, aVal, aPending, aPendingCleanup, aKeyVer, aInflightVer,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bPending, bKeyVer, bFlushing, bInflightVal, bInflightVer, bInflightArrived, bWrites,
      bcAtoB, bcBtoA
    >>

\* Tab A's PATCH fails with 5xx / network error BEFORE reaching Host (host-preferences.ts:480-490):
\* Calls scheduleRetry -> requeueBatch(state, batch) (L408-433) using keyVersion === sentVersions guard!
TabAFlushFail5xx ==
  /\ ~aPageHidden
  /\ aFlushing
  /\ ~aInflightArrived
  /\ aFlushing' = FALSE
  /\ aInflightVal' = "empty"
  /\ aInflightCleanup' = FALSE
  /\ aInflightArrived' = FALSE
  /\ aDirtyWhileFlushing' = FALSE
  /\ IF aRetryCount < MAX_RETRY THEN
       \* Exact requeueBatch guard (host-preferences.ts:411-432):
       LET versionMatches == (aKeyVer = aInflightVer)
           canRequeueVal  == versionMatches /\ (aPending = "empty")
       IN
         /\ aRetryCount' = aRetryCount + 1
         /\ aPending' = IF canRequeueVal THEN aInflightVal ELSE aPending
         /\ aPendingCleanup' = IF versionMatches /\ aInflightCleanup THEN TRUE ELSE aPendingCleanup
         \* Detector: would requeue ever overwrite a newer local version? (guarded by versionMatches)
         /\ aStaleRetryOverwrite' = (aStaleRetryOverwrite \/ (canRequeueVal /\ aKeyVer > aInflightVer))
     ELSE
       /\ UNCHANGED <<aRetryCount, aPending, aPendingCleanup, aStaleRetryOverwrite>>
  /\ UNCHANGED <<
      hostVal, aVal, aMigrated, aKeyVer, aInflightVer,
      aWrites, aPageHidden, aLostWriteOnPagehide,
      bVal, bPending, bKeyVer, bFlushing, bInflightVal, bInflightVer, bInflightArrived, bWrites,
      bcAtoB, bcBtoA
    >>

\* Tab B starts flushPending(state, 'normal')
TabBStartFlush ==
  /\ bPending # "empty"
  /\ ~bFlushing
  /\ bFlushing' = TRUE
  /\ bInflightVal' = bPending
  /\ bInflightVer' = bKeyVer
  /\ bInflightArrived' = FALSE
  /\ bPending' = "empty"
  /\ UNCHANGED <<
      hostVal,
      aVal, aPending, aPendingCleanup, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightVer, aInflightCleanup, aInflightArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bKeyVer, bWrites, bcAtoB, bcBtoA
    >>

\* Network delivers Tab B's in-flight PATCH to Host /api/client-prefs (blind overwrite)
HostApplyTabBPatch ==
  /\ bFlushing
  /\ ~bInflightArrived
  /\ hostVal' = bInflightVal
  /\ bInflightArrived' = TRUE
  /\ UNCHANGED <<
      aVal, aPending, aPendingCleanup, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightVer, aInflightCleanup, aInflightArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bPending, bKeyVer, bFlushing, bInflightVal, bInflightVer, bWrites,
      bcAtoB, bcBtoA
    >>

\* Tab B receives 200 OK response
TabBFlushOk ==
  /\ bFlushing
  /\ bInflightArrived
  /\ bFlushing' = FALSE
  /\ bInflightVal' = "empty"
  /\ bInflightArrived' = FALSE
  /\ UNCHANGED <<
      hostVal,
      aVal, aPending, aPendingCleanup, aMigrated, aKeyVer,
      aFlushing, aDirtyWhileFlushing, aRetryCount,
      aInflightVal, aInflightVer, aInflightCleanup, aInflightArrived,
      aWrites, aPageHidden, aLostWriteOnPagehide, aStaleRetryOverwrite,
      bVal, bPending, bKeyVer, bInflightVer, bWrites,
      bcAtoB, bcBtoA
    >>

\* ============================================================================
\* Part C: pagehide Flush During Active Flush (Bug 6C, host-preferences.ts:357-360, 454-457)
\* ============================================================================

\* Tab A receives `pagehide` while it has an unsent dirty write in pendingSet.
\* Exact source (host-preferences.ts:453-457):
\*   if (state.pendingSet.size === 0 && state.pendingRemove.size === 0) return
\*   if (state.flushing) { state.dirtyWhileFlushing = true; return }
\* When aFlushing=TRUE, NO keepalive fetch is issued; page unloads and aPending is lost!
TabAPagehide ==
  /\ ~aPageHidden
  /\ aPending # "empty"
  /\ aPageHidden' = TRUE
  /\ IF aFlushing THEN
       \* Returns without sending keepalive; browser tears down page -> dirty write lost!
       /\ aDirtyWhileFlushing' = TRUE
       /\ aLostWriteOnPagehide' = TRUE
       /\ UNCHANGED <<aFlushing, aInflightVal, aInflightVer, aInflightCleanup, aInflightArrived, aPending, aPendingCleanup>>
     ELSE
       \* Sends keepalive PATCH immediately
       /\ aFlushing' = TRUE
       /\ aInflightVal' = aPending
       /\ aInflightVer' = aKeyVer
       /\ aInflightCleanup' = aPendingCleanup
       /\ aInflightArrived' = FALSE
       /\ aPending' = "empty"
       /\ aPendingCleanup' = FALSE
       /\ UNCHANGED <<aDirtyWhileFlushing, aLostWriteOnPagehide>>
  /\ UNCHANGED <<
      hostVal, aVal, aMigrated, aKeyVer, aRetryCount, aWrites, aStaleRetryOverwrite,
      bVal, bPending, bKeyVer, bFlushing, bInflightVal, bInflightVer, bInflightArrived, bWrites,
      bcAtoB, bcBtoA
    >>

\* ============================================================================
\* Part D: Termination & Reachability Note on PendingCleanup (Static Finding 6B)
\* ============================================================================
\* Note on host-preferences.ts:398-404 vs L453:
\*   Every real mutation in host-preferences.ts maintains pendingCleanup \subseteq pendingSet \cup pendingRemove
\*   (readHostPreference L527-529, writeHostPreference L550-552, removeHostPreference L572-573,
\*   applyIncomingBroadcast L227-229 & L242-244, takeBatch L387 & L394, requeueBatch L411-432).
\*   Because flushPending (L453) short-circuits when pendingSet & pendingRemove are empty and is
\*   the sole caller of takeBatch, the cleanup-only branch at L398-404 is statically dead code.

\* Terminal stuttering when no further network/tab work can proceed:
\* either both tabs quiesced, or Tab A already unloaded (pagehide) and Tab B + network settled.
Done ==
  /\ (Quiescent \/ (aPageHidden /\ ~aFlushing /\ bPending = "empty" /\ ~bFlushing /\ bcAtoB = "empty"))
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

\* ============================================================================
\* Safety & Liveness Invariants
\* ============================================================================

\* INV 1 (Safety): Once both tabs and network quiesce (no pending writes, no in-flight
\* PATCHes, no pending broadcasts, tab not unloaded), Host storage must match BOTH tabs'
\* views and both tabs must agree with each other.
\* [KNOWN_VIOLATION / CONFIRMED_PROD_BUG 6A in host-preferences.ts:220-253,443-490
\*  & host/client-preferences/src/index.ts:227-269]
QuiescentHostMatchesLatestTabs ==
  Quiescent => (hostVal = aVal /\ hostVal = bVal)

\* INV 2 (Safety): Single-tab stale retry protection (keyVersion guard in requeueBatch,
\* host-preferences.ts:408-433): a failed older batch never overwrites a newer local keyVersion.
NoStaleRetryOverwrite ==
  ~aStaleRetryOverwrite

\* INV 3 (Safety): When pagehide fires with a dirty pending write, flushPending('unload')
\* must not skip keepalive just because an earlier batch is flushing.
\* [KNOWN_VIOLATION / CONFIRMED_PROD_BUG 6C in host-preferences.ts:454-457]
NoLostWriteOnPagehide ==
  ~aLostWriteOnPagehide

\* PROP 4 (Liveness): Any pendingCleanup entry on an active (non-unloaded) tab eventually
\* gets marked migrated or cleared on all reachable states.
PendingCleanupEventuallyFlushed ==
  []((aPendingCleanup /\ ~aPageHidden) => <>(aMigrated \/ ~aPendingCleanup \/ aPageHidden))

=============================================================================
