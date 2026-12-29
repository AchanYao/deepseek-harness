----------------------- MODULE DirectAttachAndBackpressure -----------------------
\* Formal model of DSH Cloud Hub Phase 2+3 Direct-Attach fast path, PTY v10
\* 256 KiB credit-window flow control, and zero-DB `dsh-relay` TCP source
\* read-pause backpressure + cgroup v2 OOM hysteresis eviction.
\*
\* Covered source files:
\*   - apps/desktop/src/direct-attach.ts
\*   - apps/desktop/src/direct-attach-worker.ts
\*   - apps/dshd/src/pty-host.ts
\*   - apps/dshd/src/pty-client.ts
\*   - apps/dsh-relay/src/auth.ts
\*   - apps/dsh-relay/src/memory-guard.ts
\*   - apps/dsh-relay/src/server.ts
\*   - packages/host/authentication-session/src/auth-epoch.ts
\*
\* Design & fidelity notes:
\*   - No Git commit hashes or absolute user paths appear in this file.
\*   - DirectAttachTicket lifecycle (Electron utilityProcess + MessagePortMain ->
\*     Unix 0600 IPC socket & Web Tailscale MagicDNS WSS):
\*       * Every ticket carries (authEpoch, expiresAt, scope, transport, socketSecure).
\*       * Attach requires: ticketEpoch >= hubAuthEpoch, nowTick < ticketExpiry,
\*         scope = "pty", and for electron_ipc strict Unix 0600 non-symlink ownership.
\*       * Bumping hubAuthEpoch immediately closes all attached streams bound to
\*         older epochs and rejects subsequent stale attaches.
\*       * Advancing nowTick past ticketExpiry immediately closes expired streams
\*         and rejects subsequent expired attaches.
\*   - PTY v10 credit-window flow control (scaled units; 2 units = 256 KiB window):
\*       * Sender tracks remaining receiver credit budget (`ptyCredits >= 0`) and
\*         only emits DATA frames while `ptyCredits > 0`, never exceeding receiver
\*         budget (`ptyCredits + ptyInFlight <= PtyCreditWindow`).
\*       * Receiver consumption replenishes credits via CREDIT_GRANT frames.
\*   - Zero-DB `dsh-relay` TCP backpressure & cgroup v2 OOM hysteresis eviction:
\*       * 2 concurrent routes (`r1`, `r2`) with scaled watermarks:
\*         `RelayLowWater = 1` (64 KiB) < `RelayHighWater = 3` (256 KiB).
\*       * Reaching `buffered >= RelayHighWater` pauses source reads immediately
\*         (`source.socket.pause()`); source reads stay paused through the
\*         hysteresis band and resume ONLY when `buffered <= RelayLowWater`.
\*       * cgroup v2 / RSS memory pressure uses hysteresis thresholds
\*         `MemRecoverLow = 2` (70%) < `MemEvictHigh = 4` (85%).
\*       * Entering `evicting` rejects all new route admissions (HTTP 503),
\*         deterministically evicts the highest-buffered active victim first,
\*         and exits `evicting` ONLY when memory drops to `<= MemRecoverLow`.

EXTENDS Integers, FiniteSets

CONSTANTS
  MaxAuthEpoch,     \* 1
  MaxTime,          \* 2
  PtyCreditWindow,  \* 2 (scaled 256 KiB budget)
  PtyMaxPending,    \* 2 (bounded pending output queue)
  RelayLowWater,    \* 1 (64 KiB resume watermark)
  RelayHighWater,   \* 3 (256 KiB pause watermark)
  MemRecoverLow,    \* 2 (70% hysteresis recovery watermark)
  MemEvictHigh,     \* 4 (85% hysteresis eviction trigger)
  MemMax,           \* 4 (100% ceiling)
  MaxMemSpikes      \* 2 (bounds external RSS spikes so OOM recovery liveness holds)

Tickets == {"t1", "t2"}
Routes == {"r1", "r2"}
TicketStates == {"unissued", "minted", "attached", "closed", "rejected"}
TicketScopes == {"pty", "wrong_scope"}
TicketTransports == {"electron_ipc", "web_tailscale_wss"}

\* Allowed (scope, transport, socketSecure) profiles exercised for ticket t2:
\* covers valid Electron 0600 IPC, insecure Electron socket (rejected),
\* valid Web Tailscale WSS, and wrong-scope ticket (rejected).
T2Profiles == {
  <<"pty", "electron_ipc", TRUE>>,
  <<"pty", "electron_ipc", FALSE>>,
  <<"pty", "web_tailscale_wss", TRUE>>,
  <<"wrong_scope", "web_tailscale_wss", TRUE>>
}

VARIABLES
  \* --- Hub authEpoch, monotonic clock & DirectAttachTicket state ---
  hubAuthEpoch,         \* 0..MaxAuthEpoch
  nowTick,              \* 0..MaxTime
  ticketState,          \* [Tickets -> TicketStates]
  ticketEpoch,          \* [Tickets -> 0..MaxAuthEpoch]
  ticketExpiry,         \* [Tickets -> 1..MaxTime]
  ticketScope,          \* [Tickets -> TicketScopes]
  ticketTransport,      \* [Tickets -> TicketTransports]
  ticketSocketSecure,   \* [Tickets -> BOOLEAN]

  \* --- PTY v10 256 KiB credit-window flow control ---
  ptyCredits,           \* 0..PtyCreditWindow
  ptyPendingOut,        \* 0..PtyMaxPending
  ptyInFlight,          \* 0..PtyCreditWindow

  \* --- Zero-DB dsh-relay TCP backpressure & cgroup v2 OOM hysteresis ---
  routeActive,          \* [Routes -> BOOLEAN]
  routeBuffered,        \* [Routes -> 0..RelayHighWater]
  routePaused,          \* [Routes -> BOOLEAN]
  memUsage,             \* 0..MemMax
  evicting,             \* BOOLEAN: RelayMemoryGuard hysteresis latch
  memSpikes,            \* 0..MaxMemSpikes
  lastEvictedMaxBuf,    \* BOOLEAN: every eviction chose a highest-buffered active route
  admittedWhileEvicting \* BOOLEAN: detector flag (must always remain FALSE)

vars == <<
  hubAuthEpoch, nowTick,
  ticketState, ticketEpoch, ticketExpiry, ticketScope, ticketTransport, ticketSocketSecure,
  ptyCredits, ptyPendingOut, ptyInFlight,
  routeActive, routeBuffered, routePaused,
  memUsage, evicting, memSpikes, lastEvictedMaxBuf, admittedWhileEvicting
>>

HasAttachedStream(states) ==
  \E t \in Tickets : states[t] = "attached"

Init ==
  /\ hubAuthEpoch = 0
  /\ nowTick = 0
  /\ ticketState = [t \in Tickets |-> IF t = "t1" THEN "minted" ELSE "unissued"]
  /\ ticketEpoch = [t \in Tickets |-> 0]
  /\ ticketExpiry = [t \in Tickets |-> IF t = "t1" THEN 1 ELSE MaxTime]
  /\ ticketScope = [t \in Tickets |-> "pty"]
  /\ ticketTransport = [t \in Tickets |-> "electron_ipc"]
  /\ ticketSocketSecure = [t \in Tickets |-> TRUE]
  /\ ptyCredits = PtyCreditWindow
  /\ ptyPendingOut = 0
  /\ ptyInFlight = 0
  /\ routeActive = [r \in Routes |-> FALSE]
  /\ routeBuffered = [r \in Routes |-> 0]
  /\ routePaused = [r \in Routes |-> FALSE]
  /\ memUsage = 2
  /\ evicting = FALSE
  /\ memSpikes = 0
  /\ lastEvictedMaxBuf = TRUE
  /\ admittedWhileEvicting = FALSE

\* ============================================================================
\* Part A: DirectAttachTicket Lifecycle (Electron IPC 0600 & Web Tailscale WSS)
\* ============================================================================

\* Mint ticket t2 at current hubAuthEpoch across valid & invalid security profiles.
MintTicketT2 ==
  /\ ticketState["t2"] = "unissued"
  /\ \E prof \in T2Profiles :
       /\ ticketState' = [ticketState EXCEPT !["t2"] = "minted"]
       /\ ticketEpoch' = [ticketEpoch EXCEPT !["t2"] = hubAuthEpoch]
       /\ ticketExpiry' = [ticketExpiry EXCEPT !["t2"] = MaxTime]
       /\ ticketScope' = [ticketScope EXCEPT !["t2"] = prof[1]]
       /\ ticketTransport' = [ticketTransport EXCEPT !["t2"] = prof[2]]
       /\ ticketSocketSecure' = [ticketSocketSecure EXCEPT !["t2"] = prof[3]]
  /\ UNCHANGED <<
      hubAuthEpoch, nowTick,
      ptyCredits, ptyPendingOut, ptyInFlight,
      routeActive, routeBuffered, routePaused,
      memUsage, evicting, memSpikes, lastEvictedMaxBuf, admittedWhileEvicting
    >>

\* Attempt to attach a minted ticket (verifyDirectAttachTicketLocal + verifyLocalSocketPermissions).
AttemptAttach(t) ==
  /\ ticketState[t] = "minted"
  /\ LET valid ==
           /\ ticketEpoch[t] >= hubAuthEpoch
           /\ nowTick < ticketExpiry[t]
           /\ ticketScope[t] = "pty"
           /\ (ticketTransport[t] = "electron_ipc" => ticketSocketSecure[t])
     IN
       ticketState' = [ticketState EXCEPT ![t] = IF valid THEN "attached" ELSE "rejected"]
  /\ UNCHANGED <<
      hubAuthEpoch, nowTick,
      ticketEpoch, ticketExpiry, ticketScope, ticketTransport, ticketSocketSecure,
      ptyCredits, ptyPendingOut, ptyInFlight,
      routeActive, routeBuffered, routePaused,
      memUsage, evicting, memSpikes, lastEvictedMaxBuf, admittedWhileEvicting
    >>

\* Clean client/renderer detach of an active direct-attach bridge.
DetachTicket(t) ==
  /\ ticketState[t] = "attached"
  /\ LET nextStates == [ticketState EXCEPT ![t] = "closed"] IN
       /\ ticketState' = nextStates
       /\ IF HasAttachedStream(nextStates) THEN
            UNCHANGED <<ptyCredits, ptyPendingOut, ptyInFlight>>
          ELSE
            /\ ptyCredits' = PtyCreditWindow
            /\ ptyPendingOut' = 0
            /\ ptyInFlight' = 0
  /\ UNCHANGED <<
      hubAuthEpoch, nowTick,
      ticketEpoch, ticketExpiry, ticketScope, ticketTransport, ticketSocketSecure,
      routeActive, routeBuffered, routePaused,
      memUsage, evicting, memSpikes, lastEvictedMaxBuf, admittedWhileEvicting
    >>

\* Hub bumps authEpoch (e.g., password change / revoke-all -> AuthEpochController ->
\* DesktopDirectAttachCoordinator.revokeAuthEpoch): immediately closes all active
\* streams bound to older epochs and fences any subsequent attach attempts.
HubBumpAuthEpoch ==
  /\ hubAuthEpoch < MaxAuthEpoch
  /\ LET nextEpoch == hubAuthEpoch + 1
         nextStates == [t \in Tickets |->
           IF ticketState[t] = "attached" /\ ticketEpoch[t] < nextEpoch
           THEN "closed"
           ELSE ticketState[t]]
     IN
       /\ hubAuthEpoch' = nextEpoch
       /\ ticketState' = nextStates
       /\ IF HasAttachedStream(nextStates) THEN
            UNCHANGED <<ptyCredits, ptyPendingOut, ptyInFlight>>
          ELSE
            /\ ptyCredits' = PtyCreditWindow
            /\ ptyPendingOut' = 0
            /\ ptyInFlight' = 0
  /\ UNCHANGED <<
      nowTick,
      ticketEpoch, ticketExpiry, ticketScope, ticketTransport, ticketSocketSecure,
      routeActive, routeBuffered, routePaused,
      memUsage, evicting, memSpikes, lastEvictedMaxBuf, admittedWhileEvicting
    >>

\* Monotonic wall-clock tick: expiryTimer fires immediately for any active stream
\* whose ticketExpiry <= nowTick'.
AdvanceClock ==
  /\ nowTick < MaxTime
  /\ LET nextTime == nowTick + 1
         nextStates == [t \in Tickets |->
           IF ticketState[t] = "attached" /\ ticketExpiry[t] <= nextTime
           THEN "closed"
           ELSE ticketState[t]]
     IN
       /\ nowTick' = nextTime
       /\ ticketState' = nextStates
       /\ IF HasAttachedStream(nextStates) THEN
            UNCHANGED <<ptyCredits, ptyPendingOut, ptyInFlight>>
          ELSE
            /\ ptyCredits' = PtyCreditWindow
            /\ ptyPendingOut' = 0
            /\ ptyInFlight' = 0
  /\ UNCHANGED <<
      hubAuthEpoch,
      ticketEpoch, ticketExpiry, ticketScope, ticketTransport, ticketSocketSecure,
      routeActive, routeBuffered, routePaused,
      memUsage, evicting, memSpikes, lastEvictedMaxBuf, admittedWhileEvicting
    >>

\* ============================================================================
\* Part B: PTY v10 256 KiB Credit-Window Flow Control (pty-host.ts / pty-client.ts)
\* ============================================================================

\* Detached PTY child writes stdout/stderr chunk into pending output buffer.
PtyProduceOutput ==
  /\ HasAttachedStream(ticketState)
  /\ ptyPendingOut < PtyMaxPending
  /\ ptyPendingOut' = ptyPendingOut + 1
  /\ UNCHANGED <<
      hubAuthEpoch, nowTick,
      ticketState, ticketEpoch, ticketExpiry, ticketScope, ticketTransport, ticketSocketSecure,
      ptyCredits, ptyInFlight,
      routeActive, routeBuffered, routePaused,
      memUsage, evicting, memSpikes, lastEvictedMaxBuf, admittedWhileEvicting
    >>

\* dshd-pty #flushClientOutput: transmits DATA chunk ONLY while ptyCredits > 0.
PtyFlushData ==
  /\ HasAttachedStream(ticketState)
  /\ ptyPendingOut > 0
  /\ ptyCredits > 0
  /\ ptyPendingOut' = ptyPendingOut - 1
  /\ ptyCredits' = ptyCredits - 1
  /\ ptyInFlight' = ptyInFlight + 1
  /\ UNCHANGED <<
      hubAuthEpoch, nowTick,
      ticketState, ticketEpoch, ticketExpiry, ticketScope, ticketTransport, ticketSocketSecure,
      routeActive, routeBuffered, routePaused,
      memUsage, evicting, memSpikes, lastEvictedMaxBuf, admittedWhileEvicting
    >>

\* Client consumes in-flight PTY output and sends CREDIT_GRANT replenishing budget.
PtyClientAckAndGrant ==
  /\ HasAttachedStream(ticketState)
  /\ ptyInFlight > 0
  /\ ptyInFlight' = ptyInFlight - 1
  /\ ptyCredits' = IF ptyCredits + 1 <= PtyCreditWindow THEN ptyCredits + 1 ELSE PtyCreditWindow
  /\ UNCHANGED <<
      hubAuthEpoch, nowTick,
      ticketState, ticketEpoch, ticketExpiry, ticketScope, ticketTransport, ticketSocketSecure,
      ptyPendingOut,
      routeActive, routeBuffered, routePaused,
      memUsage, evicting, memSpikes, lastEvictedMaxBuf, admittedWhileEvicting
    >>

\* ============================================================================
\* Part C: Zero-DB dsh-relay Backpressure & cgroup v2 OOM Hysteresis Eviction
\* ============================================================================

\* Upgrade admission (#handleUpgrade): rejects new admissions while evicting or
\* at/above MemEvictHigh; admits cleanly otherwise.
RelayAdmitRoute(r) ==
  /\ ~routeActive[r]
  /\ ~evicting
  /\ memUsage < MemEvictHigh
  /\ routeActive' = [routeActive EXCEPT ![r] = TRUE]
  /\ routeBuffered' = [routeBuffered EXCEPT ![r] = 0]
  /\ routePaused' = [routePaused EXCEPT ![r] = FALSE]
  /\ admittedWhileEvicting' = (admittedWhileEvicting \/ evicting \/ (memUsage >= MemEvictHigh))
  /\ UNCHANGED <<
      hubAuthEpoch, nowTick,
      ticketState, ticketEpoch, ticketExpiry, ticketScope, ticketTransport, ticketSocketSecure,
      ptyCredits, ptyPendingOut, ptyInFlight,
      memUsage, evicting, memSpikes, lastEvictedMaxBuf
    >>

\* Active unpaused source receives a frame; #syncBackpressureState pauses source
\* reads immediately once buffered >= RelayHighWater.
RelayReceiveFrame(r) ==
  /\ routeActive[r]
  /\ ~routePaused[r]
  /\ routeBuffered[r] < RelayHighWater
  /\ LET nextBuf == routeBuffered[r] + 1
         nextPaused == IF nextBuf >= RelayHighWater THEN TRUE ELSE routePaused[r]
     IN
       /\ routeBuffered' = [routeBuffered EXCEPT ![r] = nextBuf]
       /\ routePaused' = [routePaused EXCEPT ![r] = nextPaused]
  /\ UNCHANGED <<
      hubAuthEpoch, nowTick,
      ticketState, ticketEpoch, ticketExpiry, ticketScope, ticketTransport, ticketSocketSecure,
      ptyCredits, ptyPendingOut, ptyInFlight,
      routeActive, memUsage, evicting, memSpikes, lastEvictedMaxBuf, admittedWhileEvicting
    >>

\* Destination socket drains 1 buffered chunk; paused source resumes ONLY once
\* buffered <= RelayLowWater (hysteresis band prevents pause/resume thrashing).
RelayDrainDest(r) ==
  /\ routeActive[r]
  /\ routeBuffered[r] > 0
  /\ LET nextBuf == routeBuffered[r] - 1
         nextPaused == IF routePaused[r] /\ nextBuf <= RelayLowWater THEN FALSE ELSE routePaused[r]
     IN
       /\ routeBuffered' = [routeBuffered EXCEPT ![r] = nextBuf]
       /\ routePaused' = [routePaused EXCEPT ![r] = nextPaused]
  /\ UNCHANGED <<
      hubAuthEpoch, nowTick,
      ticketState, ticketEpoch, ticketExpiry, ticketScope, ticketTransport, ticketSocketSecure,
      ptyCredits, ptyPendingOut, ptyInFlight,
      routeActive, memUsage, evicting, memSpikes, lastEvictedMaxBuf, admittedWhileEvicting
    >>

\* Normal peer disconnect on an active route clears its buffered bytes and pause state.
RelayCloseRoute(r) ==
  /\ routeActive[r]
  /\ routeActive' = [routeActive EXCEPT ![r] = FALSE]
  /\ routeBuffered' = [routeBuffered EXCEPT ![r] = 0]
  /\ routePaused' = [routePaused EXCEPT ![r] = FALSE]
  /\ UNCHANGED <<
      hubAuthEpoch, nowTick,
      ticketState, ticketEpoch, ticketExpiry, ticketScope, ticketTransport, ticketSocketSecure,
      ptyCredits, ptyPendingOut, ptyInFlight,
      memUsage, evicting, memSpikes, lastEvictedMaxBuf, admittedWhileEvicting
    >>

\* Ambient cgroup v2 / RSS memory spike (bounded by MaxMemSpikes): latches
\* `evicting = TRUE` as soon as `memUsage' >= MemEvictHigh`.
RelayMemorySpike ==
  /\ memSpikes < MaxMemSpikes
  /\ memUsage < MemMax
  /\ LET nextMem == memUsage + 1
         nextEvicting == IF nextMem >= MemEvictHigh THEN TRUE ELSE evicting
     IN
       /\ memUsage' = nextMem
       /\ evicting' = nextEvicting
       /\ memSpikes' = memSpikes + 1
  /\ UNCHANGED <<
      hubAuthEpoch, nowTick,
      ticketState, ticketEpoch, ticketExpiry, ticketScope, ticketTransport, ticketSocketSecure,
      ptyCredits, ptyPendingOut, ptyInFlight,
      routeActive, routeBuffered, routePaused,
      lastEvictedMaxBuf, admittedWhileEvicting
    >>

\* Ambient memory drops (GC / OS reclaim): hysteresis latch exits `evicting`
\* ONLY when `memUsage' <= MemRecoverLow`.
RelayMemoryDrop ==
  /\ memUsage > 0
  /\ LET nextMem == memUsage - 1
         nextEvicting == IF evicting /\ nextMem <= MemRecoverLow THEN FALSE ELSE evicting
     IN
       /\ memUsage' = nextMem
       /\ evicting' = nextEvicting
  /\ UNCHANGED <<
      hubAuthEpoch, nowTick,
      ticketState, ticketEpoch, ticketExpiry, ticketScope, ticketTransport, ticketSocketSecure,
      ptyCredits, ptyPendingOut, ptyInFlight,
      routeActive, routeBuffered, routePaused,
      memSpikes, lastEvictedMaxBuf, admittedWhileEvicting
    >>

\* Deterministic OOM eviction sweep (evaluateMemoryPressure + selectEvictionCandidate):
\* selects an active victim maximizing `routeBuffered[victim]`, tears down the route,
\* reclaims memory, and keeps `evicting = TRUE` until `memUsage' <= MemRecoverLow`.
RelayEvictVictim ==
  /\ evicting
  /\ \E victim \in Routes :
       /\ routeActive[victim]
       /\ \A other \in Routes : routeActive[other] => routeBuffered[victim] >= routeBuffered[other]
       /\ LET freed == IF routeBuffered[victim] > 0 THEN 1 ELSE 1
              nextMem == IF memUsage > freed THEN memUsage - freed ELSE 0
              nextEvicting == IF nextMem <= MemRecoverLow THEN FALSE ELSE TRUE
              isMax == \A other \in Routes : routeActive[other] => routeBuffered[victim] >= routeBuffered[other]
          IN
            /\ routeActive' = [routeActive EXCEPT ![victim] = FALSE]
            /\ routeBuffered' = [routeBuffered EXCEPT ![victim] = 0]
            /\ routePaused' = [routePaused EXCEPT ![victim] = FALSE]
            /\ memUsage' = nextMem
            /\ evicting' = nextEvicting
            /\ lastEvictedMaxBuf' = (lastEvictedMaxBuf /\ isMax)
  /\ UNCHANGED <<
      hubAuthEpoch, nowTick,
      ticketState, ticketEpoch, ticketExpiry, ticketScope, ticketTransport, ticketSocketSecure,
      ptyCredits, ptyPendingOut, ptyInFlight,
      memSpikes, admittedWhileEvicting
    >>

Next ==
  \/ MintTicketT2
  \/ \E t \in Tickets : AttemptAttach(t)
  \/ \E t \in Tickets : DetachTicket(t)
  \/ HubBumpAuthEpoch
  \/ AdvanceClock
  \/ PtyProduceOutput
  \/ PtyFlushData
  \/ PtyClientAckAndGrant
  \/ \E r \in Routes : RelayAdmitRoute(r)
  \/ \E r \in Routes : RelayReceiveFrame(r)
  \/ \E r \in Routes : RelayDrainDest(r)
  \/ \E r \in Routes : RelayCloseRoute(r)
  \/ RelayMemorySpike
  \/ RelayMemoryDrop
  \/ RelayEvictVictim

Spec == Init /\ [][Next]_vars

FairSpec ==
  /\ Spec
  /\ WF_vars(RelayEvictVictim)
  /\ WF_vars(RelayMemoryDrop)
  /\ WF_vars(PtyFlushData)
  /\ WF_vars(PtyClientAckAndGrant)

\* ============================================================================
\* Safety Invariants & Action / Liveness Properties
\* ============================================================================

TypeOK ==
  /\ hubAuthEpoch \in 0..MaxAuthEpoch
  /\ nowTick \in 0..MaxTime
  /\ ticketState \in [Tickets -> TicketStates]
  /\ ticketEpoch \in [Tickets -> 0..MaxAuthEpoch]
  /\ ticketExpiry \in [Tickets -> 1..MaxTime]
  /\ ticketScope \in [Tickets -> TicketScopes]
  /\ ticketTransport \in [Tickets -> TicketTransports]
  /\ ticketSocketSecure \in [Tickets -> BOOLEAN]
  /\ ptyCredits \in 0..PtyCreditWindow
  /\ ptyPendingOut \in 0..PtyMaxPending
  /\ ptyInFlight \in 0..PtyCreditWindow
  /\ routeActive \in [Routes -> BOOLEAN]
  /\ routeBuffered \in [Routes -> 0..RelayHighWater]
  /\ routePaused \in [Routes -> BOOLEAN]
  /\ memUsage \in 0..MemMax
  /\ evicting \in BOOLEAN
  /\ memSpikes \in 0..MaxMemSpikes
  /\ lastEvictedMaxBuf \in BOOLEAN
  /\ admittedWhileEvicting \in BOOLEAN

\* INV 1: Every active DirectAttach stream is bound to a non-revoked authEpoch
\* and an unexpired ticket.
TicketEpochAndExpiryBound ==
  \A t \in Tickets :
    ticketState[t] = "attached" =>
      /\ ticketEpoch[t] >= hubAuthEpoch
      /\ nowTick < ticketExpiry[t]

\* INV 2: Wrong scope or insecure Electron Unix socket (non-0600 / symlink)
\* can never enter the attached state.
TicketScopeAndSocketSecurity ==
  \A t \in Tickets :
    ticketState[t] = "attached" =>
      /\ ticketScope[t] = "pty"
      /\ (ticketTransport[t] = "electron_ipc" => ticketSocketSecure[t])

\* INV 3: PTY v10 credit window is never negative and sender never overflows
\* receiver credit budget.
PtyCreditBudgetRespected ==
  /\ ptyCredits >= 0
  /\ ptyInFlight <= PtyCreditWindow
  /\ ptyCredits + ptyInFlight <= PtyCreditWindow

\* INV 4: Relay queue capacity is strictly bounded at RelayHighWater, source reads
\* are paused whenever buffered >= RelayHighWater, and inactive routes hold zero bytes.
RelayBackpressureWatermarks ==
  \A r \in Routes :
    /\ routeBuffered[r] <= RelayHighWater
    /\ (routeActive[r] /\ routeBuffered[r] >= RelayHighWater) => routePaused[r]
    /\ (~routeActive[r]) => (routeBuffered[r] = 0 /\ ~routePaused[r])

\* INV 5: cgroup v2 OOM hysteresis latch always activates at/above MemEvictHigh,
\* never admits a new route while evicting, and always evicts a highest-buffered victim.
RelayOomHysteresisSafety ==
  /\ (memUsage >= MemEvictHigh) => evicting
  /\ (memUsage <= MemRecoverLow) => ~evicting
  /\ ~admittedWhileEvicting
  /\ lastEvictedMaxBuf

\* ACTION PROP 6: Hysteresis latch never exits eviction until memory <= MemRecoverLow.
HysteresisNoPrematureExit ==
  [][(evicting /\ ~evicting') => (memUsage' <= MemRecoverLow)]_vars

\* ACTION PROP 7: Paused active relay source never resumes until buffered <= RelayLowWater.
BackpressureNoPrematureResume ==
  [][\A r \in Routes :
    (routeActive[r] /\ routeActive'[r] /\ routePaused[r] /\ ~routePaused'[r])
      => (routeBuffered'[r] <= RelayLowWater)]_vars

\* ACTION PROP 8: No new route is admitted while evicting or at/above MemEvictHigh.
NoAdmissionWhileEvicting ==
  [][\A r \in Routes :
    (~routeActive[r] /\ routeActive'[r])
      => (~evicting /\ memUsage < MemEvictHigh)]_vars

\* LIVENESS PROP 9: Under bounded spikes, OOM eviction eventually recovers to non-evicting.
EventuallyOomEvictionRecovers ==
  [](evicting => <>~evicting)

=============================================================================
