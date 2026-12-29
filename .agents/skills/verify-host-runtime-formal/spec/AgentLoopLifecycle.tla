------------------------ MODULE AgentLoopLifecycle ------------------------
(*
 * Code-grounded TLA+ model of ReactLoopAgent and AgentLoop teardown:
 *   - packages/core/agent-loop/src/agent.ts
 *   - packages/core/agent-loop/src/index.ts
 *   - packages/core/agent-loop/src/inbox.ts
 *
 * Models one published Agent handle under concurrent:
 *   - followup / steer / inject (agent.ts:172-191) and wake (agent.ts:193-196)
 *   - cancel(cause, { keepInbox }) (agent.ts:198-207)
 *   - runMaintenance(job) (agent.ts:210-230)
 *   - kick() / turn() / preStep() / step() (agent.ts:281-430)
 *   - inbox claim / clear / returnClaims (inbox.ts:176-225)
 *   - factory teardown() / handle.dispose() (index.ts:249-299)
 *
 * Faithful modeling rule: every guard reflects unmodified host source code.
 * No commit hashes or absolute host paths appear in this specification.
 *
 * KNOWN_VIOLATION (CONFIRMED_PROD_BUG, verified by real-source replay):
 *   1. NoAbortErasedByTurnContinue: turn() post-finally check (agent.ts:424-429) replaces
 *      phase.abort = new AbortController() and returns true whenever inbox.hasPending is
 *      true, without checking signal.aborted. A synchronous cancel({ keepInbox: true })
 *      inside a turn/end listener is silently erased and the next turn launches.
 *   2. NoTurnStartAfterDisposed: same lines (agent.ts:424-429) omit lifetimeSignal.aborted.
 *      When a turn/end listener calls handle.dispose() while inbox has queued input,
 *      inbox.clear() hits Session.append reentrancy refusal (session-store/src/index.ts:472,
 *      caught at agent-loop/src/index.ts:270-272), leaving inbox non-empty while lifetimeSignal
 *      and phase.abort are aborted; agent.ts:425 erases the disposed abort and starts a new
 *      uncancellable turn after disposal, hanging teardown's await machine.whenIdle().
 *)

EXTENDS Integers

CONSTANTS
  MaxSends,     \* Bounded user/plugin send() budget
  MaxMaint,     \* Bounded runMaintenance() budget
  MaxCancels    \* Bounded user cancel() budget

VARIABLES
  phase,                    \* "idle" | "maintenance" | "running" (agent.ts:53-60)
  phaseAborted,             \* BOOLEAN: phase.abort.signal.aborted when phase /= "idle"
  abortCause,               \* "none" | "user" | "disposed" (agent.ts:89-103)
  wakeRequested,            \* BOOLEAN: phase.wakeRequested (agent.ts:58, 60)
  runPc,                    \* "none" | "starting" | "pre_step" | "in_step" | "turn_end_emitted"
  turnOpen,                 \* BOOLEAN: turn/start appended without matching turn/end
  nextTurn,                 \* 0..MaxSends: inbox.nextTurn.length (inbox.ts:154)
  nextStep,                 \* 0..MaxSends: inbox.nextStep.length (inbox.ts:159)
  claimedPending,           \* 0..MaxSends: inbox claim.pending before step/start (inbox.ts:103, 176)
  claimDiscarded,           \* BOOLEAN: ReactLoopInbox.claimDiscarded (inbox.ts:144, 200, 215)
  teardownPc,               \* "none" | "await_idle" | "scope_disposed" | "closed" (index.ts:249-299)
  sentCount,                \* 0..MaxSends
  maintCount,               \* 0..MaxMaint
  cancelCount,              \* 0..MaxCancels
  pendingUnparkedWake,      \* Ghost: waking send/wake occurred without subsequent cancel/dispose/error/reject
  turnStartedAfterDispose,  \* Ghost: turn/start appended while lifetimeSignal.aborted
  abortErasedByContinue     \* Ghost: agent.ts:425 overwrote aborted phase.abort and continued loop

vars == <<
  phase, phaseAborted, abortCause, wakeRequested, runPc, turnOpen,
  nextTurn, nextStep, claimedPending, claimDiscarded,
  teardownPc, sentCount, maintCount, cancelCount,
  pendingUnparkedWake, turnStartedAfterDispose, abortErasedByContinue
>>

\* lifetimeSignal is aborted once teardown() begins (index.ts:250).
LifetimeAborted == teardownPc /= "none"

\* Agent remains attached in registries until teardown finishes (index.ts:288-289).
Attached == teardownPc /= "closed"

\* External status getter (agent.ts:154-156): maintenance intentionally reports "idle".
ExternalStatus == IF phase = "running" THEN "running" ELSE "idle"

HasPending == (nextTurn + nextStep) > 0

Init ==
  /\ phase = "idle"
  /\ phaseAborted = FALSE
  /\ abortCause = "none"
  /\ wakeRequested = FALSE
  /\ runPc = "none"
  /\ turnOpen = FALSE
  /\ nextTurn = 0
  /\ nextStep = 0
  /\ claimedPending = 0
  /\ claimDiscarded = FALSE
  /\ teardownPc = "none"
  /\ sentCount = 0
  /\ maintCount = 0
  /\ cancelCount = 0
  /\ pendingUnparkedWake = FALSE
  /\ turnStartedAfterDispose = FALSE
  /\ abortErasedByContinue = FALSE

(*
 * send(message, target, wakeup): agent.ts:172-191 + wakeDriver(): agent.ts:241-263.
 * Note: send() does NOT check lifetimeSignal.aborted before inbox.splice(); only
 * wakeDriver() guards on lifetimeSignal.aborted (agent.ts:242).
 * Callers and synchronous listeners (e.g. turn/end or agent/status observers) can
 * invoke send() while the agent is still attached.
 *)
Send(target, wakeup) ==
  /\ Attached
  /\ runPc /= "turn_end_emitted"  \* Session.append forbids reentrant append inside turn/end (session-store/src/index.ts:472)
  /\ sentCount < MaxSends
  /\ nextTurn + nextStep + claimedPending < MaxSends
  /\ LET wakingAfterAbort == wakeup /\ phase /= "idle" /\ phaseAborted
         resolvedTarget == IF wakingAfterAbort THEN "next-turn" ELSE target
         newNextTurn == IF resolvedTarget = "next-turn" THEN nextTurn + 1 ELSE nextTurn
         newNextStep == IF resolvedTarget = "next-step" THEN nextStep + 1 ELSE nextStep
     IN
       /\ sentCount' = sentCount + 1
       /\ nextTurn' = newNextTurn
       /\ nextStep' = newNextStep
       /\ IF ~wakeup \/ LifetimeAborted THEN
            /\ UNCHANGED <<phase, phaseAborted, abortCause, wakeRequested, runPc, pendingUnparkedWake>>
          ELSE IF phase = "idle" THEN
            \* wakeDriver() transitions idle -> running and schedules kick() (agent.ts:253-262).
            /\ phase' = "running"
            /\ phaseAborted' = FALSE
            /\ abortCause' = "none"
            /\ wakeRequested' = FALSE
            /\ runPc' = "starting"
            /\ pendingUnparkedWake' = TRUE
          ELSE
            \* wakeDriver() latches behind maintenance or an aborted activity unless cause = disposed (agent.ts:243-251).
            /\ UNCHANGED <<phase, phaseAborted, abortCause, runPc>>
            /\ wakeRequested' = IF abortCause /= "disposed" /\ (phase = "maintenance" \/ wakingAfterAbort)
                                THEN TRUE
                                ELSE wakeRequested
            /\ pendingUnparkedWake' = IF abortCause /= "disposed" THEN TRUE ELSE pendingUnparkedWake
  /\ UNCHANGED <<turnOpen, claimedPending, claimDiscarded, teardownPc, maintCount, cancelCount,
                 turnStartedAfterDispose, abortErasedByContinue>>

Followup == Send("next-turn", TRUE)
Steer    == Send("next-step", TRUE)
Inject   == Send("next-step", FALSE)

(*
 * wake(): agent.ts:193-196 -> wakeDriver().
 *)
Wake ==
  /\ Attached
  /\ HasPending
  /\ ~LifetimeAborted
  /\ IF phase = "idle" THEN
       /\ phase' = "running"
       /\ phaseAborted' = FALSE
       /\ abortCause' = "none"
       /\ wakeRequested' = FALSE
       /\ runPc' = "starting"
       /\ pendingUnparkedWake' = TRUE
     ELSE
       /\ UNCHANGED <<phase, phaseAborted, abortCause, runPc>>
       /\ wakeRequested' = IF abortCause /= "disposed" /\ (phase = "maintenance" \/ phaseAborted)
                           THEN TRUE
                           ELSE wakeRequested
       /\ pendingUnparkedWake' = IF abortCause /= "disposed" THEN TRUE ELSE pendingUnparkedWake
  /\ UNCHANGED <<turnOpen, nextTurn, nextStep, claimedPending, claimDiscarded,
                 teardownPc, sentCount, maintCount, cancelCount,
                 turnStartedAfterDispose, abortErasedByContinue>>

(*
 * User cancel({ kind: 'user' }, { keepInbox }): agent.ts:198-207.
 * First abort sets abortCause; Web AbortController.abort() on an already-aborted
 * controller is a no-op and preserves the original reason.
 * keepInbox = TRUE preserves queued messages and intentionally parks prior work.
 *)
UserCancel(keepInbox) ==
  /\ Attached
  /\ cancelCount < MaxCancels
  /\ (phase /= "idle" \/ (~keepInbox /\ HasPending))
  /\ cancelCount' = cancelCount + 1
  /\ IF ~keepInbox /\ runPc /= "turn_end_emitted" THEN
       /\ nextTurn' = 0
       /\ nextStep' = 0
       /\ claimDiscarded' = TRUE
     ELSE
       \* Inside turn/end publication, inbox.clear() throws session-append reentrancy error
       \* while finally (agent.ts:202-206) still aborts phase.abort and clears wakeRequested.
       /\ UNCHANGED <<nextTurn, nextStep, claimDiscarded>>
  /\ IF phase /= "idle" THEN
       /\ wakeRequested' = IF ~keepInbox THEN FALSE ELSE wakeRequested
       /\ phaseAborted' = TRUE
       /\ abortCause' = IF ~phaseAborted THEN "user" ELSE abortCause
     ELSE
       /\ UNCHANGED <<wakeRequested, phaseAborted, abortCause>>
  /\ pendingUnparkedWake' = FALSE
  /\ UNCHANGED <<phase, runPc, turnOpen, claimedPending, teardownPc, sentCount, maintCount,
                 turnStartedAfterDispose, abortErasedByContinue>>

(*
 * runMaintenance(job): agent.ts:210-220.
 * Requires phase = "idle"; rejects concurrent work.
 *)
StartMaintenance ==
  /\ Attached
  /\ ~LifetimeAborted
  /\ phase = "idle"
  /\ maintCount < MaxMaint
  /\ maintCount' = maintCount + 1
  /\ phase' = "maintenance"
  /\ phaseAborted' = FALSE
  /\ abortCause' = "none"
  /\ wakeRequested' = FALSE
  /\ runPc' = "none"
  /\ UNCHANGED <<turnOpen, nextTurn, nextStep, claimedPending, claimDiscarded,
                 teardownPc, sentCount, cancelCount, pendingUnparkedWake,
                 turnStartedAfterDispose, abortErasedByContinue>>

(*
 * runMaintenance finally block: agent.ts:224-228.
 * Transitions to idle, then if cause /= 'disposed' /\ wakeRequested /\ hasPending,
 * calls wakeDriver() (which itself guards on ~lifetimeSignal.aborted).
 *)
FinishMaintenance ==
  /\ phase = "maintenance"
  /\ LET replay == abortCause /= "disposed" /\ wakeRequested /\ HasPending /\ ~LifetimeAborted
     IN
       IF replay THEN
         /\ phase' = "running"
         /\ phaseAborted' = FALSE
         /\ abortCause' = "none"
         /\ wakeRequested' = FALSE
         /\ runPc' = "starting"
       ELSE
         /\ phase' = "idle"
         /\ phaseAborted' = FALSE
         /\ abortCause' = "none"
         /\ wakeRequested' = FALSE
         /\ runPc' = "none"
  /\ UNCHANGED <<turnOpen, nextTurn, nextStep, claimedPending, claimDiscarded,
                 teardownPc, sentCount, maintCount, cancelCount, pendingUnparkedWake,
                 turnStartedAfterDispose, abortErasedByContinue>>

(*
 * Helper for kick() finally block: agent.ts:285-292.
 * Exits running -> idle, and if wakeRequested /\ hasPending /\ ~LifetimeAborted,
 * immediately starts a replacement running driver.
 *)
KickExitToIdle(newNextTurn, newNextStep, newPendingWake) ==
  IF wakeRequested /\ (newNextTurn + newNextStep > 0) /\ ~LifetimeAborted THEN
    /\ phase' = "running"
    /\ phaseAborted' = FALSE
    /\ abortCause' = "none"
    /\ wakeRequested' = FALSE
    /\ runPc' = "starting"
    /\ pendingUnparkedWake' = newPendingWake
  ELSE
    /\ phase' = "idle"
    /\ phaseAborted' = FALSE
    /\ abortCause' = "none"
    /\ wakeRequested' = FALSE
    /\ runPc' = "none"
    /\ pendingUnparkedWake' = IF (newNextTurn + newNextStep = 0) THEN FALSE ELSE newPendingWake

(*
 * turn() entry through preStep() inbox claim: agent.ts:324-340, 302.
 * If phaseAborted before turn/start (e.g. cancelled in agent/status('running') listener),
 * signal.throwIfAborted() at agent.ts:330 exits before turn/start.
 * Otherwise appends turn/start and claims nextStep + at most 1 nextTurn (inbox.ts:214-219).
 *)
TurnStartAndClaim ==
  /\ phase = "running"
  /\ runPc = "starting"
  /\ IF phaseAborted THEN
       /\ KickExitToIdle(nextTurn, nextStep, pendingUnparkedWake)
       /\ UNCHANGED <<turnOpen, nextTurn, nextStep, claimedPending, claimDiscarded,
                      turnStartedAfterDispose>>
     ELSE
       LET takeNextTurn == IF nextTurn > 0 THEN 1 ELSE 0
           claimed == nextStep + takeNextTurn
       IN
         /\ turnOpen' = TRUE
         /\ turnStartedAfterDispose' = (turnStartedAfterDispose \/ LifetimeAborted)
         /\ nextStep' = 0
         /\ nextTurn' = nextTurn - takeNextTurn
         /\ claimedPending' = claimed
         /\ claimDiscarded' = FALSE
         /\ runPc' = "pre_step"
         /\ UNCHANGED <<phase, phaseAborted, abortCause, wakeRequested, pendingUnparkedWake>>
  /\ UNCHANGED <<teardownPc, sentCount, maintCount, cancelCount, abortErasedByContinue>>

(*
 * preStep() completes normally with messages: agent.ts:346-354, inbox.ts:103-105.
 * step/start settles claim.pending = 0.
 *)
PreStepEnter ==
  /\ phase = "running"
  /\ runPc = "pre_step"
  /\ ~phaseAborted
  /\ claimedPending > 0
  /\ claimedPending' = 0
  /\ runPc' = "in_step"
  /\ UNCHANGED <<phase, phaseAborted, abortCause, wakeRequested, turnOpen,
                 nextTurn, nextStep, claimDiscarded, teardownPc, sentCount,
                 maintCount, cancelCount, pendingUnparkedWake,
                 turnStartedAfterDispose, abortErasedByContinue>>

(*
 * preStep() resolves empty (e.g. waking message cleared before claim): agent.ts:348-350.
 * Emits turn/end and returns false -> kick() exits to idle.
 *)
PreStepEmpty ==
  /\ phase = "running"
  /\ runPc = "pre_step"
  /\ ~phaseAborted
  /\ claimedPending = 0
  /\ turnOpen' = FALSE
  /\ KickExitToIdle(nextTurn, nextStep, IF HasPending THEN pendingUnparkedWake ELSE FALSE)
  /\ UNCHANGED <<nextTurn, nextStep, claimedPending, claimDiscarded,
                 teardownPc, sentCount, maintCount, cancelCount,
                 turnStartedAfterDispose, abortErasedByContinue>>

(*
 * preStep() aborted or rejected: agent.ts:309, 319, 342-345, 388-423.
 * On abort: returnClaims() prepends claimedPending to nextTurn unless claimDiscarded (inbox.ts:176-178),
 * then turn/end closes the turn and kick() exits to idle.
 * On reject (blocked): turn/end closes with blocked, returns false -> parks remaining queue.
 *)
PreStepAbort ==
  /\ phase = "running"
  /\ runPc = "pre_step"
  /\ phaseAborted
  /\ LET returned == IF ~claimDiscarded THEN claimedPending ELSE 0
         newNextTurn == nextTurn + returned
     IN
       /\ nextTurn' = newNextTurn
       /\ claimedPending' = 0
       /\ turnOpen' = FALSE
       /\ KickExitToIdle(newNextTurn, nextStep, pendingUnparkedWake)
  /\ UNCHANGED <<nextStep, claimDiscarded, teardownPc, sentCount, maintCount, cancelCount,
                 turnStartedAfterDispose, abortErasedByContinue>>

PreStepReject ==
  /\ phase = "running"
  /\ runPc = "pre_step"
  /\ ~phaseAborted
  /\ claimedPending > 0
  /\ claimedPending' = 0
  /\ turnOpen' = FALSE
  /\ KickExitToIdle(nextTurn, nextStep, FALSE)
  /\ UNCHANGED <<nextTurn, nextStep, claimDiscarded, teardownPc, sentCount, maintCount, cancelCount,
                 turnStartedAfterDispose, abortErasedByContinue>>

(*
 * step() continues within same turn when next-step steering arrived: agent.ts:379-385.
 *)
StepContinueNextStep ==
  /\ phase = "running"
  /\ runPc = "in_step"
  /\ ~phaseAborted
  /\ nextStep > 0
  /\ claimedPending' = nextStep
  /\ nextStep' = 0
  /\ claimDiscarded' = FALSE
  /\ runPc' = "pre_step"
  /\ UNCHANGED <<phase, phaseAborted, abortCause, wakeRequested, turnOpen, nextTurn,
                 teardownPc, sentCount, maintCount, cancelCount, pendingUnparkedWake,
                 turnStartedAfterDispose, abortErasedByContinue>>

(*
 * step() completes normally with nextStep = 0: agent.ts:384, 416-423.
 * Exits try block normally, executes finally { session.append('turn/end', ...) },
 * and reaches agent.ts:424 (turn_end_emitted).
 * Synchronous turn/end listeners execute at this state before agent.ts:424!
 *)
StepCompleteEmitTurnEnd ==
  /\ phase = "running"
  /\ runPc = "in_step"
  /\ ~phaseAborted
  /\ nextStep = 0
  /\ turnOpen' = FALSE
  /\ runPc' = "turn_end_emitted"
  /\ UNCHANGED <<phase, phaseAborted, abortCause, wakeRequested,
                 nextTurn, nextStep, claimedPending, claimDiscarded,
                 teardownPc, sentCount, maintCount, cancelCount, pendingUnparkedWake,
                 turnStartedAfterDispose, abortErasedByContinue>>

(*
 * step() aborted or threw LLM error: agent.ts:388-423 -> kick() finally: agent.ts:285-292.
 *)
StepAbort ==
  /\ phase = "running"
  /\ runPc = "in_step"
  /\ phaseAborted
  /\ turnOpen' = FALSE
  /\ KickExitToIdle(nextTurn, nextStep, pendingUnparkedWake)
  /\ UNCHANGED <<nextTurn, nextStep, claimedPending, claimDiscarded,
                 teardownPc, sentCount, maintCount, cancelCount,
                 turnStartedAfterDispose, abortErasedByContinue>>

StepError ==
  /\ phase = "running"
  /\ runPc = "in_step"
  /\ ~phaseAborted
  /\ turnOpen' = FALSE
  /\ KickExitToIdle(nextTurn, nextStep, FALSE)
  /\ UNCHANGED <<nextTurn, nextStep, claimedPending, claimDiscarded,
                 teardownPc, sentCount, maintCount, cancelCount,
                 turnStartedAfterDispose, abortErasedByContinue>>

(*
 * Post-finally continuation check at agent.ts:424-429:
 *   if (!this.inbox.hasPending) return false
 *   phase.abort = new AbortController()
 *   phase.wakeRequested = false
 *   phase.step = 0
 *   return true
 *
 * FAITHFUL TO UNMODIFIED SOURCE: neither signal.aborted nor lifetimeSignal.aborted
 * is checked before replacing phase.abort and returning true!
 *)
TurnContinueCheck ==
  /\ phase = "running"
  /\ runPc = "turn_end_emitted"
  /\ IF ~HasPending THEN
       /\ KickExitToIdle(nextTurn, nextStep, FALSE)
       /\ UNCHANGED abortErasedByContinue
     ELSE
       /\ abortErasedByContinue' = (abortErasedByContinue \/ phaseAborted)
       /\ phaseAborted' = FALSE
       /\ abortCause' = "none"
       /\ wakeRequested' = FALSE
       /\ runPc' = "starting"
       /\ UNCHANGED <<phase, pendingUnparkedWake>>
  /\ UNCHANGED <<turnOpen, nextTurn, nextStep, claimedPending, claimDiscarded,
                 teardownPc, sentCount, maintCount, cancelCount,
                 turnStartedAfterDispose>>

(*
 * teardown() start (handle.dispose()): index.ts:249-275.
 * Synchronously aborts lifetimeSignal, calls machine.cancel({ kind: 'disposed' }, { keepInbox: false }),
 * and awaits machine.whenIdle().
 *)
TeardownBegin ==
  /\ teardownPc = "none"
  /\ teardownPc' = "await_idle"
  /\ IF runPc /= "turn_end_emitted" THEN
       /\ nextTurn' = 0
       /\ nextStep' = 0
       /\ claimDiscarded' = TRUE
     ELSE
       \* Inside turn/end publication, machine.cancel({ keepInbox: false }) throws in inbox.clear()
       \* (caught at index.ts:270-272), leaving queued messages intact while finally aborts phase.abort.
       /\ UNCHANGED <<nextTurn, nextStep, claimDiscarded>>
  /\ IF phase /= "idle" THEN
       /\ wakeRequested' = FALSE
       /\ phaseAborted' = TRUE
       /\ abortCause' = IF ~phaseAborted THEN "disposed" ELSE abortCause
     ELSE
       /\ UNCHANGED <<wakeRequested, phaseAborted, abortCause>>
  /\ pendingUnparkedWake' = FALSE
  /\ UNCHANGED <<phase, runPc, turnOpen, claimedPending, sentCount, maintCount, cancelCount,
                 turnStartedAfterDispose, abortErasedByContinue>>

(*
 * teardown() resumes after await machine.whenIdle(): index.ts:275-282.
 * Disposes scope only when driver is idle.
 *)
TeardownDisposeScope ==
  /\ teardownPc = "await_idle"
  /\ phase = "idle"
  /\ teardownPc' = "scope_disposed"
  /\ UNCHANGED <<phase, phaseAborted, abortCause, wakeRequested, runPc, turnOpen,
                 nextTurn, nextStep, claimedPending, claimDiscarded,
                 sentCount, maintCount, cancelCount, pendingUnparkedWake,
                 turnStartedAfterDispose, abortErasedByContinue>>

(*
 * teardown() closes SessionData and detaches agent/session: index.ts:285-293.
 *)
TeardownCloseAndDetach ==
  /\ teardownPc = "scope_disposed"
  /\ teardownPc' = "closed"
  /\ UNCHANGED <<phase, phaseAborted, abortCause, wakeRequested, runPc, turnOpen,
                 nextTurn, nextStep, claimedPending, claimDiscarded,
                 sentCount, maintCount, cancelCount, pendingUnparkedWake,
                 turnStartedAfterDispose, abortErasedByContinue>>

\* Quiescent stutter so TLC deadlock checking verifies teardown / idle convergence.
Done ==
  /\ teardownPc = "closed"
  /\ phase = "idle"
  /\ UNCHANGED vars

Next ==
  \/ Followup
  \/ Steer
  \/ Inject
  \/ Wake
  \/ UserCancel(TRUE)
  \/ UserCancel(FALSE)
  \/ StartMaintenance
  \/ FinishMaintenance
  \/ TurnStartAndClaim
  \/ PreStepEnter
  \/ PreStepEmpty
  \/ PreStepAbort
  \/ PreStepReject
  \/ StepContinueNextStep
  \/ StepCompleteEmitTurnEnd
  \/ StepAbort
  \/ StepError
  \/ TurnContinueCheck
  \/ TeardownBegin
  \/ TeardownDisposeScope
  \/ TeardownCloseAndDetach
  \/ Done

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

TypeOK ==
  /\ phase \in {"idle", "maintenance", "running"}
  /\ phaseAborted \in BOOLEAN
  /\ abortCause \in {"none", "user", "disposed"}
  /\ wakeRequested \in BOOLEAN
  /\ runPc \in {"none", "starting", "pre_step", "in_step", "turn_end_emitted"}
  /\ turnOpen \in BOOLEAN
  /\ nextTurn \in 0..MaxSends
  /\ nextStep \in 0..MaxSends
  /\ claimedPending \in 0..MaxSends
  /\ claimDiscarded \in BOOLEAN
  /\ teardownPc \in {"none", "await_idle", "scope_disposed", "closed"}
  /\ sentCount \in 0..MaxSends
  /\ maintCount \in 0..MaxMaint
  /\ cancelCount \in 0..MaxCancels
  /\ pendingUnparkedWake \in BOOLEAN
  /\ turnStartedAfterDispose \in BOOLEAN
  /\ abortErasedByContinue \in BOOLEAN

\* Running driver and maintenance are strictly mutually exclusive; idle holds no abort/latch/pc.
AtMostOneActiveDriver ==
  /\ (phase = "running") <=> (runPc /= "none")
  /\ (phase = "maintenance") => (runPc = "none")
  /\ (phase = "idle") => (~phaseAborted /\ ~wakeRequested /\ abortCause = "none")
  /\ (~phaseAborted) <=> (abortCause = "none")

\* Every turn/start is closed by a matching turn/end before returning to idle, and claims settle.
TurnStartEndBalanced ==
  /\ (phase = "idle") => (~turnOpen /\ claimedPending = 0)
  /\ (runPc \in {"none", "starting", "turn_end_emitted"}) => ~turnOpen
  /\ (runPc \in {"pre_step", "in_step"}) => turnOpen

\* Teardown never disposes scope or closes SessionData while a driver or maintenance job is active.
NoResourceReleaseWhileRunning ==
  (teardownPc \in {"scope_disposed", "closed"}) => (phase = "idle" /\ ~turnOpen)

\* An unparked waking input (without subsequent cancel/dispose/error/reject) never strands at idle.
NoStrandedWakingInput ==
  (phase = "idle" /\ ~LifetimeAborted /\ pendingUnparkedWake) => ~HasPending

\* Once teardown aborts lifetimeSignal, no new turn/start may ever open.
NoTurnStartAfterDisposed ==
  ~turnStartedAfterDispose

\* An active cancel/disposal abort on phase.abort must never be silently erased by turn() returning true.
NoAbortErasedByTurnContinue ==
  ~abortErasedByContinue

=============================================================================
