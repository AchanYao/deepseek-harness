---------------------- MODULE SessionControllerReaper ----------------------
(*
 * Code-grounded TLA+ model of ApiSessionAgentController idle/overflow reaping
 * and SessionCommandController resolve -> pinAdmission interaction:
 *   - packages/api/session-controller/src/agent.ts
 *   - packages/api/session-controller/src/commands.ts
 *   - Cross-layer contract: packages/core/agent-loop/src/agent.ts (status getter L154,
 *     inbox.nextStep) and index.ts (teardown detachAgent L288 vs unfollowOwner L306)
 *
 * Models 2 ordinary persisted sessions ("s1", "s2") with MaxIdleAgents = 1
 * (mirrors MAX_IDLE_AGENTS = 6 overflow rule at agent.ts:127, 665-685).
 *
 * Faithful modeling rule: every guard reflects host source code.
 * Synced with retain() delegating to trackAgentHandle(), public inOrder() wrapping
 * createMinted() and forkSession(), release() on workspace/session-stop, and prompt()
 * returning admitted from inbox state.
 * No commit hashes or absolute host paths appear in this specification.
 *
 * Fixed production bugs modeled here:
 *   1. NeverReapMaintainedAgent (SC-1): ReactLoopAgent.maintaining exposes active
 *      maintenance (phase.kind === 'maintenance'), and canReap() rejects maintaining agents.
 *   2. NeverReapQueuedNextStep (SC-2): canReap() and hasActiveSubagentDescendant()
 *      check both inbox.nextTurn and inbox.nextStep via hasPendingInbox().
 *   3. ResolveNeverReturnsReapingAgent (SC-3): resolve() and withResolvedAgent() hold
 *      an admission pin across resolution and handoff, loop with while over activeReaps,
 *      and liveAgent() excludes activeReaps entries.
 *)

EXTENDS Integers, FiniteSets

CONSTANTS
  MaxReaps      \* Per-session reap generation bound

Sessions == {"s1", "s2"}
MaxIdleAgents == 1

VARIABLES
  disposed,               \* BOOLEAN: controller disposed (agent.ts:144, 188)
  reapTimerArmed,         \* BOOLEAN: reapTimer !== undefined (agent.ts:143, 628-650)
  live,                   \* [Sessions -> BOOLEAN]: ctx.agents.get(s) !== undefined
  managed,                \* [Sessions -> BOOLEAN]: this.managed.has(s) (agent.ts:141)
  agentPhase,             \* [Sessions -> {"cold","idle","maintenance","running"}]
  nextTurn,               \* [Sessions -> BOOLEAN]: inbox.nextTurn.length > 0
  nextStep,               \* [Sessions -> BOOLEAN]: inbox.nextStep.length > 0
  pinned,                 \* [Sessions -> BOOLEAN]: (activeAdmissions.get(s) ?? 0) > 0 (agent.ts:140)
  reapState,              \* [Sessions -> {"none","teardown","detaching"}]: activeReaps.has(s) <=> /= "none"
  reapGen,                \* [Sessions -> 0..MaxReaps]: monotonic reap generation per session
  resuming,               \* [Sessions -> BOOLEAN]: this.resumes.has(s) (agent.ts:137)
  resolverPc,             \* "idle" | "await_reap" | "await_resume" | "returned_unpinned" (resolve("s1"))
  resolverWaitGen,        \* 0..MaxReaps: reap generation captured at agent.ts:255
  reapedWhileRunning,     \* Ghost: reapEntry fired on phase = "running"
  reapedWhileMaintained,  \* Ghost: reapEntry fired on phase = "maintenance" (agent.ts:693 + agent-loop/agent.ts:154)
  reapedWhilePinned,      \* Ghost: reapEntry fired while activeAdmissions > 0
  reapedWithNextTurn,     \* Ghost: reapEntry fired with inbox.nextTurn non-empty
  reapedWithNextStep,     \* Ghost: reapEntry fired with inbox.nextStep non-empty (agent.ts:696)
  resolvedReapingAgent    \* Ghost: resolve("s1") returned an agent currently in activeReaps or already evicted

vars == <<
  disposed, reapTimerArmed, live, managed, agentPhase,
  nextTurn, nextStep, pinned, reapState, reapGen, resuming,
  resolverPc, resolverWaitGen,
  reapedWhileRunning, reapedWhileMaintained, reapedWhilePinned,
  reapedWithNextTurn, reapedWithNextStep, resolvedReapingAgent
>>

\* Exact mirror of ReactLoopAgent.status (packages/core/agent-loop/src/agent.ts):
\* returns "idle" for BOTH phase = "idle" AND phase = "maintenance".
AgentStatus(s) == IF agentPhase[s] = "running" THEN "running" ELSE "idle"

\* Exact mirror of ReactLoopAgent.maintaining (packages/core/agent-loop/src/agent.ts).
AgentMaintaining(s) == agentPhase[s] = "maintenance"

\* Active admission pin held by either a caller operation (pinned[s]) or an in-flight
\* resolve() / withResolvedAgent() / microtask handoff (resolverPc /= "idle" for "s1").
AdmissionPinned(s) == pinned[s] \/ (s = "s1" /\ resolverPc /= "idle")

\* Exact mirror of ApiSessionAgentController.canReap() (packages/api/session-controller/src/agent.ts):
\* rejects running, maintaining, pinned (including resolve/handoff), and nextTurn/nextStep queues.
CanReap(s) ==
  /\ ~disposed
  /\ managed[s]
  /\ reapState[s] = "none"
  /\ ~resuming[s]
  /\ ~AdmissionPinned(s)
  /\ live[s]
  /\ AgentStatus(s) = "idle"
  /\ ~AgentMaintaining(s)
  /\ ~nextTurn[s]
  /\ ~nextStep[s]

HasAnyManaged == \E s \in Sessions : managed[s]
HasAnyIdleManaged == \E s \in Sessions : managed[s] /\ reapState[s] = "none" /\ AgentStatus(s) = "idle"
HasActiveReaps == \E s \in Sessions : reapState[s] /= "none"

Init ==
  /\ disposed = FALSE
  /\ reapTimerArmed = FALSE
  /\ live = [s \in Sessions |-> s = "s1"]
  /\ managed = [s \in Sessions |-> s = "s1"]
  /\ agentPhase = [s \in Sessions |-> IF s = "s1" THEN "idle" ELSE "cold"]
  /\ nextTurn = [s \in Sessions |-> FALSE]
  /\ nextStep = [s \in Sessions |-> FALSE]
  /\ pinned = [s \in Sessions |-> FALSE]
  /\ reapState = [s \in Sessions |-> "none"]
  /\ reapGen = [s \in Sessions |-> 0]
  /\ resuming = [s \in Sessions |-> FALSE]
  /\ resolverPc = "idle"
  /\ resolverWaitGen = 0
  /\ reapedWhileRunning = FALSE
  /\ reapedWhileMaintained = FALSE
  /\ reapedWhilePinned = FALSE
  /\ reapedWithNextTurn = FALSE
  /\ reapedWithNextStep = FALSE
  /\ resolvedReapingAgent = FALSE

(*
 * Helper modeling reapEntry(target) synchronously: agent.ts:734-748.
 * Deletes from managed, marks activeReaps[target] = "teardown", and records
 * whether the evicted agent held active maintenance/running/pinned/queued work.
 * handle.dispose() begins teardown (cancels maintenance, clears inbox when keepInbox=false).
 *)
DoReap(target, nextManagedBase) ==
  /\ reapGen[target] < MaxReaps
  /\ managed' = [nextManagedBase EXCEPT ![target] = FALSE]
  /\ reapState' = [reapState EXCEPT ![target] = "teardown"]
  /\ reapGen' = [reapGen EXCEPT ![target] = @ + 1]
  /\ reapedWhileRunning' = (reapedWhileRunning \/ agentPhase[target] = "running")
  /\ reapedWhileMaintained' = (reapedWhileMaintained \/ agentPhase[target] = "maintenance")
  /\ reapedWhilePinned' = (reapedWhilePinned \/ AdmissionPinned(target))
  /\ reapedWithNextTurn' = (reapedWithNextTurn \/ nextTurn[target])
  /\ reapedWithNextStep' = (reapedWithNextStep \/ nextStep[target])

(*
 * trackAgentHandle(s2) + synchronous evictOverflowIdle("s2") + scheduleReap():
 * agent.ts:212-230, 665-685.
 * Brings cold session "s2" live as an idle managed agent.
 * If managed.size > MaxIdleAgents (1) and "s1" satisfies CanReap("s1"),
 * evictOverflowIdle("s2") synchronously reaps "s1"!
 *)
TrackS2AndEvict ==
  /\ ~disposed
  /\ ~live["s2"]
  /\ reapState["s2"] = "none"
  /\ ~resuming["s2"]
  /\ LET baseManaged == [managed EXCEPT !["s2"] = TRUE]
         willEvictS1 == CanReap("s1") /\ reapGen["s1"] < MaxReaps
     IN
       /\ live' = [live EXCEPT !["s2"] = TRUE]
       /\ agentPhase' = [agentPhase EXCEPT !["s2"] = "idle"]
       /\ IF willEvictS1 THEN
            /\ DoReap("s1", baseManaged)
            /\ reapTimerArmed' = TRUE
          ELSE
            /\ managed' = baseManaged
            /\ reapTimerArmed' = TRUE
            /\ UNCHANGED <<reapState, reapGen, reapedWhileRunning, reapedWhileMaintained,
                           reapedWhilePinned, reapedWithNextTurn, reapedWithNextStep>>
  /\ UNCHANGED <<disposed, nextTurn, nextStep, pinned, resuming,
                 resolverPc, resolverWaitGen, resolvedReapingAgent>>

(*
 * Background/second caller resumes cold "s1" when no reap/resume is active,
 * registering it in managed via trackAgentHandle("s1"): agent.ts:212-230, 403-407.
 * Under JS microtask scheduling, an active `await reaping` continuation (agent.ts:256)
 * runs immediately after activeReaps.delete("s1") before an I/O-bound external resume
 * can observe + reopen + re-evict the session.
 *)
SecondCallerResumeS1 ==
  /\ ~disposed
  /\ ~live["s1"]
  /\ reapState["s1"] = "none"
  /\ ~resuming["s1"]
  /\ resolverPc /= "await_reap"
  /\ LET baseManaged == [managed EXCEPT !["s1"] = TRUE]
         willEvictS2 == CanReap("s2") /\ reapGen["s2"] < MaxReaps
     IN
       /\ live' = [live EXCEPT !["s1"] = TRUE]
       /\ agentPhase' = [agentPhase EXCEPT !["s1"] = "idle"]
       /\ IF willEvictS2 THEN
            /\ DoReap("s2", baseManaged)
            /\ reapTimerArmed' = TRUE
          ELSE
            /\ managed' = baseManaged
            /\ reapTimerArmed' = TRUE
            /\ UNCHANGED <<reapState, reapGen, reapedWhileRunning, reapedWhileMaintained,
                           reapedWhilePinned, reapedWithNextTurn, reapedWithNextStep>>
  /\ UNCHANGED <<disposed, nextTurn, nextStep, pinned, resuming,
                 resolverPc, resolverWaitGen, resolvedReapingAgent>>

(*
 * reapIdleAgents() timer callback: agent.ts:652-663.
 * Any managed session passing CanReap(s) may be overdue and reaped.
 *)
ReapTimerFire(s) ==
  /\ ~disposed
  /\ CanReap(s)
  /\ reapGen[s] < MaxReaps
  /\ DoReap(s, managed)
  /\ reapTimerArmed' = \E other \in Sessions : other /= s /\ managed[other] /\ reapState[other] = "none" /\ AgentStatus(other) = "idle"
  /\ UNCHANGED <<disposed, live, agentPhase, nextTurn, nextStep, pinned, resuming,
                 resolverPc, resolverWaitGen, resolvedReapingAgent>>

(*
 * handle.dispose() step 1 (agent-loop/src/index.ts:269-289):
 * teardown() cancels work, clears inbox, closes data, and calls detachAgent()
 * (removing s from ctx.agents), then handle.dispose() awaits unfollowOwner/unfollowScope (index.ts:306)
 * BEFORE activeReaps.delete(s) runs (agent.ts:744-746).
 *)
ReapDetachAgent(s) ==
  /\ reapState[s] = "teardown"
  /\ live' = [live EXCEPT ![s] = FALSE]
  /\ agentPhase' = [agentPhase EXCEPT ![s] = "cold"]
  /\ nextTurn' = [nextTurn EXCEPT ![s] = FALSE]
  /\ nextStep' = [nextStep EXCEPT ![s] = FALSE]
  /\ reapState' = [reapState EXCEPT ![s] = "detaching"]
  /\ UNCHANGED <<disposed, reapTimerArmed, managed, pinned, reapGen, resuming,
                 resolverPc, resolverWaitGen,
                 reapedWhileRunning, reapedWhileMaintained, reapedWhilePinned,
                 reapedWithNextTurn, reapedWithNextStep, resolvedReapingAgent>>

(*
 * handle.dispose() step 2 (agent.ts:744-746):
 * task.finally removes s from activeReaps.
 *)
ReapFinish(s) ==
  /\ reapState[s] = "detaching"
  /\ reapState' = [reapState EXCEPT ![s] = "none"]
  /\ UNCHANGED <<disposed, reapTimerArmed, live, managed, agentPhase,
                 nextTurn, nextStep, pinned, reapGen, resuming,
                 resolverPc, resolverWaitGen,
                 reapedWhileRunning, reapedWhileMaintained, reapedWhilePinned,
                 reapedWithNextTurn, reapedWithNextStep, resolvedReapingAgent>>

(*
 * Underlying agent lifecycle transitions for live, non-reaping sessions:
 *   - Start/Finish running turn (agent/status -> running / idle; idle calls evictOverflowIdle)
 *   - Start/Finish maintenance (compaction / worktree / timeline: status stays "idle"!)
 *   - Enqueue nextTurn / nextStep (inject() writes next-step with wakeup=false!)
 *)
AgentEnterMaintenance(s) ==
  /\ live[s]
  /\ reapState[s] = "none"
  /\ agentPhase[s] = "idle"
  /\ agentPhase' = [agentPhase EXCEPT ![s] = "maintenance"]
  /\ UNCHANGED <<disposed, reapTimerArmed, live, managed, nextTurn, nextStep, pinned,
                 reapState, reapGen, resuming, resolverPc, resolverWaitGen,
                 reapedWhileRunning, reapedWhileMaintained, reapedWhilePinned,
                 reapedWithNextTurn, reapedWithNextStep, resolvedReapingAgent>>

AgentExitMaintenance(s) ==
  /\ live[s]
  /\ reapState[s] = "none"
  /\ agentPhase[s] = "maintenance"
  /\ agentPhase' = [agentPhase EXCEPT ![s] = "idle"]
  /\ UNCHANGED <<disposed, reapTimerArmed, live, managed, nextTurn, nextStep, pinned,
                 reapState, reapGen, resuming, resolverPc, resolverWaitGen,
                 reapedWhileRunning, reapedWhileMaintained, reapedWhilePinned,
                 reapedWithNextTurn, reapedWithNextStep, resolvedReapingAgent>>

AgentStartRunning(s) ==
  /\ live[s]
  /\ reapState[s] = "none"
  /\ agentPhase[s] = "idle"
  /\ agentPhase' = [agentPhase EXCEPT ![s] = "running"]
  /\ nextTurn' = [nextTurn EXCEPT ![s] = FALSE]
  /\ nextStep' = [nextStep EXCEPT ![s] = FALSE]
  /\ UNCHANGED <<disposed, reapTimerArmed, live, managed, pinned,
                 reapState, reapGen, resuming, resolverPc, resolverWaitGen,
                 reapedWhileRunning, reapedWhileMaintained, reapedWhilePinned,
                 reapedWithNextTurn, reapedWithNextStep, resolvedReapingAgent>>

AgentFinishRunning(s) ==
  /\ live[s]
  /\ reapState[s] = "none"
  /\ agentPhase[s] = "running"
  /\ agentPhase' = [agentPhase EXCEPT ![s] = "idle"]
  /\ reapTimerArmed' = IF ~disposed /\ HasAnyManaged THEN TRUE ELSE reapTimerArmed
  /\ UNCHANGED <<disposed, live, managed, nextTurn, nextStep, pinned,
                 reapState, reapGen, resuming, resolverPc, resolverWaitGen,
                 reapedWhileRunning, reapedWhileMaintained, reapedWhilePinned,
                 reapedWithNextTurn, reapedWithNextStep, resolvedReapingAgent>>

EnqueueNextTurn(s) ==
  /\ live[s]
  /\ reapState[s] = "none"
  /\ agentPhase[s] \in {"idle", "running"}
  /\ ~nextTurn[s]
  /\ nextTurn' = [nextTurn EXCEPT ![s] = TRUE]
  /\ UNCHANGED <<disposed, reapTimerArmed, live, managed, agentPhase, nextStep, pinned,
                 reapState, reapGen, resuming, resolverPc, resolverWaitGen,
                 reapedWhileRunning, reapedWhileMaintained, reapedWhilePinned,
                 reapedWithNextTurn, reapedWithNextStep, resolvedReapingAgent>>

\* agent.inject(msg) writes to inbox.nextStep without waking an idle agent (agent-loop/agent.ts:189-191).
EnqueueNextStep(s) ==
  /\ live[s]
  /\ reapState[s] = "none"
  /\ agentPhase[s] = "idle"
  /\ ~nextStep[s]
  /\ nextStep' = [nextStep EXCEPT ![s] = TRUE]
  /\ UNCHANGED <<disposed, reapTimerArmed, live, managed, agentPhase, nextTurn, pinned,
                 reapState, reapGen, resuming, resolverPc, resolverWaitGen,
                 reapedWhileRunning, reapedWhileMaintained, reapedWhilePinned,
                 reapedWithNextTurn, reapedWithNextStep, resolvedReapingAgent>>

(*
 * Caller invokes resolve("s1") / withResolvedAgent("s1", ...) (agent.ts + commands.ts).
 * Acquires an admission pin synchronously before checking activeReaps / liveAgent / resumes;
 * AdmissionPinned("s1") stays TRUE across await_reap, await_resume, and the handoff window.
 *)
ResolveBegin ==
  /\ ~disposed
  /\ resolverPc = "idle"
  /\ IF reapState["s1"] /= "none" THEN
       /\ resolverPc' = "await_reap"
       /\ resolverWaitGen' = reapGen["s1"]
       /\ UNCHANGED <<resuming, resolvedReapingAgent>>
     ELSE IF live["s1"] THEN
       \* Returns liveAgent("s1") while holding resolution/handoff pin until CallerPinAdmission.
       /\ resolverPc' = "returned_unpinned"
       /\ UNCHANGED <<resuming, resolverWaitGen, resolvedReapingAgent>>
     ELSE
       /\ resuming' = [resuming EXCEPT !["s1"] = TRUE]
       /\ resolverPc' = "await_resume"
       /\ UNCHANGED <<resolverWaitGen, resolvedReapingAgent>>
  /\ UNCHANGED <<disposed, reapTimerArmed, live, managed, agentPhase,
                 nextTurn, nextStep, pinned, reapState, reapGen,
                 reapedWhileRunning, reapedWhileMaintained, reapedWhilePinned,
                 reapedWithNextTurn, reapedWithNextStep>>

(*
 * resolve("s1") wakes after await reaping inside while (true) loop (agent.ts).
 * Re-checks activeReaps.get("s1") on every wakeup; if a newer reap is active, loops
 * and waits on the newer generation instead of returning a reaping agent or racing resume.
 *)
ResolveAfterReapWait ==
  /\ resolverPc = "await_reap"
  /\ (reapState["s1"] = "none" \/ reapGen["s1"] > resolverWaitGen)
  /\ IF reapState["s1"] /= "none" THEN
       /\ resolverWaitGen' = reapGen["s1"]
       /\ UNCHANGED <<resuming, resolverPc, resolvedReapingAgent>>
     ELSE IF live["s1"] THEN
       /\ resolverPc' = "returned_unpinned"
       /\ UNCHANGED <<resuming, resolverWaitGen, resolvedReapingAgent>>
     ELSE
       /\ resuming' = [resuming EXCEPT !["s1"] = TRUE]
       /\ resolverPc' = "await_resume"
       /\ UNCHANGED <<resolverWaitGen, resolvedReapingAgent>>
  /\ UNCHANGED <<disposed, reapTimerArmed, live, managed, agentPhase,
                 nextTurn, nextStep, pinned, reapState, reapGen,
                 reapedWhileRunning, reapedWhileMaintained, reapedWhilePinned,
                 reapedWithNextTurn, reapedWithNextStep>>

(*
 * resolve("s1") resume finishes (agent.ts):
 * tracks handle in managed, clears resumes["s1"], re-checks activeReaps.has("s1"),
 * and hands the live agent off while AdmissionPinned("s1") remains held.
 *)
ResolveResumeComplete ==
  /\ resolverPc = "await_resume"
  /\ resuming["s1"]
  /\ ~live["s1"]
  /\ LET baseManaged == IF ~disposed THEN [managed EXCEPT !["s1"] = TRUE] ELSE managed
         willEvictS2 == ~disposed /\ CanReap("s2") /\ reapGen["s2"] < MaxReaps
     IN
       /\ live' = [live EXCEPT !["s1"] = TRUE]
       /\ agentPhase' = [agentPhase EXCEPT !["s1"] = "idle"]
       /\ resuming' = [resuming EXCEPT !["s1"] = FALSE]
       /\ IF reapState["s1"] /= "none" THEN
            /\ resolverPc' = "await_reap"
            /\ resolverWaitGen' = reapGen["s1"]
          ELSE
            /\ resolverPc' = "returned_unpinned"
            /\ UNCHANGED resolverWaitGen
       /\ IF willEvictS2 THEN
            /\ DoReap("s2", baseManaged)
            /\ reapTimerArmed' = TRUE
          ELSE
            /\ managed' = baseManaged
            /\ reapTimerArmed' = IF ~disposed THEN TRUE ELSE reapTimerArmed
            /\ UNCHANGED <<reapState, reapGen, reapedWhileRunning, reapedWhileMaintained,
                           reapedWhilePinned, reapedWithNextTurn, reapedWithNextStep>>
  /\ UNCHANGED <<disposed, nextTurn, nextStep, pinned, resolvedReapingAgent>>

(*
 * Caller enters pinAdmission(agent, ...) after await resolveAgent("s1") (commands.ts:416-420).
 * If "s1" was evicted/reaped in the unpinned window after resolve returned, record it.
 *)
CallerPinAdmission ==
  /\ resolverPc = "returned_unpinned"
  /\ resolvedReapingAgent' = (resolvedReapingAgent \/ reapState["s1"] /= "none" \/ ~live["s1"])
  /\ pinned' = [pinned EXCEPT !["s1"] = TRUE]
  /\ resolverPc' = "idle"
  /\ UNCHANGED <<disposed, reapTimerArmed, live, managed, agentPhase,
                 nextTurn, nextStep, reapState, reapGen, resuming, resolverWaitGen,
                 reapedWhileRunning, reapedWhileMaintained, reapedWhilePinned,
                 reapedWithNextTurn, reapedWithNextStep>>

CallerReleasePin(s) ==
  /\ pinned[s]
  /\ pinned' = [pinned EXCEPT ![s] = FALSE]
  /\ reapTimerArmed' = IF ~disposed /\ HasAnyIdleManaged THEN TRUE ELSE reapTimerArmed
  /\ UNCHANGED <<disposed, live, managed, agentPhase, nextTurn, nextStep,
                 reapState, reapGen, resuming, resolverPc, resolverWaitGen,
                 reapedWhileRunning, reapedWhileMaintained, reapedWhilePinned,
                 reapedWithNextTurn, reapedWithNextStep, resolvedReapingAgent>>

(*
 * Controller effect dispose: agent.ts:187-194.
 * Sets disposed = TRUE, clears reapTimer, clears managed; activeReaps finish draining.
 *)
ControllerDispose ==
  /\ ~disposed
  /\ disposed' = TRUE
  /\ reapTimerArmed' = FALSE
  /\ managed' = [s \in Sessions |-> FALSE]
  /\ UNCHANGED <<live, agentPhase, nextTurn, nextStep, pinned,
                 reapState, reapGen, resuming, resolverPc, resolverWaitGen,
                 reapedWhileRunning, reapedWhileMaintained, reapedWhilePinned,
                 reapedWithNextTurn, reapedWithNextStep, resolvedReapingAgent>>

Done ==
  /\ disposed
  /\ ~HasActiveReaps
  /\ UNCHANGED vars

Next ==
  \/ TrackS2AndEvict
  \/ SecondCallerResumeS1
  \/ \E s \in Sessions : ReapTimerFire(s)
  \/ \E s \in Sessions : ReapDetachAgent(s)
  \/ \E s \in Sessions : ReapFinish(s)
  \/ \E s \in Sessions : AgentEnterMaintenance(s)
  \/ \E s \in Sessions : AgentExitMaintenance(s)
  \/ \E s \in Sessions : AgentStartRunning(s)
  \/ \E s \in Sessions : AgentFinishRunning(s)
  \/ \E s \in Sessions : EnqueueNextTurn(s)
  \/ \E s \in Sessions : EnqueueNextStep(s)
  \/ ResolveBegin
  \/ ResolveAfterReapWait
  \/ ResolveResumeComplete
  \/ CallerPinAdmission
  \/ \E s \in Sessions : CallerReleasePin(s)
  \/ ControllerDispose
  \/ Done

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

TypeOK ==
  /\ disposed \in BOOLEAN
  /\ reapTimerArmed \in BOOLEAN
  /\ live \in [Sessions -> BOOLEAN]
  /\ managed \in [Sessions -> BOOLEAN]
  /\ agentPhase \in [Sessions -> {"cold", "idle", "maintenance", "running"}]
  /\ nextTurn \in [Sessions -> BOOLEAN]
  /\ nextStep \in [Sessions -> BOOLEAN]
  /\ pinned \in [Sessions -> BOOLEAN]
  /\ reapState \in [Sessions -> {"none", "teardown", "detaching"}]
  /\ reapGen \in [Sessions -> 0..MaxReaps]
  /\ resuming \in [Sessions -> BOOLEAN]
  /\ resolverPc \in {"idle", "await_reap", "await_resume", "returned_unpinned"}
  /\ resolverWaitGen \in 0..MaxReaps
  /\ reapedWhileRunning \in BOOLEAN
  /\ reapedWhileMaintained \in BOOLEAN
  /\ reapedWhilePinned \in BOOLEAN
  /\ reapedWithNextTurn \in BOOLEAN
  /\ reapedWithNextStep \in BOOLEAN
  /\ resolvedReapingAgent \in BOOLEAN

\* Every entry in managed is currently live and not actively being reaped.
ManagedEntriesAreLive ==
  \A s \in Sessions : managed[s] => (live[s] /\ reapState[s] = "none")

\* Controller disposal clears managed set and reap timer, and prevents new reaps.
DisposedControllerClean ==
  disposed => (\A s \in Sessions : ~managed[s]) /\ ~reapTimerArmed

\* Core guards that hold: never reap a running or pinned agent, or one with nextTurn input.
NeverReapRunningOrPinnedOrNextTurn ==
  ~reapedWhileRunning /\ ~reapedWhilePinned /\ ~reapedWithNextTurn

\* Reaper must never evict an agent executing runMaintenance() (compaction / worktree / timeline).
NeverReapMaintainedAgent ==
  ~reapedWhileMaintained

\* Reaper must never evict an agent with pending inbox.nextStep input (inject / steer).
NeverReapQueuedNextStep ==
  ~reapedWithNextStep

\* Same session must never simultaneously be in activeReaps (releasing writer lock) and resumes (acquiring writer lock).
NoConcurrentReapAndResume ==
  \A s \in Sessions : ~(reapState[s] /= "none" /\ resuming[s])

\* resolveAgent() -> pinAdmission() must never hand out an agent already being reaped/disposed.
ResolveNeverReturnsReapingAgent ==
  ~resolvedReapingAgent

=============================================================================
