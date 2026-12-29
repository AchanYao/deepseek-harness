-------------------------- MODULE SubagentTreeLifecycle --------------------------
\* Formal model of SubagentManager local activation residency, ActivationPool capacity,
\* per-child ChildLock serialization, natural settlement watcher, deliverToMember cold
\* restore & close-wait retry loop, finishDisposal multi-channel terminal broadcast,
\* and scoped tree shutdown / interrupt.
\*
\* Covered source files:
\*   - packages/subagent/subagent/src/manager.ts
\*   - packages/subagent/subagent/src/activation.ts
\*   - packages/subagent/tool-subagent-control/src/wait-agent.ts
\*
\* Design & fidelity notes:
\*   - Faithful to unmodified source guards and exact `await` split points.
\*   - No Git commit hashes or absolute user paths appear in this file.
\*   - Bounds:
\*     * 1 root parent agent + 1 durable continuable child id ("c1") across up to 2 epochs
\*       (epoch 1 initial run; epoch 2 cold restore via deliverToMember).
\*     * ActivationPool capacity = 1 (sufficient to catch any slot leak or over-reservation).
\*     * Child can finish a turn as "completed", "error", or "blocked" (with optional
\*       lingering inbox item to verify fork's hasLocalTerminalFailure fix in activation.ts:154-158).
\*     * handle.dispose() can succeed or throw (manager.ts:1312-1320).
\*     * Concurrently models:
\*       - watchLocalSettlement (manager.ts:1206-1255)
\*       - finishDisposal (manager.ts:1275-1354)
\*       - deliverToMember (manager.ts:1404-1438, including restoreTarget & closing retry)
\*       - direct external/out-of-lock child write or maintenance probe during finishDisposal
\*         after watchLocalSettlement's runMaintenance callback immediately resolves (L1231-1236)
\*       - interrupt / disposeScoped (manager.ts:212-350)
\*   - Known production violations (CONFIRMED_PROD_BUG, verified by real-module replay):
\*     * Bug 5A: ConsistentTerminalOutcome — manager.ts:1334-1353: when captureLocalResult()
\*       returns stopReason="completed" and child inbox is empty, but handle.dispose() throws
\*       (L1313), L1340 sets terminal={output:[], stopReason:"error"} for subagent/end (L1345),
\*       while L1341 passes un-overwritten result (stopReason="completed") to notifySettlement()
\*       AND L1351 resolves activation.result with result ("completed")!
\*     * Bug 5B: ChildIdleLockHeldThroughDisposal — manager.ts:1231-1236: watchLocalSettlement
\*       calls runMaintenance(() => { done = this.close(...); return Promise.resolve() }),
\*       releasing the child's maintenance phase immediately while finishDisposal is still
\*       executing handle.dispose(), allowing an out-of-lock caller to wake or run maintenance
\*       on the dying child before handle.dispose() starts.

EXTENDS Integers, FiniteSets

CONSTANTS
  CAPACITY \* 1

VARIABLES
  \* --- Pool & Residency (manager.ts:156-168, activation.ts:15-36) ---
  poolSlots,           \* 0..2: ActivationPool.size for root
  residentEpoch,       \* 0..2: epoch id currently in manager.resident.get("c1") (0 = absent)
  epochCounter,        \* 1..2: highest epoch created so far
  closingRoot,         \* BOOLEAN: root is in manager.closingRoots (drainDescendants)
  lockOwner,           \* "none" | "watch" | "deliver" (ChildLock serializer for "c1")

  \* --- Active Epoch Record (Activation, activation.ts:41-92) ---
  actAccepted,         \* BOOLEAN: activation.accepted
  actClosing,          \* BOOLEAN: activation.closing !== undefined
  actStopMode,         \* BOOLEAN: stop parameter passed to finishDisposal(activation, stop)
  actClosingDone,      \* BOOLEAN: activation.closing promise settled
  actSlotHeld,         \* BOOLEAN: this epoch still holds its ActivationPool slot
  actPoke,             \* 0..4: monotonic counter modeling renewed activation.poke PromiseWithResolvers
  actLastTurnEnd,      \* "none" | "completed" | "error" | "blocked" | "aborted"
  actFailureAt,        \* BOOLEAN: activation.failureAt !== undefined

  \* --- Local Child Agent Runtime (child = activation.handle.agent) ---
  childPhase,          \* "none" | "idle" | "running" | "maintenance" | "disposed"
  childInboxCount,     \* 0..2: pending messages in child.inbox (nextTurn + nextStep)
  childSessionSeq,     \* 0..3: monotonic session seq of child

  \* --- Natural Settlement Watcher (watchLocalSettlement, manager.ts:1206-1255) ---
  \* "idle_wait"      -> awaiting child.whenIdle() (L1210)
  \* "check1_lock"    -> inside 1st locks.run checking settlementState (L1212)
  \* "parked"         -> awaiting idleObservation.promise (L1218)
  \* "flushing"       -> outside ChildLock awaiting flushFinalState (L1223)
  \* "check2_lock"    -> inside 2nd locks.run re-checking & calling runMaintenance (L1224-1240)
  \* "awaiting_done"  -> awaiting attempt.done (L1247)
  \* "exited"         -> watcher loop exited
  watchPc,
  watchObsPoke,        \* 0..4: idleObservation captured at L1209
  watchFinalSeq,       \* 0..3: finalSeq captured at L1222

  \* --- finishDisposal State Machine (manager.ts:1275-1354) ---
  \* "none"           -> not started
  \* "stopping"       -> stop=true: cancelled child, awaiting whenIdle + flushFinalState (L1296-1300)
  \* "captured"       -> captureLocalResult completed (L1302), before await handle.dispose() (L1313)
  \* "done"           -> resident deleted, slot released, notifications & result settled
  disposePc,
  capturedStopReason,  \* "none" | "completed" | "error" | "aborted"
  disposeFailed,       \* BOOLEAN: handle.dispose() threw an error (L1313-1319)

  \* --- Multi-channel Outcome Observables for the latest settled epoch ---
  endEventStopReason,  \* "none" | "completed" | "error" | "aborted" (subagent/end L1345)
  parentNoticeStopReason, \* "none" | "completed" | "error" | "aborted" (notifySettlement L1341)
  resultPromiseStopReason, \* "none" | "completed" | "error" | "aborted" | "rejected" (L1351-1352)
  parentNoticeCount,   \* 0..2: number of settlement notices delivered for current epoch

  \* --- Concurrent deliverToMember (send_message / deliverPrompt, manager.ts:1404-1438) ---
  \* "idle"           -> not started
  \* "in_lock"        -> acquired ChildLock (L1409)
  \* "wait_closing"   -> saw activation.closing !== undefined, awaiting closing outside lock (L1436)
  \* "restoring"      -> inside ChildLock: restoreTarget reserved slot & created epoch 2 (L1422)
  \* "done"           -> message delivered
  \* "aborted"        -> rejected because root closed or aborted
  deliverPc,
  deliverEpoch2Pending, \* BOOLEAN: restoreTarget holds a second slot during cold restore

  \* --- Out-of-lock intrusion detector (Bug 5B) ---
  outOfLockWriteDuringDisposal \* BOOLEAN: child accepted external wake/maintenance while finishDisposal was in progress

vars == <<
  poolSlots, residentEpoch, epochCounter, closingRoot, lockOwner,
  actAccepted, actClosing, actStopMode, actClosingDone, actSlotHeld,
  actPoke, actLastTurnEnd, actFailureAt,
  childPhase, childInboxCount, childSessionSeq,
  watchPc, watchObsPoke, watchFinalSeq,
  disposePc, capturedStopReason, disposeFailed,
  endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
  deliverPc, deliverEpoch2Pending,
  outOfLockWriteDuringDisposal
>>

\* Exact helper matching activation.ts:154-158
HasLocalTerminalFailure ==
  actFailureAt \/ (actLastTurnEnd \in {"error", "blocked"})

\* Helper matching manager.ts:1264-1272 settlementState()
SettlementState(obs) ==
  IF actClosing THEN "closed"
  ELSE IF actPoke # obs THEN "retry"
  ELSE IF ~HasLocalTerminalFailure /\ childInboxCount > 0 THEN "wait"
  ELSE "ready"

\* Helper matching activation.ts:212-221 captureLocalResult()
ComputeCapturedStopReason ==
  IF actFailureAt THEN "error"
  ELSE IF actLastTurnEnd = "completed" THEN "completed"
  ELSE IF actLastTurnEnd = "aborted" THEN "aborted"
  ELSE "error"

Init ==
  \* Start right after startLocal accepted epoch 1 with 1 queued task and child running.
  /\ poolSlots = 1
  /\ residentEpoch = 1
  /\ epochCounter = 1
  /\ closingRoot = FALSE
  /\ lockOwner = "none"
  /\ actAccepted = TRUE
  /\ actClosing = FALSE
  /\ actStopMode = FALSE
  /\ actClosingDone = FALSE
  /\ actSlotHeld = TRUE
  /\ actPoke = 0
  /\ actLastTurnEnd = "none"
  /\ actFailureAt = FALSE
  /\ childPhase = "running"
  /\ childInboxCount = 0
  /\ childSessionSeq = 1
  /\ watchPc = "idle_wait"
  /\ watchObsPoke = 0
  /\ watchFinalSeq = 0
  /\ disposePc = "none"
  /\ capturedStopReason = "none"
  /\ disposeFailed = FALSE
  /\ endEventStopReason = "none"
  /\ parentNoticeStopReason = "none"
  /\ resultPromiseStopReason = "none"
  /\ parentNoticeCount = 0
  /\ deliverPc = "idle"
  /\ deliverEpoch2Pending = FALSE
  /\ outOfLockWriteDuringDisposal = FALSE

\* ============================================================================
\* Part A: Child Agent Turn Completion (normal, error/blocked with queued inbox, abort)
\* ============================================================================

\* Child finishes turn normally: ReactLoopAgent drains claimed inbox before returning to idle
ChildFinishTurnCompleted ==
  /\ childPhase = "running"
  /\ childPhase' = "idle"
  /\ childInboxCount' = 0
  /\ actLastTurnEnd' = "completed"
  /\ childSessionSeq' = IF childSessionSeq < 3 THEN childSessionSeq + 1 ELSE childSessionSeq
  /\ UNCHANGED <<
      poolSlots, residentEpoch, epochCounter, closingRoot, lockOwner,
      actAccepted, actClosing, actStopMode, actClosingDone, actSlotHeld,
      actPoke, actFailureAt,
      watchPc, watchObsPoke, watchFinalSeq,
      disposePc, capturedStopReason, disposeFailed,
      endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
      deliverPc, deliverEpoch2Pending, outOfLockWriteDuringDisposal
    >>

\* Child finishes turn with error or blocked WHILE an unconsumed message remains in inbox
\* (tests fork's hasLocalTerminalFailure fix in activation.ts:144-158)
ChildFinishTurnErrorOrBlockedWithPending ==
  /\ childPhase = "running"
  /\ \E kind \in {"error", "blocked"}:
       /\ actLastTurnEnd' = kind
  /\ childPhase' = "idle"
  /\ childInboxCount' = IF childInboxCount = 0 THEN 1 ELSE childInboxCount
  /\ childSessionSeq' = IF childSessionSeq < 3 THEN childSessionSeq + 1 ELSE childSessionSeq
  \* observeLocalFailure (activation.ts:147-149) calls wake() on error/blocked turn/end
  /\ actPoke' = IF actPoke < 4 THEN actPoke + 1 ELSE actPoke
  /\ UNCHANGED <<
      poolSlots, residentEpoch, epochCounter, closingRoot, lockOwner,
      actAccepted, actClosing, actStopMode, actClosingDone, actSlotHeld,
      actFailureAt,
      watchPc, watchObsPoke, watchFinalSeq,
      disposePc, capturedStopReason, disposeFailed,
      endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
      deliverPc, deliverEpoch2Pending, outOfLockWriteDuringDisposal
    >>

\* ============================================================================
\* Part B: watchLocalSettlement (manager.ts:1206-1255)
\* ============================================================================

\* L1209-1212: whenIdle() resolves while child is idle; acquire ChildLock for 1st readiness check
WatchAcquireCheck1 ==
  /\ watchPc = "idle_wait"
  /\ childPhase = "idle"
  /\ ~actClosing
  /\ lockOwner = "none"
  /\ lockOwner' = "watch"
  /\ watchObsPoke' = actPoke
  /\ watchPc' = "check1_lock"
  /\ UNCHANGED <<
      poolSlots, residentEpoch, epochCounter, closingRoot,
      actAccepted, actClosing, actStopMode, actClosingDone, actSlotHeld,
      actPoke, actLastTurnEnd, actFailureAt,
      childPhase, childInboxCount, childSessionSeq,
      watchFinalSeq,
      disposePc, capturedStopReason, disposeFailed,
      endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
      deliverPc, deliverEpoch2Pending, outOfLockWriteDuringDisposal
    >>

\* L1211: watcher observes actClosing after whenIdle() and exits
WatchExitAlreadyClosed ==
  /\ watchPc = "idle_wait"
  /\ actClosing
  /\ watchPc' = "exited"
  /\ UNCHANGED <<
      poolSlots, residentEpoch, epochCounter, closingRoot, lockOwner,
      actAccepted, actClosing, actStopMode, actClosingDone, actSlotHeld,
      actPoke, actLastTurnEnd, actFailureAt,
      childPhase, childInboxCount, childSessionSeq,
      watchObsPoke, watchFinalSeq,
      disposePc, capturedStopReason, disposeFailed,
      endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
      deliverPc, deliverEpoch2Pending, outOfLockWriteDuringDisposal
    >>

\* L1212-1223: evaluate settlementState inside 1st ChildLock, then release lock
WatchEvalCheck1 ==
  /\ watchPc = "check1_lock"
  /\ lockOwner = "watch"
  /\ lockOwner' = "none"
  /\ LET st == SettlementState(watchObsPoke)
     IN IF st = "closed" THEN
          /\ watchPc' = "exited"
          /\ UNCHANGED watchFinalSeq
        ELSE IF st = "retry" THEN
          /\ watchPc' = "idle_wait"
          /\ UNCHANGED watchFinalSeq
        ELSE IF st = "wait" THEN
          /\ watchPc' = "parked"
          /\ UNCHANGED watchFinalSeq
        ELSE \* st = "ready"
          /\ watchPc' = "flushing"
          /\ watchFinalSeq' = childSessionSeq
  /\ UNCHANGED <<
      poolSlots, residentEpoch, epochCounter, closingRoot,
      actAccepted, actClosing, actStopMode, actClosingDone, actSlotHeld,
      actPoke, actLastTurnEnd, actFailureAt,
      childPhase, childInboxCount, childSessionSeq,
      watchObsPoke,
      disposePc, capturedStopReason, disposeFailed,
      endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
      deliverPc, deliverEpoch2Pending, outOfLockWriteDuringDisposal
    >>

\* L1218: parked watcher wakes when actPoke advances (poke.resolve())
WatchWakeFromParked ==
  /\ watchPc = "parked"
  /\ actPoke # watchObsPoke
  /\ watchPc' = "idle_wait"
  /\ UNCHANGED <<
      poolSlots, residentEpoch, epochCounter, closingRoot, lockOwner,
      actAccepted, actClosing, actStopMode, actClosingDone, actSlotHeld,
      actPoke, actLastTurnEnd, actFailureAt,
      childPhase, childInboxCount, childSessionSeq,
      watchObsPoke, watchFinalSeq,
      disposePc, capturedStopReason, disposeFailed,
      endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
      deliverPc, deliverEpoch2Pending, outOfLockWriteDuringDisposal
    >>

\* L1223-1224: flushFinalState completes outside ChildLock; acquire ChildLock for 2nd check
WatchAcquireCheck2 ==
  /\ watchPc = "flushing"
  /\ lockOwner = "none"
  /\ lockOwner' = "watch"
  /\ watchPc' = "check2_lock"
  /\ UNCHANGED <<
      poolSlots, residentEpoch, epochCounter, closingRoot,
      actAccepted, actClosing, actStopMode, actClosingDone, actSlotHeld,
      actPoke, actLastTurnEnd, actFailureAt,
      childPhase, childInboxCount, childSessionSeq,
      watchObsPoke, watchFinalSeq,
      disposePc, capturedStopReason, disposeFailed,
      endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
      deliverPc, deliverEpoch2Pending, outOfLockWriteDuringDisposal
    >>

\* L1224-1240: 2nd ChildLock re-check + runMaintenance probe.
\* CRITICAL SOURCE FIDELITY (manager.ts:1231-1235):
\*   void activation.handle.agent.runMaintenance(() => {
\*     done = this.close(activation, () => this.finishDisposal(activation, false))
\*     return Promise.resolve()
\*   })
\* Because the callback returns Promise.resolve() synchronously, runMaintenance enters
\* maintenance, triggers close() (which sets actClosing=TRUE and starts finishDisposal),
\* and IMMEDIATELY drops childPhase back to "idle" in its finally block while finishDisposal
\* is still executing asynchronously!
WatchCommitCheck2 ==
  /\ watchPc = "check2_lock"
  /\ lockOwner = "watch"
  /\ lockOwner' = "none"
  /\ LET st == SettlementState(watchObsPoke)
     IN IF st = "closed" THEN
          /\ watchPc' = "exited"
          /\ UNCHANGED <<actClosing, actStopMode, actPoke, disposePc, capturedStopReason>>
        ELSE IF st # "ready" \/ childSessionSeq # watchFinalSeq \/ childPhase # "idle" THEN
          \* Either state changed, seq moved, or runMaintenance threw because child is not idle
          /\ watchPc' = "idle_wait"
          /\ UNCHANGED <<actClosing, actStopMode, actPoke, disposePc, capturedStopReason>>
        ELSE
          \* runMaintenance probe succeeded; close() sets actClosing=TRUE and schedules finishDisposal(false);
          \* runMaintenance immediately exits back to childPhase="idle" (unchanged).
          /\ actClosing' = TRUE
          /\ actStopMode' = FALSE
          /\ actPoke' = IF actPoke < 4 THEN actPoke + 1 ELSE actPoke
          /\ disposePc' = "captured"
          /\ capturedStopReason' = ComputeCapturedStopReason
          /\ watchPc' = "awaiting_done"
  /\ UNCHANGED <<
      poolSlots, residentEpoch, epochCounter, closingRoot,
      actAccepted, actClosingDone, actSlotHeld,
      actLastTurnEnd, actFailureAt,
      childPhase, childInboxCount, childSessionSeq,
      watchObsPoke, watchFinalSeq,
      disposeFailed,
      endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
      deliverPc, deliverEpoch2Pending, outOfLockWriteDuringDisposal
    >>

\* L1247: await attempt.done completes once finishDisposal settles
WatchFinishDone ==
  /\ watchPc = "awaiting_done"
  /\ actClosingDone
  /\ watchPc' = "exited"
  /\ UNCHANGED <<
      poolSlots, residentEpoch, epochCounter, closingRoot, lockOwner,
      actAccepted, actClosing, actStopMode, actClosingDone, actSlotHeld,
      actPoke, actLastTurnEnd, actFailureAt,
      childPhase, childInboxCount, childSessionSeq,
      watchObsPoke, watchFinalSeq,
      disposePc, capturedStopReason, disposeFailed,
      endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
      deliverPc, deliverEpoch2Pending, outOfLockWriteDuringDisposal
    >>

\* ============================================================================
\* Part C: Out-of-lock caller / SessionController probing dying child during finishDisposal
\* (Exposes Bug 5B from manager.ts:1231-1236)
\* ============================================================================

\* While finishDisposal(false) is paused before handle.dispose() (disposePc="captured"),
\* childPhase is STILL "idle" (NOT "maintenance"!) because watchLocalSettlement's
\* runMaintenance callback returned Promise.resolve() immediately.
\* Any caller holding the child Agent outside ChildLock (e.g. a direct agent.runMaintenance()
\* or agent.followup()) observes phase="idle" and can enter maintenance / start a turn
\* concurrently with finishDisposal!
ExternalCallerProbesIdleChildDuringDisposal ==
  /\ disposePc = "captured"
  /\ ~actStopMode
  /\ childPhase = "idle"
  /\ ~outOfLockWriteDuringDisposal
  /\ outOfLockWriteDuringDisposal' = TRUE
  /\ UNCHANGED <<
      poolSlots, residentEpoch, epochCounter, closingRoot, lockOwner,
      actAccepted, actClosing, actStopMode, actClosingDone, actSlotHeld,
      actPoke, actLastTurnEnd, actFailureAt,
      childPhase, childInboxCount, childSessionSeq,
      watchPc, watchObsPoke, watchFinalSeq,
      disposePc, capturedStopReason, disposeFailed,
      endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
      deliverPc, deliverEpoch2Pending
    >>

\* ============================================================================
\* Part D: finishDisposal (manager.ts:1275-1354)
\* ============================================================================

\* Stop-mode disposal (from drainDescendants / disposeScoped):
\* L1296-1302: child.cancel({kind:'parent'}) -> await whenIdle() -> flushFinalState -> captureLocalResult
FinishDisposalStopCapture ==
  /\ disposePc = "stopping"
  /\ actStopMode
  /\ childPhase' = "idle"
  /\ childInboxCount' = 0
  /\ actLastTurnEnd' = IF actLastTurnEnd = "none" THEN "aborted" ELSE actLastTurnEnd
  /\ disposePc' = "captured"
  /\ capturedStopReason' = IF actFailureAt THEN "error"
                           ELSE IF actLastTurnEnd = "completed" THEN "completed"
                           ELSE IF actLastTurnEnd \in {"error", "blocked"} THEN "error"
                           ELSE "aborted"
  /\ UNCHANGED <<
      poolSlots, residentEpoch, epochCounter, closingRoot, lockOwner,
      actAccepted, actClosing, actStopMode, actClosingDone, actSlotHeld,
      actPoke, actFailureAt, childSessionSeq,
      watchPc, watchObsPoke, watchFinalSeq,
      disposeFailed,
      endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
      deliverPc, deliverEpoch2Pending, outOfLockWriteDuringDisposal
    >>

\* L1312-1353: await handle.dispose() (succeeds or throws!), then cleanup & multi-channel publish.
\* CRITICAL SOURCE FIDELITY (manager.ts:1334-1353):
\*   if (failure !== undefined && result.stopReason === 'completed' && child !== undefined
\*     && (child.inbox.nextStep.length > 0 || child.inbox.nextTurn.length > 0)) {
\*     result = { ...result, stopReason: 'error' }
\*   }
\*   this.resident.delete(childId)
\*   activation.releaseSlot()
\*   const terminal = failure === undefined ? result : { output: [], stopReason: 'error' }
\*   this.notifySettlement(activation, result)       <-- USES `result`, NOT `terminal`!
\*   this.host.emitLifecycle('subagent/end', { stopReason: terminal.stopReason })
\*   if (resultFailure === undefined) activation.result.resolve(result)  <-- USES `result`!
FinishDisposalComplete ==
  /\ disposePc = "captured"
  /\ \E handleThrew \in {FALSE, TRUE}:
       LET
         \* Exact L1334-1337 adjustment: only rewrites result.stopReason when inbox > 0!
         adjustedResult ==
           IF handleThrew /\ capturedStopReason = "completed" /\ childInboxCount > 0
             THEN "error"
             ELSE capturedStopReason
         \* Exact L1340: terminal becomes "error" whenever failure !== undefined
         terminalReason == IF handleThrew THEN "error" ELSE adjustedResult
       IN
         /\ disposeFailed' = handleThrew
         /\ disposePc' = "done"
         /\ childPhase' = "disposed"
         /\ residentEpoch' = IF residentEpoch = epochCounter THEN 0 ELSE residentEpoch
         /\ poolSlots' = IF actSlotHeld THEN poolSlots - 1 ELSE poolSlots
         /\ actSlotHeld' = FALSE
         /\ actClosingDone' = TRUE
         /\ endEventStopReason' = terminalReason
         /\ parentNoticeStopReason' = IF actAccepted THEN adjustedResult ELSE "none"
         /\ resultPromiseStopReason' = adjustedResult
         /\ parentNoticeCount' = IF actAccepted THEN parentNoticeCount + 1 ELSE parentNoticeCount
  /\ UNCHANGED <<
      epochCounter, closingRoot, lockOwner,
      actAccepted, actClosing, actStopMode,
      actPoke, actLastTurnEnd, actFailureAt,
      childInboxCount, childSessionSeq,
      watchPc, watchObsPoke, watchFinalSeq,
      capturedStopReason,
      deliverPc, deliverEpoch2Pending, outOfLockWriteDuringDisposal
    >>

\* ============================================================================
\* Part E: deliverToMember (send_message / deliverPrompt, manager.ts:1404-1438)
\* ============================================================================

\* L1409: deliverToMember acquires ChildLock for c1
DeliverAcquireLock ==
  /\ deliverPc = "idle"
  /\ ~closingRoot
  /\ lockOwner = "none"
  /\ lockOwner' = "deliver"
  /\ deliverPc' = "in_lock"
  /\ UNCHANGED <<
      poolSlots, residentEpoch, epochCounter, closingRoot,
      actAccepted, actClosing, actStopMode, actClosingDone, actSlotHeld,
      actPoke, actLastTurnEnd, actFailureAt,
      childPhase, childInboxCount, childSessionSeq,
      watchPc, watchObsPoke, watchFinalSeq,
      disposePc, capturedStopReason, disposeFailed,
      endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
      deliverEpoch2Pending, outOfLockWriteDuringDisposal
    >>

\* Inside ChildLock:
\*   Case 1 (L1431): resident exists and activation.closing !== undefined -> release lock, await closing
\*   Case 2 (L1432): resident exists and not closing -> submitAdmitted (push inbox, wake) -> done
\*   Case 3 (L1420-1423): resident absent (epoch 1 disposed) -> cold restore epoch 2 (if pool has capacity)
DeliverInLockStep ==
  /\ deliverPc = "in_lock"
  /\ lockOwner = "deliver"
  /\ IF residentEpoch > 0 /\ actClosing THEN
       \* Case 1: release lock and wait for closing promise outside lock
       /\ lockOwner' = "none"
       /\ deliverPc' = "wait_closing"
       /\ UNCHANGED <<
           poolSlots, residentEpoch, epochCounter,
           actAccepted, actClosing, actStopMode, actClosingDone, actSlotHeld,
           actPoke, actLastTurnEnd, actFailureAt,
           childPhase, childInboxCount, childSessionSeq,
           watchPc, watchObsPoke, watchFinalSeq,
           disposePc, capturedStopReason, disposeFailed,
           endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
           deliverEpoch2Pending
         >>
     ELSE IF residentEpoch > 0 /\ ~actClosing THEN
       \* Case 2: admit message synchronously into live resident child & wake watcher.
       \* If child was idle, waking starts a new turn -> turn/start clears lastTurnEndKind (activation.ts:138-140).
       /\ lockOwner' = "none"
       /\ deliverPc' = "done"
       /\ childInboxCount' = IF childInboxCount < 2 THEN childInboxCount + 1 ELSE childInboxCount
       /\ childPhase' = IF childPhase = "idle" THEN "running" ELSE childPhase
       /\ actLastTurnEnd' = IF childPhase = "idle" THEN "none" ELSE actLastTurnEnd
       /\ actPoke' = IF actPoke < 4 THEN actPoke + 1 ELSE actPoke
       /\ UNCHANGED <<
           poolSlots, residentEpoch, epochCounter,
           actAccepted, actClosing, actStopMode, actClosingDone, actSlotHeld,
           actFailureAt, childSessionSeq,
           watchPc, watchObsPoke, watchFinalSeq,
           disposePc, capturedStopReason, disposeFailed,
           endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
           deliverEpoch2Pending
         >>
     ELSE
       \* Case 3: residentEpoch = 0 (epoch 1 completely removed), cold restore epoch 2
       IF ~closingRoot /\ epochCounter < 2 /\ poolSlots < CAPACITY THEN
         /\ lockOwner' = "none"
         /\ deliverPc' = "done"
         /\ epochCounter' = 2
         /\ residentEpoch' = 2
         /\ poolSlots' = poolSlots + 1
         /\ actAccepted' = TRUE
         /\ actClosing' = FALSE
         /\ actStopMode' = FALSE
         /\ actClosingDone' = FALSE
         /\ actSlotHeld' = TRUE
         /\ actPoke' = 0
         /\ actLastTurnEnd' = "none"
         /\ actFailureAt' = FALSE
         /\ childPhase' = "running"
         /\ childInboxCount' = 0
         /\ watchPc' = "idle_wait"
         /\ watchObsPoke' = 0
         /\ watchFinalSeq' = childSessionSeq
         /\ disposePc' = "none"
         /\ capturedStopReason' = "none"
         /\ disposeFailed' = FALSE
         /\ endEventStopReason' = "none"
         /\ parentNoticeStopReason' = "none"
         /\ resultPromiseStopReason' = "none"
         /\ parentNoticeCount' = 0
         /\ deliverEpoch2Pending' = FALSE
         /\ UNCHANGED childSessionSeq
       ELSE
         \* Root closing or limit reached -> reject cleanly
         /\ lockOwner' = "none"
         /\ deliverPc' = "aborted"
         /\ UNCHANGED <<
             poolSlots, residentEpoch, epochCounter,
             actAccepted, actClosing, actStopMode, actClosingDone, actSlotHeld,
             actPoke, actLastTurnEnd, actFailureAt,
             childPhase, childInboxCount, childSessionSeq,
             watchPc, watchObsPoke, watchFinalSeq,
             disposePc, capturedStopReason, disposeFailed,
             endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
             deliverEpoch2Pending
           >>
  /\ UNCHANGED <<closingRoot, outOfLockWriteDuringDisposal>>

\* L1436: await Promise.allSettled([result.closing]) settles -> loop back to re-check admission
DeliverWaitClosingSettled ==
  /\ deliverPc = "wait_closing"
  /\ actClosingDone
  /\ deliverPc' = IF closingRoot THEN "aborted" ELSE "idle"
  /\ UNCHANGED <<
      poolSlots, residentEpoch, epochCounter, closingRoot, lockOwner,
      actAccepted, actClosing, actStopMode, actClosingDone, actSlotHeld,
      actPoke, actLastTurnEnd, actFailureAt,
      childPhase, childInboxCount, childSessionSeq,
      watchPc, watchObsPoke, watchFinalSeq,
      disposePc, capturedStopReason, disposeFailed,
      endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
      deliverEpoch2Pending, outOfLockWriteDuringDisposal
    >>

\* ============================================================================
\* Part F: Scoped Tree Teardown (drainDescendants / disposeScoped, manager.ts:297-336)
\* ============================================================================

DrainRootTree ==
  /\ ~closingRoot
  /\ closingRoot' = TRUE
  /\ IF residentEpoch > 0 /\ ~actClosing THEN
       /\ actClosing' = TRUE
       /\ actStopMode' = TRUE
       /\ actPoke' = IF actPoke < 4 THEN actPoke + 1 ELSE actPoke
       /\ disposePc' = "stopping"
     ELSE
       /\ UNCHANGED <<actClosing, actStopMode, actPoke, disposePc>>
  /\ UNCHANGED <<
      poolSlots, residentEpoch, epochCounter, lockOwner,
      actAccepted, actClosingDone, actSlotHeld,
      actLastTurnEnd, actFailureAt,
      childPhase, childInboxCount, childSessionSeq,
      watchPc, watchObsPoke, watchFinalSeq,
      capturedStopReason, disposeFailed,
      endEventStopReason, parentNoticeStopReason, resultPromiseStopReason, parentNoticeCount,
      deliverPc, deliverEpoch2Pending, outOfLockWriteDuringDisposal
    >>

Done ==
  /\ residentEpoch = 0
  /\ watchPc = "exited"
  /\ disposePc = "done"
  /\ deliverPc \in {"idle", "done", "aborted"}
  /\ UNCHANGED vars

Next ==
  \/ ChildFinishTurnCompleted
  \/ ChildFinishTurnErrorOrBlockedWithPending
  \/ WatchAcquireCheck1
  \/ WatchExitAlreadyClosed
  \/ WatchEvalCheck1
  \/ WatchWakeFromParked
  \/ WatchAcquireCheck2
  \/ WatchCommitCheck2
  \/ WatchFinishDone
  \/ ExternalCallerProbesIdleChildDuringDisposal
  \/ FinishDisposalStopCapture
  \/ FinishDisposalComplete
  \/ DeliverAcquireLock
  \/ DeliverInLockStep
  \/ DeliverWaitClosingSettled
  \/ DrainRootTree
  \/ Done

Spec == Init /\ [][Next]_vars

FairSpec ==
  /\ Spec
  /\ WF_vars(ChildFinishTurnCompleted)
  /\ WF_vars(WatchAcquireCheck1)
  /\ WF_vars(WatchExitAlreadyClosed)
  /\ WF_vars(WatchEvalCheck1)
  /\ WF_vars(WatchWakeFromParked)
  /\ WF_vars(WatchAcquireCheck2)
  /\ WF_vars(WatchCommitCheck2)
  /\ WF_vars(WatchFinishDone)
  /\ WF_vars(FinishDisposalStopCapture)
  /\ WF_vars(FinishDisposalComplete)
  /\ WF_vars(DeliverInLockStep)
  /\ WF_vars(DeliverWaitClosingSettled)

\* ============================================================================
\* Safety & Liveness Invariants
\* ============================================================================

\* INV 1 (Safety): ActivationPool slot count exactly matches active held slots, never exceeds
\* capacity, and returns strictly to 0 once no resident activation remains.
PoolCapacityExact ==
  /\ poolSlots >= 0
  /\ poolSlots <= CAPACITY
  /\ poolSlots = (IF actSlotHeld THEN 1 ELSE 0)
  /\ (residentEpoch = 0) => (poolSlots = 0)

\* INV 2 (Safety): At most one resident epoch for childId "c1"; a cold-restored epoch 2
\* never coexists with epoch 1's unfinished disposal.
SingleResidentPerChildId ==
  /\ (residentEpoch = 2) => (disposePc # "done" \/ actClosingDone)
  /\ (residentEpoch = 0) => (childPhase = "disposed")

\* INV 3 (Safety): Multi-channel terminal outcome consistency across subagent/end,
\* parent notifySettlement, and activation.result promise.
\* [KNOWN_VIOLATION / CONFIRMED_PROD_BUG 5A in manager.ts:1334-1353]
ConsistentTerminalOutcome ==
  (disposePc = "done") =>
    /\ endEventStopReason = parentNoticeStopReason
    /\ endEventStopReason = resultPromiseStopReason

\* INV 4 (Safety): Every accepted parent-delivered epoch delivers at most one completion
\* notification, and exactly one upon settlement.
NoDuplicateOrLostCompletionNotification ==
  /\ parentNoticeCount <= 1
  /\ (disposePc = "done" /\ actAccepted) => (parentNoticeCount = 1)

\* INV 5 (Safety): Natural settlement must hold the child's idle/maintenance exclusion until
\* handle.dispose() runs so an out-of-lock caller cannot re-enter the dying child.
\* [KNOWN_VIOLATION / CONFIRMED_PROD_BUG 5B in manager.ts:1231-1236]
ChildIdleLockHeldThroughDisposal ==
  ~outOfLockWriteDuringDisposal

\* PROP 6 (Liveness): When a child ends in error or blocked even with pending inbox items,
\* watchLocalSettlement eventually settles instead of parking forever (verifies fork's
\* hasLocalTerminalFailure fix in activation.ts:154-158).
NoIdleInboxParkingAfterTerminalFailure ==
  []((childPhase = "idle" /\ actLastTurnEnd \in {"error", "blocked"} /\ childInboxCount > 0)
     => <>(disposePc = "done"))

\* PROP 7 (Liveness): deliverToMember waiting on a closing activation never livelocks;
\* it eventually completes delivery or aborts cleanly.
DeliverToMemberTerminatesOrRejects ==
  []((deliverPc = "wait_closing") => <>(deliverPc \in {"idle", "done", "aborted"}))

=============================================================================
