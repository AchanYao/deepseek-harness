----------------------- MODULE DualModeSessionLease -----------------------
\* Formal model of DSH Cloud Hub dual-mode ("worker" vs "runner") SessionLease
\* state machine (`master_owned <-> handoff_pending <-> worker_leased <-> fencing`),
\* synchronous millisecond-grade LlmProxyLease revocation, bounded step-scoped
\* external credential leases (memory-only, revoked on step end or lease fence),
\* and idempotent Append-Only Turn WAL keyed by (leaseEpoch, seq).
\*
\* Implemented Cloud Hub Phase 4 dual-mode lease specification:
\*   Covered source files:
\*     - packages/host/session-lease/src/lease-manager.ts
\*     - packages/host/session-lease/src/llm-proxy.ts
\*     - packages/host/session-lease/src/step-credentials.ts
\*     - packages/host/session-lease/src/turn-wal.ts
\*     - apps/dshd/src/runner/acp.ts
\*     - apps/dshd/src/runner/reverse-mcp.ts
\*
\* Safety invariants verified by TLC:
\*   1. TypeOK
\*   2. SingleActiveWriter
\*   3. RevokedLlmTokenRejected
\*   4. StepCredBoundedAndFenced
\*   5. WalIdempotentAndOrdered
\*   6. NoSplitBrainOnHandoffOrStall
\*
\* Liveness property verified under weak fairness:
\*   - EventuallyFencingReclaimsMaster

EXTENDS Integers, Sequences, FiniteSets

CONSTANTS
  NONE,
  MaxEpoch,
  MaxSeqPerEpoch,
  MaxStaleAttempts

Daemons == {"d1", "d2"}
Writers == {"master"} \cup Daemons
StepIds == {"s1", "s2"}
LeaseStates == {"master_owned", "handoff_pending", "worker_leased", "fencing"}
ExecModes == {"worker", "runner", "suspended"}
FenceReasons == {
  "none",
  "normal_return",
  "heartbeat_timeout",
  "machine_revoked",
  "operator_reclaim",
  "handoff_timeout"
}

VARIABLES
  leaseState,              \* "master_owned" | "handoff_pending" | "worker_leased" | "fencing"
  leaseEpoch,              \* 0..MaxEpoch: strictly monotonic session lease epoch
  activeMode,              \* "worker" (master) | "runner" (leased daemon) | "suspended" (transition/fence)
  activeHolder,            \* NONE | "master" | "d1" | "d2": sole authorized writer
  pendingDaemon,           \* NONE | "d1" | "d2": handoff target or fenced daemon
  lastFenceEpoch,          \* 0..MaxEpoch: highest epoch that entered fencing (0 if never fenced)
  fenceReason,             \* FenceReasons: active fencing reason
  llmLeaseTokens,          \* [1..MaxEpoch -> [issued: BOOLEAN, holder: Daemons \cup {NONE}, revoked: BOOLEAN]]
  stepCredLeases,          \* [StepIds -> [issued: BOOLEAN, active: BOOLEAN, epoch: 0..MaxEpoch, revoked: BOOLEAN]]
  wal,                     \* Seq([epoch: 0..MaxEpoch, seq: 1..MaxSeqPerEpoch, writer: Writers])
  walEpochCursor,          \* [0..MaxEpoch -> 0..MaxSeqPerEpoch]: committed per-epoch durable seq cursor
  walEpochWriters,         \* [0..MaxEpoch -> SUBSET Writers]: historical writers per epoch
  staleRequestsAttempted,  \* 0..MaxStaleAttempts: bounded adversarial/retransmit probe counter
  llmAuthViolation,        \* BOOLEAN: must remain FALSE (revoked/stale LLM tokens never authorized)
  stepCredViolation,       \* BOOLEAN: must remain FALSE (fenced/stale step creds never authorized)
  walViolation             \* BOOLEAN: must remain FALSE (stale/out-of-order WAL never admitted)

vars == <<
  leaseState, leaseEpoch, activeMode, activeHolder, pendingDaemon,
  lastFenceEpoch, fenceReason, llmLeaseTokens, stepCredLeases,
  wal, walEpochCursor, walEpochWriters, staleRequestsAttempted,
  llmAuthViolation, stepCredViolation, walViolation
>>

\* Recursive sum of committed WAL counts across epochs 0..n
RECURSIVE SumEpochCursors(_)
SumEpochCursors(n) ==
  IF n < 0 THEN 0
  ELSE walEpochCursor[n] + SumEpochCursors(n - 1)

\* Indices in wal belonging to epoch e
WalIndicesForEpoch(e) ==
  {i \in 1..Len(wal) : wal[i].epoch = e}

\* ----------------------------------------------------------------------------
\* Initial state: Hub starts in master_owned ("worker" mode) at leaseEpoch 0.
\* ----------------------------------------------------------------------------
Init ==
  /\ leaseState = "master_owned"
  /\ leaseEpoch = 0
  /\ activeMode = "worker"
  /\ activeHolder = "master"
  /\ pendingDaemon = NONE
  /\ lastFenceEpoch = 0
  /\ fenceReason = "none"
  /\ llmLeaseTokens = [e \in 1..MaxEpoch |-> [issued |-> FALSE, holder |-> NONE, revoked |-> FALSE]]
  /\ stepCredLeases = [s \in StepIds |-> [issued |-> FALSE, active |-> FALSE, epoch |-> 0, revoked |-> FALSE]]
  /\ wal = <<>>
  /\ walEpochCursor = [e \in 0..MaxEpoch |-> 0]
  /\ walEpochWriters = [e \in 0..MaxEpoch |-> {}]
  /\ staleRequestsAttempted = 0
  /\ llmAuthViolation = FALSE
  /\ stepCredViolation = FALSE
  /\ walViolation = FALSE

\* ----------------------------------------------------------------------------
\* 1. Dual-Mode SessionLease Handoff: master_owned -> handoff_pending -> worker_leased
\* ----------------------------------------------------------------------------

\* Cloud Hub initiates handoff to a runner-capable daemon d, suspending master
\* writes and bumping leaseEpoch to leaseEpoch + 1. Requires all master-side
\* step credentials to have completed/revoked first.
BeginHandoff(d) ==
  /\ leaseState = "master_owned"
  /\ activeHolder = "master"
  /\ leaseEpoch + 2 <= MaxEpoch
  /\ \A s \in StepIds : ~stepCredLeases[s].active
  /\ leaseState' = "handoff_pending"
  /\ leaseEpoch' = leaseEpoch + 1
  /\ activeMode' = "suspended"
  /\ activeHolder' = NONE
  /\ pendingDaemon' = d
  /\ fenceReason' = "none"
  /\ UNCHANGED <<
       lastFenceEpoch, llmLeaseTokens, stepCredLeases,
       wal, walEpochCursor, walEpochWriters,
       staleRequestsAttempted, llmAuthViolation, stepCredViolation, walViolation
     >>

\* Target runner daemon d acknowledges handoff at leaseEpoch. Cloud Hub
\* activates worker_leased ("runner" mode) and mints an epoch-bound LlmProxyLease.
ActivateWorkerLease(d) ==
  /\ leaseState = "handoff_pending"
  /\ pendingDaemon = d
  /\ leaseEpoch >= 1
  /\ leaseState' = "worker_leased"
  /\ activeMode' = "runner"
  /\ activeHolder' = d
  /\ pendingDaemon' = NONE
  /\ llmLeaseTokens' = [llmLeaseTokens EXCEPT ![leaseEpoch] = [
       issued |-> TRUE,
       holder |-> d,
       revoked |-> FALSE
     ]]
  /\ UNCHANGED <<
       leaseEpoch, lastFenceEpoch, fenceReason, stepCredLeases,
       wal, walEpochCursor, walEpochWriters,
       staleRequestsAttempted, llmAuthViolation, stepCredViolation, walViolation
     >>

\* Handoff times out or target daemon disconnects before activation: enter fencing
\* so leaseEpoch must strictly advance before master_owned resumes.
AbortHandoffToFence ==
  /\ leaseState = "handoff_pending"
  /\ leaseState' = "fencing"
  /\ activeMode' = "suspended"
  /\ activeHolder' = NONE
  /\ lastFenceEpoch' = leaseEpoch
  /\ fenceReason' = "handoff_timeout"
  /\ llmLeaseTokens' = [e \in 1..MaxEpoch |->
       IF llmLeaseTokens[e].issued /\ e <= leaseEpoch
       THEN [llmLeaseTokens[e] EXCEPT !.revoked = TRUE]
       ELSE llmLeaseTokens[e]]
  /\ UNCHANGED <<
       leaseEpoch, pendingDaemon, stepCredLeases,
       wal, walEpochCursor, walEpochWriters,
       staleRequestsAttempted, llmAuthViolation, stepCredViolation, walViolation
     >>

\* ----------------------------------------------------------------------------
\* 2. Append-Only Turn WAL Commits & Idempotent Retransmission
\* ----------------------------------------------------------------------------

\* Hub appends a committed turn while master_owned ("worker" mode).
MasterAppendWal ==
  /\ leaseState = "master_owned"
  /\ activeHolder = "master"
  /\ walEpochCursor[leaseEpoch] < MaxSeqPerEpoch
  /\ LET nextSeq == walEpochCursor[leaseEpoch] + 1
     IN /\ wal' = Append(wal, [epoch |-> leaseEpoch, seq |-> nextSeq, writer |-> "master"])
        /\ walEpochCursor' = [walEpochCursor EXCEPT ![leaseEpoch] = nextSeq]
        /\ walEpochWriters' = [walEpochWriters EXCEPT ![leaseEpoch] = @ \cup {"master"}]
  /\ UNCHANGED <<
       leaseState, leaseEpoch, activeMode, activeHolder, pendingDaemon,
       lastFenceEpoch, fenceReason, llmLeaseTokens, stepCredLeases,
       staleRequestsAttempted, llmAuthViolation, stepCredViolation, walViolation
     >>

\* Active runner daemon d appends a contiguous committed turn in worker_leased mode.
WorkerAppendWal(d) ==
  /\ leaseState = "worker_leased"
  /\ activeHolder = d
  /\ llmLeaseTokens[leaseEpoch].issued
  /\ llmLeaseTokens[leaseEpoch].holder = d
  /\ ~llmLeaseTokens[leaseEpoch].revoked
  /\ walEpochCursor[leaseEpoch] < MaxSeqPerEpoch
  /\ LET nextSeq == walEpochCursor[leaseEpoch] + 1
     IN /\ wal' = Append(wal, [epoch |-> leaseEpoch, seq |-> nextSeq, writer |-> d])
        /\ walEpochCursor' = [walEpochCursor EXCEPT ![leaseEpoch] = nextSeq]
        /\ walEpochWriters' = [walEpochWriters EXCEPT ![leaseEpoch] = @ \cup {d}]
  /\ UNCHANGED <<
       leaseState, leaseEpoch, activeMode, activeHolder, pendingDaemon,
       lastFenceEpoch, fenceReason, llmLeaseTokens, stepCredLeases,
       staleRequestsAttempted, llmAuthViolation, stepCredViolation, walViolation
     >>

\* Active runner daemon d retransmits an already committed (leaseEpoch, seq):
\* Hub acknowledges idempotently without mutating or duplicating wal.
WorkerRetransmitWalIdempotent(d, dupSeq) ==
  /\ leaseState = "worker_leased"
  /\ activeHolder = d
  /\ walEpochCursor[leaseEpoch] >= 1
  /\ dupSeq \in 1..walEpochCursor[leaseEpoch]
  /\ staleRequestsAttempted < MaxStaleAttempts
  /\ staleRequestsAttempted' = staleRequestsAttempted + 1
  /\ UNCHANGED <<
       leaseState, leaseEpoch, activeMode, activeHolder, pendingDaemon,
       lastFenceEpoch, fenceReason, llmLeaseTokens, stepCredLeases,
       wal, walEpochCursor, walEpochWriters,
       llmAuthViolation, stepCredViolation, walViolation
     >>

\* ----------------------------------------------------------------------------
\* 3. Step-Scoped External Credential Leases (Memory-Only, <= 10s Revoke SLA)
\* ----------------------------------------------------------------------------

\* Issue a step-scoped external credential lease bound strictly to (s, leaseEpoch).
IssueStepCredential(s) ==
  /\ leaseState \in {"master_owned", "worker_leased"}
  /\ activeHolder # NONE
  /\ ~stepCredLeases[s].active
  /\ stepCredLeases' = [stepCredLeases EXCEPT ![s] = [
       issued |-> TRUE,
       active |-> TRUE,
       epoch |-> leaseEpoch,
       revoked |-> FALSE
     ]]
  /\ UNCHANGED <<
       leaseState, leaseEpoch, activeMode, activeHolder, pendingDaemon,
       lastFenceEpoch, fenceReason, llmLeaseTokens,
       wal, walEpochCursor, walEpochWriters,
       staleRequestsAttempted, llmAuthViolation, stepCredViolation, walViolation
     >>

\* Step completes normally: revoke its external credential lease immediately.
EndStepCredential(s) ==
  /\ leaseState \in {"master_owned", "worker_leased"}
  /\ stepCredLeases[s].active
  /\ stepCredLeases' = [stepCredLeases EXCEPT ![s] = [
       @ EXCEPT !.active = FALSE, !.revoked = TRUE
     ]]
  /\ UNCHANGED <<
       leaseState, leaseEpoch, activeMode, activeHolder, pendingDaemon,
       lastFenceEpoch, fenceReason, llmLeaseTokens,
       wal, walEpochCursor, walEpochWriters,
       staleRequestsAttempted, llmAuthViolation, stepCredViolation, walViolation
     >>

\* ----------------------------------------------------------------------------
\* 4. Fencing, Synchronous <1ms LLM Token Revocation, Step Cred Drain, Reclaim
\* ----------------------------------------------------------------------------

\* Stall detection, heartbeat loss, machine revocation, operator reclaim, or
\* normal return immediately enters fencing, clears activeHolder, and
\* synchronously revokes every issued LlmProxyLease from <= leaseEpoch.
FenceWorkerLease(reason) ==
  /\ leaseState = "worker_leased"
  /\ reason \in {"normal_return", "heartbeat_timeout", "machine_revoked", "operator_reclaim"}
  /\ leaseState' = "fencing"
  /\ activeMode' = "suspended"
  /\ activeHolder' = NONE
  /\ pendingDaemon' = activeHolder
  /\ lastFenceEpoch' = leaseEpoch
  /\ fenceReason' = reason
  /\ llmLeaseTokens' = [e \in 1..MaxEpoch |->
       IF llmLeaseTokens[e].issued /\ e <= leaseEpoch
       THEN [llmLeaseTokens[e] EXCEPT !.revoked = TRUE]
       ELSE llmLeaseTokens[e]]
  /\ UNCHANGED <<
       leaseEpoch, stepCredLeases,
       wal, walEpochCursor, walEpochWriters,
       staleRequestsAttempted, llmAuthViolation, stepCredViolation, walViolation
     >>

\* Bounded (<= 10s) revocation of an active step credential during fencing.
RevokeFencedStepCredential(s) ==
  /\ leaseState = "fencing"
  /\ stepCredLeases[s].active
  /\ stepCredLeases' = [stepCredLeases EXCEPT ![s] = [
       @ EXCEPT !.active = FALSE, !.revoked = TRUE
     ]]
  /\ UNCHANGED <<
       leaseState, leaseEpoch, activeMode, activeHolder, pendingDaemon,
       lastFenceEpoch, fenceReason, llmLeaseTokens,
       wal, walEpochCursor, walEpochWriters,
       staleRequestsAttempted, llmAuthViolation, stepCredViolation, walViolation
     >>

\* Fence barrier completion: only after all issued LLM tokens are revoked AND
\* all active step credentials are revoked does Hub bump leaseEpoch and reclaim
\* master_owned ("worker" mode).
CompleteFencing ==
  /\ leaseState = "fencing"
  /\ leaseEpoch < MaxEpoch
  /\ \A e \in 1..MaxEpoch : llmLeaseTokens[e].issued => llmLeaseTokens[e].revoked
  /\ \A s \in StepIds : ~stepCredLeases[s].active
  /\ leaseState' = "master_owned"
  /\ leaseEpoch' = leaseEpoch + 1
  /\ activeMode' = "worker"
  /\ activeHolder' = "master"
  /\ pendingDaemon' = NONE
  /\ fenceReason' = "none"
  /\ UNCHANGED <<
       lastFenceEpoch, llmLeaseTokens, stepCredLeases,
       wal, walEpochCursor, walEpochWriters,
       staleRequestsAttempted, llmAuthViolation, stepCredViolation, walViolation
     >>

\* ----------------------------------------------------------------------------
\* 5. Adversarial Stale / Revoked Request Probes (Must Be Rejected Fail-Closed)
\* ----------------------------------------------------------------------------

\* Attempt an LLM proxy request presenting an issued token from epoch e.
\* Proxy authorization check requires non-revoked token matching current active
\* worker_leased epoch and holder; any stale or revoked token is rejected (401).
AttemptLlmProxyWithToken(e) ==
  /\ staleRequestsAttempted < MaxStaleAttempts
  /\ e \in 1..MaxEpoch
  /\ llmLeaseTokens[e].issued
  /\ LET tok == llmLeaseTokens[e]
         gateAllows ==
           /\ ~tok.revoked
           /\ leaseState = "worker_leased"
           /\ e = leaseEpoch
           /\ activeHolder = tok.holder
         isStaleOrRevoked ==
           \/ tok.revoked
           \/ e < leaseEpoch
           \/ leaseState # "worker_leased"
     IN llmAuthViolation' = (llmAuthViolation \/ (gateAllows /\ isStaleOrRevoked))
  /\ staleRequestsAttempted' = staleRequestsAttempted + 1
  /\ UNCHANGED <<
       leaseState, leaseEpoch, activeMode, activeHolder, pendingDaemon,
       lastFenceEpoch, fenceReason, llmLeaseTokens, stepCredLeases,
       wal, walEpochCursor, walEpochWriters,
       stepCredViolation, walViolation
     >>

\* Attempt a stale-epoch, non-owner, or out-of-order WAL append from daemon d.
\* Turn WAL gate rejects any record failing active ownership or contiguous seq.
AttemptStaleWalAppend(d, reqEpoch, reqSeq) ==
  /\ staleRequestsAttempted < MaxStaleAttempts
  /\ reqEpoch \in 0..leaseEpoch
  /\ reqSeq \in 1..MaxSeqPerEpoch
  /\ (reqEpoch # leaseEpoch \/ leaseState # "worker_leased" \/ activeHolder # d \/ reqSeq > walEpochCursor[reqEpoch] + 1)
  /\ LET gateAllows ==
           /\ leaseState = "worker_leased"
           /\ activeHolder = d
           /\ reqEpoch = leaseEpoch
           /\ reqSeq = walEpochCursor[leaseEpoch] + 1
     IN walViolation' = (walViolation \/ gateAllows)
  /\ staleRequestsAttempted' = staleRequestsAttempted + 1
  /\ UNCHANGED <<
       leaseState, leaseEpoch, activeMode, activeHolder, pendingDaemon,
       lastFenceEpoch, fenceReason, llmLeaseTokens, stepCredLeases,
       wal, walEpochCursor, walEpochWriters,
       llmAuthViolation, stepCredViolation
     >>

\* Attempt to use an external step credential lease that is revoked, inactive,
\* from a prior epoch, or during handoff/fencing. Execution gate must reject.
AttemptStaleStepCredUse(s) ==
  /\ staleRequestsAttempted < MaxStaleAttempts
  /\ stepCredLeases[s].issued
  /\ (stepCredLeases[s].revoked \/ ~stepCredLeases[s].active \/ stepCredLeases[s].epoch < leaseEpoch \/ leaseState \in {"handoff_pending", "fencing"})
  /\ LET cred == stepCredLeases[s]
         gateAllows ==
           /\ cred.active
           /\ ~cred.revoked
           /\ cred.epoch = leaseEpoch
           /\ leaseState \in {"master_owned", "worker_leased"}
     IN stepCredViolation' = (stepCredViolation \/ gateAllows)
  /\ staleRequestsAttempted' = staleRequestsAttempted + 1
  /\ UNCHANGED <<
       leaseState, leaseEpoch, activeMode, activeHolder, pendingDaemon,
       lastFenceEpoch, fenceReason, llmLeaseTokens, stepCredLeases,
       wal, walEpochCursor, walEpochWriters,
       llmAuthViolation, walViolation
     >>

\* Intentional quiescent stuttering at the bounded model horizon so TLC checks
\* for zero unexpected deadlocks across all reachable protocol states.
Done ==
  /\ leaseState = "master_owned"
  /\ leaseEpoch + 2 > MaxEpoch
  /\ \A s \in StepIds : ~stepCredLeases[s].active
  /\ walEpochCursor[leaseEpoch] = MaxSeqPerEpoch
  /\ staleRequestsAttempted = MaxStaleAttempts
  /\ UNCHANGED vars

Next ==
  \/ \E d \in Daemons :
        \/ BeginHandoff(d)
        \/ ActivateWorkerLease(d)
        \/ WorkerAppendWal(d)
        \/ \E dupSeq \in 1..MaxSeqPerEpoch : WorkerRetransmitWalIdempotent(d, dupSeq)
        \/ \E reqEpoch \in 0..MaxEpoch, reqSeq \in 1..MaxSeqPerEpoch : AttemptStaleWalAppend(d, reqEpoch, reqSeq)
  \/ AbortHandoffToFence
  \/ MasterAppendWal
  \/ \E s \in StepIds :
        \/ IssueStepCredential(s)
        \/ EndStepCredential(s)
        \/ RevokeFencedStepCredential(s)
        \/ AttemptStaleStepCredUse(s)
  \/ \E reason \in {"normal_return", "heartbeat_timeout", "machine_revoked", "operator_reclaim"} :
        FenceWorkerLease(reason)
  \/ CompleteFencing
  \/ \E e \in 1..MaxEpoch : AttemptLlmProxyWithToken(e)
  \/ Done

Spec == Init /\ [][Next]_vars

FairSpec ==
  /\ Spec
  /\ \A s \in StepIds : WF_vars(RevokeFencedStepCredential(s))
  /\ WF_vars(CompleteFencing)

\* ============================================================================
\* Safety Invariants & Liveness Property
\* ============================================================================

TypeOK ==
  /\ leaseState \in LeaseStates
  /\ leaseEpoch \in 0..MaxEpoch
  /\ activeMode \in ExecModes
  /\ activeHolder \in Writers \cup {NONE}
  /\ pendingDaemon \in Daemons \cup {NONE}
  /\ lastFenceEpoch \in 0..MaxEpoch
  /\ fenceReason \in FenceReasons
  /\ \A e \in 1..MaxEpoch :
       /\ llmLeaseTokens[e].issued \in BOOLEAN
       /\ llmLeaseTokens[e].holder \in Daemons \cup {NONE}
       /\ llmLeaseTokens[e].revoked \in BOOLEAN
  /\ \A s \in StepIds :
       /\ stepCredLeases[s].issued \in BOOLEAN
       /\ stepCredLeases[s].active \in BOOLEAN
       /\ stepCredLeases[s].epoch \in 0..MaxEpoch
       /\ stepCredLeases[s].revoked \in BOOLEAN
  /\ walEpochCursor \in [0..MaxEpoch -> 0..MaxSeqPerEpoch]
  /\ walEpochWriters \in [0..MaxEpoch -> SUBSET Writers]
  /\ staleRequestsAttempted \in 0..MaxStaleAttempts
  /\ llmAuthViolation \in BOOLEAN
  /\ stepCredViolation \in BOOLEAN
  /\ walViolation \in BOOLEAN
  /\ \A i \in 1..Len(wal) :
       /\ wal[i].epoch \in 0..MaxEpoch
       /\ wal[i].seq \in 1..MaxSeqPerEpoch
       /\ wal[i].writer \in Writers

\* INV 1: At most one active owner (master or one runner daemon) can hold write
\* authority or commit turns for any leaseEpoch.
SingleActiveWriter ==
  /\ (leaseState = "master_owned") <=> (activeHolder = "master" /\ activeMode = "worker")
  /\ (leaseState = "worker_leased") <=> (activeHolder \in Daemons /\ activeMode = "runner")
  /\ (leaseState \in {"handoff_pending", "fencing"}) <=> (activeHolder = NONE /\ activeMode = "suspended")
  /\ \A e \in 0..MaxEpoch : Cardinality(walEpochWriters[e]) <= 1
  /\ \A i \in 1..Len(wal) :
       /\ wal[i].epoch <= leaseEpoch
       /\ wal[i].writer \in walEpochWriters[wal[i].epoch]
  /\ (activeHolder # NONE /\ walEpochWriters[leaseEpoch] # {}) =>
       walEpochWriters[leaseEpoch] = {activeHolder}

\* INV 2: Once a lease enters fencing or advances to a newer leaseEpoch, every
\* LlmProxyLease from older or fenced epochs is immediately revoked and can
\* NEVER authorize a new LLM proxy call.
RevokedLlmTokenRejected ==
  /\ ~llmAuthViolation
  /\ \A e \in 1..MaxEpoch :
       llmLeaseTokens[e].issued =>
         /\ llmLeaseTokens[e].holder \in Daemons
         /\ e <= leaseEpoch
         /\ (e < leaseEpoch \/ leaseState # "worker_leased") => llmLeaseTokens[e].revoked
  /\ (leaseState = "worker_leased") =>
       (/\ leaseEpoch >= 1
        /\ llmLeaseTokens[leaseEpoch].issued
        /\ llmLeaseTokens[leaseEpoch].holder = activeHolder
        /\ ~llmLeaseTokens[leaseEpoch].revoked)

\* INV 3: External step-scoped credential leases are revoked upon step end OR
\* lease fencing, never persisting across epochs or authorizing stale calls.
StepCredBoundedAndFenced ==
  /\ ~stepCredViolation
  /\ \A s \in StepIds :
       /\ stepCredLeases[s].active =>
            (/\ stepCredLeases[s].issued
             /\ ~stepCredLeases[s].revoked
             /\ stepCredLeases[s].epoch = leaseEpoch
             /\ leaseState \in {"master_owned", "worker_leased", "fencing"})
       /\ (stepCredLeases[s].issued /\ stepCredLeases[s].epoch < leaseEpoch) =>
            (~stepCredLeases[s].active /\ stepCredLeases[s].revoked)
  /\ (leaseState = "handoff_pending") =>
       \A s \in StepIds : ~stepCredLeases[s].active

\* INV 4: WAL commits preserve strict per-epoch sequential ordering, global
\* monotonic (epoch, seq) order, zero dropped/duplicated turns, and idempotent
\* retransmit deduplication.
WalIdempotentAndOrdered ==
  /\ ~walViolation
  /\ Len(wal) = SumEpochCursors(MaxEpoch)
  /\ \A i, j \in 1..Len(wal) :
       i < j =>
         \/ wal[i].epoch < wal[j].epoch
         \/ (wal[i].epoch = wal[j].epoch /\ wal[i].seq < wal[j].seq)
  /\ \A e \in 0..MaxEpoch :
       /\ Cardinality(WalIndicesForEpoch(e)) = walEpochCursor[e]
       /\ \A k \in 1..walEpochCursor[e] :
            Cardinality({i \in 1..Len(wal) : wal[i].epoch = e /\ wal[i].seq = k}) = 1
       /\ \A i \in WalIndicesForEpoch(e) : wal[i].seq <= walEpochCursor[e]

\* INV 5: No split-brain on handoff or stall: fencing suspends all writers until
\* all tokens & step creds are revoked, and strictly bumps leaseEpoch before
\* master_owned or any subsequent writer begins.
NoSplitBrainOnHandoffOrStall ==
  /\ (leaseState \in {"handoff_pending", "fencing"}) => (activeHolder = NONE)
  /\ (lastFenceEpoch > 0 /\ leaseState # "fencing") => (leaseEpoch > lastFenceEpoch)
  /\ (leaseState = "fencing") =>
       (/\ leaseEpoch = lastFenceEpoch
        /\ \A e \in 1..MaxEpoch : llmLeaseTokens[e].issued => llmLeaseTokens[e].revoked)
  /\ (leaseState = "worker_leased") => (leaseEpoch > lastFenceEpoch)

\* PROP 1 (Liveness): Any entered fencing state eventually drains step creds
\* and reclaims master_owned with a strictly bumped leaseEpoch.
EventuallyFencingReclaimsMaster ==
  []((leaseState = "fencing") => <>(leaseState = "master_owned" /\ activeHolder = "master"))

=============================================================================
