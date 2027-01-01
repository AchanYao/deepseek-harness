------------------ MODULE JsonlPersistenceLeaseAndClose ------------------
(*
 * Code-grounded TLA+ model of JsonlSessionHandle buffered live writes,
 * cross-process SessionWriteLease (flock), torn-tail repair, and close() drain:
 *   - packages/session/session-persistence-jsonl/src/storage.ts
 *   - packages/session/session-persistence-jsonl/src/index.ts
 *   - packages/session/session-persistence-jsonl/src/lease.ts
 *
 * Models 1 session with 1 in-process write handle (h1) — initialized either as
 * a fresh unmaterialized create() handle or an opened materialized handle (with
 * or without pending torn-tail repair) — plus a competing writer ("ext": another
 * process or reopened handle) contending for the kernel write lock.
 *
 * Faithful modeling rule: every guard reflects current host source code.
 * Synced with Cordis 4.x ctx.use(), @deepseek-ai/dsh-file-lock delegation in lease.ts,
 * and session/flush routing through JsonlBackendTracker.settleWriter() in storage.ts.
 * No commit hashes or absolute host paths appear in this specification.
 *
 * Fixed production bugs verified by this model:
 *   1. JL-1 (NoWriteOrTimerAfterCloseRelease & NoDiskWriteWithoutHeldKernelLease):
 *      close() (storage.ts) sets `liveClosed = true` and clears `batchTimer` immediately
 *      upon exiting its drain loop (both normal and drain-failure exits), nulls `this.lease`
 *      before `await lease?.release()`, and guards `enqueueLive()`, `drainBuffered()`,
 *      `batchTimer` callback, and `ensureLease()` against `liveClosed` / `closing`.
 *   2. JL-2 (ClosedHandleHoldsNoKernelLease):
 *      An unmaterialized create() handle stops arming `batchTimer` once `closing` begins,
 *      stops accepting routed live events once `liveClosed` is set, and rejects/releases
 *      any lease acquisition after `liveClosed`, eliminating orphan kernel flock leaks.
 *)

EXTENDS Integers

CONSTANTS
  MaxEvents,      \* Bounded live/explicit event budget
  MaxIoFailures   \* Bounded transient disk I/O error injections

VARIABLES
  h1Closing,                  \* "open" | "draining" | "post_loop_chain" | "releasing_lease" | "closed"
  closeFailed,                \* BOOLEAN: drainFailure !== undefined in close() (storage.ts:232)
  trackerWriter,              \* "h1" | "none": tracker.writers.get(id) (storage.ts:420)
  pending,                    \* BOOLEAN: tracker.pending.has(id) (storage.ts:421)
  materialized,               \* BOOLEAN: state.materialized (storage.ts:69)
  tornTruncate,               \* BOOLEAN: state.tornTruncateTo !== undefined (storage.ts:71)
  recoveredTail,              \* BOOLEAN: state.recoveredTail !== undefined (storage.ts:73)
  leaseField,                 \* "undefined" | "held" | "released": handle.lease reference (storage.ts:105)
  kernelLock,                 \* "none" | "h1" | "ext": OS kernel flock owner (lease.ts:40-112)
  buffered,                   \* 0..MaxEvents: handle.buffered.length (storage.ts:92)
  inflightBatch,              \* 0..MaxEvents: batch spliced out inside drainBuffered (storage.ts:311)
  batchTimer,                 \* BOOLEAN: handle.batchTimer !== undefined (storage.ts:93)
  drainPaused,                \* BOOLEAN: handle.drainPaused (storage.ts:95)
  chainOp,                    \* "idle" | "append" | "flush" | "drain_lease" | "drain_truncate" | "drain_recover" | "drain_write"
  emitted,                    \* 0..MaxEvents: total accepted live/append events
  emittedBeforeClose,         \* 0..MaxEvents: emitted count when close() started
  cursor,                     \* 0..MaxEvents: state.cursor (storage.ts:67)
  diskSeq,                    \* 0..MaxEvents: durable event count on disk
  ioFailuresUsed,             \* 0..MaxIoFailures
  wroteWithoutLease,          \* Ghost: disk write executed while kernelLock /= "h1"
  wroteAfterClose,            \* Ghost: disk write executed during/after lease release / close
  wroteBeforeTornRepair,      \* Ghost: persistBatch(batch) ran while tornTruncate \/ recoveredTail
  reacquiredLeaseAfterClose   \* Ghost: ensureLease() acquired kernel flock after close left drain loop

vars == <<
  h1Closing, closeFailed, trackerWriter, pending, materialized,
  tornTruncate, recoveredTail, leaseField, kernelLock,
  buffered, inflightBatch, batchTimer, drainPaused, chainOp,
  emitted, emittedBeforeClose, cursor, diskSeq, ioFailuresUsed,
  wroteWithoutLease, wroteAfterClose, wroteBeforeTornRepair,
  reacquiredLeaseAfterClose
>>

Init ==
  /\ h1Closing = "open"
  /\ closeFailed = FALSE
  /\ trackerWriter = "h1"
  /\ buffered = 0
  /\ inflightBatch = 0
  /\ batchTimer = FALSE
  /\ drainPaused = FALSE
  /\ chainOp = "idle"
  /\ emitted = 0
  /\ emittedBeforeClose = 0
  /\ cursor = 0
  /\ diskSeq = 0
  /\ ioFailuresUsed = 0
  /\ wroteWithoutLease = FALSE
  /\ wroteAfterClose = FALSE
  /\ wroteBeforeTornRepair = FALSE
  /\ reacquiredLeaseAfterClose = FALSE
  /\ \/ \* Mode A: create() unmaterialized write handle (index.ts:528)
        /\ materialized = FALSE
        /\ pending = TRUE
        /\ leaseField = "undefined"
        /\ kernelLock = "none"
        /\ tornTruncate = FALSE
        /\ recoveredTail = FALSE
     \/ \* Mode B: open('write') existing clean artifact (index.ts:624)
        /\ materialized = TRUE
        /\ pending = FALSE
        /\ leaseField = "held"
        /\ kernelLock = "h1"
        /\ tornTruncate = FALSE
        /\ recoveredTail = FALSE
     \/ \* Mode C: open('write') existing artifact with torn tail to repair (index.ts:624-631)
        /\ materialized = TRUE
        /\ pending = FALSE
        /\ leaseField = "held"
        /\ kernelLock = "h1"
        /\ tornTruncate = TRUE
        /\ recoveredTail = TRUE

(*
 * Live session/event routed via tracker.writers.get(id)?.enqueueLive():
 * storage.ts:630+ -> JsonlSessionHandle.enqueueLive().
 * Faithful to fixed source:
 *   - Returns immediately once `liveClosed` is set (h1Closing \in {"post_loop_chain", "releasing_lease", "closed"}).
 *   - While `closing` is draining (h1Closing = "draining"), buffers events for the close drain loop
 *     without arming `batchTimer` (`if (this.closing !== undefined || ...) return`).
 *   - Arms `batchTimer` only while open (`h1Closing = "open"`) and `~batchTimer /\ ~drainPaused`.
 *)
EnqueueLive ==
  /\ trackerWriter = "h1"
  /\ h1Closing \in {"open", "draining"}
  /\ emitted < MaxEvents
  /\ emitted' = emitted + 1
  /\ buffered' = buffered + 1
  /\ batchTimer' = IF h1Closing = "open" /\ ~batchTimer /\ ~drainPaused THEN TRUE ELSE batchTimer
  /\ UNCHANGED <<h1Closing, closeFailed, trackerWriter, pending, materialized,
                 tornTruncate, recoveredTail, leaseField, kernelLock,
                 inflightBatch, drainPaused, chainOp, emittedBeforeClose,
                 cursor, diskSeq, ioFailuresUsed,
                 wroteWithoutLease, wroteAfterClose, wroteBeforeTornRepair,
                 reacquiredLeaseAfterClose>>

(*
 * Explicit handle.flush() while open: storage.ts:212-221.
 * Guards with assertOpen('flush') via run(); acquires lease lazily if unmaterialized
 * and persists header-only artifact.
 *)
ExplicitFlushStart ==
  /\ h1Closing = "open"
  /\ chainOp = "idle"
  /\ ~materialized
  /\ chainOp' = "flush"
  /\ UNCHANGED <<h1Closing, closeFailed, trackerWriter, pending, materialized,
                 tornTruncate, recoveredTail, leaseField, kernelLock,
                 buffered, inflightBatch, batchTimer, drainPaused,
                 emitted, emittedBeforeClose, cursor, diskSeq, ioFailuresUsed,
                 wroteWithoutLease, wroteAfterClose, wroteBeforeTornRepair,
                 reacquiredLeaseAfterClose>>

ExplicitFlushComplete ==
  /\ chainOp = "flush"
  /\ IF h1Closing /= "open" THEN
       \* run() re-checks assertOpen('flush') inside the chained turn (storage.ts:375).
       /\ chainOp' = "idle"
       /\ UNCHANGED <<pending, materialized, leaseField, kernelLock,
                      wroteWithoutLease, wroteAfterClose, reacquiredLeaseAfterClose>>
     ELSE IF leaseField = "undefined" /\ kernelLock = "ext" THEN
       \* Contention on acquireWriteLease throws SessionAlreadyOwnedError.
       /\ chainOp' = "idle"
       /\ UNCHANGED <<pending, materialized, leaseField, kernelLock,
                      wroteWithoutLease, wroteAfterClose, reacquiredLeaseAfterClose>>
     ELSE
       /\ leaseField' = IF leaseField = "undefined" THEN "held" ELSE leaseField
       /\ kernelLock' = IF leaseField = "undefined" THEN "h1" ELSE kernelLock
       /\ materialized' = TRUE
       /\ pending' = FALSE
       /\ chainOp' = "idle"
       /\ wroteWithoutLease' = (wroteWithoutLease \/ (leaseField = "released" /\ kernelLock /= "h1"))
       /\ UNCHANGED <<wroteAfterClose, reacquiredLeaseAfterClose>>
  /\ UNCHANGED <<h1Closing, closeFailed, trackerWriter, tornTruncate, recoveredTail,
                 buffered, inflightBatch, batchTimer, drainPaused,
                 emitted, emittedBeforeClose, cursor, diskSeq, ioFailuresUsed,
                 wroteBeforeTornRepair>>

(*
 * Explicit handle.append([e]) while open and buffer empty (contiguous): storage.ts:196-205.
 * Uses run('append', ...), so assertOpen('append') blocks execution if close started.
 *)
ExplicitAppendStart ==
  /\ h1Closing = "open"
  /\ chainOp = "idle"
  /\ buffered = 0
  /\ inflightBatch = 0
  /\ emitted < MaxEvents
  /\ emitted' = emitted + 1
  /\ inflightBatch' = 1
  /\ chainOp' = "append"
  /\ UNCHANGED <<h1Closing, closeFailed, trackerWriter, pending, materialized,
                 tornTruncate, recoveredTail, leaseField, kernelLock,
                 buffered, batchTimer, drainPaused, emittedBeforeClose,
                 cursor, diskSeq, ioFailuresUsed,
                 wroteWithoutLease, wroteAfterClose, wroteBeforeTornRepair,
                 reacquiredLeaseAfterClose>>

ExplicitAppendAbortClosed ==
  /\ chainOp = "append"
  /\ h1Closing /= "open"
  \* run() throws SessionHandleClosedError before persistContiguous (storage.ts:375).
  /\ chainOp' = "idle"
  /\ inflightBatch' = 0
  /\ emitted' = emitted - 1
  /\ emittedBeforeClose' = IF emittedBeforeClose > emitted - 1 THEN emitted - 1 ELSE emittedBeforeClose
  /\ UNCHANGED <<h1Closing, closeFailed, trackerWriter, pending, materialized,
                 tornTruncate, recoveredTail, leaseField, kernelLock,
                 buffered, batchTimer, drainPaused, cursor, diskSeq, ioFailuresUsed,
                 wroteWithoutLease, wroteAfterClose, wroteBeforeTornRepair,
                 reacquiredLeaseAfterClose>>

ExplicitAppendRun ==
  /\ chainOp = "append"
  /\ h1Closing = "open"
  /\ chainOp' = "drain_lease"
  /\ UNCHANGED <<h1Closing, closeFailed, trackerWriter, pending, materialized,
                 tornTruncate, recoveredTail, leaseField, kernelLock,
                 buffered, inflightBatch, batchTimer, drainPaused,
                 emitted, emittedBeforeClose, cursor, diskSeq, ioFailuresUsed,
                 wroteWithoutLease, wroteAfterClose, wroteBeforeTornRepair,
                 reacquiredLeaseAfterClose>>

(*
 * batchTimer deadline fires: enqueueLive() timer callback -> drainLive() -> drainBuffered().
 * Faithful to fixed source:
 *   - Both the timer callback and drainBuffered() check `if (this.liveClosed) return`.
 *   - close() also clears `batchTimer` synchronously upon leaving its drain loop.
 *)
BatchTimerFire ==
  /\ batchTimer
  /\ chainOp = "idle"
  /\ batchTimer' = FALSE
  /\ IF h1Closing \in {"open", "draining"} /\ buffered > 0 THEN
       /\ drainPaused' = FALSE
       /\ inflightBatch' = buffered
       /\ buffered' = 0
       /\ chainOp' = "drain_lease"
     ELSE
       /\ UNCHANGED <<drainPaused, inflightBatch, buffered, chainOp>>
  /\ UNCHANGED <<h1Closing, closeFailed, trackerWriter, pending, materialized,
                 tornTruncate, recoveredTail, leaseField, kernelLock,
                 emitted, emittedBeforeClose, cursor, diskSeq, ioFailuresUsed,
                 wroteWithoutLease, wroteAfterClose, wroteBeforeTornRepair,
                 reacquiredLeaseAfterClose>>

(*
 * Explicit drainLive() call (from session/flush, settleWriter, or close()'s drain loop):
 * storage.ts:293-321.
 *)
DrainStart ==
  /\ h1Closing \in {"open", "draining"}
  /\ chainOp = "idle"
  /\ buffered > 0
  /\ batchTimer' = FALSE
  /\ drainPaused' = FALSE
  /\ inflightBatch' = buffered
  /\ buffered' = 0
  /\ chainOp' = "drain_lease"
  /\ UNCHANGED <<h1Closing, closeFailed, trackerWriter, pending, materialized,
                 tornTruncate, recoveredTail, leaseField, kernelLock,
                 emitted, emittedBeforeClose, cursor, diskSeq, ioFailuresUsed,
                 wroteWithoutLease, wroteAfterClose, wroteBeforeTornRepair,
                 reacquiredLeaseAfterClose>>

(*
 * persistContiguous step 1: await this.ensureLease().
 * Faithful to fixed source:
 *   - Rejects with SessionHandleClosedError if `this.liveClosed` (h1Closing \in {"post_loop_chain", "releasing_lease", "closed"}).
 *   - Otherwise acquires write lease if `this.lease === undefined`, releasing immediately if `liveClosed` flipped during await.
 *)
DrainEnsureLease ==
  /\ chainOp = "drain_lease"
  /\ IF h1Closing \in {"post_loop_chain", "releasing_lease", "closed"} THEN
       \* ensureLease() rejects with SessionHandleClosedError; drainBuffered rolls batch back.
       /\ buffered' = inflightBatch + buffered
       /\ inflightBatch' = 0
       /\ drainPaused' = TRUE
       /\ chainOp' = "idle"
       /\ UNCHANGED <<closeFailed, leaseField, kernelLock, reacquiredLeaseAfterClose>>
     ELSE IF leaseField = "undefined" /\ kernelLock = "ext" THEN
       \* acquireWriteLease() throws SessionAlreadyOwnedError; drainBuffered rolls batch back.
       /\ buffered' = inflightBatch + buffered
       /\ inflightBatch' = 0
       /\ drainPaused' = TRUE
       /\ chainOp' = "idle"
       /\ closeFailed' = (closeFailed \/ h1Closing = "draining")
       /\ UNCHANGED <<leaseField, kernelLock, reacquiredLeaseAfterClose>>
     ELSE
       /\ IF leaseField = "undefined" THEN
            /\ leaseField' = "held"
            /\ kernelLock' = "h1"
            /\ reacquiredLeaseAfterClose' = (reacquiredLeaseAfterClose \/ h1Closing \in {"releasing_lease", "closed"})
          ELSE
            /\ UNCHANGED <<leaseField, kernelLock, reacquiredLeaseAfterClose>>
       /\ chainOp' = IF tornTruncate THEN "drain_truncate"
                     ELSE IF recoveredTail THEN "drain_recover"
                     ELSE "drain_write"
       /\ UNCHANGED <<buffered, inflightBatch, drainPaused, closeFailed>>
  /\ UNCHANGED <<h1Closing, trackerWriter, pending, materialized,
                 tornTruncate, recoveredTail, batchTimer,
                 emitted, emittedBeforeClose, cursor, diskSeq, ioFailuresUsed,
                 wroteWithoutLease, wroteAfterClose, wroteBeforeTornRepair>>

(*
 * persistContiguous step 2: truncateTornTail (storage.ts:332-335).
 *)
DrainTruncateSuccess ==
  /\ chainOp = "drain_truncate"
  /\ wroteWithoutLease' = (wroteWithoutLease \/ kernelLock /= "h1")
  /\ wroteAfterClose' = (wroteAfterClose \/ h1Closing \in {"releasing_lease", "closed"})
  /\ tornTruncate' = FALSE
  /\ chainOp' = IF recoveredTail THEN "drain_recover" ELSE "drain_write"
  /\ UNCHANGED <<h1Closing, closeFailed, trackerWriter, pending, materialized,
                 recoveredTail, leaseField, kernelLock,
                 buffered, inflightBatch, batchTimer, drainPaused,
                 emitted, emittedBeforeClose, cursor, diskSeq, ioFailuresUsed,
                 wroteBeforeTornRepair, reacquiredLeaseAfterClose>>

(*
 * persistContiguous step 3: persistBatch(recoveredTail) (storage.ts:336-341).
 *)
DrainRecoverSuccess ==
  /\ chainOp = "drain_recover"
  /\ wroteWithoutLease' = (wroteWithoutLease \/ kernelLock /= "h1")
  /\ wroteAfterClose' = (wroteAfterClose \/ h1Closing \in {"releasing_lease", "closed"})
  /\ recoveredTail' = FALSE
  /\ chainOp' = "drain_write"
  /\ UNCHANGED <<h1Closing, closeFailed, trackerWriter, pending, materialized,
                 tornTruncate, leaseField, kernelLock,
                 buffered, inflightBatch, batchTimer, drainPaused,
                 emitted, emittedBeforeClose, cursor, diskSeq, ioFailuresUsed,
                 wroteBeforeTornRepair, reacquiredLeaseAfterClose>>

(*
 * persistContiguous step 4: persistBatch(batch) (storage.ts:342-346).
 * Advances materialized, cursor, diskSeq, and clears pending.
 *)
DrainWriteSuccess ==
  /\ chainOp = "drain_write"
  /\ wroteWithoutLease' = (wroteWithoutLease \/ kernelLock /= "h1")
  /\ wroteAfterClose' = (wroteAfterClose \/ h1Closing \in {"releasing_lease", "closed"})
  /\ wroteBeforeTornRepair' = (wroteBeforeTornRepair \/ tornTruncate \/ recoveredTail)
  /\ materialized' = TRUE
  /\ pending' = FALSE
  /\ cursor' = cursor + inflightBatch
  /\ diskSeq' = diskSeq + inflightBatch
  /\ inflightBatch' = 0
  /\ chainOp' = "idle"
  /\ UNCHANGED <<h1Closing, closeFailed, trackerWriter, tornTruncate, recoveredTail,
                 leaseField, kernelLock, buffered, batchTimer, drainPaused,
                 emitted, emittedBeforeClose, ioFailuresUsed,
                 reacquiredLeaseAfterClose>>

(*
 * Transient disk I/O failure during truncate / recover / write.
 * Rolls inflightBatch back to the front of buffered, sets drainPaused = TRUE.
 * If close() was draining, drainFailure is captured, close exits the drain loop,
 * synchronously sets `liveClosed = true` and clears `batchTimer` (`post_loop_chain`).
 *)
DrainIoFailure ==
  /\ chainOp \in {"drain_truncate", "drain_recover", "drain_write"}
  /\ ioFailuresUsed < MaxIoFailures
  /\ ioFailuresUsed' = ioFailuresUsed + 1
  /\ buffered' = inflightBatch + buffered
  /\ inflightBatch' = 0
  /\ drainPaused' = TRUE
  /\ chainOp' = "idle"
  /\ closeFailed' = (closeFailed \/ h1Closing = "draining")
  /\ batchTimer' = IF h1Closing = "draining" THEN FALSE ELSE batchTimer
  /\ h1Closing' = IF h1Closing = "draining" THEN "post_loop_chain" ELSE h1Closing
  /\ UNCHANGED <<trackerWriter, pending, materialized, tornTruncate, recoveredTail,
                 leaseField, kernelLock,
                 emitted, emittedBeforeClose, cursor, diskSeq,
                 wroteWithoutLease, wroteAfterClose, wroteBeforeTornRepair,
                 reacquiredLeaseAfterClose>>

(*
 * close() step 1: sets this.closing and enters the drain loop (storage.ts:230-247).
 *)
CloseBegin ==
  /\ h1Closing = "open"
  /\ h1Closing' = "draining"
  /\ emittedBeforeClose' = emitted
  /\ UNCHANGED <<closeFailed, trackerWriter, pending, materialized,
                 tornTruncate, recoveredTail, leaseField, kernelLock,
                 buffered, inflightBatch, batchTimer, drainPaused, chainOp,
                 emitted, cursor, diskSeq, ioFailuresUsed,
                 wroteWithoutLease, wroteAfterClose, wroteBeforeTornRepair,
                 reacquiredLeaseAfterClose>>

(*
 * close() step 2: drain loop completes once chain is idle and buffered = 0 (storage.ts:238-247).
 * Clears batchTimer if drainLive() ran on an empty buffer (storage.ts:300-303).
 * Advances to storage.ts:249 (`await this.chain`).
 *)
CloseExitDrainLoop ==
  /\ h1Closing = "draining"
  /\ chainOp = "idle"
  /\ buffered = 0
  /\ batchTimer' = FALSE
  /\ drainPaused' = FALSE
  /\ h1Closing' = "post_loop_chain"
  /\ UNCHANGED <<closeFailed, trackerWriter, pending, materialized,
                 tornTruncate, recoveredTail, leaseField, kernelLock,
                 buffered, inflightBatch, chainOp,
                 emitted, emittedBeforeClose, cursor, diskSeq, ioFailuresUsed,
                 wroteWithoutLease, wroteAfterClose, wroteBeforeTornRepair,
                 reacquiredLeaseAfterClose>>

(*
 * close() step 3: after `await this.chain`, clears `this.lease = undefined` and
 * calls `await lease?.release()`, releasing the OS kernel flock (kernelLock = "none").
 *)
CloseReleaseLease ==
  /\ h1Closing = "post_loop_chain"
  /\ chainOp = "idle"
  /\ h1Closing' = "releasing_lease"
  /\ IF leaseField = "held" THEN
       /\ leaseField' = "undefined"
       /\ kernelLock' = IF kernelLock = "h1" THEN "none" ELSE kernelLock
     ELSE
       /\ UNCHANGED <<leaseField, kernelLock>>
  /\ UNCHANGED <<closeFailed, trackerWriter, pending, materialized,
                 tornTruncate, recoveredTail,
                 buffered, inflightBatch, batchTimer, drainPaused, chainOp,
                 emitted, emittedBeforeClose, cursor, diskSeq, ioFailuresUsed,
                 wroteWithoutLease, wroteAfterClose, wroteBeforeTornRepair,
                 reacquiredLeaseAfterClose>>

(*
 * close() step 4: calls this.storage.releaseHandle(this, this.state.materialized) (storage.ts:261).
 * Drops tracker.writers and unmaterialized pending entry.
 * Note: any batchTimer armed during post_loop_chain / releasing_lease stays live!
 *)
CloseReleaseHandle ==
  /\ h1Closing = "releasing_lease"
  /\ h1Closing' = "closed"
  /\ trackerWriter' = "none"
  /\ pending' = IF ~materialized THEN FALSE ELSE pending
  /\ UNCHANGED <<closeFailed, materialized, tornTruncate, recoveredTail,
                 leaseField, kernelLock,
                 buffered, inflightBatch, batchTimer, drainPaused, chainOp,
                 emitted, emittedBeforeClose, cursor, diskSeq, ioFailuresUsed,
                 wroteWithoutLease, wroteAfterClose, wroteBeforeTornRepair,
                 reacquiredLeaseAfterClose>>

(*
 * Competing writer ("ext": external process or reopened handle after h1 releases flock)
 * acquires and releases the OS kernel flock once an artifact exists and kernelLock = "none".
 *)
ExtAcquireLock ==
  /\ materialized
  /\ kernelLock = "none"
  /\ kernelLock' = "ext"
  /\ UNCHANGED <<h1Closing, closeFailed, trackerWriter, pending, materialized,
                 tornTruncate, recoveredTail, leaseField,
                 buffered, inflightBatch, batchTimer, drainPaused, chainOp,
                 emitted, emittedBeforeClose, cursor, diskSeq, ioFailuresUsed,
                 wroteWithoutLease, wroteAfterClose, wroteBeforeTornRepair,
                 reacquiredLeaseAfterClose>>

ExtReleaseLock ==
  /\ kernelLock = "ext"
  /\ kernelLock' = "none"
  /\ UNCHANGED <<h1Closing, closeFailed, trackerWriter, pending, materialized,
                 tornTruncate, recoveredTail, leaseField,
                 buffered, inflightBatch, batchTimer, drainPaused, chainOp,
                 emitted, emittedBeforeClose, cursor, diskSeq, ioFailuresUsed,
                 wroteWithoutLease, wroteAfterClose, wroteBeforeTornRepair,
                 reacquiredLeaseAfterClose>>

Done ==
  /\ h1Closing = "closed"
  /\ chainOp = "idle"
  /\ ~batchTimer
  /\ kernelLock /= "ext"
  /\ UNCHANGED vars

Next ==
  \/ EnqueueLive
  \/ ExplicitFlushStart
  \/ ExplicitFlushComplete
  \/ ExplicitAppendStart
  \/ ExplicitAppendAbortClosed
  \/ ExplicitAppendRun
  \/ BatchTimerFire
  \/ DrainStart
  \/ DrainEnsureLease
  \/ DrainTruncateSuccess
  \/ DrainRecoverSuccess
  \/ DrainWriteSuccess
  \/ DrainIoFailure
  \/ CloseBegin
  \/ CloseExitDrainLoop
  \/ CloseReleaseLease
  \/ CloseReleaseHandle
  \/ ExtAcquireLock
  \/ ExtReleaseLock
  \/ Done

Spec == Init /\ [][Next]_vars

\* --- Safety Invariants ---

TypeOK ==
  /\ h1Closing \in {"open", "draining", "post_loop_chain", "releasing_lease", "closed"}
  /\ closeFailed \in BOOLEAN
  /\ trackerWriter \in {"h1", "none"}
  /\ pending \in BOOLEAN
  /\ materialized \in BOOLEAN
  /\ tornTruncate \in BOOLEAN
  /\ recoveredTail \in BOOLEAN
  /\ leaseField \in {"undefined", "held", "released"}
  /\ kernelLock \in {"none", "h1", "ext"}
  /\ buffered \in 0..MaxEvents
  /\ inflightBatch \in 0..MaxEvents
  /\ batchTimer \in BOOLEAN
  /\ drainPaused \in BOOLEAN
  /\ chainOp \in {"idle", "append", "flush", "drain_lease", "drain_truncate", "drain_recover", "drain_write"}
  /\ emitted \in 0..MaxEvents
  /\ emittedBeforeClose \in 0..MaxEvents
  /\ cursor \in 0..MaxEvents
  /\ diskSeq \in 0..MaxEvents
  /\ ioFailuresUsed \in 0..MaxIoFailures
  /\ wroteWithoutLease \in BOOLEAN
  /\ wroteAfterClose \in BOOLEAN
  /\ wroteBeforeTornRepair \in BOOLEAN
  /\ reacquiredLeaseAfterClose \in BOOLEAN

\* Durable event log is contiguous, matches cursor, and never writes before torn-tail repair finishes.
DurableSeqAndTornRepairSafe ==
  /\ diskSeq = cursor
  /\ diskSeq <= emitted
  /\ ~wroteBeforeTornRepair

\* A clean close (no drain failure) never drops any event accepted before close() started.
CleanCloseDropsNoAcceptedEvent ==
  (h1Closing = "closed" /\ ~closeFailed) => (diskSeq >= emittedBeforeClose)

\* Open materialized handle excludes external process via kernel lock.
OpenMaterializedExcludesExt ==
  (h1Closing = "open" /\ materialized) => (kernelLock = "h1")

\* Every disk write / truncate must occur while h1 genuinely holds the kernel write lock.
NoDiskWriteWithoutHeldKernelLease ==
  ~wroteWithoutLease

\* Once close() enters lease release / finishes, no batchTimer may remain armed and no disk write may fire.
NoWriteOrTimerAfterCloseRelease ==
  /\ ~wroteAfterClose
  /\ (h1Closing = "closed") => ~batchTimer

\* A closed handle detached from tracker.writers must never hold or re-acquire an orphan kernel flock.
ClosedHandleHoldsNoKernelLease ==
  /\ ~reacquiredLeaseAfterClose
  /\ (h1Closing = "closed") => (kernelLock /= "h1")

=============================================================================
