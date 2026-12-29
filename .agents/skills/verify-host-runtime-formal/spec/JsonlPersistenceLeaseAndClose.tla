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
 * Faithful modeling rule: every guard reflects unmodified host source code.
 * No commit hashes or absolute host paths appear in this specification.
 *
 * KNOWN_VIOLATION (CONFIRMED_PROD_BUG, verified by real-source replay):
 *   1. NoWriteOrTimerAfterCloseRelease & NoDiskWriteWithoutHeldKernelLease:
 *      close() (storage.ts:246-261) exits its drain loop, awaits chain (L249) and
 *      lease.release() (L257) before releaseHandle() (L261) removes tracker.writers.
 *      enqueueLive() (storage.ts:279-286) does not check this.closing and arms batchTimer.
 *      Because close() never nulls this.lease and drainBuffered() uses enqueueChain()
 *      bypassing assertOpen (storage.ts:308, 368), the dangling batchTimer fires post-close,
 *      ensureLease() (storage.ts:358) skips re-acquiring on the stale released lease object,
 *      and persistBatch() writes to disk without holding the kernel flock (even while a
 *      competing writer holds session.lock).
 *   2. ClosedHandleHoldsNoKernelLease: same window on an unmaterialized create() handle
 *      (this.lease === undefined): the post-close batchTimer triggers ensureLease() on the
 *      already-closed, detached handle, acquiring an orphan kernel flock that is never
 *      released until process exit (reopen fails with SessionAlreadyOwnedError).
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
 * storage.ts:619 -> storage.ts:279-286.
 * FAITHFUL TO UNMODIFIED SOURCE: enqueueLive does NOT check this.closing !== undefined!
 * As long as trackerWriter = "h1" (true until storage.ts:261 releaseHandle!), live events
 * are pushed into buffered and arm batchTimer when !batchTimer && !drainPaused.
 *)
EnqueueLive ==
  /\ trackerWriter = "h1"
  /\ emitted < MaxEvents
  /\ emitted' = emitted + 1
  /\ buffered' = buffered + 1
  /\ batchTimer' = IF ~batchTimer /\ ~drainPaused THEN TRUE ELSE batchTimer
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
 * batchTimer deadline fires: storage.ts:282-285 -> drainLive() -> drainBuffered().
 * FAITHFUL TO UNMODIFIED SOURCE:
 *   - close() never clears a batchTimer armed during post_loop_chain / releasing_lease!
 *   - drainBuffered() calls enqueueChain() which deliberately bypasses assertOpen() (storage.ts:308, 368)!
 *)
BatchTimerFire ==
  /\ batchTimer
  /\ chainOp = "idle"
  /\ batchTimer' = FALSE
  /\ drainPaused' = FALSE
  /\ IF buffered > 0 THEN
       /\ inflightBatch' = buffered
       /\ buffered' = 0
       /\ chainOp' = "drain_lease"
     ELSE
       /\ UNCHANGED <<inflightBatch, buffered, chainOp>>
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
 * persistContiguous step 1: await this.ensureLease() (storage.ts:327, 357-359):
 *   this.lease ??= await this.storage.acquireWriteLease(this.header)
 *
 * FAITHFUL TO UNMODIFIED SOURCE:
 *   - If leaseField = "released", this.lease is STILL non-undefined -> ??= is a NO-OP
 *     and execution proceeds to disk write WITHOUT holding kernelLock!
 *   - If leaseField = "undefined", calls acquireWriteLease() even if h1Closing = "closed",
 *     permanently leaking an unreleased kernel flock!
 *)
DrainEnsureLease ==
  /\ chainOp = "drain_lease"
  /\ IF leaseField = "undefined" /\ kernelLock = "ext" THEN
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
            \* leaseField is "held" OR stale "released": ??= skips acquireWriteLease()!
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
 * Transient disk I/O failure during truncate / recover / write: storage.ts:314-317.
 * Rolls inflightBatch back to the front of buffered, sets drainPaused = TRUE.
 * If close() was draining, drainFailure is captured and close exits the drain loop (storage.ts:241-244).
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
  /\ h1Closing' = IF h1Closing = "draining" THEN "post_loop_chain" ELSE h1Closing
  /\ UNCHANGED <<trackerWriter, pending, materialized, tornTruncate, recoveredTail,
                 leaseField, kernelLock, batchTimer,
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
 * close() step 3: after `await this.chain` (storage.ts:249), calls `await this.lease?.release()` (storage.ts:257).
 * Releases the OS kernel flock (kernelLock = "none"), marks lease.released = true,
 * BUT leaves this.lease non-undefined ("released") and trackerWriter = "h1"!
 *)
CloseReleaseLease ==
  /\ h1Closing = "post_loop_chain"
  /\ chainOp = "idle"
  /\ h1Closing' = "releasing_lease"
  /\ IF leaseField = "held" THEN
       /\ leaseField' = "released"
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
