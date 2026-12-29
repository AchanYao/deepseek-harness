export const title = "JSONL Persistence Write Lease, Live Buffer & Close Drain"

export const colors = {
  open: "teal",
  draining: "blue",
  closing: "purple",
  closed: "tan",
  broken: "orange",
}

const isBroken = (v) =>
  v.wroteWithoutLease ||
  v.wroteAfterClose ||
  v.wroteBeforeTornRepair ||
  v.reacquiredLeaseAfterClose ||
  (v.h1Closing === "closed" && (v.batchTimer || v.kernelLock === "h1")) ||
  (v.h1Closing === "closed" && !v.closeFailed && v.diskSeq < v.emittedBeforeClose)

export const group = (v) => {
  if (isBroken(v)) return "broken"
  if (v.h1Closing === "closed") return "closed"
  if (v.h1Closing !== "open") return "closing"
  if (v.chainOp !== "idle" || v.buffered > 0) return "draining"
  return "open"
}

export const state = (v) => {
  if (v.wroteWithoutLease) return "Broken: disk write without kernel flock"
  if (v.reacquiredLeaseAfterClose || (v.h1Closing === "closed" && v.kernelLock === "h1")) {
    return "Broken: orphan kernel flock leaked after close"
  }
  if (v.wroteAfterClose) return "Broken: disk write fired after close release"
  if (v.h1Closing === "closed" && v.batchTimer) return "Broken: dangling batchTimer after close"
  if (v.wroteBeforeTornRepair) return "Broken: batch persisted before torn-tail repair"
  if (v.h1Closing === "closed") {
    return v.closeFailed
      ? `Closed (drain failed, disk=${v.diskSeq})`
      : `Closed cleanly (disk=${v.diskSeq}, lock=${v.kernelLock})`
  }
  return `${v.h1Closing} | op=${v.chainOp} | buf=${v.buffered} | lock=${v.kernelLock} | lease=${v.leaseField}`
}

export const step = (action) => {
  switch (action) {
    case "EnqueueLive": return "session/event -> enqueueLive()"
    case "ExplicitFlushStart": return "handle.flush() queued"
    case "ExplicitFlushComplete": return "handle.flush() executes"
    case "ExplicitAppendStart": return "handle.append() queued"
    case "ExplicitAppendAbortClosed": return "handle.append() rejected (closed)"
    case "ExplicitAppendRun": return "handle.append() enters persistContiguous"
    case "BatchTimerFire": return "batchTimer fires -> drainLive()"
    case "DrainStart": return "drainLive() starts batch"
    case "DrainEnsureLease": return "ensureLease() runs"
    case "DrainTruncateSuccess": return "truncateTornTail() succeeds"
    case "DrainRecoverSuccess": return "persistBatch(recoveredTail) succeeds"
    case "DrainWriteSuccess": return "persistBatch(batch) succeeds"
    case "DrainIoFailure": return "transient I/O failure rolls back buffer"
    case "CloseBegin": return "handle.close() begins draining"
    case "CloseExitDrainLoop": return "close() exits drain loop -> await chain"
    case "CloseReleaseLease": return "close() calls lease.release()"
    case "CloseReleaseHandle": return "close() calls releaseHandle()"
    case "ExtAcquireLock": return "external writer acquires kernel flock"
    case "ExtReleaseLock": return "external writer releases kernel flock"
    case "Done": return "quiescent"
    default: return action
  }
}
