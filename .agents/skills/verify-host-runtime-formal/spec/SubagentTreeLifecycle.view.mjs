export const title = 'Subagent Tree Residency, Settlement & Delivery Lifecycle'

export const colors = {
  running: 'blue',
  settling: 'yellow',
  disposing: 'orange',
  settled: 'teal',
  broken: 'pink',
}

const isOutcomeSplit = v =>
  v.disposePc === 'done'
  && (v.endEventStopReason !== v.parentNoticeStopReason
    || v.endEventStopReason !== v.resultPromiseStopReason)

const isBroken = v =>
  isOutcomeSplit(v)
  || v.outOfLockWriteDuringDisposal
  || v.poolSlots < 0
  || v.poolSlots > 1
  || v.parentNoticeCount > 1

export const state = v => {
  if (isOutcomeSplit(v)) {
    return `Broken: split terminal outcome (end=${v.endEventStopReason}, parent=${v.parentNoticeStopReason})`
  }
  if (v.outOfLockWriteDuringDisposal) return 'Broken: out-of-lock caller probed idle child during disposal'
  if (v.poolSlots > 1 || v.poolSlots < 0) return `Broken: pool slot mismatch (${v.poolSlots})`
  if (v.disposePc === 'stopping' || v.disposePc === 'captured') return `Disposing epoch ${v.residentEpoch} (${v.disposePc})`
  if (v.residentEpoch === 0) return `Settled (epoch ${v.epochCounter} disposed)`
  if (v.watchPc === 'parked') return 'Watcher parked on pending inbox'
  if (v.watchPc === 'flushing' || v.watchPc === 'check2_lock') return `Settling (${v.watchPc})`
  if (v.childPhase === 'running') return `Epoch ${v.residentEpoch} running`
  return `Epoch ${v.residentEpoch} idle (${v.actLastTurnEnd})`
}

export const group = v => {
  if (isBroken(v)) return 'broken'
  if (v.disposePc === 'stopping' || v.disposePc === 'captured') return 'disposing'
  if (v.residentEpoch === 0) return 'settled'
  if (v.watchPc === 'flushing' || v.watchPc === 'check1_lock' || v.watchPc === 'check2_lock' || v.watchPc === 'parked') {
    return 'settling'
  }
  return 'running'
}

export const step = (action, _from, to) => {
  switch (action) {
    case 'ChildFinishTurnCompleted': return 'child finishes turn (completed)'
    case 'ChildFinishTurnErrorOrBlockedWithPending': return 'child ends in error/blocked with queued inbox item'
    case 'WatchAcquireCheck1': return 'watcher observes idle, acquires ChildLock (check 1)'
    case 'WatchExitAlreadyClosed': return 'watcher sees activation.closing and exits'
    case 'WatchEvalCheck1': return 'watcher evaluates settlementState (check 1)'
    case 'WatchWakeFromParked': return 'watcher wakes from parked idleObservation'
    case 'WatchAcquireCheck2': return 'watcher finishes flushFinalState, acquires ChildLock (check 2)'
    case 'WatchCommitCheck2': return 'watcher runs instant runMaintenance probe & starts close()'
    case 'WatchFinishDone': return 'watcher finishes awaiting attempt.done'
    case 'ExternalCallerProbesIdleChildDuringDisposal':
      return 'out-of-lock caller sees phase=idle during finishDisposal'
    case 'FinishDisposalStopCapture': return 'stop-mode disposal cancels child and captures result'
    case 'FinishDisposalComplete':
      return isOutcomeSplit(to)
        ? 'handle.dispose throws -> subagent/end=error while parent/result=completed'
        : 'finishDisposal releases slot and broadcasts terminal outcome'
    case 'DeliverAcquireLock': return 'deliverToMember acquires ChildLock'
    case 'DeliverInLockStep': return 'deliverToMember admits, waits on closing, or restores epoch 2'
    case 'DeliverWaitClosingSettled': return 'deliverToMember finishes awaiting closing promise'
    case 'DrainRootTree': return 'drainDescendants closes root tree and stops child'
    case 'Done': return null
    default: return action
  }
}
