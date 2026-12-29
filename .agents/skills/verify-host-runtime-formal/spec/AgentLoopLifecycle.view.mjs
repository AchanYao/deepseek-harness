export const title = "Agent Loop Lifecycle (Turn / Steer / Cancel / Maintenance / Teardown)"

export const colors = {
  idle: "teal",
  running: "blue",
  maintenance: "purple",
  teardown: "yellow",
  closed: "tan",
  broken: "orange",
}

const isBroken = (v) =>
  v.turnStartedAfterDispose === true ||
  v.abortErasedByContinue === true ||
  (v.phase === "idle" &&
    v.teardownPc === "none" &&
    v.pendingUnparkedWake === true &&
    v.nextTurn + v.nextStep > 0) ||
  ((v.teardownPc === "scope_disposed" || v.teardownPc === "closed") &&
    (v.phase !== "idle" || v.turnOpen === true))

export const group = (v) => {
  if (isBroken(v)) return "broken"
  if (v.teardownPc === "closed") return "closed"
  if (v.teardownPc !== "none") return "teardown"
  if (v.phase === "maintenance") return "maintenance"
  if (v.phase === "running") return "running"
  return "idle"
}

export const state = (v) => {
  if (v.turnStartedAfterDispose) return "Broken: turn/start opened after disposal"
  if (v.abortErasedByContinue) return "Broken: turn() erased abort and continued"
  if (
    v.phase === "idle" &&
    v.teardownPc === "none" &&
    v.pendingUnparkedWake &&
    v.nextTurn + v.nextStep > 0
  ) {
    return "Broken: waking input stranded at idle"
  }
  if (v.teardownPc === "closed") return "Closed & detached"
  if (v.teardownPc === "scope_disposed") return "Teardown: scope disposed"
  if (v.teardownPc === "await_idle") {
    return v.phase === "idle"
      ? "Teardown: idle reached"
      : `Teardown waiting on ${v.phase} (${v.runPc})`
  }
  if (v.phase === "maintenance") {
    return v.phaseAborted
      ? `Maintenance aborting (${v.abortCause})`
      : v.wakeRequested
        ? "Maintenance (wake latched)"
        : "Maintenance active"
  }
  if (v.phase === "running") {
    const suffix = v.phaseAborted ? ` [aborted:${v.abortCause}]` : ""
    return `Running: ${v.runPc}${suffix}`
  }
  return v.nextTurn + v.nextStep > 0 ? "Idle (parked inbox)" : "Idle"
}

export const step = (action) => {
  switch (action) {
    case "Followup": return "followup() enqueues next-turn"
    case "Steer": return "steer() enqueues next-step"
    case "Inject": return "inject() enqueues next-step (no wake)"
    case "Wake": return "wake() replays pending inbox"
    case "UserCancel": return "cancel({ kind: 'user' })"
    case "StartMaintenance": return "runMaintenance() starts"
    case "FinishMaintenance": return "runMaintenance() exits"
    case "TurnStartAndClaim": return "turn() opens turn/start & claims inbox"
    case "PreStepEnter": return "preStep() enters step/start"
    case "PreStepEmpty": return "preStep() empty turn closes"
    case "PreStepAbort": return "preStep() aborts & returns claims"
    case "PreStepReject": return "preStep() rejects (blocked)"
    case "StepContinueNextStep": return "step() loops on next-step"
    case "StepCompleteEmitTurnEnd": return "step() completes & emits turn/end"
    case "StepAbort": return "step() aborts"
    case "StepError": return "step() fails with error"
    case "TurnContinueCheck": return "turn() post-finally inbox check"
    case "TeardownBegin": return "handle.dispose() starts teardown"
    case "TeardownDisposeScope": return "teardown disposes scope"
    case "TeardownCloseAndDetach": return "teardown closes data & detaches"
    case "Done": return "quiescent"
    default: return action
  }
}
