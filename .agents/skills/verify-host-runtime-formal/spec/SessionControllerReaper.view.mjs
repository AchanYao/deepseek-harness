export const title = "Session Controller Idle Reaper & Resolve/Admission Races"

export const colors = {
  warm: "teal",
  busy: "blue",
  reaping: "purple",
  disposed: "tan",
  broken: "orange",
}

const hasConcurrentReapResume = (v) =>
  (v.reapState?.s1 !== "none" && v.resuming?.s1) ||
  (v.reapState?.s2 !== "none" && v.resuming?.s2)

const isBroken = (v) =>
  v.reapedWhileRunning ||
  v.reapedWhileMaintained ||
  v.reapedWhilePinned ||
  v.reapedWithNextTurn ||
  v.reapedWithNextStep ||
  v.resolvedReapingAgent ||
  hasConcurrentReapResume(v)

export const group = (v) => {
  if (isBroken(v)) return "broken"
  if (v.disposed) return "disposed"
  if (v.reapState?.s1 !== "none" || v.reapState?.s2 !== "none") return "reaping"
  if (
    v.agentPhase?.s1 === "running" ||
    v.agentPhase?.s1 === "maintenance" ||
    v.pinned?.s1 ||
    v.resolverPc !== "idle"
  ) {
    return "busy"
  }
  return "warm"
}

export const state = (v) => {
  if (v.reapedWhileMaintained) return "Broken: reaped agent in maintenance"
  if (v.reapedWithNextStep) return "Broken: reaped agent with queued nextStep"
  if (hasConcurrentReapResume(v)) return "Broken: concurrent reap + resume"
  if (v.resolvedReapingAgent) return "Broken: resolve returned reaping/evicted agent"
  if (v.reapedWhileRunning) return "Broken: reaped running agent"
  if (v.reapedWhilePinned) return "Broken: reaped pinned agent"
  if (v.reapedWithNextTurn) return "Broken: reaped agent with nextTurn"
  if (v.disposed) {
    return v.reapState?.s1 !== "none" || v.reapState?.s2 !== "none"
      ? "Controller disposed (draining reaps)"
      : "Controller disposed (clean)"
  }
  const s1 = `s1:${v.agentPhase?.s1}${v.reapState?.s1 !== "none" ? `[reap:${v.reapState.s1}]` : ""}`
  const s2 = `s2:${v.agentPhase?.s2}${v.reapState?.s2 !== "none" ? `[reap:${v.reapState.s2}]` : ""}`
  const res = v.resolverPc !== "idle" ? ` resolve=${v.resolverPc}` : ""
  return `${s1} ${s2}${res}`
}

export const step = (action) => {
  switch (action) {
    case "TrackS2AndEvict": return "trackAgentHandle(s2) + evictOverflowIdle"
    case "SecondCallerResumeS1": return "second caller resumes cold s1"
    case "ReapTimerFire": return "reapIdleAgents() timer fires"
    case "ReapDetachAgent": return "reap teardown detaches agent"
    case "ReapFinish": return "reap task.finally clears activeReaps"
    case "AgentEnterMaintenance": return "agent enters runMaintenance()"
    case "AgentExitMaintenance": return "agent exits runMaintenance()"
    case "AgentStartRunning": return "agent starts running turn"
    case "AgentFinishRunning": return "agent returns to idle"
    case "EnqueueNextTurn": return "enqueue inbox.nextTurn"
    case "EnqueueNextStep": return "inject() enqueues inbox.nextStep"
    case "ResolveBegin": return "resolve(s1) begins"
    case "ResolveAfterReapWait": return "resolve(s1) resumes after await reaping"
    case "ResolveResumeComplete": return "resolve(s1) resume completes"
    case "CallerPinAdmission": return "caller enters pinAdmission(s1)"
    case "CallerReleasePin": return "caller releases admission pin"
    case "ControllerDispose": return "controller disposes"
    case "Done": return "quiescent"
    default: return action
  }
}
