export const title = 'Host Authentication Session & SessionPeers Lifecycle'

export const colors = {
  steady: 'teal',
  inflight: 'blue',
  revoking: 'orange',
  broken: 'pink',
}

const isBroken = v =>
  v.challengeIssuedCount > 1
  || v.issuedFromOldPwAfterChange
  || v.recoveryConsumeCount > 1
  || (v.revokeWaitDone && (v.p1Sockets + v.p2Sockets > 0 || v.wsUpgradePc === 'leaked_untracked' || v.byPublicId !== 'none'))

export const state = v => {
  if (v.challengeIssuedCount > 1) return 'Broken: TOTP challenge double-spent'
  if (v.issuedFromOldPwAfterChange) return 'Broken: old-password auth issued session after rotation'
  if (v.recoveryConsumeCount > 1) return 'Broken: recovery code consumed twice'
  if (v.revokeWaitDone && (v.p1Sockets + v.p2Sockets > 0 || v.wsUpgradePc === 'leaked_untracked' || v.byPublicId !== 'none')) {
    return 'Broken: revoked session retains live peer or untracked WS socket'
  }
  if (v.pwChangePc === 'pw_updated') return 'Password rotated, tearing down revoked peers'
  if (v.t1Pc !== 'idle' || v.t2Pc !== 'idle' || v.l1Pc !== 'idle') return 'Auth flows in flight'
  if (v.byPublicId !== 'none') return `Session s0 live (${v.byPublicId})`
  return v.s0Revoked ? 'Revoked & settled' : 'Initial (challenge active)'
}

export const group = v => {
  if (isBroken(v)) return 'broken'
  if (v.pwChangePc === 'pw_updated' || v.p1State === 'closing' || v.p2State === 'closing') return 'revoking'
  if (v.t1Pc !== 'idle' || v.t2Pc !== 'idle' || v.l1Pc !== 'idle' || v.wsUpgradePc === 'admitted_p1' || v.wsUpgradePc === 'admitted_p2') {
    return 'inflight'
  }
  return 'steady'
}

export const step = (action, _from, to) => {
  switch (action) {
    case 'L1VerifyPassword': return 'POST /auth/login verifies password'
    case 'L1VerifyTotpStep': return 'POST /auth/login verifies inline TOTP step'
    case 'L1IssueSession':
      return to.issuedFromOldPwAfterChange
        ? 'in-flight /auth/login issues session using pre-rotation password'
        : 'POST /auth/login issues session'
    case 'T1GetChallenge': return 'T1 /auth/login/totp reads challenge (non-consuming)'
    case 'T1GetUser': return 'T1 awaits credentials.getUser'
    case 'T1VerifyTotpStep': return 'T1 consumes TOTP step in SQLite'
    case 'T1ConsumeAndIssue':
      return to.challengeIssuedCount > 1
        ? 'T1 double-spends challenge to mint second session'
        : 'T1 consumes challenge and issues session'
    case 'T2GetChallenge': return 'T2 /auth/login/totp reads challenge (non-consuming)'
    case 'T2GetUser': return 'T2 awaits credentials.getUser'
    case 'T2VerifyRecoveryCode': return 'T2 consumes recovery code under file lock'
    case 'T2ConsumeAndIssue':
      return to.challengeIssuedCount > 1
        ? 'T2 double-spends challenge to mint second session'
        : 'T2 consumes challenge and issues session'
    case 'PasswordChangeCommitAndStartRevoke':
      return 'POST /api/auth/password rotates password & revokes sessions (challenges untouched)'
    case 'PasswordChangeFinishRevoke': return 'peers.revoke finishes awaiting teardown'
    case 'AdmitCreateP1': return 'SessionPeers.admit creates live peer p1'
    case 'P1ExternalAbort': return 'peer p1 signal aborts externally'
    case 'AdmitReplaceP1WithP2': return 'SessionPeers.admit tears down aborted p1 and admits p2'
    case 'WsUpgradeAuthorize': return 'WS upgrade authorizes live peer'
    case 'WsUpgradeMiddlewareP1':
      return to.wsUpgradePc === 'leaked_untracked'
        ? 'WS upgrade middleware skips attachSocket on revoked p1 -> untracked live socket'
        : 'WS upgrade middleware attaches socket to live p1'
    case 'WsUpgradeMiddlewareP2':
      return to.wsUpgradePc === 'leaked_untracked'
        ? 'WS upgrade middleware skips attachSocket on revoked p2 -> untracked live socket'
        : 'WS upgrade middleware attaches socket to live p2'
    case 'TeardownFinishP1': return 'p1 peer.dispose settles'
    case 'TeardownFinishP2': return 'p2 peer.dispose settles'
    case 'Done': return null
    default: return action
  }
}
