--------------------------- MODULE AuthSessionLifecycle ---------------------------
\* Formal model of server-authoritative Web session authentication, two-step TOTP 2FA,
\* password rotation / revocation, and live SessionPeers WebSocket transport tracking.
\*
\* Covered source files:
\*   - packages/host/authentication-session/src/index.ts
\*   - packages/host/authentication-session/src/session-peers.ts
\*   - packages/host/authentication-session/src/rate-limiter.ts
\*   - packages/host/authentication-session/src/credentials-store.ts
\*   - packages/host/authentication-session/src/session-store.ts
\*   - packages/host/authentication-session/src/auth-epoch.ts
\*   - packages/host/authentication-session/src/webauthn.ts
\*
\* Design & fidelity notes:
\*   - Faithful to repaired source guards and exact `await` split points.
\*   - No Git commit hashes or absolute user paths appear in this file.
\*   - Bounds:
\*     * 1 user ("alice"), TOTP enabled, passwordVersion \in 0..1 (1 password change).
\*     * 1 TOTP challenge minted from old password, 2 concurrent /auth/login/totp flows
\*       (t1, t2) with distinct valid 2FA factors (TOTP step 1 vs recovery code r1), plus
\*       1 concurrent direct inline /auth/login flow (l1) crossing password change.
\*     * 1 active session publicId ("s0") exercising SessionPeers admit/replace/upgrade/revoke
\*       across at most 2 LiveSessionEntry generations (p1, p2) and 1 WS upgrade socket.
\*   - Repaired guards verified by this model (all original .cfg invariants preserved):
\*     * Fix 1A (SingleUseTotpChallenge): TotpFlowStore.beginChallengeVerification()
\*       exclusively claims the challenge during async 2FA verification (released in
\*       finally via endChallengeVerification() on failure), and consumeChallenge()
\*       atomically checks and deletes the entry returning boolean before session creation.
\*     * Fix 1B (NoSessionAfterPasswordChangeFromOldAuth - challenge branch):
\*       /api/auth/password, /api/auth/sessions/revoke-all, and /api/auth/sessions/revoke-others
\*       bump per-user authEpoch and call totpFlows.clearChallengesForUser(); /auth/login/totp
\*       also re-checks passwordChangedAt, authEpoch, and atomic consumeChallenge() before minting.
\*     * Fix 1C (NoSessionAfterPasswordChangeFromOldAuth - in-flight login branch):
\*       CredentialsStore.upsertUser() strictly increments passwordChangedAt, and
\*       issueAuthenticatedResponse() re-reads credentials.getUser() and checks
\*       passwordChangedAt + authEpoch synchronously before sessions.createSession().
\*     * Fix 1D (RevokedSessionHasNoLivePeerOrSocket): SessionPeers tracks every minted
\*       PeerScope in ownedPeers (isSessionPeer()), sessionForPeer() rejects aborted peers,
\*       and webserver/upgrade destroys the socket and returns without calling next()
\*       whenever a session-owned peer is revoked, aborted, missing in SQLite, or fails attachSocket().

EXTENDS Integers, FiniteSets

CONSTANTS
  NONE

VARIABLES
  \* --- Credentials & SQLite SessionStore ---
  pwVersion,            \* 0..1: current password version in credentials.json (upsertUser strictly increments)
  authEpoch,            \* 0..1: monotonic per-user authEpoch in SQLite user_auth_epochs (AuthEpochController)
  s0AuthEpoch,          \* 0..1: authEpoch stamped on active session "s0"
  passkeyChallengeAlive,\* BOOLEAN: single-use WebAuthn login challenge in PasskeyChallengeStore
  passkeySignCount,     \* 0..1: stored monotonic WebAuthn sign_count in SQLite passkeys table
  passkeyIssuedCount,   \* 0..2: sessions minted via /auth/passkeys/login/verify using the single challenge
  pk1Pc,                \* "idle" | "challenge_consumed" | "verified" | "done" | "rejected"
  pk1ExpectedEpoch,     \* 0..1: authEpoch snapshotted during Passkey login verification
  pk1ExpectedPwVer,     \* 0..1: pwVersion snapshotted during Passkey login verification
  totpStepConsumed,     \* BOOLEAN: sessions.consumeTotpStep("alice", step1) (session-store.ts:375-386)
  recoveryConsumed,     \* BOOLEAN: credentials.consumeRecoveryCode("alice", r1) (credentials-store.ts:441-467)
  recoveryConsumeCount, \* 0..2: total successful consumptions of the single recovery code r1
  challengeAlive,       \* BOOLEAN: totpFlows.challenges contains token "ch1" (rate-limiter.ts)
  challengeVerifying,   \* NONE | "t1" | "t2": totpFlows.verifyingChallenges exclusive claim
  challengePwVer,       \* 0..1: pwVersion at which challenge "ch1" was created
  challengeIssuedCount, \* 0..2: sessions minted by /auth/login/totp using "ch1"
  issuedFromOldPwAfterChange, \* BOOLEAN: a session was issued AFTER pwVersion=1 from a pwVersion=0 auth

  \* --- Direct /auth/login (inline TOTP) flow l1 (index.ts) ---
  \* "idle" -> "pw_verified" (after await verifyUserPassword)
  \*        -> "sf_verified" (after await verifySecondFactor)
  \*        -> "done" | "rejected"
  l1Pc,
  l1PwVer,              \* 0..1: password version verified by l1

  \* --- Concurrent /auth/login/totp flows t1 (TOTP step) & t2 (recovery code) (index.ts) ---
  \* "idle" -> "got_challenge" (after beginChallengeVerification, before await getUser)
  \*        -> "got_user"      (after await getUser + staleness check, before await verifySecondFactor)
  \*        -> "sf_ok"         (after await verifySecondFactor, before atomic consumeChallenge + createSession)
  \*        -> "done" | "rejected"
  t1Pc,
  t2Pc,

  \* --- Password change /api/auth/password (index.ts) ---
  \* "idle" -> "pw_updated" (after upsertUser + bumpAuthEpoch + clearChallengesForUser + revokeForUser, awaiting peers.revoke)
  \*        -> "done"
  pwChangePc,

  \* --- SQLite active session "s0" & SessionPeers (session-peers.ts) ---
  s0InStore,            \* BOOLEAN: "s0" exists and is active in SQLite sessions table
  s0Revoked,            \* BOOLEAN: "s0" has been revoked/expired out of SQLite
  \* Peer map state for publicId "s0":
  byPublicId,           \* "none" | "p1" | "p2"
  byPeerId,             \* SUBSET {"p1", "p2"}: keys present in SessionPeers.byPeerId
  p1State,              \* "none" | "live" | "aborted" | "closing" | "disposed"
  p2State,              \* "none" | "live" | "aborted" | "closing" | "disposed"
  p1Sockets,            \* 0..1: live attached WS sockets on p1
  p2Sockets,            \* 0..1: live attached WS sockets on p2
  \* WS upgrade middleware (webserver/src/index.ts, authentication-session/src/index.ts)
  \* "idle" -> "admitted_p1" | "admitted_p2" (after synchronous authenticate(), before upgrade listener)
  \*        -> "attached_p1" | "attached_p2" | "rejected_destroyed" | "leaked_untracked"
  wsUpgradePc,
  \* Revoke caller awaiting peers.revoke(["s0"])
  revokeWaitDone        \* BOOLEAN: await peers.revoke(["s0"]) has completed

vars == <<
  pwVersion, authEpoch, s0AuthEpoch,
  passkeyChallengeAlive, passkeySignCount, passkeyIssuedCount,
  pk1Pc, pk1ExpectedEpoch, pk1ExpectedPwVer,
  totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
  challengeAlive, challengeVerifying, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
  l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
  s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
  p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
>>

pkVars == <<authEpoch, s0AuthEpoch, passkeyChallengeAlive, passkeySignCount, passkeyIssuedCount, pk1Pc, pk1ExpectedEpoch, pk1ExpectedPwVer>>

\* Helper: total live sockets across entries belonging to publicId "s0"
\* (includes any untracked upgraded socket leaked past webserver/upgrade)
S0LiveSockets == p1Sockets + p2Sockets + (IF wsUpgradePc = "leaked_untracked" THEN 1 ELSE 0)

\* Helper: whether SessionPeers still holds any live (non-closing, non-disposed) peer for s0
S0HasLivePeer ==
  \/ (p1State \in {"live", "aborted"} /\ ("p1" \in byPeerId \/ byPublicId = "p1"))
  \/ (p2State \in {"live", "aborted"} /\ ("p2" \in byPeerId \/ byPublicId = "p2"))

Init ==
  /\ pwVersion = 0
  /\ authEpoch = 0
  /\ s0AuthEpoch = 0
  /\ passkeyChallengeAlive = TRUE
  /\ passkeySignCount = 0
  /\ passkeyIssuedCount = 0
  /\ pk1Pc = "idle"
  /\ pk1ExpectedEpoch = 0
  /\ pk1ExpectedPwVer = 0
  /\ totpStepConsumed = FALSE
  /\ recoveryConsumed = FALSE
  /\ recoveryConsumeCount = 0
  /\ challengeAlive = TRUE        \* Step-1 /auth/login already succeeded under pwVersion=0 and minted ch1
  /\ challengeVerifying = NONE
  /\ challengePwVer = 0
  /\ challengeIssuedCount = 0
  /\ issuedFromOldPwAfterChange = FALSE
  /\ l1Pc = "idle"
  /\ l1PwVer = 0
  /\ t1Pc = "idle"
  /\ t2Pc = "idle"
  /\ pwChangePc = "idle"
  /\ s0InStore = TRUE
  /\ s0Revoked = FALSE
  /\ byPublicId = "none"
  /\ byPeerId = {}
  /\ p1State = "none"
  /\ p2State = "none"
  /\ p1Sockets = 0
  /\ p2Sockets = 0
  /\ wsUpgradePc = "idle"
  /\ revokeWaitDone = FALSE

\* ============================================================================
\* Part A: Direct /auth/login with inline 2FA crossing password change (index.ts)
\* ============================================================================

\* await runBoundedPasswordWork(verifyUserPassword) succeeds under current pwVersion
L1VerifyPassword ==
  /\ l1Pc = "idle"
  /\ l1Pc' = "pw_verified"
  /\ l1PwVer' = pwVersion
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengeVerifying, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* await verifySecondFactor(user, inlineTotp) consumes TOTP step (session-store.ts)
L1VerifyTotpStep ==
  /\ l1Pc = "pw_verified"
  /\ IF ~totpStepConsumed THEN
       /\ totpStepConsumed' = TRUE
       /\ l1Pc' = "sf_verified"
     ELSE
       /\ UNCHANGED totpStepConsumed
       /\ l1Pc' = "rejected"
  /\ UNCHANGED <<
      pwVersion, pkVars, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengeVerifying, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* issueAuthenticatedResponse: re-reads credentials.getUser() and synchronously checks
\* passwordChangedAt and authEpoch against l1PwVer before sessions.createSession() (Fix 1C).
L1IssueSession ==
  /\ l1Pc = "sf_verified"
  /\ IF pwVersion = l1PwVer THEN
       /\ l1Pc' = "done"
       /\ issuedFromOldPwAfterChange' = (issuedFromOldPwAfterChange \/ (pwVersion > l1PwVer))
     ELSE
       /\ l1Pc' = "rejected"
       /\ UNCHANGED issuedFromOldPwAfterChange
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengeVerifying, challengePwVer, challengeIssuedCount,
      l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* ============================================================================
\* Part B: Concurrent /auth/login/totp flows sharing challenge "ch1" (index.ts)
\* ============================================================================

\* t1 (using TOTP step code): totpFlows.beginChallengeVerification(token, ip) (Fix 1A)
T1GetChallenge ==
  /\ t1Pc = "idle"
  /\ IF challengeAlive /\ challengeVerifying = NONE THEN
       /\ t1Pc' = "got_challenge"
       /\ challengeVerifying' = "t1"
     ELSE
       /\ t1Pc' = "rejected"
       /\ UNCHANGED challengeVerifying
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* t1: await credentials.getUser(challenge.username) + passwordChangedAt/authEpoch check (Fix 1B)
T1GetUser ==
  /\ t1Pc = "got_challenge"
  /\ IF pwVersion = challengePwVer THEN
       /\ t1Pc' = "got_user"
       /\ UNCHANGED <<challengeAlive, challengeVerifying>>
     ELSE
       /\ t1Pc' = "rejected"
       /\ challengeAlive' = FALSE
       /\ challengeVerifying' = IF challengeVerifying = "t1" THEN NONE ELSE challengeVerifying
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* t1: await verifySecondFactor(user, totpCode) -> sessions.consumeTotpStep;
\* finally block releases verifyingChallenges on failure so sequential retries succeed.
T1VerifyTotpStep ==
  /\ t1Pc = "got_user"
  /\ IF ~totpStepConsumed THEN
       /\ totpStepConsumed' = TRUE
       /\ t1Pc' = "sf_ok"
       /\ UNCHANGED challengeVerifying
     ELSE
       /\ UNCHANGED totpStepConsumed
       /\ t1Pc' = "rejected"
       /\ challengeVerifying' = IF challengeVerifying = "t1" THEN NONE ELSE challengeVerifying
  /\ UNCHANGED <<
      pwVersion, pkVars, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* t1: issueAuthenticatedResponse synchronously re-checks passwordChangedAt/authEpoch
\* and atomically calls totpFlows.consumeChallenge(token, ip) before createSession (Fix 1A & 1B).
T1ConsumeAndIssue ==
  /\ t1Pc = "sf_ok"
  /\ IF challengeAlive /\ pwVersion = challengePwVer THEN
       /\ t1Pc' = "done"
       /\ challengeAlive' = FALSE
       /\ challengeVerifying' = NONE
       /\ challengeIssuedCount' = challengeIssuedCount + 1
       /\ issuedFromOldPwAfterChange' = (issuedFromOldPwAfterChange \/ (pwVersion > challengePwVer))
     ELSE
       /\ t1Pc' = "rejected"
       /\ challengeVerifying' = IF challengeVerifying = "t1" THEN NONE ELSE challengeVerifying
       /\ UNCHANGED <<challengeAlive, challengeIssuedCount, issuedFromOldPwAfterChange>>
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengePwVer, l1Pc, l1PwVer, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* t2 (using recovery code r1): totpFlows.beginChallengeVerification(token, ip) (Fix 1A)
T2GetChallenge ==
  /\ t2Pc = "idle"
  /\ IF challengeAlive /\ challengeVerifying = NONE THEN
       /\ t2Pc' = "got_challenge"
       /\ challengeVerifying' = "t2"
     ELSE
       /\ t2Pc' = "rejected"
       /\ UNCHANGED challengeVerifying
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* t2: await credentials.getUser(challenge.username) + passwordChangedAt/authEpoch check (Fix 1B)
T2GetUser ==
  /\ t2Pc = "got_challenge"
  /\ IF pwVersion = challengePwVer THEN
       /\ t2Pc' = "got_user"
       /\ UNCHANGED <<challengeAlive, challengeVerifying>>
     ELSE
       /\ t2Pc' = "rejected"
       /\ challengeAlive' = FALSE
       /\ challengeVerifying' = IF challengeVerifying = "t2" THEN NONE ELSE challengeVerifying
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* t2: await verifySecondFactor(user, recoveryCode) -> withFileLock consumeRecoveryCode
\* (credentials-store.ts): serialized by withFileLock, so atomic check-and-burn.
T2VerifyRecoveryCode ==
  /\ t2Pc = "got_user"
  /\ IF ~recoveryConsumed THEN
       /\ recoveryConsumed' = TRUE
       /\ recoveryConsumeCount' = recoveryConsumeCount + 1
       /\ t2Pc' = "sf_ok"
       /\ UNCHANGED challengeVerifying
     ELSE
       /\ UNCHANGED <<recoveryConsumed, recoveryConsumeCount>>
       /\ t2Pc' = "rejected"
       /\ challengeVerifying' = IF challengeVerifying = "t2" THEN NONE ELSE challengeVerifying
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* t2: issueAuthenticatedResponse synchronously re-checks passwordChangedAt/authEpoch
\* and atomically calls totpFlows.consumeChallenge(token, ip) before createSession (Fix 1A & 1B).
T2ConsumeAndIssue ==
  /\ t2Pc = "sf_ok"
  /\ IF challengeAlive /\ pwVersion = challengePwVer THEN
       /\ t2Pc' = "done"
       /\ challengeAlive' = FALSE
       /\ challengeVerifying' = NONE
       /\ challengeIssuedCount' = challengeIssuedCount + 1
       /\ issuedFromOldPwAfterChange' = (issuedFromOldPwAfterChange \/ (pwVersion > challengePwVer))
     ELSE
       /\ t2Pc' = "rejected"
       /\ challengeVerifying' = IF challengeVerifying = "t2" THEN NONE ELSE challengeVerifying
       /\ UNCHANGED <<challengeAlive, challengeIssuedCount, issuedFromOldPwAfterChange>>
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengePwVer, l1Pc, l1PwVer, t1Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* ============================================================================
\* Part C: POST /api/auth/password (index.ts) & SessionPeers revocation
\* ============================================================================

\* upsertUser + bumpUserAuthEpoch + totpFlows.clearChallengesForUser("alice") (Fix 1B)
\* + sessions.revokeForUser("alice") + clearPendingSetup + peers.revoke(revokedIds).
PasswordChangeCommitAndStartRevoke ==
  /\ pwChangePc = "idle"
  /\ pwVersion' = 1
  /\ authEpoch' = 1
  /\ pwChangePc' = "pw_updated"
  /\ challengeAlive' = FALSE
  /\ challengeVerifying' = NONE
  /\ s0InStore' = FALSE
  /\ s0Revoked' = TRUE
  \* Synchronous prefix of peers.revoke(["s0"]) -> teardownEntry (session-peers.ts)
  /\ IF byPublicId = "p1" THEN
       /\ byPublicId' = "none"
       /\ byPeerId' = byPeerId \ {"p1"}
       /\ p1State' = IF p1State \in {"closing", "disposed"} THEN p1State ELSE "closing"
       /\ p1Sockets' = 0
       /\ UNCHANGED <<p2State, p2Sockets>>
     ELSE IF byPublicId = "p2" THEN
       /\ byPublicId' = "none"
       /\ byPeerId' = byPeerId \ {"p2"}
       /\ p2State' = IF p2State \in {"closing", "disposed"} THEN p2State ELSE "closing"
       /\ p2Sockets' = 0
       /\ UNCHANGED <<p1State, p1Sockets>>
     ELSE
       /\ UNCHANGED <<byPublicId, byPeerId, p1State, p2State, p1Sockets, p2Sockets>>
  /\ UNCHANGED <<
      s0AuthEpoch, passkeyChallengeAlive, passkeySignCount, passkeyIssuedCount,
      pk1Pc, pk1ExpectedEpoch, pk1ExpectedPwVer,
      totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, wsUpgradePc, revokeWaitDone
    >>

\* Complete await peers.revoke(["s0"]) once any entry started by revoke has finished disposal
PasswordChangeFinishRevoke ==
  /\ pwChangePc = "pw_updated"
  /\ p1State \notin {"closing"}
  /\ p2State \notin {"closing"}
  /\ pwChangePc' = "done"
  /\ revokeWaitDone' = TRUE
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengeVerifying, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc
    >>

\* ============================================================================
\* Part C2: WebAuthn Passkey Login (/auth/passkeys/login/verify) & authEpoch Fence
\* ============================================================================

\* Step 1: PasskeyChallengeStore.consume() burns the single-use challenge before
\* assertion verification and snapshots current (authEpoch, pwVersion).
Pk1ConsumeChallenge ==
  /\ pk1Pc = "idle"
  /\ IF passkeyChallengeAlive THEN
       /\ passkeyChallengeAlive' = FALSE
       /\ pk1ExpectedEpoch' = authEpoch
       /\ pk1ExpectedPwVer' = pwVersion
       /\ pk1Pc' = "challenge_consumed"
     ELSE
       /\ pk1Pc' = "rejected"
       /\ UNCHANGED <<passkeyChallengeAlive, pk1ExpectedEpoch, pk1ExpectedPwVer>>
  /\ UNCHANGED <<
      pwVersion, authEpoch, s0AuthEpoch, passkeySignCount, passkeyIssuedCount,
      totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengeVerifying, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* Step 2: verifyPasskeyAssertion + atomic SQLite updatePasskeySignCount CAS (0 -> 1).
Pk1VerifyAndCasCounter ==
  /\ pk1Pc = "challenge_consumed"
  /\ IF passkeySignCount = 0 THEN
       /\ passkeySignCount' = 1
       /\ pk1Pc' = "verified"
     ELSE
       /\ pk1Pc' = "rejected"
       /\ UNCHANGED passkeySignCount
  /\ UNCHANGED <<
      pwVersion, authEpoch, s0AuthEpoch, passkeyChallengeAlive, passkeyIssuedCount,
      pk1ExpectedEpoch, pk1ExpectedPwVer,
      totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengeVerifying, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* Step 3: issueAuthenticatedResponse re-checks expectedAuthEpoch & expectedPasswordChangedAt
\* synchronously before sessions.createSession(); stale-epoch passkey flow is rejected.
Pk1IssueSession ==
  /\ pk1Pc = "verified"
  /\ IF authEpoch = pk1ExpectedEpoch /\ pwVersion = pk1ExpectedPwVer THEN
       /\ pk1Pc' = "done"
       /\ passkeyIssuedCount' = passkeyIssuedCount + 1
       /\ issuedFromOldPwAfterChange' = (issuedFromOldPwAfterChange \/ (pwVersion > pk1ExpectedPwVer))
     ELSE
       /\ pk1Pc' = "rejected"
       /\ UNCHANGED <<passkeyIssuedCount, issuedFromOldPwAfterChange>>
  /\ UNCHANGED <<
      pwVersion, authEpoch, s0AuthEpoch, passkeyChallengeAlive, passkeySignCount,
      pk1ExpectedEpoch, pk1ExpectedPwVer,
      totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengeVerifying, challengePwVer, challengeIssuedCount,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* ============================================================================
\* Part D: SessionPeers admit / replace / WS upgrade / teardownEntry (session-peers.ts)
\* ============================================================================

\* First admit(s0) creates LiveSessionEntry p1 and records p1 in ownedPeers
AdmitCreateP1 ==
  /\ s0InStore
  /\ p1State = "none"
  /\ byPublicId = "none"
  /\ p1State' = "live"
  /\ byPublicId' = "p1"
  /\ byPeerId' = byPeerId \cup {"p1"}
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengeVerifying, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, p2State, p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* External peer.signal abort (e.g. scope disposed independently) while p1 is still in map
P1ExternalAbort ==
  /\ p1State = "live"
  /\ p1State' = "aborted"
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengeVerifying, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* admit(s0) sees existing p1 with peer.signal.aborted:
\* calls void teardownEntry(p1) (synchronously removes p1 from maps & destroys p1 sockets)
\* and immediately inserts replacement entry p2 (recorded in ownedPeers).
AdmitReplaceP1WithP2 ==
  /\ s0InStore
  /\ byPublicId = "p1"
  /\ p1State = "aborted"
  /\ p2State = "none"
  /\ p1State' = "closing"
  /\ p1Sockets' = 0
  /\ p2State' = "live"
  /\ byPublicId' = "p2"
  /\ byPeerId' = (byPeerId \ {"p1"}) \cup {"p2"}
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengeVerifying, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* WebSocket upgrade step 1: webserver.authorize() synchronously calls authenticate() -> peers.admit(s0).
\* Then dispatches async waterfall('webserver/upgrade', ..., admission.peer) (microtask boundary).
WsUpgradeAuthorize ==
  /\ wsUpgradePc = "idle"
  /\ s0InStore
  /\ byPublicId \in {"p1", "p2"}
  /\ IF byPublicId = "p1" /\ p1State = "live" THEN wsUpgradePc' = "admitted_p1"
     ELSE IF byPublicId = "p2" /\ p2State = "live" THEN wsUpgradePc' = "admitted_p2"
     ELSE FALSE
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengeVerifying, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, revokeWaitDone
    >>

\* WebSocket upgrade step 2: webserver/upgrade listener runs (Fix 1D):
\*   p1 is recorded in SessionPeers.ownedPeers (isSessionPeer(p1) === TRUE).
\*   If p1 is aborted, revoked/removed from byPeerId, or s0 is no longer in SQLite,
\*   the listener destroys the socket and returns WITHOUT calling await next().
WsUpgradeMiddlewareP1 ==
  /\ wsUpgradePc = "admitted_p1"
  /\ IF "p1" \in byPeerId /\ p1State = "live" /\ s0InStore THEN
       \* sessionForPeer("p1") live + SQLite active -> attachSocket tracks socket on p1
       /\ p1Sockets' = 1
       /\ wsUpgradePc' = "attached_p1"
     ELSE
       \* Fail closed (DP-3): socket.destroy() and abort upgrade before route.handler
       /\ UNCHANGED p1Sockets
       /\ wsUpgradePc' = "rejected_destroyed"
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengeVerifying, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p2Sockets, revokeWaitDone
    >>

WsUpgradeMiddlewareP2 ==
  /\ wsUpgradePc = "admitted_p2"
  /\ IF "p2" \in byPeerId /\ p2State = "live" /\ s0InStore THEN
       /\ p2Sockets' = 1
       /\ wsUpgradePc' = "attached_p2"
     ELSE
       /\ UNCHANGED p2Sockets
       /\ wsUpgradePc' = "rejected_destroyed"
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengeVerifying, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, revokeWaitDone
    >>

\* Async peer.dispose() / timeout completion for p1 (session-peers.ts)
TeardownFinishP1 ==
  /\ p1State = "closing"
  /\ p1State' = "disposed"
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengeVerifying, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* Async peer.dispose() / timeout completion for p2 (session-peers.ts)
TeardownFinishP2 ==
  /\ p2State = "closing"
  /\ p2State' = "disposed"
  /\ UNCHANGED <<
      pwVersion, pkVars, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengeVerifying, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

Done ==
  /\ l1Pc \in {"done", "rejected"}
  /\ t1Pc \in {"done", "rejected"}
  /\ t2Pc \in {"done", "rejected"}
  /\ pk1Pc \in {"done", "rejected"}
  /\ pwChangePc = "done"
  /\ p1State \notin {"closing"}
  /\ p2State \notin {"closing"}
  /\ wsUpgradePc \notin {"admitted_p1", "admitted_p2"}
  /\ UNCHANGED vars

Next ==
  \/ L1VerifyPassword
  \/ L1VerifyTotpStep
  \/ L1IssueSession
  \/ T1GetChallenge
  \/ T1GetUser
  \/ T1VerifyTotpStep
  \/ T1ConsumeAndIssue
  \/ T2GetChallenge
  \/ T2GetUser
  \/ T2VerifyRecoveryCode
  \/ T2ConsumeAndIssue
  \/ PasswordChangeCommitAndStartRevoke
  \/ PasswordChangeFinishRevoke
  \/ Pk1ConsumeChallenge
  \/ Pk1VerifyAndCasCounter
  \/ Pk1IssueSession
  \/ AdmitCreateP1
  \/ P1ExternalAbort
  \/ AdmitReplaceP1WithP2
  \/ WsUpgradeAuthorize
  \/ WsUpgradeMiddlewareP1
  \/ WsUpgradeMiddlewareP2
  \/ TeardownFinishP1
  \/ TeardownFinishP2
  \/ Done

Spec == Init /\ [][Next]_vars

FairSpec ==
  /\ Spec
  /\ WF_vars(TeardownFinishP1)
  /\ WF_vars(TeardownFinishP2)
  /\ WF_vars(PasswordChangeFinishRevoke)

\* ============================================================================
\* Safety & Liveness Invariants
\* ============================================================================

\* INV 1 (Safety): Every TOTP challenge token issues at most 1 authenticated session.
SingleUseTotpChallenge ==
  challengeIssuedCount <= 1

\* INV 2 (Safety): After password rotation (pwVersion=1), no login flow or pre-existing
\* TOTP challenge authenticated under the old password (pwVersion=0) may mint a session.
NoSessionAfterPasswordChangeFromOldAuth ==
  ~issuedFromOldPwAfterChange

\* INV 3 (Safety): Once revocation of s0 has completed, no live PeerScope or open WS
\* socket (tracked or untracked) may remain for s0.
RevokedSessionHasNoLivePeerOrSocket ==
  revokeWaitDone => (~S0HasLivePeer /\ S0LiveSockets = 0)

\* INV 4 (Safety): SessionPeers byPublicId and byPeerId stay consistent; old p1 teardown
\* never deletes replacement entry p2 or destroys p2's sockets.
PeerIdentityMatchesStore ==
  /\ (byPublicId = "none") <=> (byPeerId = {})
  /\ (byPublicId = "p1") => (byPeerId = {"p1"} /\ p1State \in {"live", "aborted"})
  /\ (byPublicId = "p2") => (byPeerId = {"p2"} /\ p2State \in {"live", "aborted"})
  /\ (p1State \in {"closing", "disposed"}) => (p1Sockets = 0 /\ "p1" \notin byPeerId)
  /\ (p2State \in {"closing", "disposed"}) => (p2Sockets = 0 /\ "p2" \notin byPeerId)

\* INV 5 (Safety): A single-use recovery code is consumed at most once across concurrent logins.
RecoveryCodeAtMostOnce ==
  recoveryConsumeCount <= 1

\* INV 6 (Safety): Monotonic authEpoch immediately fences stale sessions out of SQLite.
AuthEpochFencesStaleSessions ==
  /\ s0InStore => (s0AuthEpoch = authEpoch)
  /\ authEpoch >= pwVersion

\* INV 7 (Safety): Single-use WebAuthn Passkey login challenge & signCount CAS issues at most 1 session.
SingleUsePasskeyChallenge ==
  passkeyIssuedCount <= 1

\* PROP 6 (Liveness): Any closing peer teardown eventually completes with zero tracked sockets.
EventuallyRevokedPeersClosed ==
  []((p1State = "closing") => <>(p1State = "disposed" /\ p1Sockets = 0))
  /\ []((p2State = "closing") => <>(p2State = "disposed" /\ p2Sockets = 0))
  /\ []((pwChangePc = "pw_updated") => <>(pwChangePc = "done" /\ ~S0HasLivePeer /\ p1Sockets = 0 /\ p2Sockets = 0))

=============================================================================
