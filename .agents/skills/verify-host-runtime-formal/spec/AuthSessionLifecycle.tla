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
\*
\* Design & fidelity notes:
\*   - Faithful to unmodified source guards and exact `await` split points.
\*   - No Git commit hashes or absolute user paths appear in this file.
\*   - Bounds:
\*     * 1 user ("alice"), TOTP enabled, passwordVersion \in 0..1 (1 password change).
\*     * 1 TOTP challenge minted from old password, 2 concurrent /auth/login/totp flows
\*       (t1, t2) with distinct valid 2FA factors (TOTP step 1 vs recovery code r1), plus
\*       1 concurrent direct inline /auth/login flow (l1) crossing password change.
\*     * 1 active session publicId ("s0") exercising SessionPeers admit/replace/upgrade/revoke
\*       across at most 2 LiveSessionEntry generations (p1, p2) and 1 WS upgrade socket.
\*   - Known production violations (CONFIRMED_PROD_BUG, verified by real-module replay):
\*     * Bug 1A: SingleUseTotpChallenge — /auth/login/totp reads non-consuming getChallenge()
\*       (index.ts:586) before two awaits (getUser L605, verifySecondFactor L611) and calls
\*       void consumeChallenge() (L623); two concurrent requests with distinct valid factors
\*       (e.g. TOTP code + recovery code, or two steps in [-1,+1]) both mint sessions.
\*     * Bug 1B: NoSessionAfterPasswordChangeFromOldAuth (challenge branch) — /api/auth/password
\*       (index.ts:864-866) and /api/auth/sessions/revoke-all (L812-814) only call
\*       totpFlows.clearPendingSetup(); pending TOTP login challenges are never cleared.
\*     * Bug 1C: NoSessionAfterPasswordChangeFromOldAuth (in-flight login branch) — /auth/login
\*       (index.ts:526-559) verifies password before an await and issues a session after
\*       password change + revokeForUser without re-checking passwordChangedAt.
\*     * Bug 1D: RevokedSessionHasNoLivePeerOrSocket (upgrade middleware bypass) —
\*       index.ts:397-402 guards `peers.attachSocket(peer, socket)` with
\*       `if (peer !== undefined && peers.sessionForPeer(peer.id) !== undefined)`. If a
\*       session is revoked between webserver.authorize() and this upgrade listener (e.g.
\*       across an earlier async webserver/upgrade middleware), sessionForPeer() returns
\*       undefined, attachSocket() (and its socket.destroy() guard) is SKIPPED, and
\*       `await next()` upgrades the socket untracked on an aborted/revoked Peer!

EXTENDS Integers, FiniteSets

CONSTANTS
  NONE

VARIABLES
  \* --- Credentials & SQLite SessionStore ---
  pwVersion,            \* 0..1: current password version in credentials.json (upsertUser increments)
  totpStepConsumed,     \* BOOLEAN: sessions.consumeTotpStep("alice", step1) (session-store.ts:375-386)
  recoveryConsumed,     \* BOOLEAN: credentials.consumeRecoveryCode("alice", r1) (credentials-store.ts:441-467)
  recoveryConsumeCount, \* 0..2: total successful consumptions of the single recovery code r1
  challengeAlive,       \* BOOLEAN: totpFlows.challenges contains token "ch1" (rate-limiter.ts:238-272)
  challengePwVer,       \* 0..1: pwVersion at which challenge "ch1" was created
  challengeIssuedCount, \* 0..2: sessions minted by /auth/login/totp using "ch1"
  issuedFromOldPwAfterChange, \* BOOLEAN: a session was issued AFTER pwVersion=1 from a pwVersion=0 auth

  \* --- Direct /auth/login (inline TOTP) flow l1 (index.ts:488-560) ---
  \* "idle" -> "pw_verified" (after await verifyUserPassword L526)
  \*        -> "sf_verified" (after await verifySecondFactor L549)
  \*        -> "done" | "rejected"
  l1Pc,
  l1PwVer,              \* 0..1: password version verified by l1

  \* --- Concurrent /auth/login/totp flows t1 (TOTP step) & t2 (recovery code) (index.ts:568-626) ---
  \* "idle" -> "got_challenge" (after getChallenge L586, before await getUser L605)
  \*        -> "got_user"      (after await getUser L605, before await verifySecondFactor L611)
  \*        -> "sf_ok"         (after await verifySecondFactor L611, before consumeChallenge L623)
  \*        -> "done" | "rejected"
  t1Pc,
  t2Pc,

  \* --- Password change /api/auth/password (index.ts:825-872) ---
  \* "idle" -> "pw_updated" (after upsertUser L854 + revokeForUser L864, awaiting peers.revoke L866)
  \*        -> "done"
  pwChangePc,

  \* --- SQLite active session "s0" & SessionPeers (session-peers.ts:34-214) ---
  s0InStore,            \* BOOLEAN: "s0" exists and is active in SQLite sessions table
  s0Revoked,            \* BOOLEAN: "s0" has been revoked/expired out of SQLite
  \* Peer map state for publicId "s0":
  byPublicId,           \* "none" | "p1" | "p2"
  byPeerId,             \* SUBSET {"p1", "p2"}: keys present in SessionPeers.byPeerId
  p1State,              \* "none" | "live" | "aborted" | "closing" | "disposed"
  p2State,              \* "none" | "live" | "aborted" | "closing" | "disposed"
  p1Sockets,            \* 0..1: live attached WS sockets on p1
  p2Sockets,            \* 0..1: live attached WS sockets on p2
  \* WS upgrade middleware (webserver/src/index.ts:713-729, authentication-session/src/index.ts:397-402)
  \* "idle" -> "admitted_p1" | "admitted_p2" (after synchronous authenticate(), before upgrade listener)
  \*        -> "attached_p1" | "attached_p2" | "leaked_untracked"
  wsUpgradePc,
  \* Revoke caller awaiting peers.revoke(["s0"]) (index.ts:710,773,814,866)
  revokeWaitDone        \* BOOLEAN: await peers.revoke(["s0"]) has completed

vars == <<
  pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
  challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
  l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
  s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
  p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
>>

\* Helper: total live sockets across entries belonging to publicId "s0"
\* (includes any untracked upgraded socket leaked past index.ts:398!)
S0LiveSockets == p1Sockets + p2Sockets + (IF wsUpgradePc = "leaked_untracked" THEN 1 ELSE 0)

\* Helper: whether SessionPeers still holds any live (non-closing, non-disposed) peer for s0
S0HasLivePeer ==
  \/ (p1State \in {"live", "aborted"} /\ ("p1" \in byPeerId \/ byPublicId = "p1"))
  \/ (p2State \in {"live", "aborted"} /\ ("p2" \in byPeerId \/ byPublicId = "p2"))

Init ==
  /\ pwVersion = 0
  /\ totpStepConsumed = FALSE
  /\ recoveryConsumed = FALSE
  /\ recoveryConsumeCount = 0
  /\ challengeAlive = TRUE        \* Step-1 /auth/login already succeeded under pwVersion=0 and minted ch1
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
\* Part A: Direct /auth/login with inline 2FA crossing password change (index.ts:488-560)
\* ============================================================================

\* L526: await runBoundedPasswordWork(verifyUserPassword) succeeds under current pwVersion
L1VerifyPassword ==
  /\ l1Pc = "idle"
  /\ l1Pc' = "pw_verified"
  /\ l1PwVer' = pwVersion
  /\ UNCHANGED <<
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* L549: await verifySecondFactor(user, inlineTotp) consumes TOTP step (session-store.ts:375-386)
L1VerifyTotpStep ==
  /\ l1Pc = "pw_verified"
  /\ IF ~totpStepConsumed THEN
       /\ totpStepConsumed' = TRUE
       /\ l1Pc' = "sf_verified"
     ELSE
       /\ UNCHANGED totpStepConsumed
       /\ l1Pc' = "rejected"
  /\ UNCHANGED <<
      pwVersion, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* L559: await issueAuthenticatedResponse(req, res, user.username)
\* Source does NOT re-check credentials.passwordChangedAt against l1PwVer.
L1IssueSession ==
  /\ l1Pc = "sf_verified"
  /\ l1Pc' = "done"
  /\ issuedFromOldPwAfterChange' = (issuedFromOldPwAfterChange \/ (pwVersion > l1PwVer))
  /\ UNCHANGED <<
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount,
      l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* ============================================================================
\* Part B: Concurrent /auth/login/totp flows sharing challenge "ch1" (index.ts:568-626)
\* ============================================================================

\* t1 (using TOTP step code): L586 non-consuming totpFlows.getChallenge(token, ip)
T1GetChallenge ==
  /\ t1Pc = "idle"
  /\ IF challengeAlive THEN t1Pc' = "got_challenge" ELSE t1Pc' = "rejected"
  /\ UNCHANGED <<
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* t1: L605 await credentials.getUser(challenge.username)
T1GetUser ==
  /\ t1Pc = "got_challenge"
  /\ t1Pc' = "got_user"
  /\ UNCHANGED <<
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* t1: L611 await verifySecondFactor(user, totpCode) -> sessions.consumeTotpStep (SQLite atomic)
T1VerifyTotpStep ==
  /\ t1Pc = "got_user"
  /\ IF ~totpStepConsumed THEN
       /\ totpStepConsumed' = TRUE
       /\ t1Pc' = "sf_ok"
     ELSE
       /\ UNCHANGED totpStepConsumed
       /\ t1Pc' = "rejected"
  /\ UNCHANGED <<
      pwVersion, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* t1: L623 void totpFlows.consumeChallenge(token) + L625 issueAuthenticatedResponse
\* Source ignores whether consumeChallenge actually deleted an entry.
T1ConsumeAndIssue ==
  /\ t1Pc = "sf_ok"
  /\ t1Pc' = "done"
  /\ challengeAlive' = FALSE
  /\ challengeIssuedCount' = challengeIssuedCount + 1
  /\ issuedFromOldPwAfterChange' = (issuedFromOldPwAfterChange \/ (pwVersion > challengePwVer))
  /\ UNCHANGED <<
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengePwVer, l1Pc, l1PwVer, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* t2 (using recovery code r1): L586 non-consuming totpFlows.getChallenge(token, ip)
T2GetChallenge ==
  /\ t2Pc = "idle"
  /\ IF challengeAlive THEN t2Pc' = "got_challenge" ELSE t2Pc' = "rejected"
  /\ UNCHANGED <<
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* t2: L605 await credentials.getUser(challenge.username)
T2GetUser ==
  /\ t2Pc = "got_challenge"
  /\ t2Pc' = "got_user"
  /\ UNCHANGED <<
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* t2: L611 await verifySecondFactor(user, recoveryCode) -> withFileLock consumeRecoveryCode
\* (credentials-store.ts:441-467): serialized by withFileLock, so atomic check-and-burn.
T2VerifyRecoveryCode ==
  /\ t2Pc = "got_user"
  /\ IF ~recoveryConsumed THEN
       /\ recoveryConsumed' = TRUE
       /\ recoveryConsumeCount' = recoveryConsumeCount + 1
       /\ t2Pc' = "sf_ok"
     ELSE
       /\ UNCHANGED <<recoveryConsumed, recoveryConsumeCount>>
       /\ t2Pc' = "rejected"
  /\ UNCHANGED <<
      pwVersion, totpStepConsumed,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* t2: L623 void totpFlows.consumeChallenge(token) + L625 issueAuthenticatedResponse
T2ConsumeAndIssue ==
  /\ t2Pc = "sf_ok"
  /\ t2Pc' = "done"
  /\ challengeAlive' = FALSE
  /\ challengeIssuedCount' = challengeIssuedCount + 1
  /\ issuedFromOldPwAfterChange' = (issuedFromOldPwAfterChange \/ (pwVersion > challengePwVer))
  /\ UNCHANGED <<
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengePwVer, l1Pc, l1PwVer, t1Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* ============================================================================
\* Part C: POST /api/auth/password (index.ts:825-872) & SessionPeers revocation
\* ============================================================================

\* L854 upsertUser + L864 sessions.revokeForUser("alice") + L865 clearPendingSetup
\* Notice: totpFlows has NO clearChallengesForUser; challengeAlive stays UNCHANGED!
\* L866 peers.revoke(revokedIds) synchronously starts teardownEntry(byPublicId) if present.
PasswordChangeCommitAndStartRevoke ==
  /\ pwChangePc = "idle"
  /\ pwVersion' = 1
  /\ pwChangePc' = "pw_updated"
  /\ s0InStore' = FALSE
  /\ s0Revoked' = TRUE
  \* Synchronous prefix of peers.revoke(["s0"]) -> teardownEntry (session-peers.ts:132-144, 183-213)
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
      totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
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
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, wsUpgradePc
    >>

\* ============================================================================
\* Part D: SessionPeers admit / replace / WS upgrade / teardownEntry (session-peers.ts:54-214)
\* ============================================================================

\* First admit(s0) creates LiveSessionEntry p1 (session-peers.ts:54-90)
AdmitCreateP1 ==
  /\ s0InStore
  /\ p1State = "none"
  /\ byPublicId = "none"
  /\ p1State' = "live"
  /\ byPublicId' = "p1"
  /\ byPeerId' = byPeerId \cup {"p1"}
  /\ UNCHANGED <<
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, p2State, p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* External peer.signal abort (e.g. scope disposed independently) while p1 is still in map
P1ExternalAbort ==
  /\ p1State = "live"
  /\ p1State' = "aborted"
  /\ UNCHANGED <<
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* admit(s0) sees existing p1 with peer.signal.aborted (session-peers.ts:67-90):
\* calls void teardownEntry(p1) (synchronously removes p1 from maps & destroys p1 sockets)
\* and immediately inserts replacement entry p2.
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
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* WebSocket upgrade step 1: webserver.authorize() synchronously calls authenticate() -> peers.admit(s0)
\* (webserver/src/index.ts:713-726, authentication-session/src/index.ts:386-394).
\* Then dispatches async waterfall('webserver/upgrade', ..., admission.peer) (microtask boundary!).
WsUpgradeAuthorize ==
  /\ wsUpgradePc = "idle"
  /\ s0InStore
  /\ byPublicId \in {"p1", "p2"}
  /\ IF byPublicId = "p1" /\ p1State = "live" THEN wsUpgradePc' = "admitted_p1"
     ELSE IF byPublicId = "p2" /\ p2State = "live" THEN wsUpgradePc' = "admitted_p2"
     ELSE FALSE
  /\ UNCHANGED <<
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, p2Sockets, revokeWaitDone
    >>

\* WebSocket upgrade step 2: webserver/upgrade listener runs (index.ts:397-402):
\*   if (peer !== undefined && peers.sessionForPeer(peer.id) !== undefined) {
\*     peers.attachSocket(peer, socket)
\*   }
\*   await next()
\* CRITICAL SOURCE FIDELITY (Bug 1D): if p1 was revoked/removed from byPeerId before this
\* middleware runs, sessionForPeer("p1") returns undefined -> attachSocket() (and its
\* socket.destroy() at session-peers.ts:110) is SKIPPED, and `await next()` upgrades the
\* socket untracked on the revoked peer!
WsUpgradeMiddlewareP1 ==
  /\ wsUpgradePc = "admitted_p1"
  /\ IF "p1" \in byPeerId /\ p1State # "closing" /\ p1State # "disposed" THEN
       \* sessionForPeer("p1") returns identity -> attachSocket adds socket to p1.sockets
       /\ p1Sockets' = 1
       /\ wsUpgradePc' = "attached_p1"
     ELSE
       \* sessionForPeer("p1") returned undefined (L398): attachSocket() is SKIPPED;
       \* `await next()` invokes downstream route.handler -> socket upgraded untracked!
       /\ UNCHANGED p1Sockets
       /\ wsUpgradePc' = "leaked_untracked"
  /\ UNCHANGED <<
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p2Sockets, revokeWaitDone
    >>

WsUpgradeMiddlewareP2 ==
  /\ wsUpgradePc = "admitted_p2"
  /\ IF "p2" \in byPeerId /\ p2State # "closing" /\ p2State # "disposed" THEN
       /\ p2Sockets' = 1
       /\ wsUpgradePc' = "attached_p2"
     ELSE
       /\ UNCHANGED p2Sockets
       /\ wsUpgradePc' = "leaked_untracked"
  /\ UNCHANGED <<
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State, p2State,
      p1Sockets, revokeWaitDone
    >>

\* Async peer.dispose() / timeout completion for p1 (session-peers.ts:201-212)
\* Note: teardownEntry guarded map deletions with identity checks (L189, L192) before await.
TeardownFinishP1 ==
  /\ p1State = "closing"
  /\ p1State' = "disposed"
  /\ UNCHANGED <<
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p2State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

\* Async peer.dispose() / timeout completion for p2 (session-peers.ts:201-212)
TeardownFinishP2 ==
  /\ p2State = "closing"
  /\ p2State' = "disposed"
  /\ UNCHANGED <<
      pwVersion, totpStepConsumed, recoveryConsumed, recoveryConsumeCount,
      challengeAlive, challengePwVer, challengeIssuedCount, issuedFromOldPwAfterChange,
      l1Pc, l1PwVer, t1Pc, t2Pc, pwChangePc,
      s0InStore, s0Revoked, byPublicId, byPeerId, p1State,
      p1Sockets, p2Sockets, wsUpgradePc, revokeWaitDone
    >>

Done ==
  /\ l1Pc \in {"done", "rejected"}
  /\ t1Pc \in {"done", "rejected"}
  /\ t2Pc \in {"done", "rejected"}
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
\* [KNOWN_VIOLATION / CONFIRMED_PROD_BUG 1A in current source]
SingleUseTotpChallenge ==
  challengeIssuedCount <= 1

\* INV 2 (Safety): After password rotation (pwVersion=1), no login flow or pre-existing
\* TOTP challenge authenticated under the old password (pwVersion=0) may mint a session.
\* [KNOWN_VIOLATION / CONFIRMED_PROD_BUG 1B & 1C in current source]
NoSessionAfterPasswordChangeFromOldAuth ==
  ~issuedFromOldPwAfterChange

\* INV 3 (Safety): Once revocation of s0 has completed, no live PeerScope or open WS
\* socket (tracked or untracked) may remain for s0.
\* [KNOWN_VIOLATION / CONFIRMED_PROD_BUG 1D in index.ts:397-402]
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

\* PROP 6 (Liveness): Any closing peer teardown eventually completes with zero tracked sockets.
EventuallyRevokedPeersClosed ==
  []((p1State = "closing") => <>(p1State = "disposed" /\ p1Sockets = 0))
  /\ []((p2State = "closing") => <>(p2State = "disposed" /\ p2Sockets = 0))
  /\ []((pwChangePc = "pw_updated") => <>(pwChangePc = "done" /\ ~S0HasLivePeer /\ p1Sockets = 0 /\ p2Sockets = 0))

=============================================================================
