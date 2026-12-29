--------------------- MODULE DaemonPairingAndEpochHandover ---------------------
\* Formal model of DSH Cloud Hub <-> dshd pairing lifecycle, claimMac anti-race
\* preemption, terminal SAS fingerprint confirmation, SHA-256 credentialVerifier
\* registration, single-active-carrier epoch fencing, Make-Before-Break path
\* switch (Hub WSS / Public Relay <-> Tailscale Direct), revocation, and the
\* 1000ms graceful shutdown fence.
\*
\* Implemented Cloud Hub multi-machine specification:
\*   Covered source files:
\*     - packages/core/daemon-protocol/src/pairing.ts
\*     - packages/core/daemon-protocol/src/transport.ts
\*     - packages/core/daemon-protocol/src/crypto.ts
\*     - packages/core/daemon-protocol/src/wire.ts
\*     - apps/dshd/src/daemon.ts
\*     - apps/dshd/src/storage.ts
\*     - packages/host/daemon-registry/src/broker.ts
\*     - packages/host/daemon-registry/src/store.ts
\*     - packages/host/daemon-registry/src/index.ts
\*
\* Design & fidelity notes:
\*   - No Git commit hashes or absolute user paths appear in this file.
\*   - Token kinds modeled across both initial branches:
\*       * "persistent" (dsh_pair_v1_, 30m TTL, requires dual-side SAS match)
\*       * "ephemeral"  (DSH_JOIN_TOKEN, 5m TTL, zero-touch without SAS wait)
\*     Headless CI keys (dsh_ak_v1_) follow the same offline Ed25519 + pin gate.
\*   - Pairing tokens arrive via stdin (--stdin-token) or ephemeral env, never
\*     embedded in download URLs or OS service unit files.
\*   - Offline Ed25519 signature verification runs before any network I/O.
\*   - Two concurrent candidate daemons (d1, d2) race to claim the same one-time
\*     token using domain-separated claimMac; Hub reserves at most one claimant
\*     and rejects concurrent contenders without overwriting the claim.
\*   - Hub stores only SHA-256 credentialVerifier (timingSafeEqual check), never
\*     the daemon's plaintext bearer credential.
\*   - Make-Before-Break path switchover (hub_wss <-> tailscale_direct) stages
\*     the candidate carrier with Noise_NK + Ed25519 pin check at activeEpoch + 1,
\*     drains all in-flight frames on the current carrier, then atomically commits
\*     the epoch switch and closes the replaced carrier (4001 Replaced) with
\*     generation-fenced close callbacks.
\*   - Graceful shutdown enters a 1000ms fencing window (1001 server shutdown),
\*     aborts uncommitted staged/handshaking candidates (clearing tentative epoch),
\*     rejects all stale/new carrier dials (503), and terminates remaining sockets
\*     on clean close or 1000ms timeout.
\*   - Bounds:
\*       * 2 concurrent candidate daemons: {"d1", "d2"}
\*       * 2 carriers: {"hub_wss", "tailscale_direct"}
\*       * MaxEpoch = 3 (covers hub_wss -> tailscale_direct -> hub_wss switchback)
\*       * MaxFrames = 2 (ordered data frames across switchover boundaries)
\*       * At most 1 candidate pin-mismatch fault & 1 stale/fenced probe per trace.

EXTENDS Integers, Sequences, FiniteSets

CONSTANTS
  NONE,
  MaxEpoch,
  MaxFrames

Daemons == {"d1", "d2"}
Carriers == {"hub_wss", "tailscale_direct"}
TokenKinds == {"persistent", "ephemeral"}

VARIABLES
  \* --- Pairing token & Hub registration state ---
  tokenKind,             \* "persistent" | "ephemeral"
  tokenState,            \* "issued" | "claimed" | "consumed" | "aborted"
  tokenConsumeCount,     \* 0..2: total atomic consumptions of the one-time token
  claimedBy,             \* NONE | "d1" | "d2": sole reserved claimMac owner
  enrolledDaemon,        \* NONE | "d1" | "d2": registered machine identity
  hubVerifier,           \* NONE | "sha256_d1" | "sha256_d2": SHA-256 credentialVerifier only
  hubStoresPlaintext,    \* BOOLEAN: always FALSE (Hub never stores plaintext credential)
  machineStatus,         \* "unpaired" | "active" | "revoked"

  \* --- Per-daemon pairing state ---
  dPc,                   \* [Daemons -> pc]:
                         \*   "idle" -> "sig_ok" | "rejected_offline"
                         \*          -> "claimed" | "rejected_mac" | "rejected_conflict"
                         \*          -> "handshake_ok" | "rejected_pin"
                         \*          -> "paired" | "rejected_sas" | "revoked"
  dSigVerified,          \* [Daemons -> BOOLEAN]: offline Ed25519 signature check succeeded
  dNetTouched,           \* [Daemons -> BOOLEAN]: daemon sent any network request
  dMacValid,             \* [Daemons -> BOOLEAN]: submitted claimMac passed Hub check
  dPinOk,                \* [Daemons -> BOOLEAN]: Noise_NK + Ed25519 key pin + origin check passed
  noiseHash,             \* NONE | "nh_d1" | "nh_d2": Noise_NK handshake transcript hash

  \* --- Terminal SAS confirmation gate (persistent machines) ---
  daemonSasConfirmed,    \* BOOLEAN: terminal operator confirmed SAS code
  daemonSasBinding,      \* NONE | <<"d1", "nh_d1">> | <<"d2", "nh_d2">>
  hubSasConfirmed,       \* BOOLEAN: Cloud Hub Web UI approved matching SAS code
  hubSasBinding,         \* NONE | <<"d1", "nh_d1">> | <<"d2", "nh_d2">>

  \* --- Single-active-carrier epoch fencing & Make-Before-Break ---
  activeCarrier,         \* "none" | "hub_wss" | "tailscale_direct"
  activeEpoch,           \* 0..MaxEpoch: current Hub-authoritative carrier epoch
  carrierState,          \* [Carriers -> "down"|"handshaking"|"staged"|"active"|"draining"|"closing"|"closed"]
  carrierEpoch,          \* [Carriers -> 0..MaxEpoch]
  carrierPinOk,          \* [Carriers -> BOOLEAN]: Noise_NK + Ed25519 key pin verified on carrier
  inFlight,              \* [Carriers -> Seq(<<seq, epoch>>)]: in-flight ordered frames
  nextSendSeq,           \* 1..(MaxFrames + 1): next monotonically assigned frame sequence
  deliveredLog,          \* Seq(1..MaxFrames): ordered sequence numbers delivered at Hub
  handoverPinFaults,     \* 0..1: bounded Noise/Ed25519 pin-mismatch faults during handover
  staleProbesChecked,    \* 0..1: bounded stale-epoch or shutdown-fence arrival probes

  \* --- 1000ms Graceful Shutdown Fence ---
  shutdownState,         \* "running" | "fencing" | "terminated"
  shutdownFenceEpoch,    \* 0..MaxEpoch: activeEpoch snapshot when shutdown fence engaged
  lastFenceProbeOutcome  \* "none" | "rejected_stale" | "rejected_503" | "rejected_4403" | "admitted_violation"

vars == <<
  tokenKind, tokenState, tokenConsumeCount, claimedBy,
  enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
  dPc, dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
  daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
  activeCarrier, activeEpoch, carrierState, carrierEpoch, carrierPinOk,
  inFlight, nextSendSeq, deliveredLog, handoverPinFaults, staleProbesChecked,
  shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
>>

VerifierFor(d) == IF d = "d1" THEN "sha256_d1" ELSE "sha256_d2"
NoiseHashFor(d) == IF d = "d1" THEN "nh_d1" ELSE "nh_d2"
OtherCarrier(c) == IF c = "hub_wss" THEN "tailscale_direct" ELSE "hub_wss"

ActiveCarrierStates == {"active", "draining"}

\* ----------------------------------------------------------------------------
\* Initial state: nondeterministically models both persistent and ephemeral tokens
\* ----------------------------------------------------------------------------

Init ==
  /\ tokenKind \in TokenKinds
  /\ tokenState = "issued"
  /\ tokenConsumeCount = 0
  /\ claimedBy = NONE
  /\ enrolledDaemon = NONE
  /\ hubVerifier = NONE
  /\ hubStoresPlaintext = FALSE
  /\ machineStatus = "unpaired"
  /\ dPc = [d \in Daemons |-> "idle"]
  /\ dSigVerified = [d \in Daemons |-> FALSE]
  /\ dNetTouched = [d \in Daemons |-> FALSE]
  /\ dMacValid = [d \in Daemons |-> FALSE]
  /\ dPinOk = [d \in Daemons |-> FALSE]
  /\ noiseHash = NONE
  /\ daemonSasConfirmed = FALSE
  /\ daemonSasBinding = NONE
  /\ hubSasConfirmed = FALSE
  /\ hubSasBinding = NONE
  /\ activeCarrier = "none"
  /\ activeEpoch = 0
  /\ carrierState = [c \in Carriers |-> "down"]
  /\ carrierEpoch = [c \in Carriers |-> 0]
  /\ carrierPinOk = [c \in Carriers |-> FALSE]
  /\ inFlight = [c \in Carriers |-> <<>>]
  /\ nextSendSeq = 1
  /\ deliveredLog = <<>>
  /\ handoverPinFaults = 0
  /\ staleProbesChecked = 0
  /\ shutdownState = "running"
  /\ shutdownFenceEpoch = 0
  /\ lastFenceProbeOutcome = "none"

\* ----------------------------------------------------------------------------
\* Phase 1: Offline Ed25519 signature verification (before touching network)
\* ----------------------------------------------------------------------------

OfflineVerifyOk(d) ==
  /\ dPc[d] = "idle"
  /\ dPc' = [dPc EXCEPT ![d] = "sig_ok"]
  /\ dSigVerified' = [dSigVerified EXCEPT ![d] = TRUE]
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeCarrier, activeEpoch, carrierState, carrierEpoch, carrierPinOk,
      inFlight, nextSendSeq, deliveredLog, handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* Forged/corrupted Ed25519 token signature fails closed locally without network I/O.
OfflineVerifyFail(d) ==
  /\ dPc[d] = "idle"
  /\ dPc' = [dPc EXCEPT ![d] = "rejected_offline"]
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeCarrier, activeEpoch, carrierState, carrierEpoch, carrierPinOk,
      inFlight, nextSendSeq, deliveredLog, handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* ----------------------------------------------------------------------------
\* Phase 2: claimMac anti-race preemption at Hub
\* ----------------------------------------------------------------------------

\* Daemon submits a valid claimMac after offline Ed25519 verification.
\* First valid claimant atomically reserves the token; concurrent contenders
\* receive conflict/noAdmissionReserved and cannot overwrite claimedBy.
SubmitValidClaimMac(d) ==
  /\ dPc[d] = "sig_ok"
  /\ dSigVerified[d] = TRUE
  /\ dNetTouched' = [dNetTouched EXCEPT ![d] = TRUE]
  /\ dMacValid' = [dMacValid EXCEPT ![d] = TRUE]
  /\ IF tokenState = "issued" /\ claimedBy = NONE /\ shutdownState = "running" THEN
       /\ tokenState' = "claimed"
       /\ claimedBy' = d
       /\ dPc' = [dPc EXCEPT ![d] = "claimed"]
     ELSE
       /\ UNCHANGED <<tokenState, claimedBy>>
       /\ dPc' = [dPc EXCEPT ![d] = "rejected_conflict"]
  /\ UNCHANGED <<
      tokenKind, tokenConsumeCount,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dSigVerified, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeCarrier, activeEpoch, carrierState, carrierEpoch, carrierPinOk,
      inFlight, nextSendSeq, deliveredLog, handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* Forged claimMac is rejected by Hub without reserving claimedBy.
SubmitInvalidClaimMac(d) ==
  /\ dPc[d] = "sig_ok"
  /\ dSigVerified[d] = TRUE
  /\ dNetTouched' = [dNetTouched EXCEPT ![d] = TRUE]
  /\ dPc' = [dPc EXCEPT ![d] = "rejected_mac"]
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dSigVerified, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeCarrier, activeEpoch, carrierState, carrierEpoch, carrierPinOk,
      inFlight, nextSendSeq, deliveredLog, handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* ----------------------------------------------------------------------------
\* Phase 3: Noise_NK + Ed25519 mutual pinning & same-origin SSRF verification
\* ----------------------------------------------------------------------------

PairingHandshakePinOk(d) ==
  /\ dPc[d] = "claimed"
  /\ claimedBy = d
  /\ tokenState = "claimed"
  /\ shutdownState = "running"
  /\ dPc' = [dPc EXCEPT ![d] = "handshake_ok"]
  /\ dPinOk' = [dPinOk EXCEPT ![d] = TRUE]
  /\ noiseHash' = NoiseHashFor(d)
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dSigVerified, dNetTouched, dMacValid,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeCarrier, activeEpoch, carrierState, carrierEpoch, carrierPinOk,
      inFlight, nextSendSeq, deliveredLog, handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* Key-pin mismatch or WS cross-origin SSRF redirect fails closed and aborts pairing.
PairingHandshakePinFail(d) ==
  /\ dPc[d] = "claimed"
  /\ claimedBy = d
  /\ tokenState = "claimed"
  /\ dPc' = [dPc EXCEPT ![d] = "rejected_pin"]
  /\ tokenState' = "aborted"
  /\ UNCHANGED <<
      tokenKind, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeCarrier, activeEpoch, carrierState, carrierEpoch, carrierPinOk,
      inFlight, nextSendSeq, deliveredLog, handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* ----------------------------------------------------------------------------
\* Phase 4: Terminal SAS confirmation gate (persistent) & atomic enrollment
\* ----------------------------------------------------------------------------

DaemonConfirmSas(d) ==
  /\ tokenKind = "persistent"
  /\ tokenState = "claimed"
  /\ claimedBy = d
  /\ dPc[d] = "handshake_ok"
  /\ dPinOk[d] = TRUE
  /\ noiseHash = NoiseHashFor(d)
  /\ ~daemonSasConfirmed
  /\ daemonSasConfirmed' = TRUE
  /\ daemonSasBinding' = <<d, noiseHash>>
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dPc, dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      hubSasConfirmed, hubSasBinding,
      activeCarrier, activeEpoch, carrierState, carrierEpoch, carrierPinOk,
      inFlight, nextSendSeq, deliveredLog, handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

HubApproveSas(d) ==
  /\ tokenKind = "persistent"
  /\ tokenState = "claimed"
  /\ claimedBy = d
  /\ dPc[d] = "handshake_ok"
  /\ noiseHash = NoiseHashFor(d)
  /\ ~hubSasConfirmed
  /\ hubSasConfirmed' = TRUE
  /\ hubSasBinding' = <<d, noiseHash>>
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dPc, dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding,
      activeCarrier, activeEpoch, carrierState, carrierEpoch, carrierPinOk,
      inFlight, nextSendSeq, deliveredLog, handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* Operator rejects mismatched SAS fingerprint -> fail closed & abort token.
RejectSas(d) ==
  /\ tokenKind = "persistent"
  /\ tokenState = "claimed"
  /\ claimedBy = d
  /\ dPc[d] = "handshake_ok"
  /\ tokenState' = "aborted"
  /\ dPc' = [dPc EXCEPT ![d] = "rejected_sas"]
  /\ UNCHANGED <<
      tokenKind, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeCarrier, activeEpoch, carrierState, carrierEpoch, carrierPinOk,
      inFlight, nextSendSeq, deliveredLog, handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* Atomic token consumption + SHA-256 credentialVerifier registration + epoch 1 WSS activation.
CompleteEnrollment(d) ==
  /\ tokenState = "claimed"
  /\ claimedBy = d
  /\ dPc[d] = "handshake_ok"
  /\ dSigVerified[d] = TRUE
  /\ dMacValid[d] = TRUE
  /\ dPinOk[d] = TRUE
  /\ noiseHash = NoiseHashFor(d)
  /\ shutdownState = "running"
  /\ (tokenKind = "ephemeral"
      \/ (daemonSasConfirmed
          /\ hubSasConfirmed
          /\ daemonSasBinding = <<d, noiseHash>>
          /\ hubSasBinding = <<d, noiseHash>>))
  /\ tokenState' = "consumed"
  /\ tokenConsumeCount' = tokenConsumeCount + 1
  /\ enrolledDaemon' = d
  /\ hubVerifier' = VerifierFor(d)
  /\ machineStatus' = "active"
  /\ dPc' = [dPc EXCEPT ![d] = "paired"]
  /\ activeCarrier' = "hub_wss"
  /\ activeEpoch' = 1
  /\ carrierState' = [carrierState EXCEPT !["hub_wss"] = "active"]
  /\ carrierEpoch' = [carrierEpoch EXCEPT !["hub_wss"] = 1]
  /\ carrierPinOk' = [carrierPinOk EXCEPT !["hub_wss"] = TRUE]
  /\ UNCHANGED <<
      tokenKind, claimedBy, hubStoresPlaintext,
      dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      inFlight, nextSendSeq, deliveredLog, handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* ----------------------------------------------------------------------------
\* Phase 5: Ordered Frame Transport & Make-Before-Break Epoch Handover
\* ----------------------------------------------------------------------------

\* Emit an ordered application frame on the sole active (non-draining) carrier.
EmitFrame ==
  /\ machineStatus = "active"
  /\ shutdownState = "running"
  /\ activeCarrier \in Carriers
  /\ carrierState[activeCarrier] = "active"
  /\ nextSendSeq <= MaxFrames
  /\ inFlight' = [inFlight EXCEPT ![activeCarrier] = Append(@, <<nextSendSeq, activeEpoch>>)]
  /\ nextSendSeq' = nextSendSeq + 1
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dPc, dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeCarrier, activeEpoch, carrierState, carrierEpoch, carrierPinOk,
      deliveredLog, handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* Hub delivers the head frame from the active (or draining) carrier after checking epoch fence.
DeliverFrame ==
  /\ machineStatus = "active"
  /\ shutdownState # "terminated"
  /\ activeCarrier \in Carriers
  /\ carrierState[activeCarrier] \in ActiveCarrierStates
  /\ Len(inFlight[activeCarrier]) > 0
  /\ LET frame == Head(inFlight[activeCarrier])
     IN /\ frame[2] = activeEpoch
        /\ deliveredLog' = Append(deliveredLog, frame[1])
        /\ inFlight' = [inFlight EXCEPT ![activeCarrier] = Tail(@)]
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dPc, dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeCarrier, activeEpoch, carrierState, carrierEpoch, carrierPinOk,
      nextSendSeq, handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* RTT hysteresis triggers Make-Before-Break: start Noise_NK dial on candidate carrier
\* while marking the current active carrier "draining" (still active until commit).
StartMakeBeforeBreak(cand) ==
  /\ machineStatus = "active"
  /\ shutdownState = "running"
  /\ activeCarrier \in Carriers
  /\ cand = OtherCarrier(activeCarrier)
  /\ activeEpoch < MaxEpoch
  /\ carrierState[activeCarrier] = "active"
  /\ carrierState[cand] \in {"down", "closed"}
  /\ carrierState' = [carrierState EXCEPT ![activeCarrier] = "draining", ![cand] = "handshaking"]
  /\ carrierPinOk' = [carrierPinOk EXCEPT ![cand] = FALSE]
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dPc, dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeCarrier, activeEpoch, carrierEpoch, inFlight,
      nextSendSeq, deliveredLog, handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* Candidate completes Noise_NK + Ed25519 key-pin + SHA-256 credentialVerifier check
\* and stages at activeEpoch + 1 without disturbing the still-active carrier.
CandidateStageOk(cand) ==
  /\ machineStatus = "active"
  /\ shutdownState = "running"
  /\ enrolledDaemon \in Daemons
  /\ hubVerifier = VerifierFor(enrolledDaemon)
  /\ activeCarrier \in Carriers
  /\ cand = OtherCarrier(activeCarrier)
  /\ carrierState[cand] = "handshaking"
  /\ carrierState[activeCarrier] = "draining"
  /\ activeEpoch < MaxEpoch
  /\ carrierState' = [carrierState EXCEPT ![cand] = "staged"]
  /\ carrierEpoch' = [carrierEpoch EXCEPT ![cand] = activeEpoch + 1]
  /\ carrierPinOk' = [carrierPinOk EXCEPT ![cand] = TRUE]
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dPc, dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeCarrier, activeEpoch, inFlight,
      nextSendSeq, deliveredLog, handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* Candidate encounters key-pin mismatch during handover -> fails closed and
\* restores the existing active carrier without dropping the session.
CandidatePinFail(cand) ==
  /\ carrierState[cand] = "handshaking"
  /\ handoverPinFaults < 1
  /\ handoverPinFaults' = handoverPinFaults + 1
  /\ carrierEpoch' = [carrierEpoch EXCEPT ![cand] = 0]
  /\ carrierPinOk' = [carrierPinOk EXCEPT ![cand] = FALSE]
  /\ IF activeCarrier \in Carriers /\ carrierState[activeCarrier] = "draining" THEN
       carrierState' = [carrierState EXCEPT ![cand] = "down", ![activeCarrier] = "active"]
     ELSE
       carrierState' = [carrierState EXCEPT ![cand] = "down"]
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dPc, dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeCarrier, activeEpoch, inFlight,
      nextSendSeq, deliveredLog, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* Atomic Make-Before-Break switchover: requires old carrier in-flight queue drained.
\* Promotes staged candidate to activeEpoch + 1 and schedules 4001 Replaced close on old carrier.
CommitMakeBeforeBreak(cand) ==
  /\ machineStatus = "active"
  /\ shutdownState = "running"
  /\ activeCarrier \in Carriers
  /\ cand = OtherCarrier(activeCarrier)
  /\ carrierState[activeCarrier] = "draining"
  /\ carrierState[cand] = "staged"
  /\ carrierPinOk[cand] = TRUE
  /\ carrierEpoch[cand] = activeEpoch + 1
  /\ Len(inFlight[activeCarrier]) = 0
  /\ LET old == activeCarrier
     IN /\ activeCarrier' = cand
        /\ activeEpoch' = carrierEpoch[cand]
        /\ carrierState' = [carrierState EXCEPT ![old] = "closing", ![cand] = "active"]
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dPc, dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      carrierEpoch, carrierPinOk, inFlight, nextSendSeq, deliveredLog,
      handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* Async close callback for a replaced or closing carrier.
\* Generation fence ensures a late old close never clears a newer active carrier.
CarrierCloseCallback(c) ==
  /\ carrierState[c] = "closing"
  /\ carrierState' = [carrierState EXCEPT ![c] = "closed"]
  /\ inFlight' = [inFlight EXCEPT ![c] = <<>>]
  /\ IF activeCarrier = c /\ activeEpoch = carrierEpoch[c] THEN
       activeCarrier' = "none"
     ELSE
       UNCHANGED activeCarrier
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dPc, dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeEpoch, carrierEpoch, carrierPinOk, nextSendSeq, deliveredLog,
      handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* ----------------------------------------------------------------------------
\* Phase 6: Stale Epoch / Fence Probes, Revocation (4403), and 1000ms Shutdown Fence
\* ----------------------------------------------------------------------------

\* Incoming stale-epoch carrier (epoch <= activeEpoch) or dial arriving during
\* graceful shutdown fence (503) or after revocation (4403) is rejected by Hub.
StaleCarrierOrFenceProbe ==
  /\ staleProbesChecked < 1
  /\ (activeEpoch >= 2 \/ shutdownState # "running" \/ machineStatus = "revoked")
  /\ staleProbesChecked' = staleProbesChecked + 1
  /\ IF shutdownState # "running" THEN
       lastFenceProbeOutcome' = "rejected_503"
     ELSE IF machineStatus = "revoked" THEN
       lastFenceProbeOutcome' = "rejected_4403"
     ELSE
       lastFenceProbeOutcome' = "rejected_stale"
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dPc, dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeCarrier, activeEpoch, carrierState, carrierEpoch, carrierPinOk,
      inFlight, nextSendSeq, deliveredLog, handoverPinFaults,
      shutdownState, shutdownFenceEpoch
    >>

\* Owner revokes the enrolled machine: Hub sends 4403 Revoked (non-retryable),
\* clears credentialVerifier, aborts uncommitted staged candidates, tears down
\* active carrier, and halts daemon reconnects.
RevokeMachine ==
  /\ machineStatus = "active"
  /\ enrolledDaemon \in Daemons
  /\ machineStatus' = "revoked"
  /\ hubVerifier' = NONE
  /\ dPc' = [dPc EXCEPT ![enrolledDaemon] = "revoked"]
  /\ activeCarrier' = "none"
  /\ carrierState' = [c \in Carriers |->
       IF carrierState[c] \in {"active", "draining"} THEN "closing"
       ELSE IF carrierState[c] \in {"handshaking", "staged"} THEN "closed"
       ELSE carrierState[c]]
  /\ carrierEpoch' = [c \in Carriers |->
       IF carrierState[c] \in {"handshaking", "staged"} THEN 0
       ELSE carrierEpoch[c]]
  /\ carrierPinOk' = [c \in Carriers |->
       IF carrierState[c] \in {"handshaking", "staged"} THEN FALSE
       ELSE carrierPinOk[c]]
  /\ inFlight' = [c \in Carriers |-> <<>>]
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubStoresPlaintext,
      dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeEpoch, nextSendSeq, deliveredLog,
      handoverPinFaults, staleProbesChecked,
      shutdownState, shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* Hub initiates graceful shutdown: sends 1001 server shutdown, arms 1000ms fence,
\* snapshots shutdownFenceEpoch, aborts uncommitted handshaking/staged candidates
\* (clearing their tentative epoch), and rejects subsequent carrier dials (503).
StartGracefulShutdown ==
  /\ shutdownState = "running"
  /\ enrolledDaemon \in Daemons
  /\ shutdownState' = "fencing"
  /\ shutdownFenceEpoch' = activeEpoch
  /\ carrierState' = [c \in Carriers |->
       IF carrierState[c] \in {"handshaking", "staged"}
       THEN "closed"
       ELSE carrierState[c]]
  /\ carrierEpoch' = [c \in Carriers |->
       IF carrierState[c] \in {"handshaking", "staged"}
       THEN 0
       ELSE carrierEpoch[c]]
  /\ carrierPinOk' = [c \in Carriers |->
       IF carrierState[c] \in {"handshaking", "staged"}
       THEN FALSE
       ELSE carrierPinOk[c]]
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dPc, dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeCarrier, activeEpoch, inFlight,
      nextSendSeq, deliveredLog, handoverPinFaults, staleProbesChecked,
      lastFenceProbeOutcome
    >>

\* Active carrier closes cleanly within the 1000ms graceful shutdown fence.
ActiveCloseWithinShutdownFence ==
  /\ shutdownState = "fencing"
  /\ activeCarrier \in Carriers
  /\ carrierState' = [c \in Carriers |->
       IF c = activeCarrier THEN "closed"
       ELSE IF carrierState[c] = "closing" THEN "closed"
       ELSE carrierState[c]]
  /\ activeCarrier' = "none"
  /\ inFlight' = [c \in Carriers |-> <<>>]
  /\ shutdownState' = "terminated"
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dPc, dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeEpoch, carrierEpoch, carrierPinOk, nextSendSeq, deliveredLog,
      handoverPinFaults, staleProbesChecked,
      shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* 1000ms shutdown fence expires -> force terminate() all open/closing sockets.
ShutdownFenceTimeoutTerminate ==
  /\ shutdownState = "fencing"
  /\ activeCarrier' = "none"
  /\ carrierState' = [c \in Carriers |->
       IF carrierState[c] \in {"active", "draining", "handshaking", "staged", "closing"}
       THEN "closed"
       ELSE carrierState[c]]
  /\ inFlight' = [c \in Carriers |-> <<>>]
  /\ shutdownState' = "terminated"
  /\ UNCHANGED <<
      tokenKind, tokenState, tokenConsumeCount, claimedBy,
      enrolledDaemon, hubVerifier, hubStoresPlaintext, machineStatus,
      dPc, dSigVerified, dNetTouched, dMacValid, dPinOk, noiseHash,
      daemonSasConfirmed, daemonSasBinding, hubSasConfirmed, hubSasBinding,
      activeEpoch, carrierEpoch, carrierPinOk, nextSendSeq, deliveredLog,
      handoverPinFaults, staleProbesChecked,
      shutdownFenceEpoch, lastFenceProbeOutcome
    >>

\* Intentional quiescent terminal stuttering so TLC verifies zero unexpected deadlocks.
Done ==
  /\ shutdownState # "fencing"
  /\ \A c \in Carriers: carrierState[c] # "closing"
  /\ \/ tokenState = "aborted"
     \/ (\A d \in Daemons: dPc[d] \in {"rejected_offline", "rejected_mac", "rejected_conflict", "rejected_pin", "rejected_sas"})
     \/ shutdownState = "terminated"
     \/ machineStatus = "revoked"
  /\ UNCHANGED vars

Next ==
  \/ \E d \in Daemons:
        \/ OfflineVerifyOk(d)
        \/ OfflineVerifyFail(d)
        \/ SubmitValidClaimMac(d)
        \/ SubmitInvalidClaimMac(d)
        \/ PairingHandshakePinOk(d)
        \/ PairingHandshakePinFail(d)
        \/ DaemonConfirmSas(d)
        \/ HubApproveSas(d)
        \/ RejectSas(d)
        \/ CompleteEnrollment(d)
  \/ EmitFrame
  \/ DeliverFrame
  \/ \E c \in Carriers:
        \/ StartMakeBeforeBreak(c)
        \/ CandidateStageOk(c)
        \/ CandidatePinFail(c)
        \/ CommitMakeBeforeBreak(c)
        \/ CarrierCloseCallback(c)
  \/ StaleCarrierOrFenceProbe
  \/ RevokeMachine
  \/ StartGracefulShutdown
  \/ ActiveCloseWithinShutdownFence
  \/ ShutdownFenceTimeoutTerminate
  \/ Done

Spec == Init /\ [][Next]_vars

FairSpec ==
  /\ Spec
  /\ WF_vars(ShutdownFenceTimeoutTerminate)
  /\ WF_vars(ActiveCloseWithinShutdownFence)
  /\ \A c \in Carriers: WF_vars(CarrierCloseCallback(c))

\* ============================================================================
\* Type Invariant & Core Safety / Liveness Properties
\* ============================================================================

TypeOK ==
  /\ tokenKind \in TokenKinds
  /\ tokenState \in {"issued", "claimed", "consumed", "aborted"}
  /\ tokenConsumeCount \in 0..2
  /\ claimedBy \in Daemons \cup {NONE}
  /\ enrolledDaemon \in Daemons \cup {NONE}
  /\ hubVerifier \in {"sha256_d1", "sha256_d2", NONE}
  /\ hubStoresPlaintext \in BOOLEAN
  /\ machineStatus \in {"unpaired", "active", "revoked"}
  /\ dPc \in [Daemons -> {
       "idle", "sig_ok", "rejected_offline",
       "claimed", "rejected_mac", "rejected_conflict",
       "handshake_ok", "rejected_pin",
       "paired", "rejected_sas", "revoked"
     }]
  /\ dSigVerified \in [Daemons -> BOOLEAN]
  /\ dNetTouched \in [Daemons -> BOOLEAN]
  /\ dMacValid \in [Daemons -> BOOLEAN]
  /\ dPinOk \in [Daemons -> BOOLEAN]
  /\ noiseHash \in {"nh_d1", "nh_d2", NONE}
  /\ daemonSasConfirmed \in BOOLEAN
  /\ hubSasConfirmed \in BOOLEAN
  /\ activeCarrier \in Carriers \cup {"none"}
  /\ activeEpoch \in 0..MaxEpoch
  /\ carrierState \in [Carriers -> {"down", "handshaking", "staged", "active", "draining", "closing", "closed"}]
  /\ carrierEpoch \in [Carriers -> 0..MaxEpoch]
  /\ carrierPinOk \in [Carriers -> BOOLEAN]
  /\ nextSendSeq \in 1..(MaxFrames + 1)
  /\ handoverPinFaults \in 0..1
  /\ staleProbesChecked \in 0..1
  /\ shutdownState \in {"running", "fencing", "terminated"}
  /\ shutdownFenceEpoch \in 0..MaxEpoch
  /\ lastFenceProbeOutcome \in {"none", "rejected_stale", "rejected_503", "rejected_4403", "admitted_violation"}

\* INV 1 (Safety): At most one carrier is active at any instant, bound to the
\* monotonic Hub activeEpoch; revoked or unpaired machines never hold an active carrier.
SingleActiveCarrierEpoch ==
  /\ Cardinality({c \in Carriers : carrierState[c] \in ActiveCarrierStates}) <= 1
  /\ (activeCarrier = "none") <=>
       (\A c \in Carriers: carrierState[c] \notin ActiveCarrierStates)
  /\ (activeCarrier \in Carriers) =>
       (/\ activeEpoch >= 1
        /\ machineStatus = "active"
        /\ shutdownState # "terminated"
        /\ carrierState[activeCarrier] \in ActiveCarrierStates
        /\ carrierEpoch[activeCarrier] = activeEpoch
        /\ LET other == OtherCarrier(activeCarrier)
           IN /\ carrierState[other] \notin ActiveCarrierStates
              /\ (carrierState[other] = "staged") => (carrierEpoch[other] = activeEpoch + 1)
              /\ (carrierState[other] \in {"closing", "closed"} /\ carrierEpoch[other] > 0) =>
                   (carrierEpoch[other] < activeEpoch))
  /\ (machineStatus # "active") => (activeCarrier = "none" /\ hubVerifier = NONE)

\* INV 2 (Safety): Every pairing token is consumed at most once; persistent machines
\* require dual-side matching SAS confirmation; Hub stores SHA-256 verifier only.
PairingTokenSingleUse ==
  /\ tokenConsumeCount <= 1
  /\ ~hubStoresPlaintext
  /\ (enrolledDaemon \in Daemons) =>
       (/\ tokenState = "consumed"
        /\ tokenConsumeCount = 1
        /\ (machineStatus = "active") => (hubVerifier = VerifierFor(enrolledDaemon))
        /\ (tokenKind = "persistent") =>
             (/\ daemonSasConfirmed
              /\ hubSasConfirmed
              /\ daemonSasBinding = <<enrolledDaemon, NoiseHashFor(enrolledDaemon)>>
              /\ hubSasBinding = daemonSasBinding))
  /\ (tokenState # "consumed") => (tokenConsumeCount = 0 /\ enrolledDaemon = NONE)

\* INV 3 (Safety): Concurrent claimMac race never steals or overwrites an existing claim,
\* and only a daemon passing offline Ed25519 verification + valid claimMac can enroll.
ClaimMacNoRaceSteal ==
  /\ (claimedBy \in Daemons) => (dSigVerified[claimedBy] /\ dMacValid[claimedBy])
  /\ (enrolledDaemon \in Daemons) => (enrolledDaemon = claimedBy)
  /\ \A d \in Daemons:
       (dPc[d] \in {"claimed", "handshake_ok", "paired"}) => (claimedBy = d)

\* INV 4 (Safety): Offline signature failures never touch the network, and any Noise_NK
\* / Ed25519 key-pin or same-origin SSRF mismatch fails closed with zero active carrier.
KeyPinMismatchFailClosed ==
  /\ \A d \in Daemons: (~dSigVerified[d]) => (~dNetTouched[d])
  /\ \A d \in Daemons:
       (dPc[d] = "rejected_pin") =>
         (enrolledDaemon # d /\ hubVerifier # VerifierFor(d) /\ activeCarrier = "none")
  /\ (enrolledDaemon \in Daemons) => (dSigVerified[enrolledDaemon] /\ dPinOk[enrolledDaemon])
  /\ \A c \in Carriers:
       (carrierState[c] \in {"staged", "active", "draining"}) => carrierPinOk[c]

\* INV 5 (Safety): Make-Before-Break switchover preserves exact contiguous frame ordering
\* with zero reordering and zero dropped frames while machine is active and running.
MakeBeforeBreakNoReorder ==
  /\ \A i \in 1..Len(deliveredLog): deliveredLog[i] = i
  /\ \A c \in Carriers:
       (c # activeCarrier) => (Len(inFlight[c]) = 0)
  /\ (machineStatus = "active" /\ shutdownState = "running") =>
       (Len(deliveredLog) + Len(inFlight["hub_wss"]) + Len(inFlight["tailscale_direct"]) = nextSendSeq - 1)
  /\ (activeCarrier \in Carriers /\ Len(inFlight[activeCarrier]) > 0) =>
       \A j \in 1..Len(inFlight[activeCarrier]):
         /\ inFlight[activeCarrier][j][1] = Len(deliveredLog) + j
         /\ inFlight[activeCarrier][j][2] = activeEpoch

\* INV 6 (Safety): The 1000ms graceful shutdown fence rejects stale/new carriers, freezes
\* carrier epoch advancement, and guarantees zero live sockets once terminated.
GracefulShutdownFence ==
  /\ lastFenceProbeOutcome # "admitted_violation"
  /\ (shutdownState = "fencing") =>
       (/\ activeEpoch = shutdownFenceEpoch
        /\ \A c \in Carriers: carrierState[c] \notin {"handshaking", "staged"})
  /\ (shutdownState = "terminated") =>
       (/\ activeCarrier = "none"
        /\ activeEpoch = shutdownFenceEpoch
        /\ \A c \in Carriers: carrierState[c] \in {"down", "closed"}
        /\ \A c \in Carriers: Len(inFlight[c]) = 0)

\* PROP 7 (Liveness): Once Hub enters the 1000ms graceful shutdown fence, it eventually
\* reaches terminated with zero active or closing carriers.
EventuallyShutdownTerminates ==
  []((shutdownState = "fencing") => <>(shutdownState = "terminated" /\ activeCarrier = "none"))

================================================================================
