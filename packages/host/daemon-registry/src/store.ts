/**
 * Persistent and in-memory Cloud Hub identity, pairing token, paired machine,
 * revocation epoch, destroy-epoch tombstone, and SAS confirmation store.
 *
 * Security invariants:
 * - Hub Ed25519 + X25519 private keys are persisted with `0600` file permissions.
 * - Plaintext daemon credential secrets and raw pairing token strings are NEVER persisted;
 *   only SHA-256 `credentialVerifier` hashes are stored and checked via `timingSafeEqual`.
 *
 * @module @deepseek-ai/dsh-daemon-registry/store
 */

import { createPrivateKey, createPublicKey, randomBytes } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { brandString } from '@deepseek-ai/dsh-brand'
import {
  deriveCredentialVerifier,
  ed25519PublicKeyHexToB64,
  ed25519PublicKeyToHex,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  isDestroyEpochFresh,
  isValidHubId,
  issuePairingToken,
  parseDestroyEpoch,
  timingSafeEqualHex,
  verifyClaimMac,
  verifyCredentialSecret,
  x25519PrivateKeyFromDer,
  x25519PublicKeyHexToB64,
  x25519PublicKeyToHex,
  type ClaimMacInput,
  type CredentialVerifierHash,
  type DaemonPermission,
  type Ed25519KeyPair,
  type Ed25519PublicKeyB64,
  type HubId,
  type IssuedPairingToken,
  type IssuePairingTokenInput,
  type MachineId,
  type MachineNode,
  type MachineOnlineStatus,
  type PairingTokenId,
  type Sha256Hex,
  type SignedPairingTokenPayload,
  type X25519KeyPair,
  type X25519PublicKeyB64,
} from '@deepseek-ai/dsh-daemon-protocol'
import { DaemonRegistryError } from './errors.ts'

const IDENTITY_FILENAME = 'hub-identity.json'
const STATE_FILENAME = 'daemon-registry-state.json'
const PRIVATE_DIR_MODE = 0o700
const PRIVATE_FILE_MODE = 0o600

/** Full Hub cryptographic identity held in memory by Cloud Hub. */
export interface HubIdentity {
  /** Stable Cloud Hub identifier (`hub_<hex>`). */
  readonly hubId: HubId
  /** Ed25519 keypair used to sign pairing tokens, policy envelopes, tickets, and `auth_ack`. */
  readonly ed25519: Ed25519KeyPair
  /** X25519 static keypair used as the Noise_NK responder key. */
  readonly x25519: X25519KeyPair
  /** Creation timestamp in Unix milliseconds. */
  readonly createdAtMs: number
}

/** Public-only projection of {@link HubIdentity} safe for API responses and token metadata. */
export interface PublicHubIdentity {
  /** Authoritative Cloud Hub identifier (`hub_<hex>`). */
  readonly hubId: HubId
  /** Lowercase 64-character hex Hub Ed25519 public key. */
  readonly hubEd25519PubHex: string
  /** Standard base64 Hub Ed25519 public key. */
  readonly hubEd25519PubB64: Ed25519PublicKeyB64
  /** Lowercase 64-character hex Hub static X25519 public key. */
  readonly hubNoiseStaticPubHex: string
  /** Standard base64 Hub static X25519 public key. */
  readonly hubNoiseStaticPubB64: X25519PublicKeyB64
  /** Identity creation timestamp in Unix milliseconds. */
  readonly createdAtMs: number
}

/** Persisted metadata for an issued pairing token (never stores raw tokens or plaintext secrets). */
export interface StoredPairingTokenRecord {
  /** Unique token identifier (`jtk_<hex>`). */
  readonly tokenId: PairingTokenId
  /** Token flow classification. */
  readonly kind: SignedPairingTokenPayload['kind']
  /** Whether the token can only be claimed once. */
  readonly singleUse: boolean
  /** Whether interactive terminal + Web UI SAS confirmation is required. */
  readonly requireTerminalFingerprintConfirm: boolean
  /** SHA-256 hex verifier hash of the token credential secret (NEVER plaintext). */
  readonly credentialVerifier: CredentialVerifierHash
  /** Issuance timestamp in Unix milliseconds. */
  readonly issuedAtMs: number
  /** Expiration timestamp in Unix milliseconds. */
  readonly expiresAtMs: number
  /** Optional suggested machine label. */
  readonly suggestedName?: string
  /** Default tags applied to enrolled machines. */
  readonly defaultTags: readonly string[]
  /** Maximum permission ceiling permitted by this token. */
  readonly permissionCeiling: readonly DaemonPermission[]
  /** Preallocated machine identifier for ephemeral sandbox join tokens. */
  readonly preallocatedMachineId?: MachineId
  /** Monotonic destroy fence epoch for ephemeral sandbox join tokens. */
  readonly destroyEpoch?: number
  /** Stable automation key identifier for reusable headless CI tokens. */
  readonly keyId?: `dak_${string}`
  /** Allowed tags for reusable headless CI tokens. */
  readonly allowedTags?: readonly string[]
  /** Whether a reusable headless CI token may replace an existing label. */
  readonly replaceExisting?: boolean
  /** Timestamp when a single-use token was atomically claimed. */
  claimedAtMs?: number
  /** Machine identifier that claimed a single-use token. */
  claimedByMachineId?: MachineId
  /** Timestamp when the token was explicitly revoked. */
  revokedAtMs?: number
}

/** SAS confirmation workflow state for a paired machine. */
export type MachineSasState = 'not_required' | 'pending' | 'confirmed'

/** Pending terminal + Web UI SAS confirmation record bound to a Noise_NK pairing handshake. */
export interface PendingSasRecord {
  /** Target machine identifier. */
  readonly machineId: MachineId
  /** Pairing token identifier used in the enrollment handshake. */
  readonly tokenId: PairingTokenId
  /** Pinned 64-character hex daemon Ed25519 public key. */
  readonly daemonEd25519PubHex: string
  /** Final 64-character hex Noise_NK handshake transcript hash. */
  readonly noiseHandshakeHashHex: Sha256Hex
  /** 64-bit 4x4 uppercase hex SAS short code (e.g. `A91F-44C0-7B3E-91D2`). */
  readonly sasShortCode: string
  /** Full 64-character lowercase SHA-256 SAS digest. */
  readonly sasSha256: Sha256Hex
  /** Creation timestamp in Unix milliseconds. */
  readonly createdAtMs: number
  /** Confirmation timestamp in Unix milliseconds, once confirmed by the operator. */
  confirmedAtMs?: number
}

/** Persisted Hub record for one paired machine (stores ONLY SHA-256 `credentialVerifier`). */
export interface StoredMachineRecord {
  /** Authoritative {@link MachineNode} projection. */
  node: MachineNode
  /** Pinned raw 32-byte daemon Ed25519 public key (64 hex chars). */
  readonly daemonEd25519PubHex: string
  /** Pinned raw 32-byte daemon static X25519 public key (64 hex chars). */
  readonly daemonNoiseStaticPubHex: string
  /** SHA-256 hex verifier hash of the daemon credential secret (NEVER plaintext). */
  credentialVerifier: CredentialVerifierHash
  /** Current SAS confirmation state. */
  sasState: MachineSasState
  /** Monotonic revocation epoch (`0` while active; incremented on revocation). */
  revocationEpoch: number
  /** Timestamp when the machine was revoked, if revoked. */
  revokedAtMs?: number
  /** Optional operator reason for revocation. */
  revocationReason?: string
  /** Highest committed monotonic carrier epoch accepted from this machine. */
  highestCarrierEpoch: number
  /** Maximum permission ceiling granted at enrollment. */
  readonly permissionCeiling: readonly DaemonPermission[]
}

/** Options constructing {@link DaemonRegistryStore}. */
export interface DaemonRegistryStoreOptions {
  /** Optional directory for persistent `0600` keypair and state files; omitted runs purely in memory. */
  readonly dataDir?: string
  /** Optional explicit Hub identifier (`hub_<id>`) used when initializing a brand-new identity. */
  readonly hubId?: string
  /** Optional clock provider for deterministic testing (defaults to `Date.now`). */
  readonly now?: () => number
}

/** High-level options for issuing a Hub-signed pairing token without specifying Hub key material manually. */
export type IssueStorePairingTokenInput =
  | (Omit<Extract<IssuePairingTokenInput, { readonly kind: 'persistent' }>, 'hubId' | 'hubNoiseStaticPubHex' | 'hubNoiseStaticPubB64'>)
  | (Omit<Extract<IssuePairingTokenInput, { readonly kind: 'ephemeral' }>, 'hubId' | 'hubNoiseStaticPubHex' | 'hubNoiseStaticPubB64'>)
  | (Omit<Extract<IssuePairingTokenInput, { readonly kind: 'headless_ci' }>, 'hubId' | 'hubNoiseStaticPubHex' | 'hubNoiseStaticPubB64'>)

/** Result returned once to the caller upon issuing a pairing token. */
export interface StoreIssuedPairingToken {
  /** Complete self-describing signed token string delivered once to the operator/provisioner. */
  readonly token: string
  /** Unique token identifier (`jtk_<hex>`). */
  readonly tokenId: PairingTokenId
  /** Signed payload embedded in the token. */
  readonly payload: SignedPairingTokenPayload
  /** Persisted metadata record (verifier-only). */
  readonly record: StoredPairingTokenRecord
}

/** Inputs required to atomically validate and claim a pairing token during `auth_hello`. */
export interface ClaimPairingTokenInput {
  /** Pairing token identifier from `auth_hello`. */
  readonly tokenId: string
  /** Claiming machine identifier (`mch_<id>`). */
  readonly machineId: MachineId
  /** Claiming daemon 64-character hex Ed25519 public key. */
  readonly daemonPubHex: string
  /** Anti-race claim MAC tag presented in `auth_hello`. */
  readonly claimMac: string
  /** Nonce bound into `claimMac`. */
  readonly claimNonce: string
  /** Optional credential secret presented inside encrypted Noise_NK. */
  readonly credentialSecret?: string
  /** Optional ephemeral destroy epoch presented in `auth_hello`. */
  readonly destroyEpoch?: number
}

/** Discriminated outcome of {@link DaemonRegistryStore.claimPairingToken}. */
export type ClaimPairingTokenResult =
  | {
    readonly ok: true
    readonly record: StoredPairingTokenRecord
    readonly machineCredentialVerifier: CredentialVerifierHash
  }
  | {
    readonly ok: false
    readonly errorCode: 'PAIRING_TOKEN_INVALID' | 'CLAIM_MAC_INVALID' | 'DESTROY_EPOCH_STALE'
    readonly message: string
  }

/** Discriminated outcome of {@link DaemonRegistryStore.verifyReconnect}. */
export type VerifyReconnectResult =
  | {
    readonly ok: true
    readonly record: StoredMachineRecord
  }
  | {
    readonly ok: false
    readonly errorCode: 'MACHINE_NOT_FOUND' | 'MACHINE_REVOKED' | 'DESTROY_EPOCH_STALE' | 'KEY_PIN_MISMATCH' | 'CREDENTIAL_INVALID'
    readonly message: string
  }

interface PersistedIdentityFile {
  readonly v: 1
  readonly hubId: string
  readonly ed25519PrivateKeyPem: string
  readonly x25519PrivateKeyDerB64: string
  readonly createdAtMs: number
}

interface PersistedStateFile {
  readonly v: 1
  readonly tokens: readonly StoredPairingTokenRecord[]
  readonly machines: readonly StoredMachineRecord[]
  readonly pendingSas: readonly PendingSasRecord[]
  readonly destroyTombstones: Readonly<Record<string, number>>
}

function writeAtomicPrivateJson(targetPath: string, payload: unknown): void {
  const tmpPath = `${targetPath}.${randomBytes(8).toString('hex')}.tmp`
  const serialized = `${JSON.stringify(payload, null, 2)}\n`
  writeFileSync(tmpPath, serialized, { encoding: 'utf8', mode: PRIVATE_FILE_MODE })
  chmodSync(tmpPath, PRIVATE_FILE_MODE)
  renameSync(tmpPath, targetPath)
  chmodSync(targetPath, PRIVATE_FILE_MODE)
}

function isObjectRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isPersistedStateFile(value: unknown): value is PersistedStateFile {
  return isObjectRecord(value)
    && value['v'] === 1
    && Array.isArray(value['tokens'])
    && Array.isArray(value['machines'])
    && Array.isArray(value['pendingSas'])
    && isObjectRecord(value['destroyTombstones'])
}

function loadPersistedIdentity(identityPath: string): HubIdentity {
  const raw: unknown = JSON.parse(readFileSync(identityPath, 'utf8'))
  if (!isObjectRecord(raw)) {
    throw new Error(`Invalid Hub identity file at ${identityPath}: expected JSON object.`)
  }
  const hubIdRaw = raw['hubId']
  const edPem = raw['ed25519PrivateKeyPem']
  const xDerB64 = raw['x25519PrivateKeyDerB64']
  const createdAtMs = raw['createdAtMs']
  if (
    typeof hubIdRaw !== 'string'
    || !isValidHubId(hubIdRaw)
    || typeof edPem !== 'string'
    || typeof xDerB64 !== 'string'
    || typeof createdAtMs !== 'number'
    || !Number.isFinite(createdAtMs)
  ) {
    throw new Error(`Corrupt Hub identity file at ${identityPath}.`)
  }
  const edPriv = createPrivateKey(edPem)
  const edPub = createPublicKey(edPriv)
  const ed25519: Ed25519KeyPair = {
    publicKeyHex: ed25519PublicKeyToHex(edPub),
    privateKeyPem: edPem,
    publicKeySpkiDer: Buffer.from(edPub.export({ format: 'der', type: 'spki' })),
  }
  const xDer = Buffer.from(xDerB64, 'base64')
  const xPriv = x25519PrivateKeyFromDer(xDer)
  const xPub = createPublicKey(xPriv)
  const x25519: X25519KeyPair = {
    publicKeyHex: x25519PublicKeyToHex(xPub),
    privateKeyDer: xDer,
  }
  return {
    hubId: hubIdRaw,
    ed25519,
    x25519,
    createdAtMs,
  }
}

/**
 * Verifier-only Hub identity, pairing token, paired machine, SAS, and tombstone store.
 * Operates either persistently against `dataDir` (with `0600` file modes) or purely in memory.
 */
export class DaemonRegistryStore {
  private readonly dataDir: string | undefined
  private readonly now: () => number
  private readonly identity: HubIdentity
  private readonly tokens = new Map<PairingTokenId, StoredPairingTokenRecord>()
  private readonly machines = new Map<MachineId, StoredMachineRecord>()
  private readonly pendingSas = new Map<MachineId, PendingSasRecord>()
  private readonly destroyTombstones = new Map<MachineId, number>()

  /**
   * Create or open a {@link DaemonRegistryStore}.
   * @param options - Optional data directory, initial Hub ID, and clock source.
   */
  constructor(options: DaemonRegistryStoreOptions = {}) {
    this.dataDir = options.dataDir
    this.now = options.now ?? (() => Date.now())

    if (this.dataDir !== undefined) {
      mkdirSync(this.dataDir, { recursive: true, mode: PRIVATE_DIR_MODE })
      try {
        chmodSync(this.dataDir, PRIVATE_DIR_MODE)
      } catch (_error) {
        // Ignore chmod errors on non-POSIX or restricted filesystems.
      }
      const identityPath = join(this.dataDir, IDENTITY_FILENAME)
      if (existsSync(identityPath)) {
        this.identity = loadPersistedIdentity(identityPath)
      } else {
        this.identity = this.createFreshIdentity(options.hubId)
        this.persistIdentity()
      }
      this.loadState()
    } else {
      this.identity = this.createFreshIdentity(options.hubId)
    }
  }

  private createFreshIdentity(requestedHubId?: string): HubIdentity {
    const rawHubId = requestedHubId ?? `hub_${randomBytes(12).toString('hex')}`
    if (!isValidHubId(rawHubId)) {
      throw new RangeError(`Invalid hubId "${rawHubId}"; expected hub_<id>.`)
    }
    return {
      hubId: rawHubId,
      ed25519: generateEd25519KeyPair(),
      x25519: generateX25519KeyPair(),
      createdAtMs: this.now(),
    }
  }

  private persistIdentity(): void {
    if (this.dataDir === undefined) return
    const payload: PersistedIdentityFile = {
      v: 1,
      hubId: this.identity.hubId,
      ed25519PrivateKeyPem: this.identity.ed25519.privateKeyPem,
      x25519PrivateKeyDerB64: this.identity.x25519.privateKeyDer.toString('base64'),
      createdAtMs: this.identity.createdAtMs,
    }
    writeAtomicPrivateJson(join(this.dataDir, IDENTITY_FILENAME), payload)
  }

  private persistState(): void {
    if (this.dataDir === undefined) return
    const tombstones: Record<string, number> = {}
    for (const [machineId, epoch] of this.destroyTombstones.entries()) {
      tombstones[machineId] = epoch
    }
    const payload: PersistedStateFile = {
      v: 1,
      tokens: [...this.tokens.values()],
      machines: [...this.machines.values()],
      pendingSas: [...this.pendingSas.values()],
      destroyTombstones: tombstones,
    }
    writeAtomicPrivateJson(join(this.dataDir, STATE_FILENAME), payload)
  }

  private loadState(): void {
    if (this.dataDir === undefined) return
    const statePath = join(this.dataDir, STATE_FILENAME)
    if (!existsSync(statePath)) return
    const parsed: unknown = JSON.parse(readFileSync(statePath, 'utf8'))
    if (!isPersistedStateFile(parsed)) return

    for (const record of parsed.tokens) {
      if (isObjectRecord(record) && typeof record.tokenId === 'string') {
        this.tokens.set(record.tokenId, record)
      }
    }

    for (const record of parsed.machines) {
      if (isObjectRecord(record) && isObjectRecord(record.node) && typeof record.node.machineId === 'string') {
        // Reset live online status to offline on fresh Hub process restart until daemon reconnects.
        if (record.node.status === 'online' || record.node.status === 'draining') {
          record.node = { ...record.node, status: 'offline' }
        }
        this.machines.set(record.node.machineId, record)
      }
    }

    for (const record of parsed.pendingSas) {
      if (isObjectRecord(record) && typeof record.machineId === 'string') {
        this.pendingSas.set(record.machineId, record)
      }
    }

    for (const [key, value] of Object.entries(parsed.destroyTombstones)) {
      if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
        this.destroyTombstones.set(brandString<MachineId>(key), value)
      }
    }
  }

  /**
   * Return the full Hub cryptographic identity including private signing and Noise static keys.
   * @returns Full {@link HubIdentity}.
   */
  getIdentity(): HubIdentity {
    return this.identity
  }

  /**
   * Return the public-only Hub identity safe to return over HTTP APIs.
   * @returns Public key projection of {@link HubIdentity}.
   */
  getPublicIdentity(): PublicHubIdentity {
    return {
      hubId: this.identity.hubId,
      hubEd25519PubHex: this.identity.ed25519.publicKeyHex,
      hubEd25519PubB64: ed25519PublicKeyHexToB64(this.identity.ed25519.publicKeyHex),
      hubNoiseStaticPubHex: this.identity.x25519.publicKeyHex,
      hubNoiseStaticPubB64: x25519PublicKeyHexToB64(this.identity.x25519.publicKeyHex),
      createdAtMs: this.identity.createdAtMs,
    }
  }

  /**
   * Issue a Hub-signed pairing token (`dsh_pair_v1_`, `dsh_ak_v1_`, or ephemeral 5m join token)
   * and persist ONLY its SHA-256 `credentialVerifier` metadata.
   * @param input - Token kind, Hub URL, TTL, tags, and optional ephemeral/CI metadata.
   * @returns The issued token string (returned once) plus stored metadata record.
   */
  issueToken(input: IssueStorePairingTokenInput): StoreIssuedPairingToken {
    const protocolInput: IssuePairingTokenInput = {
      ...input,
      hubId: this.identity.hubId,
      hubNoiseStaticPubHex: this.identity.x25519.publicKeyHex,
      nowMs: input.nowMs ?? this.now(),
    }
    const issued: IssuedPairingToken = issuePairingToken(protocolInput, this.identity.ed25519.privateKeyPem)
    const { payload } = issued

    const record: StoredPairingTokenRecord = {
      tokenId: issued.tokenId,
      kind: payload.kind,
      singleUse: payload.singleUse,
      requireTerminalFingerprintConfirm: payload.requireTerminalFingerprintConfirm,
      credentialVerifier: issued.credentialVerifier,
      issuedAtMs: payload.issuedAtMs,
      expiresAtMs: payload.expiresAtMs,
      ...(payload.suggestedName !== undefined ? { suggestedName: payload.suggestedName } : {}),
      defaultTags: [...payload.defaultTags],
      permissionCeiling: [...payload.permissionCeiling],
      ...(payload.kind === 'ephemeral'
        ? {
          preallocatedMachineId: payload.preallocatedMachineId,
          destroyEpoch: payload.destroyEpoch,
        }
        : {}),
      ...(payload.kind === 'headless_ci'
        ? {
          keyId: payload.keyId,
          allowedTags: [...payload.allowedTags],
          replaceExisting: payload.replaceExisting,
        }
        : {}),
    }
    this.tokens.set(record.tokenId, record)
    this.persistState()
    return {
      token: issued.token,
      tokenId: issued.tokenId,
      payload,
      record,
    }
  }

  /**
   * Look up a stored pairing token record by identifier.
   * @param tokenId - Pairing token identifier (`jtk_<hex>`).
   * @returns Stored verifier-only metadata, or `undefined` when unknown.
   */
  getToken(tokenId: string): StoredPairingTokenRecord | undefined {
    return this.tokens.get(brandString<PairingTokenId>(tokenId))
  }

  /**
   * List all tracked pairing token metadata records (never exposes plaintext secrets).
   * @returns Array of stored token metadata records.
   */
  listTokens(): readonly StoredPairingTokenRecord[] {
    return [...this.tokens.values()]
  }

  /**
   * Revoke an issued pairing token so it can no longer be claimed.
   * @param tokenId - Pairing token identifier (`jtk_<hex>`).
   * @returns `true` if the token existed and was marked revoked; `false` if unknown.
   */
  revokeToken(tokenId: string): boolean {
    const record = this.tokens.get(brandString<PairingTokenId>(tokenId))
    if (record === undefined) return false
    if (record.revokedAtMs === undefined) {
      record.revokedAtMs = this.now()
      this.persistState()
    }
    return true
  }

  /**
   * Atomically verify token liveness, single-use claim lock, destroy-epoch freshness,
   * and anti-race `claimMac` before marking a single-use token claimed.
   * @param input - Claim proof fields extracted from `auth_hello`.
   * @returns Verified token record and machine `credentialVerifier`, or structured rejection.
   */
  claimPairingToken(input: ClaimPairingTokenInput): ClaimPairingTokenResult {
    const nowMs = this.now()
    const record = this.tokens.get(brandString<PairingTokenId>(input.tokenId))
    if (record === undefined) {
      return { ok: false, errorCode: 'PAIRING_TOKEN_INVALID', message: `Unknown pairing token "${input.tokenId}".` }
    }
    if (record.revokedAtMs !== undefined) {
      return { ok: false, errorCode: 'PAIRING_TOKEN_INVALID', message: `Pairing token "${input.tokenId}" has been revoked.` }
    }
    if (nowMs > record.expiresAtMs) {
      return { ok: false, errorCode: 'PAIRING_TOKEN_INVALID', message: `Pairing token "${input.tokenId}" has expired.` }
    }
    if (record.singleUse && record.claimedAtMs !== undefined) {
      return {
        ok: false,
        errorCode: 'PAIRING_TOKEN_INVALID',
        message: `Single-use pairing token "${input.tokenId}" was already claimed.`,
      }
    }

    // Check ephemeral destroy-epoch tombstone and preallocation invariants.
    const tombstone = this.destroyTombstones.get(input.machineId)
    if (tombstone !== undefined) {
      const incoming = input.destroyEpoch ?? 0
      if (incoming <= tombstone) {
        return {
          ok: false,
          errorCode: 'DESTROY_EPOCH_STALE',
          message: `Machine "${input.machineId}" destroyEpoch ${String(incoming)} is fenced by tombstone ${String(tombstone)}.`,
        }
      }
    }
    if (record.kind === 'ephemeral') {
      if (record.preallocatedMachineId !== undefined && input.machineId !== record.preallocatedMachineId) {
        return {
          ok: false,
          errorCode: 'PAIRING_TOKEN_INVALID',
          message: `Ephemeral token "${input.tokenId}" is bound to "${record.preallocatedMachineId}", not "${input.machineId}".`,
        }
      }
      if (record.destroyEpoch !== undefined) {
        const expectedEpoch = parseDestroyEpoch(record.destroyEpoch)
        if (expectedEpoch === null || input.destroyEpoch === undefined || !isDestroyEpochFresh(expectedEpoch, input.destroyEpoch)) {
          return {
            ok: false,
            errorCode: 'DESTROY_EPOCH_STALE',
            message: `Ephemeral join for "${input.machineId}" presented stale or missing destroyEpoch.`,
          }
        }
      }
    }

    // Verify anti-race claimMac against the stored verifier hash (or verified token credential secret).
    const claimInput: ClaimMacInput = {
      tokenId: input.tokenId,
      machineId: input.machineId,
      daemonPubHex: input.daemonPubHex,
      nonce: input.claimNonce,
    }
    const secretMatchesToken = input.credentialSecret !== undefined
      && verifyCredentialSecret(input.credentialSecret, record.credentialVerifier)

    const macValid = verifyClaimMac(record.credentialVerifier, claimInput, input.claimMac)
      || (secretMatchesToken
        && verifyClaimMac(input.credentialSecret, claimInput, input.claimMac))

    if (!macValid) {
      return {
        ok: false,
        errorCode: 'CLAIM_MAC_INVALID',
        message: `Invalid anti-race claimMac for token "${input.tokenId}" and machine "${input.machineId}".`,
      }
    }

    // If the daemon presented a credentialSecret on a single-use token, it must match the token verifier
    // unless a multi-use headless CI token provisions per-machine secrets after proving claimMac.
    if (input.credentialSecret !== undefined && record.singleUse && !secretMatchesToken) {
      return {
        ok: false,
        errorCode: 'PAIRING_TOKEN_INVALID',
        message: 'Presented credential secret does not match pairing token verifier.',
      }
    }

    const machineCredentialVerifier = input.credentialSecret !== undefined
      ? brandString<CredentialVerifierHash>(deriveCredentialVerifier(input.credentialSecret))
      : record.credentialVerifier

    // Atomically lock single-use tokens synchronously before returning.
    if (record.singleUse) {
      record.claimedAtMs = nowMs
      record.claimedByMachineId = input.machineId
    }
    this.persistState()
    return {
      ok: true,
      record,
      machineCredentialVerifier,
    }
  }

  /**
   * Persist or update a paired machine record (storing ONLY SHA-256 `credentialVerifier`).
   * @param record - Machine record to save.
   */
  saveMachine(record: StoredMachineRecord): void {
    this.machines.set(record.node.machineId, record)
    this.persistState()
  }

  /**
   * Look up a stored machine record by `MachineId`.
   * @param machineId - Target machine identifier.
   * @returns Stored machine record, or `undefined` when unknown.
   */
  getMachineRecord(machineId: MachineId): StoredMachineRecord | undefined {
    return this.machines.get(machineId)
  }

  /**
   * Return all stored machine records.
   * @returns Snapshot array of stored machine records.
   */
  listMachineRecords(): readonly StoredMachineRecord[] {
    return [...this.machines.values()]
  }

  /**
   * Update a machine's online status and optional carrier/heartbeat fields.
   * @param machineId - Target machine identifier.
   * @param status - Next online status.
   * @param patch - Optional partial node updates (`carrierEpoch`, `rttMs`, `lastSeenAtMs`, `activeEndpoint`).
   * @returns Updated {@link StoredMachineRecord}, or `undefined` when machine is unknown.
   */
  updateMachineStatus(
    machineId: MachineId,
    status: MachineOnlineStatus,
    patch: Partial<Pick<MachineNode, 'carrierEpoch' | 'rttMs' | 'lastSeenAtMs' | 'activeEndpoint'>> = {},
  ): StoredMachineRecord | undefined {
    const record = this.machines.get(machineId)
    if (record === undefined) return undefined
    record.node = {
      ...record.node,
      ...patch,
      status,
    }
    if (patch.carrierEpoch !== undefined && patch.carrierEpoch > record.highestCarrierEpoch) {
      record.highestCarrierEpoch = patch.carrierEpoch
    }
    this.persistState()
    return record
  }

  /**
   * Verify a reconnecting daemon against revocation state, ephemeral destroy tombstones,
   * pinned Ed25519 public key, and constant-time SHA-256 `credentialVerifier`.
   * @param machineId - Reconnecting machine identifier.
   * @param daemonEd25519PubHex - Presented 64-character hex daemon Ed25519 public key.
   * @param credentialSecret - Presented plaintext credential secret (inside encrypted Noise_NK).
   * @param destroyEpoch - Optional destroy fence epoch for ephemeral machines.
   * @returns Discriminated {@link VerifyReconnectResult}.
   */
  verifyReconnect(
    machineId: MachineId,
    daemonEd25519PubHex: string,
    credentialSecret: string | undefined,
    destroyEpoch?: number,
  ): VerifyReconnectResult {
    const record = this.machines.get(machineId)
    if (record === undefined) {
      return { ok: false, errorCode: 'MACHINE_NOT_FOUND', message: `Machine "${machineId}" is not paired.` }
    }
    if (record.node.status === 'revoked' || record.revocationEpoch > 0) {
      return { ok: false, errorCode: 'MACHINE_REVOKED', message: `Machine "${machineId}" has been revoked.` }
    }
    const tombstone = this.destroyTombstones.get(machineId)
    if (tombstone !== undefined) {
      const incoming = destroyEpoch ?? 0
      if (incoming <= tombstone) {
        return {
          ok: false,
          errorCode: 'DESTROY_EPOCH_STALE',
          message: `Machine "${machineId}" destroyEpoch ${String(incoming)} is fenced by tombstone ${String(tombstone)}.`,
        }
      }
    }
    if (record.node.lifecycle === 'ephemeral' && record.node.destroyEpoch !== undefined) {
      const expected = parseDestroyEpoch(record.node.destroyEpoch)
      if (expected === null || destroyEpoch === undefined || !isDestroyEpochFresh(expected, destroyEpoch)) {
        return {
          ok: false,
          errorCode: 'DESTROY_EPOCH_STALE',
          message: `Ephemeral machine "${machineId}" reconnect presented stale destroyEpoch.`,
        }
      }
    }
    if (!timingSafeEqualHex(record.daemonEd25519PubHex, daemonEd25519PubHex)) {
      return {
        ok: false,
        errorCode: 'KEY_PIN_MISMATCH',
        message: `Ed25519 public key pin mismatch for machine "${machineId}".`,
      }
    }
    if (credentialSecret === undefined || !verifyCredentialSecret(credentialSecret, record.credentialVerifier)) {
      return {
        ok: false,
        errorCode: 'CREDENTIAL_INVALID',
        message: `Credential verification failed for machine "${machineId}".`,
      }
    }
    return { ok: true, record }
  }

  /**
   * Record a pending terminal + Web UI SAS confirmation entry for a newly paired machine.
   * @param pending - Derived SAS metadata bound to the pairing handshake.
   */
  recordPendingSas(pending: PendingSasRecord): void {
    this.pendingSas.set(pending.machineId, pending)
    this.persistState()
  }

  /**
   * Look up a pending SAS confirmation record for a machine.
   * @param machineId - Target machine identifier.
   * @returns Pending SAS record, or `undefined` when none is pending.
   */
  getPendingSas(machineId: MachineId): PendingSasRecord | undefined {
    return this.pendingSas.get(machineId)
  }

  /**
   * Confirm a machine's pending SAS code, optionally asserting that the operator-entered
   * short code matches the derived 64-bit 4x4 SAS code.
   * @param machineId - Target machine identifier.
   * @param expectedShortCode - Optional operator-supplied SAS short code to verify.
   * @returns Updated {@link StoredMachineRecord}.
   * @throws {@link DaemonRegistryError} when the machine is unknown, revoked, or SAS mismatches.
   */
  confirmSas(machineId: MachineId, expectedShortCode?: string): StoredMachineRecord {
    const record = this.machines.get(machineId)
    if (record === undefined) {
      throw new DaemonRegistryError('MACHINE_NOT_FOUND', `Machine "${machineId}" is not registered.`)
    }
    if (record.node.status === 'revoked' || record.revocationEpoch > 0) {
      throw new DaemonRegistryError('MACHINE_REVOKED', `Machine "${machineId}" is revoked and cannot be confirmed.`)
    }
    const pending = this.pendingSas.get(machineId)
    if (expectedShortCode !== undefined && pending !== undefined) {
      if (pending.sasShortCode.toUpperCase() !== expectedShortCode.trim().toUpperCase()) {
        throw new DaemonRegistryError('SAS_PENDING', `SAS short code mismatch for machine "${machineId}".`)
      }
    }
    if (pending !== undefined) {
      pending.confirmedAtMs = this.now()
      this.pendingSas.delete(machineId)
    }
    record.sasState = 'confirmed'
    this.persistState()
    return record
  }

  /**
   * Revoke a paired machine, increment its revocation epoch, clear pending SAS,
   * and optionally record an ephemeral `destroyEpoch` tombstone.
   * @param machineId - Target machine identifier.
   * @param reason - Optional human-readable revocation reason.
   * @param destroyEpoch - Optional ephemeral destroy fence epoch to tombstone.
   * @returns Updated {@link StoredMachineRecord}, or `undefined` if machine was not registered.
   */
  revokeMachine(machineId: MachineId, reason?: string, destroyEpoch?: number): StoredMachineRecord | undefined {
    if (destroyEpoch !== undefined) {
      this.recordDestroyEpochTombstone(machineId, destroyEpoch)
    }
    const record = this.machines.get(machineId)
    if (record === undefined) return undefined
    record.revocationEpoch += 1
    record.revokedAtMs = this.now()
    if (reason !== undefined) {
      record.revocationReason = reason
    }
    record.node = {
      ...record.node,
      status: 'revoked',
    }
    this.pendingSas.delete(machineId)
    if (record.node.lifecycle === 'ephemeral' && record.node.destroyEpoch !== undefined) {
      const prev = this.destroyTombstones.get(machineId) ?? 0
      this.destroyTombstones.set(machineId, Math.max(prev, record.node.destroyEpoch))
    }
    this.persistState()
    return record
  }

  /**
   * Record a monotonic ephemeral `destroyEpoch` tombstone preventing post-destroy late joins.
   * @param machineId - Ephemeral machine identifier.
   * @param destroyEpoch - Monotonic destroy epoch (`>= 1`) to fence.
   */
  recordDestroyEpochTombstone(machineId: MachineId, destroyEpoch: number): void {
    if (!Number.isSafeInteger(destroyEpoch) || destroyEpoch < 1) {
      throw new RangeError(`destroyEpoch tombstone must be a positive safe integer, received ${String(destroyEpoch)}.`)
    }
    const prev = this.destroyTombstones.get(machineId) ?? 0
    this.destroyTombstones.set(machineId, Math.max(prev, destroyEpoch))
    this.persistState()
  }

  /**
   * Read the recorded ephemeral `destroyEpoch` tombstone for a machine, if any.
   * @param machineId - Target machine identifier.
   * @returns Highest tombstoned destroy epoch, or `undefined` when none is recorded.
   */
  getDestroyEpochTombstone(machineId: MachineId): number | undefined {
    return this.destroyTombstones.get(machineId)
  }
}
