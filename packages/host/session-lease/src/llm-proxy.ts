/**
 * Short-lived Hub `LlmProxyLease` token issuer, O(1) memory-backed millisecond revocation
 * verifier, and lightweight standalone HTTP proxy server helper (`startLlmLeaseProxyServer`).
 *
 * Every issued token is cryptographically bound (HMAC-SHA256 or Ed25519) to
 * `(leaseId, sessionId, machineId, leaseEpoch, issuedAtMs, expiresAtMs)`. Calling
 * `revokeSessionLeases` or `revokeLease` synchronously marks tokens revoked in O(1) memory,
 * causing subsequent HTTP requests with the revoked token to receive `401 LLM_LEASE_REVOKED`
 * instantaneously (<1ms).
 *
 * @module @deepseek-ai/dsh-session-lease/llm-proxy
 */

import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { performance } from 'node:perf_hooks'
import {
  canonicalJson,
  ed25519Sign,
  ed25519Verify,
  hmacSha256Hex,
  parseLeaseEpoch,
  parseMachineId,
  timingSafeEqualHex,
  type Ed25519KeyPair,
  type LeaseEpoch,
  type LlmProxyLease,
  type MachineId,
} from '@deepseek-ai/dsh-daemon-protocol'
import { SessionLeaseError } from './errors.ts'

/** Canonical prefix for Hub-issued `LlmProxyLease` bearer tokens. */
export const LLM_PROXY_TOKEN_PREFIX = 'llml_v1_' as const

/** Default TTL for newly issued `LlmProxyLease` tokens (15 minutes). */
export const DEFAULT_LLM_PROXY_LEASE_TTL_MS = 900_000 as const

/** Configuration options for {@link LlmProxyLeaseStore}. */
export interface LlmProxyLeaseStoreOptions {
  /** Optional 32+ byte HMAC-SHA256 signing secret (random 32-byte key generated if omitted). */
  readonly signingSecret?: Uint8Array | string
  /** Optional Ed25519 key pair; when provided, tokens are signed and verified with Ed25519. */
  readonly ed25519KeyPair?: Ed25519KeyPair
  /** Default token lifetime in milliseconds when `ttlMs` is omitted on issue. */
  readonly defaultTtlMs?: number
  /** Optional monotonic/wall clock override (defaults to `Date.now`). */
  readonly now?: () => number
}

/** Input accepted by {@link LlmProxyLeaseStore.issueLease}. */
export interface IssueLlmProxyLeaseInput {
  /** Session identifier bound to this LLM proxy lease. */
  readonly sessionId: string
  /** Authorized worker/runner machine identifier (`mch_<id>`). */
  readonly machineId: MachineId
  /** Exact session `leaseEpoch` this token is fenced to. */
  readonly leaseEpoch: LeaseEpoch
  /** Optional token TTL in milliseconds (defaults to store `defaultTtlMs`). */
  readonly ttlMs?: number
}

/** Issued `LlmProxyLease` metadata paired with its signed bearer token string. */
export interface IssuedLlmProxyLease {
  /** Authoritative lease metadata record tracked by the store. */
  readonly lease: LlmProxyLease
  /** Signed opaque bearer token presented in `Authorization: Bearer <rawToken>`. */
  readonly rawToken: string
}

/** Summary returned after synchronously revoking one or more session/machine leases. */
export interface RevokeSessionLeasesResult {
  /** Number of leases transitioned from active to revoked. */
  readonly revokedCount: number
  /** Identifiers of all leases revoked by this call. */
  readonly revokedLeaseIds: readonly string[]
  /** Unix timestamp (ms) when synchronous revocation completed. */
  readonly revokedAtMs: number
  /** High-resolution elapsed time in milliseconds (`<1ms` for in-memory revocation). */
  readonly elapsedMs: number
}

/** Error codes returned by {@link LlmProxyLeaseStore.verifyLlmProxyToken}. */
export type LlmProxyVerifyRejectCode =
  | 'LLM_LEASE_REVOKED'
  | 'LEASE_EPOCH_STALE'
  | 'LLM_LEASE_EXPIRED'
  | 'LLM_LEASE_INVALID'

/** Discriminated verification outcome returned by {@link LlmProxyLeaseStore.verifyLlmProxyToken}. */
export type VerifyLlmProxyTokenResult =
  | {
    readonly ok: true
    readonly httpStatus: 200
    readonly lease: LlmProxyLease
    readonly sessionId: string
    readonly machineId: MachineId
    readonly leaseEpoch: LeaseEpoch
  }
  | {
    readonly ok: false
    readonly httpStatus: 401
    readonly code: LlmProxyVerifyRejectCode
    readonly message: string
    readonly leaseId?: string
    readonly sessionId?: string
    readonly leaseEpoch?: number
  }

interface SignedTokenPayload {
  readonly v: 1
  readonly alg: 'hmac-sha256' | 'ed25519'
  readonly leaseId: string
  readonly sessionId: string
  readonly machineId: string
  readonly leaseEpoch: number
  readonly issuedAtMs: number
  readonly expiresAtMs: number
}

interface StoredLeaseEntry {
  lease: LlmProxyLease
}

interface SessionEpochFenceState {
  readonly leaseEpoch: LeaseEpoch
  readonly machineId: MachineId | null
  readonly active: boolean
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function parseSignedTokenPayload(raw: unknown): SignedTokenPayload | null {
  if (!isPlainObject(raw)) return null
  if (raw['v'] !== 1) return null
  const alg = raw['alg']
  if (alg !== 'hmac-sha256' && alg !== 'ed25519') return null
  const leaseId = raw['leaseId']
  const sessionId = raw['sessionId']
  const machineId = raw['machineId']
  const leaseEpoch = raw['leaseEpoch']
  const issuedAtMs = raw['issuedAtMs']
  const expiresAtMs = raw['expiresAtMs']
  if (
    typeof leaseId !== 'string'
    || typeof sessionId !== 'string'
    || typeof machineId !== 'string'
    || typeof leaseEpoch !== 'number'
    || !Number.isSafeInteger(leaseEpoch)
    || leaseEpoch < 0
    || typeof issuedAtMs !== 'number'
    || !Number.isFinite(issuedAtMs)
    || typeof expiresAtMs !== 'number'
    || !Number.isFinite(expiresAtMs)
  ) {
    return null
  }
  return {
    v: 1,
    alg,
    leaseId,
    sessionId,
    machineId,
    leaseEpoch,
    issuedAtMs,
    expiresAtMs,
  }
}

/**
 * In-memory O(1) `LlmProxyLease` token issuer and synchronous revocation verifier.
 * Enforces `RevokedLlmTokenRejected`: fencing or advancing `leaseEpoch` immediately
 * invalidates all older/fenced tokens with zero grace window.
 */
export class LlmProxyLeaseStore {
  readonly #signingSecret: Uint8Array | string
  readonly #ed25519KeyPair: Ed25519KeyPair | undefined
  readonly #defaultTtlMs: number
  readonly #now: () => number
  readonly #leasesById = new Map<string, StoredLeaseEntry>()
  readonly #leaseIdsBySession = new Map<string, Set<string>>()
  readonly #revokedLeaseIds = new Set<string>()
  readonly #sessionActiveState = new Map<string, SessionEpochFenceState>()

  /**
   * Create a new {@link LlmProxyLeaseStore}.
   * @param options - Optional HMAC secret, Ed25519 key pair, default TTL, and clock override.
   */
  constructor(options: LlmProxyLeaseStoreOptions = {}) {
    this.#signingSecret = options.signingSecret ?? randomBytes(32)
    this.#ed25519KeyPair = options.ed25519KeyPair
    this.#defaultTtlMs = options.defaultTtlMs ?? DEFAULT_LLM_PROXY_LEASE_TTL_MS
    this.#now = options.now ?? (() => Date.now())
  }

  /**
   * Issue a new cryptographically signed `LlmProxyLease` bound to `(sessionId, machineId, leaseEpoch)`.
   * Automatically revokes any prior active leases for `sessionId` from older epochs.
   * @param input - Session, machine, epoch, and optional TTL.
   * @returns Lease record and signed bearer token.
   */
  issueLease(input: IssueLlmProxyLeaseInput): IssuedLlmProxyLease {
    if (input.sessionId.trim().length === 0) {
      throw new SessionLeaseError('LLM_LEASE_INVALID', 'sessionId must be a non-empty string.')
    }
    const ttlMs = input.ttlMs ?? this.#defaultTtlMs
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
      throw new SessionLeaseError('LLM_LEASE_INVALID', 'LLM proxy lease ttlMs must be a positive finite number.')
    }

    const issuedAtMs = this.#now()
    const expiresAtMs = issuedAtMs + ttlMs
    const leaseId = `llml_${randomBytes(12).toString('hex')}`

    // Immediately revoke any older leases for this session before activating the new epoch.
    const existingIds = this.#leaseIdsBySession.get(input.sessionId)
    if (existingIds !== undefined) {
      for (const existingId of existingIds) {
        const entry = this.#leasesById.get(existingId)
        if (entry !== undefined && entry.lease.leaseEpoch < input.leaseEpoch && !entry.lease.revoked) {
          entry.lease = { ...entry.lease, revoked: true }
          this.#revokedLeaseIds.add(existingId)
        }
      }
    }

    const lease: LlmProxyLease = {
      leaseId,
      sessionId: input.sessionId,
      machineId: input.machineId,
      leaseEpoch: input.leaseEpoch,
      issuedAtMs,
      expiresAtMs,
      revoked: false,
    }

    const alg: SignedTokenPayload['alg'] = this.#ed25519KeyPair !== undefined ? 'ed25519' : 'hmac-sha256'
    const payload: SignedTokenPayload = {
      v: 1,
      alg,
      leaseId,
      sessionId: input.sessionId,
      machineId: input.machineId,
      leaseEpoch: input.leaseEpoch,
      issuedAtMs,
      expiresAtMs,
    }
    const encodedPayload = Buffer.from(canonicalJson(payload), 'utf8').toString('base64url')
    const signature = this.#ed25519KeyPair !== undefined
      ? ed25519Sign(this.#ed25519KeyPair.privateKeyPem, encodedPayload)
      : hmacSha256Hex(this.#signingSecret, encodedPayload)
    const rawToken = `${LLM_PROXY_TOKEN_PREFIX}${encodedPayload}.${signature}`

    this.#leasesById.set(leaseId, { lease })
    let sessionSet = this.#leaseIdsBySession.get(input.sessionId)
    if (sessionSet === undefined) {
      sessionSet = new Set<string>()
      this.#leaseIdsBySession.set(input.sessionId, sessionSet)
    }
    sessionSet.add(leaseId)
    this.#sessionActiveState.set(input.sessionId, {
      leaseEpoch: input.leaseEpoch,
      machineId: input.machineId,
      active: true,
    })

    return { lease, rawToken }
  }

  /**
   * Synchronously record a session epoch advancement or fence boundary in the proxy verifier.
   * When `active === false`, every token for `sessionId` is immediately rejected.
   * @param sessionId - Target session identifier.
   * @param leaseEpoch - Current authoritative session `leaseEpoch`.
   * @param machineId - Active worker machine ID, or `null` when fenced/master-owned.
   * @param active - Whether a worker lease is currently active for `leaseEpoch`.
   */
  syncSessionEpoch(sessionId: string, leaseEpoch: LeaseEpoch, machineId: MachineId | null, active: boolean): void {
    this.#sessionActiveState.set(sessionId, { leaseEpoch, machineId, active })
    const existingIds = this.#leaseIdsBySession.get(sessionId)
    if (existingIds === undefined) return
    for (const id of existingIds) {
      const entry = this.#leasesById.get(id)
      if (entry === undefined || entry.lease.revoked) continue
      if (!active || entry.lease.leaseEpoch < leaseEpoch || entry.lease.machineId !== machineId) {
        entry.lease = { ...entry.lease, revoked: true }
        this.#revokedLeaseIds.add(id)
      }
    }
  }

  /**
   * Synchronously revoke a single `LlmProxyLease` by `leaseId` in O(1).
   * @param leaseId - Unique lease identifier to revoke.
   * @returns `true` if the lease existed and was newly revoked, `false` otherwise.
   */
  revokeLease(leaseId: string): boolean {
    const entry = this.#leasesById.get(leaseId)
    if (entry === undefined) return false
    if (entry.lease.revoked) return false
    entry.lease = { ...entry.lease, revoked: true }
    this.#revokedLeaseIds.add(leaseId)
    return true
  }

  /**
   * Synchronously revoke all `LlmProxyLease` tokens for a session (up to `upToEpoch` when specified)
   * and mark the session's active proxy state fenced in `<1ms`.
   * @param sessionId - Target session identifier.
   * @param options - Optional epoch ceiling and timestamp override.
   * @returns Synchronous revocation summary including measured latency in milliseconds.
   */
  revokeSessionLeases(
    sessionId: string,
    options: { readonly upToEpoch?: number; readonly nowMs?: number } = {},
  ): RevokeSessionLeasesResult {
    const started = performance.now()
    const revokedLeaseIds: string[] = []
    const sessionSet = this.#leaseIdsBySession.get(sessionId)
    if (sessionSet !== undefined) {
      for (const leaseId of sessionSet) {
        const entry = this.#leasesById.get(leaseId)
        if (entry === undefined || entry.lease.revoked) continue
        if (options.upToEpoch !== undefined && entry.lease.leaseEpoch > options.upToEpoch) continue
        entry.lease = { ...entry.lease, revoked: true }
        this.#revokedLeaseIds.add(leaseId)
        revokedLeaseIds.push(leaseId)
      }
    }

    const currentState = this.#sessionActiveState.get(sessionId)
    if (currentState !== undefined) {
      if (options.upToEpoch === undefined || currentState.leaseEpoch <= options.upToEpoch) {
        this.#sessionActiveState.set(sessionId, {
          leaseEpoch: currentState.leaseEpoch,
          machineId: null,
          active: false,
        })
      }
    }

    const elapsedMs = performance.now() - started
    return {
      revokedCount: revokedLeaseIds.length,
      revokedLeaseIds,
      revokedAtMs: options.nowMs ?? this.#now(),
      elapsedMs,
    }
  }

  /**
   * Synchronously revoke every active `LlmProxyLease` held by a revoked machine.
   * @param machineId - Revoked machine identifier.
   * @param nowMs - Optional timestamp override.
   * @returns Synchronous revocation summary.
   */
  revokeMachineLeases(machineId: MachineId, nowMs?: number): RevokeSessionLeasesResult {
    const started = performance.now()
    const revokedLeaseIds: string[] = []
    for (const [leaseId, entry] of this.#leasesById.entries()) {
      if (entry.lease.machineId !== machineId || entry.lease.revoked) continue
      entry.lease = { ...entry.lease, revoked: true }
      this.#revokedLeaseIds.add(leaseId)
      revokedLeaseIds.push(leaseId)
    }
    for (const [sessionId, state] of this.#sessionActiveState.entries()) {
      if (state.machineId === machineId) {
        this.#sessionActiveState.set(sessionId, {
          leaseEpoch: state.leaseEpoch,
          machineId: null,
          active: false,
        })
      }
    }
    return {
      revokedCount: revokedLeaseIds.length,
      revokedLeaseIds,
      revokedAtMs: nowMs ?? this.#now(),
      elapsedMs: performance.now() - started,
    }
  }

  /**
   * Verify a bearer `LlmProxyLease` token in O(1) memory: checks signature, revocation set,
   * active session epoch/holder binding, and expiration timestamp.
   * @param rawToken - Raw token string (without `Bearer ` prefix).
   * @param nowMs - Optional reference timestamp in Unix ms.
   * @returns Structured `{ ok: true, httpStatus: 200, ... }` or `{ ok: false, httpStatus: 401, code, message }`.
   */
  verifyLlmProxyToken(rawToken: string, nowMs: number = this.#now()): VerifyLlmProxyTokenResult {
    if (!rawToken.startsWith(LLM_PROXY_TOKEN_PREFIX)) {
      return {
        ok: false,
        httpStatus: 401,
        code: 'LLM_LEASE_INVALID',
        message: 'Malformed LLM proxy lease token prefix.',
      }
    }

    const body = rawToken.slice(LLM_PROXY_TOKEN_PREFIX.length)
    const dotIdx = body.indexOf('.')
    if (dotIdx <= 0 || dotIdx === body.length - 1 || body.indexOf('.', dotIdx + 1) !== -1) {
      return {
        ok: false,
        httpStatus: 401,
        code: 'LLM_LEASE_INVALID',
        message: 'Malformed LLM proxy lease token structure.',
      }
    }

    const encodedPayload = body.slice(0, dotIdx)
    const signature = body.slice(dotIdx + 1)

    let decodedPayload: SignedTokenPayload | null = null
    try {
      const jsonText = Buffer.from(encodedPayload, 'base64url').toString('utf8')
      decodedPayload = parseSignedTokenPayload(JSON.parse(jsonText) as unknown)
    } catch (_parseErr) {
      decodedPayload = null
    }
    if (decodedPayload === null) {
      return {
        ok: false,
        httpStatus: 401,
        code: 'LLM_LEASE_INVALID',
        message: 'Invalid LLM proxy lease payload encoding.',
      }
    }

    // Cryptographic verification.
    let sigValid = false
    if (decodedPayload.alg === 'ed25519') {
      if (this.#ed25519KeyPair !== undefined) {
        sigValid = ed25519Verify(this.#ed25519KeyPair.publicKeyHex, encodedPayload, signature)
      }
    } else {
      const expectedMac = hmacSha256Hex(this.#signingSecret, encodedPayload)
      sigValid = timingSafeEqualHex(signature, expectedMac)
    }
    if (!sigValid) {
      return {
        ok: false,
        httpStatus: 401,
        code: 'LLM_LEASE_INVALID',
        message: 'LLM proxy lease signature verification failed.',
      }
    }

    // O(1) revocation check before expiry so fenced tokens always report LLM_LEASE_REVOKED.
    const stored = this.#leasesById.get(decodedPayload.leaseId)
    if (this.#revokedLeaseIds.has(decodedPayload.leaseId) || stored?.lease.revoked === true) {
      return {
        ok: false,
        httpStatus: 401,
        code: 'LLM_LEASE_REVOKED',
        message: `LLM proxy lease ${decodedPayload.leaseId} has been revoked.`,
        leaseId: decodedPayload.leaseId,
        sessionId: decodedPayload.sessionId,
        leaseEpoch: decodedPayload.leaseEpoch,
      }
    }
    if (stored === undefined) {
      return {
        ok: false,
        httpStatus: 401,
        code: 'LLM_LEASE_INVALID',
        message: `LLM proxy lease ${decodedPayload.leaseId} is not recognized by this Hub.`,
        leaseId: decodedPayload.leaseId,
        sessionId: decodedPayload.sessionId,
        leaseEpoch: decodedPayload.leaseEpoch,
      }
    }

    // Verify active session epoch binding (prevents stale-epoch replay after handover/fencing).
    const activeState = this.#sessionActiveState.get(decodedPayload.sessionId)
    if (activeState === undefined || !activeState.active) {
      return {
        ok: false,
        httpStatus: 401,
        code: 'LLM_LEASE_REVOKED',
        message: `Session ${decodedPayload.sessionId} does not hold an active worker lease.`,
        leaseId: decodedPayload.leaseId,
        sessionId: decodedPayload.sessionId,
        leaseEpoch: decodedPayload.leaseEpoch,
      }
    }
    if (decodedPayload.leaseEpoch !== activeState.leaseEpoch || decodedPayload.machineId !== activeState.machineId) {
      return {
        ok: false,
        httpStatus: 401,
        code: 'LEASE_EPOCH_STALE',
        message: `LLM proxy lease epoch ${decodedPayload.leaseEpoch} does not match active epoch ${activeState.leaseEpoch}.`,
        leaseId: decodedPayload.leaseId,
        sessionId: decodedPayload.sessionId,
        leaseEpoch: decodedPayload.leaseEpoch,
      }
    }

    if (nowMs >= decodedPayload.expiresAtMs) {
      return {
        ok: false,
        httpStatus: 401,
        code: 'LLM_LEASE_EXPIRED',
        message: `LLM proxy lease ${decodedPayload.leaseId} has expired.`,
        leaseId: decodedPayload.leaseId,
        sessionId: decodedPayload.sessionId,
        leaseEpoch: decodedPayload.leaseEpoch,
      }
    }

    const machineId = parseMachineId(decodedPayload.machineId)
    const leaseEpoch = parseLeaseEpoch(decodedPayload.leaseEpoch)
    if (machineId === null || leaseEpoch === null) {
      return {
        ok: false,
        httpStatus: 401,
        code: 'LLM_LEASE_INVALID',
        message: 'LLM proxy lease contains invalid machineId or leaseEpoch.',
      }
    }

    return {
      ok: true,
      httpStatus: 200,
      lease: stored.lease,
      sessionId: decodedPayload.sessionId,
      machineId,
      leaseEpoch,
    }
  }

  /**
   * Look up a lease record by `leaseId`.
   * @param leaseId - Unique lease identifier.
   * @returns Stored {@link LlmProxyLease}, or `undefined` when unknown.
   */
  getLease(leaseId: string): LlmProxyLease | undefined {
    return this.#leasesById.get(leaseId)?.lease
  }

  /**
   * List currently non-revoked leases, optionally filtered by `sessionId`.
   * @param sessionId - Optional session identifier filter.
   * @returns Snapshot of active {@link LlmProxyLease} entries.
   */
  listActiveLeases(sessionId?: string): readonly LlmProxyLease[] {
    const out: LlmProxyLease[] = []
    if (sessionId !== undefined) {
      const ids = this.#leaseIdsBySession.get(sessionId)
      if (ids === undefined) return out
      for (const id of ids) {
        const entry = this.#leasesById.get(id)
        if (entry !== undefined && !entry.lease.revoked) out.push(entry.lease)
      }
      return out
    }
    for (const entry of this.#leasesById.values()) {
      if (!entry.lease.revoked) out.push(entry.lease)
    }
    return out
  }
}

/** Options configuring the lightweight standalone HTTP server from {@link startLlmLeaseProxyServer}. */
export interface LlmLeaseProxyServerOptions {
  /** Authoritative {@link LlmProxyLeaseStore} authenticating bearer tokens on every request. */
  readonly store: LlmProxyLeaseStore
  /** Bind address (defaults strictly to `'127.0.0.1'`). */
  readonly host?: string
  /** Listen port (defaults to `0` for an OS-assigned ephemeral port). */
  readonly port?: number
  /** Optional custom handler executed after bearer token verification succeeds. */
  readonly onAuthorizedRequest?: (
    req: IncomingMessage,
    res: ServerResponse,
    verified: Extract<VerifyLlmProxyTokenResult, { readonly ok: true }>,
    bodyText: string,
  ) => Promise<void> | void
}

/** Handle returned by {@link startLlmLeaseProxyServer}. */
export interface LlmLeaseProxyServerHandle {
  /** Underlying Node HTTP server instance. */
  readonly server: Server
  /** Bound host address. */
  readonly host: string
  /** Bound TCP port. */
  readonly port: number
  /** Base HTTP URL (`http://<host>:<port>`). */
  readonly baseUrl: string
  /** Close the HTTP server and disconnect all keep-alive sockets cleanly. */
  close(): Promise<void>
}

const MAX_PROXY_BODY_BYTES = 2 * 1024 * 1024

function extractBearerToken(authorizationHeader: string | string[] | undefined): string | null {
  const header = Array.isArray(authorizationHeader) ? authorizationHeader[0] : authorizationHeader
  if (header === undefined) return null
  const match = /^Bearer\s+(\S+)$/iu.exec(header.trim())
  return match?.[1] ?? null
}

function readRequestBody(req: IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise<string>((resolveBody, rejectBody) => {
    const chunks: Buffer[] = []
    let total = 0
    req.on('data', (chunk: Buffer) => {
      total += chunk.byteLength
      if (total > maxBytes) {
        rejectBody(new SessionLeaseError('LLM_LEASE_INVALID', `Proxy request body exceeded ${maxBytes} bytes.`))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => {
      resolveBody(Buffer.concat(chunks).toString('utf8'))
    })
    req.on('error', rejectBody)
  })
}

function sendJsonResponse(res: ServerResponse, statusCode: number, payload: Record<string, unknown>): void {
  const body = JSON.stringify(payload)
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(body),
  })
  res.end(body)
}

/**
 * Start a lightweight HTTP LLM proxy server enforcing `Authorization: Bearer <llmLeaseToken>`
 * against {@link LlmProxyLeaseStore}. Responds `200` when valid and `401` instantaneously
 * once `fenceLease()` / `revokeSessionLeases()` revokes the lease token.
 * @param options - Store, bind host/port, and optional custom authorized request handler.
 * @returns Running {@link LlmLeaseProxyServerHandle}.
 */
export async function startLlmLeaseProxyServer(
  options: LlmLeaseProxyServerOptions,
): Promise<LlmLeaseProxyServerHandle> {
  const host = options.host ?? '127.0.0.1'
  const port = options.port ?? 0

  const server = createServer((req, res) => {
    void (async () => {
      const rawToken = extractBearerToken(req.headers['authorization'])
      if (rawToken === null) {
        sendJsonResponse(res, 401, {
          ok: false,
          code: 'LLM_LEASE_INVALID',
          message: 'Missing Authorization: Bearer <llmLeaseToken> header.',
        })
        return
      }

      const verified = options.store.verifyLlmProxyToken(rawToken)
      if (!verified.ok) {
        sendJsonResponse(res, verified.httpStatus, {
          ok: false,
          code: verified.code,
          message: verified.message,
          ...(verified.leaseId !== undefined ? { leaseId: verified.leaseId } : {}),
          ...(verified.sessionId !== undefined ? { sessionId: verified.sessionId } : {}),
          ...(verified.leaseEpoch !== undefined ? { leaseEpoch: verified.leaseEpoch } : {}),
        })
        return
      }

      try {
        const bodyText = await readRequestBody(req, MAX_PROXY_BODY_BYTES)
        if (options.onAuthorizedRequest !== undefined) {
          await options.onAuthorizedRequest(req, res, verified, bodyText)
          return
        }
        sendJsonResponse(res, 200, {
          ok: true,
          leaseId: verified.lease.leaseId,
          sessionId: verified.sessionId,
          machineId: verified.machineId,
          leaseEpoch: verified.leaseEpoch,
          method: req.method ?? 'GET',
          path: req.url ?? '/',
        })
      } catch (error: unknown) {
        if (!res.headersSent) {
          sendJsonResponse(res, 500, {
            ok: false,
            code: 'INTERNAL_ERROR',
            message: error instanceof Error ? error.message : String(error),
          })
        }
      }
    })()
  })

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once('error', rejectListen)
    server.listen(port, host, () => {
      server.off('error', rejectListen)
      resolveListen()
    })
  })

  const addr = server.address() as AddressInfo | null
  if (addr === null) {
    throw new SessionLeaseError('LLM_LEASE_INVALID', 'Failed to resolve bound LLM lease proxy address.')
  }

  return {
    server,
    host: addr.address,
    port: addr.port,
    baseUrl: `http://${addr.address}:${addr.port}`,
    close: async () => {
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections()
      }
      await new Promise<void>((resolveClose) => {
        server.close(() => {
          resolveClose()
        })
      })
    },
  }
}
