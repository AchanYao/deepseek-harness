/**
 * Zero-DB stateless `rt-*` route preimage authorization for `dsh-relay`.
 *
 * - Zero database, zero persisted secrets: validates `rt-<52 lower-base32>` routes purely
 *   by hashing the presented bearer preimage (`SHA256("dsh-relay-route/1" || secret32B)`)
 *   and comparing in constant time via `timingSafeEqual`.
 * - Accepts `Authorization: Bearer preimage.v1.<43-b64url>` and compound
 *   `Authorization: Bearer rt-<52 base32>.<43-b64url>` (plus `x-dsh-relay-auth` fallback header).
 * - Strictly rejects tokens placed in URL query strings (`?token=`, `?preimage=`, `?auth=`).
 * - Never echoes or logs raw authorization secrets.
 * - Explicitly enforces peer role (`hub` vs `daemon`) and monotonic connection epoch (`>= 1`).
 *
 * @module @deepseek-ai/dsh-relay/auth
 */

import { timingSafeEqual } from 'node:crypto'
import type { IncomingMessage } from 'node:http'
import {
  isValidRelayRouteId,
  parseRelayBearerPreimage,
  RELAY_PREIMAGE_PREFIX,
  verifyRelayToken,
  verifyStatelessRelayPreimage,
  type RouteId,
} from '@deepseek-ai/dsh-daemon-protocol'

/** Canonical HTTP WebSocket route path prefix served by `dsh-relay`. */
export const RELAY_WS_ROUTE_PREFIX = '/relay/v1/' as const

/** Optional custom header carrying relay preimage credentials when `Authorization` is unavailable. */
export const RELAY_AUTH_HEADER = 'x-dsh-relay-auth' as const

/** Header identifying the connecting peer's role (`hub` or `daemon`). */
export const RELAY_ROLE_HEADER = 'x-dsh-relay-role' as const

/** Header carrying the peer's monotonic connection epoch (`>= 1`). */
export const RELAY_EPOCH_HEADER = 'x-dsh-relay-epoch' as const

/** Strictly enforced relay peer role. */
export type RelayPeerRole = 'hub' | 'daemon'

/** Optional configuration for {@link authenticateRelayUpgrade}. */
export interface RelayAuthOptions {
  /**
   * Optional route-bound SHA-256 verifier map (`routeId -> sha256(token)`) for callers
   * testing opaque `createRelayToken` credentials alongside default zero-DB `RouteAuthV1`.
   * Leave unset in standard zero-DB deployments.
   */
  readonly routeVerifiers?: ReadonlyMap<string, string>
}

/** Machine-readable rejection reason codes for failed relay upgrade authentication. */
export type RelayAuthErrorCode =
  | 'INVALID_PATH'
  | 'INVALID_ROUTE_ID'
  | 'TOKEN_IN_QUERY_FORBIDDEN'
  | 'MISSING_AUTH_HEADER'
  | 'INVALID_PREIMAGE'
  | 'ROUTE_MISMATCH'
  | 'INVALID_ROLE'
  | 'INVALID_EPOCH'

/** Discriminated authentication outcome produced by {@link authenticateRelayUpgrade}. */
export type RelayAuthResult =
  | {
    readonly ok: true
    readonly routeId: RouteId
    readonly role: RelayPeerRole
    readonly epoch: number
  }
  | {
    readonly ok: false
    readonly statusCode: 400 | 401 | 403 | 404
    readonly code: RelayAuthErrorCode
    readonly message: string
  }

const FORBIDDEN_QUERY_SECRET_KEYS: readonly string[] = [
  'token',
  'auth',
  'authorization',
  'preimage',
  'bearer',
  'secret',
]

const B64URL_43_RE = /^[A-Za-z0-9_-]{43}$/u

function constantTimeEqualStrings(left: string, right: string): boolean {
  const leftBuf = Buffer.from(left, 'utf8')
  const rightBuf = Buffer.from(right, 'utf8')
  if (leftBuf.byteLength !== rightBuf.byteLength) return false
  return timingSafeEqual(leftBuf, rightBuf)
}

function readSingleHeader(req: IncomingMessage, name: string): string | undefined {
  const value = req.headers[name]
  if (typeof value === 'string') return value
  if (Array.isArray(value) && value.length > 0) return value[0]
  return undefined
}

function stripBearerPrefix(rawHeader: string): string {
  const trimmed = rawHeader.trim()
  if (trimmed.length >= 7 && trimmed.slice(0, 7).toLowerCase() === 'bearer ') {
    return trimmed.slice(7).trim()
  }
  return trimmed
}

/**
 * Extract `:routeId` from a `/relay/v1/:routeId` request pathname.
 * @param pathname - Parsed URL pathname.
 * @returns Extracted raw route ID segment, or `null` when path does not match `/relay/v1/:routeId`.
 */
export function extractRelayRouteIdFromPath(pathname: string): string | null {
  if (!pathname.startsWith(RELAY_WS_ROUTE_PREFIX)) return null
  const rest = pathname.slice(RELAY_WS_ROUTE_PREFIX.length)
  if (rest.length === 0 || rest.includes('/')) return null
  return rest
}

/**
 * Verify a relay bearer credential against a target `routeId` in constant time without any database.
 * Supports:
 * 1. Canonical stateless `RouteAuthV1`: `Authorization: Bearer preimage.v1.<43-b64url>`
 * 2. Compound stateless `rt-*` bearer: `Authorization: Bearer <routeId>.<43-b64url>` or
 *    `Authorization: Bearer <routeId>.preimage.v1.<43-b64url>`
 * 3. Optional route-bound SHA-256 verifier map (`createRelayToken` / `verifyRelayToken`) when explicitly supplied.
 *
 * @param routeId - Validated `rt-<52 lower-base32>` route ID from the URL path.
 * @param rawAuthHeader - Raw `Authorization` or `x-dsh-relay-auth` header value.
 * @param options - Optional verifier map override (unset in zero-DB mode).
 * @returns `{ ok: true }` when valid, or rejection reason (`ROUTE_MISMATCH` vs `INVALID_PREIMAGE`).
 */
export function verifyStatelessRelayAuthorization(
  routeId: RouteId,
  rawAuthHeader: string,
  options: RelayAuthOptions = {},
): { readonly ok: true } | { readonly ok: false; readonly code: 'ROUTE_MISMATCH' | 'INVALID_PREIMAGE' } {
  const token = stripBearerPrefix(rawAuthHeader)
  if (token.length === 0) {
    return { ok: false, code: 'INVALID_PREIMAGE' }
  }

  // Format A: canonical `preimage.v1.<43-b64url>` verified via stateless SHA-256 route derivation.
  const directParsed = parseRelayBearerPreimage(token)
  if (directParsed !== null) {
    return verifyStatelessRelayPreimage(routeId, directParsed.token)
      ? { ok: true }
      : { ok: false, code: 'INVALID_PREIMAGE' }
  }

  // Format B: compound `rt-<routeId>.<preimage>` bearer token.
  if (token.startsWith('rt-')) {
    const dotIdx = token.indexOf('.')
    if (dotIdx > 3 && dotIdx < token.length - 1) {
      const tokenRouteId = token.slice(0, dotIdx)
      const tail = token.slice(dotIdx + 1)

      if (!constantTimeEqualStrings(tokenRouteId, routeId)) {
        return { ok: false, code: 'ROUTE_MISMATCH' }
      }

      // Accept either `<routeId>.preimage.v1.<43-b64url>` or `<routeId>.<43-b64url>`.
      const candidatePreimage = tail.startsWith(RELAY_PREIMAGE_PREFIX)
        ? tail
        : (B64URL_43_RE.test(tail) ? `${RELAY_PREIMAGE_PREFIX}${tail}` : null)

      if (candidatePreimage !== null && verifyStatelessRelayPreimage(routeId, candidatePreimage)) {
        return { ok: true }
      }
    }

    // Optional verifier-hash check if caller explicitly supplied an in-memory verifier map.
    const expectedVerifier = options.routeVerifiers?.get(routeId)
    if (expectedVerifier !== undefined && verifyRelayToken(token, expectedVerifier)) {
      return { ok: true }
    }
  }

  return { ok: false, code: 'INVALID_PREIMAGE' }
}

/**
 * Parse and authenticate an incoming HTTP WebSocket upgrade request to `/relay/v1/:routeId`.
 * Enforces zero-DB stateless `rt-*` preimage auth, forbids query-string tokens, and validates
 * peer role (`hub` vs `daemon`) and monotonic epoch (`>= 1`).
 *
 * @param req - Incoming HTTP upgrade request.
 * @param options - Optional auth verification configuration.
 * @returns Discriminated {@link RelayAuthResult}.
 */
export function authenticateRelayUpgrade(
  req: IncomingMessage,
  options: RelayAuthOptions = {},
): RelayAuthResult {
  const rawUrl = req.url ?? '/'
  let parsedUrl: URL
  try {
    parsedUrl = new URL(rawUrl, 'http://relay.local')
  } catch (_urlErr) {
    return {
      ok: false,
      statusCode: 400,
      code: 'INVALID_PATH',
      message: 'Malformed request URL.',
    }
  }

  // Strictly forbid tokens/secrets in URL query parameters to prevent proxy/log leaks.
  for (const key of parsedUrl.searchParams.keys()) {
    if (FORBIDDEN_QUERY_SECRET_KEYS.includes(key.toLowerCase())) {
      return {
        ok: false,
        statusCode: 401,
        code: 'TOKEN_IN_QUERY_FORBIDDEN',
        message: 'Relay credentials must be sent via Authorization header, never URL query strings.',
      }
    }
  }

  const rawRouteId = extractRelayRouteIdFromPath(parsedUrl.pathname)
  if (rawRouteId === null) {
    return {
      ok: false,
      statusCode: 404,
      code: 'INVALID_PATH',
      message: 'Expected WebSocket upgrade path /relay/v1/:routeId.',
    }
  }

  if (!isValidRelayRouteId(rawRouteId)) {
    return {
      ok: false,
      statusCode: 403,
      code: 'INVALID_ROUTE_ID',
      message: 'Route identifier must match stateless rt-<52 lowercase base32> grammar.',
    }
  }

  const authHeader = readSingleHeader(req, 'authorization') ?? readSingleHeader(req, RELAY_AUTH_HEADER)
  if (authHeader === undefined || authHeader.trim().length === 0) {
    return {
      ok: false,
      statusCode: 401,
      code: 'MISSING_AUTH_HEADER',
      message: 'Missing Authorization bearer preimage header.',
    }
  }

  const verified = verifyStatelessRelayAuthorization(rawRouteId, authHeader, options)
  if (!verified.ok) {
    return {
      ok: false,
      statusCode: verified.code === 'ROUTE_MISMATCH' ? 403 : 401,
      code: verified.code,
      message: verified.code === 'ROUTE_MISMATCH'
        ? 'Relay bearer token route does not match target routeId.'
        : 'Invalid stateless relay route preimage.',
    }
  }

  const rawRole = (readSingleHeader(req, RELAY_ROLE_HEADER) ?? parsedUrl.searchParams.get('role') ?? '').trim().toLowerCase()
  if (rawRole !== 'hub' && rawRole !== 'daemon') {
    return {
      ok: false,
      statusCode: 403,
      code: 'INVALID_ROLE',
      message: 'Relay peer role must be explicitly specified as "hub" or "daemon".',
    }
  }

  const rawEpoch = (readSingleHeader(req, RELAY_EPOCH_HEADER) ?? parsedUrl.searchParams.get('epoch') ?? '1').trim()
  if (!/^\d+$/u.test(rawEpoch)) {
    return {
      ok: false,
      statusCode: 400,
      code: 'INVALID_EPOCH',
      message: 'Relay peer epoch must be a positive safe integer.',
    }
  }
  const epoch = Number.parseInt(rawEpoch, 10)
  if (!Number.isSafeInteger(epoch) || epoch < 1) {
    return {
      ok: false,
      statusCode: 400,
      code: 'INVALID_EPOCH',
      message: 'Relay peer epoch must be >= 1.',
    }
  }

  return {
    ok: true,
    routeId: rawRouteId,
    role: rawRole,
    epoch,
  }
}
