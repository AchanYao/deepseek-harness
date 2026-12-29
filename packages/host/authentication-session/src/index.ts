/**
 * Server-authoritative session authentication plugin for DSH Web.
 * Replaces legacy launch-token and remote-connection auth with scrypt credentials,
 * optional RFC 6238 TOTP 2FA, SQLite opaque sessions, and immediate revocation.
 * @module @deepseek-ai/dsh-host-authentication-session
 */

import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Context } from '@deepseek-ai/cordis'
import z from '@deepseek-ai/schemastery'
import type { ConnectionTrustRequest, PeerScope } from '@deepseek-ai/dsh-client-connection'
import type {} from '@deepseek-ai/dsh-host-webserver'
import {
  buildClearSessionCookies,
  buildSessionSetCookie,
  readSessionTokenFromCookie,
} from './cookies.ts'
import { CredentialsStore, resolveAuthDataDir, type StoredUserRecord } from './credentials-store.ts'
import { renderLoginPage } from './login-page.ts'
import {
  DEFAULT_MAX_CONCURRENT_PASSWORD_CHECKS,
  DEFAULT_MAX_QUEUED_PASSWORD_CHECKS,
  DEFAULT_MIN_PASSWORD_LENGTH,
  PasswordWorkGate,
  PasswordWorkOverloadedError,
  normalizeUsername,
} from './password.ts'
import {
  DEFAULT_RATE_LIMIT_MAX_BUCKETS,
  LoginRateLimiter,
  TotpFlowStore,
  type PendingTotpChallenge,
} from './rate-limiter.ts'
import { SessionPeers } from './session-peers.ts'
import { SessionStore } from './session-store.ts'
import { buildOtpAuthUri, generateTotpSecret, verifyTotpCode } from './totp.ts'
import type {
  AuthErrorBody,
  AuthMeResponse,
  LoginResponse,
  PasswordChangeResponse,
  SessionListResponse,
  TotpConfirmResponse,
  TotpSetupResponse,
} from './types.ts'

export type * from './types.ts'

/** Stable Cordis plugin name. */
export const name = 'host-authentication-session'
/** Services required for request admission, Web routes, and Peer ownership. */
export const inject = ['connection', 'connection:authentication', 'webServer']

const HOUR_MS = 60 * 60 * 1000
const DAY_MS = 24 * HOUR_MS
const MINUTE_MS = 60 * 1000
const PRUNE_INTERVAL_MS = 10 * MINUTE_MS
const MAX_AUTH_JSON_BYTES = 4096
const SESSIONS_PREFIX_PATH = '/api/auth/sessions'

/** Secure cookie transport policy. */
export type SecureCookiePolicy = 'auto' | 'always' | 'never'

/** Configurable security and session parameters for host-authentication-session. */
export interface Config {
  /** Override directory storing credentials.json, auth.key, and sessions.sqlite. */
  dataDir?: string
  /** Sliding idle timeout in hours; default 24. */
  idleTimeoutHours?: number
  /** Hard absolute session lifetime in days; default 7. */
  maxAgeDays?: number
  /** Minimum character count enforced when setting or changing passwords; default 12. */
  minPasswordLength?: number
  /** Failed login attempts per window before lockout; default 5. */
  rateLimitMaxFailures?: number
  /** Sliding failure observation window in minutes; default 15. */
  rateLimitWindowMinutes?: number
  /** Lockout duration in minutes after reaching failure threshold; default 15. */
  rateLimitLockoutMinutes?: number
  /** Maximum retained rate-limit buckets per dimension (IP and username); default 10000. */
  rateLimitMaxBuckets?: number
  /** Maximum concurrent scrypt password derivations (~32 MiB native heap each); default 4. */
  maxConcurrentPasswordChecks?: number
  /** Maximum queued password derivation waiters before rejecting with 503 AUTH_BUSY; default 16. */
  maxQueuedPasswordChecks?: number
  /** Issuer label displayed in authenticator apps during TOTP enrollment. */
  totpIssuer?: string
  /** Control whether cookies carry Secure and __Host- prefix; default auto (follows TLS). */
  secureCookie?: SecureCookiePolicy
  /** Maximum wait for graceful Peer teardown after revocation; default 3000 ms. */
  logoutCloseTimeoutMs?: number
}

interface ResolvedConfig {
  readonly dataDir?: string
  readonly idleTimeoutHours: number
  readonly maxAgeDays: number
  readonly minPasswordLength: number
  readonly rateLimitMaxFailures: number
  readonly rateLimitWindowMinutes: number
  readonly rateLimitLockoutMinutes: number
  readonly rateLimitMaxBuckets: number
  readonly maxConcurrentPasswordChecks: number
  readonly maxQueuedPasswordChecks: number
  readonly totpIssuer: string
  readonly secureCookie: SecureCookiePolicy
  readonly logoutCloseTimeoutMs: number
}

/** Validate session lifetimes, rate limits, and password policy configuration. */
export const Config: z<Partial<Config>, ResolvedConfig> = z.object({
  dataDir: z.string().min(1),
  idleTimeoutHours: z.natural().min(1).max(24 * 365).default(24),
  maxAgeDays: z.natural().min(1).max(365).default(7),
  minPasswordLength: z.natural().min(8).max(128).default(DEFAULT_MIN_PASSWORD_LENGTH),
  rateLimitMaxFailures: z.natural().min(1).max(100).default(5),
  rateLimitWindowMinutes: z.natural().min(1).max(1440).default(15),
  rateLimitLockoutMinutes: z.natural().min(1).max(1440).default(15),
  rateLimitMaxBuckets: z.natural().min(100).max(200_000).default(DEFAULT_RATE_LIMIT_MAX_BUCKETS),
  maxConcurrentPasswordChecks: z.natural().min(1).max(32).default(DEFAULT_MAX_CONCURRENT_PASSWORD_CHECKS),
  maxQueuedPasswordChecks: z.natural().min(0).max(256).default(DEFAULT_MAX_QUEUED_PASSWORD_CHECKS),
  totpIssuer: z.string().min(1).max(64).default('DeepSeek Harness'),
  secureCookie: z.union(['auto', 'always', 'never']).default('auto'),
  logoutCloseTimeoutMs: z.natural().min(1).max(2_147_483_647).default(3000),
})

const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  'cache-control': 'no-store',
  'pragma': 'no-cache',
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
}

function readHeader(headers: ConnectionTrustRequest['headers'], headerName: string): string | undefined {
  if (headers instanceof Headers) return headers.get(headerName) ?? undefined
  const value = headers[headerName]
  return typeof value === 'string' ? value : undefined
}

function readIpAddress(req: IncomingMessage): string {
  const remote = req.socket.remoteAddress
  return typeof remote === 'string' && remote.length > 0 ? remote : 'unknown'
}

function writeJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders: Readonly<Record<string, string | string[]>> = {},
): void {
  if (res.destroyed || res.writableEnded) return
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'content-type': 'application/json; charset=utf-8',
    ...extraHeaders,
  })
  res.end(JSON.stringify(body))
}

function writeError(
  res: ServerResponse,
  status: number,
  body: AuthErrorBody,
  extraHeaders: Readonly<Record<string, string | string[]>> = {},
): void {
  writeJson(res, status, body, extraHeaders)
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

type JsonReadOutcome =
  | { readonly ok: true; readonly value: Record<string, unknown> }
  | { readonly ok: false; readonly status: 400 | 413 | 415; readonly code: string; readonly message: string }

async function readJsonBody(req: IncomingMessage, maxBytes = MAX_AUTH_JSON_BYTES): Promise<JsonReadOutcome> {
  const contentType = readHeader(req.headers, 'content-type')?.split(';', 1)[0]?.trim().toLowerCase()
  if (contentType !== 'application/json') {
    return { ok: false, status: 415, code: 'UNSUPPORTED_MEDIA_TYPE', message: 'Content-Type must be application/json.' }
  }
  const declaredLength = readHeader(req.headers, 'content-length')
  if (declaredLength !== undefined) {
    const parsedLength = Number(declaredLength)
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      return { ok: false, status: 413, code: 'PAYLOAD_TOO_LARGE', message: 'Request body exceeds maximum size.' }
    }
  }
  const chunks: Buffer[] = []
  let total = 0
  for await (const chunk of req) {
    let buf: Buffer
    if (typeof chunk === 'string') buf = Buffer.from(chunk, 'utf8')
    else if (Buffer.isBuffer(chunk)) buf = chunk
    else buf = Buffer.from(chunk as Uint8Array)
    total += buf.byteLength
    if (total > maxBytes) {
      return { ok: false, status: 413, code: 'PAYLOAD_TOO_LARGE', message: 'Request body exceeds maximum size.' }
    }
    chunks.push(buf)
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'))
  } catch {
    return { ok: false, status: 400, code: 'INVALID_JSON', message: 'Request body must be valid JSON.' }
  }
  if (!isPlainObject(parsed)) {
    return { ok: false, status: 400, code: 'INVALID_BODY', message: 'Request body must be a JSON object.' }
  }
  return { ok: true, value: parsed }
}

function resolveSecureCookie(policy: SecureCookiePolicy, protocol: string): boolean {
  if (policy === 'always') return true
  if (policy === 'never') return false
  return protocol === 'https:'
}

/**
 * Mount server-authoritative session authentication, login/2FA endpoints, and protected session management routes.
 * @param ctx - Cordis plugin scope providing connection and webServer services.
 * @param config - Validated authentication and session parameters.
 */
export async function apply(ctx: Context, config: Config): Promise<void> {
  const resolved = Config(config)
  const dataDir = resolveAuthDataDir(resolved.dataDir)
  const idleTimeoutMs = resolved.idleTimeoutHours * HOUR_MS
  const maxAgeMs = resolved.maxAgeDays * DAY_MS
  const credentials = new CredentialsStore(dataDir, resolved.minPasswordLength)
  const sessions = new SessionStore(dataDir, idleTimeoutMs, maxAgeMs)
  const rateLimiter = new LoginRateLimiter(
    resolved.rateLimitMaxFailures,
    resolved.rateLimitWindowMinutes * MINUTE_MS,
    resolved.rateLimitLockoutMinutes * MINUTE_MS,
    resolved.rateLimitMaxBuckets,
  )
  const passwordGate = new PasswordWorkGate(
    resolved.maxConcurrentPasswordChecks,
    resolved.maxQueuedPasswordChecks,
  )
  const totpFlows = new TotpFlowStore()
  const userAuthEpoch = new Map<string, number>()
  const getUserAuthEpoch = (username: string): number => userAuthEpoch.get(username) ?? 0
  const bumpUserAuthEpoch = (username: string): number => {
    const next = getUserAuthEpoch(username) + 1
    userAuthEpoch.set(username, next)
    return next
  }
  const peers = new SessionPeers(ctx, resolved.logoutCloseTimeoutMs, (expiredPublicId) => {
    totpFlows.clearPendingSetup(expiredPublicId)
    try {
      sessions.revokeByPublicId(expiredPublicId)
    } catch (error) {
      ctx.logger.warn('authentication-session: failed to prune expired session', error)
    }
  })

  const useSecureCookie = (): boolean => resolveSecureCookie(resolved.secureCookie, ctx.webServer.protocol)

  if (!(await credentials.hasUsers())) {
    ctx.logger.warn(
      `authentication-session: no login credentials configured in ${dataDir}; server is fail-closed. Run "dsh auth set-user <username>" to initialize access.`,
    )
  }

  const pruneTimer = setInterval(() => {
    try {
      sessions.pruneExpired()
      rateLimiter.prune()
      totpFlows.prune()
    } catch (error) {
      ctx.logger.warn('authentication-session: periodic auth cleanup failed', error)
    }
  }, PRUNE_INTERVAL_MS)
  pruneTimer.unref()

  ctx.effect(() => async () => {
    clearInterval(pruneTimer)
    passwordGate.dispose()
    rateLimiter.clear()
    totpFlows.clearAll()
    userAuthEpoch.clear()
    await peers.disposeAll()
    sessions.close()
  }, 'authentication-session: lifecycle')

  /** Run a scrypt-heavy operation inside the global concurrency gate, cancelling if the caller disconnects. */
  async function runBoundedPasswordWork<T>(
    res: ServerResponse,
    task: () => Promise<T>,
  ): Promise<{ readonly ok: true; readonly value: T } | { readonly ok: false }> {
    const abort = new AbortController()
    const onClose = (): void => { abort.abort() }
    res.once('close', onClose)
    try {
      const value = await passwordGate.run(task, abort.signal)
      return { ok: true, value }
    } catch (error) {
      if (error instanceof PasswordWorkOverloadedError) {
        writeError(
          res,
          503,
          { code: 'AUTH_BUSY', message: 'Authentication service is busy. Try again shortly.', retryAfterSeconds: 2 },
          { 'retry-after': '2' },
        )
        return { ok: false }
      }
      if (abort.signal.aborted || res.destroyed || res.writableEnded) {
        return { ok: false }
      }
      throw error
    } finally {
      res.off('close', onClose)
    }
  }

  /** Verify TOTP code (with monotonic SQLite anti-replay) or single-use recovery code. */
  async function verifySecondFactor(user: StoredUserRecord, code: string): Promise<boolean> {
    const secret = await credentials.readTotpSecret(user)
    if (secret === undefined) return false
    const matchedStep = verifyTotpCode(secret, code, {
      digits: user.totp?.digits,
      periodSeconds: user.totp?.periodSeconds,
    })
    if (matchedStep !== undefined) {
      return sessions.consumeTotpStep(user.username, matchedStep)
    }
    return credentials.consumeRecoveryCode(user.username, code)
  }

  interface IssueAuthGuard {
    readonly expectedPasswordChangedAt: number
    readonly expectedAuthEpoch: number
    readonly secondFactorVerified: boolean
    readonly ipAddress: string
    readonly challenge?: {
      readonly token: string
      readonly entry: PendingTotpChallenge
    }
  }

  /**
   * Re-validate credential generation, auth epoch, and optional single-use TOTP challenge
   * atomically before minting a fresh SQLite session and revoking any prior cookie.
   */
  async function issueAuthenticatedResponse(
    req: IncomingMessage,
    res: ServerResponse,
    username: string,
    guard: IssueAuthGuard,
  ): Promise<void> {
    const latestUser = await credentials.getUser(username)
    const credentialStale = latestUser === undefined
      || latestUser.passwordChangedAt !== guard.expectedPasswordChangedAt
      || getUserAuthEpoch(username) !== guard.expectedAuthEpoch
      || (!guard.secondFactorVerified && latestUser.totp?.enabled === true)
      || (guard.challenge !== undefined && latestUser.totp?.enabled !== true)
    if (credentialStale) {
      if (guard.challenge !== undefined) {
        totpFlows.consumeChallenge(guard.challenge.token, guard.ipAddress, undefined, guard.challenge.entry)
        writeError(res, 401, { code: 'CHALLENGE_INVALID', message: 'Verification challenge expired. Sign in again.' })
      } else {
        writeError(res, 401, { code: 'INVALID_CREDENTIALS', message: 'Credentials changed during sign-in. Sign in again.' })
      }
      return
    }
    if (
      guard.challenge !== undefined
      && !totpFlows.consumeChallenge(guard.challenge.token, guard.ipAddress, undefined, guard.challenge.entry)
    ) {
      writeError(res, 401, { code: 'CHALLENGE_INVALID', message: 'Verification challenge expired. Sign in again.' })
      return
    }

    // Create the new session synchronously in the same turn as the staleness and challenge checks
    // so any subsequent password change or mass revocation cannot miss it.
    rateLimiter.recordSuccess(guard.ipAddress, username)
    const issued = sessions.createSession({
      username,
      ipAddress: guard.ipAddress,
      userAgent: readHeader(req.headers, 'user-agent') ?? '',
    })

    const secure = useSecureCookie()
    const rawCookieHeader = readHeader(req.headers, 'cookie')
    const priorToken = readSessionTokenFromCookie(rawCookieHeader, secure)
    if (priorToken !== undefined) {
      const priorId = sessions.revokeByToken(priorToken)
      if (priorId !== undefined) {
        totpFlows.clearPendingSetup(priorId)
        await peers.revoke([priorId])
      }
      if (sessions.getByPublicId(issued.session.publicId) === undefined) {
        writeError(res, 401, { code: 'SESSION_REVOKED', message: 'Session is no longer active.' })
        return
      }
    }

    const activeCookiePrefix = `${secure ? '__Host-dsh-session' : 'dsh-session'}=`
    const clearLegacy = buildClearSessionCookies(rawCookieHeader, secure)
      .filter(cookie => !cookie.startsWith(activeCookiePrefix))
    const freshCookie = buildSessionSetCookie(issued.token, {
      secure,
      maxAgeSeconds: Math.floor(maxAgeMs / 1000),
    })
    const body: LoginResponse = {
      status: 'authenticated',
      session: {
        id: issued.session.publicId,
        username: issued.session.username,
        createdAt: issued.session.createdAt,
        expiresAt: Math.min(issued.session.idleExpiresAt, issued.session.absoluteExpiresAt),
      },
    }
    writeJson(res, 200, body, {
      'set-cookie': clearLegacy.length === 0 ? freshCookie : [freshCookie, ...clearLegacy],
    })
  }

  /** Require an active Web session bound to the admitted PeerScope. */
  function requireSessionIdentity(
    res: ServerResponse,
    peer: PeerScope | undefined,
  ): { readonly publicId: string; readonly username: string } | undefined {
    if (peer === undefined) {
      writeError(res, 401, { code: 'UNAUTHORIZED', message: 'Authentication required.' })
      return undefined
    }
    const identity = peers.sessionForPeer(peer.id)
    if (identity === undefined) {
      writeError(res, 403, { code: 'SESSION_MANAGEMENT_UNAVAILABLE', message: 'Session management requires a Web login session.' })
      return undefined
    }
    if (sessions.getByPublicId(identity.publicId) === undefined) {
      void peers.revoke([identity.publicId])
      writeError(res, 401, { code: 'SESSION_REVOKED', message: 'Session is no longer active.' })
      return undefined
    }
    return identity
  }

  // Sole Web AuthenticationProvider: verifies only opaque SQLite session cookies.
  ctx.connection.authentication.register({
    authenticate(request) {
      const token = readSessionTokenFromCookie(readHeader(request.headers, 'cookie'), useSecureCookie())
      if (token === undefined) return undefined
      const active = sessions.verifyToken(token)
      if (active === undefined) return undefined
      return peers.admit(active)
    },
  })

  // Track upgraded WebSocket transports under their owning session for instant revocation kill.
  // Fail closed when a session-owned peer was revoked, replaced, or aborted before this hook ran.
  ctx.on('webserver/upgrade', async (_request, socket, _head, peer, next) => {
    if (peer !== undefined) {
      if (peer.signal.aborted) {
        socket.destroy()
        return
      }
      if (peers.isSessionPeer(peer)) {
        const identity = peers.sessionForPeer(peer.id)
        if (identity === undefined || sessions.getByPublicId(identity.publicId) === undefined) {
          if (identity !== undefined) void peers.revoke([identity.publicId])
          socket.destroy()
          return
        }
        if (!peers.attachSocket(peer, socket)) {
          return
        }
      }
    }
    await next()
  })

  // Advertise clean base URL with zero token query strings.
  ctx.on('webserver/entry-url', (baseUrl, entries) => {
    entries.push({ label: 'dsh web', url: baseUrl, open: true })
  })

  // Root entry: authenticated callers receive index.html; unauthenticated callers get 401 + login page.
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/',
    auth: 'anonymous',
    resource: async (request, admitted) => {
      const admission = admitted === undefined
        ? ctx.connection.authentication.authenticate({
          headers: request.headers,
          method: request.method,
          url: request.url,
          signal: request.signal,
        })
        : { peer: admitted }
      if ('rejection' in admission) {
        if (admission.rejection !== 401) {
          return new Response(request.method === 'HEAD' ? null : 'authentication unavailable', {
            status: admission.rejection,
            headers: {
              ...SECURITY_HEADERS,
              'content-type': 'text/plain; charset=utf-8',
            },
          })
        }
        const initialized = await credentials.hasUsers()
        const rendered = renderLoginPage({
          initialized,
          acceptLanguage: request.headers.get('accept-language') ?? undefined,
        })
        return new Response(request.method === 'HEAD' ? null : rendered.html, {
          status: 401,
          headers: {
            ...SECURITY_HEADERS,
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': rendered.csp,
          },
        })
      }
      return ctx.webServer.readResource(
        new Request(new URL('index.html', request.url), {
          method: request.method,
          headers: request.headers,
          signal: request.signal,
        }),
        admission.peer,
      )
    },
  }), 'authentication-session: root route')

  // Dedicated login page route (/auth/login).
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/auth/login',
    auth: 'anonymous',
    handler: async (req, res) => {
      if (req.method === 'GET' || req.method === 'HEAD') {
        const admission = ctx.connection.authentication.authenticate({
          headers: req.headers,
          method: req.method,
          url: req.url,
          socket: req.socket,
        })
        if (!('rejection' in admission)) {
          res.writeHead(303, { ...SECURITY_HEADERS, location: '/' })
          res.end()
          return
        }
        const initialized = await credentials.hasUsers()
        const rendered = renderLoginPage({
          initialized,
          acceptLanguage: readHeader(req.headers, 'accept-language'),
        })
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          'content-type': 'text/html; charset=utf-8',
          'content-security-policy': rendered.csp,
        })
        res.end(req.method === 'HEAD' ? undefined : rendered.html)
        return
      }
      if (req.method !== 'POST') {
        res.writeHead(405, { ...SECURITY_HEADERS, allow: 'GET, HEAD, POST' })
        res.end()
        return
      }
      const parsed = await readJsonBody(req)
      if (!parsed.ok) {
        writeError(res, parsed.status, { code: parsed.code, message: parsed.message })
        return
      }
      if (!(await credentials.hasUsers())) {
        writeError(res, 503, {
          code: 'AUTH_NOT_INITIALIZED',
          message: 'No user accounts configured. Run "dsh auth set-user <username>" on the host.',
        })
        return
      }
      const rawUsername = typeof parsed.value.username === 'string' ? parsed.value.username : ''
      const rawPassword = typeof parsed.value.password === 'string' ? parsed.value.password : ''
      const inlineTotp = typeof parsed.value.totpCode === 'string' ? parsed.value.totpCode.trim() : ''
      const normalizedUser = normalizeUsername(rawUsername)
      const ip = readIpAddress(req)

      const retryAfter = rateLimiter.checkBlocked(ip, normalizedUser)
      if (retryAfter > 0) {
        writeError(
          res,
          429,
          {
            code: 'RATE_LIMITED',
            message: `Too many failed login attempts. Retry in ${String(retryAfter)} seconds.`,
            retryAfterSeconds: retryAfter,
          },
          { 'retry-after': String(retryAfter) },
        )
        return
      }

      const authEpochAtStart = normalizedUser === undefined ? undefined : getUserAuthEpoch(normalizedUser)
      const pwResult = await runBoundedPasswordWork(res, () => credentials.verifyUserPassword(rawUsername, rawPassword))
      if (!pwResult.ok) return
      const user = pwResult.value
      if (user === undefined) {
        rateLimiter.recordFailure(ip, normalizedUser)
        writeError(res, 401, { code: 'INVALID_CREDENTIALS', message: 'Invalid username or password.' })
        return
      }
      const expectedAuthEpoch = authEpochAtStart ?? getUserAuthEpoch(user.username)

      if (user.totp?.enabled === true) {
        if (inlineTotp.length === 0) {
          const latestUser = await credentials.getUser(user.username)
          if (
            latestUser === undefined
            || latestUser.totp?.enabled !== true
            || latestUser.passwordChangedAt !== user.passwordChangedAt
            || getUserAuthEpoch(user.username) !== expectedAuthEpoch
          ) {
            writeError(res, 401, { code: 'INVALID_CREDENTIALS', message: 'Credentials changed during sign-in. Sign in again.' })
            return
          }
          const challenge = totpFlows.createChallenge({
            username: user.username,
            ipAddress: ip,
            userAgent: readHeader(req.headers, 'user-agent') ?? '',
            passwordChangedAt: user.passwordChangedAt,
            authEpoch: expectedAuthEpoch,
          })
          const body: LoginResponse = {
            status: 'totp_required',
            challengeToken: challenge.token,
            expiresAt: challenge.expiresAt,
          }
          writeJson(res, 200, body)
          return
        }
        const ok = await verifySecondFactor(user, inlineTotp)
        if (!ok) {
          rateLimiter.recordFailure(ip, user.username)
          writeError(res, 401, { code: 'INVALID_TOTP', message: 'Invalid or expired verification code.' })
          return
        }
        await issueAuthenticatedResponse(req, res, user.username, {
          expectedPasswordChangedAt: user.passwordChangedAt,
          expectedAuthEpoch,
          secondFactorVerified: true,
          ipAddress: ip,
        })
        return
      }

      await issueAuthenticatedResponse(req, res, user.username, {
        expectedPasswordChangedAt: user.passwordChangedAt,
        expectedAuthEpoch,
        secondFactorVerified: false,
        ipAddress: ip,
      })
    },
  }), 'authentication-session: /auth/login')

  // Step-2 TOTP / recovery code verification endpoint (/auth/login/totp).
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/auth/login/totp',
    auth: 'anonymous',
    handler: async (req, res) => {
      if (req.method !== 'POST') {
        res.writeHead(405, { ...SECURITY_HEADERS, allow: 'POST' })
        res.end()
        return
      }
      const parsed = await readJsonBody(req)
      if (!parsed.ok) {
        writeError(res, parsed.status, { code: parsed.code, message: parsed.message })
        return
      }
      const challengeToken = typeof parsed.value.challengeToken === 'string' ? parsed.value.challengeToken.trim() : ''
      const code = typeof parsed.value.code === 'string' ? parsed.value.code.trim() : ''
      const ip = readIpAddress(req)
      if (challengeToken.length === 0 || code.length === 0) {
        writeError(res, 400, { code: 'INVALID_BODY', message: 'challengeToken and code are required.' })
        return
      }
      const challenge = totpFlows.beginChallengeVerification(challengeToken, ip)
      if (challenge === undefined) {
        writeError(res, 401, { code: 'CHALLENGE_INVALID', message: 'Verification challenge expired. Sign in again.' })
        return
      }
      try {
        const retryAfter = rateLimiter.checkBlocked(ip, challenge.username)
        if (retryAfter > 0) {
          writeError(
            res,
            429,
            {
              code: 'RATE_LIMITED',
              message: `Too many failed attempts. Retry in ${String(retryAfter)} seconds.`,
              retryAfterSeconds: retryAfter,
            },
            { 'retry-after': String(retryAfter) },
          )
          return
        }
        const user = await credentials.getUser(challenge.username)
        if (
          user === undefined
          || user.totp?.enabled !== true
          || (challenge.passwordChangedAt !== undefined && user.passwordChangedAt !== challenge.passwordChangedAt)
          || (challenge.authEpoch !== undefined && getUserAuthEpoch(user.username) !== challenge.authEpoch)
        ) {
          totpFlows.consumeChallenge(challengeToken, ip, undefined, challenge)
          writeError(res, 401, { code: 'CHALLENGE_INVALID', message: 'Verification challenge expired. Sign in again.' })
          return
        }
        const ok = await verifySecondFactor(user, code)
        if (!ok) {
          rateLimiter.recordFailure(ip, user.username)
          const exhausted = totpFlows.recordChallengeFailure(challengeToken)
          writeError(res, 401, {
            code: exhausted ? 'CHALLENGE_INVALID' : 'INVALID_TOTP',
            message: exhausted
              ? 'Too many invalid verification codes. Sign in again.'
              : 'Invalid or expired verification code.',
          })
          return
        }
        await issueAuthenticatedResponse(req, res, user.username, {
          expectedPasswordChangedAt: challenge.passwordChangedAt ?? user.passwordChangedAt,
          expectedAuthEpoch: challenge.authEpoch ?? getUserAuthEpoch(user.username),
          secondFactorVerified: true,
          ipAddress: ip,
          challenge: { token: challengeToken, entry: challenge },
        })
      } finally {
        totpFlows.endChallengeVerification(challengeToken, challenge)
      }
    },
  }), 'authentication-session: /auth/login/totp')

  // Protected: GET /api/auth/me
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/api/auth/me',
    auth: 'required',
    handler: async (_req, res, peer) => {
      const identity = requireSessionIdentity(res, peer)
      if (identity === undefined) return
      const session = sessions.getByPublicId(identity.publicId)
      const user = await credentials.getUser(identity.username)
      if (session === undefined || user === undefined) {
        writeError(res, 401, { code: 'SESSION_REVOKED', message: 'Session is no longer active.' })
        return
      }
      const body: AuthMeResponse = {
        username: user.username,
        sessionId: session.publicId,
        totpEnabled: user.totp?.enabled === true,
        createdAt: session.createdAt,
        lastSeenAt: session.lastSeenAt,
        idleExpiresAt: session.idleExpiresAt,
        absoluteExpiresAt: session.absoluteExpiresAt,
      }
      writeJson(res, 200, body)
    },
  }), 'authentication-session: /api/auth/me')

  // Protected: POST /api/auth/logout
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/api/auth/logout',
    auth: 'required',
    handler: async (req, res, peer) => {
      if (req.method !== 'POST') {
        res.writeHead(405, { ...SECURITY_HEADERS, allow: 'POST' })
        res.end()
        return
      }
      const identity = requireSessionIdentity(res, peer)
      if (identity === undefined) return
      sessions.revokeByPublicId(identity.publicId, identity.username)
      totpFlows.clearPendingSetup(identity.publicId)
      await peers.revoke([identity.publicId])
      const clearCookies = buildClearSessionCookies(readHeader(req.headers, 'cookie'), useSecureCookie())
      writeJson(res, 200, { ok: true }, { 'set-cookie': clearCookies })
    },
  }), 'authentication-session: /api/auth/logout')

  // Protected: GET /api/auth/sessions
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/api/auth/sessions',
    auth: 'required',
    handler: (req, res, peer) => {
      if (req.method !== 'GET') {
        res.writeHead(405, { ...SECURITY_HEADERS, allow: 'GET' })
        res.end()
        return
      }
      const identity = requireSessionIdentity(res, peer)
      if (identity === undefined) return
      const body: SessionListResponse = {
        sessions: sessions.listSessions({
          username: identity.username,
          currentPublicId: identity.publicId,
        }),
      }
      writeJson(res, 200, body)
    },
  }), 'authentication-session: /api/auth/sessions')

  // Protected: POST /api/auth/sessions/revoke
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/api/auth/sessions/revoke',
    auth: 'required',
    handler: async (req, res, peer) => {
      if (req.method !== 'POST') {
        res.writeHead(405, { ...SECURITY_HEADERS, allow: 'POST' })
        res.end()
        return
      }
      const identity = requireSessionIdentity(res, peer)
      if (identity === undefined) return
      const parsed = await readJsonBody(req)
      if (!parsed.ok) {
        writeError(res, parsed.status, { code: parsed.code, message: parsed.message })
        return
      }
      const targetId = typeof parsed.value.sessionId === 'string' ? parsed.value.sessionId.trim() : ''
      if (targetId.length === 0) {
        writeError(res, 400, { code: 'INVALID_BODY', message: 'sessionId is required.' })
        return
      }
      const deleted = sessions.revokeByPublicId(targetId, identity.username)
      if (!deleted) {
        writeError(res, 404, { code: 'SESSION_NOT_FOUND', message: 'Session not found.' })
        return
      }
      totpFlows.clearPendingSetup(targetId)
      await peers.revoke([targetId])
      const extra: Record<string, string | string[]> = targetId === identity.publicId
        ? { 'set-cookie': buildClearSessionCookies(readHeader(req.headers, 'cookie'), useSecureCookie()) }
        : {}
      writeJson(res, 200, { ok: true, revokedSessionId: targetId, currentRevoked: targetId === identity.publicId }, extra)
    },
  }), 'authentication-session: /api/auth/sessions/revoke')

  // Protected: DELETE /api/auth/sessions/:sessionId
  ctx.effect(() => ctx.webServer.register({
    kind: 'prefix',
    path: SESSIONS_PREFIX_PATH,
    auth: 'required',
    handler: async (req, res, peer) => {
      if (req.method !== 'DELETE') {
        res.writeHead(405, { ...SECURITY_HEADERS, allow: 'DELETE' })
        res.end()
        return
      }
      const identity = requireSessionIdentity(res, peer)
      if (identity === undefined) return
      const url = new URL(req.url ?? '/', 'http://dsh.invalid')
      const rawId = url.pathname.startsWith(`${SESSIONS_PREFIX_PATH}/`)
        ? url.pathname.slice(SESSIONS_PREFIX_PATH.length + 1)
        : ''
      let targetId: string
      try {
        targetId = decodeURIComponent(rawId)
      } catch {
        writeError(res, 400, { code: 'INVALID_SESSION_ID', message: 'Invalid session identifier.' })
        return
      }
      if (targetId.length === 0 || targetId.includes('/')) {
        writeError(res, 404, { code: 'SESSION_NOT_FOUND', message: 'Session not found.' })
        return
      }
      const deleted = sessions.revokeByPublicId(targetId, identity.username)
      if (!deleted) {
        writeError(res, 404, { code: 'SESSION_NOT_FOUND', message: 'Session not found.' })
        return
      }
      totpFlows.clearPendingSetup(targetId)
      await peers.revoke([targetId])
      const extra: Record<string, string | string[]> = targetId === identity.publicId
        ? { 'set-cookie': buildClearSessionCookies(readHeader(req.headers, 'cookie'), useSecureCookie()) }
        : {}
      writeJson(res, 200, { ok: true, revokedSessionId: targetId, currentRevoked: targetId === identity.publicId }, extra)
    },
  }), 'authentication-session: DELETE /api/auth/sessions/:id')

  // Protected: POST /api/auth/sessions/revoke-others
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/api/auth/sessions/revoke-others',
    auth: 'required',
    handler: async (req, res, peer) => {
      if (req.method !== 'POST') {
        res.writeHead(405, { ...SECURITY_HEADERS, allow: 'POST' })
        res.end()
        return
      }
      const identity = requireSessionIdentity(res, peer)
      if (identity === undefined) return
      bumpUserAuthEpoch(identity.username)
      totpFlows.clearChallengesForUser(identity.username)
      const revokedIds = sessions.revokeForUser(identity.username, identity.publicId)
      for (const id of revokedIds) totpFlows.clearPendingSetup(id)
      await peers.revoke(revokedIds)
      writeJson(res, 200, { ok: true, revokedCount: revokedIds.length })
    },
  }), 'authentication-session: /api/auth/sessions/revoke-others')

  // Protected: POST /api/auth/sessions/revoke-all
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/api/auth/sessions/revoke-all',
    auth: 'required',
    handler: async (req, res, peer) => {
      if (req.method !== 'POST') {
        res.writeHead(405, { ...SECURITY_HEADERS, allow: 'POST' })
        res.end()
        return
      }
      const identity = requireSessionIdentity(res, peer)
      if (identity === undefined) return
      bumpUserAuthEpoch(identity.username)
      totpFlows.clearChallengesForUser(identity.username)
      totpFlows.clearPendingSetupsForUser(identity.username)
      const revokedIds = sessions.revokeForUser(identity.username)
      for (const id of revokedIds) totpFlows.clearPendingSetup(id)
      await peers.revoke(revokedIds)
      const clearCookies = buildClearSessionCookies(readHeader(req.headers, 'cookie'), useSecureCookie())
      writeJson(res, 200, { ok: true, revokedCount: revokedIds.length }, { 'set-cookie': clearCookies })
    },
  }), 'authentication-session: /api/auth/sessions/revoke-all')

  // Protected: POST /api/auth/password
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/api/auth/password',
    auth: 'required',
    handler: async (req, res, peer) => {
      if (req.method !== 'POST') {
        res.writeHead(405, { ...SECURITY_HEADERS, allow: 'POST' })
        res.end()
        return
      }
      const identity = requireSessionIdentity(res, peer)
      if (identity === undefined) return
      const parsed = await readJsonBody(req)
      if (!parsed.ok) {
        writeError(res, parsed.status, { code: parsed.code, message: parsed.message })
        return
      }
      const currentPassword = typeof parsed.value.currentPassword === 'string' ? parsed.value.currentPassword : ''
      const newPassword = typeof parsed.value.newPassword === 'string' ? parsed.value.newPassword : ''
      const keepCurrent = parsed.value.keepCurrentSession !== false
      const pwResult = await runBoundedPasswordWork(res, () => credentials.verifyUserPassword(identity.username, currentPassword))
      if (!pwResult.ok) return
      const verified = pwResult.value
      if (verified === undefined) {
        writeError(res, 400, { code: 'INVALID_CURRENT_PASSWORD', message: 'Current password is incorrect.' })
        return
      }
      if (sessions.getByPublicId(identity.publicId) === undefined) {
        writeError(res, 401, { code: 'SESSION_REVOKED', message: 'Session is no longer active.' })
        return
      }
      const updateResult = await runBoundedPasswordWork(res, async () => {
        try {
          await credentials.upsertUser(identity.username, newPassword)
          return undefined
        } catch (error) {
          return error instanceof Error ? error.message : 'New password does not satisfy security policy.'
        }
      })
      if (!updateResult.ok) return
      if (updateResult.value !== undefined) {
        writeError(res, 400, {
          code: 'WEAK_PASSWORD',
          message: updateResult.value,
        })
        return
      }
      bumpUserAuthEpoch(identity.username)
      totpFlows.clearChallengesForUser(identity.username)
      if (!keepCurrent) {
        totpFlows.clearPendingSetupsForUser(identity.username)
      }
      const revokedIds = sessions.revokeForUser(identity.username, keepCurrent ? identity.publicId : undefined)
      for (const id of revokedIds) totpFlows.clearPendingSetup(id)
      await peers.revoke(revokedIds)
      const body: PasswordChangeResponse = { ok: true, revokedSessions: revokedIds.length }
      const extra: Record<string, string | string[]> = keepCurrent
        ? {}
        : { 'set-cookie': buildClearSessionCookies(readHeader(req.headers, 'cookie'), useSecureCookie()) }
      writeJson(res, 200, body, extra)
    },
  }), 'authentication-session: /api/auth/password')

  // Protected: POST /api/auth/totp/setup
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/api/auth/totp/setup',
    auth: 'required',
    handler: async (req, res, peer) => {
      if (req.method !== 'POST') {
        res.writeHead(405, { ...SECURITY_HEADERS, allow: 'POST' })
        res.end()
        return
      }
      const identity = requireSessionIdentity(res, peer)
      if (identity === undefined) return
      const parsed = await readJsonBody(req)
      if (!parsed.ok) {
        writeError(res, parsed.status, { code: parsed.code, message: parsed.message })
        return
      }
      const currentPassword = typeof parsed.value.currentPassword === 'string' ? parsed.value.currentPassword : ''
      const pwResult = await runBoundedPasswordWork(res, () => credentials.verifyUserPassword(identity.username, currentPassword))
      if (!pwResult.ok) return
      const verified = pwResult.value
      if (verified === undefined) {
        writeError(res, 400, { code: 'INVALID_CURRENT_PASSWORD', message: 'Current password is incorrect.' })
        return
      }
      if (verified.totp?.enabled === true) {
        writeError(res, 409, { code: 'TOTP_ALREADY_ENABLED', message: 'Two-factor authentication is already enabled.' })
        return
      }
      if (sessions.getByPublicId(identity.publicId) === undefined) {
        writeError(res, 401, { code: 'SESSION_REVOKED', message: 'Session is no longer active.' })
        return
      }
      const secret = generateTotpSecret()
      const expiresAt = totpFlows.setPendingSetup({
        username: identity.username,
        sessionId: identity.publicId,
        secret,
        issuer: resolved.totpIssuer,
      })
      const body: TotpSetupResponse = {
        secret,
        otpauthUri: buildOtpAuthUri({
          issuer: resolved.totpIssuer,
          accountName: identity.username,
          secret,
        }),
        issuer: resolved.totpIssuer,
        accountName: identity.username,
        expiresAt,
      }
      writeJson(res, 200, body)
    },
  }), 'authentication-session: /api/auth/totp/setup')

  // Protected: POST /api/auth/totp/confirm
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/api/auth/totp/confirm',
    auth: 'required',
    handler: async (req, res, peer) => {
      if (req.method !== 'POST') {
        res.writeHead(405, { ...SECURITY_HEADERS, allow: 'POST' })
        res.end()
        return
      }
      const identity = requireSessionIdentity(res, peer)
      if (identity === undefined) return
      const parsed = await readJsonBody(req)
      if (!parsed.ok) {
        writeError(res, parsed.status, { code: parsed.code, message: parsed.message })
        return
      }
      const code = typeof parsed.value.code === 'string' ? parsed.value.code.trim() : ''
      const pending = totpFlows.getPendingSetup(identity.publicId, identity.username)
      if (pending === undefined) {
        writeError(res, 400, { code: 'TOTP_SETUP_EXPIRED', message: 'No active TOTP enrollment found. Start setup again.' })
        return
      }
      const matchedStep = verifyTotpCode(pending.secret, code)
      if (matchedStep === undefined || !sessions.consumeTotpStep(identity.username, matchedStep)) {
        writeError(res, 400, { code: 'INVALID_TOTP', message: 'Invalid verification code.' })
        return
      }
      const recoveryCodes = await credentials.enableTotp(identity.username, pending.secret, pending.issuer)
      totpFlows.clearPendingSetup(identity.publicId)
      const body: TotpConfirmResponse = { enabled: true, recoveryCodes }
      writeJson(res, 200, body)
    },
  }), 'authentication-session: /api/auth/totp/confirm')

  // Protected: POST /api/auth/totp/disable
  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: '/api/auth/totp/disable',
    auth: 'required',
    handler: async (req, res, peer) => {
      if (req.method !== 'POST') {
        res.writeHead(405, { ...SECURITY_HEADERS, allow: 'POST' })
        res.end()
        return
      }
      const identity = requireSessionIdentity(res, peer)
      if (identity === undefined) return
      const parsed = await readJsonBody(req)
      if (!parsed.ok) {
        writeError(res, parsed.status, { code: parsed.code, message: parsed.message })
        return
      }
      const currentPassword = typeof parsed.value.currentPassword === 'string' ? parsed.value.currentPassword : ''
      const code = typeof parsed.value.code === 'string' ? parsed.value.code.trim() : ''
      const pwResult = await runBoundedPasswordWork(res, () => credentials.verifyUserPassword(identity.username, currentPassword))
      if (!pwResult.ok) return
      const verified = pwResult.value
      if (verified === undefined) {
        writeError(res, 400, { code: 'INVALID_CURRENT_PASSWORD', message: 'Current password is incorrect.' })
        return
      }
      if (verified.totp?.enabled !== true) {
        writeError(res, 400, { code: 'TOTP_NOT_ENABLED', message: 'Two-factor authentication is not enabled.' })
        return
      }
      const ok = await verifySecondFactor(verified, code)
      if (!ok) {
        writeError(res, 400, { code: 'INVALID_TOTP', message: 'Invalid verification or recovery code.' })
        return
      }
      if (sessions.getByPublicId(identity.publicId) === undefined) {
        writeError(res, 401, { code: 'SESSION_REVOKED', message: 'Session is no longer active.' })
        return
      }
      await credentials.disableTotp(identity.username)
      totpFlows.clearChallengesForUser(identity.username)
      sessions.clearTotpSteps(identity.username)
      writeJson(res, 200, { enabled: false })
    },
  }), 'authentication-session: /api/auth/totp/disable')
}
