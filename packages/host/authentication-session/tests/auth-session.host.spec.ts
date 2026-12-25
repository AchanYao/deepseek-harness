/**
 * End-to-end security and lifecycle verification for @deepseek-ai/dsh-host-authentication-session.
 * Exercises real HTTP servers, real WebSocket upgrades, SQLite persistence across restarts,
 * TOTP 2FA enrollment/anti-replay/recovery, brute-force lockouts, CLI management, and legacy rejection.
 */

import { mkdtemp, mkdir, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { Context } from '@deepseek-ai/cordis'
import * as Connection from '@deepseek-ai/dsh-client-connection'
import * as FrontendStatic from '@deepseek-ai/dsh-host-frontend-static'
import WebServer from '@deepseek-ai/dsh-host-webserver'
import { afterEach, describe, expect, it } from 'vitest'
import { WebSocket, WebSocketServer } from 'ws'
import * as SessionAuth from '../src/index.ts'
import { runAuthCli } from '../src/cli.ts'
import { computeTotpAtStep, hashSessionToken, TOTP_PERIOD_SECONDS } from '../src/core.ts'

interface TestHarness {
  readonly root: string
  readonly authDir: string
  readonly port: number
  readonly origin: string
  readonly ctx: Context
  readonly close: () => Promise<void>
}

const activeHarnesses: TestHarness[] = []

afterEach(async () => {
  while (activeHarnesses.length > 0) {
    const harness = activeHarnesses.pop()!
    await harness.close()
  }
})

async function startHarness(options: {
  readonly root?: string
  readonly config?: Partial<SessionAuth.Config>
} = {}): Promise<TestHarness> {
  const ownsRoot = options.root === undefined
  const root = options.root ?? await mkdtemp(join(tmpdir(), 'dsh-auth-e2e-'))
  const authDir = join(root, 'auth')
  const distDir = join(root, 'dist')
  await mkdir(distDir, { recursive: true })
  const distIndex = join(distDir, 'index.html')
  await writeFile(distIndex, '<!doctype html><head></head><body>dsh-protected-app</body>')
  await writeFile(join(distDir, 'app.js'), 'console.log("protected-asset")')

  const ctx = new Context()
  await ctx.plugin(WebServer, { host: '127.0.0.1', port: 0 }).await()
  await ctx.plugin(Connection).await()
  await ctx.plugin(FrontendStatic, { distIndex }).await()
  await ctx.plugin(SessionAuth, {
    dataDir: authDir,
    rateLimitMaxFailures: 3,
    rateLimitWindowMinutes: 15,
    rateLimitLockoutMinutes: 15,
    ...options.config,
  }).await()

  // Simulate client-modules /plugins/* tightened route and an authenticated /api/ping endpoint.
  ctx.webServer.register({
    kind: 'prefix',
    path: '/plugins',
    auth: 'required',
    resource: async () => new Response('export default {}', {
      status: 200,
      headers: { 'content-type': 'text/javascript; charset=utf-8' },
    }),
  })
  ctx.connection.fetch.register({
    path: '/api/ping',
    methods: ['GET', 'POST'],
    requestBody: 'buffered',
    fetch: async () => new Response(JSON.stringify({ pong: true }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }),
  })

  // Real WebSocket server behind /api/remote.mux (auth defaults to 'required').
  const wss = new WebSocketServer({ noServer: true })
  ctx.webServer.registerUpgrade({
    path: '/api/remote.mux',
    handler(req, socket, head) {
      wss.handleUpgrade(req, socket, head, (ws) => {
        ws.send('connected')
      })
    },
  })

  const port = ctx.webServer.port
  if (port === undefined) throw new Error('test webserver bound no port')
  const origin = `http://127.0.0.1:${String(port)}`
  let closed = false

  const harness: TestHarness = {
    root,
    authDir,
    port,
    origin,
    ctx,
    async close() {
      if (closed) return
      closed = true
      wss.close()
      await ctx.fiber.dispose()
      if (ownsRoot) {
        await rm(root, { recursive: true, force: true })
      }
    },
  }
  activeHarnesses.push(harness)
  return harness
}

function extractCookiePair(response: Response, cookieName = 'dsh-session'): string {
  const cookies = response.headers.getSetCookie()
  const matched = cookies.find(header => header.startsWith(`${cookieName}=`))
  if (matched === undefined) {
    throw new Error(`Expected Set-Cookie starting with ${cookieName}=, got ${JSON.stringify(cookies)}`)
  }
  return matched.split(';', 1)[0]!
}

async function login(
  origin: string,
  username: string,
  password: string,
  extraHeaders: Record<string, string> = {},
): Promise<{ readonly response: Response; readonly body: Record<string, unknown>; readonly cookie?: string }> {
  const response = await fetch(`${origin}/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...extraHeaders },
    body: JSON.stringify({ username, password }),
  })
  const body = await response.json() as Record<string, unknown>
  const cookies = response.headers.getSetCookie()
  const raw = cookies.find(c => c.startsWith('dsh-session=') || c.startsWith('__Host-dsh-session='))
  const cookie = raw === undefined ? undefined : raw.split(';', 1)[0]
  return { response, body, ...(cookie === undefined ? {} : { cookie }) }
}

function openMuxWebSocket(origin: string, cookie?: string): Promise<
  | { readonly connected: true; readonly ws: WebSocket; readonly closed: Promise<void> }
  | { readonly connected: false; readonly statusCode: number | undefined }
> {
  return new Promise((resolve) => {
    const wsUrl = origin.replace('http://', 'ws://') + '/api/remote.mux'
    const ws = new WebSocket(wsUrl, {
      headers: cookie === undefined ? {} : { cookie },
    })
    let settled = false
    let closedResolve!: () => void
    const closed = new Promise<void>((res) => { closedResolve = res })
    ws.once('close', () => { closedResolve() })
    ws.once('unexpected-response', (_req, res) => {
      if (settled) return
      settled = true
      res.resume()
      resolve({ connected: false, statusCode: res.statusCode })
    })
    ws.once('error', () => {
      if (settled) return
      settled = true
      resolve({ connected: false, statusCode: undefined })
    })
    ws.once('message', () => {
      if (settled) return
      settled = true
      resolve({ connected: true, ws, closed })
    })
  })
}

describe('host-authentication-session end-to-end security verification', () => {
  it('enforces fail-closed startup, blocks unauthenticated & legacy auth, and validates request trust', async () => {
    const h = await startHarness()

    // 1. Fail-closed before any account exists.
    const uninitRoot = await fetch(`${h.origin}/`)
    expect(uninitRoot.status).toBe(401)
    const csp = uninitRoot.headers.get('content-security-policy') ?? ''
    expect(csp).toContain("script-src 'nonce-")
    expect(csp).not.toContain('unsafe-inline')
    expect(uninitRoot.headers.get('cache-control')).toBe('no-store')
    expect(uninitRoot.headers.get('x-frame-options')).toBe('DENY')
    expect(await uninitRoot.text()).toContain('dsh auth set-user')

    const uninitLogin = await login(h.origin, 'alice', 'Str0ngPass!2026')
    expect(uninitLogin.response.status).toBe(503)
    expect(uninitLogin.body.code).toBe('AUTH_NOT_INITIALIZED')
    expect(uninitLogin.cookie).toBeUndefined()

    // 2. Unauthenticated access to ALL protected surfaces is rejected with 401.
    for (const path of ['/index.html', '/app.js', '/plugins/demo/client.js', '/api/ping', '/api/auth/me', '/api/auth/sessions']) {
      const res = await fetch(`${h.origin}${path}`)
      expect(res.status, `unauthenticated ${path}`).toBe(401)
    }
    const unauthWs = await openMuxWebSocket(h.origin)
    expect(unauthWs).toEqual({ connected: false, statusCode: 401 })

    // 3. Provision admin account via CredentialsStore (simulating `dsh auth set-user`) and verify 0600 perms.
    const cliStatusBefore = await runAuthCli(['status', '--data-dir', h.authDir])
    expect(cliStatusBefore).toBe(0)
    const creds = new (await import('../src/core.ts')).CredentialsStore(h.authDir)
    await expect(creds.upsertUser('alice', 'weak')).rejects.toThrow(/at least 12/)
    await creds.upsertUser('alice', 'Str0ngPass!2026')

    const rawCredText = await readFile(join(h.authDir, 'credentials.json'), 'utf8')
    expect(rawCredText).not.toContain('Str0ngPass!2026')
    expect(rawCredText).toContain('"algorithm": "scrypt"')
    if (process.platform !== 'win32') {
      expect((await stat(h.authDir)).mode & 0o777).toBe(0o700)
      expect((await stat(join(h.authDir, 'credentials.json'))).mode & 0o777).toBe(0o600)
    }

    // 4. All legacy authentication methods are completely dead (no implicit fallback).
    const legacyToken = await fetch(`${h.origin}/?token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`, { redirect: 'manual' })
    expect(legacyToken.status).toBe(401)
    expect(legacyToken.headers.getSetCookie()).toEqual([])
    expect(legacyToken.headers.get('location')).toBeNull()

    const legacyConnect = await fetch(`${h.origin}/connect?token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`, { redirect: 'manual' })
    expect(legacyConnect.status).toBe(401)

    const legacyQr = await fetch(`${h.origin}/?login=qr`, { method: 'POST', body: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' })
    expect(legacyQr.status).toBe(405)
    expect(legacyQr.headers.getSetCookie()).toEqual([])

    const legacyPairingAsset = await fetch(`${h.origin}/pairing/client.js`)
    expect(legacyPairingAsset.status).toBe(401)

    const legacyPairingReq = await fetch(`${h.origin}/pairing/request`, { method: 'POST', body: '{}' })
    expect(legacyPairingReq.status).toBe(401)

    const legacyCookie = await fetch(`${h.origin}/api/ping`, {
      headers: { cookie: 'dsh-auth-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=forged; dsh-remote-test=forged' },
    })
    expect(legacyCookie.status).toBe(401)

    // 5. Request-source trust (CSRF / DNS rebinding) and request hygiene on /auth/login.
    expect((await fetch(`${h.origin}/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'http://evil.example' },
      body: JSON.stringify({ username: 'alice', password: 'Str0ngPass!2026' }),
    })).status).toBe(403)

    expect((await fetch(`${h.origin}/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'sec-fetch-site': 'cross-site' },
      body: JSON.stringify({ username: 'alice', password: 'Str0ngPass!2026' }),
    })).status).toBe(403)

    expect((await fetch(`${h.origin}/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: 'username=alice',
    })).status).toBe(415)

    expect((await fetch(`${h.origin}/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'alice', password: 'x'.repeat(5000) }),
    })).status).toBe(413)
  })

  it('supports login, unlimited parallel SQLite sessions across restart, instant revocation, logout, and brute-force lockout', async () => {
    const sharedRoot = await mkdtemp(join(tmpdir(), 'dsh-auth-restart-'))
    try {
      const h1 = await startHarness({ root: sharedRoot })
      const { CredentialsStore } = await import('../src/core.ts')
      const creds = new CredentialsStore(h1.authDir)
      await creds.upsertUser('alice', 'Str0ngPass!2026')
      await creds.upsertUser('bob', 'BobStr0ng!2026')

      // Brute-force lockout after 3 wrong attempts (configured rateLimitMaxFailures = 3).
      for (let i = 0; i < 3; i += 1) {
        const bad = await login(h1.origin, 'bob', 'WrongPassword!123')
        expect(bad.response.status).toBe(401)
        expect(bad.body.code).toBe('INVALID_CREDENTIALS')
      }
      const locked = await login(h1.origin, 'bob', 'BobStr0ng!2026')
      expect(locked.response.status).toBe(429)
      expect(locked.body.code).toBe('RATE_LIMITED')
      expect(Number(locked.response.headers.get('retry-after'))).toBeGreaterThan(0)

      // Successful login on clean harness (separate IP/user lockout cleared by fresh server instance).
      await h1.close()
      const h2 = await startHarness({ root: sharedRoot })

      // Mint 12 parallel sessions for alice (proving unlimited concurrent sessions).
      const parallelCookies: string[] = []
      const parallelIds: string[] = []
      for (let i = 0; i < 12; i += 1) {
        const res = await login(h2.origin, 'alice', 'Str0ngPass!2026', {
          'user-agent': `Mozilla/5.0 Chrome/130.0 Session-${String(i)}`,
        })
        expect(res.response.status).toBe(200)
        expect(res.body.status).toBe('authenticated')
        const setCookie = res.response.headers.getSetCookie().find(c => c.startsWith('dsh-session=')) ?? ''
        expect(setCookie).toContain('HttpOnly')
        expect(setCookie).toContain('SameSite=Lax')
        expect(setCookie).toContain('Path=/')
        parallelCookies.push(extractCookiePair(res.response))
        parallelIds.push((res.body.session as { id: string }).id)
      }

      // Raw session token must NEVER be stored in SQLite; only SHA-256 digest is persisted.
      const rawToken0 = parallelCookies[0]!.slice('dsh-session='.length)
      const db = new DatabaseSync(join(h2.authDir, 'sessions.sqlite'), { readOnly: true })
      const dbRows = db.prepare('SELECT token_hash, public_id FROM sessions').all() as { token_hash: string; public_id: string }[]
      db.close()
      expect(dbRows).toHaveLength(12)
      expect(dbRows.some(r => r.token_hash === rawToken0)).toBe(false)
      expect(dbRows.some(r => r.token_hash === hashSessionToken(rawToken0))).toBe(true)

      // All 12 parallel sessions remain active and can access protected HTTP + static + plugin + /api routes.
      for (const cookie of parallelCookies) {
        expect((await fetch(`${h2.origin}/api/ping`, { headers: { cookie } })).status).toBe(200)
      }
      expect((await fetch(`${h2.origin}/`, { headers: { cookie: parallelCookies[0]! } })).status).toBe(200)
      expect((await fetch(`${h2.origin}/app.js`, { headers: { cookie: parallelCookies[0]! } })).status).toBe(200)
      expect((await fetch(`${h2.origin}/plugins/demo/client.js`, { headers: { cookie: parallelCookies[0]! } })).status).toBe(200)
      // Authenticated request to deleted /connect returns 404 (not legacy 302).
      expect((await fetch(`${h2.origin}/connect?token=abc`, { headers: { cookie: parallelCookies[0]! }, redirect: 'manual' })).status).toBe(404)

      // Restart server cleanly: SQLite sessions survive restart!
      await h2.close()
      const h3 = await startHarness({ root: sharedRoot })
      const listAfterRestart = await fetch(`${h3.origin}/api/auth/sessions`, { headers: { cookie: parallelCookies[0]! } })
      expect(listAfterRestart.status).toBe(200)
      const listed = await listAfterRestart.json() as { sessions: { id: string; current: boolean }[] }
      expect(listed.sessions).toHaveLength(12)
      expect(listed.sessions[0]?.current).toBe(true)
      expect(listed.sessions[0]?.id).toBe(parallelIds[0])

      // Open live WebSockets on Session 0 and Session 1.
      const ws0 = await openMuxWebSocket(h3.origin, parallelCookies[0])
      const ws1 = await openMuxWebSocket(h3.origin, parallelCookies[1])
      expect(ws0.connected).toBe(true)
      expect(ws1.connected).toBe(true)
      if (!ws0.connected || !ws1.connected) throw new Error('expected connected sockets')

      // Terminate Session 1 specifically from Session 0 -> WebSocket 1 dies immediately, cookie 1 returns 401 immediately!
      const del1 = await fetch(`${h3.origin}/api/auth/sessions/${encodeURIComponent(parallelIds[1]!)}`, {
        method: 'DELETE',
        headers: { cookie: parallelCookies[0]! },
      })
      expect(del1.status).toBe(200)
      await ws1.closed
      expect((await fetch(`${h3.origin}/api/auth/me`, { headers: { cookie: parallelCookies[1]! } })).status).toBe(401)
      expect((await fetch(`${h3.origin}/app.js`, { headers: { cookie: parallelCookies[1]! } })).status).toBe(401)
      expect((await fetch(`${h3.origin}/api/ping`, { headers: { cookie: parallelCookies[1]! } })).status).toBe(401)
      expect(await openMuxWebSocket(h3.origin, parallelCookies[1])).toEqual({ connected: false, statusCode: 401 })

      // Session 0 remains alive.
      expect((await fetch(`${h3.origin}/api/auth/me`, { headers: { cookie: parallelCookies[0]! } })).status).toBe(200)

      // Cross-user isolation: bob cannot view or delete alice's session.
      const bobLogin = await login(h3.origin, 'bob', 'BobStr0ng!2026')
      expect(bobLogin.response.status).toBe(200)
      const bobDelAlice = await fetch(`${h3.origin}/api/auth/sessions/${encodeURIComponent(parallelIds[0]!)}`, {
        method: 'DELETE',
        headers: { cookie: bobLogin.cookie! },
      })
      expect(bobDelAlice.status).toBe(404)

      // Revoke all other sessions of alice (leaves only Session 0).
      const revokeOthers = await fetch(`${h3.origin}/api/auth/sessions/revoke-others`, {
        method: 'POST',
        headers: { cookie: parallelCookies[0]! },
      })
      expect(revokeOthers.status).toBe(200)
      expect((await revokeOthers.json() as { revokedCount: number }).revokedCount).toBe(10)
      expect((await fetch(`${h3.origin}/api/ping`, { headers: { cookie: parallelCookies[2]! } })).status).toBe(401)

      // Logout Session 0 -> clears cookie, closes WebSocket 0 immediately, old cookie immediately returns 401!
      const logoutRes = await fetch(`${h3.origin}/api/auth/logout`, {
        method: 'POST',
        headers: { cookie: parallelCookies[0]! },
      })
      expect(logoutRes.status).toBe(200)
      expect(logoutRes.headers.getSetCookie().some(c => c.includes('dsh-session=') && c.includes('Max-Age=0'))).toBe(true)
      await ws0.closed
      expect((await fetch(`${h3.origin}/api/auth/me`, { headers: { cookie: parallelCookies[0]! } })).status).toBe(401)
      expect((await fetch(`${h3.origin}/api/ping`, { headers: { cookie: parallelCookies[0]! } })).status).toBe(401)
      expect(await openMuxWebSocket(h3.origin, parallelCookies[0])).toEqual({ connected: false, statusCode: 401 })

      // Session fixation defense: logging in while sending an existing cookie revokes the old cookie immediately.
      const preLogin = await login(h3.origin, 'alice', 'Str0ngPass!2026')
      const rotated = await login(h3.origin, 'alice', 'Str0ngPass!2026', { cookie: preLogin.cookie! })
      expect(rotated.cookie).not.toBe(preLogin.cookie)
      expect((await fetch(`${h3.origin}/api/auth/me`, { headers: { cookie: preLogin.cookie! } })).status).toBe(401)
      expect((await fetch(`${h3.origin}/api/auth/me`, { headers: { cookie: rotated.cookie! } })).status).toBe(200)

      await h3.close()
    } finally {
      await rm(sharedRoot, { recursive: true, force: true })
    }
  })

  it('enforces TOTP 2FA enrollment, encrypted storage, anti-replay, one-time recovery codes, password rotation, and Secure cookie mode', async () => {
    const h = await startHarness()
    const { CredentialsStore } = await import('../src/core.ts')
    await new CredentialsStore(h.authDir).upsertUser('alice', 'Str0ngPass!2026')

    const s1 = await login(h.origin, 'alice', 'Str0ngPass!2026')
    const s2 = await login(h.origin, 'alice', 'Str0ngPass!2026')
    expect(s1.response.status).toBe(200)
    expect(s2.response.status).toBe(200)

    // 1. TOTP setup requires current password (returns 400 without terminating the active session).
    expect((await fetch(`${h.origin}/api/auth/totp/setup`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie: s1.cookie! },
      body: JSON.stringify({ currentPassword: 'WrongPassword!123' }),
    })).status).toBe(400)
    expect((await fetch(`${h.origin}/api/auth/me`, { headers: { cookie: s1.cookie! } })).status).toBe(200)

    const setupRes = await fetch(`${h.origin}/api/auth/totp/setup`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie: s1.cookie! },
      body: JSON.stringify({ currentPassword: 'Str0ngPass!2026' }),
    })
    expect(setupRes.status).toBe(200)
    const setup = await setupRes.json() as { secret: string; otpauthUri: string }
    expect(setup.otpauthUri).toContain('otpauth://totp/')

    const currentStep = Math.floor(Date.now() / (TOTP_PERIOD_SECONDS * 1000))
    const codeAtCurrent = computeTotpAtStep(setup.secret, currentStep)
    const confirmRes = await fetch(`${h.origin}/api/auth/totp/confirm`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie: s1.cookie! },
      body: JSON.stringify({ code: codeAtCurrent }),
    })
    expect(confirmRes.status).toBe(200)
    const confirmed = await confirmRes.json() as { enabled: true; recoveryCodes: string[] }
    expect(confirmed.enabled).toBe(true)
    expect(confirmed.recoveryCodes).toHaveLength(8)

    // Verify TOTP secret and recovery codes are NOT stored in plaintext on disk.
    const credDisk = await readFile(join(h.authDir, 'credentials.json'), 'utf8')
    expect(credDisk).not.toContain(setup.secret)
    expect(credDisk).toContain('"encryptedSecret": "v1:')
    expect(credDisk).not.toContain(confirmed.recoveryCodes[0]!)

    // 2. Password-only login now demands TOTP step-2 without minting a session cookie.
    const step1 = await login(h.origin, 'alice', 'Str0ngPass!2026')
    expect(step1.response.status).toBe(200)
    expect(step1.body.status).toBe('totp_required')
    expect(step1.cookie).toBeUndefined()
    const challengeToken = step1.body.challengeToken as string

    // 3. Replaying the exact same TOTP code used at confirmation is rejected (anti-replay)!
    const replay = await fetch(`${h.origin}/auth/login/totp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ challengeToken, code: codeAtCurrent }),
    })
    expect(replay.status).toBe(401)

    // 4. One-time recovery code succeeds once and is rejected on reuse!
    const recoveryOk = await fetch(`${h.origin}/auth/login/totp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ challengeToken, code: confirmed.recoveryCodes[0]! }),
    })
    expect(recoveryOk.status).toBe(200)
    const totpCookie = extractCookiePair(recoveryOk)
    expect((await fetch(`${h.origin}/api/auth/me`, { headers: { cookie: totpCookie } })).status).toBe(200)

    // Reuse same recovery code -> 401!
    const step1Again = await login(h.origin, 'alice', 'Str0ngPass!2026')
    const recoveryReuse = await fetch(`${h.origin}/auth/login/totp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ challengeToken: step1Again.body.challengeToken, code: confirmed.recoveryCodes[0]! }),
    })
    expect(recoveryReuse.status).toBe(401)

    // 5. Disable TOTP with current password + next recovery code.
    const disableRes = await fetch(`${h.origin}/api/auth/totp/disable`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie: s1.cookie! },
      body: JSON.stringify({ currentPassword: 'Str0ngPass!2026', code: confirmed.recoveryCodes[1]! }),
    })
    expect(disableRes.status).toBe(200)

    // 6. Password change auto-revokes sibling sessions (s2) while keeping s1.
    const pwRes = await fetch(`${h.origin}/api/auth/password`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie: s1.cookie! },
      body: JSON.stringify({ currentPassword: 'Str0ngPass!2026', newPassword: 'NewStr0ngPass!2027' }),
    })
    expect(pwRes.status).toBe(200)
    expect((await fetch(`${h.origin}/api/auth/me`, { headers: { cookie: s2.cookie! } })).status).toBe(401)
    expect((await fetch(`${h.origin}/api/auth/me`, { headers: { cookie: s1.cookie! } })).status).toBe(200)
    expect((await login(h.origin, 'alice', 'Str0ngPass!2026')).response.status).toBe(401)
    expect((await login(h.origin, 'alice', 'NewStr0ngPass!2027')).response.status).toBe(200)

    // 7. Secure cookie mode emits __Host-dsh-session + Secure and rejects plain dsh-session.
    const hSecure = await startHarness({ config: { secureCookie: 'always' } })
    await new CredentialsStore(hSecure.authDir).upsertUser('alice', 'Str0ngPass!2026')
    const secLogin = await login(hSecure.origin, 'alice', 'Str0ngPass!2026')
    const secSetCookie = secLogin.response.headers.getSetCookie().find(c => c.startsWith('__Host-dsh-session=')) ?? ''
    expect(secSetCookie).toContain('Secure')
    expect(secSetCookie).toContain('HttpOnly')
    expect(secSetCookie).toContain('Path=/')
    const plainAttempt = await fetch(`${hSecure.origin}/api/auth/me`, {
      headers: { cookie: secLogin.cookie!.replace('__Host-dsh-session=', 'dsh-session=') },
    })
    expect(plainAttempt.status).toBe(401)
    expect((await fetch(`${hSecure.origin}/api/auth/me`, { headers: { cookie: secLogin.cookie! } })).status).toBe(200)
  })
})
