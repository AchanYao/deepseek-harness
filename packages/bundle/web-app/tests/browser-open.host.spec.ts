/** WebApp browser startup reaches the clean login root URL through a real Loader composition. */
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, dirname, isAbsolute, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { Context } from '@deepseek-ai/cordis'
import Include from '@deepseek-ai/cordis-plugin-include'
import Loader from '@deepseek-ai/cordis-plugin-loader'
import LocalCredentials from '@deepseek-ai/dsh-credentials-local'
import * as Connection from '@deepseek-ai/dsh-client-connection'
import { auditStartupEntries } from '@deepseek-ai/dsh-app-boot'
import WebServer, { type WebEntryUrl } from '@deepseek-ai/dsh-host-webserver'
import * as FrontendStatic from '@deepseek-ai/dsh-host-frontend-static'
import * as SessionAuth from '@deepseek-ai/dsh-host-authentication-session'
import { CredentialsStore } from '@deepseek-ai/dsh-host-authentication-session/core'
import { expect, it, onTestFinished, vi } from 'vitest'
import * as WebApp from '../src/index.ts'

it('opens its clean non-tokenized URL and renders the authenticated page only after login', async () => {
  const root = await mkdtemp(join(tmpdir(), 'dsh-session-browser-open-'))
  const authDir = join(root, 'auth')
  const ctx = new Context()
  const originalOpen = WebApp.internals.openBrowser
  const originalResolve = WebApp.internals.resolveDistIndex
  onTestFinished(async () => {
    await ctx.fiber.dispose()
    WebApp.internals.openBrowser = originalOpen
    WebApp.internals.resolveDistIndex = originalResolve
    vi.unstubAllEnvs()
    if (!isAbsolute(root) || dirname(root) !== resolve(tmpdir()) || !basename(root).startsWith('dsh-session-browser-open-')) {
      throw new Error(`refusing unexpected fixture cleanup path: ${root}`)
    }
    await rm(root, { recursive: true, force: true })
  })
  vi.stubEnv('SSH_CONNECTION', '')
  vi.stubEnv('SSH_TTY', '')
  const store = new CredentialsStore(authDir)
  await store.upsertUser('admin', 'Str0ngPass!2026')
  const dist = join(root, 'dist')
  await mkdir(dist)
  const index = join(dist, 'index.html')
  await writeFile(index, '<!doctype html><head></head><body>session-startup-ready</body>')
  const opened = Promise.withResolvers<{ url: string; unauthStatus: number; html: string; peerAccepted: boolean }>()
  WebApp.internals.openBrowser = async (url) => {
    try {
      const unauth = await fetch(url)
      const login = await fetch(new URL('/auth/login', url), {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username: 'admin', password: 'Str0ngPass!2026' }),
      })
      expect(login.status).toBe(200)
      const cookie = login.headers.get('set-cookie')?.split(';', 1)[0]
      if (cookie === undefined) throw new Error('Session login did not issue a browser Cookie')
      const page = await fetch(url, { headers: { cookie } })
      expect(page.status).toBe(200)
      const html = await page.text()
      const result = ctx.connection.authentication.authenticate({
        headers: { host: new URL(url).host, cookie },
      })
      opened.resolve({ url, unauthStatus: unauth.status, html, peerAccepted: 'peer' in result })
    } catch (error) { opened.reject(error) }
  }
  WebApp.internals.resolveDistIndex = () => index
  const rows = [
    { name: 'webserver', config: { host: '127.0.0.1', port: 0 } },
    { name: 'credentials', config: { path: join(root, 'credentials.yaml'), watch: false } },
    { name: 'connection' },
    { name: 'session-auth', config: { dataDir: authDir } },
    { name: 'web-app', config: { printUrl: false } },
  ]
  const config = join(root, 'cordis.yml')
  await writeFile(config, rows.map(row => `- ${JSON.stringify({ ...row, name: `cordis:${row.name}` })}`).join('\n') + '\n')
  ctx.baseUrl = pathToFileURL(root).href + '/'
  await ctx.plugin(Loader)
  Object.assign(ctx.loader.builtins, {
    include: Include, webserver: WebServer, credentials: LocalCredentials,
    connection: Connection, 'session-auth': SessionAuth, frontend: FrontendStatic,
    'web-app': WebApp,
  })
  await ctx.loader.create({ name: 'cordis:include', config: { path: pathToFileURL(config).href } })
  await ctx.loader.await()
  await auditStartupEntries(ctx[Context.root], 'browser-open fixture', () => {})
  const entries: WebEntryUrl[] = []
  ctx.emit(ctx.webServer, 'webserver/entry-url', ctx.webServer.getOrigin(), entries)
  expect(entries).toHaveLength(1)
  const result = await opened.promise
  const url = new URL(result.url)
  expect(url.origin).toBe(ctx.webServer.getOrigin())
  expect(url.pathname).toBe('/')
  expect(url.searchParams.has('token')).toBe(false)
  expect(result.unauthStatus).toBe(401)
  expect(result.html).toContain('session-startup-ready')
  expect(result.peerAccepted).toBe(true)
})
