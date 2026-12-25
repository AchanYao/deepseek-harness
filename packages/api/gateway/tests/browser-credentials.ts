import { randomBytes } from 'node:crypto'
import type { Context } from '@deepseek-ai/cordis'

const browserCookies = new WeakMap<Context, string>()

/** Provide an in-memory credential-record owner for a mounted Connection plugin. */
export function provideBrowserCredentials(ctx: Context): void {
  const records = new Map<unknown, unknown>()
  ctx.provide('credentials', {
    async modifyRecord(
      key: unknown,
      mutate: (current: unknown) => Promise<unknown>,
    ): Promise<unknown> {
      const current = records.get(key)
      const next = await mutate(current)
      if (next !== undefined) records.set(key, next)
      return next ?? current
    },
  } as never)
}

/**
 * Register a test-only session cookie authenticator on the Host and return its Cookie header.
 * @param ctx - Host root with Connection mounted.
 * @returns the `cookie` header value, cached per root.
 */
export async function browserCookie(ctx: Context): Promise<string> {
  const existing = browserCookies.get(ctx)
  if (existing !== undefined) return existing
  const token = randomBytes(24).toString('base64url')
  const cookie = `dsh-session=${token}`
  const peer = ctx.connection.createPeer({ principal: { kind: 'owner' } })
  ctx.connection.authentication.register({
    authenticate(request) {
      const raw = request.headers instanceof Headers ? request.headers.get('cookie') : request.headers.cookie
      if (typeof raw !== 'string') return undefined
      return raw.split(';').map(part => part.trim()).includes(cookie) ? peer : undefined
    },
  })
  browserCookies.set(ctx, cookie)
  ctx.effect(() => () => { browserCookies.delete(ctx) })
  return cookie
}
