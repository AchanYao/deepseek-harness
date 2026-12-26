/**
 * Hardened session cookie parsing, serialization, and legacy cookie eviction.
 * @module @deepseek-ai/dsh-host-authentication-session/cookies
 */

/** Cookie name used when serving over HTTPS (__Host- prevents subdomain cookie tossing). */
export const SECURE_SESSION_COOKIE_NAME = '__Host-dsh-session'
/** Cookie name used when serving over plain HTTP (e.g. local loopback or private LAN). */
export const PLAIN_SESSION_COOKIE_NAME = 'dsh-session'

const SESSION_TOKEN_PATTERN = /^[A-Za-z0-9_-]{32,128}$/u
const LEGACY_COOKIE_PREFIXES = ['dsh-auth-', 'dsh-remote-']

/**
 * Return the active session cookie name for the transport security posture.
 * @param secure - Whether cookies carry the Secure attribute.
 * @returns Cookie name bound to the transport posture.
 */
export function sessionCookieName(secure: boolean): string {
  return secure ? SECURE_SESSION_COOKIE_NAME : PLAIN_SESSION_COOKIE_NAME
}

/**
 * Parse a Cookie header into raw name-value pairs.
 * @param headerValue - Raw HTTP Cookie header string.
 * @returns Ordered array of [name, value] pairs.
 */
export function parseCookiePairs(headerValue: string | undefined): [string, string][] {
  if (typeof headerValue !== 'string' || headerValue.length === 0) return []
  const pairs: [string, string][] = []
  for (const segment of headerValue.split(';')) {
    const at = segment.indexOf('=')
    if (at === -1) continue
    const name = segment.slice(0, at).trim()
    const value = segment.slice(at + 1).trim()
    if (name.length > 0) pairs.push([name, value])
  }
  return pairs
}

/**
 * Extract the active session token from a Cookie header without accepting legacy cookie names.
 * @param headerValue - Raw HTTP Cookie header.
 * @param secure - Whether cookies require the Secure attribute.
 * @returns Syntactically valid opaque session token, or undefined when absent or malformed.
 */
export function readSessionTokenFromCookie(headerValue: string | undefined, secure: boolean): string | undefined {
  const expectedName = sessionCookieName(secure)
  const pairs = parseCookiePairs(headerValue)
  const match = pairs.find(([name]) => name === expectedName)
  if (match === undefined) return undefined
  const value = match[1]
  return SESSION_TOKEN_PATTERN.test(value) ? value : undefined
}

/**
 * Build a Set-Cookie header value issuing a new session cookie.
 * @param token - Opaque 256-bit base64url session token.
 * @param options - Transport security flag and absolute max age in seconds.
 * @returns Serialized Set-Cookie header value.
 */
export function buildSessionSetCookie(
  token: string,
  options: { readonly secure: boolean; readonly maxAgeSeconds: number },
): string {
  const name = sessionCookieName(options.secure)
  const maxAge = Math.max(0, Math.floor(options.maxAgeSeconds))
  const expires = new Date(Date.now() + maxAge * 1000).toUTCString()
  const parts = [
    `${name}=${token}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${String(maxAge)}`,
    `Expires=${expires}`,
  ]
  if (options.secure) parts.push('Secure')
  return parts.join('; ')
}

/**
 * Build Set-Cookie headers expiring the active session cookie and any legacy cookies sent by the client.
 * @param rawCookieHeader - Incoming Cookie header to scan for obsolete cookies.
 * @param secure - Whether the current transport uses Secure cookies.
 * @returns One or more Set-Cookie directives clearing current and legacy auth cookies.
 */
export function buildClearSessionCookies(rawCookieHeader: string | undefined, secure: boolean): string[] {
  const names = new Set<string>([sessionCookieName(secure)])
  for (const [name] of parseCookiePairs(rawCookieHeader)) {
    if (LEGACY_COOKIE_PREFIXES.some(prefix => name.startsWith(prefix))) {
      names.add(name)
    }
  }
  const cookies: string[] = []
  for (const name of names) {
    const parts = [
      `${name}=`,
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      'Max-Age=0',
      'Expires=Thu, 01 Jan 1970 00:00:00 GMT',
    ]
    if (secure || name.startsWith('__Host-')) parts.push('Secure')
    cookies.push(parts.join('; '))
  }
  return cookies
}
