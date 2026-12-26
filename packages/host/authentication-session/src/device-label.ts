/**
 * Sanitized browser and operating system summary extracted from User-Agent headers.
 * @module @deepseek-ai/dsh-host-authentication-session/device-label
 */

const MAX_UA_LENGTH = 256

/**
 * Strip control characters and clamp User-Agent text before persisting.
 * @param raw - Untrusted User-Agent header value.
 * @returns Bounded single-line User-Agent string.
 */
export function sanitizeUserAgent(raw: string | undefined): string {
  if (typeof raw !== 'string') return ''
  return raw.replace(/[\u0000-\u001f\u007f]/gu, ' ').trim().slice(0, MAX_UA_LENGTH)
}

/**
 * Derive a concise human-readable browser and OS label for session management display.
 * @param raw - Raw or sanitized User-Agent string.
 * @returns Concise label such as "Chrome · macOS" or "Unknown client".
 */
export function deriveDeviceLabel(raw: string | undefined): string {
  const ua = sanitizeUserAgent(raw)
  if (ua.length === 0) return 'Unknown client'

  let browser = 'Browser'
  if (/Edg\//u.test(ua)) browser = 'Edge'
  else if (/OPR\/|Opera/u.test(ua)) browser = 'Opera'
  else if (/Firefox\//u.test(ua)) browser = 'Firefox'
  else if (/Chrome\//u.test(ua) && !/Chromium\//u.test(ua)) browser = 'Chrome'
  else if (/Safari\//u.test(ua) && !/Chrome\//u.test(ua)) browser = 'Safari'
  else if (/curl\//iu.test(ua)) browser = 'curl'
  else if (/node|undici/iu.test(ua)) browser = 'Node.js'

  let os = ''
  if (/iPhone|iPad|iPod/u.test(ua)) os = 'iOS'
  else if (/Android/u.test(ua)) os = 'Android'
  else if (/Mac OS X|Macintosh/u.test(ua)) os = 'macOS'
  else if (/Windows NT/u.test(ua)) os = 'Windows'
  else if (/Linux/u.test(ua)) os = 'Linux'

  return os.length > 0 ? `${browser} · ${os}` : browser
}
