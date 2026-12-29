/**
 * Desktop Hub connection configuration supporting both default local mode and
 * thin Cloud Hub URL mode (`DSH_CLOUD_HUB_URL` or saved `desktop/cloud-hub.json`).
 *
 * Local Desktop mode remains the default when no Cloud Hub URL is configured so
 * existing Desktop behavior and tests stay 100% intact.
 *
 * @module @deepseek-ai/dsh-desktop/cloud-hub-config
 */

import { mkdir, readFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { writeFileAtomic } from '@deepseek-ai/dsh-atomic-write'

/** Environment variable activating Thin Cloud Hub URL mode on startup. */
export const CLOUD_HUB_URL_ENV = 'DSH_CLOUD_HUB_URL' as const

/** Saved Desktop Hub mode configuration. */
export interface DesktopHubConfig {
  /** `'local'` runs the bundled local Desktop Host; `'cloud-hub'` points Desktop at a remote 24x7 Cloud Hub URL. */
  readonly mode: 'local' | 'cloud-hub'
  /** Normalized Cloud Hub base URL when `mode === 'cloud-hub'`. */
  readonly hubUrl?: string
}

/** Resolved Desktop Hub mode together with its configuration source. */
export interface ResolvedDesktopHubConfig extends DesktopHubConfig {
  /** Where the active mode originated (`env`, `file`, or `default`). */
  readonly source: 'env' | 'file' | 'default'
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]'])

/**
 * Validate and normalize a Cloud Hub base URL.
 * Requires `https://` for remote hosts (`http://` is allowed strictly for local loopback development),
 * strips credentials check, and normalizes trailing slashes.
 *
 * @param rawUrl - Candidate Cloud Hub URL string.
 * @returns Normalized base URL string, or `undefined` if invalid or disallowed.
 */
export function normalizeCloudHubUrl(rawUrl: unknown): string | undefined {
  if (typeof rawUrl !== 'string') return undefined
  const trimmed = rawUrl.trim()
  if (trimmed.length === 0) return undefined
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch (_err) {
    return undefined
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) return undefined
  const isHttps = parsed.protocol === 'https:'
  const isLoopbackHttp = parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())
  if (!isHttps && !isLoopbackHttp) return undefined
  // Preserve origin and clean non-empty path prefix without query/hash.
  const pathname = parsed.pathname.replace(/\/+$/u, '')
  return pathname.length > 0 ? `${parsed.origin}${pathname}` : parsed.origin
}

/**
 * Compute the file path storing saved Desktop Hub configuration under Electron `userData`.
 * @param userData - Electron `app.getPath('userData')` directory.
 * @returns Absolute path to `desktop/cloud-hub.json`.
 */
export function desktopHubConfigPath(userData: string): string {
  return join(userData, 'desktop', 'cloud-hub.json')
}

/**
 * Read saved Desktop Hub configuration from `userData/desktop/cloud-hub.json` without creating files.
 * @param userData - Electron `userData` directory.
 * @returns Validated {@link DesktopHubConfig}, or `undefined` when absent or invalid.
 */
export async function readDesktopHubConfig(userData: string): Promise<DesktopHubConfig | undefined> {
  const path = desktopHubConfigPath(userData)
  let raw: string
  try {
    raw = await readFile(path, 'utf8')
  } catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined
    return undefined
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch (_err) {
    return undefined
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return undefined
  const record = parsed as Record<string, unknown>
  if (record.mode === 'local') {
    const optionalUrl = normalizeCloudHubUrl(record.hubUrl)
    return optionalUrl === undefined ? { mode: 'local' } : { mode: 'local', hubUrl: optionalUrl }
  }
  if (record.mode === 'cloud-hub') {
    const hubUrl = normalizeCloudHubUrl(record.hubUrl)
    if (hubUrl === undefined) return undefined
    return { mode: 'cloud-hub', hubUrl }
  }
  return undefined
}

/**
 * Validate and atomically persist Desktop Hub mode configuration under `userData/desktop/cloud-hub.json`.
 * @param userData - Electron `userData` directory.
 * @param config - Desired `{ mode: 'local' | 'cloud-hub', hubUrl?: string }` configuration.
 * @returns Persisted normalized {@link DesktopHubConfig}.
 */
export async function writeDesktopHubConfig(
  userData: string,
  config: DesktopHubConfig,
): Promise<DesktopHubConfig> {
  const mode: string = config.mode
  if (mode !== 'local' && mode !== 'cloud-hub') {
    throw new Error('Invalid desktop hub mode; expected "local" or "cloud-hub".')
  }
  const normalizedUrl = config.hubUrl === undefined ? undefined : normalizeCloudHubUrl(config.hubUrl)
  if (config.mode === 'cloud-hub' && normalizedUrl === undefined) {
    throw new Error('A valid https:// Cloud Hub URL (or loopback http:// URL) is required for cloud-hub mode.')
  }
  if (config.hubUrl !== undefined && config.hubUrl.trim().length > 0 && normalizedUrl === undefined) {
    throw new Error('Invalid Cloud Hub URL; expected https:// origin or loopback http:// origin.')
  }
  const persisted: DesktopHubConfig = normalizedUrl === undefined
    ? { mode: config.mode }
    : { mode: config.mode, hubUrl: normalizedUrl }
  const targetPath = desktopHubConfigPath(userData)
  await mkdir(dirname(targetPath), { recursive: true })
  await writeFileAtomic(targetPath, `${JSON.stringify({ version: 1, ...persisted }, null, 2)}\n`, { mode: 0o600 })
  return persisted
}

/**
 * Resolve effective Desktop Hub mode:
 * 1. Valid `DSH_CLOUD_HUB_URL` environment variable (`source: 'env'`).
 * 2. Saved `userData/desktop/cloud-hub.json` (`source: 'file'`).
 * 3. Default local Desktop Host mode (`{ mode: 'local', source: 'default' }`).
 *
 * @param userData - Electron `userData` directory.
 * @param env - Process environment (defaults to `process.env`).
 * @returns Effective {@link ResolvedDesktopHubConfig}.
 */
export async function resolveDesktopHubConfig(
  userData: string,
  env: NodeJS.ProcessEnv = process.env,
): Promise<ResolvedDesktopHubConfig> {
  const envUrl = normalizeCloudHubUrl(env[CLOUD_HUB_URL_ENV])
  if (envUrl !== undefined) {
    return { mode: 'cloud-hub', hubUrl: envUrl, source: 'env' }
  }
  const saved = await readDesktopHubConfig(userData)
  if (saved !== undefined) {
    return { ...saved, source: 'file' }
  }
  return { mode: 'local', source: 'default' }
}

/**
 * Check whether a renderer URL belongs strictly to the configured active Cloud Hub origin.
 * @param candidateUrl - Renderer frame URL to test.
 * @param config - Active Desktop Hub configuration.
 * @returns `true` only in `'cloud-hub'` mode when `candidateUrl` matches the configured origin exactly.
 */
export function isCloudHubOrigin(candidateUrl: string, config: DesktopHubConfig): boolean {
  if (config.mode !== 'cloud-hub' || config.hubUrl === undefined) return false
  try {
    return new URL(candidateUrl).origin === new URL(config.hubUrl).origin
  } catch (_err) {
    return false
  }
}
