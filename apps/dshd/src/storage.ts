/**
 * Profile isolation, atomic owned-file publishing (`O_CREAT | O_EXCL | O_WRONLY`),
 * 7-day rotating secret-redacted logs, and `0600` daemon identity / Hub pin storage.
 *
 * @module @deepseek-ai/dsh-dshd/storage
 */

import { constants } from 'node:fs'
import {
  chmod,
  lstat,
  mkdir,
  open,
  readdir,
  readFile,
  rename,
  unlink,
} from 'node:fs/promises'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { randomBytes } from 'node:crypto'
import { brandString } from '@deepseek-ai/dsh-brand'
import {
  DAEMON_LOG_RETENTION_DAYS,
  ed25519PublicKeyHexToB64,
  generateEd25519KeyPair,
  generateX25519KeyPair,
  isValidHubId,
  isValidMachineId,
  isValidSha256Hex,
  sha256Hex,
  x25519PublicKeyHexToB64,
  type DirectTailscaleHint,
  type Ed25519PublicKeyB64,
  type HubId,
  type MachineId,
  type PairingRelayBootstrap,
  type Sha256Hex,
  type X25519PublicKeyB64,
} from '@deepseek-ai/dsh-daemon-protocol'

const FILE_MODE_PRIVATE = 0o600
const DIR_MODE_PRIVATE = 0o700
const LOG_FILE_RE = /^dshd-(\d{4}-\d{2}-\d{2})\.log$/u
const MS_PER_DAY = 86_400_000

const SECRET_REDACTION_PATTERNS: readonly RegExp[] = [
  /dsh_pair_v1_[A-Za-z0-9_.-]+/gu,
  /dshj_v1_[A-Za-z0-9_.-]+/gu,
  /dsh_ephemeral_v1_[A-Za-z0-9_.-]+/gu,
  /dsh_ak_v1_[A-Za-z0-9_.-]+/gu,
  /preimage\.v1\.[A-Za-z0-9_-]+/gu,
  /(?:"credentialSecret"\s*:\s*")[^"]+(")/gu,
  /(?:DSH_JOIN_TOKEN=)[^\s"']+/gu,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/gu,
]

/** Resolved canonical filesystem paths inside one isolated `dshd` profile directory. */
export interface DaemonProfilePaths {
  /** Normalized root directory for this daemon profile. */
  readonly profileDir: string
  /** Full 64-character SHA-256 hash of `profileDir`. */
  readonly isolationHash: Sha256Hex
  /** 16-character profile isolation prefix (`sha256(profileDir).slice(0, 16)`). */
  readonly isolationShortId: string
  /** Daemon Ed25519 + X25519 identity file (`0600`). */
  readonly identityPath: string
  /** Pinned Cloud Hub configuration and credential secret (`0600`). */
  readonly hubPinPath: string
  /** Directory storing daily rotating `dshd-YYYY-MM-DD.log` files (`0700`). */
  readonly logsDir: string
  /** Directory storing detached `dshd-pty` v10 socket and pid files (`0700`). */
  readonly ptyDir: string
  /** Detached `dshd-pty` v10 Unix domain socket (`0600`). */
  readonly ptySocketPath: string
  /** Detached `dshd-pty` PID metadata file (`0600`). */
  readonly ptyPidPath: string
  /** Local `dshd-core` Unix domain control and direct-attach socket (`0600`). */
  readonly controlSocketPath: string
  /** Active `dshd-core` PID metadata file (`0600`). */
  readonly daemonPidPath: string
  /** Directory holding bounded TTL spill files (`0700`). */
  readonly spillDir: string
  /** Directory holding verified immutable upgrade capsules (`0700`). */
  readonly capsulesDir: string
  /** Watchdog upgrade and supervisor state file (`0600`). */
  readonly watchdogStatePath: string
}

/** Options controlling {@link publishOwnedFile}. */
export interface PublishOwnedFileOptions {
  /** When `true`, abort if an existing regular target file has different byte contents. */
  readonly rejectOverwriteIfDifferent?: boolean
}

/** Persisted daemon cryptographic identity (`identity.json`, `0600`). */
export interface DaemonIdentityRecord {
  /** Record schema version. */
  readonly v: 1
  /** Stable machine identifier (`mch_<hex>`). */
  readonly machineId: MachineId
  /** Raw 32-byte Ed25519 public key (64 hex chars). */
  readonly ed25519PubHex: string
  /** Raw 32-byte Ed25519 public key (base64). */
  readonly ed25519PubB64: Ed25519PublicKeyB64
  /** PKCS#8 PEM-encoded Ed25519 private key. */
  readonly ed25519PrivateKeyPem: string
  /** Raw 32-byte static X25519 Noise public key (64 hex chars). */
  readonly noisePubHex: string
  /** Raw 32-byte static X25519 Noise public key (base64). */
  readonly noisePubB64: X25519PublicKeyB64
  /** PKCS#8 DER-encoded static X25519 private key (base64). */
  readonly noisePrivateKeyDerB64: string
  /** Creation timestamp in Unix milliseconds. */
  readonly createdAtMs: number
}

/** Persisted Cloud Hub trust pin and daemon auth record stored at mode `0600` in `hub-pin.json`. */
export interface HubPinRecord {
  /** Record schema version. */
  readonly v: 1
  /** Paired machine identifier (`mch_<hex>`). */
  readonly machineId: MachineId
  /** Authoritative Cloud Hub identifier (`hub_<id>`). */
  readonly hubId: HubId
  /** Authoritative Cloud Hub origin (`https://...`). */
  readonly hubUrl: string
  /** Pinned Hub Ed25519 verification public key (64 hex chars). */
  readonly hubEd25519PubHex: string
  /** Pinned Hub X25519 Noise static public key (64 hex chars). */
  readonly hubNoisePubHex: string
  /** Issued daemon credential secret (stored only at `0600`, never in argv/URL/unit files). */
  readonly credentialSecret: string
  /** Monotonic carrier connection epoch counter. */
  readonly carrierEpoch: number
  /** Pairing mode used to establish this pin. */
  readonly mode: 'persistent' | 'ephemeral' | 'headless_ci'
  /** Pairing timestamp in Unix milliseconds. */
  readonly pairedAtMs: number
  /** Optional user-friendly machine label. */
  readonly label?: string
  /** Machine tags announced to Cloud Hub. */
  readonly tags: readonly string[]
  /** Optional Tailnet direct bootstrap hint. */
  readonly directTailscaleHint?: DirectTailscaleHint
  /** Optional blind relay bootstrap parameters. */
  readonly relay?: PairingRelayBootstrap
  /** Optional monotonic destroy epoch for ephemeral cloud sandboxes. */
  readonly destroyEpoch?: number
  /** Whether Cloud Hub has revoked this pairing. */
  readonly revoked?: boolean
}

/** Structured JSONL log entry written by {@link RotatingLogger}. */
export interface DaemonLogEntry {
  /** ISO-8601 UTC timestamp. */
  readonly ts: string
  /** Severity level. */
  readonly level: 'debug' | 'info' | 'warn' | 'error'
  /** Subsystem component label (`core`, `pty`, `transport`, `watchdog`, `policy`, `rpc`). */
  readonly component: string
  /** Secret-redacted log message. */
  readonly message: string
  /** Optional structured metadata (secret-redacted). */
  readonly meta?: Readonly<Record<string, unknown>>
}

/**
 * Redact pairing tokens, credential secrets, and private keys from diagnostic text.
 * @param input - Raw string that may contain secret material.
 * @returns Sanitized string with sensitive tokens replaced by `[REDACTED]`.
 */
export function redactSecrets(input: string): string {
  let output = input
  for (const pattern of SECRET_REDACTION_PATTERNS) {
    output = output.replace(pattern, (match) => {
      if (match.includes('credentialSecret')) return '"credentialSecret":"[REDACTED]"'
      if (match.startsWith('DSH_JOIN_TOKEN=')) return 'DSH_JOIN_TOKEN=[REDACTED]'
      return '[REDACTED]'
    })
  }
  return output
}

/**
 * Resolve the base directory for `dshd` state (`$DSH_DAEMON_HOME` or `~/.dsh/daemon`).
 * @param overrideBaseDir - Optional explicit base directory path.
 * @returns Normalized absolute path to the base directory.
 */
export function resolveDefaultDaemonBaseDir(overrideBaseDir?: string): string {
  if (overrideBaseDir !== undefined && overrideBaseDir.trim().length > 0) {
    return resolve(overrideBaseDir)
  }
  const envHome = process.env['DSH_DAEMON_HOME']
  if (envHome !== undefined && envHome.trim().length > 0) {
    return resolve(envHome)
  }
  return join(homedir(), '.dsh', 'daemon')
}

/**
 * Resolve an isolated profile directory keyed by `sha256(normalizedDir).slice(0, 16)`
 * when `profileKey` is supplied so concurrent daemons and tests never collide.
 * @param baseDir - Optional explicit base directory (defaults to `$DSH_DAEMON_HOME` or `~/.dsh/daemon`).
 * @param profileKey - Optional directory or scope key to isolate via `sha256(normalized).slice(0, 16)`.
 * @returns Normalized absolute profile directory path.
 */
export function resolveProfileDir(baseDir?: string, profileKey?: string): string {
  const normalizedBase = resolveDefaultDaemonBaseDir(baseDir)
  if (profileKey === undefined || profileKey.trim().length === 0) {
    return normalizedBase
  }
  const normalizedKey = resolve(profileKey)
  const hash16 = sha256Hex(normalizedKey).slice(0, 16)
  return join(normalizedBase, 'profiles', hash16)
}

/**
 * Compute all canonical file and socket paths inside a daemon profile directory.
 * @param profileDir - Resolved profile directory path.
 * @returns Structured {@link DaemonProfilePaths}.
 */
export function resolveProfilePaths(profileDir: string): DaemonProfilePaths {
  const normalizedDir = resolve(profileDir)
  const isolationHash = sha256Hex(normalizedDir)
  const ptyDir = join(normalizedDir, 'pty')
  return {
    profileDir: normalizedDir,
    isolationHash,
    isolationShortId: isolationHash.slice(0, 16),
    identityPath: join(normalizedDir, 'identity.json'),
    hubPinPath: join(normalizedDir, 'hub-pin.json'),
    logsDir: join(normalizedDir, 'logs'),
    ptyDir,
    ptySocketPath: join(ptyDir, 'pty-v10.sock'),
    ptyPidPath: join(ptyDir, 'pty-v10.pid'),
    controlSocketPath: join(normalizedDir, 'dshd.sock'),
    daemonPidPath: join(normalizedDir, 'dshd.pid'),
    spillDir: join(normalizedDir, 'spill'),
    capsulesDir: join(normalizedDir, 'capsules'),
    watchdogStatePath: join(normalizedDir, 'watchdog-state.json'),
  }
}

/**
 * Create a directory recursively and harden its permissions (defaults to `0o700`).
 * @param dirPath - Target directory path.
 * @param mode - POSIX directory mode (defaults to `0o700`).
 * @returns Promise resolving once the directory exists with target permissions.
 */
export async function ensureSecureDir(dirPath: string, mode = DIR_MODE_PRIVATE): Promise<void> {
  await mkdir(dirPath, { recursive: true, mode })
  await chmod(dirPath, mode)
}

/**
 * Atomically publish a daemon-owned file using a sibling temporary file created with
 * `O_CREAT | O_EXCL | O_WRONLY`, hardened via `fchmod(mode)` + `fsync`, and renamed
 * into place while defending against symlink and TOCTOU races.
 * @param targetPath - Destination file path.
 * @param data - UTF-8 string or raw binary bytes to publish.
 * @param mode - POSIX file mode (defaults to `0o600`).
 * @param options - Optional overwrite protection controls.
 * @returns Promise resolving once the file is durably published.
 */
export async function publishOwnedFile(
  targetPath: string,
  data: Uint8Array | string,
  mode = FILE_MODE_PRIVATE,
  options: PublishOwnedFileOptions = {},
): Promise<void> {
  const absTarget = resolve(targetPath)
  const parentDir = dirname(absTarget)
  await mkdir(parentDir, { recursive: true })

  const payload = typeof data === 'string' ? Buffer.from(data, 'utf8') : Buffer.from(data)

  try {
    const existingStat = await lstat(absTarget)
    if (existingStat.isSymbolicLink()) {
      throw new Error(`Refusing to publish owned file over symbolic link: ${absTarget}`)
    }
    if (!existingStat.isFile()) {
      throw new Error(`Refusing to publish owned file over non-regular file: ${absTarget}`)
    }
    if (options.rejectOverwriteIfDifferent === true) {
      const existingBytes = await readFile(absTarget)
      if (!existingBytes.equals(payload)) {
        throw new Error(`Existing file differs from managed content and was preserved: ${absTarget}`)
      }
      await chmod(absTarget, mode)
      return
    }
  } catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw error
    }
  }

  const nonce = randomBytes(12).toString('hex')
  const tmpPath = `${absTarget}.tmp-${process.pid}-${nonce}`
  const flags = constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY
  let handle: Awaited<ReturnType<typeof open>> | undefined
  try {
    handle = await open(tmpPath, flags, mode)
    await handle.writeFile(payload)
    await handle.chmod(mode)
    await handle.sync()
    await handle.close()
    handle = undefined

    // Re-check destination immediately before atomic rename to guard against symlink swap.
    try {
      const destStat = await lstat(absTarget)
      if (destStat.isSymbolicLink() || !destStat.isFile()) {
        throw new Error(`Refusing atomic rename onto unsafe destination: ${absTarget}`)
      }
    } catch (statError: unknown) {
      if ((statError as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw statError
      }
    }

    await rename(tmpPath, absTarget)
  } catch (error: unknown) {
    if (handle !== undefined) {
      await handle.close().catch(() => undefined)
    }
    await unlink(tmpPath).catch(() => undefined)
    throw error
  }
}

/**
 * Format a UTC date stamp `YYYY-MM-DD` for daily rotating log filenames.
 * @param timestampMs - Unix timestamp in milliseconds.
 * @returns Date string formatted as `YYYY-MM-DD`.
 */
export function formatLogDate(timestampMs: number): string {
  return new Date(timestampMs).toISOString().slice(0, 10)
}

/**
 * Daily rotating JSONL logger writing under `<profileDir>/logs/dshd-YYYY-MM-DD.log`
 * with automatic 7-day retention pruning and secret redaction.
 */
export class RotatingLogger {
  readonly #logsDir: string
  readonly #retentionDays: number
  #lastPrunedDate: string | null = null
  #writeChain: Promise<void> = Promise.resolve()

  /**
   * Create a new rotating logger bound to a profile's logs directory.
   * @param logsDir - Directory path where `dshd-YYYY-MM-DD.log` files are stored.
   * @param retentionDays - Number of days of daily log files to retain (defaults to 7).
   */
  constructor(logsDir: string, retentionDays: number = DAEMON_LOG_RETENTION_DAYS) {
    this.#logsDir = resolve(logsDir)
    this.#retentionDays = Math.max(1, Math.floor(retentionDays))
  }

  /** Directory storing daily rotating log files. */
  get logsDir(): string {
    return this.#logsDir
  }

  /**
   * Append one structured, secret-redacted JSONL log entry and trigger daily pruning on date change.
   * @param level - Severity level.
   * @param component - Component name (`core`, `pty`, `transport`, `watchdog`, `policy`, `rpc`).
   * @param message - Diagnostic message.
   * @param meta - Optional structured metadata.
   * @param nowMs - Optional timestamp override for deterministic tests.
   * @returns Promise resolving when the log line has been flushed to disk.
   */
  log(
    level: DaemonLogEntry['level'],
    component: string,
    message: string,
    meta?: Readonly<Record<string, unknown>>,
    nowMs: number = Date.now(),
  ): Promise<void> {
    const dateStamp = formatLogDate(nowMs)
    const entry: DaemonLogEntry = {
      ts: new Date(nowMs).toISOString(),
      level,
      component,
      message: redactSecrets(message),
      ...(meta !== undefined ? { meta: redactRecord(meta) } : {}),
    }
    const line = `${JSON.stringify(entry)}\n`
    const filePath = join(this.#logsDir, `dshd-${dateStamp}.log`)

    const task = this.#writeChain.then(async () => {
      await ensureSecureDir(this.#logsDir, DIR_MODE_PRIVATE)
      const handle = await open(
        filePath,
        constants.O_CREAT | constants.O_APPEND | constants.O_WRONLY,
        FILE_MODE_PRIVATE,
      )
      try {
        await handle.writeFile(line, 'utf8')
        await handle.chmod(FILE_MODE_PRIVATE)
      } finally {
        await handle.close()
      }
      if (this.#lastPrunedDate !== dateStamp) {
        this.#lastPrunedDate = dateStamp
        await this.pruneOldLogs(nowMs)
      }
    })
    this.#writeChain = task.catch(() => undefined)
    return task
  }

  /**
   * Convenience wrapper for `info` level logging.
   * @param component - Subsystem component name.
   * @param message - Diagnostic message.
   * @param meta - Optional metadata.
   * @returns Promise resolving once written.
   */
  info(component: string, message: string, meta?: Readonly<Record<string, unknown>>): Promise<void> {
    return this.log('info', component, message, meta)
  }

  /**
   * Convenience wrapper for `warn` level logging.
   * @param component - Subsystem component name.
   * @param message - Diagnostic message.
   * @param meta - Optional metadata.
   * @returns Promise resolving once written.
   */
  warn(component: string, message: string, meta?: Readonly<Record<string, unknown>>): Promise<void> {
    return this.log('warn', component, message, meta)
  }

  /**
   * Convenience wrapper for `error` level logging.
   * @param component - Subsystem component name.
   * @param message - Diagnostic message.
   * @param meta - Optional metadata.
   * @returns Promise resolving once written.
   */
  error(component: string, message: string, meta?: Readonly<Record<string, unknown>>): Promise<void> {
    return this.log('error', component, message, meta)
  }

  /**
   * Remove `dshd-YYYY-MM-DD.log` files older than the configured retention window.
   * @param nowMs - Reference timestamp in Unix milliseconds.
   * @returns Number of expired log files pruned.
   */
  async pruneOldLogs(nowMs: number = Date.now()): Promise<number> {
    let entries: string[]
    try {
      entries = await readdir(this.#logsDir)
    } catch (error: unknown) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return 0
      throw error
    }
    const cutoffMs = nowMs - (this.#retentionDays * MS_PER_DAY)
    let removed = 0
    for (const name of entries) {
      const match = LOG_FILE_RE.exec(name)
      if (match === null) continue
      const dateStr = match[1]
      if (dateStr === undefined) continue
      const fileDateMs = Date.parse(`${dateStr}T23:59:59.999Z`)
      if (Number.isFinite(fileDateMs) && fileDateMs < cutoffMs) {
        await unlink(join(this.#logsDir, name)).catch(() => undefined)
        removed += 1
      }
    }
    return removed
  }

  /**
   * Read the most recent log lines across daily rotating files, optionally filtered by component.
   * @param options - Optional line count limit and component filter.
   * @returns Ordered array of most recent log lines (oldest to newest within the tail).
   */
  async readRecentLines(options: { readonly lines?: number; readonly component?: string } = {}): Promise<readonly string[]> {
    const limit = Math.max(1, options.lines ?? 100)
    let entries: string[]
    try {
      entries = await readdir(this.#logsDir)
    } catch (error: unknown) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return []
      throw error
    }
    const logFiles = entries.filter(name => LOG_FILE_RE.test(name)).sort()
    const collected: string[] = []
    for (let idx = logFiles.length - 1; idx >= 0 && collected.length < limit; idx -= 1) {
      const fileName = logFiles[idx]
      if (fileName === undefined) continue
      const content = await readFile(join(this.#logsDir, fileName), 'utf8').catch(() => '')
      const fileLines = content.split('\n').filter(line => line.trim().length > 0)
      for (let lineIdx = fileLines.length - 1; lineIdx >= 0 && collected.length < limit; lineIdx -= 1) {
        const rawLine = fileLines[lineIdx]
        if (rawLine === undefined) continue
        if (options.component !== undefined) {
          try {
            const parsed = JSON.parse(rawLine) as { readonly component?: unknown }
            if (parsed.component !== options.component) continue
          } catch (_parseErr) {
            continue
          }
        }
        collected.push(rawLine)
      }
    }
    collected.reverse()
    return collected
  }
}

function redactRecord(meta: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(meta)) {
    const lowerKey = key.toLowerCase()
    if (lowerKey.includes('secret') || lowerKey.includes('token') || lowerKey.includes('privatekey') || lowerKey.includes('password')) {
      out[key] = '[REDACTED]'
      continue
    }
    if (typeof value === 'string') {
      out[key] = redactSecrets(value)
    } else if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
      out[key] = redactRecord(value as Record<string, unknown>)
    } else {
      out[key] = value
    }
  }
  return out
}

/**
 * Mint a new random `MachineId` (`mch_<16 lowercase hex chars>`).
 * @returns Branded {@link MachineId}.
 */
export function generateMachineId(): MachineId {
  return brandString<MachineId>(`mch_${randomBytes(8).toString('hex')}`)
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function parseIdentityRecord(raw: unknown): DaemonIdentityRecord | null {
  if (!isPlainObject(raw)) return null
  if (raw['v'] !== 1) return null
  const machineId = raw['machineId']
  const ed25519PubHex = raw['ed25519PubHex']
  const ed25519PrivateKeyPem = raw['ed25519PrivateKeyPem']
  const noisePubHex = raw['noisePubHex']
  const noisePrivateKeyDerB64 = raw['noisePrivateKeyDerB64']
  const createdAtMs = raw['createdAtMs']
  if (
    typeof machineId !== 'string'
    || !isValidMachineId(machineId)
    || typeof ed25519PubHex !== 'string'
    || !isValidSha256Hex(ed25519PubHex)
    || typeof ed25519PrivateKeyPem !== 'string'
    || typeof noisePubHex !== 'string'
    || !isValidSha256Hex(noisePubHex)
    || typeof noisePrivateKeyDerB64 !== 'string'
    || typeof createdAtMs !== 'number'
  ) {
    return null
  }
  return {
    v: 1,
    machineId,
    ed25519PubHex,
    ed25519PubB64: ed25519PublicKeyHexToB64(ed25519PubHex),
    ed25519PrivateKeyPem,
    noisePubHex,
    noisePubB64: x25519PublicKeyHexToB64(noisePubHex),
    noisePrivateKeyDerB64,
    createdAtMs,
  }
}

/**
 * Load an existing `identity.json` (`0600`) from `profileDir`, or return `null` when absent.
 * @param profileDir - Profile directory path.
 * @returns Parsed {@link DaemonIdentityRecord} or `null` if not yet initialized.
 */
export async function loadIdentity(profileDir: string): Promise<DaemonIdentityRecord | null> {
  const paths = resolveProfilePaths(profileDir)
  try {
    const raw = await readFile(paths.identityPath, 'utf8')
    const parsed = parseIdentityRecord(JSON.parse(raw) as unknown)
    if (parsed === null) {
      throw new Error(`Corrupt daemon identity file: ${paths.identityPath}`)
    }
    return parsed
  } catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw error
  }
}

/**
 * Load an existing daemon identity or atomically generate and persist a fresh Ed25519 + X25519
 * identity (`identity.json`, `0600`) under `profileDir`.
 * @param profileDir - Profile directory path.
 * @param options - Optional preallocated `machineId` (used for ephemeral cloud sandboxes).
 * @returns Existing or newly generated {@link DaemonIdentityRecord}.
 */
export async function loadOrCreateIdentity(
  profileDir: string,
  options: { readonly preallocatedMachineId?: MachineId } = {},
): Promise<DaemonIdentityRecord> {
  const paths = resolveProfilePaths(profileDir)
  await ensureSecureDir(paths.profileDir, DIR_MODE_PRIVATE)
  const existing = await loadIdentity(paths.profileDir)
  if (existing !== null) {
    if (
      options.preallocatedMachineId !== undefined
      && existing.machineId !== options.preallocatedMachineId
    ) {
      const updated: DaemonIdentityRecord = {
        ...existing,
        machineId: options.preallocatedMachineId,
      }
      await publishOwnedFile(paths.identityPath, `${JSON.stringify(updated, null, 2)}\n`, FILE_MODE_PRIVATE)
      return updated
    }
    return existing
  }

  const ed = generateEd25519KeyPair()
  const noise = generateX25519KeyPair()
  const machineId = options.preallocatedMachineId ?? generateMachineId()
  const record: DaemonIdentityRecord = {
    v: 1,
    machineId,
    ed25519PubHex: ed.publicKeyHex,
    ed25519PubB64: ed25519PublicKeyHexToB64(ed.publicKeyHex),
    ed25519PrivateKeyPem: ed.privateKeyPem,
    noisePubHex: noise.publicKeyHex,
    noisePubB64: x25519PublicKeyHexToB64(noise.publicKeyHex),
    noisePrivateKeyDerB64: noise.privateKeyDer.toString('base64'),
    createdAtMs: Date.now(),
  }
  await publishOwnedFile(paths.identityPath, `${JSON.stringify(record, null, 2)}\n`, FILE_MODE_PRIVATE)
  return record
}

function parseHubPinRecord(raw: unknown): HubPinRecord | null {
  if (!isPlainObject(raw)) return null
  if (raw['v'] !== 1) return null
  const machineId = raw['machineId']
  const hubId = raw['hubId']
  const hubUrl = raw['hubUrl']
  const hubEd25519PubHex = raw['hubEd25519PubHex']
  const hubNoisePubHex = raw['hubNoisePubHex']
  const credentialSecret = raw['credentialSecret']
  const carrierEpoch = raw['carrierEpoch']
  const mode = raw['mode']
  const pairedAtMs = raw['pairedAtMs']
  const tags = raw['tags']

  if (
    typeof machineId !== 'string'
    || !isValidMachineId(machineId)
    || typeof hubId !== 'string'
    || !isValidHubId(hubId)
    || typeof hubUrl !== 'string'
    || typeof hubEd25519PubHex !== 'string'
    || !isValidSha256Hex(hubEd25519PubHex)
    || typeof hubNoisePubHex !== 'string'
    || !isValidSha256Hex(hubNoisePubHex)
    || typeof credentialSecret !== 'string'
    || credentialSecret.length === 0
    || typeof carrierEpoch !== 'number'
    || !Number.isSafeInteger(carrierEpoch)
    || carrierEpoch < 0
    || (mode !== 'persistent' && mode !== 'ephemeral' && mode !== 'headless_ci')
    || typeof pairedAtMs !== 'number'
    || !Array.isArray(tags)
    || !tags.every((entry: unknown) => typeof entry === 'string')
  ) {
    return null
  }

  const label = typeof raw['label'] === 'string' ? raw['label'] : undefined
  const destroyEpoch = typeof raw['destroyEpoch'] === 'number' ? raw['destroyEpoch'] : undefined
  const revoked = typeof raw['revoked'] === 'boolean' ? raw['revoked'] : undefined
  const directTailscaleHint = isPlainObject(raw['directTailscaleHint'])
    && typeof raw['directTailscaleHint']['tailscaleIp'] === 'string'
    && typeof raw['directTailscaleHint']['port'] === 'number'
    ? {
      tailscaleIp: raw['directTailscaleHint']['tailscaleIp'],
      port: raw['directTailscaleHint']['port'],
    }
    : undefined

  return {
    v: 1,
    machineId,
    hubId,
    hubUrl,
    hubEd25519PubHex,
    hubNoisePubHex,
    credentialSecret,
    carrierEpoch,
    mode,
    pairedAtMs,
    tags,
    ...(label !== undefined ? { label } : {}),
    ...(directTailscaleHint !== undefined ? { directTailscaleHint } : {}),
    ...(destroyEpoch !== undefined ? { destroyEpoch } : {}),
    ...(revoked !== undefined ? { revoked } : {}),
  }
}

/**
 * Load the pinned Cloud Hub record (`hub-pin.json`, `0600`) from `profileDir`.
 * @param profileDir - Profile directory path.
 * @returns Parsed {@link HubPinRecord}, or `null` if this daemon is not paired.
 */
export async function loadHubPin(profileDir: string): Promise<HubPinRecord | null> {
  const paths = resolveProfilePaths(profileDir)
  try {
    const raw = await readFile(paths.hubPinPath, 'utf8')
    const parsed = parseHubPinRecord(JSON.parse(raw) as unknown)
    if (parsed === null) {
      throw new Error(`Corrupt Hub pin file: ${paths.hubPinPath}`)
    }
    return parsed
  } catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw error
  }
}

/**
 * Atomically persist the pinned Cloud Hub configuration (`hub-pin.json`, `0600`).
 * @param profileDir - Profile directory path.
 * @param pin - Verified Hub pin configuration.
 * @returns Promise resolving once durably written.
 */
export async function saveHubPin(profileDir: string, pin: HubPinRecord): Promise<void> {
  const paths = resolveProfilePaths(profileDir)
  await ensureSecureDir(paths.profileDir, DIR_MODE_PRIVATE)
  await publishOwnedFile(paths.hubPinPath, `${JSON.stringify(pin, null, 2)}\n`, FILE_MODE_PRIVATE)
}

/**
 * Remove local pairing state (`hub-pin.json` and optionally `identity.json`) without touching workspaces.
 * @param profileDir - Profile directory path.
 * @param options - Whether to also purge `identity.json`.
 * @returns Promise resolving once requested files are removed.
 */
export async function purgePairingFiles(
  profileDir: string,
  options: { readonly purgeIdentity?: boolean } = {},
): Promise<void> {
  const paths = resolveProfilePaths(profileDir)
  await unlink(paths.hubPinPath).catch((err: unknown) => {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
  })
  if (options.purgeIdentity === true) {
    await unlink(paths.identityPath).catch((err: unknown) => {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
    })
  }
}
