/**
 * Local `dshd` daemon health and direct-attach readiness probe for the Desktop shell.
 * Inspects `<daemonHome>/{dshd.pid,dshd.sock,pty/pty-v10.sock,hub-pin.json}` without
 * ever reading or returning credential secrets, and performs an optional bounded IPC
 * `status` query over the `0600` Unix socket.
 *
 * @module @deepseek-ai/dsh-desktop/local-dshd-status
 */

import { readFile } from 'node:fs/promises'
import { createConnection } from 'node:net'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import {
  encodeLengthPrefixed,
  LengthPrefixedFrameDecoder,
  verifyLocalSocketPermissions,
} from './direct-attach-worker.ts'

/** Health snapshot of the local `dshd` daemon exposed to the Desktop shell over IPC. */
export interface LocalDshdStatus {
  /** Whether a local `dshd` socket exists and is reachable or PID is alive. */
  readonly available: boolean
  /** Whether `dshd-core` answered status IPC or its recorded PID is running. */
  readonly running: boolean
  /** Whether local 0ms direct-attach is ready (`running && socketSecure && paired && !revoked`). */
  readonly directAttachReady: boolean
  /** Resolved local daemon profile directory. */
  readonly profileDir: string
  /** Local `dshd-core` Unix domain socket path (`dshd.sock`). */
  readonly socketPath: string
  /** Detached `dshd-pty` v10 Unix domain socket path (`pty/pty-v10.sock`). */
  readonly ptySocketPath: string
  /** Whether `dshd.sock` passed strict `0600` owner-only socket permission checks. */
  readonly socketSecure: boolean
  /** Active `dshd-core` PID, or `null` when unavailable. */
  readonly pid: number | null
  /** Local daemon machine identifier (`mch_...`), or `null` if unpaired/unknown. */
  readonly machineId: string | null
  /** Whether the local daemon has an active Hub pin. */
  readonly paired: boolean
  /** Whether the local daemon pairing has been revoked. */
  readonly revoked: boolean
  /** Paired Cloud Hub URL, or `null` when unpaired. */
  readonly hubUrl: string | null
  /** Reported `dshd` version string, or `null` when unavailable. */
  readonly version: string | null
  /** Currently active RPC count reported by `dshd-core`. */
  readonly activeRpcs: number
  /** Currently active background job count reported by `dshd-core`. */
  readonly activeJobs: number
  /** Optional non-fatal diagnostic message if probing encountered an issue. */
  readonly error?: string
}

/** Options configuring {@link probeLocalDshdStatus}. */
export interface ProbeLocalDshdStatusOptions {
  /** Explicit daemon profile directory override (defaults to `$DSH_DAEMON_HOME` or `~/.dsh/daemon`). */
  readonly profileDir?: string
  /** Bounded IPC status query timeout in milliseconds (defaults to `800`). */
  readonly ipcTimeoutMs?: number
}

/**
 * Resolve the local `dshd` profile directory (`$DSH_DAEMON_HOME` or `~/.dsh/daemon`).
 * @param overrideDir - Optional explicit profile directory path.
 * @returns Normalized absolute profile directory path.
 */
export function resolveLocalDshdProfileDir(overrideDir?: string): string {
  if (overrideDir !== undefined && overrideDir.trim().length > 0) {
    return resolve(overrideDir)
  }
  const envHome = process.env['DSH_DAEMON_HOME']
  if (envHome !== undefined && envHome.trim().length > 0) {
    return resolve(envHome)
  }
  return join(homedir(), '.dsh', 'daemon')
}

function isPidAlive(pid: number): boolean {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (error: unknown) {
    // EPERM indicates the process exists under another privilege context.
    return (error as NodeJS.ErrnoException).code === 'EPERM'
  }
}

async function readJsonObject(path: string): Promise<Record<string, unknown> | undefined> {
  try {
    const raw = await readFile(path, 'utf8')
    const parsed: unknown = JSON.parse(raw)
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>
    }
    return undefined
  } catch (_err) {
    return undefined
  }
}

async function queryLocalSocketStatus(
  socketPath: string,
  timeoutMs: number,
): Promise<Record<string, unknown> | null> {
  return new Promise<Record<string, unknown> | null>((resolvePromise) => {
    const sock = createConnection(socketPath)
    const decoder = new LengthPrefixedFrameDecoder()
    let settled = false
    const finish = (value: Record<string, unknown> | null): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      sock.destroy()
      resolvePromise(value)
    }
    const timer = setTimeout(() => { finish(null) }, timeoutMs)
    timer.unref()

    sock.once('error', () => { finish(null) })
    sock.once('connect', () => {
      const req = { id: `desktop_status_${String(Date.now())}`, op: 'status' }
      sock.write(encodeLengthPrefixed(Buffer.from(JSON.stringify(req), 'utf8')))
    })
    sock.on('data', (chunk: Buffer) => {
      let frames: Uint8Array[]
      try {
        frames = decoder.push(chunk)
      } catch (_err) {
        finish(null)
        return
      }
      const first = frames[0]
      if (first === undefined) return
      try {
        const parsed = JSON.parse(Buffer.from(first).toString('utf8')) as {
          readonly ok?: boolean
          readonly result?: unknown
        }
        if (parsed.ok === true && typeof parsed.result === 'object' && parsed.result !== null && !Array.isArray(parsed.result)) {
          finish(parsed.result as Record<string, unknown>)
          return
        }
        finish(null)
      } catch (_err) {
        finish(null)
      }
    })
  })
}

/**
 * Probe local `dshd` daemon health, PID liveness, `0600` socket security, and direct-attach readiness.
 * Never exposes daemon private keys or `credentialSecret`.
 * @param options - Optional daemon profile directory and IPC timeout overrides.
 * @returns Structured {@link LocalDshdStatus}.
 */
export async function probeLocalDshdStatus(
  options: ProbeLocalDshdStatusOptions = {},
): Promise<LocalDshdStatus> {
  const profileDir = resolveLocalDshdProfileDir(options.profileDir)
  const socketPath = join(profileDir, 'dshd.sock')
  const ptySocketPath = join(profileDir, 'pty', 'pty-v10.sock')
  const pidPath = join(profileDir, 'dshd.pid')
  const hubPinPath = join(profileDir, 'hub-pin.json')

  const [permCheck, pidDoc, hubPinDoc] = await Promise.all([
    verifyLocalSocketPermissions(socketPath),
    readJsonObject(pidPath),
    readJsonObject(hubPinPath),
  ])

  const pidFromFile = typeof pidDoc?.pid === 'number' && Number.isSafeInteger(pidDoc.pid) ? pidDoc.pid : null
  const pidAlive = pidFromFile !== null && isPidAlive(pidFromFile)
  const socketSecure = permCheck.ok

  let liveStatus: Record<string, unknown> | null = null
  if (socketSecure) {
    liveStatus = await queryLocalSocketStatus(socketPath, options.ipcTimeoutMs ?? 800)
  }

  const running = liveStatus !== null || pidAlive
  const pid = typeof liveStatus?.pid === 'number' ? liveStatus.pid : (pidAlive ? pidFromFile : null)
  const machineId = typeof liveStatus?.machineId === 'string'
    ? liveStatus.machineId
    : typeof hubPinDoc?.machineId === 'string'
      ? hubPinDoc.machineId
      : typeof pidDoc?.machineId === 'string'
        ? pidDoc.machineId
        : null
  const paired = typeof liveStatus?.paired === 'boolean' ? liveStatus.paired : hubPinDoc !== undefined
  const revoked = typeof liveStatus?.revoked === 'boolean' ? liveStatus.revoked : hubPinDoc?.revoked === true
  const hubUrl = typeof liveStatus?.hubUrl === 'string'
    ? liveStatus.hubUrl
    : typeof hubPinDoc?.hubUrl === 'string'
      ? hubPinDoc.hubUrl
      : null
  const version = typeof liveStatus?.version === 'string'
    ? liveStatus.version
    : typeof pidDoc?.version === 'string'
      ? pidDoc.version
      : null
  const activeRpcs = typeof liveStatus?.activeRpcs === 'number' ? liveStatus.activeRpcs : 0
  const activeJobs = typeof liveStatus?.activeJobs === 'number' ? liveStatus.activeJobs : 0

  const directAttachReady = running && socketSecure && paired && !revoked
  const error = !permCheck.ok && permCheck.code !== 'ENOENT' ? permCheck.message : undefined

  return {
    available: running || socketSecure,
    running,
    directAttachReady,
    profileDir,
    socketPath,
    ptySocketPath,
    socketSecure,
    pid,
    machineId,
    paired,
    revoked,
    hubUrl,
    version,
    activeRpcs,
    activeJobs,
    ...(error === undefined ? {} : { error }),
  }
}
