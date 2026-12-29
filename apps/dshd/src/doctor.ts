/**
 * Diagnostics engine for `dshd doctor` / `dsh daemon doctor`.
 * Checks profile permissions (`0700`/`0600`), identity & hub-pin integrity,
 * `dshd-pty` socket liveness, Hub TLS/WSS reachability, Tailscale `100.64.0.0/10`
 * interface status, system clock skew, and 7-day log rotation health.
 *
 * @module @deepseek-ai/dsh-dshd/doctor
 */

import { readdir, stat } from 'node:fs/promises'
import { join } from 'node:path'
import {
  DAEMON_LOG_RETENTION_DAYS,
  ed25519PublicKeyFromHex,
  isValidHubId,
  isValidMachineId,
  isValidSha256Hex,
  x25519PublicKeyFromHex,
  type DaemonDoctorCheck,
  type DaemonDoctorReport,
} from '@deepseek-ai/dsh-daemon-protocol'
import { detectTailscaleInterfaces } from './connector.ts'
import { PtyClient } from './pty-client.ts'
import {
  loadHubPin,
  loadIdentity,
  resolveProfilePaths,
} from './storage.ts'

/** Options controlling {@link runDaemonDoctor}. */
export interface RunDaemonDoctorOptions {
  /** Target daemon profile directory to inspect. */
  readonly profileDir: string
  /** Whether to run an outbound HTTPS/TLS reachability + clock-skew check against `hubUrl` (defaults to `true`). */
  readonly checkNetwork?: boolean
  /** Timeout in milliseconds for the optional Hub HTTP reachability probe (defaults to 4000ms). */
  readonly networkTimeoutMs?: number
}

function hasUnsafeGroupOrWorldPerms(mode: number): boolean {
  return (mode & 0o077) !== 0
}

/**
 * Execute all diagnostic checks for a `dshd` profile and return a structured {@link DaemonDoctorReport}.
 * @param options - Profile directory and optional network probe settings.
 * @returns Structured {@link DaemonDoctorReport}.
 */
export async function runDaemonDoctor(options: RunDaemonDoctorOptions): Promise<DaemonDoctorReport> {
  const checkedAtMs = Date.now()
  const paths = resolveProfilePaths(options.profileDir)
  const checks: DaemonDoctorCheck[] = []

  // 1. Profile directory and secret file permissions (0700 / 0600)
  try {
    const dirStat = await stat(paths.profileDir)
    if (hasUnsafeGroupOrWorldPerms(dirStat.mode)) {
      checks.push({
        id: 'profile.permissions',
        status: 'fail',
        message: `Profile directory ${paths.profileDir} has overly permissive mode 0${(dirStat.mode & 0o777).toString(8)}.`,
        remediation: `chmod 700 "${paths.profileDir}"`,
      })
    } else {
      checks.push({
        id: 'profile.permissions',
        status: 'ok',
        message: `Profile directory permissions hardened (0${(dirStat.mode & 0o777).toString(8)}).`,
      })
    }
  } catch (_err) {
    checks.push({
      id: 'profile.permissions',
      status: 'warn',
      message: `Profile directory ${paths.profileDir} does not exist yet.`,
      remediation: 'Run `dsh daemon join --stdin-token` or `dsh daemon install` to initialize.',
    })
  }

  for (const [checkId, filePath] of [
    ['identity.permissions', paths.identityPath],
    ['hub_pin.permissions', paths.hubPinPath],
  ] as const) {
    try {
      const fStat = await stat(filePath)
      if (hasUnsafeGroupOrWorldPerms(fStat.mode)) {
        checks.push({
          id: checkId,
          status: 'fail',
          message: `Sensitive state file ${filePath} has unsafe mode 0${(fStat.mode & 0o777).toString(8)} (expected 0600).`,
          remediation: `chmod 600 "${filePath}"`,
        })
      } else {
        checks.push({
          id: checkId,
          status: 'ok',
          message: `${filePath} mode is 0${(fStat.mode & 0o777).toString(8)}.`,
        })
      }
    } catch (_err) {
      // Missing files are reported in integrity checks below.
    }
  }

  // 2. Identity integrity
  try {
    const identity = await loadIdentity(paths.profileDir)
    if (identity === null) {
      checks.push({
        id: 'identity.integrity',
        status: 'warn',
        message: 'Daemon identity (identity.json) has not been generated yet.',
        remediation: 'Run `dsh daemon join --stdin-token` to generate keys and pair.',
      })
    } else {
      ed25519PublicKeyFromHex(identity.ed25519PubHex)
      x25519PublicKeyFromHex(identity.noisePubHex)
      const rawMachineId: string = identity.machineId
      if (!isValidMachineId(rawMachineId)) {
        throw new Error(`Invalid machineId: ${rawMachineId}`)
      }
      checks.push({
        id: 'identity.integrity',
        status: 'ok',
        message: `Identity verified (machineId=${identity.machineId}, ed25519=${identity.ed25519PubHex.slice(0, 12)}...).`,
      })
    }
  } catch (error: unknown) {
    checks.push({
      id: 'identity.integrity',
      status: 'fail',
      message: `Identity verification failed: ${error instanceof Error ? error.message : String(error)}`,
      remediation: 'Run `dsh daemon unpair --purge-state` and re-pair cleanly.',
    })
  }

  // 3. Hub pin integrity
  let hubUrlToProbe: string | undefined
  try {
    const pin = await loadHubPin(paths.profileDir)
    if (pin === null) {
      checks.push({
        id: 'hub_pin.integrity',
        status: 'warn',
        message: 'Daemon is not paired (hub-pin.json missing).',
        remediation: 'Pair with `dsh daemon join --stdin-token`.',
      })
    } else {
      if (!isValidHubId(pin.hubId) || !isValidSha256Hex(pin.hubEd25519PubHex) || !isValidSha256Hex(pin.hubNoisePubHex)) {
        throw new Error('Pinned Hub metadata contains invalid identifiers or public keys.')
      }
      ed25519PublicKeyFromHex(pin.hubEd25519PubHex)
      x25519PublicKeyFromHex(pin.hubNoisePubHex)
      hubUrlToProbe = pin.hubUrl
      if (pin.revoked === true) {
        checks.push({
          id: 'hub_pin.integrity',
          status: 'fail',
          message: `Machine pairing to ${pin.hubUrl} (${pin.hubId}) has been revoked.`,
          remediation: 'Run `dsh daemon unpair` and re-pair with a fresh token.',
        })
      } else {
        checks.push({
          id: 'hub_pin.integrity',
          status: 'ok',
          message: `Hub pin verified (${pin.hubId} @ ${pin.hubUrl}, epoch=${pin.carrierEpoch}).`,
        })
      }
    }
  } catch (error: unknown) {
    checks.push({
      id: 'hub_pin.integrity',
      status: 'fail',
      message: `Hub pin validation failed: ${error instanceof Error ? error.message : String(error)}`,
    })
  }

  // 4. Detached dshd-pty v10 socket liveness & permissions
  const ptyClient = new PtyClient({ profileDir: paths.profileDir, autoSpawn: false })
  try {
    const sockStat = await stat(paths.ptySocketPath)
    const ping = await ptyClient.ping()
    if (hasUnsafeGroupOrWorldPerms(sockStat.mode)) {
      checks.push({
        id: 'pty.socket',
        status: 'fail',
        message: `dshd-pty socket is alive (pid=${ping.pid}) but has unsafe mode 0${(sockStat.mode & 0o777).toString(8)}.`,
        remediation: `chmod 600 "${paths.ptySocketPath}"`,
      })
    } else {
      checks.push({
        id: 'pty.socket',
        status: 'ok',
        message: `dshd-pty v${ping.protocolVersion} alive (pid=${ping.pid}, activeSessions=${ping.sessions}).`,
      })
    }
  } catch (_err) {
    checks.push({
      id: 'pty.socket',
      status: 'warn',
      message: 'Detached dshd-pty v10 host is not currently running (auto-spawns on first PTY session).',
    })
  } finally {
    ptyClient.close()
  }

  // 5. Tailscale 100.64.0.0/10 interface status
  const tsInterfaces = detectTailscaleInterfaces()
  if (tsInterfaces.length > 0) {
    checks.push({
      id: 'network.tailscale',
      status: 'ok',
      message: `Tailscale detected: ${tsInterfaces.map(item => `${item.interfaceName}=${item.address}`).join(', ')}.`,
    })
  } else {
    checks.push({
      id: 'network.tailscale',
      status: 'warn',
      message: 'No Tailscale 100.64.0.0/10 interface detected (will use Cloud WSS or relay).',
    })
  }

  // 6. Hub TLS/WSS reachability & clock skew check
  let clockSkewChecked = false
  if (options.checkNetwork !== false && hubUrlToProbe !== undefined) {
    const controller = new AbortController()
    const timeout = setTimeout(() => {
      controller.abort()
    }, options.networkTimeoutMs ?? 4_000)
    timeout.unref()
    const startedAt = Date.now()
    try {
      const response = await fetch(hubUrlToProbe, {
        method: 'HEAD',
        signal: controller.signal,
      })
      const rttMs = Date.now() - startedAt
      checks.push({
        id: 'hub.reachability',
        status: 'ok',
        message: `Hub origin ${hubUrlToProbe} reachable (HTTP ${response.status}, ${rttMs}ms).`,
      })
      const dateHeader = response.headers.get('date')
      if (dateHeader !== null) {
        const remoteMs = Date.parse(dateHeader)
        if (Number.isFinite(remoteMs)) {
          clockSkewChecked = true
          const skewMs = Math.abs(Date.now() - remoteMs)
          if (skewMs > 30_000) {
            checks.push({
              id: 'system.clock',
              status: 'fail',
              message: `System clock skew against Hub is ${Math.round(skewMs / 1000)}s (>30s threatens policy/token expiry checks).`,
              remediation: 'Synchronize host clock with NTP (`timedatectl` / `sntp`).',
            })
          } else {
            checks.push({
              id: 'system.clock',
              status: 'ok',
              message: `Host clock aligned with Hub within ${Math.round(skewMs / 1000)}s.`,
            })
          }
        }
      }
    } catch (error: unknown) {
      checks.push({
        id: 'hub.reachability',
        status: 'warn',
        message: `Hub origin ${hubUrlToProbe} unreachable: ${error instanceof Error ? error.message : String(error)}`,
      })
    } finally {
      clearTimeout(timeout)
    }
  }

  if (!clockSkewChecked) {
    const year = new Date(checkedAtMs).getUTCFullYear()
    checks.push({
      id: 'system.clock',
      status: year >= 2024 ? 'ok' : 'fail',
      message: `Local system clock reports ${new Date(checkedAtMs).toISOString()}.`,
    })
  }

  // 7. 7-day rotating log directory health
  try {
    const files = await readdir(paths.logsDir)
    const logFiles = files.filter(name => /^dshd-\d{4}-\d{2}-\d{2}\.log$/u.test(name))
    const staleThresholdMs = checkedAtMs - ((DAEMON_LOG_RETENTION_DAYS + 1) * 86_400_000)
    let staleCount = 0
    for (const name of logFiles) {
      const fStat = await stat(join(paths.logsDir, name)).catch(() => null)
      if (fStat !== null && fStat.mtimeMs < staleThresholdMs) {
        staleCount += 1
      }
    }
    if (staleCount > 0) {
      checks.push({
        id: 'logs.rotation',
        status: 'warn',
        message: `Found ${staleCount} log file(s) older than ${DAEMON_LOG_RETENTION_DAYS} days under ${paths.logsDir}.`,
      })
    } else {
      checks.push({
        id: 'logs.rotation',
        status: 'ok',
        message: `Rotating logs healthy (${logFiles.length} file(s), ${DAEMON_LOG_RETENTION_DAYS}-day retention).`,
      })
    }
  } catch (_err) {
    checks.push({
      id: 'logs.rotation',
      status: 'ok',
      message: `Log directory ${paths.logsDir} will be created on first daemon start (${DAEMON_LOG_RETENTION_DAYS}-day retention).`,
    })
  }

  let overall: DaemonDoctorReport['overall'] = 'ok'
  for (const check of checks) {
    if (check.status === 'fail') {
      overall = 'fail'
      break
    }
    if (check.status === 'warn') {
      overall = 'warn'
    }
  }

  return {
    overall,
    checkedAtMs,
    checks,
  }
}
