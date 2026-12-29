/**
 * Cross-platform OS user service installer and controller for `dshd`.
 * Generates modern macOS LaunchAgent (`launchctl bootstrap gui/$(id -u)` / `bootout`)
 * and Linux `systemd --user` unit files using `publishOwnedFile(O_EXCL)` with
 * `sha256(profileDir)` profile isolation and ZERO embedded tokens or credentials.
 *
 * @module @deepseek-ai/dsh-dshd/service
 */

import { execFile } from 'node:child_process'
import { unlink } from 'node:fs/promises'
import { homedir, userInfo } from 'node:os'
import { join, resolve } from 'node:path'
import { promisify } from 'node:util'
import {
  DAEMON_GLIBC_MALLOC_ARENA_MAX,
  DAEMON_LOG_RETENTION_DAYS,
  type DaemonAutostartManager,
  type DaemonAutostartSpec,
} from '@deepseek-ai/dsh-daemon-protocol'
import {
  publishOwnedFile,
  resolveProfilePaths,
} from './storage.ts'

const execFileAsync = promisify(execFile)

/** Resolved service unit metadata for the current host OS and profile directory. */
export interface DaemonServiceDescriptor {
  /** Native autostart manager selected for this platform. */
  readonly manager: DaemonAutostartManager
  /** Isolated service identifier scoped by `sha256(profileDir)`. */
  readonly serviceLabel: string
  /** Absolute filesystem path to the generated plist or systemd unit file. */
  readonly unitFilePath: string
  /** Structured protocol autostart contract specification. */
  readonly spec: DaemonAutostartSpec
  /** Generated unit file text (strictly free of tokens and credentials). */
  readonly unitContent: string
}

/** Options controlling service unit rendering and OS registration. */
export interface DaemonServiceOptions {
  /** Profile directory isolated for this daemon instance. */
  readonly profileDir: string
  /** Executable command launching `dshd` (e.g. `~/.local/bin/dshd` or `node`). */
  readonly executablePath: string
  /** Extra arguments passed to `executablePath` before `run --profile-dir <dir>`. */
  readonly executableArgs?: readonly string[]
  /** Override target platform (primarily for deterministic rendering/tests). */
  readonly platform?: NodeJS.Platform
  /** Override home directory (primarily for isolated tests). */
  readonly homeDir?: string
  /** Enable Linux `loginctl enable-linger` on install when `true`. */
  readonly linger?: boolean
  /** When `true`, write unit file only without calling `launchctl` / `systemctl`. */
  readonly dryRun?: boolean
}

function xmlEscape(input: string): string {
  return input
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;')
}

/**
 * Render a macOS LaunchAgent `.plist` file for `launchctl bootstrap gui/$(id -u)`.
 * Strictly omits pairing tokens and credentials; stores only `DSH_DAEMON_HOME`.
 * @param label - LaunchAgent label (e.g. `me.dsh.dshd.<hash12>`).
 * @param programArguments - Full argv executed by `launchd`.
 * @param profileDir - Isolated profile directory passed via `DSH_DAEMON_HOME`.
 * @returns Valid XML property list string.
 */
export function renderLaunchAgentPlist(
  label: string,
  programArguments: readonly string[],
  profileDir: string,
): string {
  const argsXml = programArguments.map(arg => `    <string>${xmlEscape(arg)}</string>`).join('\n')
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    '<dict>',
    '  <key>Label</key>',
    `  <string>${xmlEscape(label)}</string>`,
    '  <key>ProgramArguments</key>',
    '  <array>',
    argsXml,
    '  </array>',
    '  <key>EnvironmentVariables</key>',
    '  <dict>',
    '    <key>DSH_DAEMON_HOME</key>',
    `    <string>${xmlEscape(profileDir)}</string>`,
    '  </dict>',
    '  <key>RunAtLoad</key>',
    '  <true/>',
    '  <key>KeepAlive</key>',
    '  <dict>',
    '    <key>SuccessfulExit</key>',
    '    <false/>',
    '  </dict>',
    '  <key>ThrottleInterval</key>',
    '  <integer>10</integer>',
    '  <key>StandardOutPath</key>',
    '  <string>/dev/null</string>',
    '  <key>StandardErrorPath</key>',
    '  <string>/dev/null</string>',
    '</dict>',
    '</plist>',
    '',
  ].join('\n')
}

function systemdQuote(arg: string): string {
  return `"${arg.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`
}

/**
 * Render a Linux `systemd --user` service unit with `MALLOC_ARENA_MAX=2` and zero embedded secrets.
 * @param description - Human-readable unit description.
 * @param programArguments - Full argv executed by `systemd`.
 * @param profileDir - Isolated profile directory passed via `DSH_DAEMON_HOME`.
 * @returns Systemd unit file text.
 */
export function renderSystemdUserUnit(
  description: string,
  programArguments: readonly string[],
  profileDir: string,
): string {
  const execStart = programArguments.map(systemdQuote).join(' ')
  return [
    '[Unit]',
    `Description=${description}`,
    'After=network-online.target',
    'Wants=network-online.target',
    '',
    '[Service]',
    'Type=simple',
    `ExecStart=${execStart}`,
    `Environment=DSH_DAEMON_HOME=${systemdQuote(profileDir)}`,
    `Environment=MALLOC_ARENA_MAX=${DAEMON_GLIBC_MALLOC_ARENA_MAX}`,
    'Restart=on-failure',
    'RestartSec=10',
    '',
    '[Install]',
    'WantedBy=default.target',
    '',
  ].join('\n')
}

/**
 * Build the complete {@link DaemonServiceDescriptor} for the requested platform and profile.
 * @param options - Profile directory, binary path, and optional platform/home overrides.
 * @returns Resolved {@link DaemonServiceDescriptor}.
 */
export function buildServiceDescriptor(options: DaemonServiceOptions): DaemonServiceDescriptor {
  const paths = resolveProfilePaths(options.profileDir)
  const platform = options.platform ?? process.platform
  const home = options.homeDir ?? homedir()
  const short12 = paths.isolationShortId.slice(0, 12)
  const execArgs = [
    resolve(options.executablePath),
    ...(options.executableArgs ?? []),
    'run',
    '--profile-dir',
    paths.profileDir,
  ]

  if (platform === 'darwin') {
    const label = `me.dsh.dshd.${short12}`
    const unitFilePath = join(home, 'Library', 'LaunchAgents', `${label}.plist`)
    const spec: DaemonAutostartSpec = {
      manager: 'launchctl_bootstrap_gui',
      publishStrategy: 'publish_owned_file_o_excl',
      profileIsolationHash: paths.isolationHash,
      glibcMallocArenaMax: DAEMON_GLIBC_MALLOC_ARENA_MAX,
      logRetentionDays: DAEMON_LOG_RETENTION_DAYS,
      embedPairingTokenInUnitFile: false,
    }
    return {
      manager: spec.manager,
      serviceLabel: label,
      unitFilePath,
      spec,
      unitContent: renderLaunchAgentPlist(label, execArgs, paths.profileDir),
    }
  }

  if (platform === 'linux') {
    const serviceLabel = `dshd-${short12}.service`
    const unitFilePath = join(home, '.config', 'systemd', 'user', serviceLabel)
    const spec: DaemonAutostartSpec = {
      manager: 'systemd_user',
      publishStrategy: 'publish_owned_file_o_excl',
      profileIsolationHash: paths.isolationHash,
      glibcMallocArenaMax: DAEMON_GLIBC_MALLOC_ARENA_MAX,
      logRetentionDays: DAEMON_LOG_RETENTION_DAYS,
      embedPairingTokenInUnitFile: false,
      ...(options.linger !== undefined ? { systemdLingerEnabled: options.linger } : {}),
    }
    return {
      manager: spec.manager,
      serviceLabel,
      unitFilePath,
      spec,
      unitContent: renderSystemdUserUnit(
        `DeepSeek Harness Daemon (${short12})`,
        execArgs,
        paths.profileDir,
      ),
    }
  }

  const label = `dshd-${short12}`
  const unitFilePath = join(paths.profileDir, `${label}.task.txt`)
  const spec: DaemonAutostartSpec = {
    manager: 'windows_scheduled_task',
    publishStrategy: 'publish_owned_file_o_excl',
    profileIsolationHash: paths.isolationHash,
    glibcMallocArenaMax: DAEMON_GLIBC_MALLOC_ARENA_MAX,
    logRetentionDays: DAEMON_LOG_RETENTION_DAYS,
    embedPairingTokenInUnitFile: false,
  }
  return {
    manager: spec.manager,
    serviceLabel: label,
    unitFilePath,
    spec,
    unitContent: `${execArgs.join(' ')}\n`,
  }
}

function currentGuiDomain(): string {
  const uid = typeof process.getuid === 'function' ? process.getuid() : 501
  return `gui/${uid}`
}

/**
 * Install and register the `dshd` user service using `publishOwnedFile(O_EXCL)` and
 * modern `launchctl bootstrap gui/$(id -u)` (macOS) or `systemctl --user` (Linux).
 * @param options - Service installation configuration.
 * @returns Installed {@link DaemonServiceDescriptor}.
 */
export async function installDaemonService(options: DaemonServiceOptions): Promise<DaemonServiceDescriptor> {
  const descriptor = buildServiceDescriptor(options)
  await publishOwnedFile(descriptor.unitFilePath, descriptor.unitContent, 0o600, {
    rejectOverwriteIfDifferent: true,
  })

  if (options.dryRun === true) {
    return descriptor
  }

  if (descriptor.manager === 'launchctl_bootstrap_gui') {
    const domain = currentGuiDomain()
    // Cleanly bootout any previous registration before bootstrapping the updated plist.
    await execFileAsync('launchctl', ['bootout', `${domain}/${descriptor.serviceLabel}`]).catch(() => undefined)
    await execFileAsync('launchctl', ['bootstrap', domain, descriptor.unitFilePath])
    return descriptor
  }

  if (descriptor.manager === 'systemd_user') {
    await execFileAsync('systemctl', ['--user', 'daemon-reload'])
    await execFileAsync('systemctl', ['--user', 'enable', '--now', descriptor.serviceLabel])
    if (options.linger === true) {
      await execFileAsync('loginctl', ['enable-linger', userInfo().username]).catch(() => undefined)
    }
    return descriptor
  }

  return descriptor
}

/**
 * Control an installed user service (`start`, `stop`, or `restart`).
 * Note: `restart` restarts `dshd-core` only; the detached `dshd-pty` process pool stays alive!
 * @param action - Control action (`start`, `stop`, or `restart`).
 * @param options - Service descriptor options.
 * @returns Descriptor acted upon.
 */
export async function controlDaemonService(
  action: 'start' | 'stop' | 'restart',
  options: DaemonServiceOptions,
): Promise<DaemonServiceDescriptor> {
  const descriptor = buildServiceDescriptor(options)
  if (options.dryRun === true) return descriptor

  if (descriptor.manager === 'launchctl_bootstrap_gui') {
    const domain = currentGuiDomain()
    const target = `${domain}/${descriptor.serviceLabel}`
    if (action === 'start') {
      await execFileAsync('launchctl', ['bootstrap', domain, descriptor.unitFilePath]).catch(() => undefined)
      await execFileAsync('launchctl', ['kickstart', target])
    } else if (action === 'stop') {
      await execFileAsync('launchctl', ['bootout', target]).catch(() => undefined)
    } else {
      await execFileAsync('launchctl', ['kickstart', '-k', target])
    }
    return descriptor
  }

  if (descriptor.manager === 'systemd_user') {
    await execFileAsync('systemctl', ['--user', action, descriptor.serviceLabel])
    return descriptor
  }

  return descriptor
}

/**
 * Unregister and remove the managed user service unit file.
 * @param options - Service descriptor options.
 * @returns Descriptor removed.
 */
export async function uninstallDaemonService(options: DaemonServiceOptions): Promise<DaemonServiceDescriptor> {
  const descriptor = buildServiceDescriptor(options)
  if (options.dryRun !== true) {
    if (descriptor.manager === 'launchctl_bootstrap_gui') {
      await execFileAsync('launchctl', ['bootout', `${currentGuiDomain()}/${descriptor.serviceLabel}`]).catch(() => undefined)
    } else if (descriptor.manager === 'systemd_user') {
      await execFileAsync('systemctl', ['--user', 'disable', '--now', descriptor.serviceLabel]).catch(() => undefined)
    }
  }
  await unlink(descriptor.unitFilePath).catch(() => undefined)
  return descriptor
}
