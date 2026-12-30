/**
 * Programmatic and CLI command dispatcher for standalone `dshd`.
 * Supports: `run`, `pty-host`, `watchdog`, `join --stdin-token`, `status`, `doctor`,
 * `unpair`, `upgrade`, `install`, `start`, `stop`, `restart`, `logs`, and `attach`.
 *
 * @module @deepseek-ai/dsh-dshd/cli
 */

import { readFile } from 'node:fs/promises'
import { createInterface } from 'node:readline/promises'
import { stderr, stdin, stdout } from 'node:process'
import { fileURLToPath } from 'node:url'
import {
  EPHEMERAL_TOKEN_ALIAS_PREFIX,
  PAIRING_TOKEN_ENV_VAR,
  PAIRING_TOKEN_PREFIXES,
  type DaemonCapsuleManifest,
} from '@deepseek-ai/dsh-daemon-protocol'
import { detectTailscaleInterfaces, DSHD_VERSION } from './connector.ts'
import { DaemonCore, performDaemonJoin, queryLocalDaemonIpc } from './daemon.ts'
import { runDaemonDoctor } from './doctor.ts'
import { PtyClient } from './pty-client.ts'
import { runPtyHostCli } from './pty-host.ts'
import {
  controlDaemonService,
  installDaemonService,
  uninstallDaemonService,
} from './service.ts'
import {
  loadHubPin,
  loadIdentity,
  purgePairingFiles,
  resolveProfileDir,
  resolveProfilePaths,
  RotatingLogger,
} from './storage.ts'
import { DaemonWatchdog, verifyCapsuleManifestAndArtifact } from './watchdog.ts'

const RAW_SECRET_PREFIXES: readonly string[] = [
  PAIRING_TOKEN_PREFIXES.PERSISTENT,
  PAIRING_TOKEN_PREFIXES.EPHEMERAL_JOIN,
  PAIRING_TOKEN_PREFIXES.HEADLESS_API_KEY,
  EPHEMERAL_TOKEN_ALIAS_PREFIX,
]

function containsRawSecretTokenArg(args: readonly string[]): boolean {
  for (const arg of args) {
    for (const prefix of RAW_SECRET_PREFIXES) {
      if (arg.startsWith(prefix) || arg.includes(`=${prefix}`)) return true
    }
    if (arg === '--token' || arg.startsWith('--token=')) return true
  }
  return false
}

function printUsage(): void {
  stdout.write([
    `dshd ${DSHD_VERSION} - DeepSeek Harness standalone daemon`,
    '',
    'Usage: dshd <command> [options]',
    '',
    'Commands:',
    '  run                Run dshd-core in the foreground (supports DSH_JOIN_TOKEN ephemeral boot)',
    '  pty-host           Run the detached dshd-pty v10 process pool host',
    '  watchdog           Run the fixed watchdog supervisor managing dshd-core restarts & upgrades',
    '  join               Pair with Cloud Hub via --stdin-token or DSH_JOIN_TOKEN (zero argv leak)',
    '  status             Show pairing state, Hub pin, transport RTT, and active PTY/job counts',
    '  doctor             Verify permissions, identity, Hub pin, PTY socket, Tailscale, clock, logs',
    '  unpair             Remove local Hub pin (and optionally identity with --purge-state)',
    '  upgrade            Verify a signed capsule manifest + artifact (no silent downgrade)',
    '  install            Install user service (launchctl bootstrap gui/$(id -u) / systemd --user)',
    '  start|stop|restart Control the installed user service (restart preserves detached PTYs)',
    '  logs               Display recent rotating JSONL daemon logs',
    '  attach <ptyId>     Attach directly to a local detached dshd-pty v10 session',
    '',
    'Common Options:',
    '  --profile-dir <dir>, --data-dir <dir>  Isolated daemon profile directory',
    '  --json                                 Emit machine-readable JSON output',
    '  -h, --help                             Show this help text',
    '',
  ].join('\n'))
}

async function readTokenFromStdin(): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of stdin) {
    if (typeof chunk === 'string') chunks.push(Buffer.from(chunk, 'utf8'))
    else if (Buffer.isBuffer(chunk)) chunks.push(chunk)
  }
  return Buffer.concat(chunks).toString('utf8').trim()
}

function getFlagValue(args: readonly string[], names: readonly string[]): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] ?? ''
    for (const name of names) {
      if (arg === name && args[i + 1] !== undefined) {
        return args[i + 1]
      }
      if (arg.startsWith(`${name}=`)) {
        return arg.slice(name.length + 1)
      }
    }
  }
  return undefined
}

function hasFlag(args: readonly string[], names: readonly string[]): boolean {
  return args.some(arg => names.includes(arg))
}

function extractLoaderExecArgv(execArgv: readonly string[]): string[] {
  const out: string[] = []
  for (let i = 0; i < execArgv.length; i += 1) {
    const arg = execArgv[i] ?? ''
    if (arg === '--import' || arg === '--loader' || arg === '--conditions' || arg === '-C') {
      const next = execArgv[i + 1]
      if (next !== undefined) {
        out.push(arg, next)
        i += 1
      }
    } else if (
      arg.startsWith('--import=')
      || arg.startsWith('--loader=')
      || arg.startsWith('--conditions=')
      || arg.startsWith('--experimental-')
    ) {
      out.push(arg)
    }
  }
  return out
}

function resolveSelfExecSpec(): { readonly executablePath: string; readonly executableArgs: readonly string[] } {
  const selfPath = fileURLToPath(import.meta.url)
  const binPath = selfPath.replace(/cli\.(ts|js)$/u, 'bin.$1')
  const isTs = binPath.endsWith('.ts')
  const loaderArgs = isTs ? extractLoaderExecArgv(process.execArgv) : []
  if (isTs && !loaderArgs.some(arg => arg.includes('tsx'))) {
    loaderArgs.push('--import', 'tsx/esm')
  }
  return {
    executablePath: process.execPath,
    executableArgs: isTs ? [...loaderArgs, binPath] : [binPath],
  }
}

/**
 * Execute the `dshd` CLI with the given argument vector.
 * @param argv - Command arguments after the binary path.
 * @returns Process exit code (`0` on success, non-zero on failure).
 */
export async function runDshdCli(argv: readonly string[]): Promise<number> {
  const cmd = argv[0]
  if (cmd === undefined || cmd === '-h' || cmd === '--help') {
    printUsage()
    return 0
  }
  if (cmd === '-V' || cmd === '--version') {
    stdout.write(`${DSHD_VERSION}\n`)
    return 0
  }

  const rest = argv.slice(1)
  if (hasFlag(rest, ['-h', '--help'])) {
    printUsage()
    return 0
  }

  const profileOverride = getFlagValue(rest, ['--profile-dir', '--data-dir'])
  const profileDir = resolveProfileDir(profileOverride)
  const jsonOutput = hasFlag(rest, ['--json'])
  const allowLoopback = hasFlag(rest, ['--allow-loopback'])

  try {
    switch (cmd) {
      case 'pty-host': {
        await runPtyHostCli(['--profile-dir', profileDir])
        return 0
      }

      case 'run': {
        const workspaceRoot = getFlagValue(rest, ['--workspace-root'])
        const localOnly = hasFlag(rest, ['--local-only'])
        const core = new DaemonCore({
          profileDir,
          ...(workspaceRoot !== undefined ? { defaultWorkspaceRoot: workspaceRoot } : {}),
          originOptions: { allowLoopback, allowTailscale: true, allowPrivateLan: true },
          localOnly,
        })
        await core.start()
        stdout.write(`dshd ${DSHD_VERSION} running (profile=${profileDir})\n`)

        await new Promise<void>((resolveExit) => {
          const shutdown = (): void => {
            void core.stop('signal_stop').finally(() => {
              resolveExit()
            })
          }
          process.once('SIGTERM', shutdown)
          process.once('SIGINT', shutdown)
        })
        return 0
      }

      case 'watchdog': {
        const self = resolveSelfExecSpec()
        const watchdog = new DaemonWatchdog({
          profileDir,
          initialVersion: DSHD_VERSION,
          workerCommand: {
            command: self.executablePath,
            args: [...self.executableArgs, 'run', '--profile-dir', profileDir],
          },
          probeDrainStatus: async () => {
            const info = await queryLocalDaemonIpc(profileDir, { op: 'drain_info' }).catch(() => null)
            return {
              activeTurns: typeof info?.['activeTurns'] === 'number' ? info['activeTurns'] : 0,
              activeJobs: typeof info?.['activeJobs'] === 'number' ? info['activeJobs'] : 0,
            }
          },
          logger: new RotatingLogger(resolveProfilePaths(profileDir).logsDir),
        })
        await watchdog.start()
        stdout.write(`dshd watchdog supervising worker pid=${watchdog.workerPid ?? 'pending'}\n`)

        await new Promise<void>((resolveExit) => {
          const shutdown = (): void => {
            void watchdog.stop().finally(() => {
              resolveExit()
            })
          }
          process.once('SIGTERM', shutdown)
          process.once('SIGINT', shutdown)
        })
        return 0
      }

      case 'join': {
        if (containsRawSecretTokenArg(rest)) {
          stderr.write(
            'error: refusing raw pairing token on command-line arguments to prevent shell history / ps argv leaks.\n'
            + 'Pass the token via stdin (`dsh daemon join --stdin-token`) or the ephemeral `DSH_JOIN_TOKEN` env var.\n',
          )
          return 2
        }

        const useStdin = hasFlag(rest, ['--stdin-token'])
        const envToken = process.env[PAIRING_TOKEN_ENV_VAR]
        let rawToken = ''

        if (useStdin) {
          rawToken = await readTokenFromStdin()
        } else if (envToken !== undefined && envToken.trim().length > 0) {
          rawToken = envToken.trim()
          Reflect.deleteProperty(process.env, PAIRING_TOKEN_ENV_VAR)
        } else {
          stderr.write(
            'error: provide a pairing token via `--stdin-token` (stdin pipe) or `DSH_JOIN_TOKEN` environment variable.\n',
          )
          return 2
        }

        const label = getFlagValue(rest, ['--name'])
        const tagsRaw = getFlagValue(rest, ['--tags'])
        const tags = tagsRaw !== undefined
          ? tagsRaw.split(',').map(item => item.trim()).filter(item => item.length > 0)
          : undefined
        const autoYes = hasFlag(rest, ['--yes', '-y'])
        const expectedHubPub = getFlagValue(rest, ['--hub-pub'])

        const result = await performDaemonJoin({
          profileDir,
          rawToken,
          ...(label !== undefined ? { label } : {}),
          ...(tags !== undefined ? { tags } : {}),
          ...(expectedHubPub !== undefined ? { expectedHubEd25519PubHex: expectedHubPub } : {}),
          originOptions: { allowLoopback, allowTailscale: true, allowPrivateLan: true },
          onSasPrompt: async (sas) => {
            stdout.write(`Pairing SAS Code: ${sas.shortCode}\n`)
            stdout.write(`Full SHA-256:     ${sas.fullSha256Hex}\n`)
            if (autoYes || !stdin.isTTY) {
              return true
            }
            const rl = createInterface({ input: stdin, output: stdout })
            try {
              const answer = await rl.question('Confirm this SAS code matches Cloud Hub Web UI [y/N]: ')
              return answer.trim().toLowerCase() === 'y' || answer.trim().toLowerCase() === 'yes'
            } finally {
              rl.close()
            }
          },
        })

        if (jsonOutput) {
          stdout.write(`${JSON.stringify({
            ok: true,
            machineId: result.identity.machineId,
            hubId: result.hubPin.hubId,
            hubUrl: result.hubPin.hubUrl,
            mode: result.hubPin.mode,
            sasState: result.hubSasState,
            ...(result.hubSasState === 'SAS_PENDING'
              ? { hubConfirmation: 'Confirm the 64-bit 4x4 hex SAS in Cloud Hub → Machines before this machine can attach. Local --yes does not confirm the Hub.' }
              : {}),
            ...(result.sas !== undefined ? { sas: result.sas } : {}),
          }, null, 2)}\n`)
        } else {
          stdout.write(`Paired machine ${result.identity.machineId} with Hub ${result.hubPin.hubId} (${result.hubPin.hubUrl}).\n`)
          if (result.sas !== undefined) {
            stdout.write(`  SAS:    ${result.sas.shortCode}\n`)
            stdout.write(`  SHA256: ${result.sas.fullSha256Hex}\n`)
          }
          stdout.write(`  Saved:  ${resolveProfilePaths(profileDir).hubPinPath} (0600)\n`)
          if (result.hubSasState === 'SAS_PENDING' && result.sas !== undefined) {
            stdout.write('Hub status: SAS_PENDING\n')
            stdout.write(`  SAS Short Code: ${result.sas.shortCode} (64-bit 4x4 hex)\n`)
            stdout.write('  Confirm this exact code in Cloud Hub → Machines.\n')
            stdout.write('  Local --yes does not confirm the Hub. Until you confirm, the machine cannot run Hub work.\n')
          }
        }
        return 0
      }

      case 'status': {
        const live = await queryLocalDaemonIpc(profileDir, { op: 'status' }).catch(() => null)
        const identity = await loadIdentity(profileDir).catch(() => null)
        const hubPin = await loadHubPin(profileDir).catch(() => null)
        const ptyClient = new PtyClient({ profileDir, autoSpawn: false })
        const ptySessions = await ptyClient.list().catch(() => [])
        ptyClient.close()

        const summary = {
          running: live !== null,
          version: DSHD_VERSION,
          profileDir,
          machineId: identity?.machineId ?? null,
          paired: hubPin !== null,
          revoked: hubPin?.revoked === true,
          hubId: hubPin?.hubId ?? null,
          hubUrl: hubPin?.hubUrl ?? null,
          hubEd25519PubHex: hubPin?.hubEd25519PubHex ?? null,
          tailscaleInterfaces: detectTailscaleInterfaces(),
          activePtySessions: ptySessions.length,
          ...(live !== null ? { live } : {}),
        }

        if (jsonOutput) {
          stdout.write(`${JSON.stringify(summary, null, 2)}\n`)
        } else {
          const stateLabel = hubPin === null ? 'unpaired' : (hubPin.revoked === true ? 'revoked' : 'paired')
          stdout.write(`dshd ${DSHD_VERSION} (${live !== null ? 'running' : 'stopped'})\n`)
          stdout.write(`  Profile:   ${profileDir}\n`)
          stdout.write(`  State:     ${stateLabel}\n`)
          stdout.write(`  Machine:   ${identity?.machineId ?? 'uninitialized'}\n`)
          stdout.write(`  Hub:       ${hubPin !== null ? `${hubPin.hubUrl} (${hubPin.hubId})` : 'none'}\n`)
          stdout.write(`  PTY Pool:  ${ptySessions.length} active session(s)\n`)
        }
        return 0
      }

      case 'doctor': {
        const report = await runDaemonDoctor({
          profileDir,
          checkNetwork: !hasFlag(rest, ['--no-network']),
        })
        if (jsonOutput) {
          stdout.write(`${JSON.stringify(report, null, 2)}\n`)
        } else {
          stdout.write(`dshd doctor overall=${report.overall}\n`)
          for (const check of report.checks) {
            stdout.write(`  [${check.status.toUpperCase()}] ${check.id}: ${check.message}\n`)
            if (check.remediation !== undefined) {
              stdout.write(`         fix: ${check.remediation}\n`)
            }
          }
        }
        return report.overall === 'fail' ? 1 : 0
      }

      case 'unpair': {
        const purgeState = hasFlag(rest, ['--purge-state'])
        await queryLocalDaemonIpc(profileDir, { op: 'graceful_stop', reason: 'unpair' }).catch(() => null)
        await purgePairingFiles(profileDir, { purgeIdentity: purgeState })
        stdout.write(
          purgeState
            ? `Unpaired and purged identity + Hub pin under ${profileDir}.\n`
            : `Unpaired Hub pin under ${profileDir} (workspace repositories untouched).\n`,
        )
        return 0
      }

      case 'upgrade': {
        const manifestPath = getFlagValue(rest, ['--manifest'])
        const capsulePath = getFlagValue(rest, ['--capsule'])
        const signerPub = getFlagValue(rest, ['--signer-pub'])
        if (manifestPath === undefined || capsulePath === undefined) {
          stderr.write('Usage: dshd upgrade --manifest <manifest.json> --capsule <artifact> [--signer-pub <hex>]\n')
          return 2
        }
        const manifest = JSON.parse(await readFile(manifestPath, 'utf8')) as DaemonCapsuleManifest
        const verify = await verifyCapsuleManifestAndArtifact(DSHD_VERSION, manifest, capsulePath, signerPub)
        if (!verify.ok) {
          stderr.write(`Upgrade verification rejected (${verify.reason}): ${verify.message}\n`)
          return 1
        }
        stdout.write(`Verified signed capsule ${verify.version} (sha256=${verify.sha256Hex}).\n`)
        return 0
      }

      case 'install': {
        const self = resolveSelfExecSpec()
        const dryRun = hasFlag(rest, ['--dry-run'])
        const linger = hasFlag(rest, ['--linger'])
        const desc = await installDaemonService({
          profileDir,
          executablePath: self.executablePath,
          executableArgs: self.executableArgs,
          linger,
          dryRun,
        })
        stdout.write(`Installed ${desc.manager} service "${desc.serviceLabel}" at ${desc.unitFilePath}\n`)
        return 0
      }

      case 'uninstall': {
        const self = resolveSelfExecSpec()
        const desc = await uninstallDaemonService({
          profileDir,
          executablePath: self.executablePath,
          executableArgs: self.executableArgs,
          dryRun: hasFlag(rest, ['--dry-run']),
        })
        stdout.write(`Removed ${desc.manager} service "${desc.serviceLabel}" (${desc.unitFilePath})\n`)
        return 0
      }

      case 'start':
      case 'stop':
      case 'restart': {
        const self = resolveSelfExecSpec()
        const desc = await controlDaemonService(cmd, {
          profileDir,
          executablePath: self.executablePath,
          executableArgs: self.executableArgs,
          dryRun: hasFlag(rest, ['--dry-run']),
        })
        stdout.write(`Executed ${cmd} on ${desc.manager} service "${desc.serviceLabel}"\n`)
        return 0
      }

      case 'logs': {
        const linesRaw = getFlagValue(rest, ['--lines', '-n'])
        const lines = linesRaw !== undefined ? Number.parseInt(linesRaw, 10) : 100
        const component = getFlagValue(rest, ['--component'])
        const logger = new RotatingLogger(resolveProfilePaths(profileDir).logsDir)
        const recent = await logger.readRecentLines({
          lines: Number.isFinite(lines) ? lines : 100,
          ...(component !== undefined ? { component } : {}),
        })
        for (const line of recent) {
          stdout.write(`${line}\n`)
        }
        return 0
      }

      case 'attach': {
        const ptyId = rest.find(arg => !arg.startsWith('-'))
        if (ptyId === undefined) {
          stderr.write('Usage: dshd attach <ptyId> [--profile-dir <dir>]\n')
          return 2
        }
        const client = new PtyClient({ profileDir, autoSpawn: false })
        const handle = await client.attach(ptyId, {
          onData: (chunk) => {
            stdout.write(chunk)
          },
        })
        await new Promise<void>((resolveDone) => {
          handle.onExit(() => {
            resolveDone()
          })
          const onInput = (chunk: Buffer): void => {
            handle.write(chunk)
          }
          const onSigInt = (): void => {
            stdin.off('data', onInput)
            void handle.detach().finally(() => {
              resolveDone()
            })
          }
          stdin.on('data', onInput)
          process.once('SIGINT', onSigInt)
        })
        client.close()
        return 0
      }

      default:
        stderr.write(`dshd: unknown command "${cmd}". Run "dshd --help" for usage.\n`)
        return 2
    }
  } catch (error: unknown) {
    stderr.write(`dshd error: ${error instanceof Error ? error.message : String(error)}\n`)
    return 1
  }
}
