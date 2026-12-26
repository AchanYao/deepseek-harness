/**
 * Operator CLI entrypoints for managing local DSH Web authentication credentials and SQLite sessions.
 * @module @deepseek-ai/dsh-host-authentication-session/cli
 */

import { stdin, stdout, stderr } from 'node:process'
import { createInterface } from 'node:readline/promises'
import { CredentialsStore, resolveAuthDataDir } from './credentials-store.ts'
import { DEFAULT_MIN_PASSWORD_LENGTH, normalizeUsername } from './password.ts'
import { SessionStore } from './session-store.ts'

const DEFAULT_IDLE_MS = 24 * 60 * 60 * 1000
const DEFAULT_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000

function printUsage(): void {
  stdout.write([
    'Usage: dsh auth <command> [options]',
    '',
    'Commands:',
    '  status                           Show configured users and active session count',
    '  set-user <username>              Create or update a user password (revokes user sessions)',
    '  delete-user <username>           Delete a user account and revoke all of its sessions',
    '  disable-totp <username>          Emergency CLI recovery to disable TOTP 2FA for a user',
    '  list-sessions [--username <u>]   List active sessions stored in SQLite',
    '  revoke-session <sessionId>       Immediately revoke one session by public ID',
    '  revoke-all [--username <u>]      Immediately revoke all sessions (or one user)',
    '',
    'Options:',
    '  --data-dir <path>                Override auth storage directory (default: $DSH_AUTH_DIR or ~/.dsh/auth)',
    '  --password-stdin                 Read password from stdin (for non-interactive automation)',
    '  --username <username>            Filter sessions by account name',
    '  -h, --help                       Show this help',
    '',
  ].join('\n'))
}

async function readPasswordFromStdin(): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of stdin) {
    if (typeof chunk === 'string') {
      chunks.push(Buffer.from(chunk, 'utf8'))
    } else if (Buffer.isBuffer(chunk)) {
      chunks.push(chunk)
    }
  }
  return Buffer.concat(chunks).toString('utf8').replace(/[\r\n]+$/u, '')
}

async function promptHiddenPassword(promptLabel: string): Promise<string> {
  if (!stdin.isTTY) {
    return readPasswordFromStdin()
  }
  return new Promise<string>((resolve, reject) => {
    let buffer = ''
    stdout.write(promptLabel)
    stdin.setRawMode(true)
    stdin.resume()
    stdin.setEncoding('utf8')
    const cleanup = (): void => {
      stdin.setRawMode(false)
      stdin.pause()
      stdin.off('data', onData)
    }
    const onData = (chunk: string): void => {
      for (const ch of chunk) {
        if (ch === '\u0003') {
          cleanup()
          stdout.write('\n')
          reject(new Error('Aborted'))
          return
        }
        if (ch === '\r' || ch === '\n') {
          cleanup()
          stdout.write('\n')
          resolve(buffer)
          return
        }
        if (ch === '\u007f' || ch === '\b') {
          buffer = buffer.slice(0, -1)
        } else {
          buffer += ch
        }
      }
    }
    stdin.on('data', onData)
  })
}

async function promptPasswordConfirmed(): Promise<string> {
  const first = await promptHiddenPassword('New password (min 12 chars, mixed classes): ')
  const second = await promptHiddenPassword('Confirm password: ')
  if (first !== second) {
    throw new Error('Passwords do not match.')
  }
  return first
}

interface ParsedCliArgs {
  readonly command: string | undefined
  readonly positional: readonly string[]
  readonly dataDir?: string
  readonly usernameFilter?: string
  readonly passwordStdin: boolean
  readonly help: boolean
}

function parseAuthCliArgs(argv: readonly string[]): ParsedCliArgs {
  const positional: string[] = []
  let dataDir: string | undefined
  let usernameFilter: string | undefined
  let passwordStdin = false
  let help = false

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? ''
    if (arg === '-h' || arg === '--help') {
      help = true
    } else if (arg === '--password-stdin') {
      passwordStdin = true
    } else if (arg === '--data-dir') {
      const value = argv[i + 1]
      if (value === undefined) throw new Error('--data-dir requires a path value')
      dataDir = value
      i += 1
    } else if (arg === '--username') {
      const value = argv[i + 1]
      if (value === undefined) throw new Error('--username requires a value')
      usernameFilter = value
      i += 1
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`)
    } else {
      positional.push(arg)
    }
  }

  return {
    command: positional[0],
    positional: positional.slice(1),
    ...(dataDir === undefined ? {} : { dataDir }),
    ...(usernameFilter === undefined ? {} : { usernameFilter }),
    passwordStdin,
    help,
  }
}

/**
 * Execute a `dsh auth` CLI command and return a POSIX exit code.
 * @param argv - Arguments following `dsh auth`.
 * @returns Exit code (0 on success, non-zero on error).
 */
export async function runAuthCli(argv: readonly string[]): Promise<number> {
  let parsed: ParsedCliArgs
  try {
    parsed = parseAuthCliArgs(argv)
  } catch (error) {
    stderr.write(`dsh auth: ${error instanceof Error ? error.message : String(error)}\n`)
    return 2
  }
  if (parsed.help || parsed.command === undefined) {
    printUsage()
    return 0
  }

  const dataDir = resolveAuthDataDir(parsed.dataDir)
  const credentials = new CredentialsStore(dataDir, DEFAULT_MIN_PASSWORD_LENGTH)
  const sessions = new SessionStore(dataDir, DEFAULT_IDLE_MS, DEFAULT_MAX_AGE_MS)
  try {
    switch (parsed.command) {
      case 'status': {
        const users = await credentials.listUsers()
        const activeSessions = sessions.listSessions()
        stdout.write(`Auth directory: ${dataDir}\n`)
        stdout.write(`Initialized: ${users.length > 0 ? 'yes' : 'no (fail-closed)'}\n`)
        stdout.write(`Users (${String(users.length)}):\n`)
        for (const user of users) {
          stdout.write(`  - ${user.username} (2FA: ${user.totpEnabled ? 'enabled' : 'disabled'}, recovery codes: ${String(user.remainingRecoveryCodes)})\n`)
        }
        stdout.write(`Active sessions: ${String(activeSessions.length)}\n`)
        return 0
      }
      case 'set-user': {
        let username = parsed.positional[0]
        if (username === undefined) {
          if (!stdin.isTTY) {
            stderr.write('dsh auth set-user: username is required\n')
            return 2
          }
          const rl = createInterface({ input: stdin, output: stdout })
          try {
            username = await rl.question('Username: ')
          } finally {
            rl.close()
          }
        }
        const password = parsed.passwordStdin
          ? await readPasswordFromStdin()
          : await promptPasswordConfirmed()
        const result = await credentials.upsertUser(username, password)
        const revoked = sessions.revokeForUser(result.username)
        stdout.write(
          `${result.updated ? 'Updated' : 'Created'} user "${result.username}" in ${dataDir} (revoked ${String(revoked.length)} existing sessions).\n`,
        )
        return 0
      }
      case 'delete-user': {
        const raw = parsed.positional[0]
        if (raw === undefined) {
          stderr.write('dsh auth delete-user: username is required\n')
          return 2
        }
        const normalized = normalizeUsername(raw)
        const removed = await credentials.deleteUser(raw)
        if (!removed || normalized === undefined) {
          stderr.write(`dsh auth delete-user: user "${raw}" not found\n`)
          return 1
        }
        const revoked = sessions.revokeForUser(normalized)
        stdout.write(`Deleted user "${normalized}" and revoked ${String(revoked.length)} sessions.\n`)
        return 0
      }
      case 'disable-totp': {
        const raw = parsed.positional[0]
        if (raw === undefined) {
          stderr.write('dsh auth disable-totp: username is required\n')
          return 2
        }
        const normalized = normalizeUsername(raw)
        const disabled = await credentials.disableTotp(raw)
        if (!disabled || normalized === undefined) {
          stderr.write(`dsh auth disable-totp: TOTP is not enabled for "${raw}"\n`)
          return 1
        }
        const revoked = sessions.revokeForUser(normalized)
        stdout.write(`Disabled TOTP 2FA for "${normalized}" and revoked ${String(revoked.length)} sessions.\n`)
        return 0
      }
      case 'list-sessions': {
        const list = sessions.listSessions(
          parsed.usernameFilter === undefined ? {} : { username: normalizeUsername(parsed.usernameFilter) ?? parsed.usernameFilter },
        )
        if (list.length === 0) {
          stdout.write('No active sessions.\n')
          return 0
        }
        for (const item of list) {
          stdout.write(
            `${item.id}  user=${item.username}  device="${item.deviceLabel}"  ip=${item.ipAddress}  lastSeen=${new Date(item.lastSeenAt).toISOString()}  expires=${new Date(Math.min(item.idleExpiresAt, item.absoluteExpiresAt)).toISOString()}\n`,
          )
        }
        return 0
      }
      case 'revoke-session': {
        const id = parsed.positional[0]
        if (id === undefined) {
          stderr.write('dsh auth revoke-session: sessionId is required\n')
          return 2
        }
        const deleted = sessions.revokeByPublicId(id)
        if (!deleted) {
          stderr.write(`dsh auth revoke-session: session "${id}" not found\n`)
          return 1
        }
        stdout.write(`Revoked session ${id}.\n`)
        return 0
      }
      case 'revoke-all': {
        const revoked = parsed.usernameFilter === undefined
          ? sessions.revokeAll()
          : sessions.revokeForUser(normalizeUsername(parsed.usernameFilter) ?? parsed.usernameFilter)
        stdout.write(`Revoked ${String(revoked.length)} sessions.\n`)
        return 0
      }
      default:
        stderr.write(`dsh auth: unknown command "${parsed.command}"\n`)
        printUsage()
        return 2
    }
  } catch (error) {
    stderr.write(`dsh auth: ${error instanceof Error ? error.message : String(error)}\n`)
    return 1
  } finally {
    sessions.close()
  }
}
