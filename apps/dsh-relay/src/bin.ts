#!/usr/bin/env node
/**
 * Standalone CLI entrypoint for zero-DB `dsh-relay` (`dsh-relay --host 127.0.0.1 --port 8443`).
 *
 * @module @deepseek-ai/dsh-relay/bin
 */

import { stderr, stdout } from 'node:process'
import {
  DEFAULT_EVICT_HIGH_RATIO,
  DEFAULT_RECOVER_LOW_RATIO,
} from './memory-guard.ts'
import {
  DEFAULT_HIGH_WATER_MARK_BYTES,
  DEFAULT_LOW_WATER_MARK_BYTES,
  startRelayServer,
  type RelayServerOptions,
} from './server.ts'

/** Semantic version reported by `dsh-relay --version`. */
export const DSH_RELAY_VERSION = '0.4.0-rc.1' as const

function printUsage(): void {
  stdout.write([
    `dsh-relay ${DSH_RELAY_VERSION} - Zero-DB blind E2EE WebSocket relay`,
    '',
    'Usage: dsh-relay [options]',
    '',
    'Options:',
    '  --host <addr>                   Bind host address (default: 127.0.0.1 or $DSH_RELAY_HOST)',
    '  --port <port>                   Bind port (default: 8443 or $DSH_RELAY_PORT)',
    `  --high-water-bytes <bytes>      Backpressure pause watermark (default: ${DEFAULT_HIGH_WATER_MARK_BYTES})`,
    `  --low-water-bytes <bytes>       Backpressure resume watermark (default: ${DEFAULT_LOW_WATER_MARK_BYTES})`,
    '  --memory-limit-bytes <bytes>    Override memory ceiling for OOM hysteresis guard',
    `  --evict-high-ratio <0..1>       Memory ratio triggering eviction (default: ${DEFAULT_EVICT_HIGH_RATIO})`,
    `  --recover-low-ratio <0..1>      Memory ratio ending eviction (default: ${DEFAULT_RECOVER_LOW_RATIO})`,
    '  --eviction-close-code <1013|4029> Close code for OOM evictions (default: 1013)',
    '  -V, --version                   Print version and exit',
    '  -h, --help                      Print this help message',
    '',
  ].join('\n'))
}

function parseOptionalInt(raw: string | undefined, name: string): number | undefined {
  if (raw === undefined || raw.trim().length === 0) return undefined
  const num = Number.parseInt(raw, 10)
  if (!Number.isSafeInteger(num) || num < 0) {
    throw new RangeError(`Invalid integer for ${name}: "${raw}".`)
  }
  return num
}

function parseOptionalFloat(raw: string | undefined, name: string): number | undefined {
  if (raw === undefined || raw.trim().length === 0) return undefined
  const num = Number.parseFloat(raw)
  if (!Number.isFinite(num)) {
    throw new RangeError(`Invalid number for ${name}: "${raw}".`)
  }
  return num
}

/** Parsed result returned by {@link parseRelayCliArgs}. */
export type ParsedRelayCliArgs =
  | { readonly action: 'help' }
  | { readonly action: 'version' }
  | { readonly action: 'run'; readonly options: RelayServerOptions }

/**
 * Parse `dsh-relay` CLI arguments and environment variable defaults into {@link RelayServerOptions}.
 * @param argv - Command-line argument vector (excluding binary name).
 * @param env - Environment dictionary (defaults to `process.env`).
 * @returns Parsed options or an early-exit action (`'help'` | `'version'`).
 */
export function parseRelayCliArgs(
  argv: readonly string[],
  env: Readonly<Record<string, string | undefined>> = process.env,
): ParsedRelayCliArgs {
  let host = env['DSH_RELAY_HOST'] ?? '127.0.0.1'
  let port = parseOptionalInt(env['DSH_RELAY_PORT'], 'DSH_RELAY_PORT') ?? 8443
  let highWaterMarkBytes = parseOptionalInt(env['DSH_RELAY_HIGH_WATER_BYTES'], 'DSH_RELAY_HIGH_WATER_BYTES')
  let lowWaterMarkBytes = parseOptionalInt(env['DSH_RELAY_LOW_WATER_BYTES'], 'DSH_RELAY_LOW_WATER_BYTES')
  let memoryLimitBytes = parseOptionalInt(env['DSH_RELAY_MEMORY_LIMIT_BYTES'], 'DSH_RELAY_MEMORY_LIMIT_BYTES')
  let evictHighRatio = parseOptionalFloat(env['DSH_RELAY_EVICT_HIGH_RATIO'], 'DSH_RELAY_EVICT_HIGH_RATIO')
  let recoverLowRatio = parseOptionalFloat(env['DSH_RELAY_RECOVER_LOW_RATIO'], 'DSH_RELAY_RECOVER_LOW_RATIO')
  let evictionCloseCode: 1013 | 4029 | undefined

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? ''
    if (arg === '-h' || arg === '--help') return { action: 'help' }
    if (arg === '-V' || arg === '--version') return { action: 'version' }

    const eqIdx = arg.indexOf('=')
    const flag = eqIdx >= 0 ? arg.slice(0, eqIdx) : arg
    const readVal = (): string => {
      if (eqIdx >= 0) return arg.slice(eqIdx + 1)
      const next = argv[i + 1]
      if (next === undefined) {
        throw new RangeError(`Missing value for flag ${flag}.`)
      }
      i += 1
      return next
    }

    switch (flag) {
      case '--host':
        host = readVal()
        break
      case '--port':
        port = parseOptionalInt(readVal(), '--port') ?? 8443
        break
      case '--high-water-bytes':
        highWaterMarkBytes = parseOptionalInt(readVal(), '--high-water-bytes')
        break
      case '--low-water-bytes':
        lowWaterMarkBytes = parseOptionalInt(readVal(), '--low-water-bytes')
        break
      case '--memory-limit-bytes':
        memoryLimitBytes = parseOptionalInt(readVal(), '--memory-limit-bytes')
        break
      case '--evict-high-ratio':
        evictHighRatio = parseOptionalFloat(readVal(), '--evict-high-ratio')
        break
      case '--recover-low-ratio':
        recoverLowRatio = parseOptionalFloat(readVal(), '--recover-low-ratio')
        break
      case '--eviction-close-code': {
        const parsed = parseOptionalInt(readVal(), '--eviction-close-code')
        if (parsed !== 1013 && parsed !== 4029) {
          throw new RangeError('--eviction-close-code must be 1013 or 4029.')
        }
        evictionCloseCode = parsed
        break
      }
      default:
        throw new RangeError(`Unknown flag: ${arg}`)
    }
  }

  return {
    action: 'run',
    options: {
      host,
      port,
      ...(highWaterMarkBytes !== undefined ? { highWaterMarkBytes } : {}),
      ...(lowWaterMarkBytes !== undefined ? { lowWaterMarkBytes } : {}),
      ...(memoryLimitBytes !== undefined ? { memoryLimitBytes } : {}),
      ...(evictHighRatio !== undefined ? { evictHighRatio } : {}),
      ...(recoverLowRatio !== undefined ? { recoverLowRatio } : {}),
      ...(evictionCloseCode !== undefined ? { evictionCloseCode } : {}),
    },
  }
}

/**
 * Run the standalone `dsh-relay` CLI until interrupted by `SIGTERM` / `SIGINT`.
 * @param argv - Command-line arguments.
 * @returns Exit code (`0` on clean exit, non-zero on error).
 */
export async function runRelayCli(argv: readonly string[]): Promise<number> {
  let parsed: ParsedRelayCliArgs
  try {
    parsed = parseRelayCliArgs(argv)
  } catch (error) {
    stderr.write(`[dsh-relay] error: ${error instanceof Error ? error.message : String(error)}\n`)
    return 2
  }

  if (parsed.action === 'help') {
    printUsage()
    return 0
  }
  if (parsed.action === 'version') {
    stdout.write(`${DSH_RELAY_VERSION}\n`)
    return 0
  }

  const server = await startRelayServer(parsed.options)
  stdout.write(`[dsh-relay] listening on ${server.wsUrl}/relay/v1/:routeId (healthz: ${server.httpUrl}/healthz)\n`)

  await new Promise<void>((resolveExit) => {
    const shutdown = (): void => {
      void server.close().finally(() => {
        resolveExit()
      })
    }
    process.once('SIGTERM', shutdown)
    process.once('SIGINT', shutdown)
  })
  return 0
}

if (import.meta.main) {
  process.exitCode = await runRelayCli(process.argv.slice(2))
}
