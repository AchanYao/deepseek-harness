/**
 * Local SQLite storage budget patrol: recursively inspects `~/.dsh` (or `$DSH_HOME` / `--root`)
 * for SQLite database files and their WAL/SHM/journal sidecars, grouping each database with its
 * companion files and alerting when any single database group or the combined total exceeds the
 * size budget (default: 500 MiB).
 *
 * Usage:
 *   pnpm exec tsx scripts/check-local-sqlite-size.ts
 *   pnpm run check:local-sqlite-size -- --threshold-mb 500 --strict
 *   pnpm run check:local-sqlite-size -- --root /path/to/.dsh --json
 *
 * @module scripts/check-local-sqlite-size
 */

import { existsSync, readdirSync, statSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { homedir } from 'node:os'
import { resolveDshHome } from '@deepseek-ai/dsh-home-paths'

const BYTES_PER_MIB = 1024 * 1024
const DEFAULT_THRESHOLD_MB = 500
const WAL_HINT_BYTES = 64 * BYTES_PER_MIB
const SKIP_DIR_NAMES = new Set(['node_modules', '.git', '.pnpm-store'])

type SqliteFileRole = 'main' | 'wal' | 'shm' | 'journal'

interface SqliteComponent {
  readonly role: SqliteFileRole
  readonly relPath: string
  readonly bytes: number
  readonly mtimeMs: number
}

interface SqliteDatabaseGroup {
  readonly baseRelPath: string
  readonly totalBytes: number
  readonly mainBytes: number
  readonly walBytes: number
  readonly shmBytes: number
  readonly journalBytes: number
  readonly latestMtimeMs: number
  readonly components: readonly SqliteComponent[]
  readonly exceedsThreshold: boolean
  readonly hints: readonly string[]
}

interface CliOptions {
  readonly root: string
  readonly thresholdMb: number
  readonly strict: boolean
  readonly json: boolean
  readonly help: boolean
}

interface CheckReport {
  readonly rootDisplay: string
  readonly rootExists: boolean
  readonly thresholdMb: number
  readonly thresholdBytes: number
  readonly scannedDirs: number
  readonly skippedEntries: number
  readonly databaseCount: number
  readonly totalBytes: number
  readonly totalMb: number
  readonly totalExceedsThreshold: boolean
  readonly alertCount: number
  readonly status: 'ok' | 'warn'
  readonly databases: readonly SqliteDatabaseGroup[]
}

function usageText(): string {
  return [
    'Usage: tsx scripts/check-local-sqlite-size.ts [options]',
    '',
    'Options:',
    '  --root <dir>           Directory to scan (default: $DSH_HOME or ~/.dsh)',
    `  --threshold-mb <num>   Alert threshold in MiB (default: ${DEFAULT_THRESHOLD_MB})`,
    '  --strict               Exit with code 1 when any database or total exceeds threshold',
    '  --json                 Print machine-readable JSON summary',
    '  -h, --help             Show this help message',
  ].join('\n')
}

function normalizeArgs(rawArgs: readonly string[]): string[] {
  const args = [...rawArgs]
  while (args[0] === '--') args.shift()
  return args
}

function parseCliArgs(rawArgs: readonly string[]): CliOptions {
  const args = normalizeArgs(rawArgs)
  let rootOverride: string | undefined
  let thresholdMb = DEFAULT_THRESHOLD_MB
  let strict = false
  let json = false
  let help = false

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]
    if (arg === undefined) continue
    if (arg === '-h' || arg === '--help') {
      help = true
    } else if (arg === '--strict') {
      strict = true
    } else if (arg === '--json') {
      json = true
    } else if (arg === '--root') {
      const next = args[++i]
      if (next === undefined || next.trim().length === 0) {
        throw new Error('--root requires a directory path')
      }
      rootOverride = next
    } else if (arg.startsWith('--root=')) {
      const value = arg.slice('--root='.length)
      if (value.trim().length === 0) throw new Error('--root requires a directory path')
      rootOverride = value
    } else if (arg === '--threshold-mb') {
      const next = args[++i]
      if (next === undefined) throw new Error('--threshold-mb requires a positive number')
      thresholdMb = parsePositiveNumber('--threshold-mb', next)
    } else if (arg.startsWith('--threshold-mb=')) {
      thresholdMb = parsePositiveNumber('--threshold-mb', arg.slice('--threshold-mb='.length))
    } else {
      throw new Error(`Unknown argument: ${arg}`)
    }
  }

  return {
    root: rootOverride !== undefined ? resolve(resolveDshHome(rootOverride)) : resolveDshHome(),
    thresholdMb,
    strict,
    json,
    help,
  }
}

function parsePositiveNumber(flag: string, raw: string): number {
  const parsed = Number(raw)
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`${flag} must be a positive number, received "${raw}"`)
  }
  return parsed
}

function formatDisplayRoot(absRoot: string): string {
  const home = resolve(homedir())
  if (absRoot === home) return '~'
  const prefix = home.endsWith('/') || home.endsWith('\\') ? home : `${home}/`
  const normalizedRoot = absRoot.replaceAll('\\', '/')
  const normalizedPrefix = prefix.replaceAll('\\', '/')
  if (normalizedRoot.startsWith(normalizedPrefix)) {
    return `~/${normalizedRoot.slice(normalizedPrefix.length)}`
  }
  return absRoot
}

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * BYTES_PER_MIB) return `${(bytes / (1024 * BYTES_PER_MIB)).toFixed(2)} GiB`
  if (bytes >= BYTES_PER_MIB) return `${(bytes / BYTES_PER_MIB).toFixed(2)} MiB`
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${bytes} B`
}

function round2(value: number): number {
  return Math.round(value * 100) / 100
}

/**
 * Classify a filename as a SQLite database or sidecar file, returning its logical
 * database base filename and role, or `undefined` if not a SQLite file.
 */
function classifySqliteFile(fileName: string): { baseName: string; role: SqliteFileRole } | undefined {
  const lower = fileName.toLowerCase()
  const sidecarSuffixes: readonly { suffix: string; role: Exclude<SqliteFileRole, 'main'> }[] = [
    { suffix: '-wal', role: 'wal' },
    { suffix: '-shm', role: 'shm' },
    { suffix: '-journal', role: 'journal' },
  ]

  for (const { suffix, role } of sidecarSuffixes) {
    if (lower.endsWith(suffix)) {
      const stem = fileName.slice(0, fileName.length - suffix.length)
      if (isSqliteBaseName(stem)) {
        return { baseName: stem, role }
      }
      return undefined
    }
  }

  if (isSqliteBaseName(fileName)) {
    return { baseName: fileName, role: 'main' }
  }
  return undefined
}

function isSqliteBaseName(fileName: string): boolean {
  const lower = fileName.toLowerCase()
  return lower.endsWith('.sqlite') || lower.endsWith('.sqlite3') || lower.endsWith('.db')
}

function collectHints(baseRelPath: string, totalBytes: number, walBytes: number, exceedsThreshold: boolean): string[] {
  const hints: string[] = []
  if (!exceedsThreshold) return hints

  const normalized = baseRelPath.replaceAll('\\', '/')
  if (normalized.startsWith('cache/session-search/') || normalized.includes('/session-search/')) {
    hints.push('Derived FTS5 search index: safe to stop DSH and remove/rebuild if oversized.')
  }
  if (walBytes >= WAL_HINT_BYTES || (totalBytes > 0 && walBytes / totalBytes >= 0.5)) {
    hints.push('Large WAL sidecar detected: run a clean shutdown or PRAGMA wal_checkpoint(TRUNCATE).')
  }
  if (hints.length === 0) {
    hints.push('Inspect retention or run VACUUM after stopping active writers.')
  }
  return hints
}

function scanSqliteRoot(rootDir: string, thresholdMb: number): CheckReport {
  const thresholdBytes = Math.round(thresholdMb * BYTES_PER_MIB)
  const rootDisplay = formatDisplayRoot(rootDir)

  if (!existsSync(rootDir)) {
    return {
      rootDisplay,
      rootExists: false,
      thresholdMb,
      thresholdBytes,
      scannedDirs: 0,
      skippedEntries: 0,
      databaseCount: 0,
      totalBytes: 0,
      totalMb: 0,
      totalExceedsThreshold: false,
      alertCount: 0,
      status: 'ok',
      databases: [],
    }
  }

  const groupMap = new Map<string, SqliteComponent[]>()
  const queue: string[] = [rootDir]
  let scannedDirs = 0
  let skippedEntries = 0

  while (queue.length > 0) {
    const dir = queue.pop()
    if (dir === undefined) continue
    scannedDirs += 1

    let entries
    try {
      entries = readdirSync(dir, { withFileTypes: true })
    } catch (_readError) {
      skippedEntries += 1
      continue
    }

    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      const fullPath = join(dir, entry.name)
      if (entry.isDirectory()) {
        if (SKIP_DIR_NAMES.has(entry.name)) continue
        queue.push(fullPath)
        continue
      }
      if (!entry.isFile()) continue

      const classified = classifySqliteFile(entry.name)
      if (classified === undefined) continue

      let stats
      try {
        stats = statSync(fullPath)
      } catch (_statError) {
        skippedEntries += 1
        continue
      }

      const relPath = relative(rootDir, fullPath).replaceAll('\\', '/')
      const relDir = relative(rootDir, dir).replaceAll('\\', '/')
      const baseRelPath = relDir.length > 0 ? `${relDir}/${classified.baseName}` : classified.baseName
      const list = groupMap.get(baseRelPath) ?? []
      list.push({
        role: classified.role,
        relPath,
        bytes: stats.size,
        mtimeMs: stats.mtimeMs,
      })
      groupMap.set(baseRelPath, list)
    }
  }

  const databases: SqliteDatabaseGroup[] = []
  let totalBytes = 0

  for (const [baseRelPath, components] of groupMap.entries()) {
    let mainBytes = 0
    let walBytes = 0
    let shmBytes = 0
    let journalBytes = 0
    let latestMtimeMs = 0

    for (const component of components) {
      if (component.role === 'main') mainBytes += component.bytes
      else if (component.role === 'wal') walBytes += component.bytes
      else if (component.role === 'shm') shmBytes += component.bytes
      else journalBytes += component.bytes
      if (component.mtimeMs > latestMtimeMs) latestMtimeMs = component.mtimeMs
    }

    const groupTotal = mainBytes + walBytes + shmBytes + journalBytes
    totalBytes += groupTotal
    const exceedsThreshold = groupTotal > thresholdBytes
    const sortedComponents = [...components].sort((a, b) => b.bytes - a.bytes || a.relPath.localeCompare(b.relPath))

    databases.push({
      baseRelPath,
      totalBytes: groupTotal,
      mainBytes,
      walBytes,
      shmBytes,
      journalBytes,
      latestMtimeMs,
      components: sortedComponents,
      exceedsThreshold,
      hints: collectHints(baseRelPath, groupTotal, walBytes, exceedsThreshold),
    })
  }

  databases.sort((a, b) => b.totalBytes - a.totalBytes || a.baseRelPath.localeCompare(b.baseRelPath))

  const totalExceedsThreshold = totalBytes > thresholdBytes
  const oversizedDbCount = databases.filter(db => db.exceedsThreshold).length
  const alertCount = oversizedDbCount + (totalExceedsThreshold && oversizedDbCount === 0 ? 1 : 0)

  return {
    rootDisplay,
    rootExists: true,
    thresholdMb,
    thresholdBytes,
    scannedDirs,
    skippedEntries,
    databaseCount: databases.length,
    totalBytes,
    totalMb: round2(totalBytes / BYTES_PER_MIB),
    totalExceedsThreshold,
    alertCount,
    status: alertCount > 0 ? 'warn' : 'ok',
    databases,
  }
}

function formatBreakdown(db: SqliteDatabaseGroup): string {
  const parts: string[] = [`main ${formatBytes(db.mainBytes)}`]
  if (db.walBytes > 0) parts.push(`wal ${formatBytes(db.walBytes)}`)
  if (db.shmBytes > 0) parts.push(`shm ${formatBytes(db.shmBytes)}`)
  if (db.journalBytes > 0) parts.push(`journal ${formatBytes(db.journalBytes)}`)
  return parts.join(', ')
}

function printHumanReport(report: CheckReport, strict: boolean): void {
  console.log(
    `Local SQLite Size Check: root=${report.rootDisplay} threshold=${report.thresholdMb} MiB`,
  )

  if (!report.rootExists) {
    console.log(`✔ Root directory does not exist yet (${report.rootDisplay}); 0 SQLite databases found.`)
    return
  }

  if (report.databases.length === 0) {
    console.log(`✔ Scanned ${report.scannedDirs} dirs: 0 SQLite databases found (total 0 B).`)
    return
  }

  for (const db of report.databases) {
    const pct = report.thresholdBytes > 0 ? (db.totalBytes / report.thresholdBytes) * 100 : 0
    const marker = db.exceedsThreshold ? '⚠' : '✔'
    const label = db.baseRelPath.length > 84
      ? `${db.baseRelPath.slice(0, 42)}...${db.baseRelPath.slice(-36)}`
      : db.baseRelPath
    console.log(
      `  ${marker} ${label}  ${formatBytes(db.totalBytes)} (${pct.toFixed(1)}% of budget) [${formatBreakdown(db)}]`,
    )
    for (const hint of db.hints) {
      console.warn(`      hint: ${hint}`)
    }
  }

  const totalPct = report.thresholdBytes > 0 ? (report.totalBytes / report.thresholdBytes) * 100 : 0
  const skippedSuffix = report.skippedEntries > 0 ? `, skipped ${report.skippedEntries} transient entries` : ''
  console.log(
    `Total: ${formatBytes(report.totalBytes)} (${totalPct.toFixed(1)}% of ${report.thresholdMb} MiB budget) across ${report.databaseCount} database(s) in ${report.scannedDirs} dir(s)${skippedSuffix}.`,
  )

  if (report.status === 'warn') {
    const summary = report.totalExceedsThreshold
      ? `SQLite storage exceeds ${report.thresholdMb} MiB budget (${formatBytes(report.totalBytes)} total)`
      : `${report.alertCount} SQLite database(s) exceed ${report.thresholdMb} MiB budget`
    if (strict) {
      console.error(`✖ ${summary} (--strict)`)
    } else {
      console.warn(`⚠ ${summary}; re-run with --strict to fail on budget alerts`)
    }
  } else {
    console.log(`✔ All local SQLite databases are within the ${report.thresholdMb} MiB budget.`)
  }
}

function main(): void {
  let options: CliOptions
  try {
    options = parseCliArgs(process.argv.slice(2))
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error))
    console.error('')
    console.error(usageText())
    process.exit(2)
  }

  if (options.help) {
    console.log(usageText())
    return
  }

  const report = scanSqliteRoot(options.root, options.thresholdMb)
  if (options.json) {
    console.log(JSON.stringify(report, null, 2))
  } else {
    printHumanReport(report, options.strict)
  }

  if (report.status === 'warn' && options.strict) {
    process.exit(1)
  }
}

main()
