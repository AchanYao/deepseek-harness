/**
 * Fork divergence report generator: replaces manual FORK_CHANGELOG.md by summarizing
 * `git diff <base>..<head>` net non-generated lines grouped by domain and file category.
 * @module scripts/report-fork-diff
 */

import { execFileSync } from 'node:child_process'
import { resolve } from 'node:path'

const ROOT = resolve(import.meta.dirname, '..')

const TELEMETRY_REMOVAL_PREFIXES: readonly string[] = [
  'packages/telemetry/',
  'packages/identity/anonymous-user-id/',
  'packages/feedback/command-feedback/',
  'packages/feedback/message-feedback/',
  'packages/session/session-telemetry/',
  'packages/session/session-telemetry-otel/',
  'packages/session/session-log-deepseek/',
  'packages/host/product-telemetry-otel/',
  'packages/client/product-analytics/',
  'packages/client/ui-settings-session-log/',
  'packages/client/ui-message-feedback/',
  'packages/client/ui-account-notifications/',
  'packages/llm/deepseek-llm-api-extensions/',
  'packages/llm/plugin-package-inventory-deepseek/',
]

const AUTH_PREFIXES: readonly string[] = [
  'packages/host/authentication-session/',
  'packages/host/authentication-token/',
  'packages/host/authentication-desktop/',
  'packages/host/frontend-static/',
  'packages/client/remote-connection/',
  'packages/client/modules/',
]

const GENERATED_EXACT_PATHS = new Set([
  'pnpm-lock.yaml',
  'tsconfig.base.json',
  'tsconfig.client.json',
  'tsconfig.host.json',
  'packages/extensions/cordis-client-runner/src/client/api-catalog.ts',
  'packages/extensions/cordis-client-runner/src/client/slot-catalog.ts',
  'packages/extensions/cordis-host-runner/src/api-catalog.ts',
])

const GENERATED_PATTERNS: readonly RegExp[] = [
  /\.i18n\.yaml$/u,
  /\.generated\.[cm]?[jt]sx?$/u,
  /^docs\/(?:config|persistence|tool|cordis|client|plugin-packages|dependency|session-format|official-bundle)-catalog(?:\.zh)?\.md$/u,
  /^docs\/doc-graphs\//u,
  /^website\/\.generated\//u,
  /^snapshots\//u,
  /\/tests\/expected\//u,
  /^packages\/bundle\/web-app\/presets\/.+\.patch\.yml$/u,
  /(?:^|\/)THIRD_PARTY_NOTICES/u,
]

type FileKind = 'generated' | 'code' | 'test' | 'doc'
type ChangeStatus = 'A' | 'M' | 'D' | 'R' | 'C' | 'T' | 'U'

interface DiffEntry {
  readonly path: string
  readonly status: ChangeStatus
  readonly added: number
  readonly deleted: number
  readonly binary: boolean
  readonly kind: FileKind
  readonly domain: string
}

interface AggregateStats {
  files: number
  added: number
  deleted: number
}

interface CliOptions {
  readonly base: string
  readonly head: string
  readonly json: boolean
  readonly top: number
  readonly listFiles: boolean
}

function parseCliArgs(argv: readonly string[]): CliOptions {
  let base = 'upstream/master'
  let head = 'HEAD'
  let json = false
  let top = 15
  let listFiles = false

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    if (arg === '--') continue
    if (arg === '--json') {
      json = true
      continue
    }
    if (arg === '--files') {
      listFiles = true
      continue
    }
    if (arg === '--base') {
      const next = argv[i + 1]
      if (!next) throw new Error('--base requires a git ref')
      base = next
      i += 1
      continue
    }
    if (arg === '--head') {
      const next = argv[i + 1]
      if (!next) throw new Error('--head requires a git ref')
      head = next
      i += 1
      continue
    }
    if (arg === '--top') {
      const next = argv[i + 1]
      if (!next || !/^\d+$/u.test(next)) throw new Error('--top requires a non-negative integer')
      top = Number(next)
      i += 1
      continue
    }
    throw new Error(
      `Unknown argument: ${arg}. `
      + 'Usage: tsx scripts/report-fork-diff.ts [--base <ref>] [--head <ref>] [--top <n>] [--files] [--json]',
    )
  }

  return { base, head, json, top, listFiles }
}

function git(args: readonly string[]): string {
  return execFileSync('git', args, {
    cwd: ROOT,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  })
}

function isGeneratedPath(rel: string): boolean {
  if (GENERATED_EXACT_PATHS.has(rel)) return true
  return GENERATED_PATTERNS.some(pattern => pattern.test(rel))
}

function classifyKind(rel: string): FileKind {
  if (isGeneratedPath(rel)) return 'generated'
  if (
    /(?:^|\/)tests\//u.test(rel)
    || /\.(?:spec|test|e2e)\.[cm]?[jt]sx?$/u.test(rel)
  ) {
    return 'test'
  }
  if (rel.endsWith('.md') || rel.startsWith('docs/') || rel.startsWith('.agents/') || rel.startsWith('website/')) {
    return 'doc'
  }
  return 'code'
}

function classifyDomain(rel: string): string {
  if (rel === 'apps/desktop/src/device-info.ts' || TELEMETRY_REMOVAL_PREFIXES.some(prefix => rel.startsWith(prefix))) {
    return 'telemetry-removal'
  }
  if (AUTH_PREFIXES.some(prefix => rel.startsWith(prefix))) {
    return 'auth'
  }
  if (rel.startsWith('packages/client/')) return 'client-ui'
  if (rel.startsWith('packages/host/') || rel.startsWith('packages/boot/') || rel.startsWith('packages/bundle/')) {
    return 'host-runtime'
  }
  if (
    rel.startsWith('packages/core/')
    || rel.startsWith('packages/llm/')
    || rel.startsWith('packages/session/')
    || rel.startsWith('packages/session-query/')
    || rel.startsWith('packages/session-search/')
    || rel.startsWith('packages/compaction/')
    || rel.startsWith('packages/context/')
    || rel.startsWith('packages/subagent/')
    || rel.startsWith('packages/mcp/')
    || rel.startsWith('packages/skill/')
    || rel.startsWith('packages/sandbox/')
    || rel.startsWith('packages/storage/')
  ) {
    return 'core-agent'
  }
  if (rel.startsWith('packages/experimental/') || rel.startsWith('packages/extensions/')) {
    return 'experimental'
  }
  if (rel.startsWith('packages/')) return 'api-and-tools'
  if (rel.startsWith('apps/')) return 'apps'
  if (rel.startsWith('scripts/') || rel.startsWith('python/') || !rel.includes('/')) {
    if (rel.endsWith('.md')) return 'docs-policy'
    return 'scripts-tooling'
  }
  if (rel.startsWith('docs/') || rel.startsWith('.agents/') || rel.startsWith('website/')) {
    return 'docs-policy'
  }
  return 'other'
}

function parseNameStatus(raw: string): Map<string, ChangeStatus> {
  const statuses = new Map<string, ChangeStatus>()
  const tokens = raw.split('\0')
  let i = 0
  while (i < tokens.length) {
    const codeToken = tokens[i]
    if (!codeToken) break
    const code = codeToken[0] as ChangeStatus
    if (code === 'R' || code === 'C') {
      const targetPath = tokens[i + 2]
      if (targetPath) statuses.set(targetPath, code)
      i += 3
    } else {
      const targetPath = tokens[i + 1]
      if (targetPath) statuses.set(targetPath, code)
      i += 2
    }
  }
  return statuses
}

function parseNumstat(raw: string, statuses: ReadonlyMap<string, ChangeStatus>): DiffEntry[] {
  const entries: DiffEntry[] = []
  const tokens = raw.split('\0')
  let i = 0
  while (i < tokens.length) {
    const record = tokens[i]
    if (!record) break
    const tab1 = record.indexOf('\t')
    const tab2 = record.indexOf('\t', tab1 + 1)
    if (tab1 === -1 || tab2 === -1) {
      i += 1
      continue
    }
    const addedRaw = record.slice(0, tab1)
    const deletedRaw = record.slice(tab1 + 1, tab2)
    let filePath = record.slice(tab2 + 1)
    if (filePath === '') {
      // Rename record in `-z` format: `<add>\t<del>\t\0<old>\0<new>\0`
      filePath = tokens[i + 2] ?? ''
      i += 3
    } else {
      i += 1
    }
    if (!filePath) continue
    const binary = addedRaw === '-' || deletedRaw === '-'
    const added = binary ? 0 : Number(addedRaw)
    const deleted = binary ? 0 : Number(deletedRaw)
    const status = statuses.get(filePath) ?? 'M'
    entries.push({
      path: filePath,
      status,
      added,
      deleted,
      binary,
      kind: classifyKind(filePath),
      domain: classifyDomain(filePath),
    })
  }
  return entries
}

function addStats(target: AggregateStats, entry: DiffEntry): void {
  target.files += 1
  target.added += entry.added
  target.deleted += entry.deleted
}

function makeStats(): AggregateStats {
  return { files: 0, added: 0, deleted: 0 }
}

function formatNet(stats: AggregateStats): string {
  const net = stats.added - stats.deleted
  return `${net >= 0 ? '+' : ''}${String(net)}`
}

function formatRow(label: string, stats: AggregateStats): string {
  const colLabel = label.padEnd(24)
  const colFiles = String(stats.files).padStart(5)
  const colAdd = `+${String(stats.added)}`.padStart(8)
  const colDel = `-${String(stats.deleted)}`.padStart(8)
  const colNet = formatNet(stats).padStart(9)
  return `  ${colLabel} ${colFiles} files  ${colAdd}  ${colDel}  net ${colNet}`
}

let options: CliOptions
try {
  options = parseCliArgs(process.argv.slice(2))
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error))
  process.exit(2)
}

const baseSha = git(['rev-parse', '--short', options.base]).trim()
const headSha = git(['rev-parse', '--short', options.head]).trim()
const mergeBaseSha = git(['merge-base', options.base, options.head]).trim().slice(0, 10)
const commitsAhead = Number(git(['rev-list', '--count', `${options.base}..${options.head}`]).trim())
const range = `${options.base}..${options.head}`

const nameStatusRaw = git(['diff', '--name-status', '--find-renames', '-z', range])
const numstatRaw = git(['diff', '--numstat', '--find-renames', '-z', range])
const statuses = parseNameStatus(nameStatusRaw)
const entries = parseNumstat(numstatRaw, statuses)

const total = makeStats()
const generated = makeStats()
const nonGenerated = makeStats()
const nonGeneratedByKind: Record<Exclude<FileKind, 'generated'>, AggregateStats> = {
  code: makeStats(),
  test: makeStats(),
  doc: makeStats(),
}
const activeCode = makeStats()
const deletedCode = makeStats()
const nonGenCodeByDomain = new Map<string, AggregateStats>()
const activeCodeByDomain = new Map<string, AggregateStats>()

for (const entry of entries) {
  addStats(total, entry)
  if (entry.kind === 'generated') {
    addStats(generated, entry)
    continue
  }
  addStats(nonGenerated, entry)
  addStats(nonGeneratedByKind[entry.kind], entry)

  if (entry.kind === 'code') {
    const domainAll = nonGenCodeByDomain.get(entry.domain) ?? makeStats()
    addStats(domainAll, entry)
    nonGenCodeByDomain.set(entry.domain, domainAll)

    if (entry.status === 'D') {
      addStats(deletedCode, entry)
    } else {
      addStats(activeCode, entry)
      const domainActive = activeCodeByDomain.get(entry.domain) ?? makeStats()
      addStats(domainActive, entry)
      activeCodeByDomain.set(entry.domain, domainActive)
    }
  }
}

const topActiveCodeFiles = entries
  .filter(entry => entry.kind === 'code' && entry.status !== 'D')
  .sort((a, b) => (b.added + b.deleted) - (a.added + a.deleted) || a.path.localeCompare(b.path))

if (options.json) {
  const payload = {
    range,
    base: { ref: options.base, sha: baseSha },
    head: { ref: options.head, sha: headSha },
    mergeBase: mergeBaseSha,
    commitsAhead,
    summary: {
      total: { ...total, net: total.added - total.deleted },
      generated: { ...generated, net: generated.added - generated.deleted },
      nonGenerated: { ...nonGenerated, net: nonGenerated.added - nonGenerated.deleted },
      nonGeneratedByKind: Object.fromEntries(
        Object.entries(nonGeneratedByKind).map(([kind, stats]) => [
          kind,
          { ...stats, net: stats.added - stats.deleted },
        ]),
      ),
      activeNonGeneratedCode: { ...activeCode, net: activeCode.added - activeCode.deleted },
      deletedNonGeneratedCode: { ...deletedCode, net: deletedCode.added - deletedCode.deleted },
    },
    domains: {
      nonGeneratedCode: Object.fromEntries(
        [...nonGenCodeByDomain.entries()]
          .sort((a, b) => a[0].localeCompare(b[0]))
          .map(([domain, stats]) => [domain, { ...stats, net: stats.added - stats.deleted }]),
      ),
      activeNonGeneratedCode: Object.fromEntries(
        [...activeCodeByDomain.entries()]
          .sort((a, b) => (b[1].added - b[1].deleted) - (a[1].added - a[1].deleted))
          .map(([domain, stats]) => [domain, { ...stats, net: stats.added - stats.deleted }]),
      ),
    },
    topActiveCodeFiles: options.top > 0 ? topActiveCodeFiles.slice(0, options.top) : [],
    ...(options.listFiles ? { activeCodeFiles: topActiveCodeFiles } : {}),
  }
  console.log(JSON.stringify(payload, null, 2))
  process.exit(0)
}

console.log(`Fork Diff Report (${range})`)
console.log(
  `Base: ${options.base} (${baseSha}) | Head: ${options.head} (${headSha}) | `
  + `Merge-base: ${mergeBaseSha} | Commits ahead: ${String(commitsAhead)}`,
)
console.log('')
console.log('Summary:')
console.log(formatRow('Total diff', total))
console.log(formatRow('Generated / lock / snap', generated))
console.log(formatRow('Non-generated total', nonGenerated))
console.log(formatRow('  - code & config', nonGeneratedByKind.code))
console.log(formatRow('    * active (A/M/R)', activeCode))
console.log(formatRow('    * pure deletions (D)', deletedCode))
console.log(formatRow('  - tests', nonGeneratedByKind.test))
console.log(formatRow('  - docs', nonGeneratedByKind.doc))

console.log('')
console.log('Non-generated code & config by domain (active A/M/R, sorted by net lines):')
const sortedActiveDomains = [...activeCodeByDomain.entries()].sort(
  (a, b) => (b[1].added - b[1].deleted) - (a[1].added - a[1].deleted) || a[0].localeCompare(b[0]),
)
for (const [domain, stats] of sortedActiveDomains) {
  console.log(formatRow(domain, stats))
}

console.log('')
console.log('Non-generated code & config by domain (all statuses incl. deletions):')
const sortedAllDomains = [...nonGenCodeByDomain.entries()].sort((a, b) => a[0].localeCompare(b[0]))
for (const [domain, stats] of sortedAllDomains) {
  console.log(formatRow(domain, stats))
}

if (options.top > 0 && topActiveCodeFiles.length > 0) {
  console.log('')
  console.log(`Top ${String(Math.min(options.top, topActiveCodeFiles.length))} active non-generated code files:`)
  for (const entry of topActiveCodeFiles.slice(0, options.top)) {
    const net = entry.added - entry.deleted
    const netStr = `${net >= 0 ? '+' : ''}${String(net)}`.padStart(6)
    const addStr = `+${String(entry.added)}`.padStart(6)
    const delStr = `-${String(entry.deleted)}`.padStart(6)
    console.log(`  [${entry.status}] ${addStr} ${delStr} (${netStr})  ${entry.domain.padEnd(16)}  ${entry.path}`)
  }
}

if (options.listFiles) {
  console.log('')
  console.log(`All active non-generated code files (${String(topActiveCodeFiles.length)}):`)
  for (const entry of topActiveCodeFiles) {
    console.log(`  [${entry.status}] +${String(entry.added)}/-${String(entry.deleted)}  ${entry.domain}  ${entry.path}`)
  }
}
