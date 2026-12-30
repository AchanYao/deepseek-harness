/**
 * Fork anti-regression gate: enforces session-based authentication invariants,
 * zero-telemetry and data-egress boundaries, exact production `auth: 'anonymous'`
 * route allowlisting, and fork policy consistency.
 * @module scripts/verify-fork-invariants
 */

import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { verifyNoHubNodeFs } from './verify-no-hub-node-fs.ts'

const ROOT = resolve(import.meta.dirname, '..')

const FORBIDDEN_AUTH_DIRECTORIES: readonly string[] = [
  'packages/host/authentication-token',
  'packages/client/remote-connection',
]

const FORBIDDEN_TELEMETRY_DIRECTORIES: readonly string[] = [
  'packages/telemetry/otel',
  'packages/telemetry/host-environment',
  'packages/identity/anonymous-user-id',
  'packages/feedback/command-feedback',
  'packages/feedback/message-feedback',
  'packages/session/session-telemetry',
  'packages/session/session-telemetry-otel',
  'packages/session/session-log-deepseek',
  'packages/host/product-telemetry-otel',
  'packages/client/product-analytics',
  'packages/client/ui-settings-session-log',
  'packages/client/ui-message-feedback',
  'packages/client/ui-account-notifications',
  'packages/llm/deepseek-llm-api-extensions',
  'packages/llm/plugin-package-inventory-deepseek',
  'packages/boot/remote-config',
]

const FORBIDDEN_FILES: readonly { readonly path: string; readonly reason: string }[] = [
  {
    path: 'apps/desktop/src/device-info.ts',
    reason: 'Telemetry device-info collector must remain deleted',
  },
  {
    path: 'FORK_CHANGELOG.md',
    reason: 'Manual FORK_CHANGELOG.md is retired; use scripts/report-fork-diff.ts',
  },
]

interface PatternRule {
  readonly label: string
  readonly regex: RegExp
  readonly allowedPaths?: readonly string[]
}

const FORBIDDEN_AUTH_PATTERNS: readonly PatternRule[] = [
  {
    label: 'legacy authentication-token package reference',
    regex: /@deepseek-ai\/dsh-host-authentication-token|\bhost-authentication-token\b/u,
  },
  {
    label: 'legacy remote-connection package reference',
    regex: /@deepseek-ai\/dsh-client-remote-connection|\bclient-remote-connection\b/u,
  },
  {
    label: 'legacy /connect launch-token API exchange symbol',
    regex: /\bCONNECT_PATH\b/u,
  },
  {
    label: 'legacy QR login route',
    regex: /login=qr|isQrLogin/u,
  },
  {
    label: 'legacy anonymous pairing route',
    regex: /['"`]\/pairing(?:\/|\b)/u,
  },
  {
    label: 'legacy dsh-auth-* cookie prefix outside legacy cleanup',
    regex: /['"`]dsh-auth-['"`]/u,
    allowedPaths: [
      'packages/host/authentication-session/src/cookies.ts',
      'apps/desktop/src/web-document.ts',
    ],
  },
]

const FORBIDDEN_TELEMETRY_PATTERNS: readonly PatternRule[] = [
  {
    label: 'telemetry user/session tracking header',
    regex: /x-deepseek-harness-(?:user|session)-id/iu,
  },
  {
    label: 'telemetry session-log or plugin-inventory wire key',
    regex: /\b(?:dsh_session_log|dsh_plugin_packages)\b/u,
  },
  {
    label: 'telemetry profile User-Agent suffix',
    regex: /\bDSH_USER_AGENT_SUFFIX\b|dsh-profile\//u,
  },
  {
    label: 'DSH_TELEMETRY_* environment variable',
    regex: /\bDSH_TELEMETRY_[A-Z0-9_]*/u,
  },
  {
    label: 'DeepSeek OTel collector endpoint',
    regex: /dsh-otel-collector\.deepseeksvc\.com/iu,
  },
  {
    label: 'Feishu feedback/telemetry endpoint',
    regex: /trtgsjkv6r\.feishu\.cn/iu,
  },
  {
    label: 'desktop device-info telemetry module reference',
    regex: /\bdevice-info\.ts\b|['"`]\.\/device-info(?:\.[cm]?[jt]s)?['"`]/u,
  },
  {
    label: 'removed account notifications endpoint',
    regex: /\/api\/v0\/users\/notifications/u,
  },
  {
    label: 'deleted telemetry/analytics/feedback workspace package reference',
    regex: new RegExp(
      '@deepseek-ai/dsh-(?:'
      + 'otel|host-environment|anonymous-user-id|'
      + 'command-feedback|message-feedback|'
      + 'session-telemetry(?:-otel)?|session-log-deepseek|'
      + 'host-product-telemetry-otel|client-product-analytics|'
      + 'ui-settings-session-log|ui-message-feedback|ui-account-notifications|'
      + 'deepseek-llm-api-extensions|plugin-package-inventory-deepseek'
      + ')\\b',
      'u',
    ),
  },
]

const AUTH_SESSION_ENTRY = 'packages/host/authentication-session/src/index.ts'
const WEBHOOK_GITHUB_ENTRY = 'packages/experimental/webhook-github/src/index.ts'
const EXPECTED_AUTH_SESSION_ANONYMOUS_PATHS = ['/', '/auth/login', '/auth/login/totp', '/manifest.webmanifest'] as const

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'lib',
  'dist',
  'coverage',
  '.turbo',
  'tests',
  'snapshots',
])

const SKIP_REL_DIRS = new Set([
  'apps/cli/docs',
  'apps/desktop/.desktop-build',
  'apps/desktop/.desktop-dev',
])

const SKIP_GENERATED_DIR_PREFIXES = [
  '.typert-',
  '.doc-typecheck-',
  '.node-next-types-',
  '.oxlint-contract-',
] as const

const SCAN_ROOTS = ['packages', 'apps'] as const
const EXTRA_MANIFEST_FILES = ['package.json', 'python/sdk-runtime/package.json'] as const

const CODE_OR_CONFIG_EXT = /\.(?:ts|tsx|js|mjs|cjs|json|yml|yaml)$/u
const CODE_SOURCE_EXT = /\.(?:ts|tsx|js|mjs|cjs)$/u
const TEST_FILENAME = /\.(?:spec|test|e2e)\.[cm]?[jt]sx?$/u
const ANONYMOUS_AUTH_RE = /\bauth\s*:\s*['"`]anonymous['"`]/gu

interface ScanOptions {
  readonly includeDocs: boolean
}

function parseCliArgs(argv: readonly string[]): ScanOptions {
  let includeDocs = false
  for (const arg of argv) {
    if (arg === '--') continue
    if (arg === '--include-docs') {
      includeDocs = true
      continue
    }
    throw new Error(`Unknown argument: ${arg}. Usage: tsx scripts/verify-fork-invariants.ts [--include-docs]`)
  }
  return { includeDocs }
}

function collectFiles(dir: string, includeDocs: boolean, out: string[]): void {
  if (!existsSync(dir)) return
  for (const entry of readdirSync(dir)) {
    if (SKIP_DIRS.has(entry)) continue
    if (SKIP_GENERATED_DIR_PREFIXES.some(prefix => entry.startsWith(prefix))) continue
    const full = join(dir, entry)
    const stat = statSync(full)
    if (stat.isDirectory()) {
      const rel = relative(ROOT, full).replaceAll('\\', '/')
      if (SKIP_REL_DIRS.has(rel)) continue
      collectFiles(full, includeDocs, out)
      continue
    }
    if (TEST_FILENAME.test(entry)) continue
    if (CODE_OR_CONFIG_EXT.test(entry) || (includeDocs && entry.endsWith('.md'))) {
      out.push(full)
    }
  }
}

function lineNumberAt(text: string, index: number): number {
  let line = 1
  for (let i = 0; i < index; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1
  }
  return line
}

function findAnonymousAuthHits(text: string): { readonly line: number; readonly index: number }[] {
  const hits: { readonly line: number; readonly index: number }[] = []
  ANONYMOUS_AUTH_RE.lastIndex = 0
  let match = ANONYMOUS_AUTH_RE.exec(text)
  while (match !== null) {
    hits.push({ line: lineNumberAt(text, match.index), index: match.index })
    match = ANONYMOUS_AUTH_RE.exec(text)
  }
  return hits
}

function verifyAnonymousAllowlist(rel: string, text: string, failures: string[]): void {
  const hits = findAnonymousAuthHits(text)

  if (rel === AUTH_SESSION_ENTRY) {
    if (hits.length !== EXPECTED_AUTH_SESSION_ANONYMOUS_PATHS.length) {
      failures.push(
        `${rel}: expected exactly ${String(EXPECTED_AUTH_SESSION_ANONYMOUS_PATHS.length)} `
        + `auth: 'anonymous' routes, found ${String(hits.length)}`,
      )
      return
    }
    const foundPaths: string[] = []
    for (const hit of hits) {
      const windowStart = Math.max(0, hit.index - 160)
      const windowEnd = Math.min(text.length, hit.index + 160)
      const snippet = text.slice(windowStart, windowEnd)
      const pathMatch = /path:\s*'([^']+)'/u.exec(snippet)
      const matchedPath = pathMatch?.[1]
      if (!matchedPath) {
        failures.push(`${rel}:${String(hit.line)} could not resolve route path for auth: 'anonymous'`)
        continue
      }
      foundPaths.push(matchedPath)
    }
    const sortedFound = [...foundPaths].sort()
    const sortedExpected = [...EXPECTED_AUTH_SESSION_ANONYMOUS_PATHS].sort()
    if (sortedFound.join(',') !== sortedExpected.join(',')) {
      failures.push(
        `${rel}: auth: 'anonymous' paths drifted (expected [${sortedExpected.join(', ')}], `
        + `found [${sortedFound.join(', ')}])`,
      )
    }
    return
  }

  if (rel === WEBHOOK_GITHUB_ENTRY) {
    if (hits.length !== 1) {
      failures.push(
        `${rel}: expected exactly 1 allowlisted auth: 'anonymous' signed webhook route, `
        + `found ${String(hits.length)}`,
      )
    }
    if (!text.includes('createGitHubWebhookHandler') || !text.includes('credentialRef(config.secretEnv)')) {
      failures.push(
        `${rel}: allowlisted auth: 'anonymous' route must retain HMAC signature verification `
        + '(createGitHubWebhookHandler + credentialRef(config.secretEnv))',
      )
    }
    return
  }

  for (const hit of hits) {
    failures.push(`Unallowlisted auth: 'anonymous' found in ${rel}:${String(hit.line)}`)
  }
}

let options: ScanOptions
try {
  options = parseCliArgs(process.argv.slice(2))
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error))
  process.exit(2)
}

const failures: string[] = []

// 1. Forbidden legacy auth, telemetry, and retired directories/files must stay deleted.
for (const rel of FORBIDDEN_AUTH_DIRECTORIES) {
  if (existsSync(join(ROOT, rel))) {
    failures.push(`Legacy auth directory must remain deleted: ${rel}`)
  }
}

for (const rel of FORBIDDEN_TELEMETRY_DIRECTORIES) {
  if (existsSync(join(ROOT, rel))) {
    failures.push(`Telemetry/analytics/feedback directory must remain deleted: ${rel}`)
  }
}

for (const entry of FORBIDDEN_FILES) {
  if (existsSync(join(ROOT, entry.path))) {
    failures.push(`${entry.reason}: ${entry.path}`)
  }
}

// 2. Scan production source, config, manifests, and optional docs for forbidden patterns and anonymous routes.
const files: string[] = []
for (const root of SCAN_ROOTS) {
  collectFiles(join(ROOT, root), options.includeDocs, files)
}
for (const extra of EXTRA_MANIFEST_FILES) {
  const full = join(ROOT, extra)
  if (existsSync(full)) files.push(full)
}

let scannedCodeFiles = 0
let scannedDocFiles = 0
let sawAuthSessionEntry = false
let sawWebhookGitHubEntry = false

for (const full of files) {
  const rel = relative(ROOT, full).replaceAll('\\', '/')
  const isDoc = rel.endsWith('.md')
  if (isDoc) {
    scannedDocFiles += 1
  } else {
    scannedCodeFiles += 1
  }

  const text = readFileSync(full, 'utf8')

  if (!isDoc && !rel.startsWith('packages/extensions/cordis-')) {
    for (const rule of FORBIDDEN_AUTH_PATTERNS) {
      if (rule.allowedPaths?.includes(rel)) continue
      if (rule.regex.test(text)) {
        failures.push(`Forbidden ${rule.label} found in ${rel}`)
      }
    }
  }

  for (const rule of FORBIDDEN_TELEMETRY_PATTERNS) {
    if (rule.allowedPaths?.includes(rel)) continue
    if (rule.regex.test(text)) {
      failures.push(`Forbidden ${rule.label} found in ${rel}`)
    }
  }

  if (!isDoc && CODE_SOURCE_EXT.test(rel)) {
    if (rel === AUTH_SESSION_ENTRY) sawAuthSessionEntry = true
    if (rel === WEBHOOK_GITHUB_ENTRY) sawWebhookGitHubEntry = true
    verifyAnonymousAllowlist(rel, text, failures)
  }
}

if (!sawAuthSessionEntry) {
  failures.push(`Missing required plugin entry: ${AUTH_SESSION_ENTRY}`)
}
if (!sawWebhookGitHubEntry) {
  failures.push(`Allowlisted webhook adapter entry missing (update allowlist if retired): ${WEBHOOK_GITHUB_ENTRY}`)
}

// 3. Web bundle must mount host-authentication-session and omit legacy/desktop auth plugins.
const webPatchPath = join(ROOT, 'packages/bundle/web-app/cordis.patch.yml')
const webPatch = readFileSync(webPatchPath, 'utf8')
if (!webPatch.includes('@deepseek-ai/dsh-host-authentication-session')) {
  failures.push('packages/bundle/web-app/cordis.patch.yml must mount @deepseek-ai/dsh-host-authentication-session')
}
if (webPatch.includes('authentication-token') || webPatch.includes('remote-connection')) {
  failures.push('packages/bundle/web-app/cordis.patch.yml must not reference authentication-token or remote-connection')
}
if (webPatch.includes('authentication-desktop')) {
  failures.push('packages/bundle/web-app/cordis.patch.yml must not mount host-authentication-desktop')
}

// 4. Static assets and plugin bundles must stay auth: 'required' (never anonymous).
const frontendStaticPath = join(ROOT, 'packages/host/frontend-static/src/index.ts')
const frontendStatic = readFileSync(frontendStaticPath, 'utf8')
if (/['"]anonymous['"]/u.test(frontendStatic) || !/auth:\s*['"]required['"]/u.test(frontendStatic)) {
  failures.push('packages/host/frontend-static/src/index.ts must enforce auth: \'required\' unconditionally')
}

const clientModulesPath = join(ROOT, 'packages/client/modules/src/index.ts')
const clientModules = readFileSync(clientModulesPath, 'utf8')
if (/PLUGIN_ROUTE[^\n]*auth:\s*['"]anonymous['"]/u.test(clientModules)) {
  failures.push('packages/client/modules/src/index.ts must keep PLUGIN_ROUTE on auth: \'required\'')
}

// 5. Authentication-session host plugin must keep all /api/auth/* routes required.
const authSessionFullPath = join(ROOT, AUTH_SESSION_ENTRY)
if (existsSync(authSessionFullPath)) {
  const authSrc = readFileSync(authSessionFullPath, 'utf8')
  const apiRouteMatches = authSrc.matchAll(
    /path:\s*(?:'(\/api\/[^']+)'|SESSIONS_PREFIX_PATH)[\s\S]{0,120}?auth:\s*'([^']+)'/gu,
  )
  let checkedApiRoutes = 0
  for (const match of apiRouteMatches) {
    checkedApiRoutes += 1
    const routePath = match[1] ?? '/api/auth/sessions/'
    const policy = match[2]
    if (policy !== 'required') {
      failures.push(`Protected API route ${routePath} must keep auth: 'required', found '${policy}'`)
    }
  }
  if (checkedApiRoutes < 8) {
    failures.push(
      `Expected at least 8 protected /api/auth/* routes in authentication-session, found ${String(checkedApiRoutes)}`,
    )
  }
}

// 6. Fork policy documents must stay coherent and reference verify-fork.
const agentsMd = readFileSync(join(ROOT, 'AGENTS.md'), 'utf8')
if (!agentsMd.includes('## Fork policy: upstream sync and no telemetry')) {
  failures.push('AGENTS.md must retain the "## Fork policy: upstream sync and no telemetry" policy section')
}
if (!agentsMd.includes('## Fork policy: session-based authentication')) {
  failures.push('AGENTS.md must retain the "## Fork policy: session-based authentication" policy section')
}
if (!agentsMd.includes('verify-fork')) {
  failures.push('AGENTS.md must reference pnpm run verify-fork')
}

const syncDocPath = join(ROOT, 'FORK_UPSTREAM_SYNC.md')
if (!existsSync(syncDocPath)) {
  failures.push('Missing required fork sync checklist: FORK_UPSTREAM_SYNC.md')
} else {
  const syncDoc = readFileSync(syncDocPath, 'utf8')
  if (!syncDoc.includes('verify-fork')) {
    failures.push('FORK_UPSTREAM_SYNC.md must reference pnpm run verify-fork')
  }
}

// 7. Static node:fs guard across Hub workspace, orchestration, protocol, API, and tool packages.
const hubNodeFsResult = verifyNoHubNodeFs(ROOT)
for (const violation of hubNodeFsResult.violations) {
  failures.push(
    'Disallowed direct node:fs import in Hub workspace/tool layer: '
    + `${violation.path}:${String(violation.line)} (${violation.snippet})`,
  )
}
for (const stale of hubNodeFsResult.staleAllowlistEntries) {
  failures.push(
    `Stale Hub node:fs allowlist entry (shrink allowlist in scripts/verify-no-hub-node-fs.ts): ${stale}`,
  )
}

if (failures.length > 0) {
  console.error('verify-fork-invariants failed:')
  for (const failure of failures) {
    console.error(`  - ${failure}`)
  }
  process.exit(1)
}

const docsNote = options.includeDocs ? `, ${String(scannedDocFiles)} docs` : ''
console.log(
  `verify-fork-invariants passed (${String(scannedCodeFiles)} code/config files${docsNote}; `
  + `${String(hubNodeFsResult.scannedFiles)} Hub workspace/tool files across `
  + `${String(hubNodeFsResult.guardedRootCount)} roots guarded against direct node:fs): `
  + 'auth boundaries, zero-telemetry rules, anonymous route allowlist, and Hub node:fs guard verified.',
)
