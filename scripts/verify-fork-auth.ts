/**
 * Fork anti-regression gate: ensures legacy launch-token and remote-connection auth
 * remain permanently deleted and the server-authoritative session auth invariants hold.
 * @module scripts/verify-fork-auth
 */

import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'

const ROOT = resolve(import.meta.dirname, '..')

const FORBIDDEN_DIRECTORIES = [
  'packages/host/authentication-token',
  'packages/client/remote-connection',
]

const FORBIDDEN_PATTERNS: readonly {
  readonly label: string
  readonly regex: RegExp
  readonly allowedPaths?: readonly string[]
}[] = [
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

const SCAN_ROOTS = ['packages', 'apps']

function collectFiles(dir: string, out: string[]): void {
  if (!existsSync(dir)) return
  for (const entry of readdirSync(dir)) {
    if (SKIP_DIRS.has(entry)) continue
    const full = join(dir, entry)
    const stat = statSync(full)
    if (stat.isDirectory()) {
      collectFiles(full, out)
      continue
    }
    if (/\.(?:ts|tsx|js|mjs|cjs|json|yml|yaml)$/u.test(entry)) {
      out.push(full)
    }
  }
}

const failures: string[] = []

// 1. Forbidden legacy auth directories must stay deleted.
for (const rel of FORBIDDEN_DIRECTORIES) {
  if (existsSync(join(ROOT, rel))) {
    failures.push(`Legacy auth directory must remain deleted: ${rel}`)
  }
}

// 2. Scan production source and config files for forbidden legacy auth references.
const files: string[] = []
for (const root of SCAN_ROOTS) {
  collectFiles(join(ROOT, root), files)
}
for (const full of files) {
  const rel = relative(ROOT, full).replaceAll('\\', '/')
  if (rel.startsWith('packages/extensions/cordis-')) continue
  const text = readFileSync(full, 'utf8')
  for (const rule of FORBIDDEN_PATTERNS) {
    if (rule.allowedPaths?.includes(rel)) continue
    if (rule.regex.test(text)) {
      failures.push(`Forbidden ${rule.label} found in ${rel}`)
    }
  }
}

// 3. Web bundle must mount host-authentication-session and omit legacy auth plugins.
const webPatchPath = join(ROOT, 'packages/bundle/web-app/cordis.patch.yml')
const webPatch = readFileSync(webPatchPath, 'utf8')
if (!webPatch.includes('@deepseek-ai/dsh-host-authentication-session')) {
  failures.push('packages/bundle/web-app/cordis.patch.yml must mount @deepseek-ai/dsh-host-authentication-session')
}
if (webPatch.includes('authentication-token') || webPatch.includes('remote-connection')) {
  failures.push('packages/bundle/web-app/cordis.patch.yml must not reference authentication-token or remote-connection')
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

// 5. New authentication-session host plugin must exist and keep all /api/auth/* routes required.
const authSessionEntry = join(ROOT, 'packages/host/authentication-session/src/index.ts')
if (!existsSync(authSessionEntry)) {
  failures.push('Missing required plugin entry: packages/host/authentication-session/src/index.ts')
} else {
  const authSrc = readFileSync(authSessionEntry, 'utf8')
  const apiRouteMatches = authSrc.matchAll(/path:\s*(?:'(\/api\/[^']+)'|SESSIONS_PREFIX_PATH)[\s\S]{0,120}?auth:\s*'([^']+)'/gu)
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
    failures.push(`Expected at least 8 protected /api/auth/* routes in authentication-session, found ${String(checkedApiRoutes)}`)
  }
}

// 6. Desktop private IPC auth must never be mounted in web-app bundle.
if (webPatch.includes('authentication-desktop')) {
  failures.push('packages/bundle/web-app/cordis.patch.yml must not mount host-authentication-desktop')
}

// 7. AGENTS.md must preserve the fork authentication policy section.
const agentsMd = readFileSync(join(ROOT, 'AGENTS.md'), 'utf8')
if (!agentsMd.includes('## Fork policy: session-based authentication')) {
  failures.push('AGENTS.md must retain the "## Fork policy: session-based authentication" policy section')
}

if (failures.length > 0) {
  console.error('verify-fork-auth failed:')
  for (const failure of failures) {
    console.error(`  - ${failure}`)
  }
  process.exit(1)
}

console.log('verify-fork-auth passed: legacy auth removed, session auth and static/plugin route boundaries verified.')
