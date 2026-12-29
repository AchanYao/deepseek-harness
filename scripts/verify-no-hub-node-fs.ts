/**
 * Static `node:fs` / `fs` anti-regression guard for Cloud Hub workspace, orchestration,
 * protocol, API controller, and tool dispatcher packages.
 *
 * Ensures Hub-side workspace and tool layers route remote machine filesystem access through
 * `ctx.daemonRegistry` / `ctx.fs` instead of introducing direct Hub-local `node:fs` imports.
 * Only a tight, explicitly justified baseline of Hub-local control-plane persistence files
 * and test-file-gated legacy single-host workspace modules is allowlisted.
 *
 * Usage:
 *   pnpm exec tsx scripts/verify-no-hub-node-fs.ts
 *
 * @module scripts/verify-no-hub-node-fs
 */

import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const DEFAULT_ROOT = resolve(import.meta.dirname, '..')

/** Guarded Cloud Hub workspace, orchestration, protocol, API, and tool package source roots. */
export const GUARDED_HUB_SOURCE_ROOTS: readonly string[] = [
  'packages/host/daemon-registry/src',
  'packages/host/sandbox-provider/src',
  'packages/host/session-lease/src',
  'packages/session/session-environment/src',
  'packages/session/working-directory/src',
  'packages/core/daemon-protocol/src',
  'packages/core/tools/src',
  'packages/core/agent/src',
  'packages/core/agent-loop/src',
  'packages/core/session/src',
  'packages/fs/fs/src',
  'packages/fs/tool-fs/src',
  'packages/fs/tool-fs-search/src',
  'packages/fs/tool-str-replace-editor/src',
  'packages/shell/shell/src',
  'packages/shell/shell-env/src',
  'packages/shell/tool-bash/src',
  'packages/shell/tool-bash-persistent/src',
  'packages/shell/tool-pwsh/src',
  'packages/shell/tool-pwsh-persistent/src',
  'packages/jobs/jobs/src',
  'packages/jobs/tool-jobs/src',
  'packages/lsp/lsp/src',
  'packages/lsp/tool-lsp/src',
  'packages/spill/spill/src',
  'packages/spill/spill-policy/src',
  'packages/api/gateway/src',
  'packages/api/job-controller/src',
  'packages/api/session-controller/src',
  'packages/api/terminal-controller/src',
  'packages/api/workspace-controller/src',
  'packages/api/workspace-files/src',
  'packages/workspace/workspace/src',
]

/**
 * Tight allowlist for Hub-local control-plane persistence and local-process test adapters.
 * Workspace/tool execution code must NEVER be added here.
 */
export const HUB_CONTROL_PLANE_FS_ALLOWLIST: Readonly<Record<string, string>> = {
  // Hub-local paired daemon registry & cryptographic identity persistence (~/.dsh/hub).
  'packages/host/daemon-registry/src/store.ts': 'Hub control-plane paired machine & identity store',
  // Hub-local authoritative ~/.dsh/{fs,ro,run} host state filesystem bus.
  'packages/host/daemon-registry/src/dsh-fs.ts': 'Hub authoritative ~/.dsh/{fs,ro,run} state bus',
  // Hub-local ~/.dsh/ro/board/patches archive & ephemeral sandbox persistence.
  'packages/host/sandbox-provider/src/manager.ts': 'Hub patch archive & sandbox provider persistence',
  // Local-process dev/E2E sandbox adapter spawning local dshd processes.
  'packages/host/sandbox-provider/src/adapters/local-process.ts': 'Local-process dev/E2E sandbox adapter',
}

/**
 * Legacy single-host workspace/session modules still gated by existing unit tests & formal manifests.
 * Tracked as a frozen ceiling: no new files may be added, and entries must be removed once migrated.
 */
export const LEGACY_TEST_GATED_WORKSPACE_FS_ALLOWLIST: Readonly<Record<string, string>> = {
  // Local mkdir(cwd) asserted by packages/api/session-controller/tests/agent.host.spec.ts
  // and covered by SessionControllerReaper formal manifest.
  'packages/api/session-controller/src/agent.ts': 'Legacy local mkdir(cwd) gated by agent.host.spec.ts',
  // Local kind:'dir' validation asserted by packages/workspace/workspace/tests/workspace.spec.ts.
  'packages/workspace/workspace/src/environments.ts': 'Legacy local kind:dir stat gated by workspace.spec.ts',
  'packages/workspace/workspace/src/index.ts': 'Legacy local workspace mkdir/stat gated by workspace.spec.ts',
  'packages/workspace/workspace/src/paths.ts': 'Legacy local realpath normalization gated by workspace.spec.ts',
}

const COMBINED_ALLOWLIST: Readonly<Record<string, string>> = {
  ...HUB_CONTROL_PLANE_FS_ALLOWLIST,
  ...LEGACY_TEST_GATED_WORKSPACE_FS_ALLOWLIST,
}

const SOURCE_EXT_RE = /\.(?:ts|tsx|js|mjs|cjs)$/u
const TEST_OR_DECL_RE = /(?:\.(?:spec|test|e2e|perf)\.[cm]?[jt]sx?|\.d\.[cm]?ts)$/u
const SKIP_DIRS = new Set(['node_modules', 'lib', 'dist', 'coverage', 'tests', 'snapshots'])

/** Matches static import/export, dynamic import(), or CommonJS require() of node:fs / fs (/promises). */
const NODE_FS_IMPORT_RE = new RegExp(
  '(?:\\b(?:import|export)\\b[^;\\n]*?\\bfrom\\s*[\'"](?:node:)?fs(?:/promises)?[\'"]'
  + '|\\bimport\\s*[\'"](?:node:)?fs(?:/promises)?[\'"]'
  + '|\\b(?:require|import)\\s*\\(\\s*[\'"](?:node:)?fs(?:/promises)?[\'"]\\s*\\))',
  'u',
)

/** One detected disallowed `node:fs` import hit. */
export interface HubNodeFsHit {
  readonly path: string
  readonly line: number
  readonly snippet: string
}

/** Result returned by {@link verifyNoHubNodeFs}. */
export interface HubNodeFsCheckResult {
  readonly guardedRootCount: number
  readonly scannedFiles: number
  readonly allowlistedHits: number
  readonly violations: readonly HubNodeFsHit[]
  readonly staleAllowlistEntries: readonly string[]
}

function collectSourceFiles(dir: string, out: string[]): void {
  if (!existsSync(dir)) return
  for (const entry of readdirSync(dir)) {
    if (SKIP_DIRS.has(entry)) continue
    const full = join(dir, entry)
    const stat = statSync(full)
    if (stat.isDirectory()) {
      collectSourceFiles(full, out)
      continue
    }
    if (!SOURCE_EXT_RE.test(entry) || TEST_OR_DECL_RE.test(entry)) continue
    out.push(full)
  }
}

function stripBlockCommentsPreservingLines(source: string): string {
  let result = ''
  let i = 0
  let inBlockComment = false
  let inLineComment = false
  let quote: '"' | '\'' | '`' | null = null

  while (i < source.length) {
    const ch = source[i] ?? ''
    const next = source[i + 1] ?? ''

    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false
        result += '  '
        i += 2
      } else {
        result += ch === '\n' ? '\n' : ' '
        i += 1
      }
      continue
    }

    if (inLineComment) {
      if (ch === '\n') {
        inLineComment = false
        result += '\n'
      } else {
        result += ' '
      }
      i += 1
      continue
    }

    if (quote !== null) {
      result += ch
      if (ch === '\\' && i + 1 < source.length) {
        result += next
        i += 2
        continue
      }
      if (ch === quote) {
        quote = null
      }
      i += 1
      continue
    }

    if (ch === '/' && next === '*') {
      inBlockComment = true
      result += '  '
      i += 2
      continue
    }
    if (ch === '/' && next === '/') {
      inLineComment = true
      result += '  '
      i += 2
      continue
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch
    }
    result += ch
    i += 1
  }

  return result
}

function findNodeFsImportHits(relPath: string, rawSource: string): HubNodeFsHit[] {
  const sanitized = stripBlockCommentsPreservingLines(rawSource)
  const rawLines = rawSource.split('\n')
  const sanitizedLines = sanitized.split('\n')
  const hits: HubNodeFsHit[] = []

  // Also check multi-line import blocks (`import {\n ...\n} from 'node:fs/promises'`).
  const multiLineRe = /\b(?:import|export)\s+(?:type\s+)?\{[^}]*\}\s*from\s*['"](?:node:)?fs(?:\/promises)?['"]/gu
  const seenLines = new Set<number>()

  for (const match of sanitized.matchAll(multiLineRe)) {
    const idx = match.index
    let line = 1
    for (let i = 0; i < idx; i += 1) {
      if (sanitized.charCodeAt(i) === 10) line += 1
    }
    if (!seenLines.has(line)) {
      seenLines.add(line)
      hits.push({
        path: relPath,
        line,
        snippet: (rawLines[line - 1] ?? '').trim(),
      })
    }
  }

  for (let i = 0; i < sanitizedLines.length; i += 1) {
    const lineText = sanitizedLines[i] ?? ''
    if (!NODE_FS_IMPORT_RE.test(lineText)) continue
    const lineNum = i + 1
    if (seenLines.has(lineNum)) continue
    seenLines.add(lineNum)
    hits.push({
      path: relPath,
      line: lineNum,
      snippet: (rawLines[i] ?? '').trim(),
    })
  }

  return hits
}

/**
 * Scan guarded Hub workspace, orchestration, protocol, API, and tool package sources for
 * disallowed direct `node:fs` / `fs` imports.
 * @param repoRoot - Repository root directory (defaults to repository root).
 * @returns Structured {@link HubNodeFsCheckResult}.
 */
export function verifyNoHubNodeFs(repoRoot: string = DEFAULT_ROOT): HubNodeFsCheckResult {
  const files: string[] = []
  for (const rootRel of GUARDED_HUB_SOURCE_ROOTS) {
    collectSourceFiles(join(repoRoot, rootRel), files)
  }

  const violations: HubNodeFsHit[] = []
  const seenAllowlisted = new Set<string>()
  let allowlistedHits = 0

  for (const fullPath of files) {
    const relPath = relative(repoRoot, fullPath).replaceAll('\\', '/')
    const text = readFileSync(fullPath, 'utf8')
    const hits = findNodeFsImportHits(relPath, text)
    if (hits.length === 0) continue

    if (COMBINED_ALLOWLIST[relPath] !== undefined) {
      seenAllowlisted.add(relPath)
      allowlistedHits += 1
      continue
    }

    for (const hit of hits) {
      violations.push(hit)
    }
  }

  const staleAllowlistEntries: string[] = []
  for (const allowedRel of Object.keys(COMBINED_ALLOWLIST)) {
    if (!seenAllowlisted.has(allowedRel)) {
      staleAllowlistEntries.push(allowedRel)
    }
  }

  return {
    guardedRootCount: GUARDED_HUB_SOURCE_ROOTS.length,
    scannedFiles: files.length,
    allowlistedHits,
    violations,
    staleAllowlistEntries,
  }
}

const invokedPath = process.argv[1]
const isMain = invokedPath !== undefined && import.meta.url === pathToFileURL(resolve(invokedPath)).href
if (isMain) {
  const result = verifyNoHubNodeFs(DEFAULT_ROOT)
  if (result.violations.length > 0 || result.staleAllowlistEntries.length > 0) {
    console.error('verify-no-hub-node-fs failed:')
    for (const violation of result.violations) {
      console.error(
        `  - Disallowed Hub node:fs import in ${violation.path}:${String(violation.line)} (${violation.snippet})`,
      )
    }
    for (const stale of result.staleAllowlistEntries) {
      console.error(
        `  - Stale node:fs allowlist entry (remove from scripts/verify-no-hub-node-fs.ts): ${stale}`,
      )
    }
    process.exit(1)
  }
  console.log(
    `verify-no-hub-node-fs passed (${String(result.scannedFiles)} files across `
    + `${String(result.guardedRootCount)} Hub workspace/tool roots; `
    + `${String(result.allowlistedHits)} explicitly allowlisted baseline files, 0 violations).`,
  )
}
