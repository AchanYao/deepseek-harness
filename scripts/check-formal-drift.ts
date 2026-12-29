/**
 * Host runtime formal verification drift gate: validates `.agents/skills/verify-host-runtime-formal/spec/manifest.json`
 * integrity, verifies referenced TLA+ spec/cfg/view files exist, and compares 64-character lowercase SHA-256 digests
 * for every covered source file against disk.
 *
 * Usage:
 *   pnpm run check:formal-drift
 *   pnpm run check:formal-drift -- --strict
 *   pnpm run check:formal-drift -- --model AuthSessionLifecycle --strict
 *   pnpm run check:formal-drift -- --json
 *   pnpm run check:formal-drift -- --update-manifest [--model <Name>]
 *
 * @module scripts/check-formal-drift
 */

import { createHash } from 'node:crypto'
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { isAbsolute, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const DEFAULT_ROOT = resolve(import.meta.dirname, '..')

/** Default repository-relative path to the host runtime formal verification manifest. */
export const DEFAULT_MANIFEST_PATH = '.agents/skills/verify-host-runtime-formal/spec/manifest.json'

const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/u

/** Classification of a single drift or integrity finding for a model. */
export type DriftFindingKind =
  | 'DRIFT'
  | 'MISSING_SOURCE'
  | 'MISSING_SPEC'
  | 'INVALID_DIGEST'

/** Lifecycle stage for a formal model declared in `pendingModels` (pre-implementation or implemented multi-machine extension). */
export type PendingModelStage = 'design-stage' | 'protocol-pending' | 'implemented'

/** One model entry declared inside `spec/manifest.json`. */
export interface FormalModelManifestEntry {
  readonly spec: string
  readonly cfg: string
  readonly view?: string
  readonly coveredFiles: Readonly<Record<string, string>>
}

/** One extension formal model entry declared under `pendingModels`. */
export interface FormalPendingModelManifestEntry {
  readonly spec: string
  readonly cfg: string
  readonly view?: string
  readonly status: PendingModelStage
  readonly coveredFiles?: Readonly<Record<string, string>>
  readonly plannedCoveredFiles?: readonly string[]
}

/** Parsed schema v1 formal verification manifest. */
export interface FormalManifest {
  readonly schemaVersion: 1
  readonly skill: string
  readonly models: Readonly<Record<string, FormalModelManifestEntry>>
  readonly pendingModels?: Readonly<Record<string, FormalPendingModelManifestEntry>>
}

/** One detected drift, missing file, or invalid digest finding. */
export interface DriftFinding {
  readonly model: string
  readonly kind: DriftFindingKind
  readonly path: string
  readonly detail: string
  readonly expected?: string
  readonly actual?: string
}

/** Check summary for a single formal model. */
export interface ModelCheckResult {
  readonly model: string
  readonly status: 'ok' | 'drifted' | 'invalid'
  readonly lifecycle?: PendingModelStage
  readonly spec: string
  readonly cfg: string
  readonly view?: string
  readonly coveredFileCount: number
  readonly findings: readonly DriftFinding[]
}

/** Aggregate report produced by {@link checkFormalDrift}. */
export interface FormalDriftReport {
  readonly schemaVersion: 1
  readonly skill: string
  readonly manifestPath: string
  readonly strict: boolean
  readonly allowMissingSpecs: boolean
  readonly checkedModels: number
  readonly driftedModels: number
  readonly invalidModels: number
  readonly findingCount: number
  readonly status: 'ok' | 'drifted' | 'invalid'
  readonly models: readonly ModelCheckResult[]
}

/** One covered file whose SHA-256 digest changed during `--update-manifest`. */
export interface ManifestDigestUpdate {
  readonly model: string
  readonly path: string
  readonly previous: string
  readonly updated: string
}

/** Result returned by {@link updateFormalManifest}. */
export interface UpdateManifestResult {
  readonly manifestPath: string
  readonly selectedModels: readonly string[]
  readonly updatedFiles: readonly ManifestDigestUpdate[]
  readonly unchangedFiles: number
}

/** Parsed CLI flags for `scripts/check-formal-drift.ts`. */
export interface CliOptions {
  readonly root: string
  readonly manifestPath: string
  readonly strict: boolean
  readonly json: boolean
  readonly updateManifest: boolean
  readonly allowMissingSpecs: boolean
  readonly models: readonly string[]
  readonly help: boolean
}

/** Options for {@link checkFormalDrift}. */
export interface CheckFormalDriftOptions {
  readonly root?: string
  readonly manifestPath?: string
  readonly strict?: boolean
  readonly allowMissingSpecs?: boolean
  readonly models?: readonly string[]
}

/** Options for {@link updateFormalManifest}. */
export interface UpdateFormalManifestOptions {
  readonly root?: string
  readonly manifestPath?: string
  readonly models?: readonly string[]
}

/** Output sinks for {@link runCli}. */
export interface CliIo {
  readonly stdout: (text: string) => void
  readonly stderr: (text: string) => void
}

function usageText(): string {
  return [
    'Usage: tsx scripts/check-formal-drift.ts [options]',
    '',
    'Options:',
    '  --strict               Exit with code 1 when any drift or missing file is found',
    '  --json                 Emit machine-readable JSON output',
    '  --model <name>         Filter to one model (repeatable or comma-separated)',
    '  --update-manifest      Recompute covered file SHA-256 digests and write manifest.json',
    '  --allow-missing-specs  Skip existence checks for spec/cfg/view files',
    `  --manifest <path>      Manifest path relative to root (default: ${DEFAULT_MANIFEST_PATH})`,
    '  --root <dir>           Repository root directory (default: repo root)',
    '  -h, --help             Show this help message',
  ].join('\n')
}

function asPlainRecord(value: unknown): Record<string, unknown> | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined
  return value as Record<string, unknown>
}

function normalizeRelativePath(rawPath: string, label: string, repoRoot: string): string {
  const normalized = rawPath.replaceAll('\\', '/').trim()
  if (normalized.length === 0) {
    throw new Error(`${label} must be a non-empty repository-relative path`)
  }
  if (isAbsolute(normalized) || normalized.startsWith('/')) {
    throw new Error(`${label} must be relative to the repository root: ${rawPath}`)
  }
  const abs = resolve(repoRoot, normalized)
  const rel = relative(repoRoot, abs).replaceAll('\\', '/')
  if (rel === '' || rel === '..' || rel.startsWith('../') || isAbsolute(rel)) {
    throw new Error(`${label} escapes the repository root: ${rawPath}`)
  }
  return rel
}

function isRegularFile(absPath: string): boolean {
  if (!existsSync(absPath)) return false
  return statSync(absPath).isFile()
}

/**
 * Return `true` when `value` is a 64-character lowercase hexadecimal SHA-256 digest.
 * Rejects 7-to-40-character Git commit hashes, uppercase hex, and malformed digests.
 * @param value - Candidate digest string.
 * @returns Whether `value` is a valid lowercase SHA-256 hex string.
 */
export function isSha256Hex(value: string): boolean {
  return SHA256_HEX_PATTERN.test(value)
}

/**
 * Compute the 64-character lowercase SHA-256 digest of a file on disk.
 * @param absPath - Absolute path to the file.
 * @returns Lowercase 64-character hex digest.
 */
export function computeFileSha256(absPath: string): string {
  return createHash('sha256').update(readFileSync(absPath)).digest('hex')
}

/**
 * Parse and validate the formal verification manifest JSON file.
 * @param repoRoot - Repository root used to resolve and contain paths.
 * @param manifestPath - Repository-relative (or absolute) path to `manifest.json`.
 * @returns Validated {@link FormalManifest}.
 */
export function loadFormalManifest(
  repoRoot: string = DEFAULT_ROOT,
  manifestPath: string = DEFAULT_MANIFEST_PATH,
): FormalManifest {
  const resolvedManifest = isAbsolute(manifestPath) ? manifestPath : resolve(repoRoot, manifestPath)
  if (!isRegularFile(resolvedManifest)) {
    throw new Error(`Formal manifest not found: ${manifestPath}`)
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(readFileSync(resolvedManifest, 'utf8'))
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error)
    throw new Error(`Failed to parse formal manifest ${manifestPath}: ${detail}`)
  }

  const rootObj = asPlainRecord(parsed)
  if (rootObj === undefined) {
    throw new Error(`Formal manifest ${manifestPath} must be a JSON object`)
  }
  if (rootObj.schemaVersion !== 1) {
    throw new Error(`Formal manifest ${manifestPath} has unsupported schemaVersion: ${String(rootObj.schemaVersion)}`)
  }
  if (typeof rootObj.skill !== 'string' || rootObj.skill.trim().length === 0) {
    throw new Error(`Formal manifest ${manifestPath} must declare a non-empty string "skill"`)
  }

  const rawModels = asPlainRecord(rootObj.models)
  if (rawModels === undefined || Object.keys(rawModels).length === 0) {
    throw new Error(`Formal manifest ${manifestPath} must declare at least one model under "models"`)
  }

  const models: Record<string, FormalModelManifestEntry> = {}
  for (const [modelName, rawEntry] of Object.entries(rawModels)) {
    if (modelName.trim().length === 0) {
      throw new Error(`Formal manifest ${manifestPath} contains an empty model name`)
    }
    const entryObj = asPlainRecord(rawEntry)
    if (entryObj === undefined) {
      throw new Error(`Model "${modelName}" in ${manifestPath} must be an object`)
    }
    if (typeof entryObj.spec !== 'string') {
      throw new Error(`Model "${modelName}" in ${manifestPath} must declare string "spec"`)
    }
    if (typeof entryObj.cfg !== 'string') {
      throw new Error(`Model "${modelName}" in ${manifestPath} must declare string "cfg"`)
    }
    if (entryObj.view !== undefined && typeof entryObj.view !== 'string') {
      throw new Error(`Model "${modelName}" in ${manifestPath} has non-string "view"`)
    }

    const rawCovered = asPlainRecord(entryObj.coveredFiles)
    if (rawCovered === undefined || Object.keys(rawCovered).length === 0) {
      throw new Error(`Model "${modelName}" in ${manifestPath} must declare at least one entry in "coveredFiles"`)
    }

    const coveredFiles: Record<string, string> = {}
    for (const [filePath, digest] of Object.entries(rawCovered)) {
      if (typeof digest !== 'string') {
        throw new Error(`Model "${modelName}" coveredFile "${filePath}" must map to a string digest`)
      }
      const normalizedFile = normalizeRelativePath(filePath, `Model "${modelName}" coveredFile`, repoRoot)
      coveredFiles[normalizedFile] = digest
    }

    const spec = normalizeRelativePath(entryObj.spec, `Model "${modelName}" spec`, repoRoot)
    const cfg = normalizeRelativePath(entryObj.cfg, `Model "${modelName}" cfg`, repoRoot)
    const view = entryObj.view === undefined
      ? undefined
      : normalizeRelativePath(entryObj.view, `Model "${modelName}" view`, repoRoot)

    models[modelName] = {
      spec,
      cfg,
      ...(view !== undefined ? { view } : {}),
      coveredFiles,
    }
  }

  let pendingModels: Record<string, FormalPendingModelManifestEntry> | undefined
  if (rootObj.pendingModels !== undefined) {
    const rawPending = asPlainRecord(rootObj.pendingModels)
    if (rawPending === undefined) {
      throw new Error(`Formal manifest ${manifestPath} "pendingModels" must be an object`)
    }
    const parsedPending: Record<string, FormalPendingModelManifestEntry> = {}
    for (const [modelName, rawEntry] of Object.entries(rawPending)) {
      if (modelName.trim().length === 0) {
        throw new Error(`Formal manifest ${manifestPath} contains an empty pending model name`)
      }
      if (models[modelName] !== undefined) {
        throw new Error(
          `Pending model "${modelName}" in ${manifestPath} duplicates an entry in "models"`,
        )
      }
      const entryObj = asPlainRecord(rawEntry)
      if (entryObj === undefined) {
        throw new Error(`Pending model "${modelName}" in ${manifestPath} must be an object`)
      }
      if (typeof entryObj.spec !== 'string') {
        throw new Error(`Pending model "${modelName}" in ${manifestPath} must declare string "spec"`)
      }
      if (typeof entryObj.cfg !== 'string') {
        throw new Error(`Pending model "${modelName}" in ${manifestPath} must declare string "cfg"`)
      }
      if (entryObj.view !== undefined && typeof entryObj.view !== 'string') {
        throw new Error(`Pending model "${modelName}" in ${manifestPath} has non-string "view"`)
      }
      if (
        entryObj.status !== 'design-stage'
        && entryObj.status !== 'protocol-pending'
        && entryObj.status !== 'implemented'
      ) {
        throw new Error(
          `Pending model "${modelName}" in ${manifestPath} must declare status "design-stage", "protocol-pending", or "implemented"`,
        )
      }

      let coveredFiles: Record<string, string> | undefined
      if (entryObj.coveredFiles !== undefined) {
        const rawCovered = asPlainRecord(entryObj.coveredFiles)
        if (rawCovered === undefined || Object.keys(rawCovered).length === 0) {
          throw new Error(
            `Pending model "${modelName}" in ${manifestPath} "coveredFiles" must be a non-empty object`,
          )
        }
        coveredFiles = {}
        for (const [filePath, digest] of Object.entries(rawCovered)) {
          if (typeof digest !== 'string') {
            throw new Error(`Pending model "${modelName}" coveredFile "${filePath}" must map to a string digest`)
          }
          const normalizedFile = normalizeRelativePath(filePath, `Pending model "${modelName}" coveredFile`, repoRoot)
          coveredFiles[normalizedFile] = digest
        }
      } else if (entryObj.status === 'implemented') {
        throw new Error(
          `Pending model "${modelName}" in ${manifestPath} with status "implemented" must declare non-empty "coveredFiles"`,
        )
      }

      let plannedCoveredFiles: string[] | undefined
      if (entryObj.plannedCoveredFiles !== undefined) {
        if (!Array.isArray(entryObj.plannedCoveredFiles)) {
          throw new Error(
            `Pending model "${modelName}" in ${manifestPath} "plannedCoveredFiles" must be a string array`,
          )
        }
        plannedCoveredFiles = entryObj.plannedCoveredFiles.map((rawPlanned, idx) => {
          if (typeof rawPlanned !== 'string') {
            throw new Error(
              `Pending model "${modelName}" plannedCoveredFiles[${idx}] must be a string`,
            )
          }
          return normalizeRelativePath(
            rawPlanned,
            `Pending model "${modelName}" plannedCoveredFiles[${idx}]`,
            repoRoot,
          )
        })
      }

      const spec = normalizeRelativePath(entryObj.spec, `Pending model "${modelName}" spec`, repoRoot)
      const cfg = normalizeRelativePath(entryObj.cfg, `Pending model "${modelName}" cfg`, repoRoot)
      const view = entryObj.view === undefined
        ? undefined
        : normalizeRelativePath(entryObj.view, `Pending model "${modelName}" view`, repoRoot)

      parsedPending[modelName] = {
        spec,
        cfg,
        ...(view !== undefined ? { view } : {}),
        status: entryObj.status,
        ...(coveredFiles !== undefined ? { coveredFiles } : {}),
        ...(plannedCoveredFiles !== undefined ? { plannedCoveredFiles } : {}),
      }
    }
    if (Object.keys(parsedPending).length > 0) {
      pendingModels = parsedPending
    }
  }

  return {
    schemaVersion: 1,
    skill: rootObj.skill.trim(),
    models,
    ...(pendingModels !== undefined ? { pendingModels } : {}),
  }
}

function selectModelNames(manifest: FormalManifest, requested?: readonly string[]): string[] {
  const implementedNames = Object.keys(manifest.models)
  const pendingNames = manifest.pendingModels === undefined ? [] : Object.keys(manifest.pendingModels)
  const allNames = [...implementedNames, ...pendingNames]
  if (requested === undefined || requested.length === 0) return allNames

  const uniqueRequested = [...new Set(requested)]
  const unknown = uniqueRequested.filter(
    name => manifest.models[name] === undefined && manifest.pendingModels?.[name] === undefined,
  )
  if (unknown.length > 0) {
    throw new Error(
      `Unknown model(s): ${unknown.join(', ')}. Available models: ${allNames.join(', ')}`,
    )
  }
  return uniqueRequested
}

function verifyCoveredFiles(
  repoRoot: string,
  modelName: string,
  coveredFiles: Readonly<Record<string, string>>,
  findings: DriftFinding[],
): number {
  const coveredEntries = Object.entries(coveredFiles)
  for (const [coveredPath, expectedDigest] of coveredEntries) {
    if (!isSha256Hex(expectedDigest)) {
      findings.push({
        model: modelName,
        kind: 'INVALID_DIGEST',
        path: coveredPath,
        detail: 'Expected a 64-character lowercase SHA-256 hex digest (commit hashes are forbidden)',
        expected: expectedDigest,
      })
      continue
    }

    const absPath = resolve(repoRoot, coveredPath)
    if (!isRegularFile(absPath)) {
      findings.push({
        model: modelName,
        kind: 'MISSING_SOURCE',
        path: coveredPath,
        detail: 'Covered source file does not exist on disk',
        expected: expectedDigest,
      })
      continue
    }

    const actualDigest = computeFileSha256(absPath)
    if (actualDigest !== expectedDigest) {
      findings.push({
        model: modelName,
        kind: 'DRIFT',
        path: coveredPath,
        detail: 'Covered source file SHA-256 differs from manifest',
        expected: expectedDigest,
        actual: actualDigest,
      })
    }
  }
  return coveredEntries.length
}

/**
 * Evaluate formal model files and covered source SHA-256 digests against disk.
 * @param options - Root, manifest path, model filters, and strictness flags.
 * @returns Structured {@link FormalDriftReport}.
 */
export function checkFormalDrift(options: CheckFormalDriftOptions = {}): FormalDriftReport {
  const repoRoot = resolve(options.root ?? DEFAULT_ROOT)
  const manifestPath = options.manifestPath ?? DEFAULT_MANIFEST_PATH
  const strict = options.strict ?? false
  const allowMissingSpecs = options.allowMissingSpecs ?? false

  const manifest = loadFormalManifest(repoRoot, manifestPath)
  const selectedNames = selectModelNames(manifest, options.models)

  const modelResults: ModelCheckResult[] = []
  let driftedModels = 0
  let invalidModels = 0
  let findingCount = 0

  for (const modelName of selectedNames) {
    const pendingEntry = manifest.pendingModels?.[modelName]
    if (pendingEntry !== undefined) {
      const findings: DriftFinding[] = []
      if (!allowMissingSpecs) {
        const artifactChecks: readonly { readonly role: string; readonly path: string }[] = [
          { role: 'spec', path: pendingEntry.spec },
          { role: 'cfg', path: pendingEntry.cfg },
          ...(pendingEntry.view !== undefined ? [{ role: 'view', path: pendingEntry.view }] : []),
        ]
        for (const artifact of artifactChecks) {
          if (!isRegularFile(resolve(repoRoot, artifact.path))) {
            findings.push({
              model: modelName,
              kind: 'MISSING_SPEC',
              path: artifact.path,
              detail: `Missing formal ${artifact.role} file`,
            })
          }
        }
      }

      const coveredFileCount = pendingEntry.coveredFiles !== undefined
        ? verifyCoveredFiles(repoRoot, modelName, pendingEntry.coveredFiles, findings)
        : 0

      const hasInvalid = findings.some(finding => finding.kind === 'INVALID_DIGEST')
      let status: ModelCheckResult['status'] = 'ok'
      if (hasInvalid) {
        status = 'invalid'
        invalidModels += 1
      } else if (findings.length > 0) {
        status = 'drifted'
        driftedModels += 1
      }
      findingCount += findings.length

      modelResults.push({
        model: modelName,
        status,
        lifecycle: pendingEntry.status,
        spec: pendingEntry.spec,
        cfg: pendingEntry.cfg,
        ...(pendingEntry.view !== undefined ? { view: pendingEntry.view } : {}),
        coveredFileCount,
        findings,
      })
      continue
    }

    const entry = manifest.models[modelName]
    if (entry === undefined) continue

    const findings: DriftFinding[] = []

    if (!allowMissingSpecs) {
      const artifactChecks: readonly { readonly role: string; readonly path: string }[] = [
        { role: 'spec', path: entry.spec },
        { role: 'cfg', path: entry.cfg },
        ...(entry.view !== undefined ? [{ role: 'view', path: entry.view }] : []),
      ]
      for (const artifact of artifactChecks) {
        if (!isRegularFile(resolve(repoRoot, artifact.path))) {
          findings.push({
            model: modelName,
            kind: 'MISSING_SPEC',
            path: artifact.path,
            detail: `Missing formal ${artifact.role} file`,
          })
        }
      }
    }

    const coveredFileCount = verifyCoveredFiles(repoRoot, modelName, entry.coveredFiles, findings)

    const hasInvalid = findings.some(finding => finding.kind === 'INVALID_DIGEST')
    let status: ModelCheckResult['status'] = 'ok'
    if (hasInvalid) {
      status = 'invalid'
      invalidModels += 1
    } else if (findings.length > 0) {
      status = 'drifted'
      driftedModels += 1
    }
    findingCount += findings.length

    modelResults.push({
      model: modelName,
      status,
      spec: entry.spec,
      cfg: entry.cfg,
      ...(entry.view !== undefined ? { view: entry.view } : {}),
      coveredFileCount,
      findings,
    })
  }

  let overallStatus: FormalDriftReport['status'] = 'ok'
  if (invalidModels > 0) {
    overallStatus = 'invalid'
  } else if (driftedModels > 0) {
    overallStatus = 'drifted'
  }

  return {
    schemaVersion: 1,
    skill: manifest.skill,
    manifestPath: manifestPath.replaceAll('\\', '/'),
    strict,
    allowMissingSpecs,
    checkedModels: modelResults.length,
    driftedModels,
    invalidModels,
    findingCount,
    status: overallStatus,
    models: modelResults,
  }
}

/**
 * Recompute SHA-256 digests from disk for selected (or all) models and write back `manifest.json`.
 * Fails without modifying the manifest if any target covered source file is missing.
 * @param options - Root, manifest path, and optional model filter.
 * @returns Summary of refreshed and unchanged covered files.
 */
export function updateFormalManifest(options: UpdateFormalManifestOptions = {}): UpdateManifestResult {
  const repoRoot = resolve(options.root ?? DEFAULT_ROOT)
  const manifestPath = options.manifestPath ?? DEFAULT_MANIFEST_PATH
  const resolvedManifest = isAbsolute(manifestPath) ? manifestPath : resolve(repoRoot, manifestPath)

  const manifest = loadFormalManifest(repoRoot, manifestPath)
  const selectedNames = selectModelNames(manifest, options.models)
  const selectedSet = new Set(selectedNames)

  const missingSources: string[] = []
  const updatedFiles: ManifestDigestUpdate[] = []
  let unchangedFiles = 0

  const nextModels: Record<string, FormalModelManifestEntry> = {}

  for (const [modelName, entry] of Object.entries(manifest.models)) {
    if (!selectedSet.has(modelName)) {
      nextModels[modelName] = entry
      continue
    }

    const nextCovered: Record<string, string> = {}
    for (const [coveredPath, previousDigest] of Object.entries(entry.coveredFiles)) {
      const absPath = resolve(repoRoot, coveredPath)
      if (!isRegularFile(absPath)) {
        missingSources.push(`${modelName}:${coveredPath}`)
        continue
      }
      const nextDigest = computeFileSha256(absPath)
      nextCovered[coveredPath] = nextDigest
      if (nextDigest !== previousDigest) {
        updatedFiles.push({
          model: modelName,
          path: coveredPath,
          previous: previousDigest,
          updated: nextDigest,
        })
      } else {
        unchangedFiles += 1
      }
    }

    nextModels[modelName] = {
      spec: entry.spec,
      cfg: entry.cfg,
      ...(entry.view !== undefined ? { view: entry.view } : {}),
      coveredFiles: nextCovered,
    }
  }

  let nextPendingModels: Record<string, FormalPendingModelManifestEntry> | undefined
  if (manifest.pendingModels !== undefined) {
    nextPendingModels = {}
    for (const [modelName, pendingEntry] of Object.entries(manifest.pendingModels)) {
      if (!selectedSet.has(modelName) || pendingEntry.coveredFiles === undefined) {
        nextPendingModels[modelName] = pendingEntry
        continue
      }
      const nextCovered: Record<string, string> = {}
      for (const [coveredPath, previousDigest] of Object.entries(pendingEntry.coveredFiles)) {
        const absPath = resolve(repoRoot, coveredPath)
        if (!isRegularFile(absPath)) {
          missingSources.push(`${modelName}:${coveredPath}`)
          continue
        }
        const nextDigest = computeFileSha256(absPath)
        nextCovered[coveredPath] = nextDigest
        if (nextDigest !== previousDigest) {
          updatedFiles.push({
            model: modelName,
            path: coveredPath,
            previous: previousDigest,
            updated: nextDigest,
          })
        } else {
          unchangedFiles += 1
        }
      }
      nextPendingModels[modelName] = {
        spec: pendingEntry.spec,
        cfg: pendingEntry.cfg,
        ...(pendingEntry.view !== undefined ? { view: pendingEntry.view } : {}),
        status: pendingEntry.status,
        coveredFiles: nextCovered,
        ...(pendingEntry.plannedCoveredFiles !== undefined
          ? { plannedCoveredFiles: pendingEntry.plannedCoveredFiles }
          : {}),
      }
    }
  }

  if (missingSources.length > 0) {
    throw new Error(
      `Cannot update manifest while covered source file(s) are missing: ${missingSources.join(', ')}`,
    )
  }

  const nextManifest: FormalManifest = {
    schemaVersion: 1,
    skill: manifest.skill,
    models: nextModels,
    ...(nextPendingModels !== undefined ? { pendingModels: nextPendingModels } : {}),
  }
  writeFileSync(resolvedManifest, `${JSON.stringify(nextManifest, null, 2)}\n`, 'utf8')

  return {
    manifestPath: manifestPath.replaceAll('\\', '/'),
    selectedModels: selectedNames,
    updatedFiles,
    unchangedFiles,
  }
}

function normalizeArgs(rawArgs: readonly string[]): string[] {
  const args = [...rawArgs]
  while (args[0] === '--') args.shift()
  return args
}

/**
 * Parse command-line arguments for `scripts/check-formal-drift.ts`.
 * @param rawArgs - Arguments following the script name (`process.argv.slice(2)`).
 * @returns Parsed {@link CliOptions}.
 */
export function parseCliArgs(rawArgs: readonly string[]): CliOptions {
  const args = normalizeArgs(rawArgs)
  let root = DEFAULT_ROOT
  let manifestPath = DEFAULT_MANIFEST_PATH
  let strict = false
  let json = false
  let updateManifest = false
  let allowMissingSpecs = false
  let help = false
  const models: string[] = []

  const takeValue = (flag: string, index: number): string => {
    const next = args[index + 1]
    if (next === undefined || next.startsWith('-')) {
      throw new Error(`Missing value for ${flag}`)
    }
    return next
  }

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]
    if (arg === undefined || arg === '--') continue
    if (arg === '-h' || arg === '--help') {
      help = true
      continue
    }
    if (arg === '--strict') {
      strict = true
      continue
    }
    if (arg === '--json') {
      json = true
      continue
    }
    if (arg === '--update-manifest') {
      updateManifest = true
      continue
    }
    if (arg === '--allow-missing-specs') {
      allowMissingSpecs = true
      continue
    }
    if (arg === '--model') {
      const value = takeValue('--model', i)
      i += 1
      for (const token of value.split(',')) {
        const trimmed = token.trim()
        if (trimmed.length > 0) models.push(trimmed)
      }
      continue
    }
    if (arg.startsWith('--model=')) {
      const value = arg.slice('--model='.length)
      for (const token of value.split(',')) {
        const trimmed = token.trim()
        if (trimmed.length > 0) models.push(trimmed)
      }
      continue
    }
    if (arg === '--manifest') {
      manifestPath = takeValue('--manifest', i)
      i += 1
      continue
    }
    if (arg.startsWith('--manifest=')) {
      manifestPath = arg.slice('--manifest='.length)
      continue
    }
    if (arg === '--root') {
      root = resolve(takeValue('--root', i))
      i += 1
      continue
    }
    if (arg.startsWith('--root=')) {
      root = resolve(arg.slice('--root='.length))
      continue
    }
    throw new Error(`Unknown option: ${arg}`)
  }

  return {
    root,
    manifestPath,
    strict,
    json,
    updateManifest,
    allowMissingSpecs,
    models,
    help,
  }
}

function formatFindingLine(finding: DriftFinding): string {
  switch (finding.kind) {
    case 'DRIFT': {
      const expectedShort = finding.expected?.slice(0, 12) ?? 'unknown'
      const actualShort = finding.actual?.slice(0, 12) ?? 'unknown'
      return `  - DRIFT ${finding.path} (manifest ${expectedShort}.. != disk ${actualShort}..)`
    }
    case 'MISSING_SOURCE':
      return `  - MISSING_SOURCE ${finding.path}`
    case 'MISSING_SPEC':
      return `  - MISSING_SPEC ${finding.path} (${finding.detail})`
    case 'INVALID_DIGEST':
      return `  - INVALID_DIGEST ${finding.path} (${finding.detail})`
  }
}

function formatHumanReport(report: FormalDriftReport): string {
  const lines: string[] = []
  for (const model of report.models) {
    if (model.status === 'ok') {
      if (model.lifecycle !== undefined && model.coveredFileCount === 0) {
        lines.push(`✔ ${model.model}: ${model.lifecycle} spec verified (pre-implementation; 0 covered files yet)`)
      } else if (model.lifecycle !== undefined) {
        lines.push(`✔ ${model.model}: ${model.coveredFileCount} covered file(s) match SHA-256 manifest (${model.lifecycle})`)
      } else {
        lines.push(`✔ ${model.model}: ${model.coveredFileCount} covered file(s) match SHA-256 manifest`)
      }
      continue
    }
    const prefix = model.status === 'invalid' ? '✖' : '⚠'
    lines.push(`${prefix} ${model.model}: ${model.findings.length} finding(s)`)
    for (const finding of model.findings) {
      lines.push(formatFindingLine(finding))
    }
  }

  if (report.invalidModels > 0) {
    lines.push(
      `✖ ${report.invalidModels} model(s) contain invalid SHA-256 digests in ${report.manifestPath}`,
    )
  } else if (report.driftedModels > 0 && report.strict) {
    lines.push(
      `✖ formal verification drift detected in ${report.driftedModels} model(s) (--strict)`,
    )
  } else if (report.driftedModels > 0) {
    lines.push(
      `ℹ ${report.driftedModels} formal verification model(s) drifted; re-run with --strict to block release/sign-off`,
    )
  }

  return `${lines.join('\n')}\n`
}

/**
 * Execute the CLI workflow and return the process exit code without calling `process.exit`.
 * @param rawArgs - Raw CLI arguments (`process.argv.slice(2)`).
 * @param io - Optional stdout/stderr writers (defaults to `process.stdout`/`process.stderr`).
 * @returns Exit code (`0` on pass or non-strict drift warning, `1` on strict drift, invalid digest, or CLI error).
 */
export function runCli(
  rawArgs: readonly string[],
  io: CliIo = {
    stdout: (text) => {
      process.stdout.write(text)
    },
    stderr: (text) => {
      process.stderr.write(text)
    },
  },
): number {
  let options: CliOptions
  try {
    options = parseCliArgs(rawArgs)
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error)
    io.stderr(`check-formal-drift: ${detail}\n${usageText()}\n`)
    return 1
  }

  if (options.help) {
    io.stdout(`${usageText()}\n`)
    return 0
  }

  try {
    if (options.updateManifest) {
      const updated = updateFormalManifest({
        root: options.root,
        manifestPath: options.manifestPath,
        ...(options.models.length > 0 ? { models: options.models } : {}),
      })
      if (options.json) {
        io.stdout(`${JSON.stringify(updated, null, 2)}\n`)
      } else {
        io.stdout(
          `✔ updated ${updated.manifestPath}: ${updated.updatedFiles.length} file(s) refreshed, `
          + `${updated.unchangedFiles} unchanged across ${updated.selectedModels.length} model(s)\n`,
        )
        for (const change of updated.updatedFiles) {
          io.stdout(`  - ${change.model}: ${change.path}\n`)
        }
      }
      return 0
    }

    const report = checkFormalDrift({
      root: options.root,
      manifestPath: options.manifestPath,
      strict: options.strict,
      allowMissingSpecs: options.allowMissingSpecs,
      ...(options.models.length > 0 ? { models: options.models } : {}),
    })

    if (options.json) {
      io.stdout(`${JSON.stringify(report, null, 2)}\n`)
    } else if (report.invalidModels > 0 || (report.driftedModels > 0 && report.strict)) {
      io.stderr(formatHumanReport(report))
    } else {
      io.stdout(formatHumanReport(report))
    }

    if (report.invalidModels > 0) return 1
    if (report.driftedModels > 0 && report.strict) return 1
    return 0
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error)
    io.stderr(`check-formal-drift: ${detail}\n`)
    return 1
  }
}

const invokedPath = process.argv[1]
const isMain = invokedPath !== undefined && import.meta.url === pathToFileURL(resolve(invokedPath)).href
if (isMain) {
  process.exitCode = runCli(process.argv.slice(2))
}
