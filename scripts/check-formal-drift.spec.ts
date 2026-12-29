import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import {
  DEFAULT_MANIFEST_PATH,
  checkFormalDrift,
  isSha256Hex,
  loadFormalManifest,
  runCli,
  updateFormalManifest,
  type FormalDriftReport,
  type FormalManifest,
} from './check-formal-drift.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const tempDirs: string[] = []

function makeTempRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-formal-drift-'))
  tempDirs.push(dir)
  return dir
}

function writeRepoFile(root: string, relPath: string, content: string): string {
  const abs = join(root, relPath)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, content, 'utf8')
  return createHash('sha256').update(content, 'utf8').digest('hex')
}

function captureCli(args: readonly string[]): { exitCode: number; stdout: string; stderr: string } {
  let stdout = ''
  let stderr = ''
  const exitCode = runCli(args, {
    stdout: (chunk) => {
      stdout += chunk
    },
    stderr: (chunk) => {
      stderr += chunk
    },
  })
  return { exitCode, stdout, stderr }
}

interface FixtureOptions {
  readonly includeSpecs?: boolean
  readonly overrideModelADigest?: string
}

function createFixtureRepo(options: FixtureOptions = {}): string {
  const root = makeTempRepo()
  const includeSpecs = options.includeSpecs ?? true

  const alphaDigest = writeRepoFile(root, 'packages/alpha/src/index.ts', 'export const alpha = 1\n')
  const betaDigest = writeRepoFile(root, 'packages/beta/src/index.ts', 'export const beta = 2\n')

  if (includeSpecs) {
    writeRepoFile(root, '.agents/skills/verify-host-runtime-formal/spec/AlphaModel.tla', '---- MODULE AlphaModel ----\n====\n')
    writeRepoFile(root, '.agents/skills/verify-host-runtime-formal/spec/AlphaModel.cfg', 'INIT Init\n')
    writeRepoFile(root, '.agents/skills/verify-host-runtime-formal/spec/AlphaModel.view.mjs', 'export default {}\n')
    writeRepoFile(root, '.agents/skills/verify-host-runtime-formal/spec/BetaModel.tla', '---- MODULE BetaModel ----\n====\n')
    writeRepoFile(root, '.agents/skills/verify-host-runtime-formal/spec/BetaModel.cfg', 'INIT Init\n')
    writeRepoFile(root, '.agents/skills/verify-host-runtime-formal/spec/BetaModel.view.mjs', 'export default {}\n')
  }

  const manifest: FormalManifest = {
    schemaVersion: 1,
    skill: 'verify-host-runtime-formal',
    models: {
      AlphaModel: {
        spec: '.agents/skills/verify-host-runtime-formal/spec/AlphaModel.tla',
        cfg: '.agents/skills/verify-host-runtime-formal/spec/AlphaModel.cfg',
        view: '.agents/skills/verify-host-runtime-formal/spec/AlphaModel.view.mjs',
        coveredFiles: {
          'packages/alpha/src/index.ts': options.overrideModelADigest ?? alphaDigest,
        },
      },
      BetaModel: {
        spec: '.agents/skills/verify-host-runtime-formal/spec/BetaModel.tla',
        cfg: '.agents/skills/verify-host-runtime-formal/spec/BetaModel.cfg',
        view: '.agents/skills/verify-host-runtime-formal/spec/BetaModel.view.mjs',
        coveredFiles: {
          'packages/beta/src/index.ts': betaDigest,
        },
      },
    },
  }
  writeRepoFile(root, DEFAULT_MANIFEST_PATH, `${JSON.stringify(manifest, null, 2)}\n`)
  return root
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true })
  }
})

describe('check-formal-drift', () => {
  it('passes cleanly when all specs and covered source digests match', () => {
    const root = createFixtureRepo()

    const report = checkFormalDrift({ root, strict: true })
    expect(report.status).toBe('ok')
    expect(report.checkedModels).toBe(2)
    expect(report.driftedModels).toBe(0)
    expect(report.invalidModels).toBe(0)
    expect(report.findingCount).toBe(0)

    const cli = captureCli(['--root', root, '--strict'])
    expect(cli.exitCode).toBe(0)
    expect(cli.stdout).toContain('AlphaModel')
    expect(cli.stdout).toContain('BetaModel')
    expect(cli.stderr).toBe('')
  })

  it('warns with exit 0 by default and fails with exit 1 under --strict on single-file drift', () => {
    const root = createFixtureRepo()
    writeRepoFile(root, 'packages/alpha/src/index.ts', 'export const alpha = 999\n')

    const nonStrict = captureCli(['--root', root])
    expect(nonStrict.exitCode).toBe(0)
    expect(nonStrict.stdout).toContain('⚠ AlphaModel')
    expect(nonStrict.stdout).toContain('DRIFT packages/alpha/src/index.ts')
    expect(nonStrict.stdout).toContain('✔ BetaModel')

    const strict = captureCli(['--root', root, '--strict'])
    expect(strict.exitCode).toBe(1)
    expect(strict.stderr).toContain('DRIFT packages/alpha/src/index.ts')
    expect(strict.stderr).toContain('--strict')

    const cleanModelOnly = captureCli(['--root', root, '--model', 'BetaModel', '--strict'])
    expect(cleanModelOnly.exitCode).toBe(0)
  })

  it('detects missing covered source files and missing spec artifacts, with --allow-missing-specs escape', () => {
    const rootWithoutSpecs = createFixtureRepo({ includeSpecs: false })

    const strictMissingSpecs = captureCli(['--root', rootWithoutSpecs, '--strict', '--json'])
    expect(strictMissingSpecs.exitCode).toBe(1)
    const parsedMissingSpecs = JSON.parse(strictMissingSpecs.stdout) as FormalDriftReport
    expect(parsedMissingSpecs.status).toBe('drifted')
    expect(parsedMissingSpecs.models[0]?.findings.every(finding => finding.kind === 'MISSING_SPEC')).toBe(true)

    const allowMissingSpecs = captureCli(['--root', rootWithoutSpecs, '--allow-missing-specs', '--strict'])
    expect(allowMissingSpecs.exitCode).toBe(0)

    unlinkSync(join(rootWithoutSpecs, 'packages/beta/src/index.ts'))
    const missingSource = captureCli(['--root', rootWithoutSpecs, '--allow-missing-specs', '--strict', '--json'])
    expect(missingSource.exitCode).toBe(1)
    const parsedMissingSource = JSON.parse(missingSource.stdout) as FormalDriftReport
    expect(parsedMissingSource.models[1]?.findings).toEqual([
      expect.objectContaining({
        model: 'BetaModel',
        kind: 'MISSING_SOURCE',
        path: 'packages/beta/src/index.ts',
      }),
    ])
  })

  it('rejects non-64-hex digests even without --strict to prevent accidental commit hashes', () => {
    const fortyHexCommitShape = 'a'.repeat(40)
    const uppercaseSha256 = 'A'.repeat(64)
    expect(isSha256Hex(fortyHexCommitShape)).toBe(false)
    expect(isSha256Hex(uppercaseSha256)).toBe(false)
    expect(isSha256Hex('a'.repeat(64))).toBe(true)

    const root = createFixtureRepo({ overrideModelADigest: fortyHexCommitShape })
    const nonStrict = captureCli(['--root', root, '--json'])
    expect(nonStrict.exitCode).toBe(1)
    const parsed = JSON.parse(nonStrict.stdout) as FormalDriftReport
    expect(parsed.status).toBe('invalid')
    expect(parsed.invalidModels).toBe(1)
    expect(parsed.models[0]?.findings).toEqual([
      expect.objectContaining({
        model: 'AlphaModel',
        kind: 'INVALID_DIGEST',
        path: 'packages/alpha/src/index.ts',
        expected: fortyHexCommitShape,
      }),
    ])
  })

  it('refreshes selected or all model digests with --update-manifest and fails loud on missing source', () => {
    const root = createFixtureRepo()
    const newAlphaDigest = writeRepoFile(root, 'packages/alpha/src/index.ts', 'export const alpha = 42\n')
    const newBetaDigest = writeRepoFile(root, 'packages/beta/src/index.ts', 'export const beta = 43\n')

    const partialUpdate = captureCli(['--root', root, '--update-manifest', '--model', 'AlphaModel'])
    expect(partialUpdate.exitCode).toBe(0)
    expect(partialUpdate.stdout).toContain('AlphaModel: packages/alpha/src/index.ts')

    const afterPartial = loadFormalManifest(root)
    expect(afterPartial.models.AlphaModel?.coveredFiles['packages/alpha/src/index.ts']).toBe(newAlphaDigest)
    expect(afterPartial.models.BetaModel?.coveredFiles['packages/beta/src/index.ts']).not.toBe(newBetaDigest)
    expect(captureCli(['--root', root, '--model', 'AlphaModel', '--strict']).exitCode).toBe(0)
    expect(captureCli(['--root', root, '--model', 'BetaModel', '--strict']).exitCode).toBe(1)

    const fullUpdate = updateFormalManifest({ root })
    expect(fullUpdate.updatedFiles).toHaveLength(1)
    expect(fullUpdate.updatedFiles[0]?.path).toBe('packages/beta/src/index.ts')
    expect(captureCli(['--root', root, '--strict']).exitCode).toBe(0)

    const beforeBroken = readFileSync(join(root, DEFAULT_MANIFEST_PATH), 'utf8')
    unlinkSync(join(root, 'packages/alpha/src/index.ts'))
    const brokenUpdate = captureCli(['--root', root, '--update-manifest'])
    expect(brokenUpdate.exitCode).toBe(1)
    expect(brokenUpdate.stderr).toContain('missing')
    expect(readFileSync(join(root, DEFAULT_MANIFEST_PATH), 'utf8')).toBe(beforeBroken)
  })

  it('rejects unknown model filters and path traversal in manifest entries', () => {
    const root = createFixtureRepo()
    const unknownModel = captureCli(['--root', root, '--model', 'DoesNotExist'])
    expect(unknownModel.exitCode).toBe(1)
    expect(unknownModel.stderr).toContain('Unknown model(s)')

    const escapeRoot = makeTempRepo()
    writeRepoFile(
      escapeRoot,
      DEFAULT_MANIFEST_PATH,
      `${JSON.stringify({
        schemaVersion: 1,
        skill: 'verify-host-runtime-formal',
        models: {
          BadPathModel: {
            spec: '../outside.tla',
            cfg: '.agents/skills/verify-host-runtime-formal/spec/Bad.cfg',
            coveredFiles: { 'packages/alpha/src/index.ts': 'a'.repeat(64) },
          },
        },
      }, null, 2)}\n`,
    )
    expect(() => loadFormalManifest(escapeRoot)).toThrow(/escapes the repository root/u)
  })

  it('validates the live repository formal manifest schema and 64-hex SHA-256 format', () => {
    const manifest = loadFormalManifest(REPO_ROOT)
    expect(manifest.schemaVersion).toBe(1)
    expect(manifest.skill).toBe('verify-host-runtime-formal')
    expect(Object.keys(manifest.models)).toEqual([
      'AuthSessionLifecycle',
      'AgentLoopLifecycle',
      'SessionControllerReaper',
      'JsonlPersistenceLeaseAndClose',
      'SubagentTreeLifecycle',
      'HostPreferencesSync',
    ])
    for (const entry of Object.values(manifest.models)) {
      for (const digest of Object.values(entry.coveredFiles)) {
        expect(isSha256Hex(digest)).toBe(true)
      }
    }
  })
})
