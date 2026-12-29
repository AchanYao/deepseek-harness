/**
 * Pure-Node (<10s) fork anti-regression microbenchmark suite distilled from
 * `perf-campaign-2026-12-28/dsh-core/bench-dsh-core.mjs`.
 *
 * Covers the fork's core server/runtime hot paths with zero network, zero browser,
 * and zero pre-built artifact dependencies:
 *   1. `stream_accumulator_120k_ms`  - AssistantStreamAccumulator 120k deltas (流式累加)
 *   2. `plugin_meta_cache_warm_ms`   - PluginPackages.metaOf memoized lookups (缓存)
 *   3. `storage_domain_lru_warm_ms`  - StorageDomain bounded LRU hot/cold reads (缓存)
 *   4. `client_combo_gzip_warm_ms`   - ClientModuleRegistry /plugins combo gzip cache (combo)
 *   5. `jsonl_zstd_read_ms`          - JSONL zstd v4 session open/read/parse (核心 I/O)
 *
 * Alerts when any benchmark median regresses by more than 15% (configurable via `--threshold`)
 * against the locked baseline (`scripts/bench-fork-micro.baseline.json`) or when wall time
 * exceeds 10s. Pass `--strict` to exit non-zero on alerts, or `--update-baseline` to refresh
 * the locked baseline after intentional performance/fixture changes.
 *
 * Usage:
 *   pnpm run bench:fork-micro
 *   pnpm run bench:fork-micro -- --strict
 *   pnpm run bench:fork-micro -- --update-baseline
 *   pnpm run bench:fork-micro -- --threshold 15 --reps 7 --json
 *
 * @module scripts/bench-fork-micro
 */

import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { performance } from 'node:perf_hooks'
import { pathToFileURL } from 'node:url'
import { gunzipSync } from 'node:zlib'
import { Context, LoggerLevel } from '@deepseek-ai/cordis'
import { ModuleLoader } from '@deepseek-ai/cordis-plugin-loader'
import { PluginPackages } from '@deepseek-ai/dsh-app-boot'
import { brandString } from '@deepseek-ai/dsh-brand'
import { ClientModuleRegistry } from '@deepseek-ai/dsh-client-modules'
import { AssistantStreamAccumulator, type TimedStreamChunk } from '@deepseek-ai/dsh-llm/assistant-stream'
import type { MessageId, StreamChunk } from '@deepseek-ai/dsh-llm/types'
import {
  SESSION_FORMAT_VERSION,
  SessionId,
  SessionSeq,
  type SessionEvent,
  type SessionHeader,
} from '@deepseek-ai/dsh-session'
import * as JsonlPersistencePlugin from '@deepseek-ai/dsh-session-persistence-jsonl'
import {
  Storage,
  storageBackendServiceKey,
  type KvUnit,
  type KvUnitDescriptor,
  type StorageBackend,
} from '@deepseek-ai/dsh-storage'
import * as StorageDomainPlugin from '@deepseek-ai/dsh-storage-domain'
import {
  defineDomain,
  domainTable,
} from '@deepseek-ai/dsh-storage-domain'
import { z } from 'zod'

const ROOT = resolve(import.meta.dirname, '..')
const DEFAULT_BASELINE_PATH = join(ROOT, 'scripts', 'bench-fork-micro.baseline.json')
const DEFAULT_THRESHOLD_PCT = 15
const DEFAULT_REPS = 7
const WALL_BUDGET_MS = 10_000
const BASELINE_SCHEMA_VERSION = 1

type MetricId =
  | 'stream_accumulator_120k_ms'
  | 'plugin_meta_cache_warm_ms'
  | 'storage_domain_lru_warm_ms'
  | 'client_combo_gzip_warm_ms'
  | 'jsonl_zstd_read_ms'

interface BenchmarkMeasurement {
  readonly id: MetricId
  readonly label: string
  readonly medianMs: number
  readonly minMs: number
  readonly maxMs: number
  readonly samplesMs: readonly number[]
  readonly digest: string
  readonly workSummary: string
}

interface BaselineMetricEntry {
  readonly medianMs: number
  readonly digest: string
  readonly workSummary: string
}

interface BaselineFile {
  readonly schemaVersion: number
  readonly updatedAt: string
  readonly platform: string
  readonly arch: string
  readonly nodeVersion: string
  readonly defaultReps: number
  readonly metrics: Record<MetricId, BaselineMetricEntry>
}

interface MetricComparison {
  readonly id: MetricId
  readonly label: string
  readonly currentMedianMs: number
  readonly baselineMedianMs: number | null
  readonly deltaPct: number | null
  readonly minMs: number
  readonly maxMs: number
  readonly digest: string
  readonly digestMatch: boolean | null
  readonly status: 'ok' | 'regressed' | 'no-baseline' | 'digest-mismatch'
  readonly workSummary: string
}

interface CliOptions {
  readonly baselinePath: string
  readonly thresholdPct: number
  readonly reps: number
  readonly strict: boolean
  readonly updateBaseline: boolean
  readonly json: boolean
  readonly help: boolean
}

interface BenchReport {
  readonly status: 'ok' | 'warn' | 'error'
  readonly wallTimeMs: number
  readonly wallBudgetMs: number
  readonly wallExceeded: boolean
  readonly thresholdPct: number
  readonly reps: number
  readonly baselineUpdated: boolean
  readonly regressionCount: number
  readonly parityErrorCount: number
  readonly comparisons: readonly MetricComparison[]
}

function usageText(): string {
  return [
    'Usage: tsx scripts/bench-fork-micro.ts [options]',
    '',
    'Options:',
    `  --threshold <pct>    Regression alert threshold in percent (default: ${DEFAULT_THRESHOLD_PCT})`,
    `  --reps <n>           Measured repetitions per benchmark, >= 3 (default: ${DEFAULT_REPS})`,
    '  --baseline <path>    Path to baseline JSON (default: scripts/bench-fork-micro.baseline.json)',
    '  --update-baseline    Write freshly measured medians and digests to the baseline JSON',
    '  --strict             Exit with code 1 when any metric regresses > threshold or wall time >= 10s',
    '  --json               Emit machine-readable JSON summary',
    '  -h, --help           Show this help message',
  ].join('\n')
}

function normalizeArgs(rawArgs: readonly string[]): string[] {
  const args = [...rawArgs]
  while (args[0] === '--') args.shift()
  return args
}

function parsePositiveNumber(flag: string, raw: string): number {
  const parsed = Number(raw)
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`${flag} must be a positive number, received "${raw}"`)
  }
  return parsed
}

function parseCliArgs(rawArgs: readonly string[]): CliOptions {
  const args = normalizeArgs(rawArgs)
  let baselinePath = DEFAULT_BASELINE_PATH
  let thresholdPct = DEFAULT_THRESHOLD_PCT
  let reps = DEFAULT_REPS
  let strict = false
  let updateBaseline = false
  let json = false
  let help = false

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]
    if (arg === undefined) continue
    if (arg === '-h' || arg === '--help') {
      help = true
    } else if (arg === '--strict') {
      strict = true
    } else if (arg === '--update-baseline') {
      updateBaseline = true
    } else if (arg === '--json') {
      json = true
    } else if (arg === '--baseline') {
      const next = args[++i]
      if (next === undefined || next.trim().length === 0) throw new Error('--baseline requires a file path')
      baselinePath = resolve(next)
    } else if (arg.startsWith('--baseline=')) {
      const value = arg.slice('--baseline='.length)
      if (value.trim().length === 0) throw new Error('--baseline requires a file path')
      baselinePath = resolve(value)
    } else if (arg === '--threshold') {
      const next = args[++i]
      if (next === undefined) throw new Error('--threshold requires a positive number')
      thresholdPct = parsePositiveNumber('--threshold', next)
    } else if (arg.startsWith('--threshold=')) {
      thresholdPct = parsePositiveNumber('--threshold', arg.slice('--threshold='.length))
    } else if (arg === '--reps') {
      const next = args[++i]
      if (next === undefined) throw new Error('--reps requires an integer >= 3')
      reps = Math.trunc(parsePositiveNumber('--reps', next))
      if (reps < 3) throw new Error(`--reps must be >= 3, received "${next}"`)
    } else if (arg.startsWith('--reps=')) {
      const raw = arg.slice('--reps='.length)
      reps = Math.trunc(parsePositiveNumber('--reps', raw))
      if (reps < 3) throw new Error(`--reps must be >= 3, received "${raw}"`)
    } else {
      throw new Error(`Unknown argument: ${arg}`)
    }
  }

  return { baselinePath, thresholdPct, reps, strict, updateBaseline, json, help }
}

function round2(value: number): number {
  return Math.round(value * 100) / 100
}

function median(values: readonly number[]): number {
  const sorted = [...values].sort((a, b) => a - b)
  const mid = Math.floor(sorted.length / 2)
  const middle = sorted[mid]
  if (middle === undefined) return 0
  if (sorted.length % 2 === 1) return middle
  const prev = sorted[mid - 1] ?? middle
  return (prev + middle) / 2
}

function sha256Short(input: string | Buffer): string {
  return createHash('sha256').update(input).digest('hex').slice(0, 16)
}

function writeFileDeep(filePath: string, content: string | Buffer): void {
  mkdirSync(dirname(filePath), { recursive: true })
  writeFileSync(filePath, content)
}

function createQuietContext(): Context {
  const ctx = new Context()
  ctx.logger.exporter({
    levels: { default: LoggerLevel.ERROR },
    export: () => {
      // Suppress noisy info/warn logs inside tight microbenchmark loops.
    },
  })
  return ctx
}

/**
 * 1. AssistantStreamAccumulator 120,000 deltas (40k reasoning + 80k text).
 * Direct extraction from `perf-campaign-2026-12-28/dsh-core/bench-dsh-core.mjs`.
 */
function benchStreamAccumulator(reps: number): BenchmarkMeasurement {
  const reasoningCount = 40_000
  const textCount = 80_000
  const totalCount = reasoningCount + textCount
  const chunks: StreamChunk[] = []
  const reasoningSlice = 'reasoning123'
  const textSlice = 'abcdefghijkl'
  for (let i = 0; i < reasoningCount; i++) {
    chunks.push({ type: 'reasoning-delta', index: 0, text: reasoningSlice })
  }
  for (let i = 0; i < textCount; i++) {
    chunks.push({ type: 'text-delta', index: 1, text: textSlice })
  }

  const runOnce = (): { len: number; digest: string } => {
    const acc = new AssistantStreamAccumulator()
    let ts = 1_700_000_000_000
    const push = (chunk: StreamChunk): void => {
      const timed: TimedStreamChunk = { time: ts++, chunk }
      acc.push(timed)
    }
    push({ type: 'block-start', index: 0, blockType: 'reasoning' })
    for (let i = 0; i < reasoningCount; i++) {
      const chunk = chunks[i]
      if (chunk !== undefined) push(chunk)
    }
    push({ type: 'block-start', index: 1, blockType: 'text' })
    for (let i = reasoningCount; i < totalCount; i++) {
      const chunk = chunks[i]
      if (chunk !== undefined) push(chunk)
    }
    push({ type: 'finish', reason: { kind: 'stop' } })
    const snapped = acc.snapshot()
    const last = snapped[snapped.length - 1]
    return {
      len: snapped.length,
      digest: sha256Short(JSON.stringify({ len: snapped.length, last })),
    }
  }

  // Warmup (2 passes) for V8 JIT stabilization.
  const warmup = runOnce()
  runOnce()
  if (warmup.len !== 5) {
    throw new Error(`stream_accumulator_120k_ms expected 5 compact records, got ${warmup.len}`)
  }

  const samples: number[] = []
  let digest = warmup.digest
  for (let r = 0; r < reps; r++) {
    const t0 = performance.now()
    const result = runOnce()
    samples.push(performance.now() - t0)
    if (result.digest !== digest || result.len !== 5) {
      throw new Error(`stream_accumulator_120k_ms parity mismatch on rep ${r}`)
    }
    digest = result.digest
  }

  return {
    id: 'stream_accumulator_120k_ms',
    label: 'Stream Accumulator (120k deltas)',
    medianMs: round2(median(samples)),
    minMs: round2(Math.min(...samples)),
    maxMs: round2(Math.max(...samples)),
    samplesMs: samples.map(round2),
    digest,
    workSummary: '120,000 deltas -> 5 compact records',
  }
}

/**
 * 2. PluginPackages.metaOf() memoization over 20 synthetic plugins.
 * Guards the 11x `pluginInventory/list` optimization (`this.metas` cache).
 */
async function benchPluginMetaCache(fixtureDir: string, reps: number): Promise<BenchmarkMeasurement> {
  const pluginCount = 20
  const passesPerSample = 400
  const metaFixtureRoot = join(fixtureDir, 'meta-cache')
  const parentUrl = pathToFileURL(join(metaFixtureRoot, 'anchor.mjs')).href
  const specifiers: string[] = []

  for (let i = 0; i < pluginCount; i++) {
    const id = String(i).padStart(2, '0')
    const pkgName = `@bench-meta/plugin-${id}`
    specifiers.push(pkgName)
    const pkgDir = join(metaFixtureRoot, 'node_modules', '@bench-meta', `plugin-${id}`)
    writeFileDeep(
      join(pkgDir, 'package.json'),
      JSON.stringify({
        name: pkgName,
        version: '1.0.0',
        description: `Synthetic benchmark plugin ${id}`,
        exports: {
          '.': './lib/index.js',
          './package.json': './package.json',
          './locale/*.json': './locale/*.json',
        },
      }),
    )
    writeFileDeep(join(pkgDir, 'lib', 'index.js'), 'export default {}\n')
    writeFileDeep(
      join(pkgDir, 'locale', 'en.json'),
      JSON.stringify({ meta: { title: `Bench Plugin ${id}`, description: `English plugin ${id}` } }),
    )
    writeFileDeep(
      join(pkgDir, 'locale', 'zh.json'),
      JSON.stringify({ meta: { title: `基准插件 ${id}`, description: `中文插件 ${id}` } }),
    )
  }

  const ctx = createQuietContext()
  try {
    await ctx.plugin(PluginPackages)
    const service = ctx.get('pluginPackages')
    if (service === undefined) throw new Error('pluginPackages service did not mount')

    // Cold pass: populate memoization table and assert complete metadata parity.
    const coldSummary: string[] = []
    for (const specifier of specifiers) {
      const meta = service.metaOf(specifier, parentUrl)
      if (meta === undefined || meta.error !== undefined) {
        throw new Error(`plugin_meta_cache_warm_ms cold metaOf failed for ${specifier}: ${meta?.error ?? 'undefined'}`)
      }
      const titleText = typeof meta.title === 'string' ? meta.title : (meta.title?.en ?? '')
      if (titleText.length === 0) {
        throw new Error(`plugin_meta_cache_warm_ms empty title for ${specifier}`)
      }
      coldSummary.push(`${specifier}=${titleText}`)
    }
    const digest = sha256Short(coldSummary.join('\n'))

    const runWarmBatch = (): number => {
      let checksum = 0
      for (let pass = 0; pass < passesPerSample; pass++) {
        for (let i = 0; i < pluginCount; i++) {
          const specifier = specifiers[i]
          if (specifier === undefined) continue
          const meta = service.metaOf(specifier, parentUrl)
          if (meta === undefined || meta.error !== undefined) {
            throw new Error(`plugin_meta_cache_warm_ms warm lookup failed for ${specifier}`)
          }
          checksum += typeof meta.title === 'string' ? meta.title.length : 1
        }
      }
      return checksum
    }

    // Warmup batches (2 passes) before measurement.
    const expectedChecksum = runWarmBatch()
    runWarmBatch()

    const samples: number[] = []
    for (let r = 0; r < reps; r++) {
      const t0 = performance.now()
      const checksum = runWarmBatch()
      samples.push(performance.now() - t0)
      if (checksum !== expectedChecksum) {
        throw new Error(`plugin_meta_cache_warm_ms checksum mismatch on rep ${r}`)
      }
    }

    const lookupsPerSample = passesPerSample * pluginCount
    return {
      id: 'plugin_meta_cache_warm_ms',
      label: 'PluginPackages.metaOf Cache',
      medianMs: round2(median(samples)),
      minMs: round2(Math.min(...samples)),
      maxMs: round2(Math.max(...samples)),
      samplesMs: samples.map(round2),
      digest,
      workSummary: `${lookupsPerSample.toLocaleString('en-US')} warm metaOf lookups across ${pluginCount} plugins`,
    }
  } finally {
    await ctx.fiber.dispose()
  }
}

/**
 * 3. StorageDomain bounded LRU table hot/cold read workload.
 * Guards `packages/storage/storage-domain` bounded LRU cache hit/eviction performance.
 */
async function benchStorageDomainLru(reps: number): Promise<BenchmarkMeasurement> {
  const totalRecords = 256
  const maxCachedRecords = 64
  const readsPerSample = 400_000

  const recordSchema = z.object({
    id: z.string(),
    seq: z.number(),
    summary: z.string(),
    tags: z.array(z.string()),
  })

  const benchDomainSpec = defineDomain({
    name: 'bench_lru_domain',
    version: 1,
    layout: 'per-record',
    tables: {
      entries: domainTable<string, z.infer<typeof recordSchema>>(recordSchema),
    },
  })

  const backing = new Map<string, { id: string; seq: number; summary: string; tags: string[] }>()
  for (let i = 0; i < totalRecords; i++) {
    const key = `rec_${String(i).padStart(3, '0')}`
    backing.set(key, {
      id: key,
      seq: i,
      summary: `Deterministic checkpoint summary for record ${key}`,
      tags: ['bench', `shard-${i % 8}`],
    })
  }

  let syncReloads = 0
  const kvUnit: KvUnit = {
    async loadAll() {
      const tableEntries: Record<string, unknown> = {}
      for (const [k, v] of backing.entries()) {
        tableEntries[k] = v
      }
      return { tables: { entries: tableEntries }, global: null }
    },
    async putRecord(_table, key, value) {
      backing.set(key, value as { id: string; seq: number; summary: string; tags: string[] })
    },
    async deleteRecord(_table, key) {
      backing.delete(key)
    },
    async deleteRecords(_table, keys) {
      for (const key of keys) backing.delete(key)
    },
    readRecordSync(_table, key) {
      syncReloads += 1
      return backing.get(key)
    },
    async readRecord(_table, key) {
      return backing.get(key)
    },
    async setGlobal() {
      // Domain declares no global singleton.
    },
    async close() {
      // In-memory unit requires no resource release.
    },
  }

  const backend: StorageBackend = {
    kv: {
      async open(_descriptor: KvUnitDescriptor): Promise<KvUnit> {
        return kvUnit
      },
    },
    async close() {
      // Nothing to release.
    },
  }

  // Deterministic 85% hot-set / 15% cold-miss access pattern.
  const accessKeys: string[] = []
  for (let i = 0; i < readsPerSample; i++) {
    const idx = i % 20 < 17 ? i % 48 : 64 + ((i * 7) % (totalRecords - 64))
    accessKeys.push(`rec_${String(idx).padStart(3, '0')}`)
  }

  const ctx = createQuietContext()
  try {
    await ctx.plugin(Storage)
    const unregister = ctx.storage.backend.register('bench-mem', backend)
    ctx.provide(storageBackendServiceKey('bench-mem'), backend)
    await ctx.plugin(StorageDomainPlugin, { backend: 'bench-mem', routes: {} })
    const domain = await ctx.storage.domain.open(benchDomainSpec, { maxCachedRecords })

    try {
      const table = domain.table('entries')
      const runBatch = (): { seqSum: number; reloads: number } => {
        const beforeReloads = syncReloads
        let seqSum = 0
        for (let i = 0; i < accessKeys.length; i++) {
          const key = accessKeys[i]
          if (key === undefined) continue
          const rec = table.get(key)
          if (rec === undefined) {
            throw new Error(`storage_domain_lru_warm_ms missing record for ${key}`)
          }
          seqSum += rec.seq
        }
        return { seqSum, reloads: syncReloads - beforeReloads }
      }

      // Warmup (2 passes) fills the 48-key hot working set and stabilizes JIT/GC.
      const warm = runBatch()
      runBatch()
      if (warm.reloads === 0) {
        throw new Error('storage_domain_lru_warm_ms expected bounded LRU evictions to trigger readRecordSync')
      }

      const samples: number[] = []
      let stableSum = warm.seqSum
      let stableReloads = 0
      for (let r = 0; r < reps; r++) {
        const t0 = performance.now()
        const out = runBatch()
        samples.push(performance.now() - t0)
        if (out.seqSum !== stableSum) {
          throw new Error(`storage_domain_lru_warm_ms seqSum mismatch on rep ${r}`)
        }
        stableSum = out.seqSum
        stableReloads = out.reloads
      }

      const digest = sha256Short(`${stableSum}:${stableReloads}:${maxCachedRecords}:${totalRecords}`)
      return {
        id: 'storage_domain_lru_warm_ms',
        label: 'StorageDomain Bounded LRU',
        medianMs: round2(median(samples)),
        minMs: round2(Math.min(...samples)),
        maxMs: round2(Math.max(...samples)),
        samplesMs: samples.map(round2),
        digest,
        workSummary: `${readsPerSample.toLocaleString('en-US')} reads (85% hot / 15% cold, cap=${maxCachedRecords}, reloads=${stableReloads})`,
      }
    } finally {
      await domain.close()
      unregister()
    }
  } finally {
    await ctx.fiber.dispose()
  }
}

/**
 * 4. ClientModuleRegistry combo gzip cache (`fetchBundle` with `Accept-Encoding: gzip`).
 * Guards the 2.65x warm `/plugins` combo gzip cache optimization (`LazyResponse.gzipBody`).
 */
async function benchClientComboGzip(fixtureDir: string, reps: number): Promise<BenchmarkMeasurement> {
  const internal = ModuleLoader.fromInternal()
  if (internal === undefined) {
    throw new Error('client_combo_gzip_warm_ms requires Node module loader internals')
  }

  const comboFixtureRoot = join(fixtureDir, 'combo-gzip')
  const pluginIds: string[] = []
  const pluginCount = 4
  const requestsPerSample = 1_000

  // Deterministic ~400 KiB synthetic JS per client plugin (~1.6 MiB combined combo).
  for (let p = 0; p < pluginCount; p++) {
    const id = `@bench-combo/mod-${p}`
    pluginIds.push(id)
    const pkgRoot = join(comboFixtureRoot, 'node_modules', '@bench-combo', `mod-${p}`)
    writeFileDeep(
      join(pkgRoot, 'package.json'),
      JSON.stringify({
        name: id,
        version: '1.0.0',
        exports: {
          '.': './lib/index.js',
          './client': './lib/client.js',
          './package.json': './package.json',
        },
        dsh: { client: { platform: 'web' } },
      }),
    )
    writeFileDeep(join(pkgRoot, 'lib', 'index.js'), 'export default {}\n')

    const lines: string[] = []
    for (let k = 0; k < 2_400; k++) {
      lines.push(
        `exports.fn_${p}_${k} = function compute_${p}_${k}(a, b) { return (a * ${(k % 17) + 1} + b + ${p}) ^ ${k}; };`,
      )
    }
    writeFileDeep(join(pkgRoot, 'lib', 'client.js'), `${lines.join('\n')}\n`)
  }

  const ctx = createQuietContext()
  try {
    const baseUrl = `${pathToFileURL(comboFixtureRoot).href}/`
    ctx.baseUrl = baseUrl
    const loaderStub = {
      internal,
      *entries() {
        for (const name of pluginIds) {
          yield {
            options: { name },
            fiber: { ctx: { fiber: {} } },
            disabled: false,
            parent: { tree: { ctx: { baseUrl } } },
          }
        }
      },
    }
    ctx.provide('loader', loaderStub as never)
    await ctx.plugin(ClientModuleRegistry)
    const service = ctx.get('clientModules')
    if (service === undefined) throw new Error('clientModules service did not mount')

    const batch = service.graph().batches.find(b => b.phase === 'application')
    if (batch === undefined) {
      throw new Error('client_combo_gzip_warm_ms failed to compose application combo batch')
    }
    const bundleUrl = `http://localhost/${batch.url}`

    // Cold uncompressed baseline for parity digest.
    const rawRes = await service.fetchBundle(new Request(bundleUrl))
    if (rawRes.status !== 200) throw new Error(`combo raw fetch status ${rawRes.status}`)
    const rawBuf = Buffer.from(await rawRes.arrayBuffer())
    const rawExactDigest = sha256Short(rawBuf)
    // Strip ephemeral mtime-derived `rev=` sourceMappingURL trailer for cross-run parity digest.
    const stableBody = rawBuf.toString('utf8').replace(/\/\/# sourceMappingURL=[^\n]*\n?$/u, '')
    const stableDigest = sha256Short(stableBody)

    // Cold gzip pass populates `LazyResponse.gzipBody` cache and verifies round-trip parity.
    const coldGzipRes = await service.fetchBundle(
      new Request(bundleUrl, { headers: { 'accept-encoding': 'gzip' } }),
    )
    if (coldGzipRes.status !== 200) throw new Error(`combo gzip fetch status ${coldGzipRes.status}`)
    if (coldGzipRes.headers.get('content-encoding') !== 'gzip') {
      throw new Error('client_combo_gzip_warm_ms expected Content-Encoding: gzip')
    }
    const coldGzipBuf = Buffer.from(await coldGzipRes.arrayBuffer())
    const inflatedDigest = sha256Short(gunzipSync(coldGzipBuf))
    if (inflatedDigest !== rawExactDigest) {
      throw new Error(`client_combo_gzip_warm_ms gunzip digest mismatch (${inflatedDigest} != ${rawExactDigest})`)
    }
    const expectedGzipBytes = coldGzipBuf.byteLength

    const runWarmBatch = async (): Promise<number> => {
      let totalBytes = 0
      for (let i = 0; i < requestsPerSample; i++) {
        const res = await service.fetchBundle(
          new Request(bundleUrl, { headers: { 'accept-encoding': 'gzip' } }),
        )
        if (res.status !== 200 || res.headers.get('content-encoding') !== 'gzip') {
          throw new Error(`client_combo_gzip_warm_ms unexpected warm response status=${res.status}`)
        }
        const payload = await res.arrayBuffer()
        if (payload.byteLength !== expectedGzipBytes) {
          throw new Error(`client_combo_gzip_warm_ms byte length drift (${payload.byteLength} != ${expectedGzipBytes})`)
        }
        totalBytes += payload.byteLength
      }
      return totalBytes
    }

    // Warmup batches (2 passes) stabilize Web Streams / GC before timed reps.
    const expectedTotalBytes = await runWarmBatch()
    await runWarmBatch()

    const samples: number[] = []
    for (let r = 0; r < reps; r++) {
      const t0 = performance.now()
      const totalBytes = await runWarmBatch()
      samples.push(performance.now() - t0)
      if (totalBytes !== expectedTotalBytes) {
        throw new Error(`client_combo_gzip_warm_ms totalBytes mismatch on rep ${r}`)
      }
    }

    const rawKb = Math.round(rawBuf.byteLength / 1024)
    const gzipKb = Math.round(expectedGzipBytes / 1024)
    return {
      id: 'client_combo_gzip_warm_ms',
      label: 'Client Combo Gzip Cache',
      medianMs: round2(median(samples)),
      minMs: round2(Math.min(...samples)),
      maxMs: round2(Math.max(...samples)),
      samplesMs: samples.map(round2),
      digest: stableDigest,
      workSummary: `${requestsPerSample} warm gzip fetchBundle calls (${rawKb} KiB raw -> ${gzipKb} KiB gzip)`,
    }
  } finally {
    await ctx.fiber.dispose()
  }
}

/**
 * 5. JSONL zstd v4 session read & parse.
 * Distilled from `bench-dsh-core.mjs` #1 (`jsonl_read_hero_ms`), batched for low-jitter timing.
 */
async function benchJsonlZstdRead(fixtureDir: string, reps: number): Promise<BenchmarkMeasurement> {
  const sessionsRoot = join(fixtureDir, 'sessions')
  const sessionId = SessionId('bench-hero-zstd-001')
  const turns = 80
  const readsPerSample = 80

  const ctx = createQuietContext()
  try {
    await ctx.plugin(JsonlPersistencePlugin, { root: sessionsRoot, compression: 'zstd' })
    const persistence = ctx.get('sessionPersistence')
    if (persistence === undefined) throw new Error('sessionPersistence service did not mount')

    const header: SessionHeader = {
      version: SESSION_FORMAT_VERSION,
      id: sessionId,
      createdAt: 1_760_000_000_000,
      cwd: '/bench/workspace',
      isSeeded: false,
      delegationDepth: 0,
    }
    const writer = await persistence.create(header)
    const events: SessionEvent[] = []
    let seq = 0
    let time = 1_760_000_000_100
    for (let turn = 1; turn <= turns; turn++) {
      events.push({ type: 'turn/start', seq: SessionSeq(seq++), time: (time += 25), data: { turn } })
      events.push({ type: 'step/start', seq: SessionSeq(seq++), time: (time += 25), data: { turn, step: 1 } })
      events.push({
        type: 'user/message',
        seq: SessionSeq(seq++),
        time: (time += 25),
        surfaceOp: 'append',
        data: {
          id: brandString<MessageId>(`bench-u-${turn}`),
          role: 'user',
          content: [
            {
              type: 'text',
              text: `Turn ${turn}/${turns}: analyze session-persistence zstd decode throughput for module-${turn % 16}.ts.`,
            },
          ],
          source: { kind: 'user' },
        },
      })
      events.push({
        type: 'assistant/message',
        seq: SessionSeq(seq++),
        time: (time += 25),
        surfaceOp: 'append',
        data: {
          turn,
          step: 1,
          message: {
            id: brandString<MessageId>(`bench-a-${turn}`),
            role: 'assistant',
            content: [
              {
                type: 'text',
                text: `Completed inspection for turn ${turn}: zstd frame checksum valid, event index contiguous, zero torn records.`,
              },
            ],
            source: { kind: 'model', provider: 'bench', model: 'bench-v1' },
          },
          stream: [
            {
              type: 'text-chunks',
              time0: time,
              index: 0,
              dt: [0, 4, 8],
              texts: [`Completed inspection for turn ${turn}: `, 'zstd frame checksum valid, ', 'zero torn records.'],
            },
          ],
        },
      })
      events.push({ type: 'step/end', seq: SessionSeq(seq++), time: (time += 25), data: { turn, step: 1 } })
      events.push({
        type: 'turn/end',
        seq: SessionSeq(seq++),
        time: (time += 25),
        data: { turn, reason: { kind: 'completed' } },
      })
    }

    await writer.append(events)
    await writer.flush()
    await writer.close()

    const expectedEvents = events.length
    const readOnce = async (): Promise<{ count: number; digest: string }> => {
      const reader = await persistence.open(sessionId, 'read')
      try {
        const result = await reader.read(0)
        const digest = sha256Short(result.events.map(e => `${e.seq}:${e.type}`).join(','))
        return { count: result.events.length, digest }
      } finally {
        await reader.close()
      }
    }

    // Warmup reads & parity verification (2 batches).
    const warm = await readOnce()
    if (warm.count !== expectedEvents) {
      throw new Error(`jsonl_zstd_read_ms expected ${expectedEvents} events, got ${warm.count}`)
    }
    const expectedDigest = warm.digest
    for (let k = 0; k < 5; k++) {
      await readOnce()
    }

    const samples: number[] = []
    for (let r = 0; r < reps; r++) {
      const t0 = performance.now()
      for (let k = 0; k < readsPerSample; k++) {
        const res = await readOnce()
        if (res.count !== expectedEvents || res.digest !== expectedDigest) {
          throw new Error(`jsonl_zstd_read_ms parity mismatch on rep ${r} read ${k}`)
        }
      }
      samples.push(performance.now() - t0)
    }

    return {
      id: 'jsonl_zstd_read_ms',
      label: 'JSONL zstd Session Read',
      medianMs: round2(median(samples)),
      minMs: round2(Math.min(...samples)),
      maxMs: round2(Math.max(...samples)),
      samplesMs: samples.map(round2),
      digest: expectedDigest,
      workSummary: `${readsPerSample} full zstd reads of ${turns}-turn v4 session (${expectedEvents} events)`,
    }
  } finally {
    await ctx.fiber.dispose()
  }
}

function loadBaseline(baselinePath: string): BaselineFile | undefined {
  if (!existsSync(baselinePath)) return undefined
  const raw = readFileSync(baselinePath, 'utf8')
  const parsed: unknown = JSON.parse(raw)
  if (typeof parsed !== 'object' || parsed === null || !('metrics' in parsed)) {
    throw new Error(`Invalid baseline JSON at ${baselinePath}: missing "metrics" object`)
  }
  return parsed as BaselineFile
}

function saveBaseline(baselinePath: string, measurements: readonly BenchmarkMeasurement[], reps: number): void {
  const metrics = {} as Record<MetricId, BaselineMetricEntry>
  for (const m of measurements) {
    metrics[m.id] = {
      medianMs: m.medianMs,
      digest: m.digest,
      workSummary: m.workSummary,
    }
  }
  const payload: BaselineFile = {
    schemaVersion: BASELINE_SCHEMA_VERSION,
    updatedAt: new Date().toISOString(),
    platform: process.platform,
    arch: process.arch,
    nodeVersion: process.version,
    defaultReps: reps,
    metrics,
  }
  writeFileDeep(baselinePath, `${JSON.stringify(payload, null, 2)}\n`)
}

function compareAgainstBaseline(
  measurements: readonly BenchmarkMeasurement[],
  baseline: BaselineFile | undefined,
  thresholdPct: number,
): MetricComparison[] {
  return measurements.map((m): MetricComparison => {
    const base = baseline?.metrics[m.id]
    if (base === undefined) {
      return {
        id: m.id,
        label: m.label,
        currentMedianMs: m.medianMs,
        baselineMedianMs: null,
        deltaPct: null,
        minMs: m.minMs,
        maxMs: m.maxMs,
        digest: m.digest,
        digestMatch: null,
        status: 'no-baseline',
        workSummary: m.workSummary,
      }
    }
    const digestMatch = m.digest === base.digest
    const deltaPct = base.medianMs > 0
      ? round2(((m.medianMs - base.medianMs) / base.medianMs) * 100)
      : 0
    let status: MetricComparison['status'] = 'ok'
    if (!digestMatch) {
      status = 'digest-mismatch'
    } else if (deltaPct > thresholdPct) {
      status = 'regressed'
    }
    return {
      id: m.id,
      label: m.label,
      currentMedianMs: m.medianMs,
      baselineMedianMs: base.medianMs,
      deltaPct,
      minMs: m.minMs,
      maxMs: m.maxMs,
      digest: m.digest,
      digestMatch,
      status,
      workSummary: m.workSummary,
    }
  })
}

function formatSignedPct(deltaPct: number): string {
  const sign = deltaPct > 0 ? '+' : ''
  return `${sign}${deltaPct.toFixed(1)}%`
}

function printHumanReport(report: BenchReport, strict: boolean): void {
  console.log(
    `Fork Microbenchmark (pure Node, reps=${report.reps}, regression alert >${report.thresholdPct}%, wall budget <${WALL_BUDGET_MS} ms):`,
  )

  for (const row of report.comparisons) {
    let marker = '✔'
    if (row.status === 'digest-mismatch') marker = '✖'
    else if (row.status === 'regressed') marker = '⚠'
    else if (row.status === 'no-baseline') marker = 'ℹ'

    const baseInfo = row.baselineMedianMs !== null && row.deltaPct !== null
      ? `base ${row.baselineMedianMs.toFixed(2)} ms (${formatSignedPct(row.deltaPct)})`
      : 'no baseline'
    console.log(
      `  ${marker} ${row.id.padEnd(28)} ${row.currentMedianMs.toFixed(2).padStart(7)} ms [${row.minMs.toFixed(2)}-${row.maxMs.toFixed(2)}]  ${baseInfo}  digest=${row.digest}`,
    )
    if (row.status === 'digest-mismatch') {
      console.error(`      ERROR: functional parity digest drifted for ${row.id}`)
    } else if (row.status === 'regressed') {
      console.warn(
        `      WARN: regression ${formatSignedPct(row.deltaPct ?? 0)} exceeds +${report.thresholdPct}% threshold (${row.workSummary})`,
      )
    }
  }

  console.log(
    `Wall time: ${report.wallTimeMs.toFixed(0)} ms / ${report.wallBudgetMs} ms budget${report.baselineUpdated ? ' (baseline updated)' : ''}.`,
  )

  if (report.parityErrorCount > 0) {
    console.error(`✖ ${report.parityErrorCount} functional parity mismatch(es) detected.`)
    return
  }

  if (report.wallExceeded) {
    const msg = `Wall time ${report.wallTimeMs.toFixed(0)} ms exceeded ${report.wallBudgetMs} ms budget`
    if (strict) console.error(`✖ ${msg} (--strict)`)
    else console.warn(`⚠ ${msg}; re-run with --strict to fail on budget alerts`)
  }

  if (report.regressionCount > 0) {
    const msg = `${report.regressionCount} microbenchmark(s) regressed >${report.thresholdPct}% against locked baseline`
    if (strict) console.error(`✖ ${msg} (--strict)`)
    else console.warn(`⚠ ${msg}; re-run with --strict to fail on regression alerts`)
  } else if (!report.wallExceeded) {
    console.log(`✔ All ${report.comparisons.length} microbenchmarks passed within +${report.thresholdPct}% regression and <10s wall budgets.`)
  }
}

async function main(): Promise<void> {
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

  const wallStart = performance.now()
  const fixtureDir = realpathSync(mkdtempSync(join(tmpdir(), 'dsh-fork-micro-')))
  const effectiveReps = options.updateBaseline ? Math.max(options.reps, 11) : options.reps
  let measurements: BenchmarkMeasurement[]
  try {
    const mStream = benchStreamAccumulator(effectiveReps)
    const mMeta = await benchPluginMetaCache(fixtureDir, effectiveReps)
    const mLru = await benchStorageDomainLru(effectiveReps)
    const mCombo = await benchClientComboGzip(fixtureDir, effectiveReps)
    const mJsonl = await benchJsonlZstdRead(fixtureDir, effectiveReps)
    measurements = [mStream, mMeta, mLru, mCombo, mJsonl]
  } finally {
    rmSync(fixtureDir, { recursive: true, force: true })
  }

  if (options.updateBaseline) {
    saveBaseline(options.baselinePath, measurements, options.reps)
  }

  const baseline = loadBaseline(options.baselinePath)
  const comparisons = compareAgainstBaseline(measurements, baseline, options.thresholdPct)
  const wallTimeMs = round2(performance.now() - wallStart)
  const wallExceeded = wallTimeMs >= WALL_BUDGET_MS
  const parityErrorCount = comparisons.filter(c => c.status === 'digest-mismatch').length
  const regressionCount = comparisons.filter(c => c.status === 'regressed').length

  let status: BenchReport['status'] = 'ok'
  if (parityErrorCount > 0) status = 'error'
  else if (regressionCount > 0 || wallExceeded) status = 'warn'

  const report: BenchReport = {
    status,
    wallTimeMs,
    wallBudgetMs: WALL_BUDGET_MS,
    wallExceeded,
    thresholdPct: options.thresholdPct,
    reps: options.reps,
    baselineUpdated: options.updateBaseline,
    regressionCount,
    parityErrorCount,
    comparisons,
  }

  if (options.json) {
    console.log(JSON.stringify(report, null, 2))
  } else {
    printHumanReport(report, options.strict)
  }

  if (parityErrorCount > 0) {
    process.exit(1)
  }
  if ((regressionCount > 0 || wallExceeded) && options.strict) {
    process.exit(1)
  }
}

void main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.stack ?? error.message : String(error))
  process.exit(1)
})
