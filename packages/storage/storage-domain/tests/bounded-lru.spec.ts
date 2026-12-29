import { describe, expect, it, vi } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import { z } from 'zod'
import Storage, { StorageError } from '@deepseek-ai/dsh-storage'
import type { KvUnit, KvUnitDescriptor, StorageBackend } from '@deepseek-ai/dsh-storage'
import { defineDomain, descriptorOf, DomainFacility, domainTable } from '../src/index.ts'
import type { DomainChanged } from '../src/events.ts'
import { MemoryMediaPool, MemoryStorageBackend } from './helpers/memory-backend.ts'

const itemSchema = z.object({ label: z.string(), count: z.number().int() })
type Item = z.infer<typeof itemSchema>

const boundedSpec = defineDomain({
  name: 'bounded_demo',
  version: 1,
  layout: 'per-record',
  compact: true,
  tables: { items: domainTable<string, Item>(itemSchema) },
})

const salvageSpec = defineDomain({
  name: 'salvage_demo',
  version: 1,
  layout: 'per-record',
  invalidRecords: 'backup-and-skip',
  tables: { items: domainTable<string, Item>(itemSchema) },
})

interface BoundedBackendOptions {
  readonly pool?: MemoryMediaPool
  readonly supportReadRecordSync?: boolean
  readonly supportReadRecord?: boolean
  readonly supportPutRecords?: boolean
  readonly supportBackupRecord?: boolean
  readonly beforeLoadAll?: () => Promise<void>
  readonly beforeReadRecord?: (table: string, key: string) => Promise<void>
  readonly beforeBackupRecord?: (table: string, key: string) => Promise<void>
}

interface BoundedBackendCounters {
  readRecordSyncCalls: Array<{ table: string; key: string }>
  readRecordCalls: Array<{ table: string; key: string }>
  putRecordCalls: number
  putRecordsCalls: number
  deleteRecordCalls: number
  deleteRecordsCalls: number
  backupRecordCalls: Array<{ table: string; key: string }>
  closeCalls: number
}

/**
 * Wraps {@link MemoryStorageBackend} with optional bounded-cache primitives
 * (`readRecordSync`, `readRecord`, `putRecords`, `backupRecord`) and exact call
 * counters so tests can verify LRU residency, non-evicting scans, and batching
 * without altering the shared `MemoryStorageBackend` default contract.
 */
function createInstrumentedBackend(options: BoundedBackendOptions = {}): {
  pool: MemoryMediaPool
  backend: StorageBackend
  counters: BoundedBackendCounters
} {
  const pool = options.pool ?? new MemoryMediaPool()
  const inner = new MemoryStorageBackend(pool)
  const counters: BoundedBackendCounters = {
    readRecordSyncCalls: [],
    readRecordCalls: [],
    putRecordCalls: 0,
    putRecordsCalls: 0,
    deleteRecordCalls: 0,
    deleteRecordsCalls: 0,
    backupRecordCalls: [],
    closeCalls: 0,
  }

  const readFromPool = (unitName: string, table: string, key: string): unknown =>
    pool.media.get(unitName)?.tables.get(table)?.get(key)

  const backend: StorageBackend = {
    close: () => inner.close(),
    kv: {
      open: async (descriptor: KvUnitDescriptor): Promise<KvUnit> => {
        const kv = inner.kv
        if (kv === undefined) throw new Error('memory backend is missing its kv facet')
        const unit = await kv.open(descriptor)
        const wrapped: KvUnit = {
          loadAll: async () => {
            if (options.beforeLoadAll !== undefined) await options.beforeLoadAll()
            return unit.loadAll()
          },
          putRecord: async (table, key, value) => {
            counters.putRecordCalls += 1
            return unit.putRecord(table, key, value)
          },
          deleteRecord: async (table, key) => {
            counters.deleteRecordCalls += 1
            return unit.deleteRecord(table, key)
          },
          deleteRecords: async (table, keys) => {
            counters.deleteRecordsCalls += 1
            return unit.deleteRecords(table, keys)
          },
          setGlobal: value => unit.setGlobal(value),
          close: async () => {
            counters.closeCalls += 1
            return unit.close()
          },
        }
        const optional: Partial<Record<'putRecords' | 'readRecordSync' | 'readRecord' | 'backupRecord', unknown>> = {}
        if (options.supportPutRecords === true) {
          optional.putRecords = async (table: string, entries: ReadonlyArray<readonly [string, unknown]>) => {
            counters.putRecordsCalls += 1
            pool.consumeInjectedFailure()
            let records = pool.media.get(descriptor.name)?.tables.get(table)
            if (records === undefined) {
              const medium = pool.media.get(descriptor.name)
              if (medium === undefined) {
                throw new StorageError('closed', `memory unit '${descriptor.name}' has no medium`)
              }
              records = new Map()
              medium.tables.set(table, records)
            }
            for (const [key, value] of entries) {
              records.set(key, value)
            }
            pool.versions.set(descriptor.name, descriptor.version)
          }
        }
        if (options.supportReadRecordSync !== false) {
          optional.readRecordSync = (table: string, key: string): unknown => {
            counters.readRecordSyncCalls.push({ table, key })
            return readFromPool(descriptor.name, table, key)
          }
        }
        if (options.supportReadRecord === true) {
          optional.readRecord = async (table: string, key: string): Promise<unknown> => {
            counters.readRecordCalls.push({ table, key })
            if (options.beforeReadRecord !== undefined) {
              await options.beforeReadRecord(table, key)
            }
            return readFromPool(descriptor.name, table, key)
          }
        }
        if (options.supportBackupRecord === true) {
          optional.backupRecord = async (table: string, key: string): Promise<string> => {
            counters.backupRecordCalls.push({ table, key })
            if (options.beforeBackupRecord !== undefined) {
              await options.beforeBackupRecord(table, key)
            }
            pool.media.get(descriptor.name)?.tables.get(table)?.delete(key)
            return `backup/${descriptor.name}/${table}/${key}.corrupt.json`
          }
        }
        return Object.assign(wrapped, optional) as KvUnit
      },
    },
  }
  return { pool, backend, counters }
}

async function boundedHarness(options: BoundedBackendOptions = {}) {
  const ctx = new Context()
  await ctx.plugin(Storage)
  const { pool, backend, counters } = createInstrumentedBackend(options)
  ctx.storage.backend.register('bounded', backend)
  const facility = new DomainFacility(ctx, { backend: 'bounded', routes: {} })
  ctx.storage.mount('domain', facility)
  const changes: DomainChanged[] = []
  ctx.on('domain/changed', (change) => { changes.push(change) })
  return { ctx, pool, backend, facility, counters, changes }
}

function seedRecords(pool: MemoryMediaPool, domainName: string, entries: ReadonlyArray<readonly [string, unknown]>): void {
  pool.versions.set(domainName, 1)
  pool.media.set(domainName, {
    tables: new Map([['items', new Map(entries)]]),
    global: null,
  })
}

async function collectAsync<T>(iterable: AsyncIterable<T>): Promise<T[]> {
  const results: T[] = []
  for await (const item of iterable) results.push(item)
  return results
}

describe('bounded LRU options, descriptor projection, and capability fallback', () => {
  it('projects compact onto descriptorOf when declared and omits it when absent', () => {
    expect(descriptorOf(boundedSpec)).toMatchObject({ name: 'bounded_demo', compact: true })
    const uncompacted = defineDomain({
      name: 'plain_demo',
      version: 1,
      tables: { items: domainTable<string, Item>(itemSchema) },
    })
    expect(descriptorOf(uncompacted)).not.toHaveProperty('compact')
  })

  it('rejects non-positive or non-integer maxCachedRecords without leaking name reservation', async () => {
    const { facility } = await boundedHarness()
    for (const invalid of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      await expect(facility.open(boundedSpec, { maxCachedRecords: invalid }))
        .rejects.toThrow(RangeError)
    }
    // Name remained unreserved after all validation failures.
    const domain = await facility.open(boundedSpec, { maxCachedRecords: 2 })
    expect(facility.get(boundedSpec.name)).toBeDefined()
    await domain.close()
    expect(facility.get(boundedSpec.name)).toBeUndefined()
  })

  it('falls back to unbounded in-memory caching when the backend omits readRecordSync', async () => {
    const pool = new MemoryMediaPool()
    seedRecords(pool, boundedSpec.name, [
      ['k1', { label: 'one', count: 1 }],
      ['k2', { label: 'two', count: 2 }],
      ['k3', { label: 'three', count: 3 }],
    ])
    const loaded: string[] = []
    const { facility } = await boundedHarness({ pool, supportReadRecordSync: false })
    const domain = await facility.open(boundedSpec, {
      maxCachedRecords: 1,
      onRecordLoaded: (_table, key) => { loaded.push(key) },
    })
    const table = domain.table('items')
    expect(loaded).toEqual(['k1', 'k2', 'k3'])
    expect(table.size).toBe(3)
    expect(table.get('k1')).toEqual({ label: 'one', count: 1 })
    expect(table.get('k2')).toEqual({ label: 'two', count: 2 })
    expect(table.get('k3')).toEqual({ label: 'three', count: 3 })
  })
})

describe('bounded LRU cache eviction, promotion, and reload', () => {
  it('invokes onRecordLoaded for every validated record, bounds RAM during open, and avoids sync reads on missing keys', async () => {
    const pool = new MemoryMediaPool()
    seedRecords(pool, boundedSpec.name, [
      ['k1', { label: 'one', count: 1 }],
      ['k2', { label: 'two', count: 2 }],
      ['k3', { label: 'three', count: 3 }],
      ['k4', { label: 'four', count: 4 }],
      ['k5', { label: 'five', count: 5 }],
    ])
    const loaded: Array<{ table: string; key: string; value: unknown }> = []
    const { facility, counters } = await boundedHarness({ pool })
    const domain = await facility.open(boundedSpec, {
      maxCachedRecords: 2,
      onRecordLoaded: (table, key, value) => { loaded.push({ table, key, value }) },
    })
    const table = domain.table('items')

    // Every validated record was reported via onRecordLoaded even though only 2 stayed resident.
    expect(loaded.map(entry => entry.key)).toEqual(['k1', 'k2', 'k3', 'k4', 'k5'])
    expect(table.size).toBe(5)
    expect([...table.keys()]).toEqual(['k1', 'k2', 'k3', 'k4', 'k5'])

    // Missing keys fail fast on presentKeys without touching the medium.
    expect(table.get('nonexistent')).toBeUndefined()
    expect(counters.readRecordSyncCalls).toHaveLength(0)

    // The 2 newest loaded entries (k4, k5) are resident in RAM.
    expect(table.get('k4')).toEqual({ label: 'four', count: 4 })
    expect(table.get('k5')).toEqual({ label: 'five', count: 5 })
    expect(counters.readRecordSyncCalls).toHaveLength(0)

    // Reading an evicted key reloads from the medium and evicts the LRU entry (k4).
    expect(table.get('k1')).toEqual({ label: 'one', count: 1 })
    expect(counters.readRecordSyncCalls).toEqual([{ table: 'items', key: 'k1' }])

    // k5 and k1 are now resident; k4 must reload on demand.
    expect(table.get('k5')).toEqual({ label: 'five', count: 5 })
    expect(table.get('k1')).toEqual({ label: 'one', count: 1 })
    expect(counters.readRecordSyncCalls).toHaveLength(1)

    expect(table.get('k4')).toEqual({ label: 'four', count: 4 })
    expect(counters.readRecordSyncCalls).toEqual([
      { table: 'items', key: 'k1' },
      { table: 'items', key: 'k4' },
    ])
  })

  it('promotes LRU recency on get() hit and put()/update() writes, evicting the true least-recently-used key', async () => {
    const { facility, counters } = await boundedHarness()
    const domain = await facility.open(boundedSpec, { maxCachedRecords: 2 })
    const table = domain.table('items')

    await table.put('a', { label: 'A', count: 1 })
    await table.put('b', { label: 'B', count: 2 })
    // Cache order: [a (LRU), b (MRU)]. Promote `a` via get() so `b` becomes LRU.
    expect(table.get('a')).toEqual({ label: 'A', count: 1 })
    expect(counters.readRecordSyncCalls).toHaveLength(0)

    // Inserting `c` must evict `b`, keeping `a` and `c` resident.
    await table.put('c', { label: 'C', count: 3 })
    expect(table.size).toBe(3)
    expect(table.get('a')).toEqual({ label: 'A', count: 1 })
    expect(table.get('c')).toEqual({ label: 'C', count: 3 })
    expect(counters.readRecordSyncCalls).toHaveLength(0)

    // Reading `b` triggers a reload and evicts `a` (since `c` was touched after `a`).
    expect(table.get('b')).toEqual({ label: 'B', count: 2 })
    expect(counters.readRecordSyncCalls).toEqual([{ table: 'items', key: 'b' }])
    expect(table.get('c')).toEqual({ label: 'C', count: 3 })
    expect(counters.readRecordSyncCalls).toHaveLength(1)

    // Updating the evicted key `a` reloads it, transforms it, persists it, and promotes it to MRU.
    const updated = await table.update('a', cur => ({ ...cur, count: cur.count + 10 }))
    expect(updated).toEqual({ label: 'A', count: 11 })
    expect(counters.readRecordSyncCalls).toEqual([
      { table: 'items', key: 'b' },
      { table: 'items', key: 'a' },
    ])
    // `a` is now hot in RAM (no extra reload).
    expect(table.get('a')).toEqual({ label: 'A', count: 11 })
    expect(counters.readRecordSyncCalls).toHaveLength(2)
  })

  it('enforces maxCachedRecords=1 strictly across alternating reads', async () => {
    const { facility, counters } = await boundedHarness()
    const table = (await facility.open(boundedSpec, { maxCachedRecords: 1 })).table('items')

    await table.put('x', { label: 'X', count: 1 })
    await table.put('y', { label: 'Y', count: 2 })
    expect(table.get('y')).toEqual({ label: 'Y', count: 2 })
    expect(counters.readRecordSyncCalls).toHaveLength(0)

    expect(table.get('x')).toEqual({ label: 'X', count: 1 })
    expect(table.get('x')).toEqual({ label: 'X', count: 1 })
    expect(counters.readRecordSyncCalls).toEqual([{ table: 'items', key: 'x' }])

    expect(table.get('y')).toEqual({ label: 'Y', count: 2 })
    expect(counters.readRecordSyncCalls).toEqual([
      { table: 'items', key: 'x' },
      { table: 'items', key: 'y' },
    ])
  })

  it('handles vanished or schema-invalid backing records on evicted reloads safely', async () => {
    const pool = new MemoryMediaPool()
    seedRecords(pool, boundedSpec.name, [
      ['vanished', { label: 'V', count: 1 }],
      ['corrupt', { label: 'C', count: 2 }],
      ['hot', { label: 'H', count: 3 }],
    ])
    const { facility } = await boundedHarness({ pool })
    const table = (await facility.open(boundedSpec, { maxCachedRecords: 1 })).table('items')

    // Mutate medium behind the cache to simulate external file removal / corruption.
    pool.media.get(boundedSpec.name)!.tables.get('items')!.delete('vanished')
    pool.media.get(boundedSpec.name)!.tables.get('items')!.set('corrupt', { label: 'C', count: 'not-an-int' })

    expect(table.get('vanished')).toBeUndefined()
    expect(table.get('corrupt')).toBeUndefined()
    // `entries()` skips unreadable records while preserving healthy ones.
    expect([...table.entries()]).toEqual([['hot', { label: 'H', count: 3 }]])
    // `update()` rejects with missing-key when an evicted key cannot reload cleanly.
    await expect(table.update('vanished', current => current)).rejects.toMatchObject({ code: 'missing-key' })
    await expect(table.update('corrupt', current => current)).rejects.toMatchObject({ code: 'missing-key' })
  })
})

describe('non-evicting entries() and async iterateEntries()', () => {
  it('entries() produces a stable snapshot without evicting hot LRU entries or reordering them', async () => {
    const pool = new MemoryMediaPool()
    seedRecords(pool, boundedSpec.name, [
      ['a', { label: 'A', count: 1 }],
      ['b', { label: 'B', count: 2 }],
      ['c', { label: 'C', count: 3 }],
      ['d', { label: 'D', count: 4 }],
    ])
    const { facility, counters } = await boundedHarness({ pool })
    const table = (await facility.open(boundedSpec, { maxCachedRecords: 2 })).table('items')

    // Hot set is [c, d]. Snapshot all 4 via entries().
    const iter = table.entries()
    await table.put('e', { label: 'E', count: 5 })
    // Snapshot captured prior to `put('e')` contains exactly [a, b, c, d].
    expect([...iter]).toEqual([
      ['a', { label: 'A', count: 1 }],
      ['b', { label: 'B', count: 2 }],
      ['c', { label: 'C', count: 3 }],
      ['d', { label: 'D', count: 4 }],
    ])
    // Only evicted entries (`a`, `b`) touched readRecordSync during entries(); `c` and `d` hit RAM.
    expect(counters.readRecordSyncCalls).toEqual([
      { table: 'items', key: 'a' },
      { table: 'items', key: 'b' },
    ])

    // `d` and `e` remain resident (entries() did NOT displace `d` with `a` or `b`).
    expect(table.get('d')).toEqual({ label: 'D', count: 4 })
    expect(table.get('e')).toEqual({ label: 'E', count: 5 })
    expect(counters.readRecordSyncCalls).toHaveLength(2)
  })

  it('iterateEntries() streams evicted entries asynchronously via readRecord without evicting hot LRU entries', async () => {
    const pool = new MemoryMediaPool()
    seedRecords(pool, boundedSpec.name, [
      ['a', { label: 'A', count: 1 }],
      ['b', { label: 'B', count: 2 }],
      ['c', { label: 'C', count: 3 }],
      ['d', { label: 'D', count: 4 }],
    ])
    const { facility, counters } = await boundedHarness({ pool, supportReadRecord: true })
    const table = (await facility.open(boundedSpec, { maxCachedRecords: 2 })).table('items')

    const entries = await collectAsync(table.iterateEntries())
    expect(entries).toEqual([
      ['a', { label: 'A', count: 1 }],
      ['b', { label: 'B', count: 2 }],
      ['c', { label: 'C', count: 3 }],
      ['d', { label: 'D', count: 4 }],
    ])
    // Async readRecord handled evicted entries (`a`, `b`); zero sync reads occurred.
    expect(counters.readRecordCalls).toEqual([
      { table: 'items', key: 'a' },
      { table: 'items', key: 'b' },
    ])
    expect(counters.readRecordSyncCalls).toHaveLength(0)

    // Hot entries `c` and `d` remained resident in RAM after the async scan.
    expect(table.get('c')).toEqual({ label: 'C', count: 3 })
    expect(table.get('d')).toEqual({ label: 'D', count: 4 })
    expect(counters.readRecordSyncCalls).toHaveLength(0)
  })

  it('iterateEntries() skips deleted, vanished, and corrupt keys mid-scan and rejects on close', async () => {
    const pool = new MemoryMediaPool()
    seedRecords(pool, boundedSpec.name, [
      ['vanished', { label: 'V', count: 1 }],
      ['corrupt', { label: 'C', count: 2 }],
      ['deletedMid', { label: 'D', count: 3 }],
      ['kept', { label: 'K', count: 4 }],
      ['hot', { label: 'H', count: 5 }],
    ])
    const hooks: { deleteMid?: () => Promise<boolean> } = {}
    const { facility } = await boundedHarness({
      pool,
      supportReadRecord: true,
      beforeReadRecord: async (_table, key) => {
        if (key === 'vanished') {
          pool.media.get(boundedSpec.name)!.tables.get('items')!.delete('vanished')
        } else if (key === 'corrupt') {
          pool.media.get(boundedSpec.name)!.tables.get('items')!.set('corrupt', { label: 'bad', count: 'NaN' })
          await hooks.deleteMid?.()
        }
      },
    })
    const domain = await facility.open(boundedSpec, { maxCachedRecords: 1 })
    const table = domain.table('items')
    hooks.deleteMid = () => table.delete('deletedMid')

    const entries = await collectAsync(table.iterateEntries())
    expect(entries).toEqual([
      ['kept', { label: 'K', count: 4 }],
      ['hot', { label: 'H', count: 5 }],
    ])

    // Closing mid-iteration causes the next async step to reject with DomainError('closed').
    const iter = table.iterateEntries()
    const first = await iter.next()
    expect(first.done).toBe(false)
    await domain.close()
    await expect(iter.next()).rejects.toMatchObject({ code: 'closed' })
  })

  it('iterateEntries() falls back to non-evicting readRecordSync when async readRecord is absent, and snapshots unbounded tables', async () => {
    const pool = new MemoryMediaPool()
    seedRecords(pool, boundedSpec.name, [
      ['a', { label: 'A', count: 1 }],
      ['b', { label: 'B', count: 2 }],
      ['c', { label: 'C', count: 3 }],
    ])
    // Bounded without async readRecord (including a vanished evicted entry skipped cleanly)
    {
      const syncPool = new MemoryMediaPool()
      seedRecords(syncPool, boundedSpec.name, [
        ['vanished', { label: 'V', count: 0 }],
        ['a', { label: 'A', count: 1 }],
        ['b', { label: 'B', count: 2 }],
        ['c', { label: 'C', count: 3 }],
      ])
      const { facility, counters } = await boundedHarness({ pool: syncPool, supportReadRecord: false })
      const domain = await facility.open(boundedSpec, { maxCachedRecords: 1 })
      syncPool.media.get(boundedSpec.name)!.tables.get('items')!.delete('vanished')
      const table = domain.table('items')
      expect(await collectAsync(table.iterateEntries())).toEqual([
        ['a', { label: 'A', count: 1 }],
        ['b', { label: 'B', count: 2 }],
        ['c', { label: 'C', count: 3 }],
      ])
      expect(counters.readRecordSyncCalls).toEqual([
        { table: 'items', key: 'vanished' },
        { table: 'items', key: 'a' },
        { table: 'items', key: 'b' },
      ])
      // Hot entry `c` stayed resident.
      expect(table.get('c')).toEqual({ label: 'C', count: 3 })
      expect(counters.readRecordSyncCalls).toHaveLength(3)
      await domain.close()
    }
    // Unbounded table snapshot
    {
      const { facility } = await boundedHarness({ pool, supportReadRecordSync: false })
      const domain = await facility.open(boundedSpec)
      const table = domain.table('items')
      const iter = table.iterateEntries()
      const first = await iter.next()
      expect(first.value).toEqual(['a', { label: 'A', count: 1 }])
      await table.put('d', { label: 'D', count: 4 })
      const rest: Array<[string, Item]> = []
      for await (const entry of iter) rest.push(entry)
      expect(rest).toEqual([
        ['b', { label: 'B', count: 2 }],
        ['c', { label: 'C', count: 3 }],
      ])
      await domain.close()
    }
  })
})

describe('bounded deletions and batched putMany', () => {
  it('deletes evicted and cached keys cleanly, freeing cache slots and updating presentKeys', async () => {
    const { facility, counters, changes } = await boundedHarness()
    const table = (await facility.open(boundedSpec, { maxCachedRecords: 2 })).table('items')

    await table.put('a', { label: 'A', count: 1 })
    await table.put('b', { label: 'B', count: 2 })
    await table.put('c', { label: 'C', count: 3 })
    // Hot: [b, c]; evicted: [a].
    const before = changes.length
    await expect(table.delete('a')).resolves.toBe(true)
    await expect(table.delete('a')).resolves.toBe(false)
    expect(table.size).toBe(2)
    expect(table.get('a')).toBeUndefined()
    expect(counters.readRecordSyncCalls).toHaveLength(0)

    // Deleting a cached key frees a slot so a new put does not evict the remaining hot key.
    await expect(table.delete('b')).resolves.toBe(true)
    await table.put('d', { label: 'D', count: 4 })
    expect(table.get('c')).toEqual({ label: 'C', count: 3 })
    expect(table.get('d')).toEqual({ label: 'D', count: 4 })
    expect(counters.readRecordSyncCalls).toHaveLength(0)

    // deleteMany handles mixed cached, evicted, duplicate, and missing keys in one batch call.
    await table.put('e', { label: 'E', count: 5 })
    await expect(table.deleteMany(['c', 'e', 'missing', 'c'])).resolves.toBe(2)
    expect(table.size).toBe(1)
    expect([...table.keys()]).toEqual(['d'])
    expect(changes.slice(before).filter(c => c.operation === 'deleted').map(c => c.key))
      .toEqual(['a', 'b', 'c', 'e'])
  })

  it('putMany uses native putRecords with last-value-wins deduplication and updates bounded cache before emitting', async () => {
    const { ctx, facility, counters, pool, changes } = await boundedHarness({ supportPutRecords: true })
    const table = (await facility.open(boundedSpec, { maxCachedRecords: 2 })).table('items')

    // Empty batch is a no-op.
    await table.putMany([])
    expect(counters.putRecordsCalls).toBe(0)
    expect(counters.putRecordCalls).toBe(0)
    expect(changes).toHaveLength(0)

    const observedSizes: number[] = []
    ctx.on('domain/changed', () => { observedSizes.push(table.size) })

    await table.putMany([
      ['a', { label: 'A1', count: 1 }],
      ['b', { label: 'B', count: 2 }],
      ['a', { label: 'A2', count: 10 }],
      ['c', { label: 'C', count: 3 }],
    ])

    expect(counters.putRecordsCalls).toBe(1)
    expect(counters.putRecordCalls).toBe(0)
    // All 3 deduplicated keys committed before the first event fired.
    expect(observedSizes).toEqual([3, 3, 3])
    expect(changes.map(c => [c.key, c.value])).toEqual([
      ['a', { label: 'A2', count: 10 }],
      ['b', { label: 'B', count: 2 }],
      ['c', { label: 'C', count: 3 }],
    ])
    // Last 2 entries in deduped order (`b`, `c`) are resident in bounded LRU; `a` was evicted.
    expect(table.get('b')).toEqual({ label: 'B', count: 2 })
    expect(table.get('c')).toEqual({ label: 'C', count: 3 })
    expect(counters.readRecordSyncCalls).toHaveLength(0)
    expect(table.get('a')).toEqual({ label: 'A2', count: 10 })
    expect(counters.readRecordSyncCalls).toEqual([{ table: 'items', key: 'a' }])

    // Durability failure on putRecords leaves memory and events untouched.
    const seen = changes.length
    pool.failNextWrites = 1
    await expect(table.putMany([['z', { label: 'Z', count: 99 }]])).rejects.toThrow(/injected/)
    expect(table.size).toBe(3)
    expect(table.get('z')).toBeUndefined()
    expect(changes).toHaveLength(seen)
  })

  it('putMany falls back to sequential putRecord when the backend omits putRecords', async () => {
    const { facility, counters, changes } = await boundedHarness({ supportPutRecords: false })
    const table = (await facility.open(boundedSpec, { maxCachedRecords: 2 })).table('items')

    await table.putMany([
      ['a', { label: 'A1', count: 1 }],
      ['a', { label: 'A2', count: 2 }],
      ['b', { label: 'B', count: 3 }],
    ])
    expect(counters.putRecordsCalls).toBe(0)
    expect(counters.putRecordCalls).toBe(2)
    expect(table.get('a')).toEqual({ label: 'A2', count: 2 })
    expect(table.get('b')).toEqual({ label: 'B', count: 3 })
    expect(changes.map(c => c.key)).toEqual(['a', 'b'])
  })
})

describe('backup-and-skip and in-flight closeAll teardown', () => {
  it('moves schema-invalid records aside via backupRecord, logs the cause, and omits them from onRecordLoaded and LRU', async () => {
    const pool = new MemoryMediaPool()
    seedRecords(pool, salvageSpec.name, [
      ['bad', { label: 'broken', count: 'NaN' }],
      ['good1', { label: 'ok1', count: 1 }],
      ['good2', { label: 'ok2', count: 2 }],
    ])
    const { ctx, facility, counters } = await boundedHarness({ pool, supportBackupRecord: true })
    const errorLog = vi.spyOn(ctx.logger, 'error')
    const loaded: string[] = []

    const domain = await facility.open(salvageSpec, {
      maxCachedRecords: 1,
      onRecordLoaded: (_table, key) => { loaded.push(key) },
    })
    const table = domain.table('items')

    expect(counters.backupRecordCalls).toEqual([{ table: 'items', key: 'bad' }])
    expect(errorLog).toHaveBeenCalledWith(expect.stringContaining("stored record 'bad' in table 'items' failed schema validation"))
    expect(loaded).toEqual(['good1', 'good2'])
    expect(table.size).toBe(2)
    expect(table.get('bad')).toBeUndefined()
    expect(table.get('good2')).toEqual({ label: 'ok2', count: 2 })
    expect(counters.readRecordSyncCalls).toHaveLength(0)
    expect(table.get('good1')).toEqual({ label: 'ok1', count: 1 })
    expect(counters.readRecordSyncCalls).toEqual([{ table: 'items', key: 'good1' }])
  })

  it('closeAll waits for in-flight open() to abort cleanly, closes its unit, and rejects later opens', async () => {
    let releaseLoad!: () => void
    const loadStarted = new Promise<void>((resolve) => {
      // resolved inside beforeLoadAll
      releaseLoad = resolve
    })
    let finishLoad!: () => void
    const loadGate = new Promise<void>((resolve) => { finishLoad = resolve })

    const { facility, counters } = await boundedHarness({
      beforeLoadAll: async () => {
        releaseLoad()
        await loadGate
      },
    })

    const opening = facility.open(boundedSpec, { maxCachedRecords: 2 })
    await loadStarted

    const closing = facility.closeAll()
    finishLoad()

    await expect(opening).rejects.toMatchObject({ name: 'DomainError', code: 'closed' })
    await closing
    // The unit opened during the aborted open() was released cleanly.
    expect(counters.closeCalls).toBe(1)
    expect(facility.get(boundedSpec.name)).toBeUndefined()

    // Post-close opens fail immediately with closed.
    await expect(facility.open(boundedSpec)).rejects.toMatchObject({ name: 'DomainError', code: 'closed' })
  })
})
