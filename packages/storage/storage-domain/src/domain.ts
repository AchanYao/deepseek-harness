/**
 * Serialize writes per domain. Commit to storage before changing memory or notifying observers. An unknown
 * storage outcome blocks reads and writes until close.
 * @see [Observable behavior and failures](../README.md#observable-behavior-and-failures)
 * @module @deepseek-ai/dsh-storage-domain/src/domain
 */

import type { Context } from '@deepseek-ai/cordis'
import { StorageError, type KvUnit } from '@deepseek-ai/dsh-storage'
import { DomainError } from './error.ts'
import type { DomainSpec, DomainGlobalSpec, TableKeyOf, TableValueOf } from './spec.ts'
import type { DomainChanged } from './events.ts'

/** Handle on a domain's global singleton. */
export interface DomainGlobal<G> {
  /**
   * Current value, synchronously from the authoritative in-memory state.
   * Before the first `set` this is the spec's `initial`.
   * @returns the current global value.
   */
  get(): G

  /**
   * Replace the value durably. Queued on the domain's write chain; the first
   * `set` is what materializes the global on the medium.
   * @param value - New value; must satisfy the spec's schema (not re-checked
   * here — validation happens at the durable read boundary).
   * @returns resolution after durability and event emission.
   */
  set(value: G): Promise<void>
}

/**
 * Handle on one declared table. Records are plain immutable data: returned
 * values are the stored objects themselves (no defensive copies) and must not
 * be mutated in place — replace via `put`/`update`.
 */
export interface KvTable<K extends string, V> {
  /**
   * Read one record, synchronously from memory.
   * @param key - Record key.
   * @returns the record, or `undefined` when absent.
   */
  get(key: K): V | undefined

  /**
   * Snapshot iterator over `[key, record]` pairs. A snapshot, not a live
   * view: iteration stays stable while queued writes land.
   * @returns the pair iterator.
   */
  entries(): IterableIterator<[K, V]>

  /**
   * Async snapshot iterator over `[key, record]` pairs. On bounded-cache tables
   * backed by asynchronous point reads (`KvUnit.readRecord`), uncached records
   * are streamed asynchronously without blocking the event loop or evicting
   * hot LRU entries.
   * @returns an async pair iterator.
   */
  iterateEntries(): AsyncIterableIterator<[K, V]>

  /**
   * Snapshot iterator over keys.
   * @returns the key iterator.
   */
  keys(): IterableIterator<K>

  /** Current record count. */
  readonly size: number

  /**
   * Insert or overwrite one record durably.
   * @param key - Record key.
   * @param value - The full new record (no partial merge).
   * @returns resolution after durability and event emission.
   */
  put(key: K, value: V): Promise<void>

  /**
   * Insert or overwrite several records durably in one write slot.
   * Uses the backend's batched write when available and otherwise applies
   * entries sequentially within the same write-chain slot.
   * @param entries - Key/value pairs to upsert; when a key appears more than once, the last value wins.
   * @returns resolution after durability and event emission.
   */
  putMany(entries: ReadonlyArray<readonly [K, V]>): Promise<void>

  /**
   * Delete one record durably.
   * @param key - Record key.
   * @returns `true` when the record existed, `false` when it was already
   * absent (no write and no event in that case).
   */
  delete(key: K): Promise<boolean>

  /**
   * Delete several records durably in one write slot.
   *
   * The batch is one job on the domain's write chain: it runs at its slot, not
   * at call time, so an earlier queued write of the same domain is visible to
   * it and no other write interleaves. Missing keys are ignored. The in-memory
   * records reach the committed state before any `domain/changed` listener
   * runs. A backend failure normally rejects with the batch unapplied, leaving
   * every record in place. A backend that cannot establish or restore the
   * batch's state rejects with `unknown-state` and quarantines the domain:
   * synchronous reads and every later write reject with that error, while
   * `close()` still works.
   * @param keys - Record keys; duplicates are harmless.
   * @returns the number of keys that existed and were removed.
   */
  deleteMany(keys: readonly K[]): Promise<number>

  /**
   * Atomic read-modify-write on the domain's write chain: `fn` sees the
   * value current at its queue slot, so concurrent updates never interleave.
   * @param key - Record key; a missing key rejects with `missing-key`.
   * @param fn - Synchronous pure transform from current to next record.
   * @returns the stored next record.
   */
  update(key: K, fn: (current: V) => V): Promise<V>
}

/** Global handle of a spec: typed when declared, `never` (inaccessible) when not. */
export type DomainGlobalHandleOf<S extends DomainSpec> =
  S extends { readonly global: DomainGlobalSpec<infer G> } ? DomainGlobal<G> : never

/** One open domain, typed by its spec. */
export interface Domain<S extends DomainSpec> {
  /** Domain name from the spec. */
  readonly name: string
  /** Global singleton handle; a spec without `global` has no usable handle (`never`). */
  readonly global: DomainGlobalHandleOf<S>
  /**
   * Resolve one declared table handle. Handles are stable — repeated calls
   * return the same instance.
   * @param name - Declared table name.
   * @returns the typed table handle.
   */
  table<N extends keyof S['tables'] & string>(name: N): KvTable<TableKeyOf<S, N>, TableValueOf<S, N>>

  /**
   * Close this domain: reject new writes immediately, drain already-queued
   * writes (their events still emit), release the backend unit, then free
   * the domain name for a later open. Idempotent — repeated calls share one
   * teardown. The consumer owns this call (typically as its own `ctx.effect`
   * disposer); the facility closes any domain left open when it unmounts.
   * @returns resolution after the unit is released.
   */
  close(): Promise<void>
}

/** Internal boundary handing table handles their domain-owned write machinery. */
interface TableHost {
  readonly domainName: string
  readonly unit: KvUnit
  /** Queue one job on the domain's single write chain. */
  enqueue<T>(job: () => Promise<T>): Promise<T>
  /** Throw `closed` after teardown, or the recorded `unknown-state` while quarantined. */
  assertReadable(): void
  /** Emit `domain/changed` for one durably landed write. */
  emitChanged(change: DomainChanged): void
}

const noop = () => {}

/** Optional per-table bounded-cache wiring when backed by synchronous medium point reads. */
export interface BoundedTableConfig {
  readonly maxCachedRecords: number
  readonly presentKeys: Set<string>
  readonly parseValue: (raw: unknown) => unknown
}

/**
 * The single domain implementation behind the {@link Domain} interface. The
 * facility constructs it from a validated `loadAll` snapshot and erases it to
 * `Domain<S>`; nothing outside this package constructs one.
 */
export class DomainImpl {
  /** Domain name from the spec. */
  readonly name: string

  private readonly tables = new Map<string, KvTableImpl<string, unknown>>()
  private globalValue: unknown
  private readonly globalHandle?: DomainGlobal<unknown>

  /** Tail of the write chain; every link settles (rejections are observed by the caller's slice). */
  private chain: Promise<void> = Promise.resolve()
  /** Set when close begins: new writes reject while already-queued writes drain. */
  private disposing = false
  /** Set when the unit reports `unknown-state`: reads and writes reject with it. */
  private failure?: StorageError
  /** Set when close finishes (chain drained, unit closed): reads reject from here on. */
  private closed = false
  private disposal?: Promise<void>

  /**
   * @param ctx - Context that carries `domain/changed` emissions.
   * @param spec - The domain declaration.
   * @param unit - The opened backend unit; this instance owns its lifecycle.
   * @param records - Validated records from the unit's `loadAll`, one entry
   * per declared table (empty maps included) — the facility builds it from
   * the spec, so the entry set IS the table set.
   * @param globalValue - Validated stored global, or the spec's `initial`
   * when the medium held none; `undefined` when the spec declares no global.
   * @param onClosed - Facility hook run once after teardown completes; frees
   * the domain name for a later open.
   * @param boundedTables - Optional per-table LRU cache settings when the unit supports synchronous point reads.
   */
  constructor(
    private readonly ctx: Context,
    spec: DomainSpec,
    private readonly unit: KvUnit,
    records: Map<string, Map<string, unknown>>,
    globalValue: unknown,
    private readonly onClosed: () => void,
    boundedTables?: ReadonlyMap<string, BoundedTableConfig>,
  ) {
    this.name = spec.name
    const host: TableHost = {
      domainName: spec.name,
      unit,
      enqueue: job => this.enqueue(job),
      assertReadable: () => { this.assertReadable() },
      emitChanged: (change) => { this.emitChanged(change) },
    }
    for (const [table, tableRecords] of records) {
      this.tables.set(table, new KvTableImpl(host, table, tableRecords, boundedTables?.get(table)))
    }
    if (spec.global !== undefined) {
      this.globalValue = globalValue
      this.globalHandle = {
        get: () => {
          this.assertReadable()
          return this.globalValue
        },
        set: value => this.enqueue(async () => {
          await this.unit.setGlobal(value)
          this.globalValue = value
          this.emitChanged({ domain: this.name, table: '', key: '', operation: 'put', value })
        }),
      }
    }
  }

  /** Global singleton handle; accessing it on a spec that declares no global is a caller bug and throws. */
  get global(): DomainGlobal<unknown> {
    if (this.globalHandle === undefined) {
      throw new Error(`domain '${this.name}' declares no global`)
    }
    return this.globalHandle
  }

  /**
   * Resolve one declared table handle; an undeclared name is a caller bug
   * and throws.
   * @param name - Declared table name.
   * @returns the stable table handle.
   */
  table(name: string): KvTable<string, unknown> {
    const table = this.tables.get(name)
    if (table === undefined) {
      throw new Error(`domain '${this.name}' declares no table '${name}'`)
    }
    return table
  }

  /**
   * Close this domain: reject new writes immediately, drain already-queued
   * writes (their events still emit), close the unit, then free the name via
   * the facility hook. Idempotent — repeated calls share one teardown.
   * @returns resolution after the unit is released.
   */
  close(): Promise<void> {
    this.disposal ??= this.runClose()
    return this.disposal
  }

  private async runClose(): Promise<void> {
    this.disposing = true
    // Chain links never reject (each is settled via then(noop, noop)), so
    // this await is a pure drain barrier.
    await this.chain
    try {
      await this.unit.close()
    } finally {
      this.closed = true
      this.onClosed()
    }
  }

  /**
   * Dispatch one post-durability change notification, containing observer
   * failures: the write is already committed (medium and memory both hold
   * the new state), so a throwing listener must not retroactively reject it.
   */
  private emitChanged(change: DomainChanged): void {
    try {
      this.ctx.emit('domain/changed', change)
    } catch (error) {
      // Swallows synchronous observer exceptions only: emit dispatches
      // listeners inline and nothing else runs in the try. The event is a
      // notification, not a transaction participant — the commit point has
      // passed, so containment (with a log) is the only correct outcome.
      // emit aggregates every listener failure, so its members are the only
      // record of which listeners failed.
      /* v8 ignore next -- the dispatch contract throws AggregateError */
      const members = error instanceof AggregateError ? ` [${error.errors.map(String).join('; ')}]` : ''
      this.ctx.logger.warn(`domain '${this.name}': domain/changed listener failed: ${String(error)}${members}`)
    }
  }

  private enqueue<T>(job: () => Promise<T>): Promise<T> {
    if (this.disposing) {
      return Promise.reject(new DomainError('closed', `domain '${this.name}' is closed`))
    }
    const run = async (): Promise<T> => {
      // A poisoned unit makes in-memory state unverifiable: reject before the
      // job runs, including jobs queued before the failure surfaced.
      if (this.failure !== undefined) throw this.failure
      try {
        return await job()
      } catch (error: unknown) {
        if (error instanceof StorageError && error.code === 'unknown-state') this.failure = error
        throw error
      }
    }
    const result = this.chain.then(run)
    this.chain = result.then(noop, noop)
    return result
  }

  private assertReadable(): void {
    // Close wins: the KvUnit contract reports `closed` for calls after teardown.
    if (this.closed) {
      throw new DomainError('closed', `domain '${this.name}' is closed`)
    }
    if (this.failure !== undefined) throw this.failure
  }
}

/** Table handle bound to one in-memory record map (or bounded LRU over synchronous point reads) and its domain's write chain. */
class KvTableImpl<K extends string, V> implements KvTable<K, V> {
  constructor(
    private readonly host: TableHost,
    private readonly tableName: string,
    private readonly records: Map<string, unknown>,
    private readonly bounded?: BoundedTableConfig,
  ) {}

  get(key: K): V | undefined {
    this.host.assertReadable()
    return this.readCurrent(key)
  }

  entries(): IterableIterator<[K, V]> {
    this.host.assertReadable()
    if (this.bounded === undefined) {
      return ([...this.records.entries()] as [K, V][])[Symbol.iterator]()
    }
    const snapshot: [K, V][] = []
    for (const key of this.bounded.presentKeys) {
      const value = this.readCurrent(key as K, false)
      if (value !== undefined) snapshot.push([key as K, value])
    }
    return snapshot[Symbol.iterator]()
  }

  async *iterateEntries(): AsyncIterableIterator<[K, V]> {
    this.host.assertReadable()
    if (this.bounded === undefined) {
      const snapshot = [...this.records.entries()] as [K, V][]
      for (const entry of snapshot) yield entry
      return
    }
    const bounded = this.bounded
    const keys = [...bounded.presentKeys] as K[]
    for (const key of keys) {
      this.host.assertReadable()
      if (!bounded.presentKeys.has(key)) continue
      if (this.records.has(key)) {
        yield [key, this.records.get(key) as V]
        continue
      }
      if (this.host.unit.readRecord !== undefined) {
        const raw = await this.host.unit.readRecord(this.tableName, key)
        if (raw === undefined) continue
        let parsed: V
        try {
          parsed = bounded.parseValue(raw) as V
        } catch {
          continue
        }
        yield [key, parsed]
      } else {
        const value = this.readCurrent(key, false)
        if (value !== undefined) yield [key, value]
      }
    }
  }

  keys(): IterableIterator<K> {
    this.host.assertReadable()
    const source = this.bounded === undefined ? this.records.keys() : this.bounded.presentKeys.keys()
    return ([...source] as K[])[Symbol.iterator]()
  }

  get size(): number {
    this.host.assertReadable()
    return this.bounded === undefined ? this.records.size : this.bounded.presentKeys.size
  }

  put(key: K, value: V): Promise<void> {
    return this.host.enqueue(async () => {
      await this.host.unit.putRecord(this.tableName, key, value)
      this.writeCache(key, value)
      this.emitPut(key, value)
    })
  }

  putMany(entries: ReadonlyArray<readonly [K, V]>): Promise<void> {
    return this.host.enqueue(async () => {
      if (entries.length === 0) return
      const deduped = new Map<K, V>()
      for (const [key, value] of entries) deduped.set(key, value)
      const batch = [...deduped.entries()]
      if (this.host.unit.putRecords !== undefined) {
        await this.host.unit.putRecords(this.tableName, batch)
        for (const [key, value] of batch) this.writeCache(key, value)
        for (const [key, value] of batch) this.emitPut(key, value)
        return
      }
      for (const [key, value] of batch) {
        await this.host.unit.putRecord(this.tableName, key, value)
        this.writeCache(key, value)
        this.emitPut(key, value)
      }
    })
  }

  delete(key: K): Promise<boolean> {
    return this.host.enqueue(async () => {
      // Existence is decided at this job's chain slot, not at call time: an
      // earlier queued put of the same key makes this delete observe it.
      if (!this.hasKey(key)) return false
      await this.host.unit.deleteRecord(this.tableName, key)
      this.deleteCache(key)
      this.emitDeleted(key)
      return true
    })
  }

  deleteMany(keys: readonly K[]): Promise<number> {
    return this.host.enqueue(async () => {
      // Existence and the backend write happen at this job's chain slot, so an
      // earlier queued put of a key is observed and the batch is one unit call.
      const present = [...new Set(keys)].filter(key => this.hasKey(key))
      if (present.length === 0) return 0
      await this.host.unit.deleteRecords(this.tableName, present)
      // Memory reaches the committed batch state before the first listener runs,
      // so every `domain/changed` observes the same removed set as the medium.
      for (const key of present) this.deleteCache(key)
      for (const key of present) this.emitDeleted(key)
      return present.length
    })
  }

  update(key: K, fn: (current: V) => V): Promise<V> {
    return this.host.enqueue(async () => {
      if (!this.hasKey(key)) {
        throw new DomainError(
          'missing-key',
          `domain '${this.host.domainName}' table '${this.tableName}' has no record '${key}' to update`,
        )
      }
      const current = this.readCurrent(key)
      if (current === undefined) {
        throw new DomainError(
          'missing-key',
          `domain '${this.host.domainName}' table '${this.tableName}' has no record '${key}' to update`,
        )
      }
      const next = fn(current)
      await this.host.unit.putRecord(this.tableName, key, next)
      this.writeCache(key, next)
      this.emitPut(key, next)
      return next
    })
  }

  private hasKey(key: string): boolean {
    return this.bounded === undefined ? this.records.has(key) : this.bounded.presentKeys.has(key)
  }

  private readCurrent(key: K, updateCache = true): V | undefined {
    const bounded = this.bounded
    if (bounded === undefined) return this.records.get(key) as V | undefined
    if (!bounded.presentKeys.has(key)) return undefined
    if (this.records.has(key)) {
      const cached = this.records.get(key) as V
      if (updateCache) {
        this.records.delete(key)
        this.records.set(key, cached)
      }
      return cached
    }
    const raw = this.host.unit.readRecordSync?.(this.tableName, key)
    if (raw === undefined) return undefined
    let parsed: V
    try {
      parsed = bounded.parseValue(raw) as V
    } catch {
      return undefined
    }
    if (updateCache) {
      this.cacheLru(key, parsed, bounded.maxCachedRecords)
    }
    return parsed
  }

  private writeCache(key: string, value: unknown): void {
    if (this.bounded === undefined) {
      this.records.set(key, value)
      return
    }
    this.bounded.presentKeys.add(key)
    this.cacheLru(key, value, this.bounded.maxCachedRecords)
  }

  private deleteCache(key: string): void {
    this.records.delete(key)
    this.bounded?.presentKeys.delete(key)
  }

  private cacheLru(key: string, value: unknown, limit: number): void {
    this.records.delete(key)
    this.records.set(key, value)
    while (this.records.size > limit) {
      const oldest = this.records.keys().next().value
      if (oldest === undefined) break
      this.records.delete(oldest)
    }
  }

  private emitPut(key: K, value: V): void {
    this.host.emitChanged({
      domain: this.host.domainName,
      table: this.tableName,
      key,
      operation: 'put',
      value,
    })
  }

  private emitDeleted(key: K): void {
    this.host.emitChanged({
      domain: this.host.domainName,
      table: this.tableName,
      key,
      operation: 'deleted',
    })
  }
}
