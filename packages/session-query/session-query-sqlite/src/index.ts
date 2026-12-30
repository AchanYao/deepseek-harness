/**
 * Concrete session-query service with SQLite FTS5 over the live-preferred corpus.
 *
 * @module @deepseek-ai/dsh-session-query-sqlite
 */

import { createHash, randomUUID } from 'node:crypto'
import { SESSION_FORMAT_VERSION, SessionSeq } from '@deepseek-ai/dsh-session'
import type { DatabaseSync } from 'node:sqlite'
import { Context, Service, type Fiber } from '@deepseek-ai/cordis'
import { brandString } from '@deepseek-ai/dsh-brand'
import z from '@deepseek-ai/schemastery'
import type { Session, SessionEvent, SessionHeader, SessionId, SessionLogOffset } from '@deepseek-ai/dsh-session'
import type SessionPersistence from '@deepseek-ai/dsh-session-persistence'
import type {
  SessionPersistenceRevision,
  SessionPersistenceSnapshot,
} from '@deepseek-ai/dsh-session-persistence'
import SessionQueryEngine, {
  SESSION_QUERY_DEFAULT_PERSISTED_INSPECT_CONCURRENCY,
  SESSION_QUERY_DEFAULT_PREPARED_SESSION_CACHE_SIZE,
  SESSION_QUERY_READ_WINDOW_MAX,
  SessionQueryError,
  assertSessionHeadersCompatible,
  buildSessionEventSearchDocuments,
  readColdSessionLog,
} from '@deepseek-ai/dsh-session-query'
import type {
  Config as SessionQueryConfig,
  SessionEventSearchDocument,
  SessionEventSearchHit,
  SessionEventSearchPage,
  SessionEventSearchRequest,
  SessionSearchExecContext,
  SessionSearchHit,
  SessionSearchCursor as SessionSearchCursorValue,
  SessionSearchPage,
  SessionSearchRequest,
} from '@deepseek-ai/dsh-session-query'
import {
  type JournalMode,
  mergeFtsIndex,
  openSearchDatabase,
  reclaimFreePages,
} from './schema.ts'
import {
  type NormalizedEventRequest,
  type NormalizedSessionRequest,
  FTS_HIGHLIGHT_END,
  FTS_HIGHLIGHT_START,
  assertFts5OuterPredicateCount,
  assertPortableBindingCount,
  buildEventWhere,
  buildSessionWhere,
  makeSnippet,
  normalizeEventRequest,
  normalizeSessionRequest,
  quoteFtsData,
  requestFingerprint,
  sanitizeFtsText,
  SQLITE_MAX_PAGE_LIMIT,
  SQLITE_PORTABLE_VARIABLE_LIMIT,
} from './query.ts'

export {
  SESSION_QUERY_SQLITE_APPLICATION_ID,
  SESSION_QUERY_SQLITE_SCHEMA_VERSION,
  type JournalMode,
} from './schema.ts'

/** Boot-context slot for a launcher-owned absolute path to this process's derived query index. */
export const SESSION_QUERY_SQLITE_PATH_KEY = 'launcherSessionQueryPath'

declare module '@deepseek-ai/cordis' {
  interface Context {
    /** Launcher-owned absolute path to this process's disposable derived query index. */
    launcherSessionQueryPath?: string
  }
}

/** Default result page size. */
export const SESSION_QUERY_SQLITE_DEFAULT_LIMIT = 20
/** Maximum accepted result page size. */
export const SESSION_QUERY_SQLITE_MAX_LIMIT = 100
/** Default maximum snippet length in Unicode code points. */
export const SESSION_QUERY_SQLITE_SNIPPET_CHARS = 240

// One transient source change gets a retry; repeated churn fails rather than monopolizing the queue.
const STABLE_OBSERVATION_ATTEMPTS = 2
// Incremental persisted-session commit batch size: bounds peak RAM and ensures forward progress
// survives aborts, timeouts, and concurrent live-session churn on large cold backfills.
const PERSISTED_COMMIT_BATCH_SIZE = 32
// Upper bound on total observation passes even when batches keep making forward progress.
const MAX_PROGRESS_OBSERVATION_ATTEMPTS = 64

/** SQLite module/handle opening phase; `never` disables full-text search entirely. */
export type OpenAt = 'startup' | 'first-search' | 'never'

/** Combined session-query configuration backed by SQLite full-text search. */
export interface Config extends SessionQueryConfig {
  /**
   * Dedicated derived-index path; `:memory:` is supported for ephemeral
   * indexes. Missing directories and database files are created owner-only on
   * POSIX filesystems; existing modes are preserved.
   */
  path: string
  /**
   * Open the SQLite module and handle at service activation or the first
   * search, or `never` to disable full-text search: the inherited exact
   * reads, filters, and traces stay available, while `searchSessions` and
   * `searchEvents` fail with `SESSION_QUERY_SEARCH_DISABLED` and SQLite is
   * never imported or opened. Defaults to `startup`.
   */
  openAt?: OpenAt
  /** SQLite journal mode. Defaults to `wal`. */
  journalMode?: JournalMode
  /** Page size when a request omits `limit`. At most `Number.MAX_SAFE_INTEGER - 1`; defaults to 20. */
  defaultLimit?: number
  /** Largest accepted page size. At most `Number.MAX_SAFE_INTEGER - 1`; defaults to 100. */
  maxLimit?: number
  /** Maximum snippet length in Unicode code points. Defaults to 240. */
  snippetChars?: number
  /** Maximum concurrent persisted-log reads in one inherited batch read. Defaults to 4. */
  persistedReadConcurrency?: number
  /** Maximum cold prepared-Session observations the inherited reader retains for reuse. Defaults to 5. */
  preparedSessionCacheSize?: number
}

interface ResolvedConfig {
  path: string
  openAt: OpenAt
  journalMode: JournalMode
  defaultLimit: number
  maxLimit: number
  snippetChars: number
  readWindowMax: number
  persistedReadConcurrency: number
  preparedSessionCacheSize: number
}

interface ObservedPersistedData {
  header: SessionHeader
  inheritedEventCount: SessionLogOffset
  documents: SessionEventSearchDocument[]
}

interface ObservedSession extends ObservedPersistedData {
  fingerprint: string
}

interface ObservedPersistedSession {
  header: SessionHeader
  revision: SessionPersistenceRevision
}

interface PendingPersistedSession {
  loaded: ObservedPersistedData
  revision: SessionPersistenceRevision
}

interface PersistenceBinding {
  readonly identity: symbol
  readonly service?: SessionPersistence
}

interface Observation {
  persistenceBinding: PersistenceBinding
  persisted: Map<SessionId, ObservedPersistedSession>
  pendingPersisted: PendingPersistedSession[]
  live: Map<SessionId, ObservedSession>
}

interface IndexedPersistedRow {
  id: string
  revision: string
  generation: number
}

interface IndexedLiveRow {
  id: string
  fingerprint: string
  persisted: number
  generation: number
}

interface SessionHeaderRow {
  session_id: string
  version: number
  created_at: number
  cwd: string | null
  parent_session: string | null
  seed_length: number | null
  delegation_depth: number | null
  agent_preset: string | null
}

interface RankedRow extends SessionHeaderRow {
  doc_rowid: number
  live: number
  persisted: number
  seq: number
  type: string
  time: number
  surface: string
  match_count: number
  document_length: number
}

interface SearchRow extends RankedRow {
  marked_text: string
}

interface FtsMatchStats {
  readonly idf: number
  readonly avgdl: number
}

interface CursorPayload {
  version: 1
  instance: string
  scope: 'sessions' | 'events'
  fingerprint: string
  generation: string
  offset: number
}

/** Concrete SQLite owner of the combined `ctx.sessionQuery` service. */
export class SqliteSessionQueryEngine extends SessionQueryEngine {
  static override inject = ['sessions', 'sessionProjections']

  static Config: z<Config> = z.object({
    path: z.string().required(),
    openAt: z.union(['startup', 'first-search', 'never'] as const).default('startup'),
    journalMode: z.union(['wal', 'delete', 'truncate', 'persist'] as const).default('wal'),
    defaultLimit: z.number().step(1).min(1).max(SQLITE_MAX_PAGE_LIMIT).default(SESSION_QUERY_SQLITE_DEFAULT_LIMIT),
    maxLimit: z.number().step(1).min(1).max(SQLITE_MAX_PAGE_LIMIT).default(SESSION_QUERY_SQLITE_MAX_LIMIT),
    snippetChars: z.number().step(1).min(1).default(SESSION_QUERY_SQLITE_SNIPPET_CHARS),
    readWindowMax: z.number().step(1).min(0).default(SESSION_QUERY_READ_WINDOW_MAX),
    persistedReadConcurrency: z.number()
      .step(1)
      .min(1)
      .max(Number.MAX_SAFE_INTEGER)
      .default(SESSION_QUERY_DEFAULT_PERSISTED_INSPECT_CONCURRENCY),
    preparedSessionCacheSize: z.number()
      .step(1)
      .min(1)
      .max(Number.MAX_SAFE_INTEGER)
      .default(SESSION_QUERY_DEFAULT_PREPARED_SESSION_CACHE_SIZE),
  })

  /** Validated and defaulted backend configuration. */
  readonly config: ResolvedConfig

  private readonly _instance = randomUUID()
  private _ready: Promise<void> | undefined
  private _db: DatabaseSync | undefined
  private _persistenceBinding: PersistenceBinding = { identity: Symbol() }
  private _lastPersistenceIdentity: symbol | undefined
  private _persistenceEpoch = 0
  private _globalGeneration = 0
  private _localGeneration = 0
  private readonly _unreadableRevisions = new Map<SessionId, SessionPersistenceRevision>()
  private readonly _pendingPersistedRefreshIds = new Set<SessionId>()
  private _tail: Promise<void> = Promise.resolve()
  private _closed = false
  private _closePromise: Promise<void> | undefined
  private readonly _optionalPersistenceFiber: Fiber

  constructor(ctx: Context, config: Config) {
    // The assignment expression resolves before the base constructor can
    // register `ctx.sessionQuery`; keep that same validated value afterward.
    super(ctx, config = resolveConfig(config))
    this.config = config as ResolvedConfig
    this._optionalPersistenceFiber = ctx.inject(['sessionPersistence'], (childCtx: Context) => {
      const service = childCtx.sessionPersistence
      const binding = { identity: Symbol(), service }
      this._persistenceBinding = binding
      childCtx.effect(() => () => {
        /* v8 ignore next -- a stale optional-service disposer cannot clear a replacement */
        if (this._persistenceBinding !== binding) return
        this._persistenceBinding = { identity: Symbol() }
      }, 'sessionQuerySqlite.persistenceBinding')
    })
    ctx.on('session/disposed', (session: Session) => {
      this._schedulePersistedRefresh(session.id)
    })
    ctx.effect(() => {
      return () => this._optionalPersistenceFiber.dispose()
    }, 'sessionQuerySqlite.optionalPersistence')
    ctx.effect(() => async () => this.close(), 'sessionQuerySqlite.close')
  }

  /** Open eagerly only when activation owns the configured readiness boundary. */
  protected override async [Service.init](): Promise<void> {
    await super[Service.init]()
    if (this.config.openAt === 'startup') await this._ensureReady(undefined)
  }

  override async searchSessions(
    request: SessionSearchRequest,
    exec?: SessionSearchExecContext,
  ): Promise<SessionSearchPage<SessionSearchHit>> {
    this._assertSearchEnabled()
    const normalized = normalizeSessionRequest(request, this.config)
    const signal = exec?.signal
    return this._serialized(signal, async () => {
      await this._ensureReady(signal)
      const persistenceBinding = await this._reconcile(signal)
      assertNotAborted(signal)
      const generation = this._sessionSearchGeneration(normalized, persistenceBinding)
      const fingerprint = requestFingerprint(normalized)
      const offset = normalized.cursor === undefined
        ? 0
        : decodeCursor(normalized.cursor, this._instance, 'sessions', fingerprint, generation)
      const rows = this._querySessions(normalized, offset, persistenceBinding)
      return page(rows, normalized.limit, row => this._sessionHit(row), cursorOffset => encodeCursor({
        version: 1,
        instance: this._instance,
        scope: 'sessions',
        fingerprint,
        generation,
        offset: cursorOffset,
      }), offset)
    })
  }

  override async searchEvents(
    request: SessionEventSearchRequest,
    exec?: SessionSearchExecContext,
  ): Promise<SessionEventSearchPage> {
    this._assertSearchEnabled()
    const normalized = normalizeEventRequest(request, this.config)
    const signal = exec?.signal
    return this._serialized(signal, async () => {
      await this._ensureReady(signal)
      const persistenceBinding = await this._reconcile(signal)
      assertNotAborted(signal)
      const target = this._targetObservation(normalized.sessionId, persistenceBinding)
      const fingerprint = requestFingerprint(normalized)
      const offset = normalized.cursor === undefined
        ? 0
        : decodeCursor(normalized.cursor, this._instance, 'events', fingerprint, target.generation)
      const rows = this._queryEvents(normalized, offset, persistenceBinding)
      return {
        session: target.header,
        ...page(rows, normalized.limit, row => this._eventHit(row), cursorOffset => encodeCursor({
          version: 1,
          instance: this._instance,
          scope: 'events',
          fingerprint,
          generation: target.generation,
          offset: cursorOffset,
        }), offset),
      }
    })
  }

  /** Close the database after every accepted operation reaches quiescence. */
  close(): Promise<void> {
    this._closePromise ??= this._close()
    return this._closePromise
  }

  /**
   * Refuse full-text calls under `openAt: 'never'` before any request
   * normalization or SQLite work, so a disabled deployment never imports
   * node:sqlite, opens the index, or observes sources.
   */
  private _sessionSearchGeneration(
    normalized: NormalizedSessionRequest,
    persistenceBinding: PersistenceBinding,
  ): string {
    const cwdFilters = normalized.sessionFilters.filter(filter => filter.kind === 'cwd')
    if (cwdFilters.length === 0) return String(this._globalGeneration)
    const where = buildSessionWhere(cwdFilters)
    if (where.sql.length === 0) return String(this._globalGeneration)
    assertPortableBindingCount(where.params.length)
    const db = this._requireDb()
    const persistenceVisible = persistenceBinding.service !== undefined
    const persisted = persistenceVisible
      ? db.prepare(`SELECT id, generation FROM persisted_sessions WHERE ${where.sql} ORDER BY id`).all(...where.params)
      : []
    const live = db.prepare(`SELECT id, generation, persisted FROM temp.live_sessions WHERE ${where.sql} ORDER BY id`).all(...where.params)
    return createHash('sha256')
      .update(JSON.stringify({
        epoch: this._persistenceEpoch,
        persistenceVisible,
        persisted,
        live,
      }))
      .digest('base64url')
  }

  private _assertSearchEnabled(): void {
    if (this.config.openAt !== 'never') return
    throw new SessionQueryError(
      'session search is disabled: this deployment configures the session-query index with openAt "never"',
      'SESSION_QUERY_SEARCH_DISABLED',
    )
  }

  private async _close(): Promise<void> {
    this._closed = true
    await this._tail
    if (this._ready !== undefined) {
      try {
        await this._ready
      } catch (_openFailed) {
        // Opening already closed a partially-created handle; disposal only waits.
      }
    }
    this._db?.close()
    this._db = undefined
  }

  private async _open(): Promise<void> {
    this._db = await openSearchDatabase(this.config.path, this.config.journalMode)
    const state = this._db.prepare(
      'SELECT global_generation FROM search_state WHERE singleton = 1',
    ).get() as { global_generation: number }
    this._globalGeneration = state.global_generation
    this._localGeneration = state.global_generation
  }

  private async _ensureReady(signal: AbortSignal | undefined): Promise<void> {
    this._ready ??= this._open()
    try {
      await waitWithAbort(this._ready, signal)
    } catch (error: unknown) {
      if (isAbort(error)) throw error
      throw new SessionQueryError(
        `session-search SQLite index failed to open: ${errorMessage(error)}`,
        'SESSION_QUERY_INDEX_FAILED',
        { cause: error },
      )
    }
  }

  private async _serialized<T>(signal: AbortSignal | undefined, operation: () => Promise<T>): Promise<T> {
    if (this._isClosed()) throw indexClosed()
    let release!: () => void
    const gate = new Promise<void>((resolve) => { release = resolve })
    const prior = this._tail
    this._tail = prior.then(() => gate)
    try {
      await waitWithAbort(prior, signal)
    } catch (error: unknown) {
      release()
      throw error
    }
    if (this._isClosed()) {
      release()
      throw indexClosed()
    }
    try {
      assertNotAborted(signal)
      return await operation()
    } finally {
      release()
    }
  }

  private async _reconcile(signal: AbortSignal | undefined): Promise<PersistenceBinding> {
    assertNotAborted(signal)
    const db = this._requireDb()
    const persistedRows = db.prepare(
      'SELECT id, revision, generation FROM persisted_sessions',
    ).all() as unknown as IndexedPersistedRow[]
    const liveRows = db.prepare(
      'SELECT id, fingerprint, persisted, generation FROM temp.live_sessions',
    ).all() as unknown as IndexedLiveRow[]
    const persistedById = new Map(persistedRows.map(row => [row.id as SessionId, row]))
    const liveById = new Map(liveRows.map(row => [row.id as SessionId, row]))
    const observation = await this._observeStable(persistedById, signal)
    assertNotAborted(signal)

    const pointerChanged = this._lastPersistenceIdentity !== undefined
      && this._lastPersistenceIdentity !== observation.persistenceBinding.identity
    if (pointerChanged || observation.persistenceBinding.service !== undefined) {
      for (const [id, revision] of this._unreadableRevisions) {
        if (observation.persisted.get(id)?.revision !== revision) {
          this._unreadableRevisions.delete(id)
        }
      }
    }

    const persistentChanges = observation.persistenceBinding.service === undefined
      ? []
      : observation.pendingPersisted
    const persistentDeletes = observation.persistenceBinding.service === undefined
      ? []
      : [...persistedById.keys()].filter((id) => {
        const current = observation.persisted.get(id)
        return current === undefined || this._unreadableRevisions.get(id) === current.revision
      })
    const liveChanges = [...observation.live.values()].filter((entry) => {
      const indexed = liveById.get(entry.header.id)
      const persisted = observation.persisted.has(entry.header.id) ? 1 : 0
      return indexed?.fingerprint !== entry.fingerprint || indexed.persisted !== persisted
    })
    const liveDeletes = liveRows.filter(row => !observation.live.has(row.id as SessionId))
    const hasWrites = persistentChanges.length > 0
      || persistentDeletes.length > 0
      || liveChanges.length > 0
      || liveDeletes.length > 0

    let nextMainGeneration = this._mainGeneration()
    let nextLocalGeneration = this._localGeneration
    if (persistentChanges.length > 0 || persistentDeletes.length > 0) nextMainGeneration += 1
    const liveReplacements = liveChanges.map((entry) => {
      nextLocalGeneration = Math.max(nextLocalGeneration, nextMainGeneration) + 1
      return {
        entry,
        generation: nextLocalGeneration,
        persisted: observation.persisted.has(entry.header.id),
      }
    })

    const persistedDeleteIds = [
      ...persistentDeletes,
      ...persistentChanges.map(entry => entry.loaded.header.id).filter(id => persistedById.has(id)),
    ]

    if (hasWrites) {
      let began = false
      try {
        db.exec('BEGIN IMMEDIATE')
        began = true
        this._deleteSessions('persisted', persistedDeleteIds)
        for (const entry of persistentChanges) {
          this._insertPersistedSession(entry.loaded, entry.revision, nextMainGeneration)
        }
        if (persistentChanges.length > 0 || persistentDeletes.length > 0) {
          db.prepare('UPDATE search_state SET global_generation = ? WHERE singleton = 1').run(nextMainGeneration)
        }
        this._deleteSessions('live', [
          ...liveDeletes.map(row => row.id),
          ...liveChanges.map(entry => entry.header.id).filter(id => liveById.has(id)),
        ])
        for (const { entry, generation, persisted } of liveReplacements) {
          this._insertLiveSession(entry, generation, persisted)
        }
        db.exec('COMMIT')
      } catch (error: unknown) {
        /* v8 ignore next -- a BEGIN failure has no transaction to roll back; the common wrapper still reports it. */
        if (began) {
          /* v8 ignore next 5 -- ROLLBACK failure requires a SQLite double fault; the original failure remains actionable. */
          try {
            db.exec('ROLLBACK')
          } catch (_rollbackFailed) {
            // The original SQLite failure remains the actionable cause.
          }
        }
        throw new SessionQueryError(
          `session-search reconciliation failed: ${errorMessage(error)}`,
          'SESSION_QUERY_INDEX_FAILED',
          { cause: error },
        )
      }
      if (persistedDeleteIds.length > 0) {
        this._maintainAfterPersistedDeletes(db, persistedDeleteIds.length)
      }
    }

    if (hasWrites || pointerChanged) this._globalGeneration += 1
    if (pointerChanged) this._persistenceEpoch += 1
    this._localGeneration = nextLocalGeneration
    this._lastPersistenceIdentity = observation.persistenceBinding.identity
    return observation.persistenceBinding
  }

  private _commitPersistedBatch(
    batch: readonly PendingPersistedSession[],
    persistedById: Map<SessionId, IndexedPersistedRow>,
    indexedInBinding: Set<SessionId>,
  ): void {
    if (batch.length === 0) return
    const db = this._requireDb()
    const nextMainGeneration = this._mainGeneration() + 1
    const deletedIds = batch.map(entry => entry.loaded.header.id).filter(id => persistedById.has(id))
    let began = false
    try {
      db.exec('BEGIN IMMEDIATE')
      began = true
      this._deleteSessions('persisted', deletedIds)
      for (const entry of batch) {
        this._insertPersistedSession(entry.loaded, entry.revision, nextMainGeneration)
      }
      db.prepare('UPDATE search_state SET global_generation = ? WHERE singleton = 1').run(nextMainGeneration)
      db.exec('COMMIT')
    } catch (error: unknown) {
      /* v8 ignore next -- a BEGIN failure has no transaction to roll back; the common wrapper still reports it. */
      if (began) {
        /* v8 ignore next 5 -- ROLLBACK failure requires a SQLite double fault; the original failure remains actionable. */
        try {
          db.exec('ROLLBACK')
        } catch (_rollbackFailed) {
          // The original SQLite failure remains the actionable cause.
        }
      }
      throw new SessionQueryError(
        `session-search reconciliation failed: ${errorMessage(error)}`,
        'SESSION_QUERY_INDEX_FAILED',
        { cause: error },
      )
    }
    if (deletedIds.length > 0) {
      this._maintainAfterPersistedDeletes(db, deletedIds.length)
    }
    for (const entry of batch) {
      const id = entry.loaded.header.id
      persistedById.set(id, { id, revision: entry.revision, generation: nextMainGeneration })
      indexedInBinding.add(id)
    }
    this._globalGeneration += 1
  }

  private async _observeStable(
    indexed: Map<SessionId, IndexedPersistedRow>,
    signal: AbortSignal | undefined,
  ): Promise<Observation> {
    const indexedInBinding = new Set<SessionId>()
    let committedBatchBinding: PersistenceBinding | undefined
    let noProgressAttempts = 0
    let totalAttempts = 0
    while (
      noProgressAttempts < STABLE_OBSERVATION_ATTEMPTS
      && totalAttempts < MAX_PROGRESS_OBSERVATION_ATTEMPTS
    ) {
      totalAttempts += 1
      assertNotAborted(signal)
      const persistenceBinding = this._persistenceBinding
      const persistence = persistenceBinding.service
      if (committedBatchBinding !== undefined && committedBatchBinding !== persistenceBinding) {
        indexedInBinding.clear()
        committedBatchBinding = undefined
      }
      const initiallyLive = new Set(this.ctx.sessions.list().map(session => session.id))
      let persisted = new Map<SessionId, ObservedPersistedSession>()
      let pendingPersisted: PendingPersistedSession[] = []
      let madeProgressThisAttempt = false
      if (persistence !== undefined) {
        try {
          const canReuseIndexed = this._lastPersistenceIdentity === undefined
            || this._lastPersistenceIdentity === persistenceBinding.identity
          const listOptions = signal === undefined ? undefined : { signal }
          const before = await persistence.list(listOptions)
          assertNotAborted(signal)
          persisted = materializePersistenceSnapshots(before)
          let readAnyColdSession = false
          for (const entry of persisted.values()) {
            const id = entry.header.id
            const reusable = canReuseIndexed || indexedInBinding.has(id)
            if (reusable && indexed.get(id)?.revision === entry.revision) continue
            if (reusable && this._unreadableRevisions.get(id) === entry.revision) continue
            // Skip work already shadowed by a live owner. The cold read is
            // non-mutating (interrupted turns are balanced in memory only), so
            // an owner attaching after this check cannot cause side effects;
            // the live-membership retry below makes the returned observation
            // live-preferred.
            if (initiallyLive.has(id) || this.ctx.sessions.get(id) !== undefined) continue
            assertNotAborted(signal)
            readAnyColdSession = true
            let loaded: Awaited<ReturnType<typeof readColdSessionLog>>
            try {
              loaded = await readColdSessionLog(persistence, id, signal)
            } catch (readError: unknown) {
              if (isAbort(readError) || signal?.aborted) throw readError
              if (this._persistenceBinding !== persistenceBinding) throw readError
              if (isSkippableColdReadError(readError)) {
                if (!hasErrorName(readError, 'SessionPersistenceNotFoundError')) {
                  this._unreadableRevisions.set(id, entry.revision)
                  indexedInBinding.add(id)
                  this.ctx.logger.warn(
                    `session-search skipping unreadable persisted session "${id}": ${errorMessage(readError)}`,
                  )
                }
                continue
              }
              throw readError
            }
            assertNotAborted(signal)
            assertSessionHeadersCompatible(entry.header, loaded.header)
            pendingPersisted.push({
              loaded: observePersistedSession(loaded.header, loaded.inheritedEventCount, loaded.events),
              revision: entry.revision,
            })
            if (pendingPersisted.length >= PERSISTED_COMMIT_BATCH_SIZE) {
              assertNotAborted(signal)
              if (this._persistenceBinding !== persistenceBinding) break
              this._commitPersistedBatch(pendingPersisted, indexed, indexedInBinding)
              pendingPersisted = []
              madeProgressThisAttempt = true
              committedBatchBinding = persistenceBinding
            }
          }
          if (this._persistenceBinding !== persistenceBinding) {
            if (!madeProgressThisAttempt) noProgressAttempts += 1
            continue
          }
          if (readAnyColdSession) {
            assertNotAborted(signal)
            const afterSnapshots = await persistence.list(listOptions)
            assertNotAborted(signal)
            const after = materializePersistenceSnapshots(afterSnapshots)
            if (!samePersistenceSnapshots(persisted, after, initiallyLive)) {
              if (madeProgressThisAttempt && pendingPersisted.length > 0 && this._persistenceBinding === persistenceBinding) {
                const stableTail = pendingPersisted.filter((item) => {
                  const id = item.loaded.header.id
                  if (initiallyLive.has(id) || this.ctx.sessions.get(id) !== undefined) return false
                  const current = after.get(id)
                  return current !== undefined
                    && current.revision === item.revision
                    && sameHeader(item.loaded.header, current.header)
                })
                if (stableTail.length > 0) {
                  this._commitPersistedBatch(stableTail, indexed, indexedInBinding)
                }
              }
              if (!madeProgressThisAttempt) noProgressAttempts += 1
              continue
            }
            if (this._persistenceBinding !== persistenceBinding) {
              if (!madeProgressThisAttempt) noProgressAttempts += 1
              continue
            }
            // Live sessions are observed authoritatively in memory below; refresh
            // their durable presence metadata from the post-scan snapshot so
            // concurrent live writes during a cold scan do not fail stability.
            for (const id of initiallyLive) {
              const current = after.get(id)
              if (current === undefined) persisted.delete(id)
              else persisted.set(id, current)
            }
          }
        } catch (error: unknown) {
          if (isAbort(error) || signal?.aborted) {
            throw new SessionQueryError('session-search aborted', 'SESSION_QUERY_ABORTED', {
              cause: error,
            })
          }
          if (this._persistenceBinding !== persistenceBinding) {
            if (!madeProgressThisAttempt) noProgressAttempts += 1
            continue
          }
          if (error instanceof SessionQueryError) throw error
          throw new SessionQueryError(
            `session-search persistence observation failed: ${errorMessage(error)}`,
            'SESSION_QUERY_PERSISTENCE_FAILED',
            { cause: error },
          )
        }
      }
      const live = new Map<SessionId, ObservedSession>()
      for (const session of this.ctx.sessions.list()) {
        const observed = observeLive(session)
        const durable = persisted.get(session.id)
        if (durable !== undefined) assertSessionHeadersCompatible(observed.header, durable.header)
        live.set(session.id, observed)
      }
      if (!sameSessionIds(initiallyLive, live)) {
        if (madeProgressThisAttempt && pendingPersisted.length > 0 && this._persistenceBinding === persistenceBinding) {
          const stableTail = pendingPersisted.filter(item => !live.has(item.loaded.header.id))
          if (stableTail.length > 0) {
            this._commitPersistedBatch(stableTail, indexed, indexedInBinding)
          }
        }
        if (!madeProgressThisAttempt) noProgressAttempts += 1
        continue
      }
      return { persistenceBinding, persisted, pendingPersisted, live }
    }
    throw new SessionQueryError(
      'session-search persistence observation did not stabilize after one retry',
      'SESSION_QUERY_PERSISTENCE_FAILED',
    )
  }

  private _schedulePersistedRefresh(sessionId: SessionId): void {
    if (this._closed || this._db === undefined || this.config.openAt === 'never') return
    if (this._persistenceBinding.service === undefined) return
    if (this._pendingPersistedRefreshIds.has(sessionId)) return
    this._pendingPersistedRefreshIds.add(sessionId)
    void this._serialized(undefined, async () => {
      this._pendingPersistedRefreshIds.delete(sessionId)
      await this._refreshPersistedSession(sessionId)
    }).catch((error: unknown) => {
      this._pendingPersistedRefreshIds.delete(sessionId)
      if (this._closed) return
      this.ctx.logger.warn(
        `session-search background persisted refresh for "${sessionId}" failed: ${errorMessage(error)}`,
      )
    })
  }

  private async _refreshPersistedSession(sessionId: SessionId): Promise<void> {
    if (this._isClosed() || this._openDb() === undefined) return
    const binding = this._persistenceBinding
    const persistence = binding.service
    if (persistence === undefined) return
    // Defer to full reconciliation when the persistence binding itself changed.
    if (this._lastPersistenceIdentity !== undefined && this._lastPersistenceIdentity !== binding.identity) return
    if (this.ctx.sessions.get(sessionId) !== undefined) return

    let snapshot: SessionPersistenceSnapshot | undefined
    try {
      snapshot = await persistence.stat(sessionId)
    } catch (error: unknown) {
      if (isSkippableColdReadError(error)) return
      throw error
    }
    const dbAfterStat = this._openDb()
    if (this._isClosed() || dbAfterStat === undefined || this._persistenceBinding !== binding) return
    if (this.ctx.sessions.get(sessionId) !== undefined) return

    const db = dbAfterStat
    const existingPersisted = db.prepare(
      'SELECT id, revision, generation FROM persisted_sessions WHERE id = ?',
    ).get(sessionId) as IndexedPersistedRow | undefined
    const hasLiveRow = db.prepare(
      'SELECT 1 FROM temp.live_sessions WHERE id = ?',
    ).get(sessionId) !== undefined

    if (snapshot === undefined) {
      if (!hasLiveRow) return
      let began = false
      try {
        db.exec('BEGIN IMMEDIATE')
        began = true
        this._deleteSessions('live', [sessionId])
        db.exec('COMMIT')
      } catch (error: unknown) {
        if (began) {
          try { db.exec('ROLLBACK') } catch { /* ignore */ }
        }
        throw error
      }
      this._globalGeneration += 1
      return
    }

    if (existingPersisted?.revision === snapshot.revision) {
      if (!hasLiveRow) return
      let began = false
      try {
        db.exec('BEGIN IMMEDIATE')
        began = true
        this._deleteSessions('live', [sessionId])
        db.exec('COMMIT')
      } catch (error: unknown) {
        if (began) {
          try { db.exec('ROLLBACK') } catch { /* ignore */ }
        }
        throw error
      }
      this._globalGeneration += 1
      return
    }

    if (this._unreadableRevisions.get(sessionId) === snapshot.revision) return

    let loaded: Awaited<ReturnType<typeof readColdSessionLog>>
    try {
      loaded = await readColdSessionLog(persistence, sessionId)
    } catch (readError: unknown) {
      if (this._persistenceBinding !== binding) return
      if (isSkippableColdReadError(readError)) {
        if (!hasErrorName(readError, 'SessionPersistenceNotFoundError')) {
          this._unreadableRevisions.set(sessionId, snapshot.revision)
          this.ctx.logger.warn(
            `session-search skipping unreadable persisted session "${sessionId}": ${errorMessage(readError)}`,
          )
        }
        return
      }
      throw readError
    }
    const dbAfterRead = this._openDb()
    if (this._isClosed() || dbAfterRead === undefined || this._persistenceBinding !== binding) return
    if (this.ctx.sessions.get(sessionId) !== undefined) return

    assertSessionHeadersCompatible(snapshot.header, loaded.header)
    const observed = observePersistedSession(loaded.header, loaded.inheritedEventCount, loaded.events)
    const nextMainGeneration = this._mainGeneration() + 1
    let began = false
    try {
      dbAfterRead.exec('BEGIN IMMEDIATE')
      began = true
      if (existingPersisted !== undefined) this._deleteSessions('persisted', [sessionId])
      this._insertPersistedSession(observed, snapshot.revision, nextMainGeneration)
      dbAfterRead.prepare('UPDATE search_state SET global_generation = ? WHERE singleton = 1').run(nextMainGeneration)
      if (hasLiveRow) this._deleteSessions('live', [sessionId])
      dbAfterRead.exec('COMMIT')
    } catch (error: unknown) {
      if (began) {
        try { dbAfterRead.exec('ROLLBACK') } catch { /* ignore */ }
      }
      throw error
    }
    this._globalGeneration += 1
    if (existingPersisted !== undefined) {
      this._maintainAfterPersistedDeletes(dbAfterRead, 1)
    }
  }

  private _maintainAfterPersistedDeletes(db: DatabaseSync, deletedSessions: number): void {
    try {
      if (deletedSessions >= 8) mergeFtsIndex(db)
      reclaimFreePages(db)
    } catch {
      // Page reclamation and FTS5 segment merging are best-effort maintenance.
    }
  }

  private _mainGeneration(): number {
    const row = this._requireDb().prepare(
      'SELECT global_generation FROM search_state WHERE singleton = 1',
    ).get() as { global_generation: number }
    return row.global_generation
  }

  // Delete session documents via the indexed `session_id` column on `*_doc_rows`
  // and issue exact external-content FTS5 delete commands instead of scanning
  // the full FTS5 table.
  private _deleteSessions(source: 'persisted' | 'live', ids: readonly string[]): void {
    if (ids.length === 0) return
    const db = this._requireDb()
    const prefix = source === 'persisted' ? 'persisted' : 'temp.live'
    const ftsCol = source === 'persisted' ? 'persisted_docs' : 'live_docs'
    for (let start = 0; start < ids.length; start += SQLITE_PORTABLE_VARIABLE_LIMIT) {
      const batch = ids.slice(start, start + SQLITE_PORTABLE_VARIABLE_LIMIT)
      const placeholders = batch.map(() => '?').join(', ')
      const deleteFts = db.prepare(
        `INSERT INTO ${prefix}_docs(${ftsCol}, rowid, text) SELECT 'delete', id, text FROM ${prefix}_doc_rows WHERE session_id IN (${placeholders})`,
      )
      deleteFts.setReadBigInts(true)
      deleteFts.run(...batch)
      db.prepare(`DELETE FROM ${prefix}_doc_rows WHERE session_id IN (${placeholders})`).run(...batch)
      db.prepare(`DELETE FROM ${prefix}_sessions WHERE id IN (${placeholders})`).run(...batch)
    }
  }

  private _insertPersistedSession(
    entry: ObservedPersistedData,
    revision: SessionPersistenceRevision,
    generation: number,
  ): void {
    const db = this._requireDb()
    db.prepare(`
      INSERT INTO persisted_sessions
        (id, version, created_at, cwd, parent_session, seed_length, delegation_depth, agent_preset, revision, generation)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      ...headerBindings(entry.header, entry.inheritedEventCount),
      revision,
      generation,
    )
    const insertRow = db.prepare(`
      INSERT INTO persisted_doc_rows (session_id, seq, type, time, surface, codepoint_length, token_count, text)
      VALUES (?, ?, ?, ?, ?, ?, 0, ?)
    `)
    const insertFts = db.prepare('INSERT INTO persisted_docs (rowid, text) VALUES (?, ?)')
    insertFts.setReadBigInts(true)
    const readDocsize = db.prepare('SELECT sz FROM persisted_docs_docsize WHERE id = ?')
    const updateTokens = db.prepare('UPDATE persisted_doc_rows SET token_count = ? WHERE id = ?')
    for (const document of entry.documents) {
      const text = sanitizeFtsText(document.text)
      const inserted = insertRow.run(
        document.sessionId,
        document.seq,
        document.type,
        document.time,
        document.surface,
        countCodePoints(text),
        text,
      )
      const rowid = inserted.lastInsertRowid
      insertFts.run(rowid, text)
      const szRow = readDocsize.get(rowid) as { sz: Uint8Array } | undefined
      const tokenCount = szRow === undefined ? 0 : readSqliteVarint(szRow.sz, 0).value
      if (tokenCount > 0) updateTokens.run(tokenCount, rowid)
    }
  }

  private _insertLiveSession(entry: ObservedSession, generation: number, persisted: boolean): void {
    const db = this._requireDb()
    db.prepare(`
      INSERT INTO temp.live_sessions
        (id, version, created_at, cwd, parent_session, seed_length, delegation_depth, agent_preset, fingerprint, persisted, generation)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      ...headerBindings(entry.header, entry.inheritedEventCount),
      entry.fingerprint,
      persisted ? 1 : 0,
      generation,
    )
    const insertRow = db.prepare(`
      INSERT INTO temp.live_doc_rows (session_id, seq, type, time, surface, codepoint_length, token_count, text)
      VALUES (?, ?, ?, ?, ?, ?, 0, ?)
    `)
    const insertFts = db.prepare('INSERT INTO temp.live_docs (rowid, text) VALUES (?, ?)')
    insertFts.setReadBigInts(true)
    const readDocsize = db.prepare('SELECT sz FROM temp.live_docs_docsize WHERE id = ?')
    const updateTokens = db.prepare('UPDATE temp.live_doc_rows SET token_count = ? WHERE id = ?')
    for (const document of entry.documents) {
      const text = sanitizeFtsText(document.text)
      const inserted = insertRow.run(
        document.sessionId,
        document.seq,
        document.type,
        document.time,
        document.surface,
        countCodePoints(text),
        text,
      )
      const rowid = inserted.lastInsertRowid
      insertFts.run(rowid, text)
      const szRow = readDocsize.get(rowid) as { sz: Uint8Array } | undefined
      const tokenCount = szRow === undefined ? 0 : readSqliteVarint(szRow.sz, 0).value
      if (tokenCount > 0) updateTokens.run(tokenCount, rowid)
    }
  }

  private _ftsMatchStats(source: 'persisted' | 'live', expression: string): FtsMatchStats | undefined {
    const db = this._requireDb()
    const dataTable = source === 'persisted' ? 'persisted_docs_data' : 'temp.live_docs_data'
    const avgRow = db.prepare(`SELECT block FROM ${dataTable} WHERE id = 1`).get() as { block: Uint8Array } | undefined
    if (avgRow === undefined || avgRow.block.length === 0) return undefined
    const first = readSqliteVarint(avgRow.block, 0)
    const totalDocs = first.value
    if (totalDocs <= 0) return undefined
    const second = readSqliteVarint(avgRow.block, first.next)
    const totalTokens = second.value
    if (totalTokens <= 0) return undefined
    const ftsTable = source === 'persisted' ? 'persisted_docs' : 'temp.live_docs'
    const matchCol = source === 'persisted' ? 'persisted_docs' : 'live_docs'
    const dfRow = db.prepare(
      `SELECT COUNT(*) AS count FROM ${ftsTable} WHERE ${matchCol} MATCH ?`,
    ).get(expression) as { count: number } | undefined
    const df = dfRow?.count ?? 0
    if (df <= 0) return undefined
    const rawIdf = Math.log((totalDocs - df + 0.5) / (df + 0.5))
    return {
      idf: rawIdf <= 0 ? 1e-6 : rawIdf,
      avgdl: totalTokens / totalDocs,
    }
  }

  private _attachHighlights(rows: readonly RankedRow[], expression: string, limit: number): SearchRow[] {
    const db = this._requireDb()
    const highlightLimit = Math.min(rows.length, limit)
    let persistedHl: ReturnType<DatabaseSync['prepare']> | undefined
    let liveHl: ReturnType<DatabaseSync['prepare']> | undefined
    const result: SearchRow[] = []
    for (let i = 0; i < rows.length; i += 1) {
      const row = rows[i] as RankedRow
      let markedText = ''
      if (i < highlightLimit) {
        if (row.live === 1) {
          liveHl ??= db.prepare(
            'SELECT highlight(live_docs, 0, ?, ?) AS marked_text FROM temp.live_docs WHERE live_docs MATCH ? AND rowid = ?',
          )
          const hl = liveHl.get(
            FTS_HIGHLIGHT_START,
            FTS_HIGHLIGHT_END,
            expression,
            row.doc_rowid,
          ) as { marked_text: string } | undefined
          markedText = hl?.marked_text ?? ''
        } else {
          persistedHl ??= db.prepare(
            'SELECT highlight(persisted_docs, 0, ?, ?) AS marked_text FROM persisted_docs WHERE persisted_docs MATCH ? AND rowid = ?',
          )
          const hl = persistedHl.get(
            FTS_HIGHLIGHT_START,
            FTS_HIGHLIGHT_END,
            expression,
            row.doc_rowid,
          ) as { marked_text: string } | undefined
          markedText = hl?.marked_text ?? ''
        }
      }
      result.push({ ...row, marked_text: markedText })
    }
    return result
  }

  private _querySessions(
    request: NormalizedSessionRequest,
    offset: number,
    persistenceBinding: PersistenceBinding,
  ): SearchRow[] {
    const sessionWhere = buildSessionWhere(request.sessionFilters)
    const eventWhere = buildEventWhere(request.eventFilters)
    assertFts5OuterPredicateCount(sessionWhere.predicateCount + eventWhere.predicateCount)
    // Reserve budget for fixed query bindings before short-circuiting empty tables
    // so oversized filter requests fail deterministically regardless of index size.
    assertPortableBindingCount(sessionWhere.params.length + eventWhere.params.length + 12)

    const expression = quoteFtsData(request.query)
    const persistenceVisible = persistenceBinding.service !== undefined
    const persistedStats = persistenceVisible ? this._ftsMatchStats('persisted', expression) : undefined
    const liveStats = this._ftsMatchStats('live', expression)
    if (persistedStats === undefined && liveStats === undefined) return []

    const selected = selectedDocumentsSql(persistedStats, liveStats, persistenceVisible, expression)
    const where = [sessionWhere.sql, eventWhere.sql].filter(Boolean).join(' AND ')
    const bindings = [
      ...selected.params,
      ...sessionWhere.params,
      ...eventWhere.params,
      request.limit + 1,
      offset,
    ]
    assertPortableBindingCount(bindings.length)
    const ranked = this._requireDb().prepare(`
      ${selected.sql},
      filtered AS (
        SELECT * FROM matched ${where.length === 0 ? '' : `WHERE ${where}`}
      ),
      ranked AS (
        SELECT *, ROW_NUMBER() OVER (
          PARTITION BY session_id
          ORDER BY match_count DESC, document_length ASC, time DESC, seq DESC
        ) AS event_rank
        FROM filtered
      )
      SELECT * FROM ranked
      WHERE event_rank = 1
      ORDER BY match_count DESC, document_length ASC, time DESC, session_id ASC, seq DESC
      LIMIT ? OFFSET ?
    `).all(...bindings) as unknown as RankedRow[]
    return this._attachHighlights(ranked, expression, request.limit)
  }

  private _queryEvents(
    request: NormalizedEventRequest,
    offset: number,
    persistenceBinding: PersistenceBinding,
  ): SearchRow[] {
    const eventWhere = buildEventWhere(request.filters)
    assertFts5OuterPredicateCount(1 + eventWhere.predicateCount)
    assertPortableBindingCount(1 + eventWhere.params.length + 12)

    const db = this._requireDb()
    const expression = quoteFtsData(request.query)
    const persistenceVisible = persistenceBinding.service !== undefined
    const isLiveTarget = db.prepare('SELECT 1 FROM temp.live_sessions WHERE id = ?').get(request.sessionId) !== undefined
    const persistedStats = !isLiveTarget && persistenceVisible
      ? this._ftsMatchStats('persisted', expression)
      : undefined
    const liveStats = isLiveTarget
      ? this._ftsMatchStats('live', expression)
      : undefined
    if (persistedStats === undefined && liveStats === undefined) return []

    const selected = selectedDocumentsSql(persistedStats, liveStats, persistenceVisible, expression)
    const where = ['session_id = ?', eventWhere.sql].filter(Boolean).join(' AND ')
    const bindings = [
      ...selected.params,
      request.sessionId,
      ...eventWhere.params,
      request.limit + 1,
      offset,
    ]
    assertPortableBindingCount(bindings.length)
    const ranked = db.prepare(`
      ${selected.sql}
      SELECT * FROM matched
      WHERE ${where}
      ORDER BY match_count DESC, document_length ASC, time DESC, seq DESC
      LIMIT ? OFFSET ?
    `).all(...bindings) as unknown as RankedRow[]
    return this._attachHighlights(ranked, expression, request.limit)
  }

  private _targetObservation(
    sessionId: SessionId,
    persistenceBinding: PersistenceBinding,
  ): { header: SessionHeader; generation: string } {
    const db = this._requireDb()
    const live = db.prepare(
      `SELECT
        id AS session_id, version, created_at, cwd, parent_session, seed_length, delegation_depth, agent_preset, generation
      FROM temp.live_sessions
      WHERE id = ?`,
    ).get(sessionId) as (SessionHeaderRow & { generation: number }) | undefined
    if (live !== undefined) {
      return { header: rowHeader(live), generation: `live:${live.generation}` }
    }
    if (persistenceBinding.service !== undefined) {
      const persisted = db.prepare(
        `SELECT
          id AS session_id, version, created_at, cwd, parent_session, seed_length, delegation_depth, agent_preset, generation
        FROM persisted_sessions
        WHERE id = ?`,
      ).get(sessionId) as (SessionHeaderRow & { generation: number }) | undefined
      if (persisted !== undefined) {
        return {
          header: rowHeader(persisted),
          generation: `persisted:${this._persistenceEpoch}:${persisted.generation}`,
        }
      }
    }
    throw new SessionQueryError(
      `session "${sessionId}" not found`,
      'SESSION_QUERY_SESSION_NOT_FOUND',
    )
  }

  private _sessionHit(row: SearchRow): SessionSearchHit {
    return {
      header: rowHeader(row),
      live: row.live === 1,
      persisted: row.persisted === 1,
      bestMatch: this._eventHit(row),
    }
  }

  private _eventHit(row: SearchRow): SessionEventSearchHit {
    return {
      sessionId: row.session_id as SessionId,
      seq: SessionSeq(row.seq),
      type: row.type as SessionEventSearchHit['type'],
      time: row.time,
      surface: row.surface as SessionEventSearchHit['surface'],
      snippet: makeSnippet(row.marked_text, this.config.snippetChars),
    }
  }

  private _requireDb(): DatabaseSync {
    /* v8 ignore next -- callers await `_ready`; this guards lifecycle misuse */
    if (this._db === undefined) throw indexClosed()
    return this._db
  }

  private _openDb(): DatabaseSync | undefined {
    return this._db
  }

  private _isClosed(): boolean {
    return this._closed
  }
}

/**
 * The header columns both session upserts bind, in the order their INSERT
 * lists them. The two statements differ only in what they append after these.
 * @param header - the session header being written.
 * @returns one bound value per header column.
 */
function headerBindings(
  header: SessionHeader,
  inheritedEventCount: SessionLogOffset,
): (string | number | null)[] {
  return [
    header.id,
    header.version,
    header.createdAt,
    header.cwd ?? null,
    header.parentSession ?? null,
    header.isSeeded ? inheritedEventCount : null,
    header.delegationDepth ?? null,
    header.agentPreset ?? null,
  ]
}

function selectedDocumentsSql(
  persistedStats: FtsMatchStats | undefined,
  liveStats: FtsMatchStats | undefined,
  persistenceVisible: boolean,
  expression: string,
): { sql: string; params: Array<string | number> } {
  const branches: string[] = []
  const params: Array<string | number> = []
  if (persistedStats !== undefined) {
    branches.push(`
      SELECT
        dr.id AS doc_rowid,
        dr.session_id AS session_id,
        ps.version AS version,
        ps.created_at AS created_at,
        ps.cwd AS cwd,
        ps.parent_session AS parent_session,
        ps.seed_length AS seed_length,
        ps.delegation_depth AS delegation_depth,
        ps.agent_preset AS agent_preset,
        0 AS live,
        1 AS persisted,
        dr.seq AS seq,
        dr.type AS type,
        dr.time AS time,
        dr.surface AS surface,
        dr.codepoint_length AS document_length,
        CAST(ROUND(
          ((-bm25(persisted_docs) / ?) * (1.2 * (0.25 + 0.75 * (dr.token_count / ?))))
          / MAX(1e-12, 2.2 - (-bm25(persisted_docs) / ?))
        ) AS INTEGER) AS match_count
      FROM persisted_docs AS pd
      JOIN persisted_doc_rows AS dr ON dr.id = pd.rowid
      JOIN persisted_sessions AS ps ON ps.id = dr.session_id
      WHERE persisted_docs MATCH ?
        AND NOT EXISTS (SELECT 1 FROM temp.live_sessions AS ls WHERE ls.id = dr.session_id)
    `)
    params.push(persistedStats.idf, persistedStats.avgdl, persistedStats.idf, expression)
  }
  if (liveStats !== undefined) {
    branches.push(`
      SELECT
        ld_row.id AS doc_rowid,
        ld_row.session_id AS session_id,
        ls.version AS version,
        ls.created_at AS created_at,
        ls.cwd AS cwd,
        ls.parent_session AS parent_session,
        ls.seed_length AS seed_length,
        ls.delegation_depth AS delegation_depth,
        ls.agent_preset AS agent_preset,
        1 AS live,
        CASE WHEN ? = 1 THEN ls.persisted ELSE 0 END AS persisted,
        ld_row.seq AS seq,
        ld_row.type AS type,
        ld_row.time AS time,
        ld_row.surface AS surface,
        ld_row.codepoint_length AS document_length,
        CAST(ROUND(
          ((-bm25(live_docs) / ?) * (1.2 * (0.25 + 0.75 * (ld_row.token_count / ?))))
          / MAX(1e-12, 2.2 - (-bm25(live_docs) / ?))
        ) AS INTEGER) AS match_count
      FROM temp.live_docs AS ld
      JOIN temp.live_doc_rows AS ld_row ON ld_row.id = ld.rowid
      JOIN temp.live_sessions AS ls ON ls.id = ld_row.session_id
      WHERE live_docs MATCH ?
    `)
    params.push(persistenceVisible ? 1 : 0, liveStats.idf, liveStats.avgdl, liveStats.idf, expression)
  }
  return {
    sql: `WITH matched AS (${branches.join(' UNION ALL ')})`,
    params,
  }
}

/**
 * Count Unicode code points (scalar values / unpaired surrogates) matching
 * `Array.from(text).length` without allocating an intermediate array.
 */
function countCodePoints(text: string): number {
  const len = text.length
  let count = 0
  for (let i = 0; i < len; i += 1) {
    const code = text.charCodeAt(i)
    if (code >= 0xD800 && code <= 0xDBFF && i + 1 < len) {
      const next = text.charCodeAt(i + 1)
      if (next >= 0xDC00 && next <= 0xDFFF) i += 1
    }
    count += 1
  }
  return count
}

/** Decode one big-endian SQLite varint (used by FTS5 `_docsize` and `_data` averages records). */
function readSqliteVarint(buf: Uint8Array, offset: number): { value: number; next: number } {
  let value = 0
  for (let i = offset; i < buf.length; i += 1) {
    const byte = buf[i] as number
    if (i - offset === 8) return { value: value * 256 + byte, next: i + 1 }
    value = value * 128 + (byte & 0x7F)
    if ((byte & 0x80) === 0) return { value, next: i + 1 }
  }
  return { value, next: buf.length }
}

function observePersistedSession(
  header: SessionHeader,
  inheritedEventCount: SessionLogOffset,
  events: readonly SessionEvent[],
): ObservedPersistedData {
  const detachedHeader = structuredClone(header)
  return {
    header: detachedHeader,
    inheritedEventCount,
    documents: buildSessionEventSearchDocuments(detachedHeader.id, events),
  }
}

function observeLive(session: Session): ObservedSession {
  // oxlint-disable-next-line typescript/no-deprecated -- Existing Session history read; migration deferred.
  return observeSession(session.header, session.inheritedEventCount, session.snapshotEvents())
}

function observeSession(
  header: SessionHeader,
  inheritedEventCount: SessionLogOffset,
  events: readonly SessionEvent[],
): ObservedSession {
  const detachedHeader = structuredClone(header)
  const detachedEvents = events.map(event => structuredClone(event))
  return {
    header: detachedHeader,
    inheritedEventCount,
    documents: buildSessionEventSearchDocuments(detachedHeader.id, detachedEvents),
    fingerprint: createHash('sha256')
      .update(JSON.stringify({ header: detachedHeader, inheritedEventCount, events: detachedEvents }))
      .digest('base64url'),
  }
}

function materializePersistenceSnapshots(
  snapshots: readonly SessionPersistenceSnapshot[],
): Map<SessionId, ObservedPersistedSession> {
  if (!isRuntimeArray(snapshots)) throw new Error('persistence snapshots must be an array')
  const result = new Map<SessionId, ObservedPersistedSession>()
  for (const snapshot of snapshots) {
    if (typeof snapshot.revision !== 'string') {
      throw new Error('persistence snapshot revision must be a string')
    }
    const header = structuredClone(snapshot.header)
    if (result.has(header.id)) {
      throw new Error(`persistence listed duplicate session "${header.id}"`)
    }
    result.set(header.id, { header, revision: snapshot.revision })
  }
  return result
}

function samePersistenceSnapshots(
  before: ReadonlyMap<SessionId, ObservedPersistedSession>,
  after: ReadonlyMap<SessionId, ObservedPersistedSession>,
  liveIds: ReadonlySet<SessionId>,
): boolean {
  let beforeCount = 0
  for (const [id, first] of before) {
    if (liveIds.has(id)) continue
    beforeCount += 1
    const second = after.get(id)
    if (
      second === undefined
      || first.revision !== second.revision
      || !sameHeader(first.header, second.header)
    ) return false
  }
  let afterCount = 0
  for (const id of after.keys()) {
    if (!liveIds.has(id)) afterCount += 1
  }
  return beforeCount === afterCount
}

function sameSessionIds(
  before: ReadonlySet<SessionId>,
  after: ReadonlyMap<SessionId, ObservedSession>,
): boolean {
  if (before.size !== after.size) return false
  for (const id of before) {
    if (!after.has(id)) return false
  }
  return true
}

function sameHeader(a: SessionHeader, b: SessionHeader): boolean {
  return a.id === b.id
    && a.createdAt === b.createdAt
    && a.cwd === b.cwd
    && a.parentSession === b.parentSession
    && a.isSeeded === b.isSeeded
    && (a.delegationDepth ?? 0) === (b.delegationDepth ?? 0)
    && a.agentPreset === b.agentPreset
}

function rowHeader(row: SessionHeaderRow): SessionHeader {
  return {
    version: SESSION_FORMAT_VERSION,
    id: row.session_id as SessionId,
    createdAt: row.created_at,
    ...row.cwd === null ? {} : { cwd: row.cwd },
    ...row.parent_session === null ? {} : { parentSession: row.parent_session as SessionId },
    isSeeded: row.seed_length !== null,
    ...row.delegation_depth === null ? {} : { delegationDepth: row.delegation_depth },
    ...row.agent_preset === null ? {} : { agentPreset: row.agent_preset },
  }
}

function page<Row, Item>(
  rows: readonly Row[],
  limit: number,
  convert: (row: Row) => Item,
  nextCursor: (offset: number) => SessionSearchCursorValue,
  offset: number,
): SessionSearchPage<Item> {
  const hasMore = rows.length > limit
  return {
    items: rows.slice(0, limit).map(convert),
    ...hasMore ? { nextCursor: nextCursor(offset + limit) } : {},
  }
}

function encodeCursor(payload: CursorPayload): SessionSearchCursorValue {
  return brandString<SessionSearchCursorValue>(Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url'))
}

function decodeCursor(
  cursor: SessionSearchCursorValue,
  instance: string,
  scope: CursorPayload['scope'],
  fingerprint: string,
  generation: string,
): number {
  let decoded: Partial<CursorPayload>
  try {
    decoded = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8')) as Partial<CursorPayload>
  } catch (error: unknown) {
    throw invalidCursor(error)
  }
  if (
    decoded.version !== 1
    || decoded.instance !== instance
    || decoded.scope !== scope
    || decoded.fingerprint !== fingerprint
    || !Number.isSafeInteger(decoded.offset)
    || decoded.offset === undefined
    || decoded.offset < 0
  ) {
    throw invalidCursor(new Error('cursor does not belong to this normalized request'))
  }
  if (decoded.generation !== generation) {
    throw new SessionQueryError(
      'session-search cursor is stale because its relevant corpus changed',
      'SESSION_QUERY_STALE_CURSOR',
    )
  }
  return decoded.offset
}

function invalidCursor(cause: unknown): SessionQueryError {
  return new SessionQueryError(
    'session-search cursor is invalid',
    'SESSION_QUERY_INVALID_CURSOR',
    { cause },
  )
}

function resolveConfig(config: Config): ResolvedConfig {
  const resolved: ResolvedConfig = {
    path: config.path,
    openAt: config.openAt ?? 'startup',
    journalMode: config.journalMode ?? 'wal',
    defaultLimit: config.defaultLimit ?? SESSION_QUERY_SQLITE_DEFAULT_LIMIT,
    maxLimit: config.maxLimit ?? SESSION_QUERY_SQLITE_MAX_LIMIT,
    snippetChars: config.snippetChars ?? SESSION_QUERY_SQLITE_SNIPPET_CHARS,
    readWindowMax: config.readWindowMax ?? SESSION_QUERY_READ_WINDOW_MAX,
    persistedReadConcurrency: config.persistedReadConcurrency
      ?? SESSION_QUERY_DEFAULT_PERSISTED_INSPECT_CONCURRENCY,
    preparedSessionCacheSize: config.preparedSessionCacheSize
      ?? SESSION_QUERY_DEFAULT_PREPARED_SESSION_CACHE_SIZE,
  }
  if (typeof resolved.path !== 'string' || resolved.path.trim().length === 0) {
    throw invalidConfig('path must not be blank')
  }
  const openPhases: readonly string[] = ['startup', 'first-search', 'never']
  if (!openPhases.includes(resolved.openAt)) throw invalidConfig('openAt is not supported')
  assertPageLimit('defaultLimit', resolved.defaultLimit)
  assertPageLimit('maxLimit', resolved.maxLimit)
  assertPositiveInteger('snippetChars', resolved.snippetChars)
  if (!Number.isInteger(resolved.readWindowMax) || resolved.readWindowMax < 0) {
    throw invalidConfig('readWindowMax must be a non-negative integer')
  }
  if (
    !Number.isSafeInteger(resolved.persistedReadConcurrency)
    || resolved.persistedReadConcurrency < 1
  ) {
    throw invalidConfig('persistedReadConcurrency must be a positive safe integer')
  }
  if (
    !Number.isSafeInteger(resolved.preparedSessionCacheSize)
    || resolved.preparedSessionCacheSize < 1
  ) {
    throw invalidConfig('preparedSessionCacheSize must be a positive safe integer')
  }
  if (resolved.defaultLimit > resolved.maxLimit) {
    throw invalidConfig('defaultLimit must be less than or equal to maxLimit')
  }
  const journalModes: readonly string[] = ['wal', 'delete', 'truncate', 'persist']
  if (!journalModes.includes(resolved.journalMode)) throw invalidConfig('journalMode is not supported')
  return resolved
}

function assertPositiveInteger(name: string, value: number): void {
  if (!Number.isInteger(value) || value < 1) throw invalidConfig(`${name} must be a positive integer`)
}

function assertPageLimit(name: string, value: number): void {
  if (!Number.isSafeInteger(value) || value < 1 || value > SQLITE_MAX_PAGE_LIMIT) {
    throw invalidConfig(`${name} must be an integer between 1 and ${SQLITE_MAX_PAGE_LIMIT}`)
  }
}

function invalidConfig(detail: string): SessionQueryError {
  return new SessionQueryError(
    `session-search SQLite config: ${detail}`,
    'SESSION_QUERY_INVALID_CONFIG',
  )
}

function indexClosed(): SessionQueryError {
  return new SessionQueryError('session-search SQLite index is closed', 'SESSION_QUERY_INDEX_FAILED')
}

function assertNotAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) {
    throw new SessionQueryError('session-search aborted', 'SESSION_QUERY_ABORTED')
  }
}

function waitWithAbort<T>(promise: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (signal === undefined) return promise
  if (signal.aborted) return Promise.reject(new SessionQueryError('session-search aborted', 'SESSION_QUERY_ABORTED'))
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      reject(new SessionQueryError('session-search aborted', 'SESSION_QUERY_ABORTED'))
    }
    signal.addEventListener('abort', onAbort, { once: true })
    promise.then(
      (value) => {
        signal.removeEventListener('abort', onAbort)
        resolve(value)
      },
      (error: unknown) => {
        signal.removeEventListener('abort', onAbort)
        reject(asError(error))
      },
    )
  })
}

function isAbort(error: unknown): boolean {
  return error instanceof SessionQueryError && error.code === 'SESSION_QUERY_ABORTED'
}

function asError(error: unknown): Error {
  return error instanceof Error
    ? error
    : new Error('session-search dependency rejected with a non-Error value', { cause: error })
}

function hasErrorName(error: unknown, name: string): boolean {
  return error instanceof Error && error.name === name
}

function isSkippableColdReadError(error: unknown): boolean {
  return hasErrorName(error, 'SessionPersistenceCorruptionError')
    || hasErrorName(error, 'SessionFormatUnsupportedError')
    || hasErrorName(error, 'SessionPersistenceNotFoundError')
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'unknown error'
}

function isRuntimeArray(value: unknown): boolean {
  return Array.isArray(value)
}

export default SqliteSessionQueryEngine
