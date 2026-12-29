/** SQLite schema for the disposable session full-text read model. */

import type { DatabaseSync } from 'node:sqlite'
import { mkdir, open } from 'node:fs/promises'
import { dirname, resolve } from 'node:path'

/** Current derived-index schema version. Incompatible versions reset in place. */
export const SESSION_QUERY_SQLITE_SCHEMA_VERSION = 9

/** SQLite application id protecting unrelated databases from derived resets. */
export const SESSION_QUERY_SQLITE_APPLICATION_ID = 0x44534851

/** Free pages below which the index keeps free space for reuse (~1 MiB at 4 KiB pages). */
const RECLAIM_MIN_FREE_PAGES = 256
/** Share of total pages that freelist must reach before returning pages to the OS (5%). */
const RECLAIM_MIN_FREE_SHARE = 20
/** Upper bound on pages returned in one incremental vacuum pass so main-thread latency stays bounded. */
const RECLAIM_PAGES_PER_PASS = 256
/** Pages merged per bounded FTS5 merge step after persisted delete batches. */
const FTS_MERGE_PAGES_PER_PASS = 16

/** Supported SQLite journal modes. */
export type JournalMode = 'wal' | 'delete' | 'truncate' | 'persist'

const DERIVED_USER_TABLES = new Set([
  'search_state',
  'persisted_sessions',
  'persisted_doc_rows',
  'persisted_docs',
  'persisted_docs_data',
  'persisted_docs_idx',
  // Retained so existing v8 content-storing FTS5 databases pass validation and reset cleanly to v9.
  'persisted_docs_content',
  'persisted_docs_docsize',
  'persisted_docs_config',
])

/**
 * Exclusively create a missing database file with owner-only permissions.
 * Existing files retain their modes, and errors other than `EEXIST` propagate.
 */
async function createDatabaseFile(path: string): Promise<void> {
  try {
    const handle = await open(path, 'wx', 0o600)
    await handle.close()
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
  }
}

/**
 * Open, validate, and initialize persistent and connection-local schemas.
 * @param path - dedicated derived-index path or `:memory:`; missing filesystem paths are created owner-only.
 * @param journalMode - validated SQLite journal mode.
 * @returns initialized database handle owned by the search service.
 */
export async function openSearchDatabase(path: string, journalMode: JournalMode): Promise<DatabaseSync> {
  const actual = path === ':memory:' ? path : resolve(path)
  if (actual !== ':memory:') {
    await mkdir(dirname(actual), { recursive: true, mode: 0o700 })
    await createDatabaseFile(actual)
  }
  const { DatabaseSync } = await import('node:sqlite')
  const db = new DatabaseSync(actual)
  try {
    const { application_id: applicationId } = db.prepare('PRAGMA application_id').get() as { application_id: number }
    const { user_version: version } = db.prepare('PRAGMA user_version').get() as { user_version: number }
    const userTables = listUserTables(db)
    if (applicationId !== 0 && applicationId !== SESSION_QUERY_SQLITE_APPLICATION_ID) {
      throw new Error(`session-search database at "${actual}" belongs to another application`)
    }
    if (applicationId === 0 && userTables.length > 0) {
      throw new Error(`session-search database at "${actual}" is not an empty or recognized derived index`)
    }
    const isEmptyNewDb = applicationId === 0 && userTables.length === 0
    let wasReset = false
    if (applicationId === SESSION_QUERY_SQLITE_APPLICATION_ID) {
      assertDerivedUserTables(actual, userTables)
      if (version !== SESSION_QUERY_SQLITE_SCHEMA_VERSION) {
        resetDerivedSchema(db, userTables)
        wasReset = true
      }
    }
    // Apply mutating pragmas only after refusing foreign or canonical files.
    // Enable incremental auto-vacuum before creating tables on new databases,
    // and activate it via VACUUM on the now-empty database after a schema reset.
    if (isEmptyNewDb) {
      db.exec('PRAGMA auto_vacuum = INCREMENTAL')
    } else if (wasReset) {
      db.exec('PRAGMA auto_vacuum = INCREMENTAL')
      db.exec('VACUUM')
    }
    // journalMode is a validated closed union, not caller-controlled SQL.
    db.exec(`PRAGMA journal_mode = ${journalMode.toUpperCase()}`)
    ensurePersistentSchema(db)
    ensureTemporarySchema(db)
    return db
  } catch (error: unknown) {
    db.close()
    throw error
  }
}

function listUserTables(db: DatabaseSync): string[] {
  const rows = db.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT GLOB 'sqlite_*' ORDER BY name",
  ).all() as Array<{ name: string }>
  return rows.map(row => row.name)
}

function assertDerivedUserTables(path: string, userTables: readonly string[]): void {
  const unknownTables = userTables.filter(name => !DERIVED_USER_TABLES.has(name))
  if (unknownTables.length > 0) {
    throw new Error(
      `session-search database at "${path}" has unrecognized user tables: ${unknownTables.join(', ')}`,
    )
  }
}

function resetDerivedSchema(db: DatabaseSync, userTables: readonly string[]): void {
  for (const name of userTables) {
    db.exec(`DROP TABLE IF EXISTS ${quoteIdentifier(name)}`)
  }
  db.exec('PRAGMA user_version = 0')
}

function ensurePersistentSchema(db: DatabaseSync): void {
  db.exec(`PRAGMA application_id = ${SESSION_QUERY_SQLITE_APPLICATION_ID}`)
  db.exec(`
    CREATE TABLE IF NOT EXISTS search_state (
      singleton         INTEGER PRIMARY KEY CHECK (singleton = 1),
      global_generation INTEGER NOT NULL
    ) STRICT
  `)
  db.exec('INSERT OR IGNORE INTO search_state (singleton, global_generation) VALUES (1, 0)')
  db.exec(`
    CREATE TABLE IF NOT EXISTS persisted_sessions (
      id             TEXT PRIMARY KEY,
      version        INTEGER NOT NULL,
      created_at     INTEGER NOT NULL,
      cwd            TEXT,
      parent_session TEXT,
      seed_length    INTEGER,
      delegation_depth INTEGER,
      agent_preset  TEXT,
      revision       TEXT NOT NULL,
      generation     INTEGER NOT NULL
    ) STRICT
  `)
  db.exec('CREATE INDEX IF NOT EXISTS idx_persisted_sessions_cwd ON persisted_sessions(cwd)')
  db.exec(`
    CREATE TABLE IF NOT EXISTS persisted_doc_rows (
      id               INTEGER PRIMARY KEY,
      session_id       TEXT NOT NULL,
      seq              INTEGER NOT NULL,
      type             TEXT NOT NULL,
      time             INTEGER NOT NULL,
      surface          TEXT NOT NULL,
      codepoint_length INTEGER NOT NULL,
      token_count      INTEGER NOT NULL,
      text             TEXT NOT NULL
    ) STRICT
  `)
  db.exec('CREATE INDEX IF NOT EXISTS idx_persisted_doc_rows_session ON persisted_doc_rows(session_id)')
  db.exec(`
    CREATE VIRTUAL TABLE IF NOT EXISTS persisted_docs USING fts5(
      text,
      content='persisted_doc_rows',
      content_rowid='id',
      tokenize = 'unicode61'
    )
  `)
  db.exec(`PRAGMA user_version = ${SESSION_QUERY_SQLITE_SCHEMA_VERSION}`)
}

function ensureTemporarySchema(db: DatabaseSync): void {
  db.exec(`
    CREATE TEMP TABLE IF NOT EXISTS live_sessions (
      id             TEXT PRIMARY KEY,
      version        INTEGER NOT NULL,
      created_at     INTEGER NOT NULL,
      cwd            TEXT,
      parent_session TEXT,
      seed_length    INTEGER,
      delegation_depth INTEGER,
      agent_preset  TEXT,
      fingerprint    TEXT NOT NULL,
      persisted      INTEGER NOT NULL CHECK (persisted IN (0, 1)),
      generation     INTEGER NOT NULL
    ) STRICT
  `)
  db.exec(`
    CREATE TEMP TABLE IF NOT EXISTS live_doc_rows (
      id               INTEGER PRIMARY KEY,
      session_id       TEXT NOT NULL,
      seq              INTEGER NOT NULL,
      type             TEXT NOT NULL,
      time             INTEGER NOT NULL,
      surface          TEXT NOT NULL,
      codepoint_length INTEGER NOT NULL,
      token_count      INTEGER NOT NULL,
      text             TEXT NOT NULL
    ) STRICT
  `)
  db.exec('CREATE INDEX IF NOT EXISTS temp.idx_live_doc_rows_session ON live_doc_rows(session_id)')
  db.exec(`
    CREATE VIRTUAL TABLE IF NOT EXISTS temp.live_docs USING fts5(
      text,
      content='live_doc_rows',
      content_rowid='id',
      tokenize = 'unicode61'
    )
  `)
}

/**
 * Reclaim a bounded slice of freelist pages when incremental auto-vacuum is enabled
 * and dead pages exceed both the absolute and proportional thresholds.
 * Call outside an active transaction.
 */
export function reclaimFreePages(db: DatabaseSync): boolean {
  const mode = (db.prepare('PRAGMA auto_vacuum').get() as { auto_vacuum: number } | undefined)?.auto_vacuum
  if (mode !== 2) return false
  if (!hasReclaimablePages(db)) return false
  db.exec(`PRAGMA incremental_vacuum(${RECLAIM_PAGES_PER_PASS})`)
  return hasReclaimablePages(db)
}

function hasReclaimablePages(db: DatabaseSync): boolean {
  const free = (db.prepare('PRAGMA freelist_count').get() as { freelist_count: number } | undefined)?.freelist_count ?? 0
  const pages = (db.prepare('PRAGMA page_count').get() as { page_count: number } | undefined)?.page_count ?? 0
  return free >= RECLAIM_MIN_FREE_PAGES && free * RECLAIM_MIN_FREE_SHARE >= pages
}

/** Run one bounded FTS5 merge step to coalesce tombstoned posting-list segments. */
export function mergeFtsIndex(db: DatabaseSync): void {
  const stmt = db.prepare("INSERT INTO persisted_docs(persisted_docs, rank) VALUES('merge', ?)")
  stmt.setReadBigInts(true)
  stmt.run(FTS_MERGE_PAGES_PER_PASS)
}

function quoteIdentifier(value: string): string {
  return `"${value.replaceAll('"', '""')}"`
}
