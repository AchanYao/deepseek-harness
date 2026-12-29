/**
 * Host persistence for cross-origin browser UI preferences. Opens the durable
 * `client_preferences` storage domain, injects the owner snapshot into every
 * rendered index document ahead of script execution, and serves authenticated
 * owner-only reads and batched updates at `/api/client-prefs`.
 * @module @deepseek-ai/dsh-host-client-preferences
 */

import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Context } from '@deepseek-ai/cordis'
import type {} from '@deepseek-ai/dsh-host-webserver'
import type { KvTable } from '@deepseek-ai/dsh-storage-domain'
import { clientPreferencesDomainSpec, type ClientPreferenceRecord } from './spec.ts'

export { clientPreferenceRecordSchema, clientPreferencesDomainSpec, type ClientPreferenceRecord } from './spec.ts'

/** Cordis plugin name. */
export const name = 'client-preferences'

/** Required Host services: HTTP route/index carrier and durable KV domain facility. */
export const inject = ['webServer', 'storageDomain']

/** Exact HTTP path registered on `ctx.webServer`. */
export const CLIENT_PREFS_PATH = '/api/client-prefs'

/** Document-relative endpoint injected into the browser bootstrap payload. */
export const CLIENT_PREFS_ROUTE = CLIENT_PREFS_PATH.slice(1)

/** Global property name populated during `webserver/index-inject`. */
export const CLIENT_PREFS_GLOBAL = '__DSH_CLIENT_PREFS__'

/** Security ceilings enforced at the HTTP JSON validation boundary. */
const MAX_BODY_BYTES = 1024 * 1024
const MAX_KEY_LENGTH = 160
const MAX_VALUE_CHARS = 256 * 1024
const MAX_OPS_PER_REQUEST = 100
const MAX_STORED_ENTRIES = 1000
const MAX_TAB_ID_LENGTH = 64
const KEY_PATTERN = /^[!-~]{1,160}$/u

/** Monotonic totally-ordered write stamp preventing out-of-order cross-tab PATCH rollbacks. */
export interface PreferenceWriteStamp {
  /** Logical millisecond timestamp (non-negative safe integer). */
  readonly ts: number
  /** Sub-millisecond sequence counter ordering causal writes within the same millisecond. */
  readonly seq: number
  /** Unique per-tab tie-breaker string ordering concurrent cross-tab writes deterministically. */
  readonly tabId: string
}

/** Bootstrap payload injected into `globalThis.__DSH_CLIENT_PREFS__`. */
export interface ClientPreferencesBootstrap {
  /** Document-relative HTTP endpoint for subsequent batched mutations. */
  readonly endpoint: string
  /** Current live preference values keyed by storage key. */
  readonly values: Readonly<Record<string, string>>
  /** Keys explicitly removed on the Host so stale browser caches do not resurrect them. */
  readonly deleted: readonly string[]
  /** Optional per-key write stamps for cross-tab causal and out-of-order conflict resolution. */
  readonly stamps?: Readonly<Record<string, PreferenceWriteStamp>>
}

interface ParsedPatchBody {
  readonly set: readonly (readonly [string, string])[]
  readonly remove: readonly string[]
  readonly stamps: ReadonlyMap<string, PreferenceWriteStamp>
}

type BodyReadOutcome =
  | { readonly ok: true; readonly text: string }
  | { readonly ok: false; readonly status: 400 | 413; readonly code: string; readonly message: string }

type PatchParseOutcome =
  | { readonly ok: true; readonly value: ParsedPatchBody }
  | { readonly ok: false; readonly status: 400 | 413; readonly code: string; readonly message: string }

type MutationOutcome =
  | { readonly ok: true }
  | { readonly ok: false; readonly status: 413 | 503; readonly code: string; readonly message: string }

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json; charset=utf-8')
  res.setHeader('cache-control', 'no-store')
  res.end(JSON.stringify(payload))
}

function sendMethodNotAllowed(res: ServerResponse): void {
  res.statusCode = 405
  res.setHeader('allow', 'GET, PATCH, POST')
  res.end()
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isValidKey(key: string): boolean {
  return key.length > 0 && key.length <= MAX_KEY_LENGTH && KEY_PATTERN.test(key)
}

function isValidWriteStamp(value: unknown): value is PreferenceWriteStamp {
  if (!isPlainObject(value)) return false
  const ts = value['ts']
  const seq = value['seq']
  const tabId = value['tabId']
  return typeof ts === 'number' && Number.isSafeInteger(ts) && ts >= 0
    && typeof seq === 'number' && Number.isSafeInteger(seq) && seq >= 0
    && typeof tabId === 'string' && tabId.length <= MAX_TAB_ID_LENGTH
}

function compareWriteStamps(a: PreferenceWriteStamp, b: PreferenceWriteStamp): number {
  if (a.ts !== b.ts) return a.ts - b.ts
  if (a.seq !== b.seq) return a.seq - b.seq
  if (a.tabId === b.tabId) return 0
  return a.tabId < b.tabId ? -1 : 1
}

function nextServerStamp(prev: PreferenceWriteStamp | undefined, now: number): PreferenceWriteStamp {
  if (prev === undefined || now > prev.ts) {
    return { ts: now, seq: 0, tabId: '' }
  }
  return { ts: prev.ts, seq: prev.seq + 1, tabId: '' }
}

async function readBoundedBody(req: IncomingMessage): Promise<BodyReadOutcome> {
  const declared = req.headers['content-length']
  if (typeof declared === 'string') {
    const parsedLength = Number(declared)
    if (Number.isFinite(parsedLength) && parsedLength > MAX_BODY_BYTES) {
      return { ok: false, status: 413, code: 'payload-too-large', message: 'request body exceeds 1 MiB limit' }
    }
  }
  const chunks: Buffer[] = []
  let total = 0
  try {
    for await (const chunk of req as AsyncIterable<Buffer | string>) {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk
      total += buf.byteLength
      if (total > MAX_BODY_BYTES) {
        return { ok: false, status: 413, code: 'payload-too-large', message: 'request body exceeds 1 MiB limit' }
      }
      chunks.push(buf)
    }
  } catch {
    return { ok: false, status: 400, code: 'bad-request', message: 'request body unreadable' }
  }
  return { ok: true, text: Buffer.concat(chunks).toString('utf8') }
}

function parsePatchBody(rawText: string): PatchParseOutcome {
  let parsed: unknown
  try {
    parsed = JSON.parse(rawText)
  } catch {
    return { ok: false, status: 400, code: 'invalid-json', message: 'request body must be valid JSON' }
  }
  if (!isPlainObject(parsed)) {
    return { ok: false, status: 400, code: 'invalid-body', message: 'request body must be a JSON object' }
  }
  const setEntries: [string, string][] = []
  const removeKeys: string[] = []
  const rawSet = parsed['set']
  if (rawSet !== undefined) {
    if (!isPlainObject(rawSet)) {
      return { ok: false, status: 400, code: 'invalid-set', message: 'set must be a plain object of string values' }
    }
    for (const [key, value] of Object.entries(rawSet)) {
      if (!isValidKey(key)) {
        return { ok: false, status: 400, code: 'invalid-key', message: `invalid preference key: ${key.slice(0, 40)}` }
      }
      if (typeof value !== 'string') {
        return { ok: false, status: 400, code: 'invalid-value', message: `preference value for ${key} must be a string` }
      }
      if (value.length > MAX_VALUE_CHARS) {
        return { ok: false, status: 413, code: 'value-too-large', message: `preference value for ${key} exceeds 256 KiB` }
      }
      setEntries.push([key, value])
    }
  }
  const rawRemove = parsed['remove']
  if (rawRemove !== undefined) {
    if (!Array.isArray(rawRemove)) {
      return { ok: false, status: 400, code: 'invalid-remove', message: 'remove must be an array of keys' }
    }
    for (const item of rawRemove) {
      if (typeof item !== 'string' || !isValidKey(item)) {
        return { ok: false, status: 400, code: 'invalid-key', message: 'remove entries must be valid preference keys' }
      }
      removeKeys.push(item)
    }
  }
  const stamps = new Map<string, PreferenceWriteStamp>()
  const rawStamps = parsed['stamps']
  if (rawStamps !== undefined) {
    if (!isPlainObject(rawStamps)) {
      return { ok: false, status: 400, code: 'invalid-stamps', message: 'stamps must be a plain object of write stamps' }
    }
    const stampEntries = Object.entries(rawStamps)
    if (stampEntries.length > MAX_OPS_PER_REQUEST) {
      return { ok: false, status: 400, code: 'too-many-ops', message: `at most ${String(MAX_OPS_PER_REQUEST)} stamps per request` }
    }
    for (const [key, rawStamp] of stampEntries) {
      if (!isValidKey(key)) {
        return { ok: false, status: 400, code: 'invalid-key', message: `invalid preference key: ${key.slice(0, 40)}` }
      }
      if (!isValidWriteStamp(rawStamp)) {
        return { ok: false, status: 400, code: 'invalid-stamps', message: `invalid write stamp for ${key}` }
      }
      stamps.set(key, { ts: rawStamp.ts, seq: rawStamp.seq, tabId: rawStamp.tabId })
    }
  }
  if (setEntries.length + removeKeys.length > MAX_OPS_PER_REQUEST) {
    return { ok: false, status: 400, code: 'too-many-ops', message: `at most ${String(MAX_OPS_PER_REQUEST)} mutations per request` }
  }
  return { ok: true, value: { set: setEntries, remove: removeKeys, stamps } }
}

function resolveStoredStamp(
  key: string,
  table: KvTable<string, ClientPreferenceRecord>,
  keyStamps: ReadonlyMap<string, PreferenceWriteStamp>,
): PreferenceWriteStamp | undefined {
  const cached = keyStamps.get(key)
  if (cached !== undefined) return cached
  const existing = table.get(key)
  if (existing === undefined) return undefined
  return { ts: existing.updatedAt, seq: 0, tabId: '' }
}

function buildSnapshot(
  table: KvTable<string, ClientPreferenceRecord>,
  keyStamps: ReadonlyMap<string, PreferenceWriteStamp>,
): {
  readonly values: Record<string, string>
  readonly deleted: string[]
  readonly stamps: Record<string, PreferenceWriteStamp>
} {
  const values: Record<string, string> = {}
  const deleted: string[] = []
  const stamps: Record<string, PreferenceWriteStamp> = {}
  for (const [key, record] of table.entries()) {
    if (record.value === null) deleted.push(key)
    else values[key] = record.value
    stamps[key] = keyStamps.get(key) ?? { ts: record.updatedAt, seq: 0, tabId: '' }
  }
  return { values, deleted, stamps }
}

function buildBootstrap(
  table: KvTable<string, ClientPreferenceRecord>,
  keyStamps: ReadonlyMap<string, PreferenceWriteStamp>,
): ClientPreferencesBootstrap {
  const { values, deleted, stamps } = buildSnapshot(table, keyStamps)
  return {
    endpoint: CLIENT_PREFS_ROUTE,
    values,
    deleted,
    stamps,
  }
}

async function pruneOldestTombstones(
  table: KvTable<string, ClientPreferenceRecord>,
  keyStamps: Map<string, PreferenceWriteStamp>,
  targetSize: number,
): Promise<void> {
  if (table.size <= targetSize) return
  const tombstones: [string, number][] = []
  for (const [key, record] of table.entries()) {
    if (record.value === null) tombstones.push([key, record.updatedAt])
  }
  tombstones.sort((a, b) => a[1] - b[1])
  const excess = table.size - targetSize
  const toDrop = tombstones.slice(0, excess).map(([key]) => key)
  if (toDrop.length > 0) {
    await table.deleteMany(toDrop)
    for (const key of toDrop) keyStamps.delete(key)
  }
}

/**
 * Mount durable Host storage, index injection, and `/api/client-prefs` routes for browser UI preferences.
 * @param ctx - Cordis plugin context providing `webServer` and `storageDomain`.
 * @returns Resolves after the storage domain opens and routes are registered.
 */
export async function apply(ctx: Context): Promise<void> {
  const domain = await ctx.storageDomain.open(clientPreferencesDomainSpec)
  const entries = domain.table('entries')
  const keyStamps = new Map<string, PreferenceWriteStamp>()
  let closed = false
  let writeChain: Promise<void> = Promise.resolve()

  ctx.effect(() => () => {
    closed = true
    keyStamps.clear()
    void domain.close()
  }, 'client-preferences: close domain')

  ctx.on('webserver/index-inject', (table, peer) => {
    if (closed) return
    // oxlint-disable-next-line typescript/no-unnecessary-condition -- other packages merge non-owner kinds into PrincipalMap.
    if (peer.principal.kind !== 'owner') return
    table.push({
      kind: 'global',
      name: CLIENT_PREFS_GLOBAL,
      value: buildBootstrap(entries, keyStamps),
    })
  })

  const enqueueMutation = async (patch: ParsedPatchBody): Promise<MutationOutcome> => {
    let outcome: MutationOutcome = { ok: true }
    const run = async (): Promise<void> => {
      if (closed) {
        outcome = { ok: false, status: 503, code: 'unavailable', message: 'client preferences store is closed' }
        return
      }
      const now = Date.now()
      const accepted = new Map<string, { readonly value: string | null; readonly stamp: PreferenceWriteStamp }>()

      const considerMutation = (key: string, value: string | null): void => {
        const currentStamp = accepted.get(key)?.stamp ?? resolveStoredStamp(key, entries, keyStamps)
        const incomingStamp = patch.stamps.get(key)
        if (incomingStamp !== undefined && currentStamp !== undefined && compareWriteStamps(incomingStamp, currentStamp) <= 0) {
          return
        }
        const effectiveStamp = incomingStamp ?? nextServerStamp(currentStamp, now)
        accepted.set(key, { value, stamp: effectiveStamp })
      }

      for (const [key, value] of patch.set) {
        considerMutation(key, value)
      }
      for (const key of patch.remove) {
        considerMutation(key, null)
      }

      if (accepted.size === 0) return

      // Count existing live keys to enforce the ceiling strictly over non-stale mutations.
      let incomingNewLiveKeys = 0
      let removedLiveCount = 0
      for (const [key, op] of accepted) {
        const existing = entries.get(key)
        const wasLive = existing !== undefined && existing.value !== null
        if (op.value !== null && !wasLive) incomingNewLiveKeys += 1
        if (op.value === null && wasLive) removedLiveCount += 1
      }
      if (incomingNewLiveKeys > 0) {
        let liveCount = 0
        for (const [, record] of entries.entries()) {
          if (record.value !== null) liveCount += 1
        }
        if (liveCount - removedLiveCount + incomingNewLiveKeys > MAX_STORED_ENTRIES) {
          outcome = { ok: false, status: 413, code: 'quota-exceeded', message: `preference key limit (${String(MAX_STORED_ENTRIES)}) exceeded` }
          return
        }
      }

      const batch: Array<readonly [string, ClientPreferenceRecord]> = []
      for (const [key, op] of accepted) {
        batch.push([key, { value: op.value, updatedAt: now }])
      }
      if (batch.length > 0) {
        await entries.putMany(batch)
        for (const [key, op] of accepted) {
          keyStamps.set(key, op.stamp)
        }
      }
      await pruneOldestTombstones(entries, keyStamps, MAX_STORED_ENTRIES)
    }
    const next = writeChain.then(run, run)
    writeChain = next
    await next
    return outcome
  }

  ctx.effect(() => ctx.webServer.register({
    kind: 'exact',
    path: CLIENT_PREFS_PATH,
    auth: 'required',
    handler: async (req, res, peer) => {
      if (peer?.principal.kind !== 'owner') {
        sendJson(res, 403, { code: 'forbidden', message: 'owner access required' })
        return
      }
      if (req.method === 'GET') {
        if (closed) {
          sendJson(res, 503, { code: 'unavailable', message: 'client preferences store is closed' })
          return
        }
        sendJson(res, 200, buildSnapshot(entries, keyStamps))
        return
      }
      if (req.method !== 'PATCH' && req.method !== 'POST') {
        sendMethodNotAllowed(res)
        return
      }
      const essence = String(req.headers['content-type']).split(';', 1)[0]?.trim().toLowerCase()
      if (essence !== 'application/json') {
        sendJson(res, 415, { code: 'unsupported-media-type', message: 'content-type must be application/json' })
        return
      }
      const rawBody = await readBoundedBody(req)
      if (!rawBody.ok) {
        sendJson(res, rawBody.status, { code: rawBody.code, message: rawBody.message })
        return
      }
      const parsed = parsePatchBody(rawBody.text)
      if (!parsed.ok) {
        sendJson(res, parsed.status, { code: parsed.code, message: parsed.message })
        return
      }
      const applied = await enqueueMutation(parsed.value)
      if (!applied.ok) {
        sendJson(res, applied.status, { code: applied.code, message: applied.message })
        return
      }
      sendJson(res, 200, { ok: true })
    },
  }), `client-preferences: ${CLIENT_PREFS_PATH}`)
}
