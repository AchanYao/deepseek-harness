/**
 * Client-side Host preference runtime shared by `createSnapshotStore`, `defineStore`,
 * direct preference helpers, and external plugins via `globalThis.__DSH_CLIENT_PREFS_API__`.
 * Reads synchronously from the Host-injected bootstrap payload (`globalThis.__DSH_CLIENT_PREFS__`),
 * coalesces mutations into debounced `PATCH` requests with `keepalive` unload flush,
 * performs one-time automatic migration from legacy `localStorage`, and falls back to
 * `localStorage` when no Host bootstrap is present (such as unit tests or static previews).
 * @module @deepseek-ai/dsh-client-store/host-preferences
 */

/** Persistence backend for a client store: browser-local or Host-synced. */
export type PersistStorage = 'local' | 'host'

/** Runtime API exposed for both typed imports and external plugin bundles. */
export interface HostPreferencesRuntime {
  /** Whether a Host-injected preference bootstrap is active for this document. */
  readonly isActive: () => boolean
  /**
   * Read one preference value, migrating a legacy `localStorage` entry once if absent on Host.
   * @param key - Preference storage key.
   * @returns Stored raw string, or `null` when absent or explicitly removed.
   */
  readonly getItem: (key: string) => string | null
  /**
   * Persist one preference value to Host (or `localStorage` when standalone).
   * @param key - Preference storage key.
   * @param value - Serialized string value.
   */
  readonly setItem: (key: string, value: string) => void
  /**
   * Remove one preference key on Host (writing a tombstone) or `localStorage`.
   * @param key - Preference storage key.
   */
  readonly removeItem: (key: string) => void
  /**
   * Subscribe to updates for one preference key from this tab or same-origin peer tabs.
   * @param key - Preference storage key.
   * @param listener - Callback invoked after the key's cached value changes.
   * @returns Unsubscribe function.
   */
  readonly subscribe: (key: string, listener: () => void) => () => void
}

interface PreferenceWriteStamp {
  readonly ts: number
  readonly seq: number
  readonly tabId: string
}

interface HostPrefsBootstrap {
  readonly endpoint: string
  readonly values: Readonly<Record<string, string>>
  readonly deleted?: readonly string[]
  readonly stamps?: Readonly<Record<string, PreferenceWriteStamp>>
}

interface BroadcastPayload {
  readonly kind: 'dsh-client-prefs-update'
  readonly set?: Readonly<Record<string, string>>
  readonly remove?: readonly string[]
  readonly stamps?: Readonly<Record<string, PreferenceWriteStamp>>
}

interface ActiveHostState {
  readonly source: object
  readonly endpoint: string
  readonly tabId: string
  readonly values: Map<string, string>
  readonly deleted: Set<string>
  readonly pendingSet: Map<string, string>
  readonly pendingRemove: Set<string>
  readonly pendingCleanup: Set<string>
  readonly keyVersion: Map<string, number>
  readonly keyStamps: Map<string, PreferenceWriteStamp>
  readonly listeners: Map<string, Set<() => void>>
  readonly migratedKeys: Set<string>
  migratedLoaded: boolean
  flushTimer: ReturnType<typeof setTimeout> | undefined
  retryTimer: ReturnType<typeof setTimeout> | undefined
  retryCount: number
  retryExhausted: boolean
  inFlightFlushes: number
  dirtyWhileFlushing: boolean
  unloadHooked: boolean
  pagehideListener: (() => void) | undefined
  visibilityListener: (() => void) | undefined
  channel: BroadcastChannel | undefined
}

interface MutationBatch {
  readonly sentSet: readonly (readonly [string, string])[]
  readonly sentRemove: readonly string[]
  readonly sentCleanup: readonly string[]
  readonly sentVersions: ReadonlyMap<string, number>
  readonly sentStamps: ReadonlyMap<string, PreferenceWriteStamp>
}

type FlushMode = 'normal' | 'hidden' | 'unload'

const BOOTSTRAP_GLOBAL = '__DSH_CLIENT_PREFS__'
const API_GLOBAL = '__DSH_CLIENT_PREFS_API__'
const MIGRATED_STORAGE_KEY = 'dsh.client-prefs.migrated.v1'
const CHANNEL_NAME = 'dsh.client-prefs.v1'
const FLUSH_DELAY_MS = 150
const RETRY_DELAY_MS = 2000
const MAX_RETRY_ATTEMPTS = 3
const MAX_OPS_PER_REQUEST = 100
const MAX_KEEPALIVE_BYTES = 60 * 1024
const MAX_TAB_ID_LENGTH = 64
const textEncoder = typeof TextEncoder !== 'undefined' ? new TextEncoder() : undefined

let activeState: ActiveHostState | undefined
let fallbackTabCounter = 0

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function createTabId(): string {
  fallbackTabCounter += 1
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    const bytes = new Uint8Array(12)
    crypto.getRandomValues(bytes)
    let hex = ''
    for (const byte of bytes) {
      hex += byte.toString(16).padStart(2, '0')
    }
    return `${Date.now().toString(36)}-${String(fallbackTabCounter)}-${hex}`.slice(0, MAX_TAB_ID_LENGTH)
  }
  return `${Date.now().toString(36)}-${String(fallbackTabCounter)}-${Math.random().toString(36).slice(2, 10)}`.slice(
    0,
    MAX_TAB_ID_LENGTH,
  )
}

function isValidWriteStamp(value: unknown): value is PreferenceWriteStamp {
  if (!isRecord(value)) return false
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

function parseStampsMap(raw: unknown): Map<string, PreferenceWriteStamp> {
  const result = new Map<string, PreferenceWriteStamp>()
  if (!isRecord(raw)) return result
  for (const [key, value] of Object.entries(raw)) {
    if (isValidWriteStamp(value)) {
      result.set(key, { ts: value.ts, seq: value.seq, tabId: value.tabId })
    }
  }
  return result
}

function nextKeyStamp(state: ActiveHostState, key: string): PreferenceWriteStamp {
  const prev = state.keyStamps.get(key)
  const now = Date.now()
  let next: PreferenceWriteStamp
  if (prev === undefined || now > prev.ts) {
    next = { ts: now, seq: 0, tabId: state.tabId }
  } else {
    next = { ts: prev.ts, seq: prev.seq + 1, tabId: state.tabId }
  }
  state.keyStamps.set(key, next)
  return next
}

function readBootstrapGlobal(): HostPrefsBootstrap | undefined {
  const raw: unknown = Reflect.get(globalThis, BOOTSTRAP_GLOBAL)
  if (!isRecord(raw)) return undefined
  const endpoint = raw['endpoint']
  const values = raw['values']
  if (typeof endpoint !== 'string' || endpoint.length === 0 || endpoint.startsWith('/')) return undefined
  if (!isRecord(values)) return undefined
  const deleted = raw['deleted']
  const validDeleted: string[] = []
  if (Array.isArray(deleted)) {
    for (const entry of deleted) {
      if (typeof entry === 'string') validDeleted.push(entry)
    }
  }
  const validValues: Record<string, string> = {}
  for (const [k, v] of Object.entries(values)) {
    if (typeof v === 'string') validValues[k] = v
  }
  const parsedStamps = parseStampsMap(raw['stamps'])
  const validStamps: Record<string, PreferenceWriteStamp> = Object.fromEntries(parsedStamps)
  return { endpoint, values: validValues, deleted: validDeleted, stamps: validStamps }
}

function safeLocalGet(key: string): string | null {
  if (typeof localStorage === 'undefined') return null
  try {
    return localStorage.getItem(key)
  } catch (_storageUnavailable) {
    return null
  }
}

function safeLocalSet(key: string, value: string): void {
  if (typeof localStorage === 'undefined') return
  try {
    localStorage.setItem(key, value)
  } catch (_storageUnavailable) {
    // Private browsing or quota errors degrade to in-memory state.
  }
}

function safeLocalRemove(key: string): void {
  if (typeof localStorage === 'undefined') return
  try {
    localStorage.removeItem(key)
  } catch (_storageUnavailable) {
    // Private browsing or quota errors skip cleanup without failing callers.
  }
}

function loadMigratedKeys(state: ActiveHostState): void {
  if (state.migratedLoaded) return
  state.migratedLoaded = true
  const raw = safeLocalGet(MIGRATED_STORAGE_KEY)
  if (raw === null) return
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch (_corruptMigratedList) {
    return
  }
  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      if (typeof item === 'string') state.migratedKeys.add(item)
    }
  }
}

function markKeysMigrated(state: ActiveHostState, keys: readonly string[]): void {
  if (keys.length === 0) return
  loadMigratedKeys(state)
  let changed = false
  for (const key of keys) {
    if (!state.migratedKeys.has(key)) {
      state.migratedKeys.add(key)
      changed = true
    }
    safeLocalRemove(key)
  }
  if (changed) {
    safeLocalSet(MIGRATED_STORAGE_KEY, JSON.stringify([...state.migratedKeys]))
  }
}

function emitKeyListeners(state: ActiveHostState, keys: Iterable<string>): void {
  for (const key of keys) {
    const set = state.listeners.get(key)
    if (set === undefined) continue
    for (const listener of [...set]) {
      try {
        listener()
      } catch (error) {
        console.error(`[client-store] host preference listener for '${key}' threw:`, error)
      }
    }
  }
}

function postBroadcast(state: ActiveHostState, payload: BroadcastPayload): void {
  if (state.channel === undefined) return
  try {
    state.channel.postMessage(payload)
  } catch (_channelClosed) {
    // Closed broadcast channels only skip cross-tab hints.
  }
}

function bumpKeyVersion(state: ActiveHostState, key: string): void {
  state.keyVersion.set(key, (state.keyVersion.get(key) ?? 0) + 1)
}

function utf8ByteLength(text: string): number {
  if (textEncoder !== undefined) return textEncoder.encode(text).byteLength
  return text.length * 3
}

function acceptBroadcastKey(
  state: ActiveHostState,
  key: string,
  incomingStamps: ReadonlyMap<string, PreferenceWriteStamp>,
): boolean {
  const incomingStamp = incomingStamps.get(key)
  if (incomingStamp !== undefined) {
    const currentStamp = state.keyStamps.get(key)
    if (currentStamp !== undefined && compareWriteStamps(incomingStamp, currentStamp) <= 0) {
      return false
    }
    state.keyStamps.set(key, incomingStamp)
    return true
  }
  // Never let an unstamped peer broadcast cancel a locally queued mutation.
  return !state.pendingSet.has(key) && !state.pendingRemove.has(key)
}

function applyIncomingBroadcast(state: ActiveHostState, raw: unknown): void {
  if (!isRecord(raw) || raw['kind'] !== 'dsh-client-prefs-update') return
  const incomingStamps = parseStampsMap(raw['stamps'])
  const touched: string[] = []
  const incomingSet = raw['set']
  if (isRecord(incomingSet)) {
    for (const [key, value] of Object.entries(incomingSet)) {
      if (typeof value !== 'string') continue
      if (!acceptBroadcastKey(state, key, incomingStamps)) continue
      bumpKeyVersion(state, key)
      state.pendingSet.delete(key)
      state.pendingRemove.delete(key)
      state.pendingCleanup.delete(key)
      if (state.values.get(key) !== value || state.deleted.has(key)) {
        state.values.set(key, value)
        state.deleted.delete(key)
        touched.push(key)
      }
    }
  }
  const incomingRemove = raw['remove']
  if (Array.isArray(incomingRemove)) {
    for (const item of incomingRemove) {
      if (typeof item !== 'string') continue
      if (!acceptBroadcastKey(state, item, incomingStamps)) continue
      bumpKeyVersion(state, item)
      state.pendingSet.delete(item)
      state.pendingRemove.delete(item)
      state.pendingCleanup.delete(item)
      if (state.values.has(item) || !state.deleted.has(item)) {
        state.values.delete(item)
        state.deleted.add(item)
        touched.push(item)
      }
    }
  }
  if (touched.length > 0) emitKeyListeners(state, touched)
}

function disposeState(state: ActiveHostState): void {
  if (state.flushTimer !== undefined) {
    clearTimeout(state.flushTimer)
    state.flushTimer = undefined
  }
  if (state.retryTimer !== undefined) {
    clearTimeout(state.retryTimer)
    state.retryTimer = undefined
  }
  if (state.pagehideListener !== undefined && typeof window !== 'undefined') {
    window.removeEventListener('pagehide', state.pagehideListener)
    state.pagehideListener = undefined
  }
  if (state.visibilityListener !== undefined && typeof document !== 'undefined') {
    document.removeEventListener('visibilitychange', state.visibilityListener)
    state.visibilityListener = undefined
  }
  state.unloadHooked = false
  if (state.channel !== undefined) {
    try {
      state.channel.close()
    } catch (_alreadyClosed) {
      // Closing an already-closed channel is a no-op.
    }
    state.channel = undefined
  }
}

function createActiveState(source: object, bootstrap: HostPrefsBootstrap): ActiveHostState {
  const state: ActiveHostState = {
    source,
    endpoint: bootstrap.endpoint,
    tabId: createTabId(),
    values: new Map(Object.entries(bootstrap.values)),
    deleted: new Set(bootstrap.deleted ?? []),
    pendingSet: new Map(),
    pendingRemove: new Set(),
    pendingCleanup: new Set(),
    keyVersion: new Map(),
    keyStamps: new Map(Object.entries(bootstrap.stamps ?? {})),
    listeners: new Map(),
    migratedKeys: new Set(),
    migratedLoaded: false,
    flushTimer: undefined,
    retryTimer: undefined,
    retryCount: 0,
    retryExhausted: false,
    inFlightFlushes: 0,
    dirtyWhileFlushing: false,
    unloadHooked: false,
    pagehideListener: undefined,
    visibilityListener: undefined,
    channel: undefined,
  }
  if (typeof BroadcastChannel !== 'undefined') {
    let channel: BroadcastChannel
    try {
      channel = new BroadcastChannel(CHANNEL_NAME)
    } catch (_broadcastUnavailable) {
      return state
    }
    channel.addEventListener('message', (event: MessageEvent) => {
      if (activeState === state) applyIncomingBroadcast(state, event.data)
    })
    state.channel = channel
  }
  return state
}

function resolveState(): ActiveHostState | undefined {
  const rawSource: unknown = Reflect.get(globalThis, BOOTSTRAP_GLOBAL)
  if (typeof rawSource !== 'object' || rawSource === null) {
    if (activeState !== undefined) {
      disposeState(activeState)
      activeState = undefined
    }
    return undefined
  }
  if (activeState !== undefined && activeState.source === rawSource) {
    return activeState
  }
  const bootstrap = readBootstrapGlobal()
  if (bootstrap === undefined) {
    if (activeState !== undefined) {
      disposeState(activeState)
      activeState = undefined
    }
    return undefined
  }
  if (activeState !== undefined) disposeState(activeState)
  activeState = createActiveState(rawSource, bootstrap)
  return activeState
}

function ensureUnloadHooks(state: ActiveHostState): void {
  if (state.unloadHooked || typeof window === 'undefined') return
  state.unloadHooked = true
  const flushOnLeave = (): void => {
    if (activeState === state) void flushPending(state, 'unload')
  }
  state.pagehideListener = flushOnLeave
  window.addEventListener('pagehide', flushOnLeave)
  if (typeof document !== 'undefined') {
    const flushOnHidden = (): void => {
      if (document.visibilityState === 'hidden' && activeState === state) {
        void flushPending(state, 'hidden')
      }
    }
    state.visibilityListener = flushOnHidden
    document.addEventListener('visibilitychange', flushOnHidden)
  }
}

function scheduleFlush(state: ActiveHostState): void {
  if (activeState !== state) return
  ensureUnloadHooks(state)
  if (state.flushTimer !== undefined) return
  state.flushTimer = setTimeout(() => {
    state.flushTimer = undefined
    if (activeState === state) void flushPending(state, 'normal')
  }, FLUSH_DELAY_MS)
}

function takeBatch(state: ActiveHostState): MutationBatch {
  const sentSet: [string, string][] = []
  const sentRemove: string[] = []
  const sentCleanup: string[] = []
  const sentVersions = new Map<string, number>()
  const sentStamps = new Map<string, PreferenceWriteStamp>()

  let remaining = MAX_OPS_PER_REQUEST
  for (const [key, value] of state.pendingSet.entries()) {
    if (remaining <= 0) break
    sentSet.push([key, value])
    state.pendingSet.delete(key)
    sentVersions.set(key, state.keyVersion.get(key) ?? 0)
    const stamp = state.keyStamps.get(key)
    if (stamp !== undefined) sentStamps.set(key, stamp)
    if (state.pendingCleanup.delete(key)) sentCleanup.push(key)
    remaining -= 1
  }
  for (const key of state.pendingRemove.values()) {
    if (remaining <= 0) break
    sentRemove.push(key)
    state.pendingRemove.delete(key)
    sentVersions.set(key, state.keyVersion.get(key) ?? 0)
    const stamp = state.keyStamps.get(key)
    if (stamp !== undefined) sentStamps.set(key, stamp)
    if (state.pendingCleanup.delete(key)) sentCleanup.push(key)
    remaining -= 1
  }
  return { sentSet, sentRemove, sentCleanup, sentVersions, sentStamps }
}

function requeueBatch(state: ActiveHostState, batch: MutationBatch): void {
  for (const [key, value] of batch.sentSet) {
    if (
      (state.keyVersion.get(key) ?? 0) === batch.sentVersions.get(key)
      && !state.pendingSet.has(key)
      && !state.pendingRemove.has(key)
    ) {
      state.pendingSet.set(key, value)
    }
  }
  for (const key of batch.sentRemove) {
    if (
      (state.keyVersion.get(key) ?? 0) === batch.sentVersions.get(key)
      && !state.pendingSet.has(key)
      && !state.pendingRemove.has(key)
    ) {
      state.pendingRemove.add(key)
    }
  }
  for (const key of batch.sentCleanup) {
    if (
      (state.keyVersion.get(key) ?? 0) === batch.sentVersions.get(key)
      && (state.pendingSet.has(key) || state.pendingRemove.has(key))
    ) {
      state.pendingCleanup.add(key)
    }
  }
}

function scheduleRetry(state: ActiveHostState): void {
  state.retryCount += 1
  if (state.retryTimer !== undefined) {
    clearTimeout(state.retryTimer)
  }
  state.retryTimer = setTimeout(() => {
    state.retryTimer = undefined
    if (activeState === state) void flushPending(state, 'normal')
  }, RETRY_DELAY_MS * state.retryCount)
}

async function dispatchBatch(state: ActiveHostState, batch: MutationBatch, mode: FlushMode): Promise<void> {
  const payload: {
    set?: Record<string, string>
    remove?: string[]
    stamps?: Record<string, PreferenceWriteStamp>
  } = {}
  if (batch.sentSet.length > 0) payload.set = Object.fromEntries(batch.sentSet)
  if (batch.sentRemove.length > 0) payload.remove = [...batch.sentRemove]
  if (batch.sentStamps.size > 0) payload.stamps = Object.fromEntries(batch.sentStamps)
  const body = JSON.stringify(payload)
  const useKeepalive = mode !== 'normal' && utf8ByteLength(body) <= MAX_KEEPALIVE_BYTES

  let retryScheduled = false
  state.inFlightFlushes += 1
  try {
    const response = await fetch(state.endpoint, {
      method: 'PATCH',
      credentials: 'same-origin',
      headers: { 'content-type': 'application/json' },
      body,
      ...(useKeepalive ? { keepalive: true } : {}),
    })
    if (activeState !== state) return
    if (response.ok) {
      state.retryCount = 0
      state.retryExhausted = false
      markKeysMigrated(state, batch.sentCleanup)
    } else if (response.status >= 500) {
      requeueBatch(state, batch)
      if (state.retryCount < MAX_RETRY_ATTEMPTS) {
        scheduleRetry(state)
        retryScheduled = true
      } else {
        state.retryExhausted = true
      }
    }
  } catch (_networkError) {
    if (activeState !== state) return
    requeueBatch(state, batch)
    if (state.retryCount < MAX_RETRY_ATTEMPTS) {
      scheduleRetry(state)
      retryScheduled = true
    } else {
      state.retryExhausted = true
    }
  } finally {
    state.inFlightFlushes = Math.max(0, state.inFlightFlushes - 1)
    if (activeState === state && state.inFlightFlushes === 0) {
      const hasPending = state.pendingSet.size > 0 || state.pendingRemove.size > 0
      if (state.dirtyWhileFlushing) {
        state.dirtyWhileFlushing = false
        state.retryExhausted = false
        if (!retryScheduled && hasPending) scheduleFlush(state)
      } else if (!retryScheduled && !state.retryExhausted && hasPending) {
        scheduleFlush(state)
      }
    }
  }
}

async function flushPending(state: ActiveHostState, mode: FlushMode): Promise<void> {
  if (activeState !== state) return
  if (state.flushTimer !== undefined) {
    clearTimeout(state.flushTimer)
    state.flushTimer = undefined
  }
  if (state.retryTimer !== undefined) {
    clearTimeout(state.retryTimer)
    state.retryTimer = undefined
  }
  if (state.pendingSet.size === 0 && state.pendingRemove.size === 0) return
  if (mode !== 'unload' && state.inFlightFlushes > 0) {
    state.dirtyWhileFlushing = true
    return
  }
  if (typeof fetch !== 'function') return

  if (mode === 'unload') {
    state.retryExhausted = false
    const batches: MutationBatch[] = []
    while (state.pendingSet.size > 0 || state.pendingRemove.size > 0) {
      batches.push(takeBatch(state))
    }
    await Promise.all(batches.map(batch => dispatchBatch(state, batch, 'unload')))
    return
  }

  const batch = takeBatch(state)
  await dispatchBatch(state, batch, mode)
}

/**
 * Report whether the current document received a Host preference bootstrap payload.
 * @returns `true` when Host preference sync is active; `false` when falling back to `localStorage`.
 */
export function isHostPreferencesActive(): boolean {
  return resolveState() !== undefined
}

/**
 * Read one Host-persisted preference value, auto-migrating any legacy `localStorage` value once.
 * Falls back to `localStorage` when no Host bootstrap payload is present.
 * @param key - Preference storage key.
 * @returns Serialized raw string, or `null` when absent or removed.
 */
export function readHostPreference(key: string): string | null {
  const state = resolveState()
  if (state === undefined) return safeLocalGet(key)

  const existing = state.values.get(key)
  if (existing !== undefined) {
    if (safeLocalGet(key) !== null) markKeysMigrated(state, [key])
    return existing
  }
  if (state.deleted.has(key)) {
    if (safeLocalGet(key) !== null) markKeysMigrated(state, [key])
    return null
  }
  loadMigratedKeys(state)
  if (state.migratedKeys.has(key)) return null

  const legacy = safeLocalGet(key)
  if (legacy === null) return null

  const stamp = nextKeyStamp(state, key)
  bumpKeyVersion(state, key)
  state.values.set(key, legacy)
  state.pendingSet.set(key, legacy)
  state.pendingRemove.delete(key)
  state.pendingCleanup.add(key)
  state.retryCount = 0
  state.retryExhausted = false
  scheduleFlush(state)
  postBroadcast(state, { kind: 'dsh-client-prefs-update', set: { [key]: legacy }, stamps: { [key]: stamp } })
  return legacy
}

/**
 * Persist one preference string to the Host (or `localStorage` when standalone).
 * @param key - Preference storage key.
 * @param value - Serialized string value.
 */
export function writeHostPreference(key: string, value: string): void {
  const state = resolveState()
  if (state === undefined) {
    safeLocalSet(key, value)
    return
  }
  const unchanged = state.values.get(key) === value && !state.deleted.has(key)
  if (unchanged) return

  const stamp = nextKeyStamp(state, key)
  bumpKeyVersion(state, key)
  state.values.set(key, value)
  state.deleted.delete(key)
  state.pendingSet.set(key, value)
  state.pendingRemove.delete(key)
  state.pendingCleanup.add(key)
  state.retryCount = 0
  state.retryExhausted = false
  scheduleFlush(state)
  emitKeyListeners(state, [key])
  postBroadcast(state, { kind: 'dsh-client-prefs-update', set: { [key]: value }, stamps: { [key]: stamp } })
}

/**
 * Remove one preference key on the Host (recording a tombstone) or in `localStorage`.
 * @param key - Preference storage key.
 */
export function removeHostPreference(key: string): void {
  const state = resolveState()
  if (state === undefined) {
    safeLocalRemove(key)
    return
  }
  const stamp = nextKeyStamp(state, key)
  bumpKeyVersion(state, key)
  state.values.delete(key)
  state.deleted.add(key)
  state.pendingSet.delete(key)
  state.pendingRemove.add(key)
  state.pendingCleanup.add(key)
  state.retryCount = 0
  state.retryExhausted = false
  markKeysMigrated(state, [key])
  scheduleFlush(state)
  emitKeyListeners(state, [key])
  postBroadcast(state, { kind: 'dsh-client-prefs-update', remove: [key], stamps: { [key]: stamp } })
}

/**
 * Subscribe to updates for one preference key from this tab or same-origin peer tabs.
 * @param key - Preference storage key.
 * @param listener - Callback invoked when the key changes.
 * @returns Unsubscribe function.
 */
export function subscribeHostPreference(key: string, listener: () => void): () => void {
  const state = resolveState()
  if (state === undefined) return () => {}
  let set = state.listeners.get(key)
  if (set === undefined) {
    set = new Set()
    state.listeners.set(key, set)
  }
  set.add(listener)
  return () => {
    const current = state.listeners.get(key)
    if (current === undefined) return
    current.delete(listener)
    if (current.size === 0) state.listeners.delete(key)
  }
}

/** Shared global runtime facade for external plugin bundles. */
export const hostPreferencesRuntime: HostPreferencesRuntime = {
  isActive: isHostPreferencesActive,
  getItem: readHostPreference,
  setItem: writeHostPreference,
  removeItem: removeHostPreference,
  subscribe: subscribeHostPreference,
}

Reflect.set(globalThis, API_GLOBAL, hostPreferencesRuntime)
