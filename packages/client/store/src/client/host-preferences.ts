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

interface HostPrefsBootstrap {
  readonly endpoint: string
  readonly values: Readonly<Record<string, string>>
  readonly deleted?: readonly string[]
}

interface BroadcastPayload {
  readonly kind: 'dsh-client-prefs-update'
  readonly set?: Readonly<Record<string, string>>
  readonly remove?: readonly string[]
}

interface ActiveHostState {
  readonly source: object
  readonly endpoint: string
  readonly values: Map<string, string>
  readonly deleted: Set<string>
  readonly pendingSet: Map<string, string>
  readonly pendingRemove: Set<string>
  readonly pendingCleanup: Set<string>
  readonly listeners: Map<string, Set<() => void>>
  readonly migratedKeys: Set<string>
  migratedLoaded: boolean
  flushTimer: ReturnType<typeof setTimeout> | undefined
  retryTimer: ReturnType<typeof setTimeout> | undefined
  retryCount: number
  flushing: boolean
  dirtyWhileFlushing: boolean
  unloadHooked: boolean
  channel: BroadcastChannel | undefined
}

const BOOTSTRAP_GLOBAL = '__DSH_CLIENT_PREFS__'
const API_GLOBAL = '__DSH_CLIENT_PREFS_API__'
const MIGRATED_STORAGE_KEY = 'dsh.client-prefs.migrated.v1'
const CHANNEL_NAME = 'dsh.client-prefs.v1'
const FLUSH_DELAY_MS = 150
const RETRY_DELAY_MS = 2000
const MAX_RETRY_ATTEMPTS = 3

let activeState: ActiveHostState | undefined

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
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
  return { endpoint, values: validValues, deleted: validDeleted }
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

function applyIncomingBroadcast(state: ActiveHostState, raw: unknown): void {
  if (!isRecord(raw) || raw['kind'] !== 'dsh-client-prefs-update') return
  const touched: string[] = []
  const incomingSet = raw['set']
  if (isRecord(incomingSet)) {
    for (const [key, value] of Object.entries(incomingSet)) {
      if (typeof value !== 'string') continue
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
  if (state.flushTimer !== undefined) clearTimeout(state.flushTimer)
  if (state.retryTimer !== undefined) clearTimeout(state.retryTimer)
  if (state.channel !== undefined) {
    try {
      state.channel.close()
    } catch (_alreadyClosed) {
      // Closing an already-closed channel is a no-op.
    }
  }
}

function createActiveState(source: object, bootstrap: HostPrefsBootstrap): ActiveHostState {
  const state: ActiveHostState = {
    source,
    endpoint: bootstrap.endpoint,
    values: new Map(Object.entries(bootstrap.values)),
    deleted: new Set(bootstrap.deleted ?? []),
    pendingSet: new Map(),
    pendingRemove: new Set(),
    pendingCleanup: new Set(),
    listeners: new Map(),
    migratedKeys: new Set(),
    migratedLoaded: false,
    flushTimer: undefined,
    retryTimer: undefined,
    retryCount: 0,
    flushing: false,
    dirtyWhileFlushing: false,
    unloadHooked: false,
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
      applyIncomingBroadcast(state, event.data)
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
    if (activeState === state) void flushPending(state, true)
  }
  window.addEventListener('pagehide', flushOnLeave)
  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden' && activeState === state) {
        void flushPending(state, true)
      }
    })
  }
}

function scheduleFlush(state: ActiveHostState): void {
  ensureUnloadHooks(state)
  if (state.flushTimer !== undefined) return
  state.flushTimer = setTimeout(() => {
    state.flushTimer = undefined
    void flushPending(state, false)
  }, FLUSH_DELAY_MS)
}

function requeueBatch(
  state: ActiveHostState,
  sentSet: readonly (readonly [string, string])[],
  sentRemove: readonly string[],
  sentCleanup: readonly string[],
): void {
  for (const [key, value] of sentSet) {
    if (!state.pendingSet.has(key) && !state.pendingRemove.has(key)) {
      state.pendingSet.set(key, value)
    }
  }
  for (const key of sentRemove) {
    if (!state.pendingSet.has(key) && !state.pendingRemove.has(key)) {
      state.pendingRemove.add(key)
    }
  }
  for (const key of sentCleanup) {
    state.pendingCleanup.add(key)
  }
}

async function flushPending(state: ActiveHostState, keepalive: boolean): Promise<void> {
  if (state.flushTimer !== undefined) {
    clearTimeout(state.flushTimer)
    state.flushTimer = undefined
  }
  if (state.retryTimer !== undefined) {
    clearTimeout(state.retryTimer)
    state.retryTimer = undefined
  }
  if (state.pendingSet.size === 0 && state.pendingRemove.size === 0) return
  if (state.flushing && !keepalive) {
    state.dirtyWhileFlushing = true
    return
  }
  if (typeof fetch !== 'function') return

  const sentSet = [...state.pendingSet.entries()]
  const sentRemove = [...state.pendingRemove.values()]
  const sentCleanup = [...state.pendingCleanup.values()]
  state.pendingSet.clear()
  state.pendingRemove.clear()
  state.pendingCleanup.clear()

  const payload: { set?: Record<string, string>; remove?: string[] } = {}
  if (sentSet.length > 0) payload.set = Object.fromEntries(sentSet)
  if (sentRemove.length > 0) payload.remove = sentRemove

  if (keepalive) {
    try {
      void fetch(state.endpoint, {
        method: 'PATCH',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
        keepalive: true,
      })
    } catch (_keepaliveFailed) {
      // Unload keepalive dispatch is best-effort.
    }
    return
  }

  state.flushing = true
  try {
    const response = await fetch(state.endpoint, {
      method: 'PATCH',
      credentials: 'same-origin',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    })
    if (response.ok) {
      state.retryCount = 0
      markKeysMigrated(state, sentCleanup)
    } else if (response.status >= 500 && state.retryCount < MAX_RETRY_ATTEMPTS) {
      requeueBatch(state, sentSet, sentRemove, sentCleanup)
      state.retryCount += 1
      state.retryTimer = setTimeout(() => {
        state.retryTimer = undefined
        void flushPending(state, false)
      }, RETRY_DELAY_MS * state.retryCount)
    }
  } catch (_networkError) {
    if (state.retryCount < MAX_RETRY_ATTEMPTS) {
      requeueBatch(state, sentSet, sentRemove, sentCleanup)
      state.retryCount += 1
      state.retryTimer = setTimeout(() => {
        state.retryTimer = undefined
        void flushPending(state, false)
      }, RETRY_DELAY_MS * state.retryCount)
    }
  } finally {
    state.flushing = false
    if (state.dirtyWhileFlushing || state.pendingSet.size > 0 || state.pendingRemove.size > 0) {
      state.dirtyWhileFlushing = false
      if (state.retryTimer === undefined) scheduleFlush(state)
    }
  }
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

  state.values.set(key, legacy)
  state.pendingSet.set(key, legacy)
  state.pendingRemove.delete(key)
  state.pendingCleanup.add(key)
  state.retryCount = 0
  scheduleFlush(state)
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

  state.values.set(key, value)
  state.deleted.delete(key)
  state.pendingSet.set(key, value)
  state.pendingRemove.delete(key)
  state.pendingCleanup.add(key)
  state.retryCount = 0
  scheduleFlush(state)
  emitKeyListeners(state, [key])
  postBroadcast(state, { kind: 'dsh-client-prefs-update', set: { [key]: value } })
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
  state.values.delete(key)
  state.deleted.add(key)
  state.pendingSet.delete(key)
  state.pendingRemove.add(key)
  state.pendingCleanup.add(key)
  state.retryCount = 0
  markKeysMigrated(state, [key])
  scheduleFlush(state)
  emitKeyListeners(state, [key])
  postBroadcast(state, { kind: 'dsh-client-prefs-update', remove: [key] })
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
