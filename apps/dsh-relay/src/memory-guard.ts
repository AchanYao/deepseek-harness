/**
 * Linux cgroup v2 OOM hysteresis memory guard for zero-DB `dsh-relay`.
 *
 * Reads `/sys/fs/cgroup/memory.current` and `/sys/fs/cgroup/memory.max` when available,
 * falling back cleanly to `process.memoryUsage().rss` + configurable `memoryLimitBytes`
 * (or `os.totalmem()`) on macOS and non-cgroup environments.
 *
 * Applies hysteresis (`evictHighRatio = 0.85`, `recoverLowRatio = 0.70`) and deterministic
 * victim ranking (highest buffered bytes first, then oldest idle route) to prevent OOM kills
 * without thrashing.
 *
 * @module @deepseek-ai/dsh-relay/memory-guard
 */

import { existsSync, readFileSync } from 'node:fs'
import { totalmem } from 'node:os'

/** Default Linux cgroup v2 current memory usage file. */
export const CGROUP_V2_MEMORY_CURRENT_PATH = '/sys/fs/cgroup/memory.current' as const

/** Default Linux cgroup v2 hard memory ceiling file. */
export const CGROUP_V2_MEMORY_MAX_PATH = '/sys/fs/cgroup/memory.max' as const

/** Default high-water memory ratio triggering eviction (`85%`). */
export const DEFAULT_EVICT_HIGH_RATIO = 0.85 as const

/** Default low-water memory ratio ending eviction (`70%`). */
export const DEFAULT_RECOVER_LOW_RATIO = 0.70 as const

/** Source used to compute relay memory pressure. */
export type MemoryPressureSource = 'cgroup_v2' | 'process_rss' | 'custom'

/** Point-in-time memory pressure sample emitted by {@link RelayMemoryGuard}. */
export interface MemoryPressureSnapshot {
  /** Telemetry source (`cgroup_v2`, `process_rss`, or `custom`). */
  readonly source: MemoryPressureSource
  /** Current memory usage in bytes. */
  readonly usedBytes: number
  /** Effective memory ceiling in bytes. */
  readonly limitBytes: number
  /** Computed utilization ratio (`usedBytes / limitBytes`). */
  readonly ratio: number
  /** Whether the hysteresis latch is currently in active eviction mode. */
  readonly evicting: boolean
  /** Configured high-water threshold triggering eviction. */
  readonly evictHighRatio: number
  /** Configured low-water threshold ending eviction. */
  readonly recoverLowRatio: number
  /** Sample timestamp in Unix milliseconds. */
  readonly sampledAtMs: number
}

/** Route metadata evaluated when choosing the next victim under memory pressure. */
export interface EvictionCandidate {
  /** Route identifier. */
  readonly routeId: string
  /** Total currently buffered bytes across both peers and pending queues on this route. */
  readonly bufferedBytes: number
  /** Unix ms timestamp of the last forwarded frame or connection event on this route. */
  readonly lastActivityAtMs: number
}

/** Configuration options for {@link RelayMemoryGuard}. */
export interface RelayMemoryGuardOptions {
  /** Explicit memory ceiling in bytes (overrides cgroup/totalmem; useful on macOS and in E2E tests). */
  readonly memoryLimitBytes?: number
  /** High-water ratio triggering eviction (`0 < recoverLowRatio < evictHighRatio <= 1`; default `0.85`). */
  readonly evictHighRatio?: number
  /** Low-water ratio stopping eviction (default `0.70`). */
  readonly recoverLowRatio?: number
  /** Optional cgroup v2 `memory.current` path override. */
  readonly cgroupCurrentPath?: string
  /** Optional cgroup v2 `memory.max` path override. */
  readonly cgroupMaxPath?: string
  /** Optional custom memory usage sampler (in bytes) for deterministic testing. */
  readonly readMemoryUsageBytes?: () => number
  /** Optional wall-clock override (default `Date.now`). */
  readonly now?: () => number
}

function readPositiveIntFile(filePath: string): number | null {
  if (!existsSync(filePath)) return null
  try {
    const raw = readFileSync(filePath, 'utf8').trim()
    if (raw.length === 0 || raw === 'max') return null
    const parsed = Number.parseInt(raw, 10)
    return Number.isFinite(parsed) && parsed > 0 ? parsed : null
  } catch (_readErr) {
    return null
  }
}

/**
 * Deterministically select the highest-priority route to evict under memory pressure:
 * 1. Highest `bufferedBytes` first (reclaims the largest queued backpressure buffers first).
 * 2. Tie-broken by oldest `lastActivityAtMs` (evicts oldest idle routes first).
 * 3. Deterministic lexical tie-break on `routeId`.
 *
 * @param candidates - Active route summaries.
 * @returns Selected victim candidate, or `null` when no routes exist.
 */
export function selectEvictionCandidate(
  candidates: readonly EvictionCandidate[],
): EvictionCandidate | null {
  if (candidates.length === 0) return null
  let victim: EvictionCandidate | null = null
  for (const candidate of candidates) {
    if (victim === null) {
      victim = candidate
      continue
    }
    if (candidate.bufferedBytes > victim.bufferedBytes) {
      victim = candidate
      continue
    }
    if (candidate.bufferedBytes === victim.bufferedBytes) {
      if (candidate.lastActivityAtMs < victim.lastActivityAtMs) {
        victim = candidate
        continue
      }
      if (candidate.lastActivityAtMs === victim.lastActivityAtMs && candidate.routeId < victim.routeId) {
        victim = candidate
      }
    }
  }
  return victim
}

/**
 * Stateful cgroup v2 / RSS memory pressure monitor with hysteresis latch (`evictHighRatio` / `recoverLowRatio`).
 */
export class RelayMemoryGuard {
  readonly #memoryLimitBytes: number | undefined
  readonly #evictHighRatio: number
  readonly #recoverLowRatio: number
  readonly #cgroupCurrentPath: string
  readonly #cgroupMaxPath: string
  readonly #readMemoryUsageBytes: (() => number) | undefined
  readonly #now: () => number

  #evicting = false
  #lastSnapshot: MemoryPressureSnapshot

  /**
   * Construct a {@link RelayMemoryGuard}.
   * @param options - Thresholds, memory limit override, and optional sampler hooks.
   */
  constructor(options: RelayMemoryGuardOptions = {}) {
    const evictHighRatio = options.evictHighRatio ?? DEFAULT_EVICT_HIGH_RATIO
    const recoverLowRatio = options.recoverLowRatio ?? DEFAULT_RECOVER_LOW_RATIO
    if (
      !Number.isFinite(evictHighRatio)
      || !Number.isFinite(recoverLowRatio)
      || recoverLowRatio <= 0
      || evictHighRatio <= recoverLowRatio
      || evictHighRatio > 1
    ) {
      throw new RangeError(
        `Invalid memory hysteresis thresholds: recoverLowRatio=${recoverLowRatio}, evictHighRatio=${evictHighRatio}.`,
      )
    }
    if (options.memoryLimitBytes !== undefined && (!Number.isFinite(options.memoryLimitBytes) || options.memoryLimitBytes <= 0)) {
      throw new RangeError(`memoryLimitBytes must be a positive finite number, received ${options.memoryLimitBytes}.`)
    }

    this.#memoryLimitBytes = options.memoryLimitBytes
    this.#evictHighRatio = evictHighRatio
    this.#recoverLowRatio = recoverLowRatio
    this.#cgroupCurrentPath = options.cgroupCurrentPath ?? CGROUP_V2_MEMORY_CURRENT_PATH
    this.#cgroupMaxPath = options.cgroupMaxPath ?? CGROUP_V2_MEMORY_MAX_PATH
    this.#readMemoryUsageBytes = options.readMemoryUsageBytes
    this.#now = options.now ?? Date.now
    this.#lastSnapshot = this.sample()
  }

  /** Whether the hysteresis latch is currently in active eviction mode. */
  get isEvicting(): boolean {
    return this.#evicting
  }

  /** Most recent memory pressure sample without forcing a fresh syscall. */
  get lastSnapshot(): MemoryPressureSnapshot {
    return this.#lastSnapshot
  }

  /**
   * Sample current memory usage & limit (preferring Linux cgroup v2 when present),
   * advance the hysteresis eviction latch, and return a fresh {@link MemoryPressureSnapshot}.
   * @returns Current {@link MemoryPressureSnapshot}.
   */
  sample(): MemoryPressureSnapshot {
    let source: MemoryPressureSource
    let usedBytes: number
    let limitBytes: number

    if (this.#readMemoryUsageBytes !== undefined) {
      source = 'custom'
      usedBytes = Math.max(0, this.#readMemoryUsageBytes())
      limitBytes = this.#memoryLimitBytes ?? readPositiveIntFile(this.#cgroupMaxPath) ?? totalmem()
    } else {
      const cgroupCurrent = readPositiveIntFile(this.#cgroupCurrentPath)
      const cgroupMax = readPositiveIntFile(this.#cgroupMaxPath)
      if (cgroupCurrent !== null && (this.#memoryLimitBytes !== undefined || cgroupMax !== null)) {
        source = 'cgroup_v2'
        usedBytes = cgroupCurrent
        limitBytes = this.#memoryLimitBytes ?? cgroupMax ?? totalmem()
      } else {
        source = 'process_rss'
        usedBytes = process.memoryUsage().rss
        limitBytes = this.#memoryLimitBytes ?? cgroupMax ?? totalmem()
      }
    }

    const safeLimit = Math.max(1, limitBytes)
    const ratio = usedBytes / safeLimit

    if (!this.#evicting && ratio >= this.#evictHighRatio) {
      this.#evicting = true
    } else if (this.#evicting && ratio <= this.#recoverLowRatio) {
      this.#evicting = false
    }

    const snapshot: MemoryPressureSnapshot = {
      source,
      usedBytes,
      limitBytes: safeLimit,
      ratio,
      evicting: this.#evicting,
      evictHighRatio: this.#evictHighRatio,
      recoverLowRatio: this.#recoverLowRatio,
      sampledAtMs: this.#now(),
    }
    this.#lastSnapshot = snapshot
    return snapshot
  }
}
