/**
 * Bounded TTL spill store (`spill.write`, `spill.read`/`spill.readChunk`, `spill.stat`,
 * `spill.delete`/`spill.release`) storing oversized tool outputs under `<profileDir>/spill/`.
 *
 * @module @deepseek-ai/dsh-dshd/execution-world/spill
 */

import { open, readdir, readFile, unlink } from 'node:fs/promises'
import { join } from 'node:path'
import { randomBytes } from 'node:crypto'
import { brandString } from '@deepseek-ai/dsh-brand'
import {
  sha256Hex,
  type MachineId,
  type Sha256Hex,
  type SpillId,
  type SpillLocator,
} from '@deepseek-ai/dsh-daemon-protocol'
import { ensureSecureDir, publishOwnedFile } from '../storage.ts'
import { ExecutionWorldError } from './errors.ts'

const DEFAULT_MAX_SPILL_BYTES = 32 * 1024 * 1024
const DEFAULT_TTL_MS = 3_600_000
const SPILL_ID_RE = /^spl_[0-9a-f]{16,32}$/u

interface SpillMetaRecord {
  readonly spillId: SpillId
  readonly byteLength: number
  readonly sha256Hex: Sha256Hex
  readonly createdAtMs: number
  readonly expiresAtMs: number
}

/** Chunk returned by `spill.read` / `spill.readChunk`. */
export interface SpillReadResult {
  /** Target spill identifier. */
  readonly spillId: SpillId
  /** Requested starting byte offset. */
  readonly byteOffset: number
  /** UTF-8 or base64 encoded payload slice. */
  readonly data: string
  /** Encoding used (`utf8` or `base64`). */
  readonly encoding: 'utf8' | 'base64'
  /** Bytes returned in this chunk. */
  readonly bytesRead: number
  /** Total byte length of the spill file. */
  readonly totalBytes: number
  /** Whether the end of the spill file was reached. */
  readonly eof: boolean
}

/** Manages size-bounded, TTL-expiring spill files under `<profileDir>/spill/`. */
export class SpillStore {
  readonly #spillDir: string
  readonly #machineId: MachineId
  readonly #maxSpillBytes: number
  readonly #defaultTtlMs: number

  /**
   * Create a new {@link SpillStore}.
   * @param spillDir - Directory path (`<profileDir>/spill`).
   * @param machineId - Hosting daemon {@link MachineId}.
   * @param options - Optional max single spill size and default TTL.
   */
  constructor(
    spillDir: string,
    machineId: MachineId,
    options: { readonly maxSpillBytes?: number; readonly defaultTtlMs?: number } = {},
  ) {
    this.#spillDir = spillDir
    this.#machineId = machineId
    this.#maxSpillBytes = Math.max(4096, options.maxSpillBytes ?? DEFAULT_MAX_SPILL_BYTES)
    this.#defaultTtlMs = Math.max(1_000, options.defaultTtlMs ?? DEFAULT_TTL_MS)
  }

  /**
   * Persist a bounded output payload to disk and return its {@link SpillLocator}.
   * @param params - Content string/base64 and optional `ttlMs`.
   * @returns Durable {@link SpillLocator}.
   */
  async write(params: {
    readonly data: string
    readonly encoding?: 'utf8' | 'base64'
    readonly ttlMs?: number
  }): Promise<SpillLocator> {
    const bytes = params.encoding === 'base64'
      ? Buffer.from(params.data, 'base64')
      : Buffer.from(params.data, 'utf8')
    if (bytes.byteLength > this.#maxSpillBytes) {
      throw new ExecutionWorldError(
        'POLICY_DENIED',
        `Spill payload (${bytes.byteLength} bytes) exceeds limit (${this.#maxSpillBytes} bytes).`,
      )
    }

    await ensureSecureDir(this.#spillDir, 0o700)
    const spillId = brandString<SpillId>(`spl_${randomBytes(10).toString('hex')}`)
    const nowMs = Date.now()
    const ttlMs = Math.max(1_000, params.ttlMs ?? this.#defaultTtlMs)
    const expiresAtMs = nowMs + ttlMs
    const digest = sha256Hex(bytes)

    const meta: SpillMetaRecord = {
      spillId,
      byteLength: bytes.byteLength,
      sha256Hex: digest,
      createdAtMs: nowMs,
      expiresAtMs,
    }
    await publishOwnedFile(this.#dataPath(spillId), bytes, 0o600)
    await publishOwnedFile(this.#metaPath(spillId), `${JSON.stringify(meta)}\n`, 0o600)

    return {
      machineId: this.#machineId,
      spillId,
      byteLength: bytes.byteLength,
      sha256Hex: digest,
      expiresAtMs,
    }
  }

  /**
   * Read metadata for an existing spill entry.
   * @param spillId - Spill identifier.
   * @returns {@link SpillLocator} if present and unexpired.
   */
  async stat(spillId: string): Promise<SpillLocator> {
    const meta = await this.#loadMeta(spillId)
    if (Date.now() >= meta.expiresAtMs) {
      await this.delete(spillId)
      throw new ExecutionWorldError('NOT_FOUND', `Spill "${spillId}" has expired.`)
    }
    return {
      machineId: this.#machineId,
      spillId: meta.spillId,
      byteLength: meta.byteLength,
      sha256Hex: meta.sha256Hex,
      expiresAtMs: meta.expiresAtMs,
    }
  }

  /**
   * Read a byte slice from a stored spill file.
   * @param params - `spillId`, optional `byteOffset`, `maxBytes`, and `encoding`.
   * @returns Decoded {@link SpillReadResult}.
   */
  async read(params: {
    readonly spillId: string
    readonly byteOffset?: number
    readonly maxBytes?: number
    readonly encoding?: 'utf8' | 'base64'
  }): Promise<SpillReadResult> {
    const meta = await this.#loadMeta(params.spillId)
    if (Date.now() >= meta.expiresAtMs) {
      await this.delete(params.spillId)
      throw new ExecutionWorldError('NOT_FOUND', `Spill "${params.spillId}" has expired.`)
    }
    const byteOffset = Math.max(0, params.byteOffset ?? 0)
    const maxBytes = Math.max(1, Math.min(params.maxBytes ?? 262_144, this.#maxSpillBytes))
    const remaining = Math.max(0, meta.byteLength - byteOffset)
    const toRead = Math.min(remaining, maxBytes)
    const encoding = params.encoding ?? 'utf8'

    if (toRead === 0) {
      return {
        spillId: meta.spillId,
        byteOffset,
        data: '',
        encoding,
        bytesRead: 0,
        totalBytes: meta.byteLength,
        eof: true,
      }
    }

    const handle = await open(this.#dataPath(meta.spillId), 'r')
    try {
      const buf = Buffer.allocUnsafe(toRead)
      const { bytesRead } = await handle.read(buf, 0, toRead, byteOffset)
      const slice = buf.subarray(0, bytesRead)
      return {
        spillId: meta.spillId,
        byteOffset,
        data: encoding === 'base64' ? slice.toString('base64') : slice.toString('utf8'),
        encoding,
        bytesRead,
        totalBytes: meta.byteLength,
        eof: byteOffset + bytesRead >= meta.byteLength,
      }
    } finally {
      await handle.close()
    }
  }

  /**
   * Delete a spill entry and its metadata immediately.
   * @param spillId - Spill identifier to remove.
   * @returns Confirmation object.
   */
  async delete(spillId: string): Promise<{ readonly spillId: string; readonly deleted: true }> {
    this.#assertValidId(spillId)
    await unlink(this.#dataPath(spillId)).catch(() => undefined)
    await unlink(this.#metaPath(spillId)).catch(() => undefined)
    return { spillId, deleted: true }
  }

  /**
   * Sweep expired spill files whose TTL has elapsed.
   * @param nowMs - Optional reference timestamp in Unix ms.
   * @returns Number of expired spill entries removed.
   */
  async pruneExpired(nowMs: number = Date.now()): Promise<number> {
    let entries: string[]
    try {
      entries = await readdir(this.#spillDir)
    } catch (error: unknown) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return 0
      throw error
    }
    let removed = 0
    for (const file of entries) {
      if (!file.endsWith('.meta.json')) continue
      const spillId = file.slice(0, -'.meta.json'.length)
      if (!SPILL_ID_RE.test(spillId)) continue
      try {
        const meta = await this.#loadMeta(spillId)
        if (nowMs >= meta.expiresAtMs) {
          await this.delete(spillId)
          removed += 1
        }
      } catch (_err) {
        await this.delete(spillId).catch(() => undefined)
        removed += 1
      }
    }
    return removed
  }

  #assertValidId(spillId: string): void {
    if (!SPILL_ID_RE.test(spillId)) {
      throw new ExecutionWorldError('POLICY_DENIED', `Invalid spillId "${spillId}".`)
    }
  }

  #dataPath(spillId: string): string {
    return join(this.#spillDir, `${spillId}.bin`)
  }

  #metaPath(spillId: string): string {
    return join(this.#spillDir, `${spillId}.meta.json`)
  }

  async #loadMeta(spillId: string): Promise<SpillMetaRecord> {
    this.#assertValidId(spillId)
    try {
      const raw = await readFile(this.#metaPath(spillId), 'utf8')
      return JSON.parse(raw) as SpillMetaRecord
    } catch (error: unknown) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
        throw new ExecutionWorldError('NOT_FOUND', `Spill "${spillId}" not found.`)
      }
      throw error
    }
  }
}
