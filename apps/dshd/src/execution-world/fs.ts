/**
 * Execution World filesystem handlers (`fs.stat`, `fs.readFile`/`fs.read`,
 * `fs.writeFile`/`fs.write`, `fs.mkdir`, `fs.readdir`/`fs.listDir`, `fs.rm`, `fs.rename`)
 * with optimistic concurrency (`FsVersion` conflict detection) and strict policy enforcement.
 *
 * @module @deepseek-ai/dsh-dshd/execution-world/fs
 */

import {
  lstat,
  mkdir,
  readdir,
  readFile,
  rename,
  rm,
  stat,
  writeFile,
} from 'node:fs/promises'
import { dirname } from 'node:path'
import {
  sha256Hex,
  type FsVersion,
  type Sha256Hex,
} from '@deepseek-ai/dsh-daemon-protocol'
import { assertPathAccess } from '../policy.ts'
import { ExecutionWorldError, type ExecutionCallContext } from './errors.ts'

/**
 * Rich filesystem version token satisfying both `@deepseek-ai/dsh-daemon-protocol`'s
 * {@link FsVersion} (`sha256Hex`, `sizeBytes`, `mtimeMs`) and concise `{ sha256, size, mtimeMs }` accessors.
 */
export interface DaemonFsVersion extends FsVersion {
  /** Alias for `sha256Hex`. */
  readonly sha256: Sha256Hex
  /** Alias for `sizeBytes`. */
  readonly size: number
}

/** Expected version input accepted for optimistic concurrency checks. */
export interface ExpectedFsVersion {
  /** Expected lowercase SHA-256 hex digest (`sha256Hex` or `sha256`). */
  readonly sha256Hex?: string
  /** Alias for `sha256Hex`. */
  readonly sha256?: string
  /** Optional expected file size in bytes. */
  readonly sizeBytes?: number
  /** Alias for `sizeBytes`. */
  readonly size?: number
  /** Optional expected modification timestamp in ms. */
  readonly mtimeMs?: number
}

/** Result of `fs.stat`. */
export interface FsStatResult {
  /** Canonical path queried. */
  readonly path: string
  /** Whether the target exists. */
  readonly exists: boolean
  /** Entry kind (`file`, `directory`, `symlink`, `other`, or `missing`). */
  readonly kind: 'file' | 'directory' | 'symlink' | 'other' | 'missing'
  /** File size in bytes when present. */
  readonly size: number
  /** Modification timestamp in ms when present. */
  readonly mtimeMs: number
  /** File mode bits when present. */
  readonly mode: number
  /** Computed {@link DaemonFsVersion} when target is a regular file. */
  readonly version?: DaemonFsVersion
}

/** Result of `fs.readFile` / `fs.read`. */
export interface FsReadResult {
  /** Canonical path read. */
  readonly path: string
  /** Text or base64-encoded file content. */
  readonly content: string
  /** Content encoding (`utf8` or `base64`). */
  readonly encoding: 'utf8' | 'base64'
  /** Current file version token. */
  readonly version: DaemonFsVersion
  /** Whether line slicing truncated the full file content. */
  readonly truncated: boolean
}

/** Result of `fs.writeFile` / `fs.write`. */
export interface FsWriteResult {
  /** Canonical path written. */
  readonly path: string
  /** Post-write {@link DaemonFsVersion}. */
  readonly version: DaemonFsVersion
  /** Bytes written. */
  readonly bytesWritten: number
}

/** Entry returned by `fs.readdir` / `fs.listDir`. */
export interface FsDirEntry {
  /** Entry base name. */
  readonly name: string
  /** Entry kind. */
  readonly kind: 'file' | 'directory' | 'symlink' | 'other'
  /** File size in bytes for regular files. */
  readonly size?: number
  /** Modification time in ms. */
  readonly mtimeMs?: number
}

/** Result of `fs.readdir` / `fs.listDir`. */
export interface FsReaddirResult {
  /** Canonical directory path. */
  readonly path: string
  /** Sorted directory entries. */
  readonly entries: readonly FsDirEntry[]
  /** Whether the listing was truncated by `limit`. */
  readonly truncated: boolean
}

/**
 * Construct a {@link DaemonFsVersion} from file content bytes and stat metadata.
 * @param bytes - Complete file content buffer.
 * @param mtimeMs - File modification timestamp in milliseconds.
 * @returns Computed {@link DaemonFsVersion}.
 */
export function buildFsVersion(bytes: Uint8Array, mtimeMs: number): DaemonFsVersion {
  const digest = sha256Hex(bytes)
  const sizeBytes = bytes.byteLength
  return {
    sha256Hex: digest,
    sha256: digest,
    sizeBytes,
    size: sizeBytes,
    mtimeMs,
  }
}

function assertVersionMatches(
  targetPath: string,
  actual: DaemonFsVersion | null,
  expected: ExpectedFsVersion,
): void {
  const expectedSha = (expected.sha256Hex ?? expected.sha256)?.toLowerCase()
  const expectedSize = expected.sizeBytes ?? expected.size
  const expectedMtime = expected.mtimeMs

  if (actual === null) {
    throw new ExecutionWorldError(
      'VERSION_CONFLICT',
      `Optimistic concurrency conflict on "${targetPath}": file does not exist.`,
      { details: { expected, actual: null } },
    )
  }

  const shaMismatch = expectedSha !== undefined && actual.sha256Hex !== expectedSha
  const sizeMismatch = expectedSize !== undefined && actual.sizeBytes !== expectedSize
  const mtimeMismatch = expectedMtime !== undefined && Math.abs(actual.mtimeMs - expectedMtime) > 1
  if (shaMismatch || sizeMismatch || mtimeMismatch) {
    throw new ExecutionWorldError(
      'VERSION_CONFLICT',
      `Optimistic concurrency conflict on "${targetPath}": file changed since last read.`,
      { details: { expected, actual } },
    )
  }
}

/**
 * Stat a file or directory under strict policy enforcement, returning {@link DaemonFsVersion} for regular files.
 * @param params - Target path parameter.
 * @param ctx - Active execution call context.
 * @returns Structured {@link FsStatResult}.
 */
export async function handleFsStat(
  params: { readonly path: string },
  ctx: ExecutionCallContext,
): Promise<FsStatResult> {
  const access = await assertPathAccess(params.path, 'read', {
    policy: ctx.policy,
    profileDir: ctx.profileDir,
    fallbackRoot: ctx.fallbackRoot,
  })
  try {
    const info = await lstat(access.realPath)
    const kind = info.isFile()
      ? 'file'
      : info.isDirectory()
        ? 'directory'
        : info.isSymbolicLink()
          ? 'symlink'
          : 'other'
    let version: DaemonFsVersion | undefined
    if (kind === 'file') {
      const content = await readFile(access.realPath)
      version = buildFsVersion(content, info.mtimeMs)
    }
    return {
      path: access.realPath,
      exists: true,
      kind,
      size: info.size,
      mtimeMs: info.mtimeMs,
      mode: info.mode,
      ...(version !== undefined ? { version } : {}),
    }
  } catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      return {
        path: access.realPath,
        exists: false,
        kind: 'missing',
        size: 0,
        mtimeMs: 0,
        mode: 0,
      }
    }
    throw error
  }
}

/**
 * Read a file under strict policy enforcement, optionally slicing by 1-indexed line offset/limit.
 * @param params - Read parameters (`path`, optional `encoding`, `offsetLine`, `limitLines`).
 * @param ctx - Active execution call context.
 * @returns File content and current {@link DaemonFsVersion}.
 */
export async function handleFsReadFile(
  params: {
    readonly path: string
    readonly encoding?: 'utf8' | 'base64'
    readonly offsetLine?: number
    readonly limitLines?: number
  },
  ctx: ExecutionCallContext,
): Promise<FsReadResult> {
  const access = await assertPathAccess(params.path, 'read', {
    policy: ctx.policy,
    profileDir: ctx.profileDir,
    fallbackRoot: ctx.fallbackRoot,
  })
  const [rawBytes, fileStat] = await Promise.all([
    readFile(access.realPath),
    stat(access.realPath),
  ])
  const version = buildFsVersion(rawBytes, fileStat.mtimeMs)
  const encoding = params.encoding ?? 'utf8'
  if (encoding === 'base64') {
    return {
      path: access.realPath,
      content: rawBytes.toString('base64'),
      encoding: 'base64',
      version,
      truncated: false,
    }
  }

  const fullText = rawBytes.toString('utf8')
  if (params.offsetLine === undefined && params.limitLines === undefined) {
    return {
      path: access.realPath,
      content: fullText,
      encoding: 'utf8',
      version,
      truncated: false,
    }
  }

  const allLines = fullText.split('\n')
  const startIdx = Math.max(0, (params.offsetLine ?? 1) - 1)
  const endIdx = params.limitLines !== undefined ? startIdx + Math.max(0, params.limitLines) : allLines.length
  const sliced = allLines.slice(startIdx, endIdx).join('\n')
  return {
    path: access.realPath,
    content: sliced,
    encoding: 'utf8',
    version,
    truncated: startIdx > 0 || endIdx < allLines.length,
  }
}

/**
 * Write a file under strict policy enforcement with optional optimistic concurrency checking
 * (`expectedVersion`) and `createParents` support.
 * @param params - Write parameters (`path`, `content`, optional `encoding`, `expectedVersion`, `createParents`).
 * @param ctx - Active execution call context.
 * @returns Post-write {@link DaemonFsVersion} and byte count.
 */
export async function handleFsWriteFile(
  params: {
    readonly path: string
    readonly content: string
    readonly encoding?: 'utf8' | 'base64'
    readonly expectedVersion?: ExpectedFsVersion
    readonly createParents?: boolean
  },
  ctx: ExecutionCallContext,
): Promise<FsWriteResult> {
  const access = await assertPathAccess(params.path, 'write', {
    policy: ctx.policy,
    profileDir: ctx.profileDir,
    fallbackRoot: ctx.fallbackRoot,
  })

  if (params.expectedVersion !== undefined) {
    let actual: DaemonFsVersion | null = null
    try {
      const [existingBytes, existingStat] = await Promise.all([
        readFile(access.realPath),
        stat(access.realPath),
      ])
      actual = buildFsVersion(existingBytes, existingStat.mtimeMs)
    } catch (error: unknown) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
    }
    assertVersionMatches(access.realPath, actual, params.expectedVersion)
  }

  if (params.createParents === true) {
    await mkdir(dirname(access.realPath), { recursive: true })
  }
  const bytes = params.encoding === 'base64'
    ? Buffer.from(params.content, 'base64')
    : Buffer.from(params.content, 'utf8')
  await writeFile(access.realPath, bytes)
  const updatedStat = await stat(access.realPath)
  const version = buildFsVersion(bytes, updatedStat.mtimeMs)
  return {
    path: access.realPath,
    version,
    bytesWritten: bytes.byteLength,
  }
}

/**
 * Create a directory under strict write policy enforcement.
 * @param params - Target directory path and optional `recursive` flag.
 * @param ctx - Active execution call context.
 * @returns Created canonical path.
 */
export async function handleFsMkdir(
  params: { readonly path: string; readonly recursive?: boolean },
  ctx: ExecutionCallContext,
): Promise<{ readonly path: string; readonly created: true }> {
  const access = await assertPathAccess(params.path, 'write', {
    policy: ctx.policy,
    profileDir: ctx.profileDir,
    fallbackRoot: ctx.fallbackRoot,
  })
  await mkdir(access.realPath, { recursive: params.recursive ?? true })
  return { path: access.realPath, created: true }
}

/**
 * List entries in a directory under strict read policy enforcement.
 * @param params - Target directory path and optional `limit`.
 * @param ctx - Active execution call context.
 * @returns Sorted directory entries and truncation flag.
 */
export async function handleFsReaddir(
  params: { readonly path: string; readonly limit?: number },
  ctx: ExecutionCallContext,
): Promise<FsReaddirResult> {
  const access = await assertPathAccess(params.path, 'read', {
    policy: ctx.policy,
    profileDir: ctx.profileDir,
    fallbackRoot: ctx.fallbackRoot,
  })
  const dirents = await readdir(access.realPath, { withFileTypes: true })
  dirents.sort((left, right) => left.name.localeCompare(right.name))
  const maxEntries = params.limit !== undefined ? Math.max(0, params.limit) : dirents.length
  const truncated = dirents.length > maxEntries
  const selected = dirents.slice(0, maxEntries)

  const entries: FsDirEntry[] = []
  for (const dirent of selected) {
    const kind = dirent.isFile()
      ? 'file'
      : dirent.isDirectory()
        ? 'directory'
        : dirent.isSymbolicLink()
          ? 'symlink'
          : 'other'
    entries.push({ name: dirent.name, kind })
  }

  return {
    path: access.realPath,
    entries,
    truncated,
  }
}

/**
 * Remove a file or directory under strict write policy enforcement.
 * @param params - Target path plus optional `recursive`, `force`, and `expectedVersion`.
 * @param ctx - Active execution call context.
 * @returns Confirmation object with removed canonical path.
 */
export async function handleFsRm(
  params: {
    readonly path: string
    readonly recursive?: boolean
    readonly force?: boolean
    readonly expectedVersion?: ExpectedFsVersion
  },
  ctx: ExecutionCallContext,
): Promise<{ readonly path: string; readonly removed: true }> {
  const access = await assertPathAccess(params.path, 'write', {
    policy: ctx.policy,
    profileDir: ctx.profileDir,
    fallbackRoot: ctx.fallbackRoot,
  })
  if (params.expectedVersion !== undefined) {
    let actual: DaemonFsVersion | null = null
    try {
      const [existingBytes, existingStat] = await Promise.all([
        readFile(access.realPath),
        stat(access.realPath),
      ])
      actual = buildFsVersion(existingBytes, existingStat.mtimeMs)
    } catch (error: unknown) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
    }
    assertVersionMatches(access.realPath, actual, params.expectedVersion)
  }
  await rm(access.realPath, {
    recursive: params.recursive ?? false,
    force: params.force ?? false,
  })
  return { path: access.realPath, removed: true }
}

/**
 * Rename or move a file/directory after enforcing write policy on BOTH source and destination paths.
 * @param params - Source `from` path and destination `to` path.
 * @param ctx - Active execution call context.
 * @returns Canonical `from` and `to` paths.
 */
export async function handleFsRename(
  params: { readonly from: string; readonly to: string },
  ctx: ExecutionCallContext,
): Promise<{ readonly from: string; readonly to: string; readonly renamed: true }> {
  const [fromAccess, toAccess] = await Promise.all([
    assertPathAccess(params.from, 'write', {
      policy: ctx.policy,
      profileDir: ctx.profileDir,
      fallbackRoot: ctx.fallbackRoot,
    }),
    assertPathAccess(params.to, 'write', {
      policy: ctx.policy,
      profileDir: ctx.profileDir,
      fallbackRoot: ctx.fallbackRoot,
    }),
  ])
  await rename(fromAccess.realPath, toAccess.realPath)
  return { from: fromAccess.realPath, to: toAccess.realPath, renamed: true }
}
