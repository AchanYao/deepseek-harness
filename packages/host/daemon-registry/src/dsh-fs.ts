/**
 * Core Seam #2 (`ctx.dshFs`): Hub-authoritative `dshfs://` filesystem governance and remote proxy.
 *
 * Enforces physical isolation across RW `dshfs://fs/...`, RO `dshfs://ro/...`, and session-scoped
 * `dshfs://run/...` roots, blocks writes to read-only or protected metadata paths (`dshfs://ro/*`,
 * `<run>/<session>/view/*`, `_SCHEMA.md`, `*.error.json`, `*.conflict.md`), prevents path traversal
 * and symlink root escapes, runs synchronous subpath validators before atomic commits, and handles
 * authenticated `dshfs.*` remote requests from paired `dshd` daemons with zero validation bypass.
 *
 * @module @deepseek-ai/dsh-daemon-registry/dsh-fs
 */

import { randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, realpathSync } from 'node:fs'
import { readdir, readFile, rename, stat, unlink, writeFile } from 'node:fs/promises'
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { homedir } from 'node:os'
import { Service, type Context } from '@deepseek-ai/cordis'
import {
  parseDshFsUri,
  type CoreDisposer,
  type CoreDshFsService,
  type DshFsArea,
  type DshFsSubpathRegistration,
  type DshFsValidationOutcome,
  type MachineId,
  type RemoteDshFsEntry,
  type RemoteDshFsRequest,
  type RemoteDshFsResponse,
  type WritableDshFsUri,
} from '@deepseek-ai/dsh-daemon-protocol'

/** Alias matching the Hub `DshFsService` seam contract. */
export type DshFsService = CoreDshFsService

/** Configuration options for {@link DshFsHostService} physical Hub roots. */
export interface DshFsConfig {
  /** Base DSH home directory used when explicit per-area roots are omitted (defaults to `$DSH_HOME` or `~/.dsh`). */
  readonly dshHome?: string
  /** Explicit physical root for writable global `dshfs://fs/...` files. */
  readonly fsRoot?: string
  /** Explicit physical root for read-only projections `dshfs://ro/...`. */
  readonly roRoot?: string
  /** Explicit physical root for session-scoped `dshfs://run/...` files. */
  readonly runRoot?: string
}

/** Resolved physical root directories owned by {@link DshFsHostService}. */
export interface ResolvedDshFsRoots {
  /** Canonical root for `dshfs://fs/...`. */
  readonly fsRoot: string
  /** Canonical root for `dshfs://ro/...`. */
  readonly roRoot: string
  /** Canonical root for `dshfs://run/...`. */
  readonly runRoot: string
}

const PROTECTED_WRITE_FILENAMES = new Set(['_SCHEMA.md'])

function defaultDshHome(configured?: string): string {
  if (configured !== undefined && configured.trim().length > 0) return resolve(configured)
  const envHome = process.env['DSH_HOME']
  if (envHome !== undefined && envHome.trim().length > 0) return resolve(envHome)
  return join(homedir(), '.dsh')
}

function isProtectedWritePath(relativePath: string): boolean {
  const leaf = basename(relativePath)
  if (PROTECTED_WRITE_FILENAMES.has(leaf)) return true
  if (leaf.endsWith('.error.json') || leaf.endsWith('.conflict.md')) return true
  return false
}

function isReadOnlyRunViewPath(area: DshFsArea, relativePath: string): boolean {
  if (area !== 'run') return false
  const segments = relativePath.split('/').filter(seg => seg.length > 0)
  return segments.length >= 2 && segments[1] === 'view'
}

function isWithinRoot(canonicalRoot: string, candidatePath: string): boolean {
  const rel = relative(canonicalRoot, candidatePath)
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel))
}

function resolveExistingAncestorRealpath(targetPath: string): string {
  let cursor = targetPath
  while (!existsSync(cursor)) {
    const parent = dirname(cursor)
    if (parent === cursor) break
    cursor = parent
  }
  return existsSync(cursor) ? realpathSync(cursor) : cursor
}

function matchesSubpath(relativePath: string, registeredSubpath: string): boolean {
  const normalizedSubpath = registeredSubpath.replace(/^\/+|\/+$/gu, '')
  if (normalizedSubpath.length === 0) return true
  return relativePath === normalizedSubpath || relativePath.startsWith(`${normalizedSubpath}/`)
}

/**
 * Core `ctx.dshFs` implementation enforcing area isolation, read-only guards,
 * subpath contract validation, revision CAS, and remote `dshfs://` proxy execution.
 */
export class DshFsHostService implements CoreDshFsService {
  /** Physical area root paths governed by this service. */
  readonly roots: ResolvedDshFsRoots
  private readonly registrations = new Set<DshFsSubpathRegistration>()
  private readonly revisions = new Map<string, number>()

  /**
   * Create a standalone {@link DshFsHostService} backed by Hub-local roots.
   * @param config - Optional explicit DSH-FS roots or DSH home directory.
   */
  constructor(config: DshFsConfig = {}) {
    const home = defaultDshHome(config.dshHome)
    this.roots = {
      fsRoot: resolve(config.fsRoot ?? join(home, 'fs')),
      roRoot: resolve(config.roRoot ?? join(home, 'ro')),
      runRoot: resolve(config.runRoot ?? join(home, 'run')),
    }
  }

  private rootForArea(area: DshFsArea): string {
    if (area === 'fs') return this.roots.fsRoot
    if (area === 'ro') return this.roots.roRoot
    return this.roots.runRoot
  }

  private resolveContainedPath(area: DshFsArea, relativePath: string): { readonly ok: true; readonly fullPath: string } | {
    readonly ok: false
    readonly message: string
  } {
    const areaRoot = this.rootForArea(area)
    const canonicalRoot = existsSync(areaRoot) ? realpathSync(areaRoot) : areaRoot
    const joined = resolve(canonicalRoot, relativePath)
    if (!isWithinRoot(canonicalRoot, joined)) {
      return { ok: false, message: `Resolved path escapes DSH-FS area "${area}".` }
    }
    const ancestorReal = resolveExistingAncestorRealpath(joined)
    if (existsSync(areaRoot) && !isWithinRoot(canonicalRoot, ancestorReal)) {
      return { ok: false, message: `Symlink target escapes DSH-FS area "${area}".` }
    }
    return { ok: true, fullPath: joined }
  }

  /**
   * Register a governed DSH-FS subpath handler.
   * @param registration - Area, relative subpath prefix, optional write validator and commit hook.
   * @returns Synchronous disposer removing the registration.
   */
  registerSubpath(registration: DshFsSubpathRegistration): CoreDisposer {
    this.registrations.add(registration)
    return () => {
      this.registrations.delete(registration)
    }
  }

  /**
   * Synchronously validate a proposed write against area immutability, protected filenames,
   * path containment, revision CAS, and any registered subpath validators.
   * @param uri - Candidate `dshfs://` URI (runtime guards still reject `dshfs://ro/...`).
   * @param content - Proposed UTF-8 file content.
   * @param expectedRev - Optional optimistic-concurrency revision expected by the caller.
   * @returns Synchronous {@link DshFsValidationOutcome}.
   */
  validateWrite(uri: string, content: string, expectedRev?: number): DshFsValidationOutcome {
    const parsed = parseDshFsUri(uri)
    if (!parsed.ok) {
      return { ok: false, code: 'DSH_FS_FORBIDDEN', message: parsed.message }
    }
    if (!parsed.writable || parsed.area === 'ro' || isReadOnlyRunViewPath(parsed.area, parsed.relativePath)) {
      return {
        ok: false,
        code: 'DSH_FS_FORBIDDEN',
        message: `Refused write to read-only DSH-FS URI "${parsed.normalizedUri}".`,
      }
    }
    if (isProtectedWritePath(parsed.relativePath)) {
      return {
        ok: false,
        code: 'DSH_FS_FORBIDDEN',
        message: `Refused write to protected DSH-FS metadata file "${parsed.normalizedUri}".`,
      }
    }
    const contained = this.resolveContainedPath(parsed.area, parsed.relativePath)
    if (!contained.ok) {
      return { ok: false, code: 'DSH_FS_FORBIDDEN', message: contained.message }
    }
    if (expectedRev !== undefined) {
      const currentRev = this.revisions.get(parsed.normalizedUri) ?? 0
      if (currentRev !== expectedRev) {
        return {
          ok: false,
          code: 'DSH_FS_CONFLICT',
          message: `Revision mismatch for "${parsed.normalizedUri}": expected ${String(expectedRev)}, latest ${String(currentRev)}.`,
          latestRev: currentRev,
        }
      }
    }

    const writableUri = parsed.normalizedUri as WritableDshFsUri
    for (const registration of this.registrations) {
      if (registration.area !== parsed.area) continue
      if (!matchesSubpath(parsed.relativePath, registration.subpath)) continue
      if (registration.validateWrite !== undefined) {
        const outcome = registration.validateWrite(writableUri, content, expectedRev)
        if (!outcome.ok) return outcome
      }
    }
    return { ok: true }
  }

  /**
   * Atomically validate and commit a write to a Hub-local writable DSH-FS root.
   * @param uri - Target writable `dshfs://fs/...` or `dshfs://run/...` URI.
   * @param content - UTF-8 content to persist atomically.
   * @param expectedRev - Optional optimistic-concurrency revision.
   * @returns Committed monotonic revision number.
   * @throws Error containing a single-line `DSH_FS_ERROR <json>` envelope when validation fails.
   */
  async commitWrite(
    uri: string,
    content: string,
    expectedRev?: number,
  ): Promise<{ readonly committedRev: number }> {
    const parsed = parseDshFsUri(uri)
    if (!parsed.ok) {
      throw new Error(`DSH_FS_ERROR ${JSON.stringify({ code: 'DSH_FS_INVALID_URI', message: parsed.message })}`)
    }
    if (!parsed.writable || parsed.area === 'ro' || isReadOnlyRunViewPath(parsed.area, parsed.relativePath)) {
      throw new Error(
        `DSH_FS_ERROR ${JSON.stringify({ code: 'DSH_FS_READ_ONLY', message: `Cannot write to read-only URI "${parsed.normalizedUri}".` })}`,
      )
    }
    const validation = this.validateWrite(parsed.normalizedUri, content, expectedRev)
    if (!validation.ok) {
      throw new Error(`DSH_FS_ERROR ${JSON.stringify(validation)}`)
    }
    const contained = this.resolveContainedPath(parsed.area, parsed.relativePath)
    if (!contained.ok) {
      throw new Error(`DSH_FS_ERROR ${JSON.stringify({ code: 'DSH_FS_FORBIDDEN', message: contained.message })}`)
    }

    const areaRoot = this.rootForArea(parsed.area)
    mkdirSync(areaRoot, { recursive: true })
    mkdirSync(dirname(contained.fullPath), { recursive: true })

    // Re-verify canonical containment after parent creation.
    const postCreateCheck = this.resolveContainedPath(parsed.area, parsed.relativePath)
    if (!postCreateCheck.ok) {
      throw new Error(`DSH_FS_ERROR ${JSON.stringify({ code: 'DSH_FS_FORBIDDEN', message: postCreateCheck.message })}`)
    }

    const tmpPath = `${postCreateCheck.fullPath}.${randomBytes(8).toString('hex')}.tmp`
    try {
      await writeFile(tmpPath, content, 'utf8')
      await rename(tmpPath, postCreateCheck.fullPath)
    } catch (error) {
      await unlink(tmpPath).catch(() => undefined)
      throw error
    }

    const committedRev = (this.revisions.get(parsed.normalizedUri) ?? 0) + 1
    this.revisions.set(parsed.normalizedUri, committedRev)

    const writableUri = parsed.normalizedUri as WritableDshFsUri
    for (const registration of this.registrations) {
      if (registration.area !== parsed.area) continue
      if (!matchesSubpath(parsed.relativePath, registration.subpath)) continue
      registration.onCommit?.(writableUri, committedRev)
    }
    return { committedRev }
  }

  /**
   * Read UTF-8 text from an authorized `dshfs://` URI on Hub.
   * @param uri - Target `dshfs://` URI.
   * @param options - Optional 1-indexed line offset and line limit.
   * @returns File contents and optional tracked revision.
   */
  async read(
    uri: string,
    options: { readonly offset?: number; readonly limit?: number } = {},
  ): Promise<{ readonly content: string; readonly rev?: number }> {
    const parsed = parseDshFsUri(uri)
    if (!parsed.ok) {
      throw new Error(`DSH_FS_ERROR ${JSON.stringify({ code: 'DSH_FS_INVALID_URI', message: parsed.message })}`)
    }
    const contained = this.resolveContainedPath(parsed.area, parsed.relativePath)
    if (!contained.ok) {
      throw new Error(`DSH_FS_ERROR ${JSON.stringify({ code: 'DSH_FS_FORBIDDEN', message: contained.message })}`)
    }
    const raw = await readFile(contained.fullPath, 'utf8')
    const rev = this.revisions.get(parsed.normalizedUri)
    if (options.offset === undefined && options.limit === undefined) {
      return rev !== undefined ? { content: raw, rev } : { content: raw }
    }
    const lines = raw.split('\n')
    const startIdx = Math.max(0, (options.offset ?? 1) - 1)
    const endIdx = options.limit !== undefined ? startIdx + Math.max(0, options.limit) : lines.length
    const sliced = lines.slice(startIdx, endIdx).join('\n')
    return rev !== undefined ? { content: sliced, rev } : { content: sliced }
  }

  /**
   * List direct entries of a directory inside a `dshfs://` area.
   * @param uri - Target `dshfs://` directory URI.
   * @returns Sorted directory entries.
   */
  async list(uri: string): Promise<readonly RemoteDshFsEntry[]> {
    const parsed = parseDshFsUri(uri)
    if (!parsed.ok) {
      throw new Error(`DSH_FS_ERROR ${JSON.stringify({ code: 'DSH_FS_INVALID_URI', message: parsed.message })}`)
    }
    const contained = this.resolveContainedPath(parsed.area, parsed.relativePath)
    if (!contained.ok) {
      throw new Error(`DSH_FS_ERROR ${JSON.stringify({ code: 'DSH_FS_FORBIDDEN', message: contained.message })}`)
    }
    const dirents = await readdir(contained.fullPath, { withFileTypes: true })
    const entries: RemoteDshFsEntry[] = []
    for (const dirent of dirents) {
      if (dirent.isDirectory()) {
        entries.push({ name: dirent.name, kind: 'directory' })
      } else if (dirent.isFile()) {
        const entryStat = await stat(join(contained.fullPath, dirent.name))
        entries.push({ name: dirent.name, kind: 'file', sizeBytes: entryStat.size })
      }
    }
    return entries.sort((left, right) => left.name.localeCompare(right.name))
  }

  /**
   * Handle an authenticated `dshfs.*` remote request originating from a paired `dshd` node.
   * Enforces session isolation for `dshfs://run/*` and full read-only/validation guards.
   * @param _machineId - Authenticated source machine identifier.
   * @param sessionId - Authorized session identifier scoping `dshfs://run/<sessionId>/...`.
   * @param request - Remote DSH-FS request payload.
   * @returns Discriminated {@link RemoteDshFsResponse} without throwing raw filesystem errors.
   */
  async handleRemoteRequest(
    _machineId: MachineId,
    sessionId: string,
    request: RemoteDshFsRequest,
  ): Promise<RemoteDshFsResponse> {
    const parsed = parseDshFsUri(request.uri)
    if (!parsed.ok) {
      return { ok: false, code: 'DSH_FS_INVALID_URI', message: parsed.message }
    }
    if (parsed.area === 'run') {
      const normalizedSession = sessionId.trim()
      const inSessionScope = normalizedSession.length > 0
        && (parsed.relativePath === normalizedSession || parsed.relativePath.startsWith(`${normalizedSession}/`))
      if (!inSessionScope) {
        return {
          ok: false,
          code: 'DSH_FS_FORBIDDEN',
          message: `Remote session "${sessionId}" cannot access "${parsed.normalizedUri}".`,
        }
      }
    }

    const contained = this.resolveContainedPath(parsed.area, parsed.relativePath)
    if (!contained.ok) {
      return { ok: false, code: 'DSH_FS_FORBIDDEN', message: contained.message }
    }

    if (request.method === 'dshfs.write') {
      if (!parsed.writable || parsed.area === 'ro' || isReadOnlyRunViewPath(parsed.area, parsed.relativePath)) {
        return {
          ok: false,
          code: 'DSH_FS_READ_ONLY',
          message: `Refused remote write to read-only DSH-FS URI "${parsed.normalizedUri}".`,
        }
      }
      const outcome = this.validateWrite(parsed.normalizedUri, request.content, request.expectedRev)
      if (!outcome.ok) {
        return {
          ok: false,
          code: outcome.code,
          message: outcome.message,
          ...(outcome.allowed !== undefined ? { allowed: outcome.allowed } : {}),
          ...(outcome.latestRev !== undefined ? { latestRev: outcome.latestRev } : {}),
        }
      }
      try {
        const committed = await this.commitWrite(parsed.normalizedUri, request.content, request.expectedRev)
        return {
          ok: true,
          method: 'dshfs.write',
          uri: parsed.normalizedUri as WritableDshFsUri,
          committedRev: committed.committedRev,
        }
      } catch (error) {
        return {
          ok: false,
          code: 'DSH_FS_VALIDATION_FAILED',
          message: error instanceof Error ? error.message : String(error),
        }
      }
    }

    if (request.method === 'dshfs.stat') {
      try {
        const info = await stat(contained.fullPath)
        const rev = this.revisions.get(parsed.normalizedUri)
        const writable = parsed.writable
          && !isReadOnlyRunViewPath(parsed.area, parsed.relativePath)
          && !isProtectedWritePath(parsed.relativePath)
        return {
          ok: true,
          method: 'dshfs.stat',
          exists: true,
          kind: info.isDirectory() ? 'directory' : 'file',
          ...(info.isFile() ? { sizeBytes: info.size } : {}),
          ...(rev !== undefined ? { rev } : {}),
          writable,
        }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
          return {
            ok: true,
            method: 'dshfs.stat',
            exists: false,
            writable: parsed.writable
              && !isReadOnlyRunViewPath(parsed.area, parsed.relativePath)
              && !isProtectedWritePath(parsed.relativePath),
          }
        }
        return {
          ok: false,
          code: 'DSH_FS_FORBIDDEN',
          message: error instanceof Error ? error.message : String(error),
        }
      }
    }

    if (request.method === 'dshfs.list') {
      try {
        const entries = await this.list(parsed.normalizedUri)
        return { ok: true, method: 'dshfs.list', entries }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
          return { ok: false, code: 'DSH_FS_NOT_FOUND', message: `Directory not found: "${parsed.normalizedUri}".` }
        }
        return {
          ok: false,
          code: 'DSH_FS_FORBIDDEN',
          message: error instanceof Error ? error.message : String(error),
        }
      }
    }

    // request.method === 'dshfs.read'
    try {
      const result = await this.read(parsed.normalizedUri, {
        ...(request.offset !== undefined ? { offset: request.offset } : {}),
        ...(request.limit !== undefined ? { limit: request.limit } : {}),
      })
      return {
        ok: true,
        method: 'dshfs.read',
        content: result.content,
        ...(result.rev !== undefined ? { rev: result.rev } : {}),
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
        return { ok: false, code: 'DSH_FS_NOT_FOUND', message: `File not found: "${parsed.normalizedUri}".` }
      }
      return {
        ok: false,
        code: 'DSH_FS_FORBIDDEN',
        message: error instanceof Error ? error.message : String(error),
      }
    }
  }
}

/** Cordis service wrapper installing {@link DshFsHostService} as `ctx.dshFs`. */
export class CordisDshFsService extends Service implements CoreDshFsService {
  private readonly inner: DshFsHostService

  /**
   * Create and register `ctx.dshFs` on a Cordis context.
   * @param ctx - Cordis context owning the service lifecycle.
   * @param config - Optional physical root overrides.
   */
  constructor(ctx: Context, config: DshFsConfig = {}) {
    super(ctx, 'dshFs')
    this.inner = new DshFsHostService(config)
  }

  /** Resolved physical DSH-FS area roots owned by Cloud Hub. */
  get roots(): ResolvedDshFsRoots {
    return this.inner.roots
  }

  /**
   * Access the underlying standalone {@link DshFsHostService} instance.
   * @returns Underlying DSH-FS host implementation.
   */
  get host(): DshFsHostService {
    return this.inner
  }

  registerSubpath(registration: DshFsSubpathRegistration): CoreDisposer {
    return this.inner.registerSubpath(registration)
  }

  validateWrite(uri: WritableDshFsUri, content: string, expectedRev?: number): DshFsValidationOutcome {
    return this.inner.validateWrite(uri, content, expectedRev)
  }

  commitWrite(uri: WritableDshFsUri, content: string, expectedRev?: number): Promise<{ readonly committedRev: number }> {
    return this.inner.commitWrite(uri, content, expectedRev)
  }

  handleRemoteRequest(
    machineId: MachineId,
    sessionId: string,
    request: RemoteDshFsRequest,
  ): Promise<RemoteDshFsResponse> {
    return this.inner.handleRemoteRequest(machineId, sessionId, request)
  }

  /**
   * Read UTF-8 text from an authorized `dshfs://` URI on Hub.
   * @param uri - Target `dshfs://` URI.
   * @param options - Optional 1-indexed line offset and line limit.
   * @returns File contents and optional tracked revision.
   */
  read(
    uri: string,
    options?: { readonly offset?: number; readonly limit?: number },
  ): Promise<{ readonly content: string; readonly rev?: number }> {
    return this.inner.read(uri, options)
  }

  /**
   * List direct entries of a directory inside a `dshfs://` area.
   * @param uri - Target `dshfs://` directory URI.
   * @returns Sorted directory entries.
   */
  list(uri: string): Promise<readonly RemoteDshFsEntry[]> {
    return this.inner.list(uri)
  }
}
