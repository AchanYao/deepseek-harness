/**
 * Caller identity, workspace authorization, mounted-directory checks,
 * cross-workspace native approval, and visible lineage projection.
 *
 * @module @deepseek-ai/dsh-tool-session-query/workspace-access
 */

import { realpath } from 'node:fs/promises'
import { isAbsolute } from 'node:path'
import type { Context } from '@deepseek-ai/cordis'
import { brandString } from '@deepseek-ai/dsh-brand'
import { HarnessError, type ToolCallId } from '@deepseek-ai/dsh-llm'
import type {
  Session,
  SessionHeader,
  SessionId as SessionIdValue,
} from '@deepseek-ai/dsh-session'
import type { Agent, TurnBoundaryProjection } from '@deepseek-ai/dsh-agent'
import type {
  SessionLineageNode,
  SessionRecord,
} from '@deepseek-ai/dsh-session-query'
import type { ToolRunContext } from '@deepseek-ai/dsh-tools'
import type {} from '@deepseek-ai/dsh-sandbox-policy'
import type {} from '@deepseek-ai/dsh-user-approval'
import type {} from '@deepseek-ai/dsh-workspace'
import {
  type AuthorizedDescendant,
  type CompleteTitleMap,
  type TitleView,
  titleText,
  visitDescendants,
} from './lineage-view.ts'
import { crossWorkspaceApprovalCopy, type CrossWorkspaceQueryToolName } from './locales.ts'
import { serviceBoundary } from './service-boundary.ts'

/** Runtime lookup bridge registered by workspace-manager (`session_projects`). */
const WORKSPACE_PROJECTS_LOOKUP_KEY = Symbol.for('dsh-plugins.workspace-projects.v1')

interface Caller {
  readonly agent: Agent
  readonly session: Session
  readonly id: SessionIdValue
  readonly header: SessionHeader
  /** The caller's own-session boundary fold (the `turnBoundary` projection). */
  readonly boundary: TurnBoundaryProjection
}

interface SessionGrantBucket {
  /** Normalized external workspace roots approved for the rest of this caller session. */
  readonly workspaces: Set<string>
  /** Specific workspace-less session IDs approved for the rest of this caller session. */
  readonly sessions: Set<SessionIdValue>
  /** In-flight approval promises keyed by grantKey to coalesce parallel prompts. */
  readonly pending: Map<string, Promise<void>>
}

/** Per-plugin runtime store of session-scoped cross-workspace approvals. */
export class ExternalSessionGrants {
  private readonly bySession = new WeakMap<Session, SessionGrantBucket>()

  private bucketOf(session: Session): SessionGrantBucket {
    let bucket = this.bySession.get(session)
    if (bucket === undefined) {
      bucket = {
        workspaces: new Set(),
        sessions: new Set(),
        pending: new Map(),
      }
      this.bySession.set(session, bucket)
    }
    return bucket
  }

  hasAnyWorkspace(session: Session): boolean {
    const bucket = this.bySession.get(session)
    return bucket !== undefined && bucket.workspaces.size > 0
  }

  has(
    session: Session,
    targetId: SessionIdValue,
    targetCwd: string | undefined,
    targetRealCwd?: string,
  ): boolean {
    const bucket = this.bySession.get(session)
    if (bucket === undefined) return false
    if (targetCwd === undefined) return bucket.sessions.has(targetId)
    for (const root of bucket.workspaces) {
      if (isWithinWorkspaceRoot(root, targetCwd)) return true
      if (targetRealCwd !== undefined && isWithinWorkspaceRoot(root, targetRealCwd)) return true
    }
    return false
  }

  record(
    session: Session,
    targetId: SessionIdValue,
    targetCwd: string | undefined,
    targetRealCwd?: string,
  ): void {
    const bucket = this.bucketOf(session)
    if (targetCwd === undefined) {
      bucket.sessions.add(targetId)
      return
    }
    bucket.workspaces.add(normalizeWorkspacePath(targetCwd))
    if (targetRealCwd !== undefined) {
      bucket.workspaces.add(normalizeWorkspacePath(targetRealCwd))
    }
  }

  workspacesOf(session: Session): readonly string[] {
    const bucket = this.bySession.get(session)
    return bucket === undefined ? [] : [...bucket.workspaces]
  }

  sessionsOf(session: Session): ReadonlySet<SessionIdValue> {
    const bucket = this.bySession.get(session)
    return bucket === undefined ? new Set() : new Set(bucket.sessions)
  }

  async withApprovalLock<T>(
    session: Session,
    grantKey: string,
    signal: AbortSignal,
    run: () => Promise<T>,
  ): Promise<T> {
    const bucket = this.bucketOf(session)
    while (true) {
      const inflight = bucket.pending.get(grantKey)
      if (inflight === undefined) break
      await waitForSettlement(inflight, signal)
      signal.throwIfAborted()
    }
    signal.throwIfAborted()
    const done = Promise.withResolvers<void>()
    bucket.pending.set(grantKey, done.promise)
    try {
      return await run()
    } finally {
      if (bucket.pending.get(grantKey) === done.promise) {
        bucket.pending.delete(grantKey)
      }
      done.resolve()
    }
  }
}

/** Authorization scope produced for one target-session tool invocation. */
export interface AuthorizedTarget {
  readonly targetId: SessionIdValue
  readonly targetCwd: string | undefined
  readonly allowTargetWithoutCwd: boolean
  /** Exact normalized workspace paths allowed for lineage nodes (caller primary + target workspace). */
  readonly exactRoots: readonly string[]
  /** Prefix-matched normalized directory roots (mounted `session_projects` + session-approved workspaces). */
  readonly prefixRoots: readonly string[]
  /** Specific workspace-less session IDs allowed for lineage nodes. */
  readonly lineageSessionIds: ReadonlySet<SessionIdValue>
}

interface DescendantProjectionFrame {
  readonly node: SessionLineageNode
  readonly target: Array<AuthorizedDescendant | null>
  readonly next: DescendantProjectionFrame | undefined
}

function waitForSettlement(promise: Promise<void>, signal: AbortSignal): Promise<void> {
  signal.throwIfAborted()
  return new Promise<void>((resolve) => {
    const onAbort = (): void => {
      signal.removeEventListener('abort', onAbort)
      resolve()
    }
    signal.addEventListener('abort', onAbort, { once: true })
    void promise.finally(() => {
      signal.removeEventListener('abort', onAbort)
      resolve()
    })
  })
}

function isValidAbsoluteDir(value: unknown): value is string {
  return typeof value === 'string'
    && value.length > 0
    && !value.includes('\0')
    && isAbsolute(value)
}

function normalizeWorkspacePath(raw: string): string {
  const normalized = raw.replaceAll('\\', '/').replace(/\/+/g, '/')
  if (normalized === '/') return '/'
  const stripped = normalized.replace(/\/+$/, '')
  if (/^[A-Za-z]:(?:\/|$)/.test(stripped)) {
    const drive = stripped[0]
    if (drive !== undefined) return `${drive.toLowerCase()}${stripped.slice(1)}`
  }
  return stripped
}

function sameWorkspacePath(left: string, right: string): boolean {
  return normalizeWorkspacePath(left) === normalizeWorkspacePath(right)
}

function isWithinWorkspaceRoot(root: string, target: string): boolean {
  const normRoot = normalizeWorkspacePath(root)
  const normTarget = normalizeWorkspacePath(target)
  if (normTarget === normRoot) return true
  if (normRoot === '/') return normTarget.startsWith('/')
  return normTarget.startsWith(`${normRoot}/`)
}

function isGitMetadataDir(dirPath: string): boolean {
  const normalized = normalizeWorkspacePath(dirPath)
  return normalized === '/.git' || normalized.endsWith('/.git')
}

async function safeRealpath(path: string): Promise<string | undefined> {
  try {
    return await realpath(path)
  } catch (_error) {
    // Virtual test paths or removed directories have no realpath; lexical path matching remains authoritative.
    return undefined
  }
}

function lookupWorkspaceProjectsDirs(sessionId: SessionIdValue): string[] {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, WORKSPACE_PROJECTS_LOOKUP_KEY)
  const lookup: unknown = descriptor?.value
  if (typeof lookup !== 'function') return []
  let raw: unknown
  try {
    raw = (lookup as (id: string) => unknown)(sessionId)
  } catch (_error) {
    // Optional workspace-manager plugin lookup threw; ignore and rely on host services.
    return []
  }
  if (!Array.isArray(raw)) return []
  const dirs: string[] = []
  for (const item of raw) {
    if (isValidAbsoluteDir(item)) dirs.push(item)
  }
  return dirs
}

function resolveSandboxPolicyMountedDirs(ctx: Context, session: Session): string[] {
  const sandboxPolicy = ctx.get('sandboxPolicy')
  if (sandboxPolicy === undefined) return []
  let roots: readonly string[] | undefined
  try {
    roots = sandboxPolicy.resolve({ session }).additionalWritableRoots
  } catch (_error) {
    // Session working directory may be invalid for sandbox resolution; skip sandboxPolicy mounted roots.
    return []
  }
  if (roots === undefined) return []
  const dirs: string[] = []
  for (const dir of roots) {
    if (isValidAbsoluteDir(dir) && !isGitMetadataDir(dir)) dirs.push(dir)
  }
  return dirs
}

function resolveWorkspaceRegistryDirs(ctx: Context, sessionId: SessionIdValue): string[] {
  const registry = ctx.get('workspaceRegistry')
  if (registry === undefined) return []
  let envId: ReturnType<typeof registry.resolveBySession> extends infer W
    ? W extends { readonly defaultEnvironmentId: infer E } ? E | undefined : undefined
    : undefined
  try {
    envId = registry.resolveBySession(sessionId)?.defaultEnvironmentId
  } catch (_error) {
    // Workspace registry may not be open yet; skip environment directory lookup.
    return []
  }
  if (envId === undefined) return []
  let resources: readonly { readonly kind: string; readonly path: string }[] | undefined
  try {
    resources = registry.environments.get(envId)?.resources
  } catch (_error) {
    // Environment lookup failed while registry is unavailable; skip environment directories.
    return []
  }
  if (resources === undefined) return []
  const dirs: string[] = []
  for (const resource of resources) {
    if (resource.kind === 'dir' && isValidAbsoluteDir(resource.path)) {
      dirs.push(resource.path)
    }
  }
  return dirs
}

function resolveMountedDirectories(ctx: Context, caller: Caller): string[] {
  const seen = new Set<string>()
  const dirs: string[] = []
  const add = (dir: string): void => {
    const normalized = normalizeWorkspacePath(dir)
    if (seen.has(normalized)) return
    seen.add(normalized)
    dirs.push(dir)
  }
  for (const dir of lookupWorkspaceProjectsDirs(caller.id)) add(dir)
  for (const dir of resolveSandboxPolicyMountedDirs(ctx, caller.session)) add(dir)
  for (const dir of resolveWorkspaceRegistryDirs(ctx, caller.id)) add(dir)
  return dirs
}

async function matchesMountedRoot(
  mountedDirs: readonly string[],
  targetCwd: string,
  signal: AbortSignal,
): Promise<boolean> {
  if (mountedDirs.length === 0) return false
  for (const root of mountedDirs) {
    if (isWithinWorkspaceRoot(root, targetCwd)) return true
  }
  const realTarget = await safeRealpath(targetCwd)
  signal.throwIfAborted()
  if (realTarget !== undefined) {
    for (const root of mountedDirs) {
      if (isWithinWorkspaceRoot(root, realTarget)) return true
    }
  }
  const effectiveTarget = realTarget ?? targetCwd
  for (const root of mountedDirs) {
    const realRoot = await safeRealpath(root)
    signal.throwIfAborted()
    if (realRoot !== undefined && isWithinWorkspaceRoot(realRoot, effectiveTarget)) {
      return true
    }
  }
  return false
}

async function readOptionalTargetTitle(
  ctx: Context,
  targetId: SessionIdValue,
  signal: AbortSignal,
): Promise<string | undefined> {
  try {
    const [observation] = await ctx.sessionQuery.readTitleSnapshots([targetId], signal)
    if (observation?.status === 'fulfilled') {
      const title = observation.value.title?.title
      return title !== undefined && title.trim().length > 0 ? title : undefined
    }
    return undefined
  } catch (_error) {
    // Best-effort title metadata for the human approval card; never block or leak diagnostics.
    return undefined
  }
}

function buildAuthorizedTarget(
  caller: Caller,
  targetId: SessionIdValue,
  targetCwd: string | undefined,
  mountedDirs: readonly string[],
  grants: ExternalSessionGrants,
  allowTargetWithoutCwd: boolean,
): AuthorizedTarget {
  const exactRoots: string[] = []
  if (caller.header.cwd !== undefined) exactRoots.push(normalizeWorkspacePath(caller.header.cwd))
  if (targetCwd !== undefined) {
    const normalized = normalizeWorkspacePath(targetCwd)
    if (!exactRoots.includes(normalized)) exactRoots.push(normalized)
  }
  const prefixSet = new Set<string>()
  for (const dir of mountedDirs) prefixSet.add(normalizeWorkspacePath(dir))
  for (const dir of grants.workspacesOf(caller.session)) prefixSet.add(dir)
  const lineageSessionIds = new Set<SessionIdValue>([caller.id, ...grants.sessionsOf(caller.session)])
  if (allowTargetWithoutCwd && targetCwd === undefined) {
    lineageSessionIds.add(targetId)
  }
  return {
    targetId,
    targetCwd,
    allowTargetWithoutCwd,
    exactRoots,
    prefixRoots: [...prefixSet],
    lineageSessionIds,
  }
}

function createExternalSessionGrants(): ExternalSessionGrants {
  return new ExternalSessionGrants()
}

function callerOf(exec: ToolRunContext, ctx: Context): Caller {
  const agent = exec.agent
  if (agent === undefined) {
    throw new HarnessError(
      'session query tools require an agent-bound caller',
      'SESSION_QUERY_TOOL_MISSING_AGENT',
    )
  }
  return {
    agent,
    session: agent.session,
    id: agent.session.id,
    header: agent.session.header,
    boundary: ctx.agents.turnBoundaryOf(agent.session),
  }
}

function targetId(args: { readonly session_id?: string }, caller: Caller): SessionIdValue {
  return args.session_id === undefined ? caller.id : brandString<SessionIdValue>(args.session_id)
}

async function authorizeTarget(
  ctx: Context,
  grants: ExternalSessionGrants,
  caller: Caller,
  target: SessionIdValue,
  toolName: CrossWorkspaceQueryToolName,
  callId: ToolCallId,
  signal: AbortSignal,
): Promise<AuthorizedTarget> {
  if (target === caller.id) {
    const mountedDirs = resolveMountedDirectories(ctx, caller)
    return buildAuthorizedTarget(
      caller,
      caller.id,
      caller.header.cwd,
      mountedDirs,
      grants,
      caller.header.cwd === undefined,
    )
  }
  const records = await serviceBoundary.call(ctx, signal, 'target authorization', () =>
    ctx.sessionQuery.filterSessions([{ kind: 'id', values: [target] }], signal))
  const record = records.length === 1 ? records[0] : undefined
  if (record === undefined || record.header.id !== target) {
    throw serviceBoundary.unauthorizedTarget()
  }
  const targetCwd = record.header.cwd
  const mountedDirs = resolveMountedDirectories(ctx, caller)

  if (caller.header.cwd !== undefined && targetCwd !== undefined && sameWorkspacePath(caller.header.cwd, targetCwd)) {
    return buildAuthorizedTarget(caller, target, targetCwd, mountedDirs, grants, false)
  }
  if (targetCwd !== undefined && await matchesMountedRoot(mountedDirs, targetCwd, signal)) {
    return buildAuthorizedTarget(caller, target, targetCwd, mountedDirs, grants, false)
  }
  let targetRealCwd: string | undefined
  if (grants.has(caller.session, target, targetCwd)) {
    return buildAuthorizedTarget(caller, target, targetCwd, mountedDirs, grants, targetCwd === undefined)
  }
  if (targetCwd !== undefined && grants.hasAnyWorkspace(caller.session)) {
    targetRealCwd = await safeRealpath(targetCwd)
    signal.throwIfAborted()
    if (targetRealCwd !== undefined && grants.has(caller.session, target, targetCwd, targetRealCwd)) {
      return buildAuthorizedTarget(caller, target, targetCwd, mountedDirs, grants, false)
    }
  }

  const approval = ctx.get('approval')
  if (approval === undefined) {
    throw serviceBoundary.unauthorizedTarget()
  }

  const grantKey = targetCwd === undefined
    ? `session:${target}`
    : `workspace:${normalizeWorkspacePath(targetCwd)}`

  return await grants.withApprovalLock(caller.session, grantKey, signal, async () => {
    if (grants.has(caller.session, target, targetCwd, targetRealCwd)) {
      return buildAuthorizedTarget(caller, target, targetCwd, mountedDirs, grants, targetCwd === undefined)
    }
    const policy = approval.policyOf(caller.session)
    let targetTitle: string | undefined
    if (policy !== 'never') {
      targetTitle = await readOptionalTargetTitle(ctx, target, signal)
      signal.throwIfAborted()
    }
    const copy = crossWorkspaceApprovalCopy({
      toolName,
      targetId: target,
      ...targetTitle === undefined ? {} : { targetTitle },
      ...targetCwd === undefined ? {} : { targetCwd },
    })
    const outcome = await approval.requestDecision({
      agent: caller.agent,
      toolName,
      callId,
      reason: copy.reason,
      displayReason: copy.displayReason,
      displayDetail: copy.displayDetail,
      allowSession: true,
      allowSessionLabel: copy.allowSessionLabel,
      signal,
    })
    switch (outcome) {
      case 'allowed-once':
        return buildAuthorizedTarget(caller, target, targetCwd, mountedDirs, grants, targetCwd === undefined)
      case 'allowed-session': {
        if (targetCwd !== undefined && targetRealCwd === undefined) {
          targetRealCwd = await safeRealpath(targetCwd)
          signal.throwIfAborted()
        }
        grants.record(caller.session, target, targetCwd, targetRealCwd)
        return buildAuthorizedTarget(caller, target, targetCwd, mountedDirs, grants, targetCwd === undefined)
      }
      case 'rejected':
        throw serviceBoundary.approvalRejected(policy === 'never')
      case 'cancelled':
        signal.throwIfAborted()
        throw serviceBoundary.approvalCancelled()
      case 'unavailable':
        throw serviceBoundary.approvalUnavailable()
      default: {
        const unexpected: never = outcome
        void unexpected
        throw serviceBoundary.approvalUnavailable()
      }
    }
  })
}

function recordAuthorized(record: SessionRecord, caller: Caller): boolean {
  return headerAuthorized(record.header, caller)
}

function headerAuthorized(header: SessionHeader, caller: Caller): boolean {
  if (header.id === caller.id) return header.cwd === caller.header.cwd
  return caller.header.cwd !== undefined && header.cwd === caller.header.cwd
}

function headerAuthorizedForTrace(
  header: SessionHeader,
  caller: Caller,
  targetAuth: AuthorizedTarget,
): boolean {
  if (header.id === caller.id) return header.cwd === caller.header.cwd
  if (header.id === targetAuth.targetId) {
    return targetHeaderMatchesAuth(header, targetAuth)
  }
  const cwd = header.cwd
  if (cwd === undefined) {
    return targetAuth.lineageSessionIds.has(header.id)
  }
  const normalized = normalizeWorkspacePath(cwd)
  if (targetAuth.exactRoots.includes(normalized)) return true
  return targetAuth.prefixRoots.some(root => isWithinWorkspaceRoot(root, cwd))
}

function targetHeaderMatchesAuth(header: SessionHeader, targetAuth: AuthorizedTarget): boolean {
  if (header.id !== targetAuth.targetId) return false
  if (targetAuth.targetCwd === undefined) {
    return header.cwd === undefined && targetAuth.allowTargetWithoutCwd
  }
  return header.cwd !== undefined && sameWorkspacePath(header.cwd, targetAuth.targetCwd)
}

function recordAuthorizedForTrace(
  record: SessionRecord,
  caller: Caller,
  targetAuth: AuthorizedTarget,
): boolean {
  return headerAuthorizedForTrace(record.header, caller, targetAuth)
}

function assertObservedTargetAuthorized(
  caller: Caller,
  targetAuth: AuthorizedTarget,
  observed: SessionHeader,
): void {
  if (targetAuth.targetId === caller.id) {
    if (observed.id !== caller.id || observed.cwd !== caller.header.cwd) {
      throw serviceBoundary.unauthorizedTarget()
    }
    return
  }
  if (!targetHeaderMatchesAuth(observed, targetAuth)) {
    throw serviceBoundary.unauthorizedTarget()
  }
}

function assertObservedLineageAuthorized(
  caller: Caller,
  targetAuth: AuthorizedTarget,
  expectedId: SessionIdValue,
  observed: SessionHeader,
): void {
  if (observed.id !== expectedId || !headerAuthorizedForTrace(observed, caller, targetAuth)) {
    throw serviceBoundary.unauthorizedTarget()
  }
}

function observedEventSearchAuthorized(
  caller: Caller,
  targetAuth: AuthorizedTarget,
  observedSessionId: SessionIdValue,
  observedCwd: string | undefined,
): boolean {
  if (observedSessionId !== targetAuth.targetId) return false
  if (targetAuth.targetId === caller.id) return true
  if (targetAuth.targetCwd === undefined) {
    return targetAuth.allowTargetWithoutCwd && observedCwd === undefined
  }
  return observedCwd !== undefined && sameWorkspacePath(observedCwd, targetAuth.targetCwd)
}

async function authorizeSessionIds(
  ctx: Context,
  caller: Caller,
  ids: readonly SessionIdValue[],
  signal: AbortSignal,
): Promise<ReadonlySet<SessionIdValue>> {
  const unique = [...new Set(ids)]
  const authorized = new Set<SessionIdValue>()
  if (unique.includes(caller.id)) authorized.add(caller.id)
  const cwd = caller.header.cwd
  const other = unique.filter(id => id !== caller.id)
  if (cwd === undefined || other.length === 0) return authorized
  const records = await serviceBoundary.call(ctx, signal, 'session-id authorization', () =>
    ctx.sessionQuery.filterSessions([
      { kind: 'id', values: other },
      { kind: 'cwd', values: [cwd] },
    ], signal))
  const requested = new Set(other)
  for (const record of records) {
    if (requested.has(record.header.id) && recordAuthorized(record, caller)) {
      authorized.add(record.header.id)
    }
  }
  return authorized
}

async function readTitles(
  ctx: Context,
  caller: Caller,
  targetAuth: AuthorizedTarget,
  ids: readonly SessionIdValue[],
  signal: AbortSignal,
): Promise<CompleteTitleMap> {
  const result = new Map<SessionIdValue, TitleView>()
  const observations = await serviceBoundary.call(ctx, signal, 'title observation', () =>
    ctx.sessionQuery.readTitleSnapshots(ids, signal))
  for (const observation of observations) {
    if (observation.status === 'rejected') {
      result.set(observation.sessionId, unavailableTitle(ctx, observation.reason))
      continue
    }
    assertObservedLineageAuthorized(caller, targetAuth, observation.sessionId, observation.value.session)
    result.set(observation.sessionId, { text: observation.value.title?.title ?? 'untitled' })
  }
  return result as CompleteTitleMap
}

async function readTitle(
  ctx: Context,
  caller: Caller,
  targetAuth: AuthorizedTarget,
  id: SessionIdValue,
  signal: AbortSignal,
): Promise<TitleView> {
  return (await readTitles(ctx, caller, targetAuth, [id], signal)).get(id)
}

function unavailableTitle(
  ctx: Context,
  error: unknown,
): TitleView {
  const sanitized = serviceBoundary.sanitizeError(ctx, 'title observation item', error)
  if (sanitized.code === 'SESSION_QUERY_TOOL_UNAUTHORIZED') throw sanitized
  return { text: 'untitled', unavailableCode: sanitized.code }
}

function authorizeDescendants(
  nodes: readonly SessionLineageNode[],
  caller: Caller,
  targetAuth: AuthorizedTarget,
): Array<AuthorizedDescendant | null> {
  const result: Array<AuthorizedDescendant | null> = []
  let pending: DescendantProjectionFrame | undefined
  for (const node of [...nodes].reverse()) {
    pending = { node, target: result, next: pending }
  }
  while (pending !== undefined) {
    const current = pending
    pending = current.next
    if (!recordAuthorizedForTrace(current.node.session, caller, targetAuth)) {
      current.target.push(null)
      continue
    }
    const projected: AuthorizedDescendant = {
      record: current.node.session,
      descendants: [],
    }
    current.target.push(projected)
    for (const child of [...current.node.descendants].reverse()) {
      pending = {
        node: child,
        target: projected.descendants,
        next: pending,
      }
    }
  }
  return result
}

function descendantIds(nodes: readonly (AuthorizedDescendant | null)[]): SessionIdValue[] {
  const ids: SessionIdValue[] = []
  for (const { node } of visitDescendants(nodes)) {
    if (node !== null) ids.push(node.record.header.id)
  }
  return ids
}

/** Workspace-scoped caller authorization, cross-workspace approval, title access, and lineage projection. */
export const workspaceAccess = {
  createExternalSessionGrants,
  callerOf,
  targetId,
  authorizeTarget,
  recordAuthorized,
  recordAuthorizedForTrace,
  assertObservedTargetAuthorized,
  observedEventSearchAuthorized,
  authorizeSessionIds,
  readTitles,
  readTitle,
  authorizeDescendants,
  visitDescendants,
  descendantIds,
  titleText,
}
