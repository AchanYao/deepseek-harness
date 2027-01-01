/** Agent activation, composition, and initial model route owned by API Session. */

import type {} from '@deepseek-ai/dsh-fs'
import { randomUUID } from 'node:crypto'
import { mkdir } from 'node:fs/promises'
import type { Context } from '@deepseek-ai/cordis'
import type { Agent, AgentHandle, AgentOptions, AgentSetup } from '@deepseek-ai/dsh-agent'
import type {} from '@deepseek-ai/dsh-agent-default-model'
import { installModelSelection } from '@deepseek-ai/dsh-agent'
import type {} from '@deepseek-ai/dsh-agent-preset-registry'
import { brandString } from '@deepseek-ai/dsh-brand'
import type { Session, SessionId } from '@deepseek-ai/dsh-session'
import { SessionQueryError, type SessionObservation } from '@deepseek-ai/dsh-session-query'
import { RemoteError, remoteErrorOf } from '@deepseek-ai/dsh-typert-protocol'
import type {} from '@deepseek-ai/dsh-typert-registry'

/** Cold Session identity absent from persistence. */
export class ApiSessionNotFound extends Error {}

/** Session identity whose lifecycle belongs to subagent routing. */
export class ApiSessionSubagentOwnership extends Error {
  /** @param sessionId - identity reserved to subagent routing. */
  constructor(readonly sessionId: SessionId) {
    super(`session "${sessionId}" is a subagent session; use subagent delivery`)
  }
}

/** Explicit-id creation attempted to adopt a Session under another cwd. */
export class ApiSessionCwdConflict extends Error {
  constructor(
    readonly sessionId: SessionId,
    readonly requestedCwd: string,
    readonly existingCwd: string | undefined,
  ) {
    super(
      existingCwd === undefined
        ? `session "${sessionId}" records no cwd and cannot be adopted for "${requestedCwd}"`
        : `session "${sessionId}" belongs to "${existingCwd}", not "${requestedCwd}"`,
    )
  }
}

/** Reuse of a Session named an Agent preset while the deployment composes no preset roster. */
export class ApiSessionPresetConflict extends Error {
  constructor(
    readonly sessionId: SessionId,
    readonly requestedPreset: string,
  ) {
    super(`the deployment composes no agent preset roster, so session "${sessionId}" cannot run preset "${requestedPreset}"`)
  }
}

/** A blank Session chosen for reuse started a turn before this Host acquired its writer. */
class ApiSessionStartedSinceObserved extends Error {}

/** Placement and Agent preset for one Session created for a new conversation. */
export interface ApiSessionCreateRequest {
  /** Blank Session to reuse, or the identity of a new Session when none is stored under it. */
  readonly sessionId?: SessionId
  /** Directory the Session owns. */
  readonly cwd: string
  /** Preset the Session runs; the configured default when omitted. */
  readonly agentPreset?: string
  /**
   * Placement rule the caller owns, such as Workspace membership and archive state.
   * @param sessionId - existing Session named by the request.
   * @returns whether that Session may be reused.
   */
  readonly reusable: (sessionId: SessionId) => boolean
}

/** The Session one creation request created or reused. */
export interface ApiSessionCreated {
  /** Live Agent of the Session. */
  readonly agent: Agent
  /** Preset the Session ran when the request finished, before a later request for the same identity; absent without a roster. */
  readonly agentPreset: string | undefined
}

/** Resolved preset and pre-publication Agent setup for one create or resume. */
interface ApiSessionComposition {
  readonly agentPreset?: string
  readonly setup: AgentSetup
}

/** Failures produced while resolving one ordinary Session identity to its live Agent. */
export type ApiSessionAgentError = RemoteError<'session/not-found' | 'session/agent-busy' | 'session/writer-held' | 'gateway/internal'>

/** Result of resolving one ordinary Session identity to its live Agent. */
export type ApiSessionAgentResult =
  | { readonly agent: Agent }
  | { readonly error: ApiSessionAgentError }

/**
 * Test whether generic Session routing must leave an identity to subagent routing.
 * @param session - Attached or live Session whose origin is tested.
 * @returns whether subagent routing owns the Session identity.
 */
export function hasApiSessionSubagentOwner(session: Pick<Session, 'header'>): boolean {
  return session.header.origin === 'subagent'
}

/**
 * Build the stable caller-facing subagent ownership rejection.
 * @param sessionId - Session identity owned by subagent routing.
 * @returns a stable Session-domain failure.
 */
export function apiSessionSubagentOwnershipError(sessionId: SessionId): ApiSessionAgentError {
  return new RemoteError(
    'session/agent-busy',
    `session "${sessionId}" is owned by subagent routing`,
    { reason: 'use subagent delivery for this child session' },
  )
}

/** Idle duration after which a persisted, quiescent managed Agent returns to cold state. */
const IDLE_AGENT_REAP_MS = 5 * 60_000

/** Deferral interval before re-checking an overdue idle Agent currently blocked from reaping. */
const BLOCKED_REAP_RETRY_MS = 30_000

/** Maximum number of idle managed Agents retained warm before LRU eviction. */
const MAX_IDLE_AGENTS = 6

/** Whether an Agent currently holds an exclusive maintenance slot while reporting idle status. */
function isAgentMaintaining(agent: Agent): boolean {
  return (agent as Agent & { readonly maintaining?: boolean }).maintaining === true
}

/** Whether an Agent's durable inbox holds queued turn or step work. */
function hasPendingInbox(agent: Agent): boolean {
  const inbox: Partial<Agent['inbox']> | undefined = (agent as { readonly inbox?: Partial<Agent['inbox']> }).inbox
  if (inbox === undefined) return false
  return (inbox.nextTurn?.length ?? 0) > 0 || (inbox.nextStep?.length ?? 0) > 0
}

/** Managed Agent handle plus last observed activity timestamp for idle reaping. */
interface TrackedAgent {
  readonly handle: AgentHandle
  lastActiveAt: number
  reaping: boolean
}

/** Owns every operation that may create, resume, configure, or idle-reap a Web Agent. */
export class ApiSessionAgentController {
  /** Disposers of the Agents this controller created, resumed, or forked, keyed by Session. */
  private readonly handles = new Map<SessionId, AgentHandle>()
  private readonly resumes = new Map<SessionId, Promise<Agent>>()
  private readonly claims = new Map<SessionId, Promise<void>>()
  private readonly imageAdmissionChains = new WeakMap<Agent, Promise<void>>()
  private readonly activeAdmissions = new Map<SessionId, number>()
  private readonly managed = new Map<SessionId, TrackedAgent>()
  private readonly activeReaps = new Map<SessionId, Promise<void>>()
  private reapTimer: ReturnType<typeof setTimeout> | undefined
  private disposed = false

  /**
   * @param ctx - Host context carrying Agent, model, persistence, and Typert services.
   * @param isFollowed - Optional predicate identifying Sessions with an active follow stream (evicted after unfollowed idle Agents).
   */
  constructor(
    private readonly ctx: Context,
    private readonly isFollowed?: (sessionId: SessionId) => boolean,
  ) {}

  /**
   * Configure Session and Agent lookups for Typert and install idle-Agent reaping.
   */
  initialize(): void {
    const ctx = this.ctx
    ctx.on('agent/disposed', ({ agent }) => {
      if (this.handles.get(agent.id)?.agent === agent) this.handles.delete(agent.id)
    })
    ctx.typert.lookups.configure('agent', async (sessionId: SessionId) => {
      const found = await this.resolveAgent(sessionId)
      if ('error' in found) throw found.error
      return found.agent
    })
    ctx.typert.lookups.configure('session', async (sessionId: SessionId) => {
      const found = await this.resolveAgent(sessionId)
      if ('error' in found) throw found.error
      return found.agent.session
    })
    ctx.typert.contexts.configureHost('agent', async (sessionId: SessionId) => {
      const found = await this.resolveAgent(sessionId)
      if ('error' in found) throw found.error
      return found.agent.ctx
    })
    ctx.on('agent/status', ({ agent, status }) => {
      this.touch(agent.id)
      if (status === 'idle') {
        this.evictOverflowIdle()
        this.scheduleReap()
      }
    })
    ctx.on('session/event', (session) => {
      this.touch(session.id)
    })
    ctx.on('agent/disposed', ({ agent }) => {
      const tracked = this.managed.get(agent.id)
      if (tracked?.handle.agent === agent) {
        this.managed.delete(agent.id)
        if (this.managed.size === 0) this.clearReapTimer()
      }
    })
    ctx.effect(() => async () => {
      this.disposed = true
      this.clearReapTimer()
      this.managed.clear()
      while (this.activeReaps.size > 0) {
        await Promise.allSettled([...this.activeReaps.values()])
      }
    }, 'session-controller.agent-reaper')
  }

  /**
   * Whether the idle reaper is currently returning this Session to cold persisted state.
   * @param sessionId - Session identity whose disposal is being observed.
   * @returns true while an idle-reap disposal is in progress for `sessionId`.
   */
  isReapingToCold(sessionId: SessionId): boolean {
    return this.activeReaps.has(sessionId)
  }

  /**
   * Register an owned Agent handle so idle timeout and LRU caps can return it to cold state.
   * @param handle - owned Agent handle returned by `ctx.agents.create`, `resume`, or `createFromData`.
   * @returns the live Agent carried by `handle`.
   */
  trackAgentHandle(handle: AgentHandle): Agent {
    const { agent } = handle
    const candidate: { readonly session?: Session } = agent
    if (
      !this.disposed
      && candidate.session !== undefined
      && typeof handle.dispose === 'function'
      && !hasApiSessionSubagentOwner(candidate.session)
    ) {
      this.managed.set(agent.id, {
        handle,
        lastActiveAt: Date.now(),
        reaping: false,
      })
      this.evictOverflowIdle(agent.id)
      this.scheduleReap()
    }
    return agent
  }

  /**
   * Resolve or resume one ordinary Session, deduplicating concurrent resumes.
   * @param sessionId - ordinary Session identity.
   * @returns the live Agent or a stable Session-domain failure.
   */
  resolveAgent(sessionId: SessionId): Promise<ApiSessionAgentResult> {
    return this.resolve(sessionId)
  }

  /**
   * Resolve one ordinary Session from an already-retained exact observation.
   * @param observation - Host-owned observation whose preparation stays pinned through setup.
   * @returns the live Agent or a stable Session-domain failure.
   */
  resolveObservedAgent(observation: SessionObservation): Promise<ApiSessionAgentResult> {
    return this.resolve(observation.header.id, observation)
  }

  /**
   * Pin `sessionId` against idle reaping and overflow eviction across resolution
   * and the entire caller operation, eliminating any unpinned handoff window.
   * @param sessionId - ordinary Session identity.
   * @param operation - work executed while `sessionId` stays pinned.
   * @returns the operation result or a stable Session-domain failure.
   */
  async withResolvedAgent<Value>(
    sessionId: SessionId,
    operation: (agent: Agent) => Promise<Value> | Value,
  ): Promise<{ readonly value: Value } | { readonly error: ApiSessionAgentError }> {
    const releasePin = this.acquireAdmission(sessionId)
    try {
      const found = await this.resolveAgent(sessionId)
      if ('error' in found) return found
      return { value: await operation(found.agent) }
    } finally {
      releasePin()
    }
  }

  private async resolve(
    sessionId: SessionId,
    observation?: SessionObservation,
  ): Promise<ApiSessionAgentResult> {
    const releasePin = this.acquireAdmission(sessionId)
    let handoffPin = false
    try {
      while (true) {
        const reaping = this.activeReaps.get(sessionId)
        if (reaping !== undefined) {
          await reaping
          continue
        }
        const live = this.liveAgent(sessionId)
        if (live !== undefined) {
          if ('agent' in live) handoffPin = true
          return live
        }
        const attached = this.ctx.sessions.get(sessionId)
        if (attached !== undefined && hasApiSessionSubagentOwner(attached)) {
          return { error: apiSessionSubagentOwnershipError(sessionId) }
        }

        let resume = this.resumes.get(sessionId)
        if (resume === undefined) {
          resume = this.resume(sessionId, observation).finally(() => { this.resumes.delete(sessionId) })
          this.resumes.set(sessionId, resume)
        }
        try {
          const agent = await resume
          if (this.activeReaps.has(sessionId)) continue
          // A shared resume can publish an identity that subagent routing adopts
          // before every waiter observes it; apply the live ownership policy again.
          const published = this.liveAgent(sessionId)
          if (published !== undefined) {
            if ('agent' in published) handoffPin = true
            return published
          }
          handoffPin = true
          return { agent }
        } catch (error: unknown) {
          if (error instanceof ApiSessionNotFound) {
            return { error: new RemoteError('session/not-found', error.message, { sessionId }) }
          }
          if (error instanceof ApiSessionSubagentOwnership) {
            return { error: apiSessionSubagentOwnershipError(error.sessionId) }
          }
          if (this.activeReaps.has(sessionId)) continue
          const raced = this.liveAgent(sessionId)
          if (raced !== undefined) {
            if ('agent' in raced) handoffPin = true
            return raced
          }
          const racedSession = this.ctx.sessions.get(sessionId)
          if (racedSession !== undefined && hasApiSessionSubagentOwner(racedSession)) {
            return { error: apiSessionSubagentOwnershipError(sessionId) }
          }
          if (error instanceof Error && error.name === 'SessionAlreadyOwnedError') {
            return { error: new RemoteError('session/writer-held', error.message, { sessionId }) }
          }
          return {
            error: new RemoteError(
              'gateway/internal',
              `resume failed for session "${sessionId}": ${String(error)}`,
              {},
            ),
          }
        }
      }
    } finally {
      if (handoffPin && !this.disposed) {
        // Hold the pin across the promise-resolution microtask so direct callers
        // of resolveAgent() can synchronously enter pinAdmission() or submit work
        // without racing concurrent overflow eviction.
        queueMicrotask(() => { queueMicrotask(releasePin) })
      } else {
        releasePin()
      }
    }
  }

  /**
   * Create a Session for a new conversation, reusing the named blank Session
   * while it is still reusable. A reused Session runs the requested preset, or
   * the configured default when the request names none; the preset it recorded
   * is not resolved, and a change is logged as `agent-preset/selected` before
   * the Agent is published. A named Session that has started a turn, fails the
   * caller's placement rule, or is written by another owner stays unchanged,
   * and a new Session is created instead. Requests naming one identity run in
   * arrival order, including their preset resolution, and check the named
   * Session's directory and ownership before resolving the preset.
   * @param request - optional Session to reuse, directory, preset, and placement rule.
   * @returns the reused or created Session and the preset it ran when this request finished.
   * @throws ApiSessionCwdConflict when the named Session belongs to another directory.
   * @throws ApiSessionSubagentOwnership when subagent routing owns the named Session.
   * @throws RemoteError `agent-preset/no-default` when a preset is required but none was selected or configured,
   * or `agent-preset/not-found` or `agent-preset/invalid` for an unavailable preset.
   * @throws ApiSessionPresetConflict when no roster is composed and the request names a preset for a reused Session.
   */
  async createSession(request: ApiSessionCreateRequest): Promise<ApiSessionCreated> {
    const named = request.sessionId
    if (named === undefined) return this.createMinted(request.cwd, await this.composeAgent(request.agentPreset))
    return this.inOrder(named, async () => this.created(await this.claim(named, request)))
  }

  /**
   * Keep the disposer of an Agent this controller published, so a Session
   * deletion can release it.
   * @param handle - the owned Agent and its disposer.
   * @returns the handle's Agent.
   */
  retain(handle: AgentHandle): Agent {
    this.handles.set(handle.agent.id, handle)
    return this.trackAgentHandle(handle)
  }

  /**
   * Release the Agents this controller holds for stopped Sessions. Waits
   * for creations and resumes of those Sessions that are in flight, forgets the
   * handles, and disposes each Agent, which stops its turn, cancels its owned
   * background work, and closes its write handle.
   * @param sessionIds - the stopped Sessions.
   * @returns resolution once every held Agent is disposed.
   * @throws {AggregateError} naming the disposal failures; every Agent is still disposed.
   */
  async release(sessionIds: readonly SessionId[]): Promise<void> {
    await Promise.allSettled(sessionIds.flatMap(id => [this.claims.get(id), this.resumes.get(id)]
      .filter(pending => pending !== undefined)))
    const targets: AgentHandle[] = []
    for (const id of sessionIds) {
      const handle = this.handles.get(id)
      if (handle === undefined) continue
      this.handles.delete(id)
      targets.push(handle)
    }
    if (targets.length === 0) return
    const failures: unknown[] = []
    for (const result of await Promise.allSettled(targets.map(handle => handle.dispose()))) {
      if (result.status === 'rejected') failures.push(result.reason)
    }
    if (failures.length > 0) {
      throw /* plain-error: Groups independent release failures; the Workspace registry logs them. */ new AggregateError(
        failures, `releasing the Agents of session(s) ${sessionIds.join(', ')} failed`,
      )
    }
  }

  /**
   * Read the current Agent preset from the Session projection.
   * @param session - live Session whose projection state is available.
   * @returns the current preset, or undefined without a preset service or recorded selection.
   */
  presetForSession(session: Session): string | undefined {
    return this.ctx.get('agentPresets')?.presetForSession(session) ?? undefined
  }

  /** Increment the active admission pin count for `sessionId` and return a one-shot releaser. */
  private acquireAdmission(sessionId: SessionId): () => void {
    this.touch(sessionId)
    this.activeAdmissions.set(sessionId, (this.activeAdmissions.get(sessionId) ?? 0) + 1)
    let released = false
    return (): void => {
      if (released) return
      released = true
      const remaining = (this.activeAdmissions.get(sessionId) ?? 1) - 1
      if (remaining <= 0) this.activeAdmissions.delete(sessionId)
      else this.activeAdmissions.set(sessionId, remaining)
      this.touch(sessionId)
      this.scheduleReap()
    }
  }

  /**
   * Pin an Agent against idle reaping and overflow eviction while asynchronous
   * admission work is in flight.
   * @param agent - live Agent pinned synchronously until `operation` settles.
   * @param operation - asynchronous operation executed while the Agent is pinned.
   * @returns the operation result or rejection.
   */
  pinAdmission<Value>(agent: Agent, operation: () => Promise<Value>): Promise<Value> {
    const release = this.acquireAdmission(agent.id)
    let result: Promise<Value>
    try {
      result = operation()
    } catch (error) {
      release()
      throw error
    }
    return result.finally(release)
  }

  /**
   * Serialize image admission and model selection for one Agent.
   * @param agent - live Agent that owns the serialization chain.
   * @param operation - asynchronous operation admitted after prior work settles.
   * @returns the operation result or rejection.
   */
  serializeImageAdmission<Value>(agent: Agent, operation: () => Promise<Value>): Promise<Value> {
    return this.pinAdmission(agent, () => {
      const result = (this.imageAdmissionChains.get(agent) ?? Promise.resolve()).then(operation)
      this.imageAdmissionChains.set(agent, result.then(() => undefined, () => undefined))
      return result
    })
  }

  /**
   * Resolve the preset id and pre-publication Agent setup for a create or resume.
   * @param presetId - requested preset or the configured default when omitted.
   * @returns the resolved preset identity and Agent setup callback.
   */
  async composeAgent(presetId: string | undefined): Promise<ApiSessionComposition> {
    const presets = this.ctx.get('agentPresets')
    if (presets === undefined) {
      return { setup: (agentCtx) => { installModelSelection(agentCtx) } }
    }
    const resolvedId = (await presets.resolve(presetId)).id
    return {
      agentPreset: resolvedId,
      setup: async (agentCtx) => {
        installModelSelection(agentCtx)
        await presets.mount(agentCtx, resolvedId)
      },
    }
  }

  private liveAgent(sessionId: SessionId): ApiSessionAgentResult | undefined {
    if (this.activeReaps.has(sessionId)) return undefined
    const agent = this.ctx.agents.get(sessionId)
    if (agent === undefined) return undefined
    if (hasApiSessionSubagentOwner(agent.session)) {
      return { error: apiSessionSubagentOwnershipError(sessionId) }
    }
    this.touch(sessionId)
    return { agent }
  }

  private async resume(sessionId: SessionId, supplied?: SessionObservation): Promise<Agent> {
    if (supplied !== undefined) return this.resumeObserved(sessionId, supplied)
    try {
      using observation = await this.ctx.sessionQuery.observeSession(sessionId)
      return await this.resumeObserved(sessionId, observation)
    } catch (error: unknown) {
      if (error instanceof SessionQueryError
        && error.code === 'SESSION_QUERY_SESSION_NOT_FOUND') {
        throw new ApiSessionNotFound(`session "${sessionId}" not found`)
      }
      throw error
    }
  }

  private async resumeObserved(
    sessionId: SessionId,
    observation: SessionObservation,
  ): Promise<Agent> {
    if (observation.header.id !== sessionId || observation.header.cwd === undefined) {
      throw new ApiSessionNotFound(`session "${sessionId}" not found`)
    }
    if (hasApiSessionSubagentOwner({ header: observation.header })) {
      throw new ApiSessionSubagentOwnership(sessionId)
    }
    const composition = await this.composeAgent(this.presetForObservation(observation))
    const published = this.ctx.sessions.get(sessionId)
    if (published !== undefined && hasApiSessionSubagentOwner(published)) {
      throw new ApiSessionSubagentOwnership(sessionId)
    }
    return this.retain(await this.ctx.agents.resume({
      resumeSessionId: sessionId,
      agentOptions: this.agentOptions(),
      setup: composition.setup,
    }))
  }

  /**
   * Run one operation against a Session id after that id's earlier claims settle, so a stop's `release()`
   * waits for every in-flight creation and resume of the id it deletes.
   * @param sessionId - Session identity whose operations serialize.
   * @param operation - work admitted after earlier claims of the same id settle.
   * @returns the operation result.
   */
  async inOrder<Value>(sessionId: SessionId, operation: () => Promise<Value>): Promise<Value> {
    const result = (this.claims.get(sessionId) ?? Promise.resolve()).then(operation)
    const settled = result.then(() => undefined, () => undefined)
    this.claims.set(sessionId, settled)
    try {
      return await result
    } finally {
      if (this.claims.get(sessionId) === settled) this.claims.delete(sessionId)
    }
  }

  /** @returns the reused Session, a new Session under `sessionId` when none is stored, or a new Session under a minted identity. */
  private async claim(sessionId: SessionId, request: ApiSessionCreateRequest): Promise<Agent> {
    while (true) {
      const reaping = this.activeReaps.get(sessionId)
      if (reaping === undefined) break
      await reaping
    }
    const attached = this.ctx.sessions.get(sessionId)
    const live = this.ctx.agents.get(sessionId)
    if (attached !== undefined && hasApiSessionSubagentOwner(attached)) {
      throw new ApiSessionSubagentOwnership(sessionId)
    }
    if (live !== undefined) {
      if (!await this.namesDirectory(live.session.header.cwd, request.cwd)) {
        throw new ApiSessionCwdConflict(live.id, request.cwd, live.session.header.cwd)
      }
      const composition = await this.composeAgent(request.agentPreset)
      return await this.reuseLive(live, request, composition) ?? (await this.createMinted(request.cwd, composition)).agent
    }
    let observation: SessionObservation
    try {
      observation = await this.ctx.sessionQuery.observeSession(sessionId)
    } catch (error: unknown) {
      if (!(error instanceof SessionQueryError) || error.code !== 'SESSION_QUERY_SESSION_NOT_FOUND') throw error
      return this.createAgent(sessionId, request.cwd, await this.composeAgent(request.agentPreset))
    }
    let reusable: boolean
    {
      using observed = observation
      if (hasApiSessionSubagentOwner({ header: observed.header })) {
        throw new ApiSessionSubagentOwnership(sessionId)
      }
      if (!await this.namesDirectory(observed.header.cwd, request.cwd)) {
        throw new ApiSessionCwdConflict(sessionId, request.cwd, observed.header.cwd)
      }
      // oxlint-disable-next-line typescript/no-deprecated -- Existing Session history read; migration deferred.
      reusable = request.reusable(sessionId) && !observed.events.some(event => event.type === 'turn/start')
    }
    const composition = await this.composeAgent(request.agentPreset)
    if (!reusable) return (await this.createMinted(request.cwd, composition)).agent
    this.assertPresetApplicable(sessionId, request.agentPreset)
    try {
      return this.retain(await this.ctx.agents.resume({
        resumeSessionId: sessionId,
        agentOptions: this.agentOptions(),
        setup: this.reuseSetup(composition),
      }))
    } catch (error: unknown) {
      if (error instanceof ApiSessionStartedSinceObserved) return (await this.createMinted(request.cwd, composition)).agent
      if (!(error instanceof Error) || error.name !== 'SessionAlreadyOwnedError') throw error
      // Another resume in this process may hold the writer for the Agent it published.
      return this.ctx.agents.get(sessionId) === undefined
        ? (await this.createMinted(request.cwd, composition)).agent
        : this.claim(sessionId, request)
    }
  }

  /** @returns the live blank Session under the requested preset, or undefined when it cannot be reused. */
  private async reuseLive(
    live: Agent,
    request: ApiSessionCreateRequest,
    composition: ApiSessionComposition,
  ): Promise<Agent | undefined> {
    this.touch(live.id)
    if (!request.reusable(live.id) || !this.isBlank(live.session)) return undefined
    this.assertPresetApplicable(live.id, request.agentPreset)
    const current = this.presetForSession(live.session)
    const presets = this.ctx.get('agentPresets')
    const target = composition.agentPreset
    if (presets === undefined || target === undefined || target === current) return live
    try {
      await presets.select(live, target)
    } catch (error: unknown) {
      if (remoteErrorOf(error)?.code !== 'agent-preset/locked') throw error
      return undefined
    }
    return live
  }

  /** Setup that re-checks blankness under the acquired writer, then records a preset change before publication. */
  private reuseSetup(composition: ApiSessionComposition): AgentSetup {
    return async (agentCtx, agent) => {
      if (!this.isBlank(agent.session)) throw new ApiSessionStartedSinceObserved()
      const commit = await composition.setup(agentCtx, agent)
      const target = composition.agentPreset
      if (target !== undefined && this.presetForSession(agent.session) !== target) {
        agent.session.append('agent-preset/selected', { agentPreset: target })
      }
      return commit
    }
  }

  /** Whether no turn has started or is running. */
  private isBlank(session: Session): boolean {
    const boundary = this.ctx.agents.turnBoundaryOf(session)
    return boundary.openTurnStartSeq === null && boundary.lastTurn === 0
  }

  /** Without a roster, reuse cannot apply a named preset. */
  private assertPresetApplicable(sessionId: SessionId, requested: string | undefined): void {
    if (requested === undefined || this.ctx.get('agentPresets') !== undefined) return
    throw new ApiSessionPresetConflict(sessionId, requested)
  }

  private created(agent: Agent): ApiSessionCreated {
    return { agent, agentPreset: this.presetForSession(agent.session) }
  }

  private createMinted(cwd: string, composition: ApiSessionComposition): Promise<ApiSessionCreated> {
    const sessionId = brandString<SessionId>(`session-${randomUUID()}`)
    // The Session is published before its Agent is retained, so a client can delete it in between; claiming the id
    // first is what lets release() wait for this creation instead of skipping it.
    return this.inOrder(sessionId, async () => this.created(await this.createAgent(sessionId, cwd, composition)))
  }

  private async createAgent(sessionId: SessionId, cwd: string, composition: ApiSessionComposition): Promise<Agent> {
    try {
      await mkdir(cwd, { recursive: true })
    } catch (error: unknown) {
      throw new Error(`failed to ensure project directory "${cwd}": ${String(error)}`, { cause: error })
    }
    return this.retain(await this.ctx.agents.create({
      sessionId,
      agentOptions: this.agentOptions(),
      meta: {
        cwd: await this.canonical(cwd),
        ...(composition.agentPreset === undefined ? {} : { agentPreset: composition.agentPreset }),
      },
      setup: composition.setup,
    }))
  }

  /** The canonical spelling of a project directory, which new headers record; see SessionHeader.cwd. */
  private async canonical(cwd: string): Promise<string> {
    const fs = this.ctx.get('fs')
    return fs === undefined ? cwd : fs.processPath(await fs.resolve(cwd))
  }

  /**
   * Whether a request names the directory a Session header records: by the recorded spelling, or by a
   * spelling such as a symlink whose canonical form the header records.
   */
  private async namesDirectory(recorded: string | undefined, requested: string): Promise<boolean> {
    return recorded === requested || (recorded !== undefined && recorded === await this.canonical(requested))
  }

  /**
   * Agent options every Agent this controller creates or resumes receives.
   * @returns options whose provider, model, and reasoning effort are read from the default selection on each access.
   */
  agentOptions(): AgentOptions {
    const defaults = this.ctx.agentDefaultModel
    // A Session that records no selection or request follows default changes.
    return {
      get provider() { return defaults.currentSelection().provider },
      get model() { return defaults.currentSelection().model },
      get reasoningEffort() { return defaults.currentSelection().reasoningEffort },
    }
  }

  /**
   * Read the current Agent preset from an all-projections observation.
   * @param observation - exact Session observation carrying its projection snapshot.
   * @returns the current preset, or undefined when the capability is absent.
   */
  presetForObservation(observation: SessionObservation): string | undefined {
    if (observation.projections === undefined) {
      throw new Error('api-session: Agent activation requires a projected Session observation')
    }
    return observation.projections.values.agentPreset ?? undefined
  }

  private touch(sessionId: SessionId): void {
    const tracked = this.managed.get(sessionId)
    if (tracked !== undefined) tracked.lastActiveAt = Date.now()
  }

  private clearReapTimer(): void {
    if (this.reapTimer === undefined) return
    clearTimeout(this.reapTimer)
    this.reapTimer = undefined
  }

  private scheduleReap(): void {
    if (this.disposed || this.managed.size === 0 || this.ctx.get('sessionPersistence') === undefined) {
      this.clearReapTimer()
      return
    }
    if (this.reapTimer !== undefined) return
    const now = Date.now()
    let earliestDeadline = Number.POSITIVE_INFINITY
    for (const [sessionId, entry] of this.managed) {
      if (entry.reaping) continue
      if (entry.handle.agent.status !== 'idle') continue
      const due = entry.lastActiveAt + IDLE_AGENT_REAP_MS
      const candidate = due <= now && !this.canReap(sessionId, entry)
        ? now + BLOCKED_REAP_RETRY_MS
        : due
      if (candidate < earliestDeadline) earliestDeadline = candidate
    }
    if (!Number.isFinite(earliestDeadline)) return
    const delayMs = Math.max(1_000, earliestDeadline - now)
    this.reapTimer = setTimeout(() => { this.reapIdleAgents() }, delayMs)
    this.reapTimer.unref()
  }

  private reapIdleAgents(): void {
    this.reapTimer = undefined
    if (this.disposed) return
    const now = Date.now()
    for (const [sessionId, entry] of [...this.managed]) {
      if (now - entry.lastActiveAt >= IDLE_AGENT_REAP_MS && this.canReap(sessionId, entry)) {
        this.reapEntry(sessionId, entry)
      }
    }
    this.evictOverflowIdle()
    this.scheduleReap()
  }

  private evictOverflowIdle(excludeId?: SessionId): void {
    if (this.disposed || this.managed.size <= MAX_IDLE_AGENTS) return
    const eligible: Array<[SessionId, TrackedAgent]> = []
    for (const [sessionId, entry] of this.managed) {
      if (this.canReap(sessionId, entry)) eligible.push([sessionId, entry])
    }
    const overflow = eligible.length - MAX_IDLE_AGENTS
    if (overflow <= 0) return
    const candidates = eligible.filter(([sessionId]) => sessionId !== excludeId)
    // Prefer evicting unfollowed Sessions before followed ones, oldest-idle first.
    candidates.sort(([leftId, left], [rightId, right]) => {
      const leftFollowed = this.isFollowed?.(leftId) === true ? 1 : 0
      const rightFollowed = this.isFollowed?.(rightId) === true ? 1 : 0
      if (leftFollowed !== rightFollowed) return leftFollowed - rightFollowed
      return left.lastActiveAt - right.lastActiveAt
    })
    for (const [sessionId, entry] of candidates.slice(0, overflow)) {
      this.reapEntry(sessionId, entry)
    }
  }

  private canReap(sessionId: SessionId, entry: TrackedAgent): boolean {
    if (this.disposed || entry.reaping) return false
    if (this.ctx.get('sessionPersistence') === undefined) return false
    if (this.claims.has(sessionId) || this.resumes.has(sessionId)) return false
    if ((this.activeAdmissions.get(sessionId) ?? 0) > 0) return false
    const { agent } = entry.handle
    if (this.ctx.agents.get(sessionId) !== agent) return false
    if (agent.status !== 'idle' || isAgentMaintaining(agent)) return false
    if (hasApiSessionSubagentOwner(agent.session)) return false
    if (hasPendingInbox(agent)) return false
    const gateway = this.ctx.get('typertGateway')
    if (gateway !== undefined && gateway.getPendingRemoteEvents().some(event => String(event.agentId) === sessionId)) {
      return false
    }
    if (this.hasActiveSubagentDescendant(sessionId)) return false
    return true
  }

  /** Whether any live subagent descendant of `sessionId` is still running, maintaining, or holds queued work. */
  private hasActiveSubagentDescendant(sessionId: SessionId): boolean {
    const liveSessions = this.ctx.sessions.list()
    const parentById = new Map<SessionId, SessionId>()
    for (const session of liveSessions) {
      if (session.header.origin === 'subagent' && session.header.parentSession !== undefined) {
        parentById.set(session.id, session.header.parentSession)
      }
    }
    if (parentById.size === 0) return false
    for (const session of liveSessions) {
      if (!parentById.has(session.id)) continue
      const childAgent = this.ctx.agents.get(session.id)
      if (childAgent === undefined) continue
      const childActive = childAgent.status !== 'idle'
        || isAgentMaintaining(childAgent)
        || hasPendingInbox(childAgent)
      if (!childActive) continue
      let cursor: SessionId | undefined = parentById.get(session.id)
      const seen = new Set<SessionId>([session.id])
      while (cursor !== undefined && !seen.has(cursor)) {
        if (cursor === sessionId) return true
        seen.add(cursor)
        cursor = parentById.get(cursor)
      }
    }
    return false
  }

  private reapEntry(sessionId: SessionId, entry: TrackedAgent): void {
    entry.reaping = true
    this.managed.delete(sessionId)
    const task = (async () => {
      try {
        await entry.handle.dispose()
      } catch (error: unknown) {
        this.ctx.logger.warn(`session-controller: idle agent reap failed for "${sessionId}": ${String(error)}`)
      }
    })()
    this.activeReaps.set(sessionId, task)
    void task.finally(() => {
      if (this.activeReaps.get(sessionId) === task) this.activeReaps.delete(sessionId)
    })
  }
}
