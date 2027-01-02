/** One standard ACP session's Agent, configuration, prompt, update, and teardown lifecycle. */

import type {} from '@deepseek-ai/dsh-agent-preset-registry'
import type {} from '@deepseek-ai/dsh-fs'
import type { Context } from '@deepseek-ai/cordis'
import { randomUUID } from 'node:crypto'
import {
  RequestError,
  type ContentBlock as AcpContentBlock,
  type McpServer,
  type PromptRequest,
  type PromptResponse,
  type SessionConfigOption,
  type SessionNotification,
  type SessionModeId,
  type SessionModeState,
  type SessionUpdate,
  type StopReason,
  type Usage,
} from '@agentclientprotocol/sdk'
import type { Agent, AgentHandle, AgentOptions, AgentStatus, AssistantStreamFrame } from '@deepseek-ai/dsh-agent'
import { installModelSelection } from '@deepseek-ai/dsh-agent'
import { createUserMessage, errorChain, type ContentBlock, type MessageId, type StreamChunk, type ToolCallId, type UserMessage } from '@deepseek-ai/dsh-llm'
import { type Session, type SessionEvent, type SessionId, type TurnEndReason } from '@deepseek-ai/dsh-session'
// Side-effect type import: declaration-merges the projection reader used for usage.
import type {} from '@deepseek-ai/dsh-session-projection'
// Side-effect type import: declaration-merges the prompt-section registry used below.
import type {} from '@deepseek-ai/dsh-system-prompt'
import type { PostToolDecision, PreToolDecision } from '@deepseek-ai/dsh-tools'
import { AcpContentError, admitAcpPrompt, assistantBlockToAcp } from './content.ts'
import { turnEndToStopReason } from './codec.ts'
import { mountAcpMcpServers } from './mcp.ts'
import { AcpModelControl } from './model-control.ts'
import { applyMode, currentMode, modeState } from './modes.ts'
import { assistantUpdates, historyUpdates, toolCallUpdate, toolResultUpdate, usageUpdate } from './updates.ts'

/** Subagent completion, capacity, and teardown without depending on the subagent package. */
interface SubagentLifecycle {
  /** Dispose subagent descendants below exact host-owned parents child-first. */
  drainDescendants(parents: readonly Agent[]): Promise<void>
  /** Join progressing work in the root's subagent tree without closing future admission. */
  waitForTreeWork(root: Agent): Promise<boolean>
  /** Active local subagent counts for one caller Agent when exposed. */
  capacityOf?(caller: Agent): { readonly running: number }
}

/** Background-job listing without depending on the jobs package. */
interface JobsLookup {
  /** List jobs visible to the calling session. */
  list?(caller?: SessionId): readonly {
    readonly owner?: SessionId
    readonly attached?: true
    readonly status: string
  }[]
}

/** Inputs shared by fresh and resumed ACP session construction. */
interface AcpSessionBuildOptions {
  cwd: string
  mcpServers: readonly McpServer[]
  agentOptions: AgentOptions
  /** Deployment persona text appended after the base rules; absent when the caller supplied none. */
  appendSystemPrompt?: string
  /** Send live assistant chunks instead of waiting for committed assistant messages. */
  streamAssistantChunks: boolean
  /** Whether the client negotiated external mid-turn steer delivery for this activation. */
  promptSteer: boolean
  signal: AbortSignal
  notify: (notification: SessionNotification) => Promise<void>
}

/** Prompt-section name carrying one session's appended deployment rules. */
const APPEND_SYSTEM_PROMPT_SECTION = 'paseo:append-system-prompt'
/** Prompt-section name clarifying the in-process boundary of `wait_agent`. */
const WAIT_AGENT_BOUNDARY_SECTION = 'acp:wait-agent-boundary'
const WAIT_AGENT_BOUNDARY_TEXT =
  'In this ACP session, `wait_agent` only watches this DSH process\'s in-process next-step inbox '
  + '(local DSH subagents, local background jobs, and host-injected mid-turn steer). '
  + 'It does not observe external MCP or host-orchestrated subagents. '
  + 'When waiting on external subagents or host events with no remaining local work, end the current turn so the host can deliver completion notifications.'
const WAIT_NO_LOCAL_WAKE_SOURCE_REASON =
  'wait_agent only monitors DSH in-process input (local subagents, local background jobs, or an active external steer channel). '
  + 'None are active for this session right now, so waiting would block the turn with nothing able to wake it. '
  + 'End the current turn instead so the host can deliver external subagent or user notifications.'
const STEER_UNAVAILABLE_CODE = -32010
const RESOLVED_VOID = Promise.resolve()

/** Machine-readable reason why `_dsh/session/steer` cannot accept input right now. */
export type SteerUnavailableReason = 'closing' | 'idle' | 'admitting' | 'cancelling' | 'ending'

/** Fast-ack response returned by `_dsh/session/steer` once input is queued. */
export interface SteerSessionResponse {
  /** Confirms the message was accepted into the active turn's next-step inbox. */
  accepted: true
  /** Persisted id of the queued user message. */
  messageId: string
}

/** Resolved preset composition plan for an ACP session. */
export type AcpPresetPlan =
  | { readonly kind: 'none' }
  | { readonly kind: 'compose'; readonly presetId: string }

/** Fresh ACP session construction inputs. */
export interface CreateAcpSessionOptions extends AcpSessionBuildOptions {
  sessionId: SessionId
  presetPlan: AcpPresetPlan
}

/** Persisted ACP session construction inputs. */
export interface ResumeAcpSessionOptions extends AcpSessionBuildOptions {
  sessionId: SessionId
  resolvePresetPlan: (session: Session) => Promise<AcpPresetPlan>
}

interface InflightPrompt {
  resolve: (reason: StopReason) => void
  reject: (error: Error) => void
  messageId: string | undefined
  messageQueued: boolean
  turn: number | undefined
  endReason: TurnEndReason | undefined
  admissionDone: Promise<void>
  finishAdmission: () => void
  admissionController: AbortController
  cancellationDone: PromiseWithResolvers<void>
  pauseForCancellation: (() => CancellationPause | undefined) | undefined
  cancelStartedIdle: boolean
  cancellationDrainStarted: boolean
  settlementStarted: boolean
  outputError: Error | undefined
  agentError: Error | undefined
}

type TextKind = 'text' | 'reasoning'
type LiveTextUpdate = 'agent_message_chunk' | 'agent_thought_chunk'

/** Pause later output until this cancelled prompt's response reaches the connection writer. */
interface CancellationPause {
  readonly promise: Promise<void>
  readonly released: boolean
}

type OutputEntry =
  | { kind: 'task'; run: () => Promise<void> }
  | { kind: 'checkpoint'; resolve: () => void; pause: CancellationPause | undefined }
  | { kind: 'chunk'; sessionUpdate: LiveTextUpdate; messageId: string; text: string }

interface LiveBlockState {
  readonly kind: ContentBlock['type']
  emittedKind?: TextKind
  emittedText: string
  bufferedText: string
  closedBlock?: ContentBlock
  emittedImage?: Extract<ContentBlock, { type: 'image' }>
  imageError?: Error
  imageCommitted?: true
}

interface ActiveStreamAttempt {
  readonly attemptId: AssistantStreamFrame['attemptId']
  readonly turn: number
  readonly step: number
  readonly messageId: string
  readonly blockOrder: number[]
  readonly blocksByIndex: Map<number, LiveBlockState>
  frontier: number
  settled: boolean
  committedInflight?: InflightPrompt
  outputError?: Error
}

function isTextKind(kind: ContentBlock['type']): kind is TextKind {
  return kind === 'text' || kind === 'reasoning'
}

/** Standard invalid-parameter failure with protocol-safe detail. */
function invalidParams(detail: string): RequestError {
  return RequestError.invalidParams(undefined, detail)
}

/** Standard internal failure with protocol-safe detail. */
function internalError(detail: string): RequestError {
  return RequestError.internalError(undefined, detail)
}

/** Reject a valid steer request that cannot safely join an active turn. */
function steerUnavailable(reason: SteerUnavailableReason, detail: string): RequestError {
  return new RequestError(STEER_UNAVAILABLE_CODE, detail, {
    code: 'STEER_UNAVAILABLE',
    reason,
  })
}

/**
 * Prevent an ACP root Agent from deadlocking in `wait_agent` when no external
 * steer channel or local DSH wake source is active.
 * @param ctx - ACP plugin context carrying optional subagent and job services.
 * @param agentCtx - unpublished root Agent scope.
 * @param agent - exact root Agent owned by this ACP session.
 */
function installWaitAgentGuard(ctx: Context, agentCtx: Context, agent: Agent): void {
  let reported: { readonly rootCallId: ToolCallId; readonly ids: ReadonlySet<MessageId> } | undefined
  agentCtx.on('tools/pre-execute', async (exec, next): Promise<PreToolDecision> => {
    if (exec.name !== 'wait_agent' || exec.agent !== agent) return next()
    const seen = reported?.rootCallId === exec.rootCallId ? reported.ids : undefined
    if (agent.inbox.nextStep.some(message => seen?.has(message.id) !== true)) return next()
    const subagents = ctx.get('subagents') as SubagentLifecycle | undefined
    if ((subagents?.capacityOf?.(agent).running ?? 0) > 0) return next()
    const jobs = ctx.get('jobs') as JobsLookup | undefined
    if (
      jobs?.list?.(agent.id).some(
        job => job.attached !== true
          && job.owner === agent.id
          && (job.status === 'running' || job.status === 'stopping'),
      ) === true
    ) {
      return next()
    }
    return {
      kind: 'deny',
      reason: WAIT_NO_LOCAL_WAKE_SOURCE_REASON,
      info: { name: 'AgentWaitError', code: 'WAIT_NO_LOCAL_WAKE_SOURCE' },
    }
  })
  agentCtx.on('tools/post-execute', async (exec, result, next): Promise<PostToolDecision> => {
    if (
      exec.name === 'wait_agent'
      && exec.agent === agent
      && !result.isError
      && typeof result.value === 'object'
      && result.value !== null
      && 'timedOut' in result.value
      && result.value.timedOut === false
    ) {
      reported = {
        rootCallId: exec.rootCallId,
        ids: new Set(agent.inbox.nextStep.map(message => message.id)),
      }
    }
    return next()
  })
}

/** Read a structured string error code from an unknown rejection value. */
function errorCodeOf(error: unknown): string | undefined {
  if (typeof error === 'object' && error !== null && 'code' in error && typeof error.code === 'string') {
    return error.code
  }
  return undefined
}

/**
 * Install switch notices, optionally mount an agent preset, register the
 * `wait_agent` boundary prompt and guard, and mount the requested MCP clients
 * in the unpublished Agent scope.
 * @param ctx - ACP plugin context carrying the optional preset registry.
 * @param agentCtx - unpublished Agent scope.
 * @param agent - exact root Agent owned by this ACP session.
 * @param presetPlan - resolved preset composition plan for this session.
 * @param options - workspace and MCP servers requested for the session.
 */
async function composeAgent(
  ctx: Context,
  agentCtx: Context,
  agent: Agent,
  presetPlan: AcpPresetPlan,
  options: AcpSessionBuildOptions,
): Promise<void> {
  installModelSelection(agentCtx)
  if (presetPlan.kind === 'compose') {
    const presets = ctx.get('agentPresets')
    if (presets === undefined) {
      throw invalidParams(`agent preset "${presetPlan.presetId}" requires the agentPresets service`)
    }
    try {
      await presets.mount(agentCtx, presetPlan.presetId)
    } catch (error: unknown) {
      const code = errorCodeOf(error)
      if (code === 'agent-preset/not-found' || code === 'agent-preset/invalid') {
        throw invalidParams((error as Error).message)
      }
      throw error
    }
  }
  agentCtx.systemPrompt.section({
    name: WAIT_AGENT_BOUNDARY_SECTION,
    order: agentCtx.systemPrompt.getSectionOrder('TOOL_SUBAGENT'),
    interpolate: false,
    text: context => agentCtx.tools.get('wait_agent', context.scope ?? agent) !== undefined
      ? WAIT_AGENT_BOUNDARY_TEXT
      : '',
  })
  if (!options.promptSteer) {
    installWaitAgentGuard(ctx, agentCtx, agent)
  }
  if (options.appendSystemPrompt !== undefined) {
    // Same section name on every create, resume, and load: identical text is not
    // re-admitted, so a restored session never sees the same rule twice.
    agentCtx.systemPrompt.section({
      name: APPEND_SYSTEM_PROMPT_SECTION,
      order: agentCtx.systemPrompt.getSectionOrder('DEPLOYMENT_PERSONA_SUFFIX'),
      interpolate: false,
      text: options.appendSystemPrompt,
    })
  }
  await mountAcpMcpServers(agentCtx, options.mcpServers, options.cwd)
}

/**
 * Per-session ACP module. It owns the unpublished Agent composition, model
 * configuration view, one-prompt admission slot, ordered standard updates,
 * and memoized quiescent teardown.
 */
export class AcpSession {
  /** The exact top-level Agent owned by this ACP session. */
  readonly agent: Agent
  private readonly modelControl: AcpModelControl
  private readonly outputQueue: (OutputEntry | undefined)[] = []
  private outputHead = 0
  private outputDrain: Promise<void> | undefined
  private outputPauses: Set<Promise<void>> | undefined
  private activeStream: ActiveStreamAttempt | undefined
  private inflight: InflightPrompt | undefined
  private closing: Promise<void> | undefined

  private constructor(
    private readonly ctx: Context,
    handle: AgentHandle,
    private readonly streamAssistantChunks: boolean,
    private readonly notify: (notification: SessionNotification) => Promise<void>,
  ) {
    this.agent = handle.agent
    this.modelControl = new AcpModelControl(ctx.llm, handle.agent.model)
    this.disposeAgent = () => handle.dispose()
  }

  private readonly disposeAgent: () => Promise<void>

  /**
   * Compose a fresh Agent and all requested MCP clients before publication.
   * @param ctx - ACP plugin context with Agent, LLM, and persistence services.
   * @param options - fresh session identity, workspace, route, MCP, and notifier.
   * @returns the fully composed per-session module.
   */
  static async create(ctx: Context, options: CreateAcpSessionOptions): Promise<AcpSession> {
    // The header records the canonical spelling of the workspace; see SessionHeader.cwd.
    const fs = ctx.get('fs')
    const cwd = fs === undefined ? options.cwd : fs.processPath(await fs.resolve(options.cwd, { signal: options.signal }))
    const handle = await ctx.agents.create({
      sessionId: options.sessionId,
      meta: options.presetPlan.kind === 'compose'
        ? { cwd, agentPreset: options.presetPlan.presetId }
        : { cwd },
      agentOptions: options.agentOptions,
      signal: options.signal,
      setup: (agentCtx, agent) => composeAgent(ctx, agentCtx, agent, options.presetPlan, options),
    })
    return new AcpSession(ctx, handle, options.streamAssistantChunks, options.notify)
  }

  /**
   * Restore a persisted Agent and compose the request's fresh MCP connections.
   * The Session's recorded model selection survives; deployment options supply
   * the route only when the Session records neither a selection nor a request.
   * @param ctx - ACP plugin context with Agent, LLM, and persistence services.
   * @param options - persisted identity, workspace, initial route, MCP, and notifier.
   * @returns the restored per-session module.
   */
  static async resume(ctx: Context, options: ResumeAcpSessionOptions): Promise<AcpSession> {
    const handle = await ctx.agents.resume({
      resumeSessionId: options.sessionId,
      agentOptions: options.agentOptions,
      signal: options.signal,
      setup: async (agentCtx, agent) => {
        const presetPlan = await options.resolvePresetPlan(agent.session)
        await composeAgent(ctx, agentCtx, agent, presetPlan, options)
      },
    })
    return new AcpSession(ctx, handle, options.streamAssistantChunks, options.notify)
  }

  /**
   * Whether this module owns an exact Agent reference.
   * @param agent - Agent observed on a scoped runtime event.
   * @returns true only for this session's owned Agent.
   */
  owns(agent: Agent): boolean {
    return this.agent === agent
  }

  /**
   * Whether this module owns an exact Session reference.
   * @param session - Session observed on a durable event.
   * @returns true only for this session's owned Session.
   */
  ownsSession(session: Session): boolean {
    return this.agent.session === session
  }

  /**
   * Return the complete standard model configuration state.
   * @param signal - optional request cancellation.
   * @returns provider-grouped model and exact-model reasoning options.
   */
  configOptions(signal?: AbortSignal): Promise<SessionConfigOption[]> {
    this.assertActive()
    return this.modelControl.options(signal)
  }

  /**
   * Apply one standard configuration option from the next model step.
   * @param configId - advertised standard option id.
   * @param value - selected standard option value.
   * @param signal - optional request cancellation.
   * @returns the complete resulting option state.
   */
  setConfig(configId: string, value: unknown, signal?: AbortSignal): Promise<SessionConfigOption[]> {
    this.assertActive()
    return this.modelControl.set(configId, value, signal)
  }

  /**
   * Return the standard mode state for this session's permission preset.
   * @returns the advertised modes and the current one, or undefined when this
   *   deployment mounts no permission preset service.
   */
  modes(): SessionModeState | undefined {
    return modeState(currentMode(this.ctx, this.agent.session))
  }

  /**
   * Switch this session's mode through its permission preset and announce it.
   * @param modeId - advertised mode id from `session/set_mode`.
   * @returns the mode now in effect.
   * @throws RequestError when modes are unavailable or the id is unknown.
   */
  setMode(modeId: string): SessionModeId {
    this.assertActive()
    let applied: SessionModeId
    try {
      applied = applyMode(this.ctx, this.agent.session, modeId)
    } catch (error: unknown) {
      throw invalidParams((error as Error).message)
    }
    this.enqueueTask(() => this.sendUpdate({ sessionUpdate: 'current_mode_update', currentModeId: applied }))
    return applied
  }

  /**
   * Replay committed history to the client for `session/load`.
   * @returns resolution once every replayed notification is written.
   */
  async replay(): Promise<void> {
    this.assertActive()
    const updates = await historyUpdates(this.ctx, await this.agent.session.readEvents())
    this.enqueueTask(async () => {
      for (const update of updates) await this.sendUpdate(update)
    })
    await this.drainUpdates()
  }

  /** Resolve topology state off-chain, then serialize its notification without blocking execution updates. */
  topologyChanged(): void {
    if (this.closing !== undefined) return
    void this.modelControl.options()
      .then((configOptions) => {
        if (this.closing !== undefined) return
        this.enqueueTask(() => this.sendUpdate({ sessionUpdate: 'config_option_update', configOptions }))
      })
      /* v8 ignore start -- option discovery contains per-provider failure. */
      .catch((error: unknown) => {
        this.ctx.logger.warn(`acp: config-option update failed: ${errorChain(error)}`)
      })
    /* v8 ignore stop */
  }

  /**
   * Admit one prompt and settle after the root, descendants, and updates finish.
   * @param params - standard ACP prompt request for this session.
   * @param imageEnabled - connection capability advertised at initialization.
   * @param requestSignal - JSON-RPC request cancellation signal.
   * @param pauseForCancellation - the connection's response barrier factory; when omitted, cancellation only drains the update queue.
   * @returns the correlated standard stop reason after ordered updates drain.
   */
  async prompt(
    params: PromptRequest,
    imageEnabled: boolean,
    requestSignal?: AbortSignal,
    pauseForCancellation?: () => CancellationPause | undefined,
  ): Promise<PromptResponse> {
    this.assertActive()
    if (this.inflight !== undefined) throw invalidParams('a prompt is already in flight for this session')
    const completion = Promise.withResolvers<StopReason>()
    const admission = Promise.withResolvers<void>()
    const admissionController = new AbortController()
    const inflight: InflightPrompt = {
      resolve: completion.resolve,
      reject: completion.reject,
      messageId: undefined,
      messageQueued: false,
      turn: undefined,
      endReason: undefined,
      admissionDone: admission.promise,
      finishAdmission: admission.resolve,
      admissionController,
      cancellationDone: Promise.withResolvers<void>(),
      pauseForCancellation,
      cancelStartedIdle: false,
      cancellationDrainStarted: false,
      settlementStarted: false,
      outputError: undefined,
      agentError: undefined,
    }
    this.inflight = inflight
    const onRequestAbort = (): void => { this.cancelPrompt('ACP prompt request cancelled') }
    requestSignal?.addEventListener('abort', onRequestAbort, { once: true })
    /* v8 ignore next -- the SDK dispatches a live signal, then notifies abort through its listener. */
    if (requestSignal?.aborted === true) onRequestAbort()
    try {
      let admissionFailure: unknown
      const promptSelection = this.agent.model.current()
      try {
        if (this.ctx.agents.get(this.agent.id) !== this.agent) {
          throw internalError('prompt was not queued: the agent was disposed outside the bridge')
        }
        const content = await admitAcpPrompt(
          this.ctx,
          promptSelection,
          params.prompt,
          imageEnabled,
          admissionController.signal,
        )
        admissionController.signal.throwIfAborted()
        if (this.ctx.agents.get(this.agent.id) !== this.agent) {
          throw internalError('prompt was not queued: the agent was disposed outside the bridge')
        }
        const message = createUserMessage({
          content,
          source: { kind: 'user' },
        })
        inflight.messageId = message.id
        inflight.messageQueued = true
        try {
          this.agent.followup(message)
        } catch (error: unknown) {
          inflight.messageQueued = false
          throw error
        }
      } catch (error: unknown) {
        admissionFailure = error
      } finally {
        inflight.finishAdmission()
      }

      if (inflight.admissionController.signal.aborted) {
        this.settleAfterQuiescence(inflight)
        return await this.response(completion.promise)
      }
      if (admissionFailure !== undefined) {
        this.inflight = undefined
        if (admissionFailure instanceof AcpContentError) {
          throw admissionFailure.kind === 'invalid'
            ? invalidParams(admissionFailure.message)
            : internalError(admissionFailure.message)
        }
        if (admissionFailure instanceof RequestError) throw admissionFailure
        throw internalError(`prompt was not queued: ${(admissionFailure as Error).message}`)
      }

      this.settleAfterQuiescence(inflight)
      return await this.response(completion.promise)
    } finally {
      requestSignal?.removeEventListener('abort', onRequestAbort)
    }
  }

  /**
   * Inject mid-turn user input into the currently claimed turn's next-step inbox
   * and return immediately once queued.
   * @param prompt - validated ACP content blocks in wire order.
   * @param imageEnabled - connection capability advertised at initialization.
   * @param assertBridgeOpen - throws `-32603` when the ACP bridge has been disposed.
   * @param requestSignal - JSON-RPC request cancellation signal.
   * @returns fast-ack confirmation carrying the queued user message id.
   */
  async steer(
    prompt: readonly AcpContentBlock[],
    imageEnabled: boolean,
    assertBridgeOpen: () => void,
    requestSignal?: AbortSignal,
  ): Promise<SteerSessionResponse> {
    if (this.closing !== undefined) {
      throw steerUnavailable('closing', `session is closing: ${this.agent.session.id}`)
    }
    const captured = this.inflight
    if (captured === undefined) {
      throw steerUnavailable('idle', `no prompt is in flight for session: ${this.agent.session.id}`)
    }
    this.assertSteerReady(captured, requestSignal)

    const combinedSignal = requestSignal === undefined
      ? captured.admissionController.signal
      : AbortSignal.any([requestSignal, captured.admissionController.signal])
    let content: ContentBlock[]
    try {
      content = await admitAcpPrompt(
        this.ctx,
        this.agent.model.current(),
        prompt,
        imageEnabled,
        combinedSignal,
      )
    } catch (error: unknown) {
      assertBridgeOpen()
      this.assertSteerClosingOrCancelling(captured, requestSignal)
      if (error instanceof AcpContentError) {
        throw error.kind === 'invalid' ? invalidParams(error.message) : internalError(error.message)
      }
      throw internalError(`steer was not queued: ${errorChain(error)}`)
    }

    assertBridgeOpen()
    this.assertSteerClosingOrCancelling(captured, requestSignal)
    this.assertSteerReady(captured, requestSignal)
    const message = createUserMessage({
      content,
      source: { kind: 'user' },
    })
    try {
      this.agent.steer(message)
    } catch (error: unknown) {
      throw internalError(`steer was not queued: ${errorChain(error)}`)
    }
    return { accepted: true, messageId: message.id }
  }

  /** Throw `-32010` when the session is closing or the turn/steer request was cancelled. */
  private assertSteerClosingOrCancelling(captured: InflightPrompt, requestSignal?: AbortSignal): void {
    if (this.closing !== undefined) {
      throw steerUnavailable('closing', `session is closing: ${this.agent.session.id}`)
    }
    if (captured.admissionController.signal.aborted || requestSignal?.aborted === true) {
      throw steerUnavailable('cancelling', `prompt is being cancelled for session: ${this.agent.session.id}`)
    }
  }

  /** Validate all atomic steer admission gates without yielding before `agent.steer()`. */
  private assertSteerReady(captured: InflightPrompt, requestSignal?: AbortSignal): void {
    if (this.closing !== undefined) {
      throw steerUnavailable('closing', `session is closing: ${this.agent.session.id}`)
    }
    if (this.inflight !== captured) {
      throw this.inflight === undefined
        ? steerUnavailable('idle', `no prompt is in flight for session: ${this.agent.session.id}`)
        : steerUnavailable('ending', `prompt turn has changed for session: ${this.agent.session.id}`)
    }
    if (!captured.messageQueued || captured.turn === undefined) {
      throw steerUnavailable('admitting', `prompt is still being admitted for session: ${this.agent.session.id}`)
    }
    if (captured.admissionController.signal.aborted || requestSignal?.aborted === true) {
      throw steerUnavailable('cancelling', `prompt is being cancelled for session: ${this.agent.session.id}`)
    }
    if (captured.endReason !== undefined || captured.agentError !== undefined || !this.agent.canSteer) {
      throw steerUnavailable('ending', `prompt turn is ending for session: ${this.agent.session.id}`)
    }
    if (this.ctx.agents.get(this.agent.id) !== this.agent) {
      throw internalError('steer was not queued: the agent was disposed outside the bridge')
    }
  }

  /** Cancel the active prompt, or autonomous work when no ACP prompt exists. */
  cancel(): void {
    const inflight = this.inflight
    this.cancelPrompt('ACP prompt cancelled')
    if (inflight === undefined) this.agent.cancel({ kind: 'user' })
  }

  /**
   * Project transient frames from the exact owned Agent without waiting on the transport.
   * @param frame - an attempt marker or a chunk in model stream order.
   */
  onAssistantStream(frame: AssistantStreamFrame): void {
    if (!this.streamAssistantChunks) return
    if (frame.type === 'start') {
      this.activeStream = {
        attemptId: frame.attemptId,
        turn: frame.turn,
        step: frame.step,
        messageId: randomUUID(),
        blockOrder: [],
        blocksByIndex: new Map(),
        frontier: 0,
        settled: false,
      }
      return
    }
    const attempt = this.activeStream
    if (attempt?.attemptId !== frame.attemptId) return
    if (frame.type === 'end') {
      this.activeStream = undefined
      return
    }
    if (!attempt.settled) this.onStreamChunk(attempt, frame.chunk)
  }

  /**
   * Process one durable event and enqueue its standard ACP projections.
   * @param session - exact event-owning Session.
   * @param event - committed durable event.
   */
  onSessionEvent(session: Session, event: SessionEvent): void {
    if (event.type === 'turn/start' && this.inflight?.turn !== undefined) {
      this.inflight.turn = event.data.turn
      this.inflight.endReason = undefined
    }
    try {
      if (event.type === 'assistant/message') {
        const inflight = this.inflight?.turn === event.data.turn ? this.inflight : undefined
        const attempt = this.activeStream
        if (attempt !== undefined && !attempt.settled && attempt.turn === event.data.turn && attempt.step === event.data.step) {
          this.commitStream(attempt, event, inflight)
          if (event.data.usage !== undefined) {
            this.enqueueTask(async () => {
              try {
                const usage = usageUpdate(this.ctx, session, event)
                if (usage !== undefined) await this.sendUpdate(usage)
              } catch (error: unknown) {
                this.recordStreamError(attempt, error as Error)
              }
            })
          }
        } else {
          this.enqueueTask(async () => {
            try {
              for (const update of await assistantUpdates(this.ctx, session, event)) await this.sendUpdate(update)
            } catch (error: unknown) {
              this.reportAssistantError(error as Error, inflight)
            }
          })
        }
      } else if (event.type === 'tool/call') {
        this.enqueueTask(() => this.sendUpdate(toolCallUpdate(event)))
      } else if (event.type === 'tool/result') {
        this.enqueueTask(async () => this.sendUpdate(await toolResultUpdate(this.ctx, event)))
      }
    } finally {
      const inflight = this.inflight
      if (inflight !== undefined && event.type === 'turn/end' && inflight.turn === event.data.turn) {
        inflight.endReason = event.data.reason
        inflight.agentError = undefined
      }
    }
  }

  private liveBlock(attempt: ActiveStreamAttempt, index: number, kind: LiveBlockState['kind']): LiveBlockState {
    let block = attempt.blocksByIndex.get(index)
    if (block === undefined) {
      block = { kind, emittedText: '', bufferedText: '' }
      attempt.blocksByIndex.set(index, block)
      attempt.blockOrder.push(index)
    }
    return block
  }

  private onStreamChunk(attempt: ActiveStreamAttempt, chunk: StreamChunk): void {
    switch (chunk.type) {
      case 'block-start':
        this.liveBlock(attempt, chunk.index, chunk.blockType)
        break
      case 'tool-call-delta':
        this.liveBlock(attempt, chunk.index, 'tool-call')
        break
      case 'text-delta':
      case 'reasoning-delta': {
        const kind = chunk.type === 'text-delta' ? 'text' : 'reasoning'
        const block = this.liveBlock(attempt, chunk.index, kind)
        if (block.closedBlock !== undefined || chunk.text === '') break
        if (attempt.blockOrder[attempt.frontier] === chunk.index) {
          this.emitStreamText(attempt, block, kind, chunk.text)
        } else {
          block.bufferedText += chunk.text
        }
        break
      }
      case 'block-end': {
        const block = this.liveBlock(attempt, chunk.index, chunk.block.type)
        if (block.closedBlock !== undefined) break
        block.closedBlock = chunk.block
        block.bufferedText = ''
        if (attempt.blockOrder[attempt.frontier] === chunk.index) this.flushStreamFrontier(attempt)
        break
      }
      case 'usage':
      case 'finish':
        break
    }
  }

  private flushStreamFrontier(attempt: ActiveStreamAttempt): void {
    for (let index = attempt.blockOrder[attempt.frontier]; index !== undefined; index = attempt.blockOrder[++attempt.frontier]) {
      const block = this.requireLiveBlock(attempt, index)
      if (block.closedBlock === undefined) {
        if (block.bufferedText !== '' && isTextKind(block.kind)) {
          this.emitStreamText(attempt, block, block.kind, block.bufferedText)
          block.bufferedText = ''
        }
        break
      }
      this.completeStreamBlock(attempt, block, block.closedBlock)
    }
  }

  /** Each index in blockOrder has a corresponding state. */
  private requireLiveBlock(attempt: ActiveStreamAttempt, index: number): LiveBlockState {
    const block = attempt.blocksByIndex.get(index)
    if (block === undefined) throw internalError(`missing ACP live block for index ${index}`)
    return block
  }

  private emitStreamText(attempt: ActiveStreamAttempt, block: LiveBlockState, kind: TextKind, text: string): void {
    if (block.emittedKind !== undefined && block.emittedKind !== kind) {
      this.streamDiverged(attempt)
      return
    }
    block.emittedKind = kind
    block.emittedText += text
    const sessionUpdate = kind === 'reasoning' ? 'agent_thought_chunk' : 'agent_message_chunk'
    const { messageId } = attempt
    if (this.outputQueue.length > this.outputHead) {
      const tail = this.outputQueue.at(-1)
      if (tail?.kind === 'chunk' && tail.sessionUpdate === sessionUpdate && tail.messageId === messageId) {
        tail.text += text
        return
      }
    }
    this.enqueueOutput({ kind: 'chunk', sessionUpdate, messageId, text })
  }

  private completeStreamBlock(attempt: ActiveStreamAttempt, live: LiveBlockState, block: ContentBlock): void {
    if (live.emittedKind !== undefined && live.emittedKind !== block.type) {
      this.streamDiverged(attempt)
      return
    }
    if (live.emittedImage !== undefined) {
      if (block.type !== 'image' || block.attachment.attachmentId !== live.emittedImage.attachment.attachmentId) {
        this.streamDiverged(attempt)
      }
      return
    }
    if (block.type === 'text' || block.type === 'reasoning') {
      if (!block.text.startsWith(live.emittedText)) {
        this.streamDiverged(attempt)
      } else if (block.text.length > live.emittedText.length) {
        this.emitStreamText(attempt, live, block.type, block.text.slice(live.emittedText.length))
      }
    } else if (block.type === 'image') {
      live.emittedImage = block
      this.enqueueTask(async () => {
        try {
          const content = await assistantBlockToAcp(this.ctx, block)
          if (content !== undefined) {
            await this.sendUpdate({ sessionUpdate: 'agent_message_chunk', messageId: attempt.messageId, content })
          }
        } catch (error: unknown) {
          const failure = error as Error
          if (live.imageCommitted === true) this.reportAssistantError(failure, attempt.committedInflight)
          else live.imageError = failure
        }
      })
    }
  }

  private commitStream(
    attempt: ActiveStreamAttempt,
    event: SessionEvent<'assistant/message'>,
    inflight: InflightPrompt | undefined,
  ): void {
    attempt.settled = true
    if (inflight !== undefined) attempt.committedInflight = inflight
    if (attempt.outputError !== undefined) this.reportAssistantError(attempt.outputError, inflight)

    // Match visible blocks in first-seen order. Interruption retains only non-blank text and reasoning.
    const content = event.data.message.content
    let position = 0
    let block = content[position]
    for (const index of attempt.blockOrder) {
      const live = this.requireLiveBlock(attempt, index)
      const closed = live.closedBlock
      const kind = closed?.type ?? live.kind
      if (!isTextKind(kind) && kind !== 'image') continue
      if (event.data.interrupted === true) {
        if (kind === 'image') continue
        const text = closed?.type === 'text' || closed?.type === 'reasoning'
          ? closed.text
          : live.emittedText + live.bufferedText
        if (text.trim() === '') continue
      }
      while (block !== undefined && !isTextKind(block.type) && block.type !== 'image') {
        block = content[++position]
      }
      if (block?.type !== kind) {
        this.streamDiverged(attempt)
        return
      }
      this.completeStreamBlock(attempt, live, block)
      if (block.type === 'image' && live.emittedImage?.attachment.attachmentId === block.attachment.attachmentId) {
        live.imageCommitted = true
        if (live.imageError !== undefined) this.reportAssistantError(live.imageError, inflight)
      }
      block = content[++position]
    }
    while (block !== undefined) {
      if (isTextKind(block.type) || block.type === 'image') {
        this.streamDiverged(attempt)
        return
      }
      block = content[++position]
    }
  }

  private streamDiverged(attempt: ActiveStreamAttempt): void {
    if (attempt.outputError !== undefined) return
    this.recordStreamError(attempt, /* plain-error: ACP cannot retract an already enqueued block prefix. */ new Error(
      'streamed assistant block diverged from authoritative block-end',
    ))
  }

  private recordStreamError(attempt: ActiveStreamAttempt, failure: Error): void {
    if (attempt.outputError !== undefined) return
    attempt.outputError = failure
    if (attempt.settled) this.reportAssistantError(failure, attempt.committedInflight)
  }

  private reportAssistantError(failure: Error, inflight: InflightPrompt | undefined): void {
    if (inflight !== undefined) inflight.outputError ??= failure
    this.ctx.logger.warn(`acp: assistant output conversion failed: ${errorChain(failure)}`)
  }

  /**
   * Correlate an accepted user message with its Agent turn.
   * @param message - claimed durable inbox message.
   * @param turn - allocated Agent turn.
   */
  onInboxClaimed(message: UserMessage, turn: number): void {
    if (this.inflight !== undefined && this.inflight.messageId === message.id) this.inflight.turn = turn
  }

  /**
   * Correlate an Agent interval failure with the active ACP prompt.
   * @param error - original same-process failure.
   */
  onAgentError(error: unknown): void {
    const inflight = this.inflight
    if (inflight === undefined || !inflight.messageQueued) return
    // A later committed turn/end supersedes this live failure. Failed turn
    // start/end appends have no terminal record and keep the failure observable.
    inflight.agentError = new Error(errorChain(error))
    this.settleAfterQuiescence(inflight)
  }

  /**
   * Complete cancelled activity without following a later root driver.
   * @param status - the emitted transition, which may precede a reentrant wake.
   */
  onAgentStatus(status: AgentStatus): void {
    const inflight = this.inflight
    if (inflight === undefined || !inflight.messageQueued || !inflight.admissionController.signal.aborted) return
    // Maintenance remains publicly idle; its next running transition belongs
    // to work released after the maintenance task finished.
    if (status === 'idle' || inflight.cancelStartedIdle) this.finishCancellation(inflight)
  }

  /**
   * Await every update queued before this call, without waiting for later updates.
   * @returns the completion of the current FIFO checkpoint.
   */
  drainUpdates(): Promise<void> {
    return this.outputCheckpoint()
  }

  private outputCheckpoint(pause?: CancellationPause): Promise<void> {
    if (pause === undefined && this.outputDrain === undefined) return RESOLVED_VOID
    const checkpoint = Promise.withResolvers<void>()
    this.enqueueOutput({ kind: 'checkpoint', resolve: checkpoint.resolve, pause })
    return checkpoint.promise
  }

  private enqueueTask(run: () => Promise<void>): void {
    this.enqueueOutput({ kind: 'task', run })
  }

  private enqueueOutput(entry: OutputEntry): void {
    this.outputQueue.push(entry)
    this.outputDrain ??= RESOLVED_VOID.then(() => this.runOutputQueue())
  }

  private sendUpdate(update: SessionUpdate): Promise<void> {
    return this.notify({ sessionId: this.agent.session.id, update })
  }

  private async runOutputQueue(): Promise<void> {
    while (true) {
      const entry = this.outputQueue[this.outputHead]
      if (entry === undefined) break
      if (entry.kind !== 'checkpoint' && this.outputPauses !== undefined) {
        for (const pause of this.outputPauses) await pause
      }
      this.outputQueue[this.outputHead++] = undefined
      if (this.outputHead >= 64 && this.outputHead * 2 >= this.outputQueue.length) {
        this.outputQueue.splice(0, this.outputHead)
        this.outputHead = 0
      }
      if (entry.kind === 'checkpoint') {
        const pause = entry.pause
        if (pause !== undefined && !pause.released) {
          // An empty drain can still complete while the response waits for the writer.
          const pending = this.outputPauses ??= new Set()
          pending.add(pause.promise)
          void pause.promise.then(() => {
            pending.delete(pause.promise)
            if (pending.size === 0) this.outputPauses = undefined
          })
        }
        entry.resolve()
        continue
      }
      try {
        if (entry.kind === 'task') {
          await entry.run()
        } else {
          await this.sendUpdate({
            sessionUpdate: entry.sessionUpdate,
            messageId: entry.messageId,
            content: { type: 'text', text: entry.text },
          })
        }
      } catch (error: unknown) {
        this.ctx.logger.warn(`acp: session update failed: ${errorChain(error)}`)
      }
    }
    this.outputQueue.length = 0
    this.outputHead = 0
    this.outputDrain = undefined
  }

  /**
   * Cancel, drain, flush, and dispose this session once.
   * @param detail - cancellation detail for any prompt still in admission.
   * @returns the shared quiescent teardown promise.
   */
  close(detail: string): Promise<void> {
    if (this.closing !== undefined) return this.closing
    this.closing = (async () => {
      const failures: unknown[] = []
      const inflight = this.inflight
      this.cancelPrompt(detail)
      if (inflight === undefined || !inflight.messageQueued) this.agent.cancel({ kind: 'user' })
      try {
        await inflight?.admissionDone
        await this.agent.whenIdle()
        await this.drainUpdates()
      } catch (error: unknown) {
        failures.push(new Error('ACP session activity drain failed', { cause: error }))
      }
      const subagents = this.ctx.get('subagents') as SubagentLifecycle | undefined
      try {
        await subagents?.drainDescendants([this.agent])
      } catch (error: unknown) {
        this.ctx.logger.warn(`acp: subagent teardown failed: ${errorChain(error)}`)
        failures.push(new Error('subagent teardown failed', { cause: error }))
      }
      try {
        await this.ctx.sessions.flush(this.agent.session)
      } catch (error: unknown) {
        failures.push(new Error('ACP session persistence flush failed', { cause: error }))
      }
      try {
        await this.disposeAgent()
      } catch (error: unknown) {
        failures.push(error)
      }
      if (failures.length === 1) throw failures[0]
      /* v8 ignore start -- independent teardown failures can aggregate only under multiple simultaneous provider faults. */
      if (failures.length > 1) {
        throw new AggregateError(failures, `ACP session teardown failed: ${failures.map(errorChain).join('; ')}`)
      }
      /* v8 ignore stop */
    })()
    return this.closing
  }

  /**
   * Wrap one settled stop reason with the session's cumulative token usage.
   * @param stopReason - the stop reason the prompt settled with.
   * @returns the standard prompt response; usage is omitted when unmeasured.
   */
  private async response(stopReason: Promise<StopReason>): Promise<PromptResponse> {
    const reason = await stopReason
    const usage = this.usage()
    return { stopReason: reason, ...usage === undefined ? {} : { usage } }
  }

  /**
   * Project cumulative provider usage into the standard ACP buckets.
   * The four buckets are disjoint session totals over every completed attempt.
   * @returns the usage report, or undefined when no attempt reported usage.
   */
  private usage(): Usage | undefined {
    const totals = this.ctx.get('sessionProjections')?.snapshot(this.agent.session).values.tokenUsage
    /* v8 ignore next -- a deployment that mounts no session-projection service reports no usage */
    if (totals === undefined) return undefined
    const totalTokens = totals.uncachedInputTokens + totals.outputTokens + totals.cacheReadTokens + totals.cacheWriteTokens
    // An all-zero fold means no attempt reported usage; reporting it would claim a cost that never happened.
    if (totalTokens === 0) return undefined
    return {
      inputTokens: totals.uncachedInputTokens,
      outputTokens: totals.outputTokens,
      cachedReadTokens: totals.cacheReadTokens,
      cachedWriteTokens: totals.cacheWriteTokens,
      totalTokens,
    }
  }

  private assertActive(): void {
    if (this.closing !== undefined) throw invalidParams(`session is closing: ${this.agent.session.id}`)
  }

  private cancelPrompt(detail: string): void {
    const inflight = this.inflight
    if (inflight === undefined) return
    const firstCancellation = !inflight.admissionController.signal.aborted
    if (firstCancellation) inflight.cancelStartedIdle = this.agent.status === 'idle'
    inflight.admissionController.abort(new Error(detail))
    this.settleAfterQuiescence(inflight)
    if (!inflight.messageQueued) {
      inflight.cancellationDone.resolve()
      return
    }
    this.agent.cancel({ kind: 'user' })
    if (firstCancellation) {
      const done = inflight.cancellationDone
      // Plugin disposal can detach status observers before this activity retires.
      void this.agent.whenIdle().then(() => { this.finishCancellation(inflight) }, done.reject)
    }
  }

  private finishCancellation(inflight: InflightPrompt): void {
    // Settlement can reject before the Agent reaches idle; no response follows that retired prompt.
    if (this.inflight !== inflight || inflight.cancellationDrainStarted) return
    inflight.cancellationDrainStarted = true
    inflight.cancellationDone.resolve(this.outputCheckpoint(inflight.pauseForCancellation?.()))
  }

  private settleAfterQuiescence(inflight: InflightPrompt): void {
    if (inflight.settlementStarted) return
    inflight.settlementStarted = true
    void (async () => {
      await inflight.admissionDone
      if (inflight.messageQueued) {
        const subagents = this.ctx.get('subagents') as SubagentLifecycle | undefined
        const cancelled = inflight.cancellationDone.promise
        const isCancelled = (): boolean => inflight.admissionController.signal.aborted
        const idleAt = (seq: Session['seq']): boolean => this.agent.status === 'idle' && this.agent.session.seq === seq
        while (true) {
          await Promise.race([this.agent.whenIdle(), cancelled])
          if (isCancelled()) break
          const idleSeq = this.agent.session.seq
          const children = await Promise.race([subagents?.waitForTreeWork(this.agent), cancelled])
          if (isCancelled()) break
          if (children || !idleAt(idleSeq)) continue
          await Promise.race([this.drainUpdates(), cancelled])
          if (isCancelled() || idleAt(idleSeq)) break
        }
        if (isCancelled()) await cancelled
      }
      /* v8 ignore next -- this prompt owns the slot until this exact settlement clears it. */
      if (this.inflight !== inflight) return
      this.inflight = undefined
      if (inflight.admissionController.signal.aborted) {
        inflight.resolve('cancelled')
        return
      }
      if (inflight.outputError !== undefined) {
        inflight.reject(internalError(`assistant output delivery failed: ${inflight.outputError.message}`))
        return
      }
      if (inflight.agentError !== undefined) {
        inflight.reject(internalError(`turn failed: ${inflight.agentError.message}`))
        return
      }
      const end = inflight.endReason
      if (end === undefined) {
        inflight.resolve('cancelled')
      } else if (end.kind === 'error') {
        inflight.reject(internalError(`turn failed: ${end.error.message}`))
      } else {
        inflight.resolve(turnEndToStopReason(end))
      }
    })()
      /* v8 ignore start -- admissionDone only resolves; idle/output gates contain their own failures. */
      .catch((error: unknown) => {
        if (this.inflight !== inflight) return
        this.inflight = undefined
        inflight.reject(internalError(`prompt settlement failed: ${errorChain(error)}`))
      })
    /* v8 ignore stop */
  }
}
