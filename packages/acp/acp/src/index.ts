/**
 * Automation-only Agent Client Protocol server over JSON-RPC stdio.
 *
 * The bridge exposes persistent harness sessions to trusted programmatic
 * clients. It carries standard configuration, MCP mounts, prompt content,
 * semantic updates, cancellation, and one-shot permission decisions;
 * presentation and human-interaction features stay with the harness's UI modules.
 *
 * @module @deepseek-ai/dsh-acp
 */

import type { Context } from '@deepseek-ai/cordis'
import { Buffer } from 'node:buffer'
import { randomUUID } from 'node:crypto'
import { realpath } from 'node:fs/promises'
import { isAbsolute, resolve } from 'node:path'
import { Readable, Writable } from 'node:stream'
import Schema from '@deepseek-ai/schemastery'
import { z } from 'zod'
import { brandString } from '@deepseek-ai/dsh-brand'
import { errorChain } from '@deepseek-ai/dsh-llm'
import {
  agent as createAcpAgentApp,
  methods,
  ndJsonStream,
  PROTOCOL_VERSION,
  RequestError,
  type AgentContext,
  type AuthenticateRequest,
  type CancelNotification,
  type CloseSessionRequest,
  type CloseSessionResponse,
  type ContentBlock as AcpContentBlock,
  type InitializeRequest,
  type InitializeResponse,
  type ListSessionsRequest,
  type ListSessionsResponse,
  type LoadSessionRequest,
  type LoadSessionResponse,
  type McpServer,
  type NewSessionRequest,
  type NewSessionResponse,
  type PromptRequest,
  type PromptResponse,
  type RequestPermissionRequest,
  type ResumeSessionRequest,
  type ResumeSessionResponse,
  type SessionConfigOption,
  type SessionModeState,
  type SetSessionModeRequest,
  type SetSessionModeResponse,
  type SetSessionConfigOptionRequest,
  type SetSessionConfigOptionResponse,
  type SessionNotification,
  type Stream,
} from '@agentclientprotocol/sdk'
import type {} from '@deepseek-ai/dsh-agent-preset-registry'
import type { Session, SessionId } from '@deepseek-ai/dsh-session'
import type {} from '@deepseek-ai/dsh-session-persistence'
// Declaration-merges the approval waterfall and policy log answered below.
import { setApprovalPolicy } from '@deepseek-ai/dsh-user-approval'
import type { Agent } from '@deepseek-ai/dsh-agent'
import { supportsAcpImagePrompts } from './content.ts'
import { AcpMcpConfigError } from './mcp.ts'
import { currentMode, installModeGate } from './modes.ts'
import { AcpModelConfigError } from './model-control.ts'
import { AcpSession, type AcpPresetPlan, type SteerSessionResponse } from './session.ts'

const DEFAULT_SESSION_LIST_PAGE_SIZE = 100
const DSH_STEER_METHOD = '_dsh/session/steer'
const DSH_STEER_VERSION = 1

const acpMetaSchema = z.record(z.string(), z.unknown()).nullable().optional()
const acpAnnotationsSchema = z.object({
  audience: z.array(z.enum(['assistant', 'user'])).nullable().optional(),
  lastModified: z.string().nullable().optional(),
  priority: z.number().nullable().optional(),
}).nullable().optional()
const acpContentBlockSchema = z.union([
  z.object({
    type: z.literal('text'),
    text: z.string(),
    annotations: acpAnnotationsSchema,
    _meta: acpMetaSchema,
  }),
  z.object({
    type: z.literal('image'),
    data: z.string(),
    mimeType: z.string(),
    uri: z.string().nullable().optional(),
    annotations: acpAnnotationsSchema,
    _meta: acpMetaSchema,
  }),
  z.object({
    type: z.literal('audio'),
    data: z.string(),
    mimeType: z.string(),
    annotations: acpAnnotationsSchema,
    _meta: acpMetaSchema,
  }),
  z.object({
    type: z.literal('resource_link'),
    name: z.string(),
    uri: z.string(),
    description: z.string().nullable().optional(),
    mimeType: z.string().nullable().optional(),
    size: z.number().nullable().optional(),
    title: z.string().nullable().optional(),
    annotations: acpAnnotationsSchema,
    _meta: acpMetaSchema,
  }),
  z.object({
    type: z.literal('resource'),
    resource: z.union([
      z.object({
        uri: z.string(),
        text: z.string(),
        mimeType: z.string().nullable().optional(),
        _meta: acpMetaSchema,
      }),
      z.object({
        uri: z.string(),
        blob: z.string(),
        mimeType: z.string().nullable().optional(),
        _meta: acpMetaSchema,
      }),
    ]),
    annotations: acpAnnotationsSchema,
    _meta: acpMetaSchema,
  }),
])
const steerRequestSchema = z.object({
  sessionId: z.string().min(1),
  prompt: z.array(acpContentBlockSchema).min(1),
  _meta: acpMetaSchema,
})

type ParsedSteerBlock = z.infer<typeof acpContentBlockSchema>

/** Strip optional undefined keys so parsed blocks satisfy exactOptionalPropertyTypes. */
function toAcpContentBlock(block: ParsedSteerBlock): AcpContentBlock {
  switch (block.type) {
    case 'text':
      return { type: 'text', text: block.text }
    case 'image':
      return { type: 'image', data: block.data, mimeType: block.mimeType }
    case 'audio':
      return { type: 'audio', data: block.data, mimeType: block.mimeType }
    case 'resource_link':
      return { type: 'resource_link', name: block.name, uri: block.uri }
    case 'resource':
      return {
        type: 'resource',
        resource: 'text' in block.resource
          ? { uri: block.resource.uri, text: block.resource.text }
          : { uri: block.resource.uri, blob: block.resource.blob },
      }
  }
}

export const name = 'acp'
/** Core services required by the standard automation controls; `tools` receives the session MCP clients' tools. */
export const inject = ['agents', 'llm', 'sessionPersistence', 'sessions', 'tools']

/** Preserve invalid-parameter detail in the SDK wire error message. */
function invalidParams(detail: string): RequestError {
  return RequestError.invalidParams(undefined, detail)
}

/** Preserve failed-turn detail; plain handler errors become a generic wire internal error. */
function internalError(detail: string): RequestError {
  return RequestError.internalError(undefined, detail)
}

/** Plugin config: the provider/model selection and optional preset used for ACP-created agents. */
export interface AcpConfig {
  /** Provider route for created agents. */
  provider?: string
  /** Model name for created agents. */
  model?: string
  /** Agent preset id composed for newly created sessions; omitted uses the registry default or no preset. */
  preset?: string
  /** Maximum summaries returned by one session/list page. */
  sessionListPageSize?: number
  /** Runtime-only transport override; production uses stdio. */
  stream?: Stream
}

export const Config: Schema<AcpConfig> = Schema.object({
  provider: Schema.string(),
  model: Schema.string(),
  preset: Schema.string().description('Configured agent preset id composed for newly created ACP sessions.'),
  sessionListPageSize: Schema.natural().min(1).default(DEFAULT_SESSION_LIST_PAGE_SIZE),
})

/** A cancelled prompt's association with its exact outbound response. */
interface CancelledPromptResponse {
  readonly promise: Promise<void>
  readonly released: boolean
  match(response: PromptResponse): void
  release(): void
}

/** Observe cancelled prompt results before NDJSON serialization, without inspecting inbound traffic. */
function observeCancellationResponses(transport: Stream) {
  const pending = new Set<() => void>()
  const responses = new WeakMap<object, () => void>()
  let closed = false

  const releaseAll = (): void => {
    closed = true
    for (const release of pending) release()
  }

  function begin(): CancelledPromptResponse | undefined {
    if (closed) return undefined
    const { promise, resolve } = Promise.withResolvers<void>()
    let response: PromptResponse | undefined
    const release = (): void => {
      if (!pending.delete(release)) return
      if (response !== undefined) responses.delete(response)
      resolve()
    }
    pending.add(release)
    return {
      promise,
      get released() { return !pending.has(release) },
      match(result: PromptResponse): void {
        if (!pending.has(release)) return
        response = result
        responses.set(result, release)
      },
      release,
    }
  }

  const stream: Stream = {
    readable: transport.readable,
    writable: new WritableStream({
      async write(message) {
        const writer = transport.writable.getWriter()
        try {
          const written = writer.write(message)
          // Stable ACP returns the handler's result object unchanged. The SDK's
          // serial writer already owns this response; later updates may queue now.
          if (pending.size !== 0 && 'result' in message && typeof message.result === 'object' && message.result !== null) {
            responses.get(message.result)?.()
          }
          await written
        } finally {
          writer.releaseLock()
        }
      },
      close() {
        releaseAll()
        return transport.writable.close()
      },
      abort(reason: unknown) {
        releaseAll()
        return transport.writable.abort(reason)
      },
    }),
  }
  return { stream, begin, releaseAll }
}

/**
 * Mount the automation-only ACP server.
 * @param ctx - Cordis context carrying the agent factory and session events.
 * @param config - Initial provider/model selection and optional test transport.
 */
export function apply(ctx: Context, config: AcpConfig): void {
  // ACP handlers execute outside this plugin's injection scope, so capture the
  // injected service during apply rather than reading it lazily in a callback.
  const persistence = ctx.sessionPersistence
  const agents = ctx.agents
  const logger = ctx.logger
  const sessionListPageSize = resolveSessionListPageSize(config.sessionListPageSize)
  const sessions = new Map<SessionId, AcpSession>()
  const activating = new Set<SessionId>()
  let closed = false
  let imagePromptEnabled = false

  /** Return the bridge-owned record for an agent, rejecting same-id impostors. */
  const ownedRecord = (agent: Parameters<AcpSession['owns']>[0]): AcpSession | undefined => {
    const record = sessions.get(agent.session.id)
    return record?.owns(agent) === true ? record : undefined
  }

  /**
   * Return the record whose session an Agent acts for: its own, or the
   * delegated ancestor it descends from. A delegated child runs in its own
   * scope and its own session, so the durable `parentSession` lineage — not
   * tool scope — is what ties it to the session whose mode governs it.
   * @param agent - the agent whose authority is resolved.
   * @returns the owning record, or undefined for an agent outside this bridge.
   */
  const authorityOf = (agent: Agent | undefined): AcpSession | undefined => {
    /* v8 ignore next -- a scoped tool call and every approval question name their Agent; only direct registry dispatch omits it */
    if (agent === undefined) return undefined
    const record = sessions.get(agent.session.id)
    if (record !== undefined) return record.owns(agent) ? record : undefined
    const parent = agent.session.header.parentSession
    return parent === undefined ? undefined : authorityOf(agents.get(parent))
  }

  const assertOpen = (): void => {
    if (closed) throw internalError('the ACP bridge has been disposed')
  }

  const requireSession = (sessionId: SessionId): AcpSession => {
    const record = sessions.get(sessionId)
    if (record === undefined) throw invalidParams(`unknown session: ${sessionId}`)
    return record
  }

  /** Send one ordered protocol update while containing transport-only failure. */
  const notify = async (notification: SessionNotification): Promise<void> => {
    try {
      await conn.notify(methods.client.session.update, notification)
    /* v8 ignore start -- the ACP SDK contains notification-handler failures; only a transport write failure reaches this guard. */
    } catch (error: unknown) {
      logger.warn(`acp: session/update failed: ${String(error)}`)
    }
    /* v8 ignore stop */
  }

  ctx.on('session/event', (session, event) => {
    const record = sessions.get(session.header.id)
    if (record?.ownsSession(session) === true) record.onSessionEvent(session, event)
  })

  ctx.on('agent/assistant-stream', ({ agent, frame }) => {
    ownedRecord(agent)?.onAssistantStream(frame)
  })

  ctx.on('agent/inbox/claimed', ({ agent, message, turn }) => {
    ownedRecord(agent)?.onInboxClaimed(message, turn)
  })

  ctx.on('agent/error', ({ agent, error }) => {
    ownedRecord(agent)?.onAgentError(error)
  })

  ctx.on('agent/status', ({ agent, status }) => {
    ownedRecord(agent)?.onAgentStatus(status)
  })

  ctx.on('llm/adapters-updated', () => {
    for (const record of sessions.values()) record.topologyChanged()
  })

  // Session modes decide every call made on a session's authority, including
  // calls of Agents delegated below it: those run in their own scope, which an
  // Agent-scoped listener never observes.
  installModeGate(ctx, (agent) => {
    const record = authorityOf(agent)
    return record === undefined ? undefined : currentMode(ctx, record.agent.session)
  })

  // A delegated child answers approvals through this bridge instead of the
  // delegation pin. The pin (`never`) keeps an unattended child away from a
  // human answerer; an ACP client is a programmatic answerer for this session,
  // so the child's own `never` would silently reject every mode question.
  ctx.on('agent/created', ({ agent }) => {
    if (ctx.get('approval') === undefined || agent.session.header.origin !== 'subagent') return
    if (authorityOf(agent) === undefined) return
    setApprovalPolicy(agent.session, 'ask')
  })

  // Permission requests are a machine policy channel for ACP clients such as
  // dsh-subagent-acp. A delegated child's question reaches the client that
  // drives its root session. The bridge offers one-shot choices only and never
  // infers a durable grant from an unknown client response.
  ctx.on('approval/request', (request, next) => {
    const record = authorityOf(request.agent)
    if (record === undefined || request.callId === undefined) return next()
    const callId = request.callId
    return record.drainUpdates().then(() => {
      const params: RequestPermissionRequest = {
        sessionId: record.agent.session.id,
        // The title names the asking tool: a delegated child's call was never
        // streamed to this client, so the request alone identifies it.
        toolCall: { toolCallId: callId, title: request.toolName },
        options: [
          { optionId: 'allow-once', name: 'Allow once', kind: 'allow_once' },
          { optionId: 'reject-once', name: 'Reject', kind: 'reject_once' },
        ],
      }
      return conn.request(methods.client.session.requestPermission, params)
    }).then(({ outcome }) => {
      if (outcome.outcome === 'cancelled') return 'cancelled'
      return outcome.optionId === 'allow-once' ? 'allowed-once' : 'rejected'
    })
  })

  /**
   * Restore one persisted session and publish it, sharing every check and the
   * MCP reconstruction between `session/resume` and `session/load`.
   * @param params - lifecycle fields of the restore request.
   * @param signal - request cancellation.
   * @param detail - request name for protocol-safe failure messages.
   * @returns the published module and its complete configuration state.
   */
  const activate = async (
    params: RestoreSessionParams,
    signal: AbortSignal,
    detail: string,
  ): Promise<{ record: AcpSession; configOptions: SessionConfigOption[] }> => {
    assertOpen()
    validateWorkspaceParams(params)
    const appendSystemPrompt = appendSystemPromptOf(params._meta)
    const streamAssistantChunks = streamAssistantChunksOf(params._meta)
    const promptSteer = promptSteerOf(params._meta)
    const sessionId = brandString<SessionId>(params.sessionId)
    if (sessions.has(sessionId) || activating.has(sessionId) || ctx.sessions.get(sessionId) !== undefined) {
      throw invalidParams(`session is already active: ${sessionId}`)
    }
    activating.add(sessionId)
    try {
      const persisted = (await persistence.stat(sessionId, { signal }))?.header
      if (persisted === undefined || persisted.origin === 'subagent') {
        throw invalidParams(`session is not resumable: ${sessionId}`)
      }
      if (!await sameDirectory(persisted.cwd, params.cwd)) {
        throw invalidParams(`session cwd does not match: ${params.cwd}`)
      }
      let record: AcpSession
      try {
        record = await AcpSession.resume(ctx, {
          sessionId,
          cwd: params.cwd,
          mcpServers: params.mcpServers ?? [],
          agentOptions: agentOptions(config),
          ...appendSystemPrompt === undefined ? {} : { appendSystemPrompt },
          streamAssistantChunks,
          promptSteer,
          resolvePresetPlan: session => resolveResumedAcpPreset(ctx, session, persisted.agentPreset),
          signal,
          notify,
        })
      } catch (error: unknown) {
        if (error instanceof AcpMcpConfigError) throw invalidParams(error.message)
        throw error
      }
      /* v8 ignore start -- the persisted header was checked before resume; the factory restores that exact header. */
      if (!await sameDirectory(record.agent.session.header.cwd, params.cwd)) {
        await record.close(`${detail} cwd mismatch`)
        throw invalidParams(`session cwd does not match: ${params.cwd}`)
      }
      /* v8 ignore stop */
      /* v8 ignore next 4 -- a real stdio close can race an in-flight resume. */
      if (closed) {
        await record.close(`connection closed during ${detail}`)
        throw internalError(`connection closed during ${detail}`)
      }
      sessions.set(sessionId, record)
      try {
        return { record, configOptions: await record.configOptions(signal) }
      } catch (error: unknown) {
        sessions.delete(sessionId)
        await record.close(`${detail} option discovery failed`)
        throw error
      }
    } finally {
      activating.delete(sessionId)
    }
  }

  const implementation = {
    async initialize(_params: InitializeRequest): Promise<InitializeResponse> {
      // Single-version agent: the spec's "same version if supported, else
      // the latest supported" both resolve to this server's one version.
      imagePromptEnabled = await supportsAcpImagePrompts(ctx, config.provider, config.model)
      return {
        protocolVersion: PROTOCOL_VERSION,
        agentInfo: { name: 'deepseek-harness-acp', version: '0.0.1' },
        agentCapabilities: {
          loadSession: true,
          mcpCapabilities: { http: true },
          promptCapabilities: { image: imagePromptEnabled, audio: false, embeddedContext: false },
          sessionCapabilities: { close: {}, list: {}, resume: {} },
          _meta: {
            dsh: {
              steer: {
                version: DSH_STEER_VERSION,
                method: DSH_STEER_METHOD,
              },
            },
          },
        },
        authMethods: [],
      }
    },

    authenticate(_params: AuthenticateRequest): Promise<void> {
      return Promise.resolve()
    },

    async newSession(params: NewSessionRequest, signal: AbortSignal): Promise<NewSessionResponse> {
      assertOpen()
      validateWorkspaceParams(params)
      const appendSystemPrompt = appendSystemPromptOf(params._meta)
      const streamAssistantChunks = streamAssistantChunksOf(params._meta)
      const promptSteer = promptSteerOf(params._meta)
      const sessionId = brandString<SessionId>(randomUUID())
      const presetPlan = await resolveNewAcpPreset(ctx, config.preset)
      let record: AcpSession
      try {
        record = await AcpSession.create(ctx, {
          sessionId,
          cwd: params.cwd,
          mcpServers: params.mcpServers,
          agentOptions: agentOptions(config),
          ...appendSystemPrompt === undefined ? {} : { appendSystemPrompt },
          streamAssistantChunks,
          promptSteer,
          presetPlan,
          signal,
          notify,
        })
      } catch (error: unknown) {
        if (error instanceof AcpMcpConfigError) throw invalidParams(error.message)
        throw error
      }
      /* v8 ignore next 4 -- a real stdio close can race an in-flight create. */
      if (closed) {
        await record.close('connection closed during session/new')
        throw internalError('connection closed during session/new')
      }
      sessions.set(sessionId, record)
      try {
        const configOptions = await record.configOptions(signal)
        assertOpen()
        // The attached log writer's flush materializes an empty session durably.
        await ctx.sessions.flush(record.agent.session)
        assertOpen()
        return { sessionId, configOptions, ...modesOf(record) }
      } catch (error: unknown) {
        sessions.delete(sessionId)
        await record.close('session/new activation failed')
        throw error
      }
    },

    async loadSession(params: LoadSessionRequest, signal: AbortSignal): Promise<LoadSessionResponse> {
      const { record, configOptions } = await activate(params, signal, 'session/load')
      // The standard load contract replays the conversation through
      // session/update before the response; nothing re-executes.
      await record.replay()
      return { configOptions, ...modesOf(record) }
    },

    async resumeSession(params: ResumeSessionRequest, signal: AbortSignal): Promise<ResumeSessionResponse> {
      const { record, configOptions } = await activate(params, signal, 'session/resume')
      return { configOptions, ...modesOf(record) }
    },

    setSessionMode(params: SetSessionModeRequest): SetSessionModeResponse {
      assertOpen()
      requireSession(brandString<SessionId>(params.sessionId)).setMode(params.modeId)
      return {}
    },

    async listSessions(params: ListSessionsRequest, signal: AbortSignal): Promise<ListSessionsResponse> {
      assertOpen()
      if (params.cwd !== undefined && params.cwd !== null && !isAbsolute(params.cwd)) {
        throw invalidParams(`cwd must be an absolute path: ${params.cwd}`)
      }
      let cursor: SessionListCursor | undefined
      try {
        cursor = decodeSessionListCursor(params.cursor)
      } catch (error: unknown) {
        throw invalidParams((error as Error).message)
      }
      const listed = await persistence.list({ signal })
      const filtered = await Promise.all(listed.map(async ({ header }) => {
        if (
          sessions.has(header.id)
            || activating.has(header.id)
            || ctx.sessions.get(header.id) !== undefined
            || header.origin === 'subagent'
            || header.cwd === undefined
            || !isAbsolute(header.cwd)
        ) return undefined
        if (params.cwd !== undefined && params.cwd !== null && !await sameDirectory(header.cwd, params.cwd)) {
          return undefined
        }
        return { sessionId: header.id, cwd: header.cwd, createdAt: header.createdAt }
      }))
      const entries = filtered
        .filter((entry): entry is NonNullable<typeof entry> => entry !== undefined)
        .sort((left, right) => right.createdAt - left.createdAt || compareSessionIds(left.sessionId, right.sessionId))
      const remaining = cursor === undefined
        ? entries
        : entries.filter(entry => isAfterSessionListCursor(entry, cursor))
      const page = remaining.slice(0, sessionListPageSize)
      const next = remaining.length > page.length ? page.at(-1) : undefined
      return {
        sessions: page.map(({ sessionId, cwd }) => ({ sessionId, cwd })),
        ...next === undefined ? {} : { nextCursor: encodeSessionListCursor(next) },
      }
    },

    async setSessionConfigOption(
      params: SetSessionConfigOptionRequest,
      signal: AbortSignal,
    ): Promise<SetSessionConfigOptionResponse> {
      assertOpen()
      const record = requireSession(brandString<SessionId>(params.sessionId))
      try {
        return { configOptions: await record.setConfig(params.configId, params.value, signal) }
      } catch (error: unknown) {
        if (error instanceof AcpModelConfigError) throw invalidParams(error.message)
        throw error
      }
    },

    async closeSession(params: CloseSessionRequest): Promise<CloseSessionResponse> {
      assertOpen()
      const sessionId = brandString<SessionId>(params.sessionId)
      const record = requireSession(sessionId)
      try {
        await record.close('ACP session closed')
      } catch (error: unknown) {
        throw internalError(`session close failed: ${errorChain(error)}`)
      } finally {
        if (sessions.get(sessionId) === record) sessions.delete(sessionId)
      }
      return {}
    },

    async prompt(params: PromptRequest, requestSignal: AbortSignal): Promise<PromptResponse> {
      assertOpen()
      const record = requireSession(brandString<SessionId>(params.sessionId))
      let cancellation: CancelledPromptResponse | undefined
      try {
        const result = await record.prompt(params, imagePromptEnabled, requestSignal, () => {
          cancellation = outbound.begin()
          return cancellation
        })
        cancellation?.match(result)
        return result
      } catch (error: unknown) {
        cancellation?.release()
        throw error
      }
    },

    steer(params: z.infer<typeof steerRequestSchema>, requestSignal: AbortSignal): Promise<SteerSessionResponse> {
      assertOpen()
      const record = requireSession(brandString<SessionId>(params.sessionId))
      return record.steer(params.prompt.map(toAcpContentBlock), imagePromptEnabled, assertOpen, requestSignal)
    },

    cancel(params: CancelNotification): Promise<void> {
      sessions.get(brandString<SessionId>(params.sessionId))?.cancel()
      return Promise.resolve()
    },
  }

  /* v8 ignore next 4 -- production stdio wiring; tests inject config.stream. */
  const stream: Stream = config.stream ?? ndJsonStream(
    Writable.toWeb(process.stdout) as WritableStream<Uint8Array>,
    Readable.toWeb(process.stdin) as ReadableStream<Uint8Array>,
  )
  const outbound = observeCancellationResponses(stream)
  const app = createAcpAgentApp({ name: 'deepseek-harness-acp' })
    .onRequest(methods.agent.initialize, ({ params }) => implementation.initialize(params))
    .onRequest(methods.agent.authenticate, async ({ params }) => {
      await implementation.authenticate(params)
      return {}
    })
    .onRequest(methods.agent.session.new, ({ params, signal }) => implementation.newSession(params, signal))
    .onRequest(methods.agent.session.list, ({ params, signal }) => implementation.listSessions(params, signal))
    .onRequest(methods.agent.session.resume, ({ params, signal }) => implementation.resumeSession(params, signal))
    .onRequest(methods.agent.session.load, ({ params, signal }) => implementation.loadSession(params, signal))
    .onRequest(methods.agent.session.close, ({ params }) => implementation.closeSession(params))
    .onRequest(methods.agent.session.setConfigOption, ({ params, signal }) => implementation.setSessionConfigOption(params, signal))
    .onRequest(methods.agent.session.setMode, ({ params }) => implementation.setSessionMode(params))
    .onRequest(methods.agent.session.prompt, ({ params, signal }) => implementation.prompt(params, signal))
    .onRequest(DSH_STEER_METHOD, steerRequestSchema, ({ params, signal }) => implementation.steer(params, signal))
    .onNotification(methods.agent.session.cancel, ({ params }) => implementation.cancel(params))
  const connection = app.connect(outbound.stream)
  connection.signal.addEventListener('abort', outbound.releaseAll, { once: true })
  const conn: AgentContext = connection.client

  let quiescing: Promise<void> | undefined
  const quiesce = (): Promise<void> => {
    if (quiescing !== undefined) return quiescing
    closed = true
    const records = [...sessions.values()]
    // AcpSession.close cancels synchronously before its first await, so every owned
    // prompt stops before any descendant or persistence drain can block.
    quiescing = (async () => {
      const disposals = await Promise.allSettled(records.map(record => record.close('ACP bridge disposed')))
      for (const record of records) {
        /* v8 ignore next -- closed blocks concurrent handlers; each captured record remains mapped until this loop. */
        if (sessions.get(record.agent.session.id) === record) sessions.delete(record.agent.session.id)
      }
      const failures: unknown[] = []
      for (const result of disposals) {
        if (result.status === 'rejected') failures.push(result.reason as unknown)
      }
      if (failures.length > 0) {
        // The production consumer logs this AggregateError through `String`,
        // which renders only its message. Embed every per-session diagnostic,
        // including nested causes and aggregate members, in that message.
        const detail = failures.map(failure => errorChain(failure)).join('; ')
        throw new AggregateError(
          failures,
          `ACP agent teardown failed for ${failures.length} session(s): ${detail}`,
        )
      }
    })()
    return quiescing
  }

  /* v8 ignore start -- production transport rejection and teardown failure. */
  void connection.closed
    .catch((error: unknown) => {
      logger.warn(`acp: connection closed with an error: ${String(error)}`)
    })
    .then(quiesce)
    .catch((error: unknown) => {
      logger.warn(`acp: connection-close teardown failed: ${String(error)}`)
    })
  /* v8 ignore stop */

  ctx.effect(() => quiesce, 'acp.connection')
}

/**
 * Build per-agent options from plugin config without assigning absent optional fields.
 * @param config - ACP provider/model configuration.
 * @returns the configured fields only.
 */
function agentOptions(config: AcpConfig): { provider?: string; model?: string } {
  return {
    ...config.provider !== undefined ? { provider: config.provider } : {},
    ...config.model !== undefined ? { model: config.model } : {},
  }
}

/** Read a structured string error code from an unknown rejection value. */
function errorCodeOf(error: unknown): string | undefined {
  if (typeof error === 'object' && error !== null && 'code' in error && typeof error.code === 'string') {
    return error.code
  }
  return undefined
}

/** Test whether the mounted preset registry declares a preset identity. */
async function canComposePreset(
  presets: Context['agentPresets'],
  presetId: string,
): Promise<boolean> {
  if (typeof presets.list !== 'function') return false
  const available = await presets.list()
  return available.some(preset => preset.id === presetId)
}

/** Resolve one explicit preset id, turning missing or broken presets into invalid-params errors. */
async function resolvePresetById(
  presets: Context['agentPresets'],
  presetId: string,
): Promise<AcpPresetPlan> {
  try {
    const resolved = await presets.resolve(presetId)
    if (resolved.broken !== undefined) {
      throw invalidParams(`agent preset "${resolved.id}" is broken: ${resolved.broken}`)
    }
    return { kind: 'compose', presetId: resolved.id }
  } catch (error: unknown) {
    const code = errorCodeOf(error)
    if (code === 'agent-preset/not-found' || code === 'agent-preset/invalid') {
      throw invalidParams((error as Error).message)
    }
    throw error
  }
}

/** Resolve the preset composition plan for a newly created ACP session. */
async function resolveNewAcpPreset(
  ctx: Context,
  requestedPreset: string | undefined,
): Promise<AcpPresetPlan> {
  const presets = ctx.get('agentPresets')
  if (requestedPreset !== undefined) {
    const trimmed = requestedPreset.trim()
    if (trimmed === '') throw invalidParams('agent preset must not be blank')
    if (presets === undefined) {
      throw invalidParams('agent preset selection requires the agentPresets service')
    }
    return resolvePresetById(presets, trimmed)
  }
  if (presets === undefined || typeof presets.resolve !== 'function') {
    return { kind: 'none' }
  }
  try {
    const resolved = await presets.resolve(undefined)
    if (resolved.broken !== undefined) {
      throw invalidParams(`agent preset "${resolved.id}" is broken: ${resolved.broken}`)
    }
    return { kind: 'compose', presetId: resolved.id }
  } catch (error: unknown) {
    const code = errorCodeOf(error)
    if (code === 'agent-preset/no-default') return { kind: 'none' }
    if (code === 'agent-preset/not-found' || code === 'agent-preset/invalid') {
      throw invalidParams((error as Error).message)
    }
    throw error
  }
}

/** Resolve the preset composition plan for a resumed ACP session from its recorded state. */
async function resolveResumedAcpPreset(
  ctx: Context,
  session: Session,
  headerPreset: string | undefined,
): Promise<AcpPresetPlan> {
  const presets = ctx.get('agentPresets')
  const recordedPreset = presets !== undefined && typeof presets.presetForSession === 'function'
    ? presets.presetForSession(session)
    : (session.header.agentPreset ?? headerPreset ?? null)
  if (recordedPreset === null) return { kind: 'none' }
  if (presets === undefined || !await canComposePreset(presets, recordedPreset)) {
    throw invalidParams(
      `session "${session.id}" runs under agent preset "${recordedPreset}", which this ACP deployment does not compose`,
    )
  }
  return resolvePresetById(presets, recordedPreset)
}

interface SessionListCursor {
  createdAt: number
  sessionId: string
}

/** Lifecycle fields shared by the resume and load requests. */
interface RestoreSessionParams {
  sessionId: string
  cwd: string
  mcpServers?: readonly McpServer[]
  additionalDirectories?: string[]
  _meta?: { [key: string]: unknown } | null
}

/** Mode state of one published session, spread into its lifecycle response. */
function modesOf(record: AcpSession): { modes?: SessionModeState } {
  const modes = record.modes()
  return modes === undefined ? {} : { modes }
}

/**
 * Read the `_meta.appendSystemPrompt` deployment convention shared with
 * Paseo-style clients.
 * @param meta - request `_meta`, absent when the client sent none.
 * @returns the trimmed text to append, or undefined when nothing is appended.
 * @throws RequestError when the field is present but not a string.
 */
function appendSystemPromptOf(meta: { [key: string]: unknown } | null | undefined): string | undefined {
  const value = meta?.appendSystemPrompt
  if (value === undefined || value === null) return undefined
  if (typeof value !== 'string') throw invalidParams('_meta.appendSystemPrompt must be a string')
  const text = value.trim()
  return text.length === 0 ? undefined : text
}

/** Read the session's live-output opt-in. Missing and null values keep committed output. */
function streamAssistantChunksOf(meta: { [key: string]: unknown } | null | undefined): boolean {
  const value = meta?.streamAssistantChunks
  if (value === undefined || value === null) return false
  if (typeof value !== 'boolean') throw invalidParams('_meta.streamAssistantChunks must be a boolean')
  return value
}

/** Read the session's external mid-turn steer opt-in. Missing and null values default to false. */
function promptSteerOf(meta: { [key: string]: unknown } | null | undefined): boolean {
  const value = meta?.promptSteer
  if (value === undefined || value === null) return false
  if (typeof value !== 'boolean') throw invalidParams('_meta.promptSteer must be a boolean')
  return value
}

/** Resolve and validate the deployment-owned session page limit. */
function resolveSessionListPageSize(value: number | undefined): number {
  const resolved = value ?? DEFAULT_SESSION_LIST_PAGE_SIZE
  /* v8 ignore start -- Cordis applies the positive-integer Config schema; this protects direct apply callers. */
  if (!Number.isSafeInteger(resolved) || resolved < 1) {
    throw new Error('acp: sessionListPageSize must be a positive safe integer')
  }
  /* v8 ignore stop */
  return resolved
}

/** Decode an opaque keyset cursor without assigning meaning to client metadata. */
function decodeSessionListCursor(value: string | null | undefined): SessionListCursor | undefined {
  if (value === undefined || value === null) return undefined
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('session/list cursor is invalid')
  try {
    const decoded: unknown = JSON.parse(Buffer.from(value, 'base64url').toString('utf8'))
    const createdAt: unknown = Array.isArray(decoded) ? decoded[0] : undefined
    const sessionId: unknown = Array.isArray(decoded) ? decoded[1] : undefined
    if (
      !Array.isArray(decoded)
      || decoded.length !== 2
      || typeof createdAt !== 'number'
      || !Number.isSafeInteger(createdAt)
      || createdAt < 0
      || typeof sessionId !== 'string'
      || sessionId.length === 0
    ) throw new Error('invalid cursor fields')
    const canonical = Buffer.from(JSON.stringify(decoded), 'utf8').toString('base64url')
    if (canonical !== value) throw new Error('non-canonical cursor')
    return { createdAt, sessionId }
  } catch (_invalidCursor) {
    throw new Error('session/list cursor is invalid')
  }
}

/** Encode the last returned ordering key as an opaque continuation token. */
function encodeSessionListCursor(entry: SessionListCursor): string {
  return Buffer.from(JSON.stringify([entry.createdAt, entry.sessionId]), 'utf8').toString('base64url')
}

/** Test whether an entry follows the cursor in newest-first list order. */
function isAfterSessionListCursor(entry: SessionListCursor, cursor: SessionListCursor): boolean {
  return entry.createdAt < cursor.createdAt
    || (entry.createdAt === cursor.createdAt && compareSessionIds(entry.sessionId, cursor.sessionId) > 0)
}

/** Compare opaque session ids by stable UTF-8 bytes, independent of process locale. */
function compareSessionIds(left: string, right: string): number {
  return Buffer.compare(Buffer.from(left), Buffer.from(right))
}

/** Reject workspace features outside the automation contract. */
function validateWorkspaceParams(params: { cwd: string; additionalDirectories?: string[] | null }): void {
  if (!isAbsolute(params.cwd)) throw invalidParams(`cwd must be an absolute path: ${params.cwd}`)
  if (
    params.additionalDirectories !== undefined
    && params.additionalDirectories !== null
    && params.additionalDirectories.length > 0
  ) {
    throw invalidParams('additionalDirectories is not supported')
  }
}

/** Compare existing directories by physical identity and missing paths lexically. */
async function sameDirectory(left: string | undefined, right: string): Promise<boolean> {
  if (left === undefined) return false
  try {
    const [realLeft, realRight] = await Promise.all([realpath(left), realpath(right)])
    return realLeft === realRight
  } catch (_unresolvablePath) {
    return resolve(left) === resolve(right)
  }
}
