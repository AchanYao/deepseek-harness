/** ACP mid-turn steer extension RPC and wait_agent boundary/guard contract tests. */

import { PROTOCOL_VERSION, RequestError } from '@agentclientprotocol/sdk'
import { brandString } from '@deepseek-ai/dsh-brand'
import type { MessageId, ToolCallId } from '@deepseek-ai/dsh-llm'
import { createUserMessage } from '@deepseek-ai/dsh-llm'
import type { SessionId } from '@deepseek-ai/dsh-session'
import { defineContentToolFixture, executeToolFixture } from '@deepseek-ai/dsh-tool-testkit'
import { defineTool } from '@deepseek-ai/dsh-tools'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { toolCallResponse } from '../../../core/agent-loop/tests/mock-adapter.ts'
import { AcpSession } from '../src/session.ts'
import { installDelegationTool } from './delegation-fixture.ts'
import { makeBridgeHarness, textResponse, type BridgeHarness } from './harness.ts'

const cwd = process.cwd()
const PNG_1X1 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII='

function barrier() {
  const { promise, resolve } = Promise.withResolvers<undefined>()
  return { promise, resolve: () => { resolve(undefined) } }
}

async function expectRequestError(
  pending: unknown,
  expected: { code: number; data?: Record<string, unknown>; message?: RegExp },
): Promise<RequestError> {
  let caught: unknown
  try {
    await pending
  } catch (error: unknown) {
    caught = error
  }
  expect(caught).toBeInstanceOf(RequestError)
  const err = caught as RequestError
  expect(err.code).toBe(expected.code)
  if (expected.data !== undefined) expect(err.data).toMatchObject(expected.data)
  if (expected.message !== undefined) expect(err.message).toMatch(expected.message)
  return err
}

function userTextsOf(harness: BridgeHarness, requestIndex: number): string[] {
  const request = harness.adapter.requests[requestIndex]
  if (request === undefined) throw new Error(`missing LLM request #${requestIndex}`)
  return request.messages
    .filter(message => message.role === 'user')
    .map(message => message.content.map(block => block.type === 'text' ? block.text : `[${block.type}]`).join(''))
}

function systemMessagesOf(harness: BridgeHarness, requestIndex: number): string[] {
  const request = harness.adapter.requests[requestIndex]
  if (request === undefined) throw new Error(`missing LLM request #${requestIndex}`)
  return request.messages
    .filter(message => message.role === 'system')
    .map(message => message.content.map(block => block.type === 'text' ? block.text : '').join('\n'))
}

function systemAdmissions(harness: BridgeHarness, sessionId: string): string[] {
  const agent = harness.ctx.agents.get(brandString<SessionId>(sessionId))!
  return agent.session.snapshotEvents().flatMap(event => (
    event.type === 'system/message'
      ? event.data.message.content.map(block => block.type === 'text' ? block.text : '')
      : []
  ))
}

/** Register a minimal `wait_agent` tool matching the real inbox-wait contract. */
function installWaitAgentFixture(harness: BridgeHarness, onEnter?: () => void): void {
  const reported = new WeakMap<object, { rootCallId: ToolCallId; ids: ReadonlySet<MessageId> }>()
  harness.ctx.tools.register(defineTool({
    name: 'wait_agent',
    host: 'independent',
    description: 'Fixture wait_agent.',
    parameters: {
      timeout_ms: { type: 'integer', description: 'Timeout in ms.' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: { timedOut: { type: 'boolean', required: true } },
      },
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }],
    },
    execute(args, exec) {
      onEnter?.()
      const agent = exec.agent
      if (agent === undefined) throw new Error('wait_agent fixture requires an agent')
      const timeoutMs = args.timeout_ms ?? 30_000
      const previous = reported.get(agent)
      const seen = previous?.rootCallId === exec.rootCallId ? previous.ids : undefined
      return new Promise<{ timedOut: boolean }>((resolve, reject) => {
        const finish = (fn: () => void): void => {
          clearTimeout(timer)
          off()
          exec.signal.removeEventListener('abort', onAbort)
          fn()
        }
        const check = (): void => {
          const pending = agent.inbox.nextStep
          if (pending.some(message => seen?.has(message.id) !== true)) {
            reported.set(agent, { rootCallId: exec.rootCallId, ids: new Set(pending.map(message => message.id)) })
            finish(() => { resolve({ timedOut: false }) })
          }
        }
        const onAbort = (): void => { finish(() => { reject(exec.signal.reason as Error) }) }
        const off = harness.ctx.on('agent/inbox/inserted', ({ agent: recipient }) => {
          if (recipient === agent) check()
        })
        exec.signal.addEventListener('abort', onAbort, { once: true })
        const timer = setTimeout(() => { finish(() => { resolve({ timedOut: true }) }) }, timeoutMs)
        if (exec.signal.aborted) onAbort()
        else check()
      })
    },
  }))
}

describe('ACP _meta.promptSteer and _dsh/session/steer', () => {
  let harness: BridgeHarness | undefined

  afterEach(async () => {
    vi.restoreAllMocks()
    await harness?.dispose()
    harness = undefined
  })

  it.each([undefined, null, false, true])('accepts _meta.promptSteer=%s on new, resume, and load', async (value) => {
    harness = await makeBridgeHarness()
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const meta = value === undefined ? undefined : { promptSteer: value }
    const created = await harness.client.newSession({ cwd, mcpServers: [], ...meta === undefined ? {} : { _meta: meta } })
    await harness.client.closeSession({ sessionId: created.sessionId })
    await harness.client.resumeSession({ sessionId: created.sessionId, cwd, mcpServers: [], ...meta === undefined ? {} : { _meta: meta } })
    await harness.client.closeSession({ sessionId: created.sessionId })
    await harness.client.loadSession({ sessionId: created.sessionId, cwd, mcpServers: [], ...meta === undefined ? {} : { _meta: meta } })
  })

  it('rejects non-boolean _meta.promptSteer on new, resume, and load with -32602', async () => {
    harness = await makeBridgeHarness()
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    await expectRequestError(
      harness.client.newSession({ cwd, mcpServers: [], _meta: { promptSteer: 'yes' } }),
      { code: -32602, message: /_meta\.promptSteer must be a boolean/ },
    )
    await expect(harness.client.listSessions({})).resolves.toEqual({ sessions: [] })

    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [] })
    await harness.client.closeSession({ sessionId })
    await expectRequestError(
      harness.client.resumeSession({ sessionId, cwd, mcpServers: [], _meta: { promptSteer: 1 } }),
      { code: -32602, message: /_meta\.promptSteer must be a boolean/ },
    )
    await expectRequestError(
      harness.client.loadSession({ sessionId, cwd, mcpServers: [], _meta: { promptSteer: {} } }),
      { code: -32602, message: /_meta\.promptSteer must be a boolean/ },
    )
  })

  it('steers during a running tool step, delivers in the next step, suppresses live user_message_chunk, and replays on load', async () => {
    harness = await makeBridgeHarness({
      script: [toolCallResponse('call-1', 'work', {}), textResponse('done with steer')],
    })
    const enteredTool = barrier()
    const releaseTool = barrier()
    harness.ctx.tools.register(defineContentToolFixture({
      name: 'work',
      description: 'Controlled tool step.',
      parameters: {},
      execute: async () => {
        enteredTool.resolve()
        await releaseTool.promise
        return [{ type: 'text', text: 'tool ok' }]
      },
    }))
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [], _meta: { promptSteer: true } })

    const promptPromise = harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'start task' }] })
    await enteredTool.promise

    const ack = await harness.client.steer({
      sessionId,
      prompt: [{ type: 'text', text: 'child completed: summary ok' }],
    })
    expect(ack.accepted).toBe(true)
    expect(typeof ack.messageId).toBe('string')
    expect(ack.messageId.length).toBeGreaterThan(0)
    // No live user_message_chunk during the running turn.
    expect(harness.updates.filter(update => update.sessionUpdate === 'user_message_chunk')).toEqual([])

    releaseTool.resolve()
    const response = await promptPromise
    expect(response.stopReason).toBe('end_turn')
    expect(userTextsOf(harness, 1).some(text => text.includes('child completed: summary ok'))).toBe(true)
    expect(harness.updates.filter(update => update.sessionUpdate === 'user_message_chunk')).toEqual([])

    await harness.client.closeSession({ sessionId })
    harness.updates.length = 0
    await harness.client.loadSession({ sessionId, cwd, mcpServers: [] })
    const replayedUsers = harness.updates
      .filter(update => update.sessionUpdate === 'user_message_chunk')
      .map(update => update.content.type === 'text' ? update.content.text : '')
    expect(replayedUsers).toContain('start task')
    expect(replayedUsers).toContain('child completed: summary ok')
  })

  it('wakes a blocking wait_agent immediately when steer arrives', async () => {
    harness = await makeBridgeHarness({
      script: [toolCallResponse('call-w1', 'wait_agent', { timeout_ms: 60_000 }), textResponse('got notification')],
    })
    const enteredWait = barrier()
    installWaitAgentFixture(harness, () => { enteredWait.resolve() })
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [], _meta: { promptSteer: true } })

    const startedAt = Date.now()
    const promptPromise = harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'delegate and wait' }] })
    await enteredWait.promise

    const ack = await harness.client.steer({
      sessionId,
      prompt: [{ type: 'text', text: 'external subagent finished' }],
    })
    expect(ack.accepted).toBe(true)

    const response = await promptPromise
    expect(response.stopReason).toBe('end_turn')
    expect(Date.now() - startedAt).toBeLessThan(10_000)
    expect(userTextsOf(harness, 1).some(text => text.includes('external subagent finished'))).toBe(true)
  })

  it('queues concurrent steers in submission order and supports image blocks when advertised', async () => {
    harness = await makeBridgeHarness({
      imageCapable: true,
      script: [toolCallResponse('call-1', 'hold', {}), textResponse('received all')],
    })
    const entered = barrier()
    const release = barrier()
    harness.ctx.tools.register(defineContentToolFixture({
      name: 'hold',
      description: 'Pause turn.',
      parameters: {},
      execute: async () => {
        entered.resolve()
        await release.promise
        return [{ type: 'text', text: 'ok' }]
      },
    }))
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [], _meta: { promptSteer: true } })
    const promptPromise = harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'begin' }] })
    await entered.promise

    const [ack1, ack2] = await Promise.all([
      harness.client.steer({ sessionId, prompt: [{ type: 'text', text: 'first-steer' }] }),
      harness.client.steer({
        sessionId,
        prompt: [
          { type: 'text', text: 'second-steer' },
          { type: 'image', data: PNG_1X1, mimeType: 'image/png' },
        ],
      }),
    ])
    expect(ack1.accepted).toBe(true)
    expect(ack2.accepted).toBe(true)
    expect(ack1.messageId).not.toBe(ack2.messageId)

    release.resolve()
    const response = await promptPromise
    expect(response.stopReason).toBe('end_turn')
    const secondReqUsers = userTextsOf(harness, 1)
    const firstIdx = secondReqUsers.findIndex(text => text.includes('first-steer'))
    const secondIdx = secondReqUsers.findIndex(text => text.includes('second-steer[image]'))
    expect(firstIdx).toBeGreaterThan(-1)
    expect(secondIdx).toBeGreaterThan(firstIdx)
    expect(harness.attachments?.saved).toHaveLength(1)
  })

  it('keeps the turn alive when steer arrives during a pending approval and client replies reject-once', async () => {
    harness = await makeBridgeHarness({
      permissions: true,
      script: [toolCallResponse('call-perm', 'mutate', {}), textResponse('continued with steer')],
    })
    harness.ctx.tools.register(defineContentToolFixture({
      name: 'mutate',
      description: 'Needs approval in write mode.',
      parameters: {},
      execute: () => Promise.resolve([{ type: 'text', text: 'should not run' }]),
    }))
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [], _meta: { promptSteer: true } })

    const permissionSeen = barrier()
    const permissionReply = Promise.withResolvers<'allow-once' | 'reject-once'>()
    harness.onPermission = async () => {
      permissionSeen.resolve()
      const optionId = await permissionReply.promise
      return { outcome: { outcome: 'selected', optionId } }
    }

    const promptPromise = harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'do work' }] })
    await permissionSeen.promise

    const ack = await harness.client.steer({ sessionId, prompt: [{ type: 'text', text: 'skip mutation, answer instead' }] })
    expect(ack.accepted).toBe(true)
    expect(harness.permissionRequests).toHaveLength(1)
    permissionReply.resolve('reject-once')

    const response = await promptPromise
    expect(response.stopReason).toBe('end_turn')
    expect(userTextsOf(harness, 1).some(text => text.includes('skip mutation, answer instead'))).toBe(true)
  })

  it('validates _dsh/session/steer params with Zod and rejects malformed blocks with -32602', async () => {
    harness = await makeBridgeHarness()
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [] })

    const invalidCases: unknown[] = [
      {},
      { sessionId: '', prompt: [{ type: 'text', text: 'hi' }] },
      { sessionId, prompt: [] },
      { sessionId, prompt: [{ type: 'text' }] },
      { sessionId, prompt: [{ type: 'image', data: PNG_1X1 }] },
      { sessionId, prompt: [{ type: 'image', mimeType: 'image/png' }] },
      { sessionId, prompt: [{ type: 'resource_link', name: 'a.txt' }] },
      { sessionId, prompt: [{ type: 'resource_link', uri: 'file:///a.txt' }] },
      { sessionId, prompt: [{ type: 'text', text: 'hi' }], _meta: 'bad' },
    ]
    for (const payload of invalidCases) {
      await expectRequestError(
        harness.client.rawRequest('_dsh/session/steer', payload),
        { code: -32602 },
      )
    }

    await expectRequestError(
      harness.client.steer({ sessionId: 'unknown-session', prompt: [{ type: 'text', text: 'hi' }] }),
      { code: -32602, message: /unknown session/ },
    )
  })

  it('rejects steer in idle state and rejects unsupported content types during an active turn with -32602', async () => {
    harness = await makeBridgeHarness({
      imageCapable: false,
      script: [toolCallResponse('call-1', 'hold', {}), textResponse('ok')],
    })
    const entered = barrier()
    const release = barrier()
    harness.ctx.tools.register(defineContentToolFixture({
      name: 'hold',
      description: 'Hold turn.',
      parameters: {},
      execute: async () => {
        entered.resolve()
        await release.promise
        return [{ type: 'text', text: 'ok' }]
      },
    }))
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [] })

    await expectRequestError(
      harness.client.steer({ sessionId, prompt: [{ type: 'text', text: 'too early' }] }),
      { code: -32010, data: { code: 'STEER_UNAVAILABLE', reason: 'idle' } },
    )

    const promptPromise = harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'start' }] })
    await entered.promise

    await expectRequestError(
      harness.client.steer({ sessionId, prompt: [{ type: 'text', text: '   ' }] }),
      { code: -32602, message: /empty prompt/ },
    )
    await expectRequestError(
      harness.client.steer({ sessionId, prompt: [{ type: 'image', data: PNG_1X1, mimeType: 'image/png' }] }),
      { code: -32602, message: /image prompts were not advertised/ },
    )
    await expectRequestError(
      harness.client.steer({ sessionId, prompt: [{ type: 'audio', data: 'AA==', mimeType: 'audio/wav' }] }),
      { code: -32602, message: /audio prompt content is not supported/ },
    )
    await expectRequestError(
      harness.client.steer({ sessionId, prompt: [{ type: 'resource', resource: { uri: 'file:///a', text: 'hi' } }] }),
      { code: -32602, message: /embedded resource prompt content is not supported/ },
    )

    release.resolve()
    await expect(promptPromise).resolves.toMatchObject({ stopReason: 'end_turn' })
  })

  it('rejects steer with admitting while prompt admission is stalled on image validation', async () => {
    harness = await makeBridgeHarness({
      imageCapable: true,
      script: [textResponse('ok')],
    })
    const validating = barrier()
    const releaseValidate = barrier()
    harness.attachments!.beforeValidate = async () => {
      validating.resolve()
      await releaseValidate.promise
    }
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [] })

    const promptPromise = harness.client.prompt({
      sessionId,
      prompt: [{ type: 'image', data: PNG_1X1, mimeType: 'image/png' }],
    })
    await validating.promise

    await expectRequestError(
      harness.client.steer({ sessionId, prompt: [{ type: 'text', text: 'during admission' }] }),
      { code: -32010, data: { code: 'STEER_UNAVAILABLE', reason: 'admitting' } },
    )

    releaseValidate.resolve()
    await expect(promptPromise).resolves.toMatchObject({ stopReason: 'end_turn' })
    expect(userTextsOf(harness, 0)).not.toContain('during admission')
  })

  it('rejects steer with admitting when an unclaimed prior next-turn leaves inflight.turn undefined (#C3 §4.1)', async () => {
    harness = await makeBridgeHarness({ script: [textResponse('prior'), textResponse('current')] })
    const firstTurnStarted = barrier()
    const releaseFirst = barrier()
    const originalStream = harness.adapter.stream.bind(harness.adapter)
    let callCount = 0
    vi.spyOn(harness.adapter, 'stream').mockImplementation(async function* (options) {
      callCount += 1
      if (callCount === 1) {
        firstTurnStarted.resolve()
        await releaseFirst.promise
      }
      yield* originalStream(options)
    })
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [] })
    const agent = harness.ctx.agents.get(brandString<SessionId>(sessionId))!

    // Start an autonomous turn occupying next-turn claim while no ACP prompt is active.
    agent.followup(createUserMessage({ content: [{ type: 'text', text: 'prior autonomous' }], source: { kind: 'user' } }))
    await firstTurnStarted.promise

    // Now start an ACP prompt: messageQueued becomes true, but inflight.turn stays undefined until prior turn finishes.
    const promptPromise = harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'acp prompt' }] })
    await expect.poll(() => agent.inbox.nextTurn.length).toBe(1)

    await expectRequestError(
      harness.client.steer({ sessionId, prompt: [{ type: 'text', text: 'must not jump ahead' }] }),
      { code: -32010, data: { code: 'STEER_UNAVAILABLE', reason: 'admitting' } },
    )

    releaseFirst.resolve()
    await expect(promptPromise).resolves.toMatchObject({ stopReason: 'end_turn' })
    expect(userTextsOf(harness, 0).join(' ')).not.toContain('must not jump ahead')
    expect(userTextsOf(harness, 1).join(' ')).not.toContain('must not jump ahead')
  })

  it('rejects steer with ending during the 1-microtask window after append(turn/end) fails (#C3 §4.2)', async () => {
    harness = await makeBridgeHarness({ script: [textResponse('done')] })
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [] })
    const agent = harness.ctx.agents.get(brandString<SessionId>(sessionId))!

    const originalAppend = agent.session.append.bind(agent.session) as (...args: unknown[]) => unknown
    let steerPromise: Promise<unknown> | undefined
    let canSteerAtCall: boolean | undefined
    harness.ctx.on('agent/error', () => {
      canSteerAtCall = agent.canSteer
      steerPromise = harness!.client.steer({ sessionId, prompt: [{ type: 'text', text: 'late steer' }] })
    })
    // Narrow to the single-event append overload used by turn/end.
    vi.spyOn(agent.session, 'append').mockImplementation(((...args: unknown[]) => {
      if (args[0] === 'turn/end') {
        throw new Error('simulated turn/end append failure')
      }
      return originalAppend(...args)
    }) as typeof agent.session.append)

    const promptPromise = harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'go' }] })
    await expectRequestError(promptPromise, { code: -32603, message: /turn failed/ })
    expect(canSteerAtCall).toBe(true)
    expect(steerPromise).toBeDefined()
    await expectRequestError(
      steerPromise!,
      { code: -32010, data: { code: 'STEER_UNAVAILABLE', reason: 'ending' } },
    )
  })

  it('rejects steer with ending during turn/end drainUpdates before prompt settles', async () => {
    harness = await makeBridgeHarness({ script: [textResponse('done')] })
    const notifyStarted = barrier()
    const releaseNotify = barrier()
    const create = AcpSession.create.bind(AcpSession)
    vi.spyOn(AcpSession, 'create').mockImplementation((ctx, options) => create(ctx, {
      ...options,
      notify: async (notification) => {
        if (notification.update.sessionUpdate === 'agent_message_chunk') {
          notifyStarted.resolve()
          await releaseNotify.promise
        }
        await options.notify(notification)
      },
    }))

    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [] })
    const promptPromise = harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'go' }] })
    await notifyStarted.promise

    await expectRequestError(
      harness.client.steer({ sessionId, prompt: [{ type: 'text', text: 'during drain' }] }),
      { code: -32010, data: { code: 'STEER_UNAVAILABLE', reason: 'ending' } },
    )

    releaseNotify.resolve()
    await expect(promptPromise).resolves.toMatchObject({ stopReason: 'end_turn' })
    expect(harness.adapter.requests).toHaveLength(1)
  })

  it.each(['session-cancel', 'cancel-request', 'session-close'] as const)(
    'returns cancelling or closing instead of -32603 when image resolveModelInfo aborts on %s (#C3 §4.3)',
    async (mode) => {
      harness = await makeBridgeHarness({
        imageCapable: true,
        script: [toolCallResponse('call-1', 'hold', {}), textResponse('ok')],
      })
      const entered = barrier()
      const release = barrier()
      harness.ctx.tools.register(defineContentToolFixture({
        name: 'hold',
        description: 'Hold turn.',
        parameters: {},
        execute: async () => {
          entered.resolve()
          await release.promise
          return [{ type: 'text', text: 'ok' }]
        },
      }))
      await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
      const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [] })
      const promptPromise = harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'start' }] })
      await entered.promise

      const probing = barrier()
      vi.spyOn(harness.ctx.llm, 'resolveModelInfo').mockImplementation((_p, _m, signal) => {
        probing.resolve()
        return new Promise((_resolve, reject) => {
          if (signal?.aborted) {
            reject(new Error('aborted'))
            return
          }
          signal?.addEventListener('abort', () => { reject(new Error('aborted')) }, { once: true })
        })
      })

      const controller = new AbortController()
      const steerPromise = harness.client.steer(
        { sessionId, prompt: [{ type: 'image', data: PNG_1X1, mimeType: 'image/png' }] },
        { cancellationSignal: controller.signal },
      )
      try {
        await probing.promise

        let closePromise: unknown
        if (mode === 'session-cancel') await harness.client.cancel({ sessionId })
        else if (mode === 'cancel-request') controller.abort()
        else closePromise = harness.client.closeSession({ sessionId })

        const expectedReason = mode === 'session-close' ? 'closing' : 'cancelling'
        await expectRequestError(
          steerPromise,
          { code: -32010, data: { code: 'STEER_UNAVAILABLE', reason: expectedReason } },
        )

        release.resolve()
        if (mode === 'cancel-request') {
          await expect(promptPromise).resolves.toMatchObject({ stopReason: 'end_turn' })
        } else {
          await expect(promptPromise).resolves.toMatchObject({ stopReason: 'cancelled' })
        }
        await closePromise
      } finally {
        release.resolve()
      }
    },
  )

  it('clears accepted steer on session/cancel without starting an orphan turn', async () => {
    harness = await makeBridgeHarness({
      script: [toolCallResponse('call-1', 'hold', {}), textResponse('should not run')],
    })
    const entered = barrier()
    const release = barrier()
    harness.ctx.tools.register(defineContentToolFixture({
      name: 'hold',
      description: 'Hold turn.',
      parameters: {},
      execute: async () => {
        entered.resolve()
        await release.promise
        return [{ type: 'text', text: 'ok' }]
      },
    }))
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [] })
    const agent = harness.ctx.agents.get(brandString<SessionId>(sessionId))!
    const promptPromise = harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'start' }] })
    await entered.promise

    const ack = await harness.client.steer({ sessionId, prompt: [{ type: 'text', text: 'queued then cancelled' }] })
    expect(ack.accepted).toBe(true)
    await harness.client.cancel({ sessionId })
    release.resolve()

    await expect(promptPromise).resolves.toMatchObject({ stopReason: 'cancelled' })
    expect(agent.inbox.nextStep).toHaveLength(0)
    expect(agent.inbox.nextTurn).toHaveLength(0)
    expect(harness.adapter.requests).toHaveLength(1)
  })
})

describe('ACP wait_agent boundary prompt and anti-deadlock guard', () => {
  let harness: BridgeHarness | undefined

  afterEach(async () => {
    vi.restoreAllMocks()
    await harness?.dispose()
    harness = undefined
  })

  it('injects boundary section only when wait_agent is mounted and keeps system prompt stable across promptSteer changes', async () => {
    // Without wait_agent: section must NOT appear.
    harness = await makeBridgeHarness({ persona: 'Base persona.', script: [textResponse('ok')] })
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const noWait = await harness.client.newSession({ cwd, mcpServers: [] })
    await harness.client.prompt({ sessionId: noWait.sessionId, prompt: [{ type: 'text', text: 'hi' }] })
    expect(systemMessagesOf(harness, 0).join('\n')).not.toContain('wait_agent')
    await harness.dispose()

    // With wait_agent: section appears and does not change when toggling promptSteer on resume.
    harness = await makeBridgeHarness({ persona: 'Base persona.', script: [textResponse('one'), textResponse('two')] })
    installWaitAgentFixture(harness)
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [], _meta: { promptSteer: false } })
    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'first' }] })
    const firstSystem = systemMessagesOf(harness, 0).join('\n')
    expect(firstSystem).toContain('wait_agent')
    expect(firstSystem).toMatch(/external/i)
    const admissionsBefore = systemAdmissions(harness, sessionId).length

    await harness.client.closeSession({ sessionId })
    await harness.client.resumeSession({ sessionId, cwd, mcpServers: [], _meta: { promptSteer: true } })
    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'second' }] })
    expect(systemAdmissions(harness, sessionId)).toHaveLength(admissionsBefore)
  })

  it('denies wait_agent immediately without prompting for approval when promptSteer is false and no local wake source exists', async () => {
    harness = await makeBridgeHarness({
      permissions: true,
      script: [toolCallResponse('call-w1', 'wait_agent', { timeout_ms: 60_000 }), textResponse('ended turn')],
    })
    installWaitAgentFixture(harness)
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [], _meta: { promptSteer: false } })
    await harness.client.setSessionMode({ sessionId, modeId: 'ask' })

    const startedAt = Date.now()
    const response = await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'try wait' }] })
    expect(response.stopReason).toBe('end_turn')
    expect(Date.now() - startedAt).toBeLessThan(5_000)
    expect(harness.permissionRequests).toEqual([])

    const agent = harness.ctx.agents.get(brandString<SessionId>(sessionId))!
    const resultEvent = agent.session.snapshotEvents().find(event => event.type === 'tool/result')
    expect(resultEvent?.data).toMatchObject({
      message: { isError: true, source: { callId: 'call-w1' } },
      error: { code: 'WAIT_NO_LOCAL_WAKE_SOURCE' },
    })
  })

  it('blocks wait_agent when only attached foreground jobs exist, and allows background jobs (#C3 §4.4)', async () => {
    harness = await makeBridgeHarness({
      script: [
        toolCallResponse('call-fg', 'wait_agent', { timeout_ms: 10_000 }),
        toolCallResponse('call-bg', 'wait_agent', { timeout_ms: 10_000 }),
        textResponse('done'),
      ],
    })
    const enteredWait = barrier()
    installWaitAgentFixture(harness, () => { enteredWait.resolve() })
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [], _meta: { promptSteer: false } })
    const agent = harness.ctx.agents.get(brandString<SessionId>(sessionId))!

    let jobsList: readonly { owner?: SessionId; attached?: true; status: string }[] = [
      { owner: agent.id, attached: true, status: 'running' },
    ]
    harness.ctx.provide('jobs', { list: () => jobsList })

    const originalStream = harness.adapter.stream.bind(harness.adapter)
    let turnStep = 0
    vi.spyOn(harness.adapter, 'stream').mockImplementation(async function* (options) {
      turnStep += 1
      if (turnStep === 2) {
        // Switch to a real detached background job before call-bg.
        jobsList = [{ owner: agent.id, status: 'running' }]
      }
      yield* originalStream(options)
    })

    const promptPromise = harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'check jobs' }] })
    await enteredWait.promise
    // Wake the allowed background-job wait cleanly so the test finishes immediately.
    agent.inject(createUserMessage({ content: [{ type: 'text', text: 'bg finished' }], source: { kind: 'user' } }))
    await expect(promptPromise).resolves.toMatchObject({ stopReason: 'end_turn' })

    const results = agent.session.snapshotEvents().filter(event => event.type === 'tool/result')
    expect(results).toHaveLength(2)
    expect(results[0]?.data).toMatchObject({
      message: { isError: true, source: { callId: 'call-fg' } },
      error: { code: 'WAIT_NO_LOCAL_WAKE_SOURCE' },
    })
    expect(results[1]?.data).toMatchObject({
      message: { isError: false, source: { callId: 'call-bg' } },
    })
  })

  it('allows wait_agent when local subagents are running or unread nextStep exists, and blocks repeated same rootCallId waits', async () => {
    harness = await makeBridgeHarness({
      script: [textResponse('ok')],
    })
    installWaitAgentFixture(harness)
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [], _meta: { promptSteer: false } })
    const agent = harness.ctx.agents.get(brandString<SessionId>(sessionId))!

    // 1. Local running subagent allows wait_agent.
    let runningSubagents = 1
    harness.ctx.provide('subagents', {
      drainDescendants: () => Promise.resolve(),
      waitForTreeWork: () => Promise.resolve(false),
      capacityOf: () => ({ running: runningSubagents }),
    })
    agent.inject(createUserMessage({ content: [{ type: 'text', text: 'note-1' }], source: { kind: 'user' } }))

    const rootCallId = brandString<ToolCallId>('ptc-root-1')
    const first = await executeToolFixture(harness.ctx, {
      name: 'wait_agent',
      callId: brandString<ToolCallId>('sub-call-1'),
      rootCallId,
      arguments: { timeout_ms: 10_000 },
      agent,
      signal: new AbortController().signal,
    })
    expect(first).toMatchObject({ isError: false, value: { timedOut: false } })

    // Now drop running subagents to 0; note-1 was already reported to rootCallId, so repeat wait under same rootCallId is denied!
    runningSubagents = 0
    const repeated = await executeToolFixture(harness.ctx, {
      name: 'wait_agent',
      callId: brandString<ToolCallId>('sub-call-2'),
      rootCallId,
      arguments: { timeout_ms: 10_000 },
      agent,
      signal: new AbortController().signal,
    })
    expect(repeated).toMatchObject({ isError: true, error: { info: { code: 'WAIT_NO_LOCAL_WAKE_SOURCE' } } })

    // A fresh rootCallId still sees unread note-1 and is allowed.
    const freshRoot = await executeToolFixture(harness.ctx, {
      name: 'wait_agent',
      callId: brandString<ToolCallId>('sub-call-3'),
      rootCallId: brandString<ToolCallId>('ptc-root-2'),
      arguments: { timeout_ms: 10_000 },
      agent,
      signal: new AbortController().signal,
    })
    expect(freshRoot).toMatchObject({ isError: false, value: { timedOut: false } })
  })

  it('does not block wait_agent calls made by a delegated local DSH subagent', async () => {
    harness = await makeBridgeHarness()
    await installDelegationTool(harness.ctx)
    installWaitAgentFixture(harness)
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd, mcpServers: [], _meta: { promptSteer: false } })
    const rootAgent = harness.ctx.agents.get(brandString<SessionId>(sessionId))!

    // Directly test with a child agent created via subagents.startActivation.
    const child = await harness.ctx.subagents.startActivation({
      provider: 'local-test',
      label: 'child',
      delivery: 'caller',
      signal: new AbortController().signal,
      parent: rootAgent,
      prompt: [{ type: 'text', text: 'child task' }],
    })
    const childAgent = harness.ctx.agents.get(child.childId)!
    childAgent.inject(createUserMessage({ content: [{ type: 'text', text: 'child msg' }], source: { kind: 'user' } }))
    const childWait = await executeToolFixture(harness.ctx, {
      name: 'wait_agent',
      callId: brandString<ToolCallId>('child-w1'),
      rootCallId: brandString<ToolCallId>('child-w1'),
      arguments: { timeout_ms: 10_000 },
      agent: childAgent,
      signal: new AbortController().signal,
    })
    expect(childWait).toMatchObject({ isError: false, value: { timedOut: false } })
    await child.result
  })
})
