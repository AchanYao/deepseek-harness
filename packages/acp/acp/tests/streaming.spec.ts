import { PROTOCOL_VERSION, type SessionNotification } from '@agentclientprotocol/sdk'
import type { AttachmentId } from '@deepseek-ai/dsh-attachment/types'
import { brandString } from '@deepseek-ai/dsh-brand'
import { createUserMessage, type ContentBlock, type StreamChunk } from '@deepseek-ai/dsh-llm'
import type { SessionId } from '@deepseek-ai/dsh-session'
import { setTimeout as delay } from 'node:timers/promises'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { toolCallResponse } from '../../../core/agent-loop/tests/mock-adapter.ts'
import { AcpSession } from '../src/session.ts'
import { installDelegationTool } from './delegation-fixture.ts'
import { makeBridgeHarness, textResponse, type BridgeHarness, type CapturedUpdate } from './harness.ts'

const cwd = process.cwd()
const optIn = { streamAssistantChunks: true }
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const stop: StreamChunk = { type: 'finish', reason: { kind: 'stop' } }
const missingImage: ContentBlock = {
  type: 'image',
  attachment: {
    attachmentId: brandString<AttachmentId>(`sha256:${'a'.repeat(64)}`),
    mediaType: 'image/png', bytes: 1, width: 1, height: 1,
  },
}

function delta(index: number, text: string): StreamChunk {
  return { type: 'text-delta', index, text }
}

function end(index: number, text: string): StreamChunk {
  return { type: 'block-end', index, block: { type: 'text', text } }
}

function imageEnd(index: number, block: Extract<ContentBlock, { type: 'image' }>): StreamChunk {
  return { type: 'block-end', index, block }
}

function assistant(updates: readonly CapturedUpdate[]) {
  return updates.filter(update => update.sessionUpdate === 'agent_message_chunk' || update.sessionUpdate === 'agent_thought_chunk')
}

function text(updates: readonly CapturedUpdate[]): string {
  return assistant(updates).map(({ content }) => content.type === 'text' ? content.text : `[${content.type}]`).join('')
}

function messageId(updates: readonly CapturedUpdate[]): string {
  const ids = [...new Set(assistant(updates).map(update => update.messageId))]
  expect(ids).toEqual([expect.stringMatching(uuid)])
  return ids[0]!
}

function barrier() {
  const { promise, resolve } = Promise.withResolvers<undefined>()
  return { promise, resolve: () => { resolve(undefined) } }
}

async function reached<T>(pending: Promise<T>, phase: string): Promise<T> {
  const timeout = new AbortController()
  try {
    return await Promise.race([pending, delay(2_000, undefined, { signal: timeout.signal }).then(() => {
      throw new Error(`ACP test did not reach ${phase}`)
    })])
  } finally {
    timeout.abort()
  }
}

function observeDelivery(beforeNotify: (notification: SessionNotification) => Promise<void>) {
  const create = AcpSession.create.bind(AcpSession)
  const created = Promise.withResolvers<AcpSession>()
  vi.spyOn(AcpSession, 'create').mockImplementation((ctx, options) => {
    const result = create(ctx, {
      ...options,
      notify: async (notification) => {
        await beforeNotify(notification)
        await options.notify(notification)
      },
    })
    created.resolve(result)
    return result
  })
  return created.promise
}

describe('ACP assistant streaming', () => {
  let harness: BridgeHarness | undefined

  afterEach(async () => {
    vi.restoreAllMocks()
    await harness?.dispose()
    harness = undefined
  })

  async function start(script: (StreamChunk[] | 'hang')[] = [], options?: Parameters<typeof makeBridgeHarness>[0]) {
    harness = await makeBridgeHarness({ ...options, script })
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    return harness
  }

  async function newSession(bridge: BridgeHarness, _meta?: Record<string, unknown>) {
    return (await bridge.client.newSession({ cwd, mcpServers: [], ..._meta === undefined ? {} : { _meta } })).sessionId
  }

  function prompt(bridge: BridgeHarness, sessionId: string, input = 'continue') {
    return bridge.client.prompt({ sessionId, prompt: [{ type: 'text', text: input }] })
  }

  function agentOf(bridge: BridgeHarness, sessionId: string) {
    return bridge.ctx.agents.get(brandString<SessionId>(sessionId))!
  }

  it.each([undefined, false, null])('keeps committed output with streamAssistantChunks=%s', async (flag) => {
    const created = observeDelivery(() => Promise.resolve())
    const bridge = await start()
    const opened = Promise.withResolvers<undefined>()
    const release = Promise.withResolvers<undefined>()
    vi.spyOn(bridge.adapter, 'stream').mockImplementation(async function* () {
      yield delta(0, 'first')
      opened.resolve(undefined)
      await release.promise
      yield delta(0, ' second')
      yield stop
    })
    const sessionId = await newSession(bridge, flag === undefined ? undefined : { streamAssistantChunks: flag })
    const pending = prompt(bridge, sessionId)
    try {
      await reached(opened.promise, 'first model delta')
      const record = await created
      await record.drainUpdates()
      expect(record['activeStream']).toBeUndefined()
      expect(text(bridge.updates)).toBe('')
      expect((await agentOf(bridge, sessionId).session.readEvents()).some(e => e.type === 'assistant/message')).toBe(false)
    } finally {
      release.resolve(undefined)
      await pending
    }
    expect(assistant(bridge.updates)).toMatchObject([{ content: { type: 'text', text: 'first second' } }])
  })

  it('rejects invalid stream metadata before creating or restoring a session', async () => {
    const { client } = await start()
    const invalid = { code: -32602, message: 'Invalid params: _meta.streamAssistantChunks must be a boolean' }
    await expect(client.newSession({ cwd, mcpServers: [], _meta: { streamAssistantChunks: 'true' } })).rejects.toMatchObject(invalid)
    const params = { cwd, sessionId: 'missing', mcpServers: [], _meta: { streamAssistantChunks: 1 } }
    await expect(client.loadSession(params)).rejects.toMatchObject(invalid)
    await expect(client.resumeSession(params)).rejects.toMatchObject(invalid)
  })

  it('streams before commit after new, load and resume; replay uses distinct persisted IDs', async () => {
    const bridge = await start()
    const sessionId = await newSession(bridge, optIn)
    const params = { sessionId, cwd, mcpServers: [], _meta: optIn }
    const activeIds: string[] = []
    const persistedIds: string[] = []
    for (const mode of ['new', 'load', 'resume'] as const) {
      bridge.updates.length = 0
      if (mode === 'load') {
        await bridge.client.loadSession(params)
        expect(text(bridge.updates)).toBe('think Answer!')
        expect(messageId(bridge.updates)).toBe(persistedIds[0])
      } else if (mode === 'resume') {
        await bridge.client.resumeSession(params)
        expect(text(bridge.updates)).toBe('')
      }
      bridge.updates.length = 0
      const existing = persistedIds.length
      const release = Promise.withResolvers<undefined>()
      const scripted = vi.spyOn(bridge.adapter, 'stream').mockImplementation(async function* () {
        yield { type: 'reasoning-delta', index: 9, text: 'think' }
        yield { type: 'reasoning-delta', index: 9, text: ' ' }
        yield { type: 'block-end', index: 9, block: { type: 'reasoning', text: 'think ' } }
        yield delta(1, 'Answer')
        yield delta(1, '')
        await release.promise
        yield end(1, 'Answer!')
        yield delta(1, 'ignore this late delta')
        yield stop
      })
      const pending = prompt(bridge, sessionId)
      const session = agentOf(bridge, sessionId).session
      try {
        await vi.waitFor(() => { expect(text(bridge.updates)).toBe('think Answer') })
        expect(assistant(bridge.updates).map(u => u.sessionUpdate)).toContain('agent_thought_chunk')
        expect((await session.readEvents()).filter(e => e.type === 'assistant/message')).toHaveLength(existing)
      } finally {
        release.resolve(undefined)
        await pending
        scripted.mockRestore()
      }
      expect(text(bridge.updates)).toBe('think Answer!')
      activeIds.push(messageId(bridge.updates))
      const committed = (await session.readEvents()).flatMap(e => e.type === 'assistant/message' ? [e.data.message.id] : [])
      persistedIds.push(committed.at(-1)!)
      await bridge.client.closeSession({ sessionId })
    }
    expect(new Set([...activeIds, ...persistedIds]).size).toBe(6)
  })

  it.each([false, true])('preserves first-seen interleaving and image order (image=%s)', async (withImage) => {
    const script: StreamChunk[][] = []
    const bridge = await start(script)
    const image = await bridge.attachments!.saveImage({ data: Uint8Array.of(1), mediaType: 'image/png' })
    script.push([
      delta(0, 'A'),
      ...withImage ? [{ type: 'block-end', index: 2, block: { type: 'image', attachment: image } } as const] : [],
      delta(1, 'C'), delta(0, 'B'), end(0, 'AB'), end(1, 'C'), stop,
    ])
    const sessionId = await newSession(bridge, optIn)
    const expected = withImage ? 'AB[image]C' : 'ABC'
    await expect(prompt(bridge, sessionId)).resolves.toMatchObject({ stopReason: 'end_turn' })
    expect(text(bridge.updates)).toBe(expected)
    await bridge.client.closeSession({ sessionId })
    bridge.updates.length = 0
    await bridge.client.loadSession({ cwd, sessionId, mcpServers: [], _meta: optIn })
    expect(text(bridge.updates)).toBe(expected)
  })

  it('uses an authoritative rewrite when the interleaved block has not reached the wire', async () => {
    const bridge = await start([[delta(0, 'A'), delta(1, 'draft'), end(1, 'final'), end(0, 'AB'), stop]])
    const sessionId = await newSession(bridge, optIn)
    await expect(prompt(bridge, sessionId)).resolves.toMatchObject({ stopReason: 'end_turn' })
    expect(text(bridge.updates)).toBe('ABfinal')
  })

  it.each([false, true])('reconciles open interleaved blocks at settlement (cancelled=%s)', async (cancelled) => {
    const bridge = await start()
    const blocked = Promise.withResolvers<undefined>()
    const release = Promise.withResolvers<undefined>()
    vi.spyOn(bridge.adapter, 'stream').mockImplementation(async function* (options) {
      yield delta(0, 'A')
      yield { type: 'reasoning-delta', index: 1, text: ' C' }
      yield delta(0, 'B')
      blocked.resolve(undefined)
      if (cancelled) {
        const aborted = Promise.withResolvers<undefined>()
        options.signal?.addEventListener('abort', () => { aborted.resolve(undefined) }, { once: true })
        await Promise.race([aborted.promise, release.promise])
      } else {
        await release.promise
      }
      yield stop
    })
    const sessionId = await newSession(bridge, optIn)
    const pending = prompt(bridge, sessionId)
    try {
      await reached(blocked.promise, 'interleaved model deltas')
      await vi.waitFor(() => { expect(text(bridge.updates)).toBe('AB') })
      if (cancelled) {
        await bridge.client.cancel({ sessionId })
        await expect(reached(pending, 'interrupted prompt response')).resolves.toMatchObject({ stopReason: 'cancelled' })
      }
    } finally {
      release.resolve(undefined)
      await pending
    }
    expect(text(bridge.updates)).toBe('AB C')
    messageId(bridge.updates)
    await bridge.client.closeSession({ sessionId })
    bridge.updates.length = 0
    await bridge.client.loadSession({ cwd, sessionId, mcpServers: [] })
    expect(text(bridge.updates)).toBe('AB C')
  })

  it.each([
    { type: 'text', text: 'final' },
    { type: 'reasoning', text: 'draft' },
  ] as const)('reports a committed incompatible $type revision', async (block) => {
    const bridge = await start([[delta(0, 'draft'), { type: 'block-end', index: 0, block }, stop]])
    const sessionId = await newSession(bridge, optIn)
    await expect(prompt(bridge, sessionId)).rejects.toThrow(/assistant output delivery failed: streamed assistant block diverged/)
    expect(text(bridge.updates)).toBe('draft')
    await bridge.client.closeSession({ sessionId })
    bridge.updates.length = 0
    await bridge.client.loadSession({ cwd, sessionId, mcpServers: [] })
    expect(assistant(bridge.updates)).toMatchObject([{
      sessionUpdate: block.type === 'text' ? 'agent_message_chunk' : 'agent_thought_chunk',
      content: { type: 'text', text: block.text },
    }])
  })

  it.each([false, true])('isolates a failed attempt image read (after retry commit=%s)', async (lateRead) => {
    const created = observeDelivery(() => Promise.resolve())
    const readStarted = Promise.withResolvers<undefined>()
    const readRelease = Promise.withResolvers<undefined>()
    const committed = Promise.withResolvers<undefined>()
    const bridge = await start([[
      delta(0, 'old'), end(0, 'old'), { type: 'block-end', index: 1, block: missingImage },
      { type: 'finish', reason: { kind: 'error', failure: { message: 'retry', code: 'PROVIDER_ERROR' } } },
    ], textResponse('recovered')])
    const warn = vi.spyOn(bridge.ctx.logger, 'warn')
    bridge.attachments!.beforeRead = () => {
      readStarted.resolve(undefined)
      return readRelease.promise
    }
    bridge.ctx.on('agent/request-finish', ({ reason }, next) => {
      if (reason.kind !== 'error') return next()
      return Promise.resolve({ kind: 'retry', beforeResend: async () => {
        await readStarted.promise
        if (!lateRead) {
          readRelease.resolve(undefined)
          await (await created).drainUpdates()
        }
      } })
    })
    bridge.ctx.on('session/event', (_session, event) => {
      if (event.type === 'assistant/message') committed.resolve(undefined)
    })
    const sessionId = await newSession(bridge, optIn)
    const pending = prompt(bridge, sessionId)
    try {
      await reached(committed.promise, 'retry commit')
    } finally {
      readStarted.resolve(undefined)
      readRelease.resolve(undefined)
      await expect(pending).resolves.toMatchObject({ stopReason: 'end_turn' })
    }
    expect(text(bridge.updates)).toBe('oldrecovered')
    expect(warn.mock.calls.flat().filter(value => String(value).includes('assistant output conversion failed'))).toEqual([])
    const [first, second] = [...new Set(assistant(bridge.updates).map(update => update.messageId))]
    expect(first).toMatch(uuid)
    expect(second).toMatch(uuid)
    expect(second).not.toBe(first)
    await bridge.client.closeSession({ sessionId })
    bridge.updates.length = 0
    await bridge.client.loadSession({ cwd, sessionId, mcpServers: [] })
    expect(text(bridge.updates)).toBe('recovered')
    expect([first, second]).not.toContain(messageId(bridge.updates))
  })

  it.each([false, true])('reports an unreadable committed image once (late read=%s)', async (lateRead) => {
    const atFinish = barrier()
    const finishRelease = barrier()
    const imageRelease = barrier()
    const committed = barrier()
    const created = observeDelivery(() => Promise.resolve())
    const bridge = await start([[{ type: 'block-end', index: 0, block: missingImage }, stop]])
    const warn = vi.spyOn(bridge.ctx.logger, 'warn')
    bridge.attachments!.beforeRead = () => imageRelease.promise
    bridge.ctx.on('agent/request-finish', async (_request, next) => {
      atFinish.resolve()
      await finishRelease.promise
      return next()
    })
    bridge.ctx.on('session/event', (_session, event) => {
      if (event.type === 'assistant/message') committed.resolve()
    })
    const sessionId = await newSession(bridge, optIn)
    const rejected = expect(prompt(bridge, sessionId)).rejects.toThrow(/assistant output delivery failed: cannot deliver assistant image/)
    try {
      await reached(atFinish.promise, 'model finish')
      if (!lateRead) {
        imageRelease.resolve()
        await (await created).drainUpdates()
        expect(warn.mock.calls.flat().filter(value => String(value).includes('assistant output conversion failed'))).toEqual([])
      }
      finishRelease.resolve()
      await reached(committed.promise, 'image commit')
    } finally {
      finishRelease.resolve()
      imageRelease.resolve()
      await rejected
    }
    expect(warn.mock.calls.flat().filter(value => String(value).includes('assistant output conversion failed'))).toHaveLength(1)
  })

  it.each([
    { label: 'only good image', flag: true, good: true, keepsText: false, hook: false, lateRead: false },
    { label: 'only bad image', flag: true, good: false, keepsText: false, hook: false, lateRead: false },
    { label: 'text and good image', flag: true, good: true, keepsText: true, hook: false, lateRead: false },
    ...[false, true].flatMap(hook => [false, true].map(lateRead => ({
      label: `text and bad image, hook=${hook}, late read=${lateRead}`, flag: true, good: false, keepsText: true, hook, lateRead,
    }))),
    ...[false, true].map(hook => ({
      label: `default text and bad image, hook=${hook}`, flag: false, good: false, keepsText: true, hook, lateRead: false,
    })),
  ])('commits only retained content when cancelling after finish: $label', async ({ flag, good, keepsText, hook, lateRead }) => {
    const atFinish = barrier()
    const aborted = barrier()
    const finishRelease = barrier()
    const imageRelease = barrier()
    const committed = barrier()
    const created = observeDelivery(() => Promise.resolve())
    const script: StreamChunk[][] = []
    const bridge = await start(script)
    const warn = vi.spyOn(bridge.ctx.logger, 'warn')
    const attachments = bridge.attachments!
    const block = good
      ? { type: 'image' as const, attachment: await attachments.saveImage({ data: Uint8Array.of(1), mediaType: 'image/png' }) }
      : missingImage
    attachments.beforeRead = () => imageRelease.promise
    script.push([...keepsText ? [end(0, 'kept')] : [], imageEnd(1, block), stop])
    bridge.ctx.on('agent/request-finish', async ({ signal }, next) => {
      signal.addEventListener('abort', aborted.resolve, { once: true })
      atFinish.resolve()
      await finishRelease.promise
      return next()
    })
    const sessionId = await newSession(bridge, { streamAssistantChunks: flag })
    const agent = agentOf(bridge, sessionId)
    bridge.ctx.on('session/event', (session, event) => {
      if (session === agent.session && (event.type === 'assistant/message' || event.type === 'assistant/attempt')) committed.resolve()
    })
    const pending = prompt(bridge, sessionId)
    const outcome = pending.then(result => ({ result }), (error: unknown) => ({ error }))
    try {
      await reached(atFinish.promise, 'finish consumed before commit')
      if (!lateRead) {
        imageRelease.resolve()
        await (await created).drainUpdates()
        expect(text(bridge.updates)).toBe(flag ? `${keepsText ? 'kept' : ''}${good ? '[image]' : ''}` : '')
      }
      if (hook) agent.cancel({ kind: 'hook', reason: 'cancel after model finish' })
      else await bridge.client.cancel({ sessionId })
      await reached(aborted.promise, 'model cancellation at finish')
      finishRelease.resolve()
      await reached(committed.promise, 'interrupted settlement')
      imageRelease.resolve()
      expect(await outcome).toMatchObject({ result: { stopReason: hook ? 'end_turn' : 'cancelled' } })
      expect(warn.mock.calls.flat().filter(value => String(value).includes('assistant output conversion failed'))).toEqual([])
      const events = (await agent.session.readEvents()).filter(e => e.type === 'assistant/message' || e.type === 'assistant/attempt')
      expect(events).toHaveLength(1)
      if (keepsText) {
        expect(events[0]).toMatchObject({
          type: 'assistant/message', data: { interrupted: true, message: { content: [{ type: 'text', text: 'kept' }] } },
        })
      } else expect(events[0]?.type).toBe('assistant/attempt')
      await bridge.client.closeSession({ sessionId })
      bridge.updates.length = 0
      await bridge.client.loadSession({ cwd, sessionId, mcpServers: [] })
      expect(text(bridge.updates)).toBe(keepsText ? 'kept' : '')
    } finally {
      finishRelease.resolve()
      imageRelease.resolve()
      await outcome
    }
  })

  it.each([false, true])('keeps an in-flight image on its failed attempt (cancel=%s)', async (cancel) => {
    const script: StreamChunk[][] = []
    const readStarted = barrier()
    const readRelease = barrier()
    const retryStarted = barrier()
    const retryRelease = barrier()
    const aborted = barrier()
    const recovered = barrier()
    const bridge = await start(script)
    const attachments = bridge.attachments!
    const attachment = await attachments.saveImage({ data: Uint8Array.of(1), mediaType: 'image/png' })
    attachments.beforeRead = () => {
      readStarted.resolve()
      return readRelease.promise
    }
    script.push([
      end(0, 'old'), imageEnd(1, { type: 'image', attachment }),
      { type: 'finish', reason: { kind: 'error', failure: { message: 'retry', code: 'PROVIDER_ERROR' } } },
    ], [end(0, 'recovered'), stop])
    bridge.ctx.on('agent/request-finish', ({ reason, signal }, next) => {
      if (reason.kind !== 'error') return next()
      signal.addEventListener('abort', aborted.resolve, { once: true })
      return Promise.resolve({ kind: 'retry', beforeResend: async () => {
        retryStarted.resolve()
        await retryRelease.promise
      } })
    })
    const sessionId = await newSession(bridge, optIn)
    const agent = agentOf(bridge, sessionId)
    bridge.ctx.on('session/event', (session, event) => {
      if (session === agent.session && event.type === 'assistant/message') recovered.resolve()
    })
    const pending = prompt(bridge, sessionId)
    const outcome = pending.then(result => ({ result }), (error: unknown) => ({ error }))
    try {
      await reached(readStarted.promise, 'failed attempt image read')
      await reached(retryStarted.promise, 'failed attempt settled before retry')
      if (cancel) {
        await bridge.client.cancel({ sessionId })
        await reached(aborted.promise, 'cancellation during retry')
      }
      retryRelease.resolve()
      if (!cancel) await reached(recovered.promise, 'retry committed with the old image still reading')
      readRelease.resolve()
      expect(await outcome).toMatchObject({ result: { stopReason: cancel ? 'cancelled' : 'end_turn' } })
      expect(bridge.adapter.requests).toHaveLength(cancel ? 1 : 2)
      expect(text(bridge.updates)).toBe(cancel ? 'old[image]' : 'old[image]recovered')
      const updates = assistant(bridge.updates)
      expect(updates[1]?.messageId).toBe(updates[0]?.messageId)
      if (!cancel) expect(updates[2]?.messageId).not.toBe(updates[0]?.messageId)
      await bridge.client.closeSession({ sessionId })
      bridge.updates.length = 0
      await bridge.client.loadSession({ cwd, sessionId, mcpServers: [] })
      expect(text(bridge.updates)).toBe(cancel ? '' : 'recovered')
    } finally {
      retryRelease.resolve()
      readRelease.resolve()
      await outcome
    }
  })

  it('merges a slow writer backlog without crossing checkpoints or mixing update kinds', async () => {
    const firstSent = Promise.withResolvers<undefined>()
    const firstRelease = Promise.withResolvers<undefined>()
    const firstBurst = Promise.withResolvers<undefined>()
    const nextBurst = Promise.withResolvers<undefined>()
    const laterSent = Promise.withResolvers<undefined>()
    const laterRelease = Promise.withResolvers<undefined>()
    const create = observeDelivery(async ({ update }) => {
      if (update.sessionUpdate !== 'agent_message_chunk' || update.content.type !== 'text') return
      if (update.content.text === 'initial') {
        firstSent.resolve(undefined)
        await firstRelease.promise
      } else if (update.content.text.startsWith('later')) {
        laterSent.resolve(undefined)
        await laterRelease.promise
      }
    })
    const bridge = await start()
    const count = 2_048
    const runs = 96
    vi.spyOn(bridge.adapter, 'stream').mockImplementation(async function* () {
      yield delta(0, 'initial')
      await firstSent.promise
      for (let i = 0; i < count; i++) yield delta(0, 'x')
      firstBurst.resolve(undefined)
      await nextBurst.promise
      yield delta(0, 'later')
      yield end(0, `initial${'x'.repeat(count)}later`)
      for (let i = 1; i <= runs; i++) {
        yield { type: 'reasoning-delta', index: i * 2, text: 'why' }
        yield { type: 'block-end', index: i * 2, block: { type: 'reasoning', text: 'why' } }
        yield delta(i * 2 + 1, 'then')
        yield end(i * 2 + 1, 'then')
      }
      yield stop
    })
    const sessionId = await newSession(bridge, optIn)
    const record = await create
    const pending = prompt(bridge, sessionId)
    try {
      await reached(firstBurst.promise, 'first burst behind the blocked writer')
      const checkpoint = record.drainUpdates()
      nextBurst.resolve(undefined)
      await vi.waitFor(async () => {
        expect((await record.agent.session.readEvents()).some(e => e.type === 'assistant/message')).toBe(true)
      })
      firstRelease.resolve(undefined)
      await reached(laterSent.promise, 'notification after the checkpoint')
      await reached(checkpoint, 'FIFO checkpoint')
      expect(assistant(bridge.updates).map(u => u.content)).toEqual([
        { type: 'text', text: 'initial' }, { type: 'text', text: 'x'.repeat(count) },
      ])
    } finally {
      firstSent.resolve(undefined)
      nextBurst.resolve(undefined)
      firstRelease.resolve(undefined)
      laterRelease.resolve(undefined)
      await pending
    }
    expect(text(bridge.updates)).toBe(`initial${'x'.repeat(count)}later${'whythen'.repeat(runs)}`)
    expect(assistant(bridge.updates)).toHaveLength(3 + 2 * runs)
  })

  it.each([
    { flag: true, blocked: true, id: 77 }, { flag: false, blocked: true, id: 77 },
    { flag: true, blocked: true, id: null }, { flag: false, blocked: true, id: null },
    { flag: true, blocked: false, id: 'prompt' }, { flag: false, blocked: false, id: 'prompt' },
  ])('writes cancelled ahead of later output (stream=$flag, blocked=$blocked, id=$id)', async ({ flag, blocked, id }) => {
    const modelReady = barrier()
    const firstSent = barrier()
    const firstRelease = barrier()
    const cancellationStarted = barrier()
    const cancellationRelease = barrier()
    const laterOffered = barrier()
    const laterSent = barrier()
    const laterRelease = barrier()
    const autonomousCommit = barrier()
    const order: string[] = []
    void observeDelivery(({ update }) => {
      if (update.sessionUpdate === 'agent_message_chunk' && update.content.type === 'text' && update.content.text === 'autonomous') {
        laterOffered.resolve()
      }
      return Promise.resolve()
    })
    const bridge = await start(['hang', [end(0, 'autonomous'), stop], textResponse('next')], {
      async beforeAgentWrite(line) {
        if (line.includes('"text":"partial"')) {
          order.push('partial')
          firstSent.resolve()
          if (blocked) await firstRelease.promise
        } else if (line.includes('"text":"autonomous"')) {
          order.push('autonomous')
          laterSent.resolve()
          await laterRelease.promise
        } else if (line.includes('"stopReason":"cancelled"')) {
          expect(JSON.parse(line)).toMatchObject({ id, result: { stopReason: 'cancelled' } })
          order.push('cancelled')
          cancellationStarted.resolve()
          await cancellationRelease.promise
        } else if (line.includes('"id":null') && line.includes('"error"')) {
          order.push('unrelated error')
        }
      },
    })
    const stream = bridge.adapter.stream.bind(bridge.adapter)
    let first = true
    vi.spyOn(bridge.adapter, 'stream').mockImplementation(async function* (options) {
      if (!first) {
        yield* stream(options)
        return
      }
      first = false
      for await (const chunk of stream(options)) {
        if (chunk.type === 'text-delta') {
          yield blocked || flag ? chunk : { ...chunk, text: ' ' }
          modelReady.resolve()
        } else yield chunk
      }
    })
    const sessionId = await newSession(bridge, { streamAssistantChunks: flag })
    const agent = agentOf(bridge, sessionId)
    bridge.ctx.on('session/event', (session, event) => {
      if (session === agent.session && event.type === 'assistant/message' && event.data.message.content.some(
        block => block.type === 'text' && block.text === 'autonomous',
      )) autonomousCommit.resolve()
    })
    const send = (message: object) => bridge.sendClientLine(JSON.stringify({ jsonrpc: '2.0', ...message }))
    await send({ id, method: 'session/prompt', params: { sessionId, prompt: [{ type: 'text', text: 'go' }] } })
    let cancelled = false
    try {
      await reached(modelReady.promise, 'first model request')
      if (flag) await reached(firstSent.promise, 'first provisional write')
      if (flag && !blocked) await vi.waitFor(() => { expect(text(bridge.updates)).toBe('partial') })
      const dispose = bridge.ctx.on('agent/status', ({ agent: subject, status }) => {
        if (subject !== agent || status !== 'idle') return
        dispose()
        subject.followup(createUserMessage({ content: [{ type: 'text', text: 'late work' }], source: { kind: 'user' } }))
      })
      await bridge.client.cancel({ sessionId })
      cancelled = true
      if (blocked) await reached(firstSent.promise, 'first write behind the barrier')
      await reached(autonomousCommit.promise, 'autonomous turn committed')
      if (id === null) await send({})
      firstRelease.resolve()
      await reached(cancellationStarted.promise, 'cancelled response at the writer')
      await reached(laterOffered.promise, 'later notification offered while the reply is still writing')
      expect(order.at(-1)).toBe('cancelled')
      cancellationRelease.resolve()
      await reached(laterSent.promise, 'later autonomous write')
      expect(order).toEqual([
        ...flag || blocked ? ['partial'] : [], ...id === null ? ['unrelated error'] : [], 'cancelled', 'autonomous',
      ])
      expect(text(bridge.updates)).toBe(flag || blocked ? 'partial' : '')
    } finally {
      firstRelease.resolve()
      cancellationRelease.resolve()
      laterRelease.resolve()
      if (!cancelled) await bridge.client.cancel({ sessionId })
    }
    await expect(prompt(bridge, sessionId)).resolves.toMatchObject({ stopReason: 'end_turn' })
    expect(text(bridge.updates)).toBe(`${flag || blocked ? 'partial' : ''}autonomousnext`)
  })

  it('delivers later prompts after cancelled settlement fails before reaching its checkpoint', async () => {
    const descendantWait = Promise.withResolvers<boolean>()
    const waitingForDescendants = barrier()
    const autonomousStarted = barrier()
    const autonomousAborted = barrier()
    const autonomousRelease = barrier()
    const bridge = await start([[end(0, 'first'), stop], [end(0, 'next'), stop]])
    let firstWait = true
    bridge.ctx.provide('subagents', {
      drainDescendants: () => Promise.resolve(),
      waitForTreeWork: () => {
        if (!firstWait) return Promise.resolve(false)
        firstWait = false
        waitingForDescendants.resolve()
        return descendantWait.promise
      },
    })
    const stream = bridge.adapter.stream.bind(bridge.adapter)
    let requests = 0
    vi.spyOn(bridge.adapter, 'stream').mockImplementation(async function* (options) {
      if (++requests !== 2) {
        yield* stream(options)
        return
      }
      options.signal!.addEventListener('abort', autonomousAborted.resolve, { once: true })
      autonomousStarted.resolve()
      await autonomousRelease.promise
    })
    const sessionId = await newSession(bridge, optIn)
    const agent = agentOf(bridge, sessionId)
    const rejected = expect(prompt(bridge, sessionId)).rejects.toThrow(/prompt settlement failed: test descendant wait failed/)
    try {
      await reached(waitingForDescendants.promise, 'the first prompt waiting for descendants')
      agent.followup(createUserMessage({ content: [{ type: 'text', text: 'late work' }], source: { kind: 'user' } }))
      await reached(autonomousStarted.promise, 'autonomous work started while the prompt waits')
      await bridge.client.cancel({ sessionId })
      await reached(autonomousAborted.promise, 'autonomous work cancelled, cleanup still blocked')
      expect(agent.status).toBe('running')
      descendantWait.reject(new Error('test descendant wait failed'))
      await reached(rejected, 'original prompt error delivered before cancellation cleanup')
      autonomousRelease.resolve()
      await agent.whenIdle()
      await expect(reached(prompt(bridge, sessionId), 'next prompt to deliver')).resolves.toMatchObject({ stopReason: 'end_turn' })
      expect(text(bridge.updates)).toBe('firstnext')
    } finally {
      autonomousRelease.resolve()
      descendantWait.resolve(false)
      await bridge.closeClientTransport()
    }
  })

  it.each([false, true])('flushes interrupted output after inbound disconnect (write fails=%s)', async (writeFails) => {
    const writeStarted = barrier()
    const writeRelease = barrier()
    const autonomousCommit = barrier()
    const bridge = await start(['hang', [end(0, 'autonomous'), stop]], {
      async beforeAgentWrite(line) {
        if (!line.includes('"text":"partial"')) return
        writeStarted.resolve()
        await writeRelease.promise
        if (writeFails) throw new Error('test output disconnected')
      },
    })
    const sessionId = await newSession(bridge, optIn)
    const agent = agentOf(bridge, sessionId)
    bridge.ctx.on('session/event', (session, event) => {
      if (session === agent.session && event.type === 'assistant/message' && event.data.interrupted !== true) {
        autonomousCommit.resolve()
      }
    })
    const dispose = bridge.ctx.on('agent/status', ({ agent: subject, status }) => {
      if (subject !== agent || status !== 'idle') return
      dispose()
      agent.followup(createUserMessage({ content: [{ type: 'text', text: 'late work' }], source: { kind: 'user' } }))
    })
    try {
      await bridge.sendClientLine(JSON.stringify({
        jsonrpc: '2.0', id: 'disconnect', method: 'session/prompt',
        params: { sessionId, prompt: [{ type: 'text', text: 'go' }] },
      }))
      await reached(writeStarted.promise, 'in-flight partial write')
      await bridge.client.cancel({ sessionId })
      await reached(autonomousCommit.promise, 'output queued behind cancellation')
      if (writeFails) await bridge.abortClientTransport()
      else await bridge.closeClientTransport()
      expect(agentOf(bridge, sessionId)).toBe(agent)
      writeRelease.resolve()
      await vi.waitFor(() => { expect(agentOf(bridge, sessionId)).toBeUndefined() })
      const reopened = await makeBridgeHarness({ persistenceRoot: bridge.persistenceRoot })
      try {
        await reopened.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
        await reopened.client.loadSession({ cwd, sessionId, mcpServers: [] })
        expect(text(reopened.updates)).toBe('partialautonomous')
        const events = (await agentOf(reopened, sessionId).session.readEvents()).filter(e => e.type === 'assistant/message')
        expect(events.map(event => event.data.interrupted === true)).toEqual([true, false])
      } finally {
        await reopened.dispose()
      }
    } finally {
      writeRelease.resolve()
    }
  })

  it.each([
    { close: false, independent: false }, { close: false, independent: true },
    { close: true, independent: false }, { close: true, independent: true },
  ])('releases a default session with no pending updates (close=$close, independent write=$independent)', async ({ close, independent }) => {
    const modelReady = barrier()
    const writeStarted = barrier()
    const writeRelease = barrier()
    const bridge = await start(['hang'], {
      async beforeAgentWrite(line) {
        if (!line.includes(independent ? '"sessions":' : '"stopReason":"cancelled"')) return
        writeStarted.resolve()
        await writeRelease.promise
      },
    })
    const stream = bridge.adapter.stream.bind(bridge.adapter)
    vi.spyOn(bridge.adapter, 'stream').mockImplementation(async function* (options) {
      for await (const chunk of stream(options)) {
        if (chunk.type === 'text-delta') {
          yield { ...chunk, text: ' ' }
          modelReady.resolve()
        } else yield chunk
      }
    })
    const sessionId = await newSession(bridge)
    const pending = prompt(bridge, sessionId)
    const outcome = pending.then(result => ({ result }), (error: unknown) => ({ error }))
    let list: Promise<unknown> | undefined
    let disposal: Promise<unknown> | undefined
    try {
      await reached(modelReady.promise, 'first default model delta')
      if (independent) {
        list = Promise.resolve(bridge.client.listSessions({ cwd }))
        await reached(writeStarted.promise, 'independent response holds the writer')
      }
      disposal = Promise.resolve(close ? bridge.client.closeSession({ sessionId }) : bridge.acpFiber.dispose())
      await reached(writeStarted.promise, 'writer held during teardown')
      await vi.waitFor(() => { expect(agentOf(bridge, sessionId)).toBeUndefined() })
      if (!close) await reached(disposal, 'local plugin disposal without the wire')
      expect(text(bridge.updates)).toBe('')
    } finally {
      writeRelease.resolve()
      await list
      await disposal
      if (disposal === undefined) await bridge.client.cancel({ sessionId })
      expect(await outcome).toMatchObject({ result: { stopReason: 'cancelled' } })
    }
  })

  it('keeps concurrent sessions separate and never forwards delegated assistant chunks', async () => {
    const bridge = await start()
    await installDelegationTool(bridge.ctx)
    const a = await newSession(bridge, optIn)
    const b = await newSession(bridge, optIn)
    const release = Promise.withResolvers<undefined>()
    let callsA = 0
    let delegatedStreams = 0
    bridge.ctx.on('agent/assistant-stream', ({ agent, frame }) => {
      if (agent.session.header.origin === 'subagent' && frame.type === 'chunk') delegatedStreams++
    })
    vi.spyOn(bridge.adapter, 'stream').mockImplementation(async function* (options) {
      const input = options.messages.at(-1)?.content[0]
      const value = input?.type === 'text' ? input.text : undefined
      if (value === 'later child task') yield* textResponse('child hidden')
      else if (value === 'B') {
        yield delta(0, 'only B')
        await release.promise
        yield stop
      } else if (++callsA === 1) {
        yield* toolCallResponse('delegate', 'delegate_again', {})
      } else {
        yield* textResponse('only A')
      }
    })
    const pending = Promise.all([prompt(bridge, a, 'A'), prompt(bridge, b, 'B')])
    const forSession = (id: string) => bridge.sessionUpdates.filter(entry => entry.sessionId === id).map(entry => entry.update)
    try {
      await vi.waitFor(() => {
        expect(text(forSession(a))).toBe('only A')
        expect(text(forSession(b))).toBe('only B')
      })
    } finally {
      release.resolve(undefined)
      await pending
    }
    expect(delegatedStreams).toBeGreaterThan(0)
    expect(messageId(forSession(a))).not.toBe(messageId(forSession(b)))
  })
})
