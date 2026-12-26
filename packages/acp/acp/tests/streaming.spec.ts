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

  async function start(script: (StreamChunk[] | 'hang')[] = []) {
    harness = await makeBridgeHarness({ script })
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
      await (await created).drainUpdates()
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

  it('fails delivery when an image read fails after its own attempt commits', async () => {
    const bridge = await start([[{ type: 'block-end', index: 0, block: missingImage }, stop]])
    const release = Promise.withResolvers<undefined>()
    const committed = Promise.withResolvers<undefined>()
    bridge.attachments!.beforeRead = () => release.promise
    bridge.ctx.on('session/event', (_session, event) => {
      if (event.type === 'assistant/message') committed.resolve(undefined)
    })
    const sessionId = await newSession(bridge, optIn)
    const rejected = expect(prompt(bridge, sessionId)).rejects.toThrow(/assistant output delivery failed: cannot deliver assistant image/)
    try {
      await reached(committed.promise, 'image commit')
    } finally {
      release.resolve(undefined)
      await rejected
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

  it('returns cancelled while a later autonomous notification is still blocked', async () => {
    const firstSent = Promise.withResolvers<undefined>()
    const firstRelease = Promise.withResolvers<undefined>()
    const laterSent = Promise.withResolvers<undefined>()
    const laterRelease = Promise.withResolvers<undefined>()
    void observeDelivery(async ({ update }) => {
      if (update.sessionUpdate !== 'agent_message_chunk' || update.content.type !== 'text') return
      if (update.content.text === 'partial') {
        firstSent.resolve(undefined)
        await firstRelease.promise
      } else if (update.content.text === 'autonomous') {
        laterSent.resolve(undefined)
        await laterRelease.promise
      }
    })
    const bridge = await start(['hang', [end(0, 'autonomous'), stop], textResponse('next')])
    const sessionId = await newSession(bridge, optIn)
    const agent = agentOf(bridge, sessionId)
    const pending = prompt(bridge, sessionId)
    let cancelled = false
    try {
      await reached(firstSent.promise, 'first provisional notification')
      const dispose = bridge.ctx.on('agent/status', ({ agent: subject, status }) => {
        if (subject !== agent || status !== 'idle') return
        dispose()
        subject.followup(createUserMessage({ content: [{ type: 'text', text: 'late work' }], source: { kind: 'user' } }))
      })
      await bridge.client.cancel({ sessionId })
      cancelled = true
      firstRelease.resolve(undefined)
      await reached(laterSent.promise, 'later autonomous notification')
      await expect(reached(pending, 'cancelled prompt response')).resolves.toMatchObject({ stopReason: 'cancelled' })
      expect(text(bridge.updates)).toBe('partial')
    } finally {
      firstRelease.resolve(undefined)
      laterRelease.resolve(undefined)
      if (!cancelled) await bridge.client.cancel({ sessionId })
      await pending
    }
    await expect(prompt(bridge, sessionId)).resolves.toMatchObject({ stopReason: 'end_turn' })
    expect(text(bridge.updates)).toBe('partialautonomousnext')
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
