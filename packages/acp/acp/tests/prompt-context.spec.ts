/** ACP deployment prompt appends and prompt-response token usage. */

import { afterEach, describe, expect, it } from 'vitest'
import { PROTOCOL_VERSION } from '@agentclientprotocol/sdk'
import type { StreamChunk } from '@deepseek-ai/dsh-llm'
import type { SessionId } from '@deepseek-ai/dsh-session'
import { brandString } from '@deepseek-ai/dsh-brand'
import { makeBridgeHarness, textResponse, type BridgeHarness } from './harness.ts'

/** A response whose provider usage distinguishes the four reported buckets. */
function cachedResponse(text: string): StreamChunk[] {
  return [
    { type: 'block-start', index: 0, blockType: 'text' },
    { type: 'text-delta', index: 0, text },
    { type: 'block-end', index: 0, block: { type: 'text', text } },
    { type: 'usage', usage: { inputTokens: 7, outputTokens: 3, cacheReadTokens: 11, cacheWriteTokens: 2 } },
    { type: 'finish', reason: { kind: 'stop' } },
  ]
}

describe('ACP deployment prompt appends', () => {
  let harness: BridgeHarness | undefined

  afterEach(async () => {
    await harness?.dispose()
    harness = undefined
  })

  /** Every system-role message the model saw in one request, in order. */
  function systemMessages(index: number): string[] {
    const request = harness!.adapter.requests[index]
    const messages = request?.messages.filter(message => message.role === 'system') ?? []
    if (messages.length === 0) throw new Error('missing system message')
    return messages.map(message => message.content.map(block => block.type === 'text' ? block.text : '').join('\n'))
  }

  /** Committed system-prompt admissions, in commit order. */
  function systemAdmissions(sessionId: string): string[] {
    const agent = harness!.ctx.agents.get(brandString<SessionId>(sessionId))!
    return agent.session.snapshotEvents().flatMap(event => (
      event.type === 'system/message'
        ? event.data.message.content.map(block => block.type === 'text' ? block.text : '')
        : []
    ))
  }

  it('appends after the base rules for a new session and keeps the base text', async () => {
    harness = await makeBridgeHarness({ persona: 'Base persona.', script: [textResponse('ok')] })
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({
      cwd: process.cwd(),
      mcpServers: [],
      _meta: { appendSystemPrompt: 'Follow the workspace deployment rules.' },
    })

    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'go' }] })

    const text = systemMessages(0)[0]
    if (text === undefined) throw new Error('missing leading system message')
    expect(text).toContain('Base persona.')
    expect(text).toContain('Follow the workspace deployment rules.')
    expect(text.indexOf('Base persona.')).toBeLessThan(text.indexOf('Follow the workspace deployment rules.'))
    expect(systemAdmissions(sessionId).join('\n')).toContain('Follow the workspace deployment rules.')
  })

  it('re-injects nothing when a restored session repeats the same text', async () => {
    harness = await makeBridgeHarness({ persona: 'Base persona.', script: [textResponse('first'), textResponse('second')] })
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({
      cwd: process.cwd(),
      mcpServers: [],
      _meta: { appendSystemPrompt: 'Stable deployment rule.' },
    })
    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'first' }] })
    const before = systemAdmissions(sessionId).length
    await harness.client.closeSession({ sessionId })

    await harness.client.resumeSession({
      sessionId,
      cwd: process.cwd(),
      mcpServers: [],
      _meta: { appendSystemPrompt: 'Stable deployment rule.' },
    })
    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'second' }] })

    expect(systemAdmissions(sessionId)).toHaveLength(before)
    expect(systemMessages(1).join('\n')).toContain('Stable deployment rule.')
  })

  it('admits a changed append as an ordinary system update on resume', async () => {
    harness = await makeBridgeHarness({ persona: 'Base persona.', script: [textResponse('first'), textResponse('second')] })
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({
      cwd: process.cwd(),
      mcpServers: [],
      _meta: { appendSystemPrompt: 'First deployment rule.' },
    })
    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'first' }] })
    await harness.client.closeSession({ sessionId })

    await harness.client.resumeSession({
      sessionId,
      cwd: process.cwd(),
      mcpServers: [],
      _meta: { appendSystemPrompt: 'Second deployment rule.' },
    })
    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'second' }] })

    // Unchanged text stays in history; only the new rule is admitted as a delta.
    const messages = systemMessages(1)
    expect(messages[0]).toContain('Base persona.')
    expect(messages[0]).toContain('First deployment rule.')
    expect(messages.at(-1)).toContain('Second deployment rule.')
    expect(messages.at(-1)).not.toContain('First deployment rule.')
  })

  it('treats absent, null, and blank appends as no extra rule', async () => {
    harness = await makeBridgeHarness({ persona: 'Base persona.', script: [textResponse('ok')] })
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({
      cwd: process.cwd(),
      mcpServers: [],
      _meta: { appendSystemPrompt: '   ' },
    })
    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'go' }] })

    expect(systemMessages(0).join('\n')).toContain('Base persona.')
    expect(systemAdmissions(sessionId).some(text => text.trim() === '')).toBe(false)
  })

  it('rejects a non-string append before creating a session', async () => {
    harness = await makeBridgeHarness({ permissions: false })
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })

    await expect(harness.client.newSession({
      cwd: process.cwd(),
      mcpServers: [],
      _meta: { appendSystemPrompt: 42 },
    })).rejects.toThrow(/_meta.appendSystemPrompt must be a string/)
    await expect(harness.client.listSessions({})).resolves.toEqual({ sessions: [] })
  })

  it('applies the append to a loaded session and to its replayed request', async () => {
    harness = await makeBridgeHarness({ persona: 'Base persona.', script: [textResponse('first'), textResponse('second')] })
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({
      cwd: process.cwd(),
      mcpServers: [],
      _meta: { appendSystemPrompt: 'Loaded deployment rule.' },
    })
    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'first' }] })
    await harness.client.closeSession({ sessionId })

    await harness.client.loadSession({
      sessionId,
      cwd: process.cwd(),
      mcpServers: [],
      _meta: { appendSystemPrompt: 'Loaded deployment rule.' },
    })
    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'second' }] })

    expect(systemMessages(1).join('\n')).toContain('Loaded deployment rule.')
  })
})

describe('ACP prompt token usage', () => {
  let harness: BridgeHarness | undefined

  afterEach(async () => {
    await harness?.dispose()
    harness = undefined
  })

  async function openSession(): Promise<string> {
    await harness!.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness!.client.newSession({ cwd: process.cwd(), mcpServers: [] })
    return sessionId
  }

  it('reports the four disjoint buckets and their total for a settled prompt', async () => {
    harness = await makeBridgeHarness({ script: [cachedResponse('answer')] })
    const sessionId = await openSession()

    const response = await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'go' }] })

    expect(response.usage).toEqual({
      inputTokens: 7,
      outputTokens: 3,
      cachedReadTokens: 11,
      cachedWriteTokens: 2,
      totalTokens: 23,
    })
  })

  it('accumulates cumulative usage across turns', async () => {
    harness = await makeBridgeHarness({ script: [cachedResponse('one'), cachedResponse('two')] })
    const sessionId = await openSession()

    const first = await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'first' }] })
    const second = await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'second' }] })

    expect(first.usage).toEqual({
      inputTokens: 7, outputTokens: 3, cachedReadTokens: 11, cachedWriteTokens: 2, totalTokens: 23,
    })
    expect(second.usage).toEqual({
      inputTokens: 14, outputTokens: 6, cachedReadTokens: 22, cachedWriteTokens: 4, totalTokens: 46,
    })
  })

  it('omits usage when no attempt reported any', async () => {
    harness = await makeBridgeHarness({ script: [[
      { type: 'block-start', index: 0, blockType: 'text' },
      { type: 'block-end', index: 0, block: { type: 'text', text: 'silent' } },
      { type: 'finish', reason: { kind: 'stop' } },
    ]] })
    const sessionId = await openSession()

    const response = await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'go' }] })

    expect(response).toEqual({ stopReason: 'end_turn' })
  })
})
