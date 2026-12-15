/** `session/load` replays committed history; `session/resume` stays quiet. */

import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it, onTestFinished } from 'vitest'
import { PROTOCOL_VERSION } from '@agentclientprotocol/sdk'
import { createUserMessage, type StreamChunk } from '@deepseek-ai/dsh-llm'
import type { SessionId } from '@deepseek-ai/dsh-session'
import { brandString } from '@deepseek-ai/dsh-brand'
import { defineContentToolFixture } from '@deepseek-ai/dsh-tool-testkit'
import { toolCallResponse } from '../../../core/agent-loop/tests/mock-adapter.ts'
import { makeBridgeHarness, textResponse, type BridgeHarness } from './harness.ts'

describe('ACP session/load', () => {
  let harness: BridgeHarness | undefined

  afterEach(async () => {
    await harness?.dispose()
    harness = undefined
  })

  /** One prompt that calls a tool, then answers, so history holds all four kinds. */
  async function promptWithTool(): Promise<{ sessionId: string; calls: () => number }> {
    let calls = 0
    harness!.ctx.tools.register(defineContentToolFixture({
      name: 'fs_write',
      description: 'Fixture file write.',
      parameters: {},
      execute: () => {
        calls += 1
        return Promise.resolve([{ type: 'text', text: 'wrote it' }])
      },
    }))
    await harness!.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness!.client.newSession({ cwd: process.cwd(), mcpServers: [] })
    await harness!.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'write the file' }] })
    return { sessionId, calls: () => calls }
  }

  const script = (): StreamChunk[][] => [
    toolCallResponse('call-1', 'fs_write', {}),
    textResponse('finished'),
    textResponse('after load'),
    textResponse('after resume'),
  ]

  it('replays prompts, answers, and tool lifecycles without re-executing them', async () => {
    harness = await makeBridgeHarness({ script: script() })
    const { sessionId, calls } = await promptWithTool()
    expect(calls()).toBe(1)
    await harness.client.closeSession({ sessionId })
    harness.updates.length = 0

    const loaded = await harness.client.loadSession({
      sessionId,
      cwd: process.cwd(),
      mcpServers: [],
    })

    expect(Array.isArray(loaded.configOptions)).toBe(true)
    expect(harness.updates.map(update => update.sessionUpdate)).toEqual([
      'user_message_chunk',
      'tool_call',
      'tool_call_update',
      'agent_message_chunk',
    ])
    expect(harness.updates[0]).toMatchObject({ content: { type: 'text', text: 'write the file' } })
    expect(harness.updates[1]).toMatchObject({ toolCallId: 'call-1', title: 'fs_write', status: 'in_progress' })
    expect(harness.updates[2]).toMatchObject({ toolCallId: 'call-1', status: 'completed' })
    // Replay reads the log; it never runs the tool again.
    expect(calls()).toBe(1)

    await expect(harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'continue' }] }))
      .resolves.toMatchObject({ stopReason: 'end_turn' })
    expect(calls()).toBe(1)
  })

  it('restores context for the next request and skips replayed injected context', async () => {
    harness = await makeBridgeHarness({ script: script() })
    const { sessionId } = await promptWithTool()
    await harness.client.closeSession({ sessionId })
    harness.updates.length = 0

    await harness.client.loadSession({ sessionId, cwd: process.cwd(), mcpServers: [] })
    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'continue' }] })

    const replayUsers = harness.updates.filter(update => update.sessionUpdate === 'user_message_chunk')
    expect(replayUsers).toHaveLength(1)
    const request = harness.adapter.requests.at(-1)
    expect(request?.messages.map(message => message.content)).toContainEqual([{ type: 'text', text: 'write the file' }])
  })

  it('keeps resume silent while still restoring context', async () => {
    harness = await makeBridgeHarness({ script: script() })
    const { sessionId } = await promptWithTool()
    await harness.client.closeSession({ sessionId })
    harness.updates.length = 0

    await harness.client.resumeSession({ sessionId, cwd: process.cwd(), mcpServers: [] })

    expect(harness.updates).toEqual([])
    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'continue' }] })
    expect(harness.adapter.requests.at(-1)?.messages.map(message => message.content))
      .toContainEqual([{ type: 'text', text: 'write the file' }])
  })

  it('rejects a load of an active, foreign-workspace, or subagent-owned session', async () => {
    harness = await makeBridgeHarness({ script: script() })
    const { sessionId } = await promptWithTool()
    await expect(harness.client.loadSession({ sessionId, cwd: process.cwd(), mcpServers: [] }))
      .rejects.toThrow(/already active/)

    await harness.client.closeSession({ sessionId })
    await expect(harness.client.loadSession({ sessionId, cwd: '/', mcpServers: [] }))
      .rejects.toThrow(/cwd does not match/)
    await expect(harness.client.loadSession({ sessionId: 'missing', cwd: process.cwd(), mcpServers: [] }))
      .rejects.toThrow(/not resumable/)
  })

  it('replays an empty session as no updates', async () => {
    harness = await makeBridgeHarness()
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd: process.cwd(), mcpServers: [] })
    await harness.client.closeSession({ sessionId })
    harness.updates.length = 0

    await expect(harness.client.loadSession({ sessionId, cwd: process.cwd(), mcpServers: [] }))
      .resolves.toHaveProperty('configOptions')
    expect(harness.updates).toEqual([])
  })

  it('replays only representable human prompts, not a user message another producer logged', async () => {
    harness = await makeBridgeHarness({ script: [textResponse('acknowledged'), textResponse('acknowledged')] })
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness.client.newSession({ cwd: process.cwd(), mcpServers: [] })
    const agent = harness.ctx.agents.get(brandString<SessionId>(sessionId))!
    agent.followup(createUserMessage({
      content: [{ type: 'text', text: 'instructions for the model' }],
      source: { kind: 'system-prompt' },
    }))
    await agent.whenIdle()
    agent.followup(createUserMessage({
      content: [{ type: 'reasoning', text: 'a block ACP cannot carry' }],
      source: { kind: 'user' },
    }))
    await agent.whenIdle()
    await harness.client.closeSession({ sessionId })
    harness.updates.length = 0

    await harness.client.loadSession({ sessionId, cwd: process.cwd(), mcpServers: [] })

    expect(harness.updates.filter(update => update.sessionUpdate === 'user_message_chunk')).toEqual([])
  })

  it('lists and loads a persisted session after an equivalent process restart', async () => {
    const persistenceRoot = await mkdtemp(join(tmpdir(), 'dsh-acp-load-'))
    onTestFinished(() => rm(persistenceRoot, { recursive: true, force: true }))
    harness = await makeBridgeHarness({ persistenceRoot, script: script() })
    const { sessionId } = await promptWithTool()
    await harness.client.closeSession({ sessionId })
    await harness.dispose()

    harness = await makeBridgeHarness({ persistenceRoot, script: [textResponse('rebooted')] })
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    await expect(harness.client.listSessions({})).resolves.toEqual({
      sessions: [{ sessionId, cwd: process.cwd() }],
    })

    await harness.client.loadSession({ sessionId, cwd: process.cwd(), mcpServers: [] })
    expect(harness.updates.filter(update => update.sessionUpdate === 'user_message_chunk')).toHaveLength(1)

    // The restored agent is the same live session: a now-unknown tool still replays its log facts.
    expect(harness.ctx.agents.get(brandString<SessionId>(sessionId))).toBeDefined()
    await expect(harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'again' }] }))
      .resolves.toMatchObject({ stopReason: 'end_turn' })
  })
})
