/** Session modes govern delegated Agent calls, routed through the driving ACP client. */

import { afterEach, describe, expect, it } from 'vitest'
import { PROTOCOL_VERSION } from '@agentclientprotocol/sdk'
import { brandString } from '@deepseek-ai/dsh-brand'
import type { Session, SessionId } from '@deepseek-ai/dsh-session'
import { createUserMessage } from '@deepseek-ai/dsh-llm'
import { defineContentToolFixture } from '@deepseek-ai/dsh-tool-testkit'
import { toolCallResponse } from '../../../core/agent-loop/tests/mock-adapter.ts'
import { installDelegationTool } from './delegation-fixture.ts'
import { makeBridgeHarness, textResponse, type BridgeHarness } from './harness.ts'

/** A client answer that grants one call. */
const ALLOW_ONCE = { outcome: { outcome: 'selected', optionId: 'allow-once' } } as const

describe('ACP delegated session modes', () => {
  let harness: BridgeHarness | undefined

  afterEach(async () => {
    await harness?.dispose()
    harness = undefined
  })

  /** Count fixture executions and answer every tool call with plain text. */
  function installTool(name: string): { calls: number } {
    const counter = { calls: 0 }
    harness!.ctx.tools.register(defineContentToolFixture({
      name,
      description: `Fixture tool ${name}.`,
      parameters: {},
      execute: () => {
        counter.calls += 1
        return Promise.resolve([{ type: 'text', text: `${name} ran` }])
      },
    }))
    return counter
  }

  /** Initialize, open one session, and optionally switch its mode first. */
  async function openSession(mode?: 'full' | 'write' | 'ask'): Promise<string> {
    await harness!.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness!.client.newSession({ cwd: process.cwd(), mcpServers: [] })
    if (mode !== undefined) await harness!.client.setSessionMode({ sessionId, modeId: mode })
    return sessionId
  }

  /** Record the delegated child sessions this test spawns, in creation order. */
  function recordChildren(): Session[] {
    const children: Session[] = []
    harness!.ctx.on('agent/created', ({ agent }) => {
      if (agent.session.header.origin === 'subagent') children.push(agent.session)
    })
    return children
  }

  /** Grant the spawn call and answer the named child call with `answer`. */
  function answerChildCall(callId: string, answer: BridgeHarness['onPermission']): void {
    harness!.onPermission = request => request.toolCall.toolCallId === callId ? answer(request) : ALLOW_ONCE
  }

  it('asks the client before a delegated child mutates or runs a command in write mode', async () => {
    harness = await makeBridgeHarness({
      permissions: true,
      script: [
        toolCallResponse('spawn', 'delegate_again', {}),
        toolCallResponse('child-write', 'write', {}),
        toolCallResponse('child-bash', 'bash', {}),
        textResponse('child done'),
        textResponse('parent done'),
      ],
    })
    const write = installTool('write')
    const shell = installTool('bash')
    await installDelegationTool(harness.ctx)
    const sessionId = await openSession()
    harness.onPermission = () => ALLOW_ONCE

    await expect(harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'delegate' }] }))
      .resolves.toMatchObject({ stopReason: 'end_turn' })

    expect(harness.permissionRequests.map(request => request.toolCall.toolCallId))
      .toEqual(['spawn', 'child-write', 'child-bash'])
    // A child call was never streamed, so the question has to carry its name.
    expect(harness.permissionRequests.map(request => request.toolCall.title))
      .toEqual(['delegate_again', 'write', 'bash'])
    expect(harness.permissionRequests.map(request => request.sessionId)).toEqual([sessionId, sessionId, sessionId])
    expect([write.calls, shell.calls]).toEqual([1, 1])
  })

  it('asks before a delegated child reads in ask mode', async () => {
    harness = await makeBridgeHarness({
      permissions: true,
      script: [
        toolCallResponse('spawn', 'delegate_again', {}),
        toolCallResponse('child-read', 'read', {}),
        textResponse('child done'),
        textResponse('parent done'),
      ],
    })
    const read = installTool('read')
    await installDelegationTool(harness.ctx)
    const sessionId = await openSession('ask')
    harness.onPermission = () => ALLOW_ONCE

    await expect(harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'delegate' }] }))
      .resolves.toMatchObject({ stopReason: 'end_turn' })

    expect(harness.permissionRequests.map(request => request.toolCall.toolCallId))
      .toEqual(['spawn', 'child-read'])
    expect(read.calls).toBe(1)
  })

  it('never asks for delegated work in full mode', async () => {
    harness = await makeBridgeHarness({
      permissions: true,
      script: [
        toolCallResponse('spawn', 'delegate_again', {}),
        toolCallResponse('child-write', 'write', {}),
        textResponse('child done'),
        textResponse('parent done'),
      ],
    })
    const write = installTool('write')
    await installDelegationTool(harness.ctx)
    const sessionId = await openSession('full')

    await expect(harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'delegate' }] }))
      .resolves.toMatchObject({ stopReason: 'end_turn' })

    expect(harness.permissionRequests).toEqual([])
    expect(write.calls).toBe(1)
  })

  it('does not run the delegated call the client rejects', async () => {
    harness = await makeBridgeHarness({
      permissions: true,
      script: [
        toolCallResponse('spawn', 'delegate_again', {}),
        toolCallResponse('child-write', 'write', {}),
        textResponse('child done'),
        textResponse('parent done'),
      ],
    })
    const write = installTool('write')
    await installDelegationTool(harness.ctx)
    const children = recordChildren()
    const sessionId = await openSession('write')
    answerChildCall('child-write', () => ({ outcome: { outcome: 'selected', optionId: 'reject-once' } }))

    await expect(harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'delegate' }] }))
      .resolves.toMatchObject({ stopReason: 'end_turn' })

    expect(write.calls).toBe(0)
    expect(harness.permissionRequests.map(request => request.toolCall.toolCallId)).toEqual(['spawn', 'child-write'])
    expect(children[0]?.snapshotEvents().flatMap(event => (
      event.type === 'approval/decided' ? [event.data.outcome] : []
    ))).toEqual(['rejected'])
  })

  it('does not run the delegated call the client cancels', async () => {
    harness = await makeBridgeHarness({
      permissions: true,
      script: [
        toolCallResponse('spawn', 'delegate_again', {}),
        toolCallResponse('child-write', 'write', {}),
        textResponse('child done'),
        textResponse('parent done'),
      ],
    })
    const write = installTool('write')
    await installDelegationTool(harness.ctx)
    const children = recordChildren()
    const sessionId = await openSession('write')
    answerChildCall('child-write', () => ({ outcome: { outcome: 'cancelled' } }))

    await expect(harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'delegate' }] }))
      .resolves.toMatchObject({ stopReason: 'end_turn' })

    expect(write.calls).toBe(0)
    expect(children[0]?.snapshotEvents().flatMap(event => (
      event.type === 'approval/decided' ? [event.data.outcome] : []
    ))).toEqual(['cancelled'])
  })

  it('answers a delegated child through the client instead of the delegation pin', async () => {
    harness = await makeBridgeHarness({
      permissions: true,
      script: [
        toolCallResponse('spawn', 'delegate_again', {}),
        textResponse('child done'),
        textResponse('parent done'),
      ],
    })
    await installDelegationTool(harness.ctx)
    const children = recordChildren()
    const sessionId = await openSession('write')
    harness.onPermission = () => ALLOW_ONCE

    await expect(harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'delegate' }] }))
      .resolves.toMatchObject({ stopReason: 'end_turn' })

    const child = children[0]!
    expect(harness.permissionRequests.map(request => request.toolCall.toolCallId)).toEqual(['spawn'])
    expect(child.header.parentSession).toBe(sessionId)
    expect(harness.ctx.approval.overrideOf(child)).toBe('ask')
    expect(child.snapshotEvents().filter(event => event.type === 'approval/policy').map(event => event.data))
      .toEqual([{ policy: 'never', source: 'delegation' }, { policy: 'ask' }])
  })

  it('leaves an Agent the bridge does not own outside its modes', async () => {
    harness = await makeBridgeHarness({
      permissions: true,
      script: [toolCallResponse('foreign-write', 'write', {}), textResponse('foreign done')],
    })
    const write = installTool('write')
    await openSession('ask')
    const { agent } = await harness.ctx.agents.create({
      sessionId: brandString<SessionId>('foreign'),
      agentOptions: { provider: 'mock', model: 'mock' },
    })

    agent.followup(createUserMessage({ content: [{ type: 'text', text: 'go' }], source: { kind: 'user' } }))
    await agent.whenIdle()

    expect(harness.permissionRequests).toEqual([])
    expect(write.calls).toBe(1)
  })

  it('keeps the delegation pin for a child of an Agent the bridge does not own', async () => {
    harness = await makeBridgeHarness({
      permissions: true,
      script: [
        toolCallResponse('foreign-spawn', 'delegate_again', {}),
        toolCallResponse('child-write', 'write', {}),
        textResponse('child done'),
        textResponse('foreign done'),
      ],
    })
    const write = installTool('write')
    await installDelegationTool(harness.ctx)
    const children = recordChildren()
    await openSession('ask')
    const { agent } = await harness.ctx.agents.create({
      sessionId: brandString<SessionId>('foreign'),
      agentOptions: { provider: 'mock', model: 'mock' },
    })

    agent.followup(createUserMessage({ content: [{ type: 'text', text: 'go' }], source: { kind: 'user' } }))
    await agent.whenIdle()

    expect(harness.permissionRequests).toEqual([])
    expect(write.calls).toBe(1)
    expect(harness.ctx.approval.overrideOf(children[0]!)).toBe('never')
  })
})
