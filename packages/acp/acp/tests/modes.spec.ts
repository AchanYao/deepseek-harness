/** Standard ACP session modes over the deployment's permission presets. */

import { afterEach, describe, expect, it } from 'vitest'
import { PROTOCOL_VERSION } from '@agentclientprotocol/sdk'
import { brandString } from '@deepseek-ai/dsh-brand'
import type { SessionId } from '@deepseek-ai/dsh-session'
import { defineContentToolFixture } from '@deepseek-ai/dsh-tool-testkit'
import { toolCallResponse } from '../../../core/agent-loop/tests/mock-adapter.ts'
import { makeBridgeHarness, textResponse, type BridgeHarness } from './harness.ts'

const MODE_IDS = ['full', 'write', 'ask']

describe('ACP session modes', () => {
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

  async function openSession(): Promise<string> {
    await harness!.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const { sessionId } = await harness!.client.newSession({ cwd: process.cwd(), mcpServers: [] })
    return sessionId
  }

  it('advertises the three modes and pins the composed write default as durable state', async () => {
    harness = await makeBridgeHarness({ permissions: true })
    const initialized = await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    expect(initialized.agentCapabilities?.loadSession).toBe(true)

    const created = await harness.client.newSession({ cwd: process.cwd(), mcpServers: [] })
    expect(created.modes?.availableModes.map(mode => mode.id)).toEqual(MODE_IDS)
    expect(created.modes?.currentModeId).toBe('write')

    const agent = harness.ctx.agents.get(brandString<SessionId>(created.sessionId))!
    const settings = (): unknown[] => agent.session.snapshotEvents()
      .filter(event => ['permission/preset', 'sandbox/mode', 'approval/policy'].includes(event.type))
      .map(event => event.data)
    // The pin records the preset identity plus both knobs it applies.
    expect(settings()).toEqual([{ preset: 'workspace-write' }, { mode: 'workspace-write' }, { policy: 'ask' }])
  })

  it('persists a mode switch through the session log and announces it once', async () => {
    harness = await makeBridgeHarness({ permissions: true })
    const sessionId = await openSession()

    await expect(harness.client.setSessionMode({ sessionId, modeId: 'full' })).resolves.toEqual({})
    const agent = harness.ctx.agents.get(brandString<SessionId>(sessionId))!
    expect(agent.session.snapshotEvents().filter(event => event.type === 'permission/preset').map(event => event.data))
      .toEqual([{ preset: 'workspace-write' }, { preset: 'danger-full-access' }])
    expect(agent.session.snapshotEvents().filter(event => event.type === 'approval/policy').at(-1)?.data)
      .toEqual({ policy: 'never' })
    await expect.poll(() => harness!.updates.filter(update => update.sessionUpdate === 'current_mode_update'))
      .toEqual([{ sessionUpdate: 'current_mode_update', currentModeId: 'full' }])

    await harness.client.closeSession({ sessionId })
    const resumed = await harness.client.resumeSession({ sessionId, cwd: process.cwd(), mcpServers: [] })
    expect(resumed.modes?.currentModeId).toBe('full')
  })

  it('rejects an unknown mode without writing state', async () => {
    harness = await makeBridgeHarness({ permissions: true })
    const sessionId = await openSession()

    await expect(harness.client.setSessionMode({ sessionId, modeId: 'yolo' }))
      .rejects.toThrow(/unknown session mode: yolo/)
    await expect(harness.client.setSessionMode({ sessionId: 'missing', modeId: 'full' }))
      .rejects.toThrow(/unknown session: missing/)
    harness.updates.length = 0
    await expect.poll(() => harness!.updates).toEqual([])
  })

  it('asks before file mutation and command execution in write mode', async () => {
    harness = await makeBridgeHarness({
      permissions: true,
      script: [
        toolCallResponse('call-1', 'write', {}),
        toolCallResponse('call-2', 'bash', {}),
        textResponse('done'),
      ],
    })
    const fileWrite = installTool('write')
    const shell = installTool('bash')
    const sessionId = await openSession()
    harness.onPermission = () => ({ outcome: { outcome: 'selected', optionId: 'allow-once' } })

    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'mutate' }] })

    expect(harness.permissionRequests.map(request => request.toolCall.toolCallId)).toEqual(['call-1', 'call-2'])
    expect([fileWrite.calls, shell.calls]).toEqual([1, 1])
  })

  it('runs read-only builtins directly in write mode', async () => {
    harness = await makeBridgeHarness({
      permissions: true,
      script: [toolCallResponse('call-1', 'read', {}), textResponse('done')],
    })
    const read = installTool('read')
    const sessionId = await openSession()

    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'look' }] })

    expect(harness.permissionRequests).toEqual([])
    expect(read.calls).toBe(1)
  })

  it('asks before every call in ask mode, including read-only builtins', async () => {
    harness = await makeBridgeHarness({
      permissions: true,
      script: [toolCallResponse('call-1', 'read', {}), textResponse('done')],
    })
    const read = installTool('read')
    const sessionId = await openSession()
    await harness.client.setSessionMode({ sessionId, modeId: 'ask' })
    harness.onPermission = () => ({ outcome: { outcome: 'selected', optionId: 'allow-once' } })

    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'look' }] })

    expect(harness.permissionRequests).toHaveLength(1)
    expect(read.calls).toBe(1)
  })

  it('stops asking once the session switches to full', async () => {
    harness = await makeBridgeHarness({
      permissions: true,
      script: [toolCallResponse('call-1', 'write', {}), textResponse('done')],
    })
    const fileWrite = installTool('write')
    const sessionId = await openSession()
    await harness.client.setSessionMode({ sessionId, modeId: 'full' })

    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'mutate' }] })

    expect(harness.permissionRequests).toEqual([])
    expect(fileWrite.calls).toBe(1)
  })

  it('never weakens an existing denial into a question', async () => {
    harness = await makeBridgeHarness({
      permissions: true,
      script: [toolCallResponse('call-1', 'read', {}), textResponse('done')],
    })
    const read = installTool('read')
    harness.ctx.on('tools/pre-execute', (exec, next) => (
      exec.name === 'read' ? Promise.resolve({ kind: 'deny', reason: 'policy says no' }) : next()
    ))
    const sessionId = await openSession()

    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'look' }] })

    expect(harness.permissionRequests).toEqual([])
    expect(read.calls).toBe(0)
  })

  it('denies the call when the client rejects the mode question', async () => {
    harness = await makeBridgeHarness({
      permissions: true,
      script: [toolCallResponse('call-1', 'write', {}), textResponse('done')],
    })
    const fileWrite = installTool('write')
    const sessionId = await openSession()
    harness.onPermission = () => ({ outcome: { outcome: 'selected', optionId: 'reject-once' } })

    await harness.client.prompt({ sessionId, prompt: [{ type: 'text', text: 'mutate' }] })

    expect(harness.permissionRequests).toHaveLength(1)
    expect(fileWrite.calls).toBe(0)
  })

  it('reports no modes when the deployment mounts no permission presets', async () => {
    harness = await makeBridgeHarness({ script: [textResponse('done')] })
    await harness.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
    const created = await harness.client.newSession({ cwd: process.cwd(), mcpServers: [] })
    expect(created.modes).toBeUndefined()

    await expect(harness.client.setSessionMode({ sessionId: created.sessionId, modeId: 'full' }))
      .rejects.toThrow(/session modes are unavailable/)
  })

  it('reports write for a composed preset outside the advertised modes', async () => {
    harness = await makeBridgeHarness({ permissions: true })
    const sessionId = await openSession()
    const agent = harness.ctx.agents.get(brandString<SessionId>(sessionId))!
    harness.ctx.permissionPresets.set(agent.session, 'read-only')
    await harness.client.closeSession({ sessionId })

    const resumed = await harness.client.resumeSession({ sessionId, cwd: process.cwd(), mcpServers: [] })

    expect(resumed.modes?.currentModeId).toBe('write')
  })
})
