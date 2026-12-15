/** Real-stdio ACP session modes, prompt appends, token usage, and history replay. */

import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PROTOCOL_VERSION } from '@agentclientprotocol/sdk'
import {
  launchAcpTestAgent,
  type AgentUnderTest,
  type LaunchedAcpTestAgent,
} from '@deepseek-ai/dsh-session-snapshot'
import { describe, expect, it, vi } from 'vitest'

const repoRoot = fileURLToPath(new URL('../../../../../../', import.meta.url))
const agent: AgentUnderTest = {
  binScript: join(repoRoot, 'apps/cli/src/bin.ts'),
  libBinScript: join(repoRoot, 'apps/cli/lib/bin.js'),
  configPath: fileURLToPath(new URL('./fixtures/control-surface/cordis.yml', import.meta.url)),
  profile: 'acp',
  tsconfigPath: join(repoRoot, 'tsconfig.json'),
}
const APPENDED_RULE = 'ACP-E2E-RULE: keep every answer to one short sentence.'

/** Text of every agent message chunk received so far. */
function answeredText(launched: LaunchedAcpTestAgent): string {
  return launched.updates.flatMap(update => (
    update.sessionUpdate === 'agent_message_chunk' && update.content.type === 'text'
      ? [update.content.text]
      : []
  )).join('')
}

describe('ACP session modes over real stdio', () => {
  it('advertises modes, switches, persists, reports usage, and replays on load', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'dsh-acp-modes-'))
    const persistenceRoot = join(cwd, '.sessions')
    let launched: LaunchedAcpTestAgent | undefined
    try {
      launched = launchAcpTestAgent({
        agent,
        cwd,
        // The composed default of this profile is workspace-write plus approvals.
        env: { DSH_CONFORMANCE_PERSISTENCE_ROOT: persistenceRoot, DSH_TELEMETRY_DISABLED: '1' },
      })
      await launched.spawned
      const initialized = await launched.client.initialize({
        protocolVersion: PROTOCOL_VERSION,
        clientCapabilities: {},
      })
      expect(initialized.agentCapabilities?.loadSession).toBe(true)

      const created = await launched.client.newSession({
        cwd,
        mcpServers: [],
        _meta: { appendSystemPrompt: APPENDED_RULE },
      })
      expect(created.modes?.availableModes.map(mode => mode.id)).toEqual(['full', 'write', 'ask'])
      expect(created.modes?.currentModeId).toBe('write')

      await launched.client.setSessionMode({ sessionId: created.sessionId, modeId: 'full' })
      // The announcement precedes the response, so read the collected updates.
      await vi.waitFor(() => {
        expect(launched?.updates).toContainEqual(
          expect.objectContaining({ sessionUpdate: 'current_mode_update', currentModeId: 'full' }),
        )
      })

      const prompted = await launched.client.prompt({
        sessionId: created.sessionId,
        prompt: [{ type: 'text', text: 'say something' }],
      })
      expect(prompted.stopReason).toBe('end_turn')
      // The fixture echoes the appended rule only when it reached the request.
      expect(answeredText(launched)).toContain('rule=seen')
      expect(prompted.usage?.totalTokens).toBeGreaterThan(0)
      expect(prompted.usage?.cachedReadTokens).toBe(0)
      expect(prompted.usage?.cachedWriteTokens).toBe(0)

      const answered = answeredText(launched)
      await launched.client.closeSession({ sessionId: created.sessionId })
      launched.updates.length = 0

      const loaded = await launched.client.loadSession({
        sessionId: created.sessionId,
        cwd,
        mcpServers: [],
        _meta: { appendSystemPrompt: APPENDED_RULE },
      })
      expect(loaded.modes?.currentModeId).toBe('full')
      expect(launched.updates.map(update => update.sessionUpdate)).toEqual([
        'user_message_chunk',
        'agent_thought_chunk',
        'tool_call',
        'tool_call_update',
        'agent_message_chunk',
      ])
      expect(launched.updates[0]).toMatchObject({ content: { type: 'text', text: 'say something' } })
      expect(answeredText(launched)).toBe(answered)

      // Every stdout byte belongs to the protocol channel.
      const lines = launched.rawStdout().split('\n').filter(line => line.trim().length > 0)
      expect(lines.length).toBeGreaterThan(0)
      for (const line of lines) expect(() => JSON.parse(line) as unknown).not.toThrow()
    } finally {
      await launched?.close()
      await rm(cwd, { recursive: true, force: true })
    }
  }, 60_000)

  it('resumes without replaying the conversation', async () => {
    const cwd = await mkdtemp(join(tmpdir(), 'dsh-acp-resume-'))
    const persistenceRoot = join(cwd, '.sessions')
    let launched: LaunchedAcpTestAgent | undefined
    try {
      launched = launchAcpTestAgent({
        agent,
        cwd,
        env: { DSH_CONFORMANCE_PERSISTENCE_ROOT: persistenceRoot, DSH_TELEMETRY_DISABLED: '1' },
      })
      await launched.spawned
      await launched.client.initialize({ protocolVersion: PROTOCOL_VERSION, clientCapabilities: {} })
      const created = await launched.client.newSession({ cwd, mcpServers: [] })
      // The control fixture answers by transcript, so keep prompts approval-free.
      await launched.client.setSessionMode({ sessionId: created.sessionId, modeId: 'full' })
      await launched.client.prompt({ sessionId: created.sessionId, prompt: [{ type: 'text', text: 'say something' }] })
      await launched.client.closeSession({ sessionId: created.sessionId })
      launched.updates.length = 0

      const resumed = await launched.client.resumeSession({ sessionId: created.sessionId, cwd, mcpServers: [] })
      expect(resumed.modes?.currentModeId).toBe('full')
      expect(launched.updates).toEqual([])

      const again = await launched.client.prompt({
        sessionId: created.sessionId,
        prompt: [{ type: 'text', text: 'and again' }],
      })
      expect(again.stopReason).toBe('end_turn')
      expect(again.usage?.totalTokens).toBeGreaterThan(0)
    } finally {
      await launched?.close()
      await rm(cwd, { recursive: true, force: true })
    }
  }, 60_000)
})
