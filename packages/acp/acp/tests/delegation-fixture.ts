/** Delegation fixture shared by the ACP bridge specs that need real subagent children. */

import type { Context } from '@deepseek-ai/cordis'
import SubagentRuntime, { NO_START_CAPABILITIES } from '@deepseek-ai/dsh-subagent'
import { defineContentToolFixture } from '@deepseek-ai/dsh-tool-testkit'
import { mountWorkingDirectoryFixture } from '../../../subagent/subagent/tests/working-directory-fixture.ts'

/**
 * Mount the subagent runtime and a `delegate_again` tool that runs one
 * `local-test` child to completion under the calling Agent.
 * @param ctx - bridge harness context.
 * @returns a reader reporting whether the last delegation completed.
 */
export async function installDelegationTool(ctx: Context): Promise<() => boolean> {
  await mountWorkingDirectoryFixture(ctx)
  await ctx.plugin(SubagentRuntime)
  ctx.subagents.registerProvider({
    name: 'local-test', capabilities: NO_START_CAPABILITIES, inheritsParentContext: false,
    prepareContinuable: () => Promise.resolve({}),
  })
  let delegated = false
  ctx.tools.register(defineContentToolFixture({
    name: 'delegate_again', description: 'Run a later child.', parameters: {},
    execute: async (_args, exec) => {
      if (exec.agent === undefined) throw new Error('delegation fixture requires an Agent')
      const child = await ctx.subagents.startActivation({
        provider: 'local-test', label: 'later child', delivery: 'caller', signal: exec.signal,
        parent: exec.agent, prompt: [{ type: 'text', text: 'later child task' }],
      })
      const result = await child.result
      delegated = result.stopReason === 'completed'
      return [...result.output]
    },
  }))
  return () => delegated
}
