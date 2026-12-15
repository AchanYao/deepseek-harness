/**
 * Standard ACP session modes over the deployment's permission presets, plus
 * the bridge's approval gate those modes add above the sandbox policy.
 *
 * @module @deepseek-ai/dsh-acp/modes
 */

import type { SessionMode, SessionModeId, SessionModeState } from '@agentclientprotocol/sdk'
import type { Context } from '@deepseek-ai/cordis'
import type { Agent } from '@deepseek-ai/dsh-agent/types'
import type { Session } from '@deepseek-ai/dsh-session'
import type { PreToolDecision } from '@deepseek-ai/dsh-tools'
import type {} from '@deepseek-ai/dsh-permission-presets'
// Side-effect type import: declaration-merges the tool policy waterfall answered below.
import type {} from '@deepseek-ai/dsh-tools'

/** The mode ids this bridge advertises. */
type AcpModeId = 'full' | 'write' | 'ask'

/**
 * The modes this bridge advertises and accepts, in presentation order.
 * A mode is a name for one durable permission preset selection; the preset
 * carries the sandbox and approval knobs that actually enforce it.
 */
export const ACP_MODES: readonly (SessionMode & { readonly id: AcpModeId })[] = [
  {
    id: 'full',
    name: 'Full access',
    description: 'Run file and command operations without asking.',
  },
  {
    id: 'write',
    name: 'Write',
    description: 'Read-only tools run directly; file changes, command execution, and unrecognized tools ask first.',
  },
  {
    id: 'ask',
    name: 'Ask',
    description: 'Ask before every tool call.',
  },
]

/**
 * The preset that realizes each mode: `full` never asks, `write` runs inside
 * the workspace sandbox and asks for the rest, `ask` asks for every call. The
 * ACP bundle configures these names on `@deepseek-ai/dsh-permission-presets`.
 */
const PRESET_BY_MODE: Readonly<Record<AcpModeId, string>> = {
  full: 'danger-full-access',
  write: 'workspace-write',
  ask: 'ask',
}

/** The mode each shipped preset realizes; every other preset reports the fallback. */
const MODE_BY_PRESET: Readonly<Record<string, SessionModeId>> = {
  'danger-full-access': 'full',
  'workspace-write': 'write',
  ask: 'ask',
}

/**
 * Mode reported for a session whose preset names no mode, such as `read-only`
 * or a user choice: the advertised set has no term for a stricter composition,
 * and every advertised mode is reachable through `session/set_mode`.
 */
const FALLBACK_MODE: SessionModeId = 'write'

/**
 * Builtin tools whose contract only observes the workspace, the network, or the
 * model catalog. Every other name — file mutation, shell, process control,
 * MCP, and anything unknown — asks under `write`.
 */
const READ_ONLY_TOOLS: Readonly<Record<string, true>> = {
  read: true,
  read_image: true,
  glob: true,
  grep: true,
  web_search: true,
  web_fetch: true,
}

/** Mode ids in advertised order, for protocol-safe failure detail. */
const MODE_IDS = ACP_MODES.map(mode => mode.id).join(', ')

/**
 * Resolve the mode a session currently runs in from its permission preset.
 * @param ctx - context resolving the permission preset service.
 * @param session - session whose durable preset selection is read.
 * @returns the advertised mode id, or undefined when no preset service is mounted.
 */
export function currentMode(ctx: Context, session: Session): SessionModeId | undefined {
  const presets = ctx.get('permissionPresets')
  if (presets === undefined) return undefined
  return MODE_BY_PRESET[presets.current(session)] ?? FALLBACK_MODE
}

/**
 * Build the standard mode state a session response carries.
 * @param current - resolved mode id, or undefined without a preset service.
 * @returns the advertised state, or undefined when modes are unavailable.
 */
export function modeState(current: SessionModeId | undefined): SessionModeState | undefined {
  if (current === undefined) return undefined
  return { currentModeId: current, availableModes: [...ACP_MODES] }
}

/**
 * Switch one live session to an advertised mode through its permission preset.
 * @param ctx - context resolving the permission preset service.
 * @param session - session whose sandbox and approval knobs the switch writes.
 * @param modeId - requested mode id.
 * @returns the mode the session now runs in.
 * @throws when modes are unavailable or the id is not advertised.
 */
export function applyMode(ctx: Context, session: Session, modeId: string): SessionModeId {
  const presets = ctx.get('permissionPresets')
  if (presets === undefined) throw new Error('session modes are unavailable: no permission preset service is mounted')
  const mode = ACP_MODES.find(candidate => candidate.id === modeId)
  if (mode === undefined) {
    throw new Error(`unknown session mode: ${modeId} (available: ${MODE_IDS})`)
  }
  presets.set(session, PRESET_BY_MODE[mode.id])
  return mode.id
}

/**
 * Resolve the mode that decides one Agent's tool calls.
 *
 * A bridge answers for its own Agent and every Agent delegated below that
 * session, because a delegated child acts on the session's authority, and
 * `undefined` for Agents no session owns.
 */
export type ModeLookup = (agent: Agent | undefined) => SessionModeId | undefined

/**
 * Raise the calls a session's mode requires to ask. The listener sits on the
 * unscoped bridge context, so scope-filtered dispatch delivers every Agent's
 * calls, including delegated children that no Agent-scoped listener sees.
 * A sandbox escalation, a guard, or another listener keeps its decision: only
 * an already-allowed call can become a question, so a denial is never weakened.
 * @param ctx - bridge context whose registrations receive every Agent's calls.
 * @param modeOf - resolves the deciding mode for one Agent.
 */
export function installModeGate(ctx: Context, modeOf: ModeLookup): void {
  ctx.on('tools/pre-execute', async (exec, next): Promise<PreToolDecision> => {
    const decision = await next()
    if (decision.kind !== 'allow') return decision
    const mode = modeOf(exec.agent)
    if (mode === undefined || mode === 'full') return decision
    if (mode === 'ask' || READ_ONLY_TOOLS[exec.name] !== true) {
      return { kind: 'ask', reason: `session mode "${mode}" asks before tool "${exec.name}"` }
    }
    return decision
  })
}
