/** Standard ACP updates derived from committed DSH session events. */

import type { Context } from '@deepseek-ai/cordis'
import type { SessionUpdate, ToolCallContent } from '@agentclientprotocol/sdk'
import type { ContentBlock, MessageId } from '@deepseek-ai/dsh-llm'
import type { Session, SessionEvent } from '@deepseek-ai/dsh-session'
import type {} from '@deepseek-ai/dsh-token-meter'
import { assistantBlockToAcp } from './content.ts'

/**
 * Convert one committed assistant message and its context usage in block order.
 * @param ctx - bridge context carrying attachment and token-meter services.
 * @param session - durable session used for context pressure.
 * @param event - committed assistant message event.
 * @returns ordered standard thought, message, and optional usage updates.
 */
export async function assistantUpdates(
  ctx: Context,
  session: Session,
  event: SessionEvent<'assistant/message'>,
): Promise<SessionUpdate[]> {
  const updates = await messageUpdates(ctx, event.data.message)
  const usage = usageUpdate(ctx, session, event)
  if (usage !== undefined) updates.push(usage)
  return updates
}

/**
 * Convert committed history into the update sequence `session/load` replays:
 * human prompts, assistant thinking and text, and each tool lifecycle. Nothing
 * re-executes; a tool result replays its committed model-facing content.
 * @param ctx - bridge context carrying attachment services.
 * @param events - complete restored log, in commit order.
 * @returns ordered standard updates, without usage or context notices.
 */
export async function historyUpdates(
  ctx: Context,
  events: readonly SessionEvent[],
): Promise<SessionUpdate[]> {
  const updates: SessionUpdate[] = []
  for (const event of events) {
    switch (event.type) {
      case 'user/message': {
        // Only a human prompt is conversation; injected context and notices are not.
        if (event.data.source.kind !== 'user') break
        for (const block of event.data.content) {
          const content = await assistantBlockToAcp(ctx, block)
          if (content !== undefined) {
            updates.push({ sessionUpdate: 'user_message_chunk', messageId: event.data.id, content })
          }
        }
        break
      }
      case 'assistant/message':
        updates.push(...await messageUpdates(ctx, event.data.message))
        break
      case 'tool/call':
        updates.push(toolCallUpdate(event))
        break
      case 'tool/result':
        updates.push(await toolResultUpdate(ctx, event))
        break
      default:
        break
    }
  }
  return updates
}

/**
 * Convert one message's blocks in order.
 * @param ctx - bridge context carrying attachment services.
 * @param message - committed user or assistant message.
 * @returns thought and text content updates for that message.
 */
async function messageUpdates(
  ctx: Context,
  message: { readonly id: MessageId; readonly content: readonly ContentBlock[] },
): Promise<SessionUpdate[]> {
  const updates: SessionUpdate[] = []
  for (const block of message.content) {
    if (block.type === 'reasoning') {
      if (block.text.length > 0) {
        updates.push({
          sessionUpdate: 'agent_thought_chunk',
          messageId: message.id,
          content: { type: 'text', text: block.text },
        })
      }
      continue
    }
    const content = await assistantBlockToAcp(ctx, block)
    if (content !== undefined) {
      updates.push({ sessionUpdate: 'agent_message_chunk', messageId: message.id, content })
    }
  }
  return updates
}

/**
 * Start one generic ACP tool lifecycle from the durable call fact.
 * @param event - committed DSH tool-call event.
 * @returns the standard generic tool-call update.
 */
export function toolCallUpdate(event: SessionEvent<'tool/call'>): SessionUpdate {
  return {
    sessionUpdate: 'tool_call',
    toolCallId: event.data.callId,
    title: event.data.name,
    kind: 'other',
    status: 'in_progress',
    rawInput: parseToolArguments(event.data.arguments),
  }
}

/**
 * Finish one generic ACP tool lifecycle from its committed model-facing result.
 * @param ctx - bridge context carrying the attachment store.
 * @param event - committed DSH tool-result event.
 * @returns the standard completed or failed tool-call update.
 */
export async function toolResultUpdate(
  ctx: Context,
  event: SessionEvent<'tool/result'>,
): Promise<SessionUpdate> {
  const message = event.data.message
  const content: ToolCallContent[] = []
  for (const block of message.content) {
    const converted = await assistantBlockToAcp(ctx, block)
    if (converted !== undefined) content.push({ type: 'content' as const, content: converted })
  }
  return {
    sessionUpdate: 'tool_call_update',
    toolCallId: message.toolCallId,
    status: message.isError === true ? 'failed' : 'completed',
    content,
  }
}

/**
 * Report current context occupancy only when DSH has both usage and capacity facts.
 * @param ctx - bridge context carrying the token meter.
 * @param session - durable session used for context pressure.
 * @param event - committed assistant message event.
 * @returns a usage update when context occupancy can be measured, otherwise undefined.
 */
export function usageUpdate(
  ctx: Context,
  session: Session,
  event: SessionEvent<'assistant/message'>,
): Extract<SessionUpdate, { sessionUpdate: 'usage_update' }> | undefined {
  if (event.data.usage === undefined) return undefined
  const size = session.requestContext()?.contextWindow
  const meter = ctx.get('tokenMeter')
  if (size === undefined || meter === undefined) return undefined
  return {
    sessionUpdate: 'usage_update',
    used: meter.measure(session).totalTokens,
    size,
  }
}

/** Preserve malformed model output as opaque input instead of dropping the call update. */
function parseToolArguments(value: string): unknown {
  try {
    return JSON.parse(value) as unknown
  } catch (_invalidModelJson) {
    return value
  }
}
