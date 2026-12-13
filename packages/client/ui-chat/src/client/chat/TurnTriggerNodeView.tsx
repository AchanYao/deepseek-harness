/** Recorded Turn triggers and compact manual-continuation receipts backed by EventNoticeView. */
import { memo, useMemo } from 'react'
import type { SessionListState } from '@deepseek-ai/dsh-api-session-controller/client'
import type { ChatNodeViewProps, UseDisclosure } from '../contract/slots.ts'
import { EventNoticeView } from './EventNoticeView.tsx'
import { buildEventNoticeModel } from './event-notice-parser.ts'
import { useDisclosure } from './use-disclosure.ts'

const useFallbackDisclosure: UseDisclosure = () => useDisclosure(0)
const useFallbackSessions = <T,>(selector: (state: SessionListState) => T): T | undefined => {
  void selector
  return undefined
}

/** Props accepted by `TurnTriggerNodeView`; supports both full slot runtime and minimal standalone tests. */
export type TurnTriggerNodeViewProps =
  Pick<ChatNodeViewProps<'turn-trigger'>, 'node' | 't'>
  & Partial<Pick<ChatNodeViewProps<'turn-trigger'>, 'sessionId' | 'useDisclosure' | 'useSessions' | 'renderFactorySlot'>>

/** Render recorded trigger attribution through the unified event-notice Host Factory and Scheme-1 shell. */
export const TurnTriggerNodeView = memo(function TurnTriggerNodeView({
  node,
  t,
  sessionId,
  useDisclosure: useSlotDisclosure,
  useSessions: useSlotSessions,
  renderFactorySlot,
}: TurnTriggerNodeViewProps) {
  const disclosure = (useSlotDisclosure ?? useFallbackDisclosure)()
  const sessions = (useSlotSessions ?? useFallbackSessions)(state => state)
  const fallbackModel = useMemo(
    () => renderFactorySlot !== undefined
      ? null
      : buildEventNoticeModel({ role: 'turn-trigger', node: node.data, t, currentSessionId: sessionId, sessions }),
    [renderFactorySlot, node.data, t, sessionId, sessions],
  )

  if (renderFactorySlot !== undefined) {
    return renderFactorySlot('conversation.chat.event-notice.host', {
      role: 'turn-trigger',
      node: node.data,
      disclosure,
    })
  }

  if (fallbackModel === null) return null

  return (
    <EventNoticeView
      role="turn-trigger"
      node={node.data}
      model={fallbackModel}
      disclosure={disclosure}
      currentSessionId={sessionId}
      sessions={sessions}
      t={t}
    />
  )
})
