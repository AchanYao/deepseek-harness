/** Recorded Turn triggers and compact manual-continuation receipts backed by EventNoticeView. */
import { memo, useMemo } from 'react'
import type { ChatNodeViewProps, UseDisclosure } from '../contract/slots.ts'
import { EventNoticeView, referencedSessionIdsForNode, useNarrowSessions } from './EventNoticeView.tsx'
import { buildEventNoticeModel } from './event-notice-parser.ts'
import { useDisclosure } from './use-disclosure.ts'

const useFallbackDisclosure: UseDisclosure = () => useDisclosure(0)

/** Props accepted by `TurnTriggerNodeView`; supports both full slot runtime and minimal standalone tests. */
export type TurnTriggerNodeViewProps =
  Pick<ChatNodeViewProps<'turn-trigger'>, 'node' | 't'>
  & Partial<Pick<ChatNodeViewProps<'turn-trigger'>, 'sessionId' | 'useDisclosure' | 'useSessions' | 'renderFactorySlot'>>

function TurnTriggerFallbackView({
  node,
  t,
  sessionId,
  disclosure,
  useSessions: useSlotSessions,
}: {
  readonly node: TurnTriggerNodeViewProps['node']
  readonly t: TurnTriggerNodeViewProps['t']
  readonly sessionId?: TurnTriggerNodeViewProps['sessionId'] | undefined
  readonly disclosure: ReturnType<UseDisclosure>
  readonly useSessions?: TurnTriggerNodeViewProps['useSessions'] | undefined
}) {
  const referencedIds = useMemo(() => referencedSessionIdsForNode(node.data), [node.data])
  const sessions = useNarrowSessions(useSlotSessions, referencedIds, sessionId)
  const fallbackModel = useMemo(
    () => buildEventNoticeModel({ role: 'turn-trigger', node: node.data, t, currentSessionId: sessionId, sessions }),
    [node.data, t, sessionId, sessions],
  )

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
}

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

  if (renderFactorySlot !== undefined) {
    return renderFactorySlot('conversation.chat.event-notice.host', {
      role: 'turn-trigger',
      node: node.data,
      disclosure,
    })
  }

  return (
    <TurnTriggerFallbackView
      node={node}
      t={t}
      sessionId={sessionId}
      disclosure={disclosure}
      useSessions={useSlotSessions}
    />
  )
})
