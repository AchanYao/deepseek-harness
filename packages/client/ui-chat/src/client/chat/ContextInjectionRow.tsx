/** Logged non-user context presentation unified onto the shared Scheme-1 `EventNoticeView` chrome. */
import { useMemo } from 'react'
import type { SessionListState } from '@deepseek-ai/dsh-api-session-controller/client'
import type { SessionId } from '@deepseek-ai/dsh-session/types'
import type { EventNoticeDisclosure, EventNoticeNavigationInjected } from '../contract/event-notice.ts'
import type { ChatViewSlotProps } from '../contract/slots.ts'
import type { ContextMessageNode } from '../contract/snapshot.ts'
import { EventNoticeView } from './EventNoticeView.tsx'
import { buildEventNoticeModel } from './event-notice-parser.ts'

/** Props for the logged non-user message presentation. */
export interface ContextInjectionRowProps {
  content: ContextMessageNode['content']
  source: ContextMessageNode['source']
  /** Role and producer name projected from the durable source. */
  producer: ContextMessageNode['producer']
  /** Producer-declared information form; null renders the opaque body. */
  form: ContextMessageNode['form']
  /** Optional event timestamp (epoch ms). */
  time?: number | undefined
  /** Optional Turn-resettable disclosure handle from the owning Chat seat. */
  disclosure?: EventNoticeDisclosure | undefined
  /** Optional current Session identity for subagent/session lookup. */
  currentSessionId?: SessionId | undefined
  /** Optional live Session list state for resolving sender titles and subagent modes. */
  sessions?: SessionListState | undefined
  /** Optional host navigation callbacks for session/sidebar links. */
  navigation?: Partial<EventNoticeNavigationInjected> | undefined
  /** The owning view's locale seat, passed down as a plain prop. */
  t: ChatViewSlotProps['t']
}

/**
 * Render logged context with the unified Scheme-1 lightweight event-notice bar,
 * desktop HoverCard preview, bounded reading/raw disclosure, and form-specific body.
 * @param props - Durable content, projected producer role/name and form, and locale seat.
 * @returns A collapsed context event-notice bar with a bounded, form-specific reading/raw body.
 */
export function ContextInjectionRow({
  content,
  source,
  producer,
  form,
  time = 0,
  disclosure,
  currentSessionId,
  sessions,
  navigation,
  t,
}: ContextInjectionRowProps) {
  const node = useMemo<ContextMessageNode>(() => ({
    kind: 'context',
    seq: 0,
    time,
    content,
    source,
    producer,
    form,
  }), [content, source, producer, form, time])

  const model = useMemo(
    () => buildEventNoticeModel({ role: 'context', node, t, currentSessionId, sessions }),
    [node, t, currentSessionId, sessions],
  )

  return (
    <EventNoticeView
      role="context"
      node={node}
      model={model}
      disclosure={disclosure}
      currentSessionId={currentSessionId}
      sessions={sessions}
      navigation={navigation}
      t={t}
    />
  )
}
