import type { ConversationSlotProps } from '../contract/slots.ts'
import { ConversationWidthControls } from './ConversationWidthControls.tsx'
import css from './ConversationRoot.module.css'

const CONTENT_SLOTS = { widthControls: ConversationWidthControls }

/**
 * Render the existing main Conversation frame around the extracted content.
 * @param props - the original `main.conversation` Slot props.
 * @returns the unchanged root, Header, content, and width-control subtree.
 */
export function ConversationMainPanel(props: ConversationSlotProps) {
  const { sessionId, useSession, useSessions, useConversation, renderSlot, renderFactorySlot, openWorkspace } = props
  const hasActiveTargets = useConversation(c => c.activeTargets.size > 0)
  const openState = useSession(s => s.openState)
  const sessionPhase = useSession(s =>
    (!s.blank && !s.awaitingFirstTurn) || s.running ? 'active' : s.promptAttempted ? 'engaging' : 'blank')
  const shellPhase = sessionPhase === undefined || hasActiveTargets === undefined
    ? 'blank'
    : hasActiveTargets ? 'active' : sessionPhase
  const summaryBlank = useSessions(s => sessionId === undefined ? undefined : s.byId[sessionId]?.blank)

  // Hide the composer while replay could still switch between hero and docked layouts. A summary that
  // already establishes a blank Session can show the hero even before opening or after an open
  // failure.
  const settling = sessionId !== undefined && shellPhase === 'blank' && openState === 'loading' && summaryBlank !== true
  const hero = sessionId === undefined
    || (shellPhase === 'blank' && (openState === 'open' || summaryBlank === true))
  const phase = settling ? 'settling' : hero ? 'hero' : 'active'

  return (
    <div className={css.root} data-phase={phase}>
      {renderSlot('conversation.header', {})}
      {renderFactorySlot('conversation.content', {
        variant: 'main',
        phase,
        hero,
        onWorkspaceSelected: openWorkspace,
      }, {
        slots: CONTENT_SLOTS,
      })}
    </div>
  )
}
