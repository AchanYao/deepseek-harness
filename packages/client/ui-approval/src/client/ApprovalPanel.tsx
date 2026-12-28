/** Composer adapter for one pending tool-approval waterfall. */
import type { ApprovalComposerProps } from './contract/slots.ts'

/**
 * Render the shared card using the tool approval's one-shot decision policy.
 * @param props Selector-matched request and standard Slot props.
 * @returns The approval composer takeover.
 */
export function ApprovalPanel(props: ApprovalComposerProps) {
  const approval = props.matched
  const reason = approval.displayReason === undefined ? approval.reason : props.resolveReason(approval.displayReason)
  const description = approval.displayDetail === undefined ? undefined : props.resolveReason(approval.displayDetail)
  const allowSessionLabel = approval.allowSessionLabel === undefined
    ? undefined
    : props.resolveReason(approval.allowSessionLabel)
  const allowSession = approval.allowSession
    ? {
      ...(allowSessionLabel === undefined ? {} : { label: allowSessionLabel }),
      onAllow: () => approval.answer('allowed-session'),
    }
    : undefined
  return props.renderFactorySlot('conversation.approval.card', {
    requestKey: approval.key,
    title: reason ?? props.t('escalation', { toolName: approval.toolName }),
    ...(description === undefined ? {} : { description }),
    ...(approval.callId === undefined ? {} : { callId: approval.callId }),
    canAnswer: () => approval.answerable,
    onAllow: () => approval.answer('allowed-once'),
    onReject: () => approval.answer('rejected'),
    ...(allowSession === undefined ? {} : { allowSession }),
  })
}
