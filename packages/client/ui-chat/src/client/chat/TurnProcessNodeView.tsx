import { memo, useCallback } from 'react'
import { IconChevronDownOutlineRegular } from '@deepseek-ai/dsh-client-ui-primitives/client'
import type { ChatToolHighlights } from '../contract/process-highlights.ts'
import type { ChatNodeViewProps } from '../contract/slots.ts'
import { turnProcessAlwaysOpen } from '../contract/turn-process.ts'
import { formatRunDuration } from './message-chrome.ts'
import { ProcessHighlightsBar, useProcessHighlights } from './ProcessHighlightsBar.tsx'
import a11yCss from './accessibility.module.css'
import css from './TurnProcessNodeView.module.css'

/** Optional highlight registry injected by Chat's node renderer registration. */
export interface TurnProcessInjected {
  readonly toolHighlights?: ChatToolHighlights | undefined
}

/** Settled Turn duration and process disclosure above its content. */
export const TurnProcessNodeView = memo(function TurnProcessNodeView({
  node, turnProcess, openFile, cwd, sessionId, t, toolHighlights,
}: ChatNodeViewProps<'turn-process'> & Partial<TurnProcessInjected>) {
  if (turnProcess === undefined) throw new Error('turn-process node requires Turn process owner state')
  const open = !turnProcess.foldable || turnProcess.open
  const turn = node.location.kind === 'turn' || node.location.kind === 'step'
    ? node.location.turn
    : undefined
  const canCollapse = turn?.status === 'closed'
    && turnProcess.foldable && turnProcess.hasContent && !turnProcessAlwaysOpen(node)
  const reason = turn?.end?.data.reason.kind
  const locale: 'zh' | 'en' = t('message.turnProcess.worked') === '已完成' ? 'zh' : 'en'
  const highlights = useProcessHighlights(
    toolHighlights,
    turnProcess.toolBlocks,
    !open && canCollapse,
    t,
    locale,
    cwd,
    turnProcess.processNodes,
    reason,
  )
  const expandTurn = useCallback(() => {
    turnProcess.setOpen(true)
  }, [turnProcess])
  if (turn?.status !== 'closed') return null
  const stopped = reason === 'aborted' || reason === 'interrupted'
  const elapsedMs = turn.start === undefined || turn.end === undefined ? undefined
    : Math.max(1000, turn.end.time - turn.start.time)
  const duration = elapsedMs === undefined || stopped || reason === 'error' ? undefined
    : formatRunDuration(elapsedMs, t)
  // Other end reasons retain elapsed time; only stops and failure replace it.
  const label = stopped ? t('message.stopped')
    : reason === 'error' ? t('message.turnProcess.failed')
      : duration === undefined ? t('message.turnProcess.worked')
        : t('message.turnProcess.took')
  const announcement = stopped ? t('message.stopped')
    : reason === 'error' ? t('message.turnProcess.failed')
      : t('message.turnProcess.worked')
  const showHighlights = !open && canCollapse && highlights.length > 0
  return (
    <>
      <span className={a11yCss.visuallyHidden} role="status" aria-live="polite" aria-atomic="true">{announcement}</span>
      <div className={css.bar}>
        <button
          type="button"
          className={showHighlights ? `${css.root} ${css.rootCompact}` : css.root}
          data-open={open || undefined}
          data-turn-process={node.data.turn}
          data-turn-process-messages={node.data.messageCount}
          data-turn-process-tool-calls={node.data.toolCallCount}
          data-turn-process-subagents={node.data.subagentCount}
          disabled={!canCollapse}
          aria-expanded={turnProcess.hasContent ? open : undefined}
          onClick={(event) => {
            event.currentTarget.focus()
            turnProcess.setOpen(!open)
          }}
        >
          <span className={css.label}>
            {label}
            {duration?.map((part, index) => (
              <span key={index} className={part.numeric ? css.durationNumber : undefined}>{part.text}</span>
            ))}
          </span>
          {canCollapse && <IconChevronDownOutlineRegular className={css.chevron} />}
        </button>
        {showHighlights && (
          <ProcessHighlightsBar
            highlights={highlights}
            blocks={turnProcess.toolBlocks}
            maxVisible={3}
            variant="turn"
            sessionId={sessionId}
            openFile={openFile}
            onExpand={expandTurn}
          />
        )}
      </div>
    </>
  )
})
