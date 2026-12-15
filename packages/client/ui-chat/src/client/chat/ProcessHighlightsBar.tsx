import { memo, useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore, type MouseEvent, type ReactNode } from 'react'
import {
  HoverCard, IconAgentsOutlineRegular, IconBranchOutlineRegular, IconChecklistOutlineRegular,
  IconEditOutlineRegular, IconRefreshOutlineRegular, IconSparkleRegular, Tooltip,
} from '@deepseek-ai/dsh-client-ui-primitives/client'
import type { ToolCallBlock } from '@deepseek-ai/dsh-client-ui-conversation/client'
import type { SessionId } from '@deepseek-ai/dsh-session/types'
import type {
  ChatToolHighlights, ProcessHighlight, ProcessHighlightIcon,
} from '../contract/process-highlights.ts'
import type { OpenFileOptions } from '../contract/slots.ts'
import { extractToolHighlights } from '../conversation-nodes/process-highlights.ts'
import css from './ProcessHighlightsBar.module.css'

const EMPTY_HIGHLIGHTS: readonly ProcessHighlight[] = []
const FLASH_DURATION_MS = 1400

function cssEscape(value: string): string {
  if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') return CSS.escape(value)
  return value.replace(/(["\\[\]#.:])/gu, '\\$1')
}

function flashTarget(element: HTMLElement): void {
  element.setAttribute('data-highlight-flash', 'true')
  setTimeout(() => {
    element.removeAttribute('data-highlight-flash')
  }, FLASH_DURATION_MS)
}

function revealCallInDom(anchor: HTMLElement | null, callId: string): void {
  const root = anchor?.closest('[data-slot="conversation.chat.flow"]') ?? document
  const selector = `[data-chat-call-id="${cssEscape(callId)}"]`
  const attempt = (remaining: number): void => {
    const target = root.querySelector<HTMLElement>(selector)
    if (target !== null) {
      const group = target.closest<HTMLElement>('[data-step-process]')
      const groupToggle = group?.querySelector<HTMLButtonElement>('[data-process-activity][aria-expanded="false"]')
      if (groupToggle !== null && groupToggle !== undefined) {
        groupToggle.click()
      }
      const program = target.closest<HTMLElement>('[data-program-call]')
      const programToggle = program?.querySelector<HTMLElement>('[data-disclosure-row][aria-expanded="false"]')
      if (programToggle !== null && programToggle !== undefined) {
        programToggle.click()
      }
      target.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
      flashTarget(target)
      return
    }
    if (remaining <= 0) return
    const closedGroups = root.querySelectorAll<HTMLButtonElement>('[data-step-process] [data-process-activity][aria-expanded="false"]')
    for (const button of closedGroups) button.click()
    const closedPrograms = root.querySelectorAll<HTMLElement>('[data-program-call] [data-disclosure-row][aria-expanded="false"]')
    for (const button of closedPrograms) button.click()
    if (typeof requestAnimationFrame === 'function') {
      requestAnimationFrame(() => { attempt(remaining - 1) })
    }
  }
  if (typeof requestAnimationFrame === 'function') {
    requestAnimationFrame(() => {
      requestAnimationFrame(() => { attempt(2) })
    })
  } else {
    attempt(0)
  }
}

function renderIcon(icon: ProcessHighlightIcon | undefined, tone: ProcessHighlight['tone']): ReactNode {
  if (tone === 'error' || icon === 'error') {
    return <span className={css.errorDot} aria-hidden="true" />
  }
  switch (icon) {
    case 'edit':
      return <span className={css.icon} aria-hidden="true"><IconEditOutlineRegular size={12} /></span>
    case 'github':
      return <span className={css.icon} aria-hidden="true"><IconBranchOutlineRegular size={12} /></span>
    case 'board':
      return <span className={css.icon} aria-hidden="true"><IconChecklistOutlineRegular size={12} /></span>
    case 'sync':
      return <span className={css.icon} aria-hidden="true"><IconRefreshOutlineRegular size={12} /></span>
    case 'agent':
      return <span className={css.icon} aria-hidden="true"><IconAgentsOutlineRegular size={12} /></span>
    case 'tool':
      return <span className={css.icon} aria-hidden="true"><IconSparkleRegular size={12} /></span>
    default:
      return null
  }
}

/** Subscribe to extractor registry updates and extract highlights for one collapsed bar. */
export function useProcessHighlights(
  toolHighlights: ChatToolHighlights | undefined,
  blocks: readonly ToolCallBlock[] | undefined,
  active: boolean,
  locale: 'zh' | 'en',
  cwd?: string,
): readonly ProcessHighlight[] {
  const subscribe = useCallback(
    (listener: () => void) => (toolHighlights === undefined ? () => {} : toolHighlights.revision.subscribe(listener)),
    [toolHighlights],
  )
  const getSnapshot = useCallback(
    () => (toolHighlights === undefined ? 0 : toolHighlights.revision.getSnapshot()),
    [toolHighlights],
  )
  const revision = useSyncExternalStore(subscribe, getSnapshot, getSnapshot)
  return useMemo(() => {
    if (!active || blocks === undefined || blocks.length === 0) return EMPTY_HIGHLIGHTS
    return toolHighlights !== undefined
      ? toolHighlights.extract(blocks, { locale, cwd })
      : extractToolHighlights(blocks, { locale, cwd })
  }, [active, blocks, cwd, locale, revision, toolHighlights])
}

export interface ProcessHighlightsBarProps {
  readonly highlights: readonly ProcessHighlight[]
  readonly maxVisible: number
  readonly variant: 'turn' | 'group'
  readonly sessionId?: SessionId | undefined
  readonly openFile: (path: string, options?: OpenFileOptions) => void
  readonly onExpand: () => void
}

function responsiveLimit(width: number | null, maxVisible: number): number {
  if (width === null || width <= 0) return maxVisible
  if (width <= 440) return Math.min(maxVisible, 1)
  if (width <= 580) return Math.min(maxVisible, 2)
  return maxVisible
}

/** Compact high-signal chip strip rendered beside collapsed Turn or Process group headers. */
export const ProcessHighlightsBar = memo(function ProcessHighlightsBar({
  highlights, maxVisible, variant, sessionId, openFile, onExpand,
}: ProcessHighlightsBarProps) {
  const stripRef = useRef<HTMLDivElement>(null)
  const [effectiveMax, setEffectiveMax] = useState(maxVisible)

  useEffect(() => {
    setEffectiveMax(maxVisible)
    const host = stripRef.current?.parentElement
    if (host === null || host === undefined || typeof ResizeObserver === 'undefined') return
    const update = (width: number): void => {
      const next = responsiveLimit(width, maxVisible)
      setEffectiveMax(prev => (prev === next ? prev : next))
    }
    update(host.getBoundingClientRect().width)
    const observer = new ResizeObserver((entries) => {
      const entry = entries[0]
      if (entry !== undefined) update(entry.contentRect.width)
    })
    observer.observe(host)
    return () => { observer.disconnect() }
  }, [maxVisible])

  const revealCall = useCallback((callId: string) => {
    onExpand()
    revealCallInDom(stripRef.current, callId)
  }, [onExpand])

  const activate = useCallback((event: MouseEvent<HTMLButtonElement>, item: ProcessHighlight) => {
    event.stopPropagation()
    if (item.onActivate !== undefined) {
      item.onActivate({ sessionId, openFile, revealCall })
      return
    }
    if (item.filePath !== undefined && item.filePath !== '') {
      openFile(item.filePath)
      return
    }
    revealCall(item.callId)
  }, [openFile, revealCall, sessionId])

  if (highlights.length === 0) return null

  const visible = highlights.slice(0, effectiveMax)
  const overflow = highlights.slice(effectiveMax)

  return (
    <div
      ref={stripRef}
      className={`${css.strip} ${variant === 'turn' ? css.turnStrip : css.groupStrip}`}
      data-process-highlights={variant}
    >
      {variant === 'group' && <span className={css.sep} aria-hidden="true" />}
      {visible.map((item) => {
        const button = (
          <button
            key={item.id}
            type="button"
            className={css.chip}
            data-process-highlight={item.dedupeKey}
            data-highlight-tone={item.tone}
            onClick={(event) => { activate(event, item) }}
          >
            {renderIcon(item.icon, item.tone)}
            <span className={css.label}>{item.label}</span>
          </button>
        )
        return item.detail !== undefined && item.detail !== ''
          ? <Tooltip key={item.id} label={item.detail} side="top" delayMs={350} portal>{button}</Tooltip>
          : button
      })}
      {overflow.length > 0 && (
        <HoverCard
          openDelayMs={180}
          side="end"
          surface="theme"
          anchor={(
            <button
              type="button"
              className={`${css.chip} ${css.overflow}`}
              data-process-highlights-overflow={overflow.length}
              onClick={(event) => {
                event.stopPropagation()
                onExpand()
              }}
            >
              {`+${overflow.length}`}
            </button>
          )}
          content={(
            <div className={css.popoverList}>
              {overflow.map(item => (
                <button
                  key={item.id}
                  type="button"
                  className={css.popoverItem}
                  data-highlight-tone={item.tone}
                  onClick={(event) => { activate(event, item) }}
                >
                  {renderIcon(item.icon, item.tone)}
                  <span className={css.label}>{item.label}</span>
                </button>
              ))}
            </div>
          )}
        />
      )}
    </div>
  )
})
