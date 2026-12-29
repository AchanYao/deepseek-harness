import { memo, useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore, type MouseEvent, type ReactNode } from 'react'
import {
  HoverCard, IconAgentsOutlineRegular, IconAlarmClockOutlineRegular, IconArchiveOutlineRegular,
  IconBranchOutlineRegular, IconChecklistOutlineRegular, IconClockOutlineRegular, IconDatabaseOutlineRegular,
  IconEditOutlineRegular, IconPaperPlaneOutlineRegular, IconRefreshOutlineRegular, IconShieldOutlineRegular,
  IconSparkleRegular, IconTerminalOutlineRegular, IconWarningOutlineRegular, Tooltip,
} from '@deepseek-ai/dsh-client-ui-primitives/client'
import type { ToolCallBlock } from '@deepseek-ai/dsh-client-ui-conversation/client'
import type { SessionId } from '@deepseek-ai/dsh-session/types'
import type {
  ChatToolHighlights, ProcessHighlight, ProcessHighlightIcon, ProcessHighlightNode,
} from '../contract/process-highlights.ts'
import type { ChatFlowSlotProps, OpenFileOptions } from '../contract/slots.ts'
import { extractProcessHighlights } from '../conversation-nodes/process-highlights.ts'
import { MAX_TOOL_CALL_TREE_DEPTH } from '../model/tool-call-tree.ts'
import css from './ProcessHighlightsBar.module.css'

const EMPTY_HIGHLIGHTS: readonly ProcessHighlight[] = []
const FLASH_DURATION_MS = 1400
const MAX_REVEAL_RETRIES = 8

function cssEscape(value: string): string {
  if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') return CSS.escape(value)
  return value.replace(/(["\\[\]#.:])/gu, '\\$1')
}

function nextFrame(callback: () => void): void {
  if (typeof requestAnimationFrame === 'function') {
    requestAnimationFrame(callback)
  } else {
    callback()
  }
}

function flashTarget(element: HTMLElement): void {
  element.setAttribute('data-highlight-flash', 'true')
  setTimeout(() => {
    element.removeAttribute('data-highlight-flash')
  }, FLASH_DURATION_MS)
}

function findCallPath(
  blocks: readonly ToolCallBlock[] | undefined,
  targetCallId: string,
): readonly string[] | null {
  if (blocks === undefined || blocks.length === 0 || targetCallId === '') return null
  const seen = new Set<string>()
  const walk = (block: ToolCallBlock, depth: number): string[] | null => {
    if (depth > MAX_TOOL_CALL_TREE_DEPTH || seen.has(block.callId)) return null
    seen.add(block.callId)
    if (block.callId === targetCallId) return [block.callId]
    for (const child of block.subCalls) {
      const tail = walk(child, depth + 1)
      if (tail !== null) return [block.callId, ...tail]
    }
    return null
  }
  for (const block of blocks) {
    const path = walk(block, 0)
    if (path !== null) return path
  }
  return null
}

function findScopedCall(
  flowRoot: ParentNode,
  groupScope: HTMLElement | null,
  turnAttr: string | null,
  callId: string,
): HTMLElement | null {
  const escapedId = cssEscape(callId)
  if (groupScope !== null) {
    return groupScope.querySelector<HTMLElement>(`[data-chat-call-id="${escapedId}"]`)
  }
  if (turnAttr !== null && turnAttr !== '') {
    const inTurn = flowRoot.querySelector<HTMLElement>(
      `[data-chat-turn="${cssEscape(turnAttr)}"] [data-chat-call-id="${escapedId}"]`,
    )
    if (inTurn !== null) return inTurn
  }
  return flowRoot.querySelector<HTMLElement>(`[data-chat-call-id="${escapedId}"]`)
}

function expandOwnGroup(element: HTMLElement): boolean {
  const group = element.closest<HTMLElement>('[data-step-process]')
  if (group === null || group.hasAttribute('data-group-expanded-mode')) return false
  const toggle = group.querySelector<HTMLButtonElement>('[data-process-activity]')
  if (toggle?.getAttribute('aria-expanded') === 'false') {
    toggle.click()
    return true
  }
  return false
}

function ownProgramOf(callEl: HTMLElement): HTMLElement | null {
  const program = callEl.querySelector<HTMLElement>('[data-program-call]')
  return program !== null && program.closest('[data-chat-call-id]') === callEl ? program : null
}

function expandOwnProgram(program: HTMLElement): boolean {
  const toggle = program.querySelector<HTMLElement>('[data-disclosure-row]')
  if (toggle?.getAttribute('aria-expanded') === 'false') {
    toggle.click()
    return true
  }
  return false
}

function ownOmissionButton(callEl: HTMLElement): HTMLElement | null {
  for (const button of callEl.querySelectorAll<HTMLElement>('[data-subcalls-omitted]')) {
    if (button.closest('[data-chat-call-id]') === callEl) return button
  }
  return null
}

function finishReveal(target: HTMLElement, waitForLayout: boolean): void {
  const focusAndFlash = (): void => {
    target.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
    flashTarget(target)
  }
  if (waitForLayout) {
    nextFrame(focusAndFlash)
  } else {
    focusAndFlash()
  }
}

function revealCallInDom(
  anchor: HTMLElement | null,
  callId: string,
  blocks?: readonly ToolCallBlock[],
): void {
  const flowRoot = anchor?.closest<HTMLElement>('[data-slot="conversation.chat.flow"]') ?? document
  const groupScope = anchor?.closest<HTMLElement>('[data-step-process]') ?? null
  const turnAttr = anchor?.closest<HTMLElement>('[data-chat-turn]')?.getAttribute('data-chat-turn') ?? null
  const path = findCallPath(blocks, callId)

  const revealMountedAncestors = (): void => {
    const target = findScopedCall(flowRoot, groupScope, turnAttr, callId)
    if (target === null) return
    let expanded = expandOwnGroup(target)
    let ancestor = target.parentElement?.closest<HTMLElement>('[data-program-call]') ?? null
    while (ancestor !== null) {
      if (expandOwnProgram(ancestor)) expanded = true
      ancestor = ancestor.parentElement?.closest<HTMLElement>('[data-program-call]') ?? null
    }
    finishReveal(target, expanded)
  }

  const walkPath = (
    chain: readonly string[],
    stepIndex: number,
    parentEl: HTMLElement | null,
    retriesLeft: number,
    layoutDirty: boolean,
  ): void => {
    const currentId = chain[stepIndex]
    if (currentId === undefined) return
    const currentEl = stepIndex === 0 || parentEl === null
      ? findScopedCall(flowRoot, groupScope, turnAttr, currentId)
      : parentEl.querySelector<HTMLElement>(`[data-chat-call-id="${cssEscape(currentId)}"]`)

    if (currentEl === null) {
      if (retriesLeft <= 0) return
      if (parentEl !== null) {
        const omitButton = ownOmissionButton(parentEl)
        if (omitButton !== null) omitButton.click()
      }
      nextFrame(() => { walkPath(chain, stepIndex, parentEl, retriesLeft - 1, true) })
      return
    }

    const openedGroup = stepIndex === 0 && expandOwnGroup(currentEl)
    const dirty = layoutDirty || openedGroup

    if (stepIndex === chain.length - 1) {
      finishReveal(currentEl, dirty)
      return
    }

    const ownProgram = ownProgramOf(currentEl)
    const openedProgram = ownProgram !== null && expandOwnProgram(ownProgram)
    if (openedGroup || openedProgram) {
      nextFrame(() => { walkPath(chain, stepIndex + 1, currentEl, MAX_REVEAL_RETRIES, true) })
    } else {
      walkPath(chain, stepIndex + 1, currentEl, MAX_REVEAL_RETRIES, dirty)
    }
  }

  nextFrame(() => {
    nextFrame(() => {
      if (path !== null) {
        walkPath(path, 0, null, MAX_REVEAL_RETRIES, false)
      } else {
        revealMountedAncestors()
      }
    })
  })
}

function findScopedNode(
  flowRoot: ParentNode,
  groupScope: HTMLElement | null,
  turnAttr: string | null,
  nodeKey: string,
): HTMLElement | null {
  const escapedKey = cssEscape(nodeKey)
  if (groupScope !== null) {
    return groupScope.querySelector<HTMLElement>(`[data-chat-node-key="${escapedKey}"]`)
  }
  if (turnAttr !== null && turnAttr !== '') {
    const inTurn = flowRoot.querySelector<HTMLElement>(
      `[data-chat-turn="${cssEscape(turnAttr)}"][data-chat-node-key="${escapedKey}"], [data-chat-turn="${cssEscape(turnAttr)}"] [data-chat-node-key="${escapedKey}"]`,
    )
    if (inTurn !== null) return inTurn
  }
  return flowRoot.querySelector<HTMLElement>(`[data-chat-node-key="${escapedKey}"]`)
}

function revealNodeInDom(anchor: HTMLElement | null, nodeKey: string): void {
  if (nodeKey === '') return
  const flowRoot = anchor?.closest<HTMLElement>('[data-slot="conversation.chat.flow"]') ?? document
  const groupScope = anchor?.closest<HTMLElement>('[data-step-process]') ?? null
  const turnAttr = anchor?.closest<HTMLElement>('[data-chat-turn]')?.getAttribute('data-chat-turn') ?? null
  const locate = (retriesLeft: number): void => {
    const target = findScopedNode(flowRoot, groupScope, turnAttr, nodeKey)
    if (target === null) {
      if (retriesLeft > 0) nextFrame(() => { locate(retriesLeft - 1) })
      return
    }
    const openedGroup = expandOwnGroup(target)
    finishReveal(target, openedGroup)
  }
  nextFrame(() => {
    nextFrame(() => {
      locate(MAX_REVEAL_RETRIES)
    })
  })
}

function renderIcon(icon: ProcessHighlightIcon | undefined, tone: ProcessHighlight['tone']): ReactNode {
  if (icon === 'error' || (tone === 'error' && icon === undefined)) {
    return <span className={css.errorDot} aria-hidden="true" />
  }
  switch (icon) {
    case 'shield':
      return <span className={css.icon} aria-hidden="true"><IconShieldOutlineRegular size={12} /></span>
    case 'warning':
      return <span className={css.icon} aria-hidden="true"><IconWarningOutlineRegular size={12} /></span>
    case 'edit':
      return <span className={css.icon} aria-hidden="true"><IconEditOutlineRegular size={12} /></span>
    case 'github':
      return <span className={css.icon} aria-hidden="true"><IconBranchOutlineRegular size={12} /></span>
    case 'board':
      return <span className={css.icon} aria-hidden="true"><IconChecklistOutlineRegular size={12} /></span>
    case 'sync':
    case 'retry':
      return <span className={css.icon} aria-hidden="true"><IconRefreshOutlineRegular size={12} /></span>
    case 'agent':
      return <span className={css.icon} aria-hidden="true"><IconAgentsOutlineRegular size={12} /></span>
    case 'message':
      return <span className={css.icon} aria-hidden="true"><IconPaperPlaneOutlineRegular size={12} /></span>
    case 'terminal':
      return <span className={css.icon} aria-hidden="true"><IconTerminalOutlineRegular size={12} /></span>
    case 'schedule':
      return <span className={css.icon} aria-hidden="true"><IconClockOutlineRegular size={12} /></span>
    case 'memory':
      return <span className={css.icon} aria-hidden="true"><IconDatabaseOutlineRegular size={12} /></span>
    case 'bell':
      return <span className={css.icon} aria-hidden="true"><IconAlarmClockOutlineRegular size={12} /></span>
    case 'compaction':
      return <span className={css.icon} aria-hidden="true"><IconArchiveOutlineRegular size={12} /></span>
    case 'tool':
      return <span className={css.icon} aria-hidden="true"><IconSparkleRegular size={12} /></span>
    default:
      return tone === 'warning' ? <span className={css.warningDot} aria-hidden="true" /> : null
  }
}

/** Subscribe to extractor registry updates and extract highlights for one collapsed bar. */
export function useProcessHighlights(
  toolHighlights: ChatToolHighlights | undefined,
  blocks: readonly ToolCallBlock[] | undefined,
  active: boolean,
  t: ChatFlowSlotProps['t'],
  locale: 'zh' | 'en',
  cwd?: string,
  nodes?: readonly ProcessHighlightNode[],
  turnEndReason?: string,
  turnBlocks?: readonly ToolCallBlock[],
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
    const hasBlocks = blocks !== undefined && blocks.length > 0
    const hasNodes = nodes !== undefined && nodes.length > 0
    if (!active || (!hasBlocks && !hasNodes && turnEndReason !== 'blocked')) return EMPTY_HIGHLIGHTS
    const source = { blocks, nodes, turnEndReason }
    const options = { locale, cwd, turnBlocks }
    if (toolHighlights !== undefined) {
      if (typeof toolHighlights.extractProcess === 'function') {
        return toolHighlights.extractProcess(source, options)
      }
      return hasBlocks ? toolHighlights.extract(blocks, options) : EMPTY_HIGHLIGHTS
    }
    return extractProcessHighlights(source, { ...options, t })
  }, [active, blocks, nodes, turnEndReason, cwd, t, locale, revision, toolHighlights, turnBlocks])
}

export interface ProcessHighlightsBarProps {
  readonly highlights: readonly ProcessHighlight[]
  readonly blocks?: readonly ToolCallBlock[] | undefined
  readonly maxVisible: number
  readonly variant: 'turn' | 'group'
  readonly sessionId?: SessionId | undefined
  readonly openFile: (path: string, options?: OpenFileOptions) => void
  readonly onExpand: () => void
}

type WidthBucket = 0 | 1 | 2

interface WidthSubscription {
  bucket: WidthBucket
  measured: boolean
  rafId: number | undefined
  readonly listeners: Set<(bucket: WidthBucket) => void>
}

let sharedResizeObserver: ResizeObserver | undefined
let sharedResizeObserverCtor: typeof ResizeObserver | undefined
const observedWidthTargets = new Map<Element, WidthSubscription>()

function widthBucket(width: number): WidthBucket {
  if (width <= 0 || width > 580) return 0
  if (width <= 440) return 1
  return 2
}

function bucketLimit(bucket: WidthBucket, maxVisible: number): number {
  if (bucket === 1) return Math.min(maxVisible, 1)
  if (bucket === 2) return Math.min(maxVisible, 2)
  return maxVisible
}

function applyObservedWidth(sub: WidthSubscription, width: number): void {
  if (sub.rafId !== undefined && typeof cancelAnimationFrame === 'function') {
    cancelAnimationFrame(sub.rafId)
    sub.rafId = undefined
  }
  const nextBucket = widthBucket(width)
  const changed = !sub.measured || sub.bucket !== nextBucket
  sub.measured = true
  if (!changed) return
  sub.bucket = nextBucket
  for (const listener of sub.listeners) listener(nextBucket)
}

function ensureSharedResizeObserver(): ResizeObserver | undefined {
  if (typeof ResizeObserver === 'undefined') return undefined
  if (sharedResizeObserver !== undefined && sharedResizeObserverCtor === ResizeObserver) {
    return sharedResizeObserver
  }
  if (sharedResizeObserver !== undefined) {
    sharedResizeObserver.disconnect()
  }
  sharedResizeObserverCtor = ResizeObserver
  sharedResizeObserver = new ResizeObserver((entries) => {
    for (const entry of entries) {
      const sub = observedWidthTargets.get(entry.target)
      if (sub !== undefined) applyObservedWidth(sub, entry.contentRect.width)
    }
  })
  for (const target of observedWidthTargets.keys()) {
    sharedResizeObserver.observe(target)
  }
  return sharedResizeObserver
}

function subscribeWidthBucket(
  target: Element,
  listener: (bucket: WidthBucket) => void,
): () => void {
  const observer = ensureSharedResizeObserver()
  if (observer === undefined) return () => {}
  let sub = observedWidthTargets.get(target)
  if (sub === undefined) {
    sub = {
      bucket: 0,
      measured: false,
      rafId: undefined,
      listeners: new Set(),
    }
    observedWidthTargets.set(target, sub)
    observer.observe(target)
    if (typeof requestAnimationFrame === 'function') {
      const currentSub = sub
      currentSub.rafId = requestAnimationFrame(() => {
        currentSub.rafId = undefined
        if (currentSub.measured || !target.isConnected) return
        applyObservedWidth(currentSub, target.getBoundingClientRect().width)
      })
    }
  }
  sub.listeners.add(listener)
  if (sub.measured) listener(sub.bucket)

  return () => {
    const current = observedWidthTargets.get(target)
    if (current === undefined) return
    current.listeners.delete(listener)
    if (current.listeners.size > 0) return
    if (current.rafId !== undefined && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(current.rafId)
      current.rafId = undefined
    }
    observedWidthTargets.delete(target)
    sharedResizeObserver?.unobserve(target)
    if (observedWidthTargets.size === 0 && sharedResizeObserver !== undefined) {
      sharedResizeObserver.disconnect()
      sharedResizeObserver = undefined
      sharedResizeObserverCtor = undefined
    }
  }
}

/** Compact high-signal chip strip rendered beside collapsed Turn or Process group headers. */
export const ProcessHighlightsBar = memo(function ProcessHighlightsBar({
  highlights, blocks, maxVisible, variant, sessionId, openFile, onExpand,
}: ProcessHighlightsBarProps) {
  const stripRef = useRef<HTMLDivElement>(null)
  const [bucket, setBucket] = useState<WidthBucket>(0)
  const hasHighlights = highlights.length > 0

  useEffect(() => {
    if (!hasHighlights) return
    const strip = stripRef.current
    if (strip === null) return
    const target = strip.closest<HTMLElement>('[data-chat-flow]') ?? strip.parentElement
    if (target === null) return
    return subscribeWidthBucket(target, (nextBucket) => {
      setBucket(prev => (prev === nextBucket ? prev : nextBucket))
    })
  }, [hasHighlights])

  const effectiveMax = bucketLimit(bucket, maxVisible)

  const revealCall = useCallback((callId: string) => {
    onExpand()
    revealCallInDom(stripRef.current, callId, blocks)
  }, [blocks, onExpand])

  const revealNode = useCallback((nodeKey: string) => {
    onExpand()
    revealNodeInDom(stripRef.current, nodeKey)
  }, [onExpand])

  const activate = useCallback((event: MouseEvent<HTMLButtonElement>, item: ProcessHighlight) => {
    event.stopPropagation()
    if (item.onActivate !== undefined) {
      item.onActivate({ sessionId, openFile, revealCall, revealNode })
      return
    }
    if (item.filePath !== undefined && item.filePath !== '') {
      openFile(item.filePath)
      return
    }
    if (item.callId !== undefined && item.callId !== '') {
      revealCall(item.callId)
      return
    }
    if (item.nodeKey !== undefined && item.nodeKey !== '') {
      revealNode(item.nodeKey)
      return
    }
    onExpand()
  }, [onExpand, openFile, revealCall, revealNode, sessionId])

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
