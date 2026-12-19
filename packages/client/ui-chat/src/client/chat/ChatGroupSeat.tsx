/** Stable process container; display policy changes visibility, never member parents. */
import { memo, useCallback, useEffect, useId, useRef, useState, useSyncExternalStore, type ComponentProps, type ReactNode } from 'react'
import {
  IconAgentsOutlineRegular, IconApiOutlineRegular, IconBrowseOutlineRegular, IconChevronDownOutlineRegular,
  IconChevronUpOutlineRegular, IconCodeOutlineRegular, IconContextInjectionOutlineRegular, IconEditOutlineRegular,
  IconGlobeOutlineRegular, IconPlanOutlineRegular, IconQuestionOutlineRegular, IconSearchOutlineRegular, IconSparkleRegular,
  IconThinkOutlineRegular, TextShimmer,
} from '@deepseek-ai/dsh-client-ui-primitives/client'
import type { GroupKey, NodeReference, ToolCallBlock } from '@deepseek-ai/dsh-client-ui-conversation/client'
import type { SessionId } from '@deepseek-ai/dsh-session/types'
import type { ChatNode } from '../contract/chat-nodes.ts'
import type { ProcessActivity, RunningProcessActivity } from '../contract/process-groups.ts'
import type { ChatToolHighlights, ProcessHighlightNode } from '../contract/process-highlights.ts'
import type { ChatNodeStore } from '../contract/snapshot.ts'
import type { ChatStoreState } from '../contract/store.ts'
import type { ChatFlowSlotProps, OpenFileOptions } from '../contract/slots.ts'
import { turnProcessOpen } from '../stores.ts'
import { ChatNodeSeat } from './ChatNodeSeat.tsx'
import { hiddenOrCollapsing } from './flow-motion.ts'
import { ProcessHighlightsBar, useProcessHighlights } from './ProcessHighlightsBar.tsx'
import { chatRenderKey } from './render-entry.ts'
import { processTitle, stepRunsGrouped, thinkingTitle } from './step-process.ts'
import { useDisclosure } from './use-disclosure.ts'
import { useProcessScroll } from './use-process-scroll.ts'
import css from './ChatGroupSeat.module.css'

type SeatProps = Omit<ComponentProps<typeof ChatNodeSeat>, 'nodeKey' | 'groupPart'>
type ChatGroupSeatProps = SeatProps & {
  readonly groupKey: GroupKey
  readonly sessionId?: SessionId | undefined
  readonly toolHighlights?: ChatToolHighlights | undefined
  readonly useChatGroup: ChatFlowSlotProps['useChatGroup']
  readonly useGroupHeaderAction: ChatFlowSlotProps['useGroupHeaderAction']
}

const EMPTY_BLOCKS: readonly ToolCallBlock[] = []
const EMPTY_PROCESS_NODES: readonly ProcessHighlightNode[] = []

interface GroupHighlightInputs {
  readonly toolBlocks: readonly ToolCallBlock[]
  readonly processNodes: readonly ProcessHighlightNode[]
}

const EMPTY_GROUP_INPUTS: GroupHighlightInputs = {
  toolBlocks: EMPTY_BLOCKS,
  processNodes: EMPTY_PROCESS_NODES,
}

function sameList<T>(left: readonly T[], right: readonly T[]): boolean {
  if (left === right) return true
  if (left.length !== right.length) return false
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) return false
  }
  return true
}

function isGroupHighlightNode(node: ChatNode): node is ProcessHighlightNode {
  return node.kind === 'context' || node.kind === 'model-retry' || node.kind === 'compaction'
}

function useGroupHighlightInputs(
  members: readonly NodeReference[] | undefined,
  nodeStore: ChatNodeStore,
  active: boolean,
): GroupHighlightInputs {
  const cacheRef = useRef<GroupHighlightInputs>(EMPTY_GROUP_INPUTS)
  const subscribe = useCallback((listener: () => void) => {
    if (!active || members === undefined || members.length === 0) return () => {}
    const unsubscribes: (() => void)[] = []
    const seenKeys = new Set<string>()
    for (const member of members) {
      if (seenKeys.has(member.key)) continue
      seenKeys.add(member.key)
      unsubscribes.push(nodeStore.source(member.key).subscribe(listener))
    }
    return () => {
      for (const unsubscribe of unsubscribes) unsubscribe()
    }
  }, [active, members, nodeStore])

  const getSnapshot = useCallback((): GroupHighlightInputs => {
    if (!active || members === undefined || members.length === 0) {
      if (cacheRef.current !== EMPTY_GROUP_INPUTS) cacheRef.current = EMPTY_GROUP_INPUTS
      return cacheRef.current
    }
    const nextBlocks: ToolCallBlock[] = []
    const nextNodes: ProcessHighlightNode[] = []
    const seenKeys = new Set<string>()
    for (const member of members) {
      if (seenKeys.has(member.key)) continue
      seenKeys.add(member.key)
      const node = nodeStore.get(member.key) as ChatNode | undefined
      if (node === undefined) continue
      if (node.kind === 'tool-call') nextBlocks.push(node.data.root)
      else if (isGroupHighlightNode(node)) nextNodes.push(node)
    }
    if (nextBlocks.length === 0 && nextNodes.length === 0) {
      if (cacheRef.current !== EMPTY_GROUP_INPUTS) cacheRef.current = EMPTY_GROUP_INPUTS
      return cacheRef.current
    }
    const prev = cacheRef.current
    const toolBlocks = sameList(prev.toolBlocks, nextBlocks)
      ? prev.toolBlocks
      : (nextBlocks.length === 0 ? EMPTY_BLOCKS : nextBlocks)
    const processNodes = sameList(prev.processNodes, nextNodes)
      ? prev.processNodes
      : (nextNodes.length === 0 ? EMPTY_PROCESS_NODES : nextNodes)
    if (toolBlocks !== prev.toolBlocks || processNodes !== prev.processNodes) {
      cacheRef.current = { toolBlocks, processNodes }
    }
    return cacheRef.current
  }, [active, members, nodeStore])

  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot)
}
const PROCESS_TITLE_MINIMUM_MS = 150

type ProcessTitleActivity = ProcessActivity | 'thinking'

interface LiveProcessTitle {
  readonly activity: RunningProcessActivity | 'thinking'
  readonly detail: string
  readonly preparing: boolean
  /** Thinking title composed from the counts when this title was desired; empty while a tool is live. */
  readonly thinking: string
}

const PROCESS_ICONS: Record<ProcessTitleActivity, ReactNode> = {
  thinking: <IconThinkOutlineRegular />,
  read: <IconBrowseOutlineRegular size={14} />,
  readImage: <IconBrowseOutlineRegular size={14} />,
  search: <IconSearchOutlineRegular size={14} />,
  edit: <IconEditOutlineRegular size={14} />,
  write: <IconEditOutlineRegular size={14} />,
  commands: <IconApiOutlineRegular />,
  code: <IconCodeOutlineRegular size={14} />,
  webSearch: <IconGlobeOutlineRegular />,
  webFetch: <IconBrowseOutlineRegular size={14} />,
  subagents: <IconAgentsOutlineRegular size={14} />,
  plan: <IconPlanOutlineRegular />,
  questions: <IconQuestionOutlineRegular />,
  tools: <IconSparkleRegular size={14} />,
  context: <IconContextInjectionOutlineRegular size={14} />,
}

function sameLiveProcessTitle(left: LiveProcessTitle, right: LiveProcessTitle): boolean {
  return left.activity === right.activity && left.detail === right.detail && left.preparing === right.preparing
    && left.thinking === right.thinking
}

function useStableLiveProcessTitle(desired: LiveProcessTitle, active: boolean): LiveProcessTitle {
  const [displayed, setDisplayed] = useState(desired)
  const displayedRef = useRef(displayed)
  const desiredRef = useRef(desired)
  const displayedAtRef = useRef(Date.now())
  useEffect(() => {
    desiredRef.current = desired
    if (!active || sameLiveProcessTitle(displayedRef.current, desired)) return
    const remaining = PROCESS_TITLE_MINIMUM_MS - (Date.now() - displayedAtRef.current)
    const commit = (): void => {
      const next = desiredRef.current
      displayedRef.current = next
      displayedAtRef.current = Date.now()
      setDisplayed(next)
    }
    if (remaining <= 0) {
      commit()
      return
    }
    const timer = setTimeout(commit, remaining)
    return () => { clearTimeout(timer) }
  }, [active, desired.activity, desired.detail, desired.preparing, desired.thinking])
  return active ? displayed : desired
}


const GroupMembers = memo(function GroupMembers({ members, ...props }: SeatProps & {
  readonly members: readonly NodeReference[]
}) {
  return members.map(member => <ChatNodeSeat {...props} key={chatRenderKey(member)} nodeKey={member.key}
    {...member.groupPart === undefined ? {} : { groupPart: member.groupPart }} />)
})

const ProcessGroupHeader = memo(function ProcessGroupHeader({
  groupKey, members, nodeStore, turnBlocks, toolHighlights, sessionId, cwd, openFile,
  useChatGroup, usePresentation, t, open, bodyId, toggle, expand,
}: {
  readonly groupKey: GroupKey
  readonly members: readonly NodeReference[] | undefined
  readonly nodeStore: ChatNodeStore
  readonly turnBlocks: readonly ToolCallBlock[] | undefined
  readonly toolHighlights?: ChatToolHighlights | undefined
  readonly sessionId?: SessionId | undefined
  readonly cwd?: string | undefined
  readonly openFile: (path: string, options?: OpenFileOptions) => void
  readonly useChatGroup: ChatFlowSlotProps['useChatGroup']
  readonly usePresentation: ChatFlowSlotProps['usePresentation']
  readonly t: ChatFlowSlotProps['t']
  readonly open: boolean
  readonly bodyId: string
  readonly toggle: () => void
  readonly expand: () => void
}) {
  const data = useChatGroup(groupKey, group => group?.data)
  const detailed = usePresentation(policy => data?.closed === false && policy.liveProcessDetail)
  const live = useStableLiveProcessTitle({
    activity: data?.summary.running ?? 'thinking',
    detail: data?.summary.runningDetail ?? '',
    preparing: data?.summary.preparing === true,
    thinking: data === undefined || data.closed || data.summary.running !== undefined ? '' : thinkingTitle(data.summary, t),
  }, data !== undefined && !data.closed)
  const { toolBlocks, processNodes } = useGroupHighlightInputs(members, nodeStore, !open && data !== undefined)
  const locale: 'zh' | 'en' = t('message.turnProcess.worked') === '已完成' ? 'zh' : 'en'
  const highlights = useProcessHighlights(
    toolHighlights, toolBlocks, !open && data !== undefined, t, locale, cwd, processNodes, undefined, turnBlocks,
  )
  if (data === undefined) return null
  const label = data.closed ? processTitle(data.summary, t)
    : live.preparing ? t(`message.stepProcess.prepare.${live.activity === 'thinking' ? 'tools' : live.activity}`)
      : live.activity === 'thinking' ? live.thinking : t(`message.stepProcess.${live.activity}`)
  const detail = detailed && !data.closed ? live.detail : ''
  const title = detail === '' ? label : `${label}${t('message.turnProcess.separator')}${detail}`
  const activity = data.closed ? data.summary.counts[0]?.kind ?? 'thinking' : live.activity
  return (
    <div className={css.headerRow}>
      <button type="button" className={css.title} aria-expanded={open} aria-controls={bodyId}
        data-process-activity={activity} onClick={(event) => { event.currentTarget.focus(); toggle() }}>
        <span className={css.leading} aria-hidden="true">
          <span className={css.activityIcon} data-step-process-icon>{PROCESS_ICONS[activity]}</span>
          <span className={css.chevron} data-step-process-chevron>
            {open ? <IconChevronUpOutlineRegular /> : <IconChevronDownOutlineRegular />}
          </span>
        </span>
        <TextShimmer active={!data.closed}>
          <TextShimmer className={css.label}>{title}</TextShimmer>
        </TextShimmer>
      </button>
      {!open && highlights.length > 0 && (
        <ProcessHighlightsBar
          highlights={highlights}
          blocks={toolBlocks}
          maxVisible={2}
          variant="group"
          sessionId={sessionId}
          openFile={openFile}
          onExpand={expand}
        />
      )}
    </div>
  )
})

/** Render a process group with local disclosure and the existing outer-Turn visibility. */
export const ChatGroupSeat = memo(function ChatGroupSeat({
  groupKey, sessionId, toolHighlights, useChatGroup, useGroupHeaderAction, ...props
}: ChatGroupSeatProps) {
  const members = useChatGroup(groupKey, group => group?.members)
  const turn = useChatGroup(groupKey, group => group?.data.turn)
  const closed = useChatGroup(groupKey, group => group?.data.closed)
  const foldCompleted = props.usePresentation(policy => policy.foldCompletedTurns)
  const keepReplies = props.usePresentation(policy => policy.foldedReplies === 'all')
  const { expanded: open, setExpanded: setOpen } = useDisclosure()
  const firstKey = members?.[0]?.key ?? ''
  const bottom = props.useChatNodeBottom(firstKey)
  const deferCollapse = bottom === true && props.deferCollapse
  const presentation = props.useChatNodeProcess(firstKey)
  const turnLocation = props.useChatNode(firstKey, (node) => {
    const location = node?.location
    return location?.kind === 'turn' || location?.kind === 'step' ? location.turn : undefined
  })
  // Detailed keeps the latest completed Turn flat, like a running one, until the next input.
  const grouped = props.usePresentation(policy =>
    stepRunsGrouped(policy.stepGrouping, turnLocation?.status === 'open', deferCollapse))
  const reason = turnLocation?.end?.data.reason.kind
  const alwaysOpen = presentation?.turnClosed === false
    || presentation?.hasInterleavedInput === true
    || (keepReplies && presentation?.hasIntermediateReply === true)
    || reason === 'aborted' || reason === 'interrupted' || reason === 'error'
  const spec = presentation?.spec
  const selectOpen = useCallback((state: Readonly<ChatStoreState>) => spec !== undefined
    && turnProcessOpen(state, spec, deferCollapse), [spec, deferCollapse])
  const storedOpen = props.useStore(selectOpen)
  const outerHidden = foldCompleted && presentation?.turnClosed === true && spec !== undefined
    && !alwaysOpen && !storedOpen
  const revealOuter = useCallback(() => {
    if (spec !== undefined && !alwaysOpen) props.actions.setTurnProcessOpen(spec.turn, spec.answerStep ?? 0, true)
  }, [props.actions, spec, alwaysOpen])
  const rootRef = props.useGroupAction(outerHidden, revealOuter)
  // The header appears when a flat latest Turn becomes historical; it grows on the fold clock while the
  // body closes. A group whose whole Turn is folding never shows one in the frame it starts closing.
  const headerRef = useRef<HTMLDivElement>(null)
  const deferCompletedTurns = props.usePresentation(policy => policy.collapseTiming === 'next-input')
  useGroupHeaderAction(headerRef, !grouped || (deferCompletedTurns && outerHidden))
  useEffect(() => {
    if (outerHidden && rootRef.current !== null && hiddenOrCollapsing(rootRef.current)) setOpen(false)
  }, [outerHidden, rootRef, setOpen])
  const reveal = useCallback(() => { setOpen(true) }, [setOpen])
  const bodyRef = props.useGroupAction(grouped && !open, reveal)
  const contentRef = useRef<HTMLDivElement>(null)
  const bodyId = useId()
  const { edges, events, initialize } = useProcessScroll(bodyRef, contentRef, open, grouped)
  const toggle = useCallback(() => {
    if (!open) initialize(closed === false ? 'bottom' : 'top')
    setOpen(!open)
  }, [closed, initialize, open, setOpen])
  const expand = useCallback(() => {
    if (!open) {
      initialize(closed === false ? 'bottom' : 'top')
      setOpen(true)
    }
  }, [closed, initialize, open, setOpen])
  // With next-input timing the height cap applies only to a group the reader opened. A closing body keeps
  // the cap it was last shown with, so the transition starts from what is on screen: a reader-opened group
  // closes from its cap, and a flat latest Turn becoming historical closes from its flat height.
  const shownCap = !grouped ? false : open ? true : undefined
  const [closingCap, setClosingCap] = useState(shownCap ?? true)
  if (shownCap !== undefined && shownCap !== closingCap) setClosingCap(shownCap)
  if (members === undefined) return null
  const capped = grouped && (!deferCompletedTurns || (shownCap ?? closingCap))
  const classes = [css.body, !capped ? css.expandedBody : '',
    capped && edges.canScrollUp ? css.fadeTop : '', capped && edges.canScrollDown ? css.fadeBottom : '']
  return (
    <div ref={rootRef} className={css.root} data-chat-group-key={groupKey}
      data-chat-flow-key={groupKey} data-chat-anchor-key={`group:${groupKey}`} data-chat-turn={turn}
      data-chat-paging-anchor={grouped && !open || undefined}
      data-step-process data-group-expanded-mode={!grouped || undefined}>
      <div ref={headerRef}>
        <ProcessGroupHeader groupKey={groupKey} members={members} nodeStore={props.nodeStore}
          turnBlocks={presentation?.toolBlocks} toolHighlights={toolHighlights}
          sessionId={sessionId} cwd={props.cwd} openFile={props.openFile}
          useChatGroup={useChatGroup} usePresentation={props.usePresentation} t={props.t}
          open={open} bodyId={bodyId} toggle={toggle} expand={expand} />
      </div>
      <div ref={bodyRef} id={bodyId} className={classes.join(' ')} data-step-process-body
        data-scroll-up={edges.canScrollUp || undefined} data-scroll-down={edges.canScrollDown || undefined}
        {...events}>
        <div ref={contentRef} className={css.content} data-step-process-content data-chat-flow="">
          <GroupMembers {...props} members={members} />
        </div>
      </div>
    </div>
  )
})
