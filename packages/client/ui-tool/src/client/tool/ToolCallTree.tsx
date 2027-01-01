/** Root/subcall Tool composition with one keyed atomic dispatch path. */
import { memo, useCallback, useMemo, useState, useSyncExternalStore, type KeyboardEvent, type ReactNode } from 'react'
import clsx from 'clsx'
import type { ChatToolHighlights, ProcessHighlight, ToolCallBlock } from '@deepseek-ai/dsh-client-ui-chat/client'
import { DisclosureAccessoryProvider, DisclosureRow, IconEllipsisOutlineRegular } from '@deepseek-ai/dsh-client-ui-primitives/client'
import type { ToolCallOwnerProps, ToolCallPhaseProps, ToolTreeProps } from '../contract/slots.ts'
import { ProgramCallRow } from './components/ProgramCallRow.tsx'
import { toolFileTarget } from './file-menu.ts'
import { classifyTool, toolRowModel } from './models/tool-call-model.ts'
import { GenericToolCard } from './toolviews/GenericToolCard.tsx'
import css from './ToolCallTree.module.css'

const EMPTY_HIGHLIGHTS: readonly ProcessHighlight[] = []

function toolCallPhase(block: ToolCallBlock): ToolCallPhaseProps {
  if ('kind' in block) return { phase: 'result', block }
  return block.phase === 'preparing' ? { phase: 'preparing', block } : { phase: 'start', block }
}

/** Resolve a Tool call's wire name from its current stage. */
function callName(call: ToolCallPhaseProps): string {
  return call.phase === 'result' ? call.block.call?.name ?? '' : call.block.name
}

/** One call's `tool.call.annotation` entries; the node keeps its identity while the call's identity is unchanged. */
function useAnnotations(renderSlot: ToolTreeProps['renderSlot'], callId: string, toolName: string): ReactNode {
  return useMemo(() => renderSlot('tool.call.annotation', { callId, toolName }), [renderSlot, callId, toolName])
}

/** One atomic call dispatched through the Tool-owned keyed slot. */
const ToolCall = memo(function ToolCall({
  renderSlot, callId, toolName, call, openFile, renderFallback, cwd, home, inspectCall, loadImage, useDisclosure,
}: Pick<ToolTreeProps, 'renderSlot' | 'openFile' | 'cwd' | 'inspectCall' | 'loadImage' | 'useDisclosure'> & {
  renderFallback: (owner: ToolCallOwnerProps) => ReactNode
  callId: string
  toolName: string
  call: ToolCallPhaseProps
  home?: string | undefined
}) {
  const owner: ToolCallOwnerProps = useMemo(() => ({
    callId,
    toolName,
    ...call,
    openFile,
    cwd,
    home,
    loadImage,
    useDisclosure,
    inspect: inspectCall === undefined ? undefined : () => { inspectCall(callId) },
  }), [callId, toolName, call, openFile, cwd, home, loadImage, inspectCall, useDisclosure])
  const autoReviewDenied = useMemo(
    () => call.phase === 'result' && toolRowModel(toolName, call.block).autoReviewDenial !== null,
    [toolName, call],
  )
  return autoReviewDenied
    ? renderFallback(owner)
    : renderSlot('tool.call.toolview', owner, {
      entryKey: toolName,
      fallback: renderFallback(owner),
    })
})

/** Sub-call count above which a call lists only its first sub-calls, followed by an omission row. */
const SUB_CALL_LIST_LIMIT = 24
/** Sub-calls listed in a list above the limit until the omission row is first activated; each activation doubles the count. */
const SUB_CALL_LIST_INITIAL = 20

const OMISSION_ICON = <IconEllipsisOutlineRegular size={14} />

/** The omission row reveals sub-calls through its own button; its row is not a disclosure. */
function noToggle(): void {}

/** What every branch of the call tree forwards to the rows it renders. */
type BranchProps = Pick<ToolTreeProps,
  'renderSlot' | 'renderFactorySlot' | 'cwd' | 'openFile' | 'inspectCall' | 'loadImage' | 'useDisclosure' | 't'>

type SubCallListProps = BranchProps & {
  renderFallback: (owner: ToolCallOwnerProps) => ReactNode
  subCalls: readonly ToolCallBlock[]
  home?: string | undefined
  programCallsOpen: boolean
  toolHighlights?: ChatToolHighlights | undefined
  highlightRevision: number
}

/**
 * Render a call's sub-call rows. Above the limit, the list mounts only its first
 * {@link SUB_CALL_LIST_INITIAL} sub-calls followed by an omission row; each activation of that row
 * doubles the listed count, up to every sub-call. The listed count is local state, so remounting
 * the list returns to the initial count.
 * @param props - The sub-calls and the props each sub-call branch forwards.
 * @returns The sub-call rows.
 */
function SubCallList({ subCalls, t, toolHighlights, highlightRevision, ...branch }: SubCallListProps) {
  const [limit, setLimit] = useState(SUB_CALL_LIST_INITIAL)
  const listed = subCalls.length > SUB_CALL_LIST_LIMIT ? subCalls.slice(0, limit) : subCalls
  const omitted = subCalls.length - listed.length
  const locale: 'zh' | 'en' = t('tool.title.generic') === '工具调用' ? 'zh' : 'en'
  const omittedHighlights = useMemo(() => {
    if (omitted <= 0 || toolHighlights === undefined) return EMPTY_HIGHLIGHTS
    return toolHighlights.extract(subCalls.slice(limit), { locale, cwd: branch.cwd, home: branch.home })
  }, [branch.cwd, branch.home, highlightRevision, limit, locale, omitted, subCalls, toolHighlights])
  const reveal = () => { setLimit(count => count * 2) }
  const revealFromKeyboard = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key !== 'Enter' && event.key !== ' ') return
    event.preventDefault()
    reveal()
  }
  return (
    <div className={css.rows} data-subcalls>
      {listed.map(child => (
        <ToolCallBranch
          key={child.callId}
          {...branch}
          block={child}
          t={t}
          toolHighlights={toolHighlights}
          highlightRevision={highlightRevision}
        />
      ))}
      {omitted > 0 && (
        <div
          className={css.omission}
          data-subcalls-omitted={omitted}
          role="button"
          tabIndex={0}
          onClick={reveal}
          onKeyDown={revealFromKeyboard}
        >
          <DisclosureRow
            icon={OMISSION_ICON}
            title={t('row.subCallsOmitted', { count: omitted })}
            open={false}
            expandable={false}
            onToggle={noToggle}
            collapsedContent={omittedHighlights.length > 0 ? (
              <span className={css.omissionHighlights} data-subcalls-omitted-highlights>
                {omittedHighlights.slice(0, 2).map(item => (
                  <span
                    key={item.id}
                    className={clsx(
                      css.omissionChip,
                      item.tone === 'error' && css.omissionChipError,
                      item.tone === 'warning' && css.omissionChipWarning,
                      item.tone === 'accent' && css.omissionChipAccent,
                    )}
                  >
                    {item.label}
                  </span>
                ))}
              </span>
            ) : undefined}
          />
        </div>
      )}
    </div>
  )
}

type ProgramCallBranchProps = Pick<ToolTreeProps, 'useDisclosure' | 'loadImage' | 'renderFactorySlot' | 't'> & {
  /** Wire name of the program tool. */
  toolName: string
  block: ToolCallBlock
  /** High-signal highlights extracted from nested sub-calls. */
  highlights?: readonly ProcessHighlight[] | undefined
  /** Whether the work-details mode shows the row open without a toggle. */
  programCallsOpen: boolean
  /** The program call's annotation entries, shown on its row. */
  annotations: ReactNode
  /** The program's own toolview and its sub-call rows, mounted only while this row is open. */
  children: ReactNode
}

/**
 * Render a program call's row with its expanded body `children`; the row shows the
 * program call's annotations and its body receives none of them.
 * @param props - The program call, its expanded body, and the disclosure and locale seats it reads.
 * @returns The program call's row.
 */
const ProgramCallBranch = memo(function ProgramCallBranch({
  toolName, block, highlights, useDisclosure, loadImage, renderFactorySlot, t, programCallsOpen, annotations, children,
}: ProgramCallBranchProps) {
  // The reader's own choice persists underneath, so leaving Verbose restores rows the reader opened.
  const { expanded: opened, toggle } = useDisclosure()
  const expanded = programCallsOpen || opened
  return (
    <DisclosureAccessoryProvider accessory={annotations}>
      <ProgramCallRow toolName={toolName} block={block} highlights={highlights} expanded={expanded}
        collapsible={!programCallsOpen} onToggle={toggle}
        loadImage={loadImage} renderFactorySlot={renderFactorySlot} t={t}>
        {children}
      </ProgramCallRow>
    </DisclosureAccessoryProvider>
  )
})

/** One call's rows: its dispatched view and its sub-calls, under a header row when the call runs a program. */
const ToolCallBranch = memo(function ToolCallBranch({
  renderSlot, renderFactorySlot, block, cwd, home, openFile, renderFallback, inspectCall, loadImage, useDisclosure, t, programCallsOpen,
  toolHighlights, highlightRevision,
}: BranchProps & {
  renderFallback: (owner: ToolCallOwnerProps) => ReactNode
  block: ToolCallBlock
  home?: string | undefined
  programCallsOpen: boolean
  toolHighlights?: ChatToolHighlights | undefined
  highlightRevision: number
}) {
  const call = useMemo(() => toolCallPhase(block), [block])
  const callId = block.callId
  const toolName = callName(call)
  const isProgram = classifyTool(toolName) === 'code'
  const locale: 'zh' | 'en' = t('tool.title.generic') === '工具调用' ? 'zh' : 'en'
  const programHighlights = useMemo(() => {
    if (!isProgram || block.subCalls.length === 0 || toolHighlights === undefined) return EMPTY_HIGHLIGHTS
    return toolHighlights.extract(block.subCalls, { locale, cwd, home })
  }, [block.subCalls, cwd, highlightRevision, home, isProgram, locale, toolHighlights])
  const annotations = useAnnotations(renderSlot, callId, toolName)
  const view = (
    <ToolCall
      renderSlot={renderSlot}
      callId={callId}
      toolName={toolName}
      call={call}
      openFile={openFile}
      renderFallback={renderFallback}
      cwd={cwd}
      home={home}
      inspectCall={inspectCall}
      useDisclosure={useDisclosure}
      loadImage={loadImage}
    />
  )
  const subCallRows = block.subCalls.length > 0 ? (
    <SubCallList
      renderSlot={renderSlot}
      renderFactorySlot={renderFactorySlot}
      subCalls={block.subCalls}
      cwd={cwd}
      home={home}
      openFile={openFile}
      renderFallback={renderFallback}
      inspectCall={inspectCall}
      useDisclosure={useDisclosure}
      loadImage={loadImage}
      t={t}
      programCallsOpen={programCallsOpen}
      toolHighlights={toolHighlights}
      highlightRevision={highlightRevision}
    />
  ) : null
  return (
    <div
      className={css.callRow}
      data-chat-anchor-key={`call:${callId}`}
      data-chat-call-id={callId}
    >
      {isProgram ? (
        <ProgramCallBranch
          toolName={toolName}
          block={block}
          highlights={programHighlights}
          useDisclosure={useDisclosure}
          loadImage={loadImage}
          renderFactorySlot={renderFactorySlot}
          t={t}
          programCallsOpen={programCallsOpen}
          annotations={annotations}
        >
          <div className={clsx(css.nested, css.rows)}>
            {view}
            {subCallRows}
          </div>
        </ProgramCallBranch>
      ) : (
        <>
          <DisclosureAccessoryProvider accessory={annotations}>{view}</DisclosureAccessoryProvider>
          {subCallRows !== null && <div className={css.nested}>{subCallRows}</div>}
        </>
      )}
    </div>
  )
})

/**
 * Render one root Tool call and its recursive children through the same
 * atomic keyed dispatch. Each call's `tool.call.annotation` entries are
 * supplied to the accessory seat of the view's row, so a view built on
 * `DisclosureRow` does not place them. A program call's entries go to its
 * header row instead; the source row and sub-call rows it discloses
 * receive none of them.
 * @param props - whole-Tool owner data and the Tool-owned child-slot share.
 * @returns the Tool call tree.
 */
export function ToolCallTree({
  renderSlot, renderFactorySlot, node, cwd, openFile, inspectCall, loadImage, useDisclosure, usePresentation, useHostInfo, t,
  useContextMenu, sessionId, resolveFilePath, resolveFileHost, getToolHighlights,
}: ToolTreeProps) {
  const { getTriggerProps } = useContextMenu()
  const getFileTriggerProps = useCallback((path: string) =>
    getTriggerProps(() => toolFileTarget(sessionId, path, resolveFilePath, resolveFileHost)),
  [getTriggerProps, sessionId, resolveFilePath, resolveFileHost])
  const renderFallback = useCallback((owner: ToolCallOwnerProps) =>
    <GenericToolCard {...owner} t={t} getFileTriggerProps={getFileTriggerProps} />, [t, getFileTriggerProps])
  const home = useHostInfo(info => info.home)
  const programCallsOpen = usePresentation(policy => policy.programCallsOpen)
  const toolHighlights = getToolHighlights?.()
  const subscribeHighlights = useCallback(
    (listener: () => void) => (toolHighlights === undefined ? () => {} : toolHighlights.revision.subscribe(listener)),
    [toolHighlights],
  )
  const getHighlightsRevision = useCallback(
    () => (toolHighlights === undefined ? 0 : toolHighlights.revision.getSnapshot()),
    [toolHighlights],
  )
  const highlightRevision = useSyncExternalStore(subscribeHighlights, getHighlightsRevision, getHighlightsRevision)
  return (
    <ToolCallBranch
      renderSlot={renderSlot}
      renderFactorySlot={renderFactorySlot}
      block={node.data.root}
      cwd={cwd}
      home={home}
      openFile={openFile}
      renderFallback={renderFallback}
      inspectCall={inspectCall}
      useDisclosure={useDisclosure}
      loadImage={loadImage}
      t={t}
      programCallsOpen={programCallsOpen}
      toolHighlights={toolHighlights}
      highlightRevision={highlightRevision}
    />
  )
}
