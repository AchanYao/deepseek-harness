/**
 * Shared Scheme-1 event-notice presentation (`EventNoticeView`), reusable
 * `'conversation.chat.event-notice.shell'` Factory (`EventNoticeShell`),
 * `'conversation.chat.event-notice.host'` chain dispatcher (`EventNoticeHost`),
 * and same-turn consecutive `turn-trigger` batch wrapper (`TurnTriggerBatchSeat`).
 */
import {
  memo, useCallback, useId, useMemo, useRef, useState,
  type ComponentType, type MouseEvent, type ReactNode,
} from 'react'
import type { SessionListState, SessionTarget } from '@deepseek-ai/dsh-api-session-controller/client'
import type { SessionId } from '@deepseek-ai/dsh-session/types'
import type { SubagentAddress } from '@deepseek-ai/dsh-subagent/client'
import type { FactoryComponentPropsOf } from '@deepseek-ai/dsh-client-ui-slots/client'
import {
  HoverCard,
  IconAgentsOutlineRegular,
  IconBranchOutlineRegular,
  IconBrowseOutlineRegular,
  IconCheckOutlineRegular,
  IconChevronDownOutlineRegular,
  IconClockOutlineRegular,
  IconCodeOutlineRegular,
  IconCompareSplitOutlineRegular,
  IconContextInjectionOutlineRegular,
  IconCopyOutlineRegular,
  IconCordisPluginOutlineRegular,
  IconDatabaseOutlineRegular,
  IconDeliverDocRegular,
  IconFullscreenOutlineRegular,
  IconGlobeOutlineRegular,
  IconGoalOutlineRegular,
  IconInfoOutlineRegular,
  IconLayersOutlineRegular,
  IconPaperPlaneOutlineRegular,
  IconPlayOutlineRegular,
  IconRightUpOutlineRegular,
  IconSkillOutlineRegular,
  IconTerminalOutlineRegular,
  JsonBlock,
  MarkdownText,
  Modal,
  ReferenceIconRegular,
  StateDot,
  Tag,
  Tooltip,
  useClipboardCopy,
  type IconProps,
} from '@deepseek-ai/dsh-client-ui-primitives/client'
import type {
  EventNoticeAction,
  EventNoticeChainOwnerProps,
  EventNoticeDisclosure,
  EventNoticeIcon,
  EventNoticeModel,
  EventNoticeNavigationInjected,
  EventNoticeRole,
  EventNoticeTarget,
} from '../contract/event-notice.ts'
import type { ChatViewSlotProps } from '../contract/slots.ts'
import type { ContextMessageNode } from '../contract/snapshot.ts'
import { markdownLabels } from '../markdown-labels.ts'
import { CardNoticeBody, contextBody, ModelFacingContent, SourceFields, type RelaySessionLink } from './ContextBody.tsx'
import {
  buildEventNoticeModel,
  extractPreviewExcerpt,
  resolveSessionInfo,
  summarizeEventNoticeBatch,
} from './event-notice-parser.ts'
import { formatMessageClock } from './message-chrome.ts'
import { useDisclosure } from './use-disclosure.ts'
import css from './EventNoticeView.module.css'

/** Model-facing reading text cap matching `ContextBody`. */
const MAX_READING_CHARS = 20_000

const EMPTY_SESSION_IDS: readonly SessionId[] = []

function readSessionIdField(record: Record<string, unknown>, key: string): SessionId | undefined {
  const value = record[key]
  return typeof value === 'string' && value.length > 0 ? value as SessionId : undefined
}

function collectNodeSessionIds(node: ContextMessageNode, out: SessionId[]): void {
  const source = node.source
  if (typeof source !== 'object' || source === null || Array.isArray(source)) return
  const record = source as Record<string, unknown>
  const senderSessionId = readSessionIdField(record, 'senderSessionId')
  if (senderSessionId !== undefined && !out.includes(senderSessionId)) out.push(senderSessionId)
  const senderId = readSessionIdField(record, 'senderId')
  if (senderId !== undefined && !out.includes(senderId)) out.push(senderId)
}

/** Extract the distinct Session IDs referenced by one event-notice node and optional parsed model. */
export function referencedSessionIdsForNode(
  node: ContextMessageNode,
  model?: EventNoticeModel,
): readonly SessionId[] {
  const ids: SessionId[] = []
  collectNodeSessionIds(node, ids)
  if (model !== undefined) {
    if (model.target !== undefined && !ids.includes(model.target.sessionId)) {
      ids.push(model.target.sessionId)
    }
    if (model.metadata !== undefined) {
      for (const item of model.metadata) {
        if (item.target !== undefined && !ids.includes(item.target.sessionId)) {
          ids.push(item.target.sessionId)
        }
      }
    }
  }
  return ids.length === 0 ? EMPTY_SESSION_IDS : ids
}

function referencedSessionIdsForNodes(nodes: readonly ContextMessageNode[]): readonly SessionId[] {
  const ids: SessionId[] = []
  for (const node of nodes) collectNodeSessionIds(node, ids)
  return ids.length === 0 ? EMPTY_SESSION_IDS : ids
}

type SessionCatalogList = NonNullable<SessionListState['projectionsBySession'][SessionId]['values']['subagentCatalog']>

function selectNarrowSessions(
  state: SessionListState,
  referencedIds: readonly SessionId[],
  currentSessionId: SessionId | undefined,
): SessionListState | undefined {
  if (referencedIds.length === 0) return undefined
  const byId = {} as Record<SessionId, SessionListState['byId'][SessionId]>
  let hasById = false
  for (const id of referencedIds) {
    const summary = state.byId[id]
    if (summary !== undefined) {
      byId[id] = summary
      hasById = true
    }
  }
  const parentProjection = currentSessionId === undefined
    ? undefined
    : state.projectionsBySession[currentSessionId]
  const catalog = parentProjection?.state === 'ready'
    ? parentProjection.values.subagentCatalog
    : undefined
  let matchedCatalog: SessionCatalogList | undefined
  if (catalog !== undefined && catalog.length > 0) {
    const matched = catalog.filter(entry => referencedIds.includes(entry.id))
    if (matched.length > 0) matchedCatalog = matched
  }
  if (!hasById && matchedCatalog === undefined) return undefined
  const projectionsBySession = {} as Record<SessionId, SessionListState['projectionsBySession'][SessionId]>
  if (matchedCatalog !== undefined && currentSessionId !== undefined) {
    projectionsBySession[currentSessionId] = {
      state: 'ready',
      error: null,
      values: { subagentCatalog: matchedCatalog },
    }
  }
  return {
    ids: [],
    phase: state.phase,
    byId,
    projectionsBySession,
  }
}

function catalogEntryLabel(entry: SessionCatalogList[number]): string | undefined {
  return 'label' in entry && typeof entry.label === 'string' ? entry.label : undefined
}

function narrowSessionsEqual(
  prev: SessionListState | undefined,
  next: SessionListState | undefined,
): boolean {
  if (prev === next) return true
  if (prev === undefined || next === undefined) return false

  const prevIds = Object.keys(prev.byId) as SessionId[]
  const nextIds = Object.keys(next.byId) as SessionId[]
  if (prevIds.length !== nextIds.length) return false
  for (const id of prevIds) {
    const a = prev.byId[id]
    const b = next.byId[id]
    if (a === undefined || b === undefined) return false
    if (a.displayTitle !== b.displayTitle || a.title !== b.title) return false
  }

  const prevProjIds = Object.keys(prev.projectionsBySession) as SessionId[]
  const nextProjIds = Object.keys(next.projectionsBySession) as SessionId[]
  if (prevProjIds.length !== nextProjIds.length) return false
  for (const id of prevProjIds) {
    const aCat = prev.projectionsBySession[id]?.values.subagentCatalog
    const bCat = next.projectionsBySession[id]?.values.subagentCatalog
    if ((aCat?.length ?? 0) !== (bCat?.length ?? 0)) return false
    if (aCat !== undefined && bCat !== undefined) {
      for (let i = 0; i < aCat.length; i += 1) {
        const ae = aCat[i]
        const be = bCat[i]
        if (ae === undefined || be === undefined) return false
        if (ae.id !== be.id || ae.mode !== be.mode || catalogEntryLabel(ae) !== catalogEntryLabel(be)) {
          return false
        }
      }
    }
  }
  return true
}

const useNoopSessions = <S,>(
  selector: (state: SessionListState) => S,
  eq?: (a: S, b: S) => boolean,
): S | undefined => {
  void selector
  void eq
  return undefined
}

/** Subscribe narrowly to only the referenced Session metadata needed by an event notice. */
export function useNarrowSessions(
  useSessions: ChatViewSlotProps['useSessions'] | undefined,
  referencedIds: readonly SessionId[],
  currentSessionId: SessionId | undefined,
): SessionListState | undefined {
  const select = useCallback(
    (state: SessionListState) => selectNarrowSessions(state, referencedIds, currentSessionId),
    [referencedIds, currentSessionId],
  )
  return (useSessions ?? useNoopSessions)(select, narrowSessionsEqual)
}

const NOTICE_ICONS: Record<EventNoticeIcon, ComponentType<IconProps>> = {
  agent: IconPaperPlaneOutlineRegular,
  catalog: IconSkillOutlineRegular,
  context: IconContextInjectionOutlineRegular,
  continue: IconPlayOutlineRegular,
  github: IconBranchOutlineRegular,
  goal: IconGoalOutlineRegular,
  instructions: IconDeliverDocRegular,
  job: IconTerminalOutlineRegular,
  notice: IconInfoOutlineRegular,
  plugin: IconCordisPluginOutlineRegular,
  recall: IconLayersOutlineRegular,
  request: IconContextInjectionOutlineRegular,
  schedule: IconClockOutlineRegular,
  snapshot: IconDatabaseOutlineRegular,
  subagent: IconAgentsOutlineRegular,
  team: IconAgentsOutlineRegular,
  tools: IconBrowseOutlineRegular,
  webhook: IconGlobeOutlineRegular,
}

/** Render one icon glyph from the shared `EventNoticeIcon` vocabulary. */
export function EventNoticeIconGlyph({ icon, size = 14 }: { icon: EventNoticeIcon; size?: number }) {
  if (icon === 'recall') {
    return <span data-context-recall-icon><ReferenceIconRegular kind="session" /></span>
  }
  const Icon = Object.hasOwn(NOTICE_ICONS, icon) ? NOTICE_ICONS[icon] : IconInfoOutlineRegular
  return <Icon size={size} />
}

function toSessionTarget(target: EventNoticeTarget, currentSessionId?: SessionId): SessionTarget {
  const parentId = target.parentSessionId ?? currentSessionId
  if (target.subagentMode !== undefined && parentId !== undefined) {
    return {
      parentSessionId: parentId,
      childSessionId: target.sessionId,
      mode: target.subagentMode,
    }
  }
  return target.sessionId
}

function toSubagentAddress(target: EventNoticeTarget, currentSessionId?: SessionId): SubagentAddress | undefined {
  const parentId = target.parentSessionId ?? currentSessionId
  if (target.subagentMode === undefined || parentId === undefined) return undefined
  return {
    parentSessionId: parentId,
    childSessionId: target.sessionId,
    mode: target.subagentMode,
  }
}

function boundReadingText(text: string, t: ChatViewSlotProps['t']): string {
  if (text.length <= MAX_READING_CHARS) return text
  return `${text.slice(0, MAX_READING_CHARS)}\n${t('json.truncated', { total: text.length })}`
}

/** Render any non-text unknown content blocks preserved beside Markdown prose. */
function UnknownContentBlocks({ content, t }: {
  content: ContextMessageNode['content']
  t: ChatViewSlotProps['t']
}) {
  const unknown = useMemo(
    () => content.filter(block => block.type !== 'text' && block.type !== 'tool-addition' && block.type !== 'tool-removal'),
    [content],
  )
  const truncatedLabel = useCallback((total: number) => t('json.truncated', { total }), [t])
  if (unknown.length === 0) return null
  return (
    <>
      {unknown.map((block, index) => (
        <JsonBlock
          key={index}
          label={t('message.unknownBlock')}
          payload={block}
          truncatedLabel={truncatedLabel}
        />
      ))}
    </>
  )
}

/** Props for the core Scheme-1 `EventNoticeView` component. */
export interface EventNoticeViewProps {
  readonly role: EventNoticeRole
  readonly node: ContextMessageNode
  readonly model: EventNoticeModel
  readonly disclosure?: EventNoticeDisclosure | undefined
  readonly body?: ReactNode
  readonly hoverPreview?: ReactNode
  readonly headerActions?: ReactNode
  readonly expandedActions?: ReactNode
  readonly actions?: readonly EventNoticeAction[] | undefined
  readonly inBatch?: boolean | undefined
  readonly currentSessionId?: SessionId | undefined
  readonly sessions?: SessionListState | undefined
  readonly navigation?: Partial<EventNoticeNavigationInjected> | undefined
  readonly t: ChatViewSlotProps['t']
}

/**
 * Shared Scheme-1 event-notice shell:
 * - ~30px lightweight single-line bar with always-visible low-saturation chevron
 * - Desktop `HoverCard` 6–8 line preview on summary hover (suppressed on buttons/expanded)
 * - In-place disclosure bound to `useDisclosure()` with bounded scrollport (`min(420px, 50dvh)`)
 * - Compact toolbar with Reading/Raw toggle, Copy, Fullscreen Modal, and Sidebar/Session navigation
 */
export const EventNoticeView = memo(function EventNoticeView({
  role,
  node,
  model,
  disclosure: externalDisclosure,
  body: customBody,
  hoverPreview: customHoverPreview,
  headerActions,
  expandedActions,
  actions,
  inBatch = false,
  currentSessionId,
  sessions,
  navigation,
  t,
}: EventNoticeViewProps) {
  const fallbackDisclosure = useDisclosure(0)
  const disclosure = externalDisclosure ?? fallbackDisclosure
  const { expanded, toggle } = disclosure
  const [viewMode, setViewMode] = useState<'reading' | 'raw'>('reading')
  const [modalOpen, setModalOpen] = useState(false)
  const [actionHovered, setActionHovered] = useState(false)
  const rootRef = useRef<HTMLDivElement>(null)
  const bodyId = useId()
  const mdLabels = useMemo(() => markdownLabels(t), [t])

  const copyPayload = viewMode === 'raw' ? model.rawText : (model.markdown ?? model.rawText)
  const { copied, onCopy } = useClipboardCopy(copyPayload)

  const handleOpenAside = useCallback((target: EventNoticeTarget) => {
    const subagentAddr = toSubagentAddress(target, currentSessionId)
    if (subagentAddr !== undefined && navigation?.openChildAside !== undefined) {
      navigation.openChildAside(subagentAddr)
      return
    }
    if (navigation?.openSessionAside !== undefined) {
      navigation.openSessionAside(target.sessionId)
      return
    }
    navigation?.openSession?.(toSessionTarget(target, currentSessionId))
  }, [currentSessionId, navigation])

  const handleOpenSession = useCallback((target: EventNoticeTarget) => {
    navigation?.openSession?.(toSessionTarget(target, currentSessionId))
  }, [currentSessionId, navigation])

  const handlePrimaryNavigate = useCallback((target: EventNoticeTarget) => {
    if (target.preferAside) handleOpenAside(target)
    else handleOpenSession(target)
  }, [handleOpenAside, handleOpenSession])

  const resolveRelaySession = useCallback((sessionId: SessionId): RelaySessionLink | null => {
    const info = resolveSessionInfo(sessionId, currentSessionId, sessions)
    if (info === null) return null
    const target: EventNoticeTarget = {
      sessionId: info.sessionId,
      parentSessionId: currentSessionId,
      subagentMode: info.subagentMode,
      label: info.label,
      preferAside: info.isDirectChild,
    }
    const canOpen = navigation?.openSession !== undefined
      || navigation?.openChildAside !== undefined
      || navigation?.openSessionAside !== undefined
    return {
      label: info.label,
      onOpen: canOpen ? () => { handleOpenSession(target) } : undefined,
    }
  }, [currentSessionId, sessions, navigation, handleOpenSession])

  const onHeaderActionEnter = useCallback(() => { setActionHovered(true) }, [])
  const onHeaderActionLeave = useCallback(() => { setActionHovered(false) }, [])
  const handleCloseModal = useCallback(() => { setModalOpen(false) }, [])
  const stopAndRun = useCallback((fn: () => void) => (event: MouseEvent<HTMLButtonElement>) => {
    event.stopPropagation()
    fn()
  }, [])

  // 1. Compact manual-continuation receipt (`retry` with empty content).
  if (model.compact) {
    return (
      <div className={css.continuation} data-generation-continuation>
        <span className={css.leading} aria-hidden><EventNoticeIconGlyph icon={model.icon} size={14} /></span>
        <span>{model.entity}</span>
      </div>
    )
  }

  const expandable = model.expandable !== false
  // 2. Non-expandable lightweight single-line row (e.g. single tool addition/removal).
  if (!expandable) {
    return (
      <div className={css.staticBar} data-event-notice-role={role} data-event-notice-kind={model.sourceKind ?? undefined}>
        <span className={css.leading} aria-hidden>
          {model.stateDot !== undefined
            ? <StateDot state={model.stateDot} size={8} />
            : <EventNoticeIconGlyph icon={model.icon} size={14} />}
        </span>
        <span className={css.entity} title={model.entity}>{model.entity}</span>
        {model.summary !== undefined && model.summary !== '' && (
          <>
            <span className={css.sep} aria-hidden />
            <span className={css.summary} title={model.summary}>{model.summary}</span>
          </>
        )}
      </div>
    )
  }

  // Tool update blocks inside `context`.
  const toolBlocks = role === 'context' && node.content.length > 0
    && node.content.every(block => block.type === 'tool-addition' || block.type === 'tool-removal')
    ? node.content
    : undefined
  const addedTools = toolBlocks?.flatMap(block => block.type === 'tool-addition' ? [block.toolName] : []) ?? []
  const removedTools = toolBlocks?.flatMap(block => block.type === 'tool-removal' ? [block.toolName] : []) ?? []

  // Determine whether this notice uses a structured `ContextBody` in Reading view
  // vs cleaned `MarkdownText`. Malformed `context` forms without recognized protocol
  // framing still fall back to `contextBody` -> `OpaqueBody` so `SourceFields` stay visible.
  const hasParsedFirstClass = (model.sourceKind === 'subagent-settled' && model.renderedForm === 'notice')
    || (model.sourceKind === 'agent-message' && model.renderedForm === 'relay')
    || (model.sourceKind === 'schedule' && model.hasReadableView === true)
    || (model.sourceKind === 'tool-jobs' && (model.hasReadableView === true || model.renderedForm === 'notice'))
    || (model.sourceKind === 'team-message' && model.hasReadableView === true)
  const useStructuredContextBody = customBody === undefined
    && model.cardUpdates === undefined
    && toolBlocks === undefined
    && role === 'context'
    && !hasParsedFirstClass

  const structuredResult = useStructuredContextBody
    ? contextBody(node.form, {
      content: node.content,
      source: node.source,
      t,
      stripReminder: true,
      resolveSession: resolveRelaySession,
    })
    : null

  const renderedFormMarker = structuredResult !== null ? structuredResult.rendered : (model.renderedForm ?? undefined)
  const previewText = extractPreviewExcerpt(model.markdown ?? model.rawText)
  const hasPreview = customHoverPreview !== undefined || previewText !== ''
  const modelTarget = model.target
  const canOpenSession = navigation?.openSession !== undefined
  const canNavigateAside = modelTarget !== undefined
    && (navigation?.openChildAside !== undefined || navigation?.openSessionAside !== undefined)
  const canNavigateSession = modelTarget !== undefined && canOpenSession
  const canNavigateHeader = modelTarget !== undefined && (canNavigateAside || canNavigateSession)

  const headerDeclarativeActions = actions?.filter(a => a.placement === 'header' || a.placement === 'both') ?? []
  const toolbarDeclarativeActions = actions?.filter(a => a.placement === undefined || a.placement === 'toolbar' || a.placement === 'both') ?? []

  const date = model.time === undefined ? null : new Date(model.time)
  const isoDate = date !== null && Number.isFinite(date.getTime()) ? date.toISOString() : null
  const timeText = model.time === undefined ? null : formatMessageClock(model.time, t)

  const renderReadingBody = (): ReactNode => {
    if (customBody !== undefined) return customBody
    if (model.cardUpdates !== undefined) {
      return <CardNoticeBody cards={model.cardUpdates} t={t} onNavigate={handleCloseModal} />
    }
    if (toolBlocks !== undefined) {
      return (
        <div className={css.toolChanges}>
          {addedTools.length > 0 && <div>{t('message.toolsAdded', { names: addedTools.join(', ') })}</div>}
          {removedTools.length > 0 && <div>{t('message.toolsRemoved', { names: removedTools.join(', ') })}</div>}
        </div>
      )
    }
    if (structuredResult !== null) {
      return <div className={css.structuredSurface}>{structuredResult.body}</div>
    }
    const markdownText = boundReadingText(model.markdown ?? model.rawText, t)
    return (
      <>
        {markdownText !== '' && (
          <MarkdownText text={markdownText} labels={mdLabels} variant="compact" />
        )}
        <UnknownContentBlocks content={node.content} t={t} />
      </>
    )
  }

  const renderRawBody = (): ReactNode => (
    <div className={css.rawSurface}>
      <ModelFacingContent content={node.content} stripReminder={false} t={t} />
      <SourceFields source={node.source} formRendered={false} t={t} />
    </div>
  )

  const renderToolbar = (inModal: boolean): ReactNode => (
    <div className={inModal ? css.modalToolbar : css.toolbar}>
      <div className={css.metaList}>
        {model.metadata?.map((item, idx) => {
          const itemTarget = item.target
          return (
            <span key={`${item.label}:${idx}`} className={css.metaItem} data-context-relay-sender={itemTarget !== undefined && model.renderedForm === 'relay' ? '' : undefined}>
              <span className={css.metaLabel}>{item.label}</span>
              {itemTarget !== undefined && canOpenSession ? (
                <button
                  type="button"
                  className={css.metaLink}
                  onClick={() => {
                    if (inModal) setModalOpen(false)
                    handleOpenSession(itemTarget)
                  }}
                  data-context-relay-link
                >
                  <span>{item.value}</span>
                  <IconRightUpOutlineRegular size={11} />
                </button>
              ) : (
                <span className={css.metaValue}>{item.value}</span>
              )}
            </span>
          )
        })}
      </div>
      <div className={css.toolbarActions}>
        <button
          type="button"
          className={css.toolbarBtn}
          data-active={viewMode === 'raw' || undefined}
          data-event-notice-toggle-raw
          onClick={() => { setViewMode(mode => mode === 'reading' ? 'raw' : 'reading') }}
        >
          <IconCodeOutlineRegular size={12} />
          <span>{viewMode === 'reading' ? t('eventNotice.action.viewRaw') : t('eventNotice.action.viewReading')}</span>
        </button>
        <button
          type="button"
          className={css.toolbarBtn}
          data-event-notice-copy
          onClick={onCopy}
        >
          {copied ? <IconCheckOutlineRegular size={12} /> : <IconCopyOutlineRegular size={12} />}
          <span>{copied ? t('copied') : t('copy')}</span>
        </button>
        {!inModal && (
          <button
            type="button"
            className={css.toolbarBtn}
            data-event-notice-fullscreen
            onClick={() => { setModalOpen(true) }}
          >
            <IconFullscreenOutlineRegular size={12} />
            <span>{t('eventNotice.action.fullscreen')}</span>
          </button>
        )}
        {canNavigateAside && (
          <button
            type="button"
            className={css.toolbarBtn}
            data-event-notice-open-aside
            onClick={() => {
              if (inModal) setModalOpen(false)
              handleOpenAside(modelTarget)
            }}
          >
            <IconCompareSplitOutlineRegular size={12} />
            <span>{t('eventNotice.action.openAside')}</span>
          </button>
        )}
        {canNavigateSession && (
          <button
            type="button"
            className={css.toolbarBtn}
            data-event-notice-open-session
            onClick={() => {
              if (inModal) setModalOpen(false)
              handleOpenSession(modelTarget)
            }}
          >
            <IconRightUpOutlineRegular size={12} />
            <span>{t('eventNotice.action.openSession')}</span>
          </button>
        )}
        {toolbarDeclarativeActions.map(action => (
          <button
            key={action.id}
            type="button"
            className={css.toolbarBtn}
            onClick={action.onClick}
          >
            {action.icon !== undefined && <EventNoticeIconGlyph icon={action.icon} size={12} />}
            <span>{action.label}</span>
          </button>
        ))}
        {expandedActions}
      </div>
    </div>
  )

  const mainTriggerButton = (
    <button
      type="button"
      className={css.mainTrigger}
      aria-expanded={expanded}
      aria-controls={bodyId}
      aria-label={model.ariaLabel}
      onClick={toggle}
    >
      <span className={css.leading} aria-hidden>
        {model.stateDot !== undefined
          ? <StateDot state={model.stateDot} size={8} />
          : <EventNoticeIconGlyph icon={model.icon} size={14} />}
      </span>
      <span className={css.entity} title={!hasPreview || expanded ? model.entity : undefined} data-context-source={role === 'context' ? '' : undefined}>{model.entity}</span>
      {model.statusLabel !== undefined && model.statusLabel !== '' && (
        <Tag tone={model.statusTone ?? 'neutral'} className={css.tag}>{model.statusLabel}</Tag>
      )}
      {model.summary !== undefined && model.summary !== '' && (
        <>
          <span className={css.sep} aria-hidden />
          <span className={css.summary} title={!hasPreview || expanded ? model.summary : undefined} data-context-summary={role === 'context' ? '' : undefined}>{model.summary}</span>
        </>
      )}
    </button>
  )

  const hoverCardContent = (
    <div className={css.hoverCardBody} data-event-notice-hovercard>
      <div className={css.hoverCardHeader}>
        <span className={css.leading} aria-hidden>
          {model.stateDot !== undefined
            ? <StateDot state={model.stateDot} size={8} />
            : <EventNoticeIconGlyph icon={model.icon} size={13} />}
        </span>
        <span className={css.hoverCardTitle}>{model.entity}</span>
        {model.statusLabel !== undefined && model.statusLabel !== '' && (
          <Tag tone={model.statusTone ?? 'neutral'} className={css.tag}>{model.statusLabel}</Tag>
        )}
      </div>
      <div className={css.hoverCardPreview}>
        {customHoverPreview ?? (model.cardUpdates !== undefined
          ? previewText
          : <MarkdownText text={previewText} labels={mdLabels} variant="compact" />)}
      </div>
      <span className={css.hoverCardHint}>{t('eventNotice.hover.hint')}</span>
    </div>
  )

  return (
    <section
      ref={rootRef}
      className={css.root}
      data-turn-trigger={role === 'turn-trigger' ? '' : undefined}
      data-event-notice=""
      data-event-notice-role={role}
      data-event-notice-kind={model.sourceKind ?? undefined}
      data-open={expanded || undefined}
      data-in-batch={inBatch || undefined}
    >
      <div className={css.bar}>
        <div className={css.hoverSlot}>
          <HoverCard
            variant="preview"
            widthAnchorRef={rootRef}
            openDelayMs={350}
            disabled={expanded || !hasPreview || actionHovered}
            anchor={mainTriggerButton}
            content={hoverCardContent}
          />
        </div>
        <div
          className={css.endCluster}
          onPointerEnter={onHeaderActionEnter}
          onPointerLeave={onHeaderActionLeave}
        >
          {isoDate !== null && timeText !== null && (
            <time className={css.time} dateTime={isoDate}>{timeText}</time>
          )}
          {canNavigateHeader && (
            <Tooltip
              label={modelTarget.preferAside ? t('eventNotice.action.openAside') : t('eventNotice.action.openSession')}
              side="top"
            >
              <button
                type="button"
                className={css.iconBtn}
                aria-label={modelTarget.preferAside ? t('eventNotice.action.openAside') : t('eventNotice.action.openSession')}
                data-event-notice-direct
                onClick={stopAndRun(() => { handlePrimaryNavigate(modelTarget) })}
              >
                <IconRightUpOutlineRegular size={13} />
              </button>
            </Tooltip>
          )}
          {headerDeclarativeActions.map(action => (
            <Tooltip key={action.id} label={action.label} side="top">
              <button
                type="button"
                className={css.iconBtn}
                aria-label={action.label}
                onClick={stopAndRun(action.onClick)}
              >
                <EventNoticeIconGlyph icon={action.icon ?? 'notice'} size={13} />
              </button>
            </Tooltip>
          ))}
          {headerActions}
          <button
            type="button"
            className={css.chevronBtn}
            tabIndex={-1}
            aria-hidden="true"
            data-open={expanded || undefined}
            data-event-notice-chevron
            onClick={stopAndRun(toggle)}
          >
            <IconChevronDownOutlineRegular size={12} />
          </button>
        </div>
      </div>

      {expanded && (
        <div
          id={bodyId}
          className={css.expandedPanel}
          data-event-notice-body=""
          data-event-notice-view={viewMode}
          data-context-injection-body={role === 'context' ? '' : undefined}
          data-context-form={renderedFormMarker ?? undefined}
        >
          {renderToolbar(false)}
          <div className={css.scrollBody}>
            {viewMode === 'reading' ? renderReadingBody() : renderRawBody()}
          </div>
        </div>
      )}

      {modalOpen && (
        <Modal
          open={modalOpen}
          onClose={handleCloseModal}
          title={model.statusLabel !== undefined ? `${model.entity} · ${model.statusLabel}` : model.entity}
          closeLabel={t('eventNotice.modal.close')}
          className={css.modalDialog ?? ''}
          contentClassName={css.modalContent ?? ''}
        >
          {renderToolbar(true)}
          <div className={css.modalScroll} data-event-notice-modal-body="">
            {viewMode === 'reading' ? renderReadingBody() : renderRawBody()}
          </div>
        </Modal>
      )}
    </section>
  )
})

/**
 * Reusable Factory `'conversation.chat.event-notice.shell'`.
 * Chain plugins invoke this via `renderFactorySlot` to render custom parsed models,
 * expanded bodies, hover previews, or extra controls inside host Scheme-1 chrome.
 */
export const EventNoticeShell = memo(function EventNoticeShell({
  role,
  node,
  model,
  disclosure,
  body,
  hoverPreview,
  headerActions,
  expandedActions,
  actions,
  inBatch,
  sessionId,
  useSessions,
  openSession,
  openChildAside,
  openSessionAside,
  t,
}: FactoryComponentPropsOf<'conversation.chat.event-notice.shell'>) {
  const referencedIds = useMemo(() => referencedSessionIdsForNode(node, model), [node, model])
  const sessions = useNarrowSessions(useSessions, referencedIds, sessionId)
  const navigation = useMemo<EventNoticeNavigationInjected>(
    () => ({ openSession, openChildAside, openSessionAside }),
    [openSession, openChildAside, openSessionAside],
  )
  return (
    <EventNoticeView
      role={role}
      node={node}
      model={model}
      disclosure={disclosure}
      body={body}
      hoverPreview={hoverPreview}
      headerActions={headerActions}
      expandedActions={expandedActions}
      actions={actions}
      inBatch={inBatch}
      currentSessionId={sessionId}
      sessions={sessions}
      navigation={navigation}
      t={t}
    />
  )
})

/**
 * Unified Host Factory `'conversation.chat.event-notice.host'`, owning the
 * `'conversation.chat.event-notice'` chain child slot for both `turn-trigger`
 * and `context` rows.
 */
export const EventNoticeHost = memo(function EventNoticeHost({
  role,
  node,
  disclosure: externalDisclosure,
  inBatch,
  sessionId,
  useSessions,
  openSession,
  openChildAside,
  openSessionAside,
  renderSlotChain,
  t,
}: FactoryComponentPropsOf<'conversation.chat.event-notice.host'>) {
  const fallbackDisclosure = useDisclosure(0)
  const disclosure = externalDisclosure ?? fallbackDisclosure
  const referencedIds = useMemo(() => referencedSessionIdsForNode(node), [node])
  const sessions = useNarrowSessions(useSessions, referencedIds, sessionId)
  const defaultModel = useMemo(
    () => buildEventNoticeModel({ role, node, t, currentSessionId: sessionId, sessions }),
    [role, node, t, sessionId, sessions],
  )
  const navigation = useMemo<EventNoticeNavigationInjected>(
    () => ({ openSession, openChildAside, openSessionAside }),
    [openSession, openChildAside, openSessionAside],
  )
  const owner = useMemo<EventNoticeChainOwnerProps>(
    () => ({ role, node, defaultModel, disclosure, inBatch }),
    [role, node, defaultModel, disclosure, inBatch],
  )
  const fallback = (
    <EventNoticeView
      role={role}
      node={node}
      model={defaultModel}
      disclosure={disclosure}
      inBatch={inBatch}
      currentSessionId={sessionId}
      sessions={sessions}
      navigation={navigation}
      t={t}
    />
  )
  return renderSlotChain('conversation.chat.event-notice', owner, { fallback })
})

/**
 * Aggregated batch bar for 2+ consecutive non-compact `turn-trigger` nodes in the
 * same Turn. Expands in-place to show each individual trigger row (preserving
 * keyed overrides, chain plugins, HoverCards, and navigation).
 */
export const TurnTriggerBatchView = memo(function TurnTriggerBatchView({
  nodes,
  currentSessionId,
  sessions,
  useSessions,
  t,
  children,
}: {
  readonly nodes: readonly ContextMessageNode[]
  readonly currentSessionId?: SessionId | undefined
  readonly sessions?: SessionListState | undefined
  readonly useSessions?: ChatViewSlotProps['useSessions'] | undefined
  readonly t: ChatViewSlotProps['t']
  readonly children: ReactNode
}) {
  const { expanded, toggle } = useDisclosure(0)
  const rootRef = useRef<HTMLDivElement>(null)
  const bodyId = useId()
  const referencedIds = useMemo(() => referencedSessionIdsForNodes(nodes), [nodes])
  const subscribedSessions = useNarrowSessions(useSessions, referencedIds, currentSessionId)
  const resolvedSessions = sessions ?? subscribedSessions
  const batch = useMemo(
    () => summarizeEventNoticeBatch(nodes, t, currentSessionId, resolvedSessions),
    [nodes, t, currentSessionId, resolvedSessions],
  )
  const date = batch.time === undefined ? null : new Date(batch.time)
  const isoDate = date !== null && Number.isFinite(date.getTime()) ? date.toISOString() : null
  const timeText = batch.time === undefined ? null : formatMessageClock(batch.time, t)

  const mainTrigger = (
    <button
      type="button"
      className={css.mainTrigger}
      aria-expanded={expanded}
      aria-controls={bodyId}
      onClick={toggle}
    >
      <span className={css.leading} aria-hidden>
        {batch.stateDot !== undefined
          ? <StateDot state={batch.stateDot} size={8} />
          : <IconLayersOutlineRegular size={14} />}
      </span>
      <span className={css.entity} title={expanded || batch.previewItems.length === 0 ? batch.title : undefined}>{batch.title}</span>
      {batch.statusTags.map((tag, index) => (
        <Tag key={`${tag.label}:${index}`} tone={tag.tone} className={css.tag}>{tag.label}</Tag>
      ))}
      {batch.summary !== '' && (
        <>
          <span className={css.sep} aria-hidden />
          <span
            className={css.summary}
            title={expanded || batch.previewItems.length === 0 ? batch.summary : undefined}
          >
            {batch.summary}
          </span>
        </>
      )}
    </button>
  )

  const hoverContent = (
    <div className={css.hoverCardBody} data-event-notice-hovercard>
      <div className={css.hoverCardHeader}>
        <span className={css.leading} aria-hidden>
          {batch.stateDot !== undefined
            ? <StateDot state={batch.stateDot} size={8} />
            : <IconLayersOutlineRegular size={13} />}
        </span>
        <span className={css.hoverCardTitle}>{batch.title}</span>
      </div>
      <ul className={css.hoverBatchList}>
        {batch.previewItems.map((item, idx) => (
          <li key={idx} className={css.hoverBatchRow}>
            <span className={css.leading} aria-hidden>
              {item.stateDot !== undefined
                ? <StateDot state={item.stateDot} size={7} />
                : <EventNoticeIconGlyph icon={item.icon} size={12} />}
            </span>
            <span className={css.hoverBatchEntity}>{item.entity}</span>
            {item.statusLabel !== undefined && (
              <Tag tone={item.statusTone ?? 'neutral'} className={css.tag}>{item.statusLabel}</Tag>
            )}
            {item.summary !== undefined && item.summary !== '' && (
              <span className={css.hoverBatchSummary}>{item.summary}</span>
            )}
          </li>
        ))}
      </ul>
      <span className={css.hoverCardHint}>{t('eventNotice.hover.hint')}</span>
    </div>
  )

  return (
    <section
      ref={rootRef}
      className={css.root}
      data-turn-trigger=""
      data-turn-trigger-batch={nodes.length}
      data-event-notice=""
      data-event-notice-role="turn-trigger"
      data-open={expanded || undefined}
    >
      <div className={css.bar}>
        <div className={css.hoverSlot}>
          <HoverCard
            variant="preview"
            widthAnchorRef={rootRef}
            openDelayMs={350}
            disabled={expanded || batch.previewItems.length === 0}
            anchor={mainTrigger}
            content={hoverContent}
          />
        </div>
        <div className={css.endCluster}>
          {isoDate !== null && timeText !== null && (
            <time className={css.time} dateTime={isoDate}>{timeText}</time>
          )}
          <button
            type="button"
            className={css.chevronBtn}
            tabIndex={-1}
            aria-hidden="true"
            data-open={expanded || undefined}
            data-event-notice-chevron
            onClick={(event) => { event.stopPropagation(); toggle() }}
          >
            <IconChevronDownOutlineRegular size={12} />
          </button>
        </div>
      </div>
      {expanded && (
        <div id={bodyId} className={css.batchBody} data-turn-trigger-batch-list="">
          {children}
        </div>
      )}
    </section>
  )
})
