/** Standalone Settings page and reusable drag-reorder list for all registered Session panel sections. */
import { useState, type DragEvent, type ReactNode } from 'react'
import {
  Button,
  IconChevronDownOutlineRegular,
  IconChevronUpOutlineRegular,
  IconDragHandleOutlineRegular,
  IconPinOutlineRegular,
  IconRefreshOutlineRegular,
  IconSlidersTwoOutlineMedium,
  Tooltip,
  useRowDragPreview,
} from '@deepseek-ai/dsh-client-ui-primitives/client'
import type { PropsRuntime } from '@deepseek-ai/dsh-client-ui-slots/client'
import { ENVIRONMENT_SECTION_ID } from './sections.ts'
import type { SessionPanelSection, SessionPanelSettingsProps } from './slots.ts'
import css from './SessionPanelSettings.module.css'

/** Stable id of the Session panel Settings section. */
export const SESSION_PANEL_SETTINGS_ID = 'session-panel'

interface DropTarget {
  readonly id: string
  readonly placement: 'before' | 'after'
}

type Translate = SessionPanelSettingsProps['t']

function rowHalf(event: DragEvent<HTMLElement>): DropTarget['placement'] {
  const { top, height } = event.currentTarget.getBoundingClientRect()
  return event.clientY < top + height / 2 ? 'before' : 'after'
}

/** Props for the reusable section-order editor list. */
export interface SessionPanelOrderListProps {
  readonly sections: readonly SessionPanelSection[]
  readonly hasCustomOrder: boolean
  readonly moveSection: (id: string, target: string, placement: 'before' | 'after') => void
  readonly resetSectionOrder: () => void
  readonly t: Translate
  readonly compact?: boolean
}

/**
 * Drag-and-drop and button-accessible reorder list over the full Session panel
 * section roster, including sections currently hidden while empty in chat.
 */
export function SessionPanelOrderList({
  sections, hasCustomOrder, moveSection, resetSectionOrder, t, compact = false,
}: SessionPanelOrderListProps): ReactNode {
  const preview = useRowDragPreview(css.dragPreview as string)
  const [dragged, setDragged] = useState<string>()
  const [target, setTarget] = useState<DropTarget>()
  const movableCount = sections.filter(section => section.id !== ENVIRONMENT_SECTION_ID).length
  const canDrag = movableCount >= 2

  const clearDrag = (): void => {
    setDragged(undefined)
    setTarget(undefined)
  }

  const placementOver = (id: string, event: DragEvent<HTMLElement>): DropTarget['placement'] =>
    id === ENVIRONMENT_SECTION_ID ? 'after' : rowHalf(event)

  const listBlock = sections.length === 0
    ? <p className={css.empty}>{t('orderSettings.empty')}</p>
    : (
      <ol className={css.list} data-session-panel-order-list="">
        {sections.map((section, index) => {
          const isFixed = section.id === ENVIRONMENT_SECTION_ID
          const previous = index > 0 ? sections[index - 1] : undefined
          const next = index < sections.length - 1 ? sections[index + 1] : undefined
          const canMoveUp = !isFixed && previous !== undefined && previous.id !== ENVIRONMENT_SECTION_ID
          const canMoveDown = !isFixed && next !== undefined
          const rowClass = [css.row, isFixed ? css.rowFixed : canDrag ? css.rowMovable : ''].filter(Boolean).join(' ')
          return (
            <li
              key={section.id}
              className={rowClass}
              draggable={!isFixed && canDrag}
              data-session-panel-order-item={section.id}
              data-dragging={dragged === section.id ? '' : undefined}
              data-drop-target={target?.id === section.id ? target.placement : undefined}
              onDragStart={(event) => {
                if (isFixed || !canDrag) {
                  event.preventDefault()
                  return
                }
                event.dataTransfer.effectAllowed = 'move'
                event.dataTransfer.setData('application/x-dsh-session-panel-section', section.id)
                setDragged(section.id)
                preview.start(event, event.currentTarget)
              }}
              onDragOver={(event) => {
                if (dragged === undefined) return
                event.preventDefault()
                event.dataTransfer.dropEffect = 'move'
                const nextTarget: DropTarget | undefined = dragged === section.id
                  ? undefined
                  : { id: section.id, placement: placementOver(section.id, event) }
                setTarget(current => (
                  current?.id === nextTarget?.id && current?.placement === nextTarget?.placement ? current : nextTarget
                ))
              }}
              onDragLeave={(event) => {
                const rect = event.currentTarget.getBoundingClientRect()
                const inside = event.clientX >= rect.left && event.clientX < rect.right
                  && event.clientY >= rect.top && event.clientY < rect.bottom
                if (!inside) setTarget(current => (current?.id === section.id ? undefined : current))
              }}
              onDrop={(event) => {
                if (dragged === undefined) return
                event.preventDefault()
                const placement = placementOver(section.id, event)
                const moving = dragged
                preview.clear()
                clearDrag()
                if (moving !== section.id) moveSection(moving, section.id, placement)
              }}
              onDragEnd={() => {
                if (preview.clear()) clearDrag()
              }}
            >
              <span className={css.leadIcon} aria-hidden="true">
                {isFixed
                  ? <IconPinOutlineRegular size={14} />
                  : <IconDragHandleOutlineRegular size={14} />}
              </span>
              <span className={css.index} aria-hidden="true">{index + 1}</span>
              <span className={css.rowLabel} title={section.label}>{section.label}</span>
              {isFixed
                ? <span className={css.pinnedTag}>{t('orderSettings.pinnedFirst')}</span>
                : (
                  <div className={css.rowActions}>
                    <Tooltip label={t('orderSettings.moveUp', { label: section.label })} side="top" portal>
                      <button
                        type="button"
                        className={css.moveButton}
                        draggable={false}
                        disabled={!canMoveUp}
                        aria-label={t('orderSettings.moveUp', { label: section.label })}
                        onDragStart={(event) => { event.stopPropagation() }}
                        onClick={() => {
                          if (previous !== undefined && previous.id !== ENVIRONMENT_SECTION_ID) {
                            moveSection(section.id, previous.id, 'before')
                          }
                        }}
                      >
                        <IconChevronUpOutlineRegular size={14} aria-hidden="true" />
                      </button>
                    </Tooltip>
                    <Tooltip label={t('orderSettings.moveDown', { label: section.label })} side="top" portal>
                      <button
                        type="button"
                        className={css.moveButton}
                        draggable={false}
                        disabled={!canMoveDown}
                        aria-label={t('orderSettings.moveDown', { label: section.label })}
                        onDragStart={(event) => { event.stopPropagation() }}
                        onClick={() => {
                          if (next !== undefined) moveSection(section.id, next.id, 'after')
                        }}
                      >
                        <IconChevronDownOutlineRegular size={14} aria-hidden="true" />
                      </button>
                    </Tooltip>
                  </div>
                )}
            </li>
          )
        })}
      </ol>
    )

  return (
    <div className={compact ? css.modalBody : css.card}>
      <div className={css.cardTopRow}>
        <div className={css.cardHeading}>
          <h3 className={css.cardTitle}>{t('orderSettings.cardTitle')}</h3>
          <span className={css.cardCount}>{t('orderSettings.count', { count: sections.length })}</span>
        </div>
        <Button
          variant="outline"
          size="sm"
          icon={<IconRefreshOutlineRegular size={14} aria-hidden="true" />}
          disabled={!hasCustomOrder}
          data-session-panel-order-reset=""
          onClick={resetSectionOrder}
        >
          {t('orderSettings.reset')}
        </Button>
      </div>
      {listBlock}
    </div>
  )
}

/** Standalone Settings section rendered inside the host Settings dialog. */
export function SessionPanelSettings({
  useSections, useHasCustomOrder, moveSection, resetSectionOrder, t,
}: SessionPanelSettingsProps): ReactNode {
  const sections = useSections(current => current)
  const hasCustomOrder = useHasCustomOrder(current => current)
  return (
    <section className={css.section} data-session-panel-settings-page="">
      <header className={css.header}>
        <h2 className={css.title}>{t('orderSettings.title')}</h2>
        <p className={css.description}>{t('orderSettings.description')}</p>
      </header>
      <SessionPanelOrderList
        sections={sections}
        hasCustomOrder={hasCustomOrder}
        moveSection={moveSection}
        resetSectionOrder={resetSectionOrder}
        t={t}
      />
    </section>
  )
}

/** Navigation icon of the Session panel Settings section. */
export function SessionPanelSettingsIcon({ size }: PropsRuntime<'settings.section.icon'>): ReactNode {
  return <IconSlidersTwoOutlineMedium size={size} aria-hidden="true" />
}
