/** Turn changes use a compact single-file card or a default-collapsed single-line header with a file list. */
import { memo, useCallback, useEffect, useId, useRef, useState, type RefObject } from 'react'
import { resolveWorkspacePath } from '@deepseek-ai/dsh-util-workspace-path'
import { FileTypeIcon, HoverCard, IconChevronDownOutlineRegular } from '@deepseek-ai/dsh-client-ui-primitives/client'
import type { InjectFace, PropsLocale, SessionStandardProps } from '@deepseek-ai/dsh-client-ui-slots/client'
import { changesDiffUrl, type ChangesSummary } from '../changes.ts'
import type { DeliverablesInjected } from './Deliverables.tsx'
import { FileDiff } from './FileDiff.tsx'
import diffCss from './FileDiff.module.css'
import { basename } from './turn-deliverables.ts'
import type { NS } from './locales.ts'
import css from './ChangedFiles.module.css'

type PreviewProps = Pick<InjectFace<DeliverablesInjected>, 'useChangesDiff' | 'loadChangesDiff'>
  & Pick<SessionStandardProps, 'sessionId'>

type ChangedFileEntry = ChangesSummary['files'][number]

const GROUPED = new Intl.NumberFormat('en-US')

/** Added and deleted line counts in the card's colors. */
function Counts({ added, deleted, t }: { added: number; deleted: number } & PropsLocale<typeof NS>) {
  return <>
    <span className={css.added}>{t('changes.added', { count: GROUPED.format(added) })}</span>
    <span className={css.deleted}>{t('changes.deleted', { count: GROUPED.format(deleted) })}</span>
  </>
}

/** Per-file status text or line-count pair. */
function FileStat({ binary, oversized, added, deleted, t }: {
  binary?: boolean | undefined
  oversized?: boolean | undefined
  added: number
  deleted: number
} & PropsLocale<typeof NS>) {
  if (binary === true) return t('changes.binary')
  if (oversized === true) return t('changes.oversized')
  return <Counts t={t} added={added} deleted={deleted} />
}

/** One expandable file entry with 500ms hover diff preview and click-to-review action. */
const ChangedFileRow = memo(function ChangedFileRow({
  file, index, cwd, seq, cardRef, pathDescriptionId, sessionId, openReview, useChangesDiff, loadChangesDiff, t,
}: {
  file: ChangedFileEntry
  index: number
  cwd: string
  seq: number
  cardRef: RefObject<HTMLDivElement | null>
  pathDescriptionId: string
  openReview: (index: number) => void
} & PropsLocale<typeof NS> & PreviewProps) {
  const handleClick = useCallback((): void => { openReview(index) }, [openReview, index])
  const resolvedPath = resolveWorkspacePath(cwd, file.path)
  return <li>
    <HoverCard variant="preview" widthAnchorRef={cardRef} openDelayMs={500}
      content={<ChangedFilePreview sessionId={sessionId} seq={seq} index={index}
        display={resolvedPath} useChangesDiff={useChangesDiff} loadChangesDiff={loadChangesDiff} t={t} />}
      anchor={<button type="button" className={css.row}
        aria-label={t('changes.viewDiff', { name: file.display })}
        aria-describedby={`${pathDescriptionId}-${index}`}
        onClick={handleClick}>
        <span className={css.path}>{file.display}</span>
        <span className={css.counts}>
          <FileStat t={t} binary={file.binary} oversized={file.oversized} added={file.added} deleted={file.deleted} />
        </span>
      </button>} />
    <span id={`${pathDescriptionId}-${index}`} hidden>{resolvedPath}</span>
  </li>
})

/**
 * Render one turn's changed files. A single file renders a direct review header with a 500ms hover preview.
 * Multiple files collapse by default into a compact single-line header that toggles the file list; each row
 * preserves its 500ms hover preview and opens the turn's review in the right Sidebar.
 * @param props - the recorded summary, the review opener, and localized copy.
 * @returns the card.
 */
export function ChangedFiles({ changes, openReview, t, sessionId, useChangesDiff, loadChangesDiff }: {
  /** The served summary with the sequence of the event that announced it; paths resolve against its `cwd`. */
  changes: Pick<ChangesSummary, 'cwd' | 'files' | 'total' | 'added' | 'deleted'> & { seq: number }
  /** Open the turn's review on the file at an original summary index. */
  openReview: (index: number) => void
} & PropsLocale<typeof NS> & PreviewProps) {
  const cardRef = useRef<HTMLDivElement>(null)
  const pathDescriptionId = useId()
  const listId = useId()
  const [expanded, setExpanded] = useState(false)
  const openSingleReview = useCallback((): void => { openReview(0) }, [openReview])
  const toggleExpanded = useCallback((): void => { setExpanded(value => !value) }, [])
  const singleFile = changes.total === 1 ? changes.files[0] : undefined
  if (singleFile !== undefined) {
    const resolvedPath = resolveWorkspacePath(changes.cwd, singleFile.path)
    const header = <button type="button" className={css.header}
      aria-label={t('changes.viewDiff', { name: singleFile.display })}
      aria-describedby={pathDescriptionId}
      onClick={openSingleReview}>
      <span className={css.tile}>
        <FileTypeIcon path={singleFile.path} size={20} />
      </span>
      <span className={css.titles}>
        <span className={css.title}>{t('changes.singleTitle', { name: basename(singleFile.path) })}</span>
        <span className={css.stat}>
          <span className={css.statCounts}>
            <FileStat t={t} binary={singleFile.binary} oversized={singleFile.oversized}
              added={changes.added} deleted={changes.deleted} />
          </span>
          <span className={css.previewHint}>{t('presented.preview')}</span>
        </span>
      </span>
    </button>
    return <div ref={cardRef} className={css.card} data-changed-files data-turn-card data-single="true">
      <HoverCard variant="preview" widthAnchorRef={cardRef} openDelayMs={500} anchor={header}
        content={<ChangedFilePreview sessionId={sessionId} seq={changes.seq} index={0}
          display={resolvedPath} useChangesDiff={useChangesDiff}
          loadChangesDiff={loadChangesDiff} t={t} />} />
      <span id={pathDescriptionId} hidden>{resolvedPath}</span>
    </div>
  }
  const hasList = changes.files.length > 0
  return <div ref={cardRef} className={css.card} data-changed-files data-turn-card data-expanded={expanded || undefined}>
    <button
      type="button"
      className={css.compactHeader}
      aria-expanded={expanded}
      aria-controls={hasList ? listId : undefined}
      onClick={toggleExpanded}
    >
      <span className={css.compactMain}>
        <span className={css.compactIcon} aria-hidden="true">
          <FileTypeIcon kind="code" size={16} />
        </span>
        <span className={css.compactTitle}>{t('changes.title', { count: String(changes.total) })}</span>
        <span className={css.compactStat}>
          <Counts t={t} added={changes.added} deleted={changes.deleted} />
        </span>
      </span>
      <span className={css.chevron} aria-hidden="true">
        <IconChevronDownOutlineRegular />
      </span>
    </button>
    {expanded && hasList && <ul id={listId} className={css.list}>
      {changes.files.map((file, index) => (
        <ChangedFileRow
          key={file.display}
          file={file}
          index={index}
          cwd={changes.cwd}
          seq={changes.seq}
          cardRef={cardRef}
          pathDescriptionId={pathDescriptionId}
          sessionId={sessionId}
          openReview={openReview}
          useChangesDiff={useChangesDiff}
          loadChangesDiff={loadChangesDiff}
          t={t}
        />
      ))}
    </ul>}
  </div>
}

/** Mounted only while its hover card is open, so passing over a row does not read a comparison. */
function ChangedFilePreview({ sessionId, seq, index, display, useChangesDiff, loadChangesDiff, t }: PreviewProps & {
  seq: number
  index: number
  display: string
} & PropsLocale<typeof NS>) {
  const state = useChangesDiff(value => value[changesDiffUrl(sessionId, seq, index)])
  useEffect(() => {
    if (state === undefined) void loadChangesDiff(sessionId, seq, index)
  }, [state, sessionId, seq, index, loadChangesDiff])
  const retry = useCallback((): void => { void loadChangesDiff(sessionId, seq, index) }, [loadChangesDiff, sessionId, seq, index])
  return <div className={`${diffCss.root} ${css.preview}`} data-changes-hover-preview>
    <div className={diffCss.header}><span className={css.previewPath} data-changes-preview-path>{display}</span></div>
    <FileDiff state={state} split={false} wrap={false} t={t} retry={retry} />
  </div>
}
