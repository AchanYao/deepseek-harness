import type { ContextMenuTriggerProps } from '@deepseek-ai/dsh-client-ui-context-menu/client'
/** File identity, Sidebar preview, and contributed native actions for one delivery. */
import type { ReactNode } from 'react'
import { resolveWorkspacePath } from '@deepseek-ai/dsh-util-workspace-path'
import { FileTypeIcon, fileExtension } from '@deepseek-ai/dsh-client-ui-primitives/client'
import type { PropsLocale } from '@deepseek-ai/dsh-client-ui-slots/client'
import type { PresentedHost } from '../presented.ts'
import type { PresentedOpenPhase } from './present-open.ts'
import { basename, type PresentedPath } from './turn-deliverables.ts'
import type { NS } from './locales.ts'
import css from './Deliverables.module.css'

function cardDescription(description: string | undefined, extension: string): string | undefined {
  const text = description?.trim()
  if (!text || !extension) return text
  const suffix = /(?:\(([^()]*)\)|（([^（）]*)）)$/u.exec(text)
  const label = (suffix?.[1] ?? suffix?.[2])?.trim().replace(/^\./u, '')
  return label?.toLowerCase() === extension.toLowerCase() ? text.slice(0, suffix?.index).trimEnd() : text
}

/**
 * Render independent file actions without nesting buttons inside a clickable card.
 * @param props - durable file metadata, Sidebar preview, Host capabilities, gesture status, and localized copy.
 * @returns the file card and its anchored action menu.
 */
export function PresentedFileCard({ file, displayName, cwd, phase, host, onPreview, contextMenuProps, actions, t }: {
  file: PresentedPath
  displayName?: string
  cwd: string | undefined
  phase: PresentedOpenPhase | undefined
  host: PresentedHost | null
  onPreview: () => void
  contextMenuProps: ContextMenuTriggerProps
  actions: ReactNode
} & PropsLocale<typeof NS>) {
  const reveal = host?.fileManager ?? 'directory'
  const name = basename(file.path)
  const extension = fileExtension(name)
  const description = cardDescription(file.description, extension)
  const status = phase === undefined
    ? extension.toUpperCase() || t('presented.file')
    : t(reveal === 'directory' && phase === 'revealing' ? 'presented.directoryOpening'
      : reveal === 'directory' && phase === 'revealError' ? 'presented.directoryError' : `presented.${phase}`)
  return <div className={css.file} data-presented-file>
    <button type="button" className={css.cardPreview} title={resolveWorkspacePath(cwd, file.path)}
      aria-label={t('presented.previewCard', { name: file.path })} onClick={onPreview}
      {...contextMenuProps} />
    <span className={css.fileIcon}><FileTypeIcon path={file.path} size={20} /></span>
    <div className={css.fileBody}>
      <div className={css.details}>
        <span className={css.fileName}>{displayName ?? name}</span>
        {description && <details className={css.description} data-presented-description>
          <summary><span>{description}</span></summary>
        </details>}
        {(!description || phase !== undefined) && <span className={css.status} role={phase === undefined ? undefined : 'status'}
          data-error={phase === 'error' || phase === 'revealError' || phase === 'nativeUnavailable' ? true : undefined}>
          {status}
        </span>}
      </div>
      <div className={css.actions}>{actions}</div>
    </div>
  </div>
}
