/** Title content shared by strip chips and floating-panel headers. */
import type { ReactNode } from 'react'
import css from './dockkit.module.css'

/** The chip stylesheet fades the trailing edge without measuring the title. */
export function TabTitle({ children, title }: { readonly children: ReactNode; readonly title?: string | undefined }): ReactNode {
  return <span className={css.tabTitle} title={title} data-dockkit-tab-title>{children}</span>
}
