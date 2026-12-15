/** Inline disclosure for auxiliary composer controls. The entries stay mounted in their own slots. */
import { useEffect, useState, type RefObject } from 'react'

/**
 * Count rendered controls, not registrations: list entries can independently return null as readings arrive.
 * @param rowRef - Toolbar containing the left and right tool slots.
 * @param dockRef - Ambient dock below the card, never the pending-interaction dock above it.
 * @param compact - Whether a disclosure is available in this layout.
 * @param sessionId - The Session whose disclosure is open.
 * @returns The rendered count and the inline disclosure controls.
 */
export function useComposerExtras(
  rowRef: RefObject<HTMLElement | null>, dockRef: RefObject<HTMLElement | null>,
  compact: boolean, sessionId: string | undefined,
): { count: number; folded: boolean; toggle: () => void } {
  const [count, setCount] = useState(0)
  const [expanded, setExpanded] = useState(false)
  useEffect(() => {
    const row = rowRef.current
    const dock = dockRef.current
    if (!compact || row === null || dock === null) return
    const roots = [...row.querySelectorAll('[data-composer-tools]'), dock]
    const measure = () => {
      const controls = roots.flatMap(root => Array.from(root.querySelectorAll('[data-composer-auxiliary]')))
        .filter(control => control.closest('[hidden]') === null)
      setCount(controls.length)
      // A resize or a second reading must not hide the focused control or an open panel's anchor.
      if (controls.length < 2) setExpanded(false)
      else if (controls.some(control => control.contains(document.activeElement)
        || control.matches('[aria-expanded="true"]') || control.querySelector('[aria-expanded="true"]') !== null)) {
        setExpanded(true)
      }
    }
    const observer = new MutationObserver(measure)
    for (const root of roots) {
      observer.observe(root, { childList: true, subtree: true, attributeFilter: ['data-composer-auxiliary', 'hidden'] })
    }
    measure()
    return () => {
      observer.disconnect()
      setCount(0)
      setExpanded(false)
    }
  }, [compact, sessionId, rowRef, dockRef])
  return {
    count: compact ? count : 0,
    folded: compact && count > 1 && !expanded,
    toggle: () => { setExpanded(value => !value) },
  }
}
