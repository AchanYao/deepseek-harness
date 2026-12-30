/** Inline disclosure for auxiliary composer controls. The entries stay mounted in their own slots. */
import { useEffect, useState, type RefObject } from 'react'

function collectLayoutChildren(parent: Element, out: Element[]): void {
  for (const child of Array.from(parent.children)) {
    if (getComputedStyle(child).display === 'contents') {
      collectLayoutChildren(child, out)
    } else {
      out.push(child)
    }
  }
}

/** Measure whether the unfolded dock wraps onto a second line or overflows horizontally. */
function isDockOverflowing(dock: HTMLElement): boolean {
  dock.setAttribute('data-dock-measuring', '')
  try {
    const dockRect = dock.getBoundingClientRect()
    if (dockRect.width <= 0) return false
    if (dock.scrollWidth > dock.clientWidth + 1) return true
    const style = getComputedStyle(dock)
    const paddingRight = parseFloat(style.paddingRight) || 0
    const contentRightLimit = dockRect.right - paddingRight
    const items: Element[] = []
    collectLayoutChildren(dock, items)
    let minBottom = Infinity
    let maxTop = -Infinity
    for (const item of items) {
      const itemStyle = getComputedStyle(item)
      if (itemStyle.display === 'none' || itemStyle.position === 'absolute' || itemStyle.position === 'fixed') {
        continue
      }
      const rect = item.getBoundingClientRect()
      if (rect.width <= 0 && rect.height <= 0) continue
      if (rect.right > contentRightLimit + 1) return true
      if (rect.bottom < minBottom) minBottom = rect.bottom
      if (rect.top > maxTop) maxTop = rect.top
    }
    return minBottom !== Infinity && maxTop >= minBottom - 1
  } finally {
    dock.removeAttribute('data-dock-measuring')
  }
}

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
): { count: number; folded: boolean; dockOnly: boolean; toggle: () => void } {
  const [count, setCount] = useState(0)
  const [dockOnly, setDockOnly] = useState(false)
  const [expanded, setExpanded] = useState(false)
  useEffect(() => {
    const row = rowRef.current
    const dock = dockRef.current
    if (row === null || dock === null) return
    let frame: number | undefined
    const toolRoots = Array.from(row.querySelectorAll('[data-composer-tools]'))
    const measure = () => {
      if (frame !== undefined) {
        cancelAnimationFrame(frame)
        frame = undefined
      }
      const foldDockOnly = !compact && isDockOverflowing(dock)
      if (!compact && !foldDockOnly) {
        setCount(0)
        setDockOnly(false)
        setExpanded(false)
        return
      }
      const roots = foldDockOnly ? [dock] : [...toolRoots, dock]
      const controls = roots.flatMap(root => Array.from(root.querySelectorAll('[data-composer-auxiliary]')))
        .filter(control => control.closest('[hidden]') === null)
      setCount(controls.length)
      setDockOnly(foldDockOnly)
      // A resize or a second reading must not hide the focused control or an open panel's anchor.
      if (controls.length < 2) setExpanded(false)
      else if (controls.some(control => control.contains(document.activeElement)
        || control.matches('[aria-expanded="true"]') || control.querySelector('[aria-expanded="true"]') !== null)) {
        setExpanded(true)
      }
    }
    const scheduleMeasure = () => {
      frame ??= requestAnimationFrame(() => {
        frame = undefined
        measure()
      })
    }
    const observer = new MutationObserver((records) => {
      if (records.some(record => record.type !== 'characterData')) {
        measure()
      } else {
        scheduleMeasure()
      }
    })
    for (const root of [...toolRoots, dock]) {
      observer.observe(root, {
        childList: true,
        subtree: true,
        characterData: true,
        attributeFilter: ['data-composer-auxiliary', 'hidden'],
      })
    }
    const resize = typeof ResizeObserver === 'undefined'
      ? null
      : new ResizeObserver(scheduleMeasure)
    resize?.observe(dock)
    if (dock.parentElement !== null) resize?.observe(dock.parentElement)
    measure()
    return () => {
      if (frame !== undefined) cancelAnimationFrame(frame)
      observer.disconnect()
      resize?.disconnect()
      setCount(0)
      setDockOnly(false)
      setExpanded(false)
    }
  }, [compact, sessionId, rowRef, dockRef])
  const active = compact || dockOnly
  return {
    count: active ? count : 0,
    folded: active && count > 1 && !expanded,
    dockOnly,
    toggle: () => { setExpanded(value => !value) },
  }
}
