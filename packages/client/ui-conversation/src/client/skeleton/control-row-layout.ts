/** Content-sized model collapse for the composer's two control groups. */

/**
 * Collapse the model text only when the expanded controls cannot share a line.
 * The model seat consumes the row's inherited display variables; wrapping remains
 * available when even the icon cannot fit. Mutations and font loads are measured
 * synchronously; a size notification is measured in the next animation frame, because
 * the toggle resizes the observed row and the browser reports a loop when that happens
 * inside the notification.
 * @param row - Composer control row with its leading and trailing groups.
 * @param onCompactChange - Publish the row's spacing breakpoint independently of model text collapse.
 * @returns Disconnect the layout observers and font listener.
 */
export function observeControlRow(row: HTMLElement, onCompactChange?: (compact: boolean) => void): () => void {
  let compact: boolean | undefined
  let frame: number | undefined
  const measure = (): void => {
    if (frame !== undefined) {
      cancelAnimationFrame(frame)
      frame = undefined
    }
    // Always measure expanded, unwrapped single-line demand, including text changed while collapsed.
    if (row.hasAttribute('data-model-compact')) row.removeAttribute('data-model-compact')
    row.setAttribute('data-measuring', '')
    let available = 0
    let needed = 0
    try {
      const style = getComputedStyle(row)
      available = row.getBoundingClientRect().width
        - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight)
      const widths = Array.from(row.children, child => child.getBoundingClientRect().width)
        .filter(width => width > 0)
      const columnGap = parseFloat(style.columnGap) || 0
      needed = widths.reduce((sum, width) => sum + width, 0)
        + Math.max(0, widths.length - 1) * columnGap
    } finally {
      row.removeAttribute('data-measuring')
    }
    if (needed > available) row.setAttribute('data-model-compact', '')
    // A hidden composer has no usable measurement yet. Keep the last visible layout.
    if (available > 0 && compact !== (available <= 560)) {
      compact = available <= 560
      onCompactChange?.(compact)
    }
  }
  const resize = new ResizeObserver(() => {
    frame ??= requestAnimationFrame(() => {
      frame = undefined
      measure()
    })
  })
  resize.observe(row)
  for (const child of row.children) resize.observe(child)
  const mutation = new MutationObserver(measure)
  mutation.observe(row, {
    subtree: true, childList: true, characterData: true,
    attributes: true, attributeFilter: ['hidden'],
  })
  const fonts = document.fonts
  fonts.addEventListener('loadingdone', measure)
  measure()
  return () => {
    if (frame !== undefined) cancelAnimationFrame(frame)
    resize.disconnect()
    mutation.disconnect()
    fonts.removeEventListener('loadingdone', measure)
  }
}
