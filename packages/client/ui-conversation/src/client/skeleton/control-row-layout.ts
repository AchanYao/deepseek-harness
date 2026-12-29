/** Content-sized model collapse for the composer's two control groups. */

/**
 * Collapse the model text only when the expanded controls cannot share a line.
 * The model slot supplies display variables to its occupant; wrapping remains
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
  let compactReleaseWidth = 0
  let frame: number | undefined
  const measureWidth = (): { available: number; needed: number } => {
    const style = getComputedStyle(row)
    const available = row.getBoundingClientRect().width
      - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight)
    const widths = Array.from(row.children, child => child.getBoundingClientRect().width)
      .filter(width => width > 0)
    const columnGap = parseFloat(style.columnGap) || 0
    const needed = widths.reduce((sum, width) => sum + width, 0)
      + Math.max(0, widths.length - 1) * columnGap
    return { available, needed }
  }
  const measure = (): void => {
    if (frame !== undefined) {
      cancelAnimationFrame(frame)
      frame = undefined
    }
    // Always measure expanded, unwrapped single-line demand, including text changed while collapsed.
    if (row.hasAttribute('data-model-compact')) row.removeAttribute('data-model-compact')
    if (row.hasAttribute('data-model-caption-compact')) row.removeAttribute('data-model-caption-compact')
    row.setAttribute('data-measuring', '')
    let available = 0
    let needed = 0
    let captionCompactFits = false
    try {
      ;({ available, needed } = measureWidth())
      if (needed > available && available > 0) {
        // Hide only the secondary effort caption first before collapsing the model name to an icon.
        row.setAttribute('data-model-caption-compact', '')
        const withoutCaption = measureWidth().needed
        if (withoutCaption <= available) {
          captionCompactFits = true
        } else {
          row.removeAttribute('data-model-caption-compact')
        }
      }
    } finally {
      row.removeAttribute('data-measuring')
    }
    if (needed > available && !captionCompactFits) row.setAttribute('data-model-compact', '')
    // A hidden composer has no usable measurement yet. Keep the last visible layout.
    if (available > 0) {
      let nextCompact: boolean
      if (available <= 560) {
        compactReleaseWidth = 0
        nextCompact = true
      } else if (compact !== true && needed > available) {
        // Compact secondary plugin controls when single-line demand exceeds available width,
        // remembering the expanded demand so shrinking plugins does not oscillate back.
        compactReleaseWidth = needed
        nextCompact = true
      } else if (compact === true && compactReleaseWidth > 0 && available <= compactReleaseWidth) {
        nextCompact = true
      } else {
        compactReleaseWidth = 0
        nextCompact = false
      }
      if (compact !== nextCompact) {
        compact = nextCompact
        onCompactChange?.(compact)
      }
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
