import { Fragment, useEffect, useLayoutEffect, useRef, useState } from 'react'
import type { CSSProperties, ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { IconCheckCircleOutlineRegular } from './icons/index.tsx'
import css from './Toast.module.css'

/** Full-opacity hold before the fade starts, when the owner names none. */
const HOLD_MS = 3000
/** Fade duration. Must agree with the stylesheet's toast-fade duration. */
const FADE_MS = 1000
/** Minimum horizontal margin between an anchored toast and the viewport edges. */
const VIEWPORT_MARGIN_PX = 24
/** Vertical gap between concurrent stacked toasts. */
const STACK_GAP_PX = 8
/** Fallback banner height when layout measurement is unavailable. */
const FALLBACK_TOAST_HEIGHT_PX = 46

interface MountedToast {
  readonly element: () => HTMLDivElement | null
  readonly setOffset: (offset: number) => void
}

const activeToasts: MountedToast[] = []

function updateToastStack(): void {
  let offset = 0
  for (const entry of activeToasts) {
    entry.setOffset(offset)
    const measured = entry.element()?.getBoundingClientRect().height ?? 0
    offset += (measured > 0 ? measured : FALLBACK_TOAST_HEIGHT_PX) + STACK_GAP_PX
  }
}

/**
 * Transient top-center banner: slides in, holds at full opacity, fades out,
 * then reports done so the owner can unmount it. Re-showing the same text
 * restarts the cycle when the owner remounts the component (key it by a
 * per-show sequence). Rendered through a body portal so an owner inside a
 * transformed or filtered ancestor cannot trap the fixed banner in that
 * ancestor's box.
 * With unchanged holdMs, parent rerenders do not extend the lifetime.
 * Completion calls the latest onDone handler; fully faded actions receive no input.
 *
 * The hold is the owner's to set, because how long a banner has to stay
 * depends on how much there is to read: a one-line limit lands in the default
 * window, while a failure that names what broke does not. One value drives
 * both the unmount timer and the stylesheet's fade delay — the stylesheet
 * reads it as a custom property — so the two can no longer disagree and leave
 * the banner unmounting mid-fade.
 * @param props.text - resolved banner copy; the owner passes localized text.
 * @param props.icon - optional leading glyph (e.g. a warning icon); ignored
 * under `tone="success"`, which brings its own glyph.
 * @param props.tone - 'success' renders the design's circled green check as
 * the leading glyph; omitted, the icon seat keeps its warning tint.
 * @param props.actions - optional inline actions continuing the sentence:
 * each renders its plain-text `prefix` (a connective like 或) followed by its
 * localized `label` as blue clickable text, flowing after `text` as one
 * sentence. Each press is the owner's to handle (e.g. undo the reported
 * change, then unmount the toast). The banner surface stays click-through —
 * only the action text takes the pointer.
 * @param props.holdMs - full-opacity hold before the fade; defaults to 3000.
 * @param props.anchor - optional element whose horizontal center the banner
 * follows (e.g. the composer card, so the banner centers over the chat column
 * rather than the whole window); omitted, it centers on the viewport.
 * @param props.onDone - called once the fade completes; unmount the toast here.
 * @returns the floating banner.
 */
export function Toast({ text, icon, tone, anchor, holdMs = HOLD_MS, actions, onDone }: {
  text: string
  icon?: ReactNode
  tone?: 'success'
  anchor?: HTMLElement | null
  holdMs?: number
  actions?: readonly { label: string; prefix?: string; onClick: () => void }[]
  onDone: () => void
}) {
  const latestOnDone = useRef(onDone)
  useLayoutEffect(() => { latestOnDone.current = onDone }, [onDone])
  useEffect(() => {
    const timer = setTimeout(() => { latestOnDone.current() }, holdMs + FADE_MS)
    return () => { clearTimeout(timer) }
  }, [holdMs])
  const bannerRef = useRef<HTMLDivElement | null>(null)
  const [stackOffset, setStackOffset] = useState(0)
  useLayoutEffect(() => {
    const entry: MountedToast = {
      element: () => bannerRef.current,
      setOffset: setStackOffset,
    }
    activeToasts.push(entry)
    updateToastStack()
    return () => {
      const idx = activeToasts.indexOf(entry)
      if (idx !== -1) activeToasts.splice(idx, 1)
      updateToastStack()
    }
  }, [])
  // Anchor-centered placement re-measures on window resizes and clamps to the
  // viewport with VIEWPORT_MARGIN_PX clearance so narrow right-pane anchors
  // cannot clip the banner off the right edge.
  const [left, setLeft] = useState<number | null>(null)
  useLayoutEffect(() => {
    if (anchor == null) {
      setLeft(null)
      return
    }
    const measure = (): void => {
      const rect = anchor.getBoundingClientRect()
      const raw = rect.left + rect.width / 2
      const vw = window.innerWidth
      const bannerWidth = bannerRef.current?.getBoundingClientRect().width ?? 0
      const half = Math.min(bannerWidth, Math.max(0, vw - VIEWPORT_MARGIN_PX * 2)) / 2
      const clamped = vw > VIEWPORT_MARGIN_PX * 2
        ? Math.min(vw - VIEWPORT_MARGIN_PX - half, Math.max(VIEWPORT_MARGIN_PX + half, raw))
        : raw
      setLeft(clamped)
    }
    measure()
    window.addEventListener('resize', measure)
    return () => { window.removeEventListener('resize', measure) }
  }, [anchor, text])
  return createPortal(
    <div
      ref={bannerRef}
      className={css.toast}
      role="alert"
      style={{
        ...left === null ? {} : { left },
        ...stackOffset === 0 ? {} : { '--dsh-toast-offset': `${String(stackOffset)}px` },
        '--dsh-toast-hold': `${String(holdMs)}ms`,
      } as CSSProperties}
    >
      {tone === 'success'
        ? <span className={`${css.icon} ${css.success}`} aria-hidden><IconCheckCircleOutlineRegular /></span>
        : icon !== undefined && <span className={css.icon} aria-hidden>{icon}</span>}
      <span className={css.text}>
        {text}
        {actions?.map(action => (
          <Fragment key={action.label}>
            {action.prefix}
            <button type="button" className={css.action} onClick={action.onClick}>
              {action.label}
            </button>
          </Fragment>
        ))}
      </span>
    </div>,
    document.body,
  )
}
