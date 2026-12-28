import type { HTMLAttributes } from 'react'
import { useCallback, useEffect, useLayoutEffect, useRef } from 'react'
import { createPortal } from 'react-dom'
import { IconCloseOutlineRegular } from './icons/index.tsx'
import { menuPopupSelector, useModalLayer } from './useModalLayer.ts'
import css from './ImageLightbox.module.css'

/** Lightbox strings the owner resolves from its own locale namespace. */
export interface ImageLightboxLabels {
  /** Accessible name of the preview dialog. */
  dialog: string
  /** Accessible label of the close control. */
  close: string
}

/**
 * Document-level original-image preview opened by clicking a thumbnail.
 * Closes on Escape, backdrop press, or the close control, and restores focus
 * to the opener on unmount. Rendered through a body portal: an opener inside
 * a transformed or filtered ancestor would otherwise trap the fixed backdrop
 * in that ancestor's box instead of covering the viewport.
 *
 * @param props.src - the original image URL.
 * @param props.alt - the image's alt text.
 * @param props.labels - dialog and close-control strings.
 * @param props.contextMenuProps - optional original-image gesture bindings.
 * @param props.onClose - dismiss callback owned by the opener.
 * @returns the modal preview dialog.
 */
export function ImageLightbox({ src, alt, labels, onClose, contextMenuProps }: {
  src: string
  alt: string
  labels: ImageLightboxLabels
  onClose: () => void
  contextMenuProps?: Pick<HTMLAttributes<HTMLElement>, 'onContextMenu' | 'onKeyDown' | 'tabIndex'> | undefined
}) {
  const backdropRef = useRef<HTMLDivElement | null>(null)
  const closeRef = useRef<HTMLButtonElement | null>(null)
  const latestOnClose = useRef(onClose)
  useLayoutEffect(() => { latestOnClose.current = onClose }, [onClose])

  const handleLayerClose = useCallback(() => {
    // A portaled image menu owns Escape until it returns focus.
    if (document.activeElement?.closest(menuPopupSelector)) return
    latestOnClose.current()
  }, [])

  useModalLayer(backdropRef, true, handleLayerClose)

  useEffect(() => {
    const focusableSelector = 'button:not(:disabled), [tabindex="0"]'
    const onKeyDown = (event: globalThis.KeyboardEvent): void => {
      // A portaled image menu owns Escape and Tab until it returns focus.
      if (event.defaultPrevented || event.isComposing || event.ctrlKey || event.altKey || event.metaKey
        || document.activeElement?.closest(menuPopupSelector)) return
      if (event.key === 'Escape' && !event.shiftKey) {
        event.preventDefault()
        event.stopPropagation()
        if (!event.repeat) latestOnClose.current()
        return
      }
      if (event.key === 'Tab') {
        const dialog = backdropRef.current
        if (dialog === null) return
        const items = [...dialog.querySelectorAll<HTMLElement>(focusableSelector)]
          .filter(item => !item.closest('[inert], [hidden]'))
        if (items.length === 0) return
        const active = document.activeElement instanceof HTMLElement ? document.activeElement : null
        const idx = active === null ? -1 : items.indexOf(active)
        event.preventDefault()
        const next = idx === -1
          ? (event.shiftKey ? items.at(-1) : items[0])
          : items[(idx + (event.shiftKey ? -1 : 1) + items.length) % items.length]
        next?.focus()
      }
    }
    window.addEventListener('keydown', onKeyDown, true)
    return () => { window.removeEventListener('keydown', onKeyDown, true) }
  }, [])

  return createPortal(
    <div
      ref={backdropRef}
      className={css.backdrop}
      role="dialog"
      aria-modal="true"
      aria-label={labels.dialog}
    >
      <div className={css.stage}>
        <div className={css.mask} aria-hidden="true" onMouseDown={onClose} />
        <img className={css.image} src={src} alt={alt} {...contextMenuProps} />
        <button ref={closeRef} type="button" className={css.close} data-modal-autofocus aria-label={labels.close} onClick={onClose}>
          <IconCloseOutlineRegular size={16} />
        </button>
      </div>
    </div>,
    document.body,
  )
}
