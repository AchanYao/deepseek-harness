/** Inline physical-key recording and revision-aware command editing. */
import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react'
import clsx from 'clsx'
import { ShortcutKeys, focusWithoutRing, observeComposition } from '@deepseek-ai/dsh-client-ui-primitives/client'
import type { ShortcutBinding, ShortcutCommandId, ShortcutEdit, ShortcutRevision } from '@deepseek-ai/dsh-client-shortcuts/protocol'
import type { ShortcutCatalogEntry } from '@deepseek-ai/dsh-client-shortcuts/client'
import type { InjectFace, PropsLocale } from '@deepseek-ai/dsh-client-ui-slots/client'
import type { ReferenceInjected } from './Reference.tsx'
import { shortcutFailure, shortcutReadFailure } from './feedback.ts'
import css from './Reference.module.css'

type EditorInjected = ReferenceInjected
type EditorProps = InjectFace<EditorInjected> & PropsLocale<'shortcuts'> & {
  target: ShortcutCatalogEntry
  onClose(this: void): void
  onSaved(this: void): void
  onError(this: void, message: string): void
}

/**
 * Save ordinary combinations on release. Explicit Tab/Escape recordings require confirmation.
 * @param props - command, accepted snapshots, and storage/feedback callbacks.
 * @returns inline command controls; failures retain the draft and allow another recording.
 */
export function ShortcutEditor({ target, onClose, onSaved, onError, useCatalog, useConfig, useFixedCatalog,
  edit, recording, describeBinding, runtime, platform, t }:
EditorProps) {
  const config = useConfig(value => value)
  const catalog = useCatalog(value => value)
  const fixed = useFixedCatalog(value => value)
  const [revision, setRevision] = useState<ShortcutRevision>(config.revision)
  const [candidate, setCandidate] = useState<ShortcutBinding | null>(null)
  const [captured, setCaptured] = useState(false)
  const [mode, setMode] = useState<'quick' | 'special' | 'review'>('quick')
  const [busy, setBusy] = useState(false)
  const [nativeReady, setNativeReady] = useState(runtime === 'web')
  const [message, setMessage] = useState('')
  const [retry, setRetry] = useState<ShortcutBinding | null>(null)
  const descriptionId = useId()
  const recorder = useRef<HTMLButtonElement>(null)
  const mounted = useRef(true)
  const writing = useRef(false)
  /* v8 ignore next -- The effect installs reset before the recorder is enabled. */
  const restart = useRef(() => {})
  const desktopChords = runtime === 'desktop' && (platform === 'macos' || platform === 'windows')
  const targetId = target.id
  const stale = revision !== config.revision
  const report = (text: string): void => { setMessage(text); onError(text) }
  const save = async (operation: ShortcutEdit, reviewedRevision = revision): Promise<void> => {
    if (writing.current) return
    writing.current = true
    setBusy(true)
    const result = await edit(operation, reviewedRevision)
    if (!mounted.current) return
    writing.current = false
    setBusy(false)
    if (result.status === 'saved') onSaved()
    else { setRetry(operation.type === 'set' ? operation.binding : null); report(shortcutFailure(result, [...catalog, ...fixed], t, runtime)) }
  }
  const capture = (binding: ShortcutBinding, id: ShortcutCommandId): void => {
    setCandidate(binding); setCaptured(true); setRetry(null)
    const described = describeBinding(binding)
    const conflicts = described.conflicts.filter(value => value !== id)
      .map(value => [...catalog, ...fixed].find(row => row.id === value)?.label ?? value)
    if (described.issue !== null) {
      report(t(described.issue))
      return
    }
    if (conflicts.length > 0) { report(t('conflict', { commands: conflicts.join(', ') })); return }
    if (stale) { setRetry(binding); report(t('stale')); return }
    if (config.status !== 'ready') { report(config.status === 'loading' ? t('not-ready') : shortcutReadFailure(config, runtime, t)); return }
    void save({ type: 'set', id, binding })
  }
  const handlers = useRef({ capture, report, onClose, mode })
  useLayoutEffect(() => { handlers.current = { capture, report, onClose, mode } })
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])
  useEffect(() => {
    let disposed = false
    void recording(true).then(() => { if (!disposed) setNativeReady(true) }, () => { if (!disposed) handlers.current.report(t('native-failed')) })
    const composition = observeComposition(document)
    let pending: ShortcutBinding | null = null
    let dead = false
    let blocked = false
    const held = new Set<string>()
    const reset = (): void => { pending = null; held.clear(); blocked = false; dead = false }
    restart.current = reset
    const down = (event: KeyboardEvent): void => {
      if (composition.guards(event) || event.getModifierState('AltGraph')) { if (desktopChords) reset(); return }
      if (event.key === 'Escape' && !event.ctrlKey && !event.altKey && !event.metaKey && !event.shiftKey) {
        reset()
        event.preventDefault(); event.stopPropagation()
        if (!event.repeat && !writing.current) handlers.current.onClose()
        return
      }
      const commandDeadKey = runtime === 'web' && platform === 'macos' && document.activeElement === recorder.current
        && event.code === 'KeyN' && event.metaKey && event.altKey && !event.ctrlKey && !event.shiftKey
      if (event.key === 'Dead' && !commandDeadKey) { if (desktopChords) reset(); dead = true; return }
      if (dead) { dead = false; return }
      const modifiers = (['control', 'alt', 'shift', 'meta'] as const).filter(value => ({ control: event.ctrlKey,
        alt: event.altKey, shift: event.shiftKey, meta: event.metaKey })[value])
      if (document.activeElement !== recorder.current) return
      if (handlers.current.mode === 'review') return
      const special = handlers.current.mode === 'special'
      if (!special && (event.key === 'Tab' || event.key === 'Escape')) {
        reset()
        if (event.key === 'Tab' && !event.ctrlKey && !event.metaKey && !event.altKey) return
        event.preventDefault(); event.stopPropagation()
        if (!writing.current && !event.repeat) handlers.current.report(t('special-help'))
        return
      }
      event.preventDefault(); event.stopPropagation()
      if (writing.current || event.repeat) return
      if (/^(Control|Alt|Shift|Meta)(Left|Right)$/u.test(event.code)) {
        if (desktopChords && pending !== null) { reset(); setCandidate(null); setCaptured(false) }
        return
      }
      if (desktopChords) {
        held.add(event.code)
        if (blocked) return
        if (held.size > 2) {
          blocked = true; pending = null; handlers.current.report(t('too-many-keys')); return
        }
      }
      try {
        const codes: [string, ...string[]] = [event.code, ...desktopChords ? [...held].filter(value => value !== event.code) : []]
        pending = describeBinding({ code: codes[0], ...(codes[1] === undefined ? {} : { secondCode: codes[1] }), modifiers }).binding
        if (!special) setMode('quick')
        setCandidate(pending); setCaptured(desktopChords || special); setMessage(''); setRetry(null)
      } catch (_error) { blocked = desktopChords; pending = null; handlers.current.report(t('unsupported-key')) }
    }
    const up = (event: KeyboardEvent): void => {
      held.delete(event.code)
      if (desktopChords && document.activeElement === recorder.current) { event.preventDefault(); event.stopPropagation() }
      const binding = pending !== null && (pending.code === event.code || pending.secondCode === event.code
        || pending.modifiers.some(modifier => modifier === event.code.replace(/(Left|Right)$/u, '').toLowerCase())) ? pending : null
      if (binding !== null) { pending = null; blocked = desktopChords }
      // macOS can omit the character keyup while Command is held.
      if (desktopChords && (held.size === 0 || platform === 'macos' && /^Meta(Left|Right)$/u.test(event.code))) { held.clear(); blocked = false }
      if (binding === null) return
      if (handlers.current.mode === 'special') {
        setCandidate(binding)
        setMode('review')
        return
      }
      handlers.current.capture(binding, targetId)
    }
    const blur = (): void => {
      reset()
      if (handlers.current.mode === 'review') return
      setMode('quick')
      if (desktopChords) { setCandidate(null); setCaptured(false) }
    }
    const focus = (): void => { if (document.activeElement !== recorder.current) blur() }
    document.addEventListener('keydown', down, true)
    document.addEventListener('keyup', up, true)
    window.addEventListener('blur', blur)
    document.addEventListener('focusin', focus, true)
    document.addEventListener('compositionstart', blur, true)
    return () => {
      disposed = true
      composition.dispose()
      document.removeEventListener('keydown', down, true)
      document.removeEventListener('keyup', up, true)
      window.removeEventListener('blur', blur)
      document.removeEventListener('focusin', focus, true)
      document.removeEventListener('compositionstart', blur, true)
      void recording(false).catch(() => { /* The owning window may already be closed. */ })
    }
  }, [describeBinding, recording, t, targetId, runtime, platform, desktopChords])
  useEffect(() => {
    const element = recorder.current
    if (nativeReady && element !== null) focusWithoutRing(element)
  }, [nativeReady])
  const readonly = busy || stale || config.status !== 'ready'
  const begin = (next: 'quick' | 'special'): void => {
    if (writing.current) return
    restart.current()
    setMode(next)
    setCandidate(null)
    setCaptured(false)
    setMessage('')
    setRetry(null)
    recorder.current?.focus()
  }
  const help = (): string => {
    if (message !== '') return message
    if (mode === 'review') return describeBinding(candidate).keys.join(' ')
    if (mode === 'special') return t('special-help')
    if (runtime === 'desktop') return t('record-help')
    if (platform === 'linux') return t('web-help')
    return t(platform === 'windows' ? 'windows-web-help' : 'macos-web-help')
  }
  const review = stale && <div className={css.review}>
    <span>{t('stale')}</span><button type="button" className={css.inlineAction} disabled={busy}
      onClick={() => { setRevision(config.revision); setMessage('') }}>{t('review')}</button>
  </div>
  return <div className={css.inlineEditor} role="group" aria-label={target.label} data-shortcut-modal="shortcut-edit" aria-busy={busy}>
    <div className={css.inlineControls}>
      <button type="button" className={css.inlineAction} disabled={readonly} onClick={() => { void save({ type: 'reset', id: target.id }) }}>{t('reset')}</button>
      {target.binding !== null && <button type="button" className={css.inlineAction} disabled={readonly}
        onClick={() => { void save({ type: 'set', id: target.id, binding: null }) }}>{t('clear')}</button>}
      {platform !== 'linux' && mode !== 'review' && !stale && (
        <button type="button" className={css.inlineAction} disabled={!nativeReady || readonly}
          aria-label={t('special-help')} aria-pressed={mode === 'special'}
          onClick={() => { begin('special') }}>{t('special')}</button>
      )}
      <button ref={recorder} type="button" className={clsx(css.recorder, message && css.invalid)} disabled={!nativeReady} aria-disabled={busy || !nativeReady}
        onBlur={() => { restart.current() }}
        aria-label={t('record')} aria-invalid={message !== ''} aria-describedby={descriptionId}
        onClick={() => { begin('quick') }}>
        {captured && message === '' ? <ShortcutKeys keys={describeBinding(candidate).keys} className={css.recorded} /> : t('record')}
      </button>
      {mode === 'review' && candidate !== null && (
        <button type="button" className={css.inlineAction} disabled={readonly} aria-describedby={descriptionId}
          onClick={() => { setMode('quick'); capture(candidate, target.id) }}>{t('confirm')}</button>
      )}
    </div>
    <span id={descriptionId} className={css.srOnly}>{help()}</span>
    {review}
    {retry !== null && !stale && <button type="button" className={css.inlineAction} disabled={readonly}
      onClick={() => { capture(retry, target.id) }}>{t('retry-save')}</button>}
  </div>
}
