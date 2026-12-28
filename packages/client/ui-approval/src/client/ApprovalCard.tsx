/** Shared approval presentation; each caller retains its decision policy and answer channel. */
import { useCallback, useEffect, useRef, useState, type KeyboardEvent } from 'react'
import { Button, Checkbox, ShortcutKeys, StateDot, isBehindModal } from '@deepseek-ai/dsh-client-ui-primitives/client'
import type { FactoryComponentPropsOf } from '@deepseek-ai/dsh-client-ui-slots/client'
import type {} from './contract/slots.ts'
import css from './ApprovalPanel.module.css'
import { ApprovalWarning } from './ApprovalWarning.tsx'

/** Fixed card commands, including both variants accepted by the composer. */
export const approvalKeys = {
  allow: {
    keys: ['Ctrl/⌘', '+', 'Enter'],
    bindings: [{ code: 'Enter', modifiers: ['control'] }, { code: 'Enter', modifiers: ['meta'] }],
  },
  reject: {
    keys: ['Ctrl/⌘', '+', 'Shift', '+', 'Enter'],
    bindings: [{ code: 'Enter', modifiers: ['control', 'shift'] }, { code: 'Enter', modifiers: ['shift', 'meta'] }],
  },
} as const

/**
 * Render one decision with caller-owned actions and an optional remember toggle.
 * @param props Request identity, copy, actions and correlated detail.
 * @returns The shared approval card, reset for each request.
 */
export function ApprovalCard(props: FactoryComponentPropsOf<'conversation.approval.card'>) {
  return <ApprovalFlow key={props.requestKey} {...props} />
}

function ApprovalFlow(props: FactoryComponentPropsOf<'conversation.approval.card'>) {
  const {
    requestKey, title, description, subject, warning, allowLabel,
    canAnswer, onAllow, onReject, allowSession, remember, rejectCountdown, t,
  } = props
  const detail = props.callId === undefined ? null : props.renderSlot('conversation.approval.detail', { callId: props.callId })
  const Portal = props.useDocumentPortal()
  const [answered, setAnswered] = useState(false)
  const [remembered, setRemembered] = useState(false)
  const waiting = useRef(false)
  const active = useRef(true)
  const composing = useRef(false)
  const compositionEnded = useRef(false)
  useEffect(() => {
    active.current = true
    return () => { active.current = false }
  }, [])
  const currentAllow = remembered && remember !== undefined ? remember.onAllow : onAllow
  const currentReject = remembered && remember !== undefined ? remember.onReject : onReject
  const answer = useCallback((send: () => Promise<void>): void => {
    if (waiting.current || !canAnswer()) return
    waiting.current = true
    setAnswered(true)
    void send().catch(() => {
      if (!active.current || !canAnswer()) return
      waiting.current = false
      setAnswered(false)
    })
  }, [canAnswer])
  const keydown = (event: KeyboardEvent<HTMLDivElement>): void => {
    const target = event.target
    if (event.defaultPrevented || !(target instanceof HTMLElement) || target !== target.ownerDocument.activeElement
      || target.closest('[data-approval-key]') !== event.currentTarget) return
    const detailFocused = target.hasAttribute('data-approval-scroll')
    if (!detailFocused && !target.hasAttribute('data-approval-action')) return
    const plain = !event.ctrlKey && !event.metaKey && !event.altKey && !event.shiftKey
    const leave = event.key === 'Escape' && plain && detailFocused
    if ((!leave && event.key !== 'Enter') || isBehindModal(target)) return
    // oxlint-disable-next-line typescript/no-deprecated -- IME 229 covers engines without isComposing.
    const guarded = event.repeat || composing.current || compositionEnded.current || event.nativeEvent.isComposing || event.keyCode === 229
    if (!detailFocused && plain && !guarded) return
    event.preventDefault()
    event.stopPropagation()
    if (guarded) return
    if (leave) { target.blur(); return }
    if (event.altKey || event.ctrlKey === event.metaKey) return
    answer(event.shiftKey ? currentReject : currentAllow)
  }
  const answerReject = useCallback(() => { answer(currentReject) }, [answer, currentReject])
  const answerAllow = useCallback(() => { answer(currentAllow) }, [answer, currentAllow])
  const answerAllowSession = useCallback(() => {
    if (allowSession !== undefined) answer(allowSession.onAllow)
  }, [answer, allowSession])
  const clearCountdown = answered ? undefined : rejectCountdown?.onClear
  let rejectLabel = t('reject')
  if (rejectCountdown !== undefined) {
    const seconds = Math.max(0, Math.ceil(rejectCountdown.remainingMs / 1000))
    rejectLabel = t('rejectCountdown', { seconds })
  }
  return (
    <div className={css.root} data-approval-key={requestKey} aria-busy={answered}
      onKeyDown={keydown}
      onKeyUpCapture={() => { compositionEnded.current = false }}
      onCompositionStartCapture={() => { composing.current = true }}
      onCompositionEndCapture={() => { composing.current = false; compositionEnded.current = true }}>
      <div
        className={[css.card, subject !== undefined && css.withSubject, remember !== undefined && css.withRemember].filter(Boolean).join(' ')}
        onMouseMove={clearCountdown}
        onFocusCapture={clearCountdown}
        onKeyDownCapture={clearCountdown}
      >
        <div className={css.strip}><StateDot state={answered ? 'ongoing' : 'warning'} />{t('waiting')}</div>
        <div
          className={css.body}
          data-approval-scroll=""
          tabIndex={0}
          role="group"
          aria-label={t('detail.aria')}
        >
          {subject !== undefined && <div className={css.subject}>
            {subject.icon !== undefined && <img src={subject.icon} alt="" width={40} height={40} draggable={false} />}
            <strong>{subject.name}</strong>
          </div>}
          <div className={css.heading}>
            <div className={css.headline}>{title}</div>
            {warning !== undefined && <ApprovalWarning warning={warning} Portal={Portal} />}
          </div>
          {description !== undefined && <p className={css.description}>{description}</p>}
          {detail !== null && <div className={css.command}>{detail}</div>}
        </div>
        <div className={css.actionRow}>
          {remember !== undefined && (
            <Checkbox
              className={css.remember}
              checked={remembered}
              disabled={answered}
              label={subject === undefined ? t('rememberChoice') : t('rememberChoiceForApp')}
              onChange={setRemembered}
            />
          )}
          <div className={css.actions}>
            <Button variant="outline" className={css.reject} disabled={answered} onClick={answerReject}
              data-approval-action="" aria-keyshortcuts="Control+Shift+Enter Meta+Shift+Enter">
              {rejectLabel}
              <span aria-hidden="true"><ShortcutKeys className={css.keys} keys={approvalKeys.reject.keys} /></span>
            </Button>
            {allowSession !== undefined && (
              <Button variant="outline" disabled={answered} onClick={answerAllowSession}
                data-approval-action="">
                {allowSession.label ?? t('allowSession')}
              </Button>
            )}
            <Button variant="primary" disabled={answered} onClick={answerAllow}
              data-approval-action="" aria-keyshortcuts="Control+Enter Meta+Enter">
              {allowLabel ?? t(remember === undefined ? 'allowOnce' : 'allow')}
              <span aria-hidden="true"><ShortcutKeys className={css.keys} keys={approvalKeys.allow.keys} /></span>
            </Button>
          </div>
        </div>
      </div>
    </div>
  )
}
