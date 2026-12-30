/**
 * Security and sessions Settings panel for managing local credentials, TOTP 2FA, and active sessions.
 * @module @deepseek-ai/dsh-host-authentication-session/client/SecuritySettings
 */

import { useCallback, useEffect, useMemo, useState, type ChangeEvent, type SyntheticEvent } from 'react'
import { QRCodeSVG } from 'qrcode.react'
import { Button, Input, Modal, Tag, writeClipboard } from '@deepseek-ai/dsh-client-ui-primitives/client'
import type { LocaleSnapshot } from '@deepseek-ai/dsh-client-locale/client'
import type { ObservableSnapshot } from '@deepseek-ai/dsh-client-store'
import type { InjectFace, PropsLocale } from '@deepseek-ai/dsh-client-ui-slots/client'
import type {
  AuthMeResponse,
  PasswordChangeResponse,
  SessionListResponse,
  SessionSummary,
  TotpConfirmResponse,
  TotpSetupResponse,
} from '../types.ts'
import css from './SecuritySettings.module.css'

type Copy = PropsLocale<'authenticationSession'>
type Props = Copy & InjectFace<{ hooks: { locale: ObservableSnapshot<LocaleSnapshot> } }>

interface ApiErrorPayload {
  readonly code?: string
  readonly message?: string
}

type ConfirmDialogState =
  | null
  | { readonly kind: 'revoke-all' }
  | { readonly kind: 'revoke-others' }
  | { readonly kind: 'revoke-current'; readonly session: SessionSummary }

function localizeApiError(code: string | undefined, fallback: string, t: Copy['t']): string {
  switch (code) {
    case 'INVALID_CURRENT_PASSWORD':
      return t('errInvalidCurrentPassword')
    case 'WEAK_PASSWORD':
      return t('errWeakPassword')
    case 'INVALID_TOTP':
      return t('errInvalidTotp')
    case 'TOTP_SETUP_EXPIRED':
      return t('errTotpSetupExpired')
    case 'TOTP_ALREADY_ENABLED':
      return t('errTotpAlreadyEnabled')
    case 'SESSION_NOT_FOUND':
      return t('errSessionNotFound')
    case 'AUTH_BUSY':
      return t('errAuthBusy')
    default:
      return fallback
  }
}

type CardFeedback =
  | null
  | { readonly kind: 'error' | 'notice'; readonly text: string }

const FORM_VALIDATION_ERROR_CODES = new Set(['INVALID_CURRENT_PASSWORD', 'INVALID_TOTP'])

function replaceToRoot(): void {
  let target = '/'
  if (typeof document !== 'undefined' && typeof document.baseURI === 'string' && document.baseURI !== '') {
    try {
      target = new URL('./', document.baseURI).href
    } catch {
      target = '/'
    }
  }
  globalThis.location.replace(target)
}

async function authRequest(
  path: string,
  init: RequestInit = {},
): Promise<
  | { readonly ok: true; readonly data: unknown }
  | { readonly ok: false; readonly status: number; readonly code?: string; readonly message?: string }
> {
  const headers = new Headers(init.headers)
  if (init.body !== undefined && !headers.has('content-type')) {
    headers.set('content-type', 'application/json')
  }
  const response = await globalThis.fetch(path, {
    credentials: 'same-origin',
    ...init,
    headers,
  })
  const payload = await response.json().catch(() => ({})) as ApiErrorPayload
  const code = typeof payload.code === 'string' ? payload.code : undefined
  if (response.status === 401 && (code === undefined || !FORM_VALIDATION_ERROR_CODES.has(code))) {
    replaceToRoot()
    return { ok: false, status: 401, code: code ?? 'UNAUTHORIZED' }
  }
  if (!response.ok) {
    return {
      ok: false,
      status: response.status,
      ...(code === undefined ? {} : { code }),
      ...(typeof payload.message === 'string' ? { message: payload.message } : {}),
    }
  }
  return { ok: true, data: payload }
}

interface SessionRowProps {
  readonly session: SessionSummary
  readonly formatter: Intl.DateTimeFormat
  readonly busyAction: string | null
  readonly t: Copy['t']
  readonly onRevoke: (session: SessionSummary) => void
}

function SessionRow({ session, formatter, busyAction, t, onRevoke }: SessionRowProps) {
  const handleClick = useCallback(() => {
    onRevoke(session)
  }, [onRevoke, session])

  let actionLabel = t('terminateSession')
  if (busyAction === `revoke:${session.id}`) actionLabel = t('terminating')
  else if (session.current) actionLabel = t('signOutThisSession')

  return (
    <li className={css.sessionItem}>
      <div className={css.sessionInfo}>
        <div className={css.sessionHeading}>
          <span>{session.deviceLabel}</span>
          {session.current && <Tag tone="info">{t('currentBadge')}</Tag>}
        </div>
        <div className={css.sessionMeta}>
          <span>{t('sessionIp', { ip: session.ipAddress })}</span>
          <span>{t('sessionCreated', { time: formatter.format(session.createdAt) })}</span>
          <span>{t('sessionLastSeen', { time: formatter.format(session.lastSeenAt) })}</span>
          <span>{t('sessionExpires', { time: formatter.format(Math.min(session.idleExpiresAt, session.absoluteExpiresAt)) })}</span>
        </div>
      </div>
      <Button
        variant="outline"
        size="sm"
        disabled={busyAction !== null}
        onClick={handleClick}
      >
        {actionLabel}
      </Button>
    </li>
  )
}

/**
 * Render the Security and sessions panel inside DSH Settings.
 * @param props - Localized translation helper and active locale hook.
 * @returns Settings panel showing account status, active sessions, password change, and TOTP 2FA controls.
 */
export function SecuritySettings({ t, useLocale }: Props) {
  const locale = useLocale(state => state.active)
  const formatter = useMemo(() => new Intl.DateTimeFormat(locale, {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  }), [locale])

  const [me, setMe] = useState<AuthMeResponse | null>(null)
  const [sessions, setSessions] = useState<readonly SessionSummary[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [sessionsFeedback, setSessionsFeedback] = useState<CardFeedback>(null)
  const [totpFeedback, setTotpFeedback] = useState<CardFeedback>(null)
  const [passwordFeedback, setPasswordFeedback] = useState<CardFeedback>(null)
  const [busyAction, setBusyAction] = useState<string | null>(null)
  const [confirmDialog, setConfirmDialog] = useState<ConfirmDialogState>(null)

  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')

  const [totpStep, setTotpStep] = useState<'idle' | 'password' | 'verify' | 'recovery' | 'disable'>('idle')
  const [totpPassword, setTotpPassword] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [totpSetup, setTotpSetup] = useState<TotpSetupResponse | null>(null)
  const [recoveryCodes, setRecoveryCodes] = useState<readonly string[]>([])

  const loadAll = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [meRes, sessRes] = await Promise.all([
        authRequest('api/auth/me', { method: 'GET' }),
        authRequest('api/auth/sessions', { method: 'GET' }),
      ])
      if (!meRes.ok || !sessRes.ok) {
        let code: string | undefined
        if (!meRes.ok) code = meRes.code
        else if (!sessRes.ok) code = sessRes.code
        setError(localizeApiError(code, t('loadFailed'), t))
        return
      }
      setMe(meRes.data as AuthMeResponse)
      setSessions((sessRes.data as SessionListResponse).sessions)
    } catch {
      setError(t('loadFailed'))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => {
    void loadAll()
  }, [loadAll])

  const onRefreshClick = useCallback(() => {
    void loadAll()
  }, [loadAll])

  const handleLogout = useCallback(() => {
    void (async () => {
      setBusyAction('logout')
      setError(null)
      try {
        const res = await authRequest('api/auth/logout', { method: 'POST', body: '{}' })
        if (!res.ok) {
          setError(localizeApiError(res.code, t('actionFailed'), t))
          setBusyAction(null)
          return
        }
        replaceToRoot()
      } catch {
        setError(t('actionFailed'))
        setBusyAction(null)
      }
    })()
  }, [t])

  const clearCardFeedbacks = useCallback(() => {
    setSessionsFeedback(null)
    setTotpFeedback(null)
    setPasswordFeedback(null)
  }, [])

  const executeRevokeSession = useCallback((session: SessionSummary) => {
    void (async () => {
      setBusyAction(`revoke:${session.id}`)
      clearCardFeedbacks()
      try {
        const res = await authRequest(
          `api/auth/sessions/${encodeURIComponent(session.id)}`,
          { method: 'DELETE' },
        )
        if (!res.ok) {
          setSessionsFeedback({ kind: 'error', text: localizeApiError(res.code, t('actionFailed'), t) })
          return
        }
        const data = res.data as { readonly ok: true; readonly currentRevoked: boolean }
        if (data.currentRevoked) {
          replaceToRoot()
          return
        }
        setSessionsFeedback({ kind: 'notice', text: t('sessionTerminated') })
        await loadAll()
      } catch {
        setSessionsFeedback({ kind: 'error', text: t('actionFailed') })
      } finally {
        setBusyAction(null)
      }
    })()
  }, [clearCardFeedbacks, loadAll, t])

  const handleRevokeSessionRequest = useCallback((session: SessionSummary) => {
    if (session.current) {
      setConfirmDialog({ kind: 'revoke-current', session })
      return
    }
    executeRevokeSession(session)
  }, [executeRevokeSession])

  const executeRevokeOthers = useCallback(() => {
    void (async () => {
      setBusyAction('revoke-others')
      clearCardFeedbacks()
      try {
        const res = await authRequest(
          'api/auth/sessions/revoke-others',
          { method: 'POST', body: '{}' },
        )
        if (!res.ok) {
          setSessionsFeedback({ kind: 'error', text: localizeApiError(res.code, t('actionFailed'), t) })
          return
        }
        const data = res.data as { readonly ok: true; readonly revokedCount: number }
        setSessionsFeedback({ kind: 'notice', text: t('revokedCount', { count: String(data.revokedCount) }) })
        await loadAll()
      } catch {
        setSessionsFeedback({ kind: 'error', text: t('actionFailed') })
      } finally {
        setBusyAction(null)
      }
    })()
  }, [clearCardFeedbacks, loadAll, t])

  const executeRevokeAll = useCallback(() => {
    void (async () => {
      setBusyAction('revoke-all')
      setSessionsFeedback(null)
      try {
        const res = await authRequest('api/auth/sessions/revoke-all', { method: 'POST', body: '{}' })
        if (!res.ok) {
          setSessionsFeedback({ kind: 'error', text: localizeApiError(res.code, t('actionFailed'), t) })
          setBusyAction(null)
          return
        }
        replaceToRoot()
      } catch {
        setSessionsFeedback({ kind: 'error', text: t('actionFailed') })
        setBusyAction(null)
      }
    })()
  }, [t])

  const onRequestRevokeOthers = useCallback(() => {
    setConfirmDialog({ kind: 'revoke-others' })
  }, [])

  const onRequestRevokeAll = useCallback(() => {
    setConfirmDialog({ kind: 'revoke-all' })
  }, [])

  const onCloseConfirm = useCallback(() => {
    setConfirmDialog(null)
  }, [])

  const onConfirmDialogAction = useCallback(() => {
    const active = confirmDialog
    setConfirmDialog(null)
    if (active === null) return
    if (active.kind === 'revoke-all') {
      executeRevokeAll()
    } else if (active.kind === 'revoke-others') {
      executeRevokeOthers()
    } else {
      executeRevokeSession(active.session)
    }
  }, [confirmDialog, executeRevokeAll, executeRevokeOthers, executeRevokeSession])

  const handlePasswordSubmit = useCallback((event: SyntheticEvent<HTMLFormElement>) => {
    event.preventDefault()
    void (async () => {
      clearCardFeedbacks()
      if (newPassword !== confirmPassword) {
        setPasswordFeedback({ kind: 'error', text: t('passwordMismatch') })
        return
      }
      setBusyAction('password')
      try {
        const res = await authRequest('api/auth/password', {
          method: 'POST',
          body: JSON.stringify({ currentPassword, newPassword, keepCurrentSession: true }),
        })
        if (!res.ok) {
          setPasswordFeedback({ kind: 'error', text: localizeApiError(res.code, t('actionFailed'), t) })
          return
        }
        const data = res.data as PasswordChangeResponse
        setCurrentPassword('')
        setNewPassword('')
        setConfirmPassword('')
        setPasswordFeedback({ kind: 'notice', text: t('passwordUpdated', { count: String(data.revokedSessions) }) })
        await loadAll()
      } catch {
        setPasswordFeedback({ kind: 'error', text: t('actionFailed') })
      } finally {
        setBusyAction(null)
      }
    })()
  }, [clearCardFeedbacks, confirmPassword, currentPassword, loadAll, newPassword, t])

  const handleTotpStart = useCallback((event: SyntheticEvent<HTMLFormElement>) => {
    event.preventDefault()
    void (async () => {
      setBusyAction('totp-setup')
      clearCardFeedbacks()
      try {
        const res = await authRequest('api/auth/totp/setup', {
          method: 'POST',
          body: JSON.stringify({ currentPassword: totpPassword }),
        })
        if (!res.ok) {
          setTotpFeedback({ kind: 'error', text: localizeApiError(res.code, t('actionFailed'), t) })
          return
        }
        setTotpSetup(res.data as TotpSetupResponse)
        setTotpPassword('')
        setTotpCode('')
        setTotpStep('verify')
      } catch {
        setTotpFeedback({ kind: 'error', text: t('actionFailed') })
      } finally {
        setBusyAction(null)
      }
    })()
  }, [clearCardFeedbacks, t, totpPassword])

  const handleTotpConfirm = useCallback((event: SyntheticEvent<HTMLFormElement>) => {
    event.preventDefault()
    void (async () => {
      setBusyAction('totp-confirm')
      clearCardFeedbacks()
      try {
        const res = await authRequest('api/auth/totp/confirm', {
          method: 'POST',
          body: JSON.stringify({ code: totpCode }),
        })
        if (!res.ok) {
          setTotpFeedback({ kind: 'error', text: localizeApiError(res.code, t('actionFailed'), t) })
          return
        }
        setRecoveryCodes((res.data as TotpConfirmResponse).recoveryCodes)
        setTotpSetup(null)
        setTotpCode('')
        setTotpStep('recovery')
        await loadAll()
      } catch {
        setTotpFeedback({ kind: 'error', text: t('actionFailed') })
      } finally {
        setBusyAction(null)
      }
    })()
  }, [clearCardFeedbacks, loadAll, t, totpCode])

  const handleTotpDisable = useCallback((event: SyntheticEvent<HTMLFormElement>) => {
    event.preventDefault()
    void (async () => {
      setBusyAction('totp-disable')
      clearCardFeedbacks()
      try {
        const res = await authRequest('api/auth/totp/disable', {
          method: 'POST',
          body: JSON.stringify({ currentPassword: totpPassword, code: totpCode }),
        })
        if (!res.ok) {
          setTotpFeedback({ kind: 'error', text: localizeApiError(res.code, t('actionFailed'), t) })
          return
        }
        setTotpPassword('')
        setTotpCode('')
        setTotpStep('idle')
        setTotpFeedback({ kind: 'notice', text: t('totpDisabled') })
        await loadAll()
      } catch {
        setTotpFeedback({ kind: 'error', text: t('actionFailed') })
      } finally {
        setBusyAction(null)
      }
    })()
  }, [clearCardFeedbacks, loadAll, t, totpCode, totpPassword])

  const handleCopySecret = useCallback(() => {
    if (totpSetup === null) return
    void writeClipboard(totpSetup.secret).then((ok) => {
      setTotpFeedback(ok
        ? { kind: 'notice', text: t('totpSecretCopied') }
        : { kind: 'error', text: t('copyFailed') })
    })
  }, [t, totpSetup])

  const handleCopyRecovery = useCallback(() => {
    if (recoveryCodes.length === 0) return
    void writeClipboard(recoveryCodes.join('\n')).then((ok) => {
      setTotpFeedback(ok
        ? { kind: 'notice', text: t('totpRecoveryCopied') }
        : { kind: 'error', text: t('copyFailed') })
    })
  }, [recoveryCodes, t])

  const onToggleTotpFlow = useCallback(() => {
    setTotpFeedback(null)
    setTotpPassword('')
    setTotpCode('')
    setTotpStep(me?.totpEnabled === true ? 'disable' : 'password')
  }, [me?.totpEnabled])

  const onCancelTotp = useCallback(() => {
    setTotpFeedback(null)
    setTotpSetup(null)
    setTotpStep('idle')
  }, [])

  const onDoneRecovery = useCallback(() => {
    setTotpFeedback(null)
    setRecoveryCodes([])
    setTotpStep('idle')
  }, [])

  const onTotpPasswordChange = useCallback((event: ChangeEvent<HTMLInputElement>) => {
    setTotpPassword(event.target.value)
  }, [])

  const onTotpCodeChange = useCallback((event: ChangeEvent<HTMLInputElement>) => {
    setTotpCode(event.target.value)
  }, [])

  const onCurrentPasswordChange = useCallback((event: ChangeEvent<HTMLInputElement>) => {
    setCurrentPassword(event.target.value)
  }, [])

  const onNewPasswordChange = useCallback((event: ChangeEvent<HTMLInputElement>) => {
    setNewPassword(event.target.value)
  }, [])

  const onConfirmPasswordChange = useCallback((event: ChangeEvent<HTMLInputElement>) => {
    setConfirmPassword(event.target.value)
  }, [])

  const showLoadingCard = loading && me === null
  const showRetryCard = !loading && me === null

  let confirmTitle = ''
  let confirmBody = ''
  let confirmActionLabel = ''
  if (confirmDialog?.kind === 'revoke-all') {
    confirmTitle = t('confirmSignOutAllTitle')
    confirmBody = t('confirmSignOutAllBody')
    confirmActionLabel = t('confirmSignOutAllAction')
  } else if (confirmDialog?.kind === 'revoke-others') {
    confirmTitle = t('confirmSignOutOthersTitle')
    confirmBody = t('confirmSignOutOthersBody')
    confirmActionLabel = t('confirmSignOutOthersAction')
  } else if (confirmDialog?.kind === 'revoke-current') {
    confirmTitle = t('confirmCurrentRevokeTitle')
    confirmBody = t('confirmCurrentRevokeBody')
    confirmActionLabel = t('confirmCurrentRevokeAction')
  }

  const confirmFooter = useMemo(() => (
    <div className={css.modalActions}>
      <Button variant="ghost" size="sm" onClick={onCloseConfirm}>{t('confirmCancel')}</Button>
      <Button variant="primary" size="sm" data-modal-autofocus onClick={onConfirmDialogAction}>
        {confirmActionLabel}
      </Button>
    </div>
  ), [confirmActionLabel, onCloseConfirm, onConfirmDialogAction, t])

  return (
    <section className={css.section}>
      <header className={css.header}>
        <h2 className={css.title}>{t('title')}</h2>
        <p className={css.intro}>{t('intro')}</p>
      </header>

      {error !== null && <p className={css.errorBanner} role="alert">{error}</p>}

      {showLoadingCard && (
        <div className={css.card}>
          <p className={css.description}>{t('loading')}</p>
        </div>
      )}

      {showRetryCard && (
        <div className={css.card}>
          <div className={css.actions}>
            <Button variant="outline" size="sm" onClick={onRefreshClick}>{t('retry')}</Button>
          </div>
        </div>
      )}

      {me !== null && (
        <>
          <div className={css.card}>
            <div className={css.cardHeader}>
              <div>
                <h3 className={css.cardTitle}>{t('accountTitle')}</h3>
                <p className={css.description}>{t('signedInAs', { username: me.username })}</p>
              </div>
              <div className={css.actions}>
                <Tag tone={me.totpEnabled ? 'success' : 'neutral'}>
                  {me.totpEnabled ? t('twoFactorOn') : t('twoFactorOff')}
                </Tag>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={busyAction !== null}
                  onClick={handleLogout}
                >
                  {busyAction === 'logout' ? t('signingOut') : t('signOut')}
                </Button>
              </div>
            </div>
          </div>

          <div className={css.card}>
            <div className={css.cardHeaderBlock}>
              <div className={css.cardTopRow}>
                <h3 className={css.cardTitle}>{t('sessionsTitle')}</h3>
                <div className={css.actions}>
                  <Button variant="ghost" size="sm" disabled={busyAction !== null} onClick={onRefreshClick}>
                    {t('refresh')}
                  </Button>
                  {sessions.length > 1 && (
                    <Button variant="outline" size="sm" disabled={busyAction !== null} onClick={onRequestRevokeOthers}>
                      {t('signOutOthers')}
                    </Button>
                  )}
                  <Button variant="outline" size="sm" disabled={busyAction !== null} onClick={onRequestRevokeAll}>
                    {t('signOutAll')}
                  </Button>
                </div>
              </div>
              <p className={css.description}>{t('sessionsIntro')}</p>
            </div>
            {sessionsFeedback !== null && (
              <p
                className={sessionsFeedback.kind === 'error' ? css.errorBanner : css.noticeBanner}
                role={sessionsFeedback.kind === 'error' ? 'alert' : 'status'}
              >
                {sessionsFeedback.text}
              </p>
            )}
            {sessions.length === 0 ? (
              <p className={css.description}>{t('noSessions')}</p>
            ) : (
              <ul className={css.sessionList}>
                {sessions.map(session => (
                  <SessionRow
                    key={session.id}
                    session={session}
                    formatter={formatter}
                    busyAction={busyAction}
                    t={t}
                    onRevoke={handleRevokeSessionRequest}
                  />
                ))}
              </ul>
            )}
          </div>

          <div className={css.card}>
            <div className={css.cardHeaderBlock}>
              <div className={css.cardTopRow}>
                <h3 className={css.cardTitle}>{t('totpTitle')}</h3>
                {totpStep === 'idle' && (
                  <Button
                    variant={me.totpEnabled ? 'outline' : 'primary'}
                    size="sm"
                    disabled={busyAction !== null}
                    onClick={onToggleTotpFlow}
                  >
                    {me.totpEnabled ? t('totpDisableButton') : t('totpEnable')}
                  </Button>
                )}
              </div>
              <p className={css.description}>{t('totpIntro')}</p>
            </div>
            {totpFeedback !== null && (
              <p
                className={totpFeedback.kind === 'error' ? css.errorBanner : css.noticeBanner}
                role={totpFeedback.kind === 'error' ? 'alert' : 'status'}
              >
                {totpFeedback.text}
              </p>
            )}

            {totpStep === 'password' && (
              <form className={css.form} onSubmit={handleTotpStart}>
                <label className={css.field}>
                  <span className={css.fieldLabel}>{t('currentPassword')}</span>
                  <Input
                    type="password"
                    autoComplete="current-password"
                    value={totpPassword}
                    onChange={onTotpPasswordChange}
                    required
                  />
                </label>
                <div className={css.actions}>
                  <Button type="submit" variant="primary" size="sm" disabled={busyAction !== null}>
                    {t('totpStartSetup')}
                  </Button>
                  <Button variant="ghost" size="sm" onClick={onCancelTotp}>
                    {t('totpCancel')}
                  </Button>
                </div>
              </form>
            )}

            {totpStep === 'verify' && totpSetup !== null && (
              <form className={css.form} onSubmit={handleTotpConfirm}>
                <p className={css.description}>{t('totpScanHint')}</p>
                <div className={css.qrWrap}>
                  <div className={css.qrBox}>
                    <QRCodeSVG
                      value={totpSetup.otpauthUri}
                      size={196}
                      marginSize={3}
                      bgColor="#ffffff"
                      fgColor="#111111"
                      level="M"
                      role="img"
                      aria-label={t('totpQrLabel')}
                    />
                  </div>
                  <div className={css.field}>
                    <span className={css.fieldLabel}>{t('totpManualSecret')}</span>
                    <div className={css.row}>
                      <code className={css.secretCode}>{totpSetup.secret}</code>
                      <Button variant="outline" size="sm" onClick={handleCopySecret}>
                        {t('totpCopySecret')}
                      </Button>
                    </div>
                  </div>
                </div>
                <label className={css.field}>
                  <span className={css.fieldLabel}>{t('totpVerifyCode')}</span>
                  <Input
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    value={totpCode}
                    onChange={onTotpCodeChange}
                    required
                  />
                </label>
                <div className={css.actions}>
                  <Button type="submit" variant="primary" size="sm" disabled={busyAction !== null}>
                    {t('totpConfirm')}
                  </Button>
                  <Button variant="ghost" size="sm" onClick={onCancelTotp}>
                    {t('totpCancel')}
                  </Button>
                </div>
              </form>
            )}

            {totpStep === 'recovery' && (
              <div className={css.form}>
                <h4 className={css.subTitle}>{t('totpRecoveryTitle')}</h4>
                <p className={css.description}>{t('totpRecoveryHint')}</p>
                <div className={css.recoveryGrid}>
                  {recoveryCodes.map(code => (
                    <code key={code} className={css.recoveryItem}>{code}</code>
                  ))}
                </div>
                <div className={css.actions}>
                  <Button variant="outline" size="sm" onClick={handleCopyRecovery}>
                    {t('totpCopyRecovery')}
                  </Button>
                  <Button variant="primary" size="sm" onClick={onDoneRecovery}>
                    {t('totpDone')}
                  </Button>
                </div>
              </div>
            )}

            {totpStep === 'disable' && (
              <form className={css.form} onSubmit={handleTotpDisable}>
                <p className={css.description}>{t('totpDisableTitle')}</p>
                <label className={css.field}>
                  <span className={css.fieldLabel}>{t('currentPassword')}</span>
                  <Input
                    type="password"
                    autoComplete="current-password"
                    value={totpPassword}
                    onChange={onTotpPasswordChange}
                    required
                  />
                </label>
                <label className={css.field}>
                  <span className={css.fieldLabel}>{t('totpDisableCode')}</span>
                  <Input
                    type="text"
                    autoComplete="one-time-code"
                    value={totpCode}
                    onChange={onTotpCodeChange}
                    required
                  />
                </label>
                <div className={css.actions}>
                  <Button type="submit" variant="primary" size="sm" disabled={busyAction !== null}>
                    {t('totpDisableButton')}
                  </Button>
                  <Button variant="ghost" size="sm" onClick={onCancelTotp}>
                    {t('totpCancel')}
                  </Button>
                </div>
              </form>
            )}
          </div>

          <div className={css.card}>
            <div className={css.cardHeaderBlock}>
              <h3 className={css.cardTitle}>{t('passwordTitle')}</h3>
              <p className={css.description}>{t('passwordIntro')}</p>
            </div>
            {passwordFeedback !== null && (
              <p
                className={passwordFeedback.kind === 'error' ? css.errorBanner : css.noticeBanner}
                role={passwordFeedback.kind === 'error' ? 'alert' : 'status'}
              >
                {passwordFeedback.text}
              </p>
            )}
            <form className={css.form} onSubmit={handlePasswordSubmit}>
              <label className={css.field}>
                <span className={css.fieldLabel}>{t('currentPassword')}</span>
                <Input
                  type="password"
                  autoComplete="current-password"
                  value={currentPassword}
                  onChange={onCurrentPasswordChange}
                  required
                />
              </label>
              <label className={css.field}>
                <span className={css.fieldLabel}>{t('newPassword')}</span>
                <Input
                  type="password"
                  autoComplete="new-password"
                  value={newPassword}
                  onChange={onNewPasswordChange}
                  required
                />
              </label>
              <label className={css.field}>
                <span className={css.fieldLabel}>{t('confirmPassword')}</span>
                <Input
                  type="password"
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={onConfirmPasswordChange}
                  required
                />
              </label>
              <div className={css.actions}>
                <Button type="submit" variant="primary" size="sm" disabled={busyAction !== null}>
                  {busyAction === 'password' ? t('updatingPassword') : t('updatePassword')}
                </Button>
              </div>
            </form>
          </div>

          <Modal
            open={confirmDialog !== null}
            onClose={onCloseConfirm}
            title={confirmTitle}
            tone="warning"
            description={confirmBody}
            closeLabel={t('confirmClose')}
            backdropBlur={false}
            footer={confirmFooter}
          />
        </>
      )}
    </section>
  )
}
