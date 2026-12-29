/** Cloud Hub machine list, join command, and pairing confirmation. */
import { useCallback, useEffect, useState, type ChangeEvent, type MouseEvent } from 'react'
import {
  Button, CommandText, FailureNotice, Input, Tag, writeClipboard,
  type TagTone,
} from '@deepseek-ai/dsh-client-ui-primitives/client'
import type { PropsLocale, PropsRuntime } from '@deepseek-ai/dsh-client-ui-slots/client'
import {
  confirmSas, issueJoinCommand, loadMachines, unpairMachine,
  type MachineRow,
} from './api.ts'
import type { MachinesKey } from './locales.ts'
import css from './MachinesPage.module.css'

/** Root-scoped Machines page props. */
export type MachinesPageProps = PropsRuntime<'main'> & PropsLocale<'machines'>

const STATUS_TONE: Readonly<Record<string, TagTone>> = {
  online: 'success',
  offline: 'outline',
  draining: 'warning',
  pending_pairing: 'warning',
  revoked: 'danger',
  archived: 'quiet',
}

function statusKey(status: string): MachinesKey {
  switch (status) {
    case 'online':
    case 'offline':
    case 'draining':
    case 'pending_pairing':
    case 'revoked':
    case 'archived':
      return `status.${status}`
    default:
      return 'status.offline'
  }
}

function statusBadge(row: MachineRow): { readonly tone: TagTone; readonly key: MachinesKey } {
  if (row.hasPendingSas) {
    return { tone: 'warning', key: 'status.pending_sas' }
  }
  return {
    tone: STATUS_TONE[row.status] ?? 'outline',
    key: statusKey(row.status),
  }
}

function facts(row: MachineRow): string {
  return [row.platform, row.arch, row.daemonVersion].filter(part => part.length > 0).join(' · ')
}

/**
 * Render the Machines page.
 * @param props - slot runtime and localized copy.
 * @returns the page.
 */
export function MachinesPage({ t }: MachinesPageProps) {
  const [rows, setRows] = useState<readonly MachineRow[]>([])
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string>()
  const [name, setName] = useState('')
  const [command, setCommand] = useState<string>()
  const [joinError, setJoinError] = useState<string>()
  const [joining, setJoining] = useState(false)
  const [copied, setCopied] = useState(false)
  const [busy, setBusy] = useState<{ readonly id: string; readonly kind: 'confirm' | 'reject' | 'unpair' }>()
  const [armedId, setArmedId] = useState<string>()
  const [actionError, setActionError] = useState<string>()

  const refresh = useCallback(async () => {
    try {
      const next = await loadMachines()
      setRows(next)
      setLoadError(undefined)
    } catch (error) {
      setLoadError(error instanceof Error ? error.message : t('loadError'))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => {
    let cancelled = false
    const run = (): void => {
      void loadMachines().then((next) => {
        if (cancelled) return
        setRows(next)
        setLoadError(undefined)
        setLoading(false)
      }).catch((error: unknown) => {
        if (cancelled) return
        setLoadError(error instanceof Error ? error.message : t('loadError'))
        setLoading(false)
      })
    }
    run()
    const timer = window.setInterval(run, 4000)
    return () => {
      cancelled = true
      window.clearInterval(timer)
    }
  }, [t])

  const onGenerate = useCallback(async () => {
    setJoining(true)
    setJoinError(undefined)
    setCopied(false)
    try {
      const issued = await issueJoinCommand(name)
      setCommand(issued.command)
      await refresh()
    } catch (error) {
      setJoinError(error instanceof Error ? error.message : t('actionError'))
    } finally {
      setJoining(false)
    }
  }, [name, refresh, t])

  const onCopy = useCallback(async () => {
    if (command === undefined) return
    const ok = await writeClipboard(command)
    if (!ok) return
    setCopied(true)
    window.setTimeout(() => { setCopied(false) }, 2000)
  }, [command])

  const runAction = useCallback(async (
    machineId: string,
    kind: 'confirm' | 'reject' | 'unpair',
    action: () => Promise<void>,
  ) => {
    setBusy({ id: machineId, kind })
    setActionError(undefined)
    try {
      await action()
      setArmedId(undefined)
      await refresh()
    } catch (error) {
      setActionError(error instanceof Error ? error.message : t('actionError'))
    } finally {
      setBusy(undefined)
    }
  }, [refresh, t])

  const onRefresh = useCallback(() => { void refresh() }, [refresh])
  const onName = useCallback((event: ChangeEvent<HTMLInputElement>) => { setName(event.target.value) }, [])
  const onGenerateClick = useCallback(() => { void onGenerate() }, [onGenerate])
  const onCopyClick = useCallback(() => { void onCopy() }, [onCopy])
  const onRowAction = useCallback((event: MouseEvent<HTMLButtonElement>) => {
    const id = event.currentTarget.dataset['id']
    const action = event.currentTarget.dataset['action']
    if (id === undefined || action === undefined) return
    if (action === 'arm') {
      setArmedId(id)
      return
    }
    if (action === 'cancel') {
      setArmedId(undefined)
      return
    }
    const row = rows.find(item => item.machineId === id)
    if (row === undefined) return
    if (action === 'confirm' && row.sasShortCode !== undefined) {
      const code = row.sasShortCode
      void runAction(id, 'confirm', () => confirmSas(id, code))
      return
    }
    if (action === 'reject') {
      void runAction(id, 'reject', () => unpairMachine(id, 'SAS rejected'))
      return
    }
    if (action === 'unpair') {
      void runAction(id, 'unpair', () => unpairMachine(id, 'Unpaired from Machines'))
    }
  }, [rows, runAction])

  return (
    <div className={css.page}>
      <div className={css.column}>
        <div className={css.header}>
          <div>
            <h1 className={css.title}>{t('title')}</h1>
            <p className={css.subtitle}>{t('subtitle')}</p>
          </div>
          <Button variant="outline" disabled={loading} onClick={onRefresh}>{t('refresh')}</Button>
        </div>

        <section className={css.card}>
          <h2 className={css.name}>{t('joinTitle')}</h2>
          <p className={css.hint}>{t('joinHint')}</p>
          <div className={css.joinRow}>
            <label className={css.field}>
              <span>{t('joinName')}</span>
              <Input
                value={name}
                placeholder={t('joinNamePlaceholder')}
                onChange={onName}
              />
            </label>
            <Button variant="primary" disabled={joining} onClick={onGenerateClick}>
              {joining ? t('joinWorking') : t('joinGenerate')}
            </Button>
          </div>
          {joinError !== undefined ? <FailureNotice message={joinError} /> : null}
          {command !== undefined ? (
            <>
              <CommandText text={command} label={t('joinCommandLabel')} />
              <div className={css.actions}>
                <Button variant="outline" onClick={onCopyClick}>{copied ? t('joinCopied') : t('joinCopy')}</Button>
              </div>
              <p className={css.hint}>{t('joinGuidance')}</p>
            </>
          ) : null}
        </section>

        {loadError !== undefined ? (
          <FailureNotice message={loadError} retryLabel={t('retry')} onRetry={onRefresh} />
        ) : null}
        {actionError !== undefined ? <FailureNotice message={actionError} /> : null}
        {loading && rows.length === 0 ? <p className={css.hint}>{t('loading')}</p> : null}
        {!loading && loadError === undefined && rows.length === 0 ? <p className={css.hint}>{t('empty')}</p> : null}

        {rows.map((row) => {
          const busyKind = busy !== undefined && busy.id === row.machineId ? busy.kind : undefined
          const rowBusy = busyKind !== undefined
          const pending = row.sasShortCode
          const badge = statusBadge(row)
          return (
            <article key={row.machineId} className={css.card}>
              <div className={css.row}>
                <h2 className={css.name}>{row.label}</h2>
                <Tag tone={badge.tone}>{t(badge.key)}</Tag>
              </div>
              <p className={css.meta}>{t('machineId')} {row.machineId}</p>
              {facts(row).length > 0 ? <p className={css.meta}>{facts(row)}</p> : null}
              <p className={css.meta}>
                {row.rttMs === undefined ? t('rttUnknown') : `${t('rtt')} ${String(Math.round(row.rttMs))} ms`}
              </p>
              {pending !== undefined ? (
                <>
                  <Tag tone="warning">{t('needsConfirm')}</Tag>
                  <p className={css.sas}>{pending}</p>
                  <p className={css.hint}>{t('sasHint')}</p>
                  <div className={css.actions}>
                    <Button variant="primary" disabled={rowBusy} data-id={row.machineId} data-action="confirm" onClick={onRowAction}>
                      {busyKind === 'confirm' ? t('confirming') : t('confirm')}
                    </Button>
                    <Button variant="outline" disabled={rowBusy} data-id={row.machineId} data-action="reject" onClick={onRowAction}>
                      {busyKind === 'reject' ? t('rejecting') : t('reject')}
                    </Button>
                  </div>
                </>
              ) : row.status !== 'revoked' ? (
                <div className={css.actions}>
                  {armedId === row.machineId ? (
                    <>
                      <Button variant="primary" disabled={rowBusy} data-id={row.machineId} data-action="unpair" onClick={onRowAction}>
                        {busyKind === 'unpair' ? t('unpairing') : t('unpairArmed')}
                      </Button>
                      <Button variant="ghost" disabled={rowBusy} data-id={row.machineId} data-action="cancel" onClick={onRowAction}>{t('unpairCancel')}</Button>
                    </>
                  ) : (
                    <Button variant="outline" disabled={rowBusy} data-id={row.machineId} data-action="arm" onClick={onRowAction}>{t('unpair')}</Button>
                  )}
                </div>
              ) : null}
            </article>
          )
        })}
      </div>
    </div>
  )
}
