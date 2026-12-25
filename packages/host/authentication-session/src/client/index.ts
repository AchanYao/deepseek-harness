/**
 * Browser-side Settings registration and instant session-revocation redirect guard
 * for host-authentication-session.
 * @module @deepseek-ai/dsh-host-authentication-session/client
 */

import type { Context } from '@deepseek-ai/cordis'
import type { ConnectionHandle } from '@deepseek-ai/dsh-client-connection/client'
import type {} from '@deepseek-ai/dsh-client-locale/client'
import type {} from '@deepseek-ai/dsh-client-ui-renderer/client'
import type {} from '@deepseek-ai/dsh-client-ui-settings/client'
import type {} from '@deepseek-ai/dsh-client-ui-slots/client'
import { authenticationSessionLocales, type AuthenticationSessionLocaleKey } from './locales.ts'
import { SecuritySettings } from './SecuritySettings.tsx'

declare module '@deepseek-ai/dsh-client-ui-slots/client' {
  interface LocaleNamespaceMap {
    /** Security and session management copy. */
    authenticationSession: AuthenticationSessionLocaleKey
  }
}

/** Stable client plugin name. */
export const name = 'host-authentication-session'
/** Services required to register Settings UI and observe connection drops. */
export const inject = ['slots', 'locale', 'connection']

const PROBE_COOLDOWN_MS = 1000

/**
 * Register the Security and sessions Settings section and watch for revoked Web sessions.
 * @param ctx - Browser Cordis context.
 */
export function apply(ctx: Context): void {
  if ('dshDesktop' in globalThis) return
  ctx.effect(
    () => ctx.locale.register('authenticationSession', authenticationSessionLocales),
    'authentication-session: locales',
  )
  const t = ctx.locale.bind('authenticationSession')
  const localeHook = ctx.locale
  ctx.slots.inject('settings.section', () => ctx.slots.register({
    name: 'settings.section',
    id: 'security-sessions',
    order: 25,
    locale: 'authenticationSession',
    label: () => t('title'),
    inject: () => ({ hooks: { locale: localeHook } }),
  }, SecuritySettings))

  // Whenever the live stream leaves the 'connected' state (including 'connecting' after
  // server-side socket destruction) or a background tab returns to focus, probe /api/auth/me
  // once and redirect immediately to '/' on 401 so revoked sessions never linger or spin reconnects.
  const connection = ctx.get('connection') as ConnectionHandle | undefined
  if (connection !== undefined) {
    let probing = false
    let redirected = false
    let lastProbeAt = 0
    let wasConnected = connection.state.getSnapshot() === 'connected'

    const probeSession = (force: boolean): void => {
      if (probing || redirected) return
      const now = Date.now()
      if (!force && now - lastProbeAt < PROBE_COOLDOWN_MS) return
      probing = true
      lastProbeAt = now
      void globalThis.fetch('/api/auth/me', { method: 'GET', credentials: 'same-origin' })
        .then((response) => {
          if (response.status === 401) {
            redirected = true
            globalThis.location.replace('/')
          }
        })
        .catch(() => {
          // Network outage while offline; keep normal reconnect behavior until reachable.
        })
        .finally(() => {
          probing = false
        })
    }

    const onConnectionStateChange = (): void => {
      const current = connection.state.getSnapshot()
      if (current === 'connected') {
        wasConnected = true
        return
      }
      // Trigger immediately on connected -> connecting/disconnected transitions, and also
      // on subsequent failed reconnect ticks (throttled by PROBE_COOLDOWN_MS).
      probeSession(wasConnected)
      wasConnected = false
    }

    ctx.effect(() => connection.state.subscribe(onConnectionStateChange), 'authentication-session: disconnect probe')

    if ('document' in globalThis && typeof globalThis.document.addEventListener === 'function') {
      const onVisibilityChange = (): void => {
        if (globalThis.document.visibilityState === 'visible') {
          probeSession(false)
        }
      }
      ctx.effect(() => {
        globalThis.document.addEventListener('visibilitychange', onVisibilityChange)
        return () => {
          globalThis.document.removeEventListener('visibilitychange', onVisibilityChange)
        }
      }, 'authentication-session: visibility probe')
    }
  }
}
