/**
 * Cloud Hub Machines page: sidebar entry and main panel over `/api/daemons`.
 */
import type { Context as ClientContext } from '@deepseek-ai/cordis'
import type {} from '@deepseek-ai/dsh-client-locale/client'
import type { MainPanelId } from '@deepseek-ai/dsh-client-ui-layout/client'
import type {} from '@deepseek-ai/dsh-client-ui-renderer/client'
import type {} from '@deepseek-ai/dsh-client-ui-sidebar/client'
import { MachinesIcon } from './MachinesIcon.tsx'
import { MachinesPage } from './MachinesPage.tsx'
import { de, en, es, fr, ja, NS, pt, ru, zh, type MachinesKey } from './locales.ts'

declare module '@deepseek-ai/dsh-client-ui-slots/client' {
  interface LocaleNamespaceMap {
    /** Machines page copy. */
    'machines': MachinesKey
  }
}

/** The id shared by the sidebar entry and the main panel it opens. */
const PANEL_ID = 'machines' as MainPanelId

/** Services required to register the page and its dictionaries. */
export const inject = ['slots', 'locale']

/**
 * Register the Machines dictionaries, main panel, and sidebar entry.
 * @param ctx - browser plugin context.
 */
export function apply(ctx: ClientContext): void {
  ctx.effect(() => ctx.locale.register(NS, { zh, en, ja, es, fr, de, ru, pt }), 'ui-machines: dictionaries')
  const t = ctx.locale.bind(NS)
  ctx.effect(() => ctx.slots.inject('main', () => ctx.slots.register({
    name: 'main',
    key: PANEL_ID,
    locale: NS,
  }, MachinesPage)), 'ui-machines: page')
  ctx.effect(() => ctx.slots.inject('sidebar.panellist', () => ctx.slots.register({
    name: 'sidebar.panellist',
    id: PANEL_ID,
    order: 15,
    locale: NS,
    label: () => t('panel'),
  }, MachinesIcon)), 'ui-machines: sidebar')
}
