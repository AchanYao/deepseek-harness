/** Workspace command registration and browser-owned opening requests. */
import type { Context } from '@deepseek-ai/cordis'
import { createSnapshotStore } from '@deepseek-ai/dsh-client-store'
import type { SessionSummary } from '@deepseek-ai/dsh-api-session-controller/client'
import type { ShortcutCommand, ShortcutCommandId, ShortcutContext } from '@deepseek-ai/dsh-client-shortcuts/client'
import type { SnapshotStore } from '@deepseek-ai/dsh-client-store'
import type { SessionId } from '@deepseek-ai/dsh-session/types'
import type { RowToast } from './contract/slots.ts'
import type { UiWorkspace } from './navigation.ts'
import { panelActive, visibleMainSession } from './tree.ts'

/** Transient requests consumed by the existing workspace browser. */
export interface WorkspaceShortcutState {
  /** Zero while closed; each open request refocuses even an already visible field. */
  readonly searchRequest: number
  /** Last input in this Client instance, including while results are dismissed. */
  readonly searchQuery: string
  readonly addRequested: boolean
  readonly directoryBusy: boolean
  readonly renameTarget: { readonly sessionId: SessionId; readonly currentTitle: string } | null
}

type ShortcutUnavailable = Extract<RowToast, { kind: 'shortcutUnavailable' }>

interface WorkspaceShortcutControls {
  state: SnapshotStore<WorkspaceShortcutState>
  search: () => void
  setSearchQuery: (query: string) => void
  dismissSearch: (mode: 'remember' | 'clear') => void
  add: () => void
  closeAdd: () => void
  directoryBusy: (busy: boolean) => void
  rename: (sessionId: SessionId, currentTitle: string) => void
  closeRename: () => void
}

/**
 * Create the private browser request source shared by commands and controls.
 * @returns observable state and its complete mutation callbacks.
 */
export function createWorkspaceShortcutControls(): WorkspaceShortcutControls {
  let request = 0
  const state = createSnapshotStore<WorkspaceShortcutState>({
    searchRequest: 0, searchQuery: '', addRequested: false, directoryBusy: false, renameTarget: null,
  })
  return {
    state,
    search: () => { state.set({ ...state.getSnapshot(), searchRequest: ++request }) },
    setSearchQuery: (searchQuery) => {
      const current = state.getSnapshot()
      state.set({ ...current, searchRequest: current.searchRequest || ++request, searchQuery })
    },
    dismissSearch: (mode) => {
      const current = state.getSnapshot()
      const searchQuery = mode === 'clear' ? '' : current.searchQuery
      state.set({ ...current, searchRequest: 0, searchQuery })
    },
    add: () => { state.set(state.getSnapshot().directoryBusy ? state.getSnapshot() : { ...state.getSnapshot(), addRequested: true }) },
    closeAdd: () => { state.set({ ...state.getSnapshot(), addRequested: false }) },
    directoryBusy: (busy: boolean) => { state.set({ ...state.getSnapshot(), directoryBusy: busy }) },
    rename: (sessionId: SessionId, currentTitle: string) => {
      state.set({ ...state.getSnapshot(), renameTarget: { sessionId, currentTitle } })
    },
    closeRename: () => { state.set({ ...state.getSnapshot(), renameTarget: null }) },
  }
}

/**
 * Register navigation commands against the existing workspace owner.
 * Rename requires a nonblank main Conversation with no modal other than the navigation drawer obscuring it.
 * @param ctx - plugin context with the shortcut, locale, and model services.
 * @param navigation - session creation and forking from the pointer controls' navigation service.
 * @param controls - browser-owned opening requests.
 * @param archiveSession - shared archive action, including running-work confirmation and notices.
 * @param markSession - shared reading action; only failed writes raise a notice.
 * @param notify - explain an unavailable shortcut target through the Workspace overlay.
 */
export function installWorkspaceShortcuts(
  ctx: Context,
  navigation: Pick<UiWorkspace, 'startSession' | 'forkSession'>,
  controls: ReturnType<typeof createWorkspaceShortcutControls>,
  archiveSession: (sessionId: SessionId) => void,
  markSession: (sessionId: SessionId, unread: boolean) => void,
  notify: (notice: ShortcutUnavailable) => void,
): void {
  const t = ctx.locale.bind('workspace')
  const unavailable = (reason: ShortcutUnavailable['reason']) => {
    notify({ kind: 'shortcutUnavailable', reason })
    return { status: 'blocked', reason: t(reason) } as const
  }
  const withSession = (
    resolve: (target: SessionSummary, context: ShortcutContext) => ReturnType<ShortcutCommand['resolve']>,
  ): ShortcutCommand['resolve'] => (context) => {
    const covered = panelActive(ctx.layout.panelInfo.getSnapshot())
    const target = visibleMainSession(ctx.sessions.list.getSnapshot(), covered)
    if (target === undefined) return unavailable(covered ? 'shortcut.closePanel' : 'shortcut.noSession')
    return resolve(target, context)
  }
  const addReason = () => ctx.slots.entries('sidebar.workspaces.directoryFlow').length === 0
    ? t('shortcut.noPicker')
    : controls.state.getSnapshot().directoryBusy ? t('shortcut.directoryBusy') : null
  const register = (id: string, label: () => string, aliases: string[], code: string,
    modifiers: ('primary' | 'alt' | 'shift')[], webModifiers: ('primary' | 'alt' | 'shift')[], resolve: ShortcutCommand['resolve']): void => {
    ctx.effect(() => ctx.shortcuts.register({
      id: id as ShortcutCommandId, label, aliases, defaults: {
        'desktop:macos': { code, modifiers }, 'desktop:windows': { code, modifiers }, 'desktop:linux': { code, modifiers },
        'web:macos': { code, modifiers: webModifiers }, 'web:windows': { code, modifiers: webModifiers },
      },
      regions: ['page', 'editable'], modals: ['sidebar'], resolve,
    }), `ui-workspace: ${id}`)
  }
  register('session.new', () => t('session.new'), ['new session', 'new chat'], 'KeyN', ['primary'], ['primary', 'alt'],
    () => ({ status: 'handled', run: () => { navigation.startSession() } }))
  register('session.search', () => t('search.sessions.aria'), ['search sessions'], 'KeyK', ['primary'], ['primary', 'alt'],
    () => ({ status: 'handled', run: controls.search }))
  register('workspace.add', () => t('workspace.add'), ['add workspace', 'open folder'], 'KeyO', ['primary'], ['primary', 'alt'],
    () => {
      const reason = addReason()
      return reason === null ? { status: 'handled', run: controls.add } : { status: 'blocked', reason }
    })
  register('session.rename', () => t('rename.session.title'), ['rename session'], 'KeyG', ['primary', 'alt'], ['primary', 'alt'], withSession((target, context) => {
    if (target.blank) return unavailable('shortcut.noSession')
    if (context.modal !== null && context.modal !== 'sidebar') return { status: 'blocked', reason: t('shortcut.closeDialog') }
    return { status: 'handled', run: () => { controls.rename(target.id, target.title?.trim() ?? '') } }
  }))
  register('session.fork', () => t('menu.fork'), ['fork session'], 'KeyF', ['primary', 'alt'], ['primary', 'shift'], withSession((target) => {
    if (target.blank) return unavailable('shortcut.noCompletedTurn')
    return { status: 'handled', run: () => {
      // Navigation owns the same failure notice as the menu and chat.
      void navigation.forkSession(target.id).catch(() => undefined)
    } }
  }))
  register('session.archive', () => t('menu.archiveSession'), ['archive session'], 'KeyA', ['primary', 'shift'], ['primary', 'alt'], withSession(target => ({
    status: 'handled', run: () => { archiveSession(target.id) },
  })))
  ctx.effect(() => ctx.shortcuts.register({
    id: 'session.toggleRead' as ShortcutCommandId,
    label: () => t('shortcut.toggleRead'), aliases: ['mark as read', 'mark as unread', 'toggle unread'],
    defaults: {
      'desktop:macos': { code: 'KeyU', modifiers: ['primary', 'shift'] },
      'desktop:windows': { code: 'KeyU', modifiers: ['primary', 'shift'] },
      'web:macos': { code: 'KeyU', modifiers: ['primary', 'shift'] },
      'web:windows': { code: 'KeyU', modifiers: ['primary', 'shift'] },
    },
    regions: ['page', 'editable'], modals: [],
    resolve: withSession((target, context) => {
      if (target.blank) return unavailable('shortcut.noSession')
      // Like the row menu, a Peer that may not mark reading has no reading command.
      if (!ctx.remoteAccess.source('session', target.id, 'sessionStatus/mark').getSnapshot()) return { status: 'pass' }
      if (context.modal !== null) return { status: 'blocked', reason: t('shortcut.closeDialog') }
      if (ctx.workspaces.list.getSnapshot().archivedSessionIds.includes(target.id)) {
        return { status: 'blocked', reason: t('shortcut.archivedReading') }
      }
      const status = ctx.uiSession.sessionStatus
      if (!status.readingReady.getSnapshot()) return { status: 'blocked', reason: t('shortcut.readingUnavailable') }
      const unread = status.getSnapshot().get(target.id)?.completionUnread === true
      return { status: 'handled', run: () => { markSession(target.id, !unread) } }
    }),
  }), 'ui-workspace: session.toggleRead')
}
