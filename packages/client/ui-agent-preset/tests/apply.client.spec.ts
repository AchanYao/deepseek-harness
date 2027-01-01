/**
 * Registration: the General row, the settings section, the new-session chip,
 * the composer chip, and the header label all come from one apply, and each defers until the slot
 * it fills has been declared. A pushed settings change refreshes the surfaces
 * that are already showing, so a default set from one converges the other.
 */

import { Context } from '@deepseek-ai/cordis'
import { describe, expect, it, vi } from 'vitest'
import { resolveSlotLabel } from '@deepseek-ai/dsh-client-ui-slots/client'
import { SlotRegistry } from '@deepseek-ai/dsh-client-ui-renderer/client'
import { LocaleRuntime } from '@deepseek-ai/dsh-client-locale/client'
import { RemoteError, StaticUiResponsive, TestRemote } from '@deepseek-ai/dsh-client-test-runtime'
import type { SessionId } from '@deepseek-ai/dsh-session/types'
import { apply as settingsApply, inject as settingsInject } from '@deepseek-ai/dsh-client-ui-settings/client'
import { apply, inject } from '@deepseek-ai/dsh-client-ui-agent-preset/client'
import { AgentPresetComposerSeat } from '../src/client/AgentPresetComposerSeat.tsx'
import type { AgentPresetComposerSeatInjected } from '../src/client/AgentPresetComposerSeat.tsx'
import { AgentPresetLabel } from '../src/client/AgentPresetLabel.tsx'
import type { AgentPresetLabelInjected } from '../src/client/AgentPresetLabel.tsx'
import { AgentPresetSection } from '../src/client/AgentPresetSection.tsx'
import type { AgentPresetSectionInjected } from '../src/client/AgentPresetSection.tsx'
import { AgentPresetSeat } from '../src/client/AgentPresetSeat.tsx'
import type { AgentPresetSeatInjected } from '../src/client/AgentPresetSeat.tsx'
import { CreatePluginMenuItem, type CreatePluginMenuItemInjected } from '../src/client/CreatePluginMenuItem.tsx'
import type { AgentPresetRow } from '@deepseek-ai/dsh-agent-preset-registry/types'
import { brandString } from '@deepseek-ai/dsh-brand'

// These specs assert the shipped Chinese copy. The lane has no jsdom `window`,
// so browser-language detection never runs and a fresh LocaleRuntime opens on
// FALLBACK_LOCALE (en); each bench stages zh explicitly on the locale instead.

const ROSTER_ONE = {
  ok: true as const,
  value: {
    presets: [{ id: 'standard', isDefault: true }],
  },
}

/** The roster after this browser copied one preset of its own. */
const ROSTER_AUTHORED = {
  ok: true as const,
  value: {
    presets: [
      { id: 'standard', isDefault: true },
      { id: 'mine', isDefault: false },
    ],
  },
}

/** The same roster with a second preset carrying the default. */
const ROSTER_MOVED = {
  ok: true as const,
  value: {
    presets: [
      { id: 'standard', isDefault: false },
      { id: 'minimal', isDefault: true },
    ],
  },
}

async function bench(options: {
  failSettingsUpdate?: boolean
  selectGate?: Promise<void>
  /** The Host refuses every selection. */
  selectRefused?: boolean
  /** The preset the Host reports after a selection, when it differs from the request. */
  selectResult?: string
  /** The preset the Host reports a Session's Agent is composed under. */
  composed?: string
  settingsRosterGate?: Promise<undefined>
  describeGate?: Promise<undefined>
  presets?: AgentPresetRow[]
  legacyEnabled?: boolean
  legacyIds?: string[]
  developerToolsEnabled?: boolean
  labelRefused?: boolean
} = {}) {
  const ctx = new Context()
  // The host's answer, mutable so a spec can move the default the way the
  // settings surface does and watch who re-reads it.
  let ROSTER: { ok: true; value: { presets: AgentPresetRow[] } } = options.presets === undefined
    ? ROSTER_ONE : { ok: true, value: { presets: options.presets } }
  const moveDefault = (): void => { ROSTER = ROSTER_MOVED }
  await ctx.use(SlotRegistry)
  await ctx.use(StaticUiResponsive)
  const locale = new LocaleRuntime(ctx)
  locale.setLocale('zh')
  ctx.provide('locale', locale)
  const calls: string[] = []
  let savedDefault = ROSTER.value.presets.find(row => row.isDefault)?.id ?? 'standard'
  let presetRevision = 0
  let legacyEnabled = options.legacyEnabled
  let developerToolsEnabled = options.developerToolsEnabled ?? true
  let settingsSaved = false
  const settingsRosterStarted = Promise.withResolvers<undefined>()
  // The row reads `describe` to learn whether this browser may write at all,
  // and its default write is the one op this spec records.
  const chat = {
    ns: 'ui-agent-preset', autoGenerate: false, applies: 'live', secrets: [], revision: 1,
    schema: { type: 'object', dict: { chatEnabled: { type: 'boolean' } } },
    value: { chatEnabled: true },
  }
  const settings = {
    mutate: (ns: string, [op]: [{ value: boolean }]) => {
      calls.push(`${ns}:${String(op.value)}`)
      chat.value = { chatEnabled: op.value }
      chat.revision++
      return Promise.resolve({ ok: true as const, value: { ...chat } })
    },
    describe: () => Promise.resolve(options.describeGate).then(() => ({
      ok: true as const,
      value: {
        writable: true,
        hasDocument: true,
        // The accepted Developer tools preference shared by both preset surfaces.
        namespaces: [{ ...chat, value: { ...chat.value } }, {
          ns: 'ui-settings',
          schema: { type: 'object', dict: { enabled: { type: 'boolean' } } },
          value: { enabled: developerToolsEnabled },
          autoGenerate: false,
          applies: 'live',
          secrets: [],
          revision: 0,
        }, {
          ns: 'agent-preset-registry',
          schema: { type: 'object', dict: { selectedDefault: { type: 'string', meta: {} }, legacyEnabled: { type: 'boolean' } } },
          value: { selectedDefault: savedDefault, legacyEnabled: legacyEnabled ?? false },
          autoGenerate: false,
          applies: 'live',
          secrets: [],
          revision: presetRevision,
        }],
      },
    })),
    update: (_ns: string, patch: { selectedDefault?: unknown; legacyEnabled?: boolean }) => {
      calls.push(`settings:${JSON.stringify(patch)}`)
      if (options.failSettingsUpdate === true) {
        return Promise.resolve({
          ok: false as const,
          error: new RemoteError('gateway/internal', 'settings write disconnected', {}),
        })
      }
      if (typeof patch.selectedDefault === 'string') {
        savedDefault = patch.selectedDefault
      }
      if (patch.legacyEnabled !== undefined) legacyEnabled = patch.legacyEnabled
      presetRevision += 1
      ROSTER = options.presets === undefined ? savedDefault === 'minimal' ? ROSTER_MOVED : ROSTER_ONE
        : { ok: true, value: { presets: ROSTER.value.presets.map(row => ({ ...row, isDefault: row.id === savedDefault })) } }
      settingsSaved = true
      return Promise.resolve({ ok: true as const, value: {} })
    },

  }
  const remote = new TestRemote(ctx, { settings })
  // The roster and the switch are the AgentPresets Remote namespace; the
  // shared double carries no generated namespaces, so this spec stages its
  // own. Registered twice on purpose: the nested key satisfies the plugin's
  // `inject`, and the property is what `ctx.remote.agentPresets` reads,
  // because the double is a plain provided object rather than a Service.
  const agentPresets = {
    list: () => {
      calls.push('list')
      if (settingsSaved) {
        settingsRosterStarted.resolve(undefined)
        if (options.settingsRosterGate !== undefined) return options.settingsRosterGate.then(() => ROSTER)
      }
      if (legacyEnabled === undefined) return Promise.resolve(ROSTER)
      const legacyIds = options.legacyIds ?? ['standard', 'cordis']
      const effective = !legacyEnabled && legacyIds.includes(savedDefault) ? 'ptc' : savedDefault
      const presets = ROSTER.value.presets.filter(row => legacyEnabled || !legacyIds.includes(row.id))
        .map(row => ({ ...row, isDefault: row.id === effective }))
      return Promise.resolve({ ok: true as const, value: { presets, legacyEnabled, legacyIds } })
    },
    read: (id: string) => Promise.resolve({
      ok: true as const,
      value: { agentPreset: id, content: `# ${id}\n[]\n` },
    }),
    save: (id: string) => {
      calls.push(`save:${id}`)
      // The host's roster now contains it, which is the whole point of the
      // save and what every surface must converge on.
      ROSTER = ROSTER_AUTHORED
      return Promise.resolve({ ok: true as const, value: { saved: true } })
    },
    composed: (agentId: SessionId) => {
      calls.push(`composed:${agentId}`)
      return Promise.resolve({ ok: true as const, value: options.composed ?? null })
    },
    label: (agentId: SessionId) => {
      calls.push(`label:${agentId}`)
      if (options.labelRefused === true) {
        return Promise.resolve({ ok: false as const, error: new RemoteError('gateway/internal', 'label unavailable', {}) })
      }
      return Promise.resolve({ ok: true as const, value: { id: 'ptc', name: 'My workflow' } })
    },
    select: (_agentId: SessionId, agentPreset: string) => {
      calls.push(`select:${agentPreset}`)
      return Promise.resolve(options.selectGate).then(() => options.selectRefused === true
        ? { ok: false as const, error: new RemoteError('gateway/internal', 'selection refused', {}) }
        : { ok: true as const, value: options.selectResult ?? agentPreset })
    },
  }
  ctx.provide('remote:agentPresets', agentPresets as never)
  Object.assign(remote, { agentPresets })
  await ctx.use({ inject: [...settingsInject], apply: settingsApply })
  if (options.describeGate === undefined) {
    await vi.waitFor(() => {
      expect(ctx.configForms.developerTools.enabled.getSnapshot()).toBe(developerToolsEnabled)
    })
    await vi.waitFor(() => { expect(ctx.configForms.get('ui-settings').getSnapshot().status).toBe('ready') })
  }
  /** Publish a new Developer tools choice the way the settings mirror does. */
  const setDeveloperTools = async (enabled: boolean): Promise<void> => {
    developerToolsEnabled = enabled
    remote.emit('settings/document-updated', ['ui-settings', 1])
    await vi.waitFor(() => { expect(ctx.configForms.developerTools.enabled.getSnapshot()).toBe(enabled) })
  }
  return {
    ctx, slots: ctx.get('slots') as SlotRegistry, calls, moveDefault, remote,
    settingsRosterStarted: settingsRosterStarted.promise, setDeveloperTools,
  }
}

function declareRoot(slots: SlotRegistry): () => void {
  return slots.register({
    name: 'root',
    children: {
      'settings.general.item': { kind: 'list', scope: 'root' },
      'settings.section': { kind: 'list', scope: 'root' },
      conversation: { kind: 'single', scope: 'root' },
    },
  } as never, () => null)
}

/** The conversation's own declarations, which the chip and label wait for. */
function declareConversation(slots: SlotRegistry): () => void {
  return slots.register({
    name: 'conversation',
    children: {
      'conversation.hero.agentPreset': { kind: 'single', scope: 'session-maybe' },
      'conversation.input.left': { kind: 'list', scope: 'session' },
      'conversation.session.header.actions': { kind: 'list', scope: 'session' },
    },
  } as never, () => null)
}

/** The header label's injected face from the declared slot registry. */
function headerLabelInjected(slots: SlotRegistry): AgentPresetLabelInjected {
  return (slots.entries('conversation.session.header.actions')[0]!
    .inject as unknown as () => AgentPresetLabelInjected)()
}

/** Whether one slot entry's injected values are the preset chip's face. */
function isSeatFace(face: Record<string, unknown>): face is Record<string, unknown> & AgentPresetSeatInjected {
  return typeof face['load'] === 'function' && typeof face['select'] === 'function'
    && typeof face['hooks'] === 'object' && face['hooks'] !== null && 'agentPresetSeat' in face['hooks']
}

/** Whether one slot entry's injected values are the composer chip's face, which adds the notice's dismissal. */
function isComposerSeatFace(
  face: Record<string, unknown>,
): face is Record<string, unknown> & AgentPresetComposerSeatInjected {
  return isSeatFace(face) && typeof face['dismissComposerNotice'] === 'function'
    && typeof face['yieldComposerNotice'] === 'function'
    && 'composerNoticeDismissed' in face.hooks && 'composerNoticeYielded' in face.hooks
}

/** A Workspace UI double recording new-session starts. */
function uiWorkspaceDouble() {
  const starts: { workspaceId: unknown; options: unknown }[] = []
  return {
    starts,
    startSession: (workspaceId?: unknown, options?: unknown) => { starts.push({ workspaceId, options }) },
  }
}

/** A sessions double whose list can be moved and whose changes are pushed. */
function sessionsDouble(ctx: Context, state: {
  current?: string
  byId: Record<string, {
    id: string
    blank: boolean
    projectionValues?: { agentPreset?: string | null; agentPresetSelectable?: boolean }
  }>
}) {
  const listeners = new Set<() => void>()
  const bindings = new Map<string, { sessionId: SessionId; ctx: Context }>()
  const snapshot = () => ({
    ...state,
    byId: Object.fromEntries(Object.entries(state.byId).map(([id, row]) => [
      id,
      {
        ...row,
        retainedBy: state.current === id ? { mainView: 1 } : {},
      },
    ])),
  })
  return {
    list: {
      getSnapshot: snapshot,
      subscribe: (fn: () => void) => {
        listeners.add(fn)
        return () => listeners.delete(fn)
      },
    },
    binding: (id: string) => {
      if (state.byId[id] === undefined) return undefined
      let binding = bindings.get(id)
      if (binding === undefined) {
        binding = { sessionId: brandString<SessionId>(id), ctx }
        bindings.set(id, binding)
      }
      return binding
    },
    retainInfo: (id: string) => ({
      getSnapshot: () => {
        const retainedBy = snapshot().byId[id]?.retainedBy ?? {}
        return {
          referenceCount: Object.values(retainedBy).reduce((sum, count) => sum + count, 0),
          retainedBy,
        }
      },
      subscribe: (fn: () => void) => {
        listeners.add(fn)
        return () => listeners.delete(fn)
      },
    }),
    /** Push a list change the way the runtime's store does. */
    notify: () => { for (const fn of listeners) fn() },
    listenerCount: () => listeners.size,
  }
}

async function settingsWithoutChip(initialPreset: string, settingsRosterGate?: Promise<undefined>) {
  const b = await bench(settingsRosterGate === undefined ? {} : { settingsRosterGate })
  declareRoot(b.slots)
  const sessions = sessionsDouble(b.ctx, {
    current: 'blank',
    byId: { blank: { id: 'blank', blank: true, projectionValues: { agentPreset: initialPreset } } },
  })
  const bindingOwner = b.ctx.use({ apply() {} })
  await bindingOwner
  sessions.binding('blank')!.ctx = bindingOwner.ctx
  b.ctx.provide('sessions', sessions as never)
  const feature = b.ctx.use({ inject: [...inject], apply })
  await feature
  const section = (b.slots.entries('settings.section')[0]!
    .inject as unknown as () => AgentPresetSectionInjected)()
  await section.load()
  expect(b.slots.entries('conversation.hero.agentPreset')).toHaveLength(0)
  return { ...b, bindingOwner, feature, section, sessions }
}

describe('ui-agent-preset apply', () => {
  const settingsActions = [
    { action: 'makeDefault', initial: 'standard', selected: 'minimal', run: (section: AgentPresetSectionInjected) => section.makeDefault('minimal') },
  ]

  it.each(settingsActions)('synchronizes $action before the chip mounts', async ({ initial, selected, run }) => {
    const b = await settingsWithoutChip(initial)
    try {
      await run(b.section)
      expect(b.calls.filter(call => call.startsWith('select:'))).toEqual([`select:${selected}`])
      expect(b.sessions.listenerCount()).toBe(1)
    } finally {
      await b.ctx.fiber.dispose()
    }
    expect(b.sessions.listenerCount()).toBe(0)
  })

  it.each(settingsActions.flatMap(action => (['feature', 'binding'] as const).map(owner => ({ ...action, owner }))))(
    'does not finish $action into a disposed $owner before the chip mounts',
    async ({ initial, run, owner }) => {
      const saved = Promise.withResolvers<undefined>()
      const b = await settingsWithoutChip(initial, saved.promise)
      const operation = run(b.section)
      try {
        expect(b.sessions.listenerCount()).toBe(1)
        await b.settingsRosterStarted
        await (owner === 'feature' ? b.feature : b.bindingOwner).dispose()
        expect(b.sessions.listenerCount()).toBe(0)
        saved.resolve(undefined)
        await operation
        expect(b.calls.filter(call => call.startsWith('select:'))).toEqual([])
      } finally {
        saved.resolve(undefined)
        await operation
        await b.ctx.fiber.dispose()
      }
    },
  )

  it('declares the services it uses', () => {
    expect(inject).toEqual([
      'slots', 'sessions', 'locale', 'remote', 'remote:agentPresets', 'remote:settings', 'configForms', 'uiResponsive',
    ])
  })

  it('registers the settings section and no General row', async () => {
    const { ctx, slots } = await bench()
    ctx.provide('sessions', sessionsDouble(ctx, { byId: {} }) as never)
    declareRoot(slots)

    await ctx.use({ inject: [...inject], apply })

    // The default preset is edited in the section, where the roster is
    // visible; a General row would duplicate the same settings field.
    expect(slots.entries('settings.general.item')).toHaveLength(0)
    const section = slots.entries('settings.section')[0]!
    expect(section.component).toBe(AgentPresetSection)
    expect(section.options).toMatchObject({ id: 'agent-presets', order: 20 })
    // The nav label is a locale-following thunk; owners resolve it at read time.
    expect(resolveSlotLabel(section.options.label)).toBe('会话模式')
  })

  it('registers into a declaration that arrives after apply', async () => {
    const { ctx, slots } = await bench()
    ctx.provide('sessions', sessionsDouble(ctx, { byId: {} }) as never)
    await ctx.use({ inject: [...inject], apply })

    declareRoot(slots)

    await vi.waitFor(() => { expect(slots.entries('settings.section')).toHaveLength(1) })
  })

  it.each([false, true])('passes the plugin prompt to workspace navigation (current task: %s)', async (current) => {
    const { ctx, slots, setDeveloperTools } = await bench({ presets: [{ id: 'ptc', isDefault: true }] })
    try {
      slots.register({
        name: 'root',
        children: {
          'settings.section': { kind: 'list', scope: 'root' },
          conversation: { kind: 'single', scope: 'root' },
          'plugins.add.actions': { kind: 'list', scope: 'root' },
        },
      } as never, () => null)
      declareConversation(slots)
      ctx.provide('conversation', {} as never)
      const state = current ? { current: 'blank', byId: { blank: { id: 'blank', blank: true } } } : { byId: {} }
      ctx.provide('sessions', sessionsDouble(ctx, state) as never)
      const uiWorkspace = uiWorkspaceDouble()
      ctx.provide('uiWorkspace', uiWorkspace as never)
      const feature = ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })
      await feature

      const entry = slots.entries('plugins.add.actions')[0]!
      expect(entry.component).toBe(CreatePluginMenuItem)
      const action: Partial<CreatePluginMenuItemInjected> | undefined = entry.inject?.()
      if (action?.load === undefined || action.hooks === undefined || action.startPluginDraft === undefined) {
        throw new Error('expected the injected Create plugin actions')
      }
      await action.load()
      expect(action.hooks.agentPresets.getSnapshot().options).toEqual([{ id: 'ptc' }])

      await setDeveloperTools(false)
      action.startPluginDraft()
      expect(uiWorkspace.starts).toEqual([{ workspaceId: undefined, options: {
        agentPreset: 'ptc', prompt: '帮我创建一个 DSH 插件。', whenDraftExists: 'append',
      } }])
      expect(ctx.configForms.developerTools.enabled.getSnapshot()).toBe(false)

      await feature.dispose()
      expect(slots.entries('plugins.add.actions')).toHaveLength(0)
    } finally {
      await ctx.fiber.dispose()
    }
  })

  it('hands the section its own store, settings availability and default write', async () => {
    const { ctx, slots, setDeveloperTools } = await bench()
    ctx.provide('sessions', sessionsDouble(ctx, { byId: {} }) as never)
    declareRoot(slots)
    await ctx.use({ inject: [...inject], apply })

    const section = (slots.entries('settings.section')[0]!.inject as unknown as () => AgentPresetSectionInjected)()

    expect(section.hooks.presetSettings).toBe(ctx.configForms.get('agent-preset-registry'))
    await setDeveloperTools(false)
    expect(section.hooks.presetSettings.getSnapshot().writable).toBe(true)
    await section.load()
    await section.makeDefault('standard')
    expect(section.hooks.agentPresetSection.getSnapshot().rows)
      .toEqual([{ id: 'standard', isDefault: true }])
    await section.view('standard')
    expect(section.hooks.agentPresetSection.getSnapshot().view)
      .toEqual({ id: 'standard', title: 'standard', content: '# standard\n[]\n' })
    section.closeView()
    expect(section.hooks.agentPresetSection.getSnapshot().view).toBeNull()
  })

  it.each([
    { preset: 'ptc', blank: true, expected: [] },
    { preset: 'chat', blank: true, expected: ['select:ptc'] },
    { preset: 'chat', blank: false, expected: [] },
  ])('only moves a blank Chat task when hiding Chat ($preset, blank: $blank)', async ({ preset, blank, expected }) => {
    const b = await seatBench({ presets: [
      { id: 'ptc', isDefault: true }, { id: 'chat', isDefault: false },
    ] }, { preset, blank })
    try {
      const section = (b.slots.entries('settings.section')[0]!.inject as
        () => AgentPresetSectionInjected & Record<string, unknown>)()
      await section.load()
      await section.setChat(false)
      await vi.waitFor(() => { expect(b.seat.hooks.agentPresetSeat.getSnapshot().options).toEqual([{ id: 'ptc' }]) })
      await section.setChat(true)
      await vi.waitFor(() => { expect(b.seat.hooks.agentPresetSeat.getSnapshot().options).toEqual([{ id: 'ptc' }, { id: 'chat' }]) })
      expect(b.calls.filter(call => call.startsWith('select:'))).toEqual(expected)
    } finally { await b.ctx.fiber.dispose() }
  })

  it('clears staged Chat when the switch is turned off', async () => {
    const b = await seatBench()
    try {
      const section = (b.slots.entries('settings.section')[0]!.inject as
        () => AgentPresetSectionInjected & Record<string, unknown>)()
      await section.load()
      await b.seat.select('chat')
      expect(b.seat.hooks.agentPresetSeat.getSnapshot().current).toBe('chat')
      await section.setChat(false)
      await vi.waitFor(() => { expect(b.seat.hooks.agentPresetSeat.getSnapshot().current).toBe('standard') })
    } finally { await b.ctx.fiber.dispose() }
  })

  it('refreshes a showing surface when its namespace changes, and ignores others', async () => {
    const { ctx, slots, calls, remote } = await bench()
    ctx.provide('sessions', sessionsDouble(ctx, { byId: {} }) as never)
    declareRoot(slots)
    await ctx.use({ inject: [...inject], apply })
    const section = (slots.entries('settings.section')[0]!.inject as unknown as () => AgentPresetSectionInjected)()
    await section.load()
    const before = calls.length

    remote.emit('settings/document-updated', ['agent-preset-registry', 1])
    await vi.waitFor(() => { expect(calls.length).toBe(before + 3) })
    const afterRelevant = calls.length

    remote.emit('settings/document-updated', ['llm-deepseek', 1])
    await Promise.resolve()

    // The directory, section, and unbound seat re-read on their own namespace; an unrelated one moves
    // neither, so this rules out a blanket refresh on every settings write.
    expect(calls.length).toBe(afterRelevant)
  })

  it('re-reads both surfaces when the connection comes back', async () => {
    const { ctx, slots, calls } = await bench()
    declareRoot(slots)
    const conversation = declareConversation(slots)
    ctx.provide('conversation', {} as never)
    ctx.provide('sessions', sessionsDouble(ctx, { byId: {} }) as never)
    ctx.provide('uiWorkspace', uiWorkspaceDouble() as never)
    await ctx.use({ inject: [...inject], apply })
    const section = (slots.entries('settings.section')[0]!.inject as unknown as () => AgentPresetSectionInjected)()
    await section.load()
    const before = calls.length

    ctx.emit('connection/reset')

    // A reconnect can land on a host whose roster changed under the browser.
    await vi.waitFor(() => { expect(calls.length).toBe(before + 3) })
    conversation()
  })

  it('reads the roster again when the initial settings revision arrives after the section opened', async () => {
    const describeGate = Promise.withResolvers<undefined>()
    const b = await seatBench({ describeGate: describeGate.promise, legacyEnabled: false })
    try {
      const section = (b.slots.entries('settings.section')[0]!.inject as
        () => AgentPresetSectionInjected & Record<string, unknown>)()
      await section.load()
      expect(section.hooks.agentPresetSection.getSnapshot().settingsRevision).toBeUndefined()
      describeGate.resolve(undefined)
      await vi.waitFor(() => { expect(section.hooks.agentPresetSection.getSnapshot().settingsRevision).toBe(0) })
      await section.setLegacy(true)
      expect(section.hooks.agentPresetSection.getSnapshot().legacyEnabled).toBe(true)
    } finally { describeGate.resolve(undefined); await b.ctx.fiber.dispose() }
  })

  it('leaves the section alone until it has been opened once', async () => {
    const { ctx, slots, calls, remote } = await bench()
    ctx.provide('sessions', sessionsDouble(ctx, { byId: {} }) as never)
    declareRoot(slots)
    await ctx.use({ inject: [...inject], apply })
    const before = calls.length

    remote.emit('settings/document-updated', ['agent-preset-registry', 1])
    await vi.waitFor(() => { expect(calls.length).toBeGreaterThan(before) })

    // The directory and unbound seat reload: a section nobody opened has
    // nothing to converge, and reading the roster for it would be wasted.
    expect(calls.length - before).toBe(2)
  })

  it('registers the new-session chip, the composer chip and the header label, and drops them on disposal', async () => {
    const { ctx, slots } = await bench()
    declareRoot(slots)
    const conversation = declareConversation(slots)
    ctx.provide('conversation', {} as never)
    ctx.provide('sessions', sessionsDouble(ctx, { byId: {} }) as never)
    ctx.provide('uiWorkspace', uiWorkspaceDouble() as never)
    const fiber = ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })
    await fiber

    const chip = slots.entries('conversation.hero.agentPreset')[0]!
    expect(chip.component).toBe(AgentPresetSeat)
    const composerChip = slots.entries('conversation.input.left')[0]!
    expect(composerChip.component).toBe(AgentPresetComposerSeat)
    expect(composerChip.options).toMatchObject({ id: 'agent-preset' })
    const label = slots.entries('conversation.session.header.actions')[0]!
    expect(label.component).toBe(AgentPresetLabel)
    expect(label.options).toMatchObject({ id: 'agent-preset', order: -10 })
    await fiber.dispose()
    expect(slots.entries('conversation.hero.agentPreset')).toHaveLength(0)
    expect(slots.entries('conversation.input.left')).toHaveLength(0)
    expect(slots.entries('conversation.session.header.actions')).toHaveLength(0)
    expect(slots.entries('settings.section')).toHaveLength(0)
    conversation()
  })

  it('moves the chip when the default changes on the settings surface', async () => {
    const { ctx, slots, moveDefault, remote } = await bench()
    declareRoot(slots)
    const conversation = declareConversation(slots)
    ctx.provide('conversation', {} as never)
    ctx.provide('sessions', sessionsDouble(ctx, { byId: {} }) as never)
    ctx.provide('uiWorkspace', uiWorkspaceDouble() as never)
    await ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })

    const chip = slots.entries('conversation.hero.agentPreset')[0]!
    const seat = (chip.inject as unknown as () => AgentPresetSeatInjected)()
    await seat.load()
    expect(seat.hooks.agentPresetSeat.getSnapshot().current).toBe('standard')

    // The chip opens on the deployment default, and the setting it comes from
    // lives on another screen: without this the next session — the very one
    // the setting governs — would be composed from the previous default until
    // a reload.
    // An unrelated namespace moves nothing: the chip re-reads on its own
    // setting, not on every settings write in the process.
    moveDefault()
    remote.emit('settings/document-updated', ['llm-deepseek', 1])
    await Promise.resolve()
    expect(seat.hooks.agentPresetSeat.getSnapshot().current).toBe('standard')

    remote.emit('settings/document-updated', ['agent-preset-registry', 1])
    await vi.waitFor(() => {
      expect(seat.hooks.agentPresetSeat.getSnapshot().current).toBe('minimal')
    })
    conversation()
  })

  it('keys bound seats by Provider generation and refreshes every live seat', async () => {
    const { ctx, slots, calls, remote } = await bench()
    declareRoot(slots)
    declareConversation(slots)
    ctx.provide('conversation', {} as never)
    const state: {
      current?: string
      byId: Record<string, {
        id: string
        blank: boolean
        projectionValues?: { agentPreset?: string | null }
      }>
    } = {
      current: 's1',
      byId: { s1: { id: 's1', blank: true, projectionValues: { agentPreset: 'standard' } } },
    }
    const sessions = sessionsDouble(ctx, state)
    ctx.provide('sessions', sessions as never)
    ctx.provide('uiWorkspace', uiWorkspaceDouble() as never)
    await ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })
    const injectSeat = slots.entries('conversation.hero.agentPreset')[0]!
      .inject as unknown as (sessionId: SessionId) => AgentPresetSeatInjected
    const first = injectSeat(brandString<SessionId>('s1'))
    const same = injectSeat(brandString<SessionId>('s1'))
    expect(same.hooks.agentPresetSeat).toBe(first.hooks.agentPresetSeat)

    await first.load()
    const beforeRefresh = calls.length
    remote.emit('settings/document-updated', ['agent-preset-registry', 1])
    await vi.waitFor(() => { expect(calls.length).toBeGreaterThan(beforeRefresh + 2) })

    delete state.current
    sessions.notify()
    await first.load()
    state.byId = {}
    sessions.notify()
    await first.load()
    await ctx.fiber.dispose()
  })

  it.each(['feature', 'binding'] as const)('tracks bound preset changes until its %s owner stops', async (disposedOwner) => {
    const selection = Promise.withResolvers<undefined>()
    const { ctx, slots, calls } = await bench({ selectGate: selection.promise })
    try {
      declareRoot(slots)
      declareConversation(slots)
      ctx.provide('conversation', {} as never)
      const state = {
        current: 's1',
        byId: { s1: { id: 's1', blank: true, projectionValues: {} as { agentPreset?: string } } },
      }
      const sessions = sessionsDouble(ctx, state)
      const bindingOwner = ctx.use({ apply() {} })
      await bindingOwner
      sessions.binding('s1')!.ctx = bindingOwner.ctx
      ctx.provide('sessions', sessions as never)
      ctx.provide('uiWorkspace', uiWorkspaceDouble() as never)
      const feature = ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })
      await feature
      const seat = (slots.entries('conversation.hero.agentPreset')[0]!
        .inject as unknown as (sessionId: SessionId) => AgentPresetSeatInjected)(brandString<SessionId>('s1'))
      await seat.load()
      expect(seat.hooks.agentPresetSeat.getSnapshot().current).toBe('')

      state.byId.s1.projectionValues.agentPreset = 'standard'
      sessions.notify()
      expect(seat.hooks.agentPresetSeat.getSnapshot().current).toBe('standard')
      state.byId.s1.projectionValues.agentPreset = 'minimal'
      sessions.notify()
      expect(seat.hooks.agentPresetSeat.getSnapshot().current).toBe('minimal')
      expect(calls.filter(call => call.startsWith('select:'))).toEqual([])

      const selecting = seat.select('standard')
      expect(seat.hooks.agentPresetSeat.getSnapshot().busy).toBe(true)
      sessions.notify()
      sessions.notify()
      expect(calls.filter(call => call.startsWith('select:'))).toEqual(['select:standard'])
      selection.resolve(undefined)
      await selecting
      state.byId.s1.projectionValues.agentPreset = 'standard'
      sessions.notify()

      await (disposedOwner === 'feature' ? feature : bindingOwner).dispose()
      state.byId.s1.projectionValues.agentPreset = 'minimal'
      sessions.notify()
      expect(seat.hooks.agentPresetSeat.getSnapshot().current).toBe('standard')
    } finally {
      selection.resolve(undefined)
      await ctx.fiber.dispose()
    }
  })

  it('does not sync a blank Session that is not retained by the main view', async () => {
    const { ctx, slots, calls } = await bench()
    declareRoot(slots)
    declareConversation(slots)
    ctx.provide('conversation', {} as never)
    const sessions = sessionsDouble(ctx, {
      byId: { s1: { id: 's1', blank: true, projectionValues: { agentPreset: 'standard' } } },
    })
    ctx.provide('sessions', sessions as never)
    ctx.provide('uiWorkspace', uiWorkspaceDouble() as never)
    await ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })
    const section = (slots.entries('settings.section')[0]!
      .inject as unknown as () => AgentPresetSectionInjected)()
    await section.load()

    await section.makeDefault('minimal')

    expect(calls).not.toContain('select:minimal')
  })

  it('aligns Settings defaults with the current blank Session, never a running one', async () => {
    const { ctx, slots, calls } = await bench()
    declareRoot(slots)
    const conversation = declareConversation(slots)
    ctx.provide('conversation', {} as never)
    const sessionState = {
      current: 's1',
      byId: {
        s1: { id: 's1', blank: true, projectionValues: { agentPreset: 'standard' } },
      },
    }
    const sessions = sessionsDouble(ctx, sessionState)
    ctx.provide('sessions', sessions as never)
    ctx.provide('uiWorkspace', uiWorkspaceDouble() as never)
    await ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })
    const section = (slots.entries('settings.section')[0]!
      .inject as unknown as () => AgentPresetSectionInjected)()
    const seat = (slots.entries('conversation.hero.agentPreset')[0]!
      .inject as unknown as (sessionId: SessionId) => AgentPresetSeatInjected)(brandString<SessionId>('s1'))
    await Promise.all([section.load(), seat.load()])

    await section.makeDefault('minimal')
    expect(calls.filter(call => call.startsWith('select:'))).toEqual(['select:minimal'])
    expect(seat.hooks.agentPresetSeat.getSnapshot().current).toBe('minimal')
    sessionState.byId.s1.projectionValues.agentPreset = 'minimal'

    expect(seat.hooks.agentPresetSeat.getSnapshot().current).toBe('minimal')

    sessionState.byId.s1.blank = false
    await section.makeDefault('standard')
    expect(calls.filter(call => call.startsWith('select:'))).toEqual(['select:minimal'])
    conversation()
  })

  it.each([
    { preset: 'standard', blank: true, expected: ['select:ptc'] },
    { preset: 'cordis', blank: true, expected: ['select:ptc'] },
    { preset: 'chat', blank: true, expected: [] },
    { preset: 'standard', blank: false, expected: [] },
  ])('disabling Legacy only switches a blank Legacy task ($preset, blank: $blank)', async ({ preset, blank, expected }) => {
    const b = await seatBench({ legacyEnabled: true }, { preset, blank })
    try {
      const section = (b.slots.entries('settings.section')[0]!.inject as
        () => AgentPresetSectionInjected & Record<string, unknown>)()
      await section.load()
      await section.setLegacy(false)
      const state = section.hooks.agentPresetSection.getSnapshot()
      expect(state.legacyEnabled).toBe(false)
      expect(state.rows.find(row => row.isDefault)?.id).toBe('ptc')
      expect(state.rows.some(row => row.id === 'standard')).toBe(false)
      await section.setLegacy(true)
      expect(section.hooks.agentPresetSection.getSnapshot().legacyEnabled).toBe(true)
      expect(section.hooks.agentPresetSection.getSnapshot().rows.find(row => row.isDefault)?.id).toBe('ptc')
      expect(b.calls.filter(call => call.startsWith('select:'))).toEqual(expected)
    } finally { await b.ctx.fiber.dispose() }
  })

  it.each([
    { preset: 'classic', expected: ['select:ptc'] },
    { preset: 'standard', expected: [] },
    { preset: 'cordis', expected: [] },
  ])('respects a custom Legacy id without replacing a normal $preset override', async ({ preset, expected }) => {
    const b = await seatBench({
      legacyEnabled: true, legacyIds: ['classic'], presets: [
        { id: 'classic', name: 'Classic', isDefault: true }, { id: 'standard', name: 'My mode', isDefault: false },
        { id: 'cordis', name: 'Own mode', isDefault: false }, { id: 'ptc', isDefault: false },
      ],
    }, { preset, blank: true })
    try {
      const section = (b.slots.entries('settings.section')[0]!.inject as
        () => AgentPresetSectionInjected & Record<string, unknown>)()
      await section.load()
      await section.setLegacy(false)
      expect(b.calls.filter(call => call.startsWith('select:'))).toEqual(expected)
    } finally { await b.ctx.fiber.dispose() }
  })

  it('reloads Host truth after a default save failure', async () => {
    const { ctx, slots, calls } = await bench({ failSettingsUpdate: true })
    ctx.provide('sessions', sessionsDouble(ctx, { byId: {} }) as never)
    declareRoot(slots)
    await ctx.use({ inject: [...inject], apply })
    const section = (slots.entries('settings.section')[0]!
      .inject as unknown as () => AgentPresetSectionInjected)()
    await section.load()
    expect(section.hooks.agentPresetSection.getSnapshot().rows)
      .toEqual([{ id: 'standard', isDefault: true }])

    await section.makeDefault('minimal')

    expect(calls.filter(call => call === 'list')).toHaveLength(2)
    expect(section.hooks.agentPresetSection.getSnapshot()).toMatchObject({
      saving: false, error: 'settings write disconnected',
    })
  })

  it('applies the staged choice to the blank session the flow lands on', async () => {
    const { ctx, slots, calls } = await bench()
    declareRoot(slots)
    declareConversation(slots)
    ctx.provide('conversation', {} as never)
    const state: {
      current?: string
      byId: Record<string, {
        id: string
        blank: boolean
        projectionValues?: { agentPreset?: string | null }
      }>
    } = { byId: {} }
    const sessions = sessionsDouble(ctx, state)
    ctx.provide('sessions', sessions as never)
    ctx.provide('uiWorkspace', uiWorkspaceDouble() as never)
    await ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })
    const injectSeat = slots.entries('conversation.hero.agentPreset')[0]!
      .inject as unknown as (sessionId?: SessionId) => AgentPresetSeatInjected
    const chip = injectSeat()

    await chip.load()
    // Picked on the hero screen, where there is no session yet.
    await chip.select('minimal')
    expect(calls).not.toContain('select:minimal')

    state.current = 's1'
    state.byId['s1'] = {
      id: 's1', blank: true, projectionValues: { agentPreset: 'standard' },
    }
    sessions.notify()
    const bound = injectSeat(brandString<SessionId>('s1'))
    await bound.load()

    // Connecting a workspace produced the session; the stage reaches it there.
    await vi.waitFor(() => { expect(calls).toContain('select:minimal') })
  })

  it('applies the stage to a session that records no preset of its own', async () => {
    const { ctx, slots, calls } = await bench()
    declareRoot(slots)
    declareConversation(slots)
    ctx.provide('conversation', {} as never)
    const sessions = sessionsDouble(ctx, {
      current: 's1',
      byId: { s1: { id: 's1', blank: true } },
    })
    ctx.provide('sessions', sessions as never)
    ctx.provide('uiWorkspace', uiWorkspaceDouble() as never)
    await ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })
    const chip = (slots.entries('conversation.hero.agentPreset')[0]!
      .inject as unknown as (sessionId: SessionId) => AgentPresetSeatInjected)(brandString<SessionId>('s1'))

    await chip.load()
    await chip.select('minimal')

    // A session created before the deployment composed presets records none;
    // reading that as "already runs it" would drop the pick on the floor.
    expect(calls).toContain('select:minimal')
  })

  it('selects for a started Session that records no preset, through the composer chip', async () => {
    const { ctx, slots, calls } = await bench({ composed: 'standard', presets: [
      { id: 'standard', isDefault: true }, { id: 'chat', isDefault: false },
    ] })
    declareRoot(slots)
    declareConversation(slots)
    ctx.provide('conversation', {} as never)
    const sessions = sessionsDouble(ctx, {
      current: 'imported',
      byId: { imported: { id: 'imported', blank: false, projectionValues: { agentPreset: null, agentPresetSelectable: true } } },
    })
    ctx.provide('sessions', sessions as never)
    ctx.provide('uiWorkspace', uiWorkspaceDouble() as never)
    await ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })
    const chip = slots.entries('conversation.input.left')[0]!.inject?.(brandString<SessionId>('imported') as never)
    if (chip === undefined || !isSeatFace(chip)) throw new Error('the composer chip injects no seat face')

    await chip.load()
    // The log names no preset, so the chip shows the one the Host composed the Agent under.
    expect(calls).toContain('composed:imported')
    expect(chip.hooks.agentPresetSeat.getSnapshot().current).toBe('standard')

    await expect(chip.select('chat')).resolves.toBeUndefined()
    expect(calls).toContain('select:chat')
    expect(chip.hooks.agentPresetSeat.getSnapshot().current).toBe('chat')
  })

  it('shares one notice dismissal between the composer chips of every Session, and keeps stepping aside per Session', async () => {
    const { ctx, slots } = await bench({ composed: 'standard', presets: [
      { id: 'standard', isDefault: true }, { id: 'chat', isDefault: false },
    ] })
    declareRoot(slots)
    declareConversation(slots)
    ctx.provide('conversation', {} as never)
    const imported = { blank: false, projectionValues: { agentPreset: null, agentPresetSelectable: true } }
    ctx.provide('sessions', sessionsDouble(ctx, {
      current: 'first',
      byId: { first: { id: 'first', ...imported }, second: { id: 'second', ...imported } },
    }) as never)
    ctx.provide('uiWorkspace', uiWorkspaceDouble() as never)
    await ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })
    const entry = slots.entries('conversation.input.left')[0]!
    const first = entry.inject?.(brandString<SessionId>('first') as never)
    const second = entry.inject?.(brandString<SessionId>('second') as never)
    if (first === undefined || !isComposerSeatFace(first) || second === undefined || !isComposerSeatFace(second)) {
      throw new Error('the composer chip injects no notice face')
    }
    expect(first.hooks.composerNoticeDismissed.getSnapshot()).toBe(false)
    expect(second.hooks.composerNoticeDismissed.getSnapshot()).toBe(false)

    // Stepping aside for the editor is remembered per Session and is not a dismissal.
    first.yieldComposerNotice()
    first.yieldComposerNotice()
    expect(second.hooks.composerNoticeYielded.getSnapshot()).toEqual(['first'])
    second.yieldComposerNotice()
    expect(first.hooks.composerNoticeYielded.getSnapshot()).toEqual(['first', 'second'])
    expect(first.hooks.composerNoticeDismissed.getSnapshot()).toBe(false)

    first.dismissComposerNotice()

    expect(second.hooks.composerNoticeDismissed.getSnapshot()).toBe(true)
  })

  it('forgets the stage once it has been spent', async () => {
    const { ctx, slots, calls } = await bench()
    declareRoot(slots)
    declareConversation(slots)
    ctx.provide('conversation', {} as never)
    const state = {
      current: 's1',
      byId: {
        s1: { id: 's1', blank: true, projectionValues: { agentPreset: 'standard' } },
      },
    }
    const sessions = sessionsDouble(ctx, state)
    ctx.provide('sessions', sessions as never)
    ctx.provide('uiWorkspace', uiWorkspaceDouble() as never)
    await ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })
    const chip = (slots.entries('conversation.hero.agentPreset')[0]!
      .inject as unknown as (sessionId: SessionId) => AgentPresetSeatInjected)(brandString<SessionId>('s1'))

    await chip.load()
    await chip.select('minimal')
    const spent = calls.filter(call => call === 'select:minimal').length
    sessions.notify()
    sessions.notify()

    // Every later list movement would re-apply a stage that was not cleared,
    // switching sessions the user never picked for.
    await Promise.resolve()
    expect(calls.filter(call => call === 'select:minimal')).toHaveLength(spent)
  })

  it.each(['ptc', 'chat', 'mine'])('keeps the staged %s choice when Coding Tools change', async (preset) => {
    const b = await seatBench({ presets: [
      { id: 'chat', isDefault: false }, { id: 'ptc', isDefault: true }, { id: 'mine', name: 'Mine', isDefault: false },
    ] })
    try {
      await b.seat.select(preset)
      await b.setDeveloperTools(false)
      await b.seat.load()
      expect(b.seat.hooks.agentPresetSeat.getSnapshot().current).toBe(preset)
      await b.setDeveloperTools(true)
      expect(b.seat.hooks.agentPresetSeat.getSnapshot().current).toBe(preset)
      expect(b.calls.filter(call => call.startsWith('settings:'))).toEqual([])
    } finally { await b.ctx.fiber.dispose() }
  })

  it('loads the header label from the shared roster store', async () => {
    const { ctx, slots, calls } = await bench()
    declareRoot(slots)
    declareConversation(slots)
    ctx.provide('conversation', {} as never)
    ctx.provide('sessions', sessionsDouble(ctx, { byId: {} }) as never)
    ctx.provide('uiWorkspace', uiWorkspaceDouble() as never)
    await ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })
    const label = headerLabelInjected(slots)

    await label.load()

    expect(label.hooks.agentPresets.getSnapshot().options).toEqual([{ id: 'standard' }])
    expect(await label.readLabel(brandString<SessionId>('s1'))).toEqual({ id: 'ptc', name: 'My workflow' })
    expect(calls).toContain('label:s1')
  })

  it('returns no session label when the Host refuses its scoped read', async () => {
    const { ctx, slots, calls } = await bench({ labelRefused: true })
    declareRoot(slots)
    declareConversation(slots)
    ctx.provide('conversation', {} as never)
    ctx.provide('sessions', sessionsDouble(ctx, { byId: {} }) as never)
    ctx.provide('uiWorkspace', uiWorkspaceDouble() as never)
    await ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })
    const label = headerLabelInjected(slots)

    expect(await label.readLabel(brandString<SessionId>('s1'))).toBeNull()
    expect(calls).toContain('label:s1')
  })

  it('passes a mode prompt without staging a choice when navigation needs a recent workspace', async () => {
    const { ctx, slots } = await bench()
    declareRoot(slots)
    const conversation = declareConversation(slots)
    ctx.provide('conversation', {} as never)
    ctx.provide('sessions', sessionsDouble(ctx, { byId: {} }) as never)
    const uiWorkspace = uiWorkspaceDouble()
    ctx.provide('uiWorkspace', uiWorkspace as never)
    await ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })
    const section = (slots.entries('settings.section')[0]!.inject as unknown as () => AgentPresetSectionInjected)()
    const injectSeat = slots.entries('conversation.hero.agentPreset')[0]!
      .inject as unknown as (sessionId?: SessionId) => AgentPresetSeatInjected
    const seat = injectSeat()

    await section.load()
    section.startModeDraft?.()

    expect(section.startModeDraft).toBeDefined()
    expect(seat.hooks.agentPresetSeat.getSnapshot().current).toBe('')
    expect(uiWorkspace.starts).toEqual([{ workspaceId: undefined, options: {
      agentPreset: 'ptc', prompt: '帮我创建一个自定义会话模式。', whenDraftExists: 'append',
    } }])
    conversation()
  })

  it('stages Agent Mode only on a main blank that does not list another preset', async () => {
    const { ctx, slots, calls } = await bench()
    declareRoot(slots)
    const conversation = declareConversation(slots)
    ctx.provide('conversation', {} as never)
    const state = {
      current: 's1',
      byId: { s1: { id: 's1', blank: true, projectionValues: { agentPreset: 'standard' } } },
    }
    const sessions = sessionsDouble(ctx, state)
    ctx.provide('sessions', sessions as never)
    const uiWorkspace = uiWorkspaceDouble()
    ctx.provide('uiWorkspace', uiWorkspace as never)
    await ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })
    const section = (slots.entries('settings.section')[0]!.inject as unknown as () => AgentPresetSectionInjected)()
    const injectSeat = slots.entries('conversation.hero.agentPreset')[0]!
      .inject as unknown as (sessionId?: SessionId) => AgentPresetSeatInjected
    const seat = injectSeat(brandString<SessionId>('s1'))

    await seat.load()
    await section.load()
    section.startModeDraft?.()
    expect(uiWorkspace.starts).toEqual([{ workspaceId: undefined, options: { prompt: '帮我创建一个自定义会话模式。', whenDraftExists: 'append', agentPreset: 'ptc' } }])

    // Navigation opens another blank for Agent Mode, so the Standard main blank is neither staged nor switched.
    expect(seat.hooks.agentPresetSeat.getSnapshot().current).toBe('standard')
    sessions.notify()
    await Promise.resolve()
    expect(seat.hooks.agentPresetSeat.getSnapshot().current).toBe('standard')
    expect(calls).not.toContain('select:ptc')

    // A blank whose listed preset is already Agent Mode is staged and follows its projection.
    state.byId.s1 = { id: 's1', blank: true, projectionValues: { agentPreset: 'ptc' } }
    sessions.notify()
    section.startModeDraft?.()
    await vi.waitFor(() => { expect(seat.hooks.agentPresetSeat.getSnapshot().current).toBe('ptc') })
    expect(seat.hooks.agentPresetSeat.getSnapshot().introduce).toBe(true)
    seat.introduced()
    expect(seat.hooks.agentPresetSeat.getSnapshot().introduce).toBe(false)
    const acknowledged = seat.hooks.agentPresetSeat.getSnapshot()
    seat.introduced()
    expect(seat.hooks.agentPresetSeat.getSnapshot()).toBe(acknowledged)
    expect(calls).not.toContain('select:ptc')
    conversation()
  })

  it.each([false, true])('keeps the bound Agent Mode outcome when the roster load lands late (refused: %s)', async (refused) => {
    const selection = Promise.withResolvers<undefined>()
    const { ctx, slots, calls } = await bench({ selectGate: selection.promise })
    declareRoot(slots)
    const conversation = declareConversation(slots)
    ctx.provide('conversation', {} as never)
    const state: {
      current?: string
      byId: Record<string, {
        id: string
        blank: boolean
        projectionValues?: { agentPreset?: string | null }
      }>
    } = { byId: {} }
    const sessions = sessionsDouble(ctx, state)
    ctx.provide('sessions', sessions as never)
    ctx.provide('uiWorkspace', uiWorkspaceDouble() as never)
    await ctx.use({ inject: [...inject, 'conversation', 'sessions', 'uiWorkspace'], apply })
    const section = (slots.entries('settings.section')[0]!.inject as unknown as () => AgentPresetSectionInjected)()
    const injectSeat = slots.entries('conversation.hero.agentPreset')[0]!
      .inject as unknown as (sessionId?: SessionId) => AgentPresetSeatInjected
    const unboundSeat = injectSeat()

    await section.load()
    state.current = 's1'
    state.byId['s1'] = { id: 's1', blank: true }
    const boundSeat = injectSeat(brandString<SessionId>('s1'))
    section.startModeDraft?.()
    const loading = boundSeat.load()
    await vi.waitFor(() => { expect(calls).toContain('select:ptc') })
    if (refused) selection.reject(new Error('Agent Mode failed to mount'))
    else selection.resolve(undefined)
    await loading
    await vi.waitFor(() => { expect(boundSeat.hooks.agentPresetSeat.getSnapshot().busy).toBe(false) })

    // The chip mounts with the flow's session, so its roster load can land
    // AFTER the stage was consumed; the session's own composition is what
    // the display must keep — not the deployment default.
    state.byId['s1'] = {
      id: 's1', blank: true, projectionValues: { agentPreset: refused ? null : 'ptc' },
    }
    await boundSeat.load()

    expect(boundSeat.hooks.agentPresetSeat.getSnapshot()).toMatchObject({
      current: refused ? '' : 'ptc',
      error: refused ? { preset: { id: 'ptc' }, reason: 'Agent Mode failed to mount' } : null,
    })
    expect(unboundSeat.hooks.agentPresetSeat.getSnapshot().error).toBeNull()
    boundSeat.dismissRefusal(boundSeat.hooks.agentPresetSeat.getSnapshot().error)
    expect(boundSeat.hooks.agentPresetSeat.getSnapshot().error).toBe(refused ? 'Agent Mode failed to mount' : null)
    conversation()
  })

  it('offers no creator draft while the conversation flow is absent', async () => {
    const { ctx, slots } = await bench()
    ctx.provide('sessions', sessionsDouble(ctx, { byId: {} }) as never)
    declareRoot(slots)

    await ctx.use({ inject: [...inject], apply })

    // No conversation scope mounted: the face omits the affordance and the
    // section hides its button rather than staging into nowhere.
    const section = (slots.entries('settings.section')[0]!.inject as unknown as () => AgentPresetSectionInjected)()
    expect(section.startModeDraft).toBeUndefined()
  })
})

/** Official presets plus one custom preset whose id and name must not leave the Client. */
const SEAT_ROSTER: AgentPresetRow[] = [
  { id: 'standard', isDefault: true }, { id: 'chat', isDefault: false },
  { id: 'ptc', isDefault: false },
  { id: 'private-id', name: 'Private name', isDefault: false },
]

/**
 * Mount the picker seat for preset tests. Without `bound` the chip
 * is the unbound new-session seat; otherwise it binds Session `blank`, which is
 * the main view's current Session unless `current` is false.
 */
async function seatBench(
  options: Parameters<typeof bench>[0] = {},
  bound?: { preset?: string; blank: boolean; current?: boolean },
) {
  const b = await bench({ presets: SEAT_ROSTER, ...options })
  declareRoot(b.slots)
  declareConversation(b.slots)
  b.ctx.provide('conversation', {} as never)
  const sessions = sessionsDouble(b.ctx, bound === undefined ? { byId: {} } : {
    ...bound.current === false ? {} : { current: 'blank' },
    byId: { blank: {
      id: 'blank', blank: bound.blank,
      projectionValues: bound.preset === undefined ? {} : { agentPreset: bound.preset },
    } },
  })
  b.ctx.provide('sessions', sessions as never)
  b.ctx.provide('uiWorkspace', uiWorkspaceDouble() as never)
  await b.ctx.use({ inject: [...inject], apply })
  const seat = (b.slots.entries('conversation.hero.agentPreset')[0]!.inject as
    (sessionId?: SessionId) => AgentPresetSeatInjected & Record<string, unknown>)(
    bound === undefined ? undefined : brandString<SessionId>('blank'))
  await seat.load()
  return { ...b, seat, sessions }
}
