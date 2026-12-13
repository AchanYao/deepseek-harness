/** The card frame below a completed answer, the streaming fence draft preview, and the fallback for unavailable card bodies. */
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type ReactElement, type ReactNode } from 'react'
import { Button, StateDot, TextShimmer } from '@deepseek-ai/dsh-client-ui-primitives/client'
import type { HostObservable, InjectFace, PropsLocale, PropsRuntime, Translate } from '@deepseek-ai/dsh-client-ui-slots/client'
import type { SessionId } from '@deepseek-ai/dsh-session/types'
import type { ConversationTimelineSnapshot, TurnLocation } from '@deepseek-ai/dsh-client-ui-conversation/client'
import type {
  ActionCardDecision, ActionCardFence, ActionCardFields, ActionCardId, ActionCardProposal, ActionCardResult, ActionCardView,
} from '@deepseek-ai/dsh-action-cards/types'
import type {} from '@deepseek-ai/dsh-client-ui-chat/client'
import type { ActionCardKey } from './locales.ts'
import type { FoldedTextProps, RegisteredBody } from './registry.ts'
import { foldTextPreview, parseActionCardDraft } from './streaming-preview.ts'
import css from './Card.module.css'

/** Per-session coordination state between a streaming `action-card` fence and its settled turn-tail card. */
export interface SessionHandoffState {
  /** Render id of the first streaming fence currently holding the session's preview slot. */
  readonly activeFenceId: string | undefined
  /** Owning turn number of the active streaming fence when known from the Chat timeline. */
  readonly activeTurn?: number | undefined
  /** Monotonic counter incremented each time a settled turn-tail card mounts for the session. */
  readonly handoffEpoch: number
}

/**
 * Session-scoped store coordinating single-card streaming ownership and seamless handoff from
 * `ActionCardFenceBlock` to `ActionCardTail` across the `assistant/message` to `turn/end` window.
 */
export class ActionCardHandoffStore {
  private states: ReadonlyMap<SessionId, SessionHandoffState> = new Map()
  private readonly listeners = new Set<() => void>()

  /** Observable snapshot read by `conversation.chat.markdown.fence` components. */
  readonly source: HostObservable<ReadonlyMap<SessionId, SessionHandoffState>> = {
    getSnapshot: () => this.states,
    subscribe: (listener) => {
      this.listeners.add(listener)
      return () => { this.listeners.delete(listener) }
    },
  }

  /**
   * Check whether a streaming fence currently holds the preview slot for a Session.
   * @param sessionId - Session to inspect.
   * @returns true when an active streaming fence is registered for `sessionId`.
   */
  isActive(sessionId: SessionId): boolean {
    return this.states.get(sessionId)?.activeFenceId !== undefined
  }

  /**
   * Read the current handoff epoch for a Session.
   * @param sessionId - Session to inspect.
   * @returns monotonic handoff count (0 before any turn-tail card mounts).
   */
  epochOf(sessionId: SessionId): number {
    return this.states.get(sessionId)?.handoffEpoch ?? 0
  }

  /**
   * Claim the Session's single streaming preview slot for one fence instance.
   * @param sessionId - Session owning the fence.
   * @param fenceId - unique React id of the fence instance.
   * @param turn - owning turn number when known; a strictly newer turn supersedes a stale slot.
   * @returns true when `fenceId` owns the slot, false when another fence already holds it.
   */
  claim(sessionId: SessionId, fenceId: string, turn?: number): boolean {
    const current = this.states.get(sessionId)
    const newerTurn = turn !== undefined && current?.activeTurn !== undefined && turn > current.activeTurn
    if (current?.activeFenceId !== undefined && current.activeFenceId !== fenceId && !newerTurn) return false
    if (current?.activeFenceId === fenceId && current.activeTurn === turn) return true
    const next = new Map(this.states)
    next.set(sessionId, { activeFenceId: fenceId, activeTurn: turn, handoffEpoch: current?.handoffEpoch ?? 0 })
    this.publish(next)
    return true
  }

  /**
   * Release the Session's streaming preview slot when `fenceId` still holds it.
   * @param sessionId - Session owning the fence.
   * @param fenceId - unique React id of the fence instance releasing ownership.
   */
  release(sessionId: SessionId, fenceId: string): void {
    const current = this.states.get(sessionId)
    if (current === undefined || current.activeFenceId !== fenceId) return
    const next = new Map(this.states)
    next.set(sessionId, { activeFenceId: undefined, activeTurn: undefined, handoffEpoch: current.handoffEpoch })
    this.publish(next)
  }

  /**
   * Mark that a settled turn-tail card mounted for a Session, retiring any matching held draft card.
   * @param sessionId - Session whose turn-tail card just mounted.
   * @param turn - turn number of the mounted card; mismatches against a newer live turn are ignored.
   */
  markHandedOff(sessionId: SessionId, turn?: number): void {
    const current = this.states.get(sessionId)
    if (current?.activeFenceId === undefined) return
    if (turn !== undefined && current.activeTurn !== undefined && current.activeTurn !== turn) return
    const next = new Map(this.states)
    next.set(sessionId, { activeFenceId: undefined, activeTurn: undefined, handoffEpoch: current.handoffEpoch + 1 })
    this.publish(next)
  }

  private publish(states: ReadonlyMap<SessionId, SessionHandoffState>): void {
    this.states = states
    for (const listener of [...this.listeners]) listener()
  }
}

/** Session-bound actions and registered bodies, without a service in the component. */
export interface TailInjected {
  /**
   * Send one user action for a card of the displayed Session.
   * @param cardId - the card's id.
   * @param verb - `dismiss` or one of the kind's verbs.
   * @param payload - kind-defined fields.
   * @returns the Host result, or undefined when the reply was lost.
   */
  act: (cardId: ActionCardId, verb: string, payload?: ActionCardFields) => Promise<ActionCardResult | undefined>
  /**
   * Bind a body's own locale namespace.
   * @param locale - namespace the body declared.
   * @returns its translator.
   */
  bind: (locale: string) => Translate
  hooks: { bodies: HostObservable<ReadonlyMap<string, RegisteredBody>> }
  sessionId: SessionId
  /** Optional handoff hook notified when a settled turn-tail card mounts for this Session. */
  notifyTailMounted?: ((turn?: number) => void) | undefined
}

/** Session-bound dependencies injected into the `action-card` markdown fence layer. */
export interface FenceInjected {
  /**
   * Bind a registered streaming body's own locale namespace.
   * @param locale - namespace the body declared.
   * @returns its translator.
   */
  bind: (locale: string) => Translate
  handoff: ActionCardHandoffStore
  hooks: {
    bodies: HostObservable<ReadonlyMap<string, RegisteredBody>>
    handoff: HostObservable<ReadonlyMap<SessionId, SessionHandoffState>>
  }
  sessionId: SessionId
}

type TailProps = Pick<PropsRuntime<'conversation.chat.turnTail'>, 'turn' | 'useProjection'>
  & PropsLocale<'actionCards'> & InjectFace<TailInjected>

/** Props passed to {@link ActionCardFenceBlock} when mounted in `conversation.chat.markdown.fence`. */
export type ActionCardFenceBlockProps = PropsRuntime<'conversation.chat.markdown.fence'>
  & PropsLocale<'actionCards'> & InjectFace<FenceInjected>

/** Maximum hold window between `assistant/message` settlement and `turn/end` card handoff. */
const HANDOFF_TIMEOUT_MS = 800

/**
 * Fold omitted text without measuring layout; a wide grapheme counts twice so Chinese and English fold near the
 * same line. The full text is never altered.
 * @param props - text and its localized toggle labels.
 * @returns the paragraph and, when text was omitted, its toggle.
 */
export function FoldedText({ text, expandLabel, collapseLabel }: FoldedTextProps) {
  const id = useId()
  const [expanded, setExpanded] = useState(false)
  const preview = useMemo(() => foldTextPreview(text), [text])
  const toggle = useCallback((): void => { setExpanded(value => !value) }, [])
  return <>
    <p id={id} className={css.text}>{expanded || preview === undefined ? text : preview}</p>
    {preview !== undefined && <Button variant="ghost" size="sm" className={css.toggle} aria-expanded={expanded} aria-controls={id}
      onClick={toggle}>{expanded ? collapseLabel : expandLabel}</Button>}
  </>
}

/** The projection admits at most one card per turn; should several exist, the lowest card id is shown. */
function proposalOf(view: ActionCardView | undefined, turn: number): ActionCardProposal | undefined {
  let found: ActionCardProposal | undefined
  for (const proposal of Object.values(view?.proposals ?? {})) {
    if (proposal.turn === turn && (found === undefined || proposal.cardId < found.cardId)) found = proposal
  }
  return found
}

/** Find the latest open turn in the Chat timeline while a fence streams. */
function openTurnNumber(timeline: ConversationTimelineSnapshot): number | undefined {
  for (let index = timeline.turnOrder.length - 1; index >= 0; index--) {
    const turnNumber = timeline.turnOrder[index]
    if (turnNumber === undefined) continue
    const turn = timeline.turns.get(turnNumber)
    if (turn !== undefined && turn.end === undefined) return turnNumber
  }
  return undefined
}

/** Whether a turn has ended with a closing assistant answer that hosts its turn-tail card. */
function hasClosingTail(turn: TurnLocation | undefined): boolean {
  return turn !== undefined && turn.end !== undefined && turn.data.get('turn-tail')?.closing != null
}

/** Single source of truth for whether {@link ActionCardTail} renders a card for `turn`. */
function tailProposalOf(view: ActionCardView | undefined, turn: TurnLocation | undefined): ActionCardProposal | undefined {
  if (turn === undefined || turn.end === undefined) return undefined
  const proposal = proposalOf(view, turn.turn)
  if (proposal === undefined || !hasClosingTail(turn)) return undefined
  return proposal
}

function decisionOf(view: ActionCardView | undefined, cardId: string): ActionCardDecision | undefined {
  return view !== undefined && Object.hasOwn(view.decisions, cardId) ? view.decisions[cardId] : undefined
}

/** Language of the answer blocks that offer cards; the Host reads each card from its block. */
export const ACTION_CARD_FENCE: ActionCardFence = 'action-card'

function renderDraftSummary(title: string | undefined, brief: string | undefined): ReactNode {
  const titleNode = title === undefined
    ? <span className={css.skeletonTitle} aria-hidden="true" />
    : <strong className={css.title}>{title}</strong>
  const briefNode = brief === undefined
    ? (
      <div className={css.skeletonBrief} aria-hidden="true">
        <span className={css.skeletonLine} />
        <span className={css.skeletonLineShort} />
      </div>
    )
    : <p className={css.text}>{brief}</p>
  return <>{titleNode}{briefNode}</>
}

function StreamingActionCardFence({
  code, streaming, sessionId, useBodies, useHandoff, useChat, useProjection, handoff, bind, t,
}: {
  readonly code: string
  readonly streaming: boolean
  readonly sessionId: SessionId
  readonly useBodies: InjectFace<FenceInjected>['useBodies']
  readonly useHandoff: InjectFace<FenceInjected>['useHandoff']
  readonly useChat: PropsRuntime<'conversation.chat.markdown.fence'>['useChat']
  readonly useProjection: PropsRuntime<'conversation.chat.markdown.fence'>['useProjection']
  readonly handoff: ActionCardHandoffStore
  readonly bind: FenceInjected['bind']
  readonly t: PropsLocale<'actionCards'>['t']
}): ReactElement | null {
  const fenceId = useId()
  const everStreamedRef = useRef(streaming)
  if (streaming) everStreamedRef.current = true
  const startEpochRef = useRef<number | undefined>(undefined)
  const ownerTurnRef = useRef<number | undefined>(undefined)
  const draft = useMemo(() => parseActionCardDraft(code), [code])
  const sessionState = useHandoff(states => states.get(sessionId))
  const body = useBodies(bodies => (draft.action === undefined ? undefined : bodies.get(draft.action)))
  const actionCardsView = useProjection('actionCards')
  const trackedTurn = useChat((snapshot) => {
    if (!everStreamedRef.current) return undefined
    return ownerTurnRef.current ?? openTurnNumber(snapshot.timeline)
  })
  if (everStreamedRef.current && ownerTurnRef.current === undefined && trackedTurn !== undefined) {
    ownerTurnRef.current = trackedTurn
  }
  const closingTailReady = useChat((snapshot) => {
    const turnNumber = ownerTurnRef.current ?? trackedTurn
    return turnNumber !== undefined && hasClosingTail(snapshot.timeline.turns.get(turnNumber))
  })
  // Share the exact render predicate of ActionCardTail so the streaming preview unmounts in the same
  // render commit that mounts ActionCardTail, eliminating DOM double-card coexistence.
  const tailReady = trackedTurn !== undefined
    && closingTailReady
    && proposalOf(actionCardsView, trackedTurn) !== undefined

  useLayoutEffect(() => {
    if (!streaming || tailReady) return
    const claimed = handoff.claim(sessionId, fenceId, trackedTurn)
    if (claimed && startEpochRef.current === undefined) {
      startEpochRef.current = handoff.epochOf(sessionId)
    }
  }, [handoff, sessionId, fenceId, streaming, tailReady, trackedTurn])

  useLayoutEffect(() => () => {
    handoff.release(sessionId, fenceId)
  }, [handoff, sessionId, fenceId])

  const isOwner = sessionState?.activeFenceId === fenceId
  const handedOff = startEpochRef.current !== undefined
    && (sessionState?.handoffEpoch ?? 0) > startEpochRef.current
  const canShow = everStreamedRef.current && isOwner && !handedOff && !tailReady && (streaming || draft.jsonValid)

  useEffect(() => {
    if (isOwner && (tailReady || (!streaming && !draft.jsonValid))) {
      handoff.release(sessionId, fenceId)
      return
    }
    if (streaming || !canShow) return
    const timer = setTimeout(() => {
      handoff.release(sessionId, fenceId)
    }, HANDOFF_TIMEOUT_MS)
    return () => { clearTimeout(timer) }
  }, [isOwner, tailReady, streaming, draft.jsonValid, canShow, handoff, sessionId, fenceId])

  if (!canShow) return null

  const summary = renderDraftSummary(draft.title, draft.brief)
  let content: ReactNode
  if (body?.renderStreaming !== undefined) {
    content = body.renderStreaming({ code, draft, summary }, bind(body.locale))
  } else {
    content = (
      <>
        <header className={css.streamingHeader} role="status">
          <StateDot state="ongoing" size={13} />
          <TextShimmer active>{t('preparing')}</TextShimmer>
        </header>
        <div className={css.body}>
          {summary}
          <footer className={css.streamingFooter}>{t('preparingHint')}</footer>
        </div>
      </>
    )
  }

  return (
    <section
      className={css.card}
      aria-label={t('preparing')}
      aria-busy="true"
      data-action-card-streaming=""
      data-action={draft.action}
    >
      {content}
    </section>
  )
}

/**
 * Render a progressive native draft card while a body-variant `action-card` block streams, then hand off
 * seamlessly to {@link ActionCardTail}. Compact/reasoning blocks, settled historical blocks, and direct
 * non-streaming calls return `null` so raw card JSON is never exposed.
 * @param props - optional fence slot props; omitted or non-streaming calls outside an active handoff return `null`.
 * @returns the streaming draft card, or `null` when hidden.
 */
export function ActionCardFenceBlock(props?: Partial<ActionCardFenceBlockProps>): ReactElement | null {
  if (
    props === undefined
    || props.variant === 'compact'
    || props.code === undefined
    || props.streaming === undefined
    || props.sessionId === undefined
    || props.useBodies === undefined
    || props.useHandoff === undefined
    || props.useChat === undefined
    || props.useProjection === undefined
    || props.handoff === undefined
    || props.bind === undefined
    || props.t === undefined
  ) {
    return null
  }
  if (!props.streaming && !props.handoff.isActive(props.sessionId)) {
    return null
  }
  return (
    <StreamingActionCardFence
      code={props.code}
      streaming={props.streaming}
      sessionId={props.sessionId}
      useBodies={props.useBodies}
      useHandoff={props.useHandoff}
      useChat={props.useChat}
      useProjection={props.useProjection}
      handoff={props.handoff}
      bind={props.bind}
      t={props.t}
    />
  )
}

/**
 * Backwards-compatible alias of {@link ActionCardFenceBlock} registered on `conversation.chat.markdown.fence`.
 * Returns `null` when invoked without arguments or for settled/compact blocks.
 */
export const HiddenCardBlock = ActionCardFenceBlock

/**
 * Place the card admitted in a turn after that turn's final answer, once the turn has ended with one.
 * @param props - Turn location, projection reader, registered bodies and Session-bound actions.
 * @returns the card, or null while the turn is open or when it ended without answer text.
 */
export function ActionCardTail({ turn, useProjection, ...props }: TailProps) {
  const view = useProjection('actionCards')
  const proposal = tailProposalOf(view, turn)
  return proposal === undefined
    ? null : <ActionCard {...props} proposal={proposal} decision={decisionOf(view, proposal.cardId)} />
}

/**
 * Render the frame around one card.
 * @param props - the card, its state, registered bodies and actions.
 * @returns the card section.
 */
export function ActionCard({ proposal, decision, sessionId, act, bind, useBodies, notifyTailMounted, t }: {
  proposal: ActionCardProposal
  decision: ActionCardDecision | undefined
} & InjectFace<TailInjected> & PropsLocale<'actionCards'>) {
  const notifyTailMountedRef = useRef(notifyTailMounted)
  notifyTailMountedRef.current = notifyTailMounted
  useEffect(() => {
    notifyTailMountedRef.current?.(proposal.turn)
  }, [proposal.cardId, proposal.turn, sessionId])
  const body = useBodies(bodies => bodies.get(proposal.action))
  const send = useCallback((verb: string, payload?: ActionCardFields) => act(proposal.cardId, verb, payload), [act, proposal.cardId])
  const summary = <>
    <strong className={css.title}>{proposal.title}</strong>
    <FoldedText text={proposal.brief} expandLabel={t('expandBrief')} collapseLabel={t('collapseBrief')} />
  </>
  const fallback = <FallbackBody key={proposal.cardId} summary={summary} decision={decision} act={send} t={t} />
  // The frame re-renders on a locale change and hands the body a new summary, so the body re-renders with it.
  const content = body === undefined
    ? fallback
    : body.render({ proposal, decision, sessionId, summary, fallback, Folded: FoldedText, act: send }, bind(body.locale))
  return <section className={css.card} aria-label={proposal.title} data-action-card={proposal.cardId} data-action={proposal.action}>
    {content}
  </section>
}

/** Only dismissal is shared. Interpret other phases only for actions that define them. */
function recordedStatus({ action, phase }: ActionCardDecision): ActionCardKey {
  if (phase === 'dismissed') return 'dismissed'
  if (action === 'cos_action') {
    if (phase === 'running') return 'processing'
    if (phase === 'failed') return 'failed'
  }
  if (action === 'create_personalized_page' || action === 'enable_official_plugin') {
    if (action === 'create_personalized_page') {
      if (phase === 'creating' || phase === 'installing') return 'processing'
      if (phase === 'interrupted') return 'unconfirmed'
    }
    if (phase === 'failed' || phase === 'unconfirmed') return phase
  }
  return 'recorded'
}

/** A missing or incompatible body can dismiss an unstarted card, but cannot safely repeat an action. */
function FallbackBody({ summary, decision, act, t }: {
  summary: ReactNode
  decision: ActionCardDecision | undefined
  act: (verb: string) => Promise<ActionCardResult | undefined>
} & PropsLocale<'actionCards'>) {
  const [reply, setReply] = useState<ActionCardDecision | 'pending' | 'processing' | 'refused' | 'unconfirmed' | 'transport'>()
  const dismiss = useCallback(async (): Promise<void> => {
    setReply('pending')
    try {
      const result = await act('dismiss')
      if (result === undefined) setReply('transport')
      else if (result.status === 'settled') {
        // Dismissal is projected by the Host. A coalesced action may instead
        // return an existing decision that rules out another dismissal.
        setReply(result.decision.phase === 'dismissed' ? undefined : result.decision)
      }
      else if (result.status === 'accepted') setReply('processing')
      else setReply(result.status)
    } catch {
      // A lost reply does not prove failure; replay supplies the durable decision.
      setReply('transport')
    }
  }, [act])
  const dismissCard = useCallback((): void => { void dismiss() }, [dismiss])
  const current = decision ?? reply
  const status = typeof current === 'object' ? recordedStatus(current) : current
  const pending = status === 'pending'
  const alert = status === 'refused' || status === 'transport' || status === 'unconfirmed'
  const role = status === 'recorded' ? undefined : 'status'
  return <div className={css.body}>
    {summary}
    {status !== undefined && !pending && <>
      <p role={alert ? 'alert' : role} className={css.status}>
        {t(status === 'refused' ? 'unavailable' : status)}
      </p>
      {status !== 'dismissed' && <details className={css.status}>
        <summary>{t('review')}</summary>
        {typeof current === 'object' && <p className={css.text}>{t('record', { action: current.action, phase: current.phase })}</p>}
        <p className={css.text}>{t('reviewHint')}</p>
      </details>}
    </>}
    {(status === undefined || pending) && <footer className={css.footer}>
      <Button variant="ghost" size="sm" disabled={pending} onClick={dismissCard}>
        {pending && <StateDot state="ongoing" size={12} />}
        {t('dismiss')}
      </Button>
    </footer>}
  </div>
}
