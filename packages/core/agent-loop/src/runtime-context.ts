/**
 * Durable admission state for the dynamic runtime-context snapshot.
 * @module @deepseek-ai/dsh-agent-loop/runtime-context
 */

import { createUserMessage } from '@deepseek-ai/dsh-llm'
import type { ContextFormed, ContextSnapshotSection } from '@deepseek-ai/dsh-llm'
import type { Session, SessionEvent, SessionSeq, UserMessage } from '@deepseek-ai/dsh-session'
import { isReplacementSurfaceEvent } from '@deepseek-ai/dsh-session'
import { deepEqualJson } from '@deepseek-ai/dsh-util-values'
import type { Context } from '@deepseek-ai/cordis'
declare module '@deepseek-ai/dsh-llm/types' {
  interface MessageSourceMap {
    'runtime-context': { kind: 'runtime-context' } & ContextFormed
  }
}

const SOURCE = 'runtime-context'
const DELTA_INTRO = 'The following session context sections changed. Unchanged sections from earlier runtime-context snapshots still apply:'
const DELTA_PREFIX = `<system-reminder>\n${DELTA_INTRO}`
const CLEARED = '<system-reminder>\nCurrent runtime context: none. Earlier runtime-context snapshots no longer apply.\n</system-reminder>'

function isOwned(message: UserMessage): boolean {
  return message.source.kind === SOURCE
}

function isDeltaSnapshot(message: UserMessage): boolean {
  const first = message.content[0]
  return first?.type === 'text' && first.text.startsWith(DELTA_PREFIX)
}

/** Older runtime-context messages may omit the structured snapshot contributions. */
function sectionsOf(message: UserMessage): readonly ContextSnapshotSection[] | undefined {
  return message.source.kind === SOURCE && message.source.form === 'snapshot' ? message.source.sections : undefined
}

/** Committed events from the newest backward; the restore scans stop at the first match. */
function eventsNewestFirst(session: Session): readonly SessionEvent[] {
  // oxlint-disable-next-line typescript/no-deprecated -- Existing Session history read; migration deferred.
  return session.snapshotEvents().toReversed()
}

/** Tracks the last retained runtime-context snapshot without owning its commit. */
export class RuntimeContextProjection {
  private readonly session: Session
  /** `undefined` means no snapshot ever existed; `null` means none is retained. */
  private retained: {
    seq: SessionSeq
    sections: readonly ContextSnapshotSection[] | undefined
    dependsOnSeqs: ReadonlySet<SessionSeq>
  } | null | undefined

  /**
   * Restore projection state once, then follow authoritative session events.
   * @param ctx - agent-scoped event context.
   * @param session - session receiving projected messages.
   */
  constructor(ctx: Context, session: Session) {
    this.session = session
    const surface = new Set(session.surface.nodes)
    let pendingDelta: {
      seq: SessionSeq
      sections: readonly ContextSnapshotSection[] | undefined
      dependsOnSeqs: Set<SessionSeq>
    } | undefined
    for (const event of eventsNewestFirst(session)) {
      if (event.type !== 'user/message' || !isOwned(event.data)) continue
      this.retained ??= null
      if (!surface.has(event.seq)) {
        if (pendingDelta !== undefined) break
        continue
      }
      if (pendingDelta !== undefined) {
        pendingDelta.dependsOnSeqs.add(event.seq)
        if (!isDeltaSnapshot(event.data)) {
          this.retained = pendingDelta
          break
        }
        continue
      }
      if (isDeltaSnapshot(event.data)) {
        pendingDelta = {
          seq: event.seq,
          sections: sectionsOf(event.data),
          dependsOnSeqs: new Set([event.seq]),
        }
        continue
      }
      this.retained = {
        seq: event.seq,
        sections: sectionsOf(event.data),
        dependsOnSeqs: new Set([event.seq]),
      }
      break
    }

    ctx.on('session/event', (subject, event) => {
      if (subject !== session) return
      if (event.type === 'user/message' && isOwned(event.data)) {
        const sections = sectionsOf(event.data)
        if (isDeltaSnapshot(event.data)) {
          if (this.retained) {
            const dependsOnSeqs = new Set(this.retained.dependsOnSeqs)
            dependsOnSeqs.add(event.seq)
            this.retained = { seq: event.seq, sections, dependsOnSeqs }
          } else {
            this.retained = null
          }
        } else {
          this.retained = { seq: event.seq, sections, dependsOnSeqs: new Set([event.seq]) }
        }
      } else if (this.retained && isReplacementSurfaceEvent(event)) {
        const retained = this.retained
        const replaced = event.sourceEventSeqs
        if (replaced !== undefined && replaced.some(seq => retained.dependsOnSeqs.has(seq))) {
          this.retained = null
        } else {
          this.invalidateIfShadowed()
        }
      }
    })
  }

  private invalidateIfShadowed(): void {
    if (!this.retained) return
    const surface = new Set(this.session.surface.nodes)
    for (const seq of this.retained.dependsOnSeqs) {
      if (!surface.has(seq)) {
        this.retained = null
        return
      }
    }
  }

  /**
   * Create an uncommitted reminder only when the retained value differs.
   * The first snapshot omits supersession; later snapshots also override facts
   * retained in compaction summaries. Proposals do not advance committed state.
   * @param sections - named contributions that formed the current snapshot.
   * @returns a candidate user message, or `undefined` when no update is needed.
   */
  project(sections: readonly ContextSnapshotSection[]): UserMessage | undefined {
    this.invalidateIfShadowed()
    const previous = this.retained?.sections
    if (this.retained === undefined && sections.length === 0) return
    if (previous !== undefined && deepEqualJson(previous, sections)) return
    if (previous !== undefined && sections.length > 0) {
      const prevByName = new Map(previous.map(section => [section.name, section.text]))
      const nextNames = new Set(sections.map(section => section.name))
      const changed = sections.filter(section => prevByName.get(section.name) !== section.text)
      const removed = previous.filter(section => !nextNames.has(section.name)).map(section => section.name)
      const unchangedCount = sections.length - changed.length
      if (unchangedCount > 0 && (changed.length > 0 || removed.length > 0)) {
        const parts = [
          ...changed.map(section => section.text),
          ...removed.map(name => `Section "${name}" no longer applies.`),
        ]
        const body = parts.join('\n\n')
          .replace(/<\/system-reminder\s*>/gi, tag => `<\\${tag.slice(1)}`)
        return createUserMessage({
          content: [{ type: 'text', text: `<system-reminder>\n${DELTA_INTRO}\n\n${body}\n</system-reminder>` }],
          source: { kind: SOURCE, form: 'snapshot', sections },
        })
      }
    }
    const intro = this.retained === undefined
      ? 'The following information describes your current session:'
      : 'The following information describes your current session. It replaces earlier versions of this context, including any retained in conversation summaries.'
    const body = sections.map(section => section.text).join('\n\n')
      .replace(/<\/system-reminder\s*>/gi, tag => `<\\${tag.slice(1)}`)
    const snapshot = sections.length === 0
      ? CLEARED
      : `<system-reminder>\n${intro}\n\n${body}\n</system-reminder>`
    return createUserMessage({
      content: [{ type: 'text', text: snapshot }],
      source: { kind: SOURCE, form: 'snapshot', sections },
    })
  }
}
