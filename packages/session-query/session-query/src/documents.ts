/** Shared event metadata and semantic-document projection. */

import { currentSessionMessageProjections } from '@deepseek-ai/dsh-session-format-catalog/message-projections'
import { foldSurface } from '@deepseek-ai/dsh-session-store'
import type { SessionEvent, SessionId, SessionSeq } from '@deepseek-ai/dsh-session'
import type { SessionEventMetadataFilter, SessionEventRecord, SessionEventSearchDocument, SessionEventSurface } from './types.ts'
import { SessionQueryError } from './config.ts'
import { eventMetadataPredicate } from './filters.ts'
import { extractSessionEventText } from './extraction.ts'

/**
 * Project a raw log into lightweight surface-aware event records.
 * @param sessionId - session that owns the log.
 * @param events - complete contiguous raw event log.
 * @param filters - ANDed metadata conditions applied after classifying the complete log.
 * @returns matching records in ascending seq order, including events without text.
 */
export function buildSessionEventRecords(
  sessionId: SessionId,
  events: readonly SessionEvent[],
  filters: readonly SessionEventMetadataFilter[] = [],
): SessionEventRecord[] {
  const predicates = filters.map(eventMetadataPredicate)
  const surfaceBySeq = classifySurface(events)
  const records: SessionEventRecord[] = []
  for (const event of events) {
    const record: SessionEventRecord = {
      sessionId,
      seq: event.seq,
      type: event.type,
      time: event.time,
      surface: surfaceBySeq.get(event.seq) ?? 'log-only',
    }
    if (predicates.every(matches => matches(record))) records.push(record)
  }
  return records
}

/**
 * Build first-party semantic documents for one complete raw event log.
 * @param sessionId - session that owns the log.
 * @param events - complete contiguous raw event log.
 * @returns searchable documents in ascending seq order; structural events are omitted.
 */
export function buildSessionEventSearchDocuments(
  sessionId: SessionId,
  events: readonly SessionEvent[],
): SessionEventSearchDocument[] {
  const surfaceBySeq = classifySurface(events)
  const indexedAssistantToolCalls = new Map<string, { name: string; arguments: string }>()
  const documents: SessionEventSearchDocument[] = []
  for (const event of events) {
    if (event.type === 'assistant/message') {
      for (const block of event.data.message.content) {
        if (block.type === 'tool-call') {
          indexedAssistantToolCalls.set(block.id, { name: block.name, arguments: block.arguments })
        }
      }
    }
    let text: string
    if (event.type === 'tool/call') {
      const prior = indexedAssistantToolCalls.get(event.data.callId)
      if (prior !== undefined && prior.name === event.data.name && prior.arguments === event.data.arguments) {
        // Avoid verbatim duplication of large tool arguments already indexed on
        // the preceding assistant/message while keeping the tool/call event
        // searchable by tool name.
        text = event.data.name.trim()
      } else {
        text = extractSessionEventText(event)
      }
    } else {
      text = extractSessionEventText(event)
    }
    if (text.length === 0) continue
    documents.push({
      sessionId,
      seq: event.seq,
      type: event.type,
      time: event.time,
      surface: surfaceBySeq.get(event.seq) ?? 'log-only',
      text,
    })
  }
  return documents
}

function classifySurface(events: readonly SessionEvent[]): Map<SessionSeq, SessionEventSurface> {
  let folded: ReturnType<typeof foldSurface>
  try {
    folded = foldSurface(events, currentSessionMessageProjections)
  } catch (error: unknown) {
    throw new SessionQueryError(
      /* v8 ignore next -- foldSurface throws Error instances */
      `invalid session surface: ${error instanceof Error ? error.message : 'unknown error'}`,
      'SESSION_QUERY_INVALID_SURFACE',
      { cause: error },
    )
  }
  const result = new Map<SessionSeq, SessionEventSurface>()
  for (const seq of folded.nodes) result.set(seq, 'current')
  for (const replacement of folded.replacements) {
    for (const seq of replacement.shadowedSeqs) result.set(seq, 'shadowed')
  }
  return result
}
