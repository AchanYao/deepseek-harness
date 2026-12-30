/** First-party semantic text extraction for session-query consumers. */

import type { SessionEvent } from '@deepseek-ai/dsh-session'
// Type-only: includes the first-party todo event consumed below.
import type {} from '@deepseek-ai/dsh-tool-todo'

/**
 * Maximum UTF-16 code units retained for a single indexed event document.
 * Keeps head + tail of oversized tool outputs / edit payloads so multi-100KB
 * dumps cannot bloat FTS5 postings and content tables.
 */
const MAX_EXTRACTED_EVENT_CHARS = 32_768
const TRUNCATION_SEPARATOR = '\n…\n'
const TRUNCATION_HEAD_CHARS = 24_576
const TRUNCATION_TAIL_CHARS = MAX_EXTRACTED_EVENT_CHARS - TRUNCATION_HEAD_CHARS - TRUNCATION_SEPARATOR.length

/**
 * Extract searchable semantic text from one first-party session event.
 *
 * Structural boundaries, embedded raw streams, request envelopes, and unknown
 * declaration-merged events contribute no text.
 * @param event - event to inspect.
 * @returns newline-joined semantic text, or an empty string when non-searchable.
 */
export function extractSessionEventText(event: SessionEvent): string {
  switch (event.type) {
    case 'user/message':
      return capExtractedText(contentText(event.data.content))
    case 'assistant/message':
      return capExtractedText(contentText(event.data.message.content))
    case 'tool/call':
      return capExtractedText(joinText([event.data.name, event.data.arguments]))
    case 'tool/result':
      return capExtractedText(joinText([
        contentText(event.data.message.content),
        event.data.error?.name ?? '',
        event.data.error?.code ?? '',
      ]))
    case 'todo/write':
      return capExtractedText(joinText(event.data.todos.flatMap(todo => [todo.status, todo.content])))
    case 'turn/end':
      return capExtractedText(turnEndText(event.data.reason))
    case 'turn/start':
    case 'step/start':
    case 'step/end':
    case 'assistant/attempt':
    case 'request/header':
      return ''
    // SessionEventMap is merge-extensible. Unknown events remain
    // non-searchable until a concrete first-party consumer defines semantics.
    default:
      return ''
  }
}

function turnEndText(reason: SessionEvent<'turn/end'>['data']['reason']): string {
  switch (reason.kind) {
    case 'error':
      return joinText(['error', reason.error.message])
    case 'aborted':
      return 'aborted'
    case 'max-tokens':
    case 'interrupted':
      return reason.kind
    case 'completed':
      return ''
    // TurnEndReasonMap is merge-extensible. Unknown outcomes stay out until
    // their owner defines which detail is semantic rather than structural.
    default:
      return ''
  }
}

type SessionContentBlock = SessionEvent<'user/message'>['data']['content'][number]

function contentText(content: readonly SessionContentBlock[]): string {
  return joinText(content.flatMap(blockText))
}

function blockText(block: SessionContentBlock): string[] {
  switch (block.type) {
    case 'text':
      return [block.text]
    case 'reasoning':
      return []
    case 'tool-call':
      return [block.name, block.arguments]
    // ContentBlockMap is merge-extensible. Unknown blocks do not become
    // searchable merely because their payload happens to contain strings.
    default:
      return []
  }
}

function joinText(parts: readonly string[]): string {
  return parts.map(part => part.trim()).filter(Boolean).join('\n')
}

function capExtractedText(text: string): string {
  if (text.length <= MAX_EXTRACTED_EVENT_CHARS) return text
  let headEnd = TRUNCATION_HEAD_CHARS
  if (headEnd > 0) {
    const code = text.charCodeAt(headEnd - 1)
    if (code >= 0xD800 && code <= 0xDBFF) headEnd -= 1
  }
  let tailStart = text.length - TRUNCATION_TAIL_CHARS
  if (tailStart < text.length) {
    const code = text.charCodeAt(tailStart)
    if (code >= 0xDC00 && code <= 0xDFFF) tailStart += 1
  }
  return `${text.slice(0, headEnd).trimEnd()}${TRUNCATION_SEPARATOR}${text.slice(tailStart).trimStart()}`
}
