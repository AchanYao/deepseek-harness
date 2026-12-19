/**
 * Plain-text reference scan (the plain-text-reference decision;
 * see .agents/notes/archived/architecture/2026-07-25-web-input-machine-and-slash-pipeline.md):
 * a `/name` or `@name` token whose name is on the trigger's lexicon, and
 * syntax-recognizable `@path` file and folder tokens. Pure derivation — the editor's
 * text-ref entity transform consumes these ranges; editing the text out of
 * match shape simply drops the range next scan.
 */

/**
 * One plain-text reference range (the plain-text-reference decision;
 * see .agents/notes/archived/architecture/2026-07-25-web-input-machine-and-slash-pipeline.md):
 * a `/name` or `@name` token whose name is on the trigger's lexicon, or an
 * `@path` file or folder token. Pure derivation — editing the text out of
 * match shape simply drops the range next scan.
 */
export interface TextRefRange {
  readonly start: number
  readonly end: number
  readonly trigger: '/' | '@'
}

/** `@name` lexicon token matcher: `@` at line start or after whitespace, then a word-ish name. */
const AT_REF_RE = /(^|\s)@([\w-]+)/g
const SLASH_CJK_PUNCT = '，。？！；：、（）【】「」『』《》〈〉“”‘’'
const SLASH_LEAD = `(?<=^|[\\s,;!?([{${SLASH_CJK_PUNCT}])`
const SLASH_TRAIL_CLASS = `[\\s,;!?)\\]}${SLASH_CJK_PUNCT}]`
const SLASH_TRAIL = `(?=$|${SLASH_TRAIL_CLASS}|[.:](?=$|${SLASH_TRAIL_CLASS}))`
/**
 * `/name` lexicon token matcher: delimited by text edges, whitespace, or prose
 * punctuation (matching `dsh-tool-skill` and `dsh-client-ui-skill`), while
 * keeping paths (`/nfs-hg/xxx`, `./plan`, `/plan.md`) and fractions (`5/8`) out.
 */
const SLASH_REF_RE = new RegExp(`${SLASH_LEAD}\\/([\\w-]+)${SLASH_TRAIL}`, 'gu')
/** One `@` path token: a quoted path through its closing quote or line end, or an unquoted run. */
const PATH_TOKEN_RE = /(^|\s)(@(?:"[^"\n]*"?|[^\s"]\S*))/g
/**
 * Punctuation that ends prose rather than a path: the characters the
 * sent-message file and folder rules in ui-reference strip from the end of an
 * unquoted token.
 */
const TRAILING_PUNCTUATION = new Set('.,;:!?，。；：！？')
/** An unquoted token names a path only with a separator or an extension; a bare `@name` stays plain until a lexicon claims it. */
const PATH_LIKE_RE = /^@.*[/\\.]/u

/**
 * End of the whole `@path` file or folder token at `start`, so a path is never
 * cut at its directory prefix. A closed quote ends at its quote and an
 * unquoted token with a separator or extension drops trailing punctuation,
 * the spans the sent-message rules render. An open quote (a folder drill in
 * progress) ends at its last slash when only trailing punctuation and
 * whitespace or the draft end follow it.
 * @param draft - draft text.
 * @param start - offset of the token's `@`.
 * @param token - the path token at `start`.
 * @returns the token's end offset, or undefined when it names no path.
 */
function pathEnd(draft: string, start: number, token: string): number | undefined {
  if (!token.startsWith('@"')) {
    let length = token.length
    while (TRAILING_PUNCTUATION.has(token.charAt(length - 1))) length -= 1
    return PATH_LIKE_RE.test(token.slice(0, length)) ? start + length : undefined
  }
  if (token.length > 3 && token.endsWith('"')) return start + token.length
  const slash = token.lastIndexOf('/')
  if (slash < 0) return undefined
  let next = start + slash + 1
  while (TRAILING_PUNCTUATION.has(draft.charAt(next))) next += 1
  return next === draft.length || /\s/u.test(draft.charAt(next)) ? start + slash + 1 : undefined
}
/**
 * Scan the draft for plain-text reference tokens against the hot lexicons.
 * A `/name` token must sit between text edges, whitespace, or prose punctuation
 * ('x/name', '/name/x', and '/name.md' never match); an `@name` token must sit
 * at the draft start or after whitespace; the name must be an exact lexicon member.
 * @param draft - draft text.
 * @param lexicon - per-trigger name lists; missing catalogs match no named tokens.
 * @returns matched ranges in draft order.
 */
export function scanTextRefs(
  draft: string, lexicon: ReadonlyMap<'/' | '@', readonly string[]>,
): TextRefRange[] {
  if (draft === '') return []
  const out: TextRefRange[] = []
  const slashNames = lexicon.get('/')
  if (slashNames !== undefined && slashNames.length > 0) {
    SLASH_REF_RE.lastIndex = 0
    let m: RegExpExecArray | null
    while ((m = SLASH_REF_RE.exec(draft)) !== null) {
      const name = m[1] ?? ''
      if (slashNames.includes(name)) {
        out.push({ start: m.index, end: m.index + 1 + name.length, trigger: '/' })
      }
    }
  }
  const atNames = lexicon.get('@')
  if (atNames !== undefined && atNames.length > 0) {
    AT_REF_RE.lastIndex = 0
    let m: RegExpExecArray | null
    while ((m = AT_REF_RE.exec(draft)) !== null) {
      const name = m[2] ?? ''
      if (atNames.includes(name)) {
        const start = m.index + (m[1]?.length ?? 0)
        out.push({ start, end: start + 1 + name.length, trigger: '@' })
      }
    }
  }
  PATH_TOKEN_RE.lastIndex = 0
  let path: RegExpExecArray | null
  while ((path = PATH_TOKEN_RE.exec(draft)) !== null) {
    const start = path.index + (path[1]?.length ?? 0)
    const end = pathEnd(draft, start, path[2] ?? '')
    if (end !== undefined && !out.some(range => range.start < end && range.end > start)) {
      out.push({ start, end, trigger: '@' })
    }
  }
  return out.sort((left, right) => left.start - right.start)
}
