/**
 * The markdown renderer's two mdast grammars, one per rendering arm. Each
 * arm is internally consistent — the incremental tail parses, the one-shot
 * parses, and the plain-text projection of a given grammar always agree on
 * where blocks start and end — and the settled grammar is the streaming one
 * plus the math grammar, so the arms differ only where TeX delimiters
 * begin a math construct (a `$$` block is a paragraph while streaming and a
 * math block once settled, by design).
 */

import type { Root } from 'mdast'
import { recoverLocalImages } from './local-image-syntax.ts'
import { fromMarkdown } from 'mdast-util-from-markdown'
import { gfmFromMarkdown } from 'mdast-util-gfm'
import { gfm } from 'micromark-extension-gfm'
import { cjkFriendlyStrong } from './cjkFriendlyStrong.ts'
import { math, mathFromMarkdown } from './math.ts'
import { windowsPathDestinations } from './windows-path-destinations.ts'

/** GFM strikethrough requires `~~`; a single `~` stays literal, as in ranges such as `10~20`. */
const gfmOptions = { singleTilde: false }

const BASE_EXTENSIONS = [gfm(gfmOptions), cjkFriendlyStrong()]
const GFM_MDAST_EXTENSION = gfmFromMarkdown()
const WIN_PATH_MDAST_EXTENSION = windowsPathDestinations()
const MATH_MDAST_EXTENSION = mathFromMarkdown()
const GFM_PARSE_OPTIONS = {
  extensions: BASE_EXTENSIONS,
  mdastExtensions: [GFM_MDAST_EXTENSION, WIN_PATH_MDAST_EXTENSION],
}
const MATH_MDAST_EXTENSIONS = [GFM_MDAST_EXTENSION, MATH_MDAST_EXTENSION, WIN_PATH_MDAST_EXTENSION]

/** Bounded LRU cache for settled GFM+math parses (pure function of text; callers treat mdast nodes as read-only). */
const SETTLED_PARSE_CACHE_MAX = 256
const SETTLED_PARSE_MAX_CHARS = 32_768
const settledParseCache = new Map<string, Root>()

/**
 * Parse GFM markdown (the streaming arm's grammar: no math, so incomplete
 * TeX never flashes KaTeX errors mid-stream).
 * @param text - Markdown source.
 * @returns The mdast root.
 */
export function parseGfm(text: string): Root {
  return recoverLocalImages(fromMarkdown(text, GFM_PARSE_OPTIONS), text)
}

/**
 * Parse GFM markdown plus TeX math (the settled arm's grammar).
 * @param text - Markdown source.
 * @returns The mdast root.
 */
export function parseGfmWithMath(text: string): Root {
  const cacheable = text.length <= SETTLED_PARSE_MAX_CHARS
  if (cacheable) {
    const cached = settledParseCache.get(text)
    if (cached !== undefined) {
      settledParseCache.delete(text)
      settledParseCache.set(text, cached)
      return cached
    }
  }
  const hasMathDelimiter = text.includes('$') || text.includes('\\(') || text.includes('\\[')
  const root = hasMathDelimiter
    ? recoverLocalImages(fromMarkdown(text, {
      extensions: [...BASE_EXTENSIONS, math(text)],
      mdastExtensions: MATH_MDAST_EXTENSIONS,
    }), text)
    : recoverLocalImages(fromMarkdown(text, GFM_PARSE_OPTIONS), text)
  if (cacheable) {
    if (settledParseCache.size >= SETTLED_PARSE_CACHE_MAX) {
      const oldest = settledParseCache.keys().next().value
      if (oldest !== undefined) settledParseCache.delete(oldest)
    }
    settledParseCache.set(text, root)
  }
  return root
}
