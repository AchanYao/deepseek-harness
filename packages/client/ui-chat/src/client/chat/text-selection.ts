/** DOM selection validation and visible-text projection, independent of business actions. */

const PROJECTED_BLOCK_TAGS = new Set([
  'ADDRESS', 'ARTICLE', 'ASIDE', 'BLOCKQUOTE', 'DD', 'DIV', 'DL', 'DT', 'FIGCAPTION',
  'FIGURE', 'FOOTER', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'HEADER', 'LI', 'MAIN',
  'NAV', 'OL', 'P', 'PRE', 'SECTION', 'TABLE', 'TBODY', 'TFOOT', 'THEAD', 'TR', 'UL',
])
const PROJECTED_CELL_TAGS = new Set(['TD', 'TH'])

interface ListMarkerProjection {
  readonly prefix: string
  readonly isTask: boolean
}

function excluded(element: Element): boolean {
  if (element.matches('.katex-mathml, [data-text-interaction-exclude], [data-code-block-banner], [hidden], .sr-only')) return true
  if (element.matches('[aria-hidden="true"]') && !element.matches('.katex-html')) return true
  return element.tagName === 'BUTTON'
    && element.parentElement?.tagName !== 'CODE'
    && !element.hasAttribute('data-markdown-file-link')
    && !element.hasAttribute('data-ref-chip')
}

function isExcludedAncestor(element: Element, source: HTMLElement): boolean {
  let current: Element | null = element
  while (current !== null && current !== source) {
    if (excluded(current)) return true
    current = current.parentElement
  }
  return false
}

function formulaTex(element: Element): string | null {
  if (!element.matches('.katex')) return null
  const tex = element.querySelector('annotation[encoding="application/x-tex"]')?.textContent.trim()
  if (tex === undefined || tex === '') return null
  const delimiter = element.closest('.katex-display') === null ? '$' : '$$'
  return `${delimiter}${tex}${delimiter}`
}

function closestTexFormula(node: Node, source: HTMLElement): Element | null {
  const element = node.nodeType === Node.ELEMENT_NODE ? node as Element : node.parentElement
  const katex = element?.closest('.katex') ?? null
  if (katex === null || !source.contains(katex) || formulaTex(katex) === null) return null
  const display = katex.closest('.katex-display')
  return display !== null && source.contains(display) ? display : katex
}

function isListElement(element: Element | null): boolean {
  return element !== null && (element.tagName === 'OL' || element.tagName === 'UL')
}

function closestListItem(node: Node, source: HTMLElement): Element | null {
  let current = node.nodeType === Node.ELEMENT_NODE ? node as Element : node.parentElement
  while (current !== null && current !== source) {
    if (current.tagName === 'LI' && isListElement(current.parentElement)
      && !isExcludedAncestor(current, source)) {
      return current
    }
    current = current.parentElement
  }
  return null
}

function listDepth(li: Element, source: HTMLElement): number {
  let depth = 0
  let current = li.parentElement
  while (current !== null && current !== source) {
    if (current.tagName === 'LI') depth += 1
    current = current.parentElement
  }
  return depth
}

function orderedIndex(li: Element): number {
  const ol = li.parentElement
  if (ol === null || ol.tagName !== 'OL') return 1
  const items = [...ol.children].filter(child => child.tagName === 'LI')
  const reversed = ol.hasAttribute('reversed')
  let value = reversed ? items.length : 1
  if (ol.hasAttribute('start')) {
    const parsed = Number.parseInt(ol.getAttribute('start') ?? '', 10)
    if (!Number.isNaN(parsed)) value = parsed
  }
  const delta = reversed ? -1 : 1
  for (const item of items) {
    if (item.hasAttribute('value')) {
      const explicit = Number.parseInt(item.getAttribute('value') ?? '', 10)
      if (!Number.isNaN(explicit)) value = explicit
    }
    if (item === li) return value
    value += delta
  }
  return value
}

function firstSignificantChild(parent: Element): ChildNode | null {
  for (const child of parent.childNodes) {
    if (child.nodeType === Node.TEXT_NODE && /^[\t\n\f\r ]*$/u.test(child.textContent ?? '')) continue
    return child
  }
  return null
}

function leadingTaskCheckbox(li: Element): Element | null {
  let candidate = firstSignificantChild(li)
  if (candidate !== null && candidate.nodeType === Node.ELEMENT_NODE && (candidate as Element).tagName === 'P') {
    candidate = firstSignificantChild(candidate as Element)
  }
  if (candidate === null || candidate.nodeType !== Node.ELEMENT_NODE) return null
  const element = candidate as Element
  return element.tagName === 'INPUT' && element.getAttribute('type') === 'checkbox' ? element : null
}

function isCheckboxChecked(checkbox: Element): boolean {
  return (checkbox as Partial<HTMLInputElement>).checked === true || checkbox.hasAttribute('checked')
}

const EMPTY_LIST_MARKERS: ReadonlyMap<Element, ListMarkerProjection> = new Map()

function buildListMarkers(
  source: HTMLElement,
  range: Range,
  raw: ProjectedFragment,
  rawStart: number,
  rawEnd: number,
  startLi: Element | null,
  endLi: Element | null,
): Map<Element, ListMarkerProjection> {
  const singleItem = startLi !== null && startLi === endLi
  const collected: Array<{ li: Element; marker: string; depth: number; isTask: boolean }> = []
  for (const li of source.querySelectorAll('li')) {
    if (!isListElement(li.parentElement) || isExcludedAncestor(li, source)) continue
    if (li.contains(range.startContainer) && startLi !== li) continue
    const liStart = projectedOffset(raw, li, 0)
    const liEnd = projectedOffset(raw, li, li.childNodes.length)
    if (liStart === null || liEnd === null) continue
    const checkbox = leadingTaskCheckbox(li)
    const includesCheckbox = checkbox !== null && range.intersectsNode(checkbox)
    const selectedSlice = raw.text.slice(Math.max(liStart, rawStart), Math.min(liEnd, rawEnd)).trim()
    if (selectedSlice === '' && !includesCheckbox) continue
    if (singleItem && !(li === startLi && includesCheckbox)) continue
    if (rawStart > liStart && raw.text.slice(liStart, rawStart).trim() !== '') continue
    const base = li.parentElement?.tagName === 'OL' ? `${orderedIndex(li)}. ` : '- '
    let marker = base
    if (checkbox !== null) marker = isCheckboxChecked(checkbox) ? `${base}[x] ` : `${base}[ ] `
    collected.push({ li, marker, depth: listDepth(li, source), isTask: checkbox !== null })
  }
  const result = new Map<Element, ListMarkerProjection>()
  if (collected.length === 0) return result
  let baseDepth = Math.min(...collected.map(entry => entry.depth))
  if (startLi !== null && !collected.some(entry => entry.li === startLi)) {
    baseDepth = Math.min(baseDepth, listDepth(startLi, source))
  }
  for (const entry of collected) {
    const indent = '  '.repeat(Math.max(0, entry.depth - baseDepth))
    result.set(entry.li, { prefix: `${indent}${entry.marker}`, isTask: entry.isTask })
  }
  return result
}

function projectedBoundary(node: Node): '\n' | '\t' | '' {
  // A node other than an element has no tag name, so it marks no boundary.
  const tag = (node as Element).tagName
  if (PROJECTED_CELL_TAGS.has(tag)) return '\t'
  return PROJECTED_BLOCK_TAGS.has(tag) ? '\n' : ''
}

function projectedSeparator(previous: Node, current: Node): '\n' | '\t' | '' {
  const left = projectedBoundary(previous)
  const right = projectedBoundary(current)
  if (left === '\n' || right === '\n') return '\n'
  return left === '\t' || right === '\t' ? '\t' : ''
}

interface ProjectedText {
  readonly text: string
  readonly offsets: readonly number[]
}

function projectedText(node: Text, stripLeadingTaskSpace: boolean): ProjectedText {
  const source = node.data
  const parent = node.parentElement
  const view = node.ownerDocument.defaultView
  const whiteSpace = parent === null || view === null ? '' : view.getComputedStyle(parent).whiteSpace
  const preservesBreaks = whiteSpace === 'pre' || whiteSpace === 'pre-wrap'
    || whiteSpace === 'pre-line' || whiteSpace === 'break-spaces'
  const offsets = new Array<number>(source.length + 1).fill(0)
  const structuralWhitespace = !preservesBreaks
    && /^[\t\n\f\r ]*$/u.test(source)
    && [node.previousSibling, node.nextSibling].some(
      sibling => sibling !== null && projectedBoundary(sibling) !== '',
    )
  if (structuralWhitespace) return { text: '', offsets }
  let text = ''
  let cursor = 0
  if (stripLeadingTaskSpace && source.startsWith(' ')) cursor = 1
  if (!preservesBreaks && (node.previousSibling as Element | null)?.tagName === 'BR' && source.startsWith('\n', cursor)) {
    cursor += 1
  }
  while (cursor < source.length) {
    const softBreak = preservesBreaks ? null : /^[ \t]*[\r\n]+[ \t]*/u.exec(source.slice(cursor))
    if (softBreak !== null) {
      const end = cursor + softBreak[0].length
      for (let index = cursor; index < end; index++) offsets[index] = text.length
      text += ' '
      offsets[end] = text.length
      cursor = end
      continue
    }
    offsets[cursor] = text.length
    text += source.charAt(cursor)
    cursor += 1
    offsets[cursor] = text.length
  }
  return { text, offsets }
}

interface ProjectedTextSpan {
  readonly node: Text
  readonly start: number
  readonly offsets: readonly number[]
}

interface ProjectedFragment {
  readonly text: string
  readonly spans: readonly ProjectedTextSpan[]
  readonly boundaries: readonly (readonly [Node, readonly number[]])[]
}

function isTaskSpaceAfterCheckbox(node: Node, insideTaskItem: boolean): boolean {
  if (!insideTaskItem) return false
  const prev = node.previousSibling
  if (prev === null || prev.nodeType !== Node.ELEMENT_NODE) return false
  const element = prev as Element
  return element.tagName === 'INPUT' && element.getAttribute('type') === 'checkbox'
}

function projectedFragment(
  node: Node,
  listMarkers: ReadonlyMap<Element, ListMarkerProjection>,
  insideTaskItem: boolean,
): ProjectedFragment {
  if (node.nodeType === Node.TEXT_NODE) {
    const projected = projectedText(node as Text, isTaskSpaceAfterCheckbox(node, insideTaskItem))
    return {
      text: projected.text,
      spans: projected.offsets.length <= 1
        ? []
        : [{ node: node as Text, start: 0, offsets: projected.offsets }],
      boundaries: [],
    }
  }
  // Comments and other nodes that are neither text nor elements project nothing and own no offsets.
  if (node.nodeType !== Node.ELEMENT_NODE) {
    return { text: '', spans: [], boundaries: [] }
  }
  const element = node as Element
  if (excluded(element)) return { text: '', spans: [], boundaries: [] }
  if (element.tagName === 'BR') return { text: '\n', spans: [], boundaries: [] }
  const tex = formulaTex(element)
  if (tex !== null) {
    const offsets = new Array<number>(element.childNodes.length + 1).fill(tex.length)
    offsets[0] = 0
    return { text: tex, spans: [], boundaries: [[element, offsets]] }
  }
  const markerInfo = listMarkers.get(element)
  const childTaskContext = markerInfo !== undefined ? markerInfo.isTask : (insideTaskItem && element.tagName === 'P')
  let text = markerInfo?.prefix ?? ''
  let previous: Node | null = null
  const spans: ProjectedTextSpan[] = []
  const boundaries: Array<readonly [Node, readonly number[]]> = []
  const offsets = new Array<number>(node.childNodes.length + 1).fill(0)
  for (const [index, child] of [...node.childNodes].entries()) {
    const fragment = projectedFragment(child, listMarkers, childTaskContext)
    if (fragment.text !== '' && previous !== null) {
      const separator = projectedSeparator(previous, child)
      const needsSeparator = separator === '\n'
        ? !text.endsWith('\n') && !fragment.text.startsWith('\n')
        : separator === '\t' && !/[\t\n]$/u.test(text) && !/^[\t\n]/u.test(fragment.text)
      if (needsSeparator) text += separator
    }
    if (index > 0 || markerInfo === undefined) offsets[index] = text.length
    const base = text.length
    text += fragment.text
    for (const span of fragment.spans) {
      spans.push({ node: span.node, start: base + span.start, offsets: span.offsets })
    }
    for (const [owner, childOffsets] of fragment.boundaries) {
      boundaries.push([owner, childOffsets.map(offset => base + offset)])
    }
    if (fragment.text !== '') previous = child
    offsets[index + 1] = text.length
  }
  boundaries.push([node, offsets])
  return { text, spans, boundaries }
}

function projectedOffset(
  projection: ProjectedFragment,
  container: Node,
  offset: number,
): number | null {
  if (container.nodeType === Node.TEXT_NODE) {
    const span = projection.spans.find(candidate => candidate.node === container)
    const projected = span?.offsets[offset]
    return span === undefined || projected === undefined ? null : span.start + projected
  }
  const boundaries = projection.boundaries.find(([owner]) => owner === container)?.[1]
  return boundaries?.[offset] ?? null
}

/** One browser range contained by an enabled text source. */
export interface TextSelection {
  readonly source: HTMLElement
  readonly range: Range
}

/**
 * Clamp a paragraph selection when it adds no visible text outside its source.
 * Paragraph (triple-click) selection of a source's last block ends at the next element.
 */
function endInSource(range: Range, source: HTMLElement, selection: Selection): Range | null {
  if (source.contains(range.endContainer)) return range
  const tail = range.cloneRange()
  tail.setStart(source, source.childNodes.length)
  const clamped = range.cloneRange()
  clamped.setEnd(source, source.childNodes.length)
  if (clamped.collapsed) return null
  // Compare visible text on both sides. Raw DOM text retains soft breaks and omits <br>.
  if (tail.toString().trim() !== '' && selection.toString().trim() !== selectedText({ source, range: clamped })) return null
  return clamped
}

/**
 * Find a single noncollapsed selection inside one enabled source.
 * A range that ends after its source with no additional visible text ends at the source instead.
 * @param root - mounted interaction area.
 * @param selection - browser selection in that area's document.
 * @returns the selected source and range, or null across sources and excluded content.
 */
export function readTextSelection(root: HTMLElement, selection: Selection | null): TextSelection | null {
  if (selection === null || selection.rangeCount !== 1 || selection.isCollapsed) return null
  // A text container has no `closest`, so its parent element answers.
  const sourceOf = (node: Node): HTMLElement | null => (node as Partial<Element>).closest?.<HTMLElement>('[data-text-interaction-source]')
    ?? node.parentElement?.closest<HTMLElement>('[data-text-interaction-source]') ?? null
  const selected = selection.getRangeAt(0)
  const source = sourceOf(selected.startContainer)
  if (source === null || !root.contains(source)
    || source.closest('[hidden], [inert], [data-text-interaction-exclude]') !== null) return null
  const range = endInSource(selected, source, selection)
  return range === null || sourceOf(range.endContainer) !== source ? null : { source, range }
}

/**
 * Project selected DOM text with visible block boundaries, list markers, and TeX formulas, without renderer chrome.
 * @param selection - range and its source, obtained through readTextSelection.
 * @returns trimmed visible text; empty or excluded selections return null.
 */
export function selectedText(selection: TextSelection): string | null {
  const { source, range } = selection
  const effectiveRange = range.cloneRange()
  const startFormula = closestTexFormula(effectiveRange.startContainer, source)
  if (startFormula !== null) effectiveRange.setStartBefore(startFormula)
  const endFormula = closestTexFormula(effectiveRange.endContainer, source)
  if (endFormula !== null) effectiveRange.setEndAfter(endFormula)
  const raw = projectedFragment(source, EMPTY_LIST_MARKERS, false)
  const rawStart = projectedOffset(raw, effectiveRange.startContainer, effectiveRange.startOffset)
  const rawEnd = projectedOffset(raw, effectiveRange.endContainer, effectiveRange.endOffset)
  if (rawStart === null || rawEnd === null) return null
  const startLi = closestListItem(effectiveRange.startContainer, source)
  const endLi = closestListItem(effectiveRange.endContainer, source)
  const listMarkers = buildListMarkers(source, effectiveRange, raw, rawStart, rawEnd, startLi, endLi)
  if (listMarkers.size === 0) {
    const text = raw.text.slice(rawStart, rawEnd).trim()
    return text === '' ? null : text
  }
  const projection = projectedFragment(source, listMarkers, false)
  let start = projectedOffset(projection, effectiveRange.startContainer, effectiveRange.startOffset)
  const end = projectedOffset(projection, effectiveRange.endContainer, effectiveRange.endOffset)
  if (start === null || end === null) return null
  if (startLi !== null && listMarkers.has(startLi)) {
    const liStart = projectedOffset(projection, startLi, 0)
    if (liStart !== null && liStart < start) start = liStart
  }
  const text = projection.text.slice(start, end).trim()
  return text === '' ? null : text
}
