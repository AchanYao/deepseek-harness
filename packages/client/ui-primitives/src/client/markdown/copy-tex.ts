/** Clipboard projection that preserves KaTeX TeX source, list markers, and clean Markdown prose on copy. */

const EXCLUDED_CHROME_SELECTOR = '[data-code-block-banner], .sr-only, [hidden], [data-text-interaction-exclude], [aria-hidden="true"]:not(.katex-html)'

interface ListItemMeta {
  readonly selected: boolean
  readonly shouldMark: boolean
  readonly marker: string | null
  readonly depth: number
  readonly isTask: boolean
  readonly ordinal: number | null
}

function elementOf(node: Node): Element | null {
  return node.nodeType === Node.ELEMENT_NODE ? node as Element : node.parentElement
}

/** The whole formula around a node, including the display wrapper that marks display math. */
function closestFormula(node: Node): Element | null {
  const element = elementOf(node)
  return element?.closest('.katex-display') ?? element?.closest('.katex') ?? null
}

function isListContainer(element: Element | null): boolean {
  return element !== null && (element.tagName === 'OL' || element.tagName === 'UL')
}

function closestListItem(node: Node, root: HTMLElement): HTMLLIElement | null {
  let current = elementOf(node)
  while (current !== null && current !== root) {
    if (current.tagName === 'LI' && isListContainer(current.parentElement)
      && current.closest(EXCLUDED_CHROME_SELECTOR) === null) {
      return current as HTMLLIElement
    }
    current = current.parentElement
  }
  return null
}

function listDepth(li: Element, root: HTMLElement): number {
  let depth = 0
  let current = li.parentElement
  while (current !== null && current !== root) {
    if (current.tagName === 'LI') depth += 1
    current = current.parentElement
  }
  return depth
}

function orderedListNumber(li: HTMLLIElement): number {
  const ol = li.parentElement
  if (ol === null || ol.tagName !== 'OL') return 1
  const list = ol as HTMLOListElement
  const items = [...list.children].filter((child): child is HTMLLIElement => child.tagName === 'LI')
  let current = list.reversed ? items.length : 1
  if (list.hasAttribute('start')) current = list.start
  const step = list.reversed ? -1 : 1
  for (const item of items) {
    if (item.hasAttribute('value')) {
      const explicit = Number.parseInt(item.getAttribute('value') ?? '', 10)
      if (!Number.isNaN(explicit)) current = explicit
    }
    if (item === li) return current
    current += step
  }
  return current
}

function firstNonWhitespaceChild(parent: Element): ChildNode | null {
  for (const child of parent.childNodes) {
    if (child.nodeType === Node.TEXT_NODE && /^[\t\n\f\r ]*$/u.test(child.textContent ?? '')) continue
    return child
  }
  return null
}

function taskCheckbox(li: Element): HTMLInputElement | null {
  const first = firstNonWhitespaceChild(li)
  if (first === null || first.nodeType !== Node.ELEMENT_NODE) return null
  const element = first as Element
  if (element.tagName === 'INPUT' && element.getAttribute('type') === 'checkbox') {
    return element as HTMLInputElement
  }
  if (element.tagName === 'P') {
    const inner = firstNonWhitespaceChild(element)
    if (inner !== null && inner.nodeType === Node.ELEMENT_NODE) {
      const candidate = inner as Element
      if (candidate.tagName === 'INPUT' && candidate.getAttribute('type') === 'checkbox') {
        return candidate as HTMLInputElement
      }
    }
  }
  return null
}

function listMarkerFor(li: HTMLLIElement): string {
  const base = li.parentElement?.tagName === 'OL' ? `${orderedListNumber(li)}. ` : '- '
  const checkbox = taskCheckbox(li)
  if (checkbox === null) return base
  return checkbox.checked ? `${base}[x] ` : `${base}[ ] `
}

function hasVisiblePrefixBefore(li: Element, container: Node, offset: number): boolean {
  const probe = li.ownerDocument.createRange()
  probe.setStart(li, 0)
  probe.setEnd(container, offset)
  if (probe.collapsed) return false
  if (probe.toString().trim() !== '') return true
  return probe.cloneContents().querySelector('.katex, img') !== null
}

function hasSelectedContentInLi(li: Element, range: Range): boolean {
  const probe = li.ownerDocument.createRange()
  probe.selectNodeContents(li)
  if (range.compareBoundaryPoints(Range.START_TO_START, probe) > 0) {
    probe.setStart(range.startContainer, range.startOffset)
  }
  if (range.compareBoundaryPoints(Range.END_TO_END, probe) < 0) {
    probe.setEnd(range.endContainer, range.endOffset)
  }
  if (probe.collapsed) return false
  if (probe.toString().trim() !== '') return true
  return probe.cloneContents().querySelector('.katex, img, input[type="checkbox"]') !== null
}

function hasExcludedChrome(fragment: DocumentFragment): boolean {
  for (const element of fragment.querySelectorAll(EXCLUDED_CHROME_SELECTOR)) {
    if (element.matches('[data-code-block-banner]')) return true
    if (element.textContent.trim() !== '') return true
  }
  return false
}

function prependMarker(target: Element, prefix: string, isTask: boolean): void {
  const doc = target.ownerDocument
  let host: Element = target
  const first = firstNonWhitespaceChild(target)
  if (first !== null && first.nodeType === Node.ELEMENT_NODE && (first as Element).tagName === 'P') {
    host = first as Element
  }
  if (isTask) {
    const firstInner = firstNonWhitespaceChild(host)
    if (firstInner !== null && firstInner.nodeType === Node.ELEMENT_NODE) {
      const candidate = firstInner as Element
      if (candidate.tagName === 'INPUT' && candidate.getAttribute('type') === 'checkbox') {
        const next = candidate.nextSibling
        if (next !== null && next.nodeType === Node.TEXT_NODE && (next.textContent ?? '').startsWith(' ')) {
          next.textContent = (next.textContent ?? '').slice(1)
        }
        candidate.remove()
      }
    }
  }
  const marker = doc.createElement('span')
  marker.style.whiteSpace = 'pre'
  marker.textContent = prefix
  const insertionPoint = firstNonWhitespaceChild(host)
  if (insertionPoint === null) host.prepend(marker)
  else host.insertBefore(marker, insertionPoint)
}

function wrapStructuralAncestors(
  fragment: DocumentFragment,
  ancestorEl: Element | null,
  root: HTMLElement,
  wrapAncestorLi: boolean,
): { content: Node; wrappedLi: HTMLLIElement | null } {
  if (ancestorEl === null || ancestorEl === root) return { content: fragment, wrappedLi: null }
  const wrappers: Element[] = []
  let current: Element | null = ancestorEl
  while (current !== null && current !== root) {
    const tag = current.tagName
    if (tag === 'TABLE' || tag === 'THEAD' || tag === 'TBODY' || tag === 'TFOOT' || tag === 'TR') {
      wrappers.push(current)
    } else if (tag === 'OL' || tag === 'UL' || tag === 'PRE') {
      wrappers.push(current)
      break
    } else if (tag === 'LI' && wrapAncestorLi && isListContainer(current.parentElement)) {
      wrappers.push(current)
      if (current.parentElement !== null && current.parentElement !== root) {
        wrappers.push(current.parentElement)
      }
      break
    } else if (wrappers.length > 0) {
      break
    }
    current = current.parentElement
  }
  if (wrappers.length === 0) return { content: fragment, wrappedLi: null }
  let wrapped: Node = fragment
  let wrappedLi: HTMLLIElement | null = null
  for (const source of wrappers) {
    const shell = source.cloneNode(false) as Element
    if (shell.tagName === 'LI' && wrappedLi === null) wrappedLi = shell as HTMLLIElement
    shell.append(wrapped)
    wrapped = shell
  }
  return { content: wrapped, wrappedLi }
}

/**
 * Rewrite a copy whose selection lies inside one rendered Markdown document and
 * includes rendered math, list structure, or excluded renderer chrome:
 * formulas become their trimmed TeX source (`$…$` inline, `$$…$$` display),
 * ordered/unordered/task list items preserve their live ordinals, bullets,
 * checkbox states, and nested indentation in plain text (and `<ol start>` in
 * HTML), partial table selections retain table structure, and code-block
 * banners or hidden assistive chrome are stripped. Selections that need none of
 * these rewrites keep native browser copy behavior.
 * @param event - Native copy event.
 * @param root - The rendered Markdown document root.
 */
export function copyKatexAsTex(event: ClipboardEvent, root: HTMLElement): void {
  const selection = root.ownerDocument.getSelection()
  if (event.defaultPrevented || event.clipboardData === null || selection === null
    || selection.rangeCount !== 1 || selection.isCollapsed) return
  const range = selection.getRangeAt(0).cloneRange()
  if (!root.contains(range.commonAncestorContainer)) return
  const startFormula = closestFormula(range.startContainer)
  if (startFormula !== null && root.contains(startFormula)) range.setStartBefore(startFormula)
  const endFormula = closestFormula(range.endContainer)
  if (endFormula !== null && root.contains(endFormula)) range.setEndAfter(endFormula)

  const startLi = closestListItem(range.startContainer, root)
  const endLi = closestListItem(range.endContainer, root)
  const singleItem = startLi !== null && startLi === endLi
  const ancestorEl = elementOf(range.commonAncestorContainer)
  if (ancestorEl !== null && ancestorEl.closest(EXCLUDED_CHROME_SELECTOR) !== null) return
  const ancestorLi = closestListItem(range.commonAncestorContainer, root)

  let ancestorMeta: ListItemMeta | null = null
  if (ancestorLi !== null && startLi === ancestorLi) {
    const checkbox = taskCheckbox(ancestorLi)
    const includeCheckbox = singleItem && checkbox !== null && range.intersectsNode(checkbox)
    const selected = hasSelectedContentInLi(ancestorLi, range)
    const startsAtBeginning = !ancestorLi.contains(range.startContainer)
      || !hasVisiblePrefixBefore(ancestorLi, range.startContainer, range.startOffset)
    if (selected && (!singleItem || includeCheckbox) && startsAtBeginning) {
      ancestorMeta = {
        selected: true,
        shouldMark: true,
        marker: listMarkerFor(ancestorLi),
        depth: listDepth(ancestorLi, root),
        isTask: checkbox !== null,
        ordinal: ancestorLi.parentElement?.tagName === 'OL' ? orderedListNumber(ancestorLi) : null,
      }
    }
  }

  let startLiMarked = ancestorMeta !== null
  const liveItems: ListItemMeta[] = []
  if (ancestorEl !== null) {
    for (const li of ancestorEl.querySelectorAll('li')) {
      if (!isListContainer(li.parentElement)) continue
      if (li.closest(EXCLUDED_CHROME_SELECTOR) !== null) continue
      if (!range.intersectsNode(li)) continue
      const selected = hasSelectedContentInLi(li, range)
      const checkbox = taskCheckbox(li)
      const includeCheckbox = singleItem && li === startLi && checkbox !== null && range.intersectsNode(checkbox)
      const startsAtBeginning = !li.contains(range.startContainer)
        || !hasVisiblePrefixBefore(li, range.startContainer, range.startOffset)
      const shouldMark = selected && (!singleItem || includeCheckbox) && startsAtBeginning
      if (shouldMark && li === startLi) startLiMarked = true
      liveItems.push({
        selected,
        shouldMark,
        marker: shouldMark ? listMarkerFor(li) : null,
        depth: listDepth(li, root),
        isTask: checkbox !== null,
        ordinal: li.parentElement?.tagName === 'OL' ? orderedListNumber(li) : null,
      })
    }
  }

  const fragment = range.cloneContents()
  const formulas = [...fragment.querySelectorAll('.katex')]
  const hasMarkedList = ancestorMeta !== null || liveItems.some(item => item.shouldMark)
  const hasChrome = hasExcludedChrome(fragment)
  if (formulas.length === 0 && !hasMarkedList && !hasChrome) return

  const clonedItems = [...fragment.querySelectorAll('li')].filter(
    li => li.closest(EXCLUDED_CHROME_SELECTOR) === null,
  )
  const itemMeta = new Map<Element, ListItemMeta>()
  if (clonedItems.length === liveItems.length) {
    for (const [index, clonedLi] of clonedItems.entries()) {
      const meta = liveItems[index]
      if (meta !== undefined) itemMeta.set(clonedLi, meta)
    }
  }

  const { content, wrappedLi } = wrapStructuralAncestors(fragment, ancestorEl, root, ancestorMeta !== null)
  if (wrappedLi !== null && ancestorMeta !== null) itemMeta.set(wrappedLi, ancestorMeta)

  // innerText applies the browser's own block and line-break serialization,
  // which needs a rendered element; an off-screen child of the root keeps the
  // Markdown styles that decide block layout while staying invisible.
  const container = root.ownerDocument.createElement('div')
  container.style.cssText = 'position:fixed;top:0;left:-100000px;pointer-events:none'
  container.append(content)

  for (const formula of [...container.querySelectorAll('.katex')]) {
    const tex = formula.querySelector('annotation[encoding="application/x-tex"]')?.textContent.trim()
    if (tex === undefined || tex === '') continue
    const delimiter = formula.closest('.katex-display') === null ? '$' : '$$'
    formula.replaceWith(`${delimiter}${tex}${delimiter}`)
  }

  for (const chrome of [...container.querySelectorAll(EXCLUDED_CHROME_SELECTOR)]) {
    chrome.remove()
  }

  for (const [clonedLi, meta] of itemMeta) {
    if (!meta.selected && container.contains(clonedLi)
      && clonedLi.textContent.trim() === ''
      && clonedLi.querySelector('.katex, img, input') === null) {
      clonedLi.remove()
    }
  }

  for (const ol of container.querySelectorAll('ol')) {
    const firstLi = [...ol.children].find(child => child.tagName === 'LI')
    const ordinal = firstLi === undefined ? null : itemMeta.get(firstLi)?.ordinal ?? null
    if (ordinal !== null) {
      if (ordinal === 1) ol.removeAttribute('start')
      else ol.setAttribute('start', String(ordinal))
    }
  }

  const html = container.innerHTML

  const markedEntries = [...itemMeta.entries()].filter(
    ([clonedLi, meta]) => meta.shouldMark && meta.marker !== null && container.contains(clonedLi),
  )
  if (markedEntries.length > 0) {
    let baseDepth = Math.min(...markedEntries.map(([, meta]) => meta.depth))
    if (startLi !== null && !startLiMarked) {
      baseDepth = Math.min(baseDepth, listDepth(startLi, root))
    }
    for (const list of container.querySelectorAll('ol, ul')) {
      (list as HTMLElement).style.listStyle = 'none'
    }
    for (const [clonedLi, meta] of markedEntries) {
      if (meta.marker === null) continue
      const indent = '  '.repeat(Math.max(0, meta.depth - baseDepth))
      prependMarker(clonedLi, `${indent}${meta.marker}`, meta.isTask)
    }
  }

  root.append(container)
  try {
    event.clipboardData.setData('text/plain', container.innerText)
    event.clipboardData.setData('text/html', html)
  } finally {
    container.remove()
  }
  event.preventDefault()
}
