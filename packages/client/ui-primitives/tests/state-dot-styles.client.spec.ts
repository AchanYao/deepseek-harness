/**
 * StateDot's palette and loader as CSS text. jsdom has no layout, no CSS Modules
 * class names, and no compositor, so the stylesheet itself is the only place the
 * per-state colors and the loader's animation layer are readable: a state whose
 * rule is missing renders on the inherited color, and an animation that is not a
 * transform keeps repainting the document on the main thread.
 */
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const css = readFileSync(fileURLToPath(new URL('../src/client/StateDot.module.css', import.meta.url)), 'utf8')

/**
 * The declarations of the first rule that uses a selector verbatim.
 * @param selector - selector text as the stylesheet writes it.
 * @returns the text between that rule's braces.
 */
function ruleBody(selector: string): string {
  // Match the whole selector list, not the last selector of a shared rule.
  const rules = css.replace(/\/\*.*?\*\//gsu, '').matchAll(/([^{}]+)\{([^{}]*)\}/gu)
  for (const [, selectors, body] of rules) {
    if (selectors!.trim() === selector) return body!
  }
  throw new Error(`Missing rule for ${selector}`)
}

/**
 * @param rule - at-rule prefix, including the media condition when applicable.
 * @returns each matching body, nested blocks included.
 */
function atRuleBodies(rule: string): string[] {
  const bodies: string[] = []
  let index = css.indexOf(rule)
  while (index !== -1) {
    const open = css.indexOf('{', index)
    let depth = 0
    let cursor = open
    for (; cursor < css.length; cursor += 1) {
      if (css[cursor] === '{') depth += 1
      else if (css[cursor] === '}') {
        depth -= 1
        if (depth === 0) break
      }
    }
    bodies.push(css.slice(open + 1, cursor))
    index = css.indexOf(rule, cursor)
  }
  return bodies
}

describe('StateDot.module.css', () => {
  it.each(['done', 'warning', 'error', 'idle'] as const)('gives the %s state its own color rule', (state) => {
    expect(css).toContain(`.dot[data-state='${state}']`)
  })

  it('renders solid states without a halo', () => {
    expect(css).not.toContain('.dot::before')
    expect(css).toContain('.dot::after')
  })

  it('uses success green for done', () => {
    expect(css).toMatch(/\.dot\[data-state='done'\][^{]*\{[^}]*--dsw-alias-state-success-primary/su)
  })

  it('uses the neutral state token for idle', () => {
    expect(css).toMatch(/\.dot\[data-state='idle'\][^{]*\{[^}]*--dsw-alias-state-idle-primary/su)
  })

  it('keeps ongoing on the rotating spinner rather than a solid-dot rule', () => {
    expect(css).not.toContain(".dot[data-state='ongoing']")
    expect(css).toContain('.spinnerTrack')
    expect(css).toContain('.spinnerArc')
  })

  it('derives the ring stroke and its inset from the glyph size', () => {
    const ring = ruleBody('.spinnerTrack,\n.spinnerArc')
    expect(ring).toContain('border: var(--dsh-state-dot-stroke) solid currentColor')
    expect(ring).toContain('inset: var(--dsh-state-dot-inset)')
    expect(ruleBody('.spinnerTrack')).toContain('opacity: 0.25')
  })

  it('turns only the arc once every two seconds on a linear transform', () => {
    expect(ruleBody('.spinnerArc')).toContain('animation: dsh-state-dot-rotate 2s linear infinite')
    expect(css).toMatch(/@keyframes dsh-state-dot-rotate \{\s*to \{ transform: rotate\(360deg\); \}/su)
    // The static track never animates, and the glyph's own box carries no
    // animation of its own.
    expect(ruleBody('.spinnerTrack')).not.toContain('animation:')
    expect(ruleBody('.spinner')).not.toContain('animation:')
  })

  it('keeps a fixed quarter-ring over the static track with no breathing animation', () => {
    expect(ruleBody('.spinnerArc')).toContain('border-color: currentColor transparent transparent transparent;')
    expect(atRuleBodies('@keyframes')).toHaveLength(1)
    expect(ruleBody('.spinnerTrack,\n.spinnerArc')).not.toContain('animation:')
  })

  it('animates nothing but transforms, so the compositor advances the loader', () => {
    expect(css).not.toContain('stroke-dasharray')
    expect(css).not.toContain('stroke-dashoffset')
    const animated = atRuleBodies('@keyframes').flatMap(body => body.match(/[\w-]+(?=\s*:)/gu) ?? [])
    expect([...new Set(animated)]).toEqual(['transform'])
    expect(ruleBody('.spinnerArc')).toContain('will-change: transform')
  })

  it('takes the rotation phase from the delay the component writes', () => {
    expect(ruleBody('.spinnerArc')).toContain('animation-delay: var(--dsh-state-dot-phase, 0ms)')
  })

  it('suspends rotation while the component aligns a fresh run', () => {
    const reset = '.spinner[data-state-dot-restart] .spinnerArc'
    expect(css.indexOf(reset)).toBeGreaterThan(css.indexOf('animation: dsh-state-dot-rotate'))
    expect(ruleBody(reset)).toContain('animation-name: none')
  })

  it('keeps the arc painted and open under forced colors', () => {
    expect(ruleBody('.spinnerArc')).toContain('forced-color-adjust: none')
    const [forced] = atRuleBodies('@media (forced-colors: active)')
    expect(forced).toMatch(/\.spinnerArc \{\s*border-color: CanvasText transparent transparent transparent;/su)
  })

  it('leaves placement to a consumer class by keeping the loader\'s own position at zero specificity', () => {
    expect(ruleBody(':where(.spinner)')).toContain('position: relative')
    expect(ruleBody('.spinner')).not.toContain('position:')
  })

  it('stops rotation and keeps the static quarter-ring for reduced motion', () => {
    const [reduced] = atRuleBodies('@media (prefers-reduced-motion: reduce)')
    expect(reduced).toMatch(/\.spinnerArc \{\s*animation: none;\s*will-change: auto;\s*\}/su)
    expect(reduced).not.toContain('transform: rotate')
    expect(reduced).not.toContain('border-color:')
  })
})
