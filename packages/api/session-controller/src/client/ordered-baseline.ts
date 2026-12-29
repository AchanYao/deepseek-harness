/**
 * Merge an authoritative baseline without moving identities already visible to
 * the client. Baseline-only identities are inserted relative to the nearest
 * following known identity; identities absent from the baseline are removed.
 * Grouping insertions by that identity keeps the merge linear in both lists.
 *
 * @param current - the established client order.
 * @param baseline - the latest authoritative rows.
 * @param keyOf - stable identity selector.
 * @returns baseline-valued rows with the established relative order retained.
 */
export function mergeOrderedBaseline<T>(
  current: readonly T[],
  baseline: readonly T[],
  keyOf: (value: T) => unknown,
): T[] {
  const established = new Set(current.map(keyOf))
  const baselineByKey = new Map<unknown, T>()
  const before = new Map<unknown, T[]>()
  let pending: T[] = []
  for (const value of baseline) {
    const key = keyOf(value)
    if (!established.has(key)) {
      if (!baselineByKey.has(key)) pending.push(value)
    } else if (pending.length > 0) {
      const existing = before.get(key)
      if (existing === undefined) before.set(key, pending)
      else existing.push(...pending)
      pending = []
    }
    baselineByKey.set(key, value)
  }

  const merged: T[] = []
  for (const row of current) {
    const key = keyOf(row)
    const value = baselineByKey.get(key)
    if (value === undefined) continue
    const additions = before.get(key)
    if (additions !== undefined) {
      for (const addition of additions) merged.push(baselineByKey.get(keyOf(addition)) ?? addition)
      before.delete(key)
    }
    merged.push(value)
  }
  for (const value of pending) merged.push(baselineByKey.get(keyOf(value)) ?? value)
  return merged
}
