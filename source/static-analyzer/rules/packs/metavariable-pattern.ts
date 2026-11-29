/**
 * Semgrep-lite metavariable-pattern helpers (P5j).
 *
 * After a positive match, each constraint requires that the named capture
 * group also matches an additional pattern (regex/metavar atom).
 */

export interface MetavariablePatternConstraint {
  /** Metavar name without `$`. */
  name: string
  pattern: RegExp
}

export function normalizeMetavarName(raw: string): string {
  const s = String(raw || '').trim()
  return s.startsWith('$') ? s.slice(1) : s
}

/**
 * True when every constraint’s capture is present and matches its pattern.
 * Empty constraints → true.
 */
export function passesMetavariablePatterns(
  match: RegExpExecArray | RegExpMatchArray,
  constraints: MetavariablePatternConstraint[] | undefined
): boolean {
  if (!constraints?.length) return true
  const groups = match.groups
  if (!groups) return false
  for (const c of constraints) {
    const val = groups[c.name]
    if (val === undefined) return false
    c.pattern.lastIndex = 0
    if (!c.pattern.test(val)) return false
    c.pattern.lastIndex = 0
  }
  return true
}
