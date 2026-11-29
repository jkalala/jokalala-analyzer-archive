/**
 * Semgrep-lite containment helpers (P5f / P5g).
 *
 * - pattern-inside: keep hit only if inside *each* inside regex (AND).
 * - pattern-not-inside: suppress hit if inside *any* not-inside regex
 *   (equivalent to AND of ¬inside for each constraint).
 */

export interface CharRange {
  start: number
  end: number
}

/** Collect non-empty global match ranges for a pattern. */
export function collectMatchRanges(code: string, pattern: RegExp): CharRange[] {
  const flags = pattern.flags.includes('g')
    ? pattern.flags
    : `${pattern.flags}g`
  const re = new RegExp(pattern.source, flags)
  const ranges: CharRange[] = []
  let m: RegExpExecArray | null
  let guard = 0
  while ((m = re.exec(code)) !== null) {
    if (m[0].length === 0) {
      re.lastIndex = (re.lastIndex || 0) + 1
      continue
    }
    ranges.push({ start: m.index, end: m.index + m[0].length })
    if (++guard > 10_000) break
  }
  return ranges
}

function isContainedInSomeRange(
  start: number,
  end: number,
  ranges: CharRange[]
): boolean {
  return ranges.some(r => r.start <= start && end <= r.end)
}

/**
 * True when [start, end) lies inside some match of every inside pattern.
 * Empty `insides` → always true (no constraint).
 */
export function isMatchInsideAll(
  code: string,
  start: number,
  end: number,
  insides: RegExp[]
): boolean {
  if (!insides.length) return true
  for (const inside of insides) {
    const ranges = collectMatchRanges(code, inside)
    if (!isContainedInSomeRange(start, end, ranges)) {
      return false
    }
  }
  return true
}

/**
 * True when [start, end) lies inside some match of *any* of the patterns.
 * Used for Semgrep `pattern-not-inside` (suppress when true).
 * Empty `patterns` → false (nothing to suppress).
 */
export function isMatchInsideAny(
  code: string,
  start: number,
  end: number,
  patterns: RegExp[]
): boolean {
  if (!patterns.length) return false
  for (const p of patterns) {
    const ranges = collectMatchRanges(code, p)
    if (isContainedInSomeRange(start, end, ranges)) {
      return true
    }
  }
  return false
}

/** Absolute char index for 1-based line / 1-based column. */
export function offsetFromLineCol(
  lines: string[],
  line: number,
  column: number
): number {
  let idx = 0
  for (let i = 0; i < line - 1 && i < lines.length; i++) {
    idx += lines[i].length + 1
  }
  return idx + Math.max(0, column - 1)
}
