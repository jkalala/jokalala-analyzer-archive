/**
 * Semgrep-lite AND matching (`type: "patterns"`).
 *
 * Conjuncts must co-occur near the primary (first) conjunct hit.
 * Flat top-level positives stay OR — this is opt-in only.
 */

export const DEFAULT_AND_CORRELATION_CHARS = 800

export interface AndHit {
  start: number
  end: number
  matchedText: string
}

function collectSpans(
  re: RegExp,
  source: string
): Array<{ start: number; end: number; text: string }> {
  const spans: Array<{ start: number; end: number; text: string }> = []
  const flags = re.flags.includes('g') ? re.flags : `${re.flags}g`
  const clone = new RegExp(re.source, flags)
  let m: RegExpExecArray | null
  while ((m = clone.exec(source)) !== null) {
    spans.push({ start: m.index, end: m.index + m[0].length, text: m[0] })
    if (m[0].length === 0) clone.lastIndex++
  }
  return spans
}

function conjunctSatisfiedInWindow(
  alts: RegExp[],
  source: string,
  winStart: number,
  winEnd: number
): boolean {
  for (const re of alts) {
    for (const span of collectSpans(re, source)) {
      if (span.start < winEnd && span.end > winStart) return true
    }
  }
  return false
}

/**
 * Match one AND group. `group` is a list of conjuncts; each conjunct is
 * one or more alternative regexes (OR within the conjunct).
 */
export function matchAndGroup(
  source: string,
  group: RegExp[][],
  correlationChars: number = DEFAULT_AND_CORRELATION_CHARS
): AndHit[] {
  if (!group.length) return []
  const primaryAlts = group[0]
  if (!primaryAlts?.length) return []

  const hits: AndHit[] = []
  const seen = new Set<string>()

  for (const primaryRe of primaryAlts) {
    for (const primary of collectSpans(primaryRe, source)) {
      const winStart = Math.max(0, primary.start - correlationChars)
      const winEnd = Math.min(source.length, primary.end + correlationChars)

      let ok = true
      for (let i = 1; i < group.length; i++) {
        if (!conjunctSatisfiedInWindow(group[i], source, winStart, winEnd)) {
          ok = false
          break
        }
      }
      if (!ok) continue

      const key = `${primary.start}:${primary.end}`
      if (seen.has(key)) continue
      seen.add(key)
      hits.push({
        start: primary.start,
        end: primary.end,
        matchedText: primary.text,
      })
    }
  }

  return hits
}
