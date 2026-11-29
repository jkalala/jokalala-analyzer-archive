/**
 * Semgrep-lite metavar patterns (P5a / P5i) — compile `$VAR` / `...` to RegExp.
 *
 * Not a full Semgrep engine: surface string patterns only (no AST).
 * Constraints map metavar names → regex fragments for named groups.
 * P5i: a repeated `$VAR` becomes a backreference (`\k<VAR>`) so both
 * occurrences must capture the same text (Semgrep equality).
 */

const METAVAR = /\$([A-Z_][A-Z0-9_]*)/g

/** Default body for an unconstrained metavar. */
const DEFAULT_METAVAR_BODY = '[\\w$]+'

/**
 * Escape a string for literal use inside a RegExp source,
 * except we call this on pattern fragments that are already literal.
 */
function escapeRegexLiteral(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

/**
 * Compile a Semgrep-like pattern string to a RegExp.
 *
 * @example
 * compileMetavarPattern('exec($CMD)', { CMD: '[^)]+' })
 * // → /exec\s*\(\s*(?<CMD>[^)]+)\s*\)/g
 *
 * @example
 * compileMetavarPattern('$X === $X', { X: '[\\w$.]+' })
 * // → /(?<X>[\w$.]+)\s*===\s*\k<X>/g
 */
export function compileMetavarPattern(
  pattern: string,
  constraints?: Record<string, string>,
  flags?: string
): RegExp {
  if (!pattern || !pattern.trim()) {
    throw new Error('metavar pattern must be non-empty')
  }

  // Tokenize: ellipsis, metavars, whitespace runs, other chars
  const parts: string[] = []
  const seenMetavars = new Set<string>()
  let i = 0
  const src = pattern

  while (i < src.length) {
    if (src.startsWith('...', i)) {
      parts.push('[\\s\\S]*?')
      i += 3
      continue
    }

    if (src[i] === '$') {
      METAVAR.lastIndex = i
      const m = METAVAR.exec(src)
      if (m && m.index === i) {
        const name = m[1]
        if (seenMetavars.has(name)) {
          // P5i: subsequent occurrences must equal the first capture
          parts.push(`\\k<${name}>`)
        } else {
          seenMetavars.add(name)
          const body = constraints?.[name] || DEFAULT_METAVAR_BODY
          // Validate constraint is a usable regex fragment
          try {
            new RegExp(`(?:${body})`)
          } catch {
            throw new Error(`Invalid metavar constraint for $${name}`)
          }
          parts.push(`(?<${name}>${body})`)
        }
        i += m[0].length
        continue
      }
    }

    if (/\s/.test(src[i])) {
      while (i < src.length && /\s/.test(src[i])) i++
      parts.push('\\s*')
      continue
    }

    // Collect a run of non-special literal characters
    let lit = ''
    while (i < src.length) {
      const ch = src[i]
      if (ch === '$' || src.startsWith('...', i) || /\s/.test(ch)) break
      lit += ch
      i++
    }
    if (lit) parts.push(escapeRegexLiteral(lit))
  }

  let f = flags && flags.length > 0 ? flags : 'g'
  if (!f.includes('g')) f += 'g'
  return new RegExp(parts.join(''), f)
}

/** Extract metavar names referenced in a pattern string (unique, first-seen order). */
export function listMetavars(pattern: string): string[] {
  const names: string[] = []
  const seen = new Set<string>()
  let m: RegExpExecArray | null
  const re = /\$([A-Z_][A-Z0-9_]*)/g
  while ((m = re.exec(pattern)) !== null) {
    if (!seen.has(m[1])) {
      seen.add(m[1])
      names.push(m[1])
    }
  }
  return names
}

/** Count how many times a metavar appears (including repeats). */
export function countMetavarOccurrences(
  pattern: string
): Record<string, number> {
  const counts: Record<string, number> = {}
  let m: RegExpExecArray | null
  const re = /\$([A-Z_][A-Z0-9_]*)/g
  while ((m = re.exec(pattern)) !== null) {
    counts[m[1]] = (counts[m[1]] || 0) + 1
  }
  return counts
}
