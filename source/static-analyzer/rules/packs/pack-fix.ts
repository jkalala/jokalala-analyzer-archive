/**
 * Declarative pack autofix (Semgrep-lite `fix:` / `fix-regex:`).
 */

export interface PackFixRegex {
  regex: string
  replacement: string
  count?: number
}

export interface PackFixRule {
  fix?: string
  fixRegex?: PackFixRegex[]
  autofix?: boolean
}

export interface PackFixResult {
  fixedCode: string
  explanation: string
  autoApplicable: boolean
  confidence: number
}

/**
 * Apply pack-declared fixes to a vulnerable line / matched span.
 * Prefers `fixRegex` (deterministic), then `fix` template with `$VAR` from captures.
 */
export function applyPackFix(args: {
  rule: PackFixRule
  vulnerableLine: string
  matchedText?: string
  captures?: Record<string, string>
}): PackFixResult | null {
  const { rule, vulnerableLine, matchedText, captures } = args
  if (!rule.fix && !rule.fixRegex?.length) return null

  const target =
    matchedText && matchedText.length > 0 ? matchedText : vulnerableLine
  let rewritten = target
  let applied = false

  if (rule.fixRegex?.length) {
    for (const fr of rule.fixRegex) {
      try {
        const re = new RegExp(fr.regex, 'g')
        const limit =
          fr.count && fr.count > 0 ? fr.count : Number.POSITIVE_INFINITY
        let n = 0
        const next = rewritten.replace(re, (match, ...rest) => {
          n += 1
          if (n > limit) return match
          // Support $1-style backrefs in replacement
          return fr.replacement.replace(/\$(\d+)/g, (_, i) => {
            const idx = Number(i) - 1
            return String(rest[idx] ?? '')
          })
        })
        if (next !== rewritten) {
          rewritten = next
          applied = true
        }
      } catch {
        /* skip invalid regex */
      }
    }
  } else if (rule.fix) {
    let templated = rule.fix
    if (captures) {
      for (const [name, value] of Object.entries(captures)) {
        const key = name.replace(/^\$/, '')
        templated = templated.replace(new RegExp(`\\$${key}\\b`, 'g'), value)
      }
    }
    rewritten = templated
    applied = true
  }

  if (!applied) return null

  let fixedLine = rewritten
  if (
    matchedText &&
    matchedText !== vulnerableLine &&
    vulnerableLine.includes(matchedText)
  ) {
    fixedLine = vulnerableLine.replace(matchedText, rewritten)
  }

  return {
    fixedCode: fixedLine,
    explanation: rule.fixRegex?.length
      ? 'Applied pack-declared fix-regex'
      : 'Applied pack-declared fix template',
    autoApplicable: rule.autofix === true,
    confidence: rule.autofix ? 90 : 75,
  }
}
