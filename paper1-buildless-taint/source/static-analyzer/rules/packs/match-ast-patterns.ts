/**
 * Match pack `engine: "ast-pattern"` rules against a parsed AST (P4 / cloud).
 */

import {
  findAstPatternMatches,
  parseAstPattern,
  type AstLikeNode,
} from './ast-pattern'
import { applyPackFix } from './pack-fix'
import type { RulePackManifest, RulePackRule } from './types'
import type { EnhancedSecurityIssue, Severity } from '../../types'
import { publicFindingTitle } from '../../finding-title'

function getAstPatternRules(manifest: RulePackManifest): RulePackRule[] {
  return manifest.rules.filter(
    r => r.enabled !== false && r.engine === 'ast-pattern'
  )
}

function patternAtoms(rule: RulePackRule): Array<{
  value: string
  constraints?: Record<string, string>
}> {
  const out: Array<{ value: string; constraints?: Record<string, string> }> = []
  for (const p of rule.patterns || []) {
    if (p.type === 'pattern') {
      out.push({ value: p.value, constraints: p.metavariableRegex })
    } else if (p.type === 'pattern-either') {
      for (const alt of p.patterns) {
        if (alt.type === 'pattern') {
          out.push({ value: alt.value, constraints: alt.metavariableRegex })
        }
      }
    }
  }
  return out
}

function languageMatches(
  ruleLangs: string[] | undefined,
  language: string
): boolean {
  if (!ruleLangs || ruleLangs.length === 0) return true
  if (ruleLangs.includes('*')) return true
  if (ruleLangs.some(r => r.toLowerCase() === 'generic')) return true
  const lang = language.toLowerCase()
  if (lang === 'generic') return true
  const aliases: Record<string, string[]> = {
    javascript: ['javascript', 'js', 'jsx'],
    typescript: ['typescript', 'ts', 'tsx'],
    python: ['python', 'py'],
    java: ['java'],
  }
  return ruleLangs.some(r => {
    const key = r.toLowerCase()
    if (key === lang) return true
    const group = aliases[key]
    return group ? group.includes(lang) : false
  })
}

function asSeverity(raw: string): Severity {
  const s = String(raw || 'medium').toLowerCase()
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') {
    return s
  }
  return 'medium'
}

/** Cloud findings from `engine: "ast-pattern"` pack rules. */
export function matchAstPatternRulesAsIssues(
  root: AstLikeNode,
  code: string,
  language: string,
  packs: Array<{ manifest: RulePackManifest }>
): EnhancedSecurityIssue[] {
  const issues: EnhancedSecurityIssue[] = []
  const seen = new Set<string>()
  const lines = code.split('\n')

  for (const pack of packs) {
    for (const rule of getAstPatternRules(pack.manifest)) {
      if (!languageMatches(rule.languages, language)) continue
      const atoms = patternAtoms(rule)
      if (!atoms.length) continue

      for (const atom of atoms) {
        let pat
        try {
          pat = parseAstPattern(atom.value)
        } catch {
          continue
        }
        const matches = findAstPatternMatches(root, code, pat, atom.constraints)
        for (const m of matches) {
          const key = `${pack.manifest.id}/${rule.id}:${m.start}:${m.end}`
          if (seen.has(key)) continue
          seen.add(key)

          const captures: Record<string, string> = {}
          for (const [name, binding] of Object.entries(m.bindings || {})) {
            const keyName = name.replace(/^\$/, '')
            captures[keyName] = binding.text
          }

          const vulnerableLine = lines[m.line - 1] || m.matchedText || ''
          let packFix: ReturnType<typeof applyPackFix> = null
          if (rule.fix || rule.fixRegex?.length) {
            packFix = applyPackFix({
              rule: {
                fix: rule.fix,
                fixRegex: rule.fixRegex,
                autofix: rule.autofix,
              },
              vulnerableLine,
              matchedText: m.matchedText,
              captures,
            })
          }

          const findingTitle = publicFindingTitle({
            name: rule.name,
            cweId: rule.cweId,
          })
          const issue: EnhancedSecurityIssue = {
            type: findingTitle,
            title: findingTitle,
            severity: asSeverity(String(rule.severity)),
            line: m.line,
            column: m.column,
            endLine: m.endLine,
            endColumn: m.endColumn,
            description: rule.message || rule.name,
            pattern: m.matchedText.slice(0, 200),
            cweId: rule.cweId,
            ruleId: rule.id,
            recommendation: rule.recommendation,
            additionalInfo: {
              packId: pack.manifest.id,
              packVersion: pack.manifest.version,
              engineTier: 1,
              source: 'local-pack',
              engine: 'ast-pattern',
            },
            category: String(rule.category),
            confidence: packFix?.autoApplicable ? 0.92 : 0.9,
            codeSnippet: m.matchedText.slice(0, 200),
            detectionSources: ['pack-ast'],
            ...(packFix?.fixedCode
              ? {
                  fix: packFix.fixedCode,
                  autofix: packFix.autoApplicable,
                  tags: ['pack-fix'],
                }
              : {}),
          }
          issues.push(issue)
        }
      }
    }
  }

  return issues
}
