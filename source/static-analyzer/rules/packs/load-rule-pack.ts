/**
 * Rule pack loader (P3a / P5a) — validate JSON packs and compile to CWERule[].
 */

import fs from 'fs'
import path from 'path'
import type { CWECategory, CWERule, Severity } from '../../types'
import { compileMetavarPattern, listMetavars } from './compile-metavar-pattern'
import {
  compileMetavariableComparison,
  type MetavariableComparisonConstraint,
} from './metavariable-comparison'
import type {
  LoadedRulePack,
  RulePackManifest,
  RulePackPattern,
  RulePackPatternAtom,
  RulePackRule,
} from './types'
import {
  getSharedOrBuiltinPacksDir,
  listSharedPackVersions,
} from './shared-packs'
import {
  validateTaintPropagator,
  validateTaintSanitizerEntry,
} from './pack-taint'

const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low'])

const VALID_CATEGORIES = new Set<string>([
  'injection',
  'authentication',
  'authorization',
  'data_exposure',
  'cryptography',
  'configuration',
  'business_logic',
  'credentials',
  'access_control',
  'file',
  'xss',
  'path_traversal',
  'ai-heuristic',
])

function asCategory(raw: string): CWECategory {
  if (VALID_CATEGORIES.has(raw)) return raw as CWECategory
  return 'data_exposure'
}

function asSeverity(raw: string): Severity {
  const s = String(raw || 'medium').toLowerCase()
  if (VALID_SEVERITIES.has(s)) return s as Severity
  return 'medium'
}

function compileRegexPattern(value: string, flags?: string): RegExp {
  const f = flags && flags.length > 0 ? flags : 'g'
  // Ensure global for evaluate loops
  const normalized = f.includes('g') ? f : `${f}g`
  return new RegExp(value, normalized)
}

function compileAtom(p: RulePackPatternAtom): RegExp {
  if (p.type === 'pattern') {
    return compileMetavarPattern(p.value, p.metavariableRegex, p.flags)
  }
  return compileRegexPattern(p.value, p.flags)
}

function validateAtom(p: unknown, pathLabel: string): string | null {
  if (!p || typeof p !== 'object') {
    return `${pathLabel} must be an object`
  }
  const pat = p as Record<string, unknown>
  if (pat.type === 'regex') {
    if (typeof pat.value !== 'string' || !pat.value) {
      return `${pathLabel} regex value is required`
    }
    return null
  }
  if (pat.type === 'pattern') {
    if (typeof pat.value !== 'string' || !pat.value) {
      return `${pathLabel} pattern value is required`
    }
    if (
      pat.metavariableRegex !== undefined &&
      (typeof pat.metavariableRegex !== 'object' ||
        pat.metavariableRegex === null ||
        Array.isArray(pat.metavariableRegex))
    ) {
      return `${pathLabel} metavariableRegex must be an object`
    }
    const constraints = (pat.metavariableRegex || {}) as Record<string, unknown>
    for (const [, v] of Object.entries(constraints)) {
      if (typeof v !== 'string') {
        return `${pathLabel} metavariableRegex values must be strings`
      }
    }
    void listMetavars(String(pat.value))
    return null
  }
  return `${pathLabel} type must be "regex" or "pattern"`
}

function validatePattern(p: unknown, pathLabel: string): string | null {
  if (!p || typeof p !== 'object') {
    return `${pathLabel} must be an object`
  }
  const pat = p as Record<string, unknown>
  if (pat.type === 'regex' || pat.type === 'pattern') {
    return validateAtom(p, pathLabel)
  }
  if (pat.type === 'pattern-either') {
    if (!Array.isArray(pat.patterns) || pat.patterns.length === 0) {
      return `${pathLabel} pattern-either requires a non-empty patterns array`
    }
    if (pat.patterns.length > 20) {
      return `${pathLabel} pattern-either supports at most 20 alternatives`
    }
    for (let i = 0; i < pat.patterns.length; i++) {
      const err = validateAtom(pat.patterns[i], `${pathLabel}.patterns[${i}]`)
      if (err) return err
    }
    return null
  }
  if (pat.type === 'patterns') {
    if (!Array.isArray(pat.patterns) || pat.patterns.length < 2) {
      return `${pathLabel} patterns (AND) requires at least 2 conjuncts`
    }
    if (pat.patterns.length > 20) {
      return `${pathLabel} patterns (AND) supports at most 20 conjuncts`
    }
    for (let i = 0; i < pat.patterns.length; i++) {
      const child = pat.patterns[i] as Record<string, unknown>
      if (child?.type === 'pattern-either') {
        const err = validatePattern(child, `${pathLabel}.patterns[${i}]`)
        if (err) return err
        continue
      }
      const err = validateAtom(child, `${pathLabel}.patterns[${i}]`)
      if (err) return err
    }
    return null
  }
  if (pat.type === 'pattern-not') {
    if (!pat.pattern || typeof pat.pattern !== 'object') {
      return `${pathLabel} pattern-not requires a pattern object`
    }
    return validateAtom(pat.pattern, `${pathLabel}.pattern`)
  }
  if (pat.type === 'pattern-inside') {
    if (!pat.pattern || typeof pat.pattern !== 'object') {
      return `${pathLabel} pattern-inside requires a pattern object`
    }
    return validateAtom(pat.pattern, `${pathLabel}.pattern`)
  }
  if (pat.type === 'pattern-not-inside') {
    if (!pat.pattern || typeof pat.pattern !== 'object') {
      return `${pathLabel} pattern-not-inside requires a pattern object`
    }
    return validateAtom(pat.pattern, `${pathLabel}.pattern`)
  }
  if (pat.type === 'metavariable-pattern') {
    if (typeof pat.metavariable !== 'string' || !pat.metavariable.trim()) {
      return `${pathLabel} metavariable-pattern requires a metavariable name`
    }
    if (!pat.pattern || typeof pat.pattern !== 'object') {
      return `${pathLabel} metavariable-pattern requires a pattern object`
    }
    return validateAtom(pat.pattern, `${pathLabel}.pattern`)
  }
  if (pat.type === 'metavariable-comparison') {
    if (typeof pat.metavariable !== 'string' || !pat.metavariable.trim()) {
      return `${pathLabel} metavariable-comparison requires a metavariable name`
    }
    if (typeof pat.comparison !== 'string' || !pat.comparison.trim()) {
      return `${pathLabel} metavariable-comparison requires a comparison string`
    }
    if (pat.strip !== undefined && typeof pat.strip !== 'boolean') {
      return `${pathLabel} metavariable-comparison.strip must be a boolean`
    }
    if (pat.base !== undefined) {
      if (
        typeof pat.base !== 'number' ||
        !Number.isInteger(pat.base) ||
        pat.base < 2 ||
        pat.base > 36
      ) {
        return `${pathLabel} metavariable-comparison.base must be an integer 2–36`
      }
    }
    try {
      compileMetavariableComparison({
        metavariable: pat.metavariable,
        comparison: pat.comparison,
        strip: pat.strip as boolean | undefined,
        base: pat.base as number | undefined,
      })
    } catch (err) {
      return `${pathLabel} ${err instanceof Error ? err.message : String(err)}`
    }
    return null
  }
  return `${pathLabel} type must be "regex", "pattern", "pattern-either", "patterns", "pattern-not", "pattern-inside", "pattern-not-inside", "metavariable-pattern", or "metavariable-comparison"`
}

/**
 * Compile pack patterns into positive RegExps, exclusions, insides, and metavar constraints.
 */
export function compilePatternList(patterns: RulePackPattern[]): {
  positive: RegExp[]
  negative: RegExp[]
  inside: RegExp[]
  notInside: RegExp[]
  andGroups: RegExp[][][]
  metavarConstraints: Array<{ name: string; pattern: RegExp }>
  metavarComparisons: MetavariableComparisonConstraint[]
  warnings: string[]
} {
  const positive: RegExp[] = []
  const negative: RegExp[] = []
  const inside: RegExp[] = []
  const notInside: RegExp[] = []
  const andGroups: RegExp[][][] = []
  const metavarConstraints: Array<{ name: string; pattern: RegExp }> = []
  const metavarComparisons: MetavariableComparisonConstraint[] = []
  const warnings: string[] = []

  for (const p of patterns) {
    try {
      if (p.type === 'pattern-not') {
        negative.push(compileAtom(p.pattern))
      } else if (p.type === 'pattern-inside') {
        inside.push(compileAtom(p.pattern))
      } else if (p.type === 'pattern-not-inside') {
        notInside.push(compileAtom(p.pattern))
      } else if (p.type === 'metavariable-pattern') {
        const name = String(p.metavariable || '')
          .trim()
          .replace(/^\$/, '')
        if (!name) {
          warnings.push('metavariable-pattern missing metavariable name')
          continue
        }
        metavarConstraints.push({ name, pattern: compileAtom(p.pattern) })
      } else if (p.type === 'metavariable-comparison') {
        metavarComparisons.push(
          compileMetavariableComparison({
            metavariable: p.metavariable,
            comparison: p.comparison,
            strip: p.strip,
            base: p.base,
          })
        )
      } else if (p.type === 'patterns') {
        const conjuncts: RegExp[][] = []
        for (const child of p.patterns) {
          if (child.type === 'pattern-either') {
            conjuncts.push(child.patterns.map(alt => compileAtom(alt)))
          } else {
            conjuncts.push([compileAtom(child)])
          }
        }
        if (conjuncts.length >= 2) {
          andGroups.push(conjuncts)
        } else {
          warnings.push('patterns (AND) ignored — need at least 2 conjuncts')
        }
      } else if (p.type === 'pattern-either') {
        for (const alt of p.patterns) {
          positive.push(compileAtom(alt))
        }
      } else {
        positive.push(compileAtom(p))
      }
    } catch (err) {
      warnings.push(
        `Invalid pattern: ${err instanceof Error ? err.message : String(err)}`
      )
    }
  }

  return {
    positive,
    negative,
    inside,
    notInside,
    andGroups,
    metavarConstraints,
    metavarComparisons,
    warnings,
  }
}

export function validateRulePackManifest(
  raw: unknown
): { ok: true; manifest: RulePackManifest } | { ok: false; errors: string[] } {
  const errors: string[] = []
  if (!raw || typeof raw !== 'object') {
    return { ok: false, errors: ['pack must be an object'] }
  }
  const m = raw as Record<string, unknown>
  if (typeof m.id !== 'string' || !m.id.trim()) errors.push('id is required')
  if (typeof m.name !== 'string' || !m.name.trim())
    errors.push('name is required')
  if (typeof m.version !== 'string' || !m.version.trim()) {
    errors.push('version is required')
  }
  if (!Array.isArray(m.rules)) errors.push('rules must be an array')
  if (errors.length) return { ok: false, errors }

  const rules = m.rules as unknown[]
  if (rules.length === 0) errors.push('rules must not be empty')
  if (rules.length > 200) errors.push('rules exceeds max of 200')

  for (let i = 0; i < rules.length; i++) {
    const r = rules[i] as Record<string, unknown>
    if (!r || typeof r !== 'object') {
      errors.push(`rules[${i}] must be an object`)
      continue
    }
    if (typeof r.id !== 'string' || !r.id.trim()) {
      errors.push(`rules[${i}].id is required`)
    }
    if (typeof r.cweId !== 'string' || !/^CWE-\d+/i.test(r.cweId)) {
      errors.push(`rules[${i}].cweId must look like CWE-NNN`)
    }
    if (typeof r.name !== 'string') errors.push(`rules[${i}].name is required`)
    const isTaint = r.mode === 'taint'
    if (r.mode !== undefined && r.mode !== 'search' && r.mode !== 'taint') {
      errors.push(`rules[${i}].mode must be "search" or "taint"`)
    }
    if (isTaint) {
      if (r.patterns !== undefined && !Array.isArray(r.patterns)) {
        errors.push(`rules[${i}].patterns must be an array`)
      } else if (Array.isArray(r.patterns)) {
        for (let j = 0; j < (r.patterns as unknown[]).length; j++) {
          const err = validatePattern(
            (r.patterns as unknown[])[j],
            `rules[${i}].patterns[${j}]`
          )
          if (err) errors.push(err)
        }
      }
      const sourceCount =
        (Array.isArray(r.sources) ? r.sources.length : 0) +
        (Array.isArray(r.patternSources) ? r.patternSources.length : 0)
      const sinkCount =
        (Array.isArray(r.sinks) ? r.sinks.length : 0) +
        (Array.isArray(r.patternSinks) ? r.patternSinks.length : 0)
      if (sourceCount === 0) {
        errors.push(`rules[${i}] mode:taint requires sources or patternSources`)
      }
      if (sinkCount === 0) {
        errors.push(`rules[${i}] mode:taint requires sinks or patternSinks`)
      }
      if (r.patternSources !== undefined) {
        if (!Array.isArray(r.patternSources)) {
          errors.push(`rules[${i}].patternSources must be an array`)
        } else {
          for (let j = 0; j < (r.patternSources as unknown[]).length; j++) {
            const err = validateAtom(
              (r.patternSources as unknown[])[j],
              `rules[${i}].patternSources[${j}]`
            )
            if (err) errors.push(err)
          }
        }
      }
      if (r.patternSinks !== undefined) {
        if (!Array.isArray(r.patternSinks)) {
          errors.push(`rules[${i}].patternSinks must be an array`)
        } else {
          for (let j = 0; j < (r.patternSinks as unknown[]).length; j++) {
            const err = validateAtom(
              (r.patternSinks as unknown[])[j],
              `rules[${i}].patternSinks[${j}]`
            )
            if (err) errors.push(err)
          }
        }
      }
      if (r.patternSanitizers !== undefined) {
        if (!Array.isArray(r.patternSanitizers)) {
          errors.push(`rules[${i}].patternSanitizers must be an array`)
        } else {
          for (let j = 0; j < (r.patternSanitizers as unknown[]).length; j++) {
            const err = validateTaintSanitizerEntry(
              (r.patternSanitizers as unknown[])[j],
              `rules[${i}].patternSanitizers[${j}]`
            )
            if (err) errors.push(err)
          }
        }
      }
      for (const field of ['patternPropagators', 'propagators'] as const) {
        if (r[field] === undefined) continue
        if (!Array.isArray(r[field])) {
          errors.push(`rules[${i}].${field} must be an array`)
        } else {
          for (let j = 0; j < (r[field] as unknown[]).length; j++) {
            const err = validateTaintPropagator(
              (r[field] as unknown[])[j],
              `rules[${i}].${field}[${j}]`
            )
            if (err) errors.push(err)
          }
        }
      }
    } else if (!Array.isArray(r.patterns) || r.patterns.length === 0) {
      errors.push(`rules[${i}].patterns must be a non-empty array`)
    } else {
      let positiveCount = 0
      for (let j = 0; j < (r.patterns as unknown[]).length; j++) {
        const item = (r.patterns as Record<string, unknown>[])[j]
        const err = validatePattern(item, `rules[${i}].patterns[${j}]`)
        if (err) errors.push(err)
        else if (
          item &&
          item.type !== 'pattern-not' &&
          item.type !== 'pattern-inside' &&
          item.type !== 'pattern-not-inside' &&
          item.type !== 'metavariable-pattern' &&
          item.type !== 'metavariable-comparison'
        ) {
          positiveCount++
        }
      }
      if (positiveCount === 0) {
        errors.push(
          `rules[${i}].patterns must include at least one positive pattern`
        )
      }
    }
    if (r.patternNot !== undefined) {
      if (!Array.isArray(r.patternNot)) {
        errors.push(`rules[${i}].patternNot must be an array`)
      } else {
        for (let j = 0; j < (r.patternNot as unknown[]).length; j++) {
          const err = validateAtom(
            (r.patternNot as unknown[])[j],
            `rules[${i}].patternNot[${j}]`
          )
          if (err) errors.push(err)
        }
      }
    }
    if (r.patternInside !== undefined) {
      if (!Array.isArray(r.patternInside)) {
        errors.push(`rules[${i}].patternInside must be an array`)
      } else {
        for (let j = 0; j < (r.patternInside as unknown[]).length; j++) {
          const err = validateAtom(
            (r.patternInside as unknown[])[j],
            `rules[${i}].patternInside[${j}]`
          )
          if (err) errors.push(err)
        }
      }
    }
    if (r.patternNotInside !== undefined) {
      if (!Array.isArray(r.patternNotInside)) {
        errors.push(`rules[${i}].patternNotInside must be an array`)
      } else {
        for (let j = 0; j < (r.patternNotInside as unknown[]).length; j++) {
          const err = validateAtom(
            (r.patternNotInside as unknown[])[j],
            `rules[${i}].patternNotInside[${j}]`
          )
          if (err) errors.push(err)
        }
      }
    }
    if (r.metavariablePatterns !== undefined) {
      if (!Array.isArray(r.metavariablePatterns)) {
        errors.push(`rules[${i}].metavariablePatterns must be an array`)
      } else {
        for (let j = 0; j < (r.metavariablePatterns as unknown[]).length; j++) {
          const item = (r.metavariablePatterns as Record<string, unknown>[])[j]
          if (!item || typeof item !== 'object') {
            errors.push(
              `rules[${i}].metavariablePatterns[${j}] must be an object`
            )
            continue
          }
          if (
            typeof item.metavariable !== 'string' ||
            !String(item.metavariable).trim()
          ) {
            errors.push(
              `rules[${i}].metavariablePatterns[${j}].metavariable is required`
            )
          }
          const err = validateAtom(
            item.pattern,
            `rules[${i}].metavariablePatterns[${j}].pattern`
          )
          if (err) errors.push(err)
        }
      }
    }
    if (r.metavariableComparisons !== undefined) {
      if (!Array.isArray(r.metavariableComparisons)) {
        errors.push(`rules[${i}].metavariableComparisons must be an array`)
      } else {
        for (
          let j = 0;
          j < (r.metavariableComparisons as unknown[]).length;
          j++
        ) {
          const item = (r.metavariableComparisons as Record<string, unknown>[])[
            j
          ]
          if (!item || typeof item !== 'object') {
            errors.push(
              `rules[${i}].metavariableComparisons[${j}] must be an object`
            )
            continue
          }
          const err = validatePattern(
            { type: 'metavariable-comparison', ...item },
            `rules[${i}].metavariableComparisons[${j}]`
          )
          if (err) errors.push(err)
        }
      }
    }
  }

  if (errors.length) return { ok: false, errors }
  return { ok: true, manifest: raw as RulePackManifest }
}

export function compilePackRule(
  packId: string,
  rule: RulePackRule
): { rule: CWERule; warnings: string[] } {
  const compiled = compilePatternList(rule.patterns)
  const warnings = [...compiled.warnings]
  const patternNot = [...compiled.negative]
  const patternInside = [...compiled.inside]
  const patternNotInside = [...compiled.notInside]
  const metavariablePatterns = [...compiled.metavarConstraints]
  const metavariableComparisons = [...compiled.metavarComparisons]
  const patternAndGroups = compiled.andGroups

  if (rule.patternNot?.length) {
    for (const p of rule.patternNot) {
      try {
        patternNot.push(compileAtom(p))
      } catch (err) {
        warnings.push(
          `Invalid patternNot in ${packId}/${rule.id}: ${err instanceof Error ? err.message : String(err)}`
        )
      }
    }
  }

  if (rule.patternInside?.length) {
    for (const p of rule.patternInside) {
      try {
        patternInside.push(compileAtom(p))
      } catch (err) {
        warnings.push(
          `Invalid patternInside in ${packId}/${rule.id}: ${err instanceof Error ? err.message : String(err)}`
        )
      }
    }
  }

  if (rule.patternNotInside?.length) {
    for (const p of rule.patternNotInside) {
      try {
        patternNotInside.push(compileAtom(p))
      } catch (err) {
        warnings.push(
          `Invalid patternNotInside in ${packId}/${rule.id}: ${err instanceof Error ? err.message : String(err)}`
        )
      }
    }
  }

  if (rule.metavariablePatterns?.length) {
    for (const mp of rule.metavariablePatterns) {
      try {
        const name = String(mp.metavariable || '')
          .trim()
          .replace(/^\$/, '')
        if (!name) continue
        metavariablePatterns.push({
          name,
          pattern: compileAtom(mp.pattern),
        })
      } catch (err) {
        warnings.push(
          `Invalid metavariablePatterns in ${packId}/${rule.id}: ${err instanceof Error ? err.message : String(err)}`
        )
      }
    }
  }

  if (rule.metavariableComparisons?.length) {
    for (const mc of rule.metavariableComparisons) {
      try {
        metavariableComparisons.push(compileMetavariableComparison(mc))
      } catch (err) {
        warnings.push(
          `Invalid metavariableComparisons in ${packId}/${rule.id}: ${err instanceof Error ? err.message : String(err)}`
        )
      }
    }
  }

  const ruleId = `pack:${packId}/${rule.id}`
  return {
    rule: {
      ruleId,
      packId,
      cweId: rule.cweId.toUpperCase().startsWith('CWE-')
        ? rule.cweId.toUpperCase().replace(/^CWE-0+/, 'CWE-')
        : rule.cweId,
      name: rule.name,
      category: asCategory(String(rule.category || 'other')),
      severity: asSeverity(String(rule.severity || 'medium')),
      enabled: rule.enabled !== false,
      patterns: compiled.positive,
      patternNot: patternNot.length ? patternNot : undefined,
      patternInside: patternInside.length ? patternInside : undefined,
      patternNotInside: patternNotInside.length ? patternNotInside : undefined,
      metavariablePatterns: metavariablePatterns.length
        ? metavariablePatterns
        : undefined,
      metavariableComparisons: metavariableComparisons.length
        ? metavariableComparisons
        : undefined,
      sources: rule.sources || [],
      sinks: rule.sinks || [],
      sanitizers: rule.sanitizers || [],
      description: rule.description || rule.message,
      recommendation: rule.recommendation,
      owaspCategory: rule.owaspCategory,
      languages: rule.languages,
      matchInStrings: true, // pack regex rules often target credentials in literals
      fix: rule.fix,
      fixRegex: rule.fixRegex,
      autofix: rule.autofix === true,
      patternAndGroups: patternAndGroups.length ? patternAndGroups : undefined,
    },
    warnings,
  }
}

export function compileRulePack(manifest: RulePackManifest): LoadedRulePack {
  const rules: CWERule[] = []
  const warnings: string[] = []
  for (const r of manifest.rules) {
    if (r.mode === 'taint') {
      // Taint rules are applied via pack-taint overlays, not RuleEngine search.
      continue
    }
    // AST-pattern rules are structural only — never load as RuleEngine regex
    // (zero-noise). Hardcoded `engine: "ast"` + regex twins still compile for
    // cloud Stage-1 until visitors are ported.
    if (r.engine === 'ast-pattern') {
      continue
    }
    const compiled = compilePackRule(manifest.id, r)
    warnings.push(...compiled.warnings)
    if (
      compiled.rule.patterns.length > 0 ||
      compiled.rule.patternAndGroups?.length
    ) {
      rules.push(compiled.rule)
    }
  }
  return { manifest, rules, warnings }
}

export function loadRulePackFromObject(raw: unknown): LoadedRulePack {
  const validated = validateRulePackManifest(raw)
  if (validated.ok === false) {
    throw new Error(`Invalid rule pack: ${validated.errors.join('; ')}`)
  }
  return compileRulePack(validated.manifest)
}

export function loadRulePackFromFile(filePath: string): LoadedRulePack {
  const abs = path.resolve(filePath)
  const text = fs.readFileSync(abs, 'utf8')
  return loadRulePackFromObject(JSON.parse(text))
}

/** Builtin pack directory — prefers packages/analyzer-rule-packs/packs. */
export function getBuiltinPacksDir(): string {
  return getSharedOrBuiltinPacksDir()
}

export { listSharedPackVersions }

/**
 * Resolve configured packs: explicit path, else builtin `{id}.json` /
 * `{id}-{version}.json`.
 *
 * Local `path` must be a `.json` file under the workspace root
 * (`JOKALALA_REPO_ROOT` or cwd). Cloud/SaaS callers must not pass `path`.
 */
export function resolveAndLoadRulePacks(
  packs: Array<{ id: string; version?: string; path?: string }>
): LoadedRulePack[] {
  const loaded: LoadedRulePack[] = []
  const builtinDir = getBuiltinPacksDir()
  const workspaceRoot = resolveWorkspaceRootForPacks()

  for (const spec of packs) {
    let filePath = spec.path
    if (filePath) {
      filePath = assertSafeLocalPackPath(filePath, workspaceRoot)
    } else {
      const candidates = [
        spec.version
          ? path.join(builtinDir, `${spec.id}-${spec.version}.json`)
          : null,
        path.join(builtinDir, `${spec.id}.json`),
        // Allow dotted ids as filenames with dashes
        path.join(
          builtinDir,
          `${spec.id.replace(/\./g, '-')}${spec.version ? `-${spec.version}` : ''}.json`
        ),
      ].filter(Boolean) as string[]

      filePath = candidates.find(p => fs.existsSync(p))
      if (!filePath) {
        throw new Error(
          `Rule pack not found: ${spec.id}${spec.version ? `@${spec.version}` : ''}`
        )
      }
    }

    const pack = loadRulePackFromFile(filePath)
    if (spec.version && pack.manifest.version !== spec.version) {
      throw new Error(
        `Rule pack version mismatch for ${spec.id}: wanted ${spec.version}, got ${pack.manifest.version}`
      )
    }
    if (pack.manifest.id !== spec.id && !spec.path) {
      // Allow filename alias only when path is explicit; otherwise require id match
      throw new Error(
        `Rule pack id mismatch: file has "${pack.manifest.id}", config asked for "${spec.id}"`
      )
    }
    loaded.push(pack)
  }

  return loaded
}

function resolveWorkspaceRootForPacks(): string {
  const envRoot =
    process.env.JOKALALA_REPO_ROOT || process.env.JOKALALA_MONOREPO_ROOT
  if (
    envRoot &&
    fs.existsSync(path.join(envRoot, 'lib/services/static-analyzer'))
  ) {
    return path.resolve(envRoot)
  }
  const cwd = process.cwd()
  let cur = cwd
  for (let i = 0; i < 8; i++) {
    if (
      fs.existsSync(path.join(cur, 'lib/services/static-analyzer')) ||
      fs.existsSync(path.join(cur, 'packages/analyzer-rule-packs')) ||
      fs.existsSync(path.join(cur, '.git'))
    ) {
      return cur
    }
    const parent = path.dirname(cur)
    if (parent === cur) break
    cur = parent
  }
  return cwd
}

/** Reject path traversal and non-JSON pack files. */
export function assertSafeLocalPackPath(
  rawPath: string,
  workspaceRoot: string
): string {
  const trimmed = String(rawPath || '').trim()
  if (!trimmed) {
    throw new Error('rule pack path is empty')
  }
  const absolute = path.resolve(workspaceRoot, trimmed)
  if (path.extname(absolute).toLowerCase() !== '.json') {
    throw new Error(`rule pack path must be a .json file (got ${absolute})`)
  }
  if (!fs.existsSync(absolute)) {
    throw new Error(`rule pack path not found: ${absolute}`)
  }
  const realFile = fs.realpathSync(absolute)
  const realRoot = fs.realpathSync(workspaceRoot)
  const rel = path.relative(realRoot, realFile)
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(
      `rule pack path escapes workspace root (${realFile} is outside ${realRoot})`
    )
  }
  return realFile
}
