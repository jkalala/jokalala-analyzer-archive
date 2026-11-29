/**
 * Versioned rule pack types (P3a / P5a / P5c / P5f / P5g / P5j / P5k)
 *
 * Patterns: `regex`, `pattern` ($VAR / ...), `pattern-either` (OR),
 * `patterns` (AND), `pattern-not`, `pattern-inside` / `pattern-not-inside`,
 * `metavariable-pattern` (post-match capture constraints),
 * `metavariable-comparison` (numeric capture comparisons).
 */

import type { CWECategory, Severity } from '../../types'

export interface RulePackPatternRegex {
  type: 'regex'
  value: string
  flags?: string
}

/** Semgrep-lite surface pattern: `$NAME` metavars + `...` ellipsis. */
export interface RulePackPatternMetavar {
  type: 'pattern'
  value: string
  flags?: string
  /** Optional regex constraints per metavar name (without `$`). */
  metavariableRegex?: Record<string, string>
}

/** Positive atom (no nesting of either/not). */
export type RulePackPatternAtom = RulePackPatternRegex | RulePackPatternMetavar

/** OR of positive atoms (Semgrep `pattern-either`). */
export interface RulePackPatternEither {
  type: 'pattern-either'
  patterns: RulePackPatternAtom[]
}

/**
 * AND of positive atoms / eithers (Semgrep top-level `patterns:`).
 * Opt-in — flat top-level positives remain OR for backward compatibility.
 */
export interface RulePackPatternAnd {
  type: 'patterns'
  patterns: Array<RulePackPatternAtom | RulePackPatternEither>
}

/**
 * Exclusion pattern (Semgrep `pattern-not`).
 * Suppresses a positive match when this also matches the hit text/line.
 */
export interface RulePackPatternNot {
  type: 'pattern-not'
  pattern: RulePackPatternAtom
}

/**
 * Containment pattern (Semgrep `pattern-inside`).
 * Positive hits must fall inside a match of this pattern (surface spans).
 */
export interface RulePackPatternInside {
  type: 'pattern-inside'
  pattern: RulePackPatternAtom
}

/**
 * Negative containment (Semgrep `pattern-not-inside`).
 * Suppresses a positive hit when it falls inside a match of this pattern.
 */
export interface RulePackPatternNotInside {
  type: 'pattern-not-inside'
  pattern: RulePackPatternAtom
}

/**
 * Post-match capture constraint (Semgrep `metavariable-pattern`).
 * The named metavar’s capture must also match `pattern`.
 */
export interface RulePackMetavariablePattern {
  type: 'metavariable-pattern'
  /** Metavar name with or without leading `$`. */
  metavariable: string
  pattern: RulePackPatternAtom
}

/**
 * Post-match numeric filter (Semgrep `metavariable-comparison`).
 * Lite subset: `$VAR OP number|$VAR` chained with `and`/`or`.
 */
export interface RulePackMetavariableComparison {
  type: 'metavariable-comparison'
  /** Metavar name with or without leading `$` (strip/base apply here). */
  metavariable: string
  /** e.g. `$BITS < 2048` or `$N > 0 and $N < 1024` */
  comparison: string
  /** Strip surrounding quotes from the capture before parsing. */
  strip?: boolean
  /** Integer radix 2–36 when parsing the primary metavar capture. */
  base?: number
}

export type RulePackPattern =
  | RulePackPatternAtom
  | RulePackPatternEither
  | RulePackPatternAnd
  | RulePackPatternNot
  | RulePackPatternInside
  | RulePackPatternNotInside
  | RulePackMetavariablePattern
  | RulePackMetavariableComparison

export interface RulePackRule {
  id: string
  cweId: string
  name: string
  category: CWECategory | string
  severity: Severity | string
  enabled?: boolean
  languages?: string[]
  patterns: RulePackPattern[]
  /**
   * Semgrep-like analysis mode. `taint` uses sources/sinks/sanitizers
   * (patterns may be empty). Default / omitted = `search`.
   */
  mode?: 'search' | 'taint'
  /** Optional extra exclusions (same as embedding pattern-not in patterns). */
  patternNot?: RulePackPatternAtom[]
  /**
   * Taint-mode only. Reclassify a matched sink's CWE based on the sink
   * call's argument text (e.g. an XSS sink that lands the tainted value
   * inside an HTML attribute value vs. plain body text - same API call,
   * different CWE under Juliet-style splitting). First matching pattern
   * wins; unmatched sinks keep the rule's own `cweId`.
   */
  sinkCweOverrides?: Array<{ pattern: string; cweId: string; flags?: string }>
  /** Optional extra insides (same as embedding pattern-inside in patterns). */
  patternInside?: RulePackPatternAtom[]
  /** Optional extra not-insides (same as embedding pattern-not-inside). */
  patternNotInside?: RulePackPatternAtom[]
  /** Optional extra metavar constraints (same as metavariable-pattern entries). */
  metavariablePatterns?: Array<{
    metavariable: string
    pattern: RulePackPatternAtom
  }>
  /** Optional extra numeric comparisons (same as metavariable-comparison). */
  metavariableComparisons?: Array<{
    metavariable: string
    comparison: string
    strip?: boolean
    base?: number
  }>
  /** Legacy / sugar string names for taint sources (escaped to regex). */
  sources?: string[]
  /** Legacy / sugar string names for taint sinks. */
  sinks?: string[]
  /** Legacy / sugar string names for sanitizers (full clear, `clears: '*'`). */
  sanitizers?: string[]
  /** Semgrep-like pattern-sources (preferred over `sources` when set). */
  patternSources?: RulePackPatternAtom[]
  /** Semgrep-like pattern-sinks. */
  patternSinks?: RulePackPatternAtom[]
  /**
   * Semgrep-like pattern-sanitizers. Atoms, or `{ pattern, clears }` /
   * atom + `clears` for kind-aware sanitization.
   */
  patternSanitizers?: RulePackTaintSanitizerEntry[]
  /**
   * Semgrep-like pattern-propagators: `from` metavariable taints `to`.
   */
  patternPropagators?: RulePackTaintPropagator[]
  /** Alias for `patternPropagators` (new Semgrep `taint.propagators` naming). */
  propagators?: RulePackTaintPropagator[]
  /**
   * Sink kinds this rule cares about (for `clears` matching).
   * Default inferred from CWE (e.g. CWE-89 → sql).
   */
  sinkKinds?: string[]
  message?: string
  description?: string
  recommendation?: string
  owaspCategory?: string
  /**
   * Semgrep-like declarative fix template. May include `$METAVAR` placeholders
   * substituted from pattern captures.
   */
  fix?: string
  /** Regex replacements applied to the matched span / vulnerable line. */
  fixRegex?: Array<{
    regex: string
    replacement: string
    count?: number
  }>
  /** When true, CLI/IDE may auto-apply pack fixes without extra confirmation. */
  autofix?: boolean
  /** Tier-1 / local engine hint. `ast-pattern` = Babel structural $VAR matching. */
  engine?: 'regex' | 'ast' | 'ast-pattern'
  astVisitor?: string
}

/**
 * Sink kinds a sanitizer can clear (Semgrep `clears`). `*` = all kinds.
 */
export type RulePackTaintClearKind = string | '*'

/**
 * Pack taint sanitizer: pattern atom, or wrapped with optional `clears`.
 * Atoms without `clears` default to full clear (`*`).
 */
export type RulePackTaintSanitizerEntry =
  | RulePackPatternAtom
  | (RulePackPatternAtom & { clears?: RulePackTaintClearKind[] | '*' })
  | {
      pattern: RulePackPatternAtom
      clears?: RulePackTaintClearKind[] | '*'
    }

/** Semgrep-like taint propagator (`from` → `to` metavars). */
export interface RulePackTaintPropagator {
  /** Pattern atom, or metavar pattern string (compiled as `type: "pattern"`). */
  pattern: RulePackPatternAtom | string
  /** Origin metavar (`$SRC` or `SRC`). */
  from: string
  /** Destination metavar (`$DST` or `DST`). */
  to: string
  flags?: string
  metavariableRegex?: Record<string, string>
}

export interface RulePackManifest {
  id: string
  name: string
  version: string
  description?: string
  author?: string
  license?: string
  rules: RulePackRule[]
}

export interface LoadedRulePack {
  manifest: RulePackManifest
  rules: import('../../types').CWERule[]
  warnings: string[]
}
