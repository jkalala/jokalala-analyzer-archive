/**
 * Pack-authored `mode: taint` (Semgrep parity P3 + deep propagators/clears).
 *
 * - Sugar `sources`/`sinks`/`sanitizers` → literal-escaped regex
 * - `patternSources`/`patternSinks`/`patternSanitizers`/`patternPropagators`
 * - Deep surface: var taint + assignment + custom propagators + kind-aware clears
 * - Optional registration into cloud `TaintAnalyzer` for DFG flows
 */

import type { Severity } from '../../types'
import type {
  TaintSinkPattern,
  TaintSourcePattern,
} from '../../core/taint-analyzer'
import type { TaintAnalyzer } from '../../core/taint-analyzer'
import { compileMetavarPattern } from './compile-metavar-pattern'
import type {
  RulePackManifest,
  RulePackPatternAtom,
  RulePackRule,
  RulePackTaintPropagator,
  RulePackTaintSanitizerEntry,
} from './types'

export const DEFAULT_TAINT_CORRELATION_CHARS = 800
/** Max propagator / assignment fixpoint iterations. */
export const MAX_TAINT_PROPAGATION_ROUNDS = 8

export interface PackTaintSanitizerOverlay {
  pattern: RegExp
  /** Sink kinds cleared. `['*']` = full sanitizer. */
  clears: string[]
}

export interface PackTaintPropagatorOverlay {
  pattern: RegExp
  from: string
  to: string
}

export interface PackTaintSinkCweOverrideOverlay {
  pattern: RegExp
  cweId: string
}

export interface PackTaintOverlay {
  packId: string
  packVersion: string
  ruleId: string
  cweId: string
  name: string
  message: string
  recommendation?: string
  severity: Severity
  category: string
  owaspCategory?: string
  languages?: string[]
  sources: RegExp[]
  sinks: RegExp[]
  /** @deprecated Prefer `sanitizerSpecs`; kept for callers that only need regexes. */
  sanitizers: RegExp[]
  sanitizerSpecs: PackTaintSanitizerOverlay[]
  propagators: PackTaintPropagatorOverlay[]
  /** Sink kinds this rule targets (for clears). */
  sinkKinds: string[]
  /** Content-based CWE reclassification for matched sinks. First match wins. */
  sinkCweOverrides: PackTaintSinkCweOverrideOverlay[]
}

export interface PackTaintHit {
  overlay: PackTaintOverlay
  start: number
  end: number
  matchedText: string
  line: number
  column: number
  endLine: number
  endColumn: number
  /** How the sink was connected (for tests / debugging). */
  via?: 'flow' | 'window'
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function compileRegexPattern(value: string, flags?: string): RegExp {
  const f = flags && flags.length > 0 ? flags : 'g'
  const normalized = f.includes('g') ? f : `${f}g`
  return new RegExp(value, normalized)
}

function compileAtom(p: RulePackPatternAtom): RegExp {
  if (p.type === 'pattern') {
    return compileMetavarPattern(p.value, p.metavariableRegex, p.flags)
  }
  return compileRegexPattern(p.value, p.flags)
}

function asSeverity(raw: string): Severity {
  const s = String(raw || 'medium').toLowerCase()
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') {
    return s
  }
  return 'medium'
}

function normalizeCwe(cweId: string): string {
  const upper = cweId.toUpperCase()
  if (upper.startsWith('CWE-')) {
    return upper.replace(/^CWE-0+/, 'CWE-')
  }
  return cweId
}

function sugarToRegex(value: string): RegExp {
  return new RegExp(escapeRegExp(value), 'g')
}

function compileSourceSinkList(
  sugar: string[] | undefined,
  atoms: RulePackPatternAtom[] | undefined
): RegExp[] {
  const out: RegExp[] = []
  for (const s of sugar || []) {
    if (typeof s === 'string' && s.trim()) out.push(sugarToRegex(s.trim()))
  }
  for (const a of atoms || []) {
    out.push(compileAtom(a))
  }
  return out
}

function normalizeMetaName(name: string): string {
  return String(name || '')
    .trim()
    .replace(/^\$/, '')
}

function normalizeClears(clears: string[] | '*' | undefined): string[] {
  if (clears === undefined || clears === '*') return ['*']
  if (!Array.isArray(clears) || clears.length === 0) return ['*']
  return clears.map(c => String(c).toLowerCase().replace(/^\*/, '*'))
}

export function sinkKindsForCwe(cweId: string): string[] {
  const cwe = normalizeCwe(cweId)
  const map: Record<string, string[]> = {
    'CWE-89': ['sql'],
    'CWE-79': ['xss'],
    'CWE-78': ['command'],
    'CWE-22': ['path'],
    'CWE-94': ['code'],
    'CWE-95': ['code'],
    'CWE-918': ['ssrf'],
    'CWE-502': ['deserialization'],
    'CWE-1336': ['template'],
  }
  return map[cwe] || ['generic']
}

function sanitizerClearsKind(clears: string[], sinkKinds: string[]): boolean {
  if (clears.includes('*')) return true
  return sinkKinds.some(k => clears.includes(k.toLowerCase()))
}

function isPatternAtom(v: unknown): v is RulePackPatternAtom {
  if (!v || typeof v !== 'object') return false
  const t = (v as { type?: string }).type
  return t === 'regex' || t === 'pattern'
}

function compileSanitizerEntry(
  entry: RulePackTaintSanitizerEntry
): PackTaintSanitizerOverlay | null {
  try {
    if (isPatternAtom(entry)) {
      const clears = normalizeClears(
        (entry as RulePackPatternAtom & { clears?: string[] | '*' }).clears
      )
      return { pattern: compileAtom(entry), clears }
    }
    const wrapped = entry as {
      pattern?: RulePackPatternAtom
      clears?: string[] | '*'
    }
    if (wrapped.pattern && isPatternAtom(wrapped.pattern)) {
      return {
        pattern: compileAtom(wrapped.pattern),
        clears: normalizeClears(wrapped.clears),
      }
    }
  } catch {
    return null
  }
  return null
}

function compilePropagator(
  prop: RulePackTaintPropagator
): PackTaintPropagatorOverlay | null {
  const from = normalizeMetaName(prop.from)
  const to = normalizeMetaName(prop.to)
  if (!from || !to) return null
  try {
    let re: RegExp
    if (typeof prop.pattern === 'string') {
      re = compileMetavarPattern(
        prop.pattern,
        prop.metavariableRegex || {
          [from]: '[\\w$.]+',
          [to]: '[\\w$]+',
        },
        prop.flags
      )
    } else {
      re = compileAtom(prop.pattern)
    }
    return { pattern: re, from, to }
  } catch {
    return null
  }
}

/** Built-in assignment propagator: `$DST = $SRC`. */
const BUILTIN_ASSIGN_PROPAGATOR: PackTaintPropagatorOverlay = {
  pattern: compileMetavarPattern('$DST = $SRC', {
    DST: '[\\w$]+',
    SRC: '[\\w$.]+',
  }),
  from: 'SRC',
  to: 'DST',
}

export function isTaintModeRule(rule: RulePackRule): boolean {
  return rule.mode === 'taint'
}

export function extractPackTaintOverlays(
  manifest: RulePackManifest
): PackTaintOverlay[] {
  const overlays: PackTaintOverlay[] = []
  for (const rule of manifest.rules) {
    if (rule.enabled === false) continue
    if (!isTaintModeRule(rule)) continue
    const sources = compileSourceSinkList(rule.sources, rule.patternSources)
    const sinks = compileSourceSinkList(rule.sinks, rule.patternSinks)
    if (!sources.length || !sinks.length) continue

    const sanitizerSpecs: PackTaintSanitizerOverlay[] = []
    for (const s of rule.sanitizers || []) {
      if (typeof s === 'string' && s.trim()) {
        sanitizerSpecs.push({ pattern: sugarToRegex(s.trim()), clears: ['*'] })
      }
    }
    for (const entry of rule.patternSanitizers || []) {
      const compiled = compileSanitizerEntry(entry)
      if (compiled) sanitizerSpecs.push(compiled)
    }

    const propagators: PackTaintPropagatorOverlay[] = []
    const propList = [
      ...(rule.patternPropagators || []),
      ...(rule.propagators || []),
    ]
    for (const p of propList) {
      const compiled = compilePropagator(p)
      if (compiled) propagators.push(compiled)
    }

    const sinkKinds =
      rule.sinkKinds && rule.sinkKinds.length
        ? rule.sinkKinds.map(k => String(k).toLowerCase())
        : sinkKindsForCwe(rule.cweId)

    const sinkCweOverrides: PackTaintSinkCweOverrideOverlay[] = []
    for (const o of rule.sinkCweOverrides || []) {
      if (!o || typeof o.pattern !== 'string' || !o.cweId) continue
      try {
        sinkCweOverrides.push({
          pattern: compileRegexPattern(o.pattern, o.flags),
          cweId: normalizeCwe(o.cweId),
        })
      } catch {
        // skip invalid override pattern
      }
    }

    overlays.push({
      packId: manifest.id,
      packVersion: manifest.version,
      ruleId: rule.id,
      cweId: normalizeCwe(rule.cweId),
      name: rule.name,
      message: rule.message || rule.description || rule.name,
      recommendation: rule.recommendation,
      severity: asSeverity(String(rule.severity || 'high')),
      category: String(rule.category || 'injection'),
      owaspCategory: rule.owaspCategory,
      languages: rule.languages,
      sources,
      sinks,
      sanitizers: sanitizerSpecs.map(s => s.pattern),
      sanitizerSpecs,
      propagators,
      sinkKinds,
      sinkCweOverrides,
    })
  }
  return overlays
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

function collectSpans(
  re: RegExp,
  source: string
): Array<{
  start: number
  end: number
  text: string
  groups: Record<string, string>
}> {
  const spans: Array<{
    start: number
    end: number
    text: string
    groups: Record<string, string>
  }> = []
  const flags = re.flags.includes('g') ? re.flags : `${re.flags}g`
  const clone = new RegExp(re.source, flags)
  let m: RegExpExecArray | null
  while ((m = clone.exec(source)) !== null) {
    const groups: Record<string, string> = {}
    if (m.groups) {
      for (const [k, v] of Object.entries(m.groups)) {
        if (v !== undefined) groups[k] = v
      }
    }
    spans.push({
      start: m.index,
      end: m.index + m[0].length,
      text: m[0],
      groups,
    })
    if (m[0].length === 0) clone.lastIndex++
  }
  return spans
}

function lineColAt(
  source: string,
  index: number
): { line: number; column: number } {
  let line = 1
  let column = 1
  for (let i = 0; i < index && i < source.length; i++) {
    if (source[i] === '\n') {
      line++
      column = 1
    } else {
      column++
    }
  }
  return { line, column }
}

function lineRange(
  code: string,
  start: number
): { lineStart: number; lineEnd: number; line: string } {
  let lineStart = start
  while (lineStart > 0 && code[lineStart - 1] !== '\n') lineStart--
  let lineEnd = start
  while (lineEnd < code.length && code[lineEnd] !== '\n') lineEnd++
  return { lineStart, lineEnd, line: code.slice(lineStart, lineEnd) }
}

function primaryIdentifier(expr: string): string | null {
  const t = expr.trim()
  if (/^[\w$]+$/.test(t)) return t
  const m = t.match(/^([\w$]+)(?:\.[\w$]+)*$/)
  return m ? m[1] : null
}

function identifiersIn(text: string): string[] {
  const out: string[] = []
  const re = /\b([A-Za-z_$][\w$]*)\b/g
  let m: RegExpExecArray | null
  while ((m = re.exec(text)) !== null) {
    out.push(m[1])
  }
  return out
}

function seedTaintedFromSource(
  code: string,
  span: { start: number; end: number; text: string },
  tainted: Set<string>
): void {
  const { line, lineStart } = lineRange(code, span.start)
  const before = line.slice(0, Math.max(0, span.start - lineStart))
  const assign = before.match(/([A-Za-z_$][\w$]*)\s*=\s*[^=]*$/)
  if (assign?.[1]) tainted.add(assign[1])

  const id = primaryIdentifier(span.text)
  if (id) tainted.add(id)

  // Member sources like ctx.input — taint the object root as a weak seed
  const member = span.text.match(/^([A-Za-z_$][\w$]*)\s*\./)
  if (member?.[1]) tainted.add(member[1])
}

function applyPropagator(
  code: string,
  prop: PackTaintPropagatorOverlay,
  tainted: Set<string>
): boolean {
  let changed = false
  for (const span of collectSpans(prop.pattern, code)) {
    const fromRaw = span.groups[prop.from]
    const toRaw = span.groups[prop.to]
    if (!fromRaw || !toRaw) continue
    const fromId = primaryIdentifier(fromRaw) || fromRaw.trim()
    const toId = primaryIdentifier(toRaw)
    if (!toId) continue
    const fromTainted =
      tainted.has(fromId) ||
      tainted.has(fromRaw.trim()) ||
      identifiersIn(fromRaw).some(id => tainted.has(id))
    if (fromTainted && !tainted.has(toId)) {
      tainted.add(toId)
      changed = true
    }
  }
  return changed
}

function propagateTaint(
  code: string,
  overlay: PackTaintOverlay,
  tainted: Set<string>
): void {
  for (let round = 0; round < MAX_TAINT_PROPAGATION_ROUNDS; round++) {
    let changed = applyPropagator(code, BUILTIN_ASSIGN_PROPAGATOR, tainted)
    for (const prop of overlay.propagators) {
      if (applyPropagator(code, prop, tainted)) changed = true
    }
    if (!changed) break
  }
}

function sinkArgRegion(
  code: string,
  sink: { start: number; end: number; text: string }
): string {
  // Prefer argument list after sink match: db.raw(HERE). Balanced-paren,
  // string-literal-aware scan — a naive first-`)` match truncates early
  // when an argument literal itself contains `)` (e.g. Juliet's CWE-83
  // sample embeds literal `bad()` text inside a string argument).
  const after = code.slice(sink.end, Math.min(code.length, sink.end + 400))
  const openMatch = after.match(/^\s*\(/)
  if (!openMatch) return sink.text
  const start = openMatch[0].length
  let depth = 1
  let i = start
  let quote: '"' | "'" | '`' | null = null
  for (; i < after.length; i++) {
    const c = after[i]
    if (quote) {
      if (c === '\\') {
        i++
        continue
      }
      if (c === quote) quote = null
      continue
    }
    if (c === '"' || c === "'" || c === '`') {
      quote = c
      continue
    }
    if (c === '(') depth++
    else if (c === ')') {
      depth--
      if (depth === 0) break
    }
  }
  if (depth === 0) return after.slice(start, i)
  return after.slice(start)
}

/**
 * True when a sink's argument list holds only literals (strings, chars,
 * numbers, true/false/null). Such a sink cannot carry tainted data, so a
 * source merely nearby (the proximity window) must not flag it, e.g.
 * response.setHeader("X-XSS-Protection", "0").
 */
export function isLiteralOnlyArgs(argRegion: string): boolean {
  if (argRegion.trim().length === 0) return false
  const BACKSLASH = 92
  let i = 0
  while (i < argRegion.length) {
    const c = argRegion[i]!
    if (c === '"' || c === "'") {
      i++
      while (i < argRegion.length && argRegion[i] !== c) {
        if (argRegion.charCodeAt(i) === BACKSLASH) i++
        i++
      }
      i++
      continue
    }
    if (/[A-Za-z_$]/.test(c)) {
      let j = i
      while (j < argRegion.length && /[\w$]/.test(argRegion[j]!)) j++
      const word = argRegion.slice(i, j)
      if (word !== 'true' && word !== 'false' && word !== 'null') return false
      i = j
      continue
    }
    if (/[\d\s,+.]/.test(c)) {
      i++
      continue
    }
    return false
  }
  return true
}

function clearingSanitizerInWindow(
  code: string,
  specs: PackTaintSanitizerOverlay[],
  sinkKinds: string[],
  winStart: number,
  winEnd: number
): boolean {
  for (const spec of specs) {
    if (!sanitizerClearsKind(spec.clears, sinkKinds)) continue
    for (const span of collectSpans(spec.pattern, code)) {
      if (span.start < winEnd && span.end > winStart) return true
    }
  }
  return false
}

/**
 * Deep surface match: seed vars from sources, propagate via assignment +
 * pack propagators, fire sinks that use tainted ids. Kind-aware clears.
 * Falls back to MVP window correlation when no var flow is proven.
 */
export function matchPackTaintOverlays(
  code: string,
  language: string,
  overlays: PackTaintOverlay[],
  correlationChars: number = DEFAULT_TAINT_CORRELATION_CHARS
): PackTaintHit[] {
  const hits: PackTaintHit[] = []
  const seen = new Set<string>()

  for (const o of overlays) {
    if (!languageMatches(o.languages, language)) continue

    const tainted = new Set<string>()
    const sourceSpans: Array<{ start: number; end: number }> = []
    for (const srcRe of o.sources) {
      for (const span of collectSpans(srcRe, code)) {
        sourceSpans.push(span)
        seedTaintedFromSource(code, span, tainted)
      }
    }
    if (!sourceSpans.length) continue

    propagateTaint(code, o, tainted)

    for (const sinkRe of o.sinks) {
      for (const sink of collectSpans(sinkRe, code)) {
        const winStart = Math.max(0, sink.start - correlationChars)
        const winEnd = Math.min(code.length, sink.end + correlationChars)

        const argRegion = sinkArgRegion(code, sink)
        const argIds = identifiersIn(argRegion)
        const flowHit =
          argIds.some(id => tainted.has(id)) ||
          identifiersIn(sink.text).some(id => tainted.has(id))

        const windowHit = sourceSpans.some(
          s => s.start < winEnd && s.end > winStart
        )

        if (!flowHit && !windowHit) continue
        if (
          !flowHit &&
          argRegion !== sink.text &&
          isLiteralOnlyArgs(argRegion)
        ) {
          continue
        }

        if (
          clearingSanitizerInWindow(
            code,
            o.sanitizerSpecs,
            o.sinkKinds,
            winStart,
            winEnd
          )
        ) {
          continue
        }

        const key = `${o.packId}/${o.ruleId}:${sink.start}:${sink.end}`
        if (seen.has(key)) continue
        seen.add(key)

        let overlay = o
        if (o.sinkCweOverrides.length) {
          const override = o.sinkCweOverrides.find(ov => {
            ov.pattern.lastIndex = 0
            return ov.pattern.test(argRegion)
          })
          if (override && override.cweId !== o.cweId) {
            overlay = { ...o, cweId: override.cweId }
          }
        }

        const startPos = lineColAt(code, sink.start)
        const endPos = lineColAt(code, Math.max(sink.start, sink.end - 1))
        hits.push({
          overlay,
          start: sink.start,
          end: sink.end,
          matchedText: sink.text,
          line: startPos.line,
          column: startPos.column,
          endLine: endPos.line,
          endColumn: endPos.column + 1,
          via: flowHit ? 'flow' : 'window',
        })
      }
    }
  }

  return hits
}

function sinkTypeForCwe(cweId: string): string {
  const map: Record<string, string> = {
    'CWE-89': 'sql_injection',
    'CWE-79': 'xss',
    'CWE-78': 'command_injection',
    'CWE-22': 'path_traversal',
    'CWE-94': 'code_injection',
    'CWE-95': 'code_injection',
    'CWE-918': 'ssrf',
    'CWE-502': 'deserialization',
  }
  return map[cweId] || 'pack_taint'
}

function sinkContextForType(type: string): TaintSinkPattern['context'] {
  if (type === 'sql_injection') return 'sql'
  if (type === 'xss') return 'html_content'
  if (type === 'command_injection') return 'shell'
  if (type === 'path_traversal') return 'file_path'
  if (type === 'code_injection') return 'javascript'
  return 'http'
}

/**
 * Register pack overlays into the cloud taint analyzer (additive).
 * Kind-aware clears are enforced by the surface matcher; DFG sanitizers
 * remain full-clear regexes (all sanitizer patterns registered).
 */
export function applyPackTaintToAnalyzer(
  analyzer: TaintAnalyzer,
  overlays: PackTaintOverlay[]
): void {
  for (const o of overlays) {
    const langs =
      o.languages && o.languages.length
        ? o.languages.map(l => l.toLowerCase())
        : ['javascript', 'typescript', 'python', 'java']
    const sinkType = sinkTypeForCwe(o.cweId)
    const context = sinkContextForType(sinkType)
    for (const re of o.sources) {
      const pattern: TaintSourcePattern = {
        pattern: re,
        type: 'input',
        trustLevel: 'untrusted',
        description: `pack:${o.packId}/${o.ruleId}`,
        language: langs,
      }
      analyzer.addCustomSource(pattern)
    }
    for (const re of o.sinks) {
      const pattern: TaintSinkPattern = {
        pattern: re,
        type: sinkType,
        context,
        dangerLevel:
          o.severity === 'low' || o.severity === 'medium'
            ? o.severity
            : o.severity === 'critical'
              ? 'critical'
              : 'high',
        description: `pack:${o.packId}/${o.ruleId}`,
        language: langs,
      }
      analyzer.addCustomSink(pattern)
    }
    for (const re of o.sanitizers) {
      for (const lang of langs) {
        analyzer.addCustomSanitizer(lang, re)
      }
    }
  }
}

/** Count of source/sink sugar or atoms for validation. */
export function countTaintEndpoints(rule: {
  sources?: string[]
  sinks?: string[]
  sanitizers?: string[]
  patternSources?: unknown[]
  patternSinks?: unknown[]
  patternSanitizers?: unknown[]
}): { sources: number; sinks: number } {
  const sources =
    (rule.sources?.length || 0) + (rule.patternSources?.length || 0)
  const sinks = (rule.sinks?.length || 0) + (rule.patternSinks?.length || 0)
  return { sources, sinks }
}

export function validateTaintSanitizerEntry(
  entry: unknown,
  pathLabel: string
): string | null {
  if (!entry || typeof entry !== 'object') {
    return `${pathLabel} must be an object`
  }
  const e = entry as Record<string, unknown>
  if (e.pattern !== undefined) {
    if (!isPatternAtom(e.pattern)) {
      return `${pathLabel}.pattern must be a regex or pattern atom`
    }
  } else if (!isPatternAtom(entry)) {
    return `${pathLabel} must be a pattern atom or { pattern, clears }`
  }
  if (e.clears !== undefined && e.clears !== '*') {
    if (!Array.isArray(e.clears) || e.clears.some(c => typeof c !== 'string')) {
      return `${pathLabel}.clears must be "*" or string[]`
    }
  }
  return null
}

export function validateTaintPropagator(
  entry: unknown,
  pathLabel: string
): string | null {
  if (!entry || typeof entry !== 'object') {
    return `${pathLabel} must be an object`
  }
  const e = entry as Record<string, unknown>
  if (typeof e.from !== 'string' || !normalizeMetaName(e.from)) {
    return `${pathLabel}.from is required`
  }
  if (typeof e.to !== 'string' || !normalizeMetaName(e.to)) {
    return `${pathLabel}.to is required`
  }
  if (typeof e.pattern === 'string') {
    if (!e.pattern.trim()) return `${pathLabel}.pattern must be non-empty`
    return null
  }
  if (!isPatternAtom(e.pattern)) {
    return `${pathLabel}.pattern must be a string or pattern atom`
  }
  return null
}
