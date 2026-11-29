/**
 * Finding triage before Stage-2 LLM spend (FP reduction).
 *
 * Orders candidates by severity / confidence / noise, caps LLM budget,
 * and skips already-trusted pack / DFG hits when configured.
 */

import type { EnhancedSecurityIssue, Severity } from '../types'

export interface FindingTriageOptions {
  /** Max findings sent to the LLM (rest pass through unchanged). Default 12. */
  maxLlmFindings?: number
  /** Skip pack-fix / high-confidence DFG findings from LLM spend. Default true. */
  skipTrusted?: boolean
  /** Minimum severity to consider for LLM (inclusive). Default 'low'. */
  minSeverity?: Severity
}

export interface FindingTriageResult {
  /** Subset to send to LLM post-processor */
  forLlm: EnhancedSecurityIssue[]
  /** Trusted / low-priority findings kept as-is (no LLM call) */
  passthrough: EnhancedSecurityIssue[]
  /** Dropped as noise before LLM (e.g. below min severity) */
  dropped: EnhancedSecurityIssue[]
}

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
}

function severityRank(sev: string | undefined): number {
  const s = (sev || 'medium').toLowerCase() as Severity
  return SEVERITY_RANK[s] ?? 2
}

function confidenceOf(issue: EnhancedSecurityIssue): number {
  const raw = issue.confidence ?? issue.mlConfidence ?? 50
  if (typeof raw !== 'number' || Number.isNaN(raw)) return 50
  return raw <= 1 ? Math.round(raw * 100) : Math.round(raw)
}

function fpLikelihood(issue: EnhancedSecurityIssue): number {
  const v = (issue as { falsePositiveLikelihood?: number })
    .falsePositiveLikelihood
  return typeof v === 'number' ? v : 0.5
}

/** Trusted enough that Stage-2 FP spend is wasted. */
export function isTrustedFinding(issue: EnhancedSecurityIssue): boolean {
  const tags = Array.isArray(issue.tags) ? issue.tags.map(String) : []
  if (tags.includes('pack-fix') || tags.some(t => t.includes('pack-fix'))) {
    return true
  }
  const sources = Array.isArray(issue.detectionSources)
    ? issue.detectionSources.map(String)
    : []
  if (sources.includes('dfg-taint') && confidenceOf(issue) >= 80) {
    return true
  }
  // High-confidence autofixable pack hits
  if (issue.autofix === true && confidenceOf(issue) >= 85) {
    return true
  }
  return false
}

function isNoise(issue: EnhancedSecurityIssue): boolean {
  const sources = Array.isArray(issue.detectionSources)
    ? issue.detectionSources.map(String)
    : []
  if (sources.includes('ai-heuristic') && confidenceOf(issue) < 55) {
    return true
  }
  const type = (issue.type || issue.title || '').toLowerCase()
  // Static console.log / logging FPs often tagged this way in CLI; skip LLM budget
  if (type.includes('console') && confidenceOf(issue) < 40) {
    return true
  }
  return false
}

/**
 * Sort: higher severity first, then lower FP likelihood, then higher confidence.
 * Uncertain medium findings (high FP likelihood) rank ahead of rock-solid lows
 * so LLM budget goes to ambiguous cases.
 */
export function compareForTriage(
  a: EnhancedSecurityIssue,
  b: EnhancedSecurityIssue
): number {
  const sevDiff = severityRank(b.severity) - severityRank(a.severity)
  if (sevDiff !== 0) return sevDiff

  // Prefer reviewing uncertain findings (higher FP likelihood) with LLM
  const fpDiff = fpLikelihood(b) - fpLikelihood(a)
  if (Math.abs(fpDiff) > 0.05) return fpDiff

  return confidenceOf(a) - confidenceOf(b)
}

/**
 * Build the LLM spend queue from Stage-1 candidates.
 */
export function triageFindingsForLlm(
  issues: EnhancedSecurityIssue[],
  options: FindingTriageOptions = {}
): FindingTriageResult {
  const maxLlm = Math.max(1, options.maxLlmFindings ?? 12)
  const skipTrusted = options.skipTrusted !== false
  const minSev = options.minSeverity ?? 'low'
  const minRank = severityRank(minSev)

  const dropped: EnhancedSecurityIssue[] = []
  const passthrough: EnhancedSecurityIssue[] = []
  const candidates: EnhancedSecurityIssue[] = []

  for (const issue of issues) {
    if (severityRank(issue.severity) < minRank) {
      dropped.push(issue)
      continue
    }
    if (isNoise(issue)) {
      dropped.push(issue)
      continue
    }
    if (skipTrusted && isTrustedFinding(issue)) {
      passthrough.push(issue)
      continue
    }
    candidates.push(issue)
  }

  candidates.sort(compareForTriage)

  const forLlm = candidates.slice(0, maxLlm)
  const overflow = candidates.slice(maxLlm)
  passthrough.push(...overflow)

  return { forLlm, passthrough, dropped }
}

/**
 * Deduplicate findings by CWE + line (+ ruleId when present) before triage.
 * Keeps the higher-severity / higher-confidence copy.
 */
export function dedupeFindings(
  issues: EnhancedSecurityIssue[]
): EnhancedSecurityIssue[] {
  const map = new Map<string, EnhancedSecurityIssue>()
  for (const issue of issues) {
    const cwe = (issue.cweId || issue.cwe || '').toUpperCase()
    const rule = issue.ruleId || issue.rule?.id || ''
    const key = `${cwe}|${issue.line}|${rule}`
    const prev = map.get(key)
    if (!prev) {
      map.set(key, issue)
      continue
    }
    const prevScore = severityRank(prev.severity) * 100 + confidenceOf(prev)
    const nextScore = severityRank(issue.severity) * 100 + confidenceOf(issue)
    if (nextScore > prevScore) {
      map.set(key, issue)
    }
  }
  return [...map.values()]
}
