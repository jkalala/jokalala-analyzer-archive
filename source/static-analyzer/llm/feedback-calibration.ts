/**
 * Feedback-calibrated Stage-2 weights.
 *
 * Loads aggregate FP rates from AnalysisFeedbackService and nudges triage /
 * suppress thresholds. Cold-start (no rows) → neutral (no behavior change).
 */

import type { EnhancedSecurityIssue } from '../types'
import { getFeedbackService } from '@/lib/services/analysis-feedback-service'
import type { CalibrationHints } from '@/lib/services/analysis-feedback-service'

export interface CalibrationAdjustment {
  issueKey: string
  suppressBias: number
  triageBias: number
  sampleSize: number
  falsePositiveRate: number
}

function issueKey(issue: EnhancedSecurityIssue): string {
  const cwe = (issue.cweId || '').toLowerCase()
  const ty = (issue.type || '').toLowerCase()
  return cwe ? `${cwe}|${ty}` : ty || 'unknown'
}

/**
 * Fetch calibration hints for a batch of findings (deduped by CWE/type).
 * Never throws — returns empty map on failure.
 */
export async function loadCalibrationMap(
  issues: EnhancedSecurityIssue[]
): Promise<Map<string, CalibrationHints>> {
  const map = new Map<string, CalibrationHints>()
  const keys = new Map<string, { issueType?: string; cweId?: string }>()

  for (const issue of issues) {
    const key = issueKey(issue)
    if (keys.has(key)) continue
    keys.set(key, {
      issueType: issue.type,
      cweId: issue.cweId,
    })
  }

  try {
    const svc = getFeedbackService()
    for (const [key, q] of keys) {
      const hints = await svc.getCalibrationHints({
        issueType: q.issueType,
        cweId: q.cweId,
        source: 'static',
      })
      map.set(key, hints)
    }
  } catch (err) {
    console.warn(
      '[feedback-calibration] load failed (neutral weights):',
      err instanceof Error ? err.message : err
    )
  }

  return map
}

/**
 * Apply triage bias: issues with high historical FP get lower sort priority
 * (less likely to consume LLM budget when capped).
 */
export function applyTriageBias(
  issues: EnhancedSecurityIssue[],
  calibration: Map<string, CalibrationHints>
): EnhancedSecurityIssue[] {
  if (calibration.size === 0) return issues

  return [...issues].sort((a, b) => {
    const ha = calibration.get(issueKey(a))
    const hb = calibration.get(issueKey(b))
    const ba = ha?.triageBias ?? 1
    const bb = hb?.triageBias ?? 1
    // Higher triageBias sorts first (more worth LLM spend)
    if (ba !== bb) return bb - ba
    return 0
  })
}

/**
 * Adjust suppress threshold for a finding using historical FP rate.
 * Base threshold is typically 40 (from stage2 config).
 */
export function calibratedSuppressThreshold(
  issue: EnhancedSecurityIssue,
  baseThreshold: number,
  calibration: Map<string, CalibrationHints>
): number {
  const hints = calibration.get(issueKey(issue))
  if (!hints || hints.sampleSize < 5) return baseThreshold
  const adjusted = Math.round(baseThreshold * hints.suppressBias)
  return Math.max(20, Math.min(90, adjusted))
}

/**
 * Summarize adjustments for analyze metadata / metrics.
 */
export function summarizeCalibration(
  calibration: Map<string, CalibrationHints>
): CalibrationAdjustment[] {
  const out: CalibrationAdjustment[] = []
  for (const [issueKeyStr, h] of calibration) {
    if (h.sampleSize === 0) continue
    if (h.suppressBias === 1 && h.triageBias === 1) continue
    out.push({
      issueKey: issueKeyStr,
      suppressBias: h.suppressBias,
      triageBias: h.triageBias,
      sampleSize: h.sampleSize,
      falsePositiveRate: h.falsePositiveRate,
    })
  }
  return out
}
