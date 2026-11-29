/**
 * Multi-agent verifier for high-severity uncertain Stage-2 findings.
 *
 * Runs a second constrained confirm/suppress pass for Critical/High findings
 * in the 40–60% confidence band. On disagreement, keeps Stage-1 with capped
 * confidence and needsReview flag.
 */

import type { EnhancedSecurityIssue, Severity } from '../types'
import type { LLMPostProcessor } from './post-processor'
import type { LLMAnalysisContext } from './types'
import {
  stage2MultiAgentEnabled,
  stage2MultiAgentMaxFindings,
} from './stage2-config'

export interface MultiAgentVerifyResult {
  issues: EnhancedSecurityIssue[]
  verified: number
  disagreed: number
  suppressed: number
}

function confidenceOf(issue: EnhancedSecurityIssue): number {
  const raw = issue.mlConfidence ?? issue.confidence ?? 50
  if (typeof raw !== 'number' || Number.isNaN(raw)) return 50
  return raw <= 1 ? Math.round(raw * 100) : Math.round(raw)
}

function isHighSeverity(sev: Severity | string | undefined): boolean {
  const s = (sev || '').toLowerCase()
  return s === 'critical' || s === 'high'
}

/** Select Crit/High findings in the 40–60% ml confidence band. */
export function selectMultiAgentCandidates(
  issues: EnhancedSecurityIssue[],
  max = stage2MultiAgentMaxFindings()
): EnhancedSecurityIssue[] {
  return issues
    .filter(i => {
      if (!i.mlEnhanced) return false
      if (!isHighSeverity(i.severity)) return false
      const c = confidenceOf(i)
      return c >= 40 && c <= 60
    })
    .slice(0, max)
}

/**
 * Second-pass verification. Uses postProcessor when available; otherwise no-op.
 */
export async function runMultiAgentVerification(
  issues: EnhancedSecurityIssue[],
  code: string,
  context: LLMAnalysisContext,
  postProcessor: LLMPostProcessor | null | undefined
): Promise<MultiAgentVerifyResult> {
  if (!stage2MultiAgentEnabled() || !postProcessor) {
    return { issues, verified: 0, disagreed: 0, suppressed: 0 }
  }

  const candidates = selectMultiAgentCandidates(issues)
  if (candidates.length === 0) {
    return { issues, verified: 0, disagreed: 0, suppressed: 0 }
  }

  let verified = 0
  let disagreed = 0
  let suppressed = 0

  const byLine = new Map<string, EnhancedSecurityIssue>()
  for (const i of issues) {
    byLine.set(`${i.line}:${i.cweId || i.type}`, i)
  }

  try {
    const enhanced = await postProcessor.enhanceFindings(
      candidates,
      code,
      context
    )

    for (const result of enhanced) {
      const orig = result.originalIssue
      const key = `${orig.line}:${orig.cweId || orig.type}`
      const current = byLine.get(key)
      if (!current) continue

      const firstConf = confidenceOf(current)
      const secondConf =
        typeof result.mlConfidence === 'number'
          ? result.mlConfidence <= 1
            ? Math.round(result.mlConfidence * 100)
            : Math.round(result.mlConfidence)
          : firstConf

      if (result.shouldSuppress && secondConf < 50) {
        byLine.delete(key)
        suppressed++
        continue
      }

      const delta = Math.abs(secondConf - firstConf)
      if (delta >= 20 || (result.shouldSuppress && !current.mlEnhanced)) {
        // Disagreement: keep Stage-1-ish finding, cap confidence, flag review
        byLine.set(key, {
          ...current,
          mlConfidence: Math.min(firstConf, secondConf, 55),
          confidence: Math.min(firstConf, 55) / 100,
          additionalInfo: {
            ...(current.additionalInfo || {}),
            needsReview: true,
            multiAgentDisagreement: true,
            firstPassConfidence: firstConf,
            secondPassConfidence: secondConf,
          },
        })
        disagreed++
      } else {
        byLine.set(key, {
          ...current,
          mlConfidence: Math.round((firstConf + secondConf) / 2),
          mlExplanation:
            result.mlExplanation ||
            current.mlExplanation ||
            current.description,
          additionalInfo: {
            ...(current.additionalInfo || {}),
            multiAgentVerified: true,
          },
        })
        verified++
      }
    }
  } catch (err) {
    console.warn(
      '[multi-agent] verifier failed, keeping first-pass results:',
      err instanceof Error ? err.message : err
    )
    return { issues, verified: 0, disagreed: 0, suppressed: 0 }
  }

  // Preserve order of original list
  const out: EnhancedSecurityIssue[] = []
  for (const i of issues) {
    const key = `${i.line}:${i.cweId || i.type}`
    const updated = byLine.get(key)
    if (updated) out.push(updated)
    // else suppressed
  }

  return { issues: out, verified, disagreed, suppressed }
}
