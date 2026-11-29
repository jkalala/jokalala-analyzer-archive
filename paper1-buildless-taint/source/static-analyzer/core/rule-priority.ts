/**
 * Evaluation priority for rules that run under a time budget.
 *
 * Pattern scanning has a per-file wall-clock budget; when it expires the rules
 * not yet run are skipped. Running order therefore decides which findings are
 * lost, so injection and other high-impact security rules must run before
 * code-hygiene rules (null-deref getters, generic catch, TODO comments, ...).
 */

import type { CWERule } from '../types'

/** 0 = run first (high-impact security), 1 = other security, 2 = hygiene / quality. */
export type RulePriority = 0 | 1 | 2

/** Injection, deserialization, traversal, SSRF and other high-impact classes. */
const HIGH_IMPACT_CWES = new Set([
  22, 23, 36, 73, 77, 78, 79, 80, 81, 83, 89, 90, 91, 94, 95, 98, 113, 119, 120,
  134, 259, 287, 306, 319, 327, 328, 434, 502, 611, 639, 643, 798, 862, 863,
  917, 918, 943, 1321, 1336,
])

/** Reliability / quality classes that are low-signal as security findings. */
const HYGIENE_CWES = new Set([
  252, 362, 390, 396, 397, 404, 476, 546, 563, 690, 772, 1104,
])

function cweNumber(cweId: string): number | null {
  const m = /(\d+)/.exec(cweId)
  return m ? Number(m[1]) : null
}

export function rulePriority(
  rule: Pick<CWERule, 'cweId' | 'severity'>
): RulePriority {
  const n = cweNumber(rule.cweId)
  if (n !== null && HYGIENE_CWES.has(n)) return 2
  if (n !== null && HIGH_IMPACT_CWES.has(n)) return 0
  if (rule.severity === 'critical') return 0
  if (rule.severity === 'low' || (rule.severity as string) === 'info') return 2
  return 1
}

/** Stable sort by priority (Array.prototype.sort is stable). Does not mutate. */
export function orderByPriority<T>(
  entries: readonly T[],
  ruleOf: (entry: T) => Pick<CWERule, 'cweId' | 'severity'>
): T[] {
  return [...entries].sort(
    (a, b) => rulePriority(ruleOf(a)) - rulePriority(ruleOf(b))
  )
}
