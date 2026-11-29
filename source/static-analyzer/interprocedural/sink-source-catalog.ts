/**
 * Thin adapter over the EXISTING sink/source catalogs (TaintAnalyzer's
 * regex-based identifySources/identifySinks, and RuleEngine's per-CWE
 * `.patterns`) — the interprocedural engine deliberately does not invent a
 * new taxonomy, only anchors the existing one to real AST call sites.
 */
import type { RuleEngine } from '../rule-engine'
import { INTRINSIC_CWE_IDS } from './types'

/**
 * Mirrors core/deterministic-engine.ts's private getCweIdForSinkType — kept
 * in sync manually (small, stable table; that method isn't exported).
 */
const SINK_TYPE_TO_CWE: Record<string, string> = {
  sql_injection: 'CWE-89',
  xss: 'CWE-79',
  command_injection: 'CWE-78',
  path_traversal: 'CWE-22',
  ssrf: 'CWE-918',
  deserialization: 'CWE-502',
  ssti: 'CWE-1336',
  template_injection: 'CWE-1336',
  code_injection: 'CWE-94',
  ldap_injection: 'CWE-90',
  nosql_injection: 'CWE-943',
  xxe: 'CWE-611',
  open_redirect: 'CWE-601',
  trust_boundary_violation: 'CWE-501',
}

export function cweIdForSinkType(sinkType: string): string {
  return SINK_TYPE_TO_CWE[sinkType] || 'CWE-20'
}

export interface IntrinsicPattern {
  cweId: string
  pattern: RegExp
}

/** All regex patterns for CWEs whose danger doesn't depend on caller arguments. */
export function collectIntrinsicPatterns(
  ruleEngine: RuleEngine
): IntrinsicPattern[] {
  const out: IntrinsicPattern[] = []
  for (const cweId of INTRINSIC_CWE_IDS) {
    const rule = ruleEngine.getRule(cweId)
    if (!rule?.patterns?.length) continue
    for (const pattern of rule.patterns) {
      out.push({ cweId, pattern })
    }
  }
  return out
}
