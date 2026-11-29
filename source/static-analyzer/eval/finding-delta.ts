/**
 * Finding-delta helpers (P4a/P4d) — stable keys for high/critical regressions.
 */

export interface FindingLike {
  cweId?: string
  ruleId?: string
  line?: number
  severity?: string
  type?: string
  title?: string
  message?: string
  owaspCategory?: string
}

/** Normalize CWE-089 / cwe-89 → CWE-89 */
export function normalizeCweId(raw?: string): string | undefined {
  if (!raw) return undefined
  const m = String(raw)
    .toUpperCase()
    .match(/CWE-0*(\d+)/)
  return m ? `CWE-${m[1]}` : undefined
}

/** Line-sensitive key (parity / debugging). */
export function findingKey(issue: FindingLike): string {
  const id = issue.ruleId || normalizeCweId(issue.cweId) || 'unknown'
  return `${id}@${issue.line || 0}`
}

/**
 * Line-stable identity for oracle regression (severity≥high).
 * Prefer CWE; fall back to ruleId.
 */
export function findingIdentity(issue: FindingLike): string {
  return (
    normalizeCweId(issue.cweId) ||
    issue.ruleId ||
    String(issue.type || 'unknown').toLowerCase()
  )
}

export function isHighOrCritical(severity?: string): boolean {
  const sev = String(severity || '').toLowerCase()
  return sev === 'high' || sev === 'critical'
}

export function highFindingKeys(issues: FindingLike[]): Set<string> {
  const keys = new Set<string>()
  for (const i of issues) {
    if (!isHighOrCritical(i.severity)) continue
    keys.add(findingKey(i))
  }
  return keys
}

export function highFindingIdentities(issues: FindingLike[]): Set<string> {
  const keys = new Set<string>()
  for (const i of issues) {
    if (!isHighOrCritical(i.severity)) continue
    keys.add(findingIdentity(i))
  }
  return keys
}

/**
 * Symmetric miss rate vs oracle size: 1 - |intersection| / |oracle|.
 * 0 = observed covers all oracle identities. Empty oracle → 0.
 */
export function findingDelta(
  oracle: Set<string>,
  observed: Set<string>
): number {
  if (oracle.size === 0) return 0
  let hit = 0
  for (const k of oracle) {
    if (observed.has(k)) hit++
  }
  return 1 - hit / oracle.size
}

/** Jaccard distance on two sets (0 = identical). */
export function jaccardDistance(a: Set<string>, b: Set<string>): number {
  if (a.size === 0 && b.size === 0) return 0
  const union = new Set([...a, ...b])
  let overlap = 0
  for (const k of a) {
    if (b.has(k)) overlap++
  }
  return 1 - overlap / union.size
}

/** Minimal OWASP Top 10 2021 map for eval coverage reporting. */
const CWE_TO_OWASP: Record<string, string> = {
  'CWE-22': 'A01:2021',
  'CWE-78': 'A03:2021',
  'CWE-79': 'A03:2021',
  'CWE-89': 'A03:2021',
  'CWE-94': 'A03:2021',
  'CWE-502': 'A08:2021',
  'CWE-798': 'A07:2021',
  'CWE-918': 'A10:2021',
  'CWE-943': 'A03:2021',
  'CWE-1321': 'A03:2021',
  'CWE-327': 'A02:2021',
  'CWE-328': 'A02:2021',
  'CWE-259': 'A07:2021',
  'CWE-250': 'A05:2021',
  'CWE-269': 'A01:2021',
  'CWE-732': 'A01:2021',
  'CWE-311': 'A02:2021',
  'CWE-95': 'A03:2021',
}

export function mapCweToOwasp(cweId?: string): string | undefined {
  const n = normalizeCweId(cweId)
  return n ? CWE_TO_OWASP[n] : undefined
}

export function owaspCategoriesFromFindings(
  issues: FindingLike[]
): Set<string> {
  const cats = new Set<string>()
  for (const i of issues) {
    if (i.owaspCategory) {
      const m = String(i.owaspCategory).match(/A\d{2}:2021/)
      if (m) cats.add(m[0])
      continue
    }
    const mapped = mapCweToOwasp(i.cweId)
    if (mapped) cats.add(mapped)
  }
  return cats
}

/** P4d gate: high-severity oracle miss rate. */
export const FINDING_DELTA_MAX = 0.05
