/**
 * Industry benchmark-lite scoring (P4g) + OWASP-50 extended metrics.
 *
 * OWASP Benchmark / Juliet–inspired mini corpus — not a full suite vendor.
 * Score ≈ TPR − FPR on labeled true/false cases.
 */

import { normalizeCweId } from './finding-delta'

export interface IndustrySampleResult {
  id: string
  expectedVulnerable: boolean
  detected: boolean
  outcome: 'TP' | 'TN' | 'FP' | 'FN'
  category?: string
  language?: string
  expectedCwes?: string[]
  detectedCwes?: string[]
  detectedRuleIds?: string[]
}

export interface SliceScore {
  tp: number
  tn: number
  fp: number
  fn: number
  tpr: number
  fpr: number
  precision: number
  recall: number
  f1: number
  score: number
  sampleCount: number
}

export interface IndustryBenchmarkScore extends SliceScore {
  results: IndustrySampleResult[]
  byCategory?: Record<string, SliceScore>
  byLanguage?: Record<string, SliceScore>
}

/**
 * MITRE `ChildOf` edges (child → parent) for CWEs the analyzer reports with a
 * more specific id than benchmark labels use. Only edges where the child is a
 * strict specialization of the parent are listed.
 */
const CWE_PARENT: Record<string, string> = {
  'CWE-95': 'CWE-94', // Eval Injection ⊂ Code Injection
  'CWE-96': 'CWE-94', // Static Code Injection
  'CWE-917': 'CWE-94', // Expression Language Injection
  'CWE-1336': 'CWE-94', // Template Engine Injection
  'CWE-331': 'CWE-330', // Insufficient Entropy
  'CWE-334': 'CWE-330', // Small Space of Random Values
  'CWE-335': 'CWE-330', // Incorrect PRNG seeds
  'CWE-336': 'CWE-330', // Same Seed in PRNG
  'CWE-337': 'CWE-330', // Predictable Seed in PRNG
  'CWE-338': 'CWE-330', // Cryptographically Weak PRNG
  'CWE-78': 'CWE-77', // OS Command Injection ⊂ Command Injection
  'CWE-23': 'CWE-22', // Relative Path Traversal
  'CWE-36': 'CWE-22', // Absolute Path Traversal
  'CWE-328': 'CWE-327', // Weak Hash ⊂ Broken/Risky Crypto
  'CWE-614': 'CWE-311', // Cookie without Secure ⊂ Missing Encryption
}

/** True when `detected` is `expected` or a (transitive) MITRE child of it. */
export function cweSatisfies(detected: string, expected: string): boolean {
  let cur: string | undefined = detected
  for (let depth = 0; cur && depth < 5; depth++) {
    if (cur === expected) return true
    cur = CWE_PARENT[cur]
  }
  return false
}

/** Hierarchy credit is on by default; `CWE_HIERARCHY=0` reproduces older baselines. */
function hierarchyEnabled(): boolean {
  return process.env.CWE_HIERARCHY !== '0'
}

export function issueMatchesExpectedCwes(
  issues: Array<{
    cweId?: string
    type?: string
    title?: string
    message?: string
  }>,
  expectedCwes: string[]
): boolean {
  const norms = expectedCwes.map(e => normalizeCweId(e)!).filter(Boolean)
  if (!norms.length) return false
  const hierarchy = hierarchyEnabled()
  return issues.some(i => {
    const cwe = normalizeCweId(i.cweId)
    if (cwe && norms.includes(cwe)) return true
    if (cwe && hierarchy && norms.some(n => cweSatisfies(cwe, n))) return true
    const blob =
      `${i.type || ''} ${i.title || ''} ${i.message || ''}`.toLowerCase()
    return norms.some(n => blob.includes(n.toLowerCase().replace(/^cwe-/, '')))
  })
}

export function collectDetectedCwes(
  issues: Array<{ cweId?: string }>
): string[] {
  const out = new Set<string>()
  for (const i of issues) {
    const n = normalizeCweId(i.cweId)
    if (n) out.add(n)
  }
  return [...out].sort()
}

export function classifyIndustrySample(
  id: string,
  expectedVulnerable: boolean,
  detected: boolean,
  extras?: Partial<
    Pick<
      IndustrySampleResult,
      | 'category'
      | 'language'
      | 'expectedCwes'
      | 'detectedCwes'
      | 'detectedRuleIds'
    >
  >
): IndustrySampleResult {
  let outcome: IndustrySampleResult['outcome']
  if (expectedVulnerable && detected) outcome = 'TP'
  else if (expectedVulnerable && !detected) outcome = 'FN'
  else if (!expectedVulnerable && detected) outcome = 'FP'
  else outcome = 'TN'

  return { id, expectedVulnerable, detected, outcome, ...extras }
}

function sliceFromCounts(
  tp: number,
  tn: number,
  fp: number,
  fn: number
): SliceScore {
  const tpr = tp + fn === 0 ? 0 : tp / (tp + fn)
  const fpr = fp + tn === 0 ? 0 : fp / (fp + tn)
  const precision = tp + fp === 0 ? 0 : tp / (tp + fp)
  const recall = tpr
  const f1 =
    precision + recall === 0
      ? 0
      : (2 * precision * recall) / (precision + recall)
  return {
    tp,
    tn,
    fp,
    fn,
    tpr,
    fpr,
    precision,
    recall,
    f1,
    score: tpr - fpr,
    sampleCount: tp + tn + fp + fn,
  }
}

function scoreSlice(results: IndustrySampleResult[]): SliceScore {
  let tp = 0
  let tn = 0
  let fp = 0
  let fn = 0
  for (const r of results) {
    if (r.outcome === 'TP') tp++
    else if (r.outcome === 'TN') tn++
    else if (r.outcome === 'FP') fp++
    else fn++
  }
  return sliceFromCounts(tp, tn, fp, fn)
}

function groupBy(
  results: IndustrySampleResult[],
  key: 'category' | 'language'
): Record<string, SliceScore> {
  const buckets = new Map<string, IndustrySampleResult[]>()
  for (const r of results) {
    const k = (r[key] || 'unknown').toLowerCase()
    const list = buckets.get(k) || []
    list.push(r)
    buckets.set(k, list)
  }
  const out: Record<string, SliceScore> = {}
  for (const [k, list] of buckets) {
    out[k] = scoreSlice(list)
  }
  return out
}

export function scoreIndustryBenchmark(
  results: IndustrySampleResult[]
): IndustryBenchmarkScore {
  const base = scoreSlice(results)
  return {
    ...base,
    results,
    byCategory: groupBy(results, 'category'),
    byLanguage: groupBy(results, 'language'),
  }
}

/** Default gates for the mini industry corpus (P4g). */
export const INDUSTRY_BENCHMARK_GATES = {
  minTpr: 0.85,
  maxFpr: 0.2,
  minScore: 0.7,
} as const

/** Soft gates for the OWASP-50 eval corpus (reporting-first). */
export const OWASP50_BENCHMARK_GATES = {
  minTpr: 0.7,
  maxFpr: 0.25,
  minScore: 0.5,
} as const
