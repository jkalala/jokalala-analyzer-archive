/**
 * Static cost/impact estimates for PERF-* findings (Trusted Findings / Pro module).
 * Conservative ranges with explicit assumptions — not live FinOps billing.
 */

export type CostImpactLevel = 'low' | 'medium' | 'high'

export interface CostImpactUsdRange {
  min: number
  max: number
  currency: 'USD'
  period: 'month'
}

export interface CostImpactEstimate {
  /** Rule id this estimate belongs to (PERF-xxx) */
  ruleId: string
  /** Qualitative business/ops impact */
  impact: CostImpactLevel
  /** Rough monthly USD range under documented assumptions */
  estimatedMonthlyUsd: CostImpactUsdRange
  /** What drives the cost (latency, infra, eng time) */
  drivers: string[]
  /** Human-readable assumptions — always show with the $ range */
  assumptions: string
  /** Optional latency / capacity note */
  latencyNote?: string
}

const USD = (min: number, max: number): CostImpactUsdRange => ({
  min,
  max,
  currency: 'USD',
  period: 'month',
})

/** Lookup table for RuleEngine PERF-001 … PERF-010 */
const PERF_COST_TABLE: Record<string, Omit<CostImpactEstimate, 'ruleId'>> = {
  'PERF-001': {
    impact: 'high',
    estimatedMonthlyUsd: USD(200, 2000),
    drivers: ['connection churn', 'DB CPU', 'pool exhaustion incidents'],
    assumptions:
      'Production service ~1k–10k RPM creating per-request connections; managed DB pricing mid-tier.',
    latencyNote: 'p95 often +50–200ms under load without pooling',
  },
  'PERF-002': {
    impact: 'high',
    estimatedMonthlyUsd: USD(150, 1500),
    drivers: ['event-loop blocking', 'timeouts', 'horizontal scale waste'],
    assumptions:
      'Node/async service where sync I/O blocks request workers; excess replicas to compensate.',
    latencyNote: 'Tail latency spikes when sync work runs on the request path',
  },
  'PERF-003': {
    impact: 'high',
    estimatedMonthlyUsd: USD(300, 5000),
    drivers: ['query amplification', 'DB IOPS', 'read replica load'],
    assumptions:
      'List endpoint with N+1 at 100–1000 parent rows; cloud SQL billed on CPU/IOPS.',
    latencyNote: 'Request time scales with N; often 10×–100× query count',
  },
  'PERF-004': {
    impact: 'medium',
    estimatedMonthlyUsd: USD(50, 800),
    drivers: ['repeated expensive fetches', 'origin compute'],
    assumptions:
      'Hot read path without cache at moderate QPS; cache hit-rate opportunity ~70%.',
  },
  'PERF-005': {
    impact: 'high',
    estimatedMonthlyUsd: USD(200, 3000),
    drivers: ['unbounded result sets', 'memory pressure', 'transfer costs'],
    assumptions:
      'findAll/objects.all without limit on growing tables; egress + memory OOMs.',
    latencyNote: 'Payload size and GC pauses grow with table size',
  },
  'PERF-006': {
    impact: 'high',
    estimatedMonthlyUsd: USD(100, 2500),
    drivers: ['memory growth', 'restarts', 'incident response'],
    assumptions:
      'Long-lived process with listener/interval leaks; weekly restart or OOM cycle.',
  },
  'PERF-007': {
    impact: 'medium',
    estimatedMonthlyUsd: USD(20, 200),
    drivers: ['CPU in tight loops', 'GC pressure'],
    assumptions:
      'Hot path string += in loops over large collections; mostly eng/CPU cost.',
  },
  'PERF-008': {
    impact: 'medium',
    estimatedMonthlyUsd: USD(50, 600),
    drivers: ['UI jank', 'conversion loss', 'support load'],
    assumptions:
      'Client main-thread heavy work affecting conversion on a mid-traffic page.',
    latencyNote: 'INP/TBT regressions on interactive pages',
  },
  'PERF-009': {
    impact: 'medium',
    estimatedMonthlyUsd: USD(30, 400),
    drivers: ['bandwidth', 'LCP', 'CDN egress'],
    assumptions:
      'Unoptimized images on marketing/app pages; mid CDN egress rates.',
  },
  'PERF-010': {
    impact: 'medium',
    estimatedMonthlyUsd: USD(40, 700),
    drivers: ['CPU on hot regex', 'ReDoS risk capacity'],
    assumptions:
      'Inefficient regex on request validation/parsing path at moderate QPS.',
  },
}

/**
 * Resolve a static cost/impact estimate for a PERF rule id (or cweId PERF-*).
 */
export function getCostImpactEstimate(
  ruleIdOrCwe: string | undefined | null
): CostImpactEstimate | null {
  if (!ruleIdOrCwe) return null
  const key = ruleIdOrCwe.trim().toUpperCase()
  const entry = PERF_COST_TABLE[key]
  if (!entry) return null
  return { ruleId: key, ...entry }
}

export function isPerfRuleId(id: string | undefined | null): boolean {
  return Boolean(id && /^PERF-\d+/i.test(id.trim()))
}

/**
 * Enrich issues that carry PERF-* ids with costImpact metadata + tags.
 * Fail-open: never throws; skips issues that already have costImpact.
 */
export function enrichIssuesWithCostImpact<
  T extends {
    cweId?: string
    ruleId?: string
    tags?: string[]
    additionalInfo?: Record<string, unknown>
  },
>(issues: T[], enabled = true): T[] {
  if (!enabled || !issues?.length) return issues
  return issues.map(issue => {
    const id = issue.ruleId || issue.cweId
    if (!isPerfRuleId(id)) return issue
    if (issue.additionalInfo?.costImpact) return issue

    const estimate = getCostImpactEstimate(id!.match(/PERF-\d+/i)?.[0] || id)
    if (!estimate) return issue

    const tags = Array.isArray(issue.tags) ? [...issue.tags] : []
    if (!tags.includes('performance')) tags.push('performance')
    if (!tags.includes('cost-impact')) tags.push('cost-impact')
    tags.push(`cost-impact:${estimate.impact}`)

    return {
      ...issue,
      tags,
      additionalInfo: {
        ...(issue.additionalInfo || {}),
        costImpact: estimate,
      },
    }
  })
}
