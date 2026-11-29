/**
 * Analyze latency microbench (P4h) — p50/p95 for single-file full scans.
 */

export interface LatencySample {
  id: string
  durationMs: number
}

export interface LatencyStats {
  sampleCount: number
  p50Ms: number
  p95Ms: number
  maxMs: number
  meanMs: number
  samples: LatencySample[]
}

export const ANALYZE_LATENCY_GATES = {
  /** Product SLO for POST /api/analyze full mode, single-file. */
  maxP95Ms: 5000,
} as const

export function percentileSorted(sortedAsc: number[], p: number): number {
  if (sortedAsc.length === 0) return 0
  const idx = Math.min(
    sortedAsc.length - 1,
    Math.max(0, Math.ceil((p / 100) * sortedAsc.length) - 1)
  )
  return sortedAsc[idx]!
}

export function computeLatencyStats(samples: LatencySample[]): LatencyStats {
  const durations = samples.map(s => s.durationMs).sort((a, b) => a - b)
  const sum = durations.reduce((a, b) => a + b, 0)
  return {
    sampleCount: samples.length,
    p50Ms: percentileSorted(durations, 50),
    p95Ms: percentileSorted(durations, 95),
    maxMs: durations.length ? durations[durations.length - 1]! : 0,
    meanMs: durations.length ? sum / durations.length : 0,
    samples,
  }
}

/**
 * Time an async fn; returns duration in ms (high-res when available).
 */
export async function timeAsync<T>(
  fn: () => Promise<T>
): Promise<{ result: T; durationMs: number }> {
  const start =
    typeof performance !== 'undefined' && performance.now
      ? performance.now()
      : Date.now()
  const result = await fn()
  const end =
    typeof performance !== 'undefined' && performance.now
      ? performance.now()
      : Date.now()
  return { result, durationMs: Math.max(0, end - start) }
}
