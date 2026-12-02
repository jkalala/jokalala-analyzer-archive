/**
 * Structured counters for the Stage-2 RAG judge.
 * Retrieval failures are logged and counted. They never change the process exit code.
 */

export interface RagTelemetryEvent {
  retrieval_latency_ms?: number
  index_fallback?: boolean
  stripped_hallucinated_cves?: number
  patch_rescan_status?: 'cleared' | 'partial' | 'regressed' | 'error'
  message?: string
  level?: 'info' | 'warn'
  [key: string]: unknown
}

export interface RagTelemetrySnapshot {
  queries: number
  fallbacks: number
  index_fallback_rate: number
  /**
   * True when fallbacks/queries is at least FALLBACK_ALARM_RATE.
   * queries is the denominator. The flag does not change the exit code.
   */
  fallback_alarm: boolean
  stripped_hallucinated_cves: number
  retrieval_latency_ms: number
  patch_rescan_status: Record<string, number>
  events: RagTelemetryEvent[]
}

/** Warn when at least this fraction of recorded retrievals fell open. */
export const FALLBACK_ALARM_RATE = 0.5

export function fallbackAlarmFor(
  queries: number,
  fallbacks: number,
  threshold = FALLBACK_ALARM_RATE
): boolean {
  if (queries <= 0) return false
  return fallbacks / queries >= threshold
}

const events: RagTelemetryEvent[] = []
let queries = 0
let fallbacks = 0
let stripped = 0
let lastLatency = 0
const rescanCounts = new Map<string, number>()

export function resetRagTelemetry(): void {
  events.length = 0
  queries = 0
  fallbacks = 0
  stripped = 0
  lastLatency = 0
  rescanCounts.clear()
}

export function emitRagTelemetry(event: RagTelemetryEvent): void {
  const row: RagTelemetryEvent = {
    component: 'rag-grounding',
    ts: new Date().toISOString(),
    ...event,
  }
  events.push(row)

  if (typeof event.retrieval_latency_ms === 'number') {
    queries += 1
    lastLatency = event.retrieval_latency_ms
    if (event.index_fallback) fallbacks += 1
  }
  if (typeof event.stripped_hallucinated_cves === 'number') {
    stripped += event.stripped_hallucinated_cves
  }
  if (typeof event.patch_rescan_status === 'string') {
    rescanCounts.set(
      event.patch_rescan_status,
      (rescanCounts.get(event.patch_rescan_status) || 0) + 1
    )
  }

  const line = JSON.stringify(row)
  if (event.index_fallback || event.level === 'warn') {
    console.warn(line)
  } else {
    console.info(line)
  }
}

export function getRagTelemetrySnapshot(): RagTelemetrySnapshot {
  const rate = queries === 0 ? 0 : fallbacks / queries
  return {
    queries,
    fallbacks,
    index_fallback_rate: rate,
    fallback_alarm: fallbackAlarmFor(queries, fallbacks),
    stripped_hallucinated_cves: stripped,
    retrieval_latency_ms: lastLatency,
    patch_rescan_status: Object.fromEntries(rescanCounts),
    events: events.slice(),
  }
}

/**
 * Warn when every recorded retrieval fell open.
 * The warning does not change the process exit code.
 */
export function retrievalFallbackStatus(): {
  queries: number
  fallbacks: number
  rate: number
  alarm: boolean
} {
  const snap = getRagTelemetrySnapshot()
  if (snap.fallback_alarm) {
    console.warn(
      JSON.stringify({
        component: 'rag-grounding',
        level: 'warn',
        message: 'retrieval_fallback_alarm',
        index_fallback_rate: snap.index_fallback_rate,
        queries: snap.queries,
        fallbacks: snap.fallbacks,
      })
    )
  }
  return {
    queries: snap.queries,
    fallbacks: snap.fallbacks,
    rate: snap.index_fallback_rate,
    alarm: snap.fallback_alarm,
  }
}
