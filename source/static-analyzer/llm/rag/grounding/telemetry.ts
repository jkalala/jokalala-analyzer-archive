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
  stripped_hallucinated_cves: number
  retrieval_latency_ms: number
  patch_rescan_status: Record<string, number>
  events: RagTelemetryEvent[]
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
  return {
    queries,
    fallbacks,
    index_fallback_rate: queries === 0 ? 0 : fallbacks / queries,
    stripped_hallucinated_cves: stripped,
    retrieval_latency_ms: lastLatency,
    patch_rescan_status: Object.fromEntries(rescanCounts),
    events: events.slice(),
  }
}
