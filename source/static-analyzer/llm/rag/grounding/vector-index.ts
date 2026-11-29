/**
 * One query surface for Pinecone, Chroma, Qdrant, and the bundled in-memory index.
 *
 * Shadow mode is the default: a timed-out or failed query logs a warning and
 * returns []. The Stage-1 CI exit code is never replaced by a retrieval error.
 */

import { emitRagTelemetry } from './telemetry'

export const DEFAULT_VECTOR_QUERY_TIMEOUT_MS = 500

export type VectorProvider = 'pinecone' | 'chromadb' | 'qdrant' | 'in-memory'

export interface VectorFilter {
  cweId?: string
  language?: string
  framework?: string
  kind?: string
}

export interface VectorHit {
  id: string
  score: number
  payload?: Record<string, unknown>
  cisaKev?: boolean
  epssScore?: number
}

export interface VectorIndex {
  readonly provider: VectorProvider
  query(
    embedding: number[],
    filters: VectorFilter,
    topK: number
  ): Promise<VectorHit[]>
}

export interface ExploitRanked {
  score: number
  cisaKev?: boolean
  epssScore?: number
}

/**
 * Place actively exploited neighbors above a similar but unexploited match.
 * KEV adds a fixed boost; EPSS adds a bounded boost. Similarity remains the base.
 */
export function rerankByExploit<T extends ExploitRanked>(hits: T[]): T[] {
  const adjusted = (hit: T): number =>
    hit.score +
    (hit.cisaKev ? 0.25 : 0) +
    Math.min(1, Math.max(0, hit.epssScore ?? 0)) * 0.15
  return [...hits].sort((a, b) => adjusted(b) - adjusted(a))
}

export function vectorQueryTimeoutMs(): number {
  const raw = Number.parseInt(process.env.RAG_QUERY_TIMEOUT_MS || '', 10)
  if (Number.isFinite(raw) && raw > 0) return Math.min(raw, 2000)
  return DEFAULT_VECTOR_QUERY_TIMEOUT_MS
}

/** Retrieval must not fail a pull-request gate. */
export function retrievalBlocksCi(): boolean {
  return false
}

function withTimeout<T>(work: Promise<T>, timeoutMs: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`vector query timeout after ${timeoutMs}ms`))
    }, timeoutMs)
    if (typeof (timer as { unref?: () => void }).unref === 'function') {
      ;(timer as { unref: () => void }).unref()
    }
    work.then(
      value => {
        clearTimeout(timer)
        resolve(value)
      },
      error => {
        clearTimeout(timer)
        reject(error)
      }
    )
  })
}

export async function runFailOpen<T>(
  work: () => Promise<T>,
  timeoutMs: number = vectorQueryTimeoutMs()
): Promise<{ ok: true; value: T } | { ok: false }> {
  const started = Date.now()
  try {
    const value = await withTimeout(Promise.resolve().then(work), timeoutMs)
    emitRagTelemetry({
      retrieval_latency_ms: Date.now() - started,
      index_fallback: false,
    })
    return { ok: true, value }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    emitRagTelemetry({
      retrieval_latency_ms: Date.now() - started,
      index_fallback: true,
      level: 'warn',
      message,
    })
    return { ok: false }
  }
}

export class FailOpenVectorIndex implements VectorIndex {
  readonly provider: VectorProvider

  constructor(
    private readonly inner: VectorIndex,
    private readonly timeoutMs: number = vectorQueryTimeoutMs()
  ) {
    this.provider = inner.provider
  }

  async query(
    embedding: number[],
    filters: VectorFilter,
    topK: number
  ): Promise<VectorHit[]> {
    const result = await runFailOpen(
      () => this.inner.query(embedding, filters, topK),
      this.timeoutMs
    )
    if (!result.ok) return []
    return Array.isArray(result.value) ? result.value : []
  }
}

export function cosineSimilarity(a: number[], b: number[]): number {
  const n = Math.min(a.length, b.length)
  if (n === 0) return 0
  let dot = 0
  let na = 0
  let nb = 0
  for (let i = 0; i < n; i++) {
    dot += a[i]! * b[i]!
    na += a[i]! * a[i]!
    nb += b[i]! * b[i]!
  }
  if (na === 0 || nb === 0) return 0
  return dot / (Math.sqrt(na) * Math.sqrt(nb))
}

export interface MemoryRecord {
  id: string
  vector: number[]
  cweId?: string
  language?: string
  framework?: string
  kind?: string
  cisaKev?: boolean
  epssScore?: number
  payload?: Record<string, unknown>
}

export class InMemoryVectorIndex implements VectorIndex {
  readonly provider = 'in-memory' as const

  constructor(private readonly records: MemoryRecord[] = []) {}

  async query(
    embedding: number[],
    filters: VectorFilter,
    topK: number
  ): Promise<VectorHit[]> {
    const hits = this.records
      .filter(record => {
        if (filters.cweId && record.cweId !== filters.cweId) return false
        if (filters.language && record.language !== filters.language)
          return false
        if (filters.framework && record.framework !== filters.framework) {
          return false
        }
        if (filters.kind && record.kind !== filters.kind) return false
        return true
      })
      .map(record => ({
        id: record.id,
        score: cosineSimilarity(embedding, record.vector),
        payload: record.payload,
        cisaKev: record.cisaKev,
        epssScore: record.epssScore,
      }))
      .sort((a, b) => b.score - a.score)
      .slice(0, Math.max(0, topK))
    return rerankByExploit(hits)
  }
}

/**
 * HTTP adapter for Pinecone, Chroma, or Qdrant.
 * A non-2xx response throws so the fail-open wrapper can return [].
 */
export function httpVectorIndex(
  provider: Exclude<VectorProvider, 'in-memory'>,
  endpoint: string,
  fetchImpl: typeof fetch = fetch
): VectorIndex {
  return {
    provider,
    async query(embedding, filters, topK) {
      const response = await fetchImpl(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ embedding, filters, topK }),
      })
      if (!response.ok) {
        throw new Error(`${provider} HTTP ${response.status}`)
      }
      const data = (await response.json()) as {
        hits?: VectorHit[]
        matches?: VectorHit[]
      }
      return data.hits || data.matches || []
    },
  }
}

export function createVectorIndex(
  provider: VectorProvider,
  options?: { endpoint?: string; records?: MemoryRecord[] }
): VectorIndex {
  if (provider === 'in-memory') {
    return new InMemoryVectorIndex(options?.records || [])
  }
  if (!options?.endpoint) {
    return {
      provider,
      async query() {
        throw new Error(`${provider} endpoint missing`)
      },
    }
  }
  return httpVectorIndex(provider, options.endpoint)
}

/**
 * Run Stage-1, then retrieval. Index errors leave the Stage-1 exit code in place.
 */
export async function scanWithRetrieval(options: {
  stage1ExitCode: number
  index: VectorIndex
  embedding: number[]
  filters?: VectorFilter
  topK?: number
  timeoutMs?: number
}): Promise<{ exitCode: number; hits: VectorHit[]; shadowMode: boolean }> {
  try {
    const guarded = new FailOpenVectorIndex(options.index, options.timeoutMs)
    const hits = await guarded.query(
      options.embedding,
      options.filters ?? {},
      options.topK ?? 5
    )
    return {
      exitCode: options.stage1ExitCode,
      hits,
      shadowMode: !retrievalBlocksCi(),
    }
  } catch {
    return {
      exitCode: options.stage1ExitCode,
      hits: [],
      shadowMode: true,
    }
  }
}
