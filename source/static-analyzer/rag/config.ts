/**
 * FP / sanitizer RAG config (fail-open Stage-2 enrichment).
 */

import type { FpRagConfig } from './types'

/**
 * Resolve FP RAG config. Default: on with in-memory corpus.
 * Set FP_RAG_ENABLED=false or CODE_ANALYZER_FP_RAG=false to disable.
 */
export function resolveFpRagConfig(): FpRagConfig {
  const env = (
    process.env.FP_RAG_ENABLED ||
    process.env.CODE_ANALYZER_FP_RAG ||
    'true'
  )
    .trim()
    .toLowerCase()
  const enabled = !(env === '0' || env === 'false' || env === 'off')

  const vectorDbUrl = (
    process.env.VECTOR_DB_URL ||
    process.env.FP_RAG_VECTOR_DB_URL ||
    ''
  ).trim()

  const timeoutMs = Number.parseInt(
    process.env.FP_RAG_TIMEOUT_MS || process.env.RAG_TIMEOUT_MS || '300',
    10
  )
  const topK = Number.parseInt(process.env.FP_RAG_TOP_K || '3', 10)

  return {
    enabled,
    vectorDbUrl,
    timeoutMs:
      Number.isFinite(timeoutMs) && timeoutMs > 0
        ? Math.min(timeoutMs, 2000)
        : 300,
    topK: Number.isFinite(topK) && topK > 0 ? Math.min(topK, 10) : 3,
  }
}
