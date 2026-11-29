/**
 * FP / sanitizer RAG retriever — additive Stage-2 enrichment.
 *
 * Fail-open: HTTP/vector timeout or offline → in-memory corpus or empty
 * context; never vetoes findings. Distinct from CVE Pinecone RAG under llm/rag/.
 */

import { getBundledFpCorpus } from './corpus'
import type { FpCorpusRecord, FpRagConfig, RAGContext } from './types'
import { resolveFpRagConfig } from './config'
import { emitRagTelemetry } from '../llm/rag/grounding/telemetry'

export type { RAGContext, FpRagConfig, FpCorpusRecord } from './types'
export { resolveFpRagConfig } from './config'
export { getBundledFpCorpus } from './corpus'

export interface FindingLike {
  cweId?: string
  cwe?: string
  type?: string
  line?: number
  description?: string
}

export class RAGRetriever {
  private config: FpRagConfig
  private corpus: FpCorpusRecord[]

  constructor(config?: Partial<FpRagConfig>, corpus?: FpCorpusRecord[]) {
    this.config = { ...resolveFpRagConfig(), ...config }
    this.corpus = corpus ?? getBundledFpCorpus()
  }

  /**
   * Retrieve FP suppression reasons + known sanitizers for a finding.
   * Always resolves; never throws to the caller.
   */
  async retrieveContext(
    finding: FindingLike,
    codeSnippet: string
  ): Promise<RAGContext> {
    if (!this.config.enabled) {
      return {
        fpPatterns: [],
        knownSanitizers: [],
        isAvailable: false,
        provider: 'offline',
      }
    }

    const cwe = finding.cweId || finding.cwe || ''

    if (this.config.vectorDbUrl) {
      const remote = await this.searchHttp(cwe, codeSnippet)
      if (
        remote &&
        (remote.fpPatterns.length > 0 || remote.knownSanitizers.length > 0)
      ) {
        return remote
      }
    }

    return this.searchInMemory(cwe, codeSnippet)
  }

  private searchInMemory(cweId: string, codeSnippet: string): RAGContext {
    const snippet = codeSnippet.toLowerCase()
    const scored = this.corpus
      .map(record => {
        let score = 0
        if (cweId && record.cweId === cweId) score += 2
        for (const fp of record.fingerprints) {
          if (snippet.includes(fp.toLowerCase())) score += 3
        }
        return { record, score }
      })
      .filter(x => x.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, this.config.topK)

    const fpPatterns = scored
      .filter(x => x.record.kind === 'fp_suppression')
      .map(x => x.record.text)
    const knownSanitizers = scored
      .filter(x => x.record.kind === 'sanitizer')
      .map(x => `${x.record.text}: ${x.record.fingerprints.join(', ')}`)

    // Always include CWE-matched corpus rows even without fingerprint hit
    if (fpPatterns.length === 0 && cweId) {
      for (const record of this.corpus) {
        if (
          record.kind === 'fp_suppression' &&
          record.cweId === cweId &&
          fpPatterns.length < this.config.topK
        ) {
          fpPatterns.push(record.text)
        }
      }
    }

    return {
      fpPatterns,
      knownSanitizers,
      isAvailable: true,
      provider: 'in-memory',
    }
  }

  /**
   * Optional Qdrant-compatible HTTP search. Fail-open on any error/timeout.
   */
  private async searchHttp(
    cweId: string,
    codeSnippet: string
  ): Promise<RAGContext | null> {
    const base = this.config.vectorDbUrl.replace(/\/$/, '')
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), this.config.timeoutMs)

    try {
      const response = await fetch(
        `${base}/collections/fp_suppression_patterns/points/search`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            // Placeholder zero vector — remote must accept filter-only or
            // clients should replace with real embeddings when available.
            vector: await this.generateEmbedding(codeSnippet),
            filter: cweId
              ? { must: [{ key: 'cwe_id', match: { value: cweId } }] }
              : undefined,
            limit: this.config.topK,
            with_payload: true,
          }),
          signal: controller.signal,
        }
      )

      if (!response.ok) return null

      const data = (await response.json()) as {
        result?: Array<{
          payload?: {
            suppression_reason?: string
            sanitizer_type?: string
          }
        }>
      }
      const rows = data.result || []
      return {
        fpPatterns: rows
          .map(r => r.payload?.suppression_reason)
          .filter((x): x is string => Boolean(x)),
        knownSanitizers: rows
          .map(r => r.payload?.sanitizer_type)
          .filter((x): x is string => Boolean(x)),
        isAvailable: true,
        provider: 'http',
      }
    } catch (error) {
      emitRagTelemetry({
        retrieval_latency_ms: this.config.timeoutMs,
        index_fallback: true,
        level: 'warn',
        message: error instanceof Error ? error.message : 'fp rag query failed',
      })
      return null
    } finally {
      clearTimeout(timer)
    }
  }

  /** Embedding hook — empty until an embedding provider is wired. */
  private async generateEmbedding(_text: string): Promise<number[]> {
    return []
  }
}
