/**
 * FP / sanitizer RAG types (additive Stage-2 enrichment).
 * Separate from CVE Pinecone RAG under llm/rag/.
 */

export interface RAGContext {
  fpPatterns: string[]
  knownSanitizers: string[]
  isAvailable: boolean
  provider: 'in-memory' | 'http' | 'offline'
}

export interface FpRagConfig {
  enabled: boolean
  /** Qdrant / HTTP vector endpoint (optional). */
  vectorDbUrl: string
  timeoutMs: number
  topK: number
}

export interface FpCorpusRecord {
  id: string
  cweId: string
  language?: string
  framework?: string
  kind: 'fp_suppression' | 'sanitizer'
  /** Human-readable reason / sanitizer type for the LLM prompt. */
  text: string
  /** Keywords / snippets used for lexical match. */
  fingerprints: string[]
}
