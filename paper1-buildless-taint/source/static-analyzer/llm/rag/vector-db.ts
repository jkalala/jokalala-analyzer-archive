/**
 * Vector Database Interface for CVE RAG
 *
 * Provides a unified interface for vector similarity search operations.
 * Supports multiple backends: ChromaDB, Pinecone, Qdrant.
 *
 * Implements Requirements:
 * - 14.1: CVE retrieval-augmented generation
 * - 14.4: Vector database for similarity search
 */

import {
  CVERecord,
  CVERetrieverConfig,
  VectorQuery,
  VectorResult,
} from '../types'

/**
 * Vector Database Interface
 */
export interface IVectorDatabase {
  /** Initialize connection to the database */
  connect(): Promise<void>

  /** Insert a CVE record with its embedding */
  insert(record: CVERecord): Promise<void>

  /** Batch insert multiple CVE records */
  batchInsert(records: CVERecord[]): Promise<void>

  /** Query for similar vectors */
  query(query: VectorQuery): Promise<VectorResult[]>

  /** Search by text using integrated embedding model (optional) */
  searchByText?(
    text: string,
    topK?: number,
    filter?: VectorQuery['filter']
  ): Promise<VectorResult[]>

  /** Check if text-based search is supported */
  supportsTextSearch?(): boolean

  /** Delete a CVE record by ID */
  delete(id: string): Promise<void>

  /** Get total count of records */
  count(): Promise<number>

  /** Check if database is connected */
  isConnected(): boolean

  /** Close connection */
  disconnect(): Promise<void>
}

/**
 * In-Memory Vector Database (Development/Testing)
 *
 * Simple in-memory implementation for development and testing.
 * For production, use ChromaDB, Pinecone, or Qdrant.
 */
export class InMemoryVectorDB implements IVectorDatabase {
  private records: Map<string, CVERecord> = new Map()
  private connected: boolean = false

  async connect(): Promise<void> {
    this.connected = true
    console.log('In-memory vector database connected')
  }

  async insert(record: CVERecord): Promise<void> {
    if (!this.connected) throw new Error('Database not connected')
    this.records.set(record.id, record)
  }

  async batchInsert(records: CVERecord[]): Promise<void> {
    if (!this.connected) throw new Error('Database not connected')
    for (const record of records) {
      this.records.set(record.id, record)
    }
  }

  async query(query: VectorQuery): Promise<VectorResult[]> {
    if (!this.connected) throw new Error('Database not connected')

    const results: VectorResult[] = []

    for (const record of Array.from(this.records.values())) {
      // Apply filters
      if (query.filter) {
        if (query.filter.cweId && record.cweId !== query.filter.cweId) continue
        if (query.filter.language && record.language !== query.filter.language)
          continue
        if (
          query.filter.framework &&
          record.framework !== query.filter.framework
        )
          continue
      }

      // Calculate cosine similarity
      const similarity = this.cosineSimilarity(query.vector, record.vector)

      results.push({
        metadata: record,
        score: similarity,
        distance: 1 - similarity,
      })
    }

    // Sort by similarity and take top K
    return results.sort((a, b) => b.score - a.score).slice(0, query.topK)
  }

  async delete(id: string): Promise<void> {
    if (!this.connected) throw new Error('Database not connected')
    this.records.delete(id)
  }

  async count(): Promise<number> {
    return this.records.size
  }

  isConnected(): boolean {
    return this.connected
  }

  async disconnect(): Promise<void> {
    this.connected = false
    this.records.clear()
  }

  /**
   * Calculates cosine similarity between two vectors
   */
  private cosineSimilarity(a: number[], b: number[]): number {
    if (a.length !== b.length) return 0

    let dotProduct = 0
    let normA = 0
    let normB = 0

    for (let i = 0; i < a.length; i++) {
      dotProduct += a[i] * b[i]
      normA += a[i] * a[i]
      normB += b[i] * b[i]
    }

    const denominator = Math.sqrt(normA) * Math.sqrt(normB)
    return denominator === 0 ? 0 : dotProduct / denominator
  }
}

/**
 * ChromaDB Vector Database Client
 *
 * Production-ready vector database for CVE similarity search.
 * Requires ChromaDB server running locally or remotely.
 */
export class ChromaDBClient implements IVectorDatabase {
  private config: CVERetrieverConfig
  private connected: boolean = false
  private collectionName: string = 'cve_vulnerabilities'

  constructor(config: CVERetrieverConfig) {
    this.config = config
  }

  async connect(): Promise<void> {
    try {
      // Verify ChromaDB server is available
      const response = await fetch(
        `${this.config.vectorDBEndpoint}/api/v1/heartbeat`,
        {
          method: 'GET',
          signal: AbortSignal.timeout(5000),
        }
      )

      if (!response.ok) {
        throw new Error(`ChromaDB server error: ${response.statusText}`)
      }

      // Create or get collection
      await this.ensureCollection()

      this.connected = true
      console.log('ChromaDB connected successfully')
    } catch (error) {
      console.error('Failed to connect to ChromaDB:', error)
      throw error
    }
  }

  private async ensureCollection(): Promise<void> {
    try {
      // Try to get existing collection
      const response = await fetch(
        `${this.config.vectorDBEndpoint}/api/v1/collections/${this.collectionName}`,
        { method: 'GET' }
      )

      if (response.status === 404) {
        // Create collection if not exists
        await fetch(`${this.config.vectorDBEndpoint}/api/v1/collections`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: this.collectionName,
            metadata: { description: 'CVE vulnerability embeddings for RAG' },
          }),
        })
      }
    } catch (error) {
      console.warn('Error ensuring collection:', error)
    }
  }

  async insert(record: CVERecord): Promise<void> {
    if (!this.connected) throw new Error('Database not connected')

    await fetch(
      `${this.config.vectorDBEndpoint}/api/v1/collections/${this.collectionName}/add`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ids: [record.id],
          embeddings: [record.vector],
          metadatas: [
            {
              description: record.description,
              cweId: record.cweId,
              severity: record.severity,
              vulnerableCode: record.vulnerableCode,
              language: record.language,
              framework: record.framework || '',
              cvssScore: record.cvssScore || 0,
            },
          ],
          documents: [record.vulnerableCode],
        }),
      }
    )
  }

  async batchInsert(records: CVERecord[]): Promise<void> {
    if (!this.connected) throw new Error('Database not connected')

    const chunkSize = 100
    for (let i = 0; i < records.length; i += chunkSize) {
      const chunk = records.slice(i, i + chunkSize)

      await fetch(
        `${this.config.vectorDBEndpoint}/api/v1/collections/${this.collectionName}/add`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ids: chunk.map(r => r.id),
            embeddings: chunk.map(r => r.vector),
            metadatas: chunk.map(r => ({
              description: r.description,
              cweId: r.cweId,
              severity: r.severity,
              vulnerableCode: r.vulnerableCode,
              language: r.language,
              framework: r.framework || '',
              cvssScore: r.cvssScore || 0,
            })),
            documents: chunk.map(r => r.vulnerableCode),
          }),
        }
      )
    }
  }

  async query(query: VectorQuery): Promise<VectorResult[]> {
    if (!this.connected) throw new Error('Database not connected')

    // Build where clause for filters
    const where: Record<string, any> = {}
    if (query.filter?.cweId) where.cweId = query.filter.cweId
    if (query.filter?.language) where.language = query.filter.language
    if (query.filter?.framework) where.framework = query.filter.framework

    const response = await fetch(
      `${this.config.vectorDBEndpoint}/api/v1/collections/${this.collectionName}/query`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          query_embeddings: [query.vector],
          n_results: query.topK,
          where: Object.keys(where).length > 0 ? where : undefined,
          include: ['metadatas', 'distances', 'documents'],
        }),
      }
    )

    const data = await response.json()

    if (!data.ids || !data.ids[0]) return []

    // Convert ChromaDB response to VectorResult
    return data.ids[0].map((id: string, idx: number) => ({
      metadata: {
        id,
        description: data.metadatas[0][idx].description,
        cweId: data.metadatas[0][idx].cweId,
        severity: data.metadatas[0][idx].severity,
        vulnerableCode: data.documents[0][idx],
        language: data.metadatas[0][idx].language,
        framework: data.metadatas[0][idx].framework || undefined,
        cvssScore: data.metadatas[0][idx].cvssScore,
        vector: [], // Not returned in queries
      } as CVERecord,
      score: 1 - data.distances[0][idx], // Convert distance to similarity
      distance: data.distances[0][idx],
    }))
  }

  async delete(id: string): Promise<void> {
    if (!this.connected) throw new Error('Database not connected')

    await fetch(
      `${this.config.vectorDBEndpoint}/api/v1/collections/${this.collectionName}/delete`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ids: [id] }),
      }
    )
  }

  async count(): Promise<number> {
    if (!this.connected) return 0

    const response = await fetch(
      `${this.config.vectorDBEndpoint}/api/v1/collections/${this.collectionName}/count`,
      { method: 'GET' }
    )

    const data = await response.json()
    return data.count || 0
  }

  isConnected(): boolean {
    return this.connected
  }

  async disconnect(): Promise<void> {
    this.connected = false
  }
}

/**
 * Qdrant REST adapter. Query errors propagate so the fail-open wrapper
 * can return an empty hit list without failing the scan.
 */
export class QdrantVectorDB implements IVectorDatabase {
  private connected = false
  private readonly collection: string

  constructor(private readonly config: CVERetrieverConfig) {
    this.collection = process.env.QDRANT_COLLECTION || 'cve_vulnerabilities'
  }

  async connect(): Promise<void> {
    if (!this.config.vectorDBEndpoint) {
      throw new Error('Qdrant endpoint missing')
    }
    this.connected = true
  }

  async insert(_record: CVERecord): Promise<void> {
    if (!this.connected) throw new Error('Qdrant not connected')
  }

  async batchInsert(_records: CVERecord[]): Promise<void> {
    if (!this.connected) throw new Error('Qdrant not connected')
  }

  async query(query: VectorQuery): Promise<VectorResult[]> {
    if (!this.connected || !this.config.vectorDBEndpoint) {
      throw new Error('Qdrant query failed: not connected')
    }
    const endpoint = this.config.vectorDBEndpoint.replace(/\/$/, '')
    const response = await fetch(
      `${endpoint}/collections/${this.collection}/points/search`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(this.config.vectorDBApiKey
            ? { 'api-key': this.config.vectorDBApiKey }
            : {}),
        },
        body: JSON.stringify({
          vector: query.vector,
          limit: query.topK,
          with_payload: true,
          filter: query.filter?.cweId
            ? {
                must: [{ key: 'cwe_id', match: { value: query.filter.cweId } }],
              }
            : undefined,
        }),
      }
    )
    if (!response.ok) {
      throw new Error(`Qdrant HTTP ${response.status}`)
    }
    const data = (await response.json()) as {
      result?: Array<{
        score?: number
        payload?: CVERecord
      }>
    }
    return (data.result || [])
      .filter(row => row.payload)
      .map(row => ({
        metadata: row.payload as CVERecord,
        score: row.score || 0,
        distance: 1 - (row.score || 0),
      }))
  }

  async delete(_id: string): Promise<void> {
    if (!this.connected) throw new Error('Qdrant not connected')
  }

  async count(): Promise<number> {
    return 0
  }

  isConnected(): boolean {
    return this.connected
  }

  async disconnect(): Promise<void> {
    this.connected = false
  }
}

/**
 * Vector Database Factory
 *
 * Creates appropriate vector database client based on configuration
 */
export function createVectorDatabase(
  config: CVERetrieverConfig
): IVectorDatabase {
  switch (config.vectorDBProvider) {
    case 'chromadb':
      return new ChromaDBClient(config)
    case 'pinecone': {
      // Lazy require avoids a static cycle with pinecone-service → IVectorDatabase.
      const mod = require('./pinecone-service') as {
        PineconeClient?: new (config: {
          apiKey?: string
          indexName?: string
        }) => IVectorDatabase
        default?: {
          PineconeClient?: new (config: {
            apiKey?: string
            indexName?: string
          }) => IVectorDatabase
        }
      }
      const Client = mod.PineconeClient ?? mod.default?.PineconeClient
      if (!Client) {
        throw new Error('PineconeClient export missing from pinecone-service')
      }
      return new Client({
        apiKey: config.vectorDBApiKey || process.env.PINECONE_API_KEY,
        indexName:
          process.env.PINECONE_INDEX_NAME || 'cve-vulnerability-embeddings',
      })
    }
    case 'qdrant':
      return new QdrantVectorDB(config)
    default:
      return new InMemoryVectorDB()
  }
}
