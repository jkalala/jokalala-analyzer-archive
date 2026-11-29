/**
 * Pinecone Vector Database Service for CVE RAG
 *
 * Provides Pinecone integration for CVE vulnerability similarity search.
 * Uses Pinecone's integrated embedding model (llama-text-embed-v2) for
 * optimal code vulnerability matching.
 *
 * Implements Requirements:
 * - 14.1: CVE retrieval-augmented generation
 * - 14.4: Vector database for similarity search
 */

import { Index, Pinecone, RecordMetadata } from '@pinecone-database/pinecone'
import { isNextProductionBuildPhase } from '../../../../config/environment-detector'
import {
  CVERecord,
  CVERetrieverConfig,
  VectorQuery,
  VectorResult,
} from '../types'
import { IVectorDatabase } from './vector-db'

// =============================================================================
// Types and Interfaces
// =============================================================================

/**
 * Pinecone-specific CVE metadata stored with each vector
 */
export interface PineconeCVEMetadata extends RecordMetadata {
  cveId: string
  description: string
  cweId: string
  severity: string
  vulnerableCode: string
  language: string
  framework?: string
  cvssScore?: number
  epssScore?: number
  cisaKev?: boolean
  hasKnownExploit?: boolean
  publishedDate?: string
  affectedPackage?: string
  affectedVersions?: string
  fixedVersion?: string
  chunk_text: string // Required for integrated embedding model
}

/**
 * Pinecone service configuration
 */
export interface PineconeServiceConfig {
  apiKey: string
  indexName: string
  cloud?: 'aws' | 'gcp' | 'azure'
  region?: string
  namespace?: string
  dimension?: number
  useIntegratedEmbedding?: boolean
  embeddingModel?: string
  embeddingFieldMap?: { text: string }
}

// =============================================================================
// Pinecone CVE Database Client
// =============================================================================

/**
 * Pinecone Vector Database Client for CVE Similarity Search
 *
 * Features:
 * - Integrated embedding model (llama-text-embed-v2) for code understanding
 * - Optimized for CVE vulnerability matching
 * - Supports metadata filtering by CWE, language, framework
 * - Automatic index creation with optimal settings
 */
export class PineconeClient implements IVectorDatabase {
  private pc: Pinecone | null = null
  private index: Index<PineconeCVEMetadata> | null = null
  private config: PineconeServiceConfig
  private connected: boolean = false
  private namespace: string

  constructor(config: Partial<PineconeServiceConfig> = {}) {
    this.config = {
      apiKey: config.apiKey || process.env.PINECONE_API_KEY || '',
      indexName:
        config.indexName ||
        process.env.PINECONE_INDEX_NAME ||
        'cve-vulnerability-embeddings',
      cloud: config.cloud || 'aws',
      region: config.region || 'us-east-1',
      namespace: config.namespace || 'cve-vulnerabilities',
      dimension: config.dimension || 1024,
      useIntegratedEmbedding: config.useIntegratedEmbedding ?? true,
      embeddingModel: config.embeddingModel || 'llama-text-embed-v2',
      embeddingFieldMap: config.embeddingFieldMap || { text: 'chunk_text' },
    }
    this.namespace = this.config.namespace || 'cve-vulnerabilities'
  }

  /**
   * Initialize Pinecone connection and ensure index exists
   */
  async connect(): Promise<void> {
    // Skip only during `next build`. Vercel runtime also sets VERCEL/BUILD_ID,
    // which used to look like build time and left CVE RAG disconnected.
    if (isNextProductionBuildPhase()) {
      console.warn('[Pinecone] Skipping connection during next build')
      return
    }

    if (!this.config.apiKey) {
      console.warn('[Pinecone] No API key provided, skipping connection')
      return
    }

    try {
      // Initialize Pinecone client
      this.pc = new Pinecone({
        apiKey: this.config.apiKey,
      })

      // Check if index exists, create if not
      await this.ensureIndex()

      // Get index reference
      this.index = this.pc.index<PineconeCVEMetadata>(this.config.indexName)
      this.connected = true

      console.log(`[Pinecone] Connected to index: ${this.config.indexName}`)
    } catch (error) {
      console.error('[Pinecone] Connection failed:', error)
      throw error
    }
  }

  /**
   * Ensure the CVE index exists with optimal configuration
   */
  private async ensureIndex(): Promise<void> {
    if (!this.pc) return

    try {
      const indexes = await this.pc.listIndexes()
      const indexExists = indexes.indexes?.some(
        idx => idx.name === this.config.indexName
      )

      if (!indexExists) {
        console.log(`[Pinecone] Creating index: ${this.config.indexName}`)

        if (this.config.useIntegratedEmbedding) {
          // Create index with integrated embedding model
          await this.pc.createIndexForModel({
            name: this.config.indexName,
            cloud: this.config.cloud!,
            region: this.config.region!,
            embed: {
              model: this.config.embeddingModel!,
              fieldMap: this.config.embeddingFieldMap!,
            },
            waitUntilReady: true,
          })
        } else {
          // Create standard index with manual embeddings
          await this.pc.createIndex({
            name: this.config.indexName,
            dimension: this.config.dimension!,
            metric: 'cosine',
            spec: {
              serverless: {
                cloud: this.config.cloud!,
                region: this.config.region!,
              },
            },
            waitUntilReady: true,
          })
        }

        console.log(`[Pinecone] Index created: ${this.config.indexName}`)
      }
    } catch (error) {
      console.error('[Pinecone] Failed to ensure index:', error)
      throw error
    }
  }

  /**
   * Insert a single CVE record
   */
  async insert(record: CVERecord): Promise<void> {
    if (!this.isConnected() || !this.index) {
      throw new Error('Pinecone not connected')
    }

    const metadata = this.recordToMetadata(record)

    if (this.config.useIntegratedEmbedding) {
      // Use integrated embedding - Pinecone will generate embeddings from chunk_text
      await this.index.namespace(this.namespace).upsertRecords([
        {
          _id: record.id,
          ...metadata,
        },
      ])
    } else {
      // Use provided embedding vector
      await this.index.namespace(this.namespace).upsert([
        {
          id: record.id,
          values: record.vector,
          metadata,
        },
      ])
    }
  }

  /**
   * Batch insert multiple CVE records
   */
  async batchInsert(records: CVERecord[]): Promise<void> {
    if (!this.isConnected() || !this.index) {
      throw new Error('Pinecone not connected')
    }

    // Pinecone limits batch size to 96 for integrated embeddings
    const batchSize = this.config.useIntegratedEmbedding ? 96 : 100
    for (let i = 0; i < records.length; i += batchSize) {
      const batch = records.slice(i, i + batchSize)

      if (this.config.useIntegratedEmbedding) {
        // Use integrated embedding
        const upsertRecords = batch.map(record => ({
          _id: record.id,
          ...this.recordToMetadata(record),
        }))
        await this.index.namespace(this.namespace).upsertRecords(upsertRecords)
      } else {
        // Use provided embedding vectors
        const vectors = batch.map(record => ({
          id: record.id,
          values: record.vector,
          metadata: this.recordToMetadata(record),
        }))
        await this.index.namespace(this.namespace).upsert(vectors)
      }

      console.log(
        `[Pinecone] Inserted batch ${Math.floor(i / batchSize) + 1}/${Math.ceil(records.length / batchSize)}`
      )
    }
  }

  /**
   * Query for similar CVE records
   */
  async query(query: VectorQuery): Promise<VectorResult[]> {
    if (!this.isConnected() || !this.index) {
      throw new Error('Pinecone not connected')
    }

    // Build filter object
    const filter: Record<string, any> = {}
    if (query.filter?.cweId) filter.cweId = { $eq: query.filter.cweId }
    if (query.filter?.language) filter.language = { $eq: query.filter.language }
    if (query.filter?.framework)
      filter.framework = { $eq: query.filter.framework }

    try {
      const results = await this.index.namespace(this.namespace).query({
        vector: query.vector,
        topK: query.topK,
        filter: Object.keys(filter).length > 0 ? filter : undefined,
        includeMetadata: true,
      })

      return (results.matches || []).map(match => ({
        metadata: this.metadataToRecord(
          match.id,
          match.metadata as PineconeCVEMetadata
        ),
        score: match.score || 0,
        distance: 1 - (match.score || 0),
      }))
    } catch (error) {
      console.error('[Pinecone] Query failed:', error)
      return []
    }
  }

  /**
   * Search by text using integrated embedding model
   */
  async searchByText(
    text: string,
    topK: number = 5,
    filter?: VectorQuery['filter']
  ): Promise<VectorResult[]> {
    if (!this.isConnected() || !this.index) {
      throw new Error('Pinecone not connected')
    }

    if (!this.config.useIntegratedEmbedding) {
      throw new Error('Text search requires integrated embedding model')
    }

    // Build filter object
    const filterObj: Record<string, any> = {}
    if (filter?.cweId) filterObj.cweId = { $eq: filter.cweId }
    if (filter?.language) filterObj.language = { $eq: filter.language }
    if (filter?.framework) filterObj.framework = { $eq: filter.framework }

    try {
      const results = await this.index.namespace(this.namespace).searchRecords({
        query: {
          topK,
          inputs: { text },
          filter: Object.keys(filterObj).length > 0 ? filterObj : undefined,
        },
      })

      return (results.result?.hits || []).map((hit: any) => ({
        metadata: this.metadataToRecord(
          hit._id,
          hit.fields as PineconeCVEMetadata
        ),
        score: hit._score || 0,
        distance: 1 - (hit._score || 0),
      }))
    } catch (error) {
      console.error('[Pinecone] Text search failed:', error)
      return []
    }
  }

  /**
   * Delete a CVE record by ID
   */
  async delete(id: string): Promise<void> {
    if (!this.isConnected() || !this.index) {
      throw new Error('Pinecone not connected')
    }

    await this.index.namespace(this.namespace).deleteOne(id)
  }

  /**
   * Get total count of records in the index
   */
  async count(): Promise<number> {
    if (!this.isConnected() || !this.index) {
      return 0
    }

    try {
      const stats = await this.index.describeIndexStats()
      return stats.namespaces?.[this.namespace]?.recordCount || 0
    } catch {
      return 0
    }
  }

  /**
   * Check if connected to Pinecone
   */
  isConnected(): boolean {
    return this.connected && this.index !== null
  }

  /**
   * Check if text-based search is supported
   * Returns true when using integrated embedding model
   */
  supportsTextSearch(): boolean {
    return this.config.useIntegratedEmbedding === true
  }

  /**
   * Disconnect from Pinecone
   */
  async disconnect(): Promise<void> {
    this.connected = false
    this.index = null
    this.pc = null
  }

  /**
   * Convert CVERecord to Pinecone metadata format
   */
  private recordToMetadata(record: CVERecord): PineconeCVEMetadata {
    return {
      cveId: record.id,
      description: record.description,
      cweId: record.cweId,
      severity: record.severity,
      vulnerableCode: record.vulnerableCode,
      language: record.language,
      framework: record.framework,
      cvssScore: record.cvssScore,
      epssScore: record.epssScore,
      cisaKev: record.cisaKev,
      hasKnownExploit: record.hasKnownExploit,
      publishedDate: record.publishedDate?.toISOString(),
      affectedPackage: record.affectedPackage,
      affectedVersions: record.affectedVersions,
      fixedVersion: record.fixedVersion,
      // chunk_text is used by the integrated embedding model
      chunk_text: `${record.id}: ${record.description}\n\nVulnerable code:\n${record.vulnerableCode}`,
    }
  }

  /**
   * Convert Pinecone metadata back to CVERecord
   */
  private metadataToRecord(
    id: string,
    metadata: PineconeCVEMetadata
  ): CVERecord {
    return {
      id: metadata.cveId || id,
      description: metadata.description || '',
      cweId: metadata.cweId || '',
      severity: metadata.severity || 'medium',
      vulnerableCode: metadata.vulnerableCode || '',
      language: metadata.language || 'unknown',
      framework: metadata.framework,
      cvssScore: metadata.cvssScore,
      epssScore: metadata.epssScore,
      cisaKev: metadata.cisaKev,
      hasKnownExploit: metadata.hasKnownExploit,
      publishedDate: metadata.publishedDate
        ? new Date(metadata.publishedDate)
        : undefined,
      affectedPackage: metadata.affectedPackage,
      affectedVersions: metadata.affectedVersions,
      fixedVersion: metadata.fixedVersion,
      vector: [], // Vectors are not returned in query results
    }
  }

  /**
   * Get index statistics
   */
  async getStats(): Promise<{
    totalRecords: number
    namespaces: Record<string, number>
    dimension: number
  }> {
    if (!this.isConnected() || !this.index) {
      return { totalRecords: 0, namespaces: {}, dimension: 0 }
    }

    try {
      const stats = await this.index.describeIndexStats()
      const namespaces: Record<string, number> = {}

      for (const [ns, data] of Object.entries(stats.namespaces || {})) {
        namespaces[ns] = data.recordCount || 0
      }

      return {
        totalRecords: stats.totalRecordCount || 0,
        namespaces,
        dimension: stats.dimension || this.config.dimension || 1024,
      }
    } catch (error) {
      console.error('[Pinecone] Failed to get stats:', error)
      return { totalRecords: 0, namespaces: {}, dimension: 0 }
    }
  }

  /**
   * Delete all records in a namespace
   */
  async deleteNamespace(namespace?: string): Promise<void> {
    if (!this.isConnected() || !this.index) {
      throw new Error('Pinecone not connected')
    }

    const ns = namespace || this.namespace
    await this.index.namespace(ns).deleteAll()
    console.log(`[Pinecone] Deleted all records in namespace: ${ns}`)
  }
}

// =============================================================================
// Factory and Utilities
// =============================================================================

/**
 * Create a Pinecone client from CVERetrieverConfig
 */
export function createPineconeClient(
  config?: CVERetrieverConfig
): PineconeClient {
  return new PineconeClient({
    apiKey: config?.vectorDBApiKey || process.env.PINECONE_API_KEY,
    indexName:
      process.env.PINECONE_INDEX_NAME || 'cve-vulnerability-embeddings',
  })
}

/**
 * Singleton instance for shared Pinecone connection
 */
let pineconeInstance: PineconeClient | null = null

/**
 * Get or create shared Pinecone client instance
 */
export function getPineconeClient(): PineconeClient {
  if (!pineconeInstance) {
    pineconeInstance = new PineconeClient()
  }
  return pineconeInstance
}

/**
 * Reset the singleton instance (for testing)
 */
export function resetPineconeClient(): void {
  if (pineconeInstance) {
    pineconeInstance.disconnect()
    pineconeInstance = null
  }
}

/**
 * Check if Pinecone is configured
 */
export function isPineconeConfigured(): boolean {
  return !!process.env.PINECONE_API_KEY
}

/**
 * Create Pinecone client with fallback to in-memory database
 *
 * This provides graceful degradation when Pinecone is unavailable:
 * - If Pinecone API key is not configured, returns null
 * - If connection fails, logs error and returns null
 * - Caller should fall back to InMemoryVectorDB when null is returned
 */
export async function createPineconeClientWithFallback(): Promise<PineconeClient | null> {
  if (!isPineconeConfigured()) {
    console.log('[Pinecone] Not configured, will use fallback database')
    return null
  }

  try {
    const client = new PineconeClient()
    await client.connect()

    if (client.isConnected()) {
      return client
    }

    console.warn('[Pinecone] Connection failed, will use fallback database')
    return null
  } catch (error) {
    console.error('[Pinecone] Failed to create client:', error)
    return null
  }
}
