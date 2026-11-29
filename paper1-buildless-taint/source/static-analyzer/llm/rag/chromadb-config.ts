/**
 * ChromaDB Production Configuration
 *
 * Configuration and deployment utilities for production ChromaDB setup.
 * Supports both local and cloud-hosted ChromaDB instances.
 *
 * Implements Requirements:
 * - 14.4: Production vector database deployment
 * - 14.6: Environment-based configuration
 */

import { CVERetrieverConfig } from '../types'

/**
 * ChromaDB Deployment Modes
 */
export type ChromaDBMode = 'local' | 'docker' | 'cloud'

/**
 * ChromaDB Production Configuration
 */
export interface ChromaDBProductionConfig {
  /** Deployment mode */
  mode: ChromaDBMode

  /** Server host */
  host: string

  /** Server port */
  port: number

  /** Collection name for CVE data */
  collectionName: string

  /** Authentication token (for cloud deployments) */
  authToken?: string

  /** SSL/TLS enabled */
  ssl: boolean

  /** Connection timeout (ms) */
  connectionTimeout: number

  /** Max retries for failed connections */
  maxRetries: number

  /** Health check interval (ms) */
  healthCheckInterval: number
}

/**
 * Default production configurations by mode
 */
export const CHROMADB_CONFIGS: Record<ChromaDBMode, ChromaDBProductionConfig> = {
  local: {
    mode: 'local',
    host: 'localhost',
    port: 8000,
    collectionName: 'cve_vulnerabilities',
    ssl: false,
    connectionTimeout: 5000,
    maxRetries: 3,
    healthCheckInterval: 30000,
  },
  docker: {
    mode: 'docker',
    host: 'chromadb',
    port: 8000,
    collectionName: 'cve_vulnerabilities',
    ssl: false,
    connectionTimeout: 10000,
    maxRetries: 5,
    healthCheckInterval: 60000,
  },
  cloud: {
    mode: 'cloud',
    host: process.env.CHROMADB_HOST || 'api.trychroma.com',
    port: 443,
    collectionName: 'cve_vulnerabilities',
    authToken: process.env.CHROMADB_AUTH_TOKEN,
    ssl: true,
    connectionTimeout: 15000,
    maxRetries: 5,
    healthCheckInterval: 120000,
  },
}

/**
 * Gets ChromaDB configuration from environment
 */
export function getChromaDBConfigFromEnv(): ChromaDBProductionConfig {
  const mode = (process.env.CHROMADB_MODE || 'local') as ChromaDBMode

  const baseConfig = CHROMADB_CONFIGS[mode] || CHROMADB_CONFIGS.local

  return {
    ...baseConfig,
    host: process.env.CHROMADB_HOST || baseConfig.host,
    port: parseInt(process.env.CHROMADB_PORT || String(baseConfig.port), 10),
    collectionName: process.env.CHROMADB_COLLECTION || baseConfig.collectionName,
    authToken: process.env.CHROMADB_AUTH_TOKEN || baseConfig.authToken,
    ssl: process.env.CHROMADB_SSL === 'true' || baseConfig.ssl,
  }
}

/**
 * Converts ChromaDB config to CVERetrieverConfig
 */
export function toRetrieverConfig(
  chromaConfig: ChromaDBProductionConfig,
  embeddingConfig?: {
    model: 'voyage-code-2' | 'jina-embeddings-v2' | 'openai'
    apiKey?: string
  }
): CVERetrieverConfig {
  const protocol = chromaConfig.ssl ? 'https' : 'http'
  const endpoint = `${protocol}://${chromaConfig.host}:${chromaConfig.port}`

  return {
    enabled: true,
    vectorDBProvider: 'chromadb',
    vectorDBEndpoint: endpoint,
    vectorDBApiKey: chromaConfig.authToken,
    embeddingModel: embeddingConfig?.model || 'openai',
    embeddingApiKey: embeddingConfig?.apiKey || process.env.OPENAI_API_KEY,
    topK: 5,
    similarityThreshold: 0.7,
  }
}

/**
 * Production ChromaDB Health Check
 */
export async function checkChromaDBHealth(config: ChromaDBProductionConfig): Promise<{
  healthy: boolean
  latencyMs: number
  version?: string
  error?: string
}> {
  const protocol = config.ssl ? 'https' : 'http'
  const endpoint = `${protocol}://${config.host}:${config.port}`
  const startTime = Date.now()

  try {
    const headers: Record<string, string> = {}
    if (config.authToken) {
      headers['Authorization'] = `Bearer ${config.authToken}`
    }

    const response = await fetch(`${endpoint}/api/v1/heartbeat`, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(config.connectionTimeout),
    })

    const latencyMs = Date.now() - startTime

    if (!response.ok) {
      return {
        healthy: false,
        latencyMs,
        error: `HTTP ${response.status}: ${response.statusText}`,
      }
    }

    // Try to get version info
    let version: string | undefined
    try {
      const versionResponse = await fetch(`${endpoint}/api/v1/version`, {
        method: 'GET',
        headers,
        signal: AbortSignal.timeout(5000),
      })
      if (versionResponse.ok) {
        const versionData = await versionResponse.json()
        version = versionData.version
      }
    } catch {
      // Version check is optional
    }

    return {
      healthy: true,
      latencyMs,
      version,
    }
  } catch (error) {
    return {
      healthy: false,
      latencyMs: Date.now() - startTime,
      error: error instanceof Error ? error.message : 'Unknown error',
    }
  }
}

/**
 * ChromaDB Collection Statistics
 */
export interface CollectionStats {
  name: string
  count: number
  metadata?: Record<string, any>
}

/**
 * Gets collection statistics from ChromaDB
 */
export async function getCollectionStats(
  config: ChromaDBProductionConfig
): Promise<CollectionStats | null> {
  const protocol = config.ssl ? 'https' : 'http'
  const endpoint = `${protocol}://${config.host}:${config.port}`

  try {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    }
    if (config.authToken) {
      headers['Authorization'] = `Bearer ${config.authToken}`
    }

    // Get collection info
    const response = await fetch(
      `${endpoint}/api/v1/collections/${config.collectionName}`,
      {
        method: 'GET',
        headers,
        signal: AbortSignal.timeout(config.connectionTimeout),
      }
    )

    if (!response.ok) {
      return null
    }

    const collectionData = await response.json()

    // Get count
    const countResponse = await fetch(
      `${endpoint}/api/v1/collections/${config.collectionName}/count`,
      {
        method: 'GET',
        headers,
        signal: AbortSignal.timeout(config.connectionTimeout),
      }
    )

    let count = 0
    if (countResponse.ok) {
      const countData = await countResponse.json()
      count = countData.count || countData || 0
    }

    return {
      name: config.collectionName,
      count,
      metadata: collectionData.metadata,
    }
  } catch (error) {
    console.error('Error getting collection stats:', error)
    return null
  }
}

/**
 * Docker Compose configuration for local ChromaDB deployment
 */
export const DOCKER_COMPOSE_CHROMADB = `
version: '3.8'

services:
  chromadb:
    image: chromadb/chroma:latest
    container_name: chromadb
    ports:
      - "8000:8000"
    volumes:
      - chromadb_data:/chroma/chroma
    environment:
      - IS_PERSISTENT=TRUE
      - PERSIST_DIRECTORY=/chroma/chroma
      - ANONYMIZED_TELEMETRY=FALSE
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8000/api/v1/heartbeat"]
      interval: 30s
      timeout: 10s
      retries: 3

volumes:
  chromadb_data:
`

/**
 * Environment variables template for production deployment
 */
export const ENV_TEMPLATE = `
# ChromaDB Configuration
CHROMADB_MODE=local           # local, docker, or cloud
CHROMADB_HOST=localhost       # ChromaDB server host
CHROMADB_PORT=8000            # ChromaDB server port
CHROMADB_COLLECTION=cve_vulnerabilities
CHROMADB_SSL=false            # Enable SSL/TLS
CHROMADB_AUTH_TOKEN=          # Authentication token (cloud mode)

# Embedding Configuration
EMBEDDING_MODEL=openai        # openai, voyage-code-2, or jina-embeddings-v2
OPENAI_API_KEY=               # Required for OpenAI embeddings
`
