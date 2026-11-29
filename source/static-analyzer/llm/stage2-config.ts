/**
 * Resolve Stage-2 LLM provider config from environment for production analyze.
 *
 * Tier gate (`shouldEnableStage2` / `stage2LlmEnabled`) controls **LLM re-ranking only**.
 * Rule-based FP filters, safe-twin suppressions, and comment suppressions are universal
 * (`fpFiltersEnabled`) and must not be Pro-gated.
 */

import type {
  LLMPostProcessorConfig,
  CVERetrieverConfig,
  CVERecord,
} from './types'
import { DEFAULT_LLM_CONFIG } from './types'
import {
  getOpenRouterConfig,
  OPENROUTER_ANALYSIS_DEFAULT_MODEL,
} from '@/lib/config/openrouter-config'

export type AnalysisTier = 'free' | 'pro' | 'enterprise' | string

export interface Stage2GateInput {
  tier?: AnalysisTier
  mode?: 'quick' | 'full' | 'deep' | string
  /** Explicit client request (CLI --no-llm clears this) */
  enableLlm?: boolean
  /** Kill switch: CODE_ANALYZER_STAGE2_LLM=0 forces off */
  envOverride?: string | undefined
}

/**
 * Universal non-LLM FP filters (comment suppressions, safe-twins, CLI noise).
 * Always on — not tied to account tier.
 */
export function fpFiltersEnabled(): boolean {
  return true
}

/**
 * Alias: Stage-2 **LLM** FP reduction (Pro/enterprise + full/deep when providers exist).
 * Free tier stays Stage-1 only for LLM. Explicit enableLlm=false always wins.
 */
export function stage2LlmEnabled(input: Stage2GateInput): boolean {
  return shouldEnableStage2(input)
}

/**
 * Pro/enterprise + full/deep mode get Stage-2 **LLM** re-rank when providers exist.
 * Free tier stays Stage-1 only. Explicit enableLlm=false always wins.
 * Non-LLM FP filters remain available via `fpFiltersEnabled()`.
 */
export function shouldEnableStage2(input: Stage2GateInput): boolean {
  if (input.enableLlm === false) return false

  const env =
    input.envOverride ??
    process.env.CODE_ANALYZER_STAGE2_LLM ??
    process.env.ANALYZER_STAGE2_LLM
  if (env === '0' || env === 'false' || env === 'off') return false
  if (env === '1' || env === 'true' || env === 'on') {
    if (input.tier === 'free' && input.enableLlm !== true) return false
  }

  const tier = (input.tier || 'free').toLowerCase()
  const paid = tier === 'pro' || tier === 'enterprise'
  if (!paid && input.enableLlm !== true) return false

  const mode = (input.mode || 'quick').toLowerCase()
  if (mode === 'quick' && input.enableLlm !== true) return false

  return hasStage2ProviderKeys()
}

export function hasStage2ProviderKeys(): boolean {
  return Boolean(
    process.env.OPENROUTER_API_KEY?.trim() ||
      process.env.DEEPSEEK_API_KEY?.trim() ||
      process.env.OPENAI_API_KEY?.trim() ||
      process.env.ANTHROPIC_API_KEY?.trim() ||
      process.env.CLAUDE_API_KEY?.trim()
  )
}

/** Optional Stage-2 provider pin: openrouter|anthropic|claude|deepseek|openai */
export function stage2PreferredProvider(): string | undefined {
  const raw = (
    process.env.CODE_ANALYZER_STAGE2_PROVIDER ||
    process.env.STAGE2_LLM_PROVIDER ||
    process.env.JOKALALA_LLM_PROVIDER ||
    ''
  )
    .trim()
    .toLowerCase()
  if (!raw) return undefined
  if (raw === 'claude') return 'anthropic'
  if (
    raw === 'openrouter' ||
    raw === 'anthropic' ||
    raw === 'deepseek' ||
    raw === 'openai' ||
    raw === 'ollama'
  ) {
    return raw
  }
  return undefined
}

/** Max findings per analyze call spent on Stage-2 LLM. */
export function stage2MaxFindings(): number {
  const raw = Number.parseInt(
    process.env.CODE_ANALYZER_STAGE2_MAX_FINDINGS || '8',
    10
  )
  if (!Number.isFinite(raw) || raw < 1) return 8
  return Math.min(raw, 40)
}

/**
 * Wall-clock budget for Stage-2 FP reduction after Stage-1 completes.
 * Soft-fails to Stage-1 when exceeded (does not 504 the whole analyze).
 */
export function stage2BudgetMs(): number {
  const raw = Number.parseInt(
    process.env.CODE_ANALYZER_STAGE2_BUDGET_MS || '45000',
    10
  )
  if (!Number.isFinite(raw) || raw < 5_000) return 45_000
  return Math.min(raw, 75_000)
}

/** Per-finding LLM HTTP timeout for Stage-2 (keep below stage2BudgetMs). */
export function stage2PerCallTimeoutMs(): number {
  const raw = Number.parseInt(
    process.env.CODE_ANALYZER_STAGE2_TIMEOUT_MS || '12000',
    10
  )
  if (!Number.isFinite(raw) || raw < 2_000) return 12_000
  return Math.min(raw, 30_000)
}

/**
 * Findings per Stage-2 LLM call. Batching cuts the number of simultaneous HTTP
 * requests (the cause of transient 429 / 5xx → SERVER_ERROR fallbacks).
 * `1` turns batching off.
 */
export function stage2BatchSize(): number {
  const raw = Number.parseInt(
    process.env.CODE_ANALYZER_STAGE2_BATCH_SIZE || '5',
    10
  )
  if (!Number.isFinite(raw) || raw < 1) return 5
  return Math.min(raw, 8)
}

/** Max Stage-2 LLM calls in flight at once. */
export function stage2Concurrency(): number {
  const raw = Number.parseInt(
    process.env.CODE_ANALYZER_STAGE2_CONCURRENCY || '3',
    10
  )
  if (!Number.isFinite(raw) || raw < 1) return 3
  return Math.min(raw, 6)
}

/**
 * Second provider used only after the primary cannot answer (see
 * ResilientLLMProvider). First configured of DeepSeek, OpenRouter, OpenAI that
 * is not already the primary; null when there is none. All three speak the
 * OpenAI chat/completions protocol.
 */
export function resolveStage2FallbackProvider(
  primaryProvider: string
): { endpoint: string; apiKey: string; model: string } | null {
  const timeout = stage2PerCallTimeoutMs()
  const candidates = [
    deepseekStage2Config,
    openrouterStage2Config,
    openaiStage2Config,
  ]
  for (const build of candidates) {
    const cfg = build(timeout)
    if (cfg?.apiKey && cfg.endpoint && cfg.provider !== primaryProvider) {
      return { endpoint: cfg.endpoint, apiKey: cfg.apiKey, model: cfg.model }
    }
  }
  return null
}

/** Multi-agent verifier for Crit/High in the 40–60% band (Pro Stage-2 only). */
export function stage2MultiAgentEnabled(): boolean {
  const env =
    process.env.CODE_ANALYZER_STAGE2_MULTI_AGENT ??
    process.env.ANALYZER_STAGE2_MULTI_AGENT
  if (env === '0' || env === 'false' || env === 'off') return false
  if (env === '1' || env === 'true' || env === 'on') return true
  return true
}

export function stage2MultiAgentMaxFindings(): number {
  const raw = Number.parseInt(
    process.env.CODE_ANALYZER_STAGE2_MULTI_AGENT_MAX || '3',
    10
  )
  if (!Number.isFinite(raw) || raw < 1) return 3
  return Math.min(raw, 8)
}

function stage2BaseConfig(
  timeout: number,
  partial: Partial<Omit<LLMPostProcessorConfig, 'enabled'>> &
    Pick<LLMPostProcessorConfig, 'provider' | 'endpoint' | 'model'>,
  overrides?: Partial<LLMPostProcessorConfig>
): LLMPostProcessorConfig {
  return {
    ...DEFAULT_LLM_CONFIG,
    temperature: 0.1,
    maxTokens: 900,
    confidenceThreshold: 40,
    timeout,
    maxRetries: 1,
    rateLimit: 30,
    maxLlmFindings: stage2MaxFindings(),
    ...partial,
    ...overrides,
    enabled: true,
  }
}

function anthropicStage2Config(
  timeout: number,
  overrides?: Partial<LLMPostProcessorConfig>
): LLMPostProcessorConfig | null {
  const anthropic =
    process.env.ANTHROPIC_API_KEY?.trim() || process.env.CLAUDE_API_KEY?.trim()
  if (!anthropic) return null
  const endpoint =
    process.env.ANTHROPIC_API_URL?.trim() || 'https://api.anthropic.com'
  return stage2BaseConfig(
    timeout,
    {
      provider: 'anthropic',
      endpoint,
      model:
        process.env.CLAUDE_MODEL?.trim() ||
        process.env.ANTHROPIC_MODEL?.trim() ||
        'claude-sonnet-4-5-20250929',
      apiKey: anthropic,
    },
    overrides
  )
}

function deepseekStage2Config(
  timeout: number,
  overrides?: Partial<LLMPostProcessorConfig>
): LLMPostProcessorConfig | null {
  const deepseek = process.env.DEEPSEEK_API_KEY?.trim()
  if (!deepseek) return null
  return stage2BaseConfig(
    timeout,
    {
      provider: 'deepseek',
      endpoint:
        process.env.DEEPSEEK_API_URL?.trim() || 'https://api.deepseek.com/v1',
      model: process.env.DEEPSEEK_MODEL?.trim() || 'deepseek-chat',
      apiKey: deepseek,
    },
    overrides
  )
}

function openrouterStage2Config(
  timeout: number,
  overrides?: Partial<LLMPostProcessorConfig>
): LLMPostProcessorConfig | null {
  const env = getOpenRouterConfig()
  if (!env.apiKey) return null
  return stage2BaseConfig(
    timeout,
    {
      provider: 'openrouter',
      endpoint: env.apiUrl,
      model:
        process.env.OPENROUTER_ANALYSIS_MODEL?.trim() ||
        OPENROUTER_ANALYSIS_DEFAULT_MODEL,
      apiKey: env.apiKey,
    },
    overrides
  )
}

function openaiStage2Config(
  timeout: number,
  overrides?: Partial<LLMPostProcessorConfig>
): LLMPostProcessorConfig | null {
  const openai = process.env.OPENAI_API_KEY?.trim()
  if (!openai) return null
  return stage2BaseConfig(
    timeout,
    {
      provider: 'openai',
      endpoint: 'https://api.openai.com/v1',
      model: process.env.OPENAI_MODEL?.trim() || 'gpt-4o',
      apiKey: openai,
    },
    overrides
  )
}

/**
 * Build LLMPostProcessorConfig for production Stage-2.
 * Preference: CODE_ANALYZER_STAGE2_PROVIDER pin, else OpenRouter → DeepSeek → Anthropic → OpenAI.
 * OpenRouter goes first when configured: one key covers many backing models
 * (including free-tier ones), so Stage-2 isn't hostage to a single vendor's
 * quota/auth state the way a single pinned provider is.
 */
export function resolveStage2LlmConfig(
  overrides?: Partial<LLMPostProcessorConfig>
): LLMPostProcessorConfig {
  const timeout = stage2PerCallTimeoutMs()
  const preferred = stage2PreferredProvider()

  if (preferred === 'openrouter') {
    const cfg = openrouterStage2Config(timeout, overrides)
    if (cfg) return cfg
  } else if (preferred === 'anthropic') {
    const cfg = anthropicStage2Config(timeout, overrides)
    if (cfg) return cfg
  } else if (preferred === 'deepseek') {
    const cfg = deepseekStage2Config(timeout, overrides)
    if (cfg) return cfg
  } else if (preferred === 'openai') {
    const cfg = openaiStage2Config(timeout, overrides)
    if (cfg) return cfg
  }

  return (
    openrouterStage2Config(timeout, overrides) ||
    deepseekStage2Config(timeout, overrides) ||
    anthropicStage2Config(timeout, overrides) ||
    openaiStage2Config(timeout, overrides) || {
      ...DEFAULT_LLM_CONFIG,
      ...overrides,
      enabled: false,
    }
  )
}

export type Stage2VectorProvider =
  | 'chromadb'
  | 'pinecone'
  | 'qdrant'
  | 'in-memory'

/**
 * Resolve CVE RAG config for Stage-2 / Pro cloud.
 *
 * Default: **on** for Pro Stage-2 unless `CVE_ENABLED=false`.
 * Provider: Pinecone if `PINECONE_API_KEY` is set, else Chroma if endpoint is
 * set, else in-memory + bundled corpus (always available on serverless).
 */
export function resolveStage2CveConfig(): CVERetrieverConfig {
  const env = (
    process.env.CVE_ENABLED ||
    process.env.CODE_ANALYZER_STAGE2_CVE ||
    'true'
  )
    .trim()
    .toLowerCase()
  const enabled = !(env === '0' || env === 'false' || env === 'off')

  const pineconeKey = process.env.PINECONE_API_KEY?.trim()
  const chromaEndpoint =
    process.env.CHROMADB_ENDPOINT?.trim() ||
    process.env.VECTOR_DB_ENDPOINT?.trim()
  const requested = (
    process.env.VECTOR_DB_PROVIDER ||
    process.env.CVE_VECTOR_PROVIDER ||
    ''
  )
    .trim()
    .toLowerCase() as Stage2VectorProvider | ''

  let vectorDBProvider: Stage2VectorProvider = 'in-memory'
  if (
    requested === 'pinecone' ||
    requested === 'chromadb' ||
    requested === 'in-memory' ||
    requested === 'qdrant'
  ) {
    vectorDBProvider = requested
  } else if (pineconeKey) {
    vectorDBProvider = 'pinecone'
  } else if (chromaEndpoint && chromaEndpoint !== 'http://localhost:8000') {
    vectorDBProvider = 'chromadb'
  }

  if (vectorDBProvider === 'pinecone' && !pineconeKey) {
    vectorDBProvider = 'in-memory'
  }
  if (vectorDBProvider === 'chromadb' && !chromaEndpoint) {
    vectorDBProvider = 'in-memory'
  }

  const topK = Number.parseInt(process.env.CVE_TOP_K || '5', 10)
  const similarity = Number.parseFloat(
    process.env.CVE_SIMILARITY_THRESHOLD || '0.6'
  )

  return {
    enabled,
    vectorDBProvider,
    vectorDBEndpoint:
      vectorDBProvider === 'pinecone'
        ? ''
        : chromaEndpoint || 'http://localhost:8000',
    vectorDBApiKey:
      vectorDBProvider === 'pinecone'
        ? pineconeKey
        : process.env.CHROMADB_AUTH_TOKEN || process.env.VECTOR_DB_API_KEY,
    embeddingModel:
      vectorDBProvider === 'pinecone'
        ? 'simple'
        : process.env.OPENAI_API_KEY
          ? 'openai'
          : 'simple',
    embeddingApiKey: process.env.OPENAI_API_KEY,
    topK: Number.isFinite(topK) && topK > 0 ? Math.min(topK, 10) : 5,
    similarityThreshold:
      Number.isFinite(similarity) && similarity > 0 && similarity <= 1
        ? similarity
        : 0.6,
  }
}

/** Seed bundled CVE corpus into in-memory / Chroma (Pinecone is preloaded). */
export async function seedStage2CveCorpus(
  retriever: {
    loadCVEs: (cves: CVERecord[]) => Promise<void>
    getCVECount: () => Promise<number>
  },
  provider: Stage2VectorProvider
): Promise<number> {
  if (provider === 'pinecone') return 0
  const { getSampleCVEs } = await import('./rag/cve-retriever')
  const samples = getSampleCVEs()
  await retriever.loadCVEs(samples as CVERecord[])
  return samples.length
}
