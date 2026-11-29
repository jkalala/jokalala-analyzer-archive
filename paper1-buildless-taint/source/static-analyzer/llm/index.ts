/**
 * LLM Enhancement Layer - Public API
 *
 * Exports all LLM-related components for the two-stage architecture.
 */

// Main orchestrator
export { LLMEnhancementLayer } from './llm-enhancement-layer'

// Post-processor
export { LLMPostProcessor } from './post-processor'

// Pre-filter
export { FastLLMPreFilter } from './pre-filter'

// Providers
export { BaseLLMProvider } from './providers/base-provider'
export { OpenAIProvider } from './providers/openai-provider'
export type { OpenAIProviderConfig } from './providers/openai-provider'
export { OllamaProvider } from './providers/ollama-provider'
export type { OllamaProviderConfig } from './providers/ollama-provider'
export { DeepSeekProvider } from './providers/deepseek-provider'
export type { DeepSeekProviderConfig } from './providers/deepseek-provider'

// RAG components
export { CVERetriever, getSampleCVEs } from './rag/cve-retriever'
export {
  InMemoryVectorDB,
  ChromaDBClient,
  createVectorDatabase,
} from './rag/vector-db'
export type { IVectorDatabase } from './rag/vector-db'

// Types
export * from './types'

// Phase 2: Stage-2 gate + finding triage
export {
  triageFindingsForLlm,
  dedupeFindings,
  isTrustedFinding,
  compareForTriage,
} from './finding-triage'
export type {
  FindingTriageOptions,
  FindingTriageResult,
} from './finding-triage'
export {
  shouldEnableStage2,
  stage2LlmEnabled,
  fpFiltersEnabled,
  resolveStage2LlmConfig,
  hasStage2ProviderKeys,
  stage2MaxFindings,
  stage2BudgetMs,
  stage2PerCallTimeoutMs,
  stage2MultiAgentEnabled,
  stage2MultiAgentMaxFindings,
  resolveStage2CveConfig,
  seedStage2CveCorpus,
} from './stage2-config'
export type { Stage2VectorProvider } from './stage2-config'
export {
  loadCalibrationMap,
  applyTriageBias,
  calibratedSuppressThreshold,
  summarizeCalibration,
} from './feedback-calibration'
export type { CalibrationAdjustment } from './feedback-calibration'
export {
  selectMultiAgentCandidates,
  runMultiAgentVerification,
} from './multi-agent-verify'
export type { MultiAgentVerifyResult } from './multi-agent-verify'
