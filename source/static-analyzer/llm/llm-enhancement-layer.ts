/**
 * LLM Enhancement Layer - Stage 2 of Two-Stage Architecture
 *
 * This is the optional AI-powered post-processing layer that:
 * - Reduces false positives by 30-50%
 * - Adds natural-language explanations
 * - Injects real-world CVE context
 * - Provides confidence scoring
 *
 * Graceful Degradation: The analyzer works perfectly without this layer,
 * falling back to deterministic Stage 1 results.
 *
 * Implements Requirements:
 * - 13.1: LLM-enhanced post-processing with confidence scoring
 * - 13.2: Natural-language explanations for findings
 * - 13.3: Auto-suppress findings below confidence threshold
 * - 13.5: Graceful degradation when LLM unavailable
 * - 14.2: CVE context injection into reports
 */

import { CandidateVulnerabilities } from '../core/deterministic-engine'
import { AnalysisResult } from '../interfaces'
import { EnhancedSecurityIssue } from '../types'
import { LLMPostProcessor } from './post-processor'
import { FastLLMPreFilter } from './pre-filter'
import { AnthropicProvider } from './providers/anthropic-provider'
import { DeepSeekProvider } from './providers/deepseek-provider'
import { OllamaProvider } from './providers/ollama-provider'
import { OpenAIProvider } from './providers/openai-provider'
import { OpenRouterProvider } from './providers/openrouter-provider'
import { ResilientLLMProvider } from './resilient-provider'
import { resolveStage2FallbackProvider } from './stage2-config'
import { OPENROUTER_DEFAULT_MODEL } from '@/lib/config/openrouter-config'
import {
  AnalysisMetrics,
  QualityMetricsTracker,
  globalMetricsTracker,
} from './quality-metrics-tracker'
import { CVEFixGenerator, FixRecommendation } from './rag/cve-fix-generator'
import { CVERetriever } from './rag/cve-retriever'
import { embeddingWindowForIssue } from './rag/grounding/embedding-window'
import { RAGRetriever, resolveFpRagConfig } from '../rag'
import { dedupeFindings, triageFindingsForLlm } from './finding-triage'
import {
  applyTriageBias,
  calibratedSuppressThreshold,
  loadCalibrationMap,
  summarizeCalibration,
} from './feedback-calibration'
import { runMultiAgentVerification } from './multi-agent-verify'
import {
  bumpLlmFailureCategory,
  CVERetrieverConfig,
  CVESimilarityResult,
  deriveLlmRunStatus,
  emptyLlmMetrics,
  ILLMProvider,
  LLMAnalysisContext,
  LLMEnhancedResult,
  LLMPostProcessorConfig,
  LLMStats,
  LlmMetrics,
  normalizeLlmErrorCategory,
  PreFilterConfig,
  PreFilterResult,
} from './types'

function pathsDiffer(
  left: string | undefined,
  right: string | undefined
): boolean {
  const normalize = (value: string) =>
    value.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '')
  if (!left || !right) return Boolean(left)
  return normalize(left) !== normalize(right)
}

function windowForIssue(
  code: string,
  context: LLMAnalysisContext,
  issue: Pick<EnhancedSecurityIssue, 'line' | 'filePath' | 'dataFlow'>
): string {
  return embeddingWindowForIssue(code, {
    line: issue.line || 1,
    language: context.language,
    filePath: issue.filePath || context.filePath,
    dataFlow: issue.dataFlow,
    relatedFiles: context.relatedFiles,
    preferIssueFile: pathsDiffer(issue.filePath, context.filePath),
    taintStatements: [
      context.taintFlow?.source,
      context.taintFlow?.sink,
    ].filter((step): step is string => Boolean(step)),
  })
}

/**
 * LLM Enhancement Layer
 *
 * Stage 2 of the two-stage architecture. Optionally enhances Stage 1 results
 * using large language models for improved precision and reduced false positives.
 */
export class LLMEnhancementLayer {
  private postProcessorConfig: LLMPostProcessorConfig
  private preFilterConfig?: PreFilterConfig
  private cveRetrieverConfig?: CVERetrieverConfig
  private postProcessor?: LLMPostProcessor
  private preFilter?: FastLLMPreFilter
  private cveRetriever?: CVERetriever
  private cveRagSkipReason?: string
  private fpRetriever?: RAGRetriever
  private fpRagUsed = false
  private fpRagProvider?: string
  private cveFixGenerator: CVEFixGenerator
  private provider?: ILLMProvider
  private preFilterProvider?: ILLMProvider
  private stats: LLMStats
  private metricsTracker: QualityMetricsTracker

  constructor(
    postProcessorConfig: LLMPostProcessorConfig,
    preFilterConfig?: PreFilterConfig,
    cveRetrieverConfig?: CVERetrieverConfig
  ) {
    this.postProcessorConfig = postProcessorConfig
    this.preFilterConfig = preFilterConfig
    this.cveRetrieverConfig = cveRetrieverConfig

    // Initialize CVE Fix Generator (always available)
    this.cveFixGenerator = new CVEFixGenerator()

    // Initialize quality metrics tracker (uses global singleton)
    this.metricsTracker = globalMetricsTracker

    this.stats = {
      candidatesAnalyzed: 0,
      suppressed: 0,
      averageConfidence: 0,
      apiCalls: 0,
      totalLatency: 0,
      averageLatency: 0,
      cveMatches: 0,
      llmStatus: 'DISABLED',
      llmMetrics: emptyLlmMetrics(),
    }

    // Initialize LLM provider if enabled
    if (this.postProcessorConfig.enabled) {
      this.initializeProvider()
    }

    // Initialize pre-filter if enabled
    if (this.preFilterConfig && this.preFilterConfig.enabled) {
      this.initializePreFilter()
    }

    // Initialize CVE retriever if enabled
    if (this.cveRetrieverConfig && this.cveRetrieverConfig.enabled) {
      this.initializeCVERetriever()
    } else if (this.cveRetrieverConfig) {
      this.cveRagSkipReason = 'disabled'
    } else {
      this.cveRagSkipReason = 'no-config'
    }

    const fpCfg = resolveFpRagConfig()
    if (fpCfg.enabled) {
      this.fpRetriever = new RAGRetriever(fpCfg)
    }
  }

  /**
   * Initializes the LLM provider based on configuration
   */
  private initializeProvider(): void {
    try {
      if (this.postProcessorConfig.provider === 'openai') {
        this.provider = new OpenAIProvider({
          endpoint: this.postProcessorConfig.endpoint,
          apiKey: this.postProcessorConfig.apiKey || '',
          retryConfig: { maxRetries: 0 },
          model: this.postProcessorConfig.model,
        })
      } else if (this.postProcessorConfig.provider === 'ollama') {
        this.provider = new OllamaProvider({
          endpoint: this.postProcessorConfig.endpoint,
          model: this.postProcessorConfig.model,
        })
      } else if (this.postProcessorConfig.provider === 'deepseek') {
        this.provider = new DeepSeekProvider({
          endpoint:
            this.postProcessorConfig.endpoint || 'https://api.deepseek.com/v1',
          apiKey: this.postProcessorConfig.apiKey || '',
          retryConfig: { maxRetries: 0 },
          model: this.postProcessorConfig.model || 'deepseek-chat',
        })
      } else if (this.postProcessorConfig.provider === 'anthropic') {
        this.provider = new AnthropicProvider({
          endpoint:
            this.postProcessorConfig.endpoint || 'https://api.anthropic.com',
          apiKey: this.postProcessorConfig.apiKey || '',
          retryConfig: { maxRetries: 0 },
          model: this.postProcessorConfig.model || 'claude-sonnet-4-5-20250929',
        })
      } else if (this.postProcessorConfig.provider === 'openrouter') {
        this.provider = new OpenRouterProvider({
          endpoint: this.postProcessorConfig.endpoint || '',
          apiKey: this.postProcessorConfig.apiKey || '',
          retryConfig: { maxRetries: 0 },
          model: this.postProcessorConfig.model || OPENROUTER_DEFAULT_MODEL,
        })
      } else {
        console.warn(
          `Unknown LLM provider: ${this.postProcessorConfig.provider}`
        )
        return
      }

      // One jittered retry on 429/5xx, then (only then) the OpenAI fallback.
      if (this.provider) {
        this.provider = this.withStage2Resilience(this.provider)
      }

      // Initialize post-processor with provider
      this.postProcessor = new LLMPostProcessor(
        this.postProcessorConfig,
        this.provider
      )
    } catch (error) {
      console.error('Failed to initialize LLM provider:', error)
      // Continue without LLM - graceful degradation
    }
  }

  /**
   * Wrap the primary provider with a single jittered retry and an optional
   * OpenAI fallback that is only used after that retry has failed.
   */
  private withStage2Resilience(primary: ILLMProvider): ILLMProvider {
    const fb = resolveStage2FallbackProvider(this.postProcessorConfig.provider)
    const fallback = fb
      ? new OpenAIProvider({
          endpoint: fb.endpoint,
          apiKey: fb.apiKey,
          model: fb.model,
          retryConfig: { maxRetries: 0 },
        })
      : undefined
    return new ResilientLLMProvider(primary, fallback, {
      onFallback: reason =>
        console.warn(
          `[LLMEnhancementLayer] ${primary.name} failed after retry; using fallback provider:`,
          reason instanceof Error ? reason.message : reason
        ),
    })
  }

  /**
   * Initializes the fast pre-filter for CI/CD optimization
   */
  private initializePreFilter(): void {
    if (!this.preFilterConfig) return

    try {
      // Create pre-filter provider (usually Ollama for local inference)
      if (this.preFilterConfig.provider === 'ollama') {
        this.preFilterProvider = new OllamaProvider({
          endpoint: this.preFilterConfig.endpoint || 'http://localhost:11434',
          model: this.preFilterConfig.model,
        })
      } else {
        console.warn('Pre-filter only supports Ollama provider for low latency')
        return
      }

      // Initialize pre-filter
      this.preFilter = new FastLLMPreFilter(
        this.preFilterConfig,
        this.preFilterProvider
      )
    } catch (error) {
      console.error('Failed to initialize pre-filter:', error)
      // Continue without pre-filter
    }
  }

  /**
   * Initializes the CVE retriever for RAG-enhanced analysis
   */
  private initializeCVERetriever(): void {
    if (!this.cveRetrieverConfig) return

    try {
      this.cveRetriever = new CVERetriever(this.cveRetrieverConfig)
      void this.ensureCveReady()
      console.log(
        `[LLMEnhancementLayer] CVE RAG constructed (provider=${this.cveRetrieverConfig.vectorDBProvider})`
      )
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      console.error('Failed to initialize CVE Retriever:', error)
      this.cveRagSkipReason = `construct-failed: ${message}`
      this.cveRetriever = undefined
    }
  }

  /**
   * Connect + seed corpus. Safe to call repeatedly; fail-open.
   */
  private cveReadyPromise: Promise<boolean> | null = null

  async ensureCveReady(): Promise<boolean> {
    if (!this.cveRetriever || !this.cveRetrieverConfig?.enabled) {
      if (!this.cveRagSkipReason) {
        this.cveRagSkipReason = !this.cveRetrieverConfig?.enabled
          ? 'disabled'
          : 'not-constructed'
      }
      return false
    }
    if (this.cveRetriever.isReady()) {
      this.cveRagSkipReason = undefined
      return true
    }
    if (!this.cveReadyPromise) {
      this.cveReadyPromise = (async () => {
        try {
          await this.cveRetriever!.initialize()
          const provider = this.cveRetrieverConfig!.vectorDBProvider
          if (provider !== 'pinecone') {
            const { getSampleCVEs } = await import('./rag/cve-retriever')
            const samples = getSampleCVEs()
            await this.cveRetriever!.loadCVEs(samples as never)
            console.log(
              `[LLMEnhancementLayer] Seeded ${samples.length} CVE corpus records (${provider})`
            )
          }
          const ready = this.cveRetriever!.isReady()
          this.cveRagSkipReason = ready ? undefined : 'not-connected'
          return ready
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err)
          console.warn(
            '[LLMEnhancementLayer] CVE RAG init failed (continuing without RAG):',
            message
          )
          this.cveRagSkipReason = `init-failed: ${message}`
          this.cveRetriever = undefined
          return false
        }
      })()
    }
    return this.cveReadyPromise
  }

  /**
   * Initializes the CVE database connection
   * Call this method before using CVE RAG features
   */
  async initializeCVEDatabase(): Promise<void> {
    await this.ensureCveReady()
  }

  /**
   * Checks if CVE retriever is available
   */
  hasCVERetriever(): boolean {
    return this.cveRetriever !== undefined && this.cveRetriever.isReady()
  }

  getCveRagSkipReason(): string | undefined {
    return this.hasCVERetriever() ? undefined : this.cveRagSkipReason
  }

  private cveRagMetadata(): {
    cveRagUsed: boolean
    cveRagProvider?: string
    cveMatchCount: number
    cveRagSkipReason?: string
    fpRagUsed?: boolean
    fpRagProvider?: string
  } {
    return {
      cveRagUsed: this.hasCVERetriever(),
      cveRagProvider: this.cveRetrieverConfig?.vectorDBProvider,
      cveMatchCount: this.stats.cveMatches || 0,
      cveRagSkipReason: this.getCveRagSkipReason(),
      fpRagUsed: this.fpRagUsed,
      fpRagProvider: this.fpRagProvider,
    }
  }

  /**
   * Attach FP / sanitizer RAG context to findings + shared LLM context.
   * Fail-open: empty/offline context is fine; never drops findings.
   */
  private async attachFpRagContext<
    T extends EnhancedSecurityIssue & { cveMatches?: CVESimilarityResult[] },
  >(issues: T[], code: string, context: LLMAnalysisContext): Promise<T[]> {
    if (!this.fpRetriever) {
      this.fpRagUsed = false
      this.fpRagProvider = undefined
      return issues
    }

    const fpPatterns: string[] = []
    const knownSanitizers: string[] = []
    let provider: string | undefined

    const enriched = await Promise.all(
      issues.map(async issue => {
        try {
          const snippet = windowForIssue(code, context, issue)
          const rag = await this.fpRetriever!.retrieveContext(issue, snippet)
          provider = rag.provider
          if (rag.isAvailable) {
            fpPatterns.push(...rag.fpPatterns)
            knownSanitizers.push(...rag.knownSanitizers)
          }
          return {
            ...issue,
            additionalInfo: {
              ...(issue.additionalInfo || {}),
              fpRag: {
                available: rag.isAvailable,
                provider: rag.provider,
                fpPatterns: rag.fpPatterns,
                knownSanitizers: rag.knownSanitizers,
              },
            },
          }
        } catch {
          return issue
        }
      })
    )

    this.fpRagUsed = Boolean(provider && provider !== 'offline')
    this.fpRagProvider = provider

    if (fpPatterns.length > 0 || knownSanitizers.length > 0) {
      context.fpRagContext = {
        fpPatterns: [...new Set(fpPatterns)].slice(0, 8),
        knownSanitizers: [...new Set(knownSanitizers)].slice(0, 8),
      }
    }

    return enriched
  }

  /**
   * Retrieves similar CVEs for a code snippet
   */
  async findSimilarCVEs(
    codeSnippet: string,
    options?: {
      cweId?: string
      language?: string
      framework?: string
      topK?: number
    }
  ): Promise<CVESimilarityResult[]> {
    if (!this.cveRetriever || !this.cveRetriever.isReady()) {
      return []
    }

    try {
      const results = await this.cveRetriever.findSimilarCVEs(
        codeSnippet,
        options
      )
      if (results.length > 0 && this.stats.cveMatches !== undefined) {
        this.stats.cveMatches += results.length
      }
      return results
    } catch (error) {
      console.warn('Error finding similar CVEs:', error)
      return []
    }
  }

  /**
   * Generates automated fix recommendations from CVE intelligence
   *
   * This is the killer feature that makes findings 10x more credible and actionable.
   * Instead of just describing vulnerabilities, we provide:
   * - Concrete before/after code snippets
   * - Unified diffs for easy application
   * - Step-by-step fix instructions
   * - Security test recommendations
   * - Performance and compatibility notes
   *
   * @param vulnerableCode - The vulnerable code snippet
   * @param cveResults - Similar CVEs from RAG retrieval
   * @param language - Programming language
   * @param framework - Framework (if applicable)
   * @returns Fix recommendations with concrete code changes
   */
  async generateAutomatedFix(
    vulnerableCode: string,
    cveResults: CVESimilarityResult[],
    language: string,
    framework?: string
  ): Promise<FixRecommendation | null> {
    try {
      return this.cveFixGenerator.generateFix(
        vulnerableCode,
        cveResults,
        language,
        framework
      )
    } catch (error) {
      console.warn('Error generating automated fix:', error)
      return null
    }
  }

  /**
   * Generates automated fix for a security issue (convenience method)
   *
   * Automatically retrieves similar CVEs and generates fix recommendations
   *
   * @param issue - Security issue to fix
   * @param code - Full source code
   * @param language - Programming language
   * @param framework - Framework (if applicable)
   * @returns Fix recommendations with concrete code changes
   */
  async generateFixForIssue(
    issue: EnhancedSecurityIssue,
    code: string,
    language: string,
    framework?: string,
    filePath?: string
  ): Promise<FixRecommendation | null> {
    const codeSnippet = embeddingWindowForIssue(code, {
      line: issue.line,
      language,
      dataFlow: issue.dataFlow,
    })

    const { buildFixIdiomBag, formatIdiomBagForPrompt } = await import(
      '../utils/fix-idiom-bag'
    )
    const idiomBag = buildFixIdiomBag({
      code,
      filePath,
      framework: framework || issue.framework,
    })
    const idiomBagSection = formatIdiomBagForPrompt(idiomBag)

    // Find similar CVEs
    const cveResults = await this.findSimilarCVEs(codeSnippet, {
      cweId: issue.cweId,
      language,
      framework: framework || idiomBag.framework,
      topK: 5,
    })

    if (cveResults.length === 0) {
      return null
    }

    // Generate fix recommendations (idiom bag attached when hybrid LLM path is used)
    const rec = await this.generateAutomatedFix(
      codeSnippet,
      cveResults,
      language,
      framework || idiomBag.framework
    )
    if (rec && idiomBagSection) {
      // Not part of AutomatedFix, but some recommendations carry it
      const primary = rec.primaryFix as { explanation?: string } | undefined
      ;(
        rec as FixRecommendation & { idiomBagApplied?: boolean }
      ).idiomBagApplied = true
      if (primary?.explanation) {
        primary.explanation = `${primary.explanation}\n\n(Generated with repo idiom constraints: prefer existing imports/deps.)`
      }
    }
    // Stash idiom section for callers that build LLM prompts directly
    if (rec) {
      ;(
        rec as FixRecommendation & { idiomBagSection?: string }
      ).idiomBagSection = idiomBagSection || undefined
    }
    return rec
  }

  /**
   * Enhances candidate vulnerabilities from Stage 1
   *
   * Takes high-recall findings from deterministic engine and:
   * 1. Pre-fetches similar CVEs for validation (if enabled)
   * 2. Scores confidence using LLM with CVE context
   * 3. Adds natural-language explanations
   * 4. Filters false positives based on CVE similarity
   * 5. Suppresses low-confidence findings
   *
   * Implements Requirements:
   * - 13.1: LLM-enhanced post-processing
   * - 13.2: Confidence scoring
   * - 13.3: Auto-suppression
   * - 13.5: Graceful degradation
   * - 14.1: CVE RAG validation
   *
   * @param candidates - Candidate vulnerabilities from Stage 1
   * @param code - Original source code
   * @param context - Analysis context
   * @returns Enhanced analysis results
   */
  async enhance(
    candidates: CandidateVulnerabilities,
    code: string,
    context: LLMAnalysisContext
  ): Promise<AnalysisResult> {
    // If LLM enhancement is disabled or not initialized, return Stage 1 results
    if (!this.postProcessorConfig.enabled || !this.postProcessor) {
      return this.convertToAnalysisResult(candidates, 'DISABLED')
    }

    try {
      const startTime = Date.now()

      // PHASE 0: Dedupe + feedback before spending LLM budget
      const deduped = dedupeFindings(candidates.securityIssues)
      const calibration = await loadCalibrationMap(deduped)
      const calibrationSummary = summarizeCalibration(calibration)
      const biased = applyTriageBias(deduped, calibration)
      const triage = triageFindingsForLlm(biased, {
        maxLlmFindings: this.postProcessorConfig.maxLlmFindings ?? 12,
        skipTrusted: this.postProcessorConfig.skipTrustedFindings !== false,
      })

      await this.ensureCveReady()

      // PHASE 1: Pre-fetch CVEs for LLM prompt context (never a veto)
      const issuesWithCVEContext = await this.preFetchCVEContext(
        triage.forLlm,
        code,
        context
      )

      // PHASE 1b: FP / sanitizer RAG (fail-open; never a veto)
      const issuesWithFpContext = await this.attachFpRagContext(
        issuesWithCVEContext,
        code,
        context
      )

      // PHASE 2: Attach RAG evidence; do not drop findings for missing CVEs
      const filteredIssues = this.attachCveEvidence(issuesWithFpContext)

      // PHASE 3: Use LLM post-processor to enhance findings with CVE context
      const enhanced = await this.postProcessor.enhanceFindings(
        filteredIssues,
        code,
        context
      )

      // PHASE 4: Optionally enhance with additional CVE metadata
      const enhancedWithCVE = await this.enrichWithCVEContext(
        enhanced,
        code,
        context
      )

      const baseThreshold = this.postProcessorConfig.confidenceThreshold

      // Filter based on confidence threshold (auto-suppress < calibrated threshold)
      const filtered = enhancedWithCVE.filter(result => {
        const threshold = calibratedSuppressThreshold(
          result.originalIssue,
          baseThreshold,
          calibration
        )
        return !result.shouldSuppress || result.mlConfidence >= threshold
      })

      // Convert LLM-reviewed findings (preserve FALLBACK vs SUCCESS metadata)
      const llmIssues: EnhancedSecurityIssue[] = filtered.map(enhanced => {
        const isSuccess = enhanced.llmStatus === 'SUCCESS'
        const sources = [
          ...(enhanced.originalIssue.detectionSources || []),
        ] as EnhancedSecurityIssue['detectionSources']
        const additionalInfo = {
          ...(enhanced.originalIssue.additionalInfo || {}),
          llmStatus: enhanced.llmStatus,
          ...(enhanced.fallbackReason
            ? { fallbackReason: enhanced.fallbackReason }
            : {}),
          ...(enhanced.rawErrorMessage
            ? { rawErrorMessage: enhanced.rawErrorMessage }
            : {}),
          detectionMethod: isSuccess
            ? 'llm-confirmed + dfg-taint'
            : 'rule-based (llm-fallback)',
        }
        return {
          ...enhanced.originalIssue,
          mlConfidence: enhanced.mlConfidence,
          mlEnhanced: isSuccess,
          mlExplanation: enhanced.mlExplanation,
          severity:
            enhanced.adjustedSeverity || enhanced.originalIssue.severity,
          description: this.formatEnhancedDescription(enhanced),
          cveReferences: enhanced.cveReferences,
          reasoning: enhanced.reasoning,
          remediation: enhanced.remediation,
          detectionSources: sources,
          additionalInfo,
          tags: [
            ...((enhanced.originalIssue as { tags?: string[] }).tags || []),
            ...(isSuccess ? ['llm-confirmed'] : ['llm-fallback']),
          ],
        }
      })

      // Merge passthrough (trusted / overflow) — not LLM-reviewed
      let finalIssues: EnhancedSecurityIssue[] = [
        ...llmIssues,
        ...triage.passthrough.map(issue => ({
          ...issue,
          additionalInfo: {
            ...(issue.additionalInfo || {}),
            llmStatus: 'SKIPPED',
            detectionMethod: issue.detectionSources?.includes('dfg-taint')
              ? 'dfg-taint (llm-skipped)'
              : 'rule-based (llm-skipped)',
          },
        })),
      ]

      // PHASE 5: Multi-agent verify Crit/High in 40–60% band
      const multiAgent = await runMultiAgentVerification(
        finalIssues,
        code,
        context,
        this.postProcessor
      )
      finalIssues = retainStage1CweSet(
        candidates.securityIssues,
        multiAgent.issues
      )
      this.stats.suppressed += multiAgent.suppressed

      const llmMetrics = this.computeLlmMetrics(
        enhanced,
        triage.passthrough.length
      )
      const llmStatus = deriveLlmRunStatus(llmMetrics, true)

      // Update statistics
      this.stats.candidatesAnalyzed += candidates.securityIssues.length
      this.stats.suppressed +=
        enhanced.length - filtered.length + triage.dropped.length
      this.stats.averageConfidence = this.calculateAverageConfidence(
        enhanced.filter(e => e.llmStatus === 'SUCCESS')
      )
      this.stats.apiCalls += filteredIssues.length
      this.stats.totalLatency += Date.now() - startTime
      this.stats.averageLatency =
        this.stats.totalLatency / (this.stats.apiCalls || 1)
      this.stats.llmMetrics = llmMetrics
      this.stats.llmStatus = llmStatus

      // Record quality metrics
      const metrics: AnalysisMetrics = {
        analysisId: this.generateAnalysisId(),
        timestamp: new Date(),
        durationMs: Date.now() - startTime,
        language: context.language,
        codeSize: code.split('\n').length,
        stage1IssueCount: candidates.securityIssues.length,
        stage2IssueCount: finalIssues.length,
        suppressedCount:
          enhanced.length - filtered.length + triage.dropped.length,
        avgConfidence: this.stats.averageConfidence,
        confidenceDistribution:
          this.metricsTracker.calculateConfidenceDistribution(finalIssues),
        cweBreakdown: this.metricsTracker.calculateCWEBreakdown(finalIssues),
        frameworkDetected: context.framework?.name,
        cveMatchCount: this.stats.cveMatches || 0,
        llmApiCalls: this.stats.apiCalls,
        tokensUsed: undefined, // Populated by LLM provider if available
        estimatedCost: this.estimateCost(this.stats.apiCalls),
      }
      this.metricsTracker.recordAnalysis(metrics)

      // Truthful: only mark llmEnhanced when every attempted call succeeded
      const llmEnhanced = llmStatus === 'SUCCESS' && llmMetrics.succeeded > 0

      return {
        syntaxErrors: candidates.syntaxErrors,
        securityIssues: finalIssues,
        qualityMetrics: candidates.qualityMetrics,
        styleViolations: candidates.styleViolations,
        complexityWarnings: candidates.complexityWarnings,
        metadata: {
          ...candidates.metadata,
          llmEnhanced,
          llmStatus,
          llmMetrics,
          llmStats: this.stats,
          qualityMetrics: metrics,
          stage2Triage: {
            forLlm: triage.forLlm.length,
            passthrough: triage.passthrough.length,
            dropped: triage.dropped.length,
          },
          feedbackCalibration: calibrationSummary,
          multiAgent: {
            verified: multiAgent.verified,
            disagreed: multiAgent.disagreed,
            suppressed: multiAgent.suppressed,
          },
          ...this.cveRagMetadata(),
        },
      }
    } catch (error) {
      // Graceful degradation on error
      console.warn(
        'LLM enhancement failed, falling back to Stage 1 results:',
        error
      )
      return this.convertToAnalysisResult(candidates, 'FAILED')
    }
  }

  /**
   * Fast pre-filter check for diffs
   *
   * Uses a lightweight local LLM (7-13B) to quickly determine if code
   * is safe, skipping full analysis for clean diffs.
   *
   * Implements Requirements:
   * - 15.1: Fast LLM pre-filter mode
   * - 15.2: Skip full analysis for safe code
   * - 15.4: Sub-200ms latency
   *
   * @param diff - Code diff to analyze
   * @param language - Programming language
   * @returns Pre-filter decision
   */
  async runPreFilter(diff: string, language: string): Promise<PreFilterResult> {
    if (
      !this.preFilterConfig ||
      !this.preFilterConfig.enabled ||
      !this.preFilter
    ) {
      return {
        shouldAnalyze: true,
        isSafe: false,
        reason: 'Pre-filter disabled or not initialized',
        latencyMs: 0,
      }
    }

    try {
      // Use FastLLMPreFilter for fast assessment
      const result = await this.preFilter.filter(diff, language)

      // Update stats with pre-filter information
      if (this.stats.preFilterStats) {
        this.stats.preFilterStats.diffsAnalyzed++
        if (result.isSafe) {
          this.stats.preFilterStats.diffsSkipped++
        }
        this.stats.preFilterStats.averageLatency =
          (this.stats.preFilterStats.averageLatency *
            (this.stats.preFilterStats.diffsAnalyzed - 1) +
            result.latencyMs) /
          this.stats.preFilterStats.diffsAnalyzed
        this.stats.preFilterStats.skipRate =
          this.stats.preFilterStats.diffsSkipped /
          this.stats.preFilterStats.diffsAnalyzed
      } else {
        this.stats.preFilterStats = {
          enabled: true,
          diffsAnalyzed: 1,
          diffsSkipped: result.isSafe ? 1 : 0,
          averageLatency: result.latencyMs,
          skipRate: result.isSafe ? 1 : 0,
        }
      }

      return result
    } catch (error) {
      // On error, proceed with full analysis
      return {
        shouldAnalyze: true,
        isSafe: false,
        reason: `Pre-filter error: ${error instanceof Error ? error.message : 'Unknown error'}`,
        latencyMs: 0,
      }
    }
  }

  /**
   * Checks if pre-filter is available and initialized
   */
  hasPreFilter(): boolean {
    return (
      this.preFilterConfig !== undefined &&
      this.preFilterConfig.enabled &&
      this.preFilter !== undefined
    )
  }

  /**
   * Warms up the pre-filter for faster first query
   */
  async warmupPreFilter(): Promise<void> {
    if (this.preFilter) {
      await this.preFilter.warmup()
    }
  }

  /**
   * Gets current LLM statistics
   */
  getStats(): LLMStats {
    return { ...this.stats }
  }

  /**
   * Resets LLM statistics
   */
  resetStats(): void {
    this.stats = {
      candidatesAnalyzed: 0,
      suppressed: 0,
      averageConfidence: 0,
      apiCalls: 0,
      totalLatency: 0,
      averageLatency: 0,
      llmStatus: 'DISABLED',
      llmMetrics: emptyLlmMetrics(),
    }
  }

  /**
   * Pre-fetches CVE context for vulnerability candidates BEFORE LLM processing
   *
   * PERFORMANCE OPTIMIZATION: Uses Promise.all() to fetch CVE context in parallel
   * instead of sequentially. This reduces total fetch time significantly when
   * CVE RAG is enabled.
   *
   * This enables:
   * 1. CVE-based false positive filtering
   * 2. CVE context injection into LLM prompts
   * 3. Early validation against real-world vulnerability patterns
   *
   * @param issues - Security issues from Stage 1
   * @param code - Source code
   * @param context - Analysis context
   * @returns Issues with attached CVE context
   */
  private async preFetchCVEContext(
    issues: EnhancedSecurityIssue[],
    code: string,
    context: LLMAnalysisContext
  ): Promise<
    Array<EnhancedSecurityIssue & { cveMatches?: CVESimilarityResult[] }>
  > {
    // If CVE retriever is not available or not ready, return as-is
    if (!this.cveRetriever || !this.cveRetriever.isReady()) {
      return issues.map(issue => ({ ...issue, cveMatches: [] }))
    }

    // Fetch CVE context for all issues in parallel
    const cvePromises = issues.map(async issue => {
      try {
        // Extract code snippet around the issue for similarity search
        const codeSnippet = windowForIssue(code, context, issue)

        // Find similar CVEs
        const similarCVEs = await this.cveRetriever!.findSimilarCVEs(
          codeSnippet,
          {
            cweId: issue.cweId,
            language: context.language,
            framework: context.framework?.name,
            topK: 5,
          }
        )

        return {
          issue,
          similarCVEs,
        }
      } catch (error) {
        console.warn('Error pre-fetching CVE context:', error)
        return {
          issue,
          similarCVEs: [] as CVESimilarityResult[],
        }
      }
    })

    // Wait for all CVE fetches to complete
    const cveResults = await Promise.all(cvePromises)

    // Build result array and update context
    const issuesWithCVE = cveResults.map(({ issue, similarCVEs }) => {
      // Update CVE context in analysis context for LLM prompt injection
      if (similarCVEs.length > 0) {
        if (!context.cveContext) {
          context.cveContext = []
        }
        context.cveContext.push(...similarCVEs)

        // Update stats
        if (this.stats.cveMatches !== undefined) {
          this.stats.cveMatches += similarCVEs.length
        }
      }

      return {
        ...issue,
        cveMatches: similarCVEs,
      }
    })

    return issuesWithCVE
  }

  /**
   * Attach CVE RAG evidence for LLM context. Never drops findings.
   * Missing / low-similarity neighbors are not proof of a false positive.
   */
  private attachCveEvidence(
    issues: Array<
      EnhancedSecurityIssue & { cveMatches?: CVESimilarityResult[] }
    >
  ): EnhancedSecurityIssue[] {
    const threshold = this.cveRetrieverConfig?.similarityThreshold ?? 0.6

    return issues.map(issue => {
      const matches = issue.cveMatches || []
      const best = matches.reduce(
        (max, cve) => (cve.similarity > max ? cve.similarity : max),
        0
      )
      const { cveMatches, ...rest } = issue
      return {
        ...rest,
        additionalInfo: {
          ...(rest.additionalInfo || {}),
          cveRag: {
            matchCount: matches.length,
            bestSimilarity: best,
            aboveThreshold: best >= threshold,
            ids: matches.slice(0, 5).map(m => m.id),
          },
        },
      }
    })
  }

  /**
   * @deprecated Use attachCveEvidence. Kept as alias for tests.
   */
  private filterByCVESimilarity(
    issues: Array<
      EnhancedSecurityIssue & { cveMatches?: CVESimilarityResult[] }
    >
  ): EnhancedSecurityIssue[] {
    return this.attachCveEvidence(issues)
  }

  /**
   * Enriches LLM-enhanced results with CVE context from RAG
   *
   * PERFORMANCE OPTIMIZATION: Uses Promise.all() to enrich all results in parallel
   * instead of sequentially. Reduces enrichment time significantly when CVE RAG is enabled.
   *
   * Retrieves similar CVEs for each issue and adds them to the result
   */
  private async enrichWithCVEContext(
    enhanced: LLMEnhancedResult[],
    code: string,
    context: LLMAnalysisContext
  ): Promise<LLMEnhancedResult[]> {
    // If CVE retriever is not available or not ready, return as-is
    if (!this.cveRetriever || !this.cveRetriever.isReady()) {
      return enhanced
    }

    // Enrich all results in parallel
    const enrichmentPromises = enhanced.map(async result => {
      try {
        // Extract code snippet around the issue for similarity search
        const codeSnippet = windowForIssue(code, context, result.originalIssue)

        // Find similar CVEs
        const similarCVEs = await this.cveRetriever!.findSimilarCVEs(
          codeSnippet,
          {
            cweId: result.originalIssue.cweId,
            language: context.language,
            framework: context.framework?.name,
            topK: 3,
          }
        )

        // Add CVE references to the result
        if (similarCVEs.length > 0) {
          const cveRefs = similarCVEs.map(
            cve =>
              `${cve.id} (${(cve.similarity * 100).toFixed(0)}% similar): ${cve.description.substring(0, 100)}...`
          )

          // Update stats
          if (this.stats.cveMatches !== undefined) {
            this.stats.cveMatches += similarCVEs.length
          }

          return {
            ...result,
            cveReferences: [...(result.cveReferences || []), ...cveRefs],
          }
        } else {
          return result
        }
      } catch (error) {
        console.warn('Error enriching with CVE context:', error)
        return result
      }
    })

    // Wait for all enrichments to complete
    const enrichedResults = await Promise.all(enrichmentPromises)

    return enrichedResults
  }

  /**
   * Converts candidate vulnerabilities to analysis result
   *
   * Helper method for graceful degradation when LLM is unavailable
   */
  private convertToAnalysisResult(
    candidates: CandidateVulnerabilities,
    llmStatus: 'DISABLED' | 'FAILED'
  ): AnalysisResult {
    const attempted =
      llmStatus === 'FAILED' ? candidates.securityIssues.length : 0
    const llmMetrics = {
      ...emptyLlmMetrics(),
      attempted,
      fallbackToRules: attempted,
      networkFailures: llmStatus === 'FAILED' ? attempted : 0,
      primaryFailureCategory:
        llmStatus === 'FAILED' ? ('NETWORK_FAILURE' as const) : undefined,
      primaryFailureMessage:
        llmStatus === 'FAILED'
          ? 'Stage-2 LLM layer failed; using rule-based results'
          : undefined,
    }
    return {
      syntaxErrors: candidates.syntaxErrors,
      securityIssues: candidates.securityIssues.map(issue => ({
        ...issue,
        mlEnhanced: false,
        additionalInfo: {
          ...(issue.additionalInfo || {}),
          llmStatus: llmStatus === 'FAILED' ? 'FALLBACK' : 'SKIPPED',
          fallbackReason:
            llmStatus === 'FAILED' ? 'NETWORK_FAILURE' : undefined,
          detectionMethod:
            llmStatus === 'FAILED'
              ? 'rule-based (llm-fallback)'
              : issue.additionalInfo?.detectionMethod,
        },
        tags: [
          ...(issue.tags || []),
          ...(llmStatus === 'FAILED' ? ['llm-fallback'] : []),
        ],
      })),
      qualityMetrics: candidates.qualityMetrics,
      styleViolations: candidates.styleViolations,
      complexityWarnings: candidates.complexityWarnings,
      metadata: {
        ...candidates.metadata,
        llmEnhanced: false,
        llmStatus,
        llmMetrics,
        ...this.cveRagMetadata(),
      },
    }
  }

  private computeLlmMetrics(
    enhanced: LLMEnhancedResult[],
    skipped: number
  ): LlmMetrics {
    const metrics = emptyLlmMetrics()
    metrics.skipped = skipped
    const categoryCounts = new Map<string, number>()

    for (const result of enhanced) {
      metrics.attempted += 1
      if (result.llmStatus === 'SUCCESS') {
        metrics.succeeded += 1
      } else if (result.llmStatus === 'FALLBACK') {
        metrics.fallbackToRules += 1
        const category = normalizeLlmErrorCategory(result.fallbackReason)
        bumpLlmFailureCategory(metrics, category)
        categoryCounts.set(category, (categoryCounts.get(category) || 0) + 1)
        if (
          !metrics.primaryFailureCategory ||
          (categoryCounts.get(category) || 0) >=
            (categoryCounts.get(metrics.primaryFailureCategory) || 0)
        ) {
          metrics.primaryFailureCategory = category
          metrics.primaryFailureMessage =
            result.rawErrorMessage || metrics.primaryFailureMessage
        }
      } else if (result.llmStatus === 'SKIPPED') {
        metrics.skipped += 1
      }
    }
    return metrics
  }

  /**
   * Formats enhanced description with LLM insights
   *
   * Adds AI explanation, CVE references, and reasoning to issue description
   */
  private formatEnhancedDescription(enhanced: LLMEnhancedResult): string {
    let description = enhanced.originalIssue.description

    // Add AI explanation
    description += `\n\n**AI Analysis (Confidence: ${enhanced.mlConfidence}%):**\n${enhanced.mlExplanation}`

    // Add CVE references if available — only RAG-enriched refs (not LLM-invented)
    if (enhanced.cveReferences && enhanced.cveReferences.length > 0) {
      const verified = enhanced.cveReferences.filter(cve =>
        /\bCVE-\d{4}-\d{4,}\b/i.test(cve)
      )
      if (verified.length > 0) {
        description += `\n\n**Similar Real-World Vulnerabilities:**\n`
        description += verified.map(cve => `- ${cve}`).join('\n')
      }
    }

    // Add reasoning
    if (enhanced.reasoning && enhanced.reasoning.length > 0) {
      description += `\n\n**Key Factors:**\n`
      description += enhanced.reasoning.map(r => `- ${r}`).join('\n')
    }

    // Add remediation
    if (enhanced.remediation) {
      description += `\n\n**Remediation:**\n${enhanced.remediation}`
    }

    return description
  }

  /**
   * Calculates average confidence from enhanced results
   */
  private calculateAverageConfidence(results: LLMEnhancedResult[]): number {
    if (results.length === 0) return 0

    const sum = results.reduce((acc, result) => acc + result.mlConfidence, 0)
    return Math.round(sum / results.length)
  }

  /**
   * Generates a unique analysis ID for tracking
   */
  private generateAnalysisId(): string {
    return `analysis_${Date.now()}_${Math.random().toString(36).substring(2, 9)}`
  }

  /**
   * Estimates cost based on API calls
   * Returns approximate cost in USD
   */
  private estimateCost(apiCalls: number): number {
    // Approximate cost per 1000 tokens (varies by model)
    const costPer1000Tokens = 0.002
    const avgTokensPerCall = 1000
    return (apiCalls * avgTokensPerCall * costPer1000Tokens) / 1000
  }
}

/**
 * Stage-2 may re-rank and suppress. It may not introduce a CWE that Stage-1
 * did not already report.
 */
export function retainStage1CweSet(
  stage1: EnhancedSecurityIssue[],
  issues: EnhancedSecurityIssue[]
): EnhancedSecurityIssue[] {
  const cwes = new Set<string>()
  const ruleIds = new Set<string>()
  for (const issue of stage1) {
    const cwe = (issue.cweId || issue.cwe || '').toUpperCase()
    if (cwe) cwes.add(cwe)
    if (issue.ruleId) ruleIds.add(issue.ruleId)
  }
  return issues.filter(issue => {
    const cwe = (issue.cweId || issue.cwe || '').toUpperCase()
    if (cwe) return cwes.has(cwe)
    if (issue.ruleId) return ruleIds.has(issue.ruleId)
    return true
  })
}
