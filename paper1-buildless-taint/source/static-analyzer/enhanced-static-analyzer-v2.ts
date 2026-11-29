/**
 * Enhanced Static Code Analyzer - Two-Stage Hybrid Architecture (2025-2027)
 *
 * This is the main analyzer class implementing a revolutionary two-stage approach:
 *
 * STAGE 1: Deterministic Engine (Always Runs)
 * ──────────────────────────────────────────
 * - High recall (90-95%) rule-based analysis
 * - Pattern matching + Data flow + Taint analysis
 * - Fast, deterministic, no external dependencies
 * - May include false positives
 *
 * STAGE 2: LLM Enhancement Layer (Optional)
 * ──────────────────────────────────────────
 * - AI-powered confidence scoring
 * - 30-50% false positive reduction
 * - Natural-language explanations
 * - CVE context injection
 * - Graceful degradation if unavailable
 *
 * Key Innovation: Optional fast pre-filter (sub-200ms) can skip Stage 1
 * for 98% of clean diffs, dramatically improving CI/CD performance.
 *
 * Implements Requirements:
 * - 1.1-1.5: Multi-layer deterministic analysis
 * - 12.1-12.3: Backward compatibility
 * - 13.1-13.5: LLM enhancement with graceful degradation
 * - 15.1-15.4: Fast pre-filter for CI/CD
 */

import { resolveJavaProperties } from './utils/java-properties'
import { ASTAnalyzer } from './core/ast-analyzer'
import { ContextAnalyzer } from './core/context-analyzer'
import { DataFlowAnalyzer } from './core/data-flow-analyzer'
import {
  CandidateVulnerabilities,
  DeterministicEngine,
} from './core/deterministic-engine'
import { FrameworkDetector } from './core/framework-detector'
import { PatternAnalyzer } from './core/pattern-analyzer'
import { SanitizerRecognizer } from './core/sanitizer-recognizer'
import { TaintAnalyzer } from './core/taint-analyzer'
import { VulnerabilityAggregator } from './core/vulnerability-aggregator'
import { AnalysisResult, IStaticCodeAnalyzer } from './interfaces'
import { LLMEnhancementLayer } from './llm/llm-enhancement-layer'
import {
  CVERetrieverConfig,
  DEFAULT_CVE_CONFIG,
  DEFAULT_LLM_CONFIG,
  DEFAULT_PREFILTER_CONFIG,
  LLMPostProcessorConfig,
  PreFilterConfig,
} from './llm/types'
import { RuleEngine } from './rule-engine'
import { AnalyzerConfiguration, EnhancedSecurityIssue } from './types'
import {
  resolveAndLoadRulePacks,
  listSharedPackVersions,
} from './rules/packs/load-rule-pack'
import {
  applyPackTaintToAnalyzer,
  extractPackTaintOverlays,
  type PackTaintOverlay,
} from './rules/packs/pack-taint'
import { matchAstPatternRulesAsIssues } from './rules/packs/match-ast-patterns'
import type { LoadedRulePack } from './rules/packs/types'
import {
  getDeclaredPackageNamesForPath,
  normalizeFsPath,
} from './utils/declared-packages'
import { getDeclaredPythonPackageNamesForPath } from './utils/declared-python-packages'
import {
  applyCommentSuppressions,
  hallucinatedImportsToFindingsAsync,
  hallucinatedPythonImportsToFindingsAsync,
  loadAliasMatcherForPath,
  loadBuiltinPack,
  matchCompiledRules,
  findAiFloatingPromiseFindings,
  collectPackStage1Findings,
  normalizeStage1Language,
} from '../../../packages/analyzer-rule-packs/src/index'
import type { PackFinding } from '../../../packages/analyzer-rule-packs/src/types'
import path from 'path'
import { publicFindingTitle } from './finding-title'
import { reportSkippedPass } from './utils/analysis-warnings'
import {
  interproceduralDedupeKey,
  reportedLocation,
  runProjectInterprocedural,
} from './interprocedural/project-scan'

function packSeverity(
  severity: PackFinding['severity']
): EnhancedSecurityIssue['severity'] {
  return severity === 'info' ? 'low' : severity
}

function packFindingToEnhancedIssue(
  finding: PackFinding,
  language: string
): EnhancedSecurityIssue {
  const title = publicFindingTitle({
    name: finding.name,
    cweId: finding.cweId,
  })
  return {
    type: title,
    title,
    severity: packSeverity(finding.severity),
    line: finding.line,
    column: finding.column,
    endLine: finding.endLine,
    endColumn: finding.endColumn,
    message: finding.message,
    description: finding.message,
    pattern: finding.matchedText,
    cweId: finding.cweId,
    ruleId: finding.ruleId,
    recommendation: finding.recommendation,
    category: finding.category,
    language,
    confidence: finding.engine === 'regex' ? 0.8 : 0.92,
    codeSnippet: finding.matchedText,
    detectionSources: ['pack-ast'],
    tags: ['tier-1', 'local-pack'],
    rule: {
      id: finding.ruleId,
      name: finding.name,
      severity: packSeverity(finding.severity),
      cweId: finding.cweId,
    },
    additionalInfo: {
      packId: finding.packId,
      packVersion: finding.packVersion,
      engineTier: finding.engineTier,
      source: finding.source,
      engine: finding.engine,
    },
  }
}

/**
 * Analysis Options
 */
export interface AnalysisOptions {
  /** Code diff for pre-filter optimization */
  diff?: string

  /** Configuration overrides for this analysis */
  config?: Partial<AnalyzerConfiguration>

  /**
   * Optional multi-file map for cross-file (P2c) relative-import taint.
   * Keys are path-like ids; `entryPath` selects the file under analysis.
   */
  fileMap?: Map<string, string>

  /** Entry file path key inside `fileMap` (defaults to "entry.js") */
  entryPath?: string

  /** When true, include CONFIGURATION_NOISE SSRF findings (CLI --verbose) */
  verbose?: boolean

  /**
   * Precision mode for Stage-2 deterministic gate.
   * `high` → min_confidence 0.70, severity floor medium, unresolved-import heuristic off when a lockfile is present.
   */
  precisionMode?: 'default' | 'high' | string

  /** Offline/heuristic backend — caps heuristic Critical findings in high precision mode */
  offlineMode?: boolean

  /** Repo has dependency lockfile (package-lock/pnpm-lock/poetry.lock) */
  hasLockfile?: boolean

  /** Path of the file being analyzed, when known (enables path-based rule exclusions) */
  filePath?: string

  /**
   * Frozen ablation letter (`a`–`g`). See `core/ablation.ts`.
   * When set, it selects the data-flow, cross-file, classifier, and precision stages.
   */
  ablation?: string

  /**
   * When false, Stage-1 security issues come only from the shared pack entry
   * (the same rules the IDE runs). The older pattern engine stays available
   * while this is true, and pack findings still win on the same CWE and line.
   */
  legacyPatternEngine?: boolean
}

/**
 * Enhanced Static Code Analyzer - Two-Stage Architecture
 *
 * This class orchestrates the two-stage analysis pipeline:
 * 1. Deterministic Engine (Stage 1) - Always runs
 * 2. LLM Enhancement Layer (Stage 2) - Optional
 *
 * Graceful Degradation: Works perfectly with just Stage 1 if LLM unavailable.
 */
export class EnhancedStaticCodeAnalyzer implements IStaticCodeAnalyzer {
  // Stage 1: Deterministic Engine Components
  private deterministicEngine: DeterministicEngine

  // Stage 2: LLM Enhancement Layer
  private llmLayer: LLMEnhancementLayer

  // Configuration
  private config: AnalyzerConfiguration
  private ruleEngine: RuleEngine
  private loadedPackIds = new Set<string>()
  private packTaintOverlays: PackTaintOverlay[] = []
  private packTaintKey = ''
  private loadedPacksForAst: LoadedRulePack[] = []

  // Individual components (for initialization)
  private patternAnalyzer: PatternAnalyzer
  private dataFlowAnalyzer: DataFlowAnalyzer
  private taintAnalyzer: TaintAnalyzer
  private contextAnalyzer: ContextAnalyzer
  private frameworkDetector: FrameworkDetector
  private sanitizerRecognizer: SanitizerRecognizer
  private vulnerabilityAggregator: VulnerabilityAggregator
  private astAnalyzer: ASTAnalyzer

  constructor(
    config?: Partial<AnalyzerConfiguration>,
    llmConfig?: Partial<LLMPostProcessorConfig>,
    preFilterConfig?: Partial<PreFilterConfig>,
    cveConfig?: Partial<CVERetrieverConfig>
  ) {
    // Set default configuration
    this.config = this.getDefaultConfiguration()

    // Apply user configuration overrides
    if (config) {
      this.config = this.mergeConfiguration(this.config, config)
    }

    // Initialize rule engine
    this.ruleEngine = new RuleEngine()
    this.applyConfigurationToRuleEngine()

    // Initialize all analyzer components
    this.patternAnalyzer = new PatternAnalyzer(this.ruleEngine)
    this.astAnalyzer = new ASTAnalyzer()
    this.dataFlowAnalyzer = new DataFlowAnalyzer()
    this.taintAnalyzer = new TaintAnalyzer(this.config)
    this.contextAnalyzer = new ContextAnalyzer()
    this.frameworkDetector = new FrameworkDetector()
    this.sanitizerRecognizer = new SanitizerRecognizer()
    this.vulnerabilityAggregator = new VulnerabilityAggregator()

    // Apply custom sanitizers
    this.applyCustomSanitizers()

    // Initialize Stage 1: Deterministic Engine
    this.deterministicEngine = new DeterministicEngine(
      this.patternAnalyzer,
      this.dataFlowAnalyzer,
      this.taintAnalyzer,
      this.contextAnalyzer,
      this.frameworkDetector,
      this.sanitizerRecognizer,
      this.vulnerabilityAggregator,
      this.astAnalyzer
    )

    // Packs after taint + DE exist so mode:taint overlays can register
    this.applyRulePacks(this.config)

    // Initialize Stage 2: LLM Enhancement Layer
    const finalLLMConfig = {
      ...DEFAULT_LLM_CONFIG,
      ...llmConfig,
    }
    const finalPreFilterConfig = preFilterConfig
      ? {
          ...DEFAULT_PREFILTER_CONFIG,
          ...preFilterConfig,
        }
      : undefined
    const finalCVEConfig = cveConfig
      ? {
          ...DEFAULT_CVE_CONFIG,
          ...cveConfig,
        }
      : undefined

    this.llmLayer = new LLMEnhancementLayer(
      finalLLMConfig,
      finalPreFilterConfig,
      finalCVEConfig
    )
  }

  /**
   * Performs comprehensive two-stage static analysis
   *
   * Pipeline:
   * 1. Optional: Fast pre-filter (sub-200ms) - Skip analysis if safe
   * 2. Stage 1: Deterministic Engine - High-recall rule-based analysis
   * 3. Stage 2: LLM Enhancement - AI-powered precision improvement
   *
   * Implements Requirements:
   * - 1.1-1.5: Multi-layer analysis
   * - 13.1: LLM-enhanced post-processing
   * - 13.5: Graceful degradation
   * - 15.1-15.4: Fast pre-filter
   *
   * @param code - Source code to analyze
   * @param language - Programming language
   * @param options - Analysis options
   * @returns Complete analysis results
   */
  async analyze(
    code: string,
    language: string,
    options?: AnalysisOptions
  ): Promise<AnalysisResult> {
    // Java: resolve Properties.getProperty("k", fallback) against the project's
    // .properties files (shipped in fileMap) so detectors see the configured value.
    if (language.toLowerCase() === 'java' && options?.fileMap?.size) {
      code = resolveJavaProperties(code, options.fileMap)
    }

    // Apply configuration overrides if provided. Always a per-call copy: the
    // ablation stages below reassign `security` and `taintAnalysis`, and doing
    // that on `this.config` would leave them off for every later analysis.
    const analysisConfig = options?.config
      ? this.mergeConfiguration(this.config, options.config)
      : { ...this.config }

    // P3: load opt-in rule packs for this analysis config
    this.applyRulePacks(analysisConfig)

    // OPTIONAL: Fast pre-filter for diffs (sub-200ms)
    // ───────────────────────────────────────────────
    // Uses lightweight local LLM (7-13B) to quickly check if code is safe
    // Skips full analysis for 98% of clean diffs
    if (options?.diff && this.llmLayer.hasPreFilter()) {
      const preFilterResult = await this.llmLayer.runPreFilter(
        options.diff,
        language
      )

      if (preFilterResult.isSafe && !preFilterResult.shouldAnalyze) {
        return this.emptyResult(
          `Pre-filter: ${preFilterResult.reason} (${preFilterResult.latencyMs}ms)`
        )
      }
    }

    // STAGE 1: Deterministic High-Recall Engine
    // ──────────────────────────────────────────
    // Rule-based analysis with high recall (90-95%)
    // May include false positives - that's expected!
    const { ablationPlan } = await import('./core/ablation')
    const ablation = ablationPlan(options?.ablation)
    if (ablation && !ablation.dataFlow) {
      analysisConfig.security = {
        ...analysisConfig.security,
        enableDataFlowAnalysis: false,
      }
    }
    if (ablation && !ablation.taint) {
      analysisConfig.taintAnalysis = {
        ...analysisConfig.taintAnalysis,
        enabled: false,
      }
      analysisConfig.security = {
        ...analysisConfig.security,
        enableTaintAnalysis: false,
      }
    }

    const crossFile =
      ablation && !ablation.crossFile
        ? undefined
        : options?.fileMap && options.fileMap.size > 0
          ? {
              fileMap: options.fileMap,
              entryPath: options.entryPath || 'entry.js',
            }
          : undefined

    const candidates: CandidateVulnerabilities =
      await this.deterministicEngine.analyze(
        code,
        language,
        analysisConfig,
        crossFile
      )

    const packIssues = await this.sharedPackStage1Issues(code, language)
    if (options?.legacyPatternEngine === false) {
      candidates.securityIssues = packIssues
    } else {
      const packByKey = new Map(
        packIssues.map(issue => [
          interproceduralDedupeKey(
            issue.cweId || issue.cwe || issue.ruleId || '',
            issue.filePath || '',
            issue.line
          ),
          issue,
        ])
      )
      const legacyKept = (candidates.securityIssues || []).filter(issue => {
        const key = interproceduralDedupeKey(
          issue.cweId || issue.cwe || issue.ruleId || '',
          issue.filePath || '',
          issue.line
        )
        const packIssue = packByKey.get(key)
        if (!packIssue) return true
        const extra = (issue.detectionSources || []).filter(
          source => !packIssue.detectionSources?.includes(source)
        )
        if (extra.length) {
          packIssue.detectionSources = [
            ...(packIssue.detectionSources || []),
            ...extra,
          ]
        }
        if (issue.dataFlow && !packIssue.dataFlow) {
          packIssue.dataFlow = issue.dataFlow
        }
        return false
      })
      candidates.securityIssues = [...packIssues, ...legacyKept]
    }

    // Passes that threw and were skipped; returned in metadata.analysisWarnings
    // so a degraded analysis is visible instead of looking like a clean one.
    const analysisWarnings: string[] = []
    const analysisFilePath = options?.filePath || options?.entryPath

    // JS/TS ast-pattern and pack taint overlays are included in sharedPackStage1Issues.
    const jsLangs = new Set([
      'javascript',
      'typescript',
      'js',
      'ts',
      'jsx',
      'tsx',
      'mjs',
      'cjs',
    ])
    if (
      this.loadedPacksForAst.length &&
      (language.toLowerCase() === 'python' || language.toLowerCase() === 'py')
    ) {
      try {
        const { parsePythonToASTNode } = await import(
          './utils/python-ast-adapter'
        )
        const root = await parsePythonToASTNode(code)
        const astIssues = matchAstPatternRulesAsIssues(
          root as never,
          code,
          language,
          this.loadedPacksForAst
        )
        candidates.securityIssues.push(...astIssues)
      } catch (err) {
        analysisWarnings.push(
          reportSkippedPass('python ast-pattern', err, analysisFilePath)
        )
      }
    } else if (
      this.loadedPacksForAst.length &&
      language.toLowerCase() === 'java'
    ) {
      try {
        const { parseJavaToASTNode } = await import('./utils/java-ast-adapter')
        const root = await parseJavaToASTNode(code)
        const astIssues = matchAstPatternRulesAsIssues(
          root as never,
          code,
          language,
          this.loadedPacksForAst
        )
        candidates.securityIssues.push(...astIssues)
      } catch (err) {
        analysisWarnings.push(
          reportSkippedPass('java ast-pattern', err, analysisFilePath)
        )
      }
    }

    // AI-code: dedicated surface pass (bypass Stage-1 pattern budget) +
    // undeclared imports vs nearest package.json / requirements (optional registry for npm)
    const wantsAiCode =
      this.loadedPackIds.has('jokalala.ai-code') ||
      (analysisConfig.rulePacks || []).some(p => p.id === 'jokalala.ai-code')
    const langLower = language.toLowerCase()
    const isJsLang = jsLangs.has(langLower)
    const isPyLang = langLower === 'python' || langLower === 'py'
    if (wantsAiCode && (isJsLang || isPyLang)) {
      try {
        const aiPack = loadBuiltinPack('jokalala.ai-code')
        const packVersion = aiPack.manifest.version || '1.3.0'
        const surface = matchCompiledRules(
          code,
          aiPack.compiled,
          langLower === 'py' ? 'python' : langLower
        )
        const floating = isJsLang
          ? findAiFloatingPromiseFindings(code, {
              fileName: options?.entryPath
                ? normalizeFsPath(options.entryPath)
                : undefined,
              language: langLower,
              packVersion: aiPack.manifest.version || '1.3.0',
            })
          : []
        for (const hit of [...surface, ...floating]) {
          candidates.securityIssues.push({
            type: hit.name,
            severity: hit.severity as import('./types').Severity,
            line: hit.line,
            column: hit.column,
            endLine: hit.endLine,
            endColumn: hit.endColumn,
            description: hit.message,
            pattern: hit.matchedText,
            cweId: hit.cweId,
            ruleId: `pack:jokalala.ai-code/${hit.ruleId}`,
            recommendation: hit.recommendation,
            category: 'ai-heuristic',
            confidence: hit.engine === 'ast' ? 0.55 : 0.45,
            codeSnippet: hit.matchedText,
            falsePositiveLikelihood: hit.engine === 'ast' ? 0.35 : 0.45,
            additionalInfo: {
              packId: hit.packId,
              packVersion: hit.packVersion || packVersion,
              provenanceHeuristic: true,
              confidenceLabel: 'ai-heuristic',
            },
            detectionSources: ['ai-heuristic'],
          })
        }
      } catch (err) {
        console.warn(
          '[EnhancedStaticCodeAnalyzer] ai-code surface pass skipped:',
          err instanceof Error ? err.message : err
        )
      }

      const pathHint = options?.entryPath
        ? normalizeFsPath(options.entryPath)
        : undefined

      if (isJsLang) {
        let declared = pathHint ? getDeclaredPackageNamesForPath(pathHint) : []
        if (declared.length === 0 && process.env.JOKALALA_REPO_ROOT) {
          declared = getDeclaredPackageNamesForPath(
            path.join(process.env.JOKALALA_REPO_ROOT, 'package.json')
          )
        }
        if (declared.length === 0) {
          declared = getDeclaredPackageNamesForPath(
            path.join(process.cwd(), 'package.json')
          )
        }
        if (declared.length > 0) {
          try {
            const aiPack = this.loadedPacksForAst.find(
              p => p.manifest.id === 'jokalala.ai-code'
            )
            const packVersion = aiPack?.manifest.version || '1.3.0'
            const aliasMatcher = loadAliasMatcherForPath(
              pathHint || process.env.JOKALALA_REPO_ROOT || process.cwd()
            )
            const hallu = await hallucinatedImportsToFindingsAsync(
              code,
              declared,
              'jokalala.ai-code',
              packVersion,
              aliasMatcher
            )
            for (const hit of hallu) {
              candidates.securityIssues.push({
                type: 'ai_heuristic',
                severity: hit.severity as import('./types').Severity,
                line: hit.line,
                column: hit.column,
                endLine: hit.endLine,
                endColumn: hit.endColumn,
                description: hit.message,
                pattern: hit.matchedText,
                cweId: hit.cweId,
                ruleId: `pack:jokalala.ai-code/${hit.ruleId}`,
                recommendation: hit.recommendation,
                category: 'ai-heuristic',
                confidence: 0.45,
                codeSnippet: hit.matchedText,
                falsePositiveLikelihood: 0.45,
                additionalInfo: {
                  packId: hit.packId,
                  packVersion: hit.packVersion,
                  provenanceHeuristic: true,
                  confidenceLabel: 'ai-heuristic',
                },
                detectionSources: ['ai-heuristic'],
              })
            }
          } catch (err) {
            console.warn(
              '[EnhancedStaticCodeAnalyzer] hallucinated-import pass skipped:',
              err instanceof Error ? err.message : err
            )
          }
        }
      } else if (isPyLang) {
        let declaredPy = pathHint
          ? getDeclaredPythonPackageNamesForPath(pathHint)
          : []
        if (declaredPy.length === 0 && process.env.JOKALALA_REPO_ROOT) {
          declaredPy = getDeclaredPythonPackageNamesForPath(
            path.join(process.env.JOKALALA_REPO_ROOT, 'requirements.txt')
          )
        }
        if (declaredPy.length === 0) {
          declaredPy = getDeclaredPythonPackageNamesForPath(
            path.join(process.cwd(), 'requirements.txt')
          )
        }
        if (declaredPy.length > 0) {
          try {
            const aiPack = this.loadedPacksForAst.find(
              p => p.manifest.id === 'jokalala.ai-code'
            )
            const packVersion = aiPack?.manifest.version || '1.3.0'
            const hallu = await hallucinatedPythonImportsToFindingsAsync(
              code,
              declaredPy,
              'jokalala.ai-code',
              packVersion
            )
            for (const hit of hallu) {
              candidates.securityIssues.push({
                type: 'ai_heuristic',
                severity: hit.severity as import('./types').Severity,
                line: hit.line,
                column: hit.column,
                endLine: hit.endLine,
                endColumn: hit.endColumn,
                description: hit.message,
                pattern: hit.matchedText,
                cweId: hit.cweId,
                ruleId: `pack:jokalala.ai-code/${hit.ruleId}`,
                recommendation: hit.recommendation,
                category: 'ai-heuristic',
                confidence: 0.45,
                codeSnippet: hit.matchedText,
                falsePositiveLikelihood: 0.45,
                additionalInfo: {
                  packId: hit.packId,
                  packVersion: hit.packVersion,
                  provenanceHeuristic: true,
                  confidenceLabel: 'ai-heuristic',
                },
                detectionSources: ['ai-heuristic'],
              })
            }
          } catch (err) {
            console.warn(
              '[EnhancedStaticCodeAnalyzer] python hallucinated-import pass skipped:',
              err instanceof Error ? err.message : err
            )
          }
        }
      }
    }

    // jokalala.secrets: entropy + keyword-context pass for secrets with no
    // vendor prefix. Bespoke code (not RuleEngine) — entropy scoring and a
    // continuous confidence formula can't be expressed as a JSON regex rule.
    if (
      this.loadedPackIds.has('jokalala.secrets') &&
      (isJsLang || isPyLang || langLower === 'java')
    ) {
      try {
        const { detectEntropySecrets } = await import(
          './utils/secrets-entropy-detector'
        )
        const { blankOutComments } = await import('./utils/comment-safe-text')
        // Comment-blank first - otherwise javadoc/docstring EXAMPLE values
        // (e.g. "accessTokenSecret": "base64_encoded_secret_key" shown as
        // sample JSON in a class doc comment) get scanned as real secrets.
        for (const hit of detectEntropySecrets(blankOutComments(code))) {
          candidates.securityIssues.push({
            type: 'hardcoded_secret_entropy',
            severity: hit.severity as import('./types').Severity,
            line: hit.line,
            column: hit.column,
            endLine: hit.endLine,
            endColumn: hit.endColumn,
            description: `Possible hardcoded secret (high-entropy string near "${hit.keyword.term}")`,
            pattern: hit.matchedTextRedacted,
            cweId: 'CWE-798',
            ruleId: `pack:jokalala.secrets/entropy-${hit.keyword.tier}`,
            recommendation:
              'Move secrets to environment configuration or a vault; rotate if exposed',
            category: 'data_exposure',
            confidence: hit.confidence,
            codeSnippet: hit.matchedTextRedacted,
            falsePositiveLikelihood: 1 - hit.confidence,
            additionalInfo: {
              packId: 'jokalala.secrets',
              provenanceHeuristic: true,
              confidenceLabel: 'entropy-heuristic',
              entropy: hit.entropy,
              entropyNormalized: hit.entropyNormalized,
              charset: hit.charset,
              keywordMatched: hit.keyword.term,
              keywordTier: hit.keyword.tier,
            },
            detectionSources: ['entropy-heuristic'],
          })
        }
      } catch (err) {
        console.warn(
          '[EnhancedStaticCodeAnalyzer] entropy secrets pass skipped:',
          err instanceof Error ? err.message : err
        )
      }

      // The entropy pass above can flag the same literal secret that a
      // jokalala.secrets pattern rule (e.g. google-api-key) already flagged
      // via DeterministicEngine — that dedup ran before this push, so it
      // never saw these. Re-run it now that both are in the list.
      candidates.securityIssues =
        this.vulnerabilityAggregator.mergeDuplicateSecrets(
          candidates.securityIssues || []
        )
    }

    // Test/story files legitimately contain mock secrets/fixtures — CWE-798
    // findings there are noise, not real leaked credentials.
    if (
      options?.filePath &&
      /\.(?:spec|test|stories)\.tsx?$/.test(options.filePath)
    ) {
      candidates.securityIssues = (candidates.securityIssues || []).filter(
        issue => issue.cweId !== 'CWE-798'
      )
    }

    // Comment suppressions BEFORE Stage-2 so muted lines never spend LLM budget.
    const { kept: preLlmIssues, suppressed: earlySuppressed } =
      applyCommentSuppressions(candidates.securityIssues || [], code)

    const { applySsrfTriageToIssues } = await import('./utils/ssrf-triage')
    const ssrfTriaged = applySsrfTriageToIssues(preLlmIssues, code, {
      includeConfigurationNoise: options?.verbose === true,
    })

    // Stage-2 deterministic precision gate (DFG/triage enrichment + FP classifiers)
    const { applyPrecisionGate } = await import('./core/precision-gate')
    const precisionMode = ablation
      ? ablation.precisionHigh
        ? 'high'
        : 'default'
      : (options?.precisionMode ?? 'default')
    const precisionGated = applyPrecisionGate(ssrfTriaged.kept, code, {
      mode: precisionMode,
      config:
        ablation && !ablation.classifiers
          ? { stage2FpFilter: false, mode: precisionMode === 'high' ? 'high' : 'default' }
          : undefined,
      language,
      offlineMode: options?.offlineMode === true,
      hasLockfile: options?.hasLockfile,
      entryPath: options?.entryPath,
    })
    candidates.securityIssues = precisionGated.kept

    // Python: flow-sensitive gate — drop flow-dependent findings whose sink
    // only ever consumes constants / sanitized values (constant overwrite,
    // dead branches, validation guards). Unknown data is always kept.
    let pythonFlowGated = 0
    if (language === 'python' && (!ablation || ablation.classifiers)) {
      const { applyPythonFlowGate } = await import('./utils/python-flow')
      const gated = applyPythonFlowGate(
        candidates.securityIssues || [],
        code,
        crossFile
      )
      candidates.securityIssues = gated.kept
      pythonFlowGated = gated.dropped.length
    }

    // STAGE 2: Optional LLM High-Precision Layer (Pro/Enterprise — LLM re-rank only)
    // Rule/safe-twin FP filters and comment suppressions apply to all tiers.
    const finalResult = await this.llmLayer.enhance(candidates, code, {
      language,
      framework: candidates.framework
        ? {
            name: candidates.framework.name,
            version: candidates.framework.version,
          }
        : undefined,
      dataFlow: candidates.taintFlow?.[0]
        ? {
            sources: [candidates.taintFlow[0].source.variable],
            sinks: [candidates.taintFlow[0].sink.function],
            path: candidates.taintFlow[0].path.map(p => p.variable),
          }
        : undefined,
      taintFlow: candidates.taintFlow?.[0]
        ? {
            source: candidates.taintFlow[0].source.variable,
            sink: candidates.taintFlow[0].sink.function,
            pathLength: candidates.taintFlow[0].path.length,
            sanitized: candidates.taintFlow[0].sanitized,
            sanitizers: candidates.taintFlow[0].sanitizers,
          }
        : undefined,
      filePath: analysisFilePath,
      relatedFiles: options?.fileMap
        ? [...options.fileMap.entries()]
            .filter((entry): entry is [string, string] =>
              Boolean(entry[0] && entry[1])
            )
            .map(([path, content]) => ({ path, content }))
        : undefined,
    })

    // Late pass: suppress any LLM-introduced lines that still match ignore comments.
    const { kept: keptIssues, suppressed: lateSuppressed } =
      applyCommentSuppressions(finalResult.securityIssues || [], code)
    const suppressedCount = earlySuppressed.length + lateSuppressed.length

    const interprocedural = this.mergeInterproceduralFindings(
      keptIssues,
      options,
      language
    )

    // Warnings from the deterministic engine's passes plus this method's own.
    const engineWarnings = (
      candidates.metadata as { analysisWarnings?: string[] } | undefined
    )?.analysisWarnings
    const allAnalysisWarnings = [...(engineWarnings ?? []), ...analysisWarnings]
    const parseFailed = candidates.metadata.parseFailed === true
    const parseError = candidates.metadata.parseError

    // Add language, framework, and pack versions for parity / hybrid merge
    const packVersions = listSharedPackVersions()
    const securityIssues = this.applyCweConfiguration(interprocedural.issues)
    return {
      ...finalResult,
      securityIssues,
      issues: securityIssues,
      metadata: {
        ...finalResult.metadata,
        ...(allAnalysisWarnings.length > 0
          ? { analysisWarnings: allAnalysisWarnings }
          : {}),
        ...(parseFailed ? { parseFailed: true, parseError } : {}),
        ...(typeof candidates.metadata.taintDepthTruncations === 'number'
          ? {
              taintDepthTruncations: candidates.metadata.taintDepthTruncations,
            }
          : {}),
        suppressedByComments: suppressedCount,
        suppressedByCommentsEarly: earlySuppressed.length,
        suppressedByCommentsLate: lateSuppressed.length,
        suppressedSsrfConfigurationNoise: ssrfTriaged.suppressed.length,
        precisionGateSuppressed: precisionGated.suppressed.length,
        pythonFlowGated,
        precisionGateEnriched: precisionGated.enriched,
        precisionMode: options?.precisionMode ?? 'default',
        language,
        framework: candidates.framework
          ? {
              name: candidates.framework.name,
              version: candidates.framework.version,
              confidence: candidates.framework.confidence,
            }
          : undefined,
        rulePackVersions: packVersions,
        loadedRulePackIds: [...this.loadedPackIds],
        interproceduralTruncated: interprocedural.truncated,
        interproceduralTruncationReasons: interprocedural.truncationReasons,
      },
    }
  }

  /**
   * One call-graph pass over options.fileMap. Single-file requests omit the map
   * and skip this. A time-budget miss keeps the per-file issues already in `issues`.
   */
  private mergeInterproceduralFindings(
    issues: EnhancedSecurityIssue[],
    options: AnalysisOptions | undefined,
    language: string
  ): {
    issues: EnhancedSecurityIssue[]
    truncated: boolean
    truncationReasons: string[]
  } {
    const fileMap = options?.fileMap
    if (!fileMap || fileMap.size === 0) {
      return { issues, truncated: false, truncationReasons: [] }
    }
    // This call-graph engine is JS/TS-only (languageForMap never yields anything else), so on a
    // Python map it would parse .py files as JavaScript (~1s per file) and find nothing. Python
    // cross-file resolution lives in utils/python-flow.ts and has already run by this point.
    // TODO(java): the same applies to Java file maps (build_java_sibling_map sends .java files, but
    // languageForMap() only knows js/ts, so this pass parses them as JavaScript). Measure the per-file
    // cost and skip it for java too once the Java cross-file engine is confirmed not to depend on it.
    if (language === 'python') {
      return { issues, truncated: false, truncationReasons: [] }
    }

    let scan: ReturnType<typeof runProjectInterprocedural>
    try {
      scan = runProjectInterprocedural(fileMap)
    } catch (err) {
      console.warn(
        '[EnhancedStaticCodeAnalyzer] interprocedural pass skipped:',
        err instanceof Error ? err.message : err
      )
      return { issues, truncated: false, truncationReasons: [] }
    }

    const entryPath = (options?.entryPath || 'entry.js').replace(/\\/g, '/')
    const seen = new Set<string>()
    for (const issue of issues) {
      const cwe = issue.cweId || issue.cwe || ''
      if (!cwe) continue
      seen.add(
        interproceduralDedupeKey(cwe, issue.filePath || entryPath, issue.line)
      )
    }

    const merged = [...issues]
    for (const finding of scan.findings) {
      const loc = reportedLocation(finding)
      const key = interproceduralDedupeKey(
        finding.cweId,
        loc.filePath,
        loc.line
      )
      if (seen.has(key)) continue
      seen.add(key)
      merged.push({
        type: finding.sinkType,
        severity: finding.severity,
        line: loc.line,
        column: loc.column,
        message: finding.message,
        description: finding.message,
        cweId: finding.cweId,
        ruleId: `interprocedural:${finding.cweId}`,
        filePath: loc.filePath,
        recommendation:
          'Validate or parameterize untrusted data before it reaches the sink. The call chain is in the finding message.',
        language,
        tags: ['interprocedural'],
        codeSnippet: finding.matchedCallText,
      })
    }

    return {
      issues: merged,
      truncated: scan.truncated,
      truncationReasons: scan.truncationReasons,
    }
  }

  /**
   * Returns empty result for pre-filtered safe code
   */
  private emptyResult(reason: string): AnalysisResult {
    return {
      syntaxErrors: [],
      securityIssues: [],
      issues: [],
      qualityMetrics: {
        linesOfCode: 0,
        nonEmptyLines: 0,
        commentLines: 0,
        cyclomaticComplexity: 1,
        cognitiveComplexity: 1,
        maxNestingDepth: 0,
        functionCount: 0,
        averageFunctionLength: 0,
        maintainabilityIndex: 100,
      },
      styleViolations: [],
      complexityWarnings: [],
      metadata: {
        analysisTime: 0,
        preFilterReason: reason,
      },
    }
  }

  /**
   * Gets default analyzer configuration
   */
  private getDefaultConfiguration(): AnalyzerConfiguration {
    return {
      enabledCWEs: [],
      disabledCWEs: [],
      severityOverrides: {},
      customSanitizers: [],
      frameworkProfile: 'auto',
      // CI default: code-flaw findings only (not Express helmet/CORS advice)
      includeHardeningChecks: false,
      includeQualityChecks: false,
      includeCostImpact: undefined,
      taintAnalysis: {
        enabled: true,
        maxDepth: 12,
        trackThroughFunctions: true,
      },
      performance: {
        enableCaching: true,
        parallelAnalysis: true,
        maxMemoryMB: 500,
      },
    }
  }

  /**
   * Merges configuration with proper deep merging
   */
  private mergeConfiguration(
    base: AnalyzerConfiguration,
    override: Partial<AnalyzerConfiguration>
  ): AnalyzerConfiguration {
    const taintFromSecurity =
      override.security?.enableTaintAnalysis !== undefined
        ? { enabled: override.security.enableTaintAnalysis }
        : undefined
    const taintDepthFromSecurity =
      override.security?.maxTaintDepth !== undefined
        ? { maxDepth: override.security.maxTaintDepth }
        : undefined

    return {
      enabledCWEs: override.enabledCWEs ?? base.enabledCWEs,
      disabledCWEs: override.disabledCWEs ?? base.disabledCWEs,
      severityOverrides: {
        ...base.severityOverrides,
        ...override.severityOverrides,
      },
      customSanitizers: [
        ...base.customSanitizers,
        ...(override.customSanitizers || []),
      ],
      frameworkProfile: override.frameworkProfile ?? base.frameworkProfile,
      includeHardeningChecks:
        override.includeHardeningChecks ?? base.includeHardeningChecks,
      includeQualityChecks:
        override.includeQualityChecks ?? base.includeQualityChecks,
      includeCostImpact: override.includeCostImpact ?? base.includeCostImpact,
      taintAnalysis: {
        ...base.taintAnalysis,
        ...taintFromSecurity,
        ...taintDepthFromSecurity,
        ...override.taintAnalysis,
      },
      performance: {
        ...base.performance,
        ...override.performance,
      },
      security: {
        ...base.security,
        ...override.security,
      },
      quality: {
        ...base.quality,
        ...override.quality,
      },
      mlEnabled: override.mlEnabled ?? base.mlEnabled,
      feedbackEnabled: override.feedbackEnabled ?? base.feedbackEnabled,
      rulePacks: override.rulePacks ?? base.rulePacks,
    }
  }

  /**
   * Precision-profile pack Stage-1, or the request's explicit packs.
   * Rule ids match LocalDeterministicEngine (bare pack rule id, not a pack: prefix).
   */
  private async sharedPackStage1Issues(
    code: string,
    language: string
  ): Promise<EnhancedSecurityIssue[]> {
    const lang = normalizeStage1Language(language)
    const jsLangs = new Set(['javascript', 'typescript'])
    let ast: unknown = null
    if (jsLangs.has(lang)) {
      try {
        const babelParser = await import('@babel/parser')
        ast = babelParser.parse(code, {
          sourceType: 'unambiguous',
          errorRecovery: true,
          plugins: [
            'jsx',
            ...(lang === 'typescript' ? (['typescript'] as const) : []),
            'classProperties',
            'optionalChaining',
            'nullishCoalescingOperator',
            'dynamicImport',
            'topLevelAwait',
          ],
        })
      } catch (err) {
        console.warn(
          '[EnhancedStaticCodeAnalyzer] shared Stage-1 parse skipped:',
          err instanceof Error ? err.message : err
        )
      }
    }

    const explicitPacks = this.loadedPacksForAst.flatMap(pack => {
      try {
        return [loadBuiltinPack(pack.manifest.id)]
      } catch {
        return []
      }
    })
    const stage1 = collectPackStage1Findings({
      code,
      language: lang,
      ...(explicitPacks.length ? { packs: explicitPacks } : {}),
      ast: ast as never,
    })
    return [...stage1.surface, ...stage1.packTaint, ...stage1.astPattern].map(
      finding => packFindingToEnhancedIssue(finding, lang)
    )
  }

  /**
   * P3/P4b: sync versioned JSON rule packs into the RuleEngine for this request.
   * Packs not listed in `config.rulePacks` are unloaded so the shared production
   * analyzer does not leak pack rules across tenants/requests.
   * Also applies `mode: taint` overlays to the taint analyzer.
   */
  private applyRulePacks(config: AnalyzerConfiguration): void {
    const wantedIds = new Set((config.rulePacks || []).map(p => p.id))
    for (const id of [...this.loadedPackIds]) {
      if (!wantedIds.has(id)) {
        this.ruleEngine.removeRulesByPackId(id)
        this.loadedPackIds.delete(id)
      }
    }

    let packs: ReturnType<typeof resolveAndLoadRulePacks> = []
    if (config.rulePacks?.length) {
      try {
        packs = resolveAndLoadRulePacks(config.rulePacks)
        for (const pack of packs) {
          const id = pack.manifest.id
          // AI-code regex surface is handled by a dedicated matchCompiledRules
          // pass (budget-safe). Keep it out of RuleEngine to avoid duplicate hits.
          if (id === 'jokalala.ai-code') {
            this.ruleEngine.removeRulesByPackId(id)
            this.loadedPackIds.add(id)
            if (pack.warnings.length) {
              console.warn(
                `[EnhancedStaticCodeAnalyzer] Pack ${id} warnings:`,
                pack.warnings
              )
            }
            continue
          }
          if (this.loadedPackIds.has(id)) continue
          this.ruleEngine.loadRules(pack.rules)
          this.loadedPackIds.add(id)
          if (pack.warnings.length) {
            console.warn(
              `[EnhancedStaticCodeAnalyzer] Pack ${id} warnings:`,
              pack.warnings
            )
          }
        }
      } catch (err) {
        console.warn(
          '[EnhancedStaticCodeAnalyzer] Rule pack load failed:',
          err instanceof Error ? err.message : err
        )
      }
    }

    const overlays = packs.flatMap(p => extractPackTaintOverlays(p.manifest))
    this.loadedPacksForAst = packs
    const key = overlays
      .map(o => `${o.packId}/${o.ruleId}@${o.packVersion}`)
      .sort()
      .join('|')
    this.packTaintOverlays = overlays
    if (key === this.packTaintKey) return
    this.packTaintKey = key

    if (!this.taintAnalyzer) return
    this.taintAnalyzer = new TaintAnalyzer(this.config)
    applyPackTaintToAnalyzer(this.taintAnalyzer, overlays)
    this.applyCustomSanitizers()
    this.deterministicEngine?.setTaintAnalyzer(this.taintAnalyzer)
  }

  /**
   * Pack and language passes do not consult the rule engine's enabled flag.
   * Drop disabled CWEs and apply severity overrides on the final issue list.
   */
  private applyCweConfiguration<T extends { cweId?: string; severity: string }>(
    issues: T[]
  ): T[] {
    const disabled = new Set(this.config.disabledCWEs || [])
    return issues
      .filter(issue => !issue.cweId || !disabled.has(issue.cweId))
      .map(issue => {
        const override = issue.cweId
          ? this.config.severityOverrides[issue.cweId]
          : undefined
        return override ? { ...issue, severity: override } : issue
      })
  }

  /**
   * Applies configuration to rule engine
   */
  private applyConfigurationToRuleEngine(): void {
    if (this.config.enabledCWEs.length > 0) {
      const allRules = this.ruleEngine.getActiveRules()
      allRules.forEach(rule => {
        this.ruleEngine.updateRule(rule.cweId, { enabled: false })
      })

      this.config.enabledCWEs.forEach(cweId => {
        const rule = this.ruleEngine.getRule(cweId)
        if (rule) {
          this.ruleEngine.updateRule(cweId, { enabled: true })
        }
      })
    }

    this.config.disabledCWEs.forEach(cweId => {
      const rule = this.ruleEngine.getRule(cweId)
      if (rule) {
        this.ruleEngine.updateRule(cweId, { enabled: false })
      }
    })

    Object.entries(this.config.severityOverrides).forEach(
      ([cweId, severity]) => {
        const rule = this.ruleEngine.getRule(cweId)
        if (rule) {
          this.ruleEngine.updateRule(cweId, { severity })
        }
      }
    )
  }

  /**
   * Applies custom sanitizers to sanitizer recognizer
   */
  private applyCustomSanitizers(): void {
    this.config.customSanitizers.forEach(sanitizer => {
      this.sanitizerRecognizer.addSanitizer(sanitizer)
    })
  }

  /**
   * Updates analyzer configuration at runtime
   */
  public updateConfiguration(config: Partial<AnalyzerConfiguration>): void {
    this.config = this.mergeConfiguration(this.config, config)
    this.taintAnalyzer = new TaintAnalyzer(this.config)
    this.packTaintKey = '' // force pack taint re-apply onto fresh analyzer
    this.applyConfigurationToRuleEngine()
    this.applyRulePacks(this.config)
    this.applyCustomSanitizers()
    this.deterministicEngine.setTaintAnalyzer(this.taintAnalyzer)
  }

  /**
   * Gets current analyzer configuration
   */
  public getConfiguration(): AnalyzerConfiguration {
    return {
      enabledCWEs: [...this.config.enabledCWEs],
      disabledCWEs: [...this.config.disabledCWEs],
      severityOverrides: { ...this.config.severityOverrides },
      customSanitizers: [...this.config.customSanitizers],
      frameworkProfile: this.config.frameworkProfile,
      includeHardeningChecks: this.config.includeHardeningChecks,
      includeQualityChecks: this.config.includeQualityChecks,
      includeCostImpact: this.config.includeCostImpact,
      taintAnalysis: { ...this.config.taintAnalysis },
      performance: { ...this.config.performance },
      mlEnabled: this.config.mlEnabled,
      feedbackEnabled: this.config.feedbackEnabled,
      rulePacks: this.config.rulePacks
        ? this.config.rulePacks.map(p => ({ ...p }))
        : undefined,
    }
  }

  /**
   * Gets LLM enhancement statistics
   */
  public getLLMStats() {
    return this.llmLayer.getStats()
  }

  /**
   * Resets LLM statistics
   */
  public resetLLMStats(): void {
    this.llmLayer.resetStats()
  }
}
