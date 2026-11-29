/**
 * Deterministic Analysis Engine - Stage 1 of Two-Stage Architecture
 *
 * This is the core deterministic analyzer that runs rule-based analysis
 * with high recall (90-95%). It may produce false positives which are
 * filtered by the optional Stage 2 LLM Enhancement Layer.
 *
 * Components:
 * - Pattern Analyzer: Regex-based vulnerability detection
 * - Data Flow Analyzer: Variable assignment tracking
 * - Taint Analyzer: Source-to-sink taint propagation
 * - Context Analyzer: Execution context detection
 * - Sanitizer Recognizer: Sanitization function recognition
 * - Framework Detector: Framework-specific patterns
 * - Vulnerability Aggregator: Deduplication and prioritization
 *
 * Implements Requirements:
 * - 1.1: Multi-layer analysis with pattern matching, data flow, taint analysis
 * - 1.2: Data flow analysis to track variable assignments
 * - 1.3: Taint analysis to identify untrusted data flows
 * - 1.4: AST analysis to understand code structure
 * - 13.1: LLM-enhanced post-processing (provides input to Stage 2)
 */

import {
  ComplexityWarning,
  QualityMetrics,
  StyleViolation,
  SyntaxError,
} from '../interfaces'
import {
  AnalysisContext,
  AnalyzerConfiguration,
  DataFlowGraph,
  EnhancedSecurityIssue,
  FrameworkInfo,
  TaintFlow,
} from '../types'
import { ASTAnalyzer } from './ast-analyzer'
import { parseFailureRecord } from './data-flow-analyzer'
import { ContextAnalyzer } from './context-analyzer'
import { runLanguageSpecificAnalysis } from '../languages/language-specific-analyzer'
import { DataFlowAnalyzer } from './data-flow-analyzer'
import { FrameworkDetector } from './framework-detector'
import { PatternAnalyzer } from './pattern-analyzer'
import { SanitizerRecognizer } from './sanitizer-recognizer'
import { TaintAnalyzer } from './taint-analyzer'
import { VulnerabilityAggregator } from './vulnerability-aggregator'
import { shouldSuppressSafeTwin } from '../utils/safe-twin-suppressions'
import { preferConfirmedSinkWithinMethod } from '../utils/java-finding-dedupe'
import {
  findChildProcessInjections,
  findUnsignedTypedArrayUnderflow,
  isJsFamily,
} from '../utils/js-precision-guards'
import { findNextReactIssues } from '../utils/next-react-checks'
import { shouldSuppressTypeAware } from '../utils/type-aware-suppressions'
import {
  collectRelativeImports,
  expandNestedImportedFunctions,
  resolveImportedFunctions,
} from './cross-file-module-graph'
import { collectLocalCallSites } from './file-local-call-graph'
import { reportSkippedPass } from '../utils/analysis-warnings'
import { isJavaNonHtmlResponse } from '../utils/java-injection-guards'

/**
 * Candidate Vulnerabilities - Output of Stage 1 (Deterministic Engine)
 *
 * High-recall findings from rule-based analysis that will be sent to
 * Stage 2 (LLM Enhancement Layer) for confidence scoring and FP reduction.
 */
export interface CandidateVulnerabilities {
  /** Security issues detected by deterministic analyzers */
  securityIssues: EnhancedSecurityIssue[]

  /** Framework information detected */
  framework?: FrameworkInfo

  /** Data flow graph built during analysis */
  dataFlow: DataFlowGraph

  /** Taint flows detected (if taint analysis enabled) */
  taintFlow?: TaintFlow[]

  /** Syntax errors found */
  syntaxErrors: SyntaxError[]

  /** Code quality metrics */
  qualityMetrics: QualityMetrics

  /** Style violations */
  styleViolations: StyleViolation[]

  /** Complexity warnings */
  complexityWarnings: ComplexityWarning[]

  /** Analysis metadata */
  metadata: {
    analysisTime: number
    configuration: AnalyzerConfiguration
    analysisWarnings?: string[]
    /** True when the data-flow graph is empty because parsing failed. */
    parseFailed?: boolean
    parseError?: string
    /** Sums of per-file task time. Not a wall-clock split when files overlap. */
    stageMs?: { parse: number; dfg: number; taint: number; pattern: number }
    taintDepthTruncations?: number
    hasParseErrors?: boolean
    parseErrorCount?: number
    unparsedFiles?: string[]
  }
}

/**
 * Deterministic Analysis Engine
 *
 * Stage 1 of the two-stage architecture. Performs fast, rule-based analysis
 * with high recall. Always runs regardless of LLM availability.
 */
export class DeterministicEngine {
  private patternAnalyzer: PatternAnalyzer
  private dataFlowAnalyzer: DataFlowAnalyzer
  private taintAnalyzer: TaintAnalyzer
  private contextAnalyzer: ContextAnalyzer
  private frameworkDetector: FrameworkDetector
  private sanitizerRecognizer: SanitizerRecognizer
  private vulnerabilityAggregator: VulnerabilityAggregator
  private astAnalyzer: ASTAnalyzer

  constructor(
    patternAnalyzer: PatternAnalyzer,
    dataFlowAnalyzer: DataFlowAnalyzer,
    taintAnalyzer: TaintAnalyzer,
    contextAnalyzer: ContextAnalyzer,
    frameworkDetector: FrameworkDetector,
    sanitizerRecognizer: SanitizerRecognizer,
    vulnerabilityAggregator: VulnerabilityAggregator,
    astAnalyzer: ASTAnalyzer
  ) {
    this.patternAnalyzer = patternAnalyzer
    this.dataFlowAnalyzer = dataFlowAnalyzer
    this.taintAnalyzer = taintAnalyzer
    this.contextAnalyzer = contextAnalyzer
    this.frameworkDetector = frameworkDetector
    this.sanitizerRecognizer = sanitizerRecognizer
    this.vulnerabilityAggregator = vulnerabilityAggregator
    this.astAnalyzer = astAnalyzer
  }

  /** Swap taint analyzer after pack overlays are (re)applied. */
  public setTaintAnalyzer(taintAnalyzer: TaintAnalyzer): void {
    this.taintAnalyzer = taintAnalyzer
  }

  /**
   * Performs deterministic multi-layer analysis
   *
   * This is Stage 1 of the two-stage architecture. It produces high-recall
   * candidate vulnerabilities that may include false positives.
   *
   * @param code - Source code to analyze
   * @param language - Programming language
   * @param config - Analyzer configuration
   * @returns Candidate vulnerabilities for Stage 2 enhancement
   */
  async analyze(
    code: string,
    language: string,
    config: AnalyzerConfiguration,
    crossFile?: { fileMap: Map<string, string>; entryPath: string }
  ): Promise<CandidateVulnerabilities> {
    // Java: make the whole project index visible to every suppression helper
    // the pipeline runs (pattern, taint and language passes), so they can
    // resolve types declared in other files.
    if (language === 'java' && crossFile) {
      const { withJavaProjectContext } = await import(
        '../utils/java-cwe-checks'
      )
      return withJavaProjectContext(crossFile.fileMap, () =>
        this.analyzeImpl(code, language, config, crossFile)
      )
    }
    return this.analyzeImpl(code, language, config, crossFile)
  }

  private async analyzeImpl(
    code: string,
    language: string,
    config: AnalyzerConfiguration,
    crossFile?: { fileMap: Map<string, string>; entryPath: string }
  ): Promise<CandidateVulnerabilities> {
    const startTime = Date.now()
    // Language passes that threw and were skipped; surfaced in metadata so the
    // missing findings are attributable (see analysis-warnings.ts).
    const analysisWarnings: string[] = []

    const crossFileCorpus = crossFile?.fileMap
      ? Array.from(crossFile.fileMap.entries())
          .filter(([path]) => path !== crossFile.entryPath)
          .map(([, src]) => src)
          .join('\n\n')
      : undefined

    // Build analysis context
    const context = await this.buildAnalysisContext(
      code,
      language,
      config,
      crossFileCorpus
    )
    // Budget cut-offs in the pattern passes report here (see AnalysisContext.warnings).
    context.warnings = analysisWarnings

    // Execute multi-layer analysis pipeline
    const analysisPromises: Promise<unknown>[] = []

    // 1. Pattern Analysis (always runs)
    const patternStarted = Date.now()
    let patternMs = 0
    analysisPromises.push(
      this.executePatternAnalysis(code, language, context).then(value => {
        patternMs = Date.now() - patternStarted
        return value
      })
    )

    // 2. Data Flow Analysis (optional cross-file import taint)
    const dataFlowEnabled = config.security?.enableDataFlowAnalysis !== false
    const dfGraphPromise = dataFlowEnabled
      ? this.executeDataFlowAnalysis(code, language, crossFile)
      : Promise.resolve({ nodes: new Map(), edges: [] })
    analysisPromises.push(dfGraphPromise)

    // 3. Taint Analysis (if enabled) — P2d: pass crossFile for sink-in-callee DFG
    let taintMs = 0
    if (config.taintAnalysis.enabled) {
      const dfGraph = await dfGraphPromise
      const taintStarted = Date.now()
      analysisPromises.push(
        this.executeTaintAnalysis(
          code,
          language,
          dfGraph,
          crossFile,
          config
        ).then(
          value => {
            taintMs = Date.now() - taintStarted
            return value
          }
        )
      )
    } else {
      analysisPromises.push(Promise.resolve([] as TaintFlow[]))
    }

    // 4. Basic analysis (syntax, quality, style, complexity)
    analysisPromises.push(this.analyzeSyntax(code, language))
    analysisPromises.push(this.calculateQualityMetrics(code, language))
    analysisPromises.push(this.checkStyleViolations(code, language))
    analysisPromises.push(this.detectComplexity(code, language))

    // Execute analyses (parallel or sequential based on config)
    let results: unknown[]
    if (config.performance.parallelAnalysis) {
      results = await Promise.all(analysisPromises)
    } else {
      results = []
      for (const promise of analysisPromises) {
        results.push(await promise)
      }
    }

    const [
      patternIssues,
      dataFlowGraph,
      taintFlows,
      syntaxErrors,
      qualityMetrics,
      styleViolations,
      complexityWarnings,
    ] = results as [
      EnhancedSecurityIssue[],
      DataFlowGraph,
      TaintFlow[],
      SyntaxError[],
      QualityMetrics,
      StyleViolation[],
      ComplexityWarning[],
    ]

    const parseMs = Number(dataFlowGraph.metadata?.parseMs ?? 0)
    const dfgMs = Number(dataFlowGraph.metadata?.dfgMs ?? 0)
    const truncations = dataFlowGraph.metadata?.taintDepthTruncations
    if (typeof truncations === 'number' && truncations > 0) {
      const depth = dataFlowGraph.metadata?.taintMaxDepth
      analysisWarnings.push(
        `taint propagation stopped after depth ${String(depth)} (${truncations} step(s) not followed)`
      )
    }

    // Convert taint flows to security issues
    const taintIssues = config.taintAnalysis.enabled
      ? this.convertTaintFlowsToIssues(
          taintFlows,
          code,
          crossFileCorpus,
          language
        )
      : []

    // P2c: pattern-scan imported deps that are actually called (sink-in-callee)
    const crossFileIssues = crossFile
      ? await this.collectCrossFileCalleeIssues(
          code,
          language,
          context,
          crossFile
        )
      : []

    // Run the per-language analyzer (Scala/Dart/Vue/Svelte/Solidity/
    // Objective-C/Rust) if one exists for this language - a no-op empty
    // array for every other language.
    const languageSpecificIssues = runLanguageSpecificAnalysis(code, language)

    // P1b/P1c: language-specific structural CWE passes
    let langAstIssues: EnhancedSecurityIssue[] = []
    // Set by the Java branch below; used to drop pattern findings the servlet
    // flow pass proved to be constant-forced "safe twins".
    let servletFlow:
      | import('../utils/java-servlet-flow').ServletFlowResult
      | null = null
    const servletRefutes = (
      cweId: string | undefined,
      line: number
    ): boolean => {
      if (!servletFlow || !servletFlow.analysed.length) return false
      const n = Number(/(\d+)/.exec(cweId || '')?.[1] ?? 0)
      if (![22, 78, 79, 80, 81, 83, 89, 90, 501, 614, 643].includes(n))
        return false
      if (!servletFlow.analysed.some(([a, b]) => line >= a && line <= b))
        return false
      const family = n === 80 || n === 81 || n === 83 ? 79 : n
      return !servletFlow.findings.some(f => {
        const k = Number(/(\d+)/.exec(f.cweId)?.[1] ?? 0)
        return k === n || k === family
      })
    }
    if (isJsFamily(language)) {
      // CWE-191 in JS/TS exists only for unsigned typed arrays (Uint8/16/32Array,
      // BigUint64Array, Buffer): a Number is a signed double and cannot wrap.
      // CWE-78 through child_process, following imports (renamed specifiers,
      // node: prefix, inline require/import), which no name-based rule can.
      const childProcessIssues = findChildProcessInjections(code).map(f => ({
        type: 'command_injection',
        severity: 'critical' as const,
        line: f.line,
        column: f.column,
        description: f.reason,
        pattern: f.callee + '(...)',
        cweId: 'CWE-78',
        recommendation:
          'Pass a fixed program with an argument array and no shell; never build a shell command from user input',
        confidence: 0.85,
      }))
      langAstIssues = findUnsignedTypedArrayUnderflow(code).map(f => ({
        type: 'integer_underflow',
        severity: 'high' as const,
        line: f.line,
        column: f.column,
        description:
          'Subtraction written into an unsigned typed array can wrap around to a large value',
        pattern: 'unsigned_typed_array_underflow',
        cweId: 'CWE-191',
        recommendation:
          'Check the operands before subtracting (a >= b), or mask the result deliberately (& 0xff, >>> 0)',
        confidence: 0.8,
      }))
      const nextReactIssues = findNextReactIssues(code).map(f => ({
        type: f.type,
        severity: f.severity,
        line: f.line,
        column: f.column,
        description: f.description,
        pattern: f.type,
        cweId: f.cweId,
        recommendation: f.recommendation,
        confidence: f.confidence,
      }))
      langAstIssues = [
        ...langAstIssues,
        ...childProcessIssues,
        ...nextReactIssues,
      ]
    } else if (language === 'python') {
      try {
        const {
          findPythonCweIssues,
          findPythonWeakPrngIssues,
          findPythonInsecureCookieIssues,
          findPythonHardcodedSecretIssues,
          findPythonApiMisuseIssues,
          findPythonFlowIssues,
        } = await import('../utils/python-cwe-checks')
        const { shouldSuppressSafeTwin } = await import(
          '../utils/safe-twin-suppressions'
        )
        // Each scope/flow check is isolated: a failure in one must not discard the
        // others (or the pre-existing AST results).
        const safely = <T>(fn: () => T[], name: string): T[] => {
          try {
            return fn()
          } catch (err) {
            console.warn(
              `[DeterministicEngine] Python ${name} check failed:`,
              err
            )
            return []
          }
        }
        const found = [
          ...(await findPythonCweIssues(code)),
          ...safely(() => findPythonWeakPrngIssues(code), 'weak-PRNG'),
          ...safely(
            () => findPythonInsecureCookieIssues(code),
            'insecure-cookie'
          ),
          ...safely(
            () => findPythonHardcodedSecretIssues(code),
            'hardcoded-secret'
          ),
          ...safely(() => findPythonApiMisuseIssues(code), 'api-misuse'),
          ...(dataFlowEnabled
            ? safely(
                () =>
                  findPythonFlowIssues(
                    code,
                    crossFile
                      ? {
                          fileMap: crossFile.fileMap,
                          entryPath: crossFile.entryPath,
                        }
                      : null
                  ),
                'flow'
              )
            : []),
        ]
        langAstIssues = found
          .filter(
            f =>
              !shouldSuppressSafeTwin({
                code,
                line: f.line,
                cweId: f.cweId,
                type: f.type,
                language: 'python',
              }).suppress
          )
          .map(f => ({
            type: f.type,
            severity: f.severity ?? ('critical' as const),
            line: f.line,
            column: f.column,
            description: f.description,
            pattern: f.type,
            cweId: f.cweId,
            recommendation: f.recommendation,
            confidence: f.confidence ?? 0.85,
            // A followed source->sink path is data-flow evidence, so same-line
            // coalescing keeps this finding and drops only a shallower hit on
            // that line.
            ...(f.flow ? { detectionSources: ['dfg-taint' as const] } : {}),
          }))
      } catch (err) {
        analysisWarnings.push(
          reportSkippedPass('python AST CWE pass', err, crossFile?.entryPath)
        )
      }
    } else if (language === 'java') {
      try {
        const { findJavaCweIssues } = await import('../utils/java-cwe-checks')
        // Flow-sensitive servlet pass: authoritative for the injection classes
        // it models inside the entry methods it fully interpreted.
        const { analyzeJavaServletFlow } = await import(
          '../utils/java-servlet-flow'
        )
        servletFlow = dataFlowEnabled ? analyzeJavaServletFlow(code) : null
        const { shouldSuppressSafeTwin } = await import(
          '../utils/safe-twin-suppressions'
        )
        const found = await findJavaCweIssues(code, crossFile)
        langAstIssues = found
          .filter(f => !servletRefutes(f.cweId, f.line))
          .filter(
            f =>
              !shouldSuppressSafeTwin({
                code,
                line: f.line,
                cweId: f.cweId,
                type: f.type,
                language: 'java',
              }).suppress
          )
          .map(f => ({
            type: f.type,
            // Cookie-flag hardening gaps are medium (matching their rules);
            // everything else from this pass is an injection-class finding.
            severity:
              f.severity ??
              (f.cweId === 'CWE-614' || f.cweId === 'CWE-1004'
                ? ('medium' as const)
                : ('critical' as const)),
            line: f.line,
            column: f.column,
            description: f.description,
            pattern: f.type,
            cweId: f.cweId,
            recommendation: f.recommendation,
            confidence: f.taintConfirmed ? 0.92 : 0.85,
            ...(f.taintConfirmed
              ? { additionalInfo: { taintConfirmed: true } }
              : {}),
          }))
        for (const f of servletFlow.findings) {
          // A JSON / text/plain / XML body is not interpreted as HTML (same
          // rule the Java CWE pass applies; see java-injection-guards.ts).
          if (
            /^CWE-(?:79|80|83)$/.test(f.cweId) &&
            isJavaNonHtmlResponse(code, f.line)
          ) {
            continue
          }
          langAstIssues.push({
            type: f.type,
            severity:
              f.cweId === 'CWE-614' || f.cweId === 'CWE-1004'
                ? ('medium' as const)
                : ('critical' as const),
            line: f.line,
            column: f.column,
            description: f.description,
            pattern: f.type,
            cweId: f.cweId,
            recommendation: f.recommendation,
            confidence: 0.95,
            additionalInfo: { taintConfirmed: true, servletFlow: true },
          } as EnhancedSecurityIssue)
        }

        // CWE-772: a closeable opened here and never released. A resource leak
        // is a production availability bug (exhausted file handles / pooled
        // connections), so it is reported by default, unlike the rest of the
        // reliability checks below which are opt-in.
        const { findJavaResourceIssues: findResourceLeaks } = await import(
          '../utils/java-resource-checks'
        )
        langAstIssues = [
          ...langAstIssues,
          ...findResourceLeaks(code)
            .filter(f => f.cweId === 'CWE-772')
            .map(f => ({
              type: f.type,
              severity: 'medium' as const,
              line: f.line,
              column: f.column,
              description: f.description,
              pattern: f.type,
              cweId: f.cweId,
              recommendation: f.recommendation,
              confidence: 0.8,
            })),
        ]

        // Security CWEs that live in misc-quality / null-flow modules must run
        // even when includeQualityChecks is off (Round-2 juliet2 gap:
        // CWE-319/113/134 near-zero with quality defaulted off).
        const ALWAYS_ON_SECURITY_CWES = new Set([
          'CWE-113',
          'CWE-134',
          'CWE-319',
        ])
        const { findJavaMiscQualityIssues } = await import(
          '../utils/java-misc-quality'
        )
        const { findJavaNullIssues } = await import('../utils/java-null-flow')
        const mapSec = (
          f: {
            type: string
            line: number
            column: number
            description: string
            cweId: string
            recommendation: string
          },
          severity: 'high' | 'low'
        ) => ({
          type: f.type,
          severity,
          line: f.line,
          column: f.column,
          description: f.description,
          pattern: f.type,
          cweId: f.cweId,
          recommendation: f.recommendation,
          confidence: 0.8,
        })
        langAstIssues = [
          ...langAstIssues,
          ...findJavaMiscQualityIssues(code)
            .filter(f => ALWAYS_ON_SECURITY_CWES.has(f.cweId))
            .map(f => mapSec(f, 'high')),
          ...findJavaNullIssues(code)
            .filter(f => ALWAYS_ON_SECURITY_CWES.has(f.cweId))
            .map(f => mapSec(f, 'high')),
        ]

        // Code-quality bug patterns (Sonar-parity set): opt-in only, and never
        // reported at security severity.
        if (config.includeQualityChecks) {
          const { findJavaQualityIssues } = await import(
            '../utils/java-quality-checks'
          )
          langAstIssues = [
            ...langAstIssues,
            ...findJavaQualityIssues(code).map(f => mapSec(f, 'low')),
          ]
          // Remaining misc-quality / null-flow / resource (not always-on security)
          const { findJavaResourceIssues } = await import(
            '../utils/java-resource-checks'
          )
          langAstIssues = [
            ...langAstIssues,
            ...findJavaMiscQualityIssues(code)
              .filter(f => !ALWAYS_ON_SECURITY_CWES.has(f.cweId))
              .map(f => mapSec(f, 'low')),
            ...[
              ...findJavaNullIssues(code).filter(
                f => !ALWAYS_ON_SECURITY_CWES.has(f.cweId)
              ),
              // CWE-772 is reported by default above.
              ...findJavaResourceIssues(code).filter(
                f => f.cweId !== 'CWE-772'
              ),
            ].map(f => mapSec(f, 'low')),
          ]
        }
      } catch (err) {
        analysisWarnings.push(
          reportSkippedPass('java CWE pass', err, crossFile?.entryPath)
        )
      }
    }

    // Aggregate all security issues — hardening and quality/PERF are independent opts.
    let patternIssuesForAggregate = patternIssues.filter(issue => {
      if (
        !config.includeHardeningChecks &&
        this.isHardeningAdviceIssue(issue)
      ) {
        return false
      }
      if (
        !config.includeQualityChecks &&
        this.isQualityOrPerformanceIssue(issue)
      ) {
        return false
      }
      // Rule-engine + pack patterns flag any sink with a concatenated/variable
      // operand; drop those whose operands are provably constant on every path
      // (value-origin model, not method names) and the other safe twins
      // (esp. CWE-601 sendRedirect(var) and CWE-22 new File(root+data)).
      if (
        language === 'java' &&
        servletRefutes(issue.cweId || issue.cwe, issue.line || 1)
      ) {
        return false
      }
      if (
        language === 'java' &&
        shouldSuppressSafeTwin({
          code,
          line: issue.line || 1,
          cweId: issue.cweId || issue.cwe,
          type: issue.type || issue.message,
          language: 'java',
        }).suppress
      ) {
        return false
      }
      return true
    })

    // The servlet flow pass is authoritative inside the entry methods it
    // interpreted: taint / language-specific findings it did not confirm there
    // are constant-forced safe twins, whichever detector produced them.
    const notRefuted = <
      T extends { cweId?: string; cwe?: string; line?: number },
    >(
      issues: T[]
    ): T[] =>
      language === 'java' && servletFlow?.analysed.length
        ? issues.filter(i => !servletRefutes(i.cweId || i.cwe, i.line || 1))
        : issues
    const aggregatedIssues = this.vulnerabilityAggregator.aggregate([
      patternIssuesForAggregate,
      notRefuted(taintIssues),
      notRefuted(languageSpecificIssues),
      langAstIssues,
      notRefuted(crossFileIssues),
    ])

    // Prefer confirmed data-flow findings over shallow same-CWE duplicates
    // (e.g. three SSRF hits on one axios taint path).
    const flowPreferred = dataFlowEnabled
      ? this.preferDataFlowFindings(aggregatedIssues)
      : aggregatedIssues
    // Java: a finding the Java detector proved by taint supersedes same-CWE
    // hits from other detectors in the same method (signature / annotation
    // lines), so one sink is reported once, on the sink call.
    const dedupedByFlow =
      language === 'java'
        ? preferConfirmedSinkWithinMethod(flowPreferred, code)
        : flowPreferred

    // Apply context-aware enhancements
    const contextEnhancedIssues = this.contextAnalyzer.enhance(
      dedupedByFlow,
      code,
      language
    )

    // Apply sanitizer filtering
    const filteredIssues = this.sanitizerRecognizer.filter(
      contextEnhancedIssues,
      code
    )

    // Framework hardening (helmet/CORS/rate-limit/…) — audit profile only
    let finalIssues = filteredIssues
    if (context.framework && config.includeHardeningChecks) {
      const frameworkIssues = await this.applyFrameworkChecks(
        code,
        context.framework
      )
      finalIssues = this.vulnerabilityAggregator.aggregate([
        filteredIssues,
        frameworkIssues,
      ])
    }

    const analysisTime = Date.now() - startTime
    const parseFailure = parseFailureRecord(dataFlowGraph)
    if (parseFailure.failed) {
      analysisWarnings.push(`parse failed: ${parseFailure.message}`)
    }

    // Pro module: attach static cost/impact estimates to PERF-* when quality is on
    // (or includeCostImpact explicitly). Does not change matchers.
    const { enrichIssuesWithCostImpact } = await import(
      '../enhancements/cost-impact'
    )
    const costEnabled =
      config.includeCostImpact === true ||
      (config.includeCostImpact !== false &&
        Boolean(config.includeQualityChecks))
    const issuesWithCost = enrichIssuesWithCostImpact(finalIssues, costEnabled)

    return {
      securityIssues: issuesWithCost,
      framework: context.framework,
      dataFlow: dataFlowGraph,
      taintFlow: taintFlows,
      syntaxErrors,
      qualityMetrics,
      styleViolations,
      complexityWarnings,
      metadata: {
        analysisTime,
        configuration: config,
        ...(analysisWarnings.length > 0 ? { analysisWarnings } : {}),
        ...(parseFailure.failed
          ? {
              parseFailed: true,
              parseError: parseFailure.message,
              ...(dataFlowGraph.metadata?.hasParseErrors === true
                ? {
                    hasParseErrors: true,
                    parseErrorCount: dataFlowGraph.metadata.parseErrorCount,
                    unparsedFiles: [
                      crossFile?.entryPath && crossFile.entryPath.length > 0
                        ? crossFile.entryPath
                        : '<entry>',
                    ],
                  }
                : {}),
            }
          : {}),
        ...(typeof truncations === 'number' && truncations > 0
          ? { taintDepthTruncations: truncations }
          : {}),
        stageMs: {
          parse: Number.isFinite(parseMs) ? parseMs : 0,
          dfg: Number.isFinite(dfgMs) ? dfgMs : 0,
          taint: taintMs,
          pattern: patternMs,
        },
      },
    }
  }

  /**
   * P2c/P2f: pattern-scan dependency files for sinks in imported callees
   * (and nested callees they invoke) that are actually called from entry.
   */
  private async collectCrossFileCalleeIssues(
    entryCode: string,
    language: string,
    context: AnalysisContext,
    crossFile: { fileMap: Map<string, string>; entryPath: string }
  ): Promise<EnhancedSecurityIssue[]> {
    try {
      const imports = collectRelativeImports(
        entryCode,
        crossFile.entryPath,
        crossFile.fileMap
      )
      if (imports.length === 0) return []

      const imported = resolveImportedFunctions(crossFile, language)
      if (imported.size === 0) return []

      const sites = collectLocalCallSites(
        await this.astAnalyzer.parse(entryCode, language),
        new Set(imported.keys())
      )
      const called = new Set(sites.map(s => s.callee))
      if (called.size === 0) return []

      // Seed from entry-called imports only, then expand nested hops (Ctrl→Svc→DAO)
      const seed = new Map([...imported].filter(([name]) => called.has(name)))
      if (seed.size === 0) return []
      const deep = expandNestedImportedFunctions(seed, crossFile, language, 2)

      const pathsDone = new Set<string>()
      const issues: EnhancedSecurityIssue[] = []

      for (const def of deep.values()) {
        const fromPath = def.sourcePath
        if (!fromPath || pathsDone.has(fromPath)) continue
        if (pathsDone.size >= 5) break
        pathsDone.add(fromPath)

        const depCode = crossFile.fileMap.get(fromPath)
        if (!depCode) continue

        const depContext: AnalysisContext = {
          ...context,
          code: depCode,
          crossFileCorpus: context.crossFileCorpus,
          // Dependency files are not the analyzed file: their budget cut-offs
          // must not be reported as warnings on the entry file.
          warnings: undefined,
        }
        const found = await this.patternAnalyzer.analyze(
          depCode,
          language,
          depContext
        )
        for (const issue of found) {
          issues.push({
            ...issue,
            description: `[${fromPath}] ${issue.description}`,
            confidence: Math.min(issue.confidence ?? 0.8, 0.85),
            detectionSources: ['cross-file-pattern'],
          })
        }
      }

      return issues
    } catch (err) {
      console.warn(
        '[DeterministicEngine] Cross-file callee pattern pass failed:',
        err
      )
      return []
    }
  }

  /**
   * Builds analysis context with framework detection
   */
  private async buildAnalysisContext(
    code: string,
    language: string,
    config: AnalyzerConfiguration,
    crossFileCorpus?: string
  ): Promise<AnalysisContext> {
    const framework = await this.frameworkDetector.detect(code, language)

    return {
      code,
      language,
      framework: framework || undefined,
      dataFlow: undefined,
      taintFlow: [],
      configuration: config,
      crossFileCorpus,
    }
  }

  /**
   * Executes pattern-based analysis
   */
  private async executePatternAnalysis(
    code: string,
    language: string,
    context: AnalysisContext
  ): Promise<EnhancedSecurityIssue[]> {
    return this.patternAnalyzer.analyze(code, language, context)
  }

  /**
   * Executes data flow analysis
   */
  private async executeDataFlowAnalysis(
    code: string,
    language: string,
    crossFile?: { fileMap: Map<string, string>; entryPath: string }
  ): Promise<DataFlowGraph> {
    return this.dataFlowAnalyzer.analyze(code, language, crossFile)
  }

  /**
   * Executes taint analysis (P2d: optional cross-file sink scan)
   */
  private async executeTaintAnalysis(
    code: string,
    language: string,
    dataFlowGraph: DataFlowGraph,
    crossFile: { fileMap: Map<string, string>; entryPath: string } | undefined,
    config: AnalyzerConfiguration
  ): Promise<TaintFlow[]> {
    this.taintAnalyzer.useAnalysisConfig(config)
    return this.taintAnalyzer.analyze(code, language, dataFlowGraph, crossFile)
  }

  /**
   * Applies framework-specific security checks
   */
  private async applyFrameworkChecks(
    code: string,
    framework: FrameworkInfo
  ): Promise<EnhancedSecurityIssue[]> {
    const frameworkIssues = this.frameworkDetector.performSecurityChecks(
      code,
      framework
    )

    // Convert to EnhancedSecurityIssue
    return frameworkIssues.map((issue, index) => ({
      type: issue.type,
      severity: issue.severity as 'critical' | 'high' | 'medium' | 'low',
      line: 1 + index,
      column: 1,
      description: issue.message,
      pattern: issue.type,
      cweId: 'CWE-16',
      recommendation: issue.recommendation,
      context: 'javascript' as any,
      framework: issue.framework,
      confidence: 0.9,
    }))
  }

  /**
   * Hardening / configuration advice — not code-flaw CWEs.
   * Filtered from the default CI profile (includeHardeningChecks=false).
   */
  private isHardeningAdviceIssue(issue: EnhancedSecurityIssue): boolean {
    if (issue.cweId === 'CWE-693') return true
    const type = (issue.type || '').toLowerCase()
    return (
      type.includes('missing_middleware') ||
      type.includes('missing_feature') ||
      type.includes('missing_security_middleware') ||
      type.includes('framework_hardening') ||
      type.includes('missing security headers') ||
      type === 'insecure_configuration'
    )
  }

  /** Performance / quality lints that do not belong in a security findings list. */
  private isQualityOrPerformanceIssue(issue: EnhancedSecurityIssue): boolean {
    if (issue.cweId?.startsWith('PERF-')) return true
    const type = (issue.type || '').toLowerCase()
    return (
      type.includes('missing caching') ||
      type.includes('unbounded data') ||
      type.includes('n+1') ||
      type.includes('connection pooling') ||
      type.includes('blocking main thread') ||
      type.includes('inefficient string')
    )
  }

  private isNonSecurityProfileIssue(issue: EnhancedSecurityIssue): boolean {
    return (
      this.isHardeningAdviceIssue(issue) ||
      this.isQualityOrPerformanceIssue(issue)
    )
  }

  /**
   * When a confirmed data-flow finding exists for a CWE on a line, drop a
   * shallower finding of that CWE on the same line. A second site is kept.
   */
  private preferDataFlowFindings(
    issues: EnhancedSecurityIssue[]
  ): EnhancedSecurityIssue[] {
    return preferDataFlowFindingsBySite(issues)
  }

  /**
   * Converts taint flows to security issues
   */
  private convertTaintFlowsToIssues(
    flows: TaintFlow[],
    code: string,
    extraCode?: string,
    language?: string
  ): EnhancedSecurityIssue[] {
    return flows
      .filter(flow => {
        // Fully sanitized flows are not findings
        if (flow.sanitized && flow.sanitizers.length > 0) {
          return false
        }
        const twinCode =
          flow.sink.location.file && extraCode
            ? `${code}\n${extraCode}`
            : flow.sink.sourceLine
              ? `${code}\n${flow.sink.sourceLine}`
              : code
        const twin = shouldSuppressSafeTwin({
          code: twinCode,
          line: flow.sink.location.file
            ? // Line numbers are relative to the dep; use corpus-wide window via sourceLine
              twinCode.split('\n').findIndex(l => l === flow.sink.sourceLine) +
                1 || flow.sink.location.line
            : flow.sink.location.line,
          cweId: this.getCweIdForSinkType(flow.sink.type),
          type: flow.sink.type,
          extraCode,
        })
        if (twin.suppress) return false
        const typed = shouldSuppressTypeAware({
          code,
          filePath: flow.sink.location.file,
          line: flow.sink.location.line,
          cweId: this.getCweIdForSinkType(flow.sink.type),
          type: flow.sink.type,
          matchedText: flow.sink.sourceLine,
          language: (() => {
            if (language) return language
            const f = (flow.sink.location.file || '').toLowerCase()
            if (f.endsWith('.tsx')) return 'tsx'
            if (f.endsWith('.ts')) return 'typescript'
            if (f.endsWith('.jsx') || f.endsWith('.js') || f.endsWith('.mjs'))
              return 'javascript'
            return 'typescript'
          })(),
        })
        return !typed.suppress
      })
      .map(flow => {
        const callSite = [...flow.path]
          .reverse()
          .find(p => p.operation === 'call')
        const crossFile = Boolean(flow.sink.location.file)
        const reportLine = crossFile
          ? callSite?.location.line || flow.sink.location.line
          : flow.sink.location.line
        const baseDesc = this.generateFlowDescription(flow)
        const description = crossFile
          ? `[${flow.sink.location.file}:${flow.sink.location.line}] ${baseDesc}`
          : baseDesc
        const pattern = crossFile
          ? flow.sink.sourceLine?.trim() || this.extractPattern(flow, code)
          : this.extractPattern(flow, code)

        return {
          type: flow.sink.type,
          severity: this.calculateSeverity(flow),
          line: reportLine,
          column: callSite?.location.column || flow.sink.location.column,
          description,
          pattern,
          cweId: this.getCweIdForSinkType(flow.sink.type),
          recommendation: this.generateRecommendation(flow),
          context: flow.sink.context,
          dataFlow: flow,
          detectionSources: ['dfg-taint'],
          confidence: this.calculateConfidence(flow),
          sanitized: flow.sanitized,
          sanitizers: flow.sanitizers,
        }
      })
  }

  /**
   * Calculates severity for a taint flow
   */
  private calculateSeverity(
    flow: TaintFlow
  ): 'critical' | 'high' | 'medium' | 'low' {
    if (flow.sanitized) return 'medium'

    // The sink catalog already marks XSS sinks such as dangerouslySetInnerHTML
    // as critical. Untrusted data that reaches one of those sinks stays critical
    // even when the context is HTML rather than SQL or a shell.
    if (
      flow.source.trustLevel === 'untrusted' &&
      flow.sink.dangerLevel === 'critical'
    ) {
      return 'critical'
    }

    // Deserialization of untrusted data is always critical (CWE-502)
    if (
      flow.sink.type === 'deserialization' ||
      flow.sink.context === 'serialization'
    ) {
      return 'critical'
    }

    if (
      flow.source.trustLevel === 'untrusted' &&
      ['sql', 'shell', 'javascript', 'file_path', 'template'].includes(
        flow.sink.context
      )
    ) {
      return 'critical'
    }

    if (
      flow.source.trustLevel === 'untrusted' &&
      (flow.sink.type === 'path_traversal' ||
        flow.sink.type === 'ssti' ||
        flow.sink.type === 'code_injection' ||
        /fs\.(?:readFile|writeFile|readFileSync|writeFileSync|createReadStream|unlink)/.test(
          flow.sink.function || ''
        ))
    ) {
      return 'critical'
    }

    if (flow.source.trustLevel === 'untrusted') return 'high'

    return 'medium'
  }

  /**
   * Generates description for a taint flow
   */
  private generateFlowDescription(flow: TaintFlow): string {
    const sourceDesc = this.describeSource(flow.source)
    const sinkDesc = this.describeSink(flow.sink)
    const pathLength = flow.path.length

    if (flow.sanitized) {
      return `Partially sanitized: ${sourceDesc} flows to ${sinkDesc} through ${pathLength} steps (sanitizers: ${flow.sanitizers.join(', ')})`
    }

    return `Untrusted data flow: ${sourceDesc} flows to ${sinkDesc} through ${pathLength} steps without sanitization`
  }

  /**
   * Describes a taint source
   */
  private describeSource(source: any): string {
    const typeMap: Record<string, string> = {
      request: 'HTTP request parameter',
      input: 'User input',
      environment: 'Environment variable',
      storage: 'Local/session storage',
      url: 'URL parameter',
      file: 'File content',
    }

    return typeMap[source.type] || 'Unknown source'
  }

  /**
   * Describes a taint sink
   */
  private describeSink(sink: any): string {
    const contextMap: Record<string, string> = {
      html: 'HTML rendering',
      attribute: 'HTML attribute',
      script: 'JavaScript execution',
      sql: 'SQL query',
      shell: 'Shell command',
      file: 'File operation',
      file_path: 'File path operation',
      template: 'Template engine compile/render (SSTI)',
      serialization: 'Deserialization',
      javascript: 'Dynamic code execution',
    }

    return contextMap[sink.context] || 'Dangerous operation'
  }

  /**
   * Extracts pattern from taint flow
   */
  private extractPattern(flow: TaintFlow, code: string): string {
    const lines = code.split('\n')
    const line = lines[flow.sink.location.line - 1]
    return line?.trim() || ''
  }

  /**
   * Gets CWE ID for sink type
   */
  private getCweIdForSinkType(type: string): string {
    const cweMap: Record<string, string> = {
      sql_injection: 'CWE-89',
      xss: 'CWE-79',
      command_injection: 'CWE-78',
      path_traversal: 'CWE-22',
      ssrf: 'CWE-918',
      deserialization: 'CWE-502',
      ssti: 'CWE-1336',
      template_injection: 'CWE-1336',
      code_injection: 'CWE-94',
      ldap_injection: 'CWE-90',
      nosql_injection: 'CWE-943',
      xxe: 'CWE-611',
      open_redirect: 'CWE-601',
      trust_boundary_violation: 'CWE-501',
    }

    return cweMap[type] || 'CWE-20'
  }

  /**
   * Generates recommendation for a taint flow
   */
  private generateRecommendation(flow: TaintFlow): string {
    const contextMap: Record<string, string> = {
      html: 'Use HTML entity encoding (e.g., htmlspecialchars, escapeHtml)',
      attribute: 'Use HTML attribute encoding and validate against whitelist',
      script: 'Use JSON.stringify() or JavaScript string escaping',
      sql: 'Use parameterized queries or prepared statements',
      shell: 'Use shell argument escaping (e.g., escapeshellarg, shlex.quote)',
      file: 'Validate against whitelist and use path.resolve() or realpath()',
      template:
        'Never compile or render user-controlled template source. Use static templates and pass data as locals with auto-escaping.',
      serialization:
        'Reject untrusted serialized data or apply ObjectInputFilter/whitelisting before deserialization',
    }

    return (
      contextMap[flow.sink.context] ||
      'Validate and sanitize input before use in sensitive operations'
    )
  }

  /**
   * Calculates confidence score for a taint flow
   */
  private calculateConfidence(flow: TaintFlow): number {
    // Uninterrupted source→Node FS path sinks: full confidence
    if (
      !flow.sanitized &&
      (flow.sink.type === 'path_traversal' ||
        flow.sink.context === 'file_path') &&
      /(?:readFile|writeFile|createReadStream|unlink|sendFile)/.test(
        flow.sink.function || ''
      )
    ) {
      return 1.0
    }

    // Uninterrupted source→template compile/render: full confidence (RCE)
    if (
      !flow.sanitized &&
      (flow.sink.type === 'ssti' || flow.sink.context === 'template') &&
      /(?:compile|render|renderString|renderFile|Template)/.test(
        flow.sink.function || ''
      )
    ) {
      return 1.0
    }

    let confidence = 0.9

    if (flow.path.length > 3) {
      confidence -= 0.1 * (flow.path.length - 3)
    }

    if (flow.sanitized) {
      confidence -= 0.3
    }

    return Math.max(0.1, Math.min(1.0, confidence))
  }

  /**
   * Analyzes code syntax
   */
  private async analyzeSyntax(
    code: string,
    language: string
  ): Promise<SyntaxError[]> {
    const errors: SyntaxError[] = []
    const lines = code.split('\n')

    lines.forEach((line, idx) => {
      const lineNum = idx + 1

      const openBrackets = (line.match(/[{[(]/g) || []).length
      const closeBrackets = (line.match(/[}\])]/g) || []).length

      if (Math.abs(openBrackets - closeBrackets) > 1) {
        errors.push({
          line: lineNum,
          column: 1,
          message: 'Mismatched brackets detected',
          severity: 'warning',
          code: 'E001',
        })
      }

      if (line.endsWith(' ') || line.endsWith('\t')) {
        errors.push({
          line: lineNum,
          column: line.length,
          message: 'Trailing whitespace',
          severity: 'warning',
          code: 'W001',
          fix: 'Remove trailing whitespace',
        })
      }
    })

    return errors
  }

  /**
   * Calculates code quality metrics
   */
  private async calculateQualityMetrics(
    code: string,
    language: string
  ): Promise<QualityMetrics> {
    const lines = code.split('\n')
    const nonEmptyLines = lines.filter(l => l.trim().length > 0).length
    const commentLines = this.countCommentLines(code, language)

    const cyclomaticComplexity = this.calculateCyclomaticComplexity(code)
    const cognitiveComplexity = this.calculateCognitiveComplexity(code)
    const maxNestingDepth = this.calculateMaxNestingDepth(code)
    const functionMetrics = this.analyzeFunctions(code, language)

    const volume = Math.max(1, nonEmptyLines * 10)
    const rawMaintainability =
      171 -
      5.2 * Math.log(volume) -
      0.23 * cyclomaticComplexity -
      16.2 * Math.log(nonEmptyLines || 1)
    const maintainabilityIndex = Math.max(
      0,
      Math.min(100, (rawMaintainability * 100) / 171)
    )

    return {
      linesOfCode: lines.length,
      nonEmptyLines,
      commentLines,
      cyclomaticComplexity,
      cognitiveComplexity,
      maxNestingDepth,
      functionCount: functionMetrics.count,
      averageFunctionLength: functionMetrics.avgLength,
      maintainabilityIndex,
    }
  }

  /**
   * Checks for style violations
   */
  private async checkStyleViolations(
    code: string,
    language: string
  ): Promise<StyleViolation[]> {
    const violations: StyleViolation[] = []
    const lines = code.split('\n')

    lines.forEach((line, idx) => {
      const lineNum = idx + 1

      if (line.length > 120) {
        violations.push({
          line: lineNum,
          column: 120,
          rule: 'max-line-length',
          message: 'Line exceeds 120 characters',
          severity: 'warning',
        })
      }

      if (/console\.(log|debug|info)/.test(line)) {
        violations.push({
          line: lineNum,
          column: line.indexOf('console') + 1,
          rule: 'no-console',
          message: 'Console statement detected',
          severity: 'warning',
          fix: 'Remove console statements before production',
        })
      }
    })

    return violations
  }

  /**
   * Detects complexity warnings
   */
  private async detectComplexity(
    code: string,
    language: string
  ): Promise<ComplexityWarning[]> {
    const warnings: ComplexityWarning[] = []
    const functions = this.extractFunctions(code, language)

    functions.forEach(func => {
      const cyclomaticComplexity = this.calculateCyclomaticComplexity(func.body)
      const cognitiveComplexity = this.calculateCognitiveComplexity(func.body)

      if (cyclomaticComplexity > 10) {
        warnings.push({
          functionName: func.name,
          line: func.line,
          cyclomaticComplexity,
          cognitiveComplexity,
          threshold: 10,
          recommendation:
            'Consider breaking this function into smaller, more focused functions',
        })
      }
    })

    return warnings
  }

  // Helper methods

  private countCommentLines(code: string, language: string): number {
    const lines = code.split('\n')
    let count = 0

    lines.forEach(line => {
      const trimmed = line.trim()
      if (
        trimmed.startsWith('//') ||
        trimmed.startsWith('#') ||
        trimmed.startsWith('/*') ||
        trimmed.startsWith('*')
      ) {
        count++
      }
    })

    return count
  }

  private calculateCyclomaticComplexity(code: string): number {
    const decisionPoints = [
      /\bif\b/g,
      /\belse\b/g,
      /\bfor\b/g,
      /\bwhile\b/g,
      /\bcase\b/g,
      /\bcatch\b/g,
      /\b\?\b/g,
      /\b&&\b/g,
      /\b\|\|\b/g,
    ]

    let complexity = 1

    decisionPoints.forEach(pattern => {
      const matches = code.match(pattern)
      if (matches) {
        complexity += matches.length
      }
    })

    return complexity
  }

  private calculateCognitiveComplexity(code: string): number {
    return Math.floor(this.calculateCyclomaticComplexity(code) * 1.2)
  }

  private calculateMaxNestingDepth(code: string): number {
    let maxDepth = 0
    let currentDepth = 0

    for (const char of code) {
      if (char === '{') {
        currentDepth++
        maxDepth = Math.max(maxDepth, currentDepth)
      } else if (char === '}') {
        currentDepth = Math.max(0, currentDepth - 1)
      }
    }

    return maxDepth
  }

  private analyzeFunctions(
    code: string,
    language: string
  ): { count: number; avgLength: number } {
    const functions = this.extractFunctions(code, language)
    const totalLength = functions.reduce((sum, func) => sum + func.length, 0)

    return {
      count: functions.length,
      avgLength: functions.length > 0 ? totalLength / functions.length : 0,
    }
  }

  private extractFunctions(
    code: string,
    language: string
  ): Array<{ name: string; line: number; body: string; length: number }> {
    const functions: Array<{
      name: string
      line: number
      body: string
      length: number
    }> = []
    const lines = code.split('\n')

    const functionPattern =
      /(?:function|def|func|fn|sub|method)\s+(\w+)\s*\([^)]*\)/gi

    lines.forEach((line, idx) => {
      const match = functionPattern.exec(line)
      if (match) {
        functions.push({
          name: match[1],
          line: idx + 1,
          body: line,
          length: 1,
        })
      }
    })

    return functions
  }
}

const COALESCE_CWES = new Set([
  'CWE-918',
  'CWE-78',
  'CWE-89',
  'CWE-502',
  'CWE-22',
  'CWE-79',
  'CWE-1336',
  'CWE-94',
])

export function findingHasDataFlowEvidence(issue: EnhancedSecurityIssue): boolean {
  if (issue.detectionSources?.includes('dfg-taint')) return true
  if (issue.dataFlow) return true
  const desc = (issue.description || '').toLowerCase()
  return (
    desc.includes('untrusted data flow') ||
    desc.includes('flows to') ||
    desc.includes('without sanitization')
  )
}

/** Drop a shallower finding only when the same CWE is already proven on that line. */
export function preferDataFlowFindingsBySite(
  issues: EnhancedSecurityIssue[]
): EnhancedSecurityIssue[] {
  const provenLines = new Map<string, Set<number>>()
  for (const issue of issues) {
    const cwe = issue.cweId || ''
    if (!COALESCE_CWES.has(cwe)) continue
    if (!findingHasDataFlowEvidence(issue)) continue
    const lines = provenLines.get(cwe) || new Set<number>()
    lines.add(issue.line)
    provenLines.set(cwe, lines)
  }
  if (provenLines.size === 0) return issues

  return issues.filter(issue => {
    const lines = provenLines.get(issue.cweId || '')
    if (!lines) return true
    if (findingHasDataFlowEvidence(issue)) return true
    return !lines.has(issue.line)
  })
}
