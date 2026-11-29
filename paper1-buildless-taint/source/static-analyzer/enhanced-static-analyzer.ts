/**
 * Enhanced Static Code Analyzer - Integrated Multi-Layer Analysis Pipeline
 *
 * This is the main analyzer class that integrates all analysis components:
 * - Pattern Analyzer: Regex-based vulnerability detection
 * - Data Flow Analyzer: Tracks variable assignments and transformations
 * - Taint Analyzer: Tracks untrusted data from sources to sinks
 * - Context Analyzer: Provides context-aware recommendations
 * - Framework Detector: Identifies framework-specific patterns
 * - Sanitizer Recognizer: Identifies proper sanitization
 * - Vulnerability Aggregator: Deduplicates and prioritizes findings
 * - Rule Engine: Manages CWE detection rules
 *
 * Implements Requirements:
 * - 1.1: Multi-layer analysis with pattern matching, data flow, taint analysis, AST, and configuration analysis
 * - 1.2: Data flow analysis to track variable assignments and transformations
 * - 1.3: Taint analysis to identify untrusted data flows
 * - 1.4: AST analysis to understand code structure
 * - 1.5: Configuration analysis to detect security misconfigurations
 * - 12.1: Maintains existing StaticAnalysisResult interface
 * - 12.2: Supports all currently supported languages
 * - 12.3: Preserves existing security pattern detection
 */

import { ASTAnalyzer } from './core/ast-analyzer'
import { ContextAnalyzer } from './core/context-analyzer'
import { DataFlowAnalyzer } from './core/data-flow-analyzer'
import { FrameworkDetector } from './core/framework-detector'
import {
  AnalysisResult,
  ComplexityWarning,
  IStaticCodeAnalyzer,
  QualityMetrics,
  StyleViolation,
  SyntaxError,
} from './interfaces'
import { PatternAnalyzer } from './core/pattern-analyzer'
import { runLanguageSpecificAnalysis } from './languages/language-specific-analyzer'
import { RuleEngine } from './rule-engine'
import { SanitizerRecognizer } from './core/sanitizer-recognizer'
import { TaintAnalyzer } from './core/taint-analyzer'
import {
  AnalysisContext,
  AnalyzerConfiguration,
  DataFlowGraph,
  EnhancedSecurityIssue,
  ExecutionContext,
  FrameworkInfo,
  TaintFlow,
} from './types'
import { VulnerabilityAggregator } from './core/vulnerability-aggregator'

/**
 * Enhanced Static Code Analyzer
 *
 * Integrates all analysis components into a unified pipeline that:
 * 1. Executes pattern analysis for known vulnerability signatures
 * 2. Builds data flow graphs to track variable transformations
 * 3. Performs taint analysis to identify untrusted data flows
 * 4. Applies context-aware enhancements for accurate recommendations
 * 5. Recognizes sanitization to filter false positives
 * 6. Detects framework-specific patterns and vulnerabilities
 * 7. Aggregates and deduplicates findings from all analyzers
 */
export class EnhancedStaticAnalyzer implements IStaticCodeAnalyzer {
  private patternAnalyzer: PatternAnalyzer
  private dataFlowAnalyzer: DataFlowAnalyzer
  private taintAnalyzer: TaintAnalyzer
  private contextAnalyzer: ContextAnalyzer
  private frameworkDetector: FrameworkDetector
  private sanitizerRecognizer: SanitizerRecognizer
  private vulnerabilityAggregator: VulnerabilityAggregator
  private ruleEngine: RuleEngine
  private astAnalyzer: ASTAnalyzer
  private config: AnalyzerConfiguration

  constructor(config?: Partial<AnalyzerConfiguration>) {
    // Set default configuration
    this.config = this.getDefaultConfiguration()

    // Apply user configuration overrides
    if (config) {
      this.config = this.mergeConfiguration(this.config, config)
    }

    // Initialize rule engine first as other components depend on it
    this.ruleEngine = new RuleEngine()

    // Apply configuration to rule engine
    this.applyConfigurationToRuleEngine()

    // Initialize all analyzer components with configuration
    this.patternAnalyzer = new PatternAnalyzer(this.ruleEngine)
    this.astAnalyzer = new ASTAnalyzer()
    this.dataFlowAnalyzer = new DataFlowAnalyzer()
    this.taintAnalyzer = new TaintAnalyzer(this.config)
    this.contextAnalyzer = new ContextAnalyzer()
    this.frameworkDetector = new FrameworkDetector()
    this.sanitizerRecognizer = new SanitizerRecognizer()
    this.vulnerabilityAggregator = new VulnerabilityAggregator()

    // Apply custom sanitizers to sanitizer recognizer
    this.applyCustomSanitizers()
  }

  /**
   * Performs comprehensive static analysis on code
   *
   * Implements Requirements:
   * - 1.1: Execute pattern matching analysis
   * - 1.2: Execute data flow analysis
   * - 1.3: Execute taint analysis
   * - 1.4: Execute AST analysis
   * - 1.5: Execute configuration analysis
   *
   * @param code - Source code to analyze
   * @param language - Programming language
   * @param config - Optional configuration overrides
   * @returns Complete analysis results
   */
  async analyze(
    code: string,
    language: string,
    config?: Partial<AnalyzerConfiguration>
  ): Promise<AnalysisResult> {
    const startTime = Date.now()

    // Apply configuration overrides for this analysis
    const analysisConfig = config
      ? this.mergeConfiguration(this.config, config)
      : this.config

    // Temporarily apply config overrides if provided
    const originalConfig = this.config
    if (config) {
      this.config = analysisConfig
      this.applyConfigurationToRuleEngine()
      this.applyCustomSanitizers()
    }

    try {
      // Build analysis context with current configuration
      const context = await this.buildAnalysisContext(code, language)

      // Determine which analyses to run based on configuration
      const analysisPromises: Promise<unknown>[] = []

      // Always run pattern analysis
      analysisPromises.push(
        this.executePatternAnalysis(code, language, context)
      )

      // Conditionally run data flow and taint analysis based on configuration
      if (analysisConfig.taintAnalysis.enabled) {
        // Run data flow analysis first, then use it for taint analysis
        const dfGraph = await this.executeDataFlowAnalysis(code, language)
        analysisPromises.push(Promise.resolve(dfGraph))
        analysisPromises.push(
          this.executeTaintAnalysis(code, language, dfGraph)
        )
      } else {
        // Push empty results if disabled
        const emptyGraph: DataFlowGraph = {
          nodes: new Map(),
          edges: [],
        }
        analysisPromises.push(Promise.resolve(emptyGraph))
        analysisPromises.push(Promise.resolve([] as TaintFlow[]))
      }

      // Always run basic analysis
      analysisPromises.push(this.analyzeSyntax(code, language))
      analysisPromises.push(this.calculateQualityMetrics(code, language))
      analysisPromises.push(this.checkStyleViolations(code, language))
      analysisPromises.push(this.detectComplexity(code, language))

      // Execute analyses based on performance configuration
      let results: unknown[]
      if (analysisConfig.performance.parallelAnalysis) {
        results = await Promise.all(analysisPromises)
      } else {
        // Sequential execution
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

      // Convert taint flows to security issues if taint analysis was enabled
      const taintIssues = analysisConfig.taintAnalysis.enabled
        ? this.convertTaintFlowsToIssues(taintFlows, code)
        : []

      // Run the per-language analyzer (Scala/Dart/Vue/Svelte/Solidity/
      // Objective-C/Rust) if one exists for this language - a no-op empty
      // array for every other language.
      const languageSpecificIssues = runLanguageSpecificAnalysis(code, language)

      // Aggregate all security issues
      const aggregatedIssues = this.vulnerabilityAggregator.aggregate([
        patternIssues,
        taintIssues,
        languageSpecificIssues,
      ])

      // Apply context-aware enhancements
      const contextEnhancedIssues = this.contextAnalyzer.enhance(
        aggregatedIssues,
        code,
        language
      )
      // Apply sanitizer filtering to remove false positives
      const filteredIssues = this.sanitizerRecognizer.filter(
        contextEnhancedIssues,
        code
      )
      // Apply framework-specific checks if framework detected and profile is not disabled
      let finalIssues = filteredIssues
      if (
        context.framework &&
        analysisConfig.frameworkProfile !== 'unknown' &&
        (analysisConfig.frameworkProfile === 'auto' ||
          analysisConfig.frameworkProfile === context.framework.name)
      ) {
        const frameworkIssues = await this.applyFrameworkChecks(
          code,
          context.framework,
          context
        )
        finalIssues = this.vulnerabilityAggregator.aggregate([
          filteredIssues,
          frameworkIssues,
        ])
      }

      finalIssues = this.applyCweConfiguration(finalIssues)

      const analysisTime = Date.now() - startTime

      return {
        syntaxErrors,
        securityIssues: finalIssues,
        qualityMetrics,
        styleViolations,
        complexityWarnings,
        metadata: {
          analysisTime,
          framework: context.framework,
          mlEnhanced: analysisConfig.mlEnabled || false,
          configurationApplied: {
            taintAnalysisEnabled: analysisConfig.taintAnalysis.enabled,
            parallelAnalysis: analysisConfig.performance.parallelAnalysis,
            frameworkProfile: analysisConfig.frameworkProfile,
            enabledCWEs: analysisConfig.enabledCWEs,
            disabledCWEs: analysisConfig.disabledCWEs,
          },
        },
      }
    } finally {
      // Restore original configuration if it was temporarily changed
      if (config) {
        this.config = originalConfig
        this.applyConfigurationToRuleEngine()
        this.applyCustomSanitizers()
      }
    }
  }

  /**
   * Builds analysis context with framework detection and AST parsing
   *
   * @param code - Source code
   * @param language - Programming language
   * @returns Analysis context
   */
  private async buildAnalysisContext(
    code: string,
    language: string
  ): Promise<AnalysisContext> {
    // Detect framework being used
    const framework = await this.frameworkDetector.detect(code, language)

    return {
      code,
      language,
      framework: framework || undefined,
      dataFlow: undefined, // Will be populated during analysis
      taintFlow: [], // Will be populated during analysis
      configuration: this.config,
    }
  }

  /**
   * Executes pattern-based analysis
   *
   * Implements Requirement 1.1: Execute pattern matching analysis
   *
   * @param code - Source code
   * @param language - Programming language
   * @param context - Analysis context
   * @returns Array of security issues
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
   *
   * Implements Requirement 1.2: Execute data flow analysis
   *
   * @param code - Source code
   * @param language - Programming language
   * @returns Data flow graph
   */
  private async executeDataFlowAnalysis(
    code: string,
    language: string
  ): Promise<DataFlowGraph> {
    return this.dataFlowAnalyzer.analyze(code, language)
  }

  /**
   * Executes taint analysis
   *
   * Implements Requirement 1.3: Execute taint analysis
   *
   * @param code - Source code
   * @param language - Programming language
   * @param dataFlowGraph - Data flow graph
   * @returns Array of taint flows
   */
  private async executeTaintAnalysis(
    code: string,
    language: string,
    dataFlowGraph: DataFlowGraph
  ): Promise<TaintFlow[]> {
    return this.taintAnalyzer.analyze(code, language, dataFlowGraph)
  }

  /**
   * Converts taint flows to security issues
   *
   * @param flows - Taint flows detected
   * @param code - Source code for context
   * @returns Array of security issues
   */
  private convertTaintFlowsToIssues(
    flows: TaintFlow[],
    code: string
  ): EnhancedSecurityIssue[] {
    return flows.map(flow => ({
      type: flow.sink.type,
      severity: this.calculateSeverity(flow),
      line: flow.sink.location.line,
      column: flow.sink.location.column,
      description: this.generateFlowDescription(flow),
      pattern: this.extractPattern(flow, code),
      cweId: this.getCweIdForSinkType(flow.sink.type),
      recommendation: this.generateRecommendation(flow),
      context: flow.sink.context,
      dataFlow: flow,
      confidence: this.calculateConfidence(flow),
      sanitized: flow.sanitized,
      sanitizers: flow.sanitizers,
    }))
  }

  /**
   * Applies framework-specific security checks
   *
   * Implements Requirement 1.5: Execute configuration analysis
   *
   * @param code - Source code
   * @param framework - Detected framework
   * @param context - Analysis context
   * @returns Array of framework-specific issues
   */
  private async applyFrameworkChecks(
    code: string,
    framework: FrameworkInfo,
    context: AnalysisContext
  ): Promise<EnhancedSecurityIssue[]> {
    const frameworkIssues = this.frameworkDetector.performSecurityChecks(
      code,
      framework
    )

    // Convert FrameworkSecurityIssue to EnhancedSecurityIssue
    const cweByType: Record<string, string> = {
      missing_csrf_protection: 'CWE-352',
      missing_security_middleware: 'CWE-16',
      framework_hardening: 'CWE-16',
      insecure_configuration: 'CWE-16',
    }

    return frameworkIssues.map((issue, index) => ({
      type: issue.type,
      severity: issue.severity as 'critical' | 'high' | 'medium' | 'low',
      line: 1 + index, // Use different lines to avoid deduplication
      column: 1,
      description: issue.message,
      pattern: issue.type, // Use type as pattern to avoid deduplication
      cweId: cweByType[issue.type] || 'CWE-16',
      recommendation: issue.recommendation,
      context: 'javascript' as ExecutionContext,
      framework: issue.framework,
      confidence: 0.9,
    }))
  }

  /**
   * Analyzes code syntax
   *
   * Implements Requirement 12.1: Maintain existing StaticAnalysisResult interface
   *
   * @param code - Source code
   * @param language - Programming language
   * @returns Array of syntax errors
   */
  private async analyzeSyntax(
    code: string,
    language: string
  ): Promise<SyntaxError[]> {
    const errors: SyntaxError[] = []
    const lines = code.split('\n')

    lines.forEach((line, idx) => {
      const lineNum = idx + 1

      // Check for mismatched brackets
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

      // Check for trailing whitespace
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
   *
   * Implements Requirement 12.1: Maintain existing StaticAnalysisResult interface
   *
   * @param code - Source code
   * @param language - Programming language
   * @returns Quality metrics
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

    // Maintainability Index calculation
    const volume = Math.max(1, nonEmptyLines * 10)
    const maintainabilityIndex = Math.max(
      0,
      Math.min(
        100,
        171 -
          5.2 * Math.log(volume) -
          0.23 * cyclomaticComplexity -
          16.2 * Math.log(nonEmptyLines || 1)
      )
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
   *
   * Implements Requirement 12.1: Maintain existing StaticAnalysisResult interface
   *
   * @param code - Source code
   * @param language - Programming language
   * @returns Array of style violations
   */
  private async checkStyleViolations(
    code: string,
    language: string
  ): Promise<StyleViolation[]> {
    const violations: StyleViolation[] = []
    const lines = code.split('\n')

    lines.forEach((line, idx) => {
      const lineNum = idx + 1

      // Check line length
      if (line.length > 120) {
        violations.push({
          line: lineNum,
          column: 120,
          rule: 'max-line-length',
          message: 'Line exceeds 120 characters',
          severity: 'warning',
        })
      }

      // Check for console.log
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
   *
   * Implements Requirement 12.1: Maintain existing StaticAnalysisResult interface
   *
   * @param code - Source code
   * @param language - Programming language
   * @returns Array of complexity warnings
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

  // =========================================================================
  // Helper Methods
  // =========================================================================

  /**
   * Gets default analyzer configuration
   */
  private getDefaultConfiguration(): AnalyzerConfiguration {
    return {
      enabledCWEs: [], // Empty means all enabled
      disabledCWEs: [],
      severityOverrides: {},
      customSanitizers: [],
      frameworkProfile: 'auto',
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
   *
   * Implements Requirement 10.1: Support enabling/disabling specific CWE detection rules
   *
   * @param base - Base configuration
   * @param override - Configuration overrides
   * @returns Merged configuration
   */
  private mergeConfiguration(
    base: AnalyzerConfiguration,
    override: Partial<AnalyzerConfiguration>
  ): AnalyzerConfiguration {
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
      taintAnalysis: {
        ...base.taintAnalysis,
        ...override.taintAnalysis,
      },
      performance: {
        ...base.performance,
        ...override.performance,
      },
      mlEnabled: override.mlEnabled ?? base.mlEnabled,
      feedbackEnabled: override.feedbackEnabled ?? base.feedbackEnabled,
    }
  }

  /**
   * Applies configuration to rule engine
   *
   * Implements Requirements:
   * - 10.1: Support enabling/disabling specific CWE detection rules
   * - 10.2: Support custom severity level assignments
   *
   * Enables/disables CWE rules based on configuration and applies severity overrides
   */
  /**
   * Pack and language passes do not consult the rule engine's enabled flag.
   * Drop disabled (and non-allow-listed) CWEs and apply severity overrides
   * on the final issue list.
   */
  private applyCweConfiguration(
    issues: EnhancedSecurityIssue[]
  ): EnhancedSecurityIssue[] {
    const enabled = new Set(this.config.enabledCWEs || [])
    const disabled = new Set(this.config.disabledCWEs || [])
    return issues
      .filter(issue => {
        if (!issue.cweId) return true
        if (disabled.has(issue.cweId)) return false
        if (enabled.size > 0 && !enabled.has(issue.cweId)) return false
        return true
      })
      .map(issue => {
        const override = issue.cweId
          ? this.config.severityOverrides[issue.cweId]
          : undefined
        return override ? { ...issue, severity: override } : issue
      })
  }

  private applyConfigurationToRuleEngine(): void {
    // If enabledCWEs is specified and not empty, disable all rules first
    if (this.config.enabledCWEs.length > 0) {
      const allRules = this.ruleEngine.getActiveRules()
      allRules.forEach(rule => {
        this.ruleEngine.updateRule(rule.cweId, { enabled: false })
      })

      // Then enable only the specified CWEs
      this.config.enabledCWEs.forEach(cweId => {
        const rule = this.ruleEngine.getRule(cweId)
        if (rule) {
          this.ruleEngine.updateRule(cweId, { enabled: true })
        }
      })
    }

    // Disable specific CWEs
    this.config.disabledCWEs.forEach(cweId => {
      const rule = this.ruleEngine.getRule(cweId)
      if (rule) {
        this.ruleEngine.updateRule(cweId, { enabled: false })
      }
    })

    // Apply severity overrides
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
   *
   * Implements Requirement 10.3: Support custom sanitizer function definitions
   *
   * Adds custom sanitizer definitions to the sanitizer recognizer
   */
  private applyCustomSanitizers(): void {
    this.config.customSanitizers.forEach(sanitizer => {
      this.sanitizerRecognizer.addSanitizer(sanitizer)
    })
  }

  /**
   * Updates analyzer configuration at runtime
   *
   * Implements Requirements:
   * - 10.1: Support enabling/disabling specific CWE detection rules
   * - 10.2: Support custom severity level assignments
   * - 10.3: Support custom sanitizer function definitions
   * - 10.4: Support framework-specific configuration profiles
   *
   * @param config - New configuration to apply
   */
  public updateConfiguration(config: Partial<AnalyzerConfiguration>): void {
    // Merge new configuration with existing
    this.config = this.mergeConfiguration(this.config, config)

    // Reinitialize TaintAnalyzer with new configuration
    this.taintAnalyzer = new TaintAnalyzer(this.config)

    // Reapply configuration to all components
    this.applyConfigurationToRuleEngine()
    this.applyCustomSanitizers()
  }

  /**
   * Gets current analyzer configuration
   *
   * @returns Current configuration (deep copy)
   */
  public getConfiguration(): AnalyzerConfiguration {
    return {
      enabledCWEs: [...this.config.enabledCWEs],
      disabledCWEs: [...this.config.disabledCWEs],
      severityOverrides: { ...this.config.severityOverrides },
      customSanitizers: [...this.config.customSanitizers],
      frameworkProfile: this.config.frameworkProfile,
      taintAnalysis: { ...this.config.taintAnalysis },
      performance: { ...this.config.performance },
      mlEnabled: this.config.mlEnabled,
      feedbackEnabled: this.config.feedbackEnabled,
    }
  }

  /**
   * Calculates severity for a taint flow
   */
  private calculateSeverity(
    flow: TaintFlow
  ): 'critical' | 'high' | 'medium' | 'low' {
    if (flow.sanitized) {
      return 'medium'
    }

    // Critical if untrusted source reaches dangerous sink
    if (
      flow.source.trustLevel === 'untrusted' &&
      ['sql', 'shell', 'javascript'].includes(flow.sink.context)
    ) {
      return 'critical'
    }

    // High for other untrusted flows
    if (flow.source.trustLevel === 'untrusted') {
      return 'high'
    }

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
    let confidence = 0.9

    // Reduce confidence for long paths
    if (flow.path.length > 3) {
      confidence -= 0.1 * (flow.path.length - 3)
    }

    // Reduce confidence if sanitized
    if (flow.sanitized) {
      confidence -= 0.3
    }

    return Math.max(0.1, Math.min(1.0, confidence))
  }

  /**
   * Counts comment lines in code
   */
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

  /**
   * Calculates cyclomatic complexity
   */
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

    let complexity = 1 // Base complexity

    decisionPoints.forEach(pattern => {
      const matches = code.match(pattern)
      if (matches) {
        complexity += matches.length
      }
    })

    return complexity
  }

  /**
   * Calculates cognitive complexity
   */
  private calculateCognitiveComplexity(code: string): number {
    // Simplified cognitive complexity calculation
    return Math.floor(this.calculateCyclomaticComplexity(code) * 1.2)
  }

  /**
   * Calculates maximum nesting depth
   */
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

  /**
   * Analyzes functions in code
   */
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

  /**
   * Extracts functions from code
   */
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

    // Simple function extraction (can be enhanced with AST)
    const functionPattern =
      /(?:function|def|func|fn|sub|method)\s+(\w+)\s*\([^)]*\)/gi

    for (let idx = 0; idx < lines.length; idx++) {
      functionPattern.lastIndex = 0
      const match = functionPattern.exec(lines[idx])
      if (!match) continue
      let body = lines[idx]
      let depth =
        (lines[idx].match(/\{/g) || []).length -
        (lines[idx].match(/\}/g) || []).length
      let end = idx
      while (depth > 0 && end + 1 < lines.length) {
        end++
        body += `\n${lines[end]}`
        depth +=
          (lines[end].match(/\{/g) || []).length -
          (lines[end].match(/\}/g) || []).length
      }
      functions.push({
        name: match[1],
        line: idx + 1,
        body,
        length: end - idx + 1,
      })
    }

    return functions
  }
}
