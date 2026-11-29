/**
 * Analysis Pipeline - Orchestrates Multi-Layer Security Analysis
 *
 * This module implements the analysis pipeline that coordinates the execution
 * of all analysis phases in the correct order:
 * 1. Pattern Analysis - Regex-based vulnerability detection
 * 2. Data Flow Analysis - Track variable assignments and transformations
 * 3. Taint Analysis - Track untrusted data from sources to sinks
 * 4. Context Enhancement - Apply context-aware recommendations
 * 5. Sanitizer Filtering - Remove false positives from sanitized code
 * 6. Framework Checks - Apply framework-specific security checks
 * 7. Aggregation - Deduplicate and prioritize findings
 *
 * Implements Requirements:
 * - 1.1: Multi-layer analysis pipeline
 * - 1.2: Data flow analysis integration
 * - 1.3: Taint analysis integration
 * - 1.4: AST analysis integration
 * - 1.5: Configuration analysis integration
 */

import { ContextAnalyzer } from './core/context-analyzer'
import { DataFlowAnalyzer } from './core/data-flow-analyzer'
import { FrameworkDetector } from './core/framework-detector'
import { PatternAnalyzer } from './core/pattern-analyzer'
import { SanitizerRecognizer } from './core/sanitizer-recognizer'
import { TaintAnalyzer } from './core/taint-analyzer'
import {
  AnalysisContext,
  AnalyzerConfiguration,
  DataFlowGraph,
  EnhancedSecurityIssue,
  FrameworkInfo,
  TaintFlow,
} from './types'
import { VulnerabilityAggregator } from './core/vulnerability-aggregator'

/**
 * Pipeline execution result containing all intermediate and final results
 */
export interface PipelineResult {
  patternIssues: EnhancedSecurityIssue[]
  taintFlows: TaintFlow[]
  dataFlowGraph: DataFlowGraph
  frameworkInfo: FrameworkInfo | null
  contextEnhancedIssues: EnhancedSecurityIssue[]
  filteredIssues: EnhancedSecurityIssue[]
  finalIssues: EnhancedSecurityIssue[]
  executionTimeMs: number
}

/**
 * Analysis Pipeline
 *
 * Orchestrates the execution of all analysis components in the correct order,
 * managing data flow between components and aggregating results.
 */
export class AnalysisPipeline {
  private patternAnalyzer: PatternAnalyzer
  private dataFlowAnalyzer: DataFlowAnalyzer
  private taintAnalyzer: TaintAnalyzer
  private contextAnalyzer: ContextAnalyzer
  private frameworkDetector: FrameworkDetector
  private sanitizerRecognizer: SanitizerRecognizer
  private vulnerabilityAggregator: VulnerabilityAggregator
  private config: AnalyzerConfiguration

  constructor(
    patternAnalyzer: PatternAnalyzer,
    dataFlowAnalyzer: DataFlowAnalyzer,
    taintAnalyzer: TaintAnalyzer,
    contextAnalyzer: ContextAnalyzer,
    frameworkDetector: FrameworkDetector,
    sanitizerRecognizer: SanitizerRecognizer,
    vulnerabilityAggregator: VulnerabilityAggregator,
    config: AnalyzerConfiguration
  ) {
    this.patternAnalyzer = patternAnalyzer
    this.dataFlowAnalyzer = dataFlowAnalyzer
    this.taintAnalyzer = taintAnalyzer
    this.contextAnalyzer = contextAnalyzer
    this.frameworkDetector = frameworkDetector
    this.sanitizerRecognizer = sanitizerRecognizer
    this.vulnerabilityAggregator = vulnerabilityAggregator
    this.config = config
  }

  /**
   * Execute the complete analysis pipeline
   *
   * @param code - Source code to analyze
   * @param language - Programming language
   * @returns Pipeline execution result with all findings
   */
  async execute(code: string, language: string): Promise<PipelineResult> {
    const startTime = Date.now()

    // Create analysis context
    const context: AnalysisContext = {
      code,
      language,
      configuration: this.config,
    }

    // Phase 1: Framework Detection
    // Detect framework early to inform other analyzers
    const frameworkInfo = await this.executeFrameworkDetection(code, language)
    context.framework = frameworkInfo

    // Phase 2: Data Flow Analysis
    // Build data flow graph for use by taint analyzer
    const dataFlowGraph = await this.executeDataFlowAnalysis(
      code,
      language,
      context
    )
    context.dataFlow = dataFlowGraph

    // Phase 3: Pattern Analysis
    // Execute pattern-based vulnerability detection
    const patternIssues = await this.executePatternAnalysis(
      code,
      language,
      context
    )

    // Phase 4: Taint Analysis
    // Track untrusted data flows from sources to sinks
    const taintFlows = await this.executeTaintAnalysis(
      code,
      language,
      context,
      dataFlowGraph
    )

    // Phase 5: Aggregation
    // Combine and deduplicate findings from all analyzers
    const aggregatedIssues = await this.executeAggregation(
      patternIssues,
      taintFlows,
      context
    )

    // Phase 6: Context Enhancement
    // Apply context-aware recommendations
    const contextEnhancedIssues = await this.executeContextEnhancement(
      aggregatedIssues,
      code,
      context
    )

    // Phase 7: Sanitizer Filtering
    // Remove false positives from properly sanitized code
    const filteredIssues = await this.executeSanitizerFiltering(
      contextEnhancedIssues,
      code,
      context
    )

    // Phase 8: Framework-Specific Checks
    // Apply framework-specific security checks
    const finalIssues = await this.executeFrameworkChecks(
      filteredIssues,
      frameworkInfo,
      code,
      context
    )

    const executionTimeMs = Date.now() - startTime

    return {
      patternIssues,
      taintFlows,
      dataFlowGraph,
      frameworkInfo,
      contextEnhancedIssues,
      filteredIssues,
      finalIssues,
      executionTimeMs,
    }
  }

  /**
   * Phase 1: Framework Detection
   */
  private async executeFrameworkDetection(
    code: string,
    language: string
  ): Promise<FrameworkInfo | null> {
    try {
      return await this.frameworkDetector.detect(code, language)
    } catch (error) {
      console.error('Framework detection failed:', error)
      return null
    }
  }

  /**
   * Phase 2: Data Flow Analysis
   */
  private async executeDataFlowAnalysis(
    code: string,
    language: string,
    context: AnalysisContext
  ): Promise<DataFlowGraph> {
    try {
      return await this.dataFlowAnalyzer.analyze(code, language)
    } catch (error) {
      console.error('Data flow analysis failed:', error)
      return this.createEmptyDataFlowGraph()
    }
  }

  /**
   * Phase 3: Pattern Analysis
   */
  private async executePatternAnalysis(
    code: string,
    language: string,
    context: AnalysisContext
  ): Promise<EnhancedSecurityIssue[]> {
    try {
      return await this.patternAnalyzer.analyze(code, language, context)
    } catch (error) {
      console.error('Pattern analysis failed:', error)
      return []
    }
  }

  /**
   * Phase 4: Taint Analysis
   */
  private async executeTaintAnalysis(
    code: string,
    language: string,
    context: AnalysisContext,
    dataFlowGraph: DataFlowGraph
  ): Promise<TaintFlow[]> {
    if (!this.config.taintAnalysis.enabled) {
      return []
    }

    try {
      return await this.taintAnalyzer.analyze(code, language, dataFlowGraph)
    } catch (error) {
      console.error('Taint analysis failed:', error)
      return []
    }
  }

  /**
   * Phase 5: Aggregation
   */
  private async executeAggregation(
    patternIssues: EnhancedSecurityIssue[],
    taintFlows: TaintFlow[],
    context: AnalysisContext
  ): Promise<EnhancedSecurityIssue[]> {
    try {
      // Convert taint flows to security issues
      const taintIssues = this.convertTaintFlowsToIssues(taintFlows)

      // Aggregate all findings
      return this.vulnerabilityAggregator.aggregate([
        patternIssues,
        taintIssues,
      ])
    } catch (error) {
      console.error('Aggregation failed:', error)
      return [...patternIssues]
    }
  }

  /**
   * Phase 6: Context Enhancement
   */
  private async executeContextEnhancement(
    issues: EnhancedSecurityIssue[],
    code: string,
    context: AnalysisContext
  ): Promise<EnhancedSecurityIssue[]> {
    try {
      return await this.contextAnalyzer.enhance(issues, code, context.language)
    } catch (error) {
      console.error('Context enhancement failed:', error)
      return issues
    }
  }

  /**
   * Phase 7: Sanitizer Filtering
   */
  private async executeSanitizerFiltering(
    issues: EnhancedSecurityIssue[],
    code: string,
    context: AnalysisContext
  ): Promise<EnhancedSecurityIssue[]> {
    try {
      return await this.sanitizerRecognizer.filter(issues, code)
    } catch (error) {
      console.error('Sanitizer filtering failed:', error)
      return issues
    }
  }

  /**
   * Phase 8: Framework-Specific Checks
   */
  private async executeFrameworkChecks(
    issues: EnhancedSecurityIssue[],
    frameworkInfo: FrameworkInfo | null,
    code: string,
    context: AnalysisContext
  ): Promise<EnhancedSecurityIssue[]> {
    if (!frameworkInfo) {
      return issues
    }

    try {
      // Framework-specific checks would be added here in future
      // For now, just return the existing issues
      return issues
    } catch (error) {
      console.error('Framework checks failed:', error)
      return issues
    }
  }

  /**
   * Convert taint flows to security issues
   */
  private convertTaintFlowsToIssues(
    taintFlows: TaintFlow[]
  ): EnhancedSecurityIssue[] {
    return taintFlows.map(flow => ({
      type: flow.sink.type,
      severity: flow.sanitized ? 'low' : 'high',
      line: flow.sink.location.line,
      column: flow.sink.location.column,
      pattern: `taint-flow-${flow.source.type}-to-${flow.sink.type}`,
      description: this.buildTaintFlowDescription(flow),
      recommendation: this.buildTaintFlowRecommendation(flow),
      cweId: this.mapSinkTypeToCWE(flow.sink.type),
      confidence: flow.sanitized ? 0.5 : 0.9,
      dataFlow: flow,
      context: flow.sink.context,
      sanitized: flow.sanitized,
      sanitizers: flow.sanitizers,
    }))
  }

  /**
   * Build detailed description for taint flow
   */
  private buildTaintFlowDescription(flow: TaintFlow): string {
    const pathDescription = flow.path
      .map(
        node =>
          `${node.variable} (line ${node.location.line}${node.operation ? `, ${node.operation}` : ''})`
      )
      .join(' → ')

    return `Data flow detected from ${flow.source.type} source to ${flow.sink.type} sink. Path: ${pathDescription}${flow.sanitized ? '. Note: Sanitization detected but may be insufficient.' : ''}`
  }

  /**
   * Build recommendation for taint flow
   */
  private buildTaintFlowRecommendation(flow: TaintFlow): string {
    if (flow.sanitized && flow.sanitizers.length > 0) {
      return `Current sanitization (${flow.sanitizers.join(', ')}) may be insufficient for ${flow.sink.context} context. Consider additional validation or context-specific encoding.`
    }

    const contextRecommendations: Record<string, string> = {
      html: 'Use HTML entity encoding (e.g., DOMPurify, escape-html)',
      javascript: 'Use JSON.stringify() or avoid dynamic code execution',
      sql: 'Use parameterized queries or prepared statements',
      shell: 'Avoid shell execution or use strict input validation',
      file: 'Validate and sanitize file paths, use allowlists',
      attribute: 'Use attribute-specific encoding',
    }

    return (
      contextRecommendations[flow.sink.context] ||
      'Validate and sanitize all user input before use'
    )
  }

  /**
   * Map sink type to CWE identifier
   */
  private mapSinkTypeToCWE(sinkType: string): string {
    const cweMap: Record<string, string> = {
      xss: 'CWE-79',
      'sql-injection': 'CWE-89',
      'command-injection': 'CWE-78',
      'path-traversal': 'CWE-22',
      'code-injection': 'CWE-94',
      'ldap-injection': 'CWE-90',
      'xpath-injection': 'CWE-643',
    }

    return cweMap[sinkType] || 'CWE-20'
  }

  /**
   * Create empty data flow graph for fallback
   */
  private createEmptyDataFlowGraph(): DataFlowGraph {
    return {
      nodes: new Map(),
      edges: [],
    }
  }
}
