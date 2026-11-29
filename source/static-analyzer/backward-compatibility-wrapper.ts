/**
 * Backward Compatibility Wrapper for Enhanced Static Code Analyzer
 *
 * This wrapper ensures that the enhanced analyzer maintains full backward
 * compatibility with the existing StaticCodeAnalyzer interface.
 *
 * Implements Requirements:
 * - 12.1: Maintain existing StaticAnalysisResult interface
 * - 12.2: Support all currently supported languages
 * - 12.3: Preserve existing security pattern detection
 *
 * Key Features:
 * - Maps enhanced results to legacy interface
 * - Preserves all existing security patterns
 * - Supports all currently supported languages
 * - Maintains existing method signatures
 * - Ensures no breaking changes for existing consumers
 */

import { EnhancedStaticAnalyzer } from './enhanced-static-analyzer'
import {
  AnalysisResult,
  ComplexityWarning,
  QualityMetrics,
  StyleViolation,
  SyntaxError,
} from './interfaces'
import { AnalyzerConfiguration, EnhancedSecurityIssue } from './types'

/**
 * Legacy interface that existing code depends on
 * This matches the interface from lib/services/static-code-analyzer.ts
 */
export interface StaticAnalysisResult {
  syntaxErrors: StaticSyntaxError[]
  securityIssues: StaticSecurityIssue[]
  qualityMetrics: StaticQualityMetrics
  styleViolations: StaticStyleViolation[]
  complexityWarnings: StaticComplexityWarning[]
}

export interface StaticSyntaxError {
  line: number
  column: number
  message: string
  severity: 'error' | 'warning'
  code: string
  fix?: string
}

export interface StaticSecurityIssue {
  type: SecurityIssueType
  severity: 'critical' | 'high' | 'medium' | 'low'
  line: number
  column: number
  description: string
  pattern: string
  cweId?: string
  recommendation: string
}

export type SecurityIssueType =
  | 'sql_injection'
  | 'xss'
  | 'command_injection'
  | 'path_traversal'
  | 'ssti'
  | 'hardcoded_secret'
  | 'weak_crypto'
  | 'insecure_random'
  | 'buffer_overflow'
  | 'prototype_pollution'
  | 'nosql_injection'
  | 'jwt_manipulation'
  | 'xxe'
  | 'ssrf'
  | 'regex_dos'
  | 'insecure_direct_object_reference'
  | 'insecure_authentication'
  | 'insecure_deserialization'
  | 'cache_poisoning'
  | 'header_injection'
  | 'security_misconfiguration'
  | 'logic_flaw'
  | 'information_exposure'
  | 'ml_model_loading'
  | 'ml_model_inversion'
  | 'ml_membership_inference'
  | 'ml_data_poisoning'
  | 'ml_model_extraction'
  | 'insecure_storage'

export interface StaticQualityMetrics {
  linesOfCode: number
  nonEmptyLines: number
  commentLines: number
  cyclomaticComplexity: number
  cognitiveComplexity: number
  maxNestingDepth: number
  functionCount: number
  averageFunctionLength: number
  maintainabilityIndex: number
  halsteadMetrics?: HalsteadMetrics
}

export interface HalsteadMetrics {
  vocabulary: number
  length: number
  calculatedLength: number
  volume: number
  difficulty: number
  effort: number
  time: number
  bugs: number
}

export interface StaticStyleViolation {
  line: number
  column: number
  rule: string
  message: string
  severity: 'error' | 'warning' | 'info'
  fix?: string
}

export interface StaticComplexityWarning {
  functionName: string
  line: number
  cyclomaticComplexity: number
  cognitiveComplexity: number
  threshold: number
  recommendation: string
}

/**
 * Backward Compatibility Wrapper
 *
 * This class wraps the EnhancedStaticAnalyzer and provides the legacy
 * interface that existing code expects. It ensures that:
 * 1. All existing method signatures are preserved
 * 2. All existing return types are maintained
 * 3. All existing security patterns are detected
 * 4. All currently supported languages continue to work
 */
export class BackwardCompatibilityWrapper {
  private enhancedAnalyzer: EnhancedStaticAnalyzer

  constructor(config?: Partial<AnalyzerConfiguration>) {
    this.enhancedAnalyzer = new EnhancedStaticAnalyzer(config)
  }

  /**
   * Performs comprehensive static analysis on code
   *
   * This method maintains the exact signature and behavior of the original
   * StaticCodeAnalyzer.analyze() method.
   *
   * Implements Requirements:
   * - 12.1: Maintains existing StaticAnalysisResult interface
   * - 12.2: Supports all currently supported languages
   * - 12.3: Preserves existing security pattern detection
   *
   * @param code - The source code to analyze
   * @param language - Programming language of the code
   * @returns Complete static analysis results in legacy format
   */
  async analyze(code: string, language: string): Promise<StaticAnalysisResult> {
    // Normalize language to match legacy behavior
    const normalizedLang = this.normalizeLanguage(language)

    // Execute enhanced analysis
    const enhancedResult = await this.enhancedAnalyzer.analyze(
      code,
      normalizedLang
    )

    // Convert enhanced results to legacy format
    return this.convertToLegacyFormat(enhancedResult)
  }

  /**
   * Converts enhanced analysis results to legacy format
   *
   * This ensures that existing code consuming the analyzer results
   * continues to work without any modifications.
   *
   * @param enhancedResult - Enhanced analysis result
   * @returns Legacy format analysis result
   */
  private convertToLegacyFormat(
    enhancedResult: AnalysisResult
  ): StaticAnalysisResult {
    return {
      syntaxErrors: this.convertSyntaxErrors(enhancedResult.syntaxErrors),
      securityIssues: this.convertSecurityIssues(enhancedResult.securityIssues),
      qualityMetrics: this.convertQualityMetrics(enhancedResult.qualityMetrics),
      styleViolations: this.convertStyleViolations(
        enhancedResult.styleViolations
      ),
      complexityWarnings: this.convertComplexityWarnings(
        enhancedResult.complexityWarnings
      ),
    }
  }

  /**
   * Converts syntax errors to legacy format
   */
  private convertSyntaxErrors(errors: SyntaxError[]): StaticSyntaxError[] {
    return errors.map(error => ({
      line: error.line,
      column: error.column,
      message: error.message,
      severity: error.severity,
      code: error.code,
      fix: error.fix,
    }))
  }

  /**
   * Converts enhanced security issues to legacy format
   *
   * This method ensures that all enhanced features (like data flow tracking,
   * context awareness, etc.) are preserved in the description and recommendation
   * fields, while maintaining the legacy interface structure.
   */
  private legacyIssueType(issue: EnhancedSecurityIssue): SecurityIssueType {
    const byCwe: Record<string, SecurityIssueType> = {
      'CWE-89': 'sql_injection',
      'CWE-79': 'xss',
      'CWE-80': 'xss',
      'CWE-78': 'command_injection',
      'CWE-77': 'command_injection',
      'CWE-22': 'path_traversal',
      'CWE-23': 'path_traversal',
      'CWE-798': 'hardcoded_secret',
      'CWE-259': 'hardcoded_secret',
      'CWE-327': 'weak_crypto',
      'CWE-328': 'weak_crypto',
      'CWE-330': 'insecure_random',
      'CWE-338': 'insecure_random',
      'CWE-94': 'logic_flaw',
      'CWE-502': 'insecure_deserialization',
      'CWE-611': 'xxe',
      'CWE-918': 'ssrf',
      'CWE-943': 'nosql_injection',
      'CWE-1321': 'prototype_pollution',
      'CWE-1333': 'regex_dos',
    }
    const cwe = (issue.cweId || '').toUpperCase()
    if (byCwe[cwe]) return byCwe[cwe]

    const type = (issue.type || '').toLowerCase()
    if (type.includes('sql')) return 'sql_injection'
    if (type.includes('xss') || type.includes('innerhtml')) return 'xss'
    if (type.includes('command')) return 'command_injection'
    if (type.includes('path') || type.includes('traversal')) return 'path_traversal'
    if (
      type.includes('secret') ||
      type.includes('credential') ||
      type.includes('hardcoded')
    ) {
      return 'hardcoded_secret'
    }
    if (type.includes('crypto') || type.includes('md5') || type.includes('hash')) {
      return 'weak_crypto'
    }
    return (issue.type as SecurityIssueType) || 'logic_flaw'
  }

  private convertSecurityIssues(
    issues: EnhancedSecurityIssue[]
  ): StaticSecurityIssue[] {
    return issues.map(issue => {
      // Build enhanced description that includes additional context
      let description = issue.description

      // Add data flow information if available
      if (issue.dataFlow) {
        const flowInfo = this.formatDataFlowInfo(issue.dataFlow)
        description += ` ${flowInfo}`
      }

      // Add confidence information if available
      if (issue.confidence !== undefined && issue.confidence < 0.8) {
        description += ` (Confidence: ${Math.round(issue.confidence * 100)}%)`
      }

      // Add sanitization information if available
      if (issue.sanitized && issue.sanitizers && issue.sanitizers.length > 0) {
        description += ` Note: Partially sanitized by ${issue.sanitizers.join(', ')}`
      }

      return {
        type: this.legacyIssueType(issue),
        severity: issue.severity,
        line: issue.line,
        column: issue.column,
        description,
        pattern: issue.pattern,
        cweId: issue.cweId,
        recommendation: issue.recommendation,
      }
    })
  }

  /**
   * Formats data flow information for inclusion in description
   */
  private formatDataFlowInfo(dataFlow: any): string {
    if (!dataFlow || !dataFlow.path || dataFlow.path.length === 0) {
      return ''
    }

    const pathLength = dataFlow.path.length
    if (pathLength === 1) {
      return '[Direct flow]'
    }

    return `[Flow path: ${pathLength} steps]`
  }

  /**
   * Converts quality metrics to legacy format
   */
  private convertQualityMetrics(metrics: QualityMetrics): StaticQualityMetrics {
    return {
      linesOfCode: metrics.linesOfCode,
      nonEmptyLines: metrics.nonEmptyLines,
      commentLines: metrics.commentLines,
      cyclomaticComplexity: metrics.cyclomaticComplexity,
      cognitiveComplexity: metrics.cognitiveComplexity,
      maxNestingDepth: metrics.maxNestingDepth,
      functionCount: metrics.functionCount,
      averageFunctionLength: metrics.averageFunctionLength,
      maintainabilityIndex: metrics.maintainabilityIndex,
      // Halstead metrics are optional in legacy format
      halsteadMetrics: undefined,
    }
  }

  /**
   * Converts style violations to legacy format
   */
  private convertStyleViolations(
    violations: StyleViolation[]
  ): StaticStyleViolation[] {
    return violations.map(violation => ({
      line: violation.line,
      column: violation.column,
      rule: violation.rule,
      message: violation.message,
      severity: violation.severity,
      fix: violation.fix,
    }))
  }

  /**
   * Converts complexity warnings to legacy format
   */
  private convertComplexityWarnings(
    warnings: ComplexityWarning[]
  ): StaticComplexityWarning[] {
    return warnings.map(warning => ({
      functionName: warning.functionName,
      line: warning.line,
      cyclomaticComplexity: warning.cyclomaticComplexity,
      cognitiveComplexity: warning.cognitiveComplexity,
      threshold: warning.threshold,
      recommendation: warning.recommendation,
    }))
  }

  /**
   * Normalizes language identifiers to standard names
   *
   * This maintains the same language normalization behavior as the
   * original StaticCodeAnalyzer to ensure compatibility.
   */
  private normalizeLanguage(language: string): string {
    const normalized = language.toLowerCase().trim()
    const mapping: Record<string, string> = {
      js: 'javascript',
      ts: 'typescript',
      py: 'python',
      rb: 'ruby',
      cs: 'csharp',
      cpp: 'c++',
      'c++': 'cpp',
      ios: 'swift',
      yml: 'yaml',
    }
    return mapping[normalized] || normalized
  }
}

/**
 * Factory function to create a backward-compatible analyzer instance
 *
 * This provides a simple way for existing code to use the enhanced analyzer
 * without any changes to their code.
 *
 * @param config - Optional analyzer configuration
 * @returns Backward-compatible analyzer instance
 */
export function createStaticCodeAnalyzer(
  config?: Partial<AnalyzerConfiguration>
): BackwardCompatibilityWrapper {
  return new BackwardCompatibilityWrapper(config)
}

/**
 * Default export for drop-in replacement
 *
 * Existing code can simply replace:
 *   import { StaticCodeAnalyzer } from './static-code-analyzer'
 * with:
 *   import { StaticCodeAnalyzer } from './static-analyzer/backward-compatibility-wrapper'
 *
 * And everything will continue to work exactly as before, but with enhanced
 * detection capabilities under the hood.
 */
export { BackwardCompatibilityWrapper as StaticCodeAnalyzer }
