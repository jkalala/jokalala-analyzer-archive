/**
 * Interface Definitions for Enhanced Static Code Analyzer Components
 *
 * This file defines the contracts for all major analyzer components
 * in the multi-layer analysis pipeline.
 */

import {
  AnalysisContext,
  AnalyzerConfiguration,
  ASTNode,
  CWERule,
  DataFlowGraph,
  EnhancedSecurityIssue,
  FeedbackRecord,
  FrameworkInfo,
  LearningMetrics,
  MLFeatures,
  MLPrediction,
  ModelPerformance,
  PatternAnalysis,
  SanitizerInfo,
  TaintFlow,
} from './types'

// ============================================================================
// Core Analyzer Interface
// ============================================================================

/**
 * Main static code analyzer interface
 */
/**
 * Analysis options for the static code analyzer
 */
export interface AnalysisOptions {
  /** Code diff for pre-filter optimization */
  diff?: string

  /** Configuration overrides for this analysis */
  config?: Partial<AnalyzerConfiguration>

  /** Optional multi-file map for cross-file relative-import taint (P2c) */
  fileMap?: Map<string, string>

  /** Entry file path key inside `fileMap` */
  entryPath?: string
}

export interface IStaticCodeAnalyzer {
  /**
   * Performs comprehensive static analysis on code
   * @param code - Source code to analyze
   * @param language - Programming language
   * @param options - Optional analysis options including configuration overrides
   * @returns Analysis results with security issues and metrics
   */
  analyze(
    code: string,
    language: string,
    options?: AnalysisOptions | Partial<AnalyzerConfiguration>
  ): Promise<AnalysisResult>
}

/**
 * Analysis result structure
 */
export interface AnalysisResult {
  // Core fields (optional for language analyzer compatibility)
  syntaxErrors?: SyntaxError[]
  securityIssues?: EnhancedSecurityIssue[]
  qualityMetrics?: QualityMetrics
  styleViolations?: StyleViolation[]
  complexityWarnings?: ComplexityWarning[]
  /** Indicates if the analysis was successful (used by language analyzers) */
  success?: boolean
  /** Issues array alias for language analyzers */
  issues?: EnhancedSecurityIssue[]
  metadata?: {
    analysisTime?: number
    framework?: FrameworkInfo | string
    language?: string
    mlEnhanced?: boolean
    llmEnhanced?: boolean
    llmStats?: {
      candidatesAnalyzed: number
      suppressed: number
      averageConfidence: number
      apiCalls: number
      totalLatency: number
      averageLatency: number
      cveMatches?: number
      preFilterStats?: {
        enabled: boolean
        diffsAnalyzed: number
        diffsSkipped: number
        averageLatency: number
        skipRate: number
      }
    }
    preFilterReason?: string
    /** Set when Stage-2 retrieval ran. Alarm is true only if every query fell open. */
    retrievalFallback?: {
      queries: number
      fallbacks: number
      rate: number
      alarm: boolean
    }
    configurationApplied?: {
      taintAnalysisEnabled: boolean
      parallelAnalysis: boolean
      frameworkProfile?: string
      enabledCWEs: string[]
      disabledCWEs: string[]
    }
    qualityMetrics?: {
      analysisId: string
      timestamp: Date
      durationMs: number
      language: string
      codeSize: number
      stage1IssueCount: number
      stage2IssueCount: number
      suppressedCount: number
      avgConfidence: number
      confidenceDistribution: Record<string, number>
      cweBreakdown: Record<string, number>
      frameworkDetected?: string
      cveMatchCount: number
      llmApiCalls: number
      tokensUsed?: number
      estimatedCost?: number
    }
    // Extended metadata for language-specific analyzers
    linesAnalyzed?: number
    issuesFound?: number
    /** True when the data-flow graph is empty because parsing failed. */
    parseFailed?: boolean
    parseError?: string
    version?: string
    isFlutter?: boolean
    platform?: string
    solidityVersion?: string
    [key: string]: unknown
  }

  // Summary for API responses
  summary?: {
    totalIssues: number
    criticalIssues?: number
    highIssues?: number
    mediumIssues?: number
    lowIssues?: number
  }
}

/**
 * Syntax error information
 */
export interface SyntaxError {
  line: number
  column: number
  message: string
  severity: 'error' | 'warning'
  code: string
  fix?: string
}

/**
 * Quality metrics
 */
export interface QualityMetrics {
  linesOfCode: number
  nonEmptyLines: number
  commentLines: number
  cyclomaticComplexity: number
  cognitiveComplexity: number
  maxNestingDepth: number
  functionCount: number
  averageFunctionLength: number
  maintainabilityIndex: number
}

/**
 * Style violation
 */
export interface StyleViolation {
  line: number
  column: number
  rule: string
  message: string
  severity: 'error' | 'warning' | 'info'
  fix?: string
}

/**
 * Complexity warning
 */
export interface ComplexityWarning {
  functionName: string
  line: number
  cyclomaticComplexity: number
  cognitiveComplexity: number
  threshold: number
  recommendation: string
}

// ============================================================================
// Pattern Analyzer Interface
// ============================================================================

/**
 * Pattern-based vulnerability detection
 */
export interface IPatternAnalyzer {
  /**
   * Analyzes code using pattern matching
   * @param code - Source code to analyze
   * @param language - Programming language
   * @param context - Analysis context
   * @returns Array of detected security issues
   */
  analyze(
    code: string,
    language: string,
    context: AnalysisContext
  ): Promise<EnhancedSecurityIssue[]>

  /**
   * Adds a custom detection pattern
   * @param pattern - Regular expression pattern
   * @param rule - CWE rule associated with pattern
   */
  addPattern(pattern: RegExp, rule: CWERule): void

  /**
   * Removes a detection pattern
   * @param cweId - CWE identifier of pattern to remove
   */
  removePattern(cweId: string): void
}

// ============================================================================
// Data Flow Analyzer Interface
// ============================================================================

/**
 * Data flow analysis for tracking variable assignments and transformations
 */
export interface IDataFlowAnalyzer {
  /**
   * Builds a data flow graph from code
   * @param code - Source code to analyze
   * @param language - Programming language
   * @returns Data flow graph
   */
  analyze(
    code: string,
    language: string,
    crossFile?: {
      fileMap: Map<string, string>
      entryPath: string
    }
  ): Promise<DataFlowGraph>

  /**
   * Tracks taint propagation through the code
   * @param graph - Data flow graph
   * @param sources - Taint sources (user inputs)
   * @param sinks - Taint sinks (dangerous operations)
   * @returns Array of taint flows
   */
  trackTaint(
    graph: DataFlowGraph,
    sources: string[],
    sinks: string[]
  ): TaintFlow[]

  /**
   * Checks if a variable is sanitized before reaching a sink
   * @param flow - Taint flow to check
   * @param sanitizers - Known sanitization functions
   * @returns Sanitizer information if found
   */
  checkSanitization(
    flow: TaintFlow,
    sanitizers: SanitizerInfo[]
  ): SanitizerInfo | null
}

// ============================================================================
// AST Analyzer Interface
// ============================================================================

/**
 * Abstract Syntax Tree analysis
 */
export interface IASTAnalyzer {
  /**
   * Parses code into an AST
   * @param code - Source code to parse
   * @param language - Programming language
   * @returns AST root node
   */
  parse(code: string, language: string): Promise<ASTNode>

  /**
   * Traverses the AST and applies visitor functions
   * @param node - AST node to traverse
   * @param visitor - Visitor functions for different node types
   */
  traverse(node: ASTNode, visitor: ASTVisitor): void

  /**
   * Finds nodes matching a specific pattern
   * @param node - AST root node
   * @param pattern - Pattern to match
   * @returns Array of matching nodes
   */
  findNodes(node: ASTNode, pattern: NodePattern): ASTNode[]

  /**
   * Extracts security-relevant patterns from AST
   * @param node - AST root node
   * @returns Pattern analysis results
   */
  extractPatterns(node: ASTNode): PatternAnalysis
}

/**
 * AST visitor pattern
 */
export interface ASTVisitor {
  enter?: (node: ASTNode) => void | boolean
  exit?: (node: ASTNode) => void
  [nodeType: string]: ((node: ASTNode) => void | boolean) | undefined
}

/**
 * Node pattern for AST searching
 */
export interface NodePattern {
  type?: string
  properties?: Record<string, unknown>
  children?: NodePattern[]
}

// ============================================================================
// ML Analyzer Interface
// ============================================================================

/**
 * Machine learning-based vulnerability detection
 */
export interface IMLAnalyzer {
  /**
   * Analyzes code using ML models
   * @param code - Source code to analyze
   * @param language - Programming language
   * @param context - Analysis context
   * @returns ML predictions for vulnerabilities
   */
  analyze(
    code: string,
    language: string,
    context: AnalysisContext
  ): Promise<MLPrediction[]>

  /**
   * Extracts features from code for ML analysis
   * @param code - Source code
   * @param ast - Abstract syntax tree
   * @returns Feature vector
   */
  extractFeatures(code: string, ast: ASTNode): MLFeatures

  /**
   * Trains the model with feedback data
   * @param feedback - User feedback on predictions
   */
  train(feedback: FeedbackRecord[]): Promise<void>

  /**
   * Gets current model performance metrics
   * @returns Performance metrics
   */
  getPerformance(): ModelPerformance

  /**
   * Updates model with new training data
   * @param data - Training data
   */
  updateModel(data: TrainingData[]): Promise<void>
}

/**
 * Training data for ML model
 */
export interface TrainingData {
  code: string
  language: string
  features: MLFeatures
  label: boolean
  vulnerability?: string
  severity?: 'critical' | 'high' | 'medium' | 'low'
}

// ============================================================================
// Context Analyzer Interface
// ============================================================================

/**
 * Framework and context-aware analysis
 */
export interface IContextAnalyzer {
  /**
   * Detects framework being used
   * @param code - Source code
   * @param language - Programming language
   * @returns Framework information
   */
  detectFramework(code: string, language: string): Promise<FrameworkInfo | null>

  /**
   * Gets framework-specific sanitizers
   * @param framework - Framework information
   * @returns Array of sanitizer functions
   */
  getFrameworkSanitizers(framework: FrameworkInfo): SanitizerInfo[]

  /**
   * Checks if a function is a known sanitizer
   * @param functionName - Function name to check
   * @param framework - Framework context
   * @returns Sanitizer information if found
   */
  isSanitizer(
    functionName: string,
    framework?: FrameworkInfo
  ): SanitizerInfo | null

  /**
   * Gets context-specific security rules
   * @param framework - Framework information
   * @returns Array of CWE rules
   */
  getContextRules(framework: FrameworkInfo): CWERule[]
}

// ============================================================================
// Learning System Interface
// ============================================================================

/**
 * Adaptive learning system for improving detection accuracy
 */
export interface ILearningSystem {
  /**
   * Records user feedback on a detection
   * @param issueId - Issue identifier
   * @param feedback - User feedback
   */
  recordFeedback(issueId: string, feedback: UserFeedback): Promise<void>

  /**
   * Gets learning metrics
   * @returns Current learning metrics
   */
  getMetrics(): LearningMetrics

  /**
   * Adjusts detection thresholds based on feedback
   */
  adjustThresholds(): Promise<void>

  /**
   * Exports learning data for model training
   * @returns Array of feedback records
   */
  exportLearningData(): Promise<FeedbackRecord[]>

  /**
   * Imports learning data
   * @param data - Feedback records to import
   */
  importLearningData(data: FeedbackRecord[]): Promise<void>
}

/**
 * User feedback on a detection
 */
export interface UserFeedback {
  isAccurate: boolean
  isFalsePositive?: boolean
  actualSeverity?: 'critical' | 'high' | 'medium' | 'low'
  comment?: string
  timestamp: Date
}

// ============================================================================
// Rule Engine Interface
// ============================================================================

/**
 * Rule-based detection engine
 */
export interface IRuleEngine {
  /**
   * Loads CWE rules
   * @param rules - Array of CWE rules
   */
  loadRules(rules: CWERule[]): void

  /**
   * Gets a rule by CWE ID
   * @param cweId - CWE identifier
   * @returns CWE rule if found
   */
  getRule(cweId: string): CWERule | null

  /**
   * Evaluates rules against code
   * @param code - Source code
   * @param context - Analysis context
   * @returns Array of rule violations
   */
  evaluate(code: string, context: AnalysisContext): Promise<RuleViolation[]>

  /**
   * Adds a custom rule
   * @param rule - Custom CWE rule
   */
  addRule(rule: CWERule): void

  /**
   * Removes a rule
   * @param cweId - CWE identifier
   */
  removeRule(cweId: string): void

  /**
   * Gets all active rules
   * @returns Array of active rules
   */
  getActiveRules(): CWERule[]
}

/**
 * Rule violation
 */
export interface RuleViolation {
  rule: CWERule
  location: CodeLocation
  evidence: string
  confidence: number
  suggestion?: string
}

/**
 * Code location
 */
export interface CodeLocation {
  line: number
  column: number
  endLine?: number
  endColumn?: number
  file?: string
}

// ============================================================================
// Report Generator Interface
// ============================================================================

/**
 * Analysis report generation
 */
export interface IReportGenerator {
  /**
   * Generates a report from analysis results
   * @param result - Analysis result
   * @param format - Output format
   * @returns Formatted report
   */
  generate(result: AnalysisResult, format: ReportFormat): Promise<string>

  /**
   * Generates a summary report
   * @param results - Multiple analysis results
   * @returns Summary report
   */
  generateSummary(results: AnalysisResult[]): Promise<SummaryReport>

  /**
   * Exports report to file
   * @param report - Report content
   * @param filePath - Output file path
   */
  exportToFile(report: string, filePath: string): Promise<void>
}

/**
 * Report format options
 */
export type ReportFormat = 'json' | 'html' | 'markdown' | 'sarif' | 'csv'

/**
 * Summary report
 */
export interface SummaryReport {
  totalFiles: number
  totalIssues: number
  issuesBySeverity: Record<string, number>
  issuesByType: Record<string, number>
  averageComplexity: number
  topIssues: EnhancedSecurityIssue[]
  trends?: TrendData
}

/**
 * Trend data for tracking improvements
 */
export interface TrendData {
  previousScan?: Date
  issueChange: number
  newIssues: number
  resolvedIssues: number
  improvementRate: number
}
