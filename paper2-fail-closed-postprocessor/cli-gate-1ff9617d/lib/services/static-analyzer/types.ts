/**
 * Core Type Definitions for Enhanced Static Code Analyzer
 *
 * This file contains all type definitions for the multi-layer analysis pipeline
 * including taint analysis, data flow tracking, and context-aware detection.
 */

import type { MetavariableComparisonConstraint } from './rules/packs/metavariable-comparison'

// ============================================================================
// Execution Context Types
// ============================================================================

/**
 * Execution context where data is used
 * Used for context-aware vulnerability detection and recommendations
 */
export type ExecutionContext =
  | 'html'
  | 'html_error'
  | 'command'
  | 'session'
  | 'html_content'
  | 'html_attribute'
  | 'javascript'
  | 'sql'
  | 'shell'
  | 'file_path'
  | 'url'
  | 'json'
  | 'serialization'
  | 'ldap'
  | 'nosql'
  | 'template'
  | 'http'
  | 'xml'
  | 'log'
  | 'ruby'

/**
 * Context information with confidence scoring
 */
export interface ContextInfo {
  context: ExecutionContext
  location: CodeLocation
  confidence: number
  recommendedEncoder: string
}

// ============================================================================
// Code Location Types
// ============================================================================

/**
 * Represents a location in source code
 */
export interface CodeLocation {
  line: number
  column: number
  file?: string
}

// ============================================================================
// Taint Analysis Types
// ============================================================================

/**
 * Types of taint sources (untrusted data entry points)
 */
export type TaintSourceType =
  | 'env'
  | 'request'
  | 'input'
  | 'environment'
  | 'storage'
  | 'url'
  | 'file'
  | 'cookie'
  | 'header'
  | 'message'
  | 'database'
  | 'websocket'

/**
 * Trust level of tainted data
 */
export type TrustLevel = 'untrusted' | 'partially_trusted' | 'trusted'

/**
 * Taint source information
 */
export interface TaintSource {
  type: TaintSourceType
  location: CodeLocation
  variable: string
  trustLevel: TrustLevel
  description?: string
}

/**
 * Taint sink information (dangerous operations)
 */
export interface TaintSink {
  type: string
  location: CodeLocation
  function: string
  context: ExecutionContext
  dangerLevel: 'critical' | 'high' | 'medium' | 'low'
  /** Absolute line text used when sink lives outside the entry buffer */
  sourceLine?: string
}

/**
 * Node in a taint propagation path
 */
export interface TaintPathNode {
  variable: string
  location: CodeLocation
  operation: 'assign' | 'concat' | 'call' | 'return' | 'property_access'
  source?: TaintSource
  depth: number
  parent?: TaintPathNode
}

/**
 * Complete taint flow from source to sink
 */
export interface TaintFlow {
  source: TaintSource
  sink: TaintSink
  path: TaintPathNode[]
  sanitized: boolean
  sanitizers: string[]
  confidence: number
}

// ============================================================================
// Data Flow Analysis Types
// ============================================================================

/**
 * Node in the data flow graph
 */
export interface DataFlowNode {
  variable: string
  location: CodeLocation
  type: 'source' | 'assignment' | 'operation' | 'sink'
  value?: string
  metadata?: Record<string, unknown>
}

/**
 * Edge in the data flow graph
 */
export interface DataFlowEdge {
  from: string
  to: string
  operation: 'assign' | 'concat' | 'call' | 'return'
  location: CodeLocation
  metadata?: Record<string, unknown>
}

/**
 * Complete data flow graph
 */
export interface DataFlowGraph {
  nodes: Map<string, DataFlowNode>
  edges: DataFlowEdge[]
  metadata?: Record<string, unknown>
}

// ============================================================================
// Framework Detection Types
// ============================================================================

/**
 * Supported web frameworks
 */
export type FrameworkName =
  | 'express'
  | 'django'
  | 'spring'
  | 'laravel'
  | 'flask'
  | 'rails'
  | 'fastapi'
  | 'unknown'

/**
 * Framework detection result
 */
export interface FrameworkInfo {
  name: FrameworkName
  version?: string
  confidence: number
  features?: string[]
}

/**
 * Framework-specific patterns
 */
export interface FrameworkPattern {
  sources: string[]
  sinks: string[]
  middleware: string[]
  securityFeatures: string[]
}

// ============================================================================
// Sanitizer Recognition Types
// ============================================================================

/**
 * Sanitizer effectiveness rating
 */
export type SanitizerEffectiveness = 'full' | 'partial' | 'context_dependent'

/**
 * Sanitizer information
 */
export interface SanitizerInfo {
  function: string
  protectsAgainst: string[]
  effectiveness: SanitizerEffectiveness
  contexts: ExecutionContext[]
  language?: string
}

// ============================================================================
// CWE Rule Types
// ============================================================================

/**
 * CWE vulnerability categories
 */
export type CWECategory =
  | 'injection'
  | 'authentication'
  | 'configuration'
  | 'file'
  | 'data_exposure'
  | 'business_logic'
  | 'cryptography'
  | 'access_control'
  | 'memory'
  | 'resource_management'
  | 'code_quality'
  | 'authorization'
  | 'performance'
  | 'network'
  | 'session'
  | 'dos'
  // Additional categories for mobile and language-specific rules
  | 'path_traversal'
  | 'xss'
  | 'deserialization'
  | 'credentials'
  | 'crypto'
  | 'mobile'
  | 'logging'
  | 'storage'
  | 'ai-heuristic'
  // Additional categories for IaC and container security
  | 'availability'
  | 'supply_chain'
  | 'isolation'
  | 'persistence'

/**
 * Severity levels
 */
export type Severity = 'critical' | 'high' | 'medium' | 'low'

/**
 * Severity level for configuration
 */
export type SeverityLevel = 'error' | 'warning' | 'info'

/**
 * CWE detection rule
 */
export interface CWERule {
  cweId: string
  name: string
  category: CWECategory
  sources: string[]
  sinks: string[]
  sanitizers: string[]
  patterns: RegExp[]
  severity: Severity
  enabled: boolean
  description?: string
  recommendation?: string
  owaspCategory?: string
  cvssScore?: number
  cvssVector?: string
  /** Stable pack rule id (P3); when set, RuleEngine keys by this instead of cweId */
  ruleId?: string
  /** Owning pack id when loaded from a versioned pack */
  packId?: string
  /** Optional language filter (empty/undefined = all) */
  languages?: string[]
  /** When true, patterns may match inside string literals (secrets packs) */
  matchInStrings?: boolean
  /**
   * P5c: exclusion regexes — a positive pattern hit is suppressed when any
   * of these match the matched text or its source line.
   */
  patternNot?: RegExp[]
  /**
   * P5f: containment regexes — a positive hit is kept only when its span
   * lies inside a match of *each* of these (AND, Semgrep pattern-inside).
   */
  patternInside?: RegExp[]
  /**
   * P5g: negative containment — suppress when the hit span lies inside
   * a match of *any* of these (Semgrep pattern-not-inside).
   */
  patternNotInside?: RegExp[]
  /**
   * P5j: post-match metavar constraints — each capture must match its pattern.
   */
  metavariablePatterns?: Array<{ name: string; pattern: RegExp }>
  /**
   * P5k: post-match numeric comparisons on captures (Semgrep-lite).
   */
  metavariableComparisons?: MetavariableComparisonConstraint[]
  /**
   * Declarative pack fix template (Semgrep `fix:`). May include `$METAVAR`.
   */
  fix?: string
  /** Declarative pack fix-regex list (Semgrep `fix-regex`). */
  fixRegex?: Array<{
    regex: string
    replacement: string
    count?: number
  }>
  /** When true, pack fix is considered auto-applicable. */
  autofix?: boolean
  /**
   * Opt-in AND pattern groups (Semgrep `patterns:`).
   * Each group is conjuncts; each conjunct is RegExp alternatives (OR).
   * Flat `patterns` RegExp[] remain OR for backward compatibility.
   */
  patternAndGroups?: RegExp[][][]
}

/**
 * Rule configuration for individual rules
 */
export interface RuleConfig {
  enabled: boolean
  severity?: SeverityLevel
  options?: Record<string, unknown>
}

/**
 * Analyzer configuration for configuration loader
 */
export interface AnalyzerConfig {
  rules: Record<string, RuleConfig>
  severity?: {
    error?: SeverityLevel
    warning?: SeverityLevel
    info?: SeverityLevel
  }
  excludePatterns?: string[]
  includePatterns?: string[]
  maxFileSize?: number
  enabledRules?: string[]
  disabledRules?: string[]
}

// ============================================================================
// Enhanced Security Issue Types
// ============================================================================

/**
 * How Stage-1 (or a post-engine pack) detected a finding.
 * Prefer `dfg-taint` when present — patterns often fire without interproc proof.
 */
export type DetectionSource =
  | 'dfg-taint'
  | 'pattern'
  | 'ast'
  | 'pack-ast'
  | 'pack-taint'
  | 'cross-file-pattern'
  | 'framework'
  | 'language-specific'
  | 'ai-heuristic'
  | 'entropy-heuristic'

/**
 * Enhanced security issue with additional analysis data
 */
export interface EnhancedSecurityIssue {
  // Core fields (some optional for language analyzer compatibility)
  type?: string
  severity: Severity
  line: number
  column: number
  endLine?: number
  endColumn?: number
  message?: string
  description: string
  pattern?: string
  cweId?: string
  /** Pack / engine rule id when available (P3/P5) */
  ruleId?: string
  recommendation?: string
  language?: string
  rule?: {
    id: string
    name: string
    severity: Severity
    cweId?: string
  }

  // Fields used by language-specific analyzers
  id?: string
  title?: string
  cwe?: string
  codeSnippet?: string
  fix?: string
  /** Pack autofix eligible when true */
  autofix?: boolean
  /** Lightweight tags (e.g. pack-fix) for CLI/IDE consumers */
  tags?: string[]
  category?: string
  /** Path of the file the diagnostic belongs to, when a project file map was scanned. */
  filePath?: string

  // Enhanced fields
  context?: ExecutionContext
  dataFlow?: TaintFlow
  /**
   * Detection channel(s). Merged when aggregating overlapping findings.
   * `dfg-taint` means true interprocedural / intra taint evidence.
   */
  detectionSources?: DetectionSource[]
  confidence?: number
  sanitized?: boolean
  sanitizers?: string[]
  framework?: string
  falsePositiveLikelihood?: number

  // LLM enhancement fields
  mlEnhanced?: boolean
  mlConfidence?: number
  mlExplanation?: string
  mlReasoning?: string[]
  cveReferences?: string[]
  reasoning?: string[]
  remediation?: string
  cvssScore?: number
  cvssVector?: string

  // Root cause consolidation metadata
  relatedTypes?: string[]
  rootCauseTag?: string

  // Additional fields for language-specific analyzers
  additionalInfo?: Record<string, unknown>

  // Fields for auto-fix compatibility
  location?: {
    file?: string
    line: number
    column: number
  }
  evidence?: string
}

/**
 * Alias for backwards compatibility
 */
export type SecurityIssue = EnhancedSecurityIssue

// ============================================================================
// Command Injection Enhancement Types
// ============================================================================

/**
 * Three-tier fix recommendation for vulnerabilities
 */
export interface CommandInjectionFix {
  tier: 'basic' | 'intermediate' | 'advanced'
  priority: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
  description: string
  code: string
  advantages?: string
  limitations?: string
  estimatedEffort: 'minutes' | 'hours' | 'days'
}

/**
 * Exploit intelligence for command injection vulnerabilities
 */
export interface ExploitIntelligence {
  exploitationPatterns: string[]
  realWorldExamples: string[]
  relatedCVEs?: Array<{
    cve: string
    description: string
    severity: string
    epssScore?: number
  }>
  complianceReferences?: string[]
}

/**
 * Auto-generated test cases for detected vulnerabilities
 */
export interface GeneratedTests {
  unitTests: string
  integrationTests: string
  securityPayloads: string[]
}

/**
 * Enhanced vulnerability info with fix recommendations and exploit data
 */
export interface EnhancedVulnerabilityInfo {
  fixes?: CommandInjectionFix[]
  exploitIntelligence?: ExploitIntelligence
  generatedTests?: GeneratedTests
  dataFlowPath?: string[]
  complianceMappings?: string[]
}

/**
 * Context-aware command injection pattern
 */
export interface CommandInjectionPattern {
  pattern: RegExp
  severity: Severity
  context: string
  example: string
  cwe: string
  safeAlternatives: string[]
}

// ============================================================================
// Root Cause Analysis Types
// ============================================================================

export type FixEffort = 'low' | 'medium' | 'high'

export type BlastRadius = 'single-function' | 'module' | 'system'

export interface RootCauseManifestation {
  summary: string
  location?: CodeLocation
  relatedTypes: string[]
}

export interface RootCauseGroup {
  rootCause: string
  /**
   * Human-readable summary of the canonical root cause (e.g., "TOCTOU Race Condition").
   */
  title: string
  severity: Severity
  manifestations: RootCauseManifestation[]
  recommendedFixes: string[]
  fixEffort: FixEffort
  blastRadius: BlastRadius
  crossCuttingConcerns: string[]
  securityImpact: Severity
}

export interface PrioritizedIssue {
  rootCause: string
  /**
   * The most severe rating observed across issues in the root-cause group.
   * Used for ordering even when securityImpact guidance is absent or too weak.
   */
  severity: Severity
  securityImpact: Severity
  fixEffort: FixEffort
  blastRadius: BlastRadius
  representativeIssue: EnhancedSecurityIssue
  language: string
}

// ============================================================================
// Analysis Configuration Types
// ============================================================================

/**
 * Taint analysis configuration
 */
export interface TaintAnalysisConfig {
  enabled: boolean
  maxDepth: number
  trackThroughFunctions: boolean
  customSources?: TaintSource[]
  customSinks?: TaintSink[]
}

/**
 * Performance configuration
 */
export interface PerformanceConfig {
  enableCaching: boolean
  parallelAnalysis: boolean
  maxMemoryMB: number
  timeoutSeconds?: number
  // Additional properties used by production analyzer
  maxConcurrentAnalyses?: number
  timeoutMs?: number
}

/**
 * Complete analyzer configuration
 * Supports customization of CWE detection, severity levels, sanitizers,
 * framework profiles, taint analysis, and performance settings
 */
export interface AnalyzerConfiguration {
  /** List of CWE IDs to enable (empty array means all enabled) */
  enabledCWEs: string[]

  /** List of CWE IDs to disable */
  disabledCWEs: string[]

  /** Override default severity levels for specific CWEs */
  severityOverrides: Record<string, Severity>

  /** Custom sanitizer function definitions */
  customSanitizers: SanitizerInfo[]

  /** Framework profile for framework-specific analysis ('auto' for automatic detection) */
  frameworkProfile?: FrameworkName | 'auto'

  /** Taint analysis configuration */
  taintAnalysis: TaintAnalysisConfig

  /** Performance and resource configuration */
  performance: PerformanceConfig

  /**
   * Include framework hardening / configuration advice (helmet, CORS, rate
   * limits, missing security headers, etc.) in securityIssues.
   * Default false = CI/default profile (CWE-style code flaws only).
   * Set true for audit/compliance scans.
   */
  includeHardeningChecks?: boolean

  /**
   * Include performance/quality findings (PERF-*, missing caching, etc.)
   * in securityIssues. Default false — those belong in a quality profile.
   */
  includeQualityChecks?: boolean

  /**
   * Attach static cost/impact estimates to PERF-* findings (`additionalInfo.costImpact`).
   * Default: follows `includeQualityChecks` when unset.
   */
  includeCostImpact?: boolean

  /** Security-specific configuration */
  security?: {
    enableTaintAnalysis?: boolean
    enableDataFlowAnalysis?: boolean
    maxTaintDepth?: number
  }

  /** Quality analysis configuration */
  quality?: {
    enableComplexityAnalysis?: boolean
    enableStyleChecks?: boolean
    maxComplexityThreshold?: number
  }

  /** Enable machine learning enhancements (requires ML model) */
  mlEnabled?: boolean

  /** Enable feedback collection for adaptive learning */
  feedbackEnabled?: boolean

  /**
   * P3: optional versioned rule packs (default none — F1 path unchanged).
   * `id` matches pack manifest id; `path` loads an external JSON file;
   * `version` optionally pins semver.
   */
  rulePacks?: Array<{
    id: string
    version?: string
    path?: string
  }>
}

/**
 * Default analyzer configuration
 * Provides sensible defaults for all configuration options
 */
export const DEFAULT_ANALYZER_CONFIG: AnalyzerConfiguration = {
  enabledCWEs: [], // Empty means all CWEs are enabled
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
    timeoutSeconds: 60,
  },
  mlEnabled: false,
  feedbackEnabled: false,
  // P3 packs are opt-in; omit by default so F1 twin corpus is unchanged
}

// ============================================================================
// Analysis Context Types
// ============================================================================

/**
 * Context passed through analysis pipeline
 */
export interface AnalysisContext {
  code: string
  language: string
  framework?: FrameworkInfo
  dataFlow?: DataFlowGraph
  taintFlow?: TaintFlow[]
  configuration: AnalyzerConfiguration
  metadata?: Record<string, unknown>
  /** Dependency sources for cross-file safe-twin suppressions (P2c) */
  crossFileCorpus?: string
  /**
   * Collector for analysis passes that were skipped or cut short (time budget,
   * thrown errors). Analyzers push a short message; the result reports them in
   * `metadata.analysisWarnings` so incomplete analysis is never silent.
   */
  warnings?: string[]
}

// ============================================================================
// ML Enhancement Types
// ============================================================================

/**
 * Features extracted for ML analysis
 */
export interface MLFeatures {
  astPatterns: string[]
  dataFlowComplexity: number
  taintPathLength: number
  contextType: ExecutionContext
  frameworkUsed: string
  sanitizersPresent: string[]
  codeComplexity: number
  historicalPatterns: string[]
}

/**
 * ML model prediction result
 */
export interface MLPrediction {
  isVulnerable: boolean
  confidence: number
  vulnerabilityType: string
  falsePositiveProbability: number
  reasoning: string[]
}

/**
 * Model performance metrics
 */
export interface ModelPerformance {
  accuracy: number
  precision: number
  recall: number
  f1Score: number
}

// ============================================================================
// Feedback System Types
// ============================================================================

/**
 * Feedback type
 */
export type FeedbackType = 'true_positive' | 'false_positive' | 'uncertain'

/**
 * Feedback record for adaptive learning
 */
export interface FeedbackRecord {
  id: string
  timestamp: Date
  issueType: string
  cweId: string
  feedbackType: FeedbackType
  codeSnippet: string
  context: AnalysisContext
  userId?: string
  notes?: string
}

/**
 * Learning metrics
 */
export interface LearningMetrics {
  totalFeedback: number
  truePositives: number
  falsePositives: number
  accuracyImprovement: number
  lastTrainingDate: Date
}

// ============================================================================
// Pattern Analysis Types
// ============================================================================

/**
 * Pattern analysis result
 */
export interface PatternAnalysis {
  commonFalsePositives: Array<{
    cweId: string
    pattern: string
    frequency: number
  }>
  missedPatterns: Array<{
    cweId: string
    pattern: string
    examples: number
  }>
  severityAdjustments: Array<{
    cweId: string
    currentSeverity: Severity
    suggestedSeverity: Severity
    reason: string
  }>
}

// ============================================================================
// AST Types
// ============================================================================

/**
 * Generic AST node type
 */
export interface ASTNode {
  type: string
  loc?: {
    start: { line: number; column: number }
    end: { line: number; column: number }
  }
  [key: string]: unknown
}

// ============================================================================
// Re-exports from interfaces.ts
// ============================================================================

export type { AnalysisResult } from './interfaces'
