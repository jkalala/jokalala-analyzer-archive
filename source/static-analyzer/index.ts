/**
 * Enhanced Static Code Analyzer - Public API
 *
 * Two-Stage LLM-Enhanced Architecture for Security Analysis
 *
 * STAGE 1: Deterministic Engine (Always Runs)
 * - High recall (90-95%) rule-based analysis
 * - Pattern matching + Data flow + Taint analysis
 * - No external dependencies
 *
 * STAGE 2: LLM Enhancement Layer (Optional)
 * - AI-powered confidence scoring
 * - 30-50% false positive reduction
 * - Natural-language explanations
 * - CVE context injection
 * - Graceful degradation
 */

// Main entry points
export { EnhancedStaticCodeAnalyzer } from './enhanced-static-analyzer-v2'
// Note: Legacy EnhancedStaticAnalyzer removed due to missing module dependencies

// Core Stage 1 components
export * from './core'

// LLM Stage 2 components
export * from './llm'

// Shared types and interfaces
export * from './types'
// Note: interfaces export removed to avoid CodeLocation conflict with types

// Rule engine
export { RuleEngine } from './rule-engine'

// Feedback system
export { FeedbackSystem } from './feedback-system'
export type { FeedbackRecord, FeedbackStats, FeedbackType } from './feedback-system'

// Configuration loader
export { ConfigurationLoader } from './configuration-loader'

// Analyzer Enhancements (NEW - Enterprise Features)
export {
  analyzerEnhancements,
  AnalyzerEnhancements,
  type EnhancedAnalysisResult,
  type EnhancementOptions,
  // Duplicate consolidation
  DuplicateConsolidator,
  type ConsolidatedFinding,
  // Fix recommendations
  type FixRecommendation,
  getFixRecommendation,
  getAllFixRecommendations,
  getFixRecommendationsByCategory,
  // Architectural recommendations
  type ArchitecturalRecommendation,
  getAllArchitecturalRecommendations,
  getArchitecturalRecommendation,
  // Compliance mapping
  type ComplianceMapping,
  type IndustryComplianceRequirements,
  getComplianceMapping,
  generateComplianceReport,
  getIndustryRequirements,
  // Security monitoring
  type MonitoringImplementation,
  getAllMonitoringImplementations,
  getMonitoringImplementation,
} from './enhancements'

// Auto-Fix Engine (Security Remediation)
export {
  AutoFixEngine,
  DEFAULT_AUTO_FIX_CONFIG,
  CONFIG_PROFILES,
  FIX_TEMPLATES,
  FixTemplateRegistry,
  createConfigWithProfile,
  type AutoFixResult,
  type AutoFixConfig,
  type BatchFixResult,
  type FixContext,
  type FixTemplate,
  type FixApprovalRequest,
  type FixApprovalResponse,
  type AutoFixableCWE,
  type FixProfileMode,
  type ApprovalHandler,
} from './integrations/auto-fix-engine'

// Auto-Fix Validation
export {
  CompositeValidator,
  SyntaxValidator,
  SecurityValidator,
  BackupManager,
  TelemetryCollector,
  FixPreviewGenerator,
  DiffGenerator,
  type ValidationResult,
  type ValidationError,
  type FixPreview,
  type FixBackup,
} from './integrations/auto-fix-validation'

// Legacy Auto-Fix Engine (Legacy Migration Support)
export {
  LegacyAutoFixEngine,
  getLegacyAutoFixEngine,
  createLegacyAutoFixEngine,
  type LegacyLanguage,
  type LegacyCWE,
  type LegacyAutoFixResult,
  type LegacyFixContext,
  type FixChain,
  type LegacyBatchFixResult,
} from './integrations/legacy-auto-fix-engine'

// AI-Powered Fix Generator
export {
  AIPoweredFixGenerator,
  getAIPoweredFixGenerator,
  createAIPoweredFixGenerator,
  type AIFixRequest,
  type AIFixResponse,
  type SemanticAnalysis,
} from './integrations/ai-powered-fix-generator'

// Legacy Migration Integration Service
export {
  LegacyMigrationIntegrationService,
  getLegacyMigrationIntegrationService,
  createLegacyMigrationIntegrationService,
  type MigrationSecurityScan,
  type MigrationFixPlan,
  type MigrationSecurityReport,
  type MigrationSecurityProgress,
  type SecurityIssueSummary,
  type FixPhase,
  type PlannedFix,
  type ProgressCallback,
} from './integrations/legacy-migration-integration'

// AST Parser (SQL Analysis)
export {
  SQLQueryAnalyzer,
  generateParameterizedQuery,
  type ASTNode,
  type SQLQueryInfo,
} from './integrations/ast-parser'
