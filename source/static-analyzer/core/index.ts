/**
 * Core Deterministic Engine - Public API
 *
 * Exports all Stage 1 deterministic analysis components.
 */

// Main orchestrator
export { DeterministicEngine } from './deterministic-engine'
export type { CandidateVulnerabilities } from './deterministic-engine'

// Analyzers
export { PatternAnalyzer } from './pattern-analyzer'
export { DataFlowAnalyzer } from './data-flow-analyzer'
export { TaintAnalyzer } from './taint-analyzer'
export { ContextAnalyzer } from './context-analyzer'
export { SanitizerRecognizer } from './sanitizer-recognizer'
export { FrameworkDetector } from './framework-detector'
export { VulnerabilityAggregator } from './vulnerability-aggregator'
export { ASTAnalyzer, FULLY_PARSED_LANGUAGES } from './ast-analyzer'
export type { FullyParsedLanguage } from './ast-analyzer'
