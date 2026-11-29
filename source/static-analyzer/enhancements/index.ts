/**
 * Enhancements Integration Module
 *
 * Integrates all analyzer enhancements into the main pipeline:
 * - Duplicate consolidation
 * - Context-aware fix recommendations
 * - Architectural recommendations
 * - Security monitoring
 * - Compliance mapping
 */

import { EnhancedSecurityIssue } from '../types'
import {
  DuplicateConsolidator,
  ConsolidatedFinding,
} from './duplicate-consolidation'
import {
  getFixRecommendation,
  getAllFixRecommendations,
  getFixRecommendationsByCategory,
  FixRecommendation,
} from './context-aware-fixes'
import {
  getAllArchitecturalRecommendations,
  getArchitecturalRecommendation,
  ArchitecturalRecommendation,
} from './architectural-recommendations'
import {
  getComplianceMapping,
  generateComplianceReport,
  getIndustryRequirements,
  ComplianceMapping,
  IndustryComplianceRequirements,
} from './compliance-mapping'
import {
  getAllMonitoringImplementations,
  getMonitoringImplementation,
  MonitoringImplementation,
} from './security-monitoring'

/**
 * Enhanced analysis result with all enhancements applied
 */
export interface EnhancedAnalysisResult {
  // Original findings
  originalFindings: EnhancedSecurityIssue[]
  originalCount: number

  // Consolidated findings (deduplicated)
  consolidatedFindings: ConsolidatedFinding[]
  consolidatedCount: number
  noiseReduction: number // Percentage

  // Fix recommendations for each finding
  fixRecommendations: Map<string, FixRecommendation>

  // Architectural recommendations based on detected patterns
  architecturalRecommendations: ArchitecturalRecommendation[]

  // Compliance report
  complianceReport: {
    summary: {
      totalVulnerabilities: number
      criticalStandards: string[]
      affectedCompliance: {
        owasp: Set<string>
        cwe: Set<string>
        nist: Set<string>
        pciDss: Set<string>
        hipaa: Set<string>
        soc2: Set<string>
      }
    }
    details: Array<{
      vulnerability: string
      compliance: ComplianceMapping
    }>
  }

  // Security monitoring recommendations
  monitoringRecommendations: MonitoringImplementation[]

  // Summary statistics
  summary: {
    totalIssuesFound: number
    critical: number
    high: number
    medium: number
    low: number
    fixableIssues: number
    averageConfidence: number
  }
}

/**
 * Enhancement options
 */
export interface EnhancementOptions {
  enableConsolidation?: boolean
  enableFixRecommendations?: boolean
  enableArchitecturalRecommendations?: boolean
  enableComplianceMapping?: boolean
  enableMonitoring?: boolean
  industry?: string // For industry-specific compliance
}

/**
 * Analyzer Enhancements Orchestrator
 *
 * Integrates all enhancement modules into the analyzer pipeline
 */
export class AnalyzerEnhancements {
  private consolidator: DuplicateConsolidator

  constructor() {
    this.consolidator = new DuplicateConsolidator()
  }

  /**
   * Apply all enhancements to analyzer findings
   *
   * @param findings - Raw findings from the analyzer
   * @param options - Enhancement options
   * @returns Enhanced analysis result
   */
  enhance(
    findings: EnhancedSecurityIssue[],
    options: EnhancementOptions = {}
  ): EnhancedAnalysisResult {
    const {
      enableConsolidation = true,
      enableFixRecommendations = true,
      enableArchitecturalRecommendations = true,
      enableComplianceMapping = true,
      enableMonitoring = true,
      industry,
    } = options

    // Step 1: Consolidate duplicate findings
    const consolidatedFindings = enableConsolidation
      ? this.consolidator.consolidateFindings(findings)
      : []

    const noiseReduction = enableConsolidation
      ? ((findings.length - consolidatedFindings.length) / findings.length) *
        100
      : 0

    // Step 2: Generate fix recommendations
    const fixRecommendations = new Map<string, FixRecommendation>()
    if (enableFixRecommendations) {
      for (const finding of consolidatedFindings) {
        const fix = getFixRecommendation(finding.category)
        if (fix) {
          fixRecommendations.set(finding.id, fix)
        }
      }
    }

    // Step 3: Generate architectural recommendations
    const architecturalRecommendations = enableArchitecturalRecommendations
      ? this.getArchitecturalRecommendationsFromFindings(consolidatedFindings)
      : []

    // Step 4: Generate compliance report
    const vulnerabilityTypes = consolidatedFindings.map(f => f.category)
    const complianceReport = enableComplianceMapping
      ? generateComplianceReport(vulnerabilityTypes)
      : {
          summary: {
            totalVulnerabilities: 0,
            criticalStandards: [],
            affectedCompliance: {
              owasp: new Set<string>(),
              cwe: new Set<string>(),
              nist: new Set<string>(),
              pciDss: new Set<string>(),
              hipaa: new Set<string>(),
              soc2: new Set<string>(),
            },
          },
          details: [],
        }

    // Step 5: Add industry-specific requirements
    if (industry && enableComplianceMapping) {
      const industryReqs = getIndustryRequirements(industry)
      if (industryReqs) {
        // Add industry requirements to summary
        complianceReport.summary.criticalStandards.push(
          ...industryReqs.applicableStandards
        )
      }
    }

    // Step 6: Get monitoring recommendations
    const monitoringRecommendations = enableMonitoring
      ? getAllMonitoringImplementations()
      : []

    // Step 7: Calculate summary statistics
    const summary = this.calculateSummary(consolidatedFindings, findings)

    return {
      originalFindings: findings,
      originalCount: findings.length,
      consolidatedFindings,
      consolidatedCount: consolidatedFindings.length,
      noiseReduction,
      fixRecommendations,
      architecturalRecommendations,
      complianceReport,
      monitoringRecommendations,
      summary,
    }
  }

  /**
   * Get architectural recommendations based on detected patterns
   */
  private getArchitecturalRecommendationsFromFindings(
    findings: ConsolidatedFinding[]
  ): ArchitecturalRecommendation[] {
    const recommendations: ArchitecturalRecommendation[] = []
    const categories = new Set(findings.map(f => f.category))

    // If there are multiple security issues, recommend Security Middleware
    if (findings.length >= 3) {
      const middlewareRec = getArchitecturalRecommendation(
        'security-middleware'
      )
      if (middlewareRec) {
        recommendations.push(middlewareRec)
      }
    }

    // If there are injection vulnerabilities, recommend Service Layer
    const hasInjection =
      categories.has('code_injection') ||
      categories.has('sql_injection') ||
      categories.has('command_injection')

    if (hasInjection) {
      const serviceLayerRec = getArchitecturalRecommendation('service-layer')
      if (serviceLayerRec) {
        recommendations.push(serviceLayerRec)
      }
    }

    return recommendations
  }

  /**
   * Calculate summary statistics
   */
  private calculateSummary(
    consolidatedFindings: ConsolidatedFinding[],
    originalFindings: EnhancedSecurityIssue[]
  ) {
    const severityCounts = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    }

    for (const finding of consolidatedFindings) {
      const severity =
        finding.severity.toLowerCase() as keyof typeof severityCounts
      if (severity in severityCounts) {
        severityCounts[severity]++
      }
    }

    // Calculate average confidence from original findings
    const totalConfidence = originalFindings.reduce(
      (sum, f) => sum + (f.confidence || 0),
      0
    )
    const averageConfidence =
      originalFindings.length > 0
        ? totalConfidence / originalFindings.length
        : 0

    return {
      totalIssuesFound: consolidatedFindings.length,
      critical: severityCounts.critical,
      high: severityCounts.high,
      medium: severityCounts.medium,
      low: severityCounts.low,
      fixableIssues: consolidatedFindings.length, // All issues have fixes
      averageConfidence,
    }
  }

  /**
   * Get fix recommendation for a specific vulnerability type
   */
  getFixForVulnerability(vulnerabilityType: string): FixRecommendation | null {
    return getFixRecommendation(vulnerabilityType)
  }

  /**
   * Get all available fix recommendations
   */
  getAllFixes(): FixRecommendation[] {
    return getAllFixRecommendations()
  }

  /**
   * Get fix recommendations by category
   */
  getFixesByCategory(category: string): FixRecommendation[] {
    return getFixRecommendationsByCategory(category)
  }

  /**
   * Get architectural recommendations
   */
  getArchitecturalRecommendations(): ArchitecturalRecommendation[] {
    return getAllArchitecturalRecommendations()
  }

  /**
   * Get compliance mapping for vulnerability
   */
  getCompliance(vulnerabilityType: string): ComplianceMapping | null {
    return getComplianceMapping(vulnerabilityType)
  }

  /**
   * Get industry-specific requirements
   */
  getIndustryRequirements(
    industry: string
  ): IndustryComplianceRequirements | null {
    return getIndustryRequirements(industry)
  }

  /**
   * Get monitoring implementations
   */
  getMonitoringImplementations(): MonitoringImplementation[] {
    return getAllMonitoringImplementations()
  }

  /**
   * Get consolidation statistics
   */
  getConsolidationStats(
    originalFindings: EnhancedSecurityIssue[],
    consolidatedFindings: ConsolidatedFinding[]
  ) {
    return this.consolidator.getConsolidationStats(
      originalFindings,
      consolidatedFindings
    )
  }
}

/**
 * Singleton instance
 */
export const analyzerEnhancements = new AnalyzerEnhancements()

/**
 * Export all enhancement modules
 */
export {
  DuplicateConsolidator,
  type ConsolidatedFinding,
} from './duplicate-consolidation'
export {
  type FixRecommendation,
  getFixRecommendation,
  getAllFixRecommendations,
  getFixRecommendationsByCategory,
} from './context-aware-fixes'
export {
  type ArchitecturalRecommendation,
  getAllArchitecturalRecommendations,
  getArchitecturalRecommendation,
} from './architectural-recommendations'
export {
  type ComplianceMapping,
  type IndustryComplianceRequirements,
  getComplianceMapping,
  generateComplianceReport,
  getIndustryRequirements,
} from './compliance-mapping'
export {
  type CostImpactEstimate,
  type CostImpactLevel,
  getCostImpactEstimate,
  enrichIssuesWithCostImpact,
  isPerfRuleId,
} from './cost-impact'
export {
  type MonitoringImplementation,
  getAllMonitoringImplementations,
  getMonitoringImplementation,
} from './security-monitoring'

// V2 Enhancements - Intelligent Deduplication & Clear Formatting
export {
  intelligentDeduplicator,
  IntelligentDeduplicator,
  detectLanguage,
  generateLanguageSpecificFix,
  calculateConfidence,
  type UniqueVulnerability,
  type LanguageSpecificFix,
  type ConfidenceFactors,
} from './intelligent-deduplication-v2'

export {
  formatVulnerability,
  createClearReport,
  generateMarkdownReport,
  formatLineNumber,
  type ClearAnalysisReport,
  type FormattedVulnerability,
} from './clear-output-formatter'
