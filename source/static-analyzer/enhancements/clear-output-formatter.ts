/**
 * Clear Output Formatter
 *
 * Transforms messy, duplicated analyzer output into clear,
 * actionable security reports that developers can understand.
 *
 * Addresses user feedback:
 * - Single finding per unique vulnerability (no 20+ duplicates)
 * - Clear primary/secondary categorization
 * - Confidence scores to aid prioritization
 * - Language-specific fixes
 * - Actionable recommendations
 */

import type { UniqueVulnerability } from './intelligent-deduplication-v2'

export interface ClearAnalysisReport {
  summary: {
    totalVulnerabilities: number
    criticalCount: number
    highCount: number
    mediumCount: number
    lowCount: number
    averageConfidence: number
    detectedLanguage: string
  }

  vulnerabilities: FormattedVulnerability[]

  complianceImpact: {
    owasp: string[]
    cwe: string[]
    affectedStandards: string[]
  }

  recommendations: {
    immediate: string[] // Fix these now
    shortTerm: string[] // Fix within sprint
    longTerm: string[] // Architectural improvements
  }

  metadata: {
    analysisDate: string
    analyzerVersion: string
    processingTime?: number
  }
}

export interface FormattedVulnerability {
  // Identification
  id: string
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
  confidence: number // 0-1 scale
  confidenceLevel: 'HIGH' | 'MEDIUM' | 'LOW' // Human-readable

  // Classification
  primaryIssue: {
    type: string
    title: string
    description: string
  }

  relatedConcerns: {
    architectural?: string
    performance?: string
    businessLogic?: string
    bestPractices?: string
  }

  // Location
  affectedCode: {
    lines: number[]
    snippet: string
    file?: string
  }

  // Evidence
  evidence: {
    patterns: string[]
    indicators: string[]
  }

  // Standards & Compliance
  standards: {
    cwe?: string
    owasp?: string
    cvss?: string
  }

  // Fix
  fix: {
    language: string
    languageConfidence: number

    quickSummary: string
    detailedExplanation: string[]

    vulnerableCode: string
    secureCode: string

    dependencies?: string[]
    frameworks?: string[]

    alternatives?: Array<{
      approach: string
      code: string
      pros: string[]
      cons: string[]
    }>
  }

  // Impact
  impact: {
    security: string
    business?: string
  }

  // Metadata
  metadata: {
    uniqueInstances: number
    consolidatedFrom: number
  }
}

/**
 * Format a unique vulnerability into clear, actionable output
 */
export function formatVulnerability(vuln: UniqueVulnerability): FormattedVulnerability {
  return {
    id: vuln.id,
    severity: vuln.severity,
    confidence: vuln.confidence,
    confidenceLevel: getConfidenceLevel(vuln.confidence),

    primaryIssue: {
      type: vuln.primaryCategory,
      title: vuln.title,
      description: vuln.description,
    },

    relatedConcerns: {
      architectural: vuln.secondaryCategories.includes('architectural')
        ? vuln.impacts.architectural
        : undefined,
      performance: vuln.secondaryCategories.includes('performance')
        ? vuln.impacts.performance
        : undefined,
      businessLogic: vuln.secondaryCategories.includes('business_logic')
        ? vuln.impacts.business
        : undefined,
      bestPractices: vuln.secondaryCategories.includes('best_practices')
        ? 'Code quality and maintainability concerns'
        : undefined,
    },

    affectedCode: {
      lines: vuln.lines,
      snippet: vuln.locations[0]?.snippet || '',
      file: undefined, // Can be added if available
    },

    evidence: {
      patterns: vuln.evidence.filter(e => e.includes('Pattern')),
      indicators: vuln.evidence.filter(e => !e.includes('Pattern')),
    },

    standards: {
      cwe: vuln.cweId,
      owasp: vuln.owaspCategory,
      cvss: calculateCVSS(vuln.severity), // Approximate
    },

    fix: {
      language: vuln.fix.detectedLanguage,
      languageConfidence: vuln.fix.confidence,

      quickSummary: generateQuickSummary(vuln.fix),
      detailedExplanation: vuln.fix.explanation,

      vulnerableCode: vuln.fix.vulnerableCode,
      secureCode: vuln.fix.secureCode,

      dependencies: vuln.fix.requiredDependencies,
      frameworks: vuln.fix.frameworks,

      alternatives: vuln.fix.additionalOptions,
    },

    impact: {
      security: vuln.impacts.security,
      business: vuln.impacts.business,
    },

    metadata: {
      uniqueInstances: vuln.uniqueInstances,
      consolidatedFrom: vuln.consolidatedFrom.length,
    },
  }
}

/**
 * Convert numeric confidence to human-readable level
 */
function getConfidenceLevel(confidence: number): 'HIGH' | 'MEDIUM' | 'LOW' {
  if (confidence >= 0.8) return 'HIGH'
  if (confidence >= 0.5) return 'MEDIUM'
  return 'LOW'
}

/**
 * Calculate approximate CVSS score
 */
function calculateCVSS(severity: string): string {
  switch (severity) {
    case 'CRITICAL':
      return '9.0-10.0 (Critical)'
    case 'HIGH':
      return '7.0-8.9 (High)'
    case 'MEDIUM':
      return '4.0-6.9 (Medium)'
    case 'LOW':
      return '0.1-3.9 (Low)'
    default:
      return 'Unknown'
  }
}

/**
 * Generate quick summary of the fix
 */
function generateQuickSummary(fix: any): string {
  const lang = fix.detectedLanguage

  if (lang === 'java') {
    if (fix.vulnerablePattern.includes('SQL')) {
      return 'Use PreparedStatement with setString() or JdbcTemplate with ? placeholders'
    }
  }

  if (lang === 'javascript' || lang === 'typescript') {
    if (fix.vulnerablePattern.includes('SQL')) {
      return 'Use parameterized queries with $1, $2 placeholders or an ORM'
    }
  }

  return `Use ${lang}-specific security best practices: ${fix.securePattern}`
}

/**
 * Create full analysis report
 */
export function createClearReport(
  vulnerabilities: UniqueVulnerability[],
  metadata?: Partial<ClearAnalysisReport['metadata']>
): ClearAnalysisReport {
  const formatted = vulnerabilities.map(formatVulnerability)

  // Calculate summary statistics
  const criticalCount = formatted.filter(v => v.severity === 'CRITICAL').length
  const highCount = formatted.filter(v => v.severity === 'HIGH').length
  const mediumCount = formatted.filter(v => v.severity === 'MEDIUM').length
  const lowCount = formatted.filter(v => v.severity === 'LOW').length

  const avgConfidence = formatted.reduce((sum, v) => sum + v.confidence, 0) / formatted.length || 0

  // Detect primary language
  const languages = formatted.map(v => v.fix.language)
  const detectedLanguage = getMostCommon(languages) || 'unknown'

  // Extract compliance info
  const owaspCategories = new Set(
    formatted.map(v => v.standards.owasp).filter(Boolean) as string[]
  )
  const cweIds = new Set(
    formatted.map(v => v.standards.cwe).filter(Boolean) as string[]
  )

  // Generate recommendations
  const recommendations = generateRecommendations(formatted)

  return {
    summary: {
      totalVulnerabilities: vulnerabilities.length,
      criticalCount,
      highCount,
      mediumCount,
      lowCount,
      averageConfidence: Math.round(avgConfidence * 100) / 100,
      detectedLanguage,
    },

    vulnerabilities: formatted,

    complianceImpact: {
      owasp: Array.from(owaspCategories),
      cwe: Array.from(cweIds),
      affectedStandards: determineAffectedStandards(Array.from(owaspCategories)),
    },

    recommendations,

    metadata: {
      analysisDate: new Date().toISOString(),
      analyzerVersion: '2.0.0',
      ...metadata,
    },
  }
}

/**
 * Get most common element in array
 */
function getMostCommon<T>(arr: T[]): T | null {
  if (arr.length === 0) return null

  const counts = new Map<T, number>()
  for (const item of arr) {
    counts.set(item, (counts.get(item) || 0) + 1)
  }

  let maxCount = 0
  let mostCommon: T | null = null

  for (const [item, count] of counts.entries()) {
    if (count > maxCount) {
      maxCount = count
      mostCommon = item
    }
  }

  return mostCommon
}

/**
 * Format line number for display
 */
export function formatLineNumber(line: number): string {
  if (line <= 0 || isNaN(line)) {
    return 'Unknown'
  }
  return `${line}`
}

/**
 * Generate prioritized recommendations
 */
function generateRecommendations(vulnerabilities: FormattedVulnerability[]): {
  immediate: string[]
  shortTerm: string[]
  longTerm: string[]
} {
  const immediate: string[] = []
  const shortTerm: string[] = []
  const longTerm: string[] = []

  // Immediate: Critical vulnerabilities
  const critical = vulnerabilities.filter(v => v.severity === 'CRITICAL')
  if (critical.length > 0) {
    immediate.push(
      `🚨 Fix ${critical.length} CRITICAL vulnerabilities immediately (${critical.map(v => v.primaryIssue.type).join(', ')})`
    )

    for (const vuln of critical) {
      const lineDisplay = formatLineNumber(vuln.affectedCode.lines[0])
      immediate.push(`  - ${vuln.primaryIssue.title} (Line ${lineDisplay}): ${vuln.fix.quickSummary}`)
    }
  }

  // Short-term: High severity
  const high = vulnerabilities.filter(v => v.severity === 'HIGH')
  if (high.length > 0) {
    shortTerm.push(
      `⚠️  Address ${high.length} HIGH severity issues within this sprint`
    )
  }

  // Long-term: Architectural improvements
  const withArchitectural = vulnerabilities.filter(v => v.relatedConcerns.architectural)
  if (withArchitectural.length > 0) {
    longTerm.push(
      `🏗️  ${withArchitectural.length} findings indicate architectural concerns`
    )
    longTerm.push('  - Consider refactoring for better separation of concerns')
    longTerm.push('  - Review data access patterns')
    longTerm.push('  - Implement input validation layer')
  }

  // Add general recommendations
  if (vulnerabilities.length > 0) {
    shortTerm.push('📚 Review OWASP Top 10 guidelines for your framework')
    shortTerm.push('🔒 Implement automated security testing in CI/CD pipeline')
  }

  return { immediate, shortTerm, longTerm }
}

/**
 * Determine which compliance standards are affected
 */
function determineAffectedStandards(owaspCategories: string[]): string[] {
  const standards = new Set<string>()

  // All findings affect general standards
  if (owaspCategories.length > 0) {
    standards.add('OWASP Top 10 2021')
    standards.add('CWE/SANS Top 25')
  }

  // Injection vulnerabilities affect multiple standards
  if (owaspCategories.some(c => c.includes('Injection'))) {
    standards.add('PCI-DSS Requirement 6.5.1')
    standards.add('NIST 800-53 SI-10')
    standards.add('ISO 27001 A.14.2.5')
  }

  // Access control issues
  if (owaspCategories.some(c => c.includes('Access Control'))) {
    standards.add('PCI-DSS Requirement 6.5.8')
    standards.add('GDPR Article 32')
    standards.add('SOC 2 CC6.1')
  }

  // Authentication failures
  if (owaspCategories.some(c => c.includes('Authentication'))) {
    standards.add('PCI-DSS Requirement 8')
    standards.add('NIST 800-63B')
    standards.add('ISO 27001 A.9.4')
  }

  return Array.from(standards)
}

/**
 * Generate markdown report (for display in UI)
 */
export function generateMarkdownReport(report: ClearAnalysisReport): string {
  let md = '# Security Analysis Report\n\n'

  // Summary
  md += '## Summary\n\n'
  md += `- **Total Vulnerabilities**: ${report.summary.totalVulnerabilities}\n`
  md += `- **Critical**: ${report.summary.criticalCount} | **High**: ${report.summary.highCount} | **Medium**: ${report.summary.mediumCount} | **Low**: ${report.summary.lowCount}\n`
  md += `- **Average Confidence**: ${(report.summary.averageConfidence * 100).toFixed(0)}%\n`
  md += `- **Detected Language**: ${report.summary.detectedLanguage}\n\n`

  // Immediate actions
  if (report.recommendations.immediate.length > 0) {
    md += '## ⚡ Immediate Actions Required\n\n'
    for (const action of report.recommendations.immediate) {
      md += `${action}\n`
    }
    md += '\n'
  }

  // Detailed findings
  md += '## 📋 Detailed Findings\n\n'

  for (const vuln of report.vulnerabilities) {
    md += `### ${vuln.primaryIssue.title}\n\n`
    md += `**Severity**: ${vuln.severity} | **Confidence**: ${(vuln.confidence * 100).toFixed(0)}% (${vuln.confidenceLevel})\n\n`
    const lineDisplay = formatLineNumber(vuln.affectedCode.lines[0])
    md += `**Location**: Line ${lineDisplay}\n\n`

    // Evidence
    if (vuln.evidence.patterns.length > 0 || vuln.evidence.indicators.length > 0) {
      md += '**Evidence**:\n'
      for (const pattern of vuln.evidence.patterns) {
        md += `- ${pattern}\n`
      }
      for (const indicator of vuln.evidence.indicators) {
        md += `- ${indicator}\n`
      }
      md += '\n'
    }

    // Fix
    md += `**Fix (${vuln.fix.language})**:\n\n`
    md += `${vuln.fix.quickSummary}\n\n`

    md += '```' + vuln.fix.language + '\n'
    md += vuln.fix.vulnerableCode + '\n'
    md += '```\n\n'

    md += '**Secure Code**:\n\n'
    md += '```' + vuln.fix.language + '\n'
    md += vuln.fix.secureCode + '\n'
    md += '```\n\n'

    // Standards
    md += `**Standards**: ${vuln.standards.cwe || 'N/A'} | ${vuln.standards.owasp || 'N/A'}\n\n`

    md += '---\n\n'
  }

  // Compliance
  md += '## 📜 Compliance Impact\n\n'
  md += `**OWASP Categories**: ${report.complianceImpact.owasp.join(', ')}\n\n`
  md += `**Affected Standards**: ${report.complianceImpact.affectedStandards.join(', ')}\n\n`

  // Recommendations
  if (report.recommendations.shortTerm.length > 0) {
    md += '## 📅 Short-Term Recommendations\n\n'
    for (const rec of report.recommendations.shortTerm) {
      md += `- ${rec}\n`
    }
    md += '\n'
  }

  if (report.recommendations.longTerm.length > 0) {
    md += '## 🏗️ Long-Term Improvements\n\n'
    for (const rec of report.recommendations.longTerm) {
      md += `- ${rec}\n`
    }
    md += '\n'
  }

  return md
}
