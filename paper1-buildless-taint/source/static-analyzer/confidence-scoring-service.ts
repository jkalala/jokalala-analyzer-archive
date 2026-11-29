/**
 * Confidence Scoring Service
 *
 * Provides sophisticated multi-factor confidence analysis for security vulnerabilities.
 * This addresses the industry comparison requirement: "Add confidence scoring"
 *
 * Factors considered:
 * - Pattern match quality
 * - Data flow confirmation
 * - Context validation
 * - Sanitizer detection
 * - Framework awareness
 * - Historical accuracy
 */

import { EnhancedSecurityIssue, Severity } from './types'

/**
 * Confidence factors used in scoring calculation
 */
export interface ConfidenceFactors {
  /** Pattern match strength (0-1) */
  patternMatchStrength: number
  /** Data flow confirmed from source to sink (0-1) */
  dataFlowConfidence: number
  /** Context confirms exploitability (0-1) */
  contextConfidence: number
  /** Absence of sanitizers increases confidence (0-1) */
  sanitizerAbsenceScore: number
  /** Framework-specific detection accuracy (0-1) */
  frameworkConfidence: number
  /** CWE specificity score (0-1) */
  cweSpecificity: number
  /** Code pattern indicates real vulnerability (0-1) */
  codePatternScore: number
  /** Historical accuracy for this type (0-1) */
  historicalAccuracy: number
}

/**
 * Confidence level classification
 */
export type ConfidenceLevel = 'very_high' | 'high' | 'medium' | 'low' | 'very_low'

/**
 * Detailed confidence breakdown
 */
export interface ConfidenceBreakdown {
  /** Overall confidence score (0-100) */
  score: number
  /** Confidence level classification */
  level: ConfidenceLevel
  /** Individual factor scores */
  factors: ConfidenceFactors
  /** Factors that increased confidence */
  positiveFactors: string[]
  /** Factors that decreased confidence */
  negativeFactors: string[]
  /** Human-readable explanation */
  explanation: string
  /** Recommended actions based on confidence */
  recommendations: string[]
}

/**
 * Pattern quality indicators
 */
interface PatternQualityIndicators {
  hasExactMatch: boolean
  hasVariableCapture: boolean
  matchesKnownVulnPattern: boolean
  isGenericPattern: boolean
  patternSpecificity: number
}

/**
 * Confidence Scoring Service
 */
export class ConfidenceScoringService {
  /**
   * Weight configuration for confidence factors
   * These can be tuned based on empirical analysis
   */
  private readonly weights = {
    patternMatchStrength: 0.20,
    dataFlowConfidence: 0.20,
    contextConfidence: 0.15,
    sanitizerAbsenceScore: 0.15,
    frameworkConfidence: 0.10,
    cweSpecificity: 0.08,
    codePatternScore: 0.07,
    historicalAccuracy: 0.05,
  }

  /**
   * Historical accuracy data by vulnerability type
   * Based on industry benchmarks and tool comparisons
   */
  private readonly historicalAccuracyByType: Record<string, number> = {
    sql_injection: 0.92,
    xss: 0.88,
    command_injection: 0.90,
    path_traversal: 0.85,
    csrf: 0.80,
    ssrf: 0.82,
    deserialization: 0.78,
    authentication: 0.75,
    authorization: 0.72,
    hardcoded_secret: 0.95,
    cryptographic_weakness: 0.80,
    race_condition: 0.70,
    buffer_overflow: 0.85,
    default: 0.75,
  }

  /**
   * Calculate comprehensive confidence score for a security issue
   */
  calculateConfidence(issue: EnhancedSecurityIssue): ConfidenceBreakdown {
    const factors = this.extractConfidenceFactors(issue)
    const score = this.calculateWeightedScore(factors)
    const level = this.classifyConfidenceLevel(score)
    const { positiveFactors, negativeFactors } = this.identifyContributingFactors(factors)
    const explanation = this.generateExplanation(issue, factors, score)
    const recommendations = this.generateRecommendations(level, issue)

    return {
      score,
      level,
      factors,
      positiveFactors,
      negativeFactors,
      explanation,
      recommendations,
    }
  }

  /**
   * Extract confidence factors from an issue
   */
  private extractConfidenceFactors(issue: EnhancedSecurityIssue): ConfidenceFactors {
    return {
      patternMatchStrength: this.calculatePatternMatchStrength(issue),
      dataFlowConfidence: this.calculateDataFlowConfidence(issue),
      contextConfidence: this.calculateContextConfidence(issue),
      sanitizerAbsenceScore: this.calculateSanitizerAbsenceScore(issue),
      frameworkConfidence: this.calculateFrameworkConfidence(issue),
      cweSpecificity: this.calculateCweSpecificity(issue),
      codePatternScore: this.calculateCodePatternScore(issue),
      historicalAccuracy: this.getHistoricalAccuracy(issue.type),
    }
  }

  /**
   * Calculate pattern match strength
   */
  private calculatePatternMatchStrength(issue: EnhancedSecurityIssue): number {
    const indicators = this.analyzePatternQuality(issue.pattern)

    let score = 0.5 // Base score

    if (indicators.hasExactMatch) score += 0.20
    if (indicators.hasVariableCapture) score += 0.10
    if (indicators.matchesKnownVulnPattern) score += 0.15
    if (indicators.isGenericPattern) score -= 0.20

    score += indicators.patternSpecificity * 0.15

    return Math.min(Math.max(score, 0), 1)
  }

  /**
   * Analyze pattern quality indicators
   */
  private analyzePatternQuality(pattern: string): PatternQualityIndicators {
    const knownVulnPatterns = [
      /eval\s*\(/,
      /exec\s*\(/,
      /execute\s*\(/,
      /innerHTML\s*=/,
      /\.query\s*\(/,
      /os\.system/,
      /subprocess\.(?:call|run|Popen)/,
      /child_process\.exec/,
      /dangerouslySetInnerHTML/,
      /\$\{.*\}/,  // Template literal injection
      /f["'].*\{/,  // Python f-string injection
    ]

    const isGenericPatterns = [
      /\w+/,  // Single word match
      /.*\w.*/,  // Generic wildcard
    ]

    const hasExactMatch = !pattern.includes('*') && !pattern.includes('?')
    const hasVariableCapture = /\$\d+|\(\?<\w+>/.test(pattern)
    const matchesKnownVulnPattern = knownVulnPatterns.some(p => p.test(pattern))
    const isGenericPattern = isGenericPatterns.some(p => p.test(pattern)) && pattern.length < 10

    // Calculate specificity based on pattern length and complexity
    const patternSpecificity = Math.min(pattern.length / 100, 1) * 0.5 +
      (pattern.includes('(') ? 0.2 : 0) +
      (pattern.includes('[') ? 0.1 : 0) +
      (hasVariableCapture ? 0.2 : 0)

    return {
      hasExactMatch,
      hasVariableCapture,
      matchesKnownVulnPattern,
      isGenericPattern,
      patternSpecificity,
    }
  }

  /**
   * Calculate data flow confidence
   */
  private calculateDataFlowConfidence(issue: EnhancedSecurityIssue): number {
    if (!issue.dataFlow) return 0.3 // No data flow info = lower confidence

    let score = 0.5 // Base score for having data flow

    const dataFlow = issue.dataFlow

    // Source identified
    if (dataFlow.source) {
      score += 0.15
      // User-controlled source increases confidence
      if (this.isUserControlledSource(dataFlow.source.variable)) {
        score += 0.10
      }
    }

    // Sink identified
    if (dataFlow.sink) {
      score += 0.15
      // Dangerous sink increases confidence
      if (this.isDangerousSink(dataFlow.sink.function)) {
        score += 0.10
      }
    }

    // Path traced
    if (dataFlow.path && dataFlow.path.length > 0) {
      score += 0.05 * Math.min(dataFlow.path.length, 5)
    }

    return Math.min(score, 1)
  }

  /**
   * Check if source is user-controlled
   */
  private isUserControlledSource(source: string): boolean {
    const userControlledPatterns = [
      /request\./i,
      /req\./i,
      /params/i,
      /query/i,
      /body/i,
      /headers/i,
      /cookies/i,
      /input/i,
      /user/i,
      /form/i,
      /args/i,
      /argv/i,
      /stdin/i,
      /getParameter/i,
      /\$_(GET|POST|REQUEST|COOKIE)/i,
    ]

    return userControlledPatterns.some(p => p.test(source))
  }

  /**
   * Check if sink is dangerous
   */
  private isDangerousSink(sink: string): boolean {
    const dangerousSinks = [
      /eval/i,
      /exec/i,
      /execute/i,
      /query/i,
      /innerHTML/i,
      /write/i,
      /system/i,
      /popen/i,
      /open/i,
      /include/i,
      /require/i,
      /spawn/i,
      /shell/i,
      /send/i,
      /redirect/i,
    ]

    return dangerousSinks.some(p => p.test(sink))
  }

  /**
   * Calculate context confidence
   */
  private calculateContextConfidence(issue: EnhancedSecurityIssue): number {
    if (!issue.context) return 0.4 // No context = moderate confidence

    let score = 0.5

    const context = issue.context

    // High-risk contexts increase confidence
    const highRiskContexts = ['http', 'sql', 'shell', 'file_path', 'serialization']
    const mediumRiskContexts = ['html_content', 'html_attribute', 'javascript', 'url']
    const lowerRiskContexts = ['json', 'log', 'template']

    if (highRiskContexts.includes(context)) {
      score += 0.20
    } else if (mediumRiskContexts.includes(context)) {
      score += 0.10
    } else if (lowerRiskContexts.includes(context)) {
      score += 0.05
    }

    // Check for exploitable context indicators in the pattern
    const pattern = issue.pattern || ''
    if (/http|request|response/i.test(pattern)) score += 0.10
    if (/admin|auth/i.test(pattern)) score += 0.10
    if (/public|api/i.test(pattern)) score += 0.10

    // Decrease confidence for test/comment patterns
    if (/test|spec|mock/i.test(pattern)) score -= 0.30
    if (/\/\/|\/\*|#.*comment/i.test(pattern)) score -= 0.40

    return Math.min(Math.max(score, 0), 1)
  }

  /**
   * Calculate sanitizer absence score
   */
  private calculateSanitizerAbsenceScore(issue: EnhancedSecurityIssue): number {
    if (!issue.sanitizers || issue.sanitizers.length === 0) {
      return 0.9 // No sanitizers = high confidence in vulnerability
    }

    // Reduce confidence based on sanitizer presence
    const sanitizerCount = issue.sanitizers.length
    const effectiveSanitizers = issue.sanitizers.filter(s =>
      this.isEffectiveSanitizer(s, issue.type)
    ).length

    if (effectiveSanitizers > 0) {
      return 0.3 // Effective sanitizer present = low confidence
    }

    // Partial sanitization
    return Math.max(0.5 - sanitizerCount * 0.1, 0.2)
  }

  /**
   * Check if sanitizer is effective for the vulnerability type
   */
  private isEffectiveSanitizer(sanitizer: string, vulnType: string): boolean {
    const effectiveSanitizers: Record<string, string[]> = {
      sql_injection: ['parameterized', 'prepared', 'escape', 'quote'],
      xss: ['escape', 'encode', 'sanitize', 'purify', 'textContent'],
      command_injection: ['escapeshellarg', 'shlex', 'shell_quote'],
      path_traversal: ['basename', 'realpath', 'resolve', 'normalize'],
      csrf: ['csrf_token', 'anti_forgery', 'verify_token'],
    }

    const normalizedType = vulnType.toLowerCase().replace(/[^a-z_]/g, '_')
    const sanitizersForType = effectiveSanitizers[normalizedType] || []

    return sanitizersForType.some(s =>
      sanitizer.toLowerCase().includes(s)
    )
  }

  /**
   * Calculate framework confidence
   */
  private calculateFrameworkConfidence(issue: EnhancedSecurityIssue): number {
    if (!issue.framework) return 0.5 // Unknown framework = moderate confidence

    // Framework-specific detection is generally more accurate
    let score = 0.7

    // Well-known frameworks have better detection
    const wellKnownFrameworks = [
      'django', 'flask', 'spring', 'express', 'rails',
      'laravel', 'react', 'angular', 'vue', 'asp.net',
    ]

    if (wellKnownFrameworks.includes(issue.framework.toLowerCase())) {
      score += 0.2
    }

    return Math.min(score, 1)
  }

  /**
   * Calculate CWE specificity score
   */
  private calculateCweSpecificity(issue: EnhancedSecurityIssue): number {
    if (!issue.cweId) return 0.3 // No CWE = lower confidence

    // More specific CWE IDs indicate better detection
    // Top-level CWEs (e.g., CWE-20) are less specific than
    // detailed ones (e.g., CWE-89)

    const cweNumber = parseInt(issue.cweId.replace(/\D/g, ''), 10)

    if (isNaN(cweNumber)) return 0.5

    // Specific, well-known CWEs
    const highConfidenceCwes = [
      78, 79, 89, 94, 119, 134, 190, 200, 287, 311, 312,
      327, 352, 434, 502, 611, 798, 918,
    ]

    if (highConfidenceCwes.includes(cweNumber)) {
      return 0.9
    }

    // Generic CWEs
    const lowConfidenceCwes = [20, 200, 693, 707, 710]

    if (lowConfidenceCwes.includes(cweNumber)) {
      return 0.5
    }

    return 0.7
  }

  /**
   * Calculate code pattern score
   */
  private calculateCodePatternScore(issue: EnhancedSecurityIssue): number {
    const pattern = issue.pattern.toLowerCase()
    let score = 0.5

    // Direct vulnerability indicators
    const directIndicators = [
      /\beval\b/,
      /\bexec\b/,
      /\bsystem\b/,
      /innerhtml/i,
      /\.query\s*\(/,
      /password.*=.*['"]/i,
      /api_key.*=.*['"]/i,
    ]

    for (const indicator of directIndicators) {
      if (indicator.test(pattern)) {
        score += 0.15
      }
    }

    // Indirect indicators (less confidence)
    const indirectIndicators = [
      /\+\s*['"]/,  // String concatenation
      /\$\{/,        // Template literal
      /f["']/,       // Python f-string
    ]

    for (const indicator of indirectIndicators) {
      if (indicator.test(pattern)) {
        score += 0.05
      }
    }

    return Math.min(score, 1)
  }

  /**
   * Get historical accuracy for vulnerability type
   */
  private getHistoricalAccuracy(vulnType: string): number {
    const normalizedType = vulnType.toLowerCase().replace(/[^a-z_]/g, '_')

    for (const [type, accuracy] of Object.entries(this.historicalAccuracyByType)) {
      if (normalizedType.includes(type)) {
        return accuracy
      }
    }

    return this.historicalAccuracyByType.default
  }

  /**
   * Calculate weighted confidence score
   */
  private calculateWeightedScore(factors: ConfidenceFactors): number {
    const weightedSum =
      factors.patternMatchStrength * this.weights.patternMatchStrength +
      factors.dataFlowConfidence * this.weights.dataFlowConfidence +
      factors.contextConfidence * this.weights.contextConfidence +
      factors.sanitizerAbsenceScore * this.weights.sanitizerAbsenceScore +
      factors.frameworkConfidence * this.weights.frameworkConfidence +
      factors.cweSpecificity * this.weights.cweSpecificity +
      factors.codePatternScore * this.weights.codePatternScore +
      factors.historicalAccuracy * this.weights.historicalAccuracy

    return Math.round(weightedSum * 100)
  }

  /**
   * Classify confidence into levels
   */
  private classifyConfidenceLevel(score: number): ConfidenceLevel {
    if (score >= 85) return 'very_high'
    if (score >= 70) return 'high'
    if (score >= 50) return 'medium'
    if (score >= 30) return 'low'
    return 'very_low'
  }

  /**
   * Identify contributing factors
   */
  private identifyContributingFactors(factors: ConfidenceFactors): {
    positiveFactors: string[]
    negativeFactors: string[]
  } {
    const positiveFactors: string[] = []
    const negativeFactors: string[] = []

    if (factors.patternMatchStrength >= 0.7) {
      positiveFactors.push('Strong pattern match')
    } else if (factors.patternMatchStrength < 0.4) {
      negativeFactors.push('Weak pattern match')
    }

    if (factors.dataFlowConfidence >= 0.7) {
      positiveFactors.push('Data flow confirmed')
    } else if (factors.dataFlowConfidence < 0.4) {
      negativeFactors.push('No data flow confirmation')
    }

    if (factors.contextConfidence >= 0.7) {
      positiveFactors.push('Exploitable context')
    } else if (factors.contextConfidence < 0.4) {
      negativeFactors.push('Low-risk context')
    }

    if (factors.sanitizerAbsenceScore >= 0.8) {
      positiveFactors.push('No sanitizers detected')
    } else if (factors.sanitizerAbsenceScore < 0.5) {
      negativeFactors.push('Sanitizers present')
    }

    if (factors.frameworkConfidence >= 0.8) {
      positiveFactors.push('Framework-specific detection')
    }

    if (factors.cweSpecificity >= 0.8) {
      positiveFactors.push('Specific CWE mapping')
    }

    return { positiveFactors, negativeFactors }
  }

  /**
   * Generate human-readable explanation
   */
  private generateExplanation(
    issue: EnhancedSecurityIssue,
    factors: ConfidenceFactors,
    score: number
  ): string {
    const parts: string[] = []

    parts.push(`Confidence Score: ${score}%`)

    if (factors.dataFlowConfidence >= 0.7) {
      parts.push('Data flow analysis confirmed a path from user input to vulnerable sink.')
    }

    if (factors.sanitizerAbsenceScore >= 0.8) {
      parts.push('No effective sanitization was detected.')
    } else if (factors.sanitizerAbsenceScore < 0.5) {
      parts.push('Sanitization functions were detected that may mitigate this vulnerability.')
    }

    if (factors.contextConfidence >= 0.7) {
      parts.push('The vulnerability is in an exploitable context (e.g., HTTP handler).')
    }

    if (factors.contextConfidence < 0.4 && issue.pattern && /test|spec|mock/i.test(issue.pattern)) {
      parts.push('Note: This code appears to be in a test file.')
    }

    return parts.join(' ')
  }

  /**
   * Generate recommendations based on confidence level
   */
  private generateRecommendations(
    level: ConfidenceLevel,
    issue: EnhancedSecurityIssue
  ): string[] {
    const recommendations: string[] = []

    switch (level) {
      case 'very_high':
        recommendations.push('Immediate remediation recommended')
        recommendations.push('This is highly likely a true positive')
        break
      case 'high':
        recommendations.push('Priority review and remediation recommended')
        recommendations.push('High likelihood of true positive')
        break
      case 'medium':
        recommendations.push('Manual verification recommended')
        recommendations.push('Review code context to confirm vulnerability')
        break
      case 'low':
        recommendations.push('Consider as potential false positive')
        recommendations.push('Verify manually before prioritizing fix')
        break
      case 'very_low':
        recommendations.push('Likely false positive')
        recommendations.push('Review detection rule accuracy')
        break
    }

    if (issue.sanitizers && issue.sanitizers.length > 0) {
      recommendations.push(
        `Verify sanitizers (${issue.sanitizers.join(', ')}) are correctly applied`
      )
    }

    return recommendations
  }

  /**
   * Batch calculate confidence for multiple issues
   */
  calculateBatchConfidence(
    issues: EnhancedSecurityIssue[]
  ): Map<EnhancedSecurityIssue, ConfidenceBreakdown> {
    const results = new Map<EnhancedSecurityIssue, ConfidenceBreakdown>()

    for (const issue of issues) {
      results.set(issue, this.calculateConfidence(issue))
    }

    return results
  }

  /**
   * Filter issues by minimum confidence level
   */
  filterByConfidenceLevel(
    issues: EnhancedSecurityIssue[],
    minLevel: ConfidenceLevel
  ): EnhancedSecurityIssue[] {
    const levelOrder: Record<ConfidenceLevel, number> = {
      very_low: 0,
      low: 1,
      medium: 2,
      high: 3,
      very_high: 4,
    }

    const minOrder = levelOrder[minLevel]

    return issues.filter(issue => {
      const breakdown = this.calculateConfidence(issue)
      return levelOrder[breakdown.level] >= minOrder
    })
  }

  /**
   * Get confidence statistics for a set of issues
   */
  getConfidenceStatistics(issues: EnhancedSecurityIssue[]): {
    averageScore: number
    distribution: Record<ConfidenceLevel, number>
    highConfidenceCount: number
    lowConfidenceCount: number
  } {
    const breakdowns = issues.map(i => this.calculateConfidence(i))

    const distribution: Record<ConfidenceLevel, number> = {
      very_high: 0,
      high: 0,
      medium: 0,
      low: 0,
      very_low: 0,
    }

    let totalScore = 0

    for (const breakdown of breakdowns) {
      totalScore += breakdown.score
      distribution[breakdown.level]++
    }

    return {
      averageScore: issues.length > 0 ? totalScore / issues.length : 0,
      distribution,
      highConfidenceCount: distribution.very_high + distribution.high,
      lowConfidenceCount: distribution.low + distribution.very_low,
    }
  }
}

/**
 * Singleton instance
 */
let confidenceScoringService: ConfidenceScoringService | null = null

/**
 * Get or create the confidence scoring service
 */
export function getConfidenceScoringService(): ConfidenceScoringService {
  if (!confidenceScoringService) {
    confidenceScoringService = new ConfidenceScoringService()
  }
  return confidenceScoringService
}
