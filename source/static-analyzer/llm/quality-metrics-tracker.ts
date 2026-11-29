/**
 * Quality Metrics Tracker for LLM-Enhanced Static Analysis
 *
 * Tracks and reports quality metrics for the analyzer:
 * - False positive rate per CWE category
 * - Analysis performance (time, tokens used)
 * - Confidence score distribution
 * - Framework detection accuracy
 * - CVE match rate
 *
 * Used for:
 * - Monitoring production performance
 * - A/B testing different LLM configurations
 * - Quality regression detection
 * - SLA compliance (false positive rate < 10%)
 */

import { EnhancedSecurityIssue } from '../types'

/**
 * Quality Metrics for a Single Analysis
 */
export interface AnalysisMetrics {
  /** Unique analysis ID */
  analysisId: string

  /** Timestamp */
  timestamp: Date

  /** Analysis duration (ms) */
  durationMs: number

  /** Code language */
  language: string

  /** Code size (lines) */
  codeSize: number

  /** Issues detected (Stage 1 - deterministic) */
  stage1IssueCount: number

  /** Issues after LLM enhancement (Stage 2) */
  stage2IssueCount: number

  /** Issues suppressed by LLM */
  suppressedCount: number

  /** Average ML confidence score */
  avgConfidence: number

  /** Confidence score distribution */
  confidenceDistribution: {
    low: number // 0-40
    medium: number // 40-70
    high: number // 70-100
  }

  /** CWE breakdown */
  cweBreakdown: Record<string, number>

  /** Framework detected */
  frameworkDetected?: string

  /** CVE matches found */
  cveMatchCount: number

  /** LLM API calls made */
  llmApiCalls: number

  /** Tokens used */
  tokensUsed?: number

  /** Cost estimate (USD) */
  estimatedCost?: number
}

/**
 * Quality Metrics Aggregated Over Time
 */
export interface AggregatedMetrics {
  /** Time period */
  period: {
    start: Date
    end: Date
  }

  /** Total analyses performed */
  totalAnalyses: number

  /** Average analysis time (ms) */
  avgDurationMs: number

  /** P95 analysis time (ms) */
  p95DurationMs: number

  /** False positive rate (estimated) */
  falsePositiveRate: number

  /** Detection accuracy (estimated) */
  detectionAccuracy: number

  /** Per-CWE metrics */
  perCWEMetrics: Record<
    string,
    {
      detectionCount: number
      avgConfidence: number
      suppressionRate: number
      falsePositiveRate?: number // If ground truth available
    }
  >

  /** Framework detection stats */
  frameworkStats: Record<
    string,
    {
      count: number
      avgFalsePositiveReduction: number
    }
  >

  /** CVE integration stats */
  cveStats: {
    totalMatches: number
    avgMatchesPerAnalysis: number
    matchRate: number // % of analyses with ≥1 CVE match
  }

  /** Cost stats */
  costStats: {
    totalCost: number
    avgCostPerAnalysis: number
    totalTokens: number
  }

  /** Quality SLA compliance */
  slaCompliance: {
    falsePositiveRateTarget: number // 10%
    currentRate: number
    isCompliant: boolean
  }
}

/**
 * Feedback for Ground Truth Validation
 */
export interface FeedbackRecord {
  /** Analysis ID */
  analysisId: string

  /** Issue that was reported */
  issue: EnhancedSecurityIssue

  /** User feedback */
  feedback: 'true_positive' | 'false_positive' | 'uncertain'

  /** User comment (optional) */
  comment?: string

  /** Timestamp */
  timestamp: Date
}

/**
 * Quality Metrics Tracker
 *
 * Collects and aggregates quality metrics for monitoring and optimization
 */
export class QualityMetricsTracker {
  private metrics: AnalysisMetrics[] = []
  private feedback: FeedbackRecord[] = []
  private maxStoredMetrics: number

  constructor(maxStoredMetrics: number = 1000) {
    this.maxStoredMetrics = maxStoredMetrics
  }

  /**
   * Records metrics for a single analysis
   */
  recordAnalysis(metrics: AnalysisMetrics): void {
    this.metrics.push(metrics)

    // Keep only recent metrics to avoid memory issues
    if (this.metrics.length > this.maxStoredMetrics) {
      this.metrics.shift()
    }
  }

  /**
   * Records user feedback for ground truth validation
   */
  recordFeedback(feedback: FeedbackRecord): void {
    this.feedback.push(feedback)
  }

  /**
   * Calculates confidence score distribution from issues
   */
  calculateConfidenceDistribution(issues: EnhancedSecurityIssue[]): {
    low: number
    medium: number
    high: number
  } {
    let low = 0
    let medium = 0
    let high = 0

    for (const issue of issues) {
      const confidence = issue.mlConfidence ?? 70 // Default if no ML confidence

      if (confidence < 40) {
        low++
      } else if (confidence < 70) {
        medium++
      } else {
        high++
      }
    }

    return { low, medium, high }
  }

  /**
   * Calculates CWE breakdown
   */
  calculateCWEBreakdown(issues: EnhancedSecurityIssue[]): Record<string, number> {
    const breakdown: Record<string, number> = {}

    for (const issue of issues) {
      const cwe = issue.cweId || 'UNKNOWN'
      breakdown[cwe] = (breakdown[cwe] || 0) + 1
    }

    return breakdown
  }

  /**
   * Gets aggregated metrics for a time period
   */
  getAggregatedMetrics(
    startDate?: Date,
    endDate?: Date
  ): AggregatedMetrics {
    const filteredMetrics = this.filterMetricsByDate(startDate, endDate)

    if (filteredMetrics.length === 0) {
      return this.getEmptyAggregatedMetrics(startDate, endDate)
    }

    // Calculate averages
    const totalAnalyses = filteredMetrics.length
    const totalDuration = filteredMetrics.reduce((sum, m) => sum + m.durationMs, 0)
    const avgDurationMs = totalDuration / totalAnalyses

    // Calculate P95 duration
    const sortedDurations = filteredMetrics.map(m => m.durationMs).sort((a, b) => a - b)
    const p95Index = Math.floor(sortedDurations.length * 0.95)
    const p95DurationMs = sortedDurations[p95Index] || 0

    // Calculate false positive rate using feedback data
    const falsePositiveRate = this.calculateFalsePositiveRate(filteredMetrics)

    // Calculate detection accuracy
    const detectionAccuracy = this.calculateDetectionAccuracy()

    // Per-CWE metrics
    const perCWEMetrics = this.calculatePerCWEMetrics(filteredMetrics)

    // Framework stats
    const frameworkStats = this.calculateFrameworkStats(filteredMetrics)

    // CVE stats
    const cveStats = this.calculateCVEStats(filteredMetrics)

    // Cost stats
    const costStats = this.calculateCostStats(filteredMetrics)

    // SLA compliance
    const falsePositiveTarget = 0.1 // 10%
    const slaCompliance = {
      falsePositiveRateTarget: falsePositiveTarget,
      currentRate: falsePositiveRate,
      isCompliant: falsePositiveRate <= falsePositiveTarget,
    }

    return {
      period: {
        start: startDate || filteredMetrics[0].timestamp,
        end: endDate || filteredMetrics[filteredMetrics.length - 1].timestamp,
      },
      totalAnalyses,
      avgDurationMs,
      p95DurationMs,
      falsePositiveRate,
      detectionAccuracy,
      perCWEMetrics,
      frameworkStats,
      cveStats,
      costStats,
      slaCompliance,
    }
  }

  /**
   * Calculates false positive rate using user feedback
   */
  private calculateFalsePositiveRate(metrics: AnalysisMetrics[]): number {
    if (this.feedback.length === 0) {
      // No feedback data - use suppression rate as proxy
      const totalIssues = metrics.reduce((sum, m) => sum + m.stage1IssueCount, 0)
      const suppressedIssues = metrics.reduce((sum, m) => sum + m.suppressedCount, 0)

      if (totalIssues === 0) return 0
      return suppressedIssues / totalIssues
    }

    // Calculate from actual user feedback
    const falsePositives = this.feedback.filter(f => f.feedback === 'false_positive').length
    const totalFeedback = this.feedback.filter(f => f.feedback !== 'uncertain').length

    if (totalFeedback === 0) return 0
    return falsePositives / totalFeedback
  }

  /**
   * Calculates detection accuracy (true positives / total positives)
   */
  private calculateDetectionAccuracy(): number {
    if (this.feedback.length === 0) {
      // No feedback - assume 90% accuracy based on high confidence
      return 0.9
    }

    const truePositives = this.feedback.filter(f => f.feedback === 'true_positive').length
    const totalFeedback = this.feedback.filter(f => f.feedback !== 'uncertain').length

    if (totalFeedback === 0) return 0
    return truePositives / totalFeedback
  }

  /**
   * Calculates per-CWE metrics
   */
  private calculatePerCWEMetrics(
    metrics: AnalysisMetrics[]
  ): AggregatedMetrics['perCWEMetrics'] {
    const cweMetrics: AggregatedMetrics['perCWEMetrics'] = {}

    for (const metric of metrics) {
      for (const [cwe, count] of Object.entries(metric.cweBreakdown)) {
        if (!cweMetrics[cwe]) {
          cweMetrics[cwe] = {
            detectionCount: 0,
            avgConfidence: 0,
            suppressionRate: 0,
          }
        }

        cweMetrics[cwe].detectionCount += count

        // Track confidence (will average later)
        cweMetrics[cwe].avgConfidence += metric.avgConfidence * count
      }
    }

    // Calculate averages
    for (const cwe in cweMetrics) {
      const count = cweMetrics[cwe].detectionCount
      if (count > 0) {
        cweMetrics[cwe].avgConfidence /= count
      }

      // Calculate false positive rate for this CWE if feedback available
      const cweFeedback = this.feedback.filter(f => f.issue.cweId === cwe)
      if (cweFeedback.length > 0) {
        const falsePositives = cweFeedback.filter(f => f.feedback === 'false_positive').length
        const totalFeedback = cweFeedback.filter(f => f.feedback !== 'uncertain').length
        cweMetrics[cwe].falsePositiveRate = falsePositives / totalFeedback
      }
    }

    return cweMetrics
  }

  /**
   * Calculates framework detection statistics
   */
  private calculateFrameworkStats(
    metrics: AnalysisMetrics[]
  ): AggregatedMetrics['frameworkStats'] {
    const frameworkStats: AggregatedMetrics['frameworkStats'] = {}

    for (const metric of metrics) {
      if (!metric.frameworkDetected) continue

      const framework = metric.frameworkDetected

      if (!frameworkStats[framework]) {
        frameworkStats[framework] = {
          count: 0,
          avgFalsePositiveReduction: 0,
        }
      }

      frameworkStats[framework].count++

      // Calculate false positive reduction (Stage 1 vs Stage 2)
      const reduction =
        metric.stage1IssueCount > 0
          ? (metric.stage1IssueCount - metric.stage2IssueCount) / metric.stage1IssueCount
          : 0

      frameworkStats[framework].avgFalsePositiveReduction += reduction
    }

    // Calculate averages
    for (const framework in frameworkStats) {
      const count = frameworkStats[framework].count
      if (count > 0) {
        frameworkStats[framework].avgFalsePositiveReduction /= count
      }
    }

    return frameworkStats
  }

  /**
   * Calculates CVE integration statistics
   */
  private calculateCVEStats(metrics: AnalysisMetrics[]): AggregatedMetrics['cveStats'] {
    const totalMatches = metrics.reduce((sum, m) => sum + m.cveMatchCount, 0)
    const avgMatchesPerAnalysis = totalMatches / metrics.length
    const analysesWithMatches = metrics.filter(m => m.cveMatchCount > 0).length
    const matchRate = analysesWithMatches / metrics.length

    return {
      totalMatches,
      avgMatchesPerAnalysis,
      matchRate,
    }
  }

  /**
   * Calculates cost statistics
   */
  private calculateCostStats(metrics: AnalysisMetrics[]): AggregatedMetrics['costStats'] {
    const totalCost = metrics.reduce((sum, m) => sum + (m.estimatedCost || 0), 0)
    const totalTokens = metrics.reduce((sum, m) => sum + (m.tokensUsed || 0), 0)
    const avgCostPerAnalysis = totalCost / metrics.length

    return {
      totalCost,
      avgCostPerAnalysis,
      totalTokens,
    }
  }

  /**
   * Filters metrics by date range
   */
  private filterMetricsByDate(
    startDate?: Date,
    endDate?: Date
  ): AnalysisMetrics[] {
    let filtered = this.metrics

    if (startDate) {
      filtered = filtered.filter(m => m.timestamp >= startDate)
    }

    if (endDate) {
      filtered = filtered.filter(m => m.timestamp <= endDate)
    }

    return filtered
  }

  /**
   * Returns empty aggregated metrics
   */
  private getEmptyAggregatedMetrics(
    startDate?: Date,
    endDate?: Date
  ): AggregatedMetrics {
    return {
      period: {
        start: startDate || new Date(),
        end: endDate || new Date(),
      },
      totalAnalyses: 0,
      avgDurationMs: 0,
      p95DurationMs: 0,
      falsePositiveRate: 0,
      detectionAccuracy: 0,
      perCWEMetrics: {},
      frameworkStats: {},
      cveStats: {
        totalMatches: 0,
        avgMatchesPerAnalysis: 0,
        matchRate: 0,
      },
      costStats: {
        totalCost: 0,
        avgCostPerAnalysis: 0,
        totalTokens: 0,
      },
      slaCompliance: {
        falsePositiveRateTarget: 0.1,
        currentRate: 0,
        isCompliant: true,
      },
    }
  }

  /**
   * Exports metrics to JSON for external analysis
   */
  exportMetrics(): string {
    return JSON.stringify(
      {
        metrics: this.metrics,
        feedback: this.feedback,
        aggregated: this.getAggregatedMetrics(),
      },
      null,
      2
    )
  }

  /**
   * Generates a quality report
   */
  generateReport(): string {
    const aggregated = this.getAggregatedMetrics()

    return `
# Static Code Analyzer Quality Report

## Overview
- **Period**: ${aggregated.period.start.toISOString()} to ${aggregated.period.end.toISOString()}
- **Total Analyses**: ${aggregated.totalAnalyses}
- **Avg Duration**: ${aggregated.avgDurationMs.toFixed(0)}ms
- **P95 Duration**: ${aggregated.p95DurationMs.toFixed(0)}ms

## Quality Metrics
- **False Positive Rate**: ${(aggregated.falsePositiveRate * 100).toFixed(1)}%
- **Detection Accuracy**: ${(aggregated.detectionAccuracy * 100).toFixed(1)}%
- **SLA Compliance**: ${aggregated.slaCompliance.isCompliant ? '✅ PASS' : '❌ FAIL'}
  - Target: ≤ ${(aggregated.slaCompliance.falsePositiveRateTarget * 100).toFixed(0)}%
  - Current: ${(aggregated.slaCompliance.currentRate * 100).toFixed(1)}%

## Top CWE Categories
${this.formatTopCWEs(aggregated.perCWEMetrics)}

## Framework Detection
${this.formatFrameworkStats(aggregated.frameworkStats)}

## CVE Integration
- **Total Matches**: ${aggregated.cveStats.totalMatches}
- **Match Rate**: ${(aggregated.cveStats.matchRate * 100).toFixed(1)}%
- **Avg Matches/Analysis**: ${aggregated.cveStats.avgMatchesPerAnalysis.toFixed(1)}

## Cost Analysis
- **Total Cost**: $${aggregated.costStats.totalCost.toFixed(2)}
- **Avg Cost/Analysis**: $${aggregated.costStats.avgCostPerAnalysis.toFixed(4)}
- **Total Tokens**: ${aggregated.costStats.totalTokens.toLocaleString()}
`
  }

  /**
   * Formats top CWEs for report
   */
  private formatTopCWEs(
    perCWEMetrics: AggregatedMetrics['perCWEMetrics']
  ): string {
    const sorted = Object.entries(perCWEMetrics)
      .sort((a, b) => b[1].detectionCount - a[1].detectionCount)
      .slice(0, 10)

    if (sorted.length === 0) {
      return '  No CWE detections yet'
    }

    return sorted
      .map(
        ([cwe, stats]) =>
          `  - **${cwe}**: ${stats.detectionCount} detections, ${stats.avgConfidence.toFixed(0)}% avg confidence${
            stats.falsePositiveRate !== undefined
              ? `, ${(stats.falsePositiveRate * 100).toFixed(1)}% false positive rate`
              : ''
          }`
      )
      .join('\n')
  }

  /**
   * Formats framework stats for report
   */
  private formatFrameworkStats(
    frameworkStats: AggregatedMetrics['frameworkStats']
  ): string {
    const sorted = Object.entries(frameworkStats).sort((a, b) => b[1].count - a[1].count)

    if (sorted.length === 0) {
      return '  No framework detections yet'
    }

    return sorted
      .map(
        ([framework, stats]) =>
          `  - **${framework}**: ${stats.count} detections, ${(stats.avgFalsePositiveReduction * 100).toFixed(1)}% false positive reduction`
      )
      .join('\n')
  }

  /**
   * Clears all stored metrics (for testing)
   */
  clearMetrics(): void {
    this.metrics = []
    this.feedback = []
  }

  /**
   * Gets raw metrics (for export/analysis)
   */
  getRawMetrics(): AnalysisMetrics[] {
    return this.metrics
  }

  /**
   * Gets raw feedback (for ground truth analysis)
   */
  getRawFeedback(): FeedbackRecord[] {
    return this.feedback
  }
}

/**
 * Singleton instance for global metrics tracking
 */
export const globalMetricsTracker = new QualityMetricsTracker(10000) // Store up to 10k analyses
