/**
 * Feedback System for Continuous Improvement
 *
 * Collects user feedback on vulnerability findings to enable:
 * - False positive tracking and analysis
 * - Adaptive threshold adjustment
 * - Rule effectiveness measurement
 * - LLM prompt refinement
 * - Continuous accuracy improvement
 *
 * Implements Requirements:
 * - 17.1: Feedback collection methods
 * - 17.2: Feedback storage with 90-day retention
 * - 17.3: Pattern analysis for false positives
 * - 17.4: Threshold adjustment recommendations
 * - 17.5: Integration with analyzer improvements
 */

import { EnhancedSecurityIssue } from './types'

/**
 * Feedback classification types
 */
export type FeedbackType =
  | 'true_positive' // Correct vulnerability detection
  | 'false_positive' // Incorrectly flagged as vulnerability
  | 'false_negative' // Missed vulnerability (user-reported)
  | 'uncertain' // User unsure about classification

/**
 * Feedback record for a single finding
 */
export interface FeedbackRecord {
  /** Unique feedback ID */
  id: string

  /** Timestamp of feedback */
  timestamp: Date

  /** User classification of the finding */
  feedbackType: FeedbackType

  /** Original security issue */
  issue: {
    type: string
    cweId?: string
    severity: string
    line: number
    description: string
    mlConfidence?: number
  }

  /** Code context around the finding */
  codeContext: {
    snippet: string
    language: string
    framework?: string
  }

  /** User-provided notes */
  notes?: string

  /** Anonymous user identifier (for aggregation) */
  userId?: string

  /** Session/analysis identifier */
  sessionId?: string

  /** LLM was used for this finding */
  llmEnhanced: boolean
}

/**
 * Aggregated feedback statistics
 */
export interface FeedbackStats {
  /** Total feedback records */
  totalRecords: number

  /** Breakdown by type */
  byType: Record<FeedbackType, number>

  /** Breakdown by CWE */
  byCWE: Record<
    string,
    { total: number; falsePositives: number; accuracy: number }
  >

  /** Breakdown by severity */
  bySeverity: Record<
    string,
    { total: number; falsePositives: number; accuracy: number }
  >

  /** LLM vs non-LLM accuracy comparison */
  llmComparison: {
    withLLM: { total: number; falsePositives: number; accuracy: number }
    withoutLLM: { total: number; falsePositives: number; accuracy: number }
  }

  /** Overall accuracy */
  overallAccuracy: number

  /** False positive rate */
  falsePositiveRate: number

  /** Date range of data */
  dateRange: { start: Date; end: Date }
}

/**
 * Threshold adjustment recommendation
 */
export interface ThresholdRecommendation {
  /** CWE to adjust */
  cweId: string

  /** Current threshold */
  currentThreshold: number

  /** Recommended threshold */
  recommendedThreshold: number

  /** Reasoning for recommendation */
  reasoning: string

  /** Confidence in recommendation (0-1) */
  confidence: number

  /** Expected impact on accuracy */
  expectedImpact: {
    falsePositiveReduction: number
    potentialFalseNegatives: number
  }
}

/**
 * Feedback Store Interface
 */
interface FeedbackStore {
  save(record: FeedbackRecord): Promise<void>
  getAll(): Promise<FeedbackRecord[]>
  getByDateRange(start: Date, end: Date): Promise<FeedbackRecord[]>
  getByCWE(cweId: string): Promise<FeedbackRecord[]>
  delete(id: string): Promise<void>
  cleanup(retentionDays: number): Promise<number>
}

/**
 * In-Memory Feedback Store (for development/testing)
 *
 * Replace with database-backed store for production
 */
class InMemoryFeedbackStore implements FeedbackStore {
  private records: Map<string, FeedbackRecord> = new Map()

  async save(record: FeedbackRecord): Promise<void> {
    this.records.set(record.id, record)
  }

  async getAll(): Promise<FeedbackRecord[]> {
    return Array.from(this.records.values())
  }

  async getByDateRange(start: Date, end: Date): Promise<FeedbackRecord[]> {
    return Array.from(this.records.values()).filter(
      r => r.timestamp >= start && r.timestamp <= end
    )
  }

  async getByCWE(cweId: string): Promise<FeedbackRecord[]> {
    return Array.from(this.records.values()).filter(
      r => r.issue.cweId === cweId
    )
  }

  async delete(id: string): Promise<void> {
    this.records.delete(id)
  }

  async cleanup(retentionDays: number): Promise<number> {
    const cutoff = new Date()
    cutoff.setDate(cutoff.getDate() - retentionDays)

    let deleted = 0
    for (const [id, record] of Array.from(this.records.entries())) {
      if (record.timestamp < cutoff) {
        this.records.delete(id)
        deleted++
      }
    }
    return deleted
  }
}

/**
 * Feedback System
 *
 * Collects and analyzes user feedback to improve analyzer accuracy
 */
export class FeedbackSystem {
  private store: FeedbackStore
  private retentionDays: number

  constructor(store?: FeedbackStore, retentionDays: number = 90) {
    this.store = store || new InMemoryFeedbackStore()
    this.retentionDays = retentionDays
  }

  /**
   * Records user feedback for a finding
   *
   * @param feedbackType - User classification of the finding
   * @param issue - Original security issue
   * @param codeContext - Code context around the finding
   * @param options - Additional options
   * @returns Created feedback record
   */
  async recordFeedback(
    feedbackType: FeedbackType,
    issue: EnhancedSecurityIssue,
    codeContext: { snippet: string; language: string; framework?: string },
    options?: { notes?: string; userId?: string; sessionId?: string }
  ): Promise<FeedbackRecord> {
    const record: FeedbackRecord = {
      id: this.generateId(),
      timestamp: new Date(),
      feedbackType,
      issue: {
        type: issue.type,
        cweId: issue.cweId,
        severity: issue.severity,
        line: issue.line,
        description: issue.description,
        mlConfidence: issue.mlConfidence,
      },
      codeContext,
      notes: options?.notes,
      userId: options?.userId,
      sessionId: options?.sessionId,
      llmEnhanced: issue.mlEnhanced || false,
    }

    await this.store.save(record)
    return record
  }

  /**
   * Records multiple feedback records in batch
   */
  async recordBatchFeedback(
    feedbacks: Array<{
      feedbackType: FeedbackType
      issue: EnhancedSecurityIssue
      codeContext: { snippet: string; language: string; framework?: string }
      notes?: string
    }>,
    options?: { userId?: string; sessionId?: string }
  ): Promise<FeedbackRecord[]> {
    const records: FeedbackRecord[] = []

    for (const feedback of feedbacks) {
      const record = await this.recordFeedback(
        feedback.feedbackType,
        feedback.issue,
        feedback.codeContext,
        { ...options, notes: feedback.notes }
      )
      records.push(record)
    }

    return records
  }

  /**
   * Analyzes feedback to generate statistics
   *
   * @param dateRange - Optional date range filter
   * @returns Feedback statistics
   */
  async analyzePatterns(dateRange?: {
    start: Date
    end: Date
  }): Promise<FeedbackStats> {
    const records = dateRange
      ? await this.store.getByDateRange(dateRange.start, dateRange.end)
      : await this.store.getAll()

    // Initialize stats
    const stats: FeedbackStats = {
      totalRecords: records.length,
      byType: {
        true_positive: 0,
        false_positive: 0,
        false_negative: 0,
        uncertain: 0,
      },
      byCWE: {},
      bySeverity: {},
      llmComparison: {
        withLLM: { total: 0, falsePositives: 0, accuracy: 0 },
        withoutLLM: { total: 0, falsePositives: 0, accuracy: 0 },
      },
      overallAccuracy: 0,
      falsePositiveRate: 0,
      dateRange: {
        start: records.length > 0 ? records[0].timestamp : new Date(),
        end:
          records.length > 0
            ? records[records.length - 1].timestamp
            : new Date(),
      },
    }

    if (records.length === 0) {
      return stats
    }

    // Analyze records
    for (const record of records) {
      // By type
      stats.byType[record.feedbackType]++

      // By CWE
      const cweId = record.issue.cweId || 'unknown'
      if (!stats.byCWE[cweId]) {
        stats.byCWE[cweId] = { total: 0, falsePositives: 0, accuracy: 0 }
      }
      stats.byCWE[cweId].total++
      if (record.feedbackType === 'false_positive') {
        stats.byCWE[cweId].falsePositives++
      }

      // By severity
      const severity = record.issue.severity
      if (!stats.bySeverity[severity]) {
        stats.bySeverity[severity] = {
          total: 0,
          falsePositives: 0,
          accuracy: 0,
        }
      }
      stats.bySeverity[severity].total++
      if (record.feedbackType === 'false_positive') {
        stats.bySeverity[severity].falsePositives++
      }

      // LLM comparison
      if (record.llmEnhanced) {
        stats.llmComparison.withLLM.total++
        if (record.feedbackType === 'false_positive') {
          stats.llmComparison.withLLM.falsePositives++
        }
      } else {
        stats.llmComparison.withoutLLM.total++
        if (record.feedbackType === 'false_positive') {
          stats.llmComparison.withoutLLM.falsePositives++
        }
      }
    }

    // Calculate accuracy metrics
    for (const cweId of Object.keys(stats.byCWE)) {
      const cwe = stats.byCWE[cweId]
      cwe.accuracy =
        cwe.total > 0 ? (cwe.total - cwe.falsePositives) / cwe.total : 0
    }

    for (const severity of Object.keys(stats.bySeverity)) {
      const sev = stats.bySeverity[severity]
      sev.accuracy =
        sev.total > 0 ? (sev.total - sev.falsePositives) / sev.total : 0
    }

    // LLM accuracy
    const llm = stats.llmComparison.withLLM
    llm.accuracy =
      llm.total > 0 ? (llm.total - llm.falsePositives) / llm.total : 0

    const noLlm = stats.llmComparison.withoutLLM
    noLlm.accuracy =
      noLlm.total > 0 ? (noLlm.total - noLlm.falsePositives) / noLlm.total : 0

    // Overall metrics
    const confirmed = stats.byType.true_positive + stats.byType.false_positive
    stats.overallAccuracy =
      confirmed > 0 ? stats.byType.true_positive / confirmed : 0
    stats.falsePositiveRate =
      confirmed > 0 ? stats.byType.false_positive / confirmed : 0

    return stats
  }

  /**
   * Generates threshold adjustment recommendations based on feedback
   *
   * @returns Array of recommendations
   */
  async generateRecommendations(): Promise<ThresholdRecommendation[]> {
    const stats = await this.analyzePatterns()
    const recommendations: ThresholdRecommendation[] = []

    // Analyze each CWE for potential adjustments
    for (const [cweId, cweStats] of Object.entries(stats.byCWE)) {
      // Need at least 10 samples for meaningful recommendation
      if (cweStats.total < 10) continue

      // High false positive rate indicates threshold should be higher
      if (cweStats.falsePositives / cweStats.total > 0.3) {
        const currentThreshold = 30 // Default
        const fpRate = cweStats.falsePositives / cweStats.total

        // Recommend higher threshold based on FP rate
        const recommendedThreshold = Math.min(
          70,
          currentThreshold + Math.round(fpRate * 50)
        )

        recommendations.push({
          cweId,
          currentThreshold,
          recommendedThreshold,
          reasoning: `High false positive rate (${(fpRate * 100).toFixed(1)}%) detected for ${cweId}. Increasing threshold would reduce noise.`,
          confidence: Math.min(0.9, cweStats.total / 50),
          expectedImpact: {
            falsePositiveReduction: Math.round(fpRate * 0.6 * 100),
            potentialFalseNegatives: Math.round(fpRate * 0.1 * 100),
          },
        })
      }

      // Low false positive rate but many findings - threshold could be lower
      if (
        cweStats.falsePositives / cweStats.total < 0.1 &&
        cweStats.total > 20
      ) {
        const currentThreshold = 30
        const accuracy = cweStats.accuracy

        recommendations.push({
          cweId,
          currentThreshold,
          recommendedThreshold: Math.max(20, currentThreshold - 10),
          reasoning: `High accuracy (${(accuracy * 100).toFixed(1)}%) for ${cweId}. Lower threshold could catch more true positives.`,
          confidence: Math.min(0.8, cweStats.total / 100),
          expectedImpact: {
            falsePositiveReduction: 0,
            potentialFalseNegatives: -10, // Negative means improvement
          },
        })
      }
    }

    return recommendations.sort((a, b) => b.confidence - a.confidence)
  }

  /**
   * Cleans up old feedback records based on retention policy
   *
   * @returns Number of records deleted
   */
  async cleanup(): Promise<number> {
    return this.store.cleanup(this.retentionDays)
  }

  /**
   * Gets all feedback for a specific CWE
   */
  async getFeedbackByCWE(cweId: string): Promise<FeedbackRecord[]> {
    return this.store.getByCWE(cweId)
  }

  /**
   * Exports feedback data for external analysis
   */
  async exportData(format: 'json' | 'csv' = 'json'): Promise<string> {
    const records = await this.store.getAll()

    if (format === 'json') {
      return JSON.stringify(records, null, 2)
    }

    // CSV format
    const headers = [
      'id',
      'timestamp',
      'feedbackType',
      'cweId',
      'severity',
      'line',
      'mlConfidence',
      'llmEnhanced',
      'language',
      'framework',
      'notes',
    ]

    const rows = records.map(r =>
      [
        r.id,
        r.timestamp.toISOString(),
        r.feedbackType,
        r.issue.cweId || '',
        r.issue.severity,
        r.issue.line,
        r.issue.mlConfidence || '',
        r.llmEnhanced,
        r.codeContext.language,
        r.codeContext.framework || '',
        r.notes || '',
      ].join(',')
    )

    return [headers.join(','), ...rows].join('\n')
  }

  /**
   * Generates unique feedback ID
   */
  private generateId(): string {
    return `fb_${Date.now()}_${Math.random().toString(36).substring(2, 9)}`
  }
}
