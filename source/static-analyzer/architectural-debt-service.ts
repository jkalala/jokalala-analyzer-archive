/**
 * Architectural Debt Tracking Service
 *
 * Enterprise-grade service for tracking and managing technical/architectural debt.
 * This addresses Phase 3 requirements from the industry comparison:
 * - Monitor technical debt over time
 * - Predict refactoring effort
 * - Generate trend reports
 */

import { EnhancedSecurityIssue, Severity } from './types'
import { RefactoringSuggestion } from './refactoring-suggestions-service'

/**
 * Debt category classification
 */
export type DebtCategory =
  | 'security'
  | 'architecture'
  | 'code_quality'
  | 'documentation'
  | 'testing'
  | 'dependencies'
  | 'performance'

/**
 * Debt priority level
 */
export type DebtPriority = 'critical' | 'high' | 'medium' | 'low' | 'deferred'

/**
 * Individual debt item
 */
export interface DebtItem {
  id: string
  category: DebtCategory
  title: string
  description: string
  priority: DebtPriority
  severity: Severity
  estimatedEffort: {
    hours: number
    complexity: 'trivial' | 'simple' | 'moderate' | 'complex' | 'very_complex'
  }
  affectedFiles: string[]
  createdAt: Date
  lastSeenAt: Date
  occurrences: number
  tags: string[]
  relatedIssues?: string[]
  remediationGuidance: string
  businessImpact: {
    risk: number // 0-10
    maintenanceCost: number // 0-10
    velocityImpact: number // 0-10
  }
}

/**
 * Debt snapshot for historical tracking
 */
export interface DebtSnapshot {
  timestamp: Date
  totalDebtItems: number
  totalEffortHours: number
  byCategory: Record<DebtCategory, number>
  byPriority: Record<DebtPriority, number>
  bySeverity: Record<Severity, number>
  healthScore: number // 0-100
  topIssues: string[]
}

/**
 * Debt trend analysis
 */
export interface DebtTrend {
  period: string
  snapshots: DebtSnapshot[]
  deltaItems: number
  deltaEffort: number
  trend: 'improving' | 'stable' | 'degrading'
  projectedDebt?: {
    date: Date
    estimatedItems: number
    estimatedEffort: number
  }
}

/**
 * Debt metrics for reporting
 */
export interface DebtMetrics {
  totalItems: number
  totalEffortHours: number
  averageAge: number
  healthScore: number
  categoryBreakdown: Record<DebtCategory, {
    count: number
    effort: number
    percentage: number
  }>
  priorityBreakdown: Record<DebtPriority, number>
  topContributors: Array<{
    file: string
    debtItems: number
    effort: number
  }>
  riskScore: number
  velocityImpact: number
}

/**
 * Effort estimation factors
 */
interface EffortFactors {
  baseComplexity: number
  codebaseSize: number
  teamExperience: number
  testCoverage: number
  documentationQuality: number
}

/**
 * Architectural Debt Tracking Service
 */
export class ArchitecturalDebtService {
  private debtItems: Map<string, DebtItem> = new Map()
  private snapshots: DebtSnapshot[] = []

  /**
   * Effort estimation multipliers
   */
  private readonly effortMultipliers: Record<string, number> = {
    trivial: 0.5,
    simple: 1,
    moderate: 2,
    complex: 4,
    very_complex: 8,
  }

  /**
   * Category weights for health score calculation
   */
  private readonly categoryWeights: Record<DebtCategory, number> = {
    security: 1.5,
    architecture: 1.3,
    code_quality: 1.0,
    dependencies: 1.2,
    performance: 1.1,
    testing: 0.9,
    documentation: 0.7,
  }

  /**
   * Process security issues and convert to debt items
   */
  processSecurityIssues(issues: EnhancedSecurityIssue[]): DebtItem[] {
    const newDebtItems: DebtItem[] = []

    for (const issue of issues) {
      const debtItem = this.securityIssueToDebt(issue)
      this.trackDebtItem(debtItem)
      newDebtItems.push(debtItem)
    }

    return newDebtItems
  }

  /**
   * Process refactoring suggestions and convert to debt items
   */
  processRefactoringSuggestions(suggestions: RefactoringSuggestion[]): DebtItem[] {
    const newDebtItems: DebtItem[] = []

    for (const suggestion of suggestions) {
      const debtItem = this.refactoringSuggestionToDebt(suggestion)
      this.trackDebtItem(debtItem)
      newDebtItems.push(debtItem)
    }

    return newDebtItems
  }

  /**
   * Convert security issue to debt item
   */
  private securityIssueToDebt(issue: EnhancedSecurityIssue): DebtItem {
    const effort = this.estimateSecurityFixEffort(issue)

    return {
      id: `debt-sec-${issue.type}-${issue.line}-${Date.now()}`,
      category: 'security',
      title: `Security: ${issue.type.replace(/_/g, ' ')}`,
      description: issue.description,
      priority: this.severityToPriority(issue.severity),
      severity: issue.severity,
      estimatedEffort: effort,
      affectedFiles: issue.location?.file ? [issue.location.file] : [],
      createdAt: new Date(),
      lastSeenAt: new Date(),
      occurrences: 1,
      tags: [issue.cweId || '', issue.type, issue.framework || ''].filter(Boolean),
      relatedIssues: issue.relatedTypes,
      remediationGuidance: issue.recommendation,
      businessImpact: {
        risk: this.calculateSecurityRisk(issue),
        maintenanceCost: effort.hours / 10,
        velocityImpact: effort.hours > 8 ? 5 : 2,
      },
    }
  }

  /**
   * Convert refactoring suggestion to debt item
   */
  private refactoringSuggestionToDebt(suggestion: RefactoringSuggestion): DebtItem {
    const effort = this.estimateRefactoringEffort(suggestion)

    return {
      id: suggestion.id,
      category: this.refactoringTypeToCategory(suggestion.type),
      title: suggestion.title,
      description: suggestion.description,
      priority: this.priorityScoreToPriority(suggestion.priority),
      severity: suggestion.priority >= 8 ? 'high' : suggestion.priority >= 5 ? 'medium' : 'low',
      estimatedEffort: effort,
      affectedFiles: suggestion.steps.flatMap(s => s.affectedFiles || []),
      createdAt: new Date(),
      lastSeenAt: new Date(),
      occurrences: 1,
      tags: suggestion.solidViolations || [],
      remediationGuidance: suggestion.steps.map(s => `${s.order}. ${s.action}`).join('\n'),
      businessImpact: {
        risk: suggestion.impact.security,
        maintenanceCost: (10 - suggestion.impact.maintainability),
        velocityImpact: (10 - suggestion.impact.testability),
      },
    }
  }

  /**
   * Estimate security fix effort
   */
  private estimateSecurityFixEffort(issue: EnhancedSecurityIssue): {
    hours: number
    complexity: 'trivial' | 'simple' | 'moderate' | 'complex' | 'very_complex'
  } {
    // Base effort by severity
    const baseHours: Record<Severity, number> = {
      critical: 8,
      high: 4,
      medium: 2,
      low: 1,
    }

    let hours = baseHours[issue.severity]

    // Adjust for vulnerability type complexity
    const complexTypes = [
      'authentication', 'authorization', 'cryptographic',
      'race_condition', 'deserialization',
    ]

    if (complexTypes.some(t => issue.type.includes(t))) {
      hours *= 1.5
    }

    // Adjust for data flow complexity
    if (issue.dataFlow && issue.dataFlow.path && issue.dataFlow.path.length > 5) {
      hours *= 1.3
    }

    // Determine complexity label
    let complexity: 'trivial' | 'simple' | 'moderate' | 'complex' | 'very_complex'
    if (hours <= 1) complexity = 'trivial'
    else if (hours <= 2) complexity = 'simple'
    else if (hours <= 4) complexity = 'moderate'
    else if (hours <= 8) complexity = 'complex'
    else complexity = 'very_complex'

    return { hours: Math.round(hours * 10) / 10, complexity }
  }

  /**
   * Estimate refactoring effort
   */
  private estimateRefactoringEffort(suggestion: RefactoringSuggestion): {
    hours: number
    complexity: 'trivial' | 'simple' | 'moderate' | 'complex' | 'very_complex'
  } {
    const baseHours: Record<'low' | 'medium' | 'high', number> = {
      low: 2,
      medium: 8,
      high: 24,
    }

    let hours = baseHours[suggestion.estimatedEffort]

    // Adjust by number of steps
    hours += suggestion.steps.length * 0.5

    // Adjust by impact score (higher impact often means more complex)
    const avgImpact = (
      suggestion.impact.maintainability +
      suggestion.impact.readability +
      suggestion.impact.testability
    ) / 3

    if (avgImpact > 7) hours *= 1.2

    // Determine complexity
    let complexity: 'trivial' | 'simple' | 'moderate' | 'complex' | 'very_complex'
    if (hours <= 2) complexity = 'trivial'
    else if (hours <= 4) complexity = 'simple'
    else if (hours <= 8) complexity = 'moderate'
    else if (hours <= 16) complexity = 'complex'
    else complexity = 'very_complex'

    return { hours: Math.round(hours * 10) / 10, complexity }
  }

  /**
   * Calculate security risk score
   */
  private calculateSecurityRisk(issue: EnhancedSecurityIssue): number {
    const severityScores: Record<Severity, number> = {
      critical: 10,
      high: 8,
      medium: 5,
      low: 2,
    }

    let risk = severityScores[issue.severity]

    // Increase risk for exploitable issues
    const pattern = issue.pattern || ''
    if (/public|api|external/i.test(pattern)) risk *= 1.2
    if (/admin|privileged/i.test(pattern)) risk *= 1.3
    if (issue.dataFlow) risk *= 1.1

    // Decrease for mitigated issues
    if (issue.sanitizers && issue.sanitizers.length > 0) risk *= 0.7

    return Math.min(Math.round(risk), 10)
  }

  /**
   * Track a debt item
   */
  private trackDebtItem(item: DebtItem): void {
    const existingKey = this.findSimilarDebt(item)

    if (existingKey) {
      const existing = this.debtItems.get(existingKey)!
      existing.occurrences++
      existing.lastSeenAt = new Date()
      // Merge affected files
      existing.affectedFiles = [...new Set([...existing.affectedFiles, ...item.affectedFiles])]
    } else {
      this.debtItems.set(item.id, item)
    }
  }

  /**
   * Find similar existing debt item
   */
  private findSimilarDebt(newItem: DebtItem): string | null {
    for (const [key, existing] of this.debtItems) {
      if (
        existing.category === newItem.category &&
        existing.title === newItem.title &&
        this.hasOverlappingFiles(existing.affectedFiles, newItem.affectedFiles)
      ) {
        return key
      }
    }
    return null
  }

  /**
   * Check if file lists overlap
   */
  private hasOverlappingFiles(files1: string[], files2: string[]): boolean {
    return files1.some(f1 => files2.includes(f1))
  }

  /**
   * Map severity to priority
   */
  private severityToPriority(severity: Severity): DebtPriority {
    const mapping: Record<Severity, DebtPriority> = {
      critical: 'critical',
      high: 'high',
      medium: 'medium',
      low: 'low',
    }
    return mapping[severity]
  }

  /**
   * Map priority score to priority level
   */
  private priorityScoreToPriority(score: number): DebtPriority {
    if (score >= 9) return 'critical'
    if (score >= 7) return 'high'
    if (score >= 5) return 'medium'
    if (score >= 3) return 'low'
    return 'deferred'
  }

  /**
   * Map refactoring type to debt category
   */
  private refactoringTypeToCategory(type: string): DebtCategory {
    if (type.includes('security')) return 'security'
    if (['extract_class', 'single_responsibility', 'modularize'].includes(type)) {
      return 'architecture'
    }
    if (['dependency_injection', 'factory_pattern', 'strategy_pattern'].includes(type)) {
      return 'architecture'
    }
    return 'code_quality'
  }

  /**
   * Take a snapshot of current debt state
   */
  takeSnapshot(): DebtSnapshot {
    const items = Array.from(this.debtItems.values())

    const byCategory: Record<DebtCategory, number> = {
      security: 0,
      architecture: 0,
      code_quality: 0,
      documentation: 0,
      testing: 0,
      dependencies: 0,
      performance: 0,
    }

    const byPriority: Record<DebtPriority, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      deferred: 0,
    }

    const bySeverity: Record<Severity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    }

    let totalEffort = 0

    for (const item of items) {
      byCategory[item.category]++
      byPriority[item.priority]++
      bySeverity[item.severity]++
      totalEffort += item.estimatedEffort.hours
    }

    const snapshot: DebtSnapshot = {
      timestamp: new Date(),
      totalDebtItems: items.length,
      totalEffortHours: Math.round(totalEffort * 10) / 10,
      byCategory,
      byPriority,
      bySeverity,
      healthScore: this.calculateHealthScore(items),
      topIssues: items
        .sort((a, b) => this.priorityToScore(b.priority) - this.priorityToScore(a.priority))
        .slice(0, 5)
        .map(i => i.title),
    }

    this.snapshots.push(snapshot)
    return snapshot
  }

  /**
   * Calculate overall health score
   */
  private calculateHealthScore(items: DebtItem[]): number {
    if (items.length === 0) return 100

    let weightedDebt = 0

    for (const item of items) {
      const priorityScore = this.priorityToScore(item.priority)
      const categoryWeight = this.categoryWeights[item.category]
      const effortFactor = Math.log(item.estimatedEffort.hours + 1)

      weightedDebt += priorityScore * categoryWeight * effortFactor
    }

    // Normalize to 0-100 scale (inversed - higher is better)
    const maxExpectedDebt = 500 // Calibration factor
    const normalizedDebt = Math.min(weightedDebt / maxExpectedDebt, 1)

    return Math.round((1 - normalizedDebt) * 100)
  }

  /**
   * Convert priority to numeric score
   */
  private priorityToScore(priority: DebtPriority): number {
    const scores: Record<DebtPriority, number> = {
      critical: 10,
      high: 7,
      medium: 4,
      low: 2,
      deferred: 1,
    }
    return scores[priority]
  }

  /**
   * Get debt metrics
   */
  getMetrics(): DebtMetrics {
    const items = Array.from(this.debtItems.values())

    if (items.length === 0) {
      return {
        totalItems: 0,
        totalEffortHours: 0,
        averageAge: 0,
        healthScore: 100,
        categoryBreakdown: {} as Record<DebtCategory, { count: number; effort: number; percentage: number }>,
        priorityBreakdown: {} as Record<DebtPriority, number>,
        topContributors: [],
        riskScore: 0,
        velocityImpact: 0,
      }
    }

    // Calculate category breakdown
    const categoryBreakdown: Record<DebtCategory, { count: number; effort: number; percentage: number }> = {} as any
    const categories: DebtCategory[] = ['security', 'architecture', 'code_quality', 'documentation', 'testing', 'dependencies', 'performance']

    for (const cat of categories) {
      const catItems = items.filter(i => i.category === cat)
      categoryBreakdown[cat] = {
        count: catItems.length,
        effort: catItems.reduce((sum, i) => sum + i.estimatedEffort.hours, 0),
        percentage: (catItems.length / items.length) * 100,
      }
    }

    // Calculate priority breakdown
    const priorityBreakdown: Record<DebtPriority, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      deferred: 0,
    }

    for (const item of items) {
      priorityBreakdown[item.priority]++
    }

    // Calculate top contributors by file
    const fileDebt = new Map<string, { count: number; effort: number }>()

    for (const item of items) {
      for (const file of item.affectedFiles) {
        if (!fileDebt.has(file)) {
          fileDebt.set(file, { count: 0, effort: 0 })
        }
        const fd = fileDebt.get(file)!
        fd.count++
        fd.effort += item.estimatedEffort.hours
      }
    }

    const topContributors = Array.from(fileDebt.entries())
      .map(([file, data]) => ({
        file,
        debtItems: data.count,
        effort: Math.round(data.effort * 10) / 10,
      }))
      .sort((a, b) => b.effort - a.effort)
      .slice(0, 10)

    // Calculate average age
    const now = new Date()
    const totalAge = items.reduce((sum, i) =>
      sum + (now.getTime() - i.createdAt.getTime()) / (1000 * 60 * 60 * 24), 0
    )

    // Calculate risk and velocity scores
    const riskScore = Math.round(
      items.reduce((sum, i) => sum + i.businessImpact.risk, 0) / items.length * 10
    ) / 10

    const velocityImpact = Math.round(
      items.reduce((sum, i) => sum + i.businessImpact.velocityImpact, 0) / items.length * 10
    ) / 10

    return {
      totalItems: items.length,
      totalEffortHours: Math.round(items.reduce((sum, i) => sum + i.estimatedEffort.hours, 0) * 10) / 10,
      averageAge: Math.round(totalAge / items.length * 10) / 10,
      healthScore: this.calculateHealthScore(items),
      categoryBreakdown,
      priorityBreakdown,
      topContributors,
      riskScore,
      velocityImpact,
    }
  }

  /**
   * Analyze debt trends
   */
  analyzeTrend(periodDays: number = 30): DebtTrend {
    const cutoff = new Date(Date.now() - periodDays * 24 * 60 * 60 * 1000)
    const relevantSnapshots = this.snapshots.filter(s => s.timestamp >= cutoff)

    if (relevantSnapshots.length < 2) {
      return {
        period: `${periodDays} days`,
        snapshots: relevantSnapshots,
        deltaItems: 0,
        deltaEffort: 0,
        trend: 'stable',
      }
    }

    const first = relevantSnapshots[0]
    const last = relevantSnapshots[relevantSnapshots.length - 1]

    const deltaItems = last.totalDebtItems - first.totalDebtItems
    const deltaEffort = last.totalEffortHours - first.totalEffortHours

    let trend: 'improving' | 'stable' | 'degrading'
    if (deltaItems < -2 || deltaEffort < -10) {
      trend = 'improving'
    } else if (deltaItems > 2 || deltaEffort > 10) {
      trend = 'degrading'
    } else {
      trend = 'stable'
    }

    // Project future debt based on current trend
    const dailyChange = deltaItems / periodDays
    const projectedDate = new Date(Date.now() + 90 * 24 * 60 * 60 * 1000)
    const projectedItems = Math.max(0, last.totalDebtItems + dailyChange * 90)

    return {
      period: `${periodDays} days`,
      snapshots: relevantSnapshots,
      deltaItems,
      deltaEffort: Math.round(deltaEffort * 10) / 10,
      trend,
      projectedDebt: {
        date: projectedDate,
        estimatedItems: Math.round(projectedItems),
        estimatedEffort: Math.round((last.totalEffortHours + (deltaEffort / periodDays) * 90) * 10) / 10,
      },
    }
  }

  /**
   * Generate debt report
   */
  generateReport(): string {
    const metrics = this.getMetrics()
    const trend = this.analyzeTrend()
    const items = Array.from(this.debtItems.values())

    let report = '# Technical Debt Report\n\n'
    report += `Generated: ${new Date().toISOString()}\n\n`

    // Executive Summary
    report += '## Executive Summary\n\n'
    report += `| Metric | Value |\n`
    report += `|--------|-------|\n`
    report += `| Total Debt Items | ${metrics.totalItems} |\n`
    report += `| Total Effort (hours) | ${metrics.totalEffortHours} |\n`
    report += `| Health Score | ${metrics.healthScore}/100 |\n`
    report += `| Risk Score | ${metrics.riskScore}/10 |\n`
    report += `| Velocity Impact | ${metrics.velocityImpact}/10 |\n`
    report += `| Trend | ${trend.trend} |\n\n`

    // Category Breakdown
    report += '## Debt by Category\n\n'
    report += '| Category | Items | Effort (hrs) | % of Total |\n'
    report += '|----------|-------|--------------|------------|\n'

    for (const [cat, data] of Object.entries(metrics.categoryBreakdown)) {
      report += `| ${cat} | ${data.count} | ${data.effort.toFixed(1)} | ${data.percentage.toFixed(1)}% |\n`
    }
    report += '\n'

    // Priority Breakdown
    report += '## Debt by Priority\n\n'
    report += '| Priority | Count |\n'
    report += '|----------|-------|\n'

    for (const [priority, count] of Object.entries(metrics.priorityBreakdown)) {
      report += `| ${priority} | ${count} |\n`
    }
    report += '\n'

    // Top Contributors
    report += '## Top Contributors (Files with Most Debt)\n\n'
    report += '| File | Items | Effort (hrs) |\n'
    report += '|------|-------|-------------|\n'

    for (const contributor of metrics.topContributors.slice(0, 10)) {
      report += `| ${contributor.file} | ${contributor.debtItems} | ${contributor.effort} |\n`
    }
    report += '\n'

    // Critical Items
    const criticalItems = items.filter(i => i.priority === 'critical')
    if (criticalItems.length > 0) {
      report += '## Critical Debt Items (Immediate Action Required)\n\n'

      for (const item of criticalItems) {
        report += `### ${item.title}\n`
        report += `- **Category:** ${item.category}\n`
        report += `- **Effort:** ${item.estimatedEffort.hours} hours (${item.estimatedEffort.complexity})\n`
        report += `- **Risk Score:** ${item.businessImpact.risk}/10\n`
        report += `- **Description:** ${item.description}\n`
        report += `- **Remediation:** ${item.remediationGuidance}\n\n`
      }
    }

    // Trend Analysis
    report += '## Trend Analysis\n\n'
    report += `- **Period:** ${trend.period}\n`
    report += `- **Item Change:** ${trend.deltaItems > 0 ? '+' : ''}${trend.deltaItems}\n`
    report += `- **Effort Change:** ${trend.deltaEffort > 0 ? '+' : ''}${trend.deltaEffort} hours\n`
    report += `- **Trend:** ${trend.trend}\n`

    if (trend.projectedDebt) {
      report += `\n**90-Day Projection:**\n`
      report += `- Estimated Items: ${trend.projectedDebt.estimatedItems}\n`
      report += `- Estimated Effort: ${trend.projectedDebt.estimatedEffort} hours\n`
    }
    report += '\n'

    // Recommendations
    report += '## Recommendations\n\n'

    if (metrics.healthScore < 50) {
      report += '⚠️ **Warning:** Health score is below 50. Immediate attention required.\n\n'
    }

    if (metrics.categoryBreakdown.security?.count > 0) {
      report += `1. **Address Security Debt First:** ${metrics.categoryBreakdown.security.count} security-related debt items need attention.\n`
    }

    if (metrics.topContributors[0]?.debtItems > 5) {
      report += `2. **Focus on Hot Spots:** File "${metrics.topContributors[0].file}" has the most debt - consider dedicated refactoring.\n`
    }

    if (trend.trend === 'degrading') {
      report += '3. **Reverse Degrading Trend:** Debt is accumulating. Allocate dedicated time for debt reduction.\n'
    }

    return report
  }

  /**
   * Get all debt items
   */
  getAllDebtItems(): DebtItem[] {
    return Array.from(this.debtItems.values())
  }

  /**
   * Get debt items by category
   */
  getDebtByCategory(category: DebtCategory): DebtItem[] {
    return Array.from(this.debtItems.values()).filter(i => i.category === category)
  }

  /**
   * Get debt items by priority
   */
  getDebtByPriority(priority: DebtPriority): DebtItem[] {
    return Array.from(this.debtItems.values()).filter(i => i.priority === priority)
  }

  /**
   * Mark debt item as resolved
   */
  resolveDebtItem(id: string): boolean {
    return this.debtItems.delete(id)
  }

  /**
   * Clear all debt tracking data
   */
  reset(): void {
    this.debtItems.clear()
    this.snapshots = []
  }
}

/**
 * Singleton instance
 */
let architecturalDebtService: ArchitecturalDebtService | null = null

/**
 * Get or create the architectural debt service
 */
export function getArchitecturalDebtService(): ArchitecturalDebtService {
  if (!architecturalDebtService) {
    architecturalDebtService = new ArchitecturalDebtService()
  }
  return architecturalDebtService
}
