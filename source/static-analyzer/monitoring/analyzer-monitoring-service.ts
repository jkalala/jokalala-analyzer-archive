/**
 * Static Analyzer Monitoring Service
 *
 * Collects and tracks metrics for the Static Analyzer to enable:
 * - Performance monitoring
 * - False positive rate tracking
 * - LLM API usage and costs
 * - CVE RAG cache hit rate
 * - Error rate monitoring
 * - Health status tracking
 */

export interface AnalyzerMetrics {
  timestamp: Date
  throughput: number // files/second
  stage1Latency: number // ms
  stage2Latency: number // ms
  totalLatency: number // ms
  memoryUsage: number // MB
  falsePositiveRate: number // percentage
  llmApiCalls: number
  llmCosts: number // USD
  cveRagCacheHitRate: number // percentage
  errorRate: number // percentage
  activeAnalyses: number
}

export interface HealthStatus {
  overall: 'healthy' | 'degraded' | 'unhealthy'
  stage1: { status: 'up' | 'down'; latency: number }
  llmProvider: { status: 'up' | 'down'; provider: string; latency: number }
  chromadb: { status: 'up' | 'down'; latency: number }
  lastCheck: Date
}

export interface AlertThresholds {
  maxStage1Latency: number // ms
  maxStage2Latency: number // ms
  maxErrorRate: number // percentage
  maxFalsePositiveRate: number // percentage
  maxMemoryUsage: number // MB
}

export interface Alert {
  id: string
  severity: 'info' | 'warning' | 'critical'
  message: string
  timestamp: Date
  metric: string
  value: number
  threshold: number
}

export class AnalyzerMonitoringService {
  private metrics: AnalyzerMetrics[] = []
  private alerts: Alert[] = []
  private healthStatus: HealthStatus | null = null
  private thresholds: AlertThresholds

  constructor(thresholds?: Partial<AlertThresholds>) {
    this.thresholds = {
      maxStage1Latency: 5000, // 5s
      maxStage2Latency: 30000, // 30s
      maxErrorRate: 5, // 5%
      maxFalsePositiveRate: 20, // 20%
      maxMemoryUsage: 1024, // 1GB
      ...thresholds,
    }
  }

  /**
   * Record analysis metrics
   */
  recordMetrics(metrics: AnalyzerMetrics): void {
    this.metrics.push(metrics)

    // Keep only last 1000 metrics
    if (this.metrics.length > 1000) {
      this.metrics = this.metrics.slice(-1000)
    }

    // Check thresholds and generate alerts
    this.checkThresholds(metrics)
  }

  /**
   * Get current metrics
   */
  getCurrentMetrics(): AnalyzerMetrics | null {
    return this.metrics[this.metrics.length - 1] || null
  }

  /**
   * Get metrics history
   */
  getMetricsHistory(limit = 100): AnalyzerMetrics[] {
    return this.metrics.slice(-limit)
  }

  /**
   * Get average metrics over time window
   */
  getAverageMetrics(windowMs = 3600000): AnalyzerMetrics {
    const now = Date.now()
    const recentMetrics = this.metrics.filter(
      m => now - m.timestamp.getTime() < windowMs
    )

    if (recentMetrics.length === 0) {
      return this.getDefaultMetrics()
    }

    const sum = recentMetrics.reduce(
      (acc, m) => ({
        throughput: acc.throughput + m.throughput,
        stage1Latency: acc.stage1Latency + m.stage1Latency,
        stage2Latency: acc.stage2Latency + m.stage2Latency,
        totalLatency: acc.totalLatency + m.totalLatency,
        memoryUsage: acc.memoryUsage + m.memoryUsage,
        falsePositiveRate: acc.falsePositiveRate + m.falsePositiveRate,
        llmApiCalls: acc.llmApiCalls + m.llmApiCalls,
        llmCosts: acc.llmCosts + m.llmCosts,
        cveRagCacheHitRate: acc.cveRagCacheHitRate + m.cveRagCacheHitRate,
        errorRate: acc.errorRate + m.errorRate,
        activeAnalyses: acc.activeAnalyses + m.activeAnalyses,
      }),
      {
        throughput: 0,
        stage1Latency: 0,
        stage2Latency: 0,
        totalLatency: 0,
        memoryUsage: 0,
        falsePositiveRate: 0,
        llmApiCalls: 0,
        llmCosts: 0,
        cveRagCacheHitRate: 0,
        errorRate: 0,
        activeAnalyses: 0,
      }
    )

    const count = recentMetrics.length

    return {
      timestamp: new Date(),
      throughput: sum.throughput / count,
      stage1Latency: sum.stage1Latency / count,
      stage2Latency: sum.stage2Latency / count,
      totalLatency: sum.totalLatency / count,
      memoryUsage: sum.memoryUsage / count,
      falsePositiveRate: sum.falsePositiveRate / count,
      llmApiCalls: sum.llmApiCalls,
      llmCosts: sum.llmCosts,
      cveRagCacheHitRate: sum.cveRagCacheHitRate / count,
      errorRate: sum.errorRate / count,
      activeAnalyses: sum.activeAnalyses / count,
    }
  }

  /**
   * Update health status
   */
  updateHealthStatus(status: HealthStatus): void {
    this.healthStatus = status
  }

  /**
   * Get current health status
   */
  getHealthStatus(): HealthStatus | null {
    return this.healthStatus
  }

  /**
   * Get active alerts
   */
  getAlerts(severity?: Alert['severity']): Alert[] {
    if (severity) {
      return this.alerts.filter(a => a.severity === severity)
    }
    return this.alerts
  }

  /**
   * Clear alerts
   */
  clearAlerts(): void {
    this.alerts = []
  }

  /**
   * Check thresholds and generate alerts
   */
  private checkThresholds(metrics: AnalyzerMetrics): void {
    // Check Stage 1 latency
    if (metrics.stage1Latency > this.thresholds.maxStage1Latency) {
      this.addAlert({
        severity: 'warning',
        message: `Stage 1 latency exceeded threshold: ${metrics.stage1Latency}ms > ${this.thresholds.maxStage1Latency}ms`,
        metric: 'stage1Latency',
        value: metrics.stage1Latency,
        threshold: this.thresholds.maxStage1Latency,
      })
    }

    // Check Stage 2 latency
    if (metrics.stage2Latency > this.thresholds.maxStage2Latency) {
      this.addAlert({
        severity: 'warning',
        message: `Stage 2 latency exceeded threshold: ${metrics.stage2Latency}ms > ${this.thresholds.maxStage2Latency}ms`,
        metric: 'stage2Latency',
        value: metrics.stage2Latency,
        threshold: this.thresholds.maxStage2Latency,
      })
    }

    // Check error rate
    if (metrics.errorRate > this.thresholds.maxErrorRate) {
      this.addAlert({
        severity: 'critical',
        message: `Error rate exceeded threshold: ${metrics.errorRate}% > ${this.thresholds.maxErrorRate}%`,
        metric: 'errorRate',
        value: metrics.errorRate,
        threshold: this.thresholds.maxErrorRate,
      })
    }

    // Check false positive rate
    if (metrics.falsePositiveRate > this.thresholds.maxFalsePositiveRate) {
      this.addAlert({
        severity: 'warning',
        message: `False positive rate exceeded threshold: ${metrics.falsePositiveRate}% > ${this.thresholds.maxFalsePositiveRate}%`,
        metric: 'falsePositiveRate',
        value: metrics.falsePositiveRate,
        threshold: this.thresholds.maxFalsePositiveRate,
      })
    }

    // Check memory usage
    if (metrics.memoryUsage > this.thresholds.maxMemoryUsage) {
      this.addAlert({
        severity: 'critical',
        message: `Memory usage exceeded threshold: ${metrics.memoryUsage}MB > ${this.thresholds.maxMemoryUsage}MB`,
        metric: 'memoryUsage',
        value: metrics.memoryUsage,
        threshold: this.thresholds.maxMemoryUsage,
      })
    }
  }

  /**
   * Add alert
   */
  private addAlert(alert: Omit<Alert, 'id' | 'timestamp'>): void {
    this.alerts.push({
      id: `alert-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      timestamp: new Date(),
      ...alert,
    })

    // Keep only last 100 alerts
    if (this.alerts.length > 100) {
      this.alerts = this.alerts.slice(-100)
    }
  }

  /**
   * Get default metrics
   */
  private getDefaultMetrics(): AnalyzerMetrics {
    return {
      timestamp: new Date(),
      throughput: 0,
      stage1Latency: 0,
      stage2Latency: 0,
      totalLatency: 0,
      memoryUsage: 0,
      falsePositiveRate: 0,
      llmApiCalls: 0,
      llmCosts: 0,
      cveRagCacheHitRate: 0,
      errorRate: 0,
      activeAnalyses: 0,
    }
  }

  /**
   * Export metrics as JSON
   */
  exportMetrics(): string {
    return JSON.stringify(
      {
        current: this.getCurrentMetrics(),
        average: this.getAverageMetrics(),
        health: this.getHealthStatus(),
        alerts: this.getAlerts(),
      },
      null,
      2
    )
  }
}

// Singleton instance
let monitoringService: AnalyzerMonitoringService | null = null

export function getMonitoringService(): AnalyzerMonitoringService {
  if (!monitoringService) {
    monitoringService = new AnalyzerMonitoringService()
  }
  return monitoringService
}
