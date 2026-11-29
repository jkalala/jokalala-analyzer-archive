/**
 * Fast LLM Pre-Filter for CI/CD Optimization
 *
 * Uses a lightweight local LLM (7-13B) to quickly determine if code is safe,
 * allowing the analyzer to skip full analysis for 98% of clean diffs.
 *
 * Target Performance:
 * - Latency: <200ms per diff
 * - Skip Rate: 98% of clean code
 * - False Negative Rate: <2%
 *
 * Implements Requirements:
 * - 15.1: Fast LLM pre-filter mode
 * - 15.2: Skip full analysis for safe code
 * - 15.3: CI/CD integration
 * - 15.4: Sub-200ms latency optimization
 */

import { ILLMProvider, PreFilterConfig, PreFilterResult } from './types'

/**
 * Pre-Filter Statistics
 */
interface PreFilterStats {
  diffsAnalyzed: number
  diffsSkipped: number
  totalLatency: number
  averageLatency: number
  skipRate: number
}

/**
 * Fast LLM Pre-Filter
 *
 * Quickly assesses code diffs to determine if full security analysis is needed.
 * Optimized for CI/CD workflows where most commits are clean.
 */
export class FastLLMPreFilter {
  private config: PreFilterConfig
  private provider: ILLMProvider
  private stats: PreFilterStats

  constructor(config: PreFilterConfig, provider: ILLMProvider) {
    this.config = config
    this.provider = provider

    this.stats = {
      diffsAnalyzed: 0,
      diffsSkipped: 0,
      totalLatency: 0,
      averageLatency: 0,
      skipRate: 0,
    }
  }

  /**
   * Quickly filters a code diff to determine if full analysis is needed
   *
   * Returns within 200ms with high confidence assessment.
   *
   * @param diff - Code diff or snippet to analyze
   * @param language - Programming language
   * @returns Pre-filter decision
   */
  async filter(diff: string, language: string): Promise<PreFilterResult> {
    const startTime = Date.now()

    try {
      // Check if diff is too large for fast pre-filter
      const lineCount = diff.split('\n').length
      if (lineCount > 500) {
        return {
          shouldAnalyze: true,
          isSafe: false,
          reason: 'Diff too large for pre-filter (>500 lines), running full analysis',
          latencyMs: Date.now() - startTime,
        }
      }

      // Build optimized prompt for fast assessment
      const prompt = this.buildPreFilterPrompt(diff, language)

      // Call LLM with tight timeout for speed
      const response = await this.provider.complete(prompt, {
        temperature: 0.0, // Deterministic for speed
        maxTokens: 50, // Very short response
        timeout: this.config.maxLatencyMs || 200,
        systemPrompt:
          'You are a fast security pre-filter. Respond with ONLY "SAFE" or "SUSPICIOUS" followed by a brief reason.',
      })

      const latencyMs = Date.now() - startTime

      // Parse response
      const parsed = this.parsePreFilterResponse(response)

      // Update statistics
      this.updateStats(latencyMs, parsed.isSafe)

      return {
        shouldAnalyze: !parsed.isSafe,
        isSafe: parsed.isSafe,
        reason: parsed.reason,
        latencyMs,
        confidence: parsed.confidence,
      }
    } catch (error) {
      const latencyMs = Date.now() - startTime

      // On timeout or error, run full analysis to be safe
      return {
        shouldAnalyze: true,
        isSafe: false,
        reason: `Pre-filter error: ${error instanceof Error ? error.message : 'Unknown error'}`,
        latencyMs,
      }
    }
  }

  /**
   * Builds optimized prompt for fast pre-filter assessment
   *
   * Focuses on obvious security patterns only, not comprehensive analysis.
   */
  private buildPreFilterPrompt(diff: string, language: string): string {
    // Truncate diff if needed (keep first and last 100 lines)
    let truncatedDiff = diff
    const lines = diff.split('\n')
    if (lines.length > 200) {
      const firstHalf = lines.slice(0, 100).join('\n')
      const secondHalf = lines.slice(-100).join('\n')
      truncatedDiff = `${firstHalf}\n\n... (${lines.length - 200} lines omitted) ...\n\n${secondHalf}`
    }

    return `Quickly assess if this ${language} code diff contains OBVIOUS security vulnerabilities.

CODE DIFF:
\`\`\`${language}
${truncatedDiff}
\`\`\`

INSTRUCTIONS:
- Look ONLY for obvious security issues:
  * SQL injection (unsanitized database queries)
  * Command injection (shell command execution with user input)
  * XSS (HTML rendering with unsanitized data)
  * Hardcoded secrets (API keys, passwords)
  * Path traversal (file operations with user input)

- IGNORE:
  * Code style issues
  * Performance concerns
  * Potential bugs (non-security)
  * Minor security improvements
  * Logging or debugging code

RESPOND WITH ONE LINE ONLY:
- "SAFE: <brief reason>" if no obvious security issues
- "SUSPICIOUS: <brief reason>" if obvious security issue found

Examples:
- "SAFE: No database queries or user input handling"
- "SAFE: Only configuration changes"
- "SUSPICIOUS: SQL query with string concatenation"
- "SUSPICIOUS: eval() with user input"

RESPONSE (one line only):`
  }

  /**
   * Parses pre-filter LLM response
   */
  private parsePreFilterResponse(response: string): {
    isSafe: boolean
    reason: string
    confidence: number
  } {
    const cleaned = response.trim().toUpperCase()

    // Check for SAFE
    if (cleaned.startsWith('SAFE')) {
      const reason = response.replace(/^safe:\s*/i, '').trim()
      return {
        isSafe: true,
        reason: reason || 'No obvious security issues detected',
        confidence: 0.9,
      }
    }

    // Check for SUSPICIOUS
    if (cleaned.startsWith('SUSPICIOUS')) {
      const reason = response.replace(/^suspicious:\s*/i, '').trim()
      return {
        isSafe: false,
        reason: reason || 'Potential security issue detected',
        confidence: 0.8,
      }
    }

    // Ambiguous response - run full analysis to be safe
    return {
      isSafe: false,
      reason: 'Ambiguous pre-filter response, running full analysis',
      confidence: 0.5,
    }
  }

  /**
   * Updates pre-filter statistics
   */
  private updateStats(latencyMs: number, wasSafe: boolean): void {
    this.stats.diffsAnalyzed++
    if (wasSafe) {
      this.stats.diffsSkipped++
    }
    this.stats.totalLatency += latencyMs
    this.stats.averageLatency = this.stats.totalLatency / this.stats.diffsAnalyzed
    this.stats.skipRate = this.stats.diffsSkipped / this.stats.diffsAnalyzed
  }

  /**
   * Gets current pre-filter statistics
   */
  getStats(): PreFilterStats {
    return { ...this.stats }
  }

  /**
   * Resets pre-filter statistics
   */
  resetStats(): void {
    this.stats = {
      diffsAnalyzed: 0,
      diffsSkipped: 0,
      totalLatency: 0,
      averageLatency: 0,
      skipRate: 0,
    }
  }

  /**
   * Checks if pre-filter is performing within acceptable parameters
   */
  isPerformingWell(): {
    withinLatencyTarget: boolean
    withinSkipRateTarget: boolean
    overall: boolean
  } {
    return {
      withinLatencyTarget: this.stats.averageLatency < (this.config.maxLatencyMs || 200),
      withinSkipRateTarget: this.stats.skipRate >= 0.95, // Target: 95-98%
      overall:
        this.stats.averageLatency < (this.config.maxLatencyMs || 200) &&
        this.stats.skipRate >= 0.95,
    }
  }

  /**
   * Warms up the LLM model by running a test query
   *
   * Call this during analyzer initialization to ensure first real query is fast.
   */
  async warmup(): Promise<void> {
    const warmupCode = `
function add(a, b) {
  return a + b;
}
`

    try {
      await this.filter(warmupCode, 'javascript')
      console.log('Pre-filter warmed up successfully')
    } catch (error) {
      console.warn('Pre-filter warmup failed:', error)
    }
  }
}
