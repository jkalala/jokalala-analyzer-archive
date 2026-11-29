/**
 * Sanitizer Recognizer
 *
 * Identifies sanitization functions in code and evaluates their effectiveness
 * for preventing specific vulnerability types in different contexts.
 *
 * Requirements:
 * - 7.1: Recognize HTML sanitization (htmlspecialchars, escapeHtml)
 * - 7.2: Recognize SQL injection prevention (parameterized queries)
 * - 7.3: Recognize command injection prevention (escapeshellarg, shlex.quote)
 * - 7.4: Support configurable sanitizer recognition
 * - 7.5: Handle incomplete or bypassable sanitization
 * - 3.4: Recognize sanitization in taint flow paths
 */

import {
  EnhancedSecurityIssue,
  ExecutionContext,
  SanitizerEffectiveness,
  SanitizerInfo,
  Severity,
  TaintFlow,
} from '../types'

/**
 * Sanitizer pattern for detection
 */
interface SanitizerPattern {
  pattern: RegExp
  info: SanitizerInfo
}

/**
 * Sanitization check result
 */
interface SanitizationCheckResult {
  isSanitized: boolean
  sanitizer?: string
  effectiveness?: SanitizerEffectiveness
  location?: { line: number; column: number }
  confidence: number
}

/**
 * SanitizerRecognizer class
 *
 * Detects sanitization functions in code and filters false positives
 * based on proper sanitization.
 */
export class SanitizerRecognizer {
  private sanitizers: Map<string, SanitizerInfo>
  private patterns: Map<string, SanitizerPattern[]>

  constructor(customSanitizers: SanitizerInfo[] = []) {
    this.sanitizers = new Map()
    this.patterns = new Map()

    // Load default sanitizers
    this.loadDefaultSanitizers()

    // Add custom sanitizers
    customSanitizers.forEach(sanitizer => this.addSanitizer(sanitizer))
  }

  /**
   * Load default sanitizer database with effectiveness ratings
   * Requirement 7.1, 7.2, 7.3
   */
  private loadDefaultSanitizers(): void {
    const defaultSanitizers: SanitizerInfo[] = [
      // HTML Sanitizers (Requirement 7.1)
      {
        function: 'htmlspecialchars',
        protectsAgainst: ['xss', 'CWE-79'],
        effectiveness: 'full',
        contexts: ['html_content', 'html_attribute'],
        language: 'php',
      },
      {
        function: 'escapeHtml',
        protectsAgainst: ['xss', 'CWE-79'],
        effectiveness: 'full',
        contexts: ['html_content'],
        language: 'javascript',
      },
      {
        function: 'escape',
        protectsAgainst: ['xss', 'CWE-79'],
        effectiveness: 'full',
        contexts: ['html_content'],
        language: 'javascript',
      },
      {
        function: 'DOMPurify.sanitize',
        protectsAgainst: ['xss', 'CWE-79'],
        effectiveness: 'full',
        contexts: ['html_content', 'html_attribute'],
        language: 'javascript',
      },
      {
        function: 'textContent',
        protectsAgainst: ['xss', 'CWE-79'],
        effectiveness: 'full',
        contexts: ['html_content'],
        language: 'javascript',
      },
      {
        function: 'innerText',
        protectsAgainst: ['xss', 'CWE-79'],
        effectiveness: 'full',
        contexts: ['html_content'],
        language: 'javascript',
      },
      {
        function: 'html.escape',
        protectsAgainst: ['xss', 'CWE-79'],
        effectiveness: 'full',
        contexts: ['html_content'],
        language: 'python',
      },
      {
        function: 'bleach.clean',
        protectsAgainst: ['xss', 'CWE-79'],
        effectiveness: 'full',
        contexts: ['html_content'],
        language: 'python',
      },
      {
        function: 'sanitizeHtml',
        protectsAgainst: ['xss', 'CWE-79'],
        effectiveness: 'full',
        contexts: ['html_content', 'html_attribute'],
        language: 'javascript',
      },

      // JavaScript Context Sanitizers
      {
        function: 'JSON.stringify',
        protectsAgainst: ['xss', 'CWE-79'],
        effectiveness: 'context_dependent',
        contexts: ['javascript'],
        language: 'javascript',
      },
      {
        function: 'encodeURIComponent',
        protectsAgainst: ['xss', 'CWE-79'],
        effectiveness: 'partial',
        contexts: ['url', 'javascript'],
        language: 'javascript',
      },

      // SQL Injection Prevention (Requirement 7.2)
      {
        function: 'prepare',
        protectsAgainst: ['sql_injection', 'CWE-89'],
        effectiveness: 'full',
        contexts: ['sql'],
        language: 'php',
      },
      {
        function: 'parameterize',
        protectsAgainst: ['sql_injection', 'CWE-89'],
        effectiveness: 'full',
        contexts: ['sql'],
        language: 'javascript',
      },
      // Note: 'query' and 'execute' are not included as sanitizers because they are
      // only safe when used with parameterized queries, which requires more complex
      // detection logic (checking for ? placeholders and parameter arrays)

      // Command Injection Prevention (Requirement 7.3)
      {
        function: 'escapeshellarg',
        protectsAgainst: ['command_injection', 'CWE-78'],
        effectiveness: 'full',
        contexts: ['shell'],
        language: 'php',
      },
      {
        function: 'escapeshellcmd',
        protectsAgainst: ['command_injection', 'CWE-78'],
        effectiveness: 'partial',
        contexts: ['shell'],
        language: 'php',
      },
      {
        function: 'shlex.quote',
        protectsAgainst: ['command_injection', 'CWE-78'],
        effectiveness: 'full',
        contexts: ['shell'],
        language: 'python',
      },
      {
        function: 'shellwords.escape',
        protectsAgainst: ['command_injection', 'CWE-78'],
        effectiveness: 'full',
        contexts: ['shell'],
        language: 'ruby',
      },

      // Path Traversal Prevention — only helpers that actually strip/contain paths.
      // path.join / bare path.resolve do NOT sanitize traversal (CWE-22).
      {
        function: 'path.basename',
        protectsAgainst: ['path_traversal', 'CWE-22'],
        effectiveness: 'partial',
        contexts: ['file_path'],
        language: 'javascript',
      },
      {
        function: 'realpath',
        protectsAgainst: ['path_traversal', 'CWE-22'],
        effectiveness: 'full',
        contexts: ['file_path'],
        language: 'php',
      },
      {
        function: 'os.path.realpath',
        protectsAgainst: ['path_traversal', 'CWE-22'],
        effectiveness: 'full',
        contexts: ['file_path'],
        language: 'python',
      },

      // LDAP Injection Prevention
      {
        function: 'ldap.filter.escape_filter_chars',
        protectsAgainst: ['ldap_injection', 'CWE-90'],
        effectiveness: 'full',
        contexts: ['sql'], // Using sql context for query-like operations
        language: 'python',
      },

      // XML Injection Prevention
      {
        function: 'xml.sax.saxutils.escape',
        protectsAgainst: ['xml_injection', 'CWE-91'],
        effectiveness: 'full',
        contexts: ['html_content'],
        language: 'python',
      },

      // Java patch/sanitizer shapes that Vul4J "distinguishes" scoring needs.
      // Do NOT register prepareStatement: concatenating into its SQL argument
      // is still CWE-89; only Encoder / escape helpers are safe by name.
      {
        function: 'Encode.forHtml',
        protectsAgainst: ['xss', 'CWE-79', 'CWE-80', 'CWE-83'],
        effectiveness: 'full',
        contexts: ['html_content'],
        language: 'java',
      },
      {
        function: 'Encode.forJavaScript',
        protectsAgainst: ['xss', 'CWE-79', 'CWE-80'],
        effectiveness: 'full',
        contexts: ['html_content'],
        language: 'java',
      },
      {
        function: 'StringEscapeUtils.escapeHtml',
        protectsAgainst: ['xss', 'CWE-79', 'CWE-80', 'CWE-83'],
        effectiveness: 'full',
        contexts: ['html_content'],
        language: 'java',
      },
      {
        function: 'StringEscapeUtils.escapeXml',
        protectsAgainst: ['xml_injection', 'CWE-91', 'CWE-643', 'xpath_injection'],
        effectiveness: 'full',
        contexts: ['html_content'],
        language: 'java',
      },
      {
        function: 'ESAPI.encoder',
        protectsAgainst: ['xss', 'CWE-79', 'CWE-80', 'sql_injection', 'CWE-89'],
        effectiveness: 'partial',
        contexts: ['html_content', 'sql'],
        language: 'java',
      },
      {
        function: 'HtmlUtils.htmlEscape',
        protectsAgainst: ['xss', 'CWE-79', 'CWE-80', 'CWE-83'],
        effectiveness: 'full',
        contexts: ['html_content'],
        language: 'java',
      },
      {
        function: 'setFeature',
        protectsAgainst: ['xxe', 'CWE-611'],
        effectiveness: 'partial',
        contexts: ['xml'],
        language: 'java',
      },

      // NoSQL Injection Prevention — schema-validated bodies can't smuggle
      // operator-injection payloads into a Mongo/Mongoose query object.
      {
        function: 'safeParse',
        protectsAgainst: ['nosql_injection', 'CWE-943'],
        effectiveness: 'full',
        contexts: ['json'],
        language: 'javascript',
      },
      {
        // Joi's `schema.validate(...)`; also matches other custom validators,
        // so effectiveness is capped at 'partial' rather than 'full'.
        function: 'validate',
        protectsAgainst: ['nosql_injection', 'CWE-943'],
        effectiveness: 'partial',
        contexts: ['json'],
        language: 'javascript',
      },
    ]

    defaultSanitizers.forEach(sanitizer => this.addSanitizer(sanitizer))
  }

  /**
   * Add a sanitizer to the database
   * Requirement 7.4: Support configurable sanitizer recognition
   */
  addSanitizer(sanitizer: SanitizerInfo): void {
    this.sanitizers.set(sanitizer.function, sanitizer)

    // Create detection patterns for this sanitizer
    const patterns = this.createPatternsForSanitizer(sanitizer)
    this.patterns.set(sanitizer.function, patterns)
  }

  /**
   * Create regex patterns for detecting sanitizer usage
   */
  private createPatternsForSanitizer(
    sanitizer: SanitizerInfo
  ): SanitizerPattern[] {
    const patterns: SanitizerPattern[] = []
    const funcName = sanitizer.function.replace(/\./g, '\\.')

    // Pattern 1: Function call with parentheses
    patterns.push({
      pattern: new RegExp(`${funcName}\\s*\\(`, 'gi'),
      info: sanitizer,
    })

    // Pattern 2: Property assignment (for textContent, innerText)
    if (
      sanitizer.function === 'textContent' ||
      sanitizer.function === 'innerText'
    ) {
      patterns.push({
        pattern: new RegExp(`\\.${funcName}\\s*=`, 'gi'),
        info: sanitizer,
      })
    }

    // Pattern 3: Method chaining
    patterns.push({
      pattern: new RegExp(`\\.${funcName}\\s*\\(`, 'gi'),
      info: sanitizer,
    })

    return patterns
  }

  /**
   * Get sanitizer information by function name
   */
  getSanitizer(functionName: string): SanitizerInfo | null {
    return this.sanitizers.get(functionName) || null
  }

  /**
   * Get all sanitizers that protect against a specific vulnerability type
   */
  getSanitizersForVulnerability(vulnerabilityType: string): SanitizerInfo[] {
    return Array.from(this.sanitizers.values()).filter(sanitizer =>
      sanitizer.protectsAgainst.includes(vulnerabilityType)
    )
  }

  /**
   * Get all sanitizers effective in a specific context
   */
  getSanitizersForContext(context: ExecutionContext): SanitizerInfo[] {
    return Array.from(this.sanitizers.values()).filter(sanitizer =>
      sanitizer.contexts.includes(context)
    )
  }

  /**
   * Check if code contains sanitization for a specific issue
   * Requirement 3.4: Recognize sanitization in taint flow paths
   *
   * IMPORTANT: We must be careful not to mark issues as sanitized just because
   * a sanitizer function exists nearby. The sanitizer must actually be applied
   * to the vulnerable code path. We use a conservative approach:
   * - Only check the SAME LINE as the vulnerability
   * - The sanitizer must wrap or be applied to the vulnerable pattern
   * - Nearby sanitizers (different lines) are NOT sufficient
   */
  isSanitized(
    issue: EnhancedSecurityIssue,
    code: string
  ): SanitizationCheckResult {
    const lines = code.split('\n')

    // ONLY check the exact line where the vulnerability is detected
    // Sanitizers on other lines don't protect this specific vulnerability
    const vulnerableLine = lines[issue.line - 1] || ''

    // Get relevant sanitizers for this issue type
    const relevantSanitizers = this.getSanitizersForVulnerability(
      issue.type
    ).concat(issue.cweId ? this.getSanitizersForVulnerability(issue.cweId) : [])

    // Check each sanitizer - but ONLY on the vulnerable line
    for (const sanitizer of relevantSanitizers) {
      const patterns = this.patterns.get(sanitizer.function) || []

      for (const { pattern } of patterns) {
        pattern.lastIndex = 0
        const match = pattern.exec(vulnerableLine)
        if (match) {
          // The sanitizer must wrap the sink, overlap the flagged pattern
          // (db.prepare is both), or appear before it on the same line.
          const sanitizerIndex = match.index
          const vulnerablePatternIndex = vulnerableLine.indexOf(issue.pattern)
          const overlapsPattern =
            vulnerablePatternIndex !== -1 &&
            sanitizerIndex <
              vulnerablePatternIndex + (issue.pattern?.length || 0) &&
            vulnerablePatternIndex < sanitizerIndex + match[0].length
          const wrapsArgument =
            vulnerablePatternIndex !== -1 &&
            sanitizerIndex > vulnerablePatternIndex &&
            vulnerableLine
              .slice(vulnerablePatternIndex, sanitizerIndex)
              .includes('(')

          if (
            vulnerablePatternIndex !== -1 &&
            sanitizerIndex > vulnerablePatternIndex &&
            !overlapsPattern &&
            !wrapsArgument
          ) {
            continue
          }

          // Check if sanitizer is appropriate for the context
          const isContextAppropriate = this.contextMatchesSanitizer(
            issue.context,
            sanitizer.contexts
          )

          return {
            isSanitized: true,
            sanitizer: sanitizer.function,
            effectiveness: isContextAppropriate
              ? sanitizer.effectiveness
              : 'partial',
            location: this.getMatchLocation(lines, issue.line, match.index),
            confidence: isContextAppropriate ? 0.9 : 0.6,
          }
        }
      }
    }

    const bound = this.sanitizerBoundVariable(vulnerableLine, lines, issue)
    if (bound) return bound

    // Lookback for sanitizers on earlier lines (DOMPurify binding, shlex.quote).
    // Same-line matches above keep the concrete function name.
    try {
      const { shouldSuppressSafeTwin } =
        require('../utils/safe-twin-suppressions') as typeof import('../utils/safe-twin-suppressions')
      const twin = shouldSuppressSafeTwin({
        code,
        line: issue.line,
        cweId: issue.cweId,
        type: issue.type,
      })
      if (twin.suppress) {
        return {
          isSanitized: true,
          sanitizer: twin.reason,
          effectiveness: 'full',
          confidence: twin.confidence,
        }
      }
    } catch {
      // keep the unsanitized result
    }

    return {
      isSanitized: false,
      confidence: 0.95,
    }
  }

  /**
   * html_content and html describe the same sink family. A custom sanitizer
   * registered for one still covers a finding tagged with the other.
   */
  private contextMatchesSanitizer(
    issueContext: string | undefined,
    sanitizerContexts: string[]
  ): boolean {
    if (!issueContext || sanitizerContexts.length === 0) return true
    if (sanitizerContexts.includes(issueContext)) return true
    const html = (value: string) => /html/i.test(value)
    if (html(issueContext) && sanitizerContexts.some(html)) return true
    const sql = (value: string) => /sql/i.test(value)
    if (sql(issueContext) && sanitizerContexts.some(sql)) return true
    return false
  }

  /**
   * A variable assigned from a protecting sanitizer and later passed to the
   * sink counts as sanitized. Same-line calls are handled above.
   */
  private sanitizerBoundVariable(
    vulnerableLine: string,
    lines: string[],
    issue: EnhancedSecurityIssue
  ): SanitizationCheckResult | null {
    const relevant = this.getSanitizersForVulnerability(issue.type).concat(
      issue.cweId ? this.getSanitizersForVulnerability(issue.cweId) : []
    )
    if (relevant.length === 0 || issue.line <= 1) return null

    const prior = lines.slice(0, issue.line - 1).join('\n')
    for (const sanitizer of relevant) {
      const func = sanitizer.function.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      const re = new RegExp(
        `(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*(?:[\\w$.]+\\.)?${func}\\s*\\(`,
        'g'
      )
      let match: RegExpExecArray | null
      while ((match = re.exec(prior)) !== null) {
        const name = match[1]
        if (!new RegExp(`\\b${name}\\b`).test(vulnerableLine)) continue
        const isContextAppropriate = this.contextMatchesSanitizer(
          issue.context,
          sanitizer.contexts
        )
        return {
          isSanitized: true,
          sanitizer: sanitizer.function,
          effectiveness: isContextAppropriate
            ? sanitizer.effectiveness
            : 'partial',
          confidence: isContextAppropriate ? 0.85 : 0.6,
        }
      }
    }
    return null
  }

  /**
   * Check if a taint flow is sanitized
   * Requirement 3.4: Check if sanitizers are in the taint flow path
   */
  isTaintFlowSanitized(flow: TaintFlow, code: string): SanitizationCheckResult {
    // Check if any sanitizers are already recorded in the flow
    if (flow.sanitized && flow.sanitizers.length > 0) {
      const sanitizer = this.sanitizers.get(flow.sanitizers[0])
      if (sanitizer) {
        return {
          isSanitized: true,
          sanitizer: sanitizer.function,
          effectiveness: sanitizer.effectiveness,
          confidence: 0.95,
        }
      }
    }

    // Check each node in the taint path for sanitization
    for (const node of flow.path) {
      const lines = code.split('\n')
      const line = lines[node.location.line - 1]

      if (!line) continue

      // Check for sanitizer patterns in this line
      for (const [funcName, patterns] of Array.from(this.patterns)) {
        for (const { pattern, info } of patterns) {
          if (pattern.test(line)) {
            // Check if this sanitizer protects against the sink type
            const protects = info.protectsAgainst.some(
              type =>
                type === flow.sink.type ||
                flow.sink.type.includes(type) ||
                type.includes(flow.sink.type)
            )

            if (protects) {
              return {
                isSanitized: true,
                sanitizer: funcName,
                effectiveness: info.effectiveness,
                location: node.location,
                confidence: 0.9,
              }
            }
          }
        }
      }
    }

    return {
      isSanitized: false,
      confidence: 0.9,
    }
  }

  /**
   * Filter security issues based on sanitization
   * Requirement 7.5: Remove fully sanitized vulnerabilities, reduce severity for partial
   */
  filter(
    issues: EnhancedSecurityIssue[],
    code: string
  ): EnhancedSecurityIssue[] {
    return issues
      .map(issue => {
        // The servlet flow pass already applied every sanitizer on the path
        // (and constant folding); a line-proximity re-check can only add
        // false negatives to a finding that was proven value by value.
        if (
          (issue.additionalInfo as { servletFlow?: boolean } | undefined)
            ?.servletFlow
        ) {
          return issue
        }
        const sanitizationCheck = this.isSanitized(issue, code)

        if (!sanitizationCheck.isSanitized) {
          return issue
        }

        // Fully sanitized - remove the issue
        if (sanitizationCheck.effectiveness === 'full') {
          return null
        }

        // Partially sanitized - reduce severity and add note
        if (
          sanitizationCheck.effectiveness === 'partial' ||
          sanitizationCheck.effectiveness === 'context_dependent'
        ) {
          return {
            ...issue,
            severity: this.reduceSeverity(issue.severity),
            sanitized: true,
            sanitizers: [sanitizationCheck.sanitizer!],
            description: `${issue.description} (Partially sanitized by ${sanitizationCheck.sanitizer})`,
            confidence: Math.min(
              issue.confidence || 1,
              sanitizationCheck.confidence
            ),
          }
        }

        return issue
      })
      .filter((issue): issue is EnhancedSecurityIssue => issue !== null)
  }

  /**
   * Filter issues with taint flow information
   */
  filterWithTaintFlow(
    issues: EnhancedSecurityIssue[],
    code: string
  ): EnhancedSecurityIssue[] {
    return issues
      .map(issue => {
        // If issue has taint flow, check sanitization in the flow
        if (issue.dataFlow) {
          const sanitizationCheck = this.isTaintFlowSanitized(
            issue.dataFlow,
            code
          )

          if (!sanitizationCheck.isSanitized) {
            return issue
          }

          // Fully sanitized - remove the issue
          if (sanitizationCheck.effectiveness === 'full') {
            return null
          }

          // Partially sanitized - reduce severity
          if (
            sanitizationCheck.effectiveness === 'partial' ||
            sanitizationCheck.effectiveness === 'context_dependent'
          ) {
            return {
              ...issue,
              severity: this.reduceSeverity(issue.severity),
              sanitized: true,
              sanitizers: [sanitizationCheck.sanitizer!],
              description: `${issue.description} (Partially sanitized by ${sanitizationCheck.sanitizer})`,
              confidence: Math.min(
                issue.confidence || 1,
                sanitizationCheck.confidence
              ),
            }
          }
        }

        // Fall back to regular sanitization check
        return issue
      })
      .filter((issue): issue is EnhancedSecurityIssue => issue !== null)
  }

  /**
   * Reduce severity level for partially sanitized issues
   */
  private reduceSeverity(severity: Severity): Severity {
    const severityMap: Record<Severity, Severity> = {
      critical: 'high',
      high: 'medium',
      medium: 'low',
      low: 'low',
    }
    return severityMap[severity]
  }

  /**
   * Get context lines around a specific line
   */
  private getContextLines(
    lines: string[],
    targetLine: number,
    contextSize: number
  ): string[] {
    const start = Math.max(0, targetLine - contextSize - 1)
    const end = Math.min(lines.length, targetLine + contextSize)
    return lines.slice(start, end)
  }

  /**
   * Get the location of a match within context lines
   */
  private getMatchLocation(
    lines: string[],
    issueLine: number,
    matchIndex: number
  ): { line: number; column: number } {
    let currentIndex = 0
    const start = Math.max(0, issueLine - 6)

    for (let i = start; i < lines.length; i++) {
      const lineLength = lines[i].length + 1 // +1 for newline
      if (currentIndex + lineLength > matchIndex) {
        return {
          line: i + 1,
          column: matchIndex - currentIndex,
        }
      }
      currentIndex += lineLength
    }

    return { line: issueLine, column: 0 }
  }

  /**
   * Get all registered sanitizers
   */
  getAllSanitizers(): SanitizerInfo[] {
    return Array.from(this.sanitizers.values())
  }

  /**
   * Remove a sanitizer from the database
   */
  removeSanitizer(functionName: string): boolean {
    const removed = this.sanitizers.delete(functionName)
    this.patterns.delete(functionName)
    return removed
  }

  /**
   * Clear all sanitizers
   */
  clearSanitizers(): void {
    this.sanitizers.clear()
    this.patterns.clear()
  }

  /**
   * Get statistics about sanitizer coverage
   */
  getStatistics(): {
    totalSanitizers: number
    byLanguage: Record<string, number>
    byVulnerabilityType: Record<string, number>
    byContext: Record<string, number>
  } {
    const stats = {
      totalSanitizers: this.sanitizers.size,
      byLanguage: {} as Record<string, number>,
      byVulnerabilityType: {} as Record<string, number>,
      byContext: {} as Record<string, number>,
    }

    for (const sanitizer of Array.from(this.sanitizers.values())) {
      // Count by language
      if (sanitizer.language) {
        stats.byLanguage[sanitizer.language] =
          (stats.byLanguage[sanitizer.language] || 0) + 1
      }

      // Count by vulnerability type
      for (const vulnType of sanitizer.protectsAgainst) {
        stats.byVulnerabilityType[vulnType] =
          (stats.byVulnerabilityType[vulnType] || 0) + 1
      }

      // Count by context
      for (const context of sanitizer.contexts) {
        stats.byContext[context] = (stats.byContext[context] || 0) + 1
      }
    }

    return stats
  }
}
