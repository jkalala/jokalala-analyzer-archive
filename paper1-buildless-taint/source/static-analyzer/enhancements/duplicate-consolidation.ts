/**
 * Duplicate Finding Consolidation Module
 *
 * Reduces noise by consolidating similar vulnerability findings
 * into single, comprehensive reports with enhanced context.
 */

export interface VulnerabilityPattern {
  patterns: RegExp[]
  consolidatedDescription: string
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
  category: string
  cweId?: string
  owaspCategory?: string
}

export interface ConsolidatedFinding {
  id: string
  title: string
  description: string
  severity: string
  category: string
  occurrences: number
  locations: Array<{
    line: number
    column?: number
    code: string
  }>
  cweId?: string
  owaspCategory?: string
  consolidatedFrom: string[]
}

/**
 * Comprehensive duplicate consolidation patterns
 */
export const CONSOLIDATION_PATTERNS: Record<string, VulnerabilityPattern> = {
  // Code Injection Patterns
  functionConstructor: {
    patterns: [
      /Function\([^)]*req\./,
      /new Function\([^)]*req\./,
      /Function\.constructor/,
      /Function\(['"`][^'"]*\+.*req\./,
      /Function\(['"`].*\$\{.*req\./,
    ],
    consolidatedDescription:
      'Dynamic function creation from user input using Function constructor',
    severity: 'CRITICAL',
    category: 'code_injection',
    cweId: 'CWE-95',
    owaspCategory: 'A03:2021 - Injection',
  },

  evalInjection: {
    patterns: [
      /eval\([^)]*req\./,
      /eval\([^)]*\$\{/,
      /eval\(['"`].*\+.*req\./,
      /eval\(['"`].*\$\{.*req\./,
      /\.eval\(/,
    ],
    consolidatedDescription: 'eval() execution with user-controlled input',
    severity: 'CRITICAL',
    category: 'code_injection',
    cweId: 'CWE-95',
    owaspCategory: 'A03:2021 - Injection',
  },

  vmInjection: {
    patterns: [
      /vm\.runInNewContext\([^)]*req\./,
      /vm\.runInThisContext\([^)]*req\./,
      /vm\.compileFunction\([^)]*req\./,
      /vm\.Script\([^)]*req\./,
      /vm\.createContext.*req\./,
    ],
    consolidatedDescription:
      'VM module execution with user-controlled input',
    severity: 'CRITICAL',
    category: 'code_injection',
    cweId: 'CWE-95',
    owaspCategory: 'A03:2021 - Injection',
  },

  deserializationVulnerability: {
    patterns: [
      /deserialize\([^)]*req\./,
      /v8\.deserialize\([^)]*req\./,
      /unserialize\([^)]*req\./,
      /JSON\.parse\([^)]*req\./,
      /yaml\.load\([^)]*req\./,
    ],
    consolidatedDescription:
      'Unsafe deserialization of user-controlled data',
    severity: 'CRITICAL',
    category: 'deserialization',
    cweId: 'CWE-502',
    owaspCategory: 'A08:2021 - Software and Data Integrity Failures',
  },

  // SQL Injection Patterns
  sqlInjection: {
    patterns: [
      /query\(['"`][^'"]*\+.*req\./,
      /query\(['"`].*\$\{.*req\./,
      /execute\(['"`][^'"]*\+.*req\./,
      /SELECT.*\+.*req\./i,
      /INSERT.*\+.*req\./i,
      /UPDATE.*\+.*req\./i,
      /DELETE.*\+.*req\./i,
    ],
    consolidatedDescription:
      'SQL query construction with unsanitized user input',
    severity: 'CRITICAL',
    category: 'sql_injection',
    cweId: 'CWE-89',
    owaspCategory: 'A03:2021 - Injection',
  },

  // XSS Patterns
  xssVulnerability: {
    patterns: [
      /\.innerHTML\s*=.*req\./,
      /\.outerHTML\s*=.*req\./,
      /document\.write\([^)]*req\./,
      /\.html\([^)]*req\./,
      /res\.send\([^)]*\+.*req\./,
      /res\.send\(.*\$\{.*req\./,
    ],
    consolidatedDescription:
      'Unescaped user input rendered in HTML context',
    severity: 'HIGH',
    category: 'xss',
    cweId: 'CWE-79',
    owaspCategory: 'A03:2021 - Injection',
  },

  // Command Injection Patterns
  commandInjection: {
    patterns: [
      /exec\([^)]*req\./,
      /execSync\([^)]*req\./,
      /spawn\([^)]*req\./,
      /execFile\([^)]*req\./,
      /child_process.*\+.*req\./,
    ],
    consolidatedDescription:
      'OS command execution with user-controlled input',
    severity: 'CRITICAL',
    category: 'command_injection',
    cweId: 'CWE-78',
    owaspCategory: 'A03:2021 - Injection',
  },

  // Path Traversal Patterns
  pathTraversal: {
    patterns: [
      /readFile\([^)]*req\./,
      /writeFile\([^)]*req\./,
      /fs\..*\([^)]*req\./,
      /path\.join\([^)]*req\./,
      /\.\.\/.*req\./,
    ],
    consolidatedDescription:
      'File system access with unvalidated user input',
    severity: 'HIGH',
    category: 'path_traversal',
    cweId: 'CWE-22',
    owaspCategory: 'A01:2021 - Broken Access Control',
  },

  // Prototype Pollution Patterns
  prototypePollution: {
    patterns: [
      /Object\.assign\([^)]*req\./,
      /\[.*req\..*\]\s*=/,
      /__proto__/,
      /\.prototype\s*=/,
      /merge\([^)]*req\./,
    ],
    consolidatedDescription:
      'Prototype pollution via user-controlled object keys',
    severity: 'HIGH',
    category: 'prototype_pollution',
    cweId: 'CWE-1321',
    owaspCategory: 'A08:2021 - Software and Data Integrity Failures',
  },

  // SSRF Patterns
  ssrfVulnerability: {
    patterns: [
      /fetch\([^)]*req\./,
      /axios\.get\([^)]*req\./,
      /http\.get\([^)]*req\./,
      /request\([^)]*req\./,
      /\.get\(['"`].*req\./,
    ],
    consolidatedDescription:
      'Server-side request to user-controlled URL',
    severity: 'HIGH',
    category: 'ssrf',
    cweId: 'CWE-918',
    owaspCategory: 'A10:2021 - Server-Side Request Forgery',
  },

  // Authentication Issues
  missingAuthentication: {
    patterns: [
      /app\.(get|post|put|delete)\(['"`]\/(?!public)/,
      /router\.(get|post|put|delete)\(['"`]\/(?!public)/,
    ],
    consolidatedDescription:
      'Endpoints missing authentication middleware',
    severity: 'HIGH',
    category: 'missing_authentication',
    cweId: 'CWE-306',
    owaspCategory: 'A07:2021 - Identification and Authentication Failures',
  },

  // Information Disclosure
  informationDisclosure: {
    patterns: [
      /console\.log\(.*password/i,
      /console\.log\(.*secret/i,
      /console\.log\(.*token/i,
      /console\.error\(.*stack/i,
      /res\.send\(.*error\.stack/,
    ],
    consolidatedDescription:
      'Sensitive information exposed in logs or error messages',
    severity: 'MEDIUM',
    category: 'information_disclosure',
    cweId: 'CWE-209',
    owaspCategory: 'A01:2021 - Broken Access Control',
  },
}

/**
 * Consolidate duplicate findings into single comprehensive reports
 */
export class DuplicateConsolidator {
  /**
   * Consolidate findings by pattern matching
   */
  consolidateFindings(findings: any[]): ConsolidatedFinding[] {
    const consolidatedMap = new Map<string, ConsolidatedFinding>()

    for (const finding of findings) {
      const patternMatch = this.findMatchingPattern(finding)

      if (patternMatch) {
        const key = patternMatch.category

        if (consolidatedMap.has(key)) {
          // Add to existing consolidated finding
          const existing = consolidatedMap.get(key)!
          existing.occurrences++
          existing.locations.push({
            line: finding.line || 0,
            column: finding.column,
            code: finding.code || finding.description,
          })
          existing.consolidatedFrom.push(finding.id || finding.title)
        } else {
          // Create new consolidated finding
          consolidatedMap.set(key, {
            id: `consolidated-${key}`,
            title: patternMatch.consolidatedDescription,
            description: this.generateConsolidatedDescription(
              patternMatch,
              finding
            ),
            severity: patternMatch.severity,
            category: patternMatch.category,
            occurrences: 1,
            locations: [
              {
                line: finding.line || 0,
                column: finding.column,
                code: finding.code || finding.description,
              },
            ],
            cweId: patternMatch.cweId,
            owaspCategory: patternMatch.owaspCategory,
            consolidatedFrom: [finding.id || finding.title],
          })
        }
      }
    }

    return Array.from(consolidatedMap.values())
  }

  /**
   * Find matching consolidation pattern for a finding
   */
  private findMatchingPattern(finding: any): VulnerabilityPattern | null {
    const code = finding.code || finding.description || ''

    for (const [key, pattern] of Object.entries(CONSOLIDATION_PATTERNS)) {
      for (const regex of pattern.patterns) {
        if (regex.test(code)) {
          return pattern
        }
      }
    }

    return null
  }

  /**
   * Generate detailed consolidated description
   */
  private generateConsolidatedDescription(
    pattern: VulnerabilityPattern,
    sampleFinding: any
  ): string {
    return `
**Security Issue:** ${pattern.consolidatedDescription}

**Severity:** ${pattern.severity}

**CWE:** ${pattern.cweId || 'N/A'}

**OWASP:** ${pattern.owaspCategory || 'N/A'}

**Description:**
This code pattern allows user-controlled input to influence ${pattern.category.replace(/_/g, ' ')},
which can lead to severe security vulnerabilities including remote code execution,
data exfiltration, and system compromise.

**Impact:**
- **Confidentiality:** HIGH - Attackers may access sensitive data
- **Integrity:** HIGH - System state can be modified
- **Availability:** HIGH - Service disruption possible

**Risk Score:** ${this.calculateRiskScore(pattern.severity)}/10
    `.trim()
  }

  /**
   * Calculate numerical risk score
   */
  private calculateRiskScore(severity: string): number {
    switch (severity) {
      case 'CRITICAL':
        return 10
      case 'HIGH':
        return 8
      case 'MEDIUM':
        return 5
      case 'LOW':
        return 2
      default:
        return 0
    }
  }

  /**
   * Check if findings should be consolidated
   */
  shouldConsolidate(finding1: any, finding2: any): boolean {
    const pattern1 = this.findMatchingPattern(finding1)
    const pattern2 = this.findMatchingPattern(finding2)

    if (!pattern1 || !pattern2) return false

    return pattern1.category === pattern2.category
  }

  /**
   * Get consolidation statistics
   */
  getConsolidationStats(
    originalFindings: any[],
    consolidatedFindings: ConsolidatedFinding[]
  ): {
    originalCount: number
    consolidatedCount: number
    reductionPercentage: number
    totalOccurrences: number
  } {
    const totalOccurrences = consolidatedFindings.reduce(
      (sum, f) => sum + f.occurrences,
      0
    )

    return {
      originalCount: originalFindings.length,
      consolidatedCount: consolidatedFindings.length,
      reductionPercentage:
        ((originalFindings.length - consolidatedFindings.length) /
          originalFindings.length) *
        100,
      totalOccurrences,
    }
  }
}

/**
 * Export singleton instance
 */
export const duplicateConsolidator = new DuplicateConsolidator()
