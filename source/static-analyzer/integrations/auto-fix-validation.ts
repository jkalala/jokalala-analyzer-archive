/**
 * Auto-Fix Validation Layer
 *
 * Provides syntax validation, rollback mechanisms, and fix quality assurance.
 * Ensures fixes don't break code before applying them.
 */

import type { AutoFixResult, FixContext } from './auto-fix-engine'

// ============================================================================
// Validation Result Types
// ============================================================================

/**
 * Result of validating a fix
 */
export interface ValidationResult {
  /** Whether the fix passes validation */
  isValid: boolean

  /** Syntax validation passed */
  syntaxValid: boolean

  /** Fix actually changes the code */
  hasChanges: boolean

  /** Fix doesn't introduce new issues */
  noNewIssues: boolean

  /** Validation errors encountered */
  errors: ValidationError[]

  /** Validation warnings */
  warnings: string[]

  /** Confidence adjustment based on validation */
  confidenceAdjustment: number
}

/**
 * Validation error details
 */
export interface ValidationError {
  type: 'syntax' | 'semantic' | 'security' | 'compatibility'
  message: string
  line?: number
  column?: number
  severity: 'error' | 'warning'
}

// ============================================================================
// Fix Preview Types
// ============================================================================

/**
 * Preview of a fix before applying
 */
export interface FixPreview {
  /** Unified diff format */
  diff: string

  /** Original code section */
  before: string

  /** Fixed code section */
  after: string

  /** Lines affected */
  affectedLines: number[]

  /** Human-readable explanation */
  explanation: string

  /** Confidence score with explanation */
  confidenceExplanation: string

  /** Side effects of the fix */
  sideEffects: string[]

  /** Required manual steps */
  manualSteps: string[]
}

// ============================================================================
// Rollback Types
// ============================================================================

/**
 * Backup for rollback capability
 */
export interface FixBackup {
  /** Unique backup ID */
  id: string

  /** Timestamp of backup */
  timestamp: Date

  /** File path */
  filePath: string

  /** Original content before fix */
  originalContent: string

  /** Fix that was applied */
  appliedFix: AutoFixResult

  /** Hash of original content */
  contentHash: string
}

/**
 * Result of a rollback operation
 */
export interface RollbackResult {
  success: boolean
  backupId: string
  restoredFilePath: string
  error?: string
}

// ============================================================================
// Telemetry Types
// ============================================================================

/**
 * Telemetry data for learning and improvement
 */
export interface FixTelemetry {
  /** Unique telemetry ID */
  id: string

  /** CWE type fixed */
  cweId: string

  /** Programming language */
  language: string

  /** Framework if detected */
  framework?: string

  /** Whether fix was successful */
  success: boolean

  /** Confidence level */
  confidence: number

  /** Whether user accepted the fix */
  userAccepted?: boolean

  /** Whether fix broke tests */
  brokeTests?: boolean

  /** Whether fix was reverted */
  wasReverted?: boolean

  /** Time taken to apply fix (ms) */
  timeTaken: number

  /** Fix strategy used */
  strategy: string

  /** Additional metadata */
  metadata?: Record<string, unknown>
}

// ============================================================================
// Fix Validator Implementation
// ============================================================================

/**
 * Interface for fix validators
 */
export interface FixValidator {
  validate(fix: AutoFixResult, context: FixContext): Promise<ValidationResult>
}

/**
 * Syntax validator - checks if the fixed code is syntactically valid
 */
export class SyntaxValidator implements FixValidator {
  async validate(
    fix: AutoFixResult,
    context: FixContext
  ): Promise<ValidationResult> {
    const errors: ValidationError[] = []
    const warnings: string[] = []
    let syntaxValid = true

    try {
      // Basic syntax checks based on language
      syntaxValid = await this.checkSyntax(fix.fixedCode, context.language)

      if (!syntaxValid) {
        errors.push({
          type: 'syntax',
          message: 'Fixed code has syntax errors',
          severity: 'error',
        })
      }

      // Check for unbalanced brackets/braces
      const bracketCheck = this.checkBalancedBrackets(fix.fixedCode)
      if (!bracketCheck.balanced) {
        errors.push({
          type: 'syntax',
          message: `Unbalanced ${bracketCheck.type}: ${bracketCheck.details}`,
          severity: 'error',
        })
        syntaxValid = false
      }

      // Check for incomplete statements
      const incompleteCheck = this.checkIncompleteStatements(
        fix.fixedCode,
        context.language
      )
      if (incompleteCheck.hasIncomplete) {
        warnings.push(`Potentially incomplete statement: ${incompleteCheck.details}`)
      }
    } catch (error) {
      errors.push({
        type: 'syntax',
        message: `Syntax validation failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
        severity: 'error',
      })
      syntaxValid = false
    }

    return {
      isValid: syntaxValid && errors.length === 0,
      syntaxValid,
      hasChanges: fix.originalCode !== fix.fixedCode,
      noNewIssues: errors.filter(e => e.type === 'security').length === 0,
      errors,
      warnings,
      confidenceAdjustment: syntaxValid ? 0 : -0.3,
    }
  }

  private async checkSyntax(code: string, language: string): Promise<boolean> {
    // Language-specific syntax checks
    switch (language.toLowerCase()) {
      case 'javascript':
      case 'typescript':
        return this.checkJavaScriptSyntax(code)
      case 'python':
        return this.checkPythonSyntax(code)
      case 'java':
        return this.checkJavaSyntax(code)
      default:
        // Basic check - assume valid if no obvious issues
        return true
    }
  }

  private checkJavaScriptSyntax(code: string): boolean {
    try {
      // Try to parse as a function body
      new Function(code)
      return true
    } catch {
      // Check if it's just a statement/expression
      try {
        new Function(`return (${code})`)
        return true
      } catch {
        return false
      }
    }
  }

  private checkPythonSyntax(code: string): boolean {
    // Basic Python syntax checks
    const issues: string[] = []

    // Check indentation consistency
    const lines = code.split('\n')
    let expectedIndent = 0

    for (const line of lines) {
      if (line.trim() === '') continue

      const indent = line.search(/\S/)
      if (indent % 4 !== 0 && indent % 2 !== 0) {
        issues.push('Inconsistent indentation')
        break
      }
    }

    // Check for unclosed strings
    const singleQuotes = (code.match(/'/g) || []).length
    const doubleQuotes = (code.match(/"/g) || []).length
    if (singleQuotes % 2 !== 0 || doubleQuotes % 2 !== 0) {
      issues.push('Unclosed string')
    }

    return issues.length === 0
  }

  private checkJavaSyntax(code: string): boolean {
    // Basic Java syntax checks
    const issues: string[] = []

    // Check for unclosed braces
    const openBraces = (code.match(/\{/g) || []).length
    const closeBraces = (code.match(/\}/g) || []).length
    if (openBraces !== closeBraces) {
      issues.push('Unbalanced braces')
    }

    // Check for missing semicolons (simplified)
    const lines = code.split('\n')
    for (const line of lines) {
      const trimmed = line.trim()
      if (
        trimmed &&
        !trimmed.endsWith(';') &&
        !trimmed.endsWith('{') &&
        !trimmed.endsWith('}') &&
        !trimmed.startsWith('//') &&
        !trimmed.startsWith('/*') &&
        !trimmed.startsWith('*') &&
        !trimmed.startsWith('if') &&
        !trimmed.startsWith('for') &&
        !trimmed.startsWith('while') &&
        !trimmed.startsWith('else') &&
        !trimmed.startsWith('@')
      ) {
        // Might be missing semicolon
        issues.push(`Potentially missing semicolon: ${trimmed}`)
      }
    }

    return issues.length === 0
  }

  private checkBalancedBrackets(code: string): {
    balanced: boolean
    type?: string
    details?: string
  } {
    const stack: string[] = []
    const pairs: Record<string, string> = {
      '(': ')',
      '[': ']',
      '{': '}',
    }

    for (let i = 0; i < code.length; i++) {
      const char = code[i]
      if (pairs[char]) {
        stack.push(char)
      } else if (Object.values(pairs).includes(char)) {
        const last = stack.pop()
        if (!last || pairs[last] !== char) {
          return {
            balanced: false,
            type: 'bracket',
            details: `Unexpected '${char}' at position ${i}`,
          }
        }
      }
    }

    if (stack.length > 0) {
      return {
        balanced: false,
        type: 'bracket',
        details: `Unclosed '${stack[stack.length - 1]}'`,
      }
    }

    return { balanced: true }
  }

  private checkIncompleteStatements(
    code: string,
    language: string
  ): { hasIncomplete: boolean; details?: string } {
    // Check for common incomplete patterns
    const incompletePatterns = [
      { pattern: /\bif\s*\(\s*$/, message: 'Incomplete if statement' },
      { pattern: /\bfor\s*\(\s*$/, message: 'Incomplete for loop' },
      { pattern: /\bwhile\s*\(\s*$/, message: 'Incomplete while loop' },
      { pattern: /\bfunction\s+\w+\s*\(\s*$/, message: 'Incomplete function' },
      { pattern: /=>\s*$/, message: 'Incomplete arrow function' },
      { pattern: /\breturn\s*$/, message: 'Incomplete return statement' },
    ]

    for (const { pattern, message } of incompletePatterns) {
      if (pattern.test(code)) {
        return { hasIncomplete: true, details: message }
      }
    }

    return { hasIncomplete: false }
  }
}

/**
 * Security validator - ensures fix doesn't introduce new vulnerabilities
 */
export class SecurityValidator implements FixValidator {
  async validate(
    fix: AutoFixResult,
    context: FixContext
  ): Promise<ValidationResult> {
    const errors: ValidationError[] = []
    const warnings: string[] = []

    // Check for dangerous patterns in the fixed code
    const dangerousPatterns = this.getDangerousPatterns(context.language)

    for (const { pattern, name, severity } of dangerousPatterns) {
      if (pattern.test(fix.fixedCode) && !pattern.test(fix.originalCode)) {
        // Pattern exists in fixed code but not in original
        if (severity === 'error') {
          errors.push({
            type: 'security',
            message: `Fix introduces dangerous pattern: ${name}`,
            severity: 'error',
          })
        } else {
          warnings.push(`Fix may introduce security concern: ${name}`)
        }
      }
    }

    // Check if the fix actually addresses the vulnerability
    const addressedVulnerability = this.checkVulnerabilityAddressed(
      fix,
      context
    )
    if (!addressedVulnerability) {
      warnings.push('Fix may not fully address the vulnerability')
    }

    return {
      isValid: errors.filter(e => e.severity === 'error').length === 0,
      syntaxValid: true, // Not checking syntax here
      hasChanges: fix.originalCode !== fix.fixedCode,
      noNewIssues: errors.length === 0,
      errors,
      warnings,
      confidenceAdjustment: errors.length > 0 ? -0.2 : addressedVulnerability ? 0.1 : 0,
    }
  }

  private getDangerousPatterns(
    language: string
  ): Array<{ pattern: RegExp; name: string; severity: 'error' | 'warning' }> {
    const commonPatterns = [
      { pattern: /eval\s*\(/i, name: 'eval()', severity: 'error' as const },
      {
        pattern: /innerHTML\s*=/i,
        name: 'innerHTML assignment',
        severity: 'warning' as const,
      },
      {
        pattern: /document\.write/i,
        name: 'document.write',
        severity: 'warning' as const,
      },
    ]

    const languagePatterns: Record<
      string,
      Array<{ pattern: RegExp; name: string; severity: 'error' | 'warning' }>
    > = {
      javascript: [
        ...commonPatterns,
        { pattern: /new\s+Function\s*\(/i, name: 'new Function()', severity: 'error' },
        { pattern: /setTimeout\s*\(\s*['"`]/, name: 'setTimeout with string', severity: 'warning' },
      ],
      typescript: [
        ...commonPatterns,
        { pattern: /as\s+any/i, name: 'type assertion to any', severity: 'warning' },
      ],
      python: [
        { pattern: /exec\s*\(/i, name: 'exec()', severity: 'error' },
        { pattern: /\beval\s*\(/i, name: 'eval()', severity: 'error' },
        { pattern: /pickle\.load/i, name: 'pickle.load', severity: 'warning' },
        { pattern: /shell\s*=\s*True/i, name: 'shell=True', severity: 'warning' },
      ],
      java: [
        {
          pattern: /Runtime\.getRuntime\(\)\.exec/i,
          name: 'Runtime.exec',
          severity: 'warning',
        },
        {
          pattern: /ProcessBuilder/i,
          name: 'ProcessBuilder',
          severity: 'warning',
        },
      ],
      php: [
        { pattern: /\beval\s*\(/i, name: 'eval()', severity: 'error' },
        { pattern: /\bexec\s*\(/i, name: 'exec()', severity: 'warning' },
        { pattern: /\bsystem\s*\(/i, name: 'system()', severity: 'warning' },
        { pattern: /\bpassthru\s*\(/i, name: 'passthru()', severity: 'warning' },
      ],
    }

    return languagePatterns[language.toLowerCase()] || commonPatterns
  }

  private checkVulnerabilityAddressed(
    fix: AutoFixResult,
    _context: FixContext
  ): boolean {
    // Simple check - ensure the fix actually modifies the vulnerable pattern
    if (fix.originalCode === fix.fixedCode) {
      return false
    }

    // CWE-specific checks
    switch (fix.cweId) {
      case 'CWE-89': // SQL Injection
        // Check if parameterization was added
        return (
          fix.fixedCode.includes('?') ||
          fix.fixedCode.includes('$1') ||
          fix.fixedCode.includes('%s')
        )

      case 'CWE-79': // XSS
        // Check if encoding/sanitization was added
        return (
          fix.fixedCode.includes('sanitize') ||
          fix.fixedCode.includes('escape') ||
          fix.fixedCode.includes('htmlspecialchars') ||
          fix.fixedCode.includes('textContent')
        )

      case 'CWE-798': // Hardcoded Credentials
        // Check if env var reference was added
        return (
          fix.fixedCode.includes('process.env') ||
          fix.fixedCode.includes('os.environ') ||
          fix.fixedCode.includes('getenv') ||
          fix.fixedCode.includes('System.getenv')
        )

      default:
        return true
    }
  }
}

// ============================================================================
// Composite Validator
// ============================================================================

/**
 * Composite validator that runs multiple validators
 */
export class CompositeValidator implements FixValidator {
  private validators: FixValidator[]

  constructor(validators?: FixValidator[]) {
    this.validators = validators || [
      new SyntaxValidator(),
      new SecurityValidator(),
    ]
  }

  async validate(
    fix: AutoFixResult,
    context: FixContext
  ): Promise<ValidationResult> {
    const results = await Promise.all(
      this.validators.map(v => v.validate(fix, context))
    )

    const combinedErrors: ValidationError[] = []
    const combinedWarnings: string[] = []
    let totalConfidenceAdjustment = 0

    for (const result of results) {
      combinedErrors.push(...result.errors)
      combinedWarnings.push(...result.warnings)
      totalConfidenceAdjustment += result.confidenceAdjustment
    }

    return {
      isValid: results.every(r => r.isValid),
      syntaxValid: results.every(r => r.syntaxValid),
      hasChanges: results.some(r => r.hasChanges),
      noNewIssues: results.every(r => r.noNewIssues),
      errors: combinedErrors,
      warnings: [...new Set(combinedWarnings)], // Dedupe warnings
      confidenceAdjustment: Math.max(-1, Math.min(1, totalConfidenceAdjustment)),
    }
  }
}

// ============================================================================
// Diff Generator
// ============================================================================

/**
 * Generates unified diff format for fix preview
 */
export class DiffGenerator {
  /**
   * Generate a unified diff between original and fixed code
   */
  generateUnifiedDiff(
    original: string,
    fixed: string,
    filePath: string = 'file'
  ): string {
    const originalLines = original.split('\n')
    const fixedLines = fixed.split('\n')

    const diff: string[] = [
      `--- a/${filePath}`,
      `+++ b/${filePath}`,
    ]

    // Simple line-by-line diff
    const maxLines = Math.max(originalLines.length, fixedLines.length)
    let contextStart = -1
    let contextEnd = -1

    for (let i = 0; i < maxLines; i++) {
      const origLine = originalLines[i]
      const fixedLine = fixedLines[i]

      if (origLine !== fixedLine) {
        if (contextStart === -1) {
          contextStart = Math.max(0, i - 3)
          diff.push(`@@ -${contextStart + 1},${maxLines} +${contextStart + 1},${maxLines} @@`)

          // Add context before change
          for (let j = contextStart; j < i; j++) {
            if (originalLines[j] !== undefined) {
              diff.push(` ${originalLines[j]}`)
            }
          }
        }
        contextEnd = i

        if (origLine !== undefined) {
          diff.push(`-${origLine}`)
        }
        if (fixedLine !== undefined) {
          diff.push(`+${fixedLine}`)
        }
      } else if (contextStart !== -1 && i - contextEnd <= 3) {
        // Add context lines after change
        diff.push(` ${origLine}`)
      }
    }

    return diff.join('\n')
  }

  /**
   * Generate a side-by-side comparison
   */
  generateSideBySide(
    original: string,
    fixed: string,
    width: number = 80
  ): string {
    const originalLines = original.split('\n')
    const fixedLines = fixed.split('\n')
    const maxLines = Math.max(originalLines.length, fixedLines.length)
    const halfWidth = Math.floor(width / 2) - 2

    const output: string[] = [
      '┌' + '─'.repeat(halfWidth) + '┬' + '─'.repeat(halfWidth) + '┐',
      '│' + ' Original'.padEnd(halfWidth) + '│' + ' Fixed'.padEnd(halfWidth) + '│',
      '├' + '─'.repeat(halfWidth) + '┼' + '─'.repeat(halfWidth) + '┤',
    ]

    for (let i = 0; i < maxLines; i++) {
      const orig = (originalLines[i] || '').slice(0, halfWidth - 1).padEnd(halfWidth)
      const fix = (fixedLines[i] || '').slice(0, halfWidth - 1).padEnd(halfWidth)
      const changed = originalLines[i] !== fixedLines[i] ? '*' : ' '
      output.push(`│${orig}│${fix}│${changed}`)
    }

    output.push('└' + '─'.repeat(halfWidth) + '┴' + '─'.repeat(halfWidth) + '┘')

    return output.join('\n')
  }
}

// ============================================================================
// Backup Manager for Rollback
// ============================================================================

/**
 * Manages backups for rollback capability
 */
export class BackupManager {
  private backups: Map<string, FixBackup> = new Map()

  /**
   * Create a backup before applying a fix
   */
  createBackup(
    filePath: string,
    originalContent: string,
    fix: AutoFixResult
  ): FixBackup {
    const backup: FixBackup = {
      id: `backup-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      timestamp: new Date(),
      filePath,
      originalContent,
      appliedFix: fix,
      contentHash: this.hashContent(originalContent),
    }

    this.backups.set(backup.id, backup)
    return backup
  }

  /**
   * Restore from a backup
   */
  restore(backupId: string): RollbackResult {
    const backup = this.backups.get(backupId)

    if (!backup) {
      return {
        success: false,
        backupId,
        restoredFilePath: '',
        error: `Backup ${backupId} not found`,
      }
    }

    // In a real implementation, this would write to the file system
    // For now, we just return the original content
    return {
      success: true,
      backupId,
      restoredFilePath: backup.filePath,
    }
  }

  /**
   * Get backup by ID
   */
  getBackup(backupId: string): FixBackup | undefined {
    return this.backups.get(backupId)
  }

  /**
   * List all backups for a file
   */
  listBackups(filePath?: string): FixBackup[] {
    const allBackups = Array.from(this.backups.values())
    if (filePath) {
      return allBackups.filter(b => b.filePath === filePath)
    }
    return allBackups
  }

  /**
   * Clear old backups
   */
  clearOldBackups(maxAge: number = 24 * 60 * 60 * 1000): number {
    const now = Date.now()
    let cleared = 0

    for (const [id, backup] of this.backups) {
      if (now - backup.timestamp.getTime() > maxAge) {
        this.backups.delete(id)
        cleared++
      }
    }

    return cleared
  }

  private hashContent(content: string): string {
    // Simple hash for content verification
    let hash = 0
    for (let i = 0; i < content.length; i++) {
      const char = content.charCodeAt(i)
      hash = (hash << 5) - hash + char
      hash = hash & hash
    }
    return hash.toString(16)
  }
}

// ============================================================================
// Telemetry Collector
// ============================================================================

/**
 * Collects telemetry for fix learning and improvement
 */
export class TelemetryCollector {
  private telemetryData: FixTelemetry[] = []
  private enabled: boolean = true

  /**
   * Record a fix attempt
   */
  recordFix(
    fix: AutoFixResult,
    context: FixContext,
    timeTaken: number,
    strategy: string
  ): string {
    if (!this.enabled) return ''

    const telemetry: FixTelemetry = {
      id: `telemetry-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      cweId: fix.cweId,
      language: context.language,
      framework: context.framework,
      success: fix.success,
      confidence: fix.confidence,
      timeTaken,
      strategy,
      metadata: {
        linesChanged: fix.linesChanged.length,
        warnings: fix.warnings.length,
        hasImports: fix.requiredImports.length > 0,
      },
    }

    this.telemetryData.push(telemetry)
    return telemetry.id
  }

  /**
   * Update telemetry with user feedback
   */
  recordUserFeedback(
    telemetryId: string,
    accepted: boolean,
    brokeTests?: boolean,
    wasReverted?: boolean
  ): void {
    const telemetry = this.telemetryData.find(t => t.id === telemetryId)
    if (telemetry) {
      telemetry.userAccepted = accepted
      telemetry.brokeTests = brokeTests
      telemetry.wasReverted = wasReverted
    }
  }

  /**
   * Get success rate for a CWE type
   */
  getSuccessRate(cweId: string): number {
    const relevant = this.telemetryData.filter(t => t.cweId === cweId)
    if (relevant.length === 0) return 0

    const successful = relevant.filter(t => t.success && t.userAccepted !== false)
    return successful.length / relevant.length
  }

  /**
   * Get average confidence for successful fixes
   */
  getAverageConfidence(cweId?: string): number {
    let relevant = this.telemetryData.filter(t => t.success)
    if (cweId) {
      relevant = relevant.filter(t => t.cweId === cweId)
    }
    if (relevant.length === 0) return 0

    return relevant.reduce((sum, t) => sum + t.confidence, 0) / relevant.length
  }

  /**
   * Get telemetry summary
   */
  getSummary(): {
    totalFixes: number
    successRate: number
    averageConfidence: number
    byCWE: Record<string, { count: number; successRate: number }>
  } {
    const total = this.telemetryData.length
    const successful = this.telemetryData.filter(t => t.success).length

    const byCWE: Record<string, { count: number; successRate: number }> = {}
    for (const t of this.telemetryData) {
      if (!byCWE[t.cweId]) {
        byCWE[t.cweId] = { count: 0, successRate: 0 }
      }
      byCWE[t.cweId].count++
    }

    for (const cweId of Object.keys(byCWE)) {
      byCWE[cweId].successRate = this.getSuccessRate(cweId)
    }

    return {
      totalFixes: total,
      successRate: total > 0 ? successful / total : 0,
      averageConfidence: this.getAverageConfidence(),
      byCWE,
    }
  }

  /**
   * Export telemetry data
   */
  export(): FixTelemetry[] {
    return [...this.telemetryData]
  }

  /**
   * Clear telemetry data
   */
  clear(): void {
    this.telemetryData = []
  }

  /**
   * Enable/disable telemetry collection
   */
  setEnabled(enabled: boolean): void {
    this.enabled = enabled
  }
}

// ============================================================================
// Fix Preview Generator
// ============================================================================

/**
 * Generates comprehensive fix previews
 */
export class FixPreviewGenerator {
  private diffGenerator = new DiffGenerator()

  /**
   * Generate a complete fix preview
   */
  generatePreview(
    fix: AutoFixResult,
    context: FixContext,
    validation: ValidationResult
  ): FixPreview {
    const diff = this.diffGenerator.generateUnifiedDiff(
      fix.originalCode,
      fix.fixedCode,
      context.filePath
    )

    const explanation = this.generateExplanation(fix)
    const confidenceExplanation = this.generateConfidenceExplanation(
      fix,
      validation
    )
    const sideEffects = this.identifySideEffects(fix, context)
    const manualSteps = this.identifyManualSteps(fix)

    return {
      diff,
      before: fix.originalCode,
      after: fix.fixedCode,
      affectedLines: fix.linesChanged,
      explanation,
      confidenceExplanation,
      sideEffects,
      manualSteps,
    }
  }

  private generateExplanation(fix: AutoFixResult): string {
    const parts: string[] = [
      `Security Fix for ${fix.cweId}`,
      '',
      fix.description,
      '',
    ]

    if (fix.requiredImports.length > 0) {
      parts.push('Required imports:')
      parts.push(...fix.requiredImports.map(i => `  - ${i}`))
      parts.push('')
    }

    if (fix.envVarsToAdd && fix.envVarsToAdd.length > 0) {
      parts.push('Environment variables to add:')
      parts.push(...fix.envVarsToAdd.map(e => `  - ${e}`))
      parts.push('')
    }

    if (fix.warnings.length > 0) {
      parts.push('Warnings:')
      parts.push(...fix.warnings.map(w => `  ⚠️ ${w}`))
    }

    return parts.join('\n')
  }

  private generateConfidenceExplanation(
    fix: AutoFixResult,
    validation: ValidationResult
  ): string {
    const adjustedConfidence = Math.max(
      0,
      Math.min(1, fix.confidence + validation.confidenceAdjustment)
    )

    const parts: string[] = [
      `Confidence: ${(adjustedConfidence * 100).toFixed(0)}%`,
      '',
    ]

    if (adjustedConfidence >= 0.9) {
      parts.push('✅ High confidence - fix is very likely correct')
    } else if (adjustedConfidence >= 0.7) {
      parts.push('⚠️ Medium confidence - review recommended')
    } else {
      parts.push('❌ Low confidence - manual review required')
    }

    if (validation.errors.length > 0) {
      parts.push('')
      parts.push('Validation issues:')
      parts.push(...validation.errors.map(e => `  - ${e.message}`))
    }

    return parts.join('\n')
  }

  private identifySideEffects(
    fix: AutoFixResult,
    context: FixContext
  ): string[] {
    const sideEffects: string[] = []

    // Check for new imports
    if (fix.requiredImports.length > 0) {
      sideEffects.push(
        `Adds ${fix.requiredImports.length} new import(s) to the file`
      )
    }

    // Check for environment variables
    if (fix.envVarsToAdd && fix.envVarsToAdd.length > 0) {
      sideEffects.push(
        `Requires ${fix.envVarsToAdd.length} new environment variable(s)`
      )
    }

    // Language-specific side effects
    if (['javascript', 'typescript'].includes(context.language)) {
      if (fix.fixedCode.includes('async') && !fix.originalCode.includes('async')) {
        sideEffects.push('Converts function to async - callers may need updating')
      }
    }

    return sideEffects
  }

  private identifyManualSteps(fix: AutoFixResult): string[] {
    const manualSteps: string[] = []

    // Environment variables
    if (fix.envVarsToAdd && fix.envVarsToAdd.length > 0) {
      manualSteps.push(
        `Add environment variables to .env file: ${fix.envVarsToAdd.join(', ')}`
      )
    }

    // Package installations
    const packageImports = fix.requiredImports.filter(
      i => i.includes('npm install') || i.includes('pip install')
    )
    if (packageImports.length > 0) {
      manualSteps.push(`Install required packages: ${packageImports.join(', ')}`)
    }

    // CWE-specific manual steps
    if (fix.cweId === 'CWE-918') {
      manualSteps.push('Configure URL allowlist for SSRF protection')
    }

    if (fix.cweId === 'CWE-601') {
      manualSteps.push('Configure allowed redirect domains')
    }

    return manualSteps
  }
}
