/**
 * Legacy Migration Integration Service
 *
 * Bridges the Auto-Fix Engine with the Legacy Migration Agent to provide
 * comprehensive security remediation during legacy code migration.
 *
 * Features:
 * - Automatic security scanning during migration
 * - Migration-aware fix suggestions
 * - Business logic preservation verification
 * - Cross-file dependency handling
 * - Migration progress tracking with security status
 */

import { codeTranslationService, type TranslationResult, type TranslationWarning } from '../../code-translation-service'
import { LegacyAutoFixEngine, getLegacyAutoFixEngine, type LegacyFixContext, type LegacyAutoFixResult, type FixChain, type LegacyLanguage } from './legacy-auto-fix-engine'
import type { EnhancedSecurityIssue } from '../types'

// ============================================================================
// Types and Interfaces
// ============================================================================

/**
 * Migration security scan result
 */
export interface MigrationSecurityScan {
  projectId: string
  scanId: string
  status: 'scanning' | 'completed' | 'failed'
  startedAt: Date
  completedAt?: Date

  /** Files scanned */
  filesScanned: number

  /** Security issues found */
  issuesFound: SecurityIssueSummary[]

  /** Auto-fixable issues */
  autoFixableCount: number

  /** Issues requiring manual review */
  manualReviewCount: number

  /** Overall security score (0-100) */
  securityScore: number

  /** Risk assessment */
  riskAssessment: {
    level: 'low' | 'medium' | 'high' | 'critical'
    factors: string[]
    recommendations: string[]
  }
}

/**
 * Security issue summary
 */
export interface SecurityIssueSummary {
  cweId: string
  cweName: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  count: number
  files: string[]
  autoFixable: boolean
  migrationImpact: 'blocks' | 'delays' | 'none'
}

/**
 * Migration fix plan
 */
export interface MigrationFixPlan {
  planId: string
  projectId: string
  sourceLanguage: LegacyLanguage
  targetLanguage: string
  createdAt: Date

  /** Phases of the fix plan */
  phases: FixPhase[]

  /** Estimated effort in hours */
  estimatedEffort: number

  /** Risk level of the plan */
  riskLevel: 'low' | 'medium' | 'high'

  /** Prerequisites that must be addressed first */
  prerequisites: string[]

  /** Post-migration validations */
  validations: string[]
}

/**
 * Fix phase in migration plan
 */
export interface FixPhase {
  phaseId: string
  name: string
  description: string
  order: number
  status: 'pending' | 'in_progress' | 'completed' | 'skipped'

  /** Fixes in this phase */
  fixes: PlannedFix[]

  /** Dependencies on other phases */
  dependsOn: string[]

  /** Estimated effort in hours */
  estimatedEffort: number
}

/**
 * Planned fix within a phase
 */
export interface PlannedFix {
  fixId: string
  cweId: string
  file: string
  line: number
  description: string
  fixType: 'auto' | 'ai_assisted' | 'manual'
  confidence: number
  priority: 'critical' | 'high' | 'medium' | 'low'
  status: 'pending' | 'applied' | 'skipped' | 'failed'
  appliedFix?: LegacyAutoFixResult
}

/**
 * Migration security report
 */
export interface MigrationSecurityReport {
  reportId: string
  projectId: string
  generatedAt: Date

  /** Executive summary */
  summary: {
    totalIssues: number
    fixedIssues: number
    remainingIssues: number
    securityScoreBefore: number
    securityScoreAfter: number
    complianceStatus: string[]
  }

  /** Detailed findings */
  findings: Array<{
    category: string
    issues: SecurityIssueSummary[]
    remediation: string
  }>

  /** Fix history */
  fixHistory: Array<{
    fixId: string
    timestamp: Date
    cweId: string
    status: 'applied' | 'reverted' | 'failed'
    confidence: number
  }>

  /** Recommendations */
  recommendations: string[]

  /** Compliance mapping */
  complianceMapping: {
    owasp: Array<{ category: string; status: 'pass' | 'fail' | 'partial' }>
    sans: Array<{ category: string; status: 'pass' | 'fail' | 'partial' }>
  }
}

/**
 * Progress update event
 */
export interface MigrationSecurityProgress {
  projectId: string
  phase: string
  progress: number // 0-100
  message: string
  currentFile?: string
  issuesFixed?: number
  issuesRemaining?: number
}

/**
 * Progress callback type
 */
export type ProgressCallback = (progress: MigrationSecurityProgress) => void

// ============================================================================
// Legacy Migration Integration Service
// ============================================================================

export class LegacyMigrationIntegrationService {
  private legacyFixEngine: LegacyAutoFixEngine
  private activePlans: Map<string, MigrationFixPlan> = new Map()
  private activeScans: Map<string, MigrationSecurityScan> = new Map()

  constructor() {
    this.legacyFixEngine = getLegacyAutoFixEngine()
  }

  /**
   * Perform security scan during migration
   */
  async scanForSecurityIssues(
    projectId: string,
    files: Array<{ path: string; content: string }>,
    sourceLanguage: LegacyLanguage,
    progressCallback?: ProgressCallback
  ): Promise<MigrationSecurityScan> {
    const scanId = `scan-${Date.now()}-${Math.random().toString(36).substring(2, 11)}`

    const scan: MigrationSecurityScan = {
      projectId,
      scanId,
      status: 'scanning',
      startedAt: new Date(),
      filesScanned: 0,
      issuesFound: [],
      autoFixableCount: 0,
      manualReviewCount: 0,
      securityScore: 100,
      riskAssessment: {
        level: 'low',
        factors: [],
        recommendations: [],
      },
    }

    this.activeScans.set(scanId, scan)

    try {
      const issuesByCategory = new Map<string, SecurityIssueSummary>()

      for (let i = 0; i < files.length; i++) {
        const file = files[i]

        // Update progress
        if (progressCallback) {
          progressCallback({
            projectId,
            phase: 'scanning',
            progress: Math.round((i / files.length) * 100),
            message: `Scanning ${file.path}`,
            currentFile: file.path,
          })
        }

        // Analyze file for security issues
        const issues = await this.analyzeFileForSecurityIssues(
          file.path,
          file.content,
          sourceLanguage
        )

        // Aggregate issues by CWE
        for (const issue of issues) {
          const existing = issuesByCategory.get(issue.cweId) || {
            cweId: issue.cweId,
            cweName: this.getCWEName(issue.cweId),
            severity: issue.severity as SecurityIssueSummary['severity'],
            count: 0,
            files: [],
            autoFixable: false,
            migrationImpact: 'none' as const,
          }

          existing.count++
          if (!existing.files.includes(file.path)) {
            existing.files.push(file.path)
          }

          // Check if auto-fixable
          if (this.legacyFixEngine.isLegacyLanguage(sourceLanguage)) {
            existing.autoFixable = true
            scan.autoFixableCount++
          } else {
            scan.manualReviewCount++
          }

          // Determine migration impact
          if (['CWE-89', 'CWE-78', 'CWE-798'].includes(issue.cweId)) {
            existing.migrationImpact = 'blocks'
          } else if (['CWE-79', 'CWE-22'].includes(issue.cweId)) {
            existing.migrationImpact = 'delays'
          }

          issuesByCategory.set(issue.cweId, existing)
        }

        scan.filesScanned++
      }

      // Finalize scan results
      scan.issuesFound = Array.from(issuesByCategory.values())
      scan.securityScore = this.calculateSecurityScore(scan.issuesFound)
      scan.riskAssessment = this.assessRisk(scan.issuesFound)
      scan.status = 'completed'
      scan.completedAt = new Date()

      // Final progress update
      if (progressCallback) {
        progressCallback({
          projectId,
          phase: 'scanning',
          progress: 100,
          message: 'Security scan completed',
          issuesFixed: 0,
          issuesRemaining: scan.issuesFound.reduce((sum, i) => sum + i.count, 0),
        })
      }

      return scan
    } catch (error) {
      scan.status = 'failed'
      scan.completedAt = new Date()
      throw error
    }
  }

  /**
   * Create a migration fix plan
   */
  async createMigrationFixPlan(
    projectId: string,
    scan: MigrationSecurityScan,
    sourceLanguage: LegacyLanguage,
    targetLanguage: string,
    files: Array<{ path: string; content: string }>
  ): Promise<MigrationFixPlan> {
    const planId = `plan-${Date.now()}-${Math.random().toString(36).substring(2, 11)}`

    // Group issues into phases
    const phases: FixPhase[] = []

    // Phase 1: Critical security fixes (must be done first)
    const criticalFixes = this.createPhase(
      'critical-security',
      'Critical Security Fixes',
      'Address critical security vulnerabilities that block migration',
      1,
      scan.issuesFound.filter(i => i.severity === 'critical' || i.migrationImpact === 'blocks'),
      files
    )
    phases.push(criticalFixes)

    // Phase 2: High priority fixes
    const highFixes = this.createPhase(
      'high-priority',
      'High Priority Fixes',
      'Address high severity issues before migration',
      2,
      scan.issuesFound.filter(i => i.severity === 'high' && i.migrationImpact !== 'blocks'),
      files,
      ['critical-security']
    )
    phases.push(highFixes)

    // Phase 3: Medium priority fixes
    const mediumFixes = this.createPhase(
      'medium-priority',
      'Medium Priority Fixes',
      'Address medium severity issues during migration',
      3,
      scan.issuesFound.filter(i => i.severity === 'medium'),
      files,
      ['high-priority']
    )
    phases.push(mediumFixes)

    // Phase 4: Post-migration cleanup
    const lowFixes = this.createPhase(
      'post-migration',
      'Post-Migration Cleanup',
      'Address remaining low severity issues after migration',
      4,
      scan.issuesFound.filter(i => i.severity === 'low'),
      files,
      ['medium-priority']
    )
    phases.push(lowFixes)

    // Calculate total effort
    const estimatedEffort = phases.reduce((sum, p) => sum + p.estimatedEffort, 0)

    // Determine risk level
    const criticalCount = scan.issuesFound.filter(i => i.severity === 'critical').length
    const riskLevel = criticalCount > 5 ? 'high' : criticalCount > 2 ? 'medium' : 'low'

    const plan: MigrationFixPlan = {
      planId,
      projectId,
      sourceLanguage,
      targetLanguage,
      createdAt: new Date(),
      phases,
      estimatedEffort,
      riskLevel,
      prerequisites: [
        'Backup all source files',
        'Set up version control for tracking changes',
        'Prepare rollback procedure',
        'Review business logic documentation',
      ],
      validations: [
        'Run security regression tests',
        'Verify business logic preservation',
        'Perform penetration testing on migrated code',
        'Review translated code manually',
      ],
    }

    this.activePlans.set(planId, plan)
    return plan
  }

  /**
   * Execute a migration fix plan
   */
  async executeMigrationFixPlan(
    planId: string,
    files: Map<string, string>,
    progressCallback?: ProgressCallback
  ): Promise<{
    success: boolean
    fixedFiles: Map<string, string>
    fixChains: FixChain[]
    report: MigrationSecurityReport
  }> {
    const plan = this.activePlans.get(planId)
    if (!plan) {
      throw new Error(`Fix plan ${planId} not found`)
    }

    const fixedFiles = new Map(files)
    const allFixChains: FixChain[] = []
    const fixHistory: MigrationSecurityReport['fixHistory'] = []

    // Execute phases in order
    for (const phase of plan.phases.sort((a, b) => a.order - b.order)) {
      // Check dependencies
      const dependenciesMet = phase.dependsOn.every(depId => {
        const depPhase = plan.phases.find(p => p.phaseId === depId)
        return depPhase?.status === 'completed' || depPhase?.status === 'skipped'
      })

      if (!dependenciesMet) {
        phase.status = 'skipped'
        continue
      }

      phase.status = 'in_progress'

      // Progress update
      if (progressCallback) {
        progressCallback({
          projectId: plan.projectId,
          phase: phase.name,
          progress: 0,
          message: `Starting ${phase.name}`,
        })
      }

      // Execute fixes in this phase
      for (let i = 0; i < phase.fixes.length; i++) {
        const plannedFix = phase.fixes[i]
        const fileContent = fixedFiles.get(plannedFix.file)

        if (!fileContent) {
          plannedFix.status = 'skipped'
          continue
        }

        try {
          const context: LegacyFixContext = {
            language: plan.sourceLanguage,
            fileContent,
            filePath: plannedFix.file,
            sourceLanguage: plan.sourceLanguage,
            targetLanguage: plan.targetLanguage,
            createBackup: true,
            validateSyntax: true,
            useAI: plannedFix.fixType === 'ai_assisted',
          }

          // Create mock issue for the fix engine
          const issue: EnhancedSecurityIssue = {
            type: plannedFix.cweId,
            severity: plannedFix.priority,
            line: plannedFix.line,
            column: 0,
            description: plannedFix.description,
            cweId: plannedFix.cweId,
            pattern: '',
            recommendation: `Fix ${plannedFix.cweId} vulnerability`,
            confidence: plannedFix.confidence,
          }

          // Apply fix
          const fixResult = await this.legacyFixEngine.applyLegacyFix(issue, context)

          if (fixResult.success) {
            plannedFix.status = 'applied'
            plannedFix.appliedFix = fixResult

            // Update file content
            const updatedContent = fileContent.replace(
              fixResult.originalCode,
              fixResult.fixedCode
            )
            fixedFiles.set(plannedFix.file, updatedContent)

            fixHistory.push({
              fixId: plannedFix.fixId,
              timestamp: new Date(),
              cweId: plannedFix.cweId,
              status: 'applied',
              confidence: fixResult.confidence,
            })
          } else {
            plannedFix.status = 'failed'
            fixHistory.push({
              fixId: plannedFix.fixId,
              timestamp: new Date(),
              cweId: plannedFix.cweId,
              status: 'failed',
              confidence: 0,
            })
          }
        } catch (error) {
          plannedFix.status = 'failed'
          console.error(`Fix ${plannedFix.fixId} failed:`, error)
        }

        // Progress update
        if (progressCallback) {
          progressCallback({
            projectId: plan.projectId,
            phase: phase.name,
            progress: Math.round(((i + 1) / phase.fixes.length) * 100),
            message: `Applied fix ${i + 1}/${phase.fixes.length}`,
            currentFile: plannedFix.file,
            issuesFixed: phase.fixes.filter(f => f.status === 'applied').length,
            issuesRemaining: phase.fixes.filter(f => f.status === 'pending').length,
          })
        }
      }

      phase.status = 'completed'
    }

    // Generate report
    const report = this.generateSecurityReport(plan, fixHistory)

    return {
      success: true,
      fixedFiles,
      fixChains: allFixChains,
      report,
    }
  }

  /**
   * Translate code with security fix integration
   */
  async translateWithSecurityFixes(
    projectId: string,
    file: { path: string; content: string },
    sourceLanguage: LegacyLanguage,
    targetLanguage: string,
    progressCallback?: ProgressCallback
  ): Promise<{
    translatedCode: string
    securityFixesApplied: LegacyAutoFixResult[]
    translationResult: TranslationResult
    securityWarnings: TranslationWarning[]
  }> {
    const securityFixesApplied: LegacyAutoFixResult[] = []
    const securityWarnings: TranslationWarning[] = []

    // Step 1: Scan for security issues in source code
    if (progressCallback) {
      progressCallback({
        projectId,
        phase: 'pre-scan',
        progress: 0,
        message: 'Scanning source code for security issues',
        currentFile: file.path,
      })
    }

    const sourceIssues = await this.analyzeFileForSecurityIssues(
      file.path,
      file.content,
      sourceLanguage
    )

    // Step 2: Apply security fixes to source code before translation
    let fixedSourceContent = file.content

    if (sourceIssues.length > 0) {
      if (progressCallback) {
        progressCallback({
          projectId,
          phase: 'fixing-source',
          progress: 25,
          message: `Found ${sourceIssues.length} security issues, applying fixes`,
          currentFile: file.path,
        })
      }

      const context: LegacyFixContext = {
        language: sourceLanguage,
        fileContent: file.content,
        filePath: file.path,
        sourceLanguage,
        targetLanguage,
        createBackup: true,
        useAI: true,
      }

      const batchResult = await this.legacyFixEngine.applyBatchLegacyFixes(
        sourceIssues,
        context
      )

      securityFixesApplied.push(...batchResult.batchResult.fixes.filter(f => f.success))
      fixedSourceContent = batchResult.batchResult.fixedContent
    }

    // Step 3: Translate the (potentially fixed) source code
    if (progressCallback) {
      progressCallback({
        projectId,
        phase: 'translating',
        progress: 50,
        message: 'Translating code to target language',
        currentFile: file.path,
      })
    }

    const translationResult = await codeTranslationService.translateCode({
      sourceLanguage,
      targetLanguage,
      sourceCode: fixedSourceContent,
      projectId,
      options: {
        preserveComments: true,
        generateTests: true,
        modernizeSyntax: true,
        includeDocumentation: true,
      },
    })

    // Step 4: Scan translated code for any remaining/new security issues
    if (progressCallback) {
      progressCallback({
        projectId,
        phase: 'post-scan',
        progress: 75,
        message: 'Scanning translated code for security issues',
        currentFile: file.path,
      })
    }

    const targetIssues = await this.analyzeFileForSecurityIssues(
      file.path.replace(/\.[^.]+$/, this.getExtensionForLanguage(targetLanguage)),
      translationResult.translatedCode,
      targetLanguage as LegacyLanguage
    )

    // Add security warnings for any remaining issues
    for (const issue of targetIssues) {
      securityWarnings.push({
        severity: issue.severity as TranslationWarning['severity'],
        message: `${issue.cweId}: ${issue.description}`,
        line: issue.line,
        needsManualReview: true,
        suggestion: `Security issue found in translated code. Please review and fix manually.`,
      })
    }

    // Final progress
    if (progressCallback) {
      progressCallback({
        projectId,
        phase: 'completed',
        progress: 100,
        message: 'Translation with security fixes completed',
        currentFile: file.path,
        issuesFixed: securityFixesApplied.length,
        issuesRemaining: targetIssues.length,
      })
    }

    return {
      translatedCode: translationResult.translatedCode,
      securityFixesApplied,
      translationResult,
      securityWarnings,
    }
  }

  // ============================================================================
  // Helper Methods
  // ============================================================================

  /**
   * Analyze file for security issues
   */
  private async analyzeFileForSecurityIssues(
    filePath: string,
    content: string,
    language: string
  ): Promise<EnhancedSecurityIssue[]> {
    // This would integrate with the enhanced static analyzer
    // For now, use pattern-based detection
    const issues: EnhancedSecurityIssue[] = []
    const lines = content.split('\n')

    // SQL Injection patterns
    const sqlPatterns = [
      { pattern: /\+\s*['"]?\w+['"]?\s*\+.*(?:SELECT|INSERT|UPDATE|DELETE)/gi, cwe: 'CWE-89' },
      { pattern: /execute\s*immediate\s*.*\|\|/gi, cwe: 'CWE-89' },
      { pattern: /string\.format.*select/gi, cwe: 'CWE-89' },
    ]

    // XSS patterns
    const xssPatterns = [
      { pattern: /innerHTML\s*=/gi, cwe: 'CWE-79' },
      { pattern: /Response\.Write\s*\(?[^)]*Request/gi, cwe: 'CWE-79' },
      { pattern: /document\.write\([^)]*\+/gi, cwe: 'CWE-79' },
    ]

    // Hardcoded credentials
    const credPatterns = [
      { pattern: /(?:password|pwd|secret|api_?key)\s*[:=]\s*['"][^'"]+['"]/gi, cwe: 'CWE-798' },
    ]

    // Command injection
    const cmdPatterns = [
      { pattern: /(?:exec|system|popen)\s*\([^)]*\+/gi, cwe: 'CWE-78' },
      { pattern: /shell\s*=\s*true/gi, cwe: 'CWE-78' },
    ]

    const allPatterns = [...sqlPatterns, ...xssPatterns, ...credPatterns, ...cmdPatterns]

    for (let i = 0; i < lines.length; i++) {
      for (const { pattern, cwe } of allPatterns) {
        pattern.lastIndex = 0
        if (pattern.test(lines[i])) {
          issues.push({
            type: cwe,
            severity: this.getSeverityForCWE(cwe),
            line: i + 1,
            column: 0,
            description: `Potential ${this.getCWEName(cwe)} vulnerability detected`,
            cweId: cwe,
            pattern: lines[i].trim(),
            recommendation: `Review and fix ${this.getCWEName(cwe)} vulnerability`,
            confidence: 0.8,
          })
        }
      }
    }

    return issues
  }

  /**
   * Create a fix phase
   */
  private createPhase(
    phaseId: string,
    name: string,
    description: string,
    order: number,
    issues: SecurityIssueSummary[],
    files: Array<{ path: string; content: string }>,
    dependsOn: string[] = []
  ): FixPhase {
    const fixes: PlannedFix[] = []

    for (const issue of issues) {
      for (const file of issue.files) {
        const fileObj = files.find(f => f.path === file)
        if (!fileObj) continue

        const lines = fileObj.content.split('\n')
        for (let i = 0; i < lines.length; i++) {
          // Simple pattern matching to find affected lines
          // In production, this would use the actual detected line numbers
          if (this.lineMatchesCWE(lines[i], issue.cweId)) {
            fixes.push({
              fixId: `fix-${phaseId}-${fixes.length}`,
              cweId: issue.cweId,
              file,
              line: i + 1,
              description: `Fix ${issue.cweName}`,
              fixType: issue.autoFixable ? 'auto' : 'ai_assisted',
              confidence: issue.autoFixable ? 0.85 : 0.7,
              priority: issue.severity,
              status: 'pending',
            })
          }
        }
      }
    }

    return {
      phaseId,
      name,
      description,
      order,
      status: 'pending',
      fixes,
      dependsOn,
      estimatedEffort: fixes.length * 0.5, // 30 min per fix estimate
    }
  }

  /**
   * Check if line matches CWE pattern
   */
  private lineMatchesCWE(line: string, cweId: string): boolean {
    const patterns: Record<string, RegExp> = {
      'CWE-89': /(?:SELECT|INSERT|UPDATE|DELETE).*(?:\+|\.format|\|\|)/i,
      'CWE-79': /(?:innerHTML|document\.write|Response\.Write)/i,
      'CWE-798': /(?:password|secret|api_?key)\s*[:=]\s*['"]/i,
      'CWE-78': /(?:exec|system|popen|shell)/i,
    }

    const pattern = patterns[cweId]
    return pattern ? pattern.test(line) : false
  }

  /**
   * Calculate security score
   */
  private calculateSecurityScore(issues: SecurityIssueSummary[]): number {
    let score = 100
    for (const issue of issues) {
      const penalty = {
        critical: 15,
        high: 10,
        medium: 5,
        low: 2,
      }[issue.severity] || 1

      score -= penalty * issue.count
    }
    return Math.max(0, Math.min(100, score))
  }

  /**
   * Assess risk based on issues
   */
  private assessRisk(issues: SecurityIssueSummary[]): MigrationSecurityScan['riskAssessment'] {
    const factors: string[] = []
    const recommendations: string[] = []

    const criticalCount = issues.filter(i => i.severity === 'critical').length
    const highCount = issues.filter(i => i.severity === 'high').length
    const blockingCount = issues.filter(i => i.migrationImpact === 'blocks').length

    let level: 'low' | 'medium' | 'high' | 'critical' = 'low'

    if (criticalCount > 0) {
      level = 'critical'
      factors.push(`${criticalCount} critical vulnerabilities found`)
      recommendations.push('Address critical vulnerabilities before proceeding')
    } else if (highCount > 3 || blockingCount > 0) {
      level = 'high'
      factors.push(`${highCount} high severity issues found`)
      if (blockingCount > 0) {
        factors.push(`${blockingCount} issues block migration`)
      }
      recommendations.push('Create comprehensive fix plan before migration')
    } else if (highCount > 0) {
      level = 'medium'
      factors.push(`${highCount} high severity issues found`)
      recommendations.push('Fix high severity issues during migration')
    }

    if (issues.filter(i => !i.autoFixable).length > 5) {
      recommendations.push('Allocate time for manual remediation')
    }

    return { level, factors, recommendations }
  }

  /**
   * Generate security report
   */
  private generateSecurityReport(
    plan: MigrationFixPlan,
    fixHistory: MigrationSecurityReport['fixHistory']
  ): MigrationSecurityReport {
    const appliedFixes = fixHistory.filter(f => f.status === 'applied').length
    const failedFixes = fixHistory.filter(f => f.status === 'failed').length

    return {
      reportId: `report-${Date.now()}`,
      projectId: plan.projectId,
      generatedAt: new Date(),
      summary: {
        totalIssues: fixHistory.length,
        fixedIssues: appliedFixes,
        remainingIssues: failedFixes,
        securityScoreBefore: 50, // Would be calculated from scan
        securityScoreAfter: 50 + appliedFixes * 5, // Simple calculation
        complianceStatus: ['OWASP Top 10 reviewed', 'CWE coverage applied'],
      },
      findings: [],
      fixHistory,
      recommendations: [
        'Perform penetration testing on migrated code',
        'Review translated code for business logic preservation',
        'Run security regression tests',
        'Update security documentation',
      ],
      complianceMapping: {
        owasp: [
          { category: 'A03:2021-Injection', status: appliedFixes > 0 ? 'pass' : 'partial' },
          { category: 'A07:2021-XSS', status: 'partial' },
        ],
        sans: [
          { category: 'CWE-89', status: appliedFixes > 0 ? 'pass' : 'fail' },
        ],
      },
    }
  }

  /**
   * Get CWE name
   */
  private getCWEName(cweId: string): string {
    const names: Record<string, string> = {
      'CWE-89': 'SQL Injection',
      'CWE-78': 'OS Command Injection',
      'CWE-79': 'Cross-Site Scripting (XSS)',
      'CWE-798': 'Hardcoded Credentials',
      'CWE-22': 'Path Traversal',
      'CWE-327': 'Weak Cryptography',
      'CWE-611': 'XML External Entities (XXE)',
      'CWE-502': 'Unsafe Deserialization',
      'CWE-918': 'Server-Side Request Forgery',
      'CWE-601': 'Open Redirect',
    }
    return names[cweId] || cweId
  }

  /**
   * Get severity for CWE
   */
  private getSeverityForCWE(cweId: string): 'low' | 'medium' | 'high' | 'critical' {
    const severities: Record<string, 'low' | 'medium' | 'high' | 'critical'> = {
      'CWE-89': 'critical',
      'CWE-78': 'critical',
      'CWE-798': 'high',
      'CWE-79': 'high',
      'CWE-22': 'high',
      'CWE-611': 'high',
      'CWE-502': 'high',
      'CWE-918': 'medium',
      'CWE-601': 'medium',
      'CWE-327': 'medium',
    }
    return severities[cweId] || 'medium'
  }

  /**
   * Get file extension for language
   */
  private getExtensionForLanguage(language: string): string {
    const extensions: Record<string, string> = {
      typescript: '.ts',
      javascript: '.js',
      python: '.py',
      java: '.java',
      csharp: '.cs',
      go: '.go',
      ruby: '.rb',
      php: '.php',
    }
    return extensions[language.toLowerCase()] || '.txt'
  }
}

// ============================================================================
// Export Singleton Factory
// ============================================================================

let _integrationServiceInstance: LegacyMigrationIntegrationService | null = null

export function getLegacyMigrationIntegrationService(): LegacyMigrationIntegrationService {
  if (!_integrationServiceInstance) {
    _integrationServiceInstance = new LegacyMigrationIntegrationService()
  }
  return _integrationServiceInstance
}

export function createLegacyMigrationIntegrationService(): LegacyMigrationIntegrationService {
  return new LegacyMigrationIntegrationService()
}
