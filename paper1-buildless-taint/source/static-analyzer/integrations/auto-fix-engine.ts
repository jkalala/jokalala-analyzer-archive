/**
 * Auto-Fix Engine for Security Vulnerabilities
 *
 * Automatically generates and applies code fixes for detected security vulnerabilities.
 * Supports multiple CWE types with language-aware transformations.
 *
 * Features:
 * - Automatic fix generation for common CWE types
 * - Language-aware code transformations
 * - Safe rollback mechanism if fixes cause issues
 * - Before/after code comparison
 * - CVSS score tracking for priority
 */

import type { RuleViolation } from '../interfaces'
import type { EnhancedSecurityIssue } from '../types'
import {
  CompositeValidator,
  BackupManager,
  TelemetryCollector,
  FixPreviewGenerator,
  type ValidationResult,
  type FixPreview,
  type FixBackup,
} from './auto-fix-validation'

// ============================================================================
// Types and Interfaces
// ============================================================================

/**
 * Supported vulnerability types for auto-fix
 */
export type AutoFixableCWE =
  | 'CWE-89' // SQL Injection
  | 'CWE-78' // OS Command Injection
  | 'CWE-79' // XSS
  | 'CWE-798' // Hardcoded Credentials
  | 'CWE-327' // Weak Cryptographic Algorithm
  | 'CWE-22' // Path Traversal
  | 'CWE-611' // XXE
  | 'CWE-502' // Deserialization
  | 'CWE-918' // SSRF
  | 'CWE-601' // Open Redirect

/**
 * Result of an auto-fix operation
 */
export interface AutoFixResult {
  /** Whether the fix was successfully applied */
  success: boolean

  /** Original code before fix */
  originalCode: string

  /** Fixed code after transformation */
  fixedCode: string

  /** CWE ID of the vulnerability fixed */
  cweId: string

  /** Human-readable description of the fix */
  description: string

  /** Lines changed in the fix */
  linesChanged: number[]

  /** CVSS score of the vulnerability */
  cvssScore?: number

  /** Confidence level (0-1) in the fix */
  confidence: number

  /** Required imports to add */
  requiredImports: string[]

  /** Environment variables to add (for credential fixes) */
  envVarsToAdd?: string[]

  /** Warning messages if any */
  warnings: string[]

  /** Error message if fix failed */
  error?: string
}

/**
 * Context for applying fixes
 */
export interface FixContext {
  /** Programming language */
  language: string

  /** Framework if detected */
  framework?: string

  /** Full file content */
  fileContent: string

  /** File path */
  filePath: string

  /** Whether to create backup before fixing */
  createBackup?: boolean

  /** Whether to validate fix doesn't break syntax */
  validateSyntax?: boolean
}

/**
 * Batch fix result for multiple vulnerabilities
 */
export interface BatchFixResult {
  /** Total vulnerabilities processed */
  totalProcessed: number

  /** Successfully fixed count */
  successCount: number

  /** Failed fix count */
  failedCount: number

  /** Skipped (not auto-fixable) count */
  skippedCount: number

  /** Individual fix results */
  fixes: AutoFixResult[]

  /** Combined fixed file content */
  fixedContent: string

  /** All required imports */
  allRequiredImports: string[]

  /** All environment variables to add */
  allEnvVars: string[]
}

/**
 * Configuration profile modes
 */
export type FixProfileMode = 'safe' | 'balanced' | 'aggressive' | 'dry-run'

/**
 * Configuration for the auto-fix engine
 */
export interface AutoFixConfig {
  /** Maximum number of fixes to apply per file */
  maxFixesPerFile: number

  /** Minimum confidence threshold to apply fix (0-1) */
  minConfidence: number

  /** Whether to fix critical severity only */
  criticalOnly: boolean

  /** CWE types to auto-fix (empty = all supported) */
  enabledCWEs: AutoFixableCWE[]

  /** Whether to add comments explaining fixes */
  addExplanatoryComments: boolean

  /** Whether to preserve original code as comments */
  preserveOriginalAsComment: boolean

  /** Configuration profile mode */
  profileMode: FixProfileMode

  /** Whether to run in dry-run mode (preview only, no changes) */
  dryRun: boolean

  /** Whether to validate fixes before applying */
  validateFixes: boolean

  /** Whether to create backups before applying fixes */
  createBackups: boolean

  /** Whether to require approval for each fix */
  requireApproval: boolean

  /** Maximum CVSS score to auto-fix (higher scores may need manual review) */
  maxAutoFixCVSS: number

  /** Whether to apply fixes to test files */
  fixTestFiles: boolean

  /** Whether to apply fixes to generated files */
  fixGeneratedFiles: boolean

  /** Allowlist of file patterns to include */
  includePatterns: string[]

  /** Blocklist of file patterns to exclude */
  excludePatterns: string[]
}

/**
 * Default configuration
 */
export const DEFAULT_AUTO_FIX_CONFIG: AutoFixConfig = {
  maxFixesPerFile: 50,
  minConfidence: 0.7,
  criticalOnly: false,
  enabledCWEs: [],
  addExplanatoryComments: true,
  preserveOriginalAsComment: false,
  profileMode: 'balanced',
  dryRun: false,
  validateFixes: true,
  createBackups: true,
  requireApproval: false,
  maxAutoFixCVSS: 9.0,
  fixTestFiles: false,
  fixGeneratedFiles: false,
  includePatterns: [],
  excludePatterns: ['**/node_modules/**', '**/dist/**', '**/build/**', '**/.git/**'],
}

/**
 * Configuration profiles for different use cases
 */
export const CONFIG_PROFILES: Record<FixProfileMode, Partial<AutoFixConfig>> = {
  /**
   * Safe profile - Conservative fixes only
   * - High confidence threshold (0.9)
   * - Requires validation
   * - Creates backups
   * - Critical vulnerabilities only
   * - No test file modifications
   */
  safe: {
    minConfidence: 0.9,
    criticalOnly: true,
    validateFixes: true,
    createBackups: true,
    requireApproval: true,
    dryRun: false,
    maxAutoFixCVSS: 7.0,
    fixTestFiles: false,
    fixGeneratedFiles: false,
    addExplanatoryComments: true,
    preserveOriginalAsComment: true,
  },

  /**
   * Balanced profile - Standard fixing behavior
   * - Medium confidence threshold (0.75)
   * - Validation enabled
   * - Backups enabled
   * - All severity levels
   */
  balanced: {
    minConfidence: 0.75,
    criticalOnly: false,
    validateFixes: true,
    createBackups: true,
    requireApproval: false,
    dryRun: false,
    maxAutoFixCVSS: 9.0,
    fixTestFiles: false,
    fixGeneratedFiles: false,
    addExplanatoryComments: true,
    preserveOriginalAsComment: false,
  },

  /**
   * Aggressive profile - Apply more fixes
   * - Lower confidence threshold (0.6)
   * - Fixes test files
   * - Higher CVSS tolerance
   */
  aggressive: {
    minConfidence: 0.6,
    criticalOnly: false,
    validateFixes: true,
    createBackups: true,
    requireApproval: false,
    dryRun: false,
    maxAutoFixCVSS: 10.0,
    fixTestFiles: true,
    fixGeneratedFiles: false,
    addExplanatoryComments: false,
    preserveOriginalAsComment: false,
  },

  /**
   * Dry-run profile - Preview only, no changes
   * - No actual modifications
   * - Full validation
   * - Generates previews
   */
  'dry-run': {
    minConfidence: 0.0,
    criticalOnly: false,
    validateFixes: true,
    createBackups: false,
    requireApproval: false,
    dryRun: true,
    maxAutoFixCVSS: 10.0,
    fixTestFiles: true,
    fixGeneratedFiles: true,
    addExplanatoryComments: false,
    preserveOriginalAsComment: false,
  },
}

/**
 * Create a configuration with a specific profile
 */
export function createConfigWithProfile(
  profile: FixProfileMode,
  overrides: Partial<AutoFixConfig> = {}
): AutoFixConfig {
  return {
    ...DEFAULT_AUTO_FIX_CONFIG,
    ...CONFIG_PROFILES[profile],
    profileMode: profile,
    ...overrides,
  }
}

// ============================================================================
// Fix Templates System
// ============================================================================

/**
 * Fix template for common vulnerability patterns
 */
export interface FixTemplate {
  /** Template ID */
  id: string

  /** CWE this template applies to */
  cweId: AutoFixableCWE

  /** Languages this template supports */
  languages: string[]

  /** Pattern to match vulnerable code */
  pattern: RegExp

  /** Replacement template (uses $1, $2, etc. for capture groups) */
  replacement: string

  /** Required imports for this fix */
  imports: string[]

  /** Confidence level for this template */
  confidence: number

  /** Description of the fix */
  description: string

  /** Frameworks this template is optimized for */
  frameworks?: string[]
}

/**
 * Built-in fix templates for common patterns
 */
export const FIX_TEMPLATES: FixTemplate[] = [
  // SQL Injection Templates
  {
    id: 'sql-template-literal-js',
    cweId: 'CWE-89',
    languages: ['javascript', 'typescript'],
    pattern: /`SELECT\s+\*\s+FROM\s+(\w+)\s+WHERE\s+(\w+)\s*=\s*\$\{([^}]+)\}`/gi,
    replacement: "'SELECT * FROM $1 WHERE $2 = ?', [$3]",
    imports: [],
    confidence: 0.9,
    description: 'Convert template literal SQL to parameterized query',
  },
  {
    id: 'sql-concat-js',
    cweId: 'CWE-89',
    languages: ['javascript', 'typescript'],
    pattern: /(['"])SELECT\s+\*\s+FROM\s+(\w+)\s+WHERE\s+(\w+)\s*=\s*\1\s*\+\s*(\w+)/gi,
    replacement: "'SELECT * FROM $2 WHERE $3 = ?', [$4]",
    imports: [],
    confidence: 0.85,
    description: 'Convert string concatenation SQL to parameterized query',
  },
  {
    id: 'sql-fstring-python',
    cweId: 'CWE-89',
    languages: ['python'],
    pattern: /f(['"])SELECT\s+\*\s+FROM\s+(\w+)\s+WHERE\s+(\w+)\s*=\s*\{([^}]+)\}\1/gi,
    replacement: '"SELECT * FROM $2 WHERE $3 = %s", ($4,)',
    imports: [],
    confidence: 0.9,
    description: 'Convert f-string SQL to parameterized query',
  },

  // XSS Templates
  {
    id: 'xss-innerhtml-js',
    cweId: 'CWE-79',
    languages: ['javascript', 'typescript'],
    pattern: /\.innerHTML\s*=\s*([^;]+)/g,
    replacement: '.textContent = $1',
    imports: [],
    confidence: 0.95,
    description: 'Replace innerHTML with textContent',
  },
  {
    id: 'xss-react-dangerously',
    cweId: 'CWE-79',
    languages: ['javascript', 'typescript'],
    pattern: /dangerouslySetInnerHTML=\{\{\s*__html:\s*([^}]+)\s*\}\}/g,
    replacement: 'dangerouslySetInnerHTML={{__html: DOMPurify.sanitize($1)}}',
    imports: ["import DOMPurify from 'dompurify';"],
    confidence: 0.9,
    description: 'Sanitize React dangerouslySetInnerHTML',
    frameworks: ['react', 'next'],
  },

  // Hardcoded Credentials Templates
  {
    id: 'creds-password-js',
    cweId: 'CWE-798',
    languages: ['javascript', 'typescript'],
    pattern: /password\s*[:=]\s*['"]([^'"]+)['"]/gi,
    replacement: 'password: process.env.PASSWORD',
    imports: [],
    confidence: 0.95,
    description: 'Move password to environment variable',
  },
  {
    id: 'creds-apikey-js',
    cweId: 'CWE-798',
    languages: ['javascript', 'typescript'],
    pattern: /api[_-]?key\s*[:=]\s*['"]([^'"]+)['"]/gi,
    replacement: 'apiKey: process.env.API_KEY',
    imports: [],
    confidence: 0.95,
    description: 'Move API key to environment variable',
  },

  // Command Injection Templates
  {
    id: 'cmd-exec-js',
    cweId: 'CWE-78',
    languages: ['javascript', 'typescript'],
    pattern: /exec\(([^,]+),/g,
    replacement: 'execFile($1, [],',
    imports: ["import { execFile } from 'child_process';"],
    confidence: 0.8,
    description: 'Replace exec with execFile',
  },
  {
    id: 'cmd-shell-python',
    cweId: 'CWE-78',
    languages: ['python'],
    pattern: /shell\s*=\s*True/g,
    replacement: 'shell=False',
    imports: ['import shlex'],
    confidence: 0.85,
    description: 'Disable shell execution in subprocess',
  },

  // Weak Crypto Templates
  {
    id: 'crypto-md5-js',
    cweId: 'CWE-327',
    languages: ['javascript', 'typescript'],
    pattern: /createHash\(['"]md5['"]\)/gi,
    replacement: "createHash('sha256')",
    imports: [],
    confidence: 0.95,
    description: 'Replace MD5 with SHA-256',
  },
  {
    id: 'crypto-sha1-js',
    cweId: 'CWE-327',
    languages: ['javascript', 'typescript'],
    pattern: /createHash\(['"]sha1['"]\)/gi,
    replacement: "createHash('sha256')",
    imports: [],
    confidence: 0.95,
    description: 'Replace SHA-1 with SHA-256',
  },
]

/**
 * Fix template registry for managing templates
 */
export class FixTemplateRegistry {
  private templates: Map<string, FixTemplate> = new Map()

  constructor(initialTemplates: FixTemplate[] = FIX_TEMPLATES) {
    for (const template of initialTemplates) {
      this.templates.set(template.id, template)
    }
  }

  /**
   * Register a new template
   */
  register(template: FixTemplate): void {
    this.templates.set(template.id, template)
  }

  /**
   * Get templates for a specific CWE and language
   */
  getTemplates(cweId: AutoFixableCWE, language: string, framework?: string): FixTemplate[] {
    return Array.from(this.templates.values()).filter(t => {
      if (t.cweId !== cweId) return false
      if (!t.languages.includes(language.toLowerCase())) return false
      if (framework && t.frameworks && !t.frameworks.includes(framework.toLowerCase())) {
        return false
      }
      return true
    })
  }

  /**
   * Apply a template to code
   */
  applyTemplate(template: FixTemplate, code: string): {
    success: boolean
    fixedCode: string
    confidence: number
  } {
    if (!template.pattern.test(code)) {
      return { success: false, fixedCode: code, confidence: 0 }
    }

    // Reset regex lastIndex for global patterns
    template.pattern.lastIndex = 0

    const fixedCode = code.replace(template.pattern, template.replacement)
    return {
      success: fixedCode !== code,
      fixedCode,
      confidence: template.confidence,
    }
  }
}

// ============================================================================
// Interactive Mode Types
// ============================================================================

/**
 * Fix approval request for interactive mode
 */
export interface FixApprovalRequest {
  /** Unique request ID */
  id: string

  /** The proposed fix */
  fix: AutoFixResult

  /** Fix preview with diff */
  preview: FixPreview

  /** Validation result */
  validation: ValidationResult

  /** File context */
  context: FixContext

  /** Timestamp */
  timestamp: Date
}

/**
 * Fix approval response
 */
export interface FixApprovalResponse {
  /** Request ID */
  requestId: string

  /** Whether the fix was approved */
  approved: boolean

  /** User comment/reason */
  comment?: string

  /** Modified fix code (if user edited) */
  modifiedFix?: string
}

/**
 * Interactive mode handler callback
 */
export type ApprovalHandler = (request: FixApprovalRequest) => Promise<FixApprovalResponse>

// ============================================================================
// Auto-Fix Engine Implementation
// ============================================================================

/**
 * Auto-Fix Engine for automatically applying security vulnerability fixes
 */
export class AutoFixEngine {
  private config: AutoFixConfig
  private fixStrategies: Map<AutoFixableCWE, FixStrategy>
  private validator: CompositeValidator
  private backupManager: BackupManager
  private telemetry: TelemetryCollector
  private previewGenerator: FixPreviewGenerator
  private templateRegistry: FixTemplateRegistry
  private approvalHandler?: ApprovalHandler
  private pendingApprovals: Map<string, FixApprovalRequest> = new Map()

  constructor(config: Partial<AutoFixConfig> = {}) {
    this.config = { ...DEFAULT_AUTO_FIX_CONFIG, ...config }
    this.fixStrategies = new Map()
    this.validator = new CompositeValidator()
    this.backupManager = new BackupManager()
    this.telemetry = new TelemetryCollector()
    this.previewGenerator = new FixPreviewGenerator()
    this.templateRegistry = new FixTemplateRegistry()
    this.initializeStrategies()
  }

  /**
   * Set the approval handler for interactive mode
   */
  setApprovalHandler(handler: ApprovalHandler): void {
    this.approvalHandler = handler
  }

  /**
   * Get telemetry summary
   */
  getTelemetrySummary() {
    return this.telemetry.getSummary()
  }

  /**
   * Get backup manager for rollback operations
   */
  getBackupManager(): BackupManager {
    return this.backupManager
  }

  /**
   * Register a custom fix template
   */
  registerTemplate(template: FixTemplate): void {
    this.templateRegistry.register(template)
  }

  /**
   * Create engine with a specific profile
   */
  static withProfile(profile: FixProfileMode, overrides: Partial<AutoFixConfig> = {}): AutoFixEngine {
    return new AutoFixEngine(createConfigWithProfile(profile, overrides))
  }

  /**
   * Initialize fix strategies for each CWE type
   */
  private initializeStrategies(): void {
    this.fixStrategies.set('CWE-89', new SQLInjectionFixStrategy())
    this.fixStrategies.set('CWE-78', new CommandInjectionFixStrategy())
    this.fixStrategies.set('CWE-79', new XSSFixStrategy())
    this.fixStrategies.set('CWE-798', new HardcodedCredentialsFixStrategy())
    this.fixStrategies.set('CWE-327', new WeakCryptoFixStrategy())
    this.fixStrategies.set('CWE-22', new PathTraversalFixStrategy())
    this.fixStrategies.set('CWE-611', new XXEFixStrategy())
    this.fixStrategies.set('CWE-502', new DeserializationFixStrategy())
    this.fixStrategies.set('CWE-918', new SSRFFixStrategy())
    this.fixStrategies.set('CWE-601', new OpenRedirectFixStrategy())
  }

  /**
   * Check if a CWE type is auto-fixable
   */
  isAutoFixable(cweId: string): boolean {
    const supportedCWEs: AutoFixableCWE[] = [
      'CWE-89',
      'CWE-78',
      'CWE-79',
      'CWE-798',
      'CWE-327',
      'CWE-22',
      'CWE-611',
      'CWE-502',
      'CWE-918',
      'CWE-601',
    ]

    if (this.config.enabledCWEs.length > 0) {
      return this.config.enabledCWEs.includes(cweId as AutoFixableCWE)
    }

    return supportedCWEs.includes(cweId as AutoFixableCWE)
  }

  /**
   * Generate a preview for a fix without applying it
   */
  async previewFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: FixContext
  ): Promise<{ fix: AutoFixResult; preview: FixPreview; validation: ValidationResult } | null> {
    const cweId = this.extractCWEId(issue)

    if (!this.isAutoFixable(cweId)) {
      return null
    }

    const strategy = this.fixStrategies.get(cweId as AutoFixableCWE)
    if (!strategy) {
      return null
    }

    try {
      const fix = await strategy.applyFix(issue, context)
      if (!fix.success) {
        return null
      }

      const validation = await this.validator.validate(fix, context)
      const preview = this.previewGenerator.generatePreview(fix, context, validation)

      return { fix, preview, validation }
    } catch {
      return null
    }
  }

  /**
   * Rollback a previously applied fix
   */
  rollbackFix(backupId: string): { success: boolean; originalContent?: string; error?: string } {
    const backup = this.backupManager.getBackup(backupId)
    if (!backup) {
      return { success: false, error: `Backup ${backupId} not found` }
    }

    const result = this.backupManager.restore(backupId)
    if (result.success) {
      // Record telemetry for the rollback
      this.telemetry.recordUserFeedback(backupId, false, false, true)
      return { success: true, originalContent: backup.originalContent }
    }

    return { success: false, error: result.error }
  }

  /**
   * Apply a single fix for a vulnerability
   */
  async applyFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: FixContext
  ): Promise<AutoFixResult & { backupId?: string; validation?: ValidationResult; preview?: FixPreview }> {
    const startTime = Date.now()
    const cweId = this.extractCWEId(issue)

    if (!this.isAutoFixable(cweId)) {
      return {
        success: false,
        originalCode: '',
        fixedCode: '',
        cweId,
        description: `CWE ${cweId} is not supported for auto-fix`,
        linesChanged: [],
        confidence: 0,
        requiredImports: [],
        warnings: [],
        error: `Unsupported CWE type: ${cweId}`,
      }
    }

    // Check file exclusion patterns
    if (this.shouldExcludeFile(context.filePath)) {
      return {
        success: false,
        originalCode: '',
        fixedCode: '',
        cweId,
        description: `File excluded by pattern`,
        linesChanged: [],
        confidence: 0,
        requiredImports: [],
        warnings: [],
        error: `File ${context.filePath} is excluded by configuration`,
      }
    }

    const strategy = this.fixStrategies.get(cweId as AutoFixableCWE)
    if (!strategy) {
      return {
        success: false,
        originalCode: '',
        fixedCode: '',
        cweId,
        description: `No fix strategy found for ${cweId}`,
        linesChanged: [],
        confidence: 0,
        requiredImports: [],
        warnings: [],
        error: `No fix strategy for ${cweId}`,
      }
    }

    try {
      // Try template-based fix first for higher confidence
      let result = await this.tryTemplateFix(issue, context, cweId as AutoFixableCWE)

      // Fall back to strategy-based fix
      if (!result || !result.success) {
        result = await strategy.applyFix(issue, context)
      }

      // Check confidence threshold
      if (result.confidence < this.config.minConfidence) {
        return {
          ...result,
          success: false,
          warnings: [
            ...result.warnings,
            `Confidence ${result.confidence.toFixed(2)} below threshold ${this.config.minConfidence}`,
          ],
        }
      }

      // Validate the fix if enabled
      let validation: ValidationResult | undefined
      if (this.config.validateFixes) {
        validation = await this.validator.validate(result, context)

        if (!validation.isValid) {
          return {
            ...result,
            success: false,
            warnings: [
              ...result.warnings,
              ...validation.errors.map(e => e.message),
            ],
            error: 'Fix failed validation',
            validation,
          }
        }

        // Adjust confidence based on validation
        result.confidence = Math.max(
          0,
          Math.min(1, result.confidence + validation.confidenceAdjustment)
        )
      }

      // Generate preview
      const preview = this.previewGenerator.generatePreview(
        result,
        context,
        validation || {
          isValid: true,
          syntaxValid: true,
          hasChanges: true,
          noNewIssues: true,
          errors: [],
          warnings: [],
          confidenceAdjustment: 0,
        }
      )

      // If dry-run mode, don't actually apply the fix
      if (this.config.dryRun) {
        return {
          ...result,
          success: true,
          warnings: [...result.warnings, 'Dry-run mode: fix not applied'],
          validation,
          preview,
        }
      }

      // If interactive mode and approval required, request approval
      if (this.config.requireApproval && this.approvalHandler) {
        const approvalRequest: FixApprovalRequest = {
          id: `approval-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
          fix: result,
          preview,
          validation: validation || {
            isValid: true,
            syntaxValid: true,
            hasChanges: true,
            noNewIssues: true,
            errors: [],
            warnings: [],
            confidenceAdjustment: 0,
          },
          context,
          timestamp: new Date(),
        }

        this.pendingApprovals.set(approvalRequest.id, approvalRequest)

        const response = await this.approvalHandler(approvalRequest)
        this.pendingApprovals.delete(approvalRequest.id)

        if (!response.approved) {
          return {
            ...result,
            success: false,
            warnings: [...result.warnings, `Fix rejected: ${response.comment || 'No reason provided'}`],
            validation,
            preview,
          }
        }

        // Use modified fix if provided
        if (response.modifiedFix) {
          result.fixedCode = response.modifiedFix
        }
      }

      // Create backup before applying
      let backupId: string | undefined
      if (this.config.createBackups) {
        const backup = this.backupManager.createBackup(
          context.filePath,
          context.fileContent,
          result
        )
        backupId = backup.id
      }

      // Add explanatory comments if configured
      if (this.config.addExplanatoryComments && result.success) {
        result.fixedCode = this.addExplanatoryComment(result, context.language)
      }

      // Preserve original as comment if configured
      if (this.config.preserveOriginalAsComment && result.success) {
        result.fixedCode = this.addOriginalAsComment(result, context.language)
      }

      // Record telemetry
      const timeTaken = Date.now() - startTime
      this.telemetry.recordFix(result, context, timeTaken, strategy.constructor.name)

      return {
        ...result,
        backupId,
        validation,
        preview,
      }
    } catch (error) {
      return {
        success: false,
        originalCode: '',
        fixedCode: '',
        cweId,
        description: `Fix failed for ${cweId}`,
        linesChanged: [],
        confidence: 0,
        requiredImports: [],
        warnings: [],
        error: error instanceof Error ? error.message : 'Unknown error',
      }
    }
  }

  /**
   * Try to apply a template-based fix
   */
  private async tryTemplateFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: FixContext,
    cweId: AutoFixableCWE
  ): Promise<AutoFixResult | null> {
    const { line } = this.extractIssueInfo(issue)
    const originalCode = this.getLineContent(context.fileContent, line)

    const templates = this.templateRegistry.getTemplates(
      cweId,
      context.language,
      context.framework
    )

    for (const template of templates) {
      const result = this.templateRegistry.applyTemplate(template, originalCode)

      if (result.success) {
        return {
          success: true,
          originalCode,
          fixedCode: result.fixedCode,
          cweId,
          description: template.description,
          linesChanged: [line],
          confidence: result.confidence,
          requiredImports: template.imports,
          warnings: [],
        }
      }
    }

    return null
  }

  /**
   * Check if a file should be excluded based on patterns
   */
  private shouldExcludeFile(filePath: string): boolean {
    const normalizedPath = filePath.replace(/\\/g, '/')

    // Check exclude patterns
    for (const pattern of this.config.excludePatterns) {
      if (this.matchPattern(normalizedPath, pattern)) {
        return true
      }
    }

    // Check include patterns (if specified, file must match at least one)
    if (this.config.includePatterns.length > 0) {
      const matchesInclude = this.config.includePatterns.some(pattern =>
        this.matchPattern(normalizedPath, pattern)
      )
      if (!matchesInclude) {
        return true
      }
    }

    // Check test files
    if (!this.config.fixTestFiles) {
      if (
        normalizedPath.includes('/test/') ||
        normalizedPath.includes('/tests/') ||
        normalizedPath.includes('/__tests__/') ||
        normalizedPath.includes('.test.') ||
        normalizedPath.includes('.spec.')
      ) {
        return true
      }
    }

    // Check generated files
    if (!this.config.fixGeneratedFiles) {
      if (
        normalizedPath.includes('/generated/') ||
        normalizedPath.includes('.generated.') ||
        normalizedPath.includes('.g.')
      ) {
        return true
      }
    }

    return false
  }

  /**
   * Simple glob pattern matching
   */
  private matchPattern(path: string, pattern: string): boolean {
    const regexPattern = pattern
      .replace(/\*\*/g, '.*')
      .replace(/\*/g, '[^/]*')
      .replace(/\?/g, '.')

    return new RegExp(`^${regexPattern}$`).test(path)
  }

  /**
   * Get line content from file
   */
  private getLineContent(content: string, lineNumber: number): string {
    const lines = content.split('\n')
    return lines[lineNumber - 1] || ''
  }

  /**
   * Extract issue info helper
   */
  private extractIssueInfo(issue: EnhancedSecurityIssue | RuleViolation): {
    line: number
    evidence: string
    cweId: string
  } {
    if ('line' in issue && 'pattern' in issue) {
      // EnhancedSecurityIssue
      return {
        line: issue.line,
        evidence: issue.pattern || '',
        cweId: issue.cweId || '',
      }
    }
    // RuleViolation
    return {
      line: issue.location.line,
      evidence: issue.evidence || '',
      cweId: issue.rule?.cweId || '',
    }
  }

  /**
   * Add original code as comment
   */
  private addOriginalAsComment(result: AutoFixResult, language: string): string {
    const commentStart = this.getCommentStart(language)
    const commentEnd = this.getCommentEnd(language)

    const originalComment = `${commentStart} ORIGINAL CODE (before security fix):\n${result.originalCode}\n${commentEnd}\n`
    return originalComment + result.fixedCode
  }

  /**
   * Apply fixes for multiple vulnerabilities in a file
   */
  async applyBatchFixes(
    issues: (EnhancedSecurityIssue | RuleViolation)[],
    context: FixContext
  ): Promise<BatchFixResult> {
    const fixes: AutoFixResult[] = []
    let currentContent = context.fileContent
    let successCount = 0
    let failedCount = 0
    let skippedCount = 0
    const allImports = new Set<string>()
    const allEnvVars = new Set<string>()

    // Sort issues by line number (descending) to apply fixes from bottom to top
    const sortedIssues = [...issues].sort((a, b) => {
      const lineA = 'line' in a ? a.line : a.location.line
      const lineB = 'line' in b ? b.line : b.location.line
      return lineB - lineA
    })

    // Limit fixes per file
    const issuesToFix = sortedIssues.slice(0, this.config.maxFixesPerFile)

    for (const issue of issuesToFix) {
      const cweId = this.extractCWEId(issue)

      if (!this.isAutoFixable(cweId)) {
        skippedCount++
        continue
      }

      // Filter by severity if configured
      if (this.config.criticalOnly) {
        const severity =
          'severity' in issue ? issue.severity : issue.rule?.severity
        if (severity !== 'critical') {
          skippedCount++
          continue
        }
      }

      const fixContext: FixContext = {
        ...context,
        fileContent: currentContent,
      }

      const result = await this.applyFix(issue, fixContext)
      fixes.push(result)

      if (result.success) {
        successCount++
        currentContent = this.applyFixToContent(currentContent, result, issue)
        result.requiredImports.forEach(imp => allImports.add(imp))
        result.envVarsToAdd?.forEach(env => allEnvVars.add(env))
      } else {
        failedCount++
      }
    }

    // Add all required imports at the top of the file
    if (allImports.size > 0) {
      currentContent = this.addImportsToContent(
        currentContent,
        Array.from(allImports),
        context.language
      )
    }

    return {
      totalProcessed: issues.length,
      successCount,
      failedCount,
      skippedCount,
      fixes,
      fixedContent: currentContent,
      allRequiredImports: Array.from(allImports),
      allEnvVars: Array.from(allEnvVars),
    }
  }

  /**
   * Extract CWE ID from issue
   */
  private extractCWEId(issue: EnhancedSecurityIssue | RuleViolation): string {
    if ('cweId' in issue && issue.cweId) {
      return issue.cweId
    }
    if ('rule' in issue && issue.rule?.cweId) {
      return issue.rule.cweId
    }
    if ('type' in issue) {
      // Try to extract from type like "SQL Injection (CWE-89)"
      const match = issue.type.match(/CWE-\d+/)
      if (match) return match[0]
    }
    return ''
  }

  /**
   * Add explanatory comment to fixed code
   */
  private addExplanatoryComment(
    result: AutoFixResult,
    language: string
  ): string {
    const commentStart = this.getCommentStart(language)
    const commentEnd = this.getCommentEnd(language)

    const comment = `${commentStart} SECURITY FIX: ${result.cweId} - ${result.description} ${commentEnd}\n`
    return comment + result.fixedCode
  }

  /**
   * Get language-specific comment start
   */
  private getCommentStart(language: string): string {
    const blockCommentLangs = [
      'java',
      'javascript',
      'typescript',
      'csharp',
      'c',
      'cpp',
      'php',
      'go',
    ]
    if (blockCommentLangs.includes(language.toLowerCase())) {
      return '/*'
    }
    if (
      language.toLowerCase() === 'python' ||
      language.toLowerCase() === 'ruby'
    ) {
      return '#'
    }
    return '//'
  }

  /**
   * Get language-specific comment end
   */
  private getCommentEnd(language: string): string {
    const blockCommentLangs = [
      'java',
      'javascript',
      'typescript',
      'csharp',
      'c',
      'cpp',
      'php',
      'go',
    ]
    if (blockCommentLangs.includes(language.toLowerCase())) {
      return '*/'
    }
    return ''
  }

  /**
   * Apply fix to content at the correct location
   */
  private applyFixToContent(
    content: string,
    result: AutoFixResult,
    issue: EnhancedSecurityIssue | RuleViolation
  ): string {
    if (!result.success || !result.originalCode || !result.fixedCode) {
      return content
    }

    // Replace the original code with the fixed code
    return content.replace(result.originalCode, result.fixedCode)
  }

  /**
   * Add imports to file content
   */
  private addImportsToContent(
    content: string,
    imports: string[],
    language: string
  ): string {
    const importSection = imports.join('\n') + '\n\n'

    // Find the best position to add imports
    const lines = content.split('\n')

    if (language === 'python') {
      // Add after any existing imports or at the top
      const lastImportIndex = lines.findLastIndex(
        line => line.startsWith('import ') || line.startsWith('from ')
      )
      if (lastImportIndex >= 0) {
        lines.splice(lastImportIndex + 1, 0, ...imports)
        return lines.join('\n')
      }
    }

    if (['javascript', 'typescript'].includes(language)) {
      // Add after existing imports
      const lastImportIndex = lines.findLastIndex(
        line =>
          line.startsWith('import ') ||
          (line.startsWith('const ') && line.includes('require('))
      )
      if (lastImportIndex >= 0) {
        lines.splice(lastImportIndex + 1, 0, ...imports)
        return lines.join('\n')
      }
    }

    // Default: add at the top
    return importSection + content
  }
}

// ============================================================================
// Fix Strategy Interface and Base Implementation
// ============================================================================

/**
 * Interface for CWE-specific fix strategies
 */
interface FixStrategy {
  applyFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: FixContext
  ): Promise<AutoFixResult>
}

/**
 * Base class for fix strategies with common utilities
 */
abstract class BaseFixStrategy implements FixStrategy {
  abstract applyFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: FixContext
  ): Promise<AutoFixResult>

  protected getLineContent(content: string, lineNumber: number): string {
    const lines = content.split('\n')
    return lines[lineNumber - 1] || ''
  }

  protected getCodeContext(
    content: string,
    lineNumber: number,
    contextLines: number = 2
  ): string {
    const lines = content.split('\n')
    const start = Math.max(0, lineNumber - contextLines - 1)
    const end = Math.min(lines.length, lineNumber + contextLines)
    return lines.slice(start, end).join('\n')
  }

  protected extractIssueInfo(issue: EnhancedSecurityIssue | RuleViolation): {
    line: number
    evidence: string
    cweId: string
  } {
    if ('line' in issue && 'pattern' in issue) {
      // EnhancedSecurityIssue
      return {
        line: issue.line,
        evidence: issue.pattern || '',
        cweId: issue.cweId || '',
      }
    }
    // RuleViolation
    return {
      line: issue.location.line,
      evidence: issue.evidence || '',
      cweId: issue.rule?.cweId || '',
    }
  }
}

// ============================================================================
// SQL Injection Fix Strategy (CWE-89)
// ============================================================================

import { SQLQueryAnalyzer, generateParameterizedQuery as astGenerateParameterizedQuery } from './ast-parser'

class SQLInjectionFixStrategy extends BaseFixStrategy {
  private sqlAnalyzer = new SQLQueryAnalyzer()

  async applyFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: FixContext
  ): Promise<AutoFixResult> {
    const { line, evidence } = this.extractIssueInfo(issue)
    const originalCode = this.getLineContent(context.fileContent, line)

    // Try AST-based analysis first for more accurate detection
    const queries = this.sqlAnalyzer.analyzeSQLQueries(context.fileContent, context.language)
    const relevantQuery = queries.find(q => q.line === line)

    if (relevantQuery && !relevantQuery.isSafe) {
      // Use AST-based fix generation
      const astFix = astGenerateParameterizedQuery(relevantQuery, context.language)

      return {
        success: true,
        originalCode,
        fixedCode: astFix.fixedCode,
        cweId: 'CWE-89',
        description: `AST-based fix: ${relevantQuery.reason}`,
        linesChanged: [line],
        confidence: astFix.confidence,
        requiredImports: astFix.imports,
        warnings: [],
      }
    }

    // Fallback to regex-based fix if AST analysis doesn't find the issue
    const { fixedCode, imports } = this.generateParameterizedQuery(
      originalCode,
      context.language
    )

    return {
      success: fixedCode !== originalCode,
      originalCode,
      fixedCode,
      cweId: 'CWE-89',
      description: 'Converted string concatenation to parameterized query (regex-based)',
      linesChanged: [line],
      confidence: 0.70, // Lower confidence for regex-based fixes
      requiredImports: imports,
      warnings: ['Regex-based fix - manual review recommended'],
    }
  }

  private generateParameterizedQuery(
    code: string,
    language: string
  ): { fixedCode: string; imports: string[] } {
    let fixedCode = code
    const imports: string[] = []

    // JavaScript/TypeScript patterns
    if (['javascript', 'typescript'].includes(language)) {
      // Template literal: `SELECT * FROM users WHERE id = ${userId}`
      const templateMatch = code.match(/`([^`]*)\$\{([^}]+)\}([^`]*)`/)
      if (templateMatch) {
        const [_, before, param, after] = templateMatch
        fixedCode = code.replace(
          /`([^`]*)\$\{([^}]+)\}([^`]*)`/,
          `'${before}$1${after}', [${param}]`
        )
        return { fixedCode, imports }
      }

      // String concatenation: "SELECT * FROM users WHERE id = " + userId
      const concatMatch = code.match(/(['"])(.*?)\1\s*\+\s*(\w+)/)
      if (concatMatch) {
        const [_, quote, sql, param] = concatMatch
        fixedCode = code.replace(
          /(['"])(.*?)\1\s*\+\s*(\w+)/,
          `'${sql}$1', [${param}]`
        )
        return { fixedCode, imports }
      }
    }

    // Python patterns
    if (language === 'python') {
      // f-string: f"SELECT * FROM users WHERE id = {user_id}"
      const fstringMatch = code.match(/f(['"])(.*?)\{([^}]+)\}(.*?)\1/)
      if (fstringMatch) {
        const [_, quote, before, param, after] = fstringMatch
        fixedCode = code.replace(
          /f(['"])(.*?)\{([^}]+)\}(.*?)\1/,
          `"${before}%s${after}", (${param},)`
        )
        return { fixedCode, imports }
      }

      // % formatting: "SELECT * FROM users WHERE id = %s" % user_id
      // Already safe if using tuple, but check for direct string
      if (code.includes('%s') && !code.includes('(') && !code.includes(',')) {
        fixedCode = code.replace(/(['"].*?['"])\s*%\s*(\w+)/, '$1 % ($2,)')
        return { fixedCode, imports }
      }
    }

    // Java patterns
    if (language === 'java') {
      // String concatenation: "SELECT * FROM users WHERE id = " + userId
      const concatMatch = code.match(/(['"])(.*?)\1\s*\+\s*(\w+)/)
      if (concatMatch) {
        fixedCode = code
          .replace(/Statement/, 'PreparedStatement')
          .replace(
            /\.executeQuery\([^)]+\)/,
            '.setString(1, $3); ps.executeQuery()'
          )
        imports.push('import java.sql.PreparedStatement;')
        return { fixedCode, imports }
      }
    }

    return { fixedCode, imports }
  }
}

// ============================================================================
// Command Injection Fix Strategy (CWE-78)
// ============================================================================

class CommandInjectionFixStrategy extends BaseFixStrategy {
  async applyFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: FixContext
  ): Promise<AutoFixResult> {
    const { line } = this.extractIssueInfo(issue)
    const originalCode = this.getLineContent(context.fileContent, line)

    const { fixedCode, imports } = this.sanitizeCommandExecution(
      originalCode,
      context.language
    )

    return {
      success: fixedCode !== originalCode,
      originalCode,
      fixedCode,
      cweId: 'CWE-78',
      description: 'Added input sanitization for command execution',
      linesChanged: [line],
      confidence: 0.8,
      requiredImports: imports,
      warnings: ['Manual review recommended for command injection fixes'],
    }
  }

  private sanitizeCommandExecution(
    code: string,
    language: string
  ): { fixedCode: string; imports: string[] } {
    let fixedCode = code
    const imports: string[] = []

    if (['javascript', 'typescript'].includes(language)) {
      // child_process.exec -> child_process.execFile with array args
      if (code.includes('exec(') || code.includes('execSync(')) {
        fixedCode = code
          .replace(/exec\(([^,]+),/, 'execFile($1, [],')
          .replace(/execSync\(([^,]+),/, 'execFileSync($1, [],')
        imports.push("import { execFile, execFileSync } from 'child_process';")
      }
    }

    if (language === 'python') {
      // subprocess.call with shell=True -> shell=False with list args
      if (code.includes('shell=True') || code.includes('shell = True')) {
        fixedCode = code
          .replace(/shell\s*=\s*True/, 'shell=False')
          .replace(
            /subprocess\.call\(([^,]+),/,
            'subprocess.call(shlex.split($1),'
          )
        imports.push('import shlex')
      }
    }

    return { fixedCode, imports }
  }
}

// ============================================================================
// XSS Fix Strategy (CWE-79)
// ============================================================================

class XSSFixStrategy extends BaseFixStrategy {
  async applyFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: FixContext
  ): Promise<AutoFixResult> {
    const { line } = this.extractIssueInfo(issue)
    const originalCode = this.getLineContent(context.fileContent, line)

    const { fixedCode, imports } = this.addOutputEncoding(
      originalCode,
      context.language
    )

    return {
      success: fixedCode !== originalCode,
      originalCode,
      fixedCode,
      cweId: 'CWE-79',
      description: 'Added output encoding to prevent XSS',
      linesChanged: [line],
      confidence: 0.9,
      requiredImports: imports,
      warnings: [],
    }
  }

  private addOutputEncoding(
    code: string,
    language: string
  ): { fixedCode: string; imports: string[] } {
    let fixedCode = code
    const imports: string[] = []

    if (['javascript', 'typescript'].includes(language)) {
      // innerHTML = userInput -> textContent = userInput
      if (code.includes('innerHTML')) {
        fixedCode = code.replace(/\.innerHTML\s*=/, '.textContent =')
        return { fixedCode, imports }
      }

      // document.write -> Use DOMPurify
      if (code.includes('document.write')) {
        fixedCode = code.replace(
          /document\.write\(([^)]+)\)/,
          'document.write(DOMPurify.sanitize($1))'
        )
        imports.push("import DOMPurify from 'dompurify';")
        return { fixedCode, imports }
      }

      // React dangerouslySetInnerHTML -> Use DOMPurify
      if (code.includes('dangerouslySetInnerHTML')) {
        fixedCode = code.replace(
          /dangerouslySetInnerHTML=\{\{__html:\s*([^}]+)\}\}/,
          'dangerouslySetInnerHTML={{__html: DOMPurify.sanitize($1)}}'
        )
        imports.push("import DOMPurify from 'dompurify';")
        return { fixedCode, imports }
      }
    }

    if (language === 'python') {
      // Jinja2: {{ user_input }} -> {{ user_input | e }}
      if (
        code.includes('{{') &&
        !code.includes('| e') &&
        !code.includes('|e')
      ) {
        fixedCode = code.replace(/\{\{\s*([^}|]+)\s*\}\}/, '{{ $1 | e }}')
        return { fixedCode, imports }
      }
    }

    if (language === 'php') {
      // echo $input -> echo htmlspecialchars($input)
      if (code.includes('echo') && !code.includes('htmlspecialchars')) {
        fixedCode = code.replace(
          /echo\s+(\$\w+)/,
          "echo htmlspecialchars($1, ENT_QUOTES, 'UTF-8')"
        )
        return { fixedCode, imports }
      }
    }

    return { fixedCode, imports }
  }
}

// ============================================================================
// Hardcoded Credentials Fix Strategy (CWE-798)
// ============================================================================

class HardcodedCredentialsFixStrategy extends BaseFixStrategy {
  async applyFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: FixContext
  ): Promise<AutoFixResult> {
    const { line } = this.extractIssueInfo(issue)
    const originalCode = this.getLineContent(context.fileContent, line)

    const { fixedCode, envVar, imports } = this.moveToEnvironmentVariable(
      originalCode,
      context.language
    )

    return {
      success: fixedCode !== originalCode,
      originalCode,
      fixedCode,
      cweId: 'CWE-798',
      description: 'Moved hardcoded credentials to environment variables',
      linesChanged: [line],
      confidence: 0.95,
      requiredImports: imports,
      envVarsToAdd: envVar ? [envVar] : [],
      warnings: ['Remember to add the environment variable to your .env file'],
    }
  }

  private moveToEnvironmentVariable(
    code: string,
    language: string
  ): { fixedCode: string; envVar?: string; imports: string[] } {
    let fixedCode = code
    const imports: string[] = []
    let envVar: string | undefined

    // Detect credential patterns
    const patterns = [
      { regex: /password\s*[:=]\s*['"]([^'"]+)['"]/i, name: 'PASSWORD' },
      { regex: /api[_-]?key\s*[:=]\s*['"]([^'"]+)['"]/i, name: 'API_KEY' },
      { regex: /secret\s*[:=]\s*['"]([^'"]+)['"]/i, name: 'SECRET' },
      { regex: /token\s*[:=]\s*['"]([^'"]+)['"]/i, name: 'TOKEN' },
      {
        regex: /aws[_-]?secret\s*[:=]\s*['"]([^'"]+)['"]/i,
        name: 'AWS_SECRET',
      },
    ]

    for (const pattern of patterns) {
      const match = code.match(pattern.regex)
      if (match) {
        envVar = pattern.name

        if (['javascript', 'typescript'].includes(language)) {
          fixedCode = code.replace(
            pattern.regex,
            `${pattern.name.toLowerCase()}: process.env.${pattern.name}`
          )
        } else if (language === 'python') {
          fixedCode = code.replace(
            pattern.regex,
            `${pattern.name.toLowerCase()} = os.environ.get('${pattern.name}')`
          )
          imports.push('import os')
        } else if (language === 'java') {
          fixedCode = code.replace(
            pattern.regex,
            `${pattern.name.toLowerCase()} = System.getenv("${pattern.name}")`
          )
        } else if (language === 'php') {
          fixedCode = code.replace(
            pattern.regex,
            `$${pattern.name.toLowerCase()} = getenv('${pattern.name}')`
          )
        }

        break
      }
    }

    return { fixedCode, envVar, imports }
  }
}

// ============================================================================
// Weak Crypto Fix Strategy (CWE-327)
// ============================================================================

class WeakCryptoFixStrategy extends BaseFixStrategy {
  async applyFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: FixContext
  ): Promise<AutoFixResult> {
    const { line } = this.extractIssueInfo(issue)
    const originalCode = this.getLineContent(context.fileContent, line)

    const { fixedCode, imports } = this.upgradeToSecureAlgorithm(
      originalCode,
      context.language
    )

    return {
      success: fixedCode !== originalCode,
      originalCode,
      fixedCode,
      cweId: 'CWE-327',
      description: 'Upgraded to secure cryptographic algorithm',
      linesChanged: [line],
      confidence: 0.9,
      requiredImports: imports,
      warnings: [],
    }
  }

  private upgradeToSecureAlgorithm(
    code: string,
    language: string
  ): { fixedCode: string; imports: string[] } {
    let fixedCode = code
    const imports: string[] = []

    // Replace weak algorithms with secure ones
    const replacements = [
      { weak: /['"]md5['"]/gi, secure: "'sha256'" },
      { weak: /['"]sha1['"]/gi, secure: "'sha256'" },
      { weak: /['"]des['"]/gi, secure: "'aes-256-gcm'" },
      { weak: /['"]3des['"]/gi, secure: "'aes-256-gcm'" },
      { weak: /['"]rc4['"]/gi, secure: "'aes-256-gcm'" },
      { weak: /createHash\(['"]md5['"]\)/gi, secure: "createHash('sha256')" },
      { weak: /createHash\(['"]sha1['"]\)/gi, secure: "createHash('sha256')" },
      {
        weak: /createCipher\(['"]des['"]/gi,
        secure: "createCipheriv('aes-256-gcm'",
      },
    ]

    for (const { weak, secure } of replacements) {
      if (weak.test(code)) {
        fixedCode = code.replace(weak, secure)
        break
      }
    }

    return { fixedCode, imports }
  }
}

// ============================================================================
// Path Traversal Fix Strategy (CWE-22)
// ============================================================================

class PathTraversalFixStrategy extends BaseFixStrategy {
  async applyFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: FixContext
  ): Promise<AutoFixResult> {
    const { line } = this.extractIssueInfo(issue)
    const originalCode = this.getLineContent(context.fileContent, line)

    const { fixedCode, imports } = this.sanitizePath(
      originalCode,
      context.language
    )

    return {
      success: fixedCode !== originalCode,
      originalCode,
      fixedCode,
      cweId: 'CWE-22',
      description: 'Added path traversal sanitization',
      linesChanged: [line],
      confidence: 0.85,
      requiredImports: imports,
      warnings: [],
    }
  }

  private sanitizePath(
    code: string,
    language: string
  ): { fixedCode: string; imports: string[] } {
    let fixedCode = code
    const imports: string[] = []

    if (['javascript', 'typescript'].includes(language)) {
      // path.join(baseDir, userInput) -> path.join(baseDir, path.basename(userInput))
      const joinMatch = code.match(/path\.join\(([^,]+),\s*([^)]+)\)/)
      if (joinMatch) {
        fixedCode = code.replace(
          /path\.join\(([^,]+),\s*([^)]+)\)/,
          'path.join($1, path.basename($2))'
        )
        imports.push("import path from 'path';")
      }
    }

    if (language === 'python') {
      // os.path.join(base, user_input) -> os.path.join(base, os.path.basename(user_input))
      const joinMatch = code.match(/os\.path\.join\(([^,]+),\s*([^)]+)\)/)
      if (joinMatch) {
        fixedCode = code.replace(
          /os\.path\.join\(([^,]+),\s*([^)]+)\)/,
          'os.path.join($1, os.path.basename($2))'
        )
        imports.push('import os')
      }
    }

    return { fixedCode, imports }
  }
}

// ============================================================================
// XXE Fix Strategy (CWE-611)
// ============================================================================

class XXEFixStrategy extends BaseFixStrategy {
  async applyFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: FixContext
  ): Promise<AutoFixResult> {
    const { line } = this.extractIssueInfo(issue)
    const originalCode = this.getLineContent(context.fileContent, line)

    const { fixedCode, imports } = this.disableExternalEntities(
      originalCode,
      context.language
    )

    return {
      success: fixedCode !== originalCode,
      originalCode,
      fixedCode,
      cweId: 'CWE-611',
      description: 'Disabled external entity processing in XML parser',
      linesChanged: [line],
      confidence: 0.9,
      requiredImports: imports,
      warnings: [],
    }
  }

  private disableExternalEntities(
    code: string,
    language: string
  ): { fixedCode: string; imports: string[] } {
    let fixedCode = code
    const imports: string[] = []

    if (['javascript', 'typescript'].includes(language)) {
      // xml2js: add explicitRoot and noent options
      if (code.includes('xml2js') || code.includes('parseString')) {
        fixedCode = code.replace(
          /parseString\(([^,]+),/,
          'parseString($1, { explicitRoot: true, noent: false },'
        )
      }
      // libxmljs: disable dtd loading
      if (code.includes('libxmljs')) {
        fixedCode = code.replace(
          /parseXml\(([^)]+)\)/,
          'parseXml($1, { noent: false, dtdload: false })'
        )
      }
    }

    if (language === 'python') {
      // defusedxml is recommended
      if (code.includes('xml.etree') || code.includes('lxml')) {
        fixedCode = code.replace(/from xml\.etree/, 'from defusedxml')
        fixedCode = fixedCode.replace(/import xml\.etree/, 'import defusedxml')
        imports.push('pip install defusedxml')
      }
    }

    if (language === 'java') {
      // Disable external entities
      if (code.includes('DocumentBuilderFactory')) {
        fixedCode =
          code +
          '\ndbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);'
      }
    }

    return { fixedCode, imports }
  }
}

// ============================================================================
// Deserialization Fix Strategy (CWE-502)
// ============================================================================

class DeserializationFixStrategy extends BaseFixStrategy {
  async applyFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: FixContext
  ): Promise<AutoFixResult> {
    const { line } = this.extractIssueInfo(issue)
    const originalCode = this.getLineContent(context.fileContent, line)

    const { fixedCode, imports } = this.secureDeserialization(
      originalCode,
      context.language
    )

    return {
      success: fixedCode !== originalCode,
      originalCode,
      fixedCode,
      cweId: 'CWE-502',
      description: 'Added deserialization safety checks',
      linesChanged: [line],
      confidence: 0.75,
      requiredImports: imports,
      warnings: ['Review deserialization input sources carefully'],
    }
  }

  private secureDeserialization(
    code: string,
    language: string
  ): { fixedCode: string; imports: string[] } {
    let fixedCode = code
    const imports: string[] = []

    if (['javascript', 'typescript'].includes(language)) {
      // Replace eval with JSON.parse where possible
      if (code.includes('eval(')) {
        fixedCode = code.replace(/eval\(([^)]+)\)/, 'JSON.parse($1)')
      }
    }

    if (language === 'python') {
      // Replace pickle with json
      if (code.includes('pickle.load')) {
        fixedCode = code.replace(/pickle\.load/, 'json.load')
        imports.push('import json')
      }
      if (code.includes('yaml.load') && !code.includes('Loader=')) {
        fixedCode = code.replace(/yaml\.load\(([^)]+)\)/, 'yaml.safe_load($1)')
      }
    }

    if (language === 'java') {
      // Add ObjectInputFilter for Java deserialization
      if (code.includes('ObjectInputStream')) {
        fixedCode =
          code + '\n// TODO: Add ObjectInputFilter to restrict deserialization'
      }
    }

    if (language === 'php') {
      // Replace unserialize with json_decode
      if (code.includes('unserialize(')) {
        fixedCode = code.replace(
          /unserialize\(([^)]+)\)/,
          'json_decode($1, true)'
        )
      }
    }

    return { fixedCode, imports }
  }
}

// ============================================================================
// SSRF Fix Strategy (CWE-918)
// ============================================================================

class SSRFFixStrategy extends BaseFixStrategy {
  async applyFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: FixContext
  ): Promise<AutoFixResult> {
    const { line } = this.extractIssueInfo(issue)
    const originalCode = this.getLineContent(context.fileContent, line)

    const { fixedCode, imports } = this.addSSRFProtection(
      originalCode,
      context.language
    )

    return {
      success: fixedCode !== originalCode,
      originalCode,
      fixedCode,
      cweId: 'CWE-918',
      description: 'Added SSRF protection with URL validation',
      linesChanged: [line],
      confidence: 0.8,
      requiredImports: imports,
      warnings: ['Ensure URL allowlist is properly configured'],
    }
  }

  private addSSRFProtection(
    code: string,
    language: string
  ): { fixedCode: string; imports: string[] } {
    let fixedCode = code
    const imports: string[] = []

    if (['javascript', 'typescript'].includes(language)) {
      // Add URL validation before fetch/axios calls
      if (code.includes('fetch(') || code.includes('axios.')) {
        fixedCode = `// SSRF Protection: Validate URL before request
const validateUrl = (url) => {
  const parsed = new URL(url);
  const blockedHosts = ['localhost', '127.0.0.1', '0.0.0.0', '169.254.169.254'];
  if (blockedHosts.some(h => parsed.hostname.includes(h))) {
    throw new Error('Blocked host');
  }
  return url;
};
${code.replace(/(fetch|axios\.get|axios\.post)\(([^,)]+)/, '$1(validateUrl($2)')}`
      }
    }

    if (language === 'python') {
      if (code.includes('requests.') || code.includes('urllib.')) {
        imports.push('from urllib.parse import urlparse')
        fixedCode = `# SSRF Protection: Validate URL before request
def validate_url(url):
    parsed = urlparse(url)
    blocked = ['localhost', '127.0.0.1', '0.0.0.0', '169.254.169.254']
    if any(h in parsed.netloc for h in blocked):
        raise ValueError('Blocked host')
    return url
${code}`
      }
    }

    return { fixedCode, imports }
  }
}

// ============================================================================
// Open Redirect Fix Strategy (CWE-601)
// ============================================================================

class OpenRedirectFixStrategy extends BaseFixStrategy {
  async applyFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: FixContext
  ): Promise<AutoFixResult> {
    const { line } = this.extractIssueInfo(issue)
    const originalCode = this.getLineContent(context.fileContent, line)

    const { fixedCode, imports } = this.addRedirectValidation(
      originalCode,
      context.language
    )

    return {
      success: fixedCode !== originalCode,
      originalCode,
      fixedCode,
      cweId: 'CWE-601',
      description: 'Added URL validation for redirects',
      linesChanged: [line],
      confidence: 0.85,
      requiredImports: imports,
      warnings: ['Configure allowed domains for redirects'],
    }
  }

  private addRedirectValidation(
    code: string,
    language: string
  ): { fixedCode: string; imports: string[] } {
    let fixedCode = code
    const imports: string[] = []

    if (['javascript', 'typescript'].includes(language)) {
      // Add validation for res.redirect
      if (code.includes('res.redirect') || code.includes('redirect(')) {
        fixedCode = code.replace(
          /(res\.redirect|redirect)\(([^)]+)\)/,
          `$1(validateRedirectUrl($2, ['example.com']))`
        )
      }
    }

    if (language === 'python') {
      // Django/Flask redirect validation
      if (code.includes('redirect(')) {
        fixedCode = code.replace(
          /redirect\(([^)]+)\)/,
          'redirect(validate_redirect_url($1))'
        )
      }
    }

    if (language === 'php') {
      // PHP header redirect validation
      if (code.includes('header(') && code.includes('Location:')) {
        fixedCode = code.replace(
          /header\(['"]Location:\s*['"]\s*\.\s*([^)]+)\)/,
          'header("Location: " . validateRedirectUrl($1))'
        )
      }
    }

    return { fixedCode, imports }
  }
}
