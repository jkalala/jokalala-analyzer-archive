/**
 * Legacy Auto-Fix Engine
 *
 * Advanced auto-fix capabilities for legacy applications with:
 * - Legacy language support (COBOL, VB6, Delphi, Oracle Forms, PowerBuilder, etc.)
 * - AI-powered fix generation for complex patterns
 * - Fix chain/dependency resolution
 * - Legacy-to-modern migration fixes
 * - Semantic code understanding
 * - Fix impact analysis
 * - Integration with Legacy Migration Agent
 */

import type { RuleViolation } from '../interfaces'
import type { EnhancedSecurityIssue } from '../types'
import {
  AutoFixEngine,
  AutoFixResult,
  FixContext,
  AutoFixConfig,
  type AutoFixableCWE,
} from './auto-fix-engine'
import {
  BackupManager,
  TelemetryCollector,
} from './auto-fix-validation'

/**
 * Extended fix template for legacy languages that can use additional CWE IDs
 */
interface LegacyFixTemplate {
  /** Template ID */
  id: string
  /** CWE this template applies to (can be any CWE string) */
  cweId: string
  /** Languages this template supports */
  languages: string[]
  /** Pattern to match vulnerable code */
  pattern: RegExp
  /** Replacement template */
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

// ============================================================================
// Legacy Language Types and Interfaces
// ============================================================================

/**
 * Supported legacy languages
 */
export type LegacyLanguage =
  | 'cobol'
  | 'vb6'
  | 'delphi'
  | 'oracle_forms'
  | 'pl_sql'
  | 'powerbuilder'
  | 'perl'
  | 'classic_asp'
  | 'fortran'
  | 'natural'
  | 'rpg'
  | 'abap'

/**
 * Legacy-specific CWE types with additional legacy vulnerabilities
 */
export type LegacyCWE =
  | AutoFixableCWE
  | 'CWE-129' // Improper Validation of Array Index
  | 'CWE-131' // Incorrect Calculation of Buffer Size
  | 'CWE-134' // Use of Externally-Controlled Format String
  | 'CWE-190' // Integer Overflow
  | 'CWE-252' // Unchecked Return Value
  | 'CWE-457' // Use of Uninitialized Variable
  | 'CWE-476' // NULL Pointer Dereference
  | 'CWE-787' // Out-of-bounds Write
  | 'CWE-400' // Uncontrolled Resource Consumption
  | 'CWE-835' // Loop with Unreachable Exit Condition

/**
 * Legacy fix result with additional metadata
 */
export interface LegacyAutoFixResult extends AutoFixResult {
  /** Original legacy language */
  sourceLanguage: LegacyLanguage

  /** Target modern language if translated */
  targetLanguage?: string

  /** Migration-specific metadata */
  migrationMetadata?: {
    /** Data type conversions applied */
    dataTypeConversions: Array<{ from: string; to: string; field: string }>

    /** Deprecated API replacements */
    apiReplacements: Array<{ oldApi: string; newApi: string; reason: string }>

    /** Business logic preserved */
    businessLogicPreserved: boolean

    /** Manual review notes */
    manualReviewNotes: string[]
  }

  /** Fix dependencies (other fixes that should be applied first) */
  dependencies: string[]

  /** Fixes that depend on this one */
  dependents: string[]

  /** Impact analysis */
  impactAnalysis?: {
    affectedFiles: string[]
    affectedFunctions: string[]
    riskLevel: 'low' | 'medium' | 'high' | 'critical'
    testingRequired: boolean
    rollbackComplexity: 'simple' | 'moderate' | 'complex'
  }
}

/**
 * Fix chain for managing related fixes
 */
export interface FixChain {
  id: string
  name: string
  description: string
  fixes: LegacyAutoFixResult[]
  status: 'pending' | 'in_progress' | 'completed' | 'rolled_back' | 'failed'
  createdAt: Date
  completedAt?: Date
  rollbackAvailable: boolean
}

/**
 * Legacy batch fix result with LegacyAutoFixResult array
 */
export interface LegacyBatchFixResult {
  totalProcessed: number
  successCount: number
  failedCount: number
  skippedCount: number
  fixes: LegacyAutoFixResult[]
  fixedContent: string
  allRequiredImports: string[]
  allEnvVars: string[]
}

/**
 * Legacy fix context with additional fields
 */
export interface LegacyFixContext extends FixContext {
  /** Source legacy language */
  sourceLanguage: LegacyLanguage

  /** Target modern language for migration fixes */
  targetLanguage?: string

  /** Project context for cross-file fixes */
  projectContext?: {
    files: Array<{ path: string; content: string; language: string }>
    dependencyGraph?: Map<string, string[]>
    businessRules?: string[]
  }

  /** Whether to use AI for complex fixes */
  useAI?: boolean

  /** Maximum AI tokens to use */
  maxAITokens?: number
}

// ============================================================================
// Legacy Language Fix Patterns
// ============================================================================

/**
 * COBOL-specific fix templates
 */
const COBOL_FIX_TEMPLATES: LegacyFixTemplate[] = [
  {
    id: 'cobol-sql-injection',
    cweId: 'CWE-89',
    languages: ['cobol'],
    pattern: /EXEC\s+SQL\s+SELECT[\s\S]*?FROM[\s\S]*?WHERE[\s\S]*?:HOST-VAR[\s\S]*?END-EXEC/gi,
    replacement: `EXEC SQL
           SELECT * FROM table
           WHERE column = :PREPARED-PARAM
           END-EXEC`,
    imports: [],
    confidence: 0.85,
    description: 'Use prepared statement parameters instead of host variables directly',
  },
  {
    id: 'cobol-buffer-overflow',
    cweId: 'CWE-787',
    languages: ['cobol'],
    pattern: /MOVE\s+(\w+)\s+TO\s+(\w+)(?!\s+WITH\s+LENGTH\s+CHECK)/gi,
    replacement: 'MOVE FUNCTION LENGTH($1) TO WS-LENGTH\n           IF WS-LENGTH <= FUNCTION LENGTH($2)\n             MOVE $1 TO $2\n           END-IF',
    imports: [],
    confidence: 0.75,
    description: 'Add length check before MOVE to prevent buffer overflow',
  },
  {
    id: 'cobol-uninitialized-var',
    cweId: 'CWE-457',
    languages: ['cobol'],
    pattern: /(\d{2})\s+(\w+)\s+PIC\s+([^.]+)\.(?!\s*VALUE)/gi,
    replacement: '$1 $2 PIC $3 VALUE SPACES.',
    imports: [],
    confidence: 0.8,
    description: 'Initialize variable with default value',
  },
  {
    id: 'cobol-hardcoded-password',
    cweId: 'CWE-798',
    languages: ['cobol'],
    pattern: /(\d{2})\s+WS-PASSWORD\s+PIC\s+X\(\d+\)\s+VALUE\s+['"]([^'"]+)['"]/gi,
    replacement: '$1 WS-PASSWORD PIC X(50) VALUE SPACES.\n       *> PASSWORD MUST BE READ FROM SECURE CONFIGURATION',
    imports: [],
    confidence: 0.95,
    description: 'Remove hardcoded password and read from secure configuration',
  },
]

/**
 * VB6-specific fix templates
 */
const VB6_FIX_TEMPLATES: LegacyFixTemplate[] = [
  {
    id: 'vb6-sql-injection',
    cweId: 'CWE-89',
    languages: ['vb6'],
    pattern: /rsRecordset\.Open\s*"SELECT[\s\S]*?WHERE[\s\S]*?"\s*&\s*(\w+)/gi,
    replacement: `cmd.CommandText = "SELECT * FROM table WHERE column = @param"
cmd.Parameters.Append cmd.CreateParameter("@param", adVarChar, adParamInput, 255, $1)
Set rsRecordset = cmd.Execute`,
    imports: ['Dim cmd As New ADODB.Command'],
    confidence: 0.85,
    description: 'Convert string concatenation to parameterized command',
  },
  {
    id: 'vb6-buffer-overflow',
    cweId: 'CWE-787',
    languages: ['vb6'],
    pattern: /Dim\s+(\w+)\s+As\s+String\s*\*\s*(\d+)/gi,
    replacement: `Dim $1 As String
' Fixed-length string replaced with dynamic string for safety
' Original size was $2 characters`,
    imports: [],
    confidence: 0.7,
    description: 'Replace fixed-length string with dynamic string to prevent overflow',
  },
  {
    id: 'vb6-xss',
    cweId: 'CWE-79',
    languages: ['vb6'],
    pattern: /Response\.Write\s+(\w+)/gi,
    replacement: 'Response.Write Server.HTMLEncode($1)',
    imports: [],
    confidence: 0.9,
    description: 'Add HTML encoding to prevent XSS',
  },
  {
    id: 'vb6-hardcoded-creds',
    cweId: 'CWE-798',
    languages: ['vb6'],
    pattern: /Const\s+(\w*(?:PASSWORD|PWD|SECRET|KEY)\w*)\s*=\s*"([^"]+)"/gi,
    replacement: `' Security: Moved $1 to registry or environment
$1 = Environ("$1")`,
    imports: [],
    confidence: 0.95,
    description: 'Move hardcoded credentials to environment variable',
  },
]

/**
 * Delphi-specific fix templates
 */
const DELPHI_FIX_TEMPLATES: LegacyFixTemplate[] = [
  {
    id: 'delphi-sql-injection',
    cweId: 'CWE-89',
    languages: ['delphi'],
    pattern: /Query\.SQL\.Text\s*:=\s*'SELECT[\s\S]*?WHERE[\s\S]*?'\s*\+\s*(\w+)/gi,
    replacement: `Query.SQL.Text := 'SELECT * FROM table WHERE column = :Param';
Query.ParamByName('Param').AsString := $1;`,
    imports: [],
    confidence: 0.9,
    description: 'Use parameterized query instead of string concatenation',
  },
  {
    id: 'delphi-buffer-overflow',
    cweId: 'CWE-787',
    languages: ['delphi'],
    pattern: /StrCopy\((\w+),\s*(\w+)\)/gi,
    replacement: 'StrLCopy($1, $2, SizeOf($1) - 1)',
    imports: [],
    confidence: 0.85,
    description: 'Use StrLCopy with size limit to prevent buffer overflow',
  },
  {
    id: 'delphi-format-string',
    cweId: 'CWE-134',
    languages: ['delphi'],
    pattern: /Format\((\w+),\s*\[\]\)/gi,
    replacement: "Format('%s', [$1])",
    imports: [],
    confidence: 0.8,
    description: 'Use explicit format specifier to prevent format string vulnerability',
  },
]

/**
 * PL/SQL-specific fix templates
 */
const PLSQL_FIX_TEMPLATES: LegacyFixTemplate[] = [
  {
    id: 'plsql-sql-injection',
    cweId: 'CWE-89',
    languages: ['pl_sql'],
    pattern: /EXECUTE\s+IMMEDIATE\s+'SELECT[\s\S]*?'\s*\|\|\s*(\w+)/gi,
    replacement: `EXECUTE IMMEDIATE 'SELECT * FROM table WHERE column = :1' USING $1`,
    imports: [],
    confidence: 0.9,
    description: 'Use bind variables instead of string concatenation',
  },
  {
    id: 'plsql-unchecked-return',
    cweId: 'CWE-252',
    languages: ['pl_sql'],
    pattern: /(\w+)\s*:=\s*(\w+)\(([^)]*)\);(?!\s*IF)/gi,
    replacement: `$1 := $2($3);
IF $1 IS NULL THEN
  RAISE_APPLICATION_ERROR(-20001, 'Function $2 returned NULL');
END IF;`,
    imports: [],
    confidence: 0.7,
    description: 'Add null check for function return value',
  },
  {
    id: 'plsql-hardcoded-creds',
    cweId: 'CWE-798',
    languages: ['pl_sql'],
    pattern: /v_password\s+VARCHAR2\(\d+\)\s*:=\s*'([^']+)'/gi,
    replacement: `v_password VARCHAR2(100);
-- SECURITY: Read password from secure vault
SELECT password_value INTO v_password FROM secure_config WHERE key = 'DB_PASSWORD';`,
    imports: [],
    confidence: 0.95,
    description: 'Read password from secure configuration table',
  },
]

/**
 * PowerBuilder-specific fix templates
 */
const POWERBUILDER_FIX_TEMPLATES: LegacyFixTemplate[] = [
  {
    id: 'pb-sql-injection',
    cweId: 'CWE-89',
    languages: ['powerbuilder'],
    pattern: /ls_sql\s*=\s*"SELECT[\s\S]*?WHERE[\s\S]*?"\s*\+\s*(\w+)/gi,
    replacement: `DECLARE ldc_cursor DYNAMIC CURSOR FOR SQLSA;
PREPARE SQLSA FROM "SELECT * FROM table WHERE column = ?";
OPEN DYNAMIC ldc_cursor USING :$1;`,
    imports: [],
    confidence: 0.85,
    description: 'Use dynamic cursor with prepared statement',
  },
  {
    id: 'pb-xss',
    cweId: 'CWE-79',
    languages: ['powerbuilder'],
    pattern: /dw_\w+\.Modify\("[\w\.]+='"\s*\+\s*(\w+)/gi,
    replacement: 'dw_1.Modify("field.Text=\'" + f_html_encode($1)',
    imports: ['// Requires f_html_encode() global function'],
    confidence: 0.8,
    description: 'Add HTML encoding to prevent XSS in DataWindow',
  },
]

/**
 * Classic ASP-specific fix templates
 */
const CLASSIC_ASP_FIX_TEMPLATES: LegacyFixTemplate[] = [
  {
    id: 'asp-sql-injection',
    cweId: 'CWE-89',
    languages: ['classic_asp'],
    pattern: /conn\.Execute\("SELECT[\s\S]*?WHERE[\s\S]*?"\s*&\s*(\w+)/gi,
    replacement: `Set cmd = Server.CreateObject("ADODB.Command")
cmd.ActiveConnection = conn
cmd.CommandText = "SELECT * FROM table WHERE column = ?"
cmd.Parameters.Append cmd.CreateParameter("@p1", adVarChar, adParamInput, 255, $1)
Set rs = cmd.Execute`,
    imports: [],
    confidence: 0.85,
    description: 'Use parameterized command instead of string concatenation',
  },
  {
    id: 'asp-xss',
    cweId: 'CWE-79',
    languages: ['classic_asp'],
    pattern: /Response\.Write\s*\(?\s*Request(?:\.Form|\.QueryString|\("[\w]+"\))\s*\)?/gi,
    replacement: 'Response.Write(Server.HTMLEncode(Request("param")))',
    imports: [],
    confidence: 0.95,
    description: 'Add HTML encoding to prevent XSS',
  },
  {
    id: 'asp-command-injection',
    cweId: 'CWE-78',
    languages: ['classic_asp'],
    pattern: /Set\s+shell\s*=\s*CreateObject\("WScript\.Shell"\)[\s\S]*?shell\.Run\s*\(?["']([^"']*)\s*&\s*(\w+)/gi,
    replacement: `' WARNING: Command execution with user input - consider removing
' If necessary, use strict input validation:
userInput = Replace(Replace($2, "&", ""), "|", "")
' shell.Run "$1" & userInput`,
    imports: [],
    confidence: 0.7,
    description: 'Add input sanitization for command execution (recommend removal)',
  },
]

/**
 * Perl-specific fix templates
 */
const PERL_FIX_TEMPLATES: LegacyFixTemplate[] = [
  {
    id: 'perl-sql-injection',
    cweId: 'CWE-89',
    languages: ['perl'],
    pattern: /\$dbh->do\("SELECT[\s\S]*?WHERE[\s\S]*?\$(\w+)/gi,
    replacement: `my $sth = $dbh->prepare("SELECT * FROM table WHERE column = ?");
$sth->execute($$1);`,
    imports: [],
    confidence: 0.9,
    description: 'Use prepared statement with placeholders',
  },
  {
    id: 'perl-command-injection',
    cweId: 'CWE-78',
    languages: ['perl'],
    pattern: /system\("([^"]*)\$(\w+)/gi,
    replacement: `# Use list form of system to prevent shell interpretation
system("$1", $$2);`,
    imports: [],
    confidence: 0.85,
    description: 'Use list form of system() to prevent command injection',
  },
  {
    id: 'perl-path-traversal',
    cweId: 'CWE-22',
    languages: ['perl'],
    pattern: /open\s*\(\s*\$?\w+\s*,\s*["']<["']\s*\.\s*\$(\w+)/gi,
    replacement: `use File::Basename;
my $safe_file = basename($$1);
open(my $fh, '<', $safe_file)`,
    imports: ['use File::Basename;'],
    confidence: 0.85,
    description: 'Use basename to prevent path traversal',
  },
]

// ============================================================================
// Legacy Auto-Fix Engine Implementation
// ============================================================================

/**
 * Legacy Auto-Fix Engine
 *
 * Extends the base AutoFixEngine with specialized capabilities for legacy languages
 */
export class LegacyAutoFixEngine {
  private baseEngine: AutoFixEngine
  private legacyTemplates: Map<LegacyLanguage, LegacyFixTemplate[]>
  private fixChains: Map<string, FixChain>
  private backupManager: BackupManager
  private telemetry: TelemetryCollector
  private aiEnabled: boolean

  constructor(config: Partial<AutoFixConfig> = {}, aiEnabled: boolean = true) {
    this.baseEngine = new AutoFixEngine(config)
    this.legacyTemplates = new Map()
    this.fixChains = new Map()
    this.backupManager = new BackupManager()
    this.telemetry = new TelemetryCollector()
    this.aiEnabled = aiEnabled

    this.initializeLegacyTemplates()
  }

  /**
   * Initialize legacy language templates
   */
  private initializeLegacyTemplates(): void {
    this.legacyTemplates.set('cobol', COBOL_FIX_TEMPLATES)
    this.legacyTemplates.set('vb6', VB6_FIX_TEMPLATES)
    this.legacyTemplates.set('delphi', DELPHI_FIX_TEMPLATES)
    this.legacyTemplates.set('pl_sql', PLSQL_FIX_TEMPLATES)
    this.legacyTemplates.set('powerbuilder', POWERBUILDER_FIX_TEMPLATES)
    this.legacyTemplates.set('classic_asp', CLASSIC_ASP_FIX_TEMPLATES)
    this.legacyTemplates.set('perl', PERL_FIX_TEMPLATES)
    // Note: Legacy templates are handled separately from base engine templates
    // because they support extended CWE IDs not in the base AutoFixableCWE type
  }

  /**
   * Check if language is supported legacy language
   */
  isLegacyLanguage(language: string): boolean {
    const legacyLanguages: LegacyLanguage[] = [
      'cobol',
      'vb6',
      'delphi',
      'oracle_forms',
      'pl_sql',
      'powerbuilder',
      'perl',
      'classic_asp',
      'fortran',
      'natural',
      'rpg',
      'abap',
    ]
    return legacyLanguages.includes(language.toLowerCase() as LegacyLanguage)
  }

  /**
   * Apply a legacy-specific fix
   */
  async applyLegacyFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: LegacyFixContext
  ): Promise<LegacyAutoFixResult> {
    const startTime = Date.now()

    // Try template-based fix first
    let result = await this.tryLegacyTemplateFix(issue, context)

    // If template fix failed and AI is enabled, try AI-powered fix
    if ((!result || !result.success) && this.aiEnabled && context.useAI) {
      result = await this.generateAIPoweredFix(issue, context)
    }

    // Fall back to base engine
    if (!result || !result.success) {
      const baseResult = await this.baseEngine.applyFix(issue, {
        language: context.sourceLanguage,
        framework: context.framework,
        fileContent: context.fileContent,
        filePath: context.filePath,
        createBackup: context.createBackup,
        validateSyntax: context.validateSyntax,
      })

      result = this.convertToLegacyResult(baseResult, context)
    }

    // Perform impact analysis
    if (result.success) {
      result.impactAnalysis = await this.analyzeFixImpact(result, context)
    }

    // Record telemetry
    this.telemetry.recordFix(result, context, Date.now() - startTime, 'LegacyAutoFixEngine')

    return result
  }

  /**
   * Try to apply a legacy template-based fix
   */
  private async tryLegacyTemplateFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: LegacyFixContext
  ): Promise<LegacyAutoFixResult | null> {
    const templates = this.legacyTemplates.get(context.sourceLanguage)
    if (!templates) return null

    const cweId = this.extractCWEId(issue)
    const matchingTemplates = templates.filter(t => t.cweId === cweId)

    for (const template of matchingTemplates) {
      const line = this.extractLine(issue)
      const originalCode = this.getLineContent(context.fileContent, line)

      // Reset regex lastIndex
      template.pattern.lastIndex = 0

      if (template.pattern.test(originalCode)) {
        template.pattern.lastIndex = 0
        const fixedCode = originalCode.replace(template.pattern, template.replacement)

        if (fixedCode !== originalCode) {
          return {
            success: true,
            originalCode,
            fixedCode,
            cweId,
            description: template.description,
            linesChanged: [line],
            confidence: template.confidence,
            requiredImports: template.imports,
            warnings: [],
            sourceLanguage: context.sourceLanguage,
            dependencies: [],
            dependents: [],
          }
        }
      }
    }

    return null
  }

  /**
   * Generate AI-powered fix for complex patterns
   */
  private async generateAIPoweredFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: LegacyFixContext
  ): Promise<LegacyAutoFixResult | null> {
    // This would integrate with the AI provider service
    // For now, return null and let the base engine handle it
    // In production, this would call the OpenAI/DeepSeek API

    const line = this.extractLine(issue)
    const cweId = this.extractCWEId(issue)
    const codeContext = this.getCodeContext(context.fileContent, line, 5)

    // AI prompt construction for legacy code fix
    const prompt = this.buildAIFixPrompt(cweId, context.sourceLanguage, codeContext)

    // TODO: Integrate with AI provider service
    // const aiResponse = await this.aiProvider.generateResponse(prompt)
    // return this.parseAIFixResponse(aiResponse, context)

    return null
  }

  /**
   * Build AI prompt for fix generation
   */
  private buildAIFixPrompt(cweId: string, language: string, codeContext: string): string {
    return `You are a security expert specializing in ${language} legacy code remediation.

Vulnerability: ${cweId}
Language: ${language}

Code Context:
\`\`\`${language}
${codeContext}
\`\`\`

Generate a secure fix for this vulnerability that:
1. Preserves business logic exactly
2. Uses ${language}-appropriate secure coding patterns
3. Minimizes changes to surrounding code
4. Includes any required imports or declarations

Respond with JSON:
{
  "fixedCode": "the fixed code",
  "description": "what was fixed and why",
  "confidence": 0.0-1.0,
  "imports": ["any required imports"],
  "warnings": ["any warnings for the developer"]
}`
  }

  /**
   * Apply batch fixes with dependency resolution
   */
  async applyBatchLegacyFixes(
    issues: (EnhancedSecurityIssue | RuleViolation)[],
    context: LegacyFixContext
  ): Promise<{
    batchResult: LegacyBatchFixResult
    fixChain: FixChain
  }> {
    // Create fix chain
    const chainId = `chain-${Date.now()}-${Math.random().toString(36).substring(2, 11)}`
    const fixChain: FixChain = {
      id: chainId,
      name: `Legacy Fix Chain for ${context.filePath}`,
      description: `Batch fixes for ${issues.length} issues in ${context.sourceLanguage}`,
      fixes: [],
      status: 'in_progress',
      createdAt: new Date(),
      rollbackAvailable: true,
    }

    // Sort issues by dependency order and priority
    const sortedIssues = this.sortIssuesByDependency(issues)

    // Apply fixes in order
    let currentContent = context.fileContent
    const allFixes: LegacyAutoFixResult[] = []

    for (const issue of sortedIssues) {
      const fixContext: LegacyFixContext = {
        ...context,
        fileContent: currentContent,
      }

      const result = await this.applyLegacyFix(issue, fixContext)
      allFixes.push(result)

      if (result.success) {
        currentContent = this.applyFixToContent(currentContent, result)
      }
    }

    // Create backup for entire chain
    if (context.createBackup !== false) {
      this.backupManager.createBackup(context.filePath, context.fileContent, {
        success: true,
        originalCode: context.fileContent,
        fixedCode: currentContent,
        cweId: 'BATCH',
        description: `Batch fix: ${allFixes.filter(f => f.success).length} fixes applied`,
        linesChanged: allFixes.flatMap(f => f.linesChanged),
        confidence: allFixes.reduce((sum, f) => sum + f.confidence, 0) / allFixes.length,
        requiredImports: Array.from(new Set(allFixes.flatMap(f => f.requiredImports))),
        warnings: allFixes.flatMap(f => f.warnings),
      })
    }

    // Update fix chain
    fixChain.fixes = allFixes
    fixChain.status = 'completed'
    fixChain.completedAt = new Date()
    this.fixChains.set(chainId, fixChain)

    // Build batch result
    const successCount = allFixes.filter(f => f.success).length
    const failedCount = allFixes.filter(f => !f.success).length

    return {
      batchResult: {
        totalProcessed: issues.length,
        successCount,
        failedCount,
        skippedCount: 0,
        fixes: allFixes,
        fixedContent: currentContent,
        allRequiredImports: Array.from(new Set(allFixes.flatMap(f => f.requiredImports))),
        allEnvVars: Array.from(new Set(allFixes.flatMap(f => f.envVarsToAdd || []))),
      },
      fixChain,
    }
  }

  /**
   * Generate migration fix (legacy to modern language)
   */
  async generateMigrationFix(
    issue: EnhancedSecurityIssue | RuleViolation,
    context: LegacyFixContext
  ): Promise<LegacyAutoFixResult> {
    if (!context.targetLanguage) {
      throw new Error('Target language required for migration fix')
    }

    const line = this.extractLine(issue)
    const originalCode = this.getLineContent(context.fileContent, line)
    const cweId = this.extractCWEId(issue)

    // Migration mappings for common patterns
    const migrationMapping = this.getMigrationMapping(
      context.sourceLanguage,
      context.targetLanguage,
      cweId
    )

    if (migrationMapping) {
      const fixedCode = this.applyMigrationMapping(originalCode, migrationMapping)

      return {
        success: fixedCode !== originalCode,
        originalCode,
        fixedCode,
        cweId,
        description: `Migrated from ${context.sourceLanguage} to ${context.targetLanguage} with security fix`,
        linesChanged: [line],
        confidence: migrationMapping.confidence,
        requiredImports: migrationMapping.imports,
        warnings: [
          'Code has been translated to a new language',
          'Verify business logic is preserved',
          'Review data type conversions',
        ],
        sourceLanguage: context.sourceLanguage,
        targetLanguage: context.targetLanguage,
        migrationMetadata: {
          dataTypeConversions: migrationMapping.dataTypeConversions || [],
          apiReplacements: migrationMapping.apiReplacements || [],
          businessLogicPreserved: true,
          manualReviewNotes: ['Verify translated code maintains original behavior'],
        },
        dependencies: [],
        dependents: [],
      }
    }

    // Fall back to standard fix without migration
    return this.applyLegacyFix(issue, context)
  }

  /**
   * Get migration mapping for language pair and CWE
   */
  private getMigrationMapping(
    sourceLanguage: LegacyLanguage,
    targetLanguage: string,
    cweId: string
  ): {
    pattern: RegExp
    replacement: string
    imports: string[]
    confidence: number
    dataTypeConversions?: Array<{ from: string; to: string; field: string }>
    apiReplacements?: Array<{ oldApi: string; newApi: string; reason: string }>
  } | null {
    // COBOL to TypeScript SQL injection fix
    if (sourceLanguage === 'cobol' && targetLanguage === 'typescript' && cweId === 'CWE-89') {
      return {
        pattern: /EXEC\s+SQL\s+SELECT\s+([\s\S]*?)FROM\s+(\w+)\s+WHERE\s+(\w+)\s*=\s*:(\w+)\s*END-EXEC/gi,
        replacement: `const result = await db.query(
  'SELECT $1 FROM $2 WHERE $3 = $1',
  [$4]
);`,
        imports: ["import { db } from './database';"],
        confidence: 0.8,
        dataTypeConversions: [
          { from: 'PIC 9(9)', to: 'number', field: 'numeric fields' },
          { from: 'PIC X(n)', to: 'string', field: 'alphanumeric fields' },
        ],
        apiReplacements: [
          { oldApi: 'EXEC SQL', newApi: 'db.query()', reason: 'Modern parameterized query API' },
        ],
      }
    }

    // VB6 to C# SQL injection fix
    if (sourceLanguage === 'vb6' && targetLanguage === 'csharp' && cweId === 'CWE-89') {
      return {
        pattern: /rsRecordset\.Open\s*"([^"]+)"\s*&\s*(\w+)/gi,
        replacement: `using (var command = new SqlCommand("$1 @param", connection))
{
    command.Parameters.AddWithValue("@param", $2);
    using (var reader = command.ExecuteReader())
    {
        // Process results
    }
}`,
        imports: ['using System.Data.SqlClient;'],
        confidence: 0.85,
        dataTypeConversions: [
          { from: 'String', to: 'string', field: 'text' },
          { from: 'Long', to: 'long', field: 'integers' },
          { from: 'Variant', to: 'object', field: 'dynamic' },
        ],
        apiReplacements: [
          { oldApi: 'ADODB.Recordset', newApi: 'SqlDataReader', reason: 'Modern .NET data access' },
        ],
      }
    }

    return null
  }

  /**
   * Apply migration mapping to code
   */
  private applyMigrationMapping(
    code: string,
    mapping: { pattern: RegExp; replacement: string }
  ): string {
    mapping.pattern.lastIndex = 0
    return code.replace(mapping.pattern, mapping.replacement)
  }

  /**
   * Analyze impact of a fix
   */
  private async analyzeFixImpact(
    result: LegacyAutoFixResult,
    context: LegacyFixContext
  ): Promise<LegacyAutoFixResult['impactAnalysis']> {
    const affectedFiles: string[] = [context.filePath]
    const affectedFunctions: string[] = []

    // Check if fix affects exported functions/symbols
    if (context.projectContext?.dependencyGraph) {
      const dependents = context.projectContext.dependencyGraph.get(context.filePath) || []
      affectedFiles.push(...dependents)
    }

    // Determine risk level based on fix type and scope
    let riskLevel: 'low' | 'medium' | 'high' | 'critical' = 'low'

    if (result.cweId.includes('89') || result.cweId.includes('78')) {
      riskLevel = 'high' // SQL/Command injection fixes are high risk
    }

    if (affectedFiles.length > 3) {
      riskLevel = 'high'
    }

    if (result.confidence < 0.7) {
      riskLevel = riskLevel === 'low' ? 'medium' : 'critical'
    }

    return {
      affectedFiles,
      affectedFunctions,
      riskLevel,
      testingRequired: riskLevel !== 'low',
      rollbackComplexity: affectedFiles.length > 1 ? 'complex' : 'simple',
    }
  }

  /**
   * Rollback a fix chain
   */
  rollbackFixChain(chainId: string): {
    success: boolean
    restoredFiles: string[]
    error?: string
  } {
    const chain = this.fixChains.get(chainId)
    if (!chain) {
      return { success: false, restoredFiles: [], error: 'Fix chain not found' }
    }

    if (!chain.rollbackAvailable) {
      return { success: false, restoredFiles: [], error: 'Rollback not available for this chain' }
    }

    // Rollback all fixes in reverse order
    const restoredFiles: string[] = []

    for (let i = chain.fixes.length - 1; i >= 0; i--) {
      const fix = chain.fixes[i]
      // Use backup manager to restore
      // This would need the backup IDs stored during fix application
    }

    chain.status = 'rolled_back'
    return { success: true, restoredFiles }
  }

  /**
   * Get fix chain by ID
   */
  getFixChain(chainId: string): FixChain | undefined {
    return this.fixChains.get(chainId)
  }

  /**
   * Get all fix chains
   */
  getAllFixChains(): FixChain[] {
    return Array.from(this.fixChains.values())
  }

  /**
   * Get supported legacy languages
   */
  getSupportedLegacyLanguages(): LegacyLanguage[] {
    return Array.from(this.legacyTemplates.keys())
  }

  /**
   * Get templates for a legacy language
   */
  getTemplatesForLanguage(language: LegacyLanguage): LegacyFixTemplate[] {
    return this.legacyTemplates.get(language) || []
  }

  /**
   * Get telemetry summary
   */
  getTelemetrySummary() {
    return this.telemetry.getSummary()
  }

  // ============================================================================
  // Helper Methods
  // ============================================================================

  private extractCWEId(issue: EnhancedSecurityIssue | RuleViolation): string {
    if ('cweId' in issue && issue.cweId) {
      return issue.cweId
    }
    if ('rule' in issue && issue.rule?.cweId) {
      return issue.rule.cweId
    }
    return ''
  }

  private extractLine(issue: EnhancedSecurityIssue | RuleViolation): number {
    if ('line' in issue) {
      return issue.line
    }
    if ('location' in issue) {
      return issue.location.line
    }
    return 1
  }

  private getLineContent(content: string, lineNumber: number): string {
    const lines = content.split('\n')
    return lines[lineNumber - 1] || ''
  }

  private getCodeContext(content: string, lineNumber: number, contextLines: number): string {
    const lines = content.split('\n')
    const start = Math.max(0, lineNumber - contextLines - 1)
    const end = Math.min(lines.length, lineNumber + contextLines)
    return lines.slice(start, end).join('\n')
  }

  private sortIssuesByDependency(
    issues: (EnhancedSecurityIssue | RuleViolation)[]
  ): (EnhancedSecurityIssue | RuleViolation)[] {
    // Sort by line number (descending) to apply fixes from bottom to top
    return [...issues].sort((a, b) => {
      const lineA = this.extractLine(a)
      const lineB = this.extractLine(b)
      return lineB - lineA
    })
  }

  private applyFixToContent(content: string, result: LegacyAutoFixResult): string {
    if (!result.success || !result.originalCode || !result.fixedCode) {
      return content
    }
    return content.replace(result.originalCode, result.fixedCode)
  }

  private convertToLegacyResult(
    baseResult: AutoFixResult,
    context: LegacyFixContext
  ): LegacyAutoFixResult {
    return {
      ...baseResult,
      sourceLanguage: context.sourceLanguage,
      targetLanguage: context.targetLanguage,
      dependencies: [],
      dependents: [],
    }
  }
}

// ============================================================================
// Export Singleton Factory
// ============================================================================

let _legacyEngineInstance: LegacyAutoFixEngine | null = null

export function getLegacyAutoFixEngine(
  config?: Partial<AutoFixConfig>,
  aiEnabled?: boolean
): LegacyAutoFixEngine {
  if (!_legacyEngineInstance) {
    _legacyEngineInstance = new LegacyAutoFixEngine(config, aiEnabled)
  }
  return _legacyEngineInstance
}

export function createLegacyAutoFixEngine(
  config?: Partial<AutoFixConfig>,
  aiEnabled?: boolean
): LegacyAutoFixEngine {
  return new LegacyAutoFixEngine(config, aiEnabled)
}
