/**
 * AI-Powered Fix Generator
 *
 * Uses AI models (OpenAI, DeepSeek) to generate intelligent security fixes
 * for complex vulnerability patterns that can't be handled by templates.
 *
 * Features:
 * - Context-aware fix generation
 * - Semantic code understanding
 * - Business logic preservation
 * - Multi-language support including legacy languages
 * - Learning from feedback
 */

import { getAIProviderService } from '../../ai-provider-service'
import type { ChatRequest } from '../../ai-provider-interface'
import type { RuleViolation } from '../interfaces'
import type { EnhancedSecurityIssue } from '../types'
import type { LegacyAutoFixResult, LegacyLanguage, LegacyFixContext } from './legacy-auto-fix-engine'

// ============================================================================
// Types and Interfaces
// ============================================================================

/**
 * AI fix request parameters
 */
export interface AIFixRequest {
  /** The vulnerability issue */
  issue: EnhancedSecurityIssue | RuleViolation

  /** Code context */
  context: LegacyFixContext

  /** Additional context about the vulnerability */
  vulnerabilityContext?: {
    description: string
    exploitScenario?: string
    relatedCVEs?: string[]
    owaspCategory?: string
  }

  /** Maximum tokens to use */
  maxTokens?: number

  /** Temperature for AI response (lower = more deterministic) */
  temperature?: number

  /** Whether to preserve business logic strictly */
  preserveBusinessLogic?: boolean

  /** Target security framework/standard */
  targetSecurityStandard?: 'owasp' | 'cwe' | 'sans' | 'nist'
}

/**
 * AI fix response with detailed metadata
 */
export interface AIFixResponse {
  /** The generated fix */
  fix: LegacyAutoFixResult

  /** Explanation of the fix */
  explanation: string

  /** Alternative fixes if available */
  alternatives?: Array<{
    code: string
    description: string
    tradeoffs: string[]
  }>

  /** Security analysis of the fix */
  securityAnalysis: {
    vulnerabilityMitigated: boolean
    newVulnerabilitiesIntroduced: boolean
    complianceNotes: string[]
  }

  /** Confidence reasoning */
  confidenceReasoning: string

  /** Suggested tests */
  suggestedTests?: string[]

  /** Token usage */
  tokenUsage: {
    prompt: number
    completion: number
    total: number
  }
}

/**
 * Semantic analysis result
 */
export interface SemanticAnalysis {
  /** Purpose of the code */
  purpose: string

  /** Identified business logic */
  businessLogic: string[]

  /** Data flow analysis */
  dataFlow: {
    inputs: string[]
    outputs: string[]
    transformations: string[]
  }

  /** Security-sensitive operations */
  securitySensitiveOps: Array<{
    operation: string
    line: number
    risk: string
  }>

  /** Dependencies and side effects */
  sideEffects: string[]
}

/**
 * Learning entry for feedback loop
 */
interface LearningEntry {
  fixId: string
  cweId: string
  language: string
  originalCode: string
  fixedCode: string
  wasApproved: boolean
  wasReverted: boolean
  userFeedback?: string
  timestamp: Date
}

// ============================================================================
// AI-Powered Fix Generator
// ============================================================================

export class AIPoweredFixGenerator {
  private aiProvider = getAIProviderService()
  private learningHistory: LearningEntry[] = []
  private cachedAnalyses: Map<string, SemanticAnalysis> = new Map()

  constructor() {
    // Initialize learning history from storage if available
  }

  /**
   * Generate an AI-powered fix for a security vulnerability
   */
  async generateFix(request: AIFixRequest): Promise<AIFixResponse> {
    const {
      issue,
      context,
      vulnerabilityContext,
      maxTokens = 2000,
      temperature = 0.3,
      preserveBusinessLogic = true,
      targetSecurityStandard = 'owasp',
    } = request

    // Extract vulnerability information
    const cweId = this.extractCWEId(issue)
    const line = this.extractLine(issue)
    const originalCode = this.getCodeContext(context.fileContent, line, 10)

    // Perform semantic analysis first
    const semanticAnalysis = await this.analyzeCodeSemantics(originalCode, context.sourceLanguage)

    // Build the fix generation prompt
    const prompt = this.buildFixPrompt(
      cweId,
      context.sourceLanguage,
      originalCode,
      semanticAnalysis,
      vulnerabilityContext,
      preserveBusinessLogic,
      targetSecurityStandard
    )

    try {
      // Generate fix using AI
      const chatRequest: ChatRequest = {
        message: prompt,
        userId: 'security-fix-generator',
        sessionId: `fix-${Date.now()}`,
        temperature,
        maxTokens,
      }

      const response = await this.aiProvider.generateResponse(chatRequest)

      // Parse the AI response
      const parsedResponse = this.parseAIResponse(response.content, cweId, context, originalCode)

      // Validate the generated fix
      const validatedFix = await this.validateGeneratedFix(parsedResponse.fix, context)

      return {
        ...parsedResponse,
        fix: validatedFix,
        tokenUsage: {
          prompt: response.usage?.promptTokens || 0,
          completion: response.usage?.completionTokens || 0,
          total: response.usage?.totalTokens || 0,
        },
      }
    } catch (error) {
      console.error('AI fix generation failed:', error)

      // Return a fallback result
      return this.createFallbackResponse(cweId, context, originalCode, error)
    }
  }

  /**
   * Analyze code semantics using AI
   */
  async analyzeCodeSemantics(
    code: string,
    language: string
  ): Promise<SemanticAnalysis> {
    const cacheKey = `${language}:${this.hashCode(code)}`

    // Check cache first
    if (this.cachedAnalyses.has(cacheKey)) {
      return this.cachedAnalyses.get(cacheKey)!
    }

    const prompt = `Analyze the following ${language} code and provide a semantic analysis:

\`\`\`${language}
${code}
\`\`\`

Provide analysis in JSON format:
{
  "purpose": "Brief description of what this code does",
  "businessLogic": ["Key business logic operation 1", "Key business logic operation 2"],
  "dataFlow": {
    "inputs": ["input1", "input2"],
    "outputs": ["output1"],
    "transformations": ["transformation1"]
  },
  "securitySensitiveOps": [
    {"operation": "description", "line": 1, "risk": "risk description"}
  ],
  "sideEffects": ["side effect 1"]
}

Be precise and focus on security-relevant aspects.`

    try {
      const response = await this.aiProvider.generateResponse({
        message: prompt,
        userId: 'semantic-analyzer',
        sessionId: 'analysis',
        temperature: 0.2,
        maxTokens: 1000,
      })

      const jsonMatch = response.content.match(/\{[\s\S]*\}/)
      if (jsonMatch) {
        const analysis = JSON.parse(jsonMatch[0]) as SemanticAnalysis
        this.cachedAnalyses.set(cacheKey, analysis)
        return analysis
      }
    } catch (error) {
      console.error('Semantic analysis failed:', error)
    }

    // Return default analysis if AI fails
    return {
      purpose: 'Unable to determine',
      businessLogic: [],
      dataFlow: { inputs: [], outputs: [], transformations: [] },
      securitySensitiveOps: [],
      sideEffects: [],
    }
  }

  /**
   * Build the fix generation prompt
   */
  private buildFixPrompt(
    cweId: string,
    language: string,
    code: string,
    semanticAnalysis: SemanticAnalysis,
    vulnerabilityContext?: AIFixRequest['vulnerabilityContext'],
    preserveBusinessLogic?: boolean,
    targetSecurityStandard?: string
  ): string {
    const languageSpecificGuidance = this.getLanguageSpecificGuidance(language as LegacyLanguage)

    return `You are an expert security engineer specializing in ${language} legacy code remediation.

## Vulnerability Information
- CWE ID: ${cweId}
- Language: ${language}
${vulnerabilityContext?.description ? `- Description: ${vulnerabilityContext.description}` : ''}
${vulnerabilityContext?.exploitScenario ? `- Exploit Scenario: ${vulnerabilityContext.exploitScenario}` : ''}
${vulnerabilityContext?.owaspCategory ? `- OWASP Category: ${vulnerabilityContext.owaspCategory}` : ''}

## Code Analysis
Purpose: ${semanticAnalysis.purpose}
Business Logic: ${semanticAnalysis.businessLogic.join(', ')}
Security-Sensitive Operations: ${JSON.stringify(semanticAnalysis.securitySensitiveOps)}

## Original Vulnerable Code
\`\`\`${language}
${code}
\`\`\`

## Language-Specific Guidance
${languageSpecificGuidance}

## Requirements
1. ${preserveBusinessLogic ? 'CRITICAL: Preserve ALL business logic exactly' : 'Fix the vulnerability even if minor logic changes are needed'}
2. Follow ${targetSecurityStandard?.toUpperCase() || 'OWASP'} secure coding guidelines
3. Minimize changes to surrounding code
4. Use ${language}-appropriate secure patterns
5. Add any necessary imports or declarations
6. Include explanatory comments for security-critical changes

## Response Format (JSON)
{
  "fixedCode": "The complete fixed code",
  "description": "Brief description of the fix",
  "confidence": 0.0-1.0,
  "imports": ["Required imports"],
  "warnings": ["Any warnings for developers"],
  "explanation": "Detailed explanation of what was fixed and why",
  "alternatives": [
    {
      "code": "Alternative fix approach",
      "description": "Why this is an alternative",
      "tradeoffs": ["Tradeoff 1", "Tradeoff 2"]
    }
  ],
  "securityAnalysis": {
    "vulnerabilityMitigated": true,
    "newVulnerabilitiesIntroduced": false,
    "complianceNotes": ["Compliance note"]
  },
  "confidenceReasoning": "Why this confidence level",
  "suggestedTests": ["Test case 1", "Test case 2"]
}`
  }

  /**
   * Get language-specific secure coding guidance
   */
  private getLanguageSpecificGuidance(language: LegacyLanguage): string {
    const guidance: Record<string, string> = {
      cobol: `
- Use EXEC SQL with prepared statements and host variables
- Validate all ACCEPT inputs before use
- Use INSPECT for string validation
- Initialize all working storage variables
- Use file status codes for error handling`,

      vb6: `
- Use ADODB.Command with Parameters for database access
- Use Server.HTMLEncode for output encoding
- Avoid Shell() and CreateObject("WScript.Shell")
- Use GetObject carefully with input validation
- Replace fixed-length strings with dynamic strings`,

      delphi: `
- Use TQuery/TFDQuery with ParamByName for SQL
- Use TIdHTTP with proper SSL/TLS configuration
- Avoid StrCopy, use StrLCopy with bounds
- Validate all user inputs before file operations
- Use try-finally for resource cleanup`,

      pl_sql: `
- Use bind variables (:name or :1) instead of concatenation
- Use DBMS_ASSERT for input validation
- Avoid EXECUTE IMMEDIATE with user input
- Use AUTHID DEFINER carefully
- Check return values from all functions`,

      powerbuilder: `
- Use dynamic cursors with PREPARE for SQL
- Validate DataWindow expressions
- Use f_encrypt for sensitive data
- Avoid direct OS command execution
- Use transactions for data integrity`,

      classic_asp: `
- Use ADODB.Command with CreateParameter
- Use Server.HTMLEncode for all output
- Validate Request.Form and Request.QueryString
- Avoid Response.Write with raw user input
- Use Server.MapPath validation for files`,

      perl: `
- Use DBI with prepare() and placeholders
- Avoid backticks and system() with user input
- Use quotemeta() for regex escaping
- Validate file paths with File::Spec
- Use taint mode (-T) for CGI scripts`,

      oracle_forms: `
- Use bind variables in all SQL
- Validate FORM_TRIGGER inputs
- Use SET_ITEM_PROPERTY for dynamic values
- Avoid client-side only validation
- Use FNDGFU for file handling`,
    }

    return guidance[language] || `Follow secure coding best practices for ${language}`
  }

  /**
   * Parse AI response into structured format
   */
  private parseAIResponse(
    response: string,
    cweId: string,
    context: LegacyFixContext,
    originalCode: string
  ): AIFixResponse {
    try {
      const jsonMatch = response.match(/\{[\s\S]*\}/)
      if (jsonMatch) {
        const parsed = JSON.parse(jsonMatch[0])

        return {
          fix: {
            success: !!parsed.fixedCode,
            originalCode,
            fixedCode: parsed.fixedCode || originalCode,
            cweId,
            description: parsed.description || 'AI-generated fix',
            linesChanged: this.detectChangedLines(originalCode, parsed.fixedCode),
            confidence: parsed.confidence || 0.7,
            requiredImports: parsed.imports || [],
            warnings: parsed.warnings || [],
            sourceLanguage: context.sourceLanguage,
            dependencies: [],
            dependents: [],
          },
          explanation: parsed.explanation || 'No explanation provided',
          alternatives: parsed.alternatives,
          securityAnalysis: parsed.securityAnalysis || {
            vulnerabilityMitigated: true,
            newVulnerabilitiesIntroduced: false,
            complianceNotes: [],
          },
          confidenceReasoning: parsed.confidenceReasoning || 'AI-generated confidence',
          suggestedTests: parsed.suggestedTests,
          tokenUsage: { prompt: 0, completion: 0, total: 0 },
        }
      }
    } catch (error) {
      console.error('Failed to parse AI response:', error)
    }

    // Fallback parsing - try to extract code block
    const codeBlockMatch = response.match(/```[\w]*\n([\s\S]*?)\n```/)
    const fixedCode = codeBlockMatch ? codeBlockMatch[1] : response

    return {
      fix: {
        success: fixedCode !== originalCode,
        originalCode,
        fixedCode,
        cweId,
        description: 'AI-generated fix (manual parsing)',
        linesChanged: this.detectChangedLines(originalCode, fixedCode),
        confidence: 0.5, // Lower confidence for unparseable responses
        requiredImports: [],
        warnings: ['AI response was not in expected format - manual review required'],
        sourceLanguage: context.sourceLanguage,
        dependencies: [],
        dependents: [],
      },
      explanation: 'Response parsing failed - extracted code block',
      securityAnalysis: {
        vulnerabilityMitigated: false,
        newVulnerabilitiesIntroduced: false,
        complianceNotes: ['Manual review required'],
      },
      confidenceReasoning: 'Low confidence due to parsing issues',
      tokenUsage: { prompt: 0, completion: 0, total: 0 },
    }
  }

  /**
   * Validate the generated fix
   */
  private async validateGeneratedFix(
    fix: LegacyAutoFixResult,
    _context: LegacyFixContext
  ): Promise<LegacyAutoFixResult> {
    // Basic validation - check that the fix doesn't introduce obvious issues
    const validationIssues: string[] = []

    // Check for common security anti-patterns in the fixed code
    const dangerousPatterns = [
      { pattern: /eval\(/gi, issue: 'Uses eval() which is dangerous' },
      { pattern: /exec\(/gi, issue: 'Uses exec() which may be dangerous' },
      { pattern: /innerHTML\s*=/gi, issue: 'Uses innerHTML without sanitization' },
      { pattern: /dangerouslySetInnerHTML/gi, issue: 'Uses dangerouslySetInnerHTML' },
    ]

    for (const { pattern, issue } of dangerousPatterns) {
      if (pattern.test(fix.fixedCode) && !pattern.test(fix.originalCode)) {
        validationIssues.push(`New security issue: ${issue}`)
      }
    }

    // Check that the fix actually changed something
    if (fix.fixedCode === fix.originalCode) {
      validationIssues.push('Fix did not make any changes')
      fix.success = false
    }

    // Adjust confidence based on validation
    if (validationIssues.length > 0) {
      fix.confidence = Math.max(0.1, fix.confidence - 0.2 * validationIssues.length)
      fix.warnings = [...fix.warnings, ...validationIssues]
    }

    return fix
  }

  /**
   * Create fallback response when AI fails
   */
  private createFallbackResponse(
    cweId: string,
    context: LegacyFixContext,
    originalCode: string,
    error: unknown
  ): AIFixResponse {
    return {
      fix: {
        success: false,
        originalCode,
        fixedCode: originalCode,
        cweId,
        description: 'AI fix generation failed',
        linesChanged: [],
        confidence: 0,
        requiredImports: [],
        warnings: ['AI fix generation failed - manual remediation required'],
        error: error instanceof Error ? error.message : 'Unknown error',
        sourceLanguage: context.sourceLanguage,
        dependencies: [],
        dependents: [],
      },
      explanation: 'AI fix generation failed due to an error',
      securityAnalysis: {
        vulnerabilityMitigated: false,
        newVulnerabilitiesIntroduced: false,
        complianceNotes: ['Manual remediation required'],
      },
      confidenceReasoning: 'AI generation failed',
      tokenUsage: { prompt: 0, completion: 0, total: 0 },
    }
  }

  /**
   * Record learning entry for feedback
   */
  recordFeedback(
    fixId: string,
    cweId: string,
    language: string,
    originalCode: string,
    fixedCode: string,
    wasApproved: boolean,
    wasReverted: boolean,
    userFeedback?: string
  ): void {
    this.learningHistory.push({
      fixId,
      cweId,
      language,
      originalCode,
      fixedCode,
      wasApproved,
      wasReverted,
      userFeedback,
      timestamp: new Date(),
    })

    // In production, this would persist to database
    // and potentially trigger model fine-tuning
  }

  /**
   * Get learning statistics
   */
  getLearningStats(): {
    totalFixes: number
    approvalRate: number
    revertRate: number
    byLanguage: Map<string, { approved: number; reverted: number }>
    byCWE: Map<string, { approved: number; reverted: number }>
  } {
    const totalFixes = this.learningHistory.length
    const approved = this.learningHistory.filter(e => e.wasApproved).length
    const reverted = this.learningHistory.filter(e => e.wasReverted).length

    const byLanguage = new Map<string, { approved: number; reverted: number }>()
    const byCWE = new Map<string, { approved: number; reverted: number }>()

    for (const entry of this.learningHistory) {
      // By language
      const langStats = byLanguage.get(entry.language) || { approved: 0, reverted: 0 }
      if (entry.wasApproved) langStats.approved++
      if (entry.wasReverted) langStats.reverted++
      byLanguage.set(entry.language, langStats)

      // By CWE
      const cweStats = byCWE.get(entry.cweId) || { approved: 0, reverted: 0 }
      if (entry.wasApproved) cweStats.approved++
      if (entry.wasReverted) cweStats.reverted++
      byCWE.set(entry.cweId, cweStats)
    }

    return {
      totalFixes,
      approvalRate: totalFixes > 0 ? approved / totalFixes : 0,
      revertRate: totalFixes > 0 ? reverted / totalFixes : 0,
      byLanguage,
      byCWE,
    }
  }

  // ============================================================================
  // Helper Methods
  // ============================================================================

  private extractCWEId(issue: EnhancedSecurityIssue | RuleViolation): string {
    if ('cweId' in issue && issue.cweId) return issue.cweId
    if ('rule' in issue && issue.rule?.cweId) return issue.rule.cweId
    return ''
  }

  private extractLine(issue: EnhancedSecurityIssue | RuleViolation): number {
    if ('line' in issue) return issue.line
    if ('location' in issue) return issue.location.line
    return 1
  }

  private getCodeContext(content: string, lineNumber: number, contextLines: number): string {
    const lines = content.split('\n')
    const start = Math.max(0, lineNumber - contextLines - 1)
    const end = Math.min(lines.length, lineNumber + contextLines)
    return lines.slice(start, end).join('\n')
  }

  private detectChangedLines(original: string, fixed: string): number[] {
    const originalLines = original.split('\n')
    const fixedLines = fixed.split('\n')
    const changedLines: number[] = []

    const maxLines = Math.max(originalLines.length, fixedLines.length)
    for (let i = 0; i < maxLines; i++) {
      if (originalLines[i] !== fixedLines[i]) {
        changedLines.push(i + 1)
      }
    }

    return changedLines
  }

  private hashCode(str: string): string {
    let hash = 0
    for (let i = 0; i < str.length; i++) {
      const char = str.charCodeAt(i)
      hash = ((hash << 5) - hash) + char
      hash = hash & hash // Convert to 32bit integer
    }
    return hash.toString(16)
  }
}

// ============================================================================
// Export Singleton Factory
// ============================================================================

let _aiFixGeneratorInstance: AIPoweredFixGenerator | null = null

export function getAIPoweredFixGenerator(): AIPoweredFixGenerator {
  if (!_aiFixGeneratorInstance) {
    _aiFixGeneratorInstance = new AIPoweredFixGenerator()
  }
  return _aiFixGeneratorInstance
}

export function createAIPoweredFixGenerator(): AIPoweredFixGenerator {
  return new AIPoweredFixGenerator()
}
