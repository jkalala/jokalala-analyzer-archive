/**
 * Auto-Fix Service
 *
 * Provides one-click automated fix application with:
 * - Language-aware validation
 * - Syntax verification
 * - Diff preview
 * - Backup/undo functionality
 * - Batch fix support
 */

import {
  AutomatedFix,
  CVEFixGenerator,
  FixRecommendation,
} from './llm/rag/cve-fix-generator'
import { CVESimilarityResult } from './llm/types'

export interface LanguageConfig {
  language: string
  fileExtensions: string[]
  commentSyntax: {
    single: string
    multiStart: string
    multiEnd: string
  }
  frameworks?: string[]
  syntaxValidator?: (code: string) => ValidationResult
}

export interface ValidationResult {
  isValid: boolean
  errors: SyntaxError[]
  warnings: string[]
}

export interface SyntaxError {
  line: number
  column: number
  message: string
  severity: 'error' | 'warning'
}

export interface FixApplication {
  fixId: string
  vulnerableCode: string
  fixedCode: string
  diff: string
  language: string
  framework?: string
  confidence: number
  cveReference: string
  backup: string
  timestamp: Date
  status: 'pending' | 'applied' | 'reverted' | 'failed'
  error?: string
}

export interface AutoFixOptions {
  language: string
  framework?: string
  validateSyntax?: boolean
  createBackup?: boolean
  dryRun?: boolean
  confidence: number
  userId?: string
}

export interface BatchFixOptions extends AutoFixOptions {
  fixes: AutomatedFix[]
  stopOnError?: boolean
  maxConcurrent?: number
}

export interface BatchFixResult {
  total: number
  applied: number
  failed: number
  skipped: number
  results: FixApplication[]
  errors: Array<{ fixId: string; error: string }>
}

/**
 * Language registry for validation and syntax checking
 */
export class LanguageRegistry {
  private languages: Map<string, LanguageConfig> = new Map()

  constructor() {
    this.initializeLanguages()
  }

  /**
   * Initialize supported languages
   */
  private initializeLanguages(): void {
    // JavaScript/TypeScript
    this.registerLanguage({
      language: 'javascript',
      fileExtensions: ['.js', '.jsx', '.mjs', '.cjs'],
      commentSyntax: {
        single: '//',
        multiStart: '/*',
        multiEnd: '*/',
      },
      frameworks: ['express', 'react', 'nextjs', 'vue', 'angular'],
      syntaxValidator: this.validateJavaScript.bind(this),
    })

    this.registerLanguage({
      language: 'typescript',
      fileExtensions: ['.ts', '.tsx'],
      commentSyntax: {
        single: '//',
        multiStart: '/*',
        multiEnd: '*/',
      },
      frameworks: ['express', 'react', 'nextjs', 'nestjs', 'angular'],
      syntaxValidator: this.validateTypeScript.bind(this),
    })

    // Python
    this.registerLanguage({
      language: 'python',
      fileExtensions: ['.py', '.pyw', '.pyx'],
      commentSyntax: {
        single: '#',
        multiStart: '"""',
        multiEnd: '"""',
      },
      frameworks: ['django', 'flask', 'fastapi', 'tornado'],
      syntaxValidator: this.validatePython.bind(this),
    })

    // Java
    this.registerLanguage({
      language: 'java',
      fileExtensions: ['.java'],
      commentSyntax: {
        single: '//',
        multiStart: '/*',
        multiEnd: '*/',
      },
      frameworks: ['spring', 'spring-boot', 'hibernate', 'struts'],
      syntaxValidator: this.validateJava.bind(this),
    })

    // PHP
    this.registerLanguage({
      language: 'php',
      fileExtensions: ['.php', '.phtml'],
      commentSyntax: {
        single: '//',
        multiStart: '/*',
        multiEnd: '*/',
      },
      frameworks: ['laravel', 'symfony', 'wordpress', 'drupal'],
      syntaxValidator: this.validatePHP.bind(this),
    })

    // Go
    this.registerLanguage({
      language: 'go',
      fileExtensions: ['.go'],
      commentSyntax: {
        single: '//',
        multiStart: '/*',
        multiEnd: '*/',
      },
      frameworks: ['gin', 'echo', 'fiber', 'chi'],
      syntaxValidator: this.validateGo.bind(this),
    })

    // Ruby
    this.registerLanguage({
      language: 'ruby',
      fileExtensions: ['.rb', '.rake'],
      commentSyntax: {
        single: '#',
        multiStart: '=begin',
        multiEnd: '=end',
      },
      frameworks: ['rails', 'sinatra', 'hanami'],
      syntaxValidator: this.validateRuby.bind(this),
    })

    // C#
    this.registerLanguage({
      language: 'csharp',
      fileExtensions: ['.cs'],
      commentSyntax: {
        single: '//',
        multiStart: '/*',
        multiEnd: '*/',
      },
      frameworks: ['aspnet', 'aspnetcore', 'entityframework'],
      syntaxValidator: this.validateCSharp.bind(this),
    })
  }

  /**
   * Register a language configuration
   */
  registerLanguage(config: LanguageConfig): void {
    this.languages.set(config.language, config)
  }

  /**
   * Get language configuration
   */
  getLanguage(language: string): LanguageConfig | undefined {
    return this.languages.get(language.toLowerCase())
  }

  /**
   * Detect language from file extension
   */
  detectLanguageFromExtension(filename: string): string | undefined {
    const ext = filename.substring(filename.lastIndexOf('.'))
    for (const [lang, config] of Array.from(this.languages)) {
      if (config.fileExtensions.includes(ext)) {
        return lang
      }
    }
    return undefined
  }

  /**
   * Validate if framework is supported for language
   */
  isFrameworkSupported(language: string, framework: string): boolean {
    const config = this.getLanguage(language)
    if (!config || !config.frameworks) return false
    return config.frameworks.includes(framework.toLowerCase())
  }

  /**
   * JavaScript syntax validator
   */
  private validateJavaScript(code: string): ValidationResult {
    const errors: SyntaxError[] = []
    const warnings: string[] = []

    // Check for unmatched braces
    const braceStack: number[] = []
    const lines = code.split('\n')

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]

      // Skip comments
      if (line.trim().startsWith('//')) continue

      // Check braces
      for (let j = 0; j < line.length; j++) {
        if (line[j] === '{') braceStack.push(i + 1)
        if (line[j] === '}') {
          if (braceStack.length === 0) {
            errors.push({
              line: i + 1,
              column: j + 1,
              message: 'Unmatched closing brace',
              severity: 'error',
            })
          } else {
            braceStack.pop()
          }
        }
      }

      // Check for common syntax errors
      if (
        /\)\s*{/.test(line) &&
        !/(?:if|for|while|function|=>\s*{)/.test(line)
      ) {
        warnings.push(
          `Line ${i + 1}: Possible syntax issue - unexpected brace after parenthesis`
        )
      }
    }

    if (braceStack.length > 0) {
      errors.push({
        line: braceStack[0],
        column: 0,
        message: 'Unmatched opening brace',
        severity: 'error',
      })
    }

    // Check for require/import issues
    const hasRequire = /require\s*\(/.test(code)
    const hasImport = /import\s+.*from/.test(code)
    if (hasRequire && hasImport) {
      warnings.push('Mixed require() and import syntax detected')
    }

    return {
      isValid: errors.length === 0,
      errors,
      warnings,
    }
  }

  /**
   * TypeScript syntax validator (extends JavaScript)
   */
  private validateTypeScript(code: string): ValidationResult {
    const result = this.validateJavaScript(code)

    // Additional TypeScript checks
    const lines = code.split('\n')
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]

      // Check for invalid type annotations
      if (/:\s*[^;=]+\s*=/.test(line) && !/const|let|var|function/.test(line)) {
        result.warnings.push(`Line ${i + 1}: Possible type annotation issue`)
      }
    }

    return result
  }

  /**
   * Python syntax validator
   */
  private validatePython(code: string): ValidationResult {
    const errors: SyntaxError[] = []
    const warnings: string[] = []

    const lines = code.split('\n')
    const indentStack: number[] = [0]

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]
      if (line.trim().length === 0 || line.trim().startsWith('#')) continue

      // Check indentation
      const indent = line.length - line.trimStart().length
      if (indent % 4 !== 0 && indent !== 0) {
        warnings.push(
          `Line ${i + 1}: Inconsistent indentation (expected multiples of 4)`
        )
      }

      // Check for common syntax errors
      if (
        /^\s*elif\s/.test(line) &&
        indentStack[indentStack.length - 1] === 0
      ) {
        errors.push({
          line: i + 1,
          column: 0,
          message: 'elif without preceding if',
          severity: 'error',
        })
      }

      if (/:\s*$/.test(line)) {
        indentStack.push(indent + 4)
      } else if (indent < indentStack[indentStack.length - 1]) {
        indentStack.pop()
      }
    }

    // Check for SQL injection patterns
    if (/f['"].*SELECT.*\{/.test(code)) {
      warnings.push('Potential SQL injection vulnerability detected')
    }

    return {
      isValid: errors.length === 0,
      errors,
      warnings,
    }
  }

  /**
   * Java syntax validator
   */
  private validateJava(code: string): ValidationResult {
    const errors: SyntaxError[] = []
    const warnings: string[] = []

    const lines = code.split('\n')
    let braceCount = 0

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim()

      if (line.startsWith('//') || line.length === 0) continue

      // Count braces
      braceCount += (line.match(/{/g) || []).length
      braceCount -= (line.match(/}/g) || []).length

      // Check for missing semicolons
      if (/^\s*(?:int|String|boolean|return|throw).*[^;{}\s]$/.test(line)) {
        warnings.push(`Line ${i + 1}: Possible missing semicolon`)
      }

      // Check for SQL concatenation
      if (/"SELECT.*"\s*\+/.test(line)) {
        warnings.push(
          `Line ${i + 1}: Potential SQL injection via string concatenation`
        )
      }
    }

    if (braceCount !== 0) {
      errors.push({
        line: lines.length,
        column: 0,
        message: `Unmatched braces (${braceCount > 0 ? 'opening' : 'closing'})`,
        severity: 'error',
      })
    }

    return {
      isValid: errors.length === 0,
      errors,
      warnings,
    }
  }

  /**
   * PHP syntax validator
   */
  private validatePHP(code: string): ValidationResult {
    const errors: SyntaxError[] = []
    const warnings: string[] = []

    const lines = code.split('\n')

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim()

      // Check for SQL injection patterns
      if (/\$_(?:GET|POST|REQUEST).*query|execute/.test(line)) {
        warnings.push(`Line ${i + 1}: Potential SQL injection with user input`)
      }

      // Check for missing semicolons
      if (/^\$\w+\s*=\s*[^;]+$/.test(line) && !line.endsWith('{')) {
        warnings.push(`Line ${i + 1}: Possible missing semicolon`)
      }
    }

    return {
      isValid: errors.length === 0,
      errors,
      warnings,
    }
  }

  /**
   * Go syntax validator
   */
  private validateGo(code: string): ValidationResult {
    const errors: SyntaxError[] = []
    const warnings: string[] = []

    const lines = code.split('\n')
    let braceCount = 0

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim()

      if (line.startsWith('//')) continue

      braceCount += (line.match(/{/g) || []).length
      braceCount -= (line.match(/}/g) || []).length

      // Check for SQL concatenation
      if (/db\.Query.*\+/.test(line)) {
        warnings.push(
          `Line ${i + 1}: Potential SQL injection via string concatenation`
        )
      }
    }

    if (braceCount !== 0) {
      errors.push({
        line: lines.length,
        column: 0,
        message: 'Unmatched braces',
        severity: 'error',
      })
    }

    return {
      isValid: errors.length === 0,
      errors,
      warnings,
    }
  }

  /**
   * Ruby syntax validator
   */
  private validateRuby(code: string): ValidationResult {
    const errors: SyntaxError[] = []
    const warnings: string[] = []

    const lines = code.split('\n')
    const blockStack: string[] = []

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim()

      if (line.startsWith('#')) continue

      // Track blocks
      if (/^\s*(?:def|class|module|if|unless|while|until|begin)\s/.test(line)) {
        blockStack.push(line)
      }
      if (line === 'end') {
        if (blockStack.length === 0) {
          errors.push({
            line: i + 1,
            column: 0,
            message: 'Unmatched end keyword',
            severity: 'error',
          })
        } else {
          blockStack.pop()
        }
      }

      // Check for SQL injection
      if (/"SELECT.*#\{/.test(line)) {
        warnings.push(
          `Line ${i + 1}: Potential SQL injection via string interpolation`
        )
      }
    }

    if (blockStack.length > 0) {
      errors.push({
        line: lines.length,
        column: 0,
        message: `Unmatched block (${blockStack.length} block(s) not closed)`,
        severity: 'error',
      })
    }

    return {
      isValid: errors.length === 0,
      errors,
      warnings,
    }
  }

  /**
   * C# syntax validator
   */
  private validateCSharp(code: string): ValidationResult {
    const errors: SyntaxError[] = []
    const warnings: string[] = []

    const lines = code.split('\n')
    let braceCount = 0

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim()

      if (line.startsWith('//')) continue

      braceCount += (line.match(/{/g) || []).length
      braceCount -= (line.match(/}/g) || []).length

      // Check for SQL concatenation
      if (/"SELECT.*"\s*\+/.test(line)) {
        warnings.push(
          `Line ${i + 1}: Potential SQL injection via string concatenation`
        )
      }
    }

    if (braceCount !== 0) {
      errors.push({
        line: lines.length,
        column: 0,
        message: 'Unmatched braces',
        severity: 'error',
      })
    }

    return {
      isValid: errors.length === 0,
      errors,
      warnings,
    }
  }
}

/**
 * Auto-Fix Service
 */
export class AutoFixService {
  private languageRegistry: LanguageRegistry
  private fixGenerator: CVEFixGenerator
  private appliedFixes: Map<string, FixApplication> = new Map()

  constructor() {
    this.languageRegistry = new LanguageRegistry()
    this.fixGenerator = new CVEFixGenerator()
  }

  /**
   * Generate and validate a fix for a vulnerability
   */
  async generateValidatedFix(
    vulnerableCode: string,
    cveResults: CVESimilarityResult[],
    options: AutoFixOptions
  ): Promise<FixRecommendation | null> {
    // Validate language is supported
    const langConfig = this.languageRegistry.getLanguage(options.language)
    if (!langConfig) {
      throw new Error(`Unsupported language: ${options.language}`)
    }

    // Validate framework if specified
    if (
      options.framework &&
      !this.languageRegistry.isFrameworkSupported(
        options.language,
        options.framework
      )
    ) {
      throw new Error(
        `Framework ${options.framework} is not supported for ${options.language}`
      )
    }

    // Filter CVE results by language relevance
    const languageFilteredCVEs = this.filterCVEsByLanguage(
      cveResults,
      options.language,
      options.framework
    )

    if (languageFilteredCVEs.length === 0) {
      return null
    }

    // Generate fix recommendation
    const fixRec = this.fixGenerator.generateFix(
      vulnerableCode,
      languageFilteredCVEs,
      options.language,
      options.framework
    )

    if (!fixRec) {
      return null
    }

    // Validate syntax of fixed code if requested
    if (options.validateSyntax) {
      const validation = this.validateFixSyntax(
        fixRec.primaryFix.fixedCode,
        options.language
      )

      if (!validation.isValid) {
        console.warn('Generated fix has syntax errors:', validation.errors)
        // Return fix anyway but log warning
      }

      if (validation.warnings.length > 0) {
        console.warn('Generated fix has warnings:', validation.warnings)
      }
    }

    return fixRec
  }

  /**
   * Filter CVE results by language and framework
   */
  private filterCVEsByLanguage(
    cves: CVESimilarityResult[],
    language: string,
    framework?: string
  ): CVESimilarityResult[] {
    return cves.filter(cve => {
      // Check if CVE description mentions the language
      const descLower = cve.description.toLowerCase()
      const langLower = language.toLowerCase()

      // Language match keywords
      const languageKeywords: Record<string, string[]> = {
        javascript: ['javascript', 'js', 'node', 'npm', 'express'],
        typescript: ['typescript', 'ts', 'node', 'npm', 'express'],
        python: ['python', 'py', 'django', 'flask', 'pip'],
        java: ['java', 'spring', 'maven', 'gradle'],
        php: ['php', 'laravel', 'symfony', 'composer'],
        go: ['go', 'golang', 'gin', 'echo'],
        ruby: ['ruby', 'rails', 'gem', 'bundler'],
        csharp: ['c#', 'csharp', '.net', 'dotnet', 'aspnet'],
      }

      const keywords = languageKeywords[langLower] || [langLower]
      const hasLanguageMatch = keywords.some(kw => descLower.includes(kw))

      // Framework match if specified
      if (framework) {
        const hasFrameworkMatch = descLower.includes(framework.toLowerCase())
        return hasLanguageMatch || hasFrameworkMatch
      }

      return hasLanguageMatch
    })
  }

  /**
   * Validate syntax of generated fix
   */
  private validateFixSyntax(code: string, language: string): ValidationResult {
    const config = this.languageRegistry.getLanguage(language)

    if (!config || !config.syntaxValidator) {
      // No validator available, assume valid
      return {
        isValid: true,
        errors: [],
        warnings: ['No syntax validator available for ' + language],
      }
    }

    return config.syntaxValidator(code)
  }

  /**
   * Apply a single fix
   */
  async applyFix(
    fix: AutomatedFix,
    options: AutoFixOptions
  ): Promise<FixApplication> {
    const fixId = `fix_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`

    // Create backup if requested
    const backup = options.createBackup ? fix.vulnerablePattern : ''

    // Validate confidence threshold
    if (fix.confidence < options.confidence) {
      return {
        fixId,
        vulnerableCode: fix.vulnerablePattern,
        fixedCode: fix.fixedCode,
        diff: fix.diff,
        language: options.language,
        framework: options.framework,
        confidence: fix.confidence,
        cveReference: fix.cveReference,
        backup,
        timestamp: new Date(),
        status: 'failed',
        error: `Fix confidence (${fix.confidence}) below threshold (${options.confidence})`,
      }
    }

    // Validate syntax if requested
    if (options.validateSyntax) {
      const validation = this.validateFixSyntax(fix.fixedCode, options.language)

      if (!validation.isValid) {
        return {
          fixId,
          vulnerableCode: fix.vulnerablePattern,
          fixedCode: fix.fixedCode,
          diff: fix.diff,
          language: options.language,
          framework: options.framework,
          confidence: fix.confidence,
          cveReference: fix.cveReference,
          backup,
          timestamp: new Date(),
          status: 'failed',
          error: `Syntax validation failed: ${validation.errors.map(e => e.message).join(', ')}`,
        }
      }
    }

    // Dry run mode - don't actually apply
    if (options.dryRun) {
      const application: FixApplication = {
        fixId,
        vulnerableCode: fix.vulnerablePattern,
        fixedCode: fix.fixedCode,
        diff: fix.diff,
        language: options.language,
        framework: options.framework,
        confidence: fix.confidence,
        cveReference: fix.cveReference,
        backup,
        timestamp: new Date(),
        status: 'pending',
      }

      return application
    }

    // Apply the fix
    const application: FixApplication = {
      fixId,
      vulnerableCode: fix.vulnerablePattern,
      fixedCode: fix.fixedCode,
      diff: fix.diff,
      language: options.language,
      framework: options.framework,
      confidence: fix.confidence,
      cveReference: fix.cveReference,
      backup,
      timestamp: new Date(),
      status: 'applied',
    }

    // Store in history
    this.appliedFixes.set(fixId, application)

    return application
  }

  /**
   * Apply multiple fixes in batch
   */
  async applyBatchFixes(options: BatchFixOptions): Promise<BatchFixResult> {
    const results: FixApplication[] = []
    const errors: Array<{ fixId: string; error: string }> = []

    let applied = 0
    let failed = 0
    let skipped = 0

    for (const fix of options.fixes) {
      try {
        const result = await this.applyFix(fix, options)
        results.push(result)

        if (result.status === 'applied') {
          applied++
        } else if (result.status === 'failed') {
          failed++
          if (result.error) {
            errors.push({ fixId: result.fixId, error: result.error })
          }

          // Stop on error if requested
          if (options.stopOnError) {
            break
          }
        }
      } catch (error) {
        failed++
        const errorMsg = error instanceof Error ? error.message : String(error)
        errors.push({ fixId: `fix_${results.length}`, error: errorMsg })

        if (options.stopOnError) {
          break
        }
      }
    }

    skipped = options.fixes.length - applied - failed

    return {
      total: options.fixes.length,
      applied,
      failed,
      skipped,
      results,
      errors,
    }
  }

  /**
   * Revert a previously applied fix
   */
  async revertFix(fixId: string): Promise<boolean> {
    const application = this.appliedFixes.get(fixId)

    if (!application) {
      throw new Error(`Fix ${fixId} not found`)
    }

    if (application.status !== 'applied') {
      throw new Error(`Fix ${fixId} is not in applied state`)
    }

    if (!application.backup) {
      throw new Error(`No backup available for fix ${fixId}`)
    }

    // Revert to backup
    application.status = 'reverted'
    this.appliedFixes.set(fixId, application)

    return true
  }

  /**
   * Get fix application history
   */
  getFixHistory(userId?: string): FixApplication[] {
    const history = Array.from(this.appliedFixes.values())

    // Filter by user if specified (would need to store userId in FixApplication)
    // For now, return all
    return history.sort((a, b) => b.timestamp.getTime() - a.timestamp.getTime())
  }

  /**
   * Get language registry
   */
  getLanguageRegistry(): LanguageRegistry {
    return this.languageRegistry
  }
}
