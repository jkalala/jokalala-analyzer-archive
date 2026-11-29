/**
 * Context Validator for Static Analysis Results
 *
 * This module provides validation to prevent misclassification of vulnerabilities
 * by analyzing the surrounding code context and detecting false positives.
 *
 * Key improvements:
 * 1. Better language detection using multiple signals
 * 2. Context-aware vulnerability validation
 * 3. False positive detection for common patterns
 * 4. Confidence adjustment based on context
 */

import type { EnhancedSecurityIssue } from '../types'

/**
 * Language detection result with confidence breakdown
 */
export interface LanguageDetectionResult {
  language: string
  confidence: number
  signals: {
    fileExtension: number
    keywords: number
    syntax: number
    imports: number
    disambiguation: number
  }
  alternatives?: Array<{ language: string; confidence: number }>
}

/**
 * Validation result for a vulnerability
 */
export interface ValidationResult {
  isValid: boolean
  confidence: number
  adjustedConfidence: number
  isFalsePositive: boolean
  falsePositiveReason?: string
  correctClassification?: string
  warnings: string[]
}

/**
 * Language detection patterns - more comprehensive than before
 */
const LANGUAGE_PATTERNS: Record<string, {
  extensions: string[]
  keywords: RegExp[]
  syntax: RegExp[]
  imports: RegExp[]
  antiPatterns?: RegExp[]  // Patterns that indicate it's NOT this language
  uniqueIndicators?: RegExp[]  // Strong indicators for this language
}> = {
  java: {
    extensions: ['.java'],
    keywords: [
      /\bpublic\s+class\b/,
      /\bprivate\s+\w+\s+\w+\s*\(/,
      /\bprotected\s+/,
      /\bvoid\s+main\s*\(/,
      /\bextends\s+\w+/,
      /\bimplements\s+\w+/,
      /\bthrows\s+\w+Exception\b/,
      /\bfinal\s+\w+/,
      /\bstatic\s+\w+/,
      /\bString\s+\w+\s*=/,
      /\bint\s+\w+\s*=/,
      /\bboolean\s+\w+\s*=/,
    ],
    syntax: [
      /;\s*$/m,  // Semicolons at end of lines
      /@\w+\s*$/m,  // Annotations
      /\bnew\s+\w+\s*\(/,
      /\w+\.\w+\s*\(/,  // Method calls
    ],
    imports: [
      /import\s+java\./,
      /import\s+javax\./,
      /import\s+org\.springframework\./,
      /import\s+com\./,
    ],
    uniqueIndicators: [
      /import\s+java\.sql\./,
      /import\s+javax\.servlet\./,
      /System\.out\.println/,
      /PreparedStatement/,
      /JdbcTemplate/,
      /@Repository/,
      /@Service/,
      /@Controller/,
      /@Autowired/,
    ],
  },

  javascript: {
    extensions: ['.js', '.mjs', '.cjs'],
    keywords: [
      /\bconst\s+\w+\s*=/,
      /\blet\s+\w+\s*=/,
      /\bvar\s+\w+\s*=/,
      /\bfunction\s+\w+\s*\(/,
      /=>\s*\{/,  // Arrow functions
      /\basync\s+function\b/,
      /\bawait\s+/,
    ],
    syntax: [
      /\.\.\./,  // Spread operator
      /`[^`]*\$\{/,  // Template literals
      /===|!==/,  // Strict equality
    ],
    imports: [
      /require\s*\(\s*['"]/,
      /import\s+.*\s+from\s+['"]/,
      /module\.exports/,
      /export\s+(?:default|const|function|class)/,
    ],
    uniqueIndicators: [
      /console\.log/,
      /process\.env/,
      /fs\.readFile/,
      /express\(\)/,
      /app\.(?:get|post|put|delete)\s*\(/,
      /req\.(?:body|query|params)/,
      /res\.(?:send|json|render)/,
    ],
    antiPatterns: [
      /import\s+java\./,
      /public\s+class\s+\w+\s*\{/,
      /\#include\s*</,
    ],
  },

  typescript: {
    extensions: ['.ts', '.tsx'],
    keywords: [
      /:\s*(?:string|number|boolean|any|void|never|unknown)/,
      /\binterface\s+\w+/,
      /\btype\s+\w+\s*=/,
      /\benum\s+\w+/,
      /\bas\s+\w+/,
      /<\w+>/,  // Generic types
    ],
    syntax: [
      /\?\./,  // Optional chaining
      /\?\?/,  // Nullish coalescing
      /!\./,   // Non-null assertion
    ],
    imports: [
      /import\s+.*\s+from\s+['"]/,
      /import\s+type\s+/,
      /export\s+type\s+/,
    ],
    uniqueIndicators: [
      /:\s*React\.FC/,
      /:\s*Promise<\w+>/,
      /:\s*\w+\[\]/,
      /as\s+const/,
    ],
  },

  python: {
    extensions: ['.py'],
    keywords: [
      /\bdef\s+\w+\s*\(/,
      /\bclass\s+\w+\s*[\(:]/,
      /\bif\s+__name__\s*==\s*['"]__main__['"]/,
      /\bprint\s*\(/,
      /\bself\./,
      /\bNone\b/,
      /\bTrue\b|\bFalse\b/,
      /\blambda\s+/,
    ],
    syntax: [
      /:\s*$/m,  // Colons for blocks
      /#.*$/m,   // Python comments
      /'''[\s\S]+'''/,  // Triple quotes (use [\s\S] instead of . with s flag)
      /f["'].*\{/,  // f-strings
    ],
    imports: [
      /from\s+\w+\s+import\b/,
      /import\s+\w+$/m,
      /from\s+flask\s+import/,
      /from\s+django/,
    ],
    uniqueIndicators: [
      /cursor\.execute/,
      /request\.(?:args|form)\.get/,
      /@app\.route/,
      /render_template/,
      /SQLAlchemy/,
    ],
    antiPatterns: [
      /\bfunction\s+\w+\s*\(/,
      /\bconst\s+\w+\s*=/,
      /public\s+class/,
    ],
  },

  php: {
    extensions: ['.php'],
    keywords: [
      /<\?php/,
      /\$\w+\s*=/,
      /\bfunction\s+\w+\s*\(/,
      /\becho\s+/,
      /\bclass\s+\w+\s*\{/,
    ],
    syntax: [
      /->/,  // Object operator
      /=>/,  // Array arrow
      /::/,  // Scope resolution
    ],
    imports: [
      /require(_once)?\s*\(/,
      /include(_once)?\s*\(/,
      /use\s+\w+\\/,
      /namespace\s+\w+/,
    ],
    uniqueIndicators: [
      /\$_GET\[/,
      /\$_POST\[/,
      /\$_REQUEST\[/,
      /mysqli_query/,
      /PDO\s*\(/,
    ],
    antiPatterns: [
      /import\s+java\./,
      /console\.log/,
      /\bdef\s+\w+\(/,
    ],
  },

  cpp: {
    extensions: ['.cpp', '.cc', '.cxx', '.c', '.h', '.hpp'],
    keywords: [
      /\#include\s*</,
      /\#include\s*"/,
      /\bint\s+main\s*\(/,
      /\bvoid\s+\w+\s*\([^)]*\)\s*\{/,
      /\bclass\s+\w+\s*[\{:]/,
      /\bstruct\s+\w+\s*\{/,
      /\btemplate\s*</,
    ],
    syntax: [
      /::/,   // Scope resolution
      /->|\.(?=\w)/,  // Member access
      /\*\w+/,  // Pointer declarations
      /&\w+/,   // Reference declarations
    ],
    imports: [
      /\#include\s*<iostream>/,
      /\#include\s*<string>/,
      /\#include\s*<vector>/,
      /using\s+namespace\s+std/,
    ],
    uniqueIndicators: [
      /std::/,
      /cout\s*<</,
      /cin\s*>>/,
      /nullptr/,
      /new\s+\w+\s*\[/,
      /delete\s*\[?\]?\s*\w+/,
    ],
    antiPatterns: [
      /<\?php/,
      /console\.log/,
      /\bdef\s+\w+\(/,
    ],
  },

  go: {
    extensions: ['.go'],
    keywords: [
      /\bpackage\s+\w+/,
      /\bfunc\s+\w+\s*\(/,
      /\btype\s+\w+\s+struct\b/,
      /\btype\s+\w+\s+interface\b/,
      /\bdefer\s+/,
      /\bgo\s+\w+/,
      /\bchan\s+/,
    ],
    syntax: [
      /:=/,   // Short variable declaration
      /\.\.\./,  // Variadic
    ],
    imports: [
      /import\s*\(/,
      /import\s+"[^"]+"/,
    ],
    uniqueIndicators: [
      /fmt\.Printf/,
      /http\.HandleFunc/,
      /json\.Marshal/,
      /\bnil\b/,
    ],
  },

  csharp: {
    extensions: ['.cs'],
    keywords: [
      /\bnamespace\s+\w+/,
      /\busing\s+System/,
      /\bpublic\s+class\b/,
      /\bprivate\s+\w+\s+\w+\s*\{/,
      /\basync\s+Task\b/,
      /\bvar\s+\w+\s*=/,
    ],
    syntax: [
      /=>/,  // Lambda
      /\?\?/,  // Null coalescing
      /\?\./,  // Null conditional
    ],
    imports: [
      /using\s+\w+\.\w+/,
      /using\s+Microsoft\./,
    ],
    uniqueIndicators: [
      /Console\.WriteLine/,
      /\[HttpGet\]/,
      /\[HttpPost\]/,
      /IActionResult/,
      /\.NET/,
    ],
  },
}

/**
 * Safe code patterns that indicate NOT a vulnerability
 */
const SAFE_PATTERNS: Record<string, Array<{
  pattern: RegExp
  description: string
  vulnTypes: string[]
}>> = {
  sql_injection: [
    {
      pattern: /PreparedStatement|prepareStatement/i,
      description: 'Uses Java PreparedStatement',
      vulnTypes: ['sql_injection', 'SQL Injection', 'CWE-89'],
    },
    {
      pattern: /jdbcTemplate\s*\.\s*(?:query|queryForObject|update)\s*\([^)]+,\s*new\s+\w+RowMapper/i,
      description: 'Uses JdbcTemplate with RowMapper',
      vulnTypes: ['sql_injection', 'SQL Injection', 'CWE-89'],
    },
    {
      pattern: /cursor\.execute\s*\([^,]+,\s*[\(\[]/i,
      description: 'Uses Python parameterized query',
      vulnTypes: ['sql_injection', 'SQL Injection', 'CWE-89'],
    },
    {
      pattern: /\$\d+|:\w+|\?(?:\s*,|\s*\))/,
      description: 'Uses parameterized query placeholders',
      vulnTypes: ['sql_injection', 'SQL Injection', 'CWE-89'],
    },
    {
      pattern: /setString|setInt|setLong|setParameter/i,
      description: 'Uses parameter binding',
      vulnTypes: ['sql_injection', 'SQL Injection', 'CWE-89'],
    },
    {
      pattern: /session\.query\s*\(|\.filter\s*\(/i,
      description: 'Uses SQLAlchemy ORM',
      vulnTypes: ['sql_injection', 'SQL Injection', 'CWE-89'],
    },
  ],

  command_injection: [
    {
      pattern: /shell\s*=\s*False/i,
      description: 'Subprocess with shell=False',
      vulnTypes: ['command_injection', 'OS Command Injection', 'CWE-78'],
    },
    {
      pattern: /execFile\s*\(/i,
      description: 'Uses execFile instead of exec',
      vulnTypes: ['command_injection', 'OS Command Injection', 'CWE-78'],
    },
    {
      pattern: /subprocess\.(?:run|call|Popen)\s*\(\s*\[/i,
      description: 'Subprocess with argument list',
      vulnTypes: ['command_injection', 'OS Command Injection', 'CWE-78'],
    },
  ],

  xss: [
    {
      pattern: /\.textContent\s*=/i,
      description: 'Uses textContent (safe)',
      vulnTypes: ['xss', 'XSS', 'Cross-Site Scripting', 'CWE-79'],
    },
    {
      pattern: /DOMPurify\.sanitize/i,
      description: 'Uses DOMPurify sanitization',
      vulnTypes: ['xss', 'XSS', 'Cross-Site Scripting', 'CWE-79'],
    },
    {
      pattern: /htmlspecialchars\s*\(/i,
      description: 'Uses htmlspecialchars',
      vulnTypes: ['xss', 'XSS', 'Cross-Site Scripting', 'CWE-79'],
    },
    {
      pattern: /encodeURIComponent|escape\s*\(/i,
      description: 'Uses encoding function',
      vulnTypes: ['xss', 'XSS', 'Cross-Site Scripting', 'CWE-79'],
    },
  ],

  code_injection: [
    {
      pattern: /ast\.literal_eval/i,
      description: 'Uses ast.literal_eval (safe)',
      vulnTypes: ['code_injection', 'eval', 'CWE-95'],
    },
    {
      pattern: /JSON\.parse\s*\(/i,
      description: 'Uses JSON.parse (safe)',
      vulnTypes: ['code_injection', 'eval', 'CWE-95'],
    },
  ],

  path_traversal: [
    {
      pattern: /path\.resolve|path\.normalize|realpath/i,
      description: 'Uses path normalization',
      vulnTypes: ['path_traversal', 'Directory Traversal', 'CWE-22'],
    },
    {
      pattern: /path\.basename/i,
      description: 'Uses basename to strip directories',
      vulnTypes: ['path_traversal', 'Directory Traversal', 'CWE-22'],
    },
  ],
}

/**
 * Misclassification patterns - common false positives
 */
const MISCLASSIFICATION_PATTERNS: Array<{
  codePattern: RegExp
  wrongTypes: string[]
  correctType?: string
  reason: string
}> = [
  {
    codePattern: /print\s*\(|console\.log|logger\.\w+|System\.out\.print/i,
    wrongTypes: ['sql_injection', 'command_injection', 'xss', 'code_injection'],
    correctType: 'logging_statement',
    reason: 'Logging/print statements are not vulnerabilities',
  },
  {
    codePattern: /(?:test|spec|mock|stub)\.(?:ts|js|py|java)$/i,
    wrongTypes: ['sql_injection', 'xss', 'command_injection'],
    reason: 'Test files often contain intentionally vulnerable examples',
  },
  {
    codePattern: /\/\/\s*vulnerable|\/\/\s*example|\/\/\s*bad|#\s*vulnerable|#\s*example/i,
    wrongTypes: ['sql_injection', 'xss', 'command_injection'],
    reason: 'Commented example code',
  },
  {
    codePattern: /jdbcTemplate\.queryForObject\s*\([^,]+,\s*\w+\.class\s*,/i,
    wrongTypes: ['sql_injection'],
    correctType: 'safe_parameterized_query',
    reason: 'JdbcTemplate with proper parameter binding is safe',
  },
]

/**
 * Detect programming language from code and filename
 */
export function detectLanguage(code: string, filename?: string): LanguageDetectionResult {
  const scores: Record<string, { total: number; signals: { fileExtension: number; keywords: number; syntax: number; imports: number; disambiguation: number } }> = {}

  // Initialize scores for all languages
  for (const lang of Object.keys(LANGUAGE_PATTERNS)) {
    scores[lang] = {
      total: 0,
      signals: { fileExtension: 0, keywords: 0, syntax: 0, imports: 0, disambiguation: 0 }
    }
  }

  // Check file extension (high confidence)
  if (filename) {
    for (const [lang, config] of Object.entries(LANGUAGE_PATTERNS)) {
      for (const ext of config.extensions) {
        if (filename.toLowerCase().endsWith(ext)) {
          scores[lang].signals.fileExtension = 0.35
          scores[lang].total += 0.35
        }
      }
    }
  }

  // Check keyword patterns
  for (const [lang, config] of Object.entries(LANGUAGE_PATTERNS)) {
    let keywordMatches = 0
    for (const pattern of config.keywords) {
      if (pattern.test(code)) {
        keywordMatches++
      }
    }
    const keywordScore = (keywordMatches / config.keywords.length) * 0.25
    scores[lang].signals.keywords = keywordScore
    scores[lang].total += keywordScore
  }

  // Check syntax patterns
  for (const [lang, config] of Object.entries(LANGUAGE_PATTERNS)) {
    let syntaxMatches = 0
    for (const pattern of config.syntax) {
      if (pattern.test(code)) {
        syntaxMatches++
      }
    }
    const syntaxScore = (syntaxMatches / config.syntax.length) * 0.15
    scores[lang].signals.syntax = syntaxScore
    scores[lang].total += syntaxScore
  }

  // Check import patterns
  for (const [lang, config] of Object.entries(LANGUAGE_PATTERNS)) {
    let importMatches = 0
    for (const pattern of config.imports) {
      if (pattern.test(code)) {
        importMatches++
      }
    }
    const importScore = (importMatches / config.imports.length) * 0.15
    scores[lang].signals.imports = importScore
    scores[lang].total += importScore
  }

  // Check unique indicators (strong signals)
  for (const [lang, config] of Object.entries(LANGUAGE_PATTERNS)) {
    if (config.uniqueIndicators) {
      let uniqueMatches = 0
      for (const pattern of config.uniqueIndicators) {
        if (pattern.test(code)) {
          uniqueMatches++
        }
      }
      if (uniqueMatches > 0) {
        const boost = Math.min(0.2, uniqueMatches * 0.05)
        scores[lang].signals.disambiguation = boost
        scores[lang].total += boost
      }
    }
  }

  // Apply anti-patterns (reduce score for wrong matches)
  for (const [lang, config] of Object.entries(LANGUAGE_PATTERNS)) {
    if (config.antiPatterns) {
      for (const pattern of config.antiPatterns) {
        if (pattern.test(code)) {
          scores[lang].total *= 0.3  // Heavy penalty
          scores[lang].signals.disambiguation = -0.3
          break
        }
      }
    }
  }

  // Find best language
  let bestLang = 'unknown'
  let bestScore = 0
  const alternatives: Array<{ language: string; confidence: number }> = []

  for (const [lang, data] of Object.entries(scores)) {
    if (data.total > bestScore) {
      if (bestScore > 0.2) {
        alternatives.push({ language: bestLang, confidence: bestScore })
      }
      bestScore = data.total
      bestLang = lang
    } else if (data.total > 0.2) {
      alternatives.push({ language: lang, confidence: data.total })
    }
  }

  return {
    language: bestLang,
    confidence: Math.min(bestScore, 1.0),
    signals: scores[bestLang]?.signals || {
      fileExtension: 0,
      keywords: 0,
      syntax: 0,
      imports: 0,
      disambiguation: 0
    },
    alternatives: alternatives.slice(0, 3)
  }
}

/**
 * Validate a vulnerability finding and check for false positives
 */
export function validateVulnerability(
  issue: EnhancedSecurityIssue,
  code: string,
  detectedLanguage?: LanguageDetectionResult
): ValidationResult {
  const warnings: string[] = []
  let isValid = true
  let isFalsePositive = false
  let falsePositiveReason: string | undefined
  let correctClassification: string | undefined
  let adjustedConfidence = issue.confidence ?? 0.7

  const vulnType = (issue.type || issue.cweId || '').toLowerCase()

  // Get the specific line of code where the issue is located
  // IMPORTANT: issue.pattern is the regex pattern string, NOT the matched code
  // We need to extract the actual code from the source using line numbers
  let codeSnippet = ''
  if (issue.line && issue.line > 0) {
    const lines = code.split('\n')
    const lineIndex = issue.line - 1
    // Get context: 2 lines before and after for better validation
    const startLine = Math.max(0, lineIndex - 2)
    const endLine = Math.min(lines.length, lineIndex + 3)
    codeSnippet = lines.slice(startLine, endLine).join('\n')
  }
  // If no line number, use a limited portion of the code (first 500 chars)
  if (!codeSnippet) {
    codeSnippet = code.substring(0, 500)
  }

  // Check safe patterns
  for (const [category, patterns] of Object.entries(SAFE_PATTERNS)) {
    for (const { pattern, description, vulnTypes } of patterns) {
      const typeMatches = vulnTypes.some(vt =>
        vulnType.includes(vt.toLowerCase())
      )

      if (typeMatches && pattern.test(codeSnippet)) {
        isFalsePositive = true
        falsePositiveReason = description
        adjustedConfidence *= 0.1
        warnings.push(`Detected safe pattern: ${description}`)
        break
      }
    }
    if (isFalsePositive) break
  }

  // Check misclassification patterns
  if (!isFalsePositive) {
    for (const { codePattern, wrongTypes, correctType, reason } of MISCLASSIFICATION_PATTERNS) {
      const typeMatches = wrongTypes.some(wt =>
        vulnType.includes(wt.toLowerCase())
      )

      if (typeMatches && codePattern.test(codeSnippet)) {
        isFalsePositive = true
        falsePositiveReason = reason
        correctClassification = correctType
        adjustedConfidence *= 0.15
        warnings.push(`Possible misclassification: ${reason}`)
        break
      }
    }
  }

  // Validate language detection
  if (detectedLanguage && detectedLanguage.confidence < 0.4) {
    warnings.push(`Low language detection confidence: ${(detectedLanguage.confidence * 100).toFixed(0)}%`)
    adjustedConfidence *= 0.8
  }

  // Check if vulnerability type matches detected language
  if (detectedLanguage && detectedLanguage.language !== 'unknown') {
    const languageMismatch = checkLanguageVulnerabilityMismatch(
      vulnType,
      detectedLanguage.language,
      codeSnippet
    )
    if (languageMismatch) {
      warnings.push(languageMismatch)
      adjustedConfidence *= 0.6
    }
  }

  // Adjust for context (print statements, comments, etc.)
  // Only check if we have a specific pattern (not the entire code file)
  // Also be more conservative: require the entire pattern to be a comment, not just contain a comment line
  const specificPattern = issue.pattern
  if (specificPattern && specificPattern !== code) {
    const trimmedPattern = specificPattern.trim()
    // Check if the ENTIRE pattern (not just any line) is a comment
    const isFullyCommented = /^(?:\/\/.*|#.*|\/\*[\s\S]*\*\/|<!--[\s\S]*-->)$/.test(trimmedPattern)
    if (isFullyCommented) {
      warnings.push('Vulnerability appears to be in commented code')
      adjustedConfidence *= 0.2
      isFalsePositive = true
      falsePositiveReason = 'Code is commented out'
    }
  }

  return {
    isValid: !isFalsePositive,
    confidence: issue.confidence ?? 0.7,
    adjustedConfidence: Math.max(0, Math.min(1, adjustedConfidence)),
    isFalsePositive,
    falsePositiveReason,
    correctClassification,
    warnings
  }
}

/**
 * Check if vulnerability type makes sense for the detected language
 */
function checkLanguageVulnerabilityMismatch(
  vulnType: string,
  language: string,
  code: string
): string | null {
  // Java-specific checks
  if (language === 'java') {
    if (vulnType.includes('eval') && !code.includes('ScriptEngine')) {
      return 'eval() is not a Java vulnerability pattern'
    }
  }

  // Python-specific checks
  if (language === 'python') {
    if (vulnType.includes('innerhtml') || vulnType.includes('document.write')) {
      return 'DOM manipulation is not a Python vulnerability pattern'
    }
  }

  // JavaScript-specific checks
  if (language === 'javascript' || language === 'typescript') {
    if (vulnType.includes('preparedstatement') || vulnType.includes('jdbctemplate')) {
      return 'Java JDBC patterns are not JavaScript vulnerabilities'
    }
  }

  return null
}

/**
 * Filter and validate a list of issues
 */
export function filterAndValidateIssues(
  issues: EnhancedSecurityIssue[],
  code: string,
  filename?: string
): {
  valid: EnhancedSecurityIssue[]
  filtered: Array<{ issue: EnhancedSecurityIssue; reason: string }>
  language: LanguageDetectionResult
} {
  const language = detectLanguage(code, filename)
  const valid: EnhancedSecurityIssue[] = []
  const filtered: Array<{ issue: EnhancedSecurityIssue; reason: string }> = []

  for (const issue of issues) {
    const validation = validateVulnerability(issue, code, language)

    if (validation.isFalsePositive) {
      filtered.push({
        issue,
        reason: validation.falsePositiveReason || 'False positive detected'
      })
    } else {
      // Update confidence with adjusted value
      valid.push({
        ...issue,
        confidence: validation.adjustedConfidence
      })
    }
  }

  return { valid, filtered, language }
}

/**
 * Export singleton utilities
 */
export const contextValidator = {
  detectLanguage,
  validateVulnerability,
  filterAndValidateIssues
}
