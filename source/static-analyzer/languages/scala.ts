/**
 * Scala Language Security Analyzer
 *
 * Provides security analysis for Scala code including:
 * - Play Framework security patterns
 * - Akka security issues
 * - SQL injection in Slick/Quill
 * - XML/XXE vulnerabilities
 * - Serialization issues
 * - Cryptographic weaknesses
 */

import type { AnalysisResult, EnhancedSecurityIssue } from '../types'

type SecurityIssue = any

// =============================================================================
// Types
// =============================================================================

export interface ScalaAnalysisContext {
  framework?: 'play' | 'akka' | 'spark' | 'cats-effect' | 'zio' | 'unknown'
  scalaVersion?: string
  usesSlick?: boolean
  usesQuill?: boolean
  usesAkkaHttp?: boolean
}

// =============================================================================
// Constants
// =============================================================================

export const SCALA_EXTENSIONS = ['.scala', '.sc'] as const

const SCALA_VULNERABILITY_PATTERNS = [
  // SQL Injection
  {
    pattern: /sql"""[^"]*\$\{[^}]+\}[^"]*"""/gi,
    title: 'Potential SQL Injection in String Interpolation',
    description:
      'SQL queries using string interpolation with untrusted input can lead to SQL injection',
    severity: 'high' as const,
    cwe: 'CWE-89',
    fix: 'Use parameterized queries with Slick or Quill',
  },
  {
    pattern: /\.sql\s*\(\s*s?["'].*\$\{?/gi,
    title: 'SQL Injection via Raw SQL',
    description:
      'Raw SQL queries with interpolated values are vulnerable to SQL injection',
    severity: 'high' as const,
    cwe: 'CWE-89',
    fix: "Use the library's parameter binding mechanism",
  },

  // Command Injection
  {
    pattern: /Runtime\.getRuntime\(\)\.exec\s*\([^)]*[\+\$]/gi,
    title: 'Command Injection Vulnerability',
    description:
      'Executing shell commands with user input can lead to command injection',
    severity: 'critical' as const,
    cwe: 'CWE-78',
    fix: 'Use ProcessBuilder with argument arrays and validate input',
  },
  {
    pattern: /sys\.process\._\s*!|Process\s*\(/gi,
    title: 'Potential Command Execution',
    description:
      'System command execution may be vulnerable if using untrusted input',
    severity: 'medium' as const,
    cwe: 'CWE-78',
    fix: 'Validate and sanitize input before command execution',
  },

  // XXE Vulnerabilities
  {
    pattern: /scala\.xml\.XML\.load(?:String|File)?\s*\(/gi,
    title: 'Potential XXE Vulnerability',
    description:
      'XML parsing without disabling external entities can lead to XXE attacks',
    severity: 'high' as const,
    cwe: 'CWE-611',
    fix: 'Use a SAXParserFactory with external entities disabled',
  },
  {
    pattern:
      /new\s+SAXParser(?!.*setFeature.*XMLConstants\.FEATURE_SECURE_PROCESSING)/gi,
    title: 'Insecure XML Parser Configuration',
    description: 'SAXParser without secure processing feature enabled',
    severity: 'medium' as const,
    cwe: 'CWE-611',
    fix: 'Enable FEATURE_SECURE_PROCESSING on the parser factory',
  },

  // Serialization Issues
  {
    pattern: /extends\s+(?:Serializable|java\.io\.Serializable)/gi,
    title: 'Serializable Class Without Security Controls',
    description:
      'Serializable classes can be exploited for deserialization attacks',
    severity: 'medium' as const,
    cwe: 'CWE-502',
    fix: 'Implement readObject/writeObject with validation, or use safer serialization',
  },
  {
    pattern: /new\s+ObjectInputStream\s*\(/gi,
    title: 'Unsafe Deserialization',
    description: 'Java deserialization of untrusted data can lead to RCE',
    severity: 'critical' as const,
    cwe: 'CWE-502',
    fix: 'Use a deserialiation filter or safer serialization formats like JSON',
  },

  // Cryptographic Issues
  {
    pattern:
      /Cipher\.getInstance\s*\(\s*["'](?:DES|DESede|RC2|RC4|Blowfish)["']/gi,
    title: 'Weak Encryption Algorithm',
    description: 'Using weak or deprecated encryption algorithms',
    severity: 'high' as const,
    cwe: 'CWE-327',
    fix: 'Use AES with at least 256-bit keys',
  },
  {
    pattern: /MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-1|SHA1)["']/gi,
    title: 'Weak Hash Algorithm',
    description: 'MD5 and SHA-1 are cryptographically broken',
    severity: 'high' as const,
    cwe: 'CWE-328',
    fix: 'Use SHA-256 or SHA-3 for hashing',
  },
  {
    pattern: /SecureRandom\.setSeed\s*\(/gi,
    title: 'Predictable Random Number Generator',
    description: 'Setting seed on SecureRandom can make output predictable',
    severity: 'medium' as const,
    cwe: 'CWE-330',
    fix: 'Let SecureRandom self-seed from system entropy',
  },

  // Play Framework Issues
  {
    pattern: /Ok\s*\([^)]*\.unsafeFromString/gi,
    title: 'Potential XSS in Play Response',
    description: 'Using unsafeFromString can bypass HTML encoding',
    severity: 'high' as const,
    cwe: 'CWE-79',
    fix: 'Use Html() or proper escaping for user content',
  },
  {
    pattern: /Redirect\s*\(\s*[^)]*[\+\$]/gi,
    title: 'Open Redirect Vulnerability',
    description: 'Redirect with user-controlled URL can lead to phishing',
    severity: 'medium' as const,
    cwe: 'CWE-601',
    fix: 'Validate redirect URLs against a whitelist',
  },
  {
    pattern: /\.withCookies\s*\([^)]*secure\s*=\s*false/gi,
    title: 'Insecure Cookie Configuration',
    description: 'Cookies without secure flag can be intercepted',
    severity: 'medium' as const,
    cwe: 'CWE-614',
    fix: 'Set secure = true and httpOnly = true for sensitive cookies',
  },

  // Akka Issues
  {
    pattern: /ActorSystem\s*\([^)]*\)\s*(?!.*shutdown)/gi,
    title: 'ActorSystem Resource Leak',
    description: 'ActorSystem not properly terminated can leak resources',
    severity: 'low' as const,
    cwe: 'CWE-404',
    fix: 'Ensure ActorSystem.terminate() is called on shutdown',
  },

  // Path Traversal
  {
    pattern: /new\s+File\s*\([^)]*[\+\$][^)]*\)/gi,
    title: 'Potential Path Traversal',
    description:
      'File paths constructed with user input may allow directory traversal',
    severity: 'high' as const,
    cwe: 'CWE-22',
    fix: 'Validate and canonicalize file paths, use Path.normalize()',
  },

  // LDAP Injection
  {
    pattern: /search\s*\([^)]*[\+\$]/gi,
    title: 'Potential LDAP Injection',
    description: 'LDAP queries with interpolated values may be vulnerable',
    severity: 'high' as const,
    cwe: 'CWE-90',
    fix: 'Use LDAP encoder or parameterized queries',
  },

  // Log Injection
  {
    pattern: /logger\.\w+\s*\([^)]*[\+\$][^)]*\)/gi,
    title: 'Log Injection Vulnerability',
    description: 'User input in log messages can enable log forging',
    severity: 'low' as const,
    cwe: 'CWE-117',
    fix: 'Sanitize user input before logging, use structured logging',
  },

  // Hardcoded Secrets
  {
    pattern:
      /(?:password|secret|apiKey|api_key|token)\s*[:=]\s*["'][^"']{8,}["']/gi,
    title: 'Hardcoded Secret',
    description: 'Secrets hardcoded in source code can be exposed',
    severity: 'high' as const,
    cwe: 'CWE-798',
    fix: 'Use environment variables or a secrets manager',
  },

  // Regex DoS
  {
    pattern: /"""[^"]*(?:\.\*|\.\+|\[\^[^\]]*\]\+)[^"]*""".r/gi,
    title: 'Potential ReDoS Vulnerability',
    description:
      'Complex regex patterns may be vulnerable to catastrophic backtracking',
    severity: 'medium' as const,
    cwe: 'CWE-1333',
    fix: 'Use atomic groups, possessive quantifiers, or limit input length',
  },
]

// =============================================================================
// Analysis Functions
// =============================================================================

/**
 * Check if code is Scala
 */
export function isScalaCode(code: string, filePath?: string): boolean {
  if (filePath) {
    const ext = filePath.slice(filePath.lastIndexOf('.')).toLowerCase()
    if (SCALA_EXTENSIONS.includes(ext as (typeof SCALA_EXTENSIONS)[number])) {
      return true
    }
  }

  // Check for Scala-specific syntax
  const scalaIndicators = [
    /\bdef\s+\w+\s*(?:\[|\()/, // def method[T](
    /\bval\s+\w+\s*:/, // val x:
    /\bvar\s+\w+\s*:/, // var x:
    /\bobject\s+\w+/, // object Name
    /\btrait\s+\w+/, // trait Name
    /\bcase\s+class\s+\w+/, // case class
    /\bimplicit\s+(?:def|val|class)/, // implicit
    /\bfor\s*\{[^}]*<-/, // for comprehension
    /=>\s*\{/, // lambda
    /import\s+scala\./, // import scala
    /@tailrec/, // tailrec annotation
  ]

  let matchCount = 0
  for (const pattern of scalaIndicators) {
    if (pattern.test(code)) {
      matchCount++
      if (matchCount >= 2) {
        return true
      }
    }
  }

  return false
}

/**
 * Detect Scala framework in use
 */
export function detectScalaFramework(
  code: string
): ScalaAnalysisContext['framework'] {
  if (
    /import\s+play\./i.test(code) ||
    /@Singleton|Action\s*\{|Ok\s*\(/i.test(code)
  ) {
    return 'play'
  }
  if (/import\s+akka\./i.test(code) || /ActorSystem|Props\s*\(/i.test(code)) {
    return 'akka'
  }
  if (
    /import\s+org\.apache\.spark/i.test(code) ||
    /SparkSession|SparkContext/i.test(code)
  ) {
    return 'spark'
  }
  if (
    /import\s+cats\.effect/i.test(code) ||
    /IO\s*\{|Resource\s*\./i.test(code)
  ) {
    return 'cats-effect'
  }
  if (/import\s+zio\./i.test(code) || /ZIO\s*\{|ZLayer/i.test(code)) {
    return 'zio'
  }
  return 'unknown'
}

/**
 * Analyze Scala code for security issues
 */
export function analyzeScalaCode(
  code: string,
  filePath?: string
): AnalysisResult {
  const issues: SecurityIssue[] = []
  const lines = code.split('\n')
  const context = detectScalaFramework(code)

  // Check each vulnerability pattern
  for (const vuln of SCALA_VULNERABILITY_PATTERNS) {
    const matches = code.matchAll(
      new RegExp(vuln.pattern.source, vuln.pattern.flags)
    )

    for (const match of matches) {
      const matchIndex = match.index || 0
      const lineNumber = code.substring(0, matchIndex).split('\n').length

      issues.push({
        id: `scala-${vuln.cwe}-${lineNumber}`,
        title: vuln.title,
        description: vuln.description,
        severity: vuln.severity,
        confidence: 'high',
        cwe: vuln.cwe,
        line: lineNumber,
        column: match.index
          ? match.index - code.lastIndexOf('\n', match.index)
          : 0,
        codeSnippet: lines[lineNumber - 1] || '',
        fix: vuln.fix,
        category: 'security',
        language: 'scala',
        framework: context,
      })
    }
  }

  // Add framework-specific checks
  if (context === 'play') {
    issues.push(...analyzePlayFramework(code, lines))
  } else if (context === 'akka') {
    issues.push(...analyzeAkkaFramework(code, lines))
  }

  return {
    success: true,
    issues,
    metadata: {
      language: 'scala',
      framework: context,
      linesAnalyzed: lines.length,
      issuesFound: issues.length,
    },
  }
}

/**
 * Play Framework specific security checks
 */
function analyzePlayFramework(code: string, lines: string[]): SecurityIssue[] {
  const issues: SecurityIssue[] = []

  // Check for missing CSRF protection
  if (/def\s+\w+\s*=\s*Action\s*\{/.test(code) && !/\bCSRF\b/.test(code)) {
    issues.push({
      id: 'scala-play-csrf-001',
      title: 'Missing CSRF Protection',
      description:
        'Play actions without CSRF check may be vulnerable to CSRF attacks',
      severity: 'medium',
      confidence: 'medium',
      cwe: 'CWE-352',
      line: 1,
      column: 0,
      codeSnippet: '',
      fix: 'Use play.filters.csrf.CSRFCheck or @AddCSRFToken annotation',
      category: 'security',
      language: 'scala',
      framework: 'play',
    })
  }

  // Check for disabled security headers
  if (/play\.filters\.headers\.contentSecurityPolicy\s*=\s*null/.test(code)) {
    issues.push({
      id: 'scala-play-csp-001',
      title: 'Disabled Content Security Policy',
      description: 'Content Security Policy is disabled, increasing XSS risk',
      severity: 'medium',
      confidence: 'high',
      cwe: 'CWE-1021',
      line: 1,
      column: 0,
      codeSnippet: '',
      fix: 'Configure a proper Content Security Policy',
      category: 'security',
      language: 'scala',
      framework: 'play',
    })
  }

  return issues
}

/**
 * Akka Framework specific security checks
 */
function analyzeAkkaFramework(code: string, _lines: string[]): SecurityIssue[] {
  const issues: SecurityIssue[] = []

  // Check for unencrypted remote actor communication
  if (/akka\.remote\.artery/.test(code) && !/ssl-engine-factory/.test(code)) {
    issues.push({
      id: 'scala-akka-ssl-001',
      title: 'Unencrypted Akka Remote Communication',
      description:
        'Akka remote communication without TLS can expose data in transit',
      severity: 'high',
      confidence: 'medium',
      cwe: 'CWE-319',
      line: 1,
      column: 0,
      codeSnippet: '',
      fix: 'Configure SSL/TLS for Akka remote transport',
      category: 'security',
      language: 'scala',
      framework: 'akka',
    })
  }

  return issues
}

// =============================================================================
// Exports
// =============================================================================

export { analyzeScalaCode as default }
