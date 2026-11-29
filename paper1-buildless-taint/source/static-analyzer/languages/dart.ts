/**
 * Dart Language Security Analyzer
 *
 * Provides security analysis for Dart/Flutter code including:
 * - Flutter-specific security patterns
 * - HTTP/network security
 * - Storage security (shared preferences, secure storage)
 * - WebView security
 * - Cryptographic issues
 * - Input validation
 */

import type { AnalysisResult, EnhancedSecurityIssue } from '../types'

type SecurityIssue = any

// =============================================================================
// Types
// =============================================================================

export interface DartAnalysisContext {
  framework?: 'flutter' | 'dart-server' | 'aqueduct' | 'shelf' | 'unknown'
  isFlutter?: boolean
  usesDio?: boolean
  usesHttp?: boolean
  usesSecureStorage?: boolean
}

// =============================================================================
// Constants
// =============================================================================

export const DART_EXTENSIONS = ['.dart'] as const

const DART_VULNERABILITY_PATTERNS = [
  // HTTP Security Issues
  {
    pattern: /http:\/\/(?!localhost|127\.0\.0\.1|10\.|192\.168\.|172\.)/gi,
    title: 'Insecure HTTP Connection',
    description: 'Using HTTP instead of HTTPS exposes data in transit',
    severity: 'high' as const,
    cwe: 'CWE-319',
    fix: 'Use HTTPS for all network connections',
  },
  {
    pattern: /HttpClient\(\)(?!.*badCertificateCallback\s*:\s*null)/gi,
    title: 'Missing Certificate Validation',
    description: 'HttpClient may accept any certificate without validation',
    severity: 'medium' as const,
    cwe: 'CWE-295',
    fix: 'Implement proper certificate validation or use certificate pinning',
  },
  {
    pattern: /badCertificateCallback\s*:\s*\([^)]*\)\s*=>\s*true/gi,
    title: 'Disabled Certificate Validation',
    description: 'Certificate validation disabled, allowing MITM attacks',
    severity: 'critical' as const,
    cwe: 'CWE-295',
    fix: 'Implement proper certificate validation',
  },

  // SQL Injection
  {
    pattern: /rawQuery\s*\([^)]*\$\{?[^}]*\}?[^)]*\)/gi,
    title: 'SQL Injection Vulnerability',
    description: 'Raw SQL query with interpolated values may be vulnerable',
    severity: 'high' as const,
    cwe: 'CWE-89',
    fix: 'Use parameterized queries with the second argument',
  },
  {
    pattern: /execute\s*\([^)]*['"][^'"]*\$\{?/gi,
    title: 'Potential SQL Injection',
    description: 'SQL execution with string interpolation may be vulnerable',
    severity: 'high' as const,
    cwe: 'CWE-89',
    fix: 'Use parameterized queries',
  },

  // Storage Security
  {
    pattern: /SharedPreferences\.getInstance\(\)(?!.*encrypt)/gi,
    title: 'Insecure Storage of Sensitive Data',
    description: 'SharedPreferences stores data in plain text',
    severity: 'medium' as const,
    cwe: 'CWE-312',
    fix: 'Use flutter_secure_storage for sensitive data',
  },
  {
    pattern: /\.write\s*\(\s*['"](?:password|token|secret|key|credential)/gi,
    title: 'Sensitive Data in Insecure Storage',
    description: 'Storing secrets in insecure storage mechanism',
    severity: 'high' as const,
    cwe: 'CWE-312',
    fix: 'Use FlutterSecureStorage for sensitive data',
  },

  // WebView Security
  {
    pattern:
      /WebView\s*\([^)]*javascriptMode\s*:\s*JavascriptMode\.unrestricted/gi,
    title: 'WebView JavaScript Enabled',
    description: 'Unrestricted JavaScript in WebView may enable XSS attacks',
    severity: 'medium' as const,
    cwe: 'CWE-79',
    fix: 'Use JavascriptMode.disabled unless JavaScript is required',
  },
  {
    pattern: /loadUrl\s*\([^)]*[\+\$][^)]*\)/gi,
    title: 'Potential WebView URL Injection',
    description: 'Loading URLs with user input may allow malicious content',
    severity: 'high' as const,
    cwe: 'CWE-601',
    fix: 'Validate and sanitize URLs before loading in WebView',
  },
  {
    pattern:
      /WebView\s*\([^)]*gestureNavigationEnabled\s*:\s*true[^)]*allowsInlineMediaPlayback\s*:\s*true/gi,
    title: 'Overly Permissive WebView Configuration',
    description:
      'WebView with multiple permissive settings increases attack surface',
    severity: 'low' as const,
    cwe: 'CWE-1021',
    fix: 'Enable only necessary WebView features',
  },

  // Cryptographic Issues
  {
    pattern: /Random\(\)(?!\.secure)/gi,
    title: 'Insecure Random Number Generator',
    description: 'Using non-secure Random for security purposes',
    severity: 'high' as const,
    cwe: 'CWE-330',
    fix: 'Use Random.secure() for cryptographic purposes',
  },
  {
    pattern: /md5\.convert|Md5\(\)/gi,
    title: 'Weak Hash Algorithm (MD5)',
    description: 'MD5 is cryptographically broken and should not be used',
    severity: 'high' as const,
    cwe: 'CWE-328',
    fix: 'Use SHA-256 or stronger hash algorithms',
  },
  {
    pattern: /sha1\.convert|Sha1\(\)/gi,
    title: 'Weak Hash Algorithm (SHA-1)',
    description: 'SHA-1 has known vulnerabilities and should be avoided',
    severity: 'medium' as const,
    cwe: 'CWE-328',
    fix: 'Use SHA-256 or stronger hash algorithms',
  },
  {
    pattern: /AesGcm\.with128bits|aes-128/gi,
    title: 'Weak Encryption Key Size',
    description: '128-bit AES keys provide less security than recommended',
    severity: 'low' as const,
    cwe: 'CWE-326',
    fix: 'Use AES-256 for stronger encryption',
  },

  // Hardcoded Secrets
  {
    pattern:
      /(?:apiKey|api_key|secret|password|token)\s*[:=]\s*['"][^'"]{8,}['"]/gi,
    title: 'Hardcoded Secret',
    description: 'Secrets hardcoded in source code can be extracted',
    severity: 'high' as const,
    cwe: 'CWE-798',
    fix: 'Use environment variables or secure configuration',
  },
  {
    pattern: /const\s+\w*(?:Key|Secret|Password|Token)\s*=\s*['"][^'"]+['"]/gi,
    title: 'Hardcoded Credential Constant',
    description: 'Credential constants in code are a security risk',
    severity: 'high' as const,
    cwe: 'CWE-798',
    fix: 'Load secrets from secure storage or environment',
  },

  // Debug/Logging Issues
  {
    pattern: /print\s*\([^)]*(?:password|token|secret|credential)[^)]*\)/gi,
    title: 'Sensitive Data in Debug Output',
    description: 'Printing sensitive data may leak it to logs',
    severity: 'medium' as const,
    cwe: 'CWE-532',
    fix: 'Remove debug statements containing sensitive data',
  },
  {
    pattern: /debugPrint\s*\([^)]*\)/gi,
    title: 'Debug Logging in Production',
    description: 'Debug logging should be disabled in production',
    severity: 'low' as const,
    cwe: 'CWE-489',
    fix: 'Use kReleaseMode to conditionally disable debug logging',
  },

  // Input Validation
  {
    pattern: /File\s*\([^)]*[\+\$][^)]*\)/gi,
    title: 'Potential Path Traversal',
    description: 'File paths with user input may allow directory traversal',
    severity: 'high' as const,
    cwe: 'CWE-22',
    fix: 'Validate and sanitize file paths, use path.canonicalize()',
  },
  {
    pattern: /Process\.run\s*\([^)]*[\+\$]/gi,
    title: 'Command Injection Vulnerability',
    description:
      'Running processes with user input may lead to command injection',
    severity: 'critical' as const,
    cwe: 'CWE-78',
    fix: 'Validate input and avoid shell execution when possible',
  },

  // Permission Issues (Flutter)
  {
    pattern: /Permission\.\w+\.request\(\)(?!.*deny)/gi,
    title: 'Missing Permission Denial Handling',
    description: 'Permission requests should handle denial gracefully',
    severity: 'low' as const,
    cwe: 'CWE-280',
    fix: 'Handle permission denial and provide fallback behavior',
  },

  // Deep Link Security
  {
    pattern: /uriPrefix\s*:\s*['"]http:/gi,
    title: 'Insecure Deep Link Scheme',
    description: 'Using HTTP for deep links exposes data',
    severity: 'medium' as const,
    cwe: 'CWE-319',
    fix: 'Use HTTPS for deep link URI prefixes',
  },

  // JWT Issues
  {
    pattern: /Jwt\.decode\s*\([^)]*verify\s*:\s*false/gi,
    title: 'JWT Signature Verification Disabled',
    description: 'JWTs without signature verification can be forged',
    severity: 'critical' as const,
    cwe: 'CWE-347',
    fix: 'Always verify JWT signatures',
  },

  // Regex DoS
  {
    pattern: /RegExp\s*\([^)]*(?:\.\*|\.\+|\[\^[^\]]*\]\+)[^)]*\)/gi,
    title: 'Potential ReDoS Vulnerability',
    description: 'Complex regex patterns may be vulnerable to ReDoS',
    severity: 'medium' as const,
    cwe: 'CWE-1333',
    fix: 'Simplify regex patterns or limit input length',
  },
]

// =============================================================================
// Analysis Functions
// =============================================================================

/**
 * Check if code is Dart
 */
export function isDartCode(code: string, filePath?: string): boolean {
  if (filePath) {
    const ext = filePath.slice(filePath.lastIndexOf('.')).toLowerCase()
    if (DART_EXTENSIONS.includes(ext as (typeof DART_EXTENSIONS)[number])) {
      return true
    }
  }

  // Check for Dart-specific syntax
  const dartIndicators = [
    /\bvoid\s+main\s*\(\s*(?:List<String>)?\s*\w*\s*\)/, // void main()
    /\bclass\s+\w+\s+extends\s+(?:State|Widget)/, // Flutter widget
    /\bimport\s+['"](?:dart:|package:)/, // dart imports
    /\bfinal\s+\w+\s+=\s+/, // final declaration
    /\bvar\s+\w+\s+=\s+/, // var declaration
    /\basync\s+\{/, // async function body
    /\bawait\s+/, // await keyword
    /@override\s*\n?\s*(?:Widget|void|Future)/, // Flutter override
    /\bBuildContext\s+\w+/, // Flutter BuildContext
    /\bStateless(?:Widget|State)/, // Flutter widgets
  ]

  let matchCount = 0
  for (const pattern of dartIndicators) {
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
 * Detect Dart/Flutter framework in use
 */
export function detectDartFramework(code: string): DartAnalysisContext {
  const context: DartAnalysisContext = {
    framework: 'unknown',
    isFlutter: false,
    usesDio: false,
    usesHttp: false,
    usesSecureStorage: false,
  }

  // Check for Flutter
  if (
    /import\s+['"]package:flutter/i.test(code) ||
    /extends\s+(?:Stateless|Stateful)Widget/i.test(code) ||
    /BuildContext\s+\w+/i.test(code)
  ) {
    context.framework = 'flutter'
    context.isFlutter = true
  }

  // Check for server frameworks
  if (/import\s+['"]package:aqueduct/i.test(code)) {
    context.framework = 'aqueduct'
  } else if (/import\s+['"]package:shelf/i.test(code)) {
    context.framework = 'shelf'
  }

  // Check for HTTP libraries
  context.usesDio = /import\s+['"]package:dio/i.test(code)
  context.usesHttp = /import\s+['"]package:http/i.test(code)
  context.usesSecureStorage =
    /import\s+['"]package:flutter_secure_storage/i.test(code)

  return context
}

/**
 * Analyze Dart code for security issues
 */
export function analyzeDartCode(
  code: string,
  filePath?: string
): AnalysisResult {
  const issues: SecurityIssue[] = []
  const lines = code.split('\n')
  const context = detectDartFramework(code)

  // Check each vulnerability pattern
  for (const vuln of DART_VULNERABILITY_PATTERNS) {
    const matches = code.matchAll(
      new RegExp(vuln.pattern.source, vuln.pattern.flags)
    )

    for (const match of matches) {
      const matchIndex = match.index || 0
      const lineNumber = code.substring(0, matchIndex).split('\n').length

      issues.push({
        id: `dart-${vuln.cwe}-${lineNumber}`,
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
        language: 'dart',
        framework: context.framework,
      })
    }
  }

  // Add Flutter-specific checks
  if (context.isFlutter) {
    issues.push(...analyzeFlutterSpecific(code, lines))
  }

  // Check for common misconfigurations
  issues.push(...analyzeDartConfiguration(code, lines))

  return {
    success: true,
    issues,
    metadata: {
      language: 'dart',
      framework: context.framework,
      isFlutter: context.isFlutter,
      linesAnalyzed: lines.length,
      issuesFound: issues.length,
    },
  }
}

/**
 * Flutter-specific security checks
 */
function analyzeFlutterSpecific(
  code: string,
  _lines: string[]
): SecurityIssue[] {
  const issues: SecurityIssue[] = []

  // Check for debug mode detection
  if (/kDebugMode/.test(code) === false && /assert\s*\(/.test(code)) {
    // Has assertions but no kDebugMode checks
  }

  // Check for proper key management
  if (/GlobalKey\s*\(/.test(code) && /const\s+GlobalKey/.test(code) === false) {
    issues.push({
      id: 'flutter-key-001',
      title: 'Non-constant GlobalKey',
      description:
        'GlobalKeys should typically be constants to avoid widget tree issues',
      severity: 'low',
      confidence: 'medium',
      cwe: 'CWE-664',
      line: 1,
      column: 0,
      codeSnippet: '',
      fix: 'Use const GlobalKey() or store GlobalKey as a final field',
      category: 'security',
      language: 'dart',
      framework: 'flutter',
    })
  }

  // Check for clipboard security
  if (/Clipboard\.setData\s*\([^)]*password|token|secret/gi.test(code)) {
    issues.push({
      id: 'flutter-clipboard-001',
      title: 'Sensitive Data Copied to Clipboard',
      description:
        'Copying sensitive data to clipboard may expose it to other apps',
      severity: 'medium',
      confidence: 'high',
      cwe: 'CWE-200',
      line: 1,
      column: 0,
      codeSnippet: '',
      fix: 'Avoid copying sensitive data to clipboard, or clear it promptly',
      category: 'security',
      language: 'dart',
      framework: 'flutter',
    })
  }

  return issues
}

/**
 * Dart configuration security checks
 */
function analyzeDartConfiguration(
  code: string,
  _lines: string[]
): SecurityIssue[] {
  const issues: SecurityIssue[] = []

  // Check for analytics without consent
  if (
    /FirebaseAnalytics|analytics/.test(code) &&
    !/consent|gdpr|privacy/i.test(code)
  ) {
    issues.push({
      id: 'dart-analytics-001',
      title: 'Analytics Without Consent Check',
      description: 'Analytics may be collecting data without user consent',
      severity: 'medium',
      confidence: 'low',
      cwe: 'CWE-359',
      line: 1,
      column: 0,
      codeSnippet: '',
      fix: 'Implement consent management before enabling analytics',
      category: 'privacy',
      language: 'dart',
    })
  }

  return issues
}

// =============================================================================
// Exports
// =============================================================================

export { analyzeDartCode as default }
