/**
 * Objective-C Security Analyzer
 *
 * Provides security analysis for Objective-C code including:
 * - Memory management issues (ARC and MRR)
 * - Input validation
 * - Cryptographic issues
 * - iOS/macOS security patterns
 * - Network security
 * - Keychain usage
 */

import type { AnalysisResult, EnhancedSecurityIssue } from '../types'

type SecurityIssue = any

// =============================================================================
// Types
// =============================================================================

export interface ObjectiveCAnalysisContext {
  usesARC?: boolean
  platform?: 'ios' | 'macos' | 'tvos' | 'watchos' | 'unknown'
  usesSwiftInterop?: boolean
  usesUIKit?: boolean
  usesAppKit?: boolean
}

// =============================================================================
// Constants
// =============================================================================

export const OBJECTIVE_C_EXTENSIONS = ['.m', '.mm', '.h'] as const

const OBJECTIVE_C_VULNERABILITY_PATTERNS = [
  // Memory Management
  {
    pattern: /\[\w+\s+release\]|\[\w+\s+autorelease\]|\[\w+\s+retain\]/gi,
    title: 'Manual Memory Management',
    description:
      'Manual retain/release may cause memory leaks or use-after-free',
    severity: 'medium' as const,
    cwe: 'CWE-416',
    fix: 'Use ARC (Automatic Reference Counting) instead',
  },
  {
    pattern: /dealloc\s*\{[^}]*\[\s*super\s+dealloc\s*\]/gi,
    title: 'Dealloc Without Nulling Delegates',
    description: 'Delegates should be set to nil in dealloc to prevent crashes',
    severity: 'medium' as const,
    cwe: 'CWE-416',
    fix: 'Set all delegates and observers to nil before [super dealloc]',
  },

  // Format String Vulnerabilities
  {
    pattern: /NSLog\s*\(\s*[^@"][^,)]+\s*\)/gi,
    title: 'Format String Vulnerability in NSLog',
    description:
      'NSLog with user-controlled format string may crash or leak data',
    severity: 'high' as const,
    cwe: 'CWE-134',
    fix: 'Use NSLog(@"%@", userInput) instead of NSLog(userInput)',
  },
  {
    pattern: /stringWithFormat\s*:\s*[^@"][^,\]]+(?:\]|$)/gi,
    title: 'Uncontrolled Format String',
    description: 'User input in format string may enable code execution',
    severity: 'high' as const,
    cwe: 'CWE-134',
    fix: 'Always use format specifiers with user input',
  },

  // Cryptographic Issues
  {
    pattern:
      /kSecAttrAccessible(?:Always|AlwaysThisDeviceOnly)(?!WhenUnlocked)/gi,
    title: 'Insecure Keychain Accessibility',
    description: 'Keychain items accessible when device is locked',
    severity: 'high' as const,
    cwe: 'CWE-311',
    fix: 'Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly',
  },
  {
    pattern: /CC_MD5\s*\(|CC_MD5_CTX/gi,
    title: 'Weak Hash Algorithm (MD5)',
    description: 'MD5 is cryptographically broken',
    severity: 'high' as const,
    cwe: 'CWE-328',
    fix: 'Use CC_SHA256 or stronger',
  },
  {
    pattern: /CC_SHA1\s*\(/gi,
    title: 'Weak Hash Algorithm (SHA-1)',
    description: 'SHA-1 has known vulnerabilities',
    severity: 'medium' as const,
    cwe: 'CWE-328',
    fix: 'Use CC_SHA256 or stronger',
  },
  {
    pattern: /kCCAlgorithmDES|kCCAlgorithm3DES/gi,
    title: 'Weak Encryption Algorithm',
    description: 'DES and 3DES are considered weak',
    severity: 'high' as const,
    cwe: 'CWE-327',
    fix: 'Use kCCAlgorithmAES128 with proper mode',
  },
  {
    pattern: /kCCModeECB/gi,
    title: 'Insecure Cipher Mode (ECB)',
    description: 'ECB mode does not hide patterns in encrypted data',
    severity: 'high' as const,
    cwe: 'CWE-327',
    fix: 'Use kCCModeCBC or kCCModeGCM with random IV',
  },
  {
    pattern: /SecRandomCopyBytes(?!.*errSecSuccess)/gi,
    title: 'Unchecked Random Generation',
    description: 'SecRandomCopyBytes failure not checked',
    severity: 'medium' as const,
    cwe: 'CWE-330',
    fix: 'Check return value equals errSecSuccess',
  },
  {
    pattern: /arc4random\s*\(\s*\)/gi,
    title: 'Non-Cryptographic Random',
    description: 'arc4random may not be suitable for security purposes',
    severity: 'low' as const,
    cwe: 'CWE-330',
    fix: 'Use SecRandomCopyBytes for cryptographic randomness',
  },

  // Network Security
  {
    pattern:
      /NSURLConnection(?!.*delegate.*didReceiveAuthenticationChallenge)/gi,
    title: 'Deprecated NSURLConnection',
    description: 'NSURLConnection is deprecated; use NSURLSession',
    severity: 'low' as const,
    cwe: 'CWE-477',
    fix: 'Migrate to NSURLSession',
  },
  {
    pattern: /allowsAnyHTTPSCertificate|setAllowsAnyHTTPSCertificate/gi,
    title: 'Disabled Certificate Validation',
    description: 'Accepting any HTTPS certificate allows MITM attacks',
    severity: 'critical' as const,
    cwe: 'CWE-295',
    fix: 'Implement proper certificate validation',
  },
  {
    pattern: /continueWithoutCredentialForAuthenticationChallenge/gi,
    title: 'Bypassed Authentication Challenge',
    description: 'Ignoring authentication challenges may disable security',
    severity: 'high' as const,
    cwe: 'CWE-295',
    fix: 'Properly handle authentication challenges',
  },
  {
    pattern: /NSAllowsArbitraryLoads\s*=\s*YES/gi,
    title: 'ATS Disabled (Allows Arbitrary Loads)',
    description: 'App Transport Security disabled for all connections',
    severity: 'high' as const,
    cwe: 'CWE-319',
    fix: 'Enable ATS and configure exceptions only where needed',
  },
  {
    pattern: /http:\/\/(?!localhost|127\.0\.0\.1)/gi,
    title: 'Insecure HTTP Connection',
    description: 'Using HTTP instead of HTTPS',
    severity: 'medium' as const,
    cwe: 'CWE-319',
    fix: 'Use HTTPS for all network connections',
  },

  // Data Storage
  {
    pattern: /NSUserDefaults.*(?:password|token|secret|key|credential)/gi,
    title: 'Sensitive Data in UserDefaults',
    description: 'UserDefaults is not encrypted and easily accessible',
    severity: 'high' as const,
    cwe: 'CWE-312',
    fix: 'Use Keychain for sensitive data',
  },
  {
    pattern: /writeToFile.*atomically:(?:YES|NO)(?!.*NSFileProtection)/gi,
    title: 'File Written Without Protection',
    description: 'Files should use NSFileProtection for security',
    severity: 'medium' as const,
    cwe: 'CWE-312',
    fix: 'Set NSFileProtectionComplete on sensitive files',
  },
  {
    pattern: /NSTemporaryDirectory\s*\(\)/gi,
    title: 'Temporary Directory Usage',
    description: 'Temp files may persist and be accessible',
    severity: 'low' as const,
    cwe: 'CWE-377',
    fix: 'Securely delete temp files after use',
  },

  // WebView Security
  {
    pattern: /UIWebView/gi,
    title: 'Deprecated UIWebView',
    description: 'UIWebView is deprecated and has security limitations',
    severity: 'medium' as const,
    cwe: 'CWE-477',
    fix: 'Use WKWebView instead',
  },
  {
    pattern:
      /javaScriptEnabled\s*=\s*YES|allowsInlineMediaPlayback\s*=\s*YES/gi,
    title: 'Permissive WebView Configuration',
    description: 'Overly permissive WebView settings increase attack surface',
    severity: 'low' as const,
    cwe: 'CWE-79',
    fix: 'Enable only necessary WebView features',
  },
  {
    pattern: /stringByEvaluatingJavaScriptFromString/gi,
    title: 'JavaScript String Evaluation',
    description: 'Evaluating JavaScript strings may lead to XSS',
    severity: 'high' as const,
    cwe: 'CWE-79',
    fix: 'Avoid evaluating user-controlled JavaScript',
  },

  // Input Validation
  {
    pattern: /performSelector.*NSSelectorFromString/gi,
    title: 'Dynamic Selector Execution',
    description: 'Dynamic selectors with user input may call arbitrary methods',
    severity: 'high' as const,
    cwe: 'CWE-470',
    fix: 'Validate selector against whitelist',
  },
  {
    pattern: /objc_msgSend|object_getIvar|class_getInstanceMethod/gi,
    title: 'Runtime Manipulation',
    description: 'Objective-C runtime calls bypass normal access controls',
    severity: 'medium' as const,
    cwe: 'CWE-470',
    fix: 'Use standard method calls where possible',
  },
  {
    pattern: /NSPredicate.*predicateWithFormat.*%@/gi,
    title: 'Potential Predicate Injection',
    description: 'NSPredicate with user input may enable query injection',
    severity: 'medium' as const,
    cwe: 'CWE-943',
    fix: 'Use predicateWithFormat:argumentArray:',
  },

  // SQL Injection
  {
    pattern:
      /stringWithFormat.*SELECT|stringWithFormat.*INSERT|stringWithFormat.*UPDATE|stringWithFormat.*DELETE/gi,
    title: 'SQL Injection Vulnerability',
    description: 'SQL queries built with string formatting',
    severity: 'critical' as const,
    cwe: 'CWE-89',
    fix: 'Use parameterized queries with sqlite3_bind_*',
  },
  {
    pattern: /sqlite3_exec\s*\([^,]+,\s*\[[^\]]+stringWithFormat/gi,
    title: 'Dynamic SQL Execution',
    description: 'Executing dynamically built SQL queries',
    severity: 'high' as const,
    cwe: 'CWE-89',
    fix: 'Use sqlite3_prepare_v2 with parameter binding',
  },

  // Hardcoded Secrets
  {
    pattern: /@"[A-Za-z0-9+\/=]{20,}"(?=.*(?:key|secret|password|token))/gi,
    title: 'Potential Hardcoded Secret',
    description: 'Long encoded string near secret-related variable',
    severity: 'high' as const,
    cwe: 'CWE-798',
    fix: 'Use Keychain or secure configuration',
  },
  {
    pattern: /NSString\s*\*\s*\w*(?:apiKey|secret|password|token)\s*=\s*@"/gi,
    title: 'Hardcoded Credential',
    description: 'Credentials hardcoded in source code',
    severity: 'high' as const,
    cwe: 'CWE-798',
    fix: 'Store in Keychain or retrieve from secure backend',
  },

  // Clipboard Security
  {
    pattern:
      /UIPasteboard\s*\*\s*\w+\s*=\s*\[UIPasteboard\s+generalPasteboard\]/gi,
    title: 'General Pasteboard Access',
    description: 'Reading from general pasteboard may access sensitive data',
    severity: 'medium' as const,
    cwe: 'CWE-200',
    fix: 'Check pasteboard content type before accessing',
  },

  // Jailbreak Detection Bypass
  {
    pattern:
      /\/Applications\/Cydia\.app|\/private\/var\/stash|\/Library\/MobileSubstrate/gi,
    title: 'Jailbreak Detection',
    description: 'Simple jailbreak checks can be easily bypassed',
    severity: 'low' as const,
    cwe: 'CWE-693',
    fix: 'Use multiple detection methods and server-side validation',
  },

  // Debug/Logging
  {
    pattern: /NSLog\s*\([^)]*(?:password|token|secret|key|credential)/gi,
    title: 'Sensitive Data in Logs',
    description: 'Logging sensitive information',
    severity: 'high' as const,
    cwe: 'CWE-532',
    fix: 'Remove logging of sensitive data',
  },
  {
    pattern: /#ifdef\s+DEBUG(?!.*#endif)/gi,
    title: 'Debug Code Block',
    description: 'Ensure debug code is properly conditionally compiled',
    severity: 'low' as const,
    cwe: 'CWE-489',
    fix: 'Verify #endif matches #ifdef DEBUG',
  },
]

// =============================================================================
// Analysis Functions
// =============================================================================

/**
 * Check if code is Objective-C
 */
export function isObjectiveCCode(code: string, filePath?: string): boolean {
  if (filePath) {
    const ext = filePath.slice(filePath.lastIndexOf('.')).toLowerCase()
    if (
      OBJECTIVE_C_EXTENSIONS.includes(
        ext as (typeof OBJECTIVE_C_EXTENSIONS)[number]
      )
    ) {
      return true
    }
  }

  // Check for Objective-C-specific patterns
  const objcIndicators = [
    /@interface\s+\w+/, // Interface declaration
    /@implementation\s+\w+/, // Implementation
    /@property\s*\(/, // Property declaration
    /@synthesize\s+\w+/, // Property synthesis
    /\[\w+\s+\w+\]/, // Method call syntax
    /#import\s+[<"]/, // Import statement
    /@selector\s*\(/, // Selector
    /\^[({]/, // Block syntax
    /NS[A-Z]\w+\s*\*/, // Foundation types
    /UI[A-Z]\w+\s*\*/, // UIKit types
  ]

  let matchCount = 0
  for (const pattern of objcIndicators) {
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
 * Detect Objective-C context and platform
 */
export function detectObjectiveCContext(
  code: string
): ObjectiveCAnalysisContext {
  const context: ObjectiveCAnalysisContext = {
    usesARC: true, // Default to ARC (modern)
    platform: 'unknown',
    usesSwiftInterop: false,
    usesUIKit: false,
    usesAppKit: false,
  }

  // Check for ARC indicators
  if (/\[\w+\s+release\]|\[\w+\s+autorelease\]|autorelease]/.test(code)) {
    context.usesARC = false
  }

  // Detect platform
  if (/UIKit|UIViewController|UIView|UIApplication/i.test(code)) {
    context.platform = 'ios'
    context.usesUIKit = true
  } else if (/AppKit|NSViewController|NSWindow|NSApplication/i.test(code)) {
    context.platform = 'macos'
    context.usesAppKit = true
  } else if (/WatchKit|WKInterfaceController/i.test(code)) {
    context.platform = 'watchos'
  } else if (/TVUIKit|TVApplicationController/i.test(code)) {
    context.platform = 'tvos'
  }

  // Check for Swift interop
  context.usesSwiftInterop = /NS_SWIFT_NAME|@objc\s|Swift\./.test(code)

  return context
}

/**
 * Analyze Objective-C code for security issues
 */
export function analyzeObjectiveCCode(
  code: string,
  filePath?: string
): AnalysisResult {
  const issues: SecurityIssue[] = []
  const lines = code.split('\n')
  const context = detectObjectiveCContext(code)

  // Check each vulnerability pattern
  for (const vuln of OBJECTIVE_C_VULNERABILITY_PATTERNS) {
    const matches = code.matchAll(
      new RegExp(vuln.pattern.source, vuln.pattern.flags)
    )

    for (const match of matches) {
      const matchIndex = match.index || 0
      const lineNumber = code.substring(0, matchIndex).split('\n').length

      issues.push({
        id: `objc-${vuln.cwe}-${lineNumber}`,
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
        language: 'objective-c',
        framework: context.usesUIKit
          ? 'uikit'
          : context.usesAppKit
            ? 'appkit'
            : undefined,
      })
    }
  }

  // Add Objective-C-specific checks
  issues.push(...analyzeObjectiveCSpecific(code, lines, context))

  return {
    success: true,
    issues,
    metadata: {
      language: 'objective-c',
      platform: context.platform,
      usesARC: context.usesARC,
      linesAnalyzed: lines.length,
      issuesFound: issues.length,
    },
  }
}

/**
 * Objective-C-specific security checks
 */
function analyzeObjectiveCSpecific(
  code: string,
  _lines: string[],
  context: ObjectiveCAnalysisContext
): SecurityIssue[] {
  const issues: SecurityIssue[] = []

  // Check for missing nullability annotations
  if (
    /\*\s*\w+\s*[;,)]/.test(code) &&
    !/nullable|nonnull|_Nullable|_Nonnull/.test(code)
  ) {
    issues.push({
      id: 'objc-null-001',
      title: 'Missing Nullability Annotations',
      description:
        'Pointer types should have nullability annotations for Swift interop and safety',
      severity: 'low',
      confidence: 'low',
      cwe: 'CWE-476',
      line: 1,
      column: 0,
      codeSnippet: '',
      fix: 'Add nullable or nonnull annotations to pointer parameters',
      category: 'security',
      language: 'objective-c',
    })
  }

  // iOS-specific checks
  if (context.platform === 'ios') {
    // Check for missing keyboard security
    if (
      /UITextField|UITextView/.test(code) &&
      !/secureTextEntry\s*=\s*YES|isSecureTextEntry/.test(code)
    ) {
      // Could have password fields without secure entry
    }

    // Check for screenshot protection
    if (
      /applicationDidEnterBackground/.test(code) &&
      !/addSubview.*blur|hidden\s*=\s*YES/.test(code)
    ) {
      issues.push({
        id: 'objc-ios-001',
        title: 'No Screenshot Protection',
        description:
          'Consider hiding sensitive content when app enters background',
        severity: 'low',
        confidence: 'low',
        cwe: 'CWE-200',
        line: 1,
        column: 0,
        codeSnippet: '',
        fix: 'Add overlay view or blur in applicationDidEnterBackground',
        category: 'security',
        language: 'objective-c',
        framework: 'uikit',
      })
    }
  }

  // Check for non-ARC with manual memory management issues
  if (!context.usesARC) {
    if (/alloc]\s*init/.test(code) && !/autorelease]/.test(code)) {
      issues.push({
        id: 'objc-mem-001',
        title: 'Potential Memory Leak (Non-ARC)',
        description: 'Allocated objects may not be properly released',
        severity: 'medium',
        confidence: 'medium',
        cwe: 'CWE-401',
        line: 1,
        column: 0,
        codeSnippet: '',
        fix: 'Ensure all alloc/init objects are released or autoreleased',
        category: 'security',
        language: 'objective-c',
      })
    }
  }

  return issues
}

// =============================================================================
// Exports
// =============================================================================

export { analyzeObjectiveCCode as default }
