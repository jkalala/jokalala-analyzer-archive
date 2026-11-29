/**
 * Svelte Component Security Analyzer
 *
 * Provides security analysis for Svelte components including:
 * - XSS vulnerabilities (@html directive)
 * - Store security
 * - Event handler security
 * - SSR considerations (SvelteKit)
 * - Reactive statement security
 */

import type { AnalysisResult, EnhancedSecurityIssue } from '../types'

type SecurityIssue = any

// =============================================================================
// Types
// =============================================================================

export interface SvelteAnalysisContext {
  usesSvelteKit?: boolean
  usesTypeScript?: boolean
  hasServerCode?: boolean
  usesStores?: boolean
}

// =============================================================================
// Constants
// =============================================================================

export const SVELTE_EXTENSIONS = ['.svelte'] as const

const SVELTE_VULNERABILITY_PATTERNS = [
  // XSS Vulnerabilities
  {
    pattern: /{@html\s+[^}]*(?:user|input|param|data\.|fetch|response)/gi,
    title: 'XSS via @html with Dynamic Content',
    description: '@html with user-controlled content may lead to XSS attacks',
    severity: 'high' as const,
    cwe: 'CWE-79',
    fix: 'Sanitize content with DOMPurify before using @html',
  },
  {
    pattern: /{@html\s+(?!sanitize|escape)[^}]+}/gi,
    title: 'Potential XSS via @html',
    description: '@html renders raw HTML; ensure content is properly sanitized',
    severity: 'medium' as const,
    cwe: 'CWE-79',
    fix: 'Use DOMPurify.sanitize() before rendering with @html',
  },
  {
    pattern: /innerHTML\s*=\s*{[^}]+}/gi,
    title: 'Direct innerHTML Assignment',
    description: 'Setting innerHTML directly bypasses Svelte security',
    severity: 'high' as const,
    cwe: 'CWE-79',
    fix: 'Use @html with sanitization instead',
  },

  // Event Handler Security
  {
    pattern: /on:\w+\s*=\s*{\s*eval\s*\(/gi,
    title: 'Eval in Event Handler',
    description: 'Using eval in event handlers may lead to code injection',
    severity: 'critical' as const,
    cwe: 'CWE-95',
    fix: 'Remove eval and use proper function calls',
  },
  {
    pattern: /on:\w+\s*=\s*{\s*new\s+Function/gi,
    title: 'Dynamic Function in Event Handler',
    description: 'Creating functions dynamically is dangerous',
    severity: 'high' as const,
    cwe: 'CWE-95',
    fix: 'Define functions at module level instead',
  },

  // Store Security
  {
    pattern: /\$\w+\s*=\s*(?:user|input|param)/gi,
    title: 'User Input in Reactive Store',
    description: 'Storing unsanitized user input in reactive stores',
    severity: 'medium' as const,
    cwe: 'CWE-79',
    fix: 'Validate and sanitize input before storing',
  },
  {
    pattern: /writable\s*\([^)]*(?:password|token|secret)/gi,
    title: 'Sensitive Data in Writable Store',
    description: 'Storing sensitive data in client-accessible stores',
    severity: 'high' as const,
    cwe: 'CWE-922',
    fix: 'Use server-side storage for sensitive data',
  },

  // URL and Navigation Security
  {
    pattern: /href\s*=\s*{[^}]*(?:user|input|param)[^}]*}/gi,
    title: 'Dynamic href with User Input',
    description: 'User-controlled URLs may enable javascript: injection',
    severity: 'high' as const,
    cwe: 'CWE-601',
    fix: 'Validate URLs and block javascript: protocol',
  },
  {
    pattern: /goto\s*\([^)]*(?:user|input|param)/gi,
    title: 'Open Redirect via goto()',
    description: 'SvelteKit goto() with user input may enable redirects',
    severity: 'medium' as const,
    cwe: 'CWE-601',
    fix: 'Validate redirect paths against a whitelist',
  },
  {
    pattern: /window\.location\s*=|location\.href\s*=/gi,
    title: 'Direct Location Assignment',
    description: 'Direct location assignment may enable open redirects',
    severity: 'medium' as const,
    cwe: 'CWE-601',
    fix: 'Use SvelteKit navigation functions with validation',
  },

  // Storage Security
  {
    pattern: /localStorage\.setItem\s*\([^)]*(?:password|token|secret)/gi,
    title: 'Sensitive Data in localStorage',
    description: 'localStorage is vulnerable to XSS attacks',
    severity: 'high' as const,
    cwe: 'CWE-922',
    fix: 'Use httpOnly cookies for sensitive tokens',
  },
  {
    pattern: /sessionStorage\.setItem\s*\([^)]*(?:password|token|secret)/gi,
    title: 'Sensitive Data in sessionStorage',
    description: 'sessionStorage is accessible via XSS',
    severity: 'high' as const,
    cwe: 'CWE-922',
    fix: 'Use httpOnly cookies for sensitive tokens',
  },

  // API Security
  {
    pattern: /fetch\s*\([^)]*\$\{[^}]*\}/gi,
    title: 'URL Injection in Fetch',
    description: 'Interpolated URLs in fetch may be vulnerable to SSRF',
    severity: 'high' as const,
    cwe: 'CWE-918',
    fix: 'Validate and sanitize URL components',
  },
  {
    pattern: /fetch\s*\([^)]*\+[^)]*(?:user|input|param)/gi,
    title: 'URL Concatenation with User Input',
    description: 'Building URLs with user input may lead to injection',
    severity: 'high' as const,
    cwe: 'CWE-918',
    fix: 'Use URL constructor and URLSearchParams',
  },

  // Form Security
  {
    pattern: /use:enhance(?!.*\s+(?:beforeSubmit|validate))/gi,
    title: 'Form Enhancement Without Validation',
    description: 'Enhanced forms should validate input before submission',
    severity: 'low' as const,
    cwe: 'CWE-20',
    fix: 'Add client-side validation before form submission',
  },

  // Console Logging
  {
    pattern: /console\.log\s*\([^)]*(?:password|token|secret|credential)/gi,
    title: 'Sensitive Data in Console',
    description: 'Logging sensitive data exposes it in browser console',
    severity: 'medium' as const,
    cwe: 'CWE-532',
    fix: 'Remove logging of sensitive data',
  },

  // Hardcoded Secrets
  {
    pattern:
      /(?:apiKey|api_key|secret|password|token)\s*[:=]\s*['"][^'"]{8,}['"]/gi,
    title: 'Hardcoded Secret',
    description: 'Secrets in client code are exposed in the bundle',
    severity: 'high' as const,
    cwe: 'CWE-798',
    fix: 'Use $env/static/private for server-side secrets',
  },
  {
    pattern: /\$env\/static\/public.*(?:secret|password|key)/gi,
    title: 'Secret in Public Env',
    description: 'Public environment variables are exposed to clients',
    severity: 'high' as const,
    cwe: 'CWE-798',
    fix: 'Use $env/static/private for sensitive values',
  },

  // CSRF Considerations
  {
    pattern: /method\s*=\s*["'](?:POST|PUT|DELETE|PATCH)["'](?!.*csrf)/gi,
    title: 'Form Without CSRF Protection',
    description: 'State-changing forms should include CSRF tokens',
    severity: 'medium' as const,
    cwe: 'CWE-352',
    fix: 'Implement CSRF protection for state-changing operations',
  },

  // PostMessage Security
  {
    pattern: /window\.addEventListener\s*\(\s*['"]message['"](?!.*origin)/gi,
    title: 'PostMessage Without Origin Validation',
    description: 'Message handlers should validate message origin',
    severity: 'high' as const,
    cwe: 'CWE-346',
    fix: 'Check event.origin before processing message',
  },

  // Dynamic Imports
  {
    pattern: /import\s*\([^)]*(?:user|input|param)/gi,
    title: 'Dynamic Import with User Input',
    description: 'Dynamic imports with user input may load malicious code',
    severity: 'critical' as const,
    cwe: 'CWE-94',
    fix: 'Validate import paths against a whitelist',
  },

  // Unsafe Regex
  {
    pattern: /new\s+RegExp\s*\([^)]*(?:user|input|param)/gi,
    title: 'Dynamic Regex with User Input',
    description: 'RegExp with user input may cause ReDoS',
    severity: 'medium' as const,
    cwe: 'CWE-1333',
    fix: 'Validate and sanitize regex patterns',
  },
]

// =============================================================================
// Analysis Functions
// =============================================================================

/**
 * Check if code is a Svelte component
 */
export function isSvelteCode(code: string, filePath?: string): boolean {
  if (filePath) {
    const ext = filePath.slice(filePath.lastIndexOf('.')).toLowerCase()
    if (SVELTE_EXTENSIONS.includes(ext as (typeof SVELTE_EXTENSIONS)[number])) {
      return true
    }
  }

  // Check for Svelte-specific patterns
  const svelteIndicators = [
    /<script[^>]*>/, // Script tag
    /<style[^>]*>/, // Style tag
    /{#if\s/, // Svelte if block
    /{#each\s/, // Svelte each block
    /{#await\s/, // Svelte await block
    /{@html\s/, // @html directive
    /on:\w+\s*=/, // Event binding
    /bind:\w+/, // Bind directive
    /\$:\s+/, // Reactive statement
    /export\s+let\s/, // Prop declaration
  ]

  let matchCount = 0
  for (const pattern of svelteIndicators) {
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
 * Detect Svelte context and configuration
 */
export function detectSvelteContext(code: string): SvelteAnalysisContext {
  const context: SvelteAnalysisContext = {
    usesSvelteKit: false,
    usesTypeScript: false,
    hasServerCode: false,
    usesStores: false,
  }

  // Check for SvelteKit
  context.usesSvelteKit =
    /\$app\/|import.*from\s+['"]@sveltejs\/kit['"]|export\s+(?:const|function)\s+(?:load|actions|GET|POST|PUT|DELETE)/.test(
      code
    )

  // Check for TypeScript
  context.usesTypeScript =
    /<script[^>]*lang\s*=\s*["']ts["']/.test(code) ||
    /:\s*(?:string|number|boolean|void)\s*[=;,)]/.test(code)

  // Check for server code patterns
  context.hasServerCode =
    /\+page\.server|\.server\.ts|\.server\.js|export\s+const\s+actions/.test(
      code
    )

  // Check for stores
  context.usesStores =
    /import.*(?:writable|readable|derived|get)\s+from\s+['"]svelte\/store['"]/.test(
      code
    ) || /\$\w+/.test(code)

  return context
}

/**
 * Analyze Svelte component for security issues
 */
export function analyzeSvelteCode(
  code: string,
  filePath?: string
): AnalysisResult {
  const issues: SecurityIssue[] = []
  const lines = code.split('\n')
  const context = detectSvelteContext(code)

  // Check each vulnerability pattern
  for (const vuln of SVELTE_VULNERABILITY_PATTERNS) {
    const matches = code.matchAll(
      new RegExp(vuln.pattern.source, vuln.pattern.flags)
    )

    for (const match of matches) {
      const matchIndex = match.index || 0
      const lineNumber = code.substring(0, matchIndex).split('\n').length

      issues.push({
        id: `svelte-${vuln.cwe}-${lineNumber}`,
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
        language: 'svelte',
        framework: context.usesSvelteKit ? 'sveltekit' : 'svelte',
      })
    }
  }

  // Add Svelte-specific checks
  issues.push(...analyzeSvelteSpecific(code, lines, context))

  return {
    success: true,
    issues,
    metadata: {
      language: 'svelte',
      framework: context.usesSvelteKit ? 'sveltekit' : 'svelte',
      linesAnalyzed: lines.length,
      issuesFound: issues.length,
    },
  }
}

/**
 * Svelte-specific security checks
 */
function analyzeSvelteSpecific(
  code: string,
  _lines: string[],
  context: SvelteAnalysisContext
): SecurityIssue[] {
  const issues: SecurityIssue[] = []

  // Check for missing key in each blocks
  if (
    /{#each\s+[^}]+}(?!.*\(.*,\s*\w+\))/.test(code) &&
    !/{#each\s+[^}]+\([^)]+\)\s*\([^)]+,\s*\w+\)/.test(code)
  ) {
    // This is a simplified check - real implementation would be more precise
  }

  // SvelteKit-specific checks
  if (context.usesSvelteKit) {
    // Check for missing error handling in load functions
    if (
      /export\s+(?:async\s+)?function\s+load(?!.*error|throw|try)/.test(code)
    ) {
      issues.push({
        id: 'svelte-load-001',
        title: 'Load Function Without Error Handling',
        description: 'Load functions should handle errors gracefully',
        severity: 'low',
        confidence: 'medium',
        cwe: 'CWE-755',
        line: 1,
        column: 0,
        codeSnippet: '',
        fix: 'Add try-catch and use error() helper for failures',
        category: 'security',
        language: 'svelte',
        framework: 'sveltekit',
      })
    }

    // Check for cookies without secure flag in form actions
    if (/cookies\.set\s*\([^)]+(?!.*secure\s*:\s*true)/i.test(code)) {
      issues.push({
        id: 'svelte-cookie-001',
        title: 'Cookie Without Secure Flag',
        description: 'Cookies should be set with secure: true in production',
        severity: 'medium',
        confidence: 'medium',
        cwe: 'CWE-614',
        line: 1,
        column: 0,
        codeSnippet: '',
        fix: 'Add secure: true and httpOnly: true to cookie options',
        category: 'security',
        language: 'svelte',
        framework: 'sveltekit',
      })
    }
  }

  // Check for reactive statements with side effects
  if (/\$:\s+(?:fetch|localStorage|sessionStorage|document\.)/.test(code)) {
    issues.push({
      id: 'svelte-reactive-001',
      title: 'Side Effects in Reactive Statement',
      description:
        'Reactive statements with side effects may cause unexpected behavior',
      severity: 'low',
      confidence: 'medium',
      cwe: 'CWE-754',
      line: 1,
      column: 0,
      codeSnippet: '',
      fix: 'Use onMount or explicit functions for side effects',
      category: 'security',
      language: 'svelte',
      framework: 'svelte',
    })
  }

  return issues
}

// =============================================================================
// Exports
// =============================================================================

export { analyzeSvelteCode as default }
