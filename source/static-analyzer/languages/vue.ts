/**
 * Vue Single File Component (SFC) Security Analyzer
 *
 * Provides security analysis for Vue.js SFC files including:
 * - XSS vulnerabilities (v-html, dynamic templates)
 * - Event handler security
 * - Prop validation
 * - SSR security considerations
 * - Composition API security patterns
 */

import type { AnalysisResult, EnhancedSecurityIssue } from '../types'

type SecurityIssue = any

// =============================================================================
// Types
// =============================================================================

export interface VueAnalysisContext {
  version?: 'vue2' | 'vue3' | 'unknown'
  usesCompositionApi?: boolean
  usesOptionsApi?: boolean
  hasTypeScript?: boolean
  usesNuxt?: boolean
  usesVuex?: boolean
  usesPinia?: boolean
}

// =============================================================================
// Constants
// =============================================================================

export const VUE_EXTENSIONS = ['.vue'] as const

const VUE_VULNERABILITY_PATTERNS = [
  // XSS Vulnerabilities
  {
    pattern: /v-html\s*=\s*["'][^"']*\$\{|v-html\s*=\s*["'][^"']*\+/gi,
    title: 'XSS via v-html with Dynamic Content',
    description:
      'Using v-html with dynamic or interpolated content may lead to XSS',
    severity: 'high' as const,
    cwe: 'CWE-79',
    fix: 'Sanitize content with DOMPurify before using v-html',
  },
  {
    pattern: /v-html\s*=\s*["'](?!sanitize|escape)[^"']+["']/gi,
    title: 'Potential XSS via v-html',
    description:
      'v-html renders raw HTML and may be vulnerable to XSS if content is user-controlled',
    severity: 'medium' as const,
    cwe: 'CWE-79',
    fix: 'Use DOMPurify.sanitize() or avoid v-html for user content',
  },
  {
    pattern: /:innerHTML\s*=|v-bind:innerHTML/gi,
    title: 'XSS via innerHTML Binding',
    description: 'Binding to innerHTML directly bypasses Vue security',
    severity: 'high' as const,
    cwe: 'CWE-79',
    fix: 'Use v-html with sanitization instead of innerHTML binding',
  },

  // Dynamic Component/Template Security
  {
    pattern: /<component\s+:is\s*=\s*["'][^"']*(?:user|input|param)/gi,
    title: 'Dynamic Component with User Input',
    description:
      'Dynamic component resolution with user input may lead to component injection',
    severity: 'high' as const,
    cwe: 'CWE-94',
    fix: 'Validate component names against a whitelist',
  },
  {
    pattern: /Vue\.compile\s*\(|compileToFunctions/gi,
    title: 'Runtime Template Compilation',
    description:
      'Runtime template compilation with user input may lead to template injection',
    severity: 'critical' as const,
    cwe: 'CWE-94',
    fix: 'Avoid runtime compilation with user-controlled content',
  },

  // Event Handler Security
  {
    pattern: /@click\s*=\s*["'][^"']*eval\s*\(/gi,
    title: 'Eval in Event Handler',
    description: 'Using eval in event handlers may lead to code injection',
    severity: 'critical' as const,
    cwe: 'CWE-95',
    fix: 'Remove eval and use proper method calls',
  },
  {
    pattern: /v-on:[^=]+=\s*["'][^"']*new\s+Function/gi,
    title: 'Dynamic Function in Event Handler',
    description:
      'Creating functions dynamically in event handlers is dangerous',
    severity: 'high' as const,
    cwe: 'CWE-95',
    fix: 'Define functions in methods or setup instead',
  },

  // URL and Navigation Security
  {
    pattern: /:href\s*=\s*["'](?!['"]https?:)[^"']*\$\{|v-bind:href.*user/gi,
    title: 'Potential URL Injection in Link',
    description:
      'Dynamic href with user input may allow javascript: protocol injection',
    severity: 'high' as const,
    cwe: 'CWE-601',
    fix: 'Validate URLs and block javascript: protocol',
  },
  {
    pattern: /window\.location\s*=|location\.href\s*=/gi,
    title: 'Open Redirect Vulnerability',
    description: 'Direct location assignment may enable open redirects',
    severity: 'medium' as const,
    cwe: 'CWE-601',
    fix: 'Validate redirect URLs against a whitelist',
  },

  // Authentication/Authorization
  {
    pattern: /v-if\s*=\s*["'](?:isAdmin|isAuth|hasRole|canAccess)[^"']*["']/gi,
    title: 'Client-side Authorization Check',
    description:
      'Authorization checks in templates can be bypassed; always validate on server',
    severity: 'medium' as const,
    cwe: 'CWE-863',
    fix: 'Implement server-side authorization checks',
  },

  // Data Exposure
  {
    pattern: /console\.log\s*\([^)]*(?:password|token|secret|credential)/gi,
    title: 'Sensitive Data in Console Log',
    description: 'Logging sensitive data may expose it in browser console',
    severity: 'medium' as const,
    cwe: 'CWE-532',
    fix: 'Remove console.log statements containing sensitive data',
  },
  {
    pattern: /localStorage\.setItem\s*\([^)]*(?:password|token|secret)/gi,
    title: 'Sensitive Data in localStorage',
    description:
      'Storing secrets in localStorage is insecure; XSS can access it',
    severity: 'high' as const,
    cwe: 'CWE-922',
    fix: 'Use httpOnly cookies for sensitive tokens',
  },
  {
    pattern: /sessionStorage\.setItem\s*\([^)]*(?:password|token|secret)/gi,
    title: 'Sensitive Data in sessionStorage',
    description: 'Storing secrets in sessionStorage is vulnerable to XSS',
    severity: 'high' as const,
    cwe: 'CWE-922',
    fix: 'Use httpOnly cookies for sensitive tokens',
  },

  // API Security
  {
    pattern: /axios\.(?:get|post|put|delete)\s*\([^)]*\$\{[^}]*\}/gi,
    title: 'Potential SSRF via Dynamic URL',
    description: 'API calls with interpolated URLs may be vulnerable to SSRF',
    severity: 'high' as const,
    cwe: 'CWE-918',
    fix: 'Validate and sanitize URL components',
  },
  {
    pattern: /fetch\s*\([^)]*\+[^)]*\)/gi,
    title: 'URL Construction with Concatenation',
    description: 'Building URLs with concatenation may lead to injection',
    severity: 'medium' as const,
    cwe: 'CWE-918',
    fix: 'Use URL constructor and URLSearchParams',
  },

  // Prop Validation
  {
    pattern: /props\s*:\s*\[[^\]]*\]/gi,
    title: 'Props Without Type Validation',
    description: 'Array-style props lack type validation',
    severity: 'low' as const,
    cwe: 'CWE-20',
    fix: 'Use object-style props with type and validator',
  },

  // CORS Issues
  {
    pattern: /credentials\s*:\s*['"]include['"]/gi,
    title: 'CORS with Credentials',
    description:
      'Including credentials in CORS requests requires careful origin validation',
    severity: 'low' as const,
    cwe: 'CWE-942',
    fix: 'Ensure server validates Origin header properly',
  },

  // Hardcoded Secrets
  {
    pattern:
      /(?:apiKey|api_key|secret|password|token)\s*[:=]\s*['"][^'"]{8,}['"]/gi,
    title: 'Hardcoded Secret in Component',
    description: 'Secrets in component code are exposed in client bundle',
    severity: 'high' as const,
    cwe: 'CWE-798',
    fix: 'Use environment variables via build process',
  },

  // Unsafe Regex
  {
    pattern: /new\s+RegExp\s*\([^)]*(?:user|input|param)/gi,
    title: 'Dynamic Regex with User Input',
    description: 'Creating RegExp with user input may cause ReDoS',
    severity: 'medium' as const,
    cwe: 'CWE-1333',
    fix: 'Validate and sanitize regex patterns, limit input length',
  },

  // PostMessage Security
  {
    pattern: /window\.addEventListener\s*\(\s*['"]message['"].*(?!origin)/gi,
    title: 'PostMessage Without Origin Check',
    description: 'Handling postMessage without origin validation is insecure',
    severity: 'high' as const,
    cwe: 'CWE-346',
    fix: 'Always verify event.origin before processing message',
  },
  {
    pattern:
      /postMessage\s*\([^,]+,\s*['"][*]['"]|postMessage\s*\([^,]+,\s*['"][*][']\s*\)/gi,
    title: 'PostMessage to Any Origin',
    description: 'Sending postMessage with * targetOrigin exposes data',
    severity: 'medium' as const,
    cwe: 'CWE-346',
    fix: 'Specify exact target origin instead of *',
  },

  // Third-party Script Loading
  {
    pattern:
      /<script[^>]+src\s*=\s*["'](?:http:)?\/\/[^"']+["'][^>]*(?!integrity)/gi,
    title: 'External Script Without SRI',
    description: 'Loading external scripts without Subresource Integrity',
    severity: 'medium' as const,
    cwe: 'CWE-353',
    fix: 'Add integrity and crossorigin attributes',
  },
]

// =============================================================================
// Analysis Functions
// =============================================================================

/**
 * Check if code is a Vue SFC
 */
export function isVueCode(code: string, filePath?: string): boolean {
  if (filePath) {
    const ext = filePath.slice(filePath.lastIndexOf('.')).toLowerCase()
    if (VUE_EXTENSIONS.includes(ext as (typeof VUE_EXTENSIONS)[number])) {
      return true
    }
  }

  // Check for Vue SFC structure
  const vueSfcIndicators = [
    /<template[^>]*>/, // Template block
    /<script[^>]*(?:setup)?[^>]*>/, // Script block
    /<style[^>]*(?:scoped)?[^>]*>/, // Style block
    /export\s+default\s+(?:defineComponent|{)/, // Component export
    /defineComponent\s*\(/, // Vue 3 defineComponent
    /@Component/, // Vue class component decorator
    /Vue\.extend\s*\(/, // Vue.extend
  ]

  let matchCount = 0
  for (const pattern of vueSfcIndicators) {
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
 * Detect Vue version and configuration
 */
export function detectVueContext(code: string): VueAnalysisContext {
  const context: VueAnalysisContext = {
    version: 'unknown',
    usesCompositionApi: false,
    usesOptionsApi: false,
    hasTypeScript: false,
    usesNuxt: false,
    usesVuex: false,
    usesPinia: false,
  }

  // Detect Vue version
  if (
    /defineComponent|<script\s+setup|ref\s*\(|reactive\s*\(|computed\s*\(/i.test(
      code
    )
  ) {
    context.version = 'vue3'
    context.usesCompositionApi = true
  }

  if (/Vue\.extend|@Component|mixins\s*:/.test(code)) {
    context.version = 'vue2'
    context.usesOptionsApi = true
  }

  // Check for Options API patterns
  if (/data\s*\(\s*\)\s*\{|methods\s*:|computed\s*:|watch\s*:/.test(code)) {
    context.usesOptionsApi = true
  }

  // Check for TypeScript
  context.hasTypeScript =
    /<script[^>]*lang\s*=\s*["']ts["']/.test(code) ||
    /:\s*(?:string|number|boolean|void)\s*[=;,)]/.test(code)

  // Check for frameworks
  context.usesNuxt = /useNuxt|useFetch|useAsyncData|defineNuxtConfig/i.test(
    code
  )
  context.usesVuex = /import.*from\s+['"]vuex['"]|this\.\$store|useStore/i.test(
    code
  )
  context.usesPinia = /import.*from\s+['"]pinia['"]|defineStore/i.test(code)

  return context
}

/**
 * Analyze Vue SFC for security issues
 */
export function analyzeVueCode(
  code: string,
  filePath?: string
): AnalysisResult {
  const issues: SecurityIssue[] = []
  const lines = code.split('\n')
  const context = detectVueContext(code)

  // Check each vulnerability pattern
  for (const vuln of VUE_VULNERABILITY_PATTERNS) {
    const matches = code.matchAll(
      new RegExp(vuln.pattern.source, vuln.pattern.flags)
    )

    for (const match of matches) {
      const matchIndex = match.index || 0
      const lineNumber = code.substring(0, matchIndex).split('\n').length

      issues.push({
        id: `vue-${vuln.cwe}-${lineNumber}`,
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
        language: 'vue',
        framework: context.usesNuxt ? 'nuxt' : 'vue',
      })
    }
  }

  // Add Vue-specific checks
  issues.push(...analyzeVueSpecific(code, lines, context))

  return {
    success: true,
    issues,
    metadata: {
      language: 'vue',
      framework: context.usesNuxt ? 'nuxt' : 'vue',
      version: context.version,
      linesAnalyzed: lines.length,
      issuesFound: issues.length,
    },
  }
}

/**
 * Vue-specific security checks
 */
function analyzeVueSpecific(
  code: string,
  _lines: string[],
  context: VueAnalysisContext
): SecurityIssue[] {
  const issues: SecurityIssue[] = []

  // Check for missing key in v-for
  if (/v-for\s*=\s*["'][^"']+["'](?!.*:key)/.test(code)) {
    issues.push({
      id: 'vue-key-001',
      title: 'Missing Key in v-for',
      description:
        'v-for without :key may cause rendering issues and potential security concerns',
      severity: 'low',
      confidence: 'high',
      cwe: 'CWE-1188',
      line: 1,
      column: 0,
      codeSnippet: '',
      fix: 'Add :key binding with unique identifier',
      category: 'security',
      language: 'vue',
      framework: 'vue',
    })
  }

  // Check for unsafe watch with deep and immediate
  if (
    /watch\s*:.*deep\s*:\s*true.*immediate\s*:\s*true|watch\s*:.*immediate\s*:\s*true.*deep\s*:\s*true/.test(
      code
    )
  ) {
    issues.push({
      id: 'vue-watch-001',
      title: 'Deep Immediate Watch Performance',
      description:
        'Deep watchers with immediate may cause performance issues with large objects',
      severity: 'low',
      confidence: 'medium',
      cwe: 'CWE-400',
      line: 1,
      column: 0,
      codeSnippet: '',
      fix: 'Consider using specific property watches instead of deep watching',
      category: 'performance',
      language: 'vue',
      framework: 'vue',
    })
  }

  // Check for dangerouslySetInnerHTML pattern (React habit in Vue)
  if (/dangerouslySetInnerHTML/.test(code)) {
    issues.push({
      id: 'vue-react-001',
      title: 'React Pattern in Vue Code',
      description:
        'dangerouslySetInnerHTML is a React pattern; Vue uses v-html',
      severity: 'low',
      confidence: 'high',
      cwe: 'CWE-79',
      line: 1,
      column: 0,
      codeSnippet: '',
      fix: 'Use v-html directive with proper sanitization',
      category: 'security',
      language: 'vue',
      framework: 'vue',
    })
  }

  // SSR-specific checks for Nuxt
  if (context.usesNuxt) {
    // Check for client-only code without proper guards
    if (
      /window\.|document\./.test(code) &&
      !/process\.client|typeof window/.test(code)
    ) {
      issues.push({
        id: 'vue-ssr-001',
        title: 'Browser API Without SSR Guard',
        description: 'Using browser APIs without checking for SSR context',
        severity: 'medium',
        confidence: 'medium',
        cwe: 'CWE-754',
        line: 1,
        column: 0,
        codeSnippet: '',
        fix: 'Wrap browser-only code with process.client check or use <client-only>',
        category: 'security',
        language: 'vue',
        framework: 'nuxt',
      })
    }
  }

  return issues
}

// =============================================================================
// Exports
// =============================================================================

export { analyzeVueCode as default }
