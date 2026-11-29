/**
 * Context Analyzer - Detects execution context for context-aware vulnerability detection
 *
 * This analyzer determines the execution context (HTML, JavaScript, SQL, shell, etc.)
 * where untrusted data is used, enabling context-specific recommendations and
 * severity adjustments.
 *
 * Implements Requirements:
 * - 4.1: HTML context detection and recommendations
 * - 4.2: JavaScript context detection and recommendations
 * - 4.3: SQL context detection and recommendations
 * - 4.4: Shell command context detection and recommendations
 * - 4.5: File path context detection and recommendations
 */

import {
  ContextInfo,
  EnhancedSecurityIssue,
  ExecutionContext,
  Severity,
} from '../types'
import {
  filterGenericForLanguage,
  languageRemediation,
  logForgingRemediation,
  neutralizeGenericText,
  normalizeRemediationLanguage,
} from './language-remediation'

/**
 * Context detection patterns for different execution contexts
 */
interface ContextPattern {
  context: ExecutionContext
  patterns: RegExp[]
  confidence: number
  recommendedEncoder: string
  description: string
}

/**
 * Context-specific recommendation template
 */
interface ContextRecommendation {
  context: ExecutionContext
  recommendation: string
  libraries: string[]
  examples: string[]
}

/**
 * Context Analyzer class
 * Detects execution context and provides context-aware recommendations
 */
export class ContextAnalyzer {
  private contextPatterns: ContextPattern[]
  private recommendations: Map<ExecutionContext, ContextRecommendation>

  constructor() {
    this.contextPatterns = this.initializeContextPatterns()
    this.recommendations = this.initializeRecommendations()
  }

  /**
   * Enhances security issues with context information
   * @param issues - Array of security issues to enhance
   * @param code - Source code being analyzed
   * @returns Enhanced security issues with context information
   */
  public enhance(
    issues: EnhancedSecurityIssue[],
    code: string,
    /** Language of the scanned file; selects language-appropriate fix guidance. */
    language?: string
  ): EnhancedSecurityIssue[] {
    return issues.map(issue => {
      // Confirmed data-flow RCE/injection findings already carry sink context +
      // calibrated confidence — do not dilute with generic HTML defaults.
      if (this.shouldPreserveDataFlowFinding(issue)) {
        return {
          ...issue,
          context:
            issue.context ||
            this.inferContextFromIssueType(issue.type) ||
            issue.context,
          recommendation: issue.recommendation,
          severity: issue.severity,
          confidence: Math.max(issue.confidence ?? 0.95, 0.95),
        }
      }

      // Preserve explicit serialization/deserialization context to avoid
      // downgrading critical findings like insecure deserialization.
      if (
        issue.context === 'serialization' ||
        issue.type === 'deserialization'
      ) {
        return {
          ...issue,
          context: issue.context || 'serialization',
          recommendation: issue.recommendation,
          severity: issue.severity,
          confidence: issue.confidence ?? 0.8,
        }
      }

      // Auth/crypto/session findings carry CWE-specific guidance — never replace
      // with HTML encoding / DOMPurify defaults from weak context heuristics.
      if (this.shouldPreserveRuleRecommendation(issue)) {
        // Keep the rule's own remediation, but still record sink context so
        // triage can tell command injection from an untyped finding.
        const detected = issue.context
          ? undefined
          : this.detectContext(issue, code)
        const contextName = issue.context || detected?.context
        const confidence = issue.confidence ?? detected?.confidence ?? 0.8
        const cwe = (issue.cweId || '').toUpperCase()
        const commandFinding =
          cwe === 'CWE-78' ||
          cwe === 'CWE-77' ||
          (issue.type || '').toLowerCase().includes('command')
        if (commandFinding && contextName === 'shell' && confidence >= 0.7) {
          const recommendation = this.getContextualRecommendation(
            issue,
            {
              context: 'shell',
              location: { line: issue.line, column: issue.column },
              confidence,
              recommendedEncoder: 'shellEscape',
            },
            language
          )
          return {
            ...issue,
            context: 'shell',
            recommendation,
            severity: issue.severity,
            confidence,
          }
        }
        return {
          ...issue,
          context: contextName,
          recommendation: this.preservedRecommendation(issue, language),
          severity: issue.severity,
          confidence,
        }
      }

      const context = this.detectContext(issue, code)

      // Low-confidence HTML default must not overwrite non-XSS rule text.
      if (
        context.context === 'html_content' &&
        context.confidence <= 0.5 &&
        !this.isInjectionOrXssFamily(issue)
      ) {
        return {
          ...issue,
          recommendation: issue.recommendation,
          severity: issue.severity,
          confidence: issue.confidence ?? context.confidence,
        }
      }

      const recommendation = this.getContextualRecommendation(
        issue,
        context,
        language
      )
      const adjustedSeverity = this.adjustSeverityByContext(
        issue.severity,
        context,
        issue
      )

      return {
        ...issue,
        context: context.context,
        recommendation,
        severity: adjustedSeverity,
        confidence: this.calculateConfidence(issue, context),
      }
    })
  }

  /**
   * Findings whose remediation is CWE-specific (not sink-encoding advice).
   * Overwriting these with HTML/DOMPurify guidance is always wrong.
   */
  private shouldPreserveRuleRecommendation(
    issue: EnhancedSecurityIssue
  ): boolean {
    const cwe = (issue.cweId || '').toUpperCase()
    const preservedCwes = new Set([
      'CWE-208', // timing attacks
      'CWE-384', // session fixation
      'CWE-798', // hardcoded credentials
      'CWE-259', // hardcoded password
      'CWE-327', // broken crypto
      'CWE-328', // weak hash
      'CWE-330', // insufficient randomness
      'CWE-338', // weak PRNG
      'CWE-295', // cert validation
      'CWE-319', // cleartext transmission
      'CWE-614', // cookie secure flag
      'CWE-1004', // cookie HttpOnly
      'CWE-352', // CSRF
      'CWE-287', // improper auth
      'CWE-306', // missing auth
      'CWE-862', // missing authz
      'CWE-863', // incorrect authz
      'CWE-78', // OS command injection — keep execFile/spawn advice
      'CWE-77',
      // Findings whose fix is not "encode for the sink": they have their own guidance, and
      // their type names ("log_injection", "header injection") would otherwise match the
      // injection family and receive the SQL/HTML template (CWE-117 got the SQL text).
      'CWE-117', // log forging
      'CWE-113', // HTTP response splitting
      'CWE-93', // CRLF injection
      'CWE-532', // sensitive data in logs
      'CWE-209', // error message information exposure
      'CWE-200', // information exposure
      'CWE-639', // IDOR
      'CWE-470', // unsafe reflection
      'CWE-362', // race condition
      'CWE-476', // null dereference
      'CWE-252', // unchecked return value
      'CWE-1333', // ReDoS
      'CWE-611', // XXE
      'CWE-776', // XML entity expansion
      'CWE-326', // weak key size
      'CWE-1188', // insecure default
    ])
    if (preservedCwes.has(cwe)) return true

    const type = (issue.type || '').toLowerCase()
    return (
      type.includes('log_injection') ||
      type.includes('log injection') ||
      type.includes('log forging') ||
      type.includes('timing') ||
      type.includes('session fixation') ||
      type.includes('hardcoded') ||
      type.includes('weak hash') ||
      type.includes('insecure random') ||
      type.includes('certificate validation') ||
      type.includes('cleartext') ||
      type.includes('cookie') ||
      type.includes('csrf') ||
      type.includes('missing authentication') ||
      type.includes('missing authorization') ||
      type.includes('command_injection') ||
      type.includes('os command')
    )
  }

  /**
   * The rule's own recommendation, with one exception: log forging (CWE-117) gets
   * log-sanitization guidance in the file's language.
   */
  private preservedRecommendation(
    issue: EnhancedSecurityIssue,
    language: string | undefined
  ): string {
    const type = (issue.type || '').toLowerCase()
    const isLogForging =
      (issue.cweId || '').toUpperCase() === 'CWE-117' ||
      type.includes('log_injection') ||
      type.includes('log injection') ||
      type.includes('log forging')
    return isLogForging ? logForgingRemediation(language) : issue.recommendation
  }

  private isInjectionOrXssFamily(issue: EnhancedSecurityIssue): boolean {
    const cwe = (issue.cweId || '').toUpperCase()
    const injectionCwes = new Set([
      'CWE-79',
      'CWE-80',
      'CWE-89',
      'CWE-78',
      'CWE-77',
      'CWE-94',
      'CWE-95',
      'CWE-22',
      'CWE-23',
      'CWE-36',
      'CWE-601',
      'CWE-918',
      'CWE-502',
      'CWE-90',
      'CWE-943',
      'CWE-1336',
    ])
    if (injectionCwes.has(cwe)) return true

    const type = (issue.type || '').toLowerCase()
    return (
      type.includes('xss') ||
      type.includes('injection') ||
      type.includes('traversal') ||
      type.includes('redirect') ||
      type.includes('ssrf') ||
      type.includes('ssti') ||
      type.includes('deserialization')
    )
  }

  /**
   * Explicit sink models (SSTI/path/FS/SQL/shell/deser) with proven taint flow
   * should not be re-scored by weak nearby-context heuristics.
   */
  private shouldPreserveDataFlowFinding(issue: EnhancedSecurityIssue): boolean {
    if (!issue.dataFlow || issue.sanitized) return false
    const type = (issue.type || '').toLowerCase()
    const ctx = (issue.context || '').toLowerCase()
    const preservedTypes = new Set([
      'ssti',
      'template_injection',
      'path_traversal',
      'sql_injection',
      'command_injection',
      'deserialization',
      'code_injection',
      'ssrf',
    ])
    const preservedContexts = new Set([
      'template',
      'file_path',
      'sql',
      'shell',
      'javascript',
      'serialization',
      'http',
    ])
    if (preservedTypes.has(type) || preservedContexts.has(ctx)) {
      return (issue.confidence ?? 0) >= 0.9
    }
    const sinkFn = issue.dataFlow?.sink?.function || issue.pattern || ''
    return /(?:pug|jade|ejs|nunjucks|handlebars|mustache)\.(?:compile|render)/i.test(
      sinkFn
    )
  }

  /**
   * Detects the execution context for a security issue
   * @param issue - Security issue to analyze
   * @param code - Source code
   * @returns Context information with confidence score
   */
  public detectContext(
    issue: EnhancedSecurityIssue,
    code: string
  ): ContextInfo {
    const lines = code.split('\n')
    const line = lines[issue.line - 1] || ''
    const contextLines = this.getContextLines(lines, issue.line, 3)
    const combinedContext = contextLines.join('\n')

    // Prefer CWE / issue-type context before HTML heuristics.
    // Prevents `Promise<void>` (TypeScript generics) from matching `<void>` as HTML
    // and remapping command_injection remediations to DOMPurify.
    const contextFromType = this.inferContextFromIssueType(issue.type)
    const cwe = (issue.cweId || '').toUpperCase()
    if (
      contextFromType === 'shell' ||
      cwe === 'CWE-78' ||
      cwe === 'CWE-77' ||
      (issue.type || '').toLowerCase().includes('command_injection')
    ) {
      return {
        context: 'shell',
        location: { line: issue.line, column: issue.column },
        confidence: 0.95,
        recommendedEncoder: 'shellEscape',
      }
    }
    if (contextFromType && contextFromType !== 'html_content') {
      return {
        context: contextFromType,
        location: { line: issue.line, column: issue.column },
        confidence: 0.9,
        recommendedEncoder: this.getEncoderForContext(contextFromType),
      }
    }

    // Injection classes with no remediation template of their own (LDAP, XPath,
    // NoSQL, XXE...) keep the rule's recommendation. Letting nearby text pick a
    // context gave LDAP findings the SQL "use parameterized queries" advice.
    const typeText = (issue.type || '').toLowerCase()
    if (
      /^CWE-(?:90|91|643|611|776|943|1336|470|917)$/.test(cwe) ||
      /ldap|xpath|nosql|xxe|xml_external|reflection/.test(typeText)
    ) {
      return {
        context: 'http',
        location: { line: issue.line, column: issue.column },
        confidence: 0.3,
        recommendedEncoder: 'none',
      }
    }

    // An XSS finding may only take an output-encoding context. A `query` or
    // `SELECT` within three lines is unrelated to how the value is rendered.
    const isXss =
      contextFromType === 'html_content' || /^CWE-(?:79|80|81|83)$/.test(cwe)
    const xssContexts = new Set<string>([
      'html_content',
      'html_attribute',
      'javascript',
      'url',
      'css',
    ])

    // Try to detect context using patterns
    for (const pattern of this.contextPatterns) {
      if (isXss && !xssContexts.has(pattern.context)) continue
      for (const regex of pattern.patterns) {
        if (regex.test(line) || regex.test(combinedContext)) {
          return {
            context: pattern.context,
            location: { line: issue.line, column: issue.column },
            confidence: pattern.confidence,
            recommendedEncoder: pattern.recommendedEncoder,
          }
        }
      }
    }

    if (contextFromType || isXss) {
      const ctx = (contextFromType ?? 'html_content') as ExecutionContext
      return {
        context: ctx,
        location: { line: issue.line, column: issue.column },
        confidence: 0.7,
        recommendedEncoder: this.getEncoderForContext(ctx),
      }
    }

    // Unknown context — do NOT invent HTML/XSS encoding advice.
    return {
      context: 'http',
      location: { line: issue.line, column: issue.column },
      confidence: 0.3,
      recommendedEncoder: 'none',
    }
  }

  /**
   * Gets context-specific recommendation for a security issue
   * @param issue - Security issue
   * @param context - Detected context information
   * @returns Context-specific recommendation string
   */
  public getContextualRecommendation(
    issue: EnhancedSecurityIssue,
    context: ContextInfo,
    language?: string
  ): string {
    // Never invent encoding advice when context is uncertain — keep the
    // rule's CWE-specific recommendation (e.g. timingSafeEqual, regenerate).
    if (context.confidence < 0.7) {
      return this.shouldPreserveRuleRecommendation(issue)
        ? this.preservedRecommendation(issue, language)
        : issue.recommendation
    }

    // enhance() already keeps CWE-78 rule text. Direct callers that pass a
    // high-confidence shell context still receive the shell template.
    const explicitShellTemplate =
      context.confidence >= 0.7 &&
      context.context === 'shell' &&
      ((issue.type || '').toLowerCase().includes('command') ||
        (issue.cweId || '').toUpperCase() === 'CWE-78' ||
        (issue.cweId || '').toUpperCase() === 'CWE-77')
    if (this.shouldPreserveRuleRecommendation(issue) && !explicitShellTemplate) {
      return this.preservedRecommendation(issue, language)
    }

    const recommendation = this.recommendations.get(context.context)

    if (!recommendation) {
      return issue.recommendation
    }

    // Encoding/sanitization templates only apply to injection/XSS families.
    // High-confidence SQL context on a crypto finding would still be wrong.
    if (!this.isInjectionOrXssFamily(issue)) {
      return issue.recommendation
    }

    // Guidance in the scanned file's language. Java and Python have hand-written
    // templates; for other known languages the generic template is filtered so no other
    // language's snippet is shown; an unknown language keeps the generic template.
    const lang = normalizeRemediationLanguage(language)
    const own = lang ? languageRemediation(context.context, lang) : null
    let text = recommendation.recommendation
    let libraries = recommendation.libraries
    let examples = recommendation.examples
    if (own) {
      text = own.recommendation
      libraries = own.libraries
      examples = own.examples
    } else if (lang) {
      ;({ libraries, examples } = filterGenericForLanguage(
        libraries,
        examples,
        lang
      ))
      text = neutralizeGenericText(text, lang)
    }

    let message = text

    // Add library recommendations
    if (libraries.length > 0) {
      message += `\n\nRecommended libraries: ${libraries.join(', ')}`
    }

    // Add code examples
    if (examples.length > 0) {
      message += `\n\nExample:\n${examples[0]}`
    }

    // Add confidence note if below high confidence
    if (context.confidence < 0.85) {
      message += `\n\nNote: Context detection confidence is ${Math.round(context.confidence * 100)}%. Please verify the appropriate encoding method.`
    }

    return message
  }

  /**
   * Adjusts severity based on execution context
   * @param baseSeverity - Original severity level
   * @param context - Detected context
   * @returns Adjusted severity level
   */
  public adjustSeverityByContext(
    baseSeverity: Severity,
    context: ContextInfo,
    issue?: EnhancedSecurityIssue
  ): Severity {
    // Never downgrade confirmed multi-hop taint into critical sinks
    if (
      issue?.dataFlow &&
      !issue.sanitized &&
      (issue.confidence ?? 0) >= 0.9 &&
      baseSeverity === 'critical'
    ) {
      return 'critical'
    }

    // High-risk contexts increase severity
    const highRiskContexts: ExecutionContext[] = [
      'sql',
      'shell',
      'javascript',
      'template',
      'file_path',
      'serialization',
    ]

    if (highRiskContexts.includes(context.context)) {
      if (baseSeverity === 'medium') return 'high'
      if (baseSeverity === 'low') return 'medium'
      // Only promote high→critical when DF already proved the sink
      if (
        baseSeverity === 'high' &&
        context.confidence >= 0.9 &&
        issue?.dataFlow &&
        !issue.sanitized
      ) {
        return 'critical'
      }
    }

    // Low confidence reduces severity (except DF-confirmed findings above).
    // A memory-safety rule is not an HTML finding that the context guess
    // failed to classify, so that guess must not lower use-after-free.
    const memorySafety =
      /^CWE-(?:119|120|121|122|125|415|416|476|787)$/.test(
        (issue?.cweId || '').toUpperCase()
      )
    if (context.confidence < 0.6 && !memorySafety) {
      if (baseSeverity === 'critical') return 'high'
      if (baseSeverity === 'high') return 'medium'
    }

    return baseSeverity
  }

  /**
   * Calculates overall confidence score for an issue
   * @param issue - Security issue
   * @param context - Context information
   * @returns Confidence score (0-1)
   */
  public calculateConfidence(
    issue: EnhancedSecurityIssue,
    context: ContextInfo
  ): number {
    // Preserve explicit library sink models when taint already scored them fully
    if (issue.dataFlow && !issue.sanitized && (issue.confidence ?? 0) >= 0.95) {
      return Math.min(1, issue.confidence ?? 1)
    }

    let confidence = context.confidence

    // Adjust based on existing confidence
    if (issue.confidence !== undefined) {
      confidence = (confidence + issue.confidence) / 2
    }

    // Adjust based on data flow information
    if (issue.dataFlow) {
      confidence = Math.min(confidence + 0.1, 1.0)
    }

    // Adjust based on sanitization
    if (issue.sanitized) {
      confidence = Math.max(confidence - 0.2, 0.3)
    }

    return Math.round(confidence * 100) / 100
  }

  /**
   * Initializes context detection patterns
   * @returns Array of context patterns
   */
  private initializeContextPatterns(): ContextPattern[] {
    return [
      // Template engine context FIRST — before HTML heuristics steal the match
      {
        context: 'template',
        patterns: [
          /pug\.(?:compile|render)\s*\(/i,
          /jade\.(?:compile|render)\s*\(/i,
          /ejs\.(?:compile|render)\s*\(/i,
          /(?:Handlebars|handlebars)\.compile\s*\(/i,
          /nunjucks\.render(?:String)?\s*\(/i,
          /mustache\.render\s*\(/i,
          /render_template_string\s*\(/i,
          /Template\s*\([^)]*\)\.render/i,
          /ERB\.new\s*\(/i,
        ],
        confidence: 1.0,
        recommendedEncoder: 'templateEscape',
        description: 'Data used as template source (SSTI / RCE)',
      },

      // HTML Content Context
      {
        context: 'html_content',
        patterns: [
          /\.innerHTML\s*=/i,
          /document\.write\s*\(/i,
          /\.outerHTML\s*=/i,
          // Real HTML tags — not TypeScript generics (Promise<void>)
          /(?<![\w$])<[a-z][a-z0-9]*(\s+[^>]*|\/)?>/i,
          /res\.send\s*\([^)]*<[^>]+>/i,
          /echo\s+['"]?<[^>]+>/i,
          /print\s*\([^)]*<[^>]+>/i,
          /HttpResponse\s*\([^)]*<[^>]+>/i,
          /render\s*\([^)]*<[^>]+>/i,
          /dangerouslySetInnerHTML/i,
          /__html\s*:/i,
        ],
        confidence: 0.9,
        recommendedEncoder: 'htmlEncode',
        description: 'Data used in HTML content',
      },

      // HTML Attribute Context
      {
        context: 'html_attribute',
        patterns: [
          /<[a-z]+[^>]*\s+[a-z-]+\s*=\s*['"]?\$\{/i,
          /<[a-z]+[^>]*\s+[a-z-]+\s*=\s*['"]?\+/i,
          /setAttribute\s*\(/i,
          /<[a-z]+[^>]*\s+(href|src|data-|on[a-z]+)\s*=/i,
        ],
        confidence: 0.85,
        recommendedEncoder: 'htmlAttributeEncode',
        description: 'Data used in HTML attributes',
      },

      // JavaScript Context
      {
        context: 'javascript',
        patterns: [
          /<script[^>]*>/i,
          /eval\s*\(/i,
          /Function\s*\(/i,
          /setTimeout\s*\([^)]*\+/i,
          /setInterval\s*\([^)]*\+/i,
          /new\s+Function\s*\(/i,
          /\.on[a-z]+\s*=\s*['"]?[^'"]*\+/i,
        ],
        confidence: 0.95,
        recommendedEncoder: 'jsStringEscape',
        description: 'Data used in JavaScript code',
      },

      // SQL Context
      {
        context: 'sql',
        patterns: [
          /\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER)\b/i,
          /\.query\s*\([^)]*['"].*?(SELECT|INSERT|UPDATE|DELETE)/i,
          /\.execute\s*\([^)]*['"].*?(SELECT|INSERT|UPDATE|DELETE)/i,
          /mysql_query\s*\(/i,
          /pg_query\s*\(/i,
          /cursor\.execute\s*\(/i,
          /db\.(query|execute|raw)\s*\(/i,
          /connection\.(query|execute)\s*\(/i,
        ],
        confidence: 0.95,
        recommendedEncoder: 'parameterizedQuery',
        description: 'Data used in SQL queries',
      },

      // Shell Command Context
      {
        context: 'shell',
        patterns: [
          /\b(exec|spawn|system|popen)\s*\(/i,
          /child_process\.(exec|spawn|execSync|spawnSync)/i,
          /subprocess\.(call|run|Popen|check_output)/i,
          /os\.system\s*\(/i,
          /shell_exec\s*\(/i,
          /`[^`]*\$\{/,
          /Runtime\.getRuntime\(\)\.exec/i,
        ],
        confidence: 0.95,
        recommendedEncoder: 'shellEscape',
        description: 'Data used in shell commands',
      },

      // LDAP Query Context
      {
        context: 'ldap',
        patterns: [
          /\.search\s*\(\s*[^,]*,\s*[^,]*,/i,
          /(?:Initial)?DirContext\b/,
          /javax\.naming\.directory/,
          /NamingEnumeration\b/,
        ],
        confidence: 0.9,
        recommendedEncoder: 'ldapEscape',
        description: 'Data used in an LDAP search filter',
      },

      // File Path Context
      {
        context: 'file_path',
        patterns: [
          /\b(readFile|writeFile|appendFile|unlink|rmdir|mkdir)\s*\(/i,
          /fs\.(read|write|append|unlink|rm|mkdir)/i,
          /open\s*\([^)]*['"]?[^'"]*\+/i,
          /fopen\s*\(/i,
          /file_get_contents\s*\(/i,
          /file_put_contents\s*\(/i,
          /Path\.(join|resolve|normalize)/i,
          /\.\.\//i,
        ],
        confidence: 0.9,
        recommendedEncoder: 'pathValidation',
        description: 'Data used in file paths',
      },

      // URL Context
      {
        context: 'url',
        patterns: [
          /window\.location\s*=/i,
          /location\.href\s*=/i,
          /\.redirect\s*\(/i,
          /header\s*\(\s*['"]Location:/i,
          /Response\.redirect\s*\(/i,
          /HttpResponseRedirect\s*\(/i,
        ],
        confidence: 0.9,
        recommendedEncoder: 'urlEncode',
        description: 'Data used in URLs',
      },

      // JSON Context
      {
        context: 'json',
        patterns: [
          /JSON\.parse\s*\(/i,
          /json\.loads\s*\(/i,
          /json_decode\s*\(/i,
          /JsonConvert\.DeserializeObject/i,
        ],
        confidence: 0.85,
        recommendedEncoder: 'jsonValidation',
        description: 'Data used in JSON parsing',
      },
    ]
  }

  /**
   * Initializes context-specific recommendations
   * @returns Map of context recommendations
   */
  private initializeRecommendations(): Map<
    ExecutionContext,
    ContextRecommendation
  > {
    const recommendations = new Map<ExecutionContext, ContextRecommendation>()

    recommendations.set('html_content', {
      context: 'html_content',
      recommendation:
        'Use HTML entity encoding to prevent XSS. Encode special characters like <, >, &, ", and \' before inserting into HTML content. Use textContent instead of innerHTML when possible.',
      libraries: [
        'DOMPurify (JavaScript)',
        'htmlspecialchars (PHP)',
        'html.escape (Python)',
        'StringEscapeUtils.escapeHtml4 (Java)',
      ],
      examples: [
        '// JavaScript\nelement.textContent = userInput; // Safe\n// or\nelement.innerHTML = DOMPurify.sanitize(userInput);',
        "// PHP\necho htmlspecialchars($userInput, ENT_QUOTES, 'UTF-8');",
        '// Python\nimport html\noutput = html.escape(user_input)',
      ],
    })

    recommendations.set('html_attribute', {
      context: 'html_attribute',
      recommendation:
        'Use HTML attribute encoding and validate against a whitelist. Be especially careful with href, src, and event handler attributes. Consider using a Content Security Policy.',
      libraries: [
        'DOMPurify (JavaScript)',
        'htmlspecialchars (PHP)',
        'MarkupSafe (Python)',
        'OWASP Java Encoder',
      ],
      examples: [
        "// JavaScript\nconst safe = DOMPurify.sanitize(userInput, {ALLOWED_ATTR: ['class', 'id']});",
        "// PHP\n$safe = htmlspecialchars($userInput, ENT_QUOTES | ENT_HTML5, 'UTF-8');",
      ],
    })

    recommendations.set('javascript', {
      context: 'javascript',
      recommendation:
        'Use JSON.stringify() for safe JavaScript string escaping. Avoid eval(), Function(), and setTimeout/setInterval with strings. Use strict Content Security Policy to prevent inline script execution.',
      libraries: [
        'JSON.stringify (JavaScript)',
        'js-string-escape (npm)',
        'jsesc (npm)',
      ],
      examples: [
        '// JavaScript - Safe\nconst safeData = JSON.stringify(userInput);\nconst script = `const data = ${safeData};`;',
        '// Avoid\neval(userInput); // NEVER DO THIS\nsetTimeout(userInput, 1000); // NEVER DO THIS',
      ],
    })

    recommendations.set('sql', {
      context: 'sql',
      recommendation:
        'Use parameterized queries (prepared statements) to prevent SQL injection. Never concatenate user input directly into SQL queries. Use an ORM with built-in protection when possible.',
      libraries: [
        'Prepared Statements (all languages)',
        'Sequelize (Node.js)',
        'SQLAlchemy (Python)',
        'Hibernate (Java)',
        'Entity Framework (.NET)',
      ],
      examples: [
        "// JavaScript (Node.js with mysql2)\nconst [rows] = await connection.execute(\n  'SELECT * FROM users WHERE id = ?',\n  [userId]\n);",
        '// Python (with psycopg2)\ncursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
        '// PHP (PDO)\n$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");\n$stmt->execute([$userId]);',
      ],
    })

    recommendations.set('shell', {
      context: 'shell',
      recommendation:
        'Use shell argument escaping or avoid shell execution entirely. Use array-based command execution instead of string concatenation. Validate input against a strict whitelist.',
      libraries: [
        'child_process.execFile (Node.js)',
        'shlex.quote (Python)',
        'escapeshellarg (PHP)',
        'ProcessBuilder (Java)',
      ],
      examples: [
        "// JavaScript - Safe\nconst { execFile } = require('child_process');\nexecFile('ls', ['-la', userInput], callback);",
        "// Python - Safe\nimport subprocess\nsubprocess.run(['ls', '-la', user_input], check=True)",
        '// PHP - Safe\n$safe = escapeshellarg($userInput);\nexec("ls -la " . $safe);',
      ],
    })

    recommendations.set('file_path', {
      context: 'file_path',
      recommendation:
        'Validate file paths against a whitelist and use path normalization. Prevent directory traversal by checking for ".." sequences. Use path.resolve() or realpath() to get absolute paths.',
      libraries: [
        'path.resolve (Node.js)',
        'os.path.realpath (Python)',
        'realpath (PHP)',
        'Paths.get().normalize() (Java)',
      ],
      examples: [
        "// JavaScript\nconst path = require('path');\nconst safePath = path.resolve('/safe/directory', path.basename(userInput));",
        '// Python\nimport os\nbase_dir = \'/safe/directory\'\nsafe_path = os.path.realpath(os.path.join(base_dir, user_input))\nif not safe_path.startswith(base_dir):\n    raise ValueError("Invalid path")',
      ],
    })

    recommendations.set('url', {
      context: 'url',
      recommendation:
        'Use URL encoding for URL components. Validate URLs against a whitelist of allowed domains. Use encodeURIComponent() for query parameters.',
      libraries: [
        'encodeURIComponent (JavaScript)',
        'urllib.parse.quote (Python)',
        'urlencode (PHP)',
        'URLEncoder (Java)',
      ],
      examples: [
        '// JavaScript\nconst safeParam = encodeURIComponent(userInput);\nconst url = `https://example.com/search?q=${safeParam}`;',
        '// Python\nfrom urllib.parse import quote\nsafe_param = quote(user_input)\nurl = f"https://example.com/search?q={safe_param}"',
      ],
    })

    recommendations.set('json', {
      context: 'json',
      recommendation:
        'Validate JSON structure before parsing. Use JSON.parse() with try-catch. Avoid using eval() for JSON parsing. Implement schema validation for complex JSON structures.',
      libraries: [
        'JSON.parse (JavaScript)',
        'json.loads (Python)',
        'json_decode (PHP)',
        'Gson (Java)',
        'ajv (JSON Schema validation)',
      ],
      examples: [
        "// JavaScript\ntry {\n  const data = JSON.parse(userInput);\n  // Validate structure\n  if (typeof data.id !== 'number') throw new Error('Invalid');\n} catch (e) {\n  console.error('Invalid JSON');\n}",
      ],
    })

    return recommendations
  }

  /**
   * Gets context lines around a specific line
   * @param lines - All code lines
   * @param lineNumber - Target line number (1-indexed)
   * @param contextSize - Number of lines before and after
   * @returns Array of context lines
   */
  private getContextLines(
    lines: string[],
    lineNumber: number,
    contextSize: number
  ): string[] {
    const startLine = Math.max(0, lineNumber - contextSize - 1)
    const endLine = Math.min(lines.length, lineNumber + contextSize)
    return lines.slice(startLine, endLine)
  }

  /**
   * Infers context from issue type
   * @param issueType - Type of security issue
   * @returns Inferred execution context or null
   */
  private inferContextFromIssueType(
    issueType: string
  ): ExecutionContext | null {
    const normalized = issueType.toLowerCase().replace(/[\s-]+/g, '_')
    const typeMap: Record<string, ExecutionContext> = {
      xss: 'html_content',
      cross_site_scripting: 'html_content',
      sql_injection: 'sql',
      command_injection: 'shell',
      path_traversal: 'file_path',
      open_redirect: 'url',
      ssti: 'template',
      template_injection: 'template',
      code_injection: 'javascript',
      deserialization: 'serialization',
    }

    if (typeMap[normalized]) return typeMap[normalized]
    if (typeMap[issueType.toLowerCase()])
      return typeMap[issueType.toLowerCase()]

    // Fuzzy match for rule display names ("SQL Injection", "Reflected XSS")
    if (/\bxss\b/.test(normalized)) return 'html_content'
    if (normalized.includes('sql')) return 'sql'
    if (normalized.includes('command') && normalized.includes('injection'))
      return 'shell'
    if (normalized.includes('path') && normalized.includes('traversal'))
      return 'file_path'
    if (normalized.includes('redirect')) return 'url'
    if (
      normalized.includes('ssti') ||
      normalized.includes('template_injection')
    )
      return 'template'
    if (normalized.includes('deserial')) return 'serialization'

    return null
  }

  /**
   * Gets recommended encoder for a context
   * @param context - Execution context
   * @returns Encoder function name
   */
  private getEncoderForContext(context: ExecutionContext): string {
    const encoders: Partial<Record<ExecutionContext, string>> = {
      html_content: 'htmlEncode',
      html_attribute: 'htmlAttributeEncode',
      javascript: 'jsStringEscape',
      sql: 'parameterizedQuery',
      shell: 'shellEscape',
      file_path: 'pathValidation',
      url: 'urlEncode',
      json: 'jsonValidation',
      serialization: 'safeDeserialize',
      ldap: 'ldapEscape',
      nosql: 'nosqlSanitize',
      template: 'templateEscape',
      http: 'httpHeaderSanitize',
      xml: 'xmlEscape',
      log: 'logSanitize',
      ruby: 'rubyEscape',
    }

    return encoders[context] || 'none'
  }
}
