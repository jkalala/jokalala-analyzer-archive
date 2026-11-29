/**
 * Framework Detector
 *
 * Detects web frameworks and provides framework-specific security analysis.
 * Supports Express.js, Django, Spring, Laravel, Flask, and Rails.
 */

export interface FrameworkInfo {
  name:
    | 'express'
    | 'django'
    | 'spring'
    | 'laravel'
    | 'flask'
    | 'rails'
    | 'fastapi'
    | 'unknown'
  version?: string
  confidence: number
  features?: string[]
}

export interface FrameworkSecurityIssue {
  type:
    | 'missing_middleware'
    | 'missing_feature'
    | 'insecure_configuration'
    | 'missing_security_middleware'
    | 'missing_csrf_protection'
    | 'missing_authentication'
    | 'framework_hardening'
  severity: 'high' | 'medium' | 'low'
  message: string
  recommendation: string
  framework: string
}

export interface FrameworkPattern {
  sources: string[]
  sinks: string[]
  middleware: string[]
  securityFeatures: string[]
}

export class FrameworkDetector {
  private patterns: Map<string, FrameworkPattern>

  constructor() {
    this.patterns = this.initializePatterns()
  }

  /**
   * Initialize framework-specific patterns
   */
  private initializePatterns(): Map<string, FrameworkPattern> {
    const patterns = new Map<string, FrameworkPattern>()

    // Express.js patterns
    patterns.set('express', {
      sources: [
        'req.query',
        'req.body',
        'req.params',
        'req.headers',
        'req.cookies',
        'req.signedCookies',
        'req.get(',
      ],
      sinks: [
        'res.send',
        'res.render',
        'res.write',
        'res.json',
        'res.sendFile',
      ],
      middleware: [
        'helmet',
        'cors',
        'express-rate-limit',
        'csurf',
        'express-validator',
      ],
      securityFeatures: [
        'helmet()',
        'cors()',
        'rateLimit(',
        'csrf(',
        'express.json({ limit:',
      ],
    })

    // Django patterns
    patterns.set('django', {
      sources: [
        'request.GET',
        'request.POST',
        'request.FILES',
        'request.COOKIES',
        'request.META',
        'request.body',
      ],
      sinks: [
        'HttpResponse',
        'render',
        'render_to_string',
        'JsonResponse',
        'redirect',
      ],
      middleware: [
        'django.middleware.csrf.CsrfViewMiddleware',
        'django.middleware.security.SecurityMiddleware',
        'django.middleware.clickjacking.XFrameOptionsMiddleware',
      ],
      securityFeatures: [
        'CSRF_COOKIE_SECURE',
        'SESSION_COOKIE_SECURE',
        'SECURE_SSL_REDIRECT',
        'X_FRAME_OPTIONS',
      ],
    })

    // Spring patterns
    patterns.set('spring', {
      sources: [
        '@RequestParam',
        '@PathVariable',
        '@RequestBody',
        '@RequestHeader',
        '@CookieValue',
      ],
      sinks: [
        'ResponseEntity',
        'ModelAndView',
        '@ResponseBody',
        'HttpServletResponse.getWriter',
      ],
      middleware: [
        'SecurityFilterChain',
        'CorsFilter',
        'CsrfFilter',
        'AuthenticationFilter',
      ],
      securityFeatures: [
        '@EnableWebSecurity',
        'csrf()',
        'cors()',
        'authorizeRequests()',
      ],
    })

    // Laravel patterns
    patterns.set('laravel', {
      sources: [
        '$request->input',
        '$request->get',
        '$request->post',
        '$request->query',
        '$request->cookie',
        '$request->header',
        '$_GET',
        '$_POST',
        '$_REQUEST',
      ],
      sinks: ['response(', 'view(', 'redirect(', 'echo ', 'print '],
      middleware: [
        'VerifyCsrfToken',
        'TrustProxies',
        'EncryptCookies',
        'ThrottleRequests',
      ],
      securityFeatures: [
        '@csrf',
        'csrf_token()',
        'csrf_field()',
        "middleware(['auth'])",
      ],
    })

    // Flask patterns
    patterns.set('flask', {
      sources: [
        'request.args',
        'request.form',
        'request.json',
        'request.cookies',
        'request.headers',
        'request.data',
      ],
      sinks: [
        'render_template',
        'render_template_string',
        'jsonify',
        'make_response',
        'redirect',
      ],
      middleware: [
        'flask_wtf.csrf.CSRFProtect',
        'flask_cors.CORS',
        'flask_limiter.Limiter',
      ],
      securityFeatures: [
        'CSRFProtect(',
        'CORS(',
        'limiter.limit(',
        'SECRET_KEY',
      ],
    })

    // Rails patterns
    patterns.set('rails', {
      sources: [
        'params[',
        'request.params',
        'request.query_parameters',
        'request.request_parameters',
        'cookies[',
      ],
      sinks: [
        'render',
        'render_to_string',
        'redirect_to',
        'send_data',
        'send_file',
      ],
      middleware: [
        'ActionDispatch::Cookies',
        'ActionDispatch::Session',
        'Rack::Protection',
      ],
      securityFeatures: [
        'protect_from_forgery',
        'csrf_meta_tags',
        'force_ssl',
        'config.force_ssl',
      ],
    })

    return patterns
  }

  /**
   * Detect framework from code
   */
  detect(code: string, language: string): FrameworkInfo {
    // Express.js detection
    if (language === 'javascript' || language === 'typescript') {
      const expressScore = this.calculateExpressScore(code)
      if (expressScore > 0.5) {
        return { name: 'express', confidence: expressScore }
      }
    }

    // Django and Flask detection
    if (language === 'python') {
      const djangoScore = this.calculateDjangoScore(code)
      const flaskScore = this.calculateFlaskScore(code)

      if (djangoScore > flaskScore && djangoScore > 0.5) {
        return { name: 'django', confidence: djangoScore }
      }
      if (flaskScore > 0.5) {
        return { name: 'flask', confidence: flaskScore }
      }
    }

    // Spring detection
    if (language === 'java') {
      const springScore = this.calculateSpringScore(code)
      if (springScore > 0.5) {
        return { name: 'spring', confidence: springScore }
      }
    }

    // Laravel detection
    if (language === 'php') {
      const laravelScore = this.calculateLaravelScore(code)
      if (laravelScore > 0.5) {
        return { name: 'laravel', confidence: laravelScore }
      }
    }

    // Rails detection
    if (language === 'ruby') {
      const railsScore = this.calculateRailsScore(code)
      if (railsScore > 0.5) {
        return { name: 'rails', confidence: railsScore }
      }
    }

    return { name: 'unknown', confidence: 0 }
  }

  /**
   * Calculate Express.js detection score
   */
  private calculateExpressScore(code: string): number {
    let score = 0
    const indicators = [
      { pattern: /express\(\)/, weight: 0.3 },
      { pattern: /app\.(get|post|put|delete|patch)\(/, weight: 0.2 },
      { pattern: /req\.(body|query|params)/, weight: 0.2 },
      { pattern: /res\.(send|json|render)/, weight: 0.2 },
      { pattern: /require\(['"]express['"]\)/, weight: 0.1 },
      { pattern: /import.*from ['"]express['"]/, weight: 0.1 },
      { pattern: /app\.listen\(/, weight: 0.15 },
      { pattern: /app\.use\(/, weight: 0.1 },
    ]

    for (const { pattern, weight } of indicators) {
      if (pattern.test(code)) {
        score += weight
      }
    }

    return Math.min(score, 1.0)
  }

  /**
   * Calculate Django detection score
   */
  private calculateDjangoScore(code: string): number {
    let score = 0
    const indicators = [
      { pattern: /from django/, weight: 0.3 },
      { pattern: /import django/, weight: 0.3 },
      { pattern: /request\.(GET|POST|FILES)/, weight: 0.2 },
      { pattern: /HttpResponse/, weight: 0.15 },
      { pattern: /django\./, weight: 0.1 },
    ]

    for (const { pattern, weight } of indicators) {
      if (pattern.test(code)) {
        score += weight
      }
    }

    return Math.min(score, 1.0)
  }

  /**
   * Calculate Flask detection score
   */
  private calculateFlaskScore(code: string): number {
    let score = 0
    const indicators = [
      { pattern: /from flask/, weight: 0.3 },
      { pattern: /import flask/, weight: 0.3 },
      { pattern: /@app\.route/, weight: 0.25 },
      { pattern: /request\.(args|form|json)/, weight: 0.15 },
      { pattern: /Flask\(__name__\)/, weight: 0.2 },
    ]

    for (const { pattern, weight } of indicators) {
      if (pattern.test(code)) {
        score += weight
      }
    }

    return Math.min(score, 1.0)
  }

  /**
   * Calculate Spring detection score
   */
  private calculateSpringScore(code: string): number {
    let score = 0
    const indicators = [
      { pattern: /@RestController/, weight: 0.3 },
      { pattern: /@RequestMapping/, weight: 0.25 },
      {
        pattern: /@(GetMapping|PostMapping|PutMapping|DeleteMapping)/,
        weight: 0.2,
      },
      { pattern: /@(RequestParam|PathVariable|RequestBody)/, weight: 0.15 },
      { pattern: /import org\.springframework/, weight: 0.1 },
    ]

    for (const { pattern, weight } of indicators) {
      if (pattern.test(code)) {
        score += weight
      }
    }

    return Math.min(score, 1.0)
  }

  /**
   * Calculate Laravel detection score
   */
  private calculateLaravelScore(code: string): number {
    let score = 0
    const indicators = [
      { pattern: /use Illuminate/, weight: 0.3 },
      { pattern: /Route::/, weight: 0.25 },
      { pattern: /\$request->/, weight: 0.2 },
      { pattern: /namespace App\\/, weight: 0.15 },
      { pattern: /@csrf/, weight: 0.1 },
    ]

    for (const { pattern, weight } of indicators) {
      if (pattern.test(code)) {
        score += weight
      }
    }

    return Math.min(score, 1.0)
  }

  /**
   * Calculate Rails detection score
   */
  private calculateRailsScore(code: string): number {
    let score = 0
    const indicators = [
      { pattern: /class.*< ApplicationController/, weight: 0.3 },
      { pattern: /params\[/, weight: 0.2 },
      { pattern: /render/, weight: 0.15 },
      { pattern: /protect_from_forgery/, weight: 0.2 },
      { pattern: /before_action/, weight: 0.15 },
    ]

    for (const { pattern, weight } of indicators) {
      if (pattern.test(code)) {
        score += weight
      }
    }

    return Math.min(score, 1.0)
  }

  /**
   * Get framework-specific taint sources
   */
  getFrameworkSources(framework: FrameworkInfo): string[] {
    const pattern = this.patterns.get(framework.name)
    return pattern?.sources || []
  }

  /**
   * Get framework-specific taint sinks
   */
  getFrameworkSinks(framework: FrameworkInfo): Map<string, string[]> {
    const sinks = new Map<string, string[]>()

    if (framework.name === 'express') {
      sinks.set('xss', ['res.send', 'res.render', 'res.write'])
      sinks.set('sql_injection', [
        'db.query',
        'connection.query',
        'pool.query',
        'execute',
      ])
      sinks.set('command_injection', ['exec', 'spawn', 'execSync', 'spawnSync'])
      sinks.set('path_traversal', [
        'res.sendFile',
        'fs.readFile',
        'fs.writeFile',
      ])
    } else if (framework.name === 'django') {
      sinks.set('xss', [
        'HttpResponse',
        'render',
        'render_to_string',
        'JsonResponse',
      ])
      sinks.set('sql_injection', ['cursor.execute', 'raw', 'extra'])
      sinks.set('command_injection', [
        'os.system',
        'subprocess.call',
        'subprocess.run',
      ])
      sinks.set('path_traversal', ['open', 'FileResponse'])
    } else if (framework.name === 'spring') {
      sinks.set('xss', ['ResponseEntity', 'ModelAndView', '@ResponseBody'])
      sinks.set('sql_injection', [
        'jdbcTemplate.query',
        'entityManager.createQuery',
      ])
      sinks.set('command_injection', ['Runtime.exec', 'ProcessBuilder'])
    } else if (framework.name === 'laravel') {
      sinks.set('xss', ['response', 'view', 'echo', 'print'])
      sinks.set('sql_injection', ['DB::raw', 'DB::select', 'whereRaw'])
      sinks.set('command_injection', ['exec', 'shell_exec', 'system'])
    } else if (framework.name === 'flask') {
      sinks.set('xss', ['render_template_string', 'make_response', 'jsonify'])
      sinks.set('sql_injection', ['cursor.execute', 'db.session.execute'])
      sinks.set('command_injection', ['os.system', 'subprocess.call'])
    } else if (framework.name === 'rails') {
      sinks.set('xss', ['render', 'render_to_string', 'html_safe'])
      sinks.set('sql_injection', ['where', 'find_by_sql', 'execute'])
      sinks.set('command_injection', ['system', 'exec', '`'])
    }

    return sinks
  }

  /**
   * Get framework-specific security middleware
   */
  getFrameworkMiddleware(framework: FrameworkInfo): string[] {
    const pattern = this.patterns.get(framework.name)
    return pattern?.middleware || []
  }

  /**
   * Get framework-specific security features
   */
  getFrameworkSecurityFeatures(framework: FrameworkInfo): string[] {
    const pattern = this.patterns.get(framework.name)
    return pattern?.securityFeatures || []
  }

  /**
   * Check for missing security middleware
   */
  checkMissingSecurityMiddleware(
    code: string,
    framework: FrameworkInfo
  ): string[] {
    const missing: string[] = []
    const middleware = this.getFrameworkMiddleware(framework)

    for (const mw of middleware) {
      if (!code.includes(mw)) {
        missing.push(mw)
      }
    }

    return missing
  }

  /**
   * Check for missing security features
   */
  checkMissingSecurityFeatures(
    code: string,
    framework: FrameworkInfo
  ): string[] {
    const missing: string[] = []
    const features = this.getFrameworkSecurityFeatures(framework)

    for (const feature of features) {
      if (!code.includes(feature)) {
        missing.push(feature)
      }
    }

    return missing
  }

  /**
   * Perform comprehensive framework security checks
   * Returns security issues found in the framework configuration.
   *
   * Emits at most one consolidated hardening finding per framework so
   * helmet/CORS/rate-limit do not appear as separate middleware + feature duplexes.
   */
  performSecurityChecks(
    code: string,
    framework: FrameworkInfo
  ): FrameworkSecurityIssue[] {
    const issues: FrameworkSecurityIssue[] = []
    const missingControls = this.collectMissingHardeningControls(
      code,
      framework
    )

    if (missingControls.length > 0) {
      issues.push({
        type: 'framework_hardening',
        severity: 'low',
        message: `Framework hardening gaps (${framework.name}): ${missingControls.join(', ')}`,
        recommendation: `Consider adding: ${missingControls.join(', ')}. These are operational hardening controls — not proof of an exploitable code flaw.`,
        framework: framework.name,
      })
    }

    // Framework-specific insecure config (only when the related API is present)
    if (framework.name === 'express') {
      this.checkExpressSecurity(code, issues)
    } else if (framework.name === 'django') {
      this.checkDjangoSecurity(code, issues)
    } else if (framework.name === 'spring') {
      this.checkSpringSecurity(code, issues)
    } else if (framework.name === 'laravel') {
      this.checkLaravelSecurity(code, issues)
    } else if (framework.name === 'flask') {
      this.checkFlaskSecurity(code, issues)
    } else if (framework.name === 'rails') {
      this.checkRailsSecurity(code, issues)
    }

    return issues
  }

  /**
   * Canonical missing hardening controls (deduped). Contextual:
   * body-size limits only if express.json()/urlencoded is used.
   */
  private collectMissingHardeningControls(
    code: string,
    framework: FrameworkInfo
  ): string[] {
    const missing = new Set<string>()

    if (framework.name === 'express') {
      if (!/\bhelmet\b/i.test(code)) missing.add('helmet')
      if (!/\bcors\b/i.test(code)) missing.add('cors')
      if (
        !/express-rate-limit|rateLimit\s*\(/i.test(code) &&
        !/\brateLimit\b/i.test(code)
      ) {
        missing.add('rate-limiting')
      }
      if (!/\b(?:csurf|csrf)\b/i.test(code)) missing.add('csrf-protection')
      if (
        /express\.json\s*\(\s*\)/.test(code) &&
        !/express\.json\s*\(\s*\{[^}]*limit\s*:/i.test(code)
      ) {
        missing.add('express.json size limit')
      }
      if (
        /express\.urlencoded\s*\(\s*\{/.test(code) &&
        !/express\.urlencoded\s*\(\s*\{[^}]*limit\s*:/i.test(code)
      ) {
        missing.add('express.urlencoded size limit')
      }
      return Array.from(missing)
    }

    // Generic fallback: middleware names only (not raw feature tokens)
    for (const mw of this.checkMissingSecurityMiddleware(code, framework)) {
      missing.add(mw)
    }
    return Array.from(missing)
  }

  /**
   * Express-specific security checks (config smells only — not middleware duplex).
   * Helmet/CORS/rate-limit are covered by collectMissingHardeningControls.
   */
  private checkExpressSecurity(
    code: string,
    issues: FrameworkSecurityIssue[]
  ): void {
    // Body parser size limits — only when json parser is used without limit
    if (
      /express\.json\s*\(\s*\)/.test(code) &&
      !/express\.json\s*\(\s*\{[^}]*limit\s*:/i.test(code)
    ) {
      // Already represented in consolidated hardening list; skip duplicate issue
    }

    // Trust proxy configuration
    if (code.includes('req.ip') && !code.includes('app.set("trust proxy"')) {
      issues.push({
        type: 'insecure_configuration',
        severity: 'low',
        message: 'Trust proxy not configured when using req.ip',
        recommendation: 'Configure trust proxy: app.set("trust proxy", true)',
        framework: 'express',
      })
    }
  }

  /**
   * Django-specific security checks
   */
  private checkDjangoSecurity(
    code: string,
    issues: FrameworkSecurityIssue[]
  ): void {
    // Check for CSRF exemption
    if (code.includes('@csrf_exempt')) {
      issues.push({
        type: 'missing_csrf_protection',
        severity: 'high',
        message: 'CSRF protection is disabled with @csrf_exempt decorator',
        recommendation:
          'Remove @csrf_exempt and implement proper CSRF protection',
        framework: 'django',
      })
    }

    // Check for DEBUG mode in production
    if (code.includes('DEBUG = True')) {
      issues.push({
        type: 'insecure_configuration',
        severity: 'high',
        message: 'DEBUG mode is enabled',
        recommendation: 'Set DEBUG = False in production',
        framework: 'django',
      })
    }

    // Check for SECRET_KEY exposure
    if (/SECRET_KEY\s*=\s*['"][^'"]+['"]/.test(code)) {
      issues.push({
        type: 'insecure_configuration',
        severity: 'high',
        message: 'SECRET_KEY is hardcoded in source code',
        recommendation: 'Move SECRET_KEY to environment variables',
        framework: 'django',
      })
    }
  }

  /**
   * Spring-specific security checks
   */
  private checkSpringSecurity(
    code: string,
    issues: FrameworkSecurityIssue[]
  ): void {
    // Check for disabled CSRF protection
    if (code.includes('csrf().disable()')) {
      issues.push({
        type: 'insecure_configuration',
        severity: 'high',
        message: 'CSRF protection is disabled',
        recommendation: 'Enable CSRF protection or use proper justification',
        framework: 'spring',
      })
    }

    // Check for permitAll() usage
    if (code.includes('.permitAll()')) {
      issues.push({
        type: 'insecure_configuration',
        severity: 'medium',
        message: 'Endpoints configured with permitAll()',
        recommendation: 'Review and restrict access to sensitive endpoints',
        framework: 'spring',
      })
    }
  }

  /**
   * Laravel-specific security checks
   */
  private checkLaravelSecurity(
    code: string,
    issues: FrameworkSecurityIssue[]
  ): void {
    // Check for disabled CSRF verification
    if (code.includes('VerifyCsrfToken') && code.includes('$except')) {
      issues.push({
        type: 'insecure_configuration',
        severity: 'high',
        message: 'CSRF verification is disabled for some routes',
        recommendation:
          'Minimize CSRF exceptions and use proper token validation',
        framework: 'laravel',
      })
    }

    // Check for mass assignment vulnerabilities
    if (code.includes('$fillable') && code.includes('*')) {
      issues.push({
        type: 'insecure_configuration',
        severity: 'high',
        message: 'Mass assignment protection is too permissive',
        recommendation:
          'Explicitly define fillable fields instead of using wildcards',
        framework: 'laravel',
      })
    }
  }

  /**
   * Flask-specific security checks
   */
  private checkFlaskSecurity(
    code: string,
    issues: FrameworkSecurityIssue[]
  ): void {
    // Check for DEBUG mode
    if (code.includes('debug=True')) {
      issues.push({
        type: 'insecure_configuration',
        severity: 'high',
        message: 'Flask debug mode is enabled',
        recommendation: 'Disable debug mode in production',
        framework: 'flask',
      })
    }

    // Check for hardcoded SECRET_KEY
    if (/SECRET_KEY\s*=\s*['"][^'"]+['"]/.test(code)) {
      issues.push({
        type: 'insecure_configuration',
        severity: 'high',
        message: 'SECRET_KEY is hardcoded',
        recommendation: 'Use environment variables for SECRET_KEY',
        framework: 'flask',
      })
    }
  }

  /**
   * Rails-specific security checks
   */
  private checkRailsSecurity(
    code: string,
    issues: FrameworkSecurityIssue[]
  ): void {
    // Check for disabled forgery protection
    if (code.includes('protect_from_forgery with: :null_session')) {
      issues.push({
        type: 'insecure_configuration',
        severity: 'medium',
        message: 'CSRF protection uses null_session strategy',
        recommendation:
          'Consider using :exception strategy for better security',
        framework: 'rails',
      })
    }

    // Check for raw SQL usage
    if (code.includes('find_by_sql') || code.includes('execute(')) {
      issues.push({
        type: 'insecure_configuration',
        severity: 'medium',
        message: 'Raw SQL queries detected',
        recommendation: 'Use parameterized queries or ActiveRecord methods',
        framework: 'rails',
      })
    }
  }
}
