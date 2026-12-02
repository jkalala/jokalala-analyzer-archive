/**
 * Framework Detection for Context-Aware Analysis
 *
 * Detects frameworks and their security features to reduce false positives.
 * The LLM can understand when framework-provided protections are in place.
 *
 * Supported Frameworks:
 * - JavaScript/TypeScript: Express, Next.js, React, Vue, Angular
 * - Python: Django, Flask, FastAPI
 * - Java: Spring Boot, Spring MVC
 * - PHP: Laravel, Symfony
 * - Ruby: Rails
 * - Go: Gin, Echo
 */

export interface FrameworkInfo {
  /** Framework name */
  name: string

  /** Framework version (if detectable) */
  version?: string

  /** Security features provided by this framework */
  securityFeatures: string[]

  /** Built-in protections against specific CWEs */
  cweProtections: Record<string, string>

  /** Confidence in framework detection (0-100) */
  confidence: number
}

export interface FrameworkDetectionResult {
  /** Detected frameworks (code may use multiple) */
  frameworks: FrameworkInfo[]

  /** Primary framework (most likely) */
  primary?: FrameworkInfo

  /** Import/require statements found */
  imports: string[]

  /** Package dependencies detected */
  dependencies?: string[]
}

/**
 * Framework Detection Patterns
 */
const FRAMEWORK_PATTERNS = {
  // JavaScript/TypeScript Frameworks
  express: {
    name: 'Express.js',
    patterns: [
      /require\(['"]express['"]\)/,
      /from\s+['"]express['"]/,
      /import\s+express\s+from/,
      /app\.use\(/,
      /app\.get\(/,
      /app\.post\(/,
    ],
    securityFeatures: [
      'helmet middleware for security headers',
      'express-validator for input validation',
      'CSRF protection via csurf',
      'Rate limiting via express-rate-limit',
    ],
    cweProtections: {
      'CWE-79': 'Automatic HTML escaping in template engines + helmet XSS protection',
      'CWE-89': 'Use parameterized queries (no ORM built-in)',
      'CWE-352': 'CSRF protection via csurf middleware',
    },
  },

  nextjs: {
    name: 'Next.js',
    patterns: [
      /from\s+['"]next['"]/,
      /import.*next\//,
      /export\s+(default\s+)?function\s+\w+\(.*\)\s*{.*return\s*</, // React component
      /getServerSideProps/,
      /getStaticProps/,
    ],
    securityFeatures: [
      'Built-in CSRF protection',
      'Automatic XSS protection in JSX',
      'Content Security Policy headers',
      'Secure cookies by default',
    ],
    cweProtections: {
      'CWE-79': 'React automatic XSS escaping in JSX',
      'CWE-352': 'Built-in CSRF protection for API routes',
      'CWE-601': 'Validated redirects in router',
    },
  },

  react: {
    name: 'React',
    patterns: [
      /from\s+['"]react['"]/,
      /import\s+React/,
      /React\.createElement/,
      /useState|useEffect|useContext/,
    ],
    securityFeatures: [
      'Automatic XSS escaping in JSX',
      'dangerouslySetInnerHTML warning',
      'URL sanitization',
    ],
    cweProtections: {
      'CWE-79': 'Automatic HTML escaping in JSX (use dangerouslySetInnerHTML explicitly)',
    },
  },

  // Python Frameworks
  django: {
    name: 'Django',
    patterns: [
      /from\s+django\./,
      /import\s+django/,
      /django\.conf/,
      /models\.Model/,
      /forms\.Form/,
    ],
    securityFeatures: [
      'Built-in CSRF protection',
      'SQL injection protection via ORM',
      'XSS protection in templates',
      'Clickjacking protection',
      'HTTPS/SSL redirection',
      'Security middleware',
    ],
    cweProtections: {
      'CWE-89': 'ORM prevents SQL injection (use .raw() explicitly)',
      'CWE-79': 'Template auto-escaping (use |safe explicitly)',
      'CWE-352': 'CSRF middleware enabled by default',
      'CWE-22': 'Path traversal protection in file handling',
    },
  },

  flask: {
    name: 'Flask',
    patterns: [
      /from\s+flask\s+import/,
      /import\s+flask/,
      /@app\.route/,
      /Flask\(__name__\)/,
    ],
    securityFeatures: [
      'Jinja2 template auto-escaping',
      'Session signing',
      'CSRF protection via Flask-WTF',
    ],
    cweProtections: {
      'CWE-79': 'Jinja2 auto-escaping (use |safe explicitly)',
      'CWE-89': 'Use SQLAlchemy ORM for protection',
      'CWE-352': 'Flask-WTF CSRF protection (must enable)',
    },
  },

  fastapi: {
    name: 'FastAPI',
    patterns: [
      /from\s+fastapi\s+import/,
      /import\s+fastapi/,
      /FastAPI\(\)/,
      /@app\.(get|post|put|delete)/,
    ],
    securityFeatures: [
      'Automatic request validation via Pydantic',
      'Built-in OAuth2 support',
      'Dependency injection for security',
    ],
    cweProtections: {
      'CWE-20': 'Pydantic automatic input validation',
      'CWE-89': 'Use SQLAlchemy ORM for protection',
    },
  },

  // Java Frameworks
  spring: {
    name: 'Spring Boot',
    patterns: [
      /import\s+org\.springframework/,
      /@SpringBootApplication/,
      /@Controller|@RestController/,
      /@RequestMapping/,
    ],
    securityFeatures: [
      'Spring Security framework',
      'CSRF protection',
      'XSS protection headers',
      'SQL injection prevention via JPA',
    ],
    cweProtections: {
      'CWE-89': 'JPA/Hibernate prevents SQL injection (use createNativeQuery carefully)',
      'CWE-352': 'Spring Security CSRF protection enabled by default',
      'CWE-79': 'Thymeleaf template auto-escaping',
    },
  },

  // PHP Frameworks
  laravel: {
    name: 'Laravel',
    patterns: [
      /use\s+Illuminate\\/,
      /Route::(get|post|put|delete)/,
      /Eloquent\\Model/,
    ],
    securityFeatures: [
      'CSRF protection',
      'SQL injection protection via Eloquent ORM',
      'XSS protection in Blade templates',
      'Encryption services',
    ],
    cweProtections: {
      'CWE-89': 'Eloquent ORM prevents SQL injection (use DB::raw() carefully)',
      'CWE-79': 'Blade {{ }} auto-escapes (use {!! !!} explicitly)',
      'CWE-352': 'CSRF middleware enabled by default',
    },
  },

  symfony: {
    name: 'Symfony',
    patterns: [
      /use\s+Symfony\\/,
      /Symfony\\Component/,
      /Symfony\\Bundle/,
    ],
    securityFeatures: [
      'Security component',
      'CSRF protection',
      'XSS protection in Twig',
      'Doctrine ORM',
    ],
    cweProtections: {
      'CWE-89': 'Doctrine ORM prevents SQL injection',
      'CWE-79': 'Twig auto-escaping (use |raw explicitly)',
      'CWE-352': 'CSRF protection in forms',
    },
  },

  // Ruby Frameworks
  rails: {
    name: 'Ruby on Rails',
    patterns: [
      /require\s+['"]rails['"]/,
      /Rails\.application/,
      /ApplicationController/,
      /ActiveRecord::Base/,
    ],
    securityFeatures: [
      'Built-in CSRF protection',
      'SQL injection protection via Active Record',
      'XSS protection in ERB templates',
      'Strong parameters',
      'Content Security Policy',
    ],
    cweProtections: {
      'CWE-89': 'Active Record prevents SQL injection (avoid .where with strings)',
      'CWE-79': 'ERB auto-escaping (use raw() explicitly)',
      'CWE-352': 'protect_from_forgery enabled by default',
      'CWE-20': 'Strong parameters for input filtering',
    },
  },

  // Go Frameworks
  gin: {
    name: 'Gin',
    patterns: [
      /github\.com\/gin-gonic\/gin/,
      /gin\.Engine/,
      /gin\.Default\(\)/,
      /router\.(GET|POST|PUT|DELETE)/,
    ],
    securityFeatures: [
      'Input validation',
      'Custom middleware support',
    ],
    cweProtections: {
      'CWE-79': 'HTML template auto-escaping',
    },
  },

  echo: {
    name: 'Echo',
    patterns: [
      /github\.com\/labstack\/echo/,
      /echo\.New\(\)/,
      /e\.(GET|POST|PUT|DELETE)/,
    ],
    securityFeatures: [
      'CSRF middleware',
      'Secure middleware',
      'JWT middleware',
    ],
    cweProtections: {
      'CWE-352': 'CSRF middleware (must enable)',
    },
  },
}

/**
 * Framework Detector
 */
export class FrameworkDetector {
  /**
   * Detects frameworks from source code
   *
   * @param code - Source code to analyze
   * @param language - Programming language
   * @returns Framework detection results
   */
  detect(code: string, language: string): FrameworkDetectionResult {
    const imports = this.extractImports(code, language)
    const frameworks: FrameworkInfo[] = []

    // Check each framework pattern
    for (const [key, config] of Object.entries(FRAMEWORK_PATTERNS)) {
      const matches = config.patterns.filter(pattern => pattern.test(code))
      const confidence = this.calculateConfidence(matches.length, config.patterns.length)

      if (confidence > 30) {
        // Threshold: 30%+ confidence
        frameworks.push({
          name: config.name,
          securityFeatures: config.securityFeatures,
          cweProtections: config.cweProtections,
          confidence,
        })
      }
    }

    // Sort by confidence
    frameworks.sort((a, b) => b.confidence - a.confidence)

    return {
      frameworks,
      primary: frameworks[0],
      imports,
    }
  }

  /**
   * Extracts import/require statements from code
   */
  private extractImports(code: string, language: string): string[] {
    const imports: string[] = []

    if (['javascript', 'typescript'].includes(language)) {
      // ES6 imports
      const es6Imports = code.match(/import\s+.*\s+from\s+['"]([^'"]+)['"]/g)
      if (es6Imports) {
        imports.push(...es6Imports.map(imp => imp.replace(/.*from\s+['"]([^'"]+)['"]/, '$1')))
      }

      // CommonJS requires
      const requires = code.match(/require\(['"]([^'"]+)['"]\)/g)
      if (requires) {
        imports.push(...requires.map(req => req.replace(/require\(['"]([^'"]+)['"]\)/, '$1')))
      }
    } else if (language === 'python') {
      // Python imports
      const pythonImports = code.match(/(?:from|import)\s+([\w.]+)/g)
      if (pythonImports) {
        imports.push(...pythonImports.map(imp => imp.replace(/(?:from|import)\s+([\w.]+)/, '$1')))
      }
    } else if (language === 'java') {
      // Java imports
      const javaImports = code.match(/import\s+([\w.]+);/g)
      if (javaImports) {
        imports.push(...javaImports.map(imp => imp.replace(/import\s+([\w.]+);/, '$1')))
      }
    } else if (language === 'php') {
      // PHP use statements
      const phpUses = code.match(/use\s+([\w\\]+);/g)
      if (phpUses) {
        imports.push(...phpUses.map(use => use.replace(/use\s+([\w\\]+);/, '$1')))
      }
    } else if (language === 'ruby') {
      // Ruby requires
      const rubyRequires = code.match(/require\s+['"]([^'"]+)['"]/g)
      if (rubyRequires) {
        imports.push(...rubyRequires.map(req => req.replace(/require\s+['"]([^'"]+)['"]/, '$1')))
      }
    } else if (language === 'go') {
      // Go imports
      const goImports = code.match(/import\s+(?:\(\s*)?['"]([^'"]+)['"]/g)
      if (goImports) {
        imports.push(...goImports.map(imp => imp.replace(/import\s+(?:\(\s*)?['"]([^'"]+)['"]/, '$1')))
      }
    }

    return Array.from(new Set(imports)) // Remove duplicates
  }

  /**
   * Calculates confidence based on pattern matches
   */
  private calculateConfidence(matches: number, totalPatterns: number): number {
    if (totalPatterns === 0) return 0
    return Math.min(100, Math.round((matches / totalPatterns) * 100) + 20) // Bonus for any match
  }

  /**
   * Checks if code has framework protection for a specific CWE
   *
   * @param frameworks - Detected frameworks
   * @param cweId - CWE identifier
   * @returns Protection info if available
   */
  hasProtectionFor(frameworks: FrameworkInfo[], cweId: string): {
    protected: boolean
    framework?: string
    protection?: string
  } {
    for (const framework of frameworks) {
      const protection = framework.cweProtections[cweId]
      if (protection) {
        return {
          protected: true,
          framework: framework.name,
          protection,
        }
      }
    }

    return { protected: false }
  }
}

/**
 * Singleton instance
 */
export const frameworkDetector = new FrameworkDetector()
