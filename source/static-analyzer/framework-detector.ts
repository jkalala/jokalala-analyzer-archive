/**
 * Framework Detection and Context-Aware Analysis
 *
 * Detects frameworks, libraries, and patterns to provide intelligent,
 * context-aware security analysis that eliminates false positives.
 *
 * This is what makes the analyzer achieve "manual analysis quality".
 */

export interface FrameworkDetectionResult {
  framework: Framework
  version?: string
  confidence: number // 0-100
  features: FrameworkFeature[]
  safePatterns: SafePattern[]
  recommendations: string[]
}

export type Framework =
  | 'react'
  | 'nextjs'
  | 'vue'
  | 'angular'
  | 'svelte'
  | 'express'
  | 'fastify'
  | 'nestjs'
  | 'django'
  | 'flask'
  | 'rails'
  | 'spring'
  | 'unknown'

export interface FrameworkFeature {
  name: string
  description: string
  securityImplication: string
}

export interface SafePattern {
  pattern: string
  reason: string
  falsePositiveType: string // e.g., "sql_injection", "xss"
}

export class FrameworkDetector {
  /**
   * Detect framework from code content and imports
   */
  detectFramework(code: string, filePath?: string): FrameworkDetectionResult {
    const detectors = [
      this.detectNextJS,
      this.detectReact,
      this.detectVue,
      this.detectAngular,
      this.detectExpress,
      this.detectDjango,
      this.detectSpring,
    ]

    for (const detector of detectors) {
      const result = detector.call(this, code, filePath)
      if (result.confidence > 70) {
        return result
      }
    }

    return {
      framework: 'unknown',
      confidence: 0,
      features: [],
      safePatterns: [],
      recommendations: [
        'Unable to detect framework - analysis may have false positives',
        'Consider adding framework-specific comments or imports',
      ],
    }
  }

  /**
   * Detect Next.js applications
   */
  private detectNextJS(code: string, filePath?: string): FrameworkDetectionResult {
    let confidence = 0
    const features: FrameworkFeature[] = []
    const safePatterns: SafePattern[] = []

    // Next.js indicators
    if (code.includes('next/navigation') || code.includes('next/router')) {
      confidence += 30
      features.push({
        name: 'Next.js Router',
        description: 'Using Next.js navigation',
        securityImplication: 'Server Actions provide CSRF protection',
      })
    }

    if (code.includes('"use client"') || code.includes("'use client'")) {
      confidence += 25
      features.push({
        name: 'Client Component',
        description: 'Next.js 13+ Client Component',
        securityImplication: 'Runs in browser, requires client-side security measures',
      })
    }

    if (code.includes('"use server"') || code.includes("'use server'")) {
      confidence += 25
      features.push({
        name: 'Server Actions',
        description: 'Next.js Server Actions',
        securityImplication: 'Built-in CSRF protection, runs on server',
      })
      safePatterns.push({
        pattern: 'Server Actions',
        reason: 'Next.js Server Actions have built-in CSRF protection',
        falsePositiveType: 'csrf',
      })
    }

    if (code.includes('next/image') || code.includes('next/link')) {
      confidence += 15
    }

    if (filePath?.includes('app/') || filePath?.endsWith('.tsx') || filePath?.endsWith('.jsx')) {
      confidence += 10
    }

    return {
      framework: confidence > 70 ? 'nextjs' : 'unknown',
      version: this.detectNextJSVersion(code),
      confidence,
      features,
      safePatterns,
      recommendations:
        confidence > 70
          ? [
              'Next.js detected - using framework-specific security analysis',
              'Consider using Server Actions for CSRF protection',
              'Use middleware for authentication and rate limiting',
            ]
          : [],
    }
  }

  /**
   * Detect React applications
   */
  private detectReact(code: string, filePath?: string): FrameworkDetectionResult {
    let confidence = 0
    const features: FrameworkFeature[] = []
    const safePatterns: SafePattern[] = []

    // React indicators
    if (code.includes('from "react"') || code.includes("from 'react'")) {
      confidence += 40
    }

    if (code.includes('useState') || code.includes('useEffect') || code.includes('useContext')) {
      confidence += 20
      features.push({
        name: 'React Hooks',
        description: 'Using React Hooks API',
        securityImplication: 'Client-side state management',
      })
    }

    if (code.includes('JSX.Element') || code.match(/<[A-Z][a-zA-Z]*\s/)) {
      confidence += 20
    }

    // React security features
    if (!code.includes('dangerouslySetInnerHTML')) {
      safePatterns.push({
        pattern: 'React JSX',
        reason: 'React automatically escapes JSX expressions, preventing XSS',
        falsePositiveType: 'xss',
      })
      confidence += 10
    }

    return {
      framework: confidence > 60 ? 'react' : 'unknown',
      confidence,
      features,
      safePatterns,
      recommendations:
        confidence > 60
          ? [
              'React detected - JSX auto-escaping prevents XSS',
              'Only use dangerouslySetInnerHTML with DOMPurify',
              'Validate all user inputs before state updates',
            ]
          : [],
    }
  }

  /**
   * Detect database/ORM libraries and their safe patterns
   */
  detectDatabaseLibrary(code: string): {
    library: string
    safeFromSQLInjection: boolean
    reason: string
  } {
    // Supabase
    if (code.includes('getSupabase') || code.includes('@supabase/')) {
      if (
        code.includes('.insert(') ||
        code.includes('.select(') ||
        code.includes('.update(') ||
        code.includes('.delete(')
      ) {
        return {
          library: 'Supabase',
          safeFromSQLInjection: true,
          reason: 'Supabase client uses parameterized queries internally',
        }
      }
    }

    // Prisma
    if (code.includes('PrismaClient') || code.includes('@prisma/client')) {
      return {
        library: 'Prisma',
        safeFromSQLInjection: true,
        reason: 'Prisma ORM automatically parameterizes all queries',
      }
    }

    // TypeORM
    if (code.includes('TypeORM') || code.includes('Repository')) {
      return {
        library: 'TypeORM',
        safeFromSQLInjection: true,
        reason: 'TypeORM uses parameterized queries by default',
      }
    }

    // Sequelize
    if (code.includes('Sequelize') || code.includes('.findAll') || code.includes('.create')) {
      return {
        library: 'Sequelize',
        safeFromSQLInjection: true,
        reason: 'Sequelize ORM parameterizes queries',
      }
    }

    // Drizzle
    if (code.includes('drizzle-orm')) {
      return {
        library: 'Drizzle',
        safeFromSQLInjection: true,
        reason: 'Drizzle ORM uses type-safe, parameterized queries',
      }
    }

    // Raw SQL patterns (potentially unsafe)
    if (
      code.includes('db.query(') ||
      code.includes('connection.execute(') ||
      code.includes('pool.query(')
    ) {
      // Check if using template literals (unsafe)
      if (code.match(/query\(`[^`]*\$\{/)) {
        return {
          library: 'Raw SQL',
          safeFromSQLInjection: false,
          reason: 'Using template literals in SQL queries - vulnerable to injection',
        }
      }
      // Check if using parameterized queries (safe)
      if (code.match(/query\([^,]+,\s*\[/)) {
        return {
          library: 'Raw SQL (Parameterized)',
          safeFromSQLInjection: true,
          reason: 'Using parameterized queries with placeholder values',
        }
      }
    }

    return {
      library: 'Unknown',
      safeFromSQLInjection: false,
      reason: 'Unable to determine database library',
    }
  }

  /**
   * Detect authentication libraries
   */
  detectAuthLibrary(code: string): {
    library: string
    hasBuiltInProtection: boolean
    protections: string[]
  } {
    // NextAuth.js
    if (code.includes('next-auth') || code.includes('NextAuth')) {
      return {
        library: 'NextAuth.js',
        hasBuiltInProtection: true,
        protections: ['CSRF tokens', 'Secure session management', 'OAuth state validation'],
      }
    }

    // Supabase Auth
    if (code.includes('supabase.auth')) {
      return {
        library: 'Supabase Auth',
        hasBuiltInProtection: true,
        protections: ['JWT tokens', 'Row Level Security', 'Secure session management'],
      }
    }

    // Clerk
    if (code.includes('@clerk/') || code.includes('useAuth')) {
      return {
        library: 'Clerk',
        hasBuiltInProtection: true,
        protections: ['Built-in session management', 'CSRF protection', 'Rate limiting'],
      }
    }

    return {
      library: 'Unknown',
      hasBuiltInProtection: false,
      protections: [],
    }
  }

  /**
   * Detect Next.js version from code patterns
   */
  private detectNextJSVersion(code: string): string | undefined {
    if (code.includes('"use client"') || code.includes('app/')) {
      return '13+'
    }
    if (code.includes('getServerSideProps') || code.includes('getStaticProps')) {
      return '12.x'
    }
    return undefined
  }

  /**
   * Detect Vue.js
   */
  private detectVue(code: string): FrameworkDetectionResult {
    let confidence = 0

    if (code.includes('from "vue"') || code.includes("from 'vue'")) {
      confidence += 40
    }

    if (code.includes('v-model') || code.includes('v-if') || code.includes('v-for')) {
      confidence += 30
    }

    return {
      framework: confidence > 60 ? 'vue' : 'unknown',
      confidence,
      features: [],
      safePatterns: [],
      recommendations: [],
    }
  }

  /**
   * Detect Angular
   */
  private detectAngular(code: string): FrameworkDetectionResult {
    let confidence = 0

    if (code.includes('@angular/core') || code.includes('@Component')) {
      confidence += 50
    }

    if (code.includes('ngOnInit') || code.includes('ngOnDestroy')) {
      confidence += 30
    }

    return {
      framework: confidence > 60 ? 'angular' : 'unknown',
      confidence,
      features: [],
      safePatterns: [
        {
          pattern: 'Angular Sanitization',
          reason: 'Angular sanitizes data binding by default',
          falsePositiveType: 'xss',
        },
      ],
      recommendations: [],
    }
  }

  /**
   * Detect Express.js
   */
  private detectExpress(code: string): FrameworkDetectionResult {
    let confidence = 0

    if (code.includes('from "express"') || code.includes("from 'express'")) {
      confidence += 50
    }

    if (code.includes('app.get(') || code.includes('app.post(')) {
      confidence += 30
    }

    return {
      framework: confidence > 60 ? 'express' : 'unknown',
      confidence,
      features: [],
      safePatterns: [],
      recommendations:
        confidence > 60
          ? [
              'Use helmet for security headers',
              'Implement rate limiting with express-rate-limit',
              'Use csurf for CSRF protection',
            ]
          : [],
    }
  }

  /**
   * Detect Django
   */
  private detectDjango(code: string): FrameworkDetectionResult {
    let confidence = 0

    if (code.includes('from django') || code.includes('import django')) {
      confidence += 50
    }

    if (code.includes('models.Model') || code.includes('@csrf_exempt')) {
      confidence += 30
    }

    return {
      framework: confidence > 60 ? 'django' : 'unknown',
      confidence,
      features: [],
      safePatterns: [
        {
          pattern: 'Django ORM',
          reason: 'Django ORM uses parameterized queries',
          falsePositiveType: 'sql_injection',
        },
        {
          pattern: 'Django Templates',
          reason: 'Django templates auto-escape by default',
          falsePositiveType: 'xss',
        },
      ],
      recommendations: [],
    }
  }

  /**
   * Detect Spring Framework
   */
  private detectSpring(code: string): FrameworkDetectionResult {
    let confidence = 0

    if (code.includes('org.springframework') || code.includes('@SpringBootApplication')) {
      confidence += 50
    }

    if (code.includes('@RestController') || code.includes('@Service')) {
      confidence += 30
    }

    return {
      framework: confidence > 60 ? 'spring' : 'unknown',
      confidence,
      features: [],
      safePatterns: [],
      recommendations: [],
    }
  }
}

/**
 * Singleton instance
 */
export const frameworkDetector = new FrameworkDetector()
