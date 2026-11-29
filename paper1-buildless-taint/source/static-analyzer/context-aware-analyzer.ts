/**
 * Context-Aware Security Analyzer
 *
 * Eliminates false positives by understanding framework context.
 * This is the core of "manual analysis quality" automation.
 */

import {
  frameworkDetector,
  type FrameworkDetectionResult,
} from './framework-detector'
import type {
  StaticSecurityIssue,
  SecurityIssueType,
} from '../static-code-analyzer'

// Generic issue interface that works with both StaticSecurityIssue and EnhancedSecurityIssue
export interface SecurityIssue {
  type?: string | SecurityIssueType
  severity?: string
  line?: number
  column?: number
  description?: string
  message?: string
  cweId?: string
}

export interface ContextualAnalysisResult<T = SecurityIssue> {
  realIssues: T[]
  falsePositives: FalsePositive<T>[]
  frameworkContext: FrameworkDetectionResult
  confidence: number // 0-100
  recommendations: string[]
}

export interface FalsePositive<T = SecurityIssue> {
  originalIssue: T
  reason: string
  frameworkFeature: string
}

export class ContextAwareAnalyzer {
  /**
   * Analyze security issues with framework context (generic version)
   */
  analyzeWithContext<T extends SecurityIssue>(
    code: string,
    preliminaryIssues: T[],
    filePath?: string
  ): ContextualAnalysisResult<T> {
    // Step 1: Detect framework
    const frameworkContext = frameworkDetector.detectFramework(code, filePath)

    // Step 2: Detect database library
    const dbLibrary = frameworkDetector.detectDatabaseLibrary(code)

    // Step 3: Detect auth library
    const authLibrary = frameworkDetector.detectAuthLibrary(code)

    // Step 4: Filter false positives
    const { realIssues, falsePositives } = this.filterFalsePositives(
      preliminaryIssues,
      code,
      frameworkContext,
      dbLibrary,
      authLibrary
    )

    // Step 5: Calculate confidence based on framework detection
    const confidence = this.calculateConfidence(
      frameworkContext,
      dbLibrary,
      authLibrary
    )

    // Step 6: Generate framework-specific recommendations
    const recommendations = this.generateRecommendations(
      realIssues,
      frameworkContext,
      code
    )

    return {
      realIssues,
      falsePositives,
      frameworkContext,
      confidence,
      recommendations,
    }
  }

  /**
   * Filter false positives based on framework context
   */
  private filterFalsePositives<T extends SecurityIssue>(
    issues: T[],
    code: string,
    framework: FrameworkDetectionResult,
    dbLibrary: ReturnType<typeof frameworkDetector.detectDatabaseLibrary>,
    authLibrary: ReturnType<typeof frameworkDetector.detectAuthLibrary>
  ): {
    realIssues: T[]
    falsePositives: FalsePositive<T>[]
  } {
    const realIssues: T[] = []
    const falsePositives: FalsePositive<T>[] = []

    for (const issue of issues) {
      const falsePositive = this.checkFalsePositive(
        issue,
        code,
        framework,
        dbLibrary,
        authLibrary
      )

      if (falsePositive) {
        falsePositives.push(falsePositive)
      } else {
        realIssues.push(issue)
      }
    }

    return { realIssues, falsePositives }
  }

  /**
   * Check if an issue is a false positive
   */
  private checkFalsePositive<T extends SecurityIssue>(
    issue: T,
    code: string,
    framework: FrameworkDetectionResult,
    dbLibrary: ReturnType<typeof frameworkDetector.detectDatabaseLibrary>,
    authLibrary: ReturnType<typeof frameworkDetector.detectAuthLibrary>
  ): FalsePositive<T> | null {
    // SQL Injection false positives
    if (issue.type === 'sql_injection') {
      // Supabase, Prisma, TypeORM, Drizzle, Sequelize are safe
      if (dbLibrary.safeFromSQLInjection) {
        return {
          originalIssue: issue,
          reason: dbLibrary.reason,
          frameworkFeature: `${dbLibrary.library} ORM`,
        }
      }
    }

    // XSS false positives
    if (issue.type === 'xss') {
      // React auto-escapes JSX (unless using dangerouslySetInnerHTML)
      if (framework.framework === 'react' || framework.framework === 'nextjs') {
        if (!code.includes('dangerouslySetInnerHTML')) {
          return {
            originalIssue: issue,
            reason:
              'React automatically escapes all JSX expressions, preventing XSS',
            frameworkFeature: 'React JSX Auto-Escaping',
          }
        }
      }

      // Angular auto-sanitizes
      if (framework.framework === 'angular') {
        return {
          originalIssue: issue,
          reason: 'Angular sanitizes data bindings by default',
          frameworkFeature: 'Angular DomSanitizer',
        }
      }
    }

    // CSRF false positives
    if (issue.type === 'csrf') {
      // Next.js Server Actions have built-in CSRF protection
      if (code.includes('"use server"') || code.includes("'use server'")) {
        return {
          originalIssue: issue,
          reason: 'Next.js Server Actions have built-in CSRF protection',
          frameworkFeature: 'Next.js Server Actions',
        }
      }

      // NextAuth has CSRF protection
      if (authLibrary.library === 'NextAuth.js') {
        return {
          originalIssue: issue,
          reason: 'NextAuth.js provides CSRF token management',
          frameworkFeature: 'NextAuth CSRF Protection',
        }
      }
    }

    // Insecure deserialization false positives
    if (issue.type === 'insecure_deserialization') {
      // Check if it's just storing JSON data (not deserializing untrusted code)
      if (
        code.includes('JSON.stringify') &&
        !code.includes('eval(') &&
        !code.includes('Function(')
      ) {
        return {
          originalIssue: issue,
          reason:
            'Using JSON.stringify/parse, which is safe. No code execution.',
          frameworkFeature: 'JSON Serialization',
        }
      }
    }

    // Path traversal false positives
    if (issue.type === 'path_traversal') {
      // Check if there are actually file operations
      const hasFileOps =
        code.includes('fs.readFile') ||
        code.includes('fs.writeFile') ||
        code.includes('readFileSync') ||
        code.includes('writeFileSync')

      if (!hasFileOps) {
        return {
          originalIssue: issue,
          reason: 'No file system operations detected in code',
          frameworkFeature: 'N/A',
        }
      }
    }

    // Weak randomness false positives
    if (issue.type === 'weak_randomness') {
      // Check if Math.random() is actually used
      if (!code.includes('Math.random()')) {
        return {
          originalIssue: issue,
          reason:
            'Math.random() not found in code - speculation based false positive',
          frameworkFeature: 'N/A',
        }
      }
    }

    // Missing authentication false positives
    if (issue.type === 'missing_authentication') {
      // Check if using Supabase RLS (Row Level Security)
      if (code.includes('supabase.from(') && code.includes('auth.uid()')) {
        return {
          originalIssue: issue,
          reason: 'Using Supabase Row Level Security for authentication',
          frameworkFeature: 'Supabase RLS',
        }
      }
    }

    return null
  }

  /**
   * Calculate confidence score
   */
  private calculateConfidence(
    framework: FrameworkDetectionResult,
    dbLibrary: ReturnType<typeof frameworkDetector.detectDatabaseLibrary>,
    authLibrary: ReturnType<typeof frameworkDetector.detectAuthLibrary>
  ): number {
    let confidence = framework.confidence

    // Boost confidence if we detected ORM/library
    if (dbLibrary.library !== 'Unknown') {
      confidence += 10
    }

    if (authLibrary.library !== 'Unknown') {
      confidence += 5
    }

    return Math.min(confidence, 100)
  }

  /**
   * Generate framework-specific recommendations
   */
  private generateRecommendations<T extends SecurityIssue>(
    realIssues: T[],
    framework: FrameworkDetectionResult,
    code: string
  ): string[] {
    const recommendations: string[] = []

    // Framework-specific recommendations
    if (framework.framework === 'nextjs') {
      if (code.includes('"use client"')) {
        recommendations.push(
          'Consider migrating to Server Actions for automatic CSRF protection'
        )
      }
      if (!code.includes('middleware')) {
        recommendations.push(
          'Implement middleware for authentication and rate limiting'
        )
      }
    }

    if (framework.framework === 'react') {
      if (
        !code.includes('import { z }') &&
        realIssues.some(i => i.type === 'input_validation')
      ) {
        recommendations.push(
          'Install and use Zod for runtime input validation: pnpm add zod'
        )
      }
    }

    // Issue-specific recommendations
    const issueTypes = new Set(realIssues.map(i => i.type))

    if (issueTypes.has('missing_authentication')) {
      if (code.includes('supabase')) {
        recommendations.push(
          'Add authentication check: await supabase.auth.getSession()'
        )
      }
    }

    if (issueTypes.has('missing_rate_limiting')) {
      if (framework.framework === 'nextjs') {
        recommendations.push(
          'Implement rate limiting with Vercel Edge Config or Upstash Redis'
        )
      }
    }

    if (issueTypes.has('input_validation')) {
      recommendations.push(
        'Create Zod schemas for all user inputs',
        'Validate data before database operations'
      )
    }

    return recommendations
  }
}

/**
 * Singleton instance
 */
export const contextAwareAnalyzer = new ContextAwareAnalyzer()
