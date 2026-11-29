/**
 * Hybrid Fix Generator
 *
 * Combines LLM-powered intelligent fixes with template-based fallbacks
 * for maximum reliability and quality.
 *
 * Strategy:
 * 1. Try LLM-powered fix generation first (best quality, context-aware)
 * 2. Fall back to template-based fixes if LLM fails (reliable, fast)
 * 3. Cache successful LLM fixes for similar vulnerabilities (bounded + TTL)
 */

import { AutomatedFix, CVEFixGenerator } from './cve-fix-generator'
import { LLMFixGenerator, LLMFixResult } from './llm-fix-generator'
import { CVESimilarityResult } from '../types'

export interface HybridFixOptions {
  language: string
  framework?: string
  preferLLM?: boolean // Default: true
  llmTimeout?: number // Default: 30000 (30 seconds)
  context?: {
    fileName?: string
    lineNumbers?: { start: number; end: number }
    surroundingCode?: string
    idiomBagSection?: string
    /** Full file source for building idiom bag when section not precomputed */
    fullCode?: string
  }
}

export interface HybridFixResult {
  fix: AutomatedFix | LLMFixResult
  method: 'llm' | 'template'
  generationTime: number
  fallbackReason?: string
}

const HYBRID_CACHE_MAX = 100
const HYBRID_CACHE_TTL_MS = 30 * 60 * 1000 // 30 minutes

interface CacheEntry {
  fix: LLMFixResult
  expiresAt: number
}

/**
 * Hybrid fix generator that intelligently chooses between LLM and template-based fixes
 */
export class HybridFixGenerator {
  private llmGenerator: LLMFixGenerator
  private templateGenerator: CVEFixGenerator
  private fixCache: Map<string, CacheEntry> = new Map()

  constructor() {
    this.llmGenerator = new LLMFixGenerator()
    this.templateGenerator = new CVEFixGenerator()
  }

  /**
   * Generate a fix using the best available method
   */
  async generateFix(
    vulnerableCode: string,
    cves: CVESimilarityResult[],
    options: HybridFixOptions
  ): Promise<HybridFixResult | null> {
    const startTime = Date.now()

    // Check cache first
    const cacheKey = this.getCacheKey(
      vulnerableCode,
      cves[0]?.id,
      options.language
    )
    const cachedFix = this.getCached(cacheKey)
    if (cachedFix) {
      console.log('[Hybrid Fix Generator] Using cached LLM fix')
      return {
        fix: cachedFix,
        method: 'llm',
        generationTime: Date.now() - startTime,
      }
    }

    // Try LLM-powered fix first (if preferred and CVEs available)
    if (options.preferLLM !== false && cves.length > 0) {
      try {
        const llmFix = await this.tryLLMFix(vulnerableCode, cves[0], options)

        if (llmFix) {
          this.setCached(cacheKey, llmFix)

          return {
            fix: llmFix,
            method: 'llm',
            generationTime: Date.now() - startTime,
          }
        }
      } catch (error) {
        console.warn(
          '[Hybrid Fix Generator] LLM fix failed, falling back to template:',
          error
        )
      }
    }

    // Fall back to template-based fix
    console.log('[Hybrid Fix Generator] Using template-based fix')
    const templateFix = this.templateGenerator.generateFix(
      vulnerableCode,
      cves,
      options.language,
      options.framework
    )

    if (!templateFix) {
      return null
    }

    return {
      fix: templateFix.primaryFix,
      method: 'template',
      generationTime: Date.now() - startTime,
      fallbackReason:
        options.preferLLM !== false
          ? 'LLM generation failed or not available'
          : 'Template preferred',
    }
  }

  /**
   * Try to generate a fix using LLM
   */
  private async tryLLMFix(
    vulnerableCode: string,
    cve: CVESimilarityResult,
    options: HybridFixOptions
  ): Promise<LLMFixResult | null> {
    const vulnerabilityType = this.inferVulnerabilityType(cve.description)

    let idiomBagSection = options.context?.idiomBagSection
    if (!idiomBagSection && options.context?.fullCode) {
      try {
        const { buildFixIdiomBag, formatIdiomBagForPrompt } = await import(
          '../../utils/fix-idiom-bag'
        )
        idiomBagSection = formatIdiomBagForPrompt(
          buildFixIdiomBag({
            code: options.context.fullCode,
            filePath: options.context.fileName,
            framework: options.framework,
          })
        )
      } catch {
        idiomBagSection = undefined
      }
    }

    const llmFix = await this.llmGenerator.generateFix({
      vulnerableCode,
      language: options.language,
      framework: options.framework,
      cve,
      vulnerabilityType,
      context: {
        ...options.context,
        idiomBagSection: idiomBagSection || undefined,
      },
    })

    return llmFix
  }

  /**
   * Infer vulnerability type from CVE description
   */
  private inferVulnerabilityType(description: string): string {
    const descLower = description.toLowerCase()

    if (descLower.includes('sql injection') || descLower.includes('sqli')) {
      return 'SQL Injection'
    }

    if (
      descLower.includes('xss') ||
      descLower.includes('cross-site scripting')
    ) {
      return 'Cross-Site Scripting (XSS)'
    }

    if (
      descLower.includes('path traversal') ||
      descLower.includes('directory traversal')
    ) {
      return 'Path Traversal'
    }

    if (descLower.includes('command injection')) {
      return 'Command Injection'
    }

    if (descLower.includes('code injection')) {
      return 'Code Injection'
    }

    if (
      descLower.includes('csrf') ||
      descLower.includes('cross-site request forgery')
    ) {
      return 'Cross-Site Request Forgery (CSRF)'
    }

    if (descLower.includes('deserialization')) {
      return 'Insecure Deserialization'
    }

    if (descLower.includes('prototype pollution')) {
      return 'Prototype Pollution'
    }

    if (
      descLower.includes('xxe') ||
      descLower.includes('xml external entity')
    ) {
      return 'XML External Entity (XXE)'
    }

    if (
      descLower.includes('ssrf') ||
      descLower.includes('server-side request forgery')
    ) {
      return 'Server-Side Request Forgery (SSRF)'
    }

    return 'Security Vulnerability'
  }

  private getCacheKey(
    code: string,
    cveId: string | undefined,
    language: string
  ): string {
    const codeSnippet = code.slice(0, 100).replace(/\s+/g, ' ')
    return `${language}:${cveId || 'none'}:${codeSnippet}`
  }

  private getCached(key: string): LLMFixResult | null {
    const entry = this.fixCache.get(key)
    if (!entry) return null
    if (Date.now() > entry.expiresAt) {
      this.fixCache.delete(key)
      return null
    }
    return entry.fix
  }

  private setCached(key: string, fix: LLMFixResult): void {
    if (this.fixCache.size >= HYBRID_CACHE_MAX) {
      const first = this.fixCache.keys().next().value
      if (first != null) this.fixCache.delete(first)
    }
    this.fixCache.set(key, {
      fix,
      expiresAt: Date.now() + HYBRID_CACHE_TTL_MS,
    })
  }

  /**
   * Clear fix cache (useful for testing)
   */
  clearCache(): void {
    this.fixCache.clear()
  }

  /**
   * Get cache statistics
   */
  getCacheStats(): { size: number; keys: string[] } {
    return {
      size: this.fixCache.size,
      keys: Array.from(this.fixCache.keys()),
    }
  }
}
