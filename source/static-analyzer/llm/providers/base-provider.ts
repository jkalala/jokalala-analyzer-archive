/**
 * Base LLM Provider Interface
 *
 * Defines the common interface for all LLM providers (OpenAI, Ollama, custom).
 * Ensures consistent behavior across different LLM backends.
 *
 * Implements Requirements:
 * - 16.1: Multiple LLM provider support
 * - 16.4: Retry logic with exponential backoff
 */

import { ILLMProvider, LLMRequestOptions } from '../types'

/**
 * Retry Configuration
 */
export interface RetryConfig {
  maxRetries: number
  initialDelayMs: number
  maxDelayMs: number
  backoffMultiplier: number
}

/**
 * Base LLM Provider
 *
 * Abstract base class with common functionality for all LLM providers
 */
export abstract class BaseLLMProvider implements ILLMProvider {
  abstract name: string
  protected retryConfig: RetryConfig

  constructor(retryConfig?: Partial<RetryConfig>) {
    this.retryConfig = {
      maxRetries: 3,
      initialDelayMs: 1000,
      maxDelayMs: 5000,
      backoffMultiplier: 2,
      ...retryConfig,
    }
  }

  /**
   * Send a request to the LLM with retry logic
   *
   * Implements Requirement 16.4: Retry logic with exponential backoff
   */
  async complete(prompt: string, options?: LLMRequestOptions): Promise<string> {
    let lastError: Error | undefined

    for (let attempt = 0; attempt <= this.retryConfig.maxRetries; attempt++) {
      try {
        return await this.makeRequest(prompt, options)
      } catch (error) {
        lastError = error as Error

        // Don't retry on certain errors
        if (this.isNonRetryableError(error)) {
          throw error
        }

        // Calculate delay with exponential backoff
        if (attempt < this.retryConfig.maxRetries) {
          const delay = Math.min(
            this.retryConfig.initialDelayMs *
              Math.pow(this.retryConfig.backoffMultiplier, attempt),
            this.retryConfig.maxDelayMs
          )

          console.warn(
            `LLM request failed (attempt ${attempt + 1}/${this.retryConfig.maxRetries + 1}), retrying in ${delay}ms...`,
            error
          )

          await this.sleep(delay)
        }
      }
    }

    throw new Error(
      `LLM request failed after ${this.retryConfig.maxRetries + 1} attempts: ${lastError?.message}`
    )
  }

  /**
   * Abstract method to be implemented by each provider
   */
  protected abstract makeRequest(
    prompt: string,
    options?: LLMRequestOptions
  ): Promise<string>

  /**
   * Check if provider is available
   */
  abstract isAvailable(): Promise<boolean>

  /**
   * Determines if an error should not be retried
   */
  protected isNonRetryableError(error: any): boolean {
    // Don't retry on authentication / quota / billing errors
    if (
      error.message?.includes('401') ||
      error.message?.includes('402') ||
      error.message?.includes('403') ||
      error.message?.includes('429')
    ) {
      return true
    }

    // Don't retry on invalid request errors
    if (error.message?.includes('400') || error.message?.includes('422')) {
      return true
    }

    return false
  }

  /**
   * Sleep helper for retry delays
   */
  protected sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms))
  }

  /**
   * Parse timeout option or use default
   */
  protected getTimeout(options?: LLMRequestOptions): number {
    return options?.timeout || 30000
  }

  /**
   * Create AbortController with timeout
   */
  protected createAbortController(timeoutMs: number): {
    controller: AbortController
    timeoutId: NodeJS.Timeout
  } {
    const controller = new AbortController()
    const timeoutId = setTimeout(() => controller.abort(), timeoutMs)
    return { controller, timeoutId }
  }
}
