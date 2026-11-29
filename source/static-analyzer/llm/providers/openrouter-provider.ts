/**
 * OpenRouter LLM Provider (Stage-2)
 *
 * OpenAI-compatible chat/completions client routed through OpenRouter, so
 * Stage-2 FP reduction can reach many backing models (DeepSeek, Claude, GPT,
 * free-tier community models, ...) through a single API key instead of
 * depending on one vendor's quota.
 *
 * Implements Requirements:
 * - 16.1: Multiple LLM provider support
 * - 16.2: Model selection and configuration
 * - 16.4: Retry logic and error handling
 */

import { LLMRequestOptions, resolveLlmSystemPrompt } from '../types'
import { BaseLLMProvider, RetryConfig } from './base-provider'
import {
  OPENROUTER_FREE_FALLBACK_MODEL,
  normalizeOpenRouterBaseUrl,
} from '@/lib/config/openrouter-config'

/**
 * OpenRouter Provider Configuration
 */
export interface OpenRouterProviderConfig {
  /** API endpoint (default: https://openrouter.ai/api/v1) */
  endpoint: string

  /** API key for authentication */
  apiKey: string

  /** Default model to use (OpenRouter slug, e.g. 'deepseek/deepseek-chat') */
  model: string

  /** Sent as HTTP-Referer — OpenRouter uses this for app attribution/rankings */
  siteUrl?: string

  /** Sent as X-Title — shown alongside the app on OpenRouter's dashboard */
  appName?: string

  /** Retry configuration */
  retryConfig?: Partial<RetryConfig>
}

/**
 * OpenRouter API Response (OpenAI-compatible format)
 */
interface OpenRouterResponse {
  id: string
  object: string
  created: number
  model: string
  choices: Array<{
    index: number
    message: {
      role: string
      content: string
    }
    finish_reason: string
  }>
  usage?: {
    prompt_tokens: number
    completion_tokens: number
    total_tokens: number
  }
}

/**
 * OpenRouter LLM Provider
 *
 * OpenAI-compatible endpoint; on 402 (insufficient credit for a paid model)
 * retries once against OpenRouter's free-model router so Stage-2 degrades
 * to a free model instead of falling all the way back to rule-only FP
 * filtering.
 */
export class OpenRouterProvider extends BaseLLMProvider {
  name = 'openrouter'
  private config: OpenRouterProviderConfig

  constructor(config: OpenRouterProviderConfig) {
    super(config.retryConfig)
    this.config = {
      ...config,
      endpoint: normalizeOpenRouterBaseUrl(config.endpoint),
    }
  }

  /**
   * Makes a request to OpenRouter's chat/completions endpoint
   */
  protected async makeRequest(
    prompt: string,
    options?: LLMRequestOptions,
    modelOverride?: string
  ): Promise<string> {
    const timeout = this.getTimeout(options)
    const { controller, timeoutId } = this.createAbortController(timeout)
    const model = modelOverride || this.config.model

    try {
      const response = await fetch(
        `${this.config.endpoint}/chat/completions`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${this.config.apiKey}`,
            'HTTP-Referer': this.config.siteUrl || 'https://jokalala.com',
            'X-Title': this.config.appName || 'Jokalala Security Analyzer',
          },
          body: JSON.stringify({
            model,
            messages: [
              {
                role: 'system',
                content: resolveLlmSystemPrompt(
                  options,
                  'You are an expert security analyst specializing in vulnerability assessment.'
                ),
              },
              { role: 'user', content: prompt },
            ],
            temperature: options?.temperature ?? 0.1,
            max_tokens: options?.maxTokens ?? 500,
            ...(options?.stop ? { stop: options.stop } : {}),
            ...(options?.jsonObject
              ? { response_format: { type: 'json_object' } }
              : {}),
          }),
          signal: controller.signal,
        }
      )

      clearTimeout(timeoutId)

      if (!response.ok) {
        const errorText = await response.text()

        // Insufficient credit on the pinned (often paid) model — degrade to
        // OpenRouter's free-model router once instead of failing Stage-2.
        if (response.status === 402 && model !== OPENROUTER_FREE_FALLBACK_MODEL) {
          return this.makeRequest(prompt, options, OPENROUTER_FREE_FALLBACK_MODEL)
        }

        if (response.status === 400 && options?.jsonObject) {
          return this.makeRequest(prompt, { ...options, jsonObject: false }, model)
        }

        throw new Error(`OpenRouter API error (${response.status}): ${errorText}`)
      }

      const data: OpenRouterResponse = await response.json()

      if (!data.choices || data.choices.length === 0) {
        throw new Error('No response from OpenRouter API')
      }

      return data.choices[0].message.content
    } catch (error) {
      clearTimeout(timeoutId)

      if (error instanceof Error && error.name === 'AbortError') {
        throw new Error(`Request timeout after ${timeout}ms`)
      }

      throw error
    }
  }

  /**
   * Checks if OpenRouter API is reachable with the configured key
   */
  async isAvailable(): Promise<boolean> {
    if (!this.config.apiKey) {
      return false
    }

    try {
      const response = await fetch(`${this.config.endpoint}/models`, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${this.config.apiKey}`,
        },
        signal: AbortSignal.timeout(5000),
      })

      return response.ok
    } catch (error) {
      console.warn('OpenRouter provider not available:', error)
      return false
    }
  }

  /**
   * Gets the current model name
   */
  getModel(): string {
    return this.config.model
  }

  /**
   * Updates the model to use
   */
  setModel(model: string): void {
    this.config.model = model
  }

  /**
   * Gets the API endpoint
   */
  getEndpoint(): string {
    return this.config.endpoint
  }
}
