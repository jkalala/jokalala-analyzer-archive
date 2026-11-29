/**
 * OpenAI LLM Provider
 *
 * Implements OpenAI-compatible API client for LLM post-processing.
 * Compatible with OpenAI, DeepSeek, and other OpenAI-compatible endpoints.
 *
 * Implements Requirements:
 * - 16.1: Multiple LLM provider support
 * - 16.2: Model selection and configuration
 * - 16.4: Retry logic and error handling
 */

import { LLMRequestOptions, resolveLlmSystemPrompt } from '../types'
import { BaseLLMProvider, RetryConfig } from './base-provider'

/**
 * OpenAI Provider Configuration
 */
export interface OpenAIProviderConfig {
  /** API endpoint (default: https://api.openai.com/v1) */
  endpoint: string

  /** API key for authentication */
  apiKey: string

  /** Default model to use */
  model: string

  /** Organization ID (optional) */
  organizationId?: string

  /** Retry configuration */
  retryConfig?: Partial<RetryConfig>
}

/**
 * OpenAI API Response
 */
interface OpenAIResponse {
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
 * OpenAI LLM Provider
 *
 * Supports OpenAI and OpenAI-compatible APIs (DeepSeek, Together, etc.)
 */
export class OpenAIProvider extends BaseLLMProvider {
  name = 'openai'
  private config: OpenAIProviderConfig

  constructor(config: OpenAIProviderConfig) {
    super(config.retryConfig)
    this.config = config

    // Ensure endpoint ends without trailing slash
    this.config.endpoint = this.config.endpoint.replace(/\/$/, '')
  }

  /**
   * Makes a request to OpenAI-compatible API
   */
  protected async makeRequest(
    prompt: string,
    options?: LLMRequestOptions
  ): Promise<string> {
    const timeout = this.getTimeout(options)
    const { controller, timeoutId } = this.createAbortController(timeout)

    try {
      const response = await fetch(`${this.config.endpoint}/chat/completions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${this.config.apiKey}`,
          ...(this.config.organizationId
            ? { 'OpenAI-Organization': this.config.organizationId }
            : {}),
        },
        body: JSON.stringify({
          model: this.config.model,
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
      })

      clearTimeout(timeoutId)

      if (!response.ok) {
        const errorText = await response.text()
        if (response.status === 400 && options?.jsonObject) {
          return this.makeRequest(prompt, { ...options, jsonObject: false })
        }
        throw new Error(`OpenAI API error (${response.status}): ${errorText}`)
      }

      const data: OpenAIResponse = await response.json()

      if (!data.choices || data.choices.length === 0) {
        throw new Error('No response from OpenAI API')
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
   * Checks if OpenAI API is available
   */
  async isAvailable(): Promise<boolean> {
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
      console.warn('OpenAI provider not available:', error)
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
}
