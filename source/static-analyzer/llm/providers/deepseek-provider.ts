/**
 * DeepSeek LLM Provider
 *
 * Implements DeepSeek API client for LLM post-processing.
 * DeepSeek is optimized for code analysis and security assessments.
 *
 * Implements Requirements:
 * - 16.1: Multiple LLM provider support (OpenAI, Ollama, DeepSeek)
 * - 16.2: Model selection and configuration
 * - 16.4: Retry logic and error handling
 */

import { LLMRequestOptions, resolveLlmSystemPrompt } from '../types'
import { BaseLLMProvider, RetryConfig } from './base-provider'

/**
 * DeepSeek Provider Configuration
 */
export interface DeepSeekProviderConfig {
  /** API endpoint (default: https://api.deepseek.com/v1) */
  endpoint: string

  /** API key for authentication */
  apiKey: string

  /** Default model to use (default: deepseek-chat) */
  model: string

  /** Retry configuration */
  retryConfig?: Partial<RetryConfig>
}

/**
 * DeepSeek API Response (OpenAI-compatible format)
 */
interface DeepSeekResponse {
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
 * DeepSeek LLM Provider
 *
 * Optimized for code analysis with better performance on:
 * - Code understanding and analysis
 * - Security vulnerability detection
 * - Programming language specifics
 */
export class DeepSeekProvider extends BaseLLMProvider {
  name = 'deepseek'
  private config: DeepSeekProviderConfig

  constructor(config: DeepSeekProviderConfig) {
    super(config.retryConfig)
    this.config = {
      endpoint: config.endpoint || 'https://api.deepseek.com/v1',
      apiKey: config.apiKey,
      model: config.model || 'deepseek-chat',
      retryConfig: config.retryConfig,
    }

    // Ensure endpoint ends without trailing slash
    this.config.endpoint = this.config.endpoint.replace(/\/$/, '')
  }

  /**
   * Makes a request to DeepSeek API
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
        },
        body: JSON.stringify({
          model: this.config.model,
          messages: [
            {
              role: 'system',
              content: resolveLlmSystemPrompt(
                options,
                'You are an expert security analyst specializing in code vulnerability assessment. ' +
                  'Analyze code carefully and provide accurate, actionable security guidance.'
              ),
            },
            { role: 'user', content: prompt },
          ],
          temperature: options?.temperature ?? 0.1,
          max_tokens: options?.maxTokens ?? 1000,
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
        throw new Error(`DeepSeek API error (${response.status}): ${errorText}`)
      }

      const data: DeepSeekResponse = await response.json()

      if (!data.choices || data.choices.length === 0) {
        throw new Error('No response from DeepSeek API')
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
   * Checks if DeepSeek API is available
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
      console.warn('DeepSeek provider not available:', error)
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
