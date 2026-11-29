/**
 * Ollama LLM Provider
 *
 * Implements Ollama API client for local LLM inference.
 * Supports running models like DeepSeek-Coder, CodeLlama, Qwen locally.
 *
 * Implements Requirements:
 * - 16.1: Multiple LLM provider support
 * - 16.2: Local model support
 * - 15.1: Fast local pre-filter mode
 */

import { LLMRequestOptions, resolveLlmSystemPrompt } from '../types'
import { BaseLLMProvider, RetryConfig } from './base-provider'

/**
 * Ollama Provider Configuration
 */
export interface OllamaProviderConfig {
  /** Ollama endpoint (default: http://localhost:11434) */
  endpoint: string

  /** Model name (e.g., 'deepseek-coder:6.7b', 'codellama:70b') */
  model: string

  /** Retry configuration */
  retryConfig?: Partial<RetryConfig>
}

/**
 * Ollama API Response
 */
interface OllamaResponse {
  model: string
  created_at: string
  response: string
  done: boolean
  context?: number[]
  total_duration?: number
  load_duration?: number
  prompt_eval_count?: number
  prompt_eval_duration?: number
  eval_count?: number
  eval_duration?: number
}

/**
 * Ollama LLM Provider
 *
 * Provides local LLM inference using Ollama
 */
export class OllamaProvider extends BaseLLMProvider {
  name = 'ollama'
  private config: OllamaProviderConfig

  constructor(config: OllamaProviderConfig) {
    super(config.retryConfig)
    this.config = config

    // Ensure endpoint ends without trailing slash
    this.config.endpoint = this.config.endpoint.replace(/\/$/, '')
  }

  /**
   * Makes a request to Ollama API
   */
  protected async makeRequest(
    prompt: string,
    options?: LLMRequestOptions
  ): Promise<string> {
    const timeout = this.getTimeout(options)
    const { controller, timeoutId } = this.createAbortController(timeout)

    try {
      // Construct full prompt with system message
      const systemPrompt = resolveLlmSystemPrompt(options, '')
      const fullPrompt = systemPrompt ? `${systemPrompt}\n\n${prompt}` : prompt

      const response = await fetch(`${this.config.endpoint}/api/generate`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          model: this.config.model,
          prompt: fullPrompt,
          stream: false,
          ...(options?.jsonObject ? { format: 'json' } : {}),
          options: {
            temperature: options?.temperature ?? 0.1,
            num_predict: options?.maxTokens ?? 500,
            ...(options?.stop ? { stop: options.stop } : {}),
          },
        }),
        signal: controller.signal,
      })

      clearTimeout(timeoutId)

      if (!response.ok) {
        const errorText = await response.text()
        if (response.status === 400 && options?.jsonObject) {
          return this.makeRequest(prompt, { ...options, jsonObject: false })
        }
        throw new Error(`Ollama API error (${response.status}): ${errorText}`)
      }

      const data: OllamaResponse = await response.json()

      if (!data.response) {
        throw new Error('No response from Ollama API')
      }

      return data.response
    } catch (error) {
      clearTimeout(timeoutId)

      if (error instanceof Error && error.name === 'AbortError') {
        throw new Error(`Request timeout after ${timeout}ms`)
      }

      throw error
    }
  }

  /**
   * Checks if Ollama is available and model is loaded
   */
  async isAvailable(): Promise<boolean> {
    try {
      // Check if Ollama is running
      const response = await fetch(`${this.config.endpoint}/api/tags`, {
        method: 'GET',
        signal: AbortSignal.timeout(5000),
      })

      if (!response.ok) {
        return false
      }

      // Check if the specific model is available
      const data = await response.json()
      const modelExists = data.models?.some(
        (m: any) => m.name === this.config.model
      )

      return modelExists
    } catch (error) {
      console.warn('Ollama provider not available:', error)
      return false
    }
  }

  /**
   * Pulls a model if not already available
   */
  async pullModel(): Promise<void> {
    try {
      const response = await fetch(`${this.config.endpoint}/api/pull`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          name: this.config.model,
        }),
      })

      if (!response.ok) {
        throw new Error(`Failed to pull model: ${response.statusText}`)
      }

      // Read streaming response (Ollama streams pull progress)
      const reader = response.body?.getReader()
      if (reader) {
        while (true) {
          const { done } = await reader.read()
          if (done) break
        }
      }

      console.log(`Successfully pulled model: ${this.config.model}`)
    } catch (error) {
      throw new Error(`Failed to pull Ollama model: ${error}`)
    }
  }

  /**
   * Lists available models
   */
  async listModels(): Promise<string[]> {
    try {
      const response = await fetch(`${this.config.endpoint}/api/tags`, {
        method: 'GET',
      })

      if (!response.ok) {
        throw new Error(`Failed to list models: ${response.statusText}`)
      }

      const data = await response.json()
      return data.models?.map((m: any) => m.name) || []
    } catch (error) {
      throw new Error(`Failed to list Ollama models: ${error}`)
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
