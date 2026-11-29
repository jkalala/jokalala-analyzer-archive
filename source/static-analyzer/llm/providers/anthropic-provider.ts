/**
 * Anthropic (Claude) LLM Provider
 *
 * Stage-2 Messages API client for LLM post-processing / FP re-ranking.
 * Uses fetch (no SDK) to match OpenAI/DeepSeek providers in this package.
 *
 * Env (via stage2-config): ANTHROPIC_API_KEY | CLAUDE_API_KEY,
 * CLAUDE_MODEL | ANTHROPIC_MODEL, ANTHROPIC_API_URL
 */

import { LLMRequestOptions, resolveLlmSystemPrompt } from '../types'
import { BaseLLMProvider, RetryConfig } from './base-provider'

export interface AnthropicProviderConfig {
  /** API base URL (default: https://api.anthropic.com) */
  endpoint: string

  /** Anthropic API key */
  apiKey: string

  /** Model id (e.g. claude-sonnet-4-5-20250929) */
  model: string

  /** Anthropic API version header */
  apiVersion?: string

  retryConfig?: Partial<RetryConfig>
}

interface AnthropicContentBlock {
  type: string
  text?: string
}

interface AnthropicMessagesResponse {
  id: string
  type: string
  role: string
  content: AnthropicContentBlock[]
  model: string
  stop_reason?: string | null
  usage?: {
    input_tokens: number
    output_tokens: number
  }
  error?: {
    type: string
    message: string
  }
}

/**
 * Anthropic Claude provider for Stage-2 security analysis.
 */
export class AnthropicProvider extends BaseLLMProvider {
  name = 'anthropic'
  private config: AnthropicProviderConfig

  constructor(config: AnthropicProviderConfig) {
    super(config.retryConfig)
    const endpoint = (config.endpoint || 'https://api.anthropic.com').replace(
      /\/$/,
      ''
    )
    // Accept either https://api.anthropic.com or .../v1
    this.config = {
      endpoint: endpoint.replace(/\/v1$/, ''),
      apiKey: config.apiKey,
      model: config.model || 'claude-sonnet-4-5-20250929',
      apiVersion: config.apiVersion || '2023-06-01',
      retryConfig: config.retryConfig,
    }
  }

  protected async makeRequest(
    prompt: string,
    options?: LLMRequestOptions
  ): Promise<string> {
    const timeout = this.getTimeout(options)
    const { controller, timeoutId } = this.createAbortController(timeout)

    const system = resolveLlmSystemPrompt(
      options,
      'You are an expert security analyst specializing in code vulnerability assessment. ' +
        'Analyze code carefully and provide accurate, actionable security guidance.'
    )

    const userContent = options?.jsonObject
      ? `${prompt}\n\nRespond with a single valid JSON object only (no markdown fences).`
      : prompt

    try {
      const response = await fetch(`${this.config.endpoint}/v1/messages`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': this.config.apiKey,
          'anthropic-version': this.config.apiVersion || '2023-06-01',
        },
        body: JSON.stringify({
          model: this.config.model,
          max_tokens: options?.maxTokens ?? 1000,
          temperature: options?.temperature ?? 0.1,
          system,
          messages: [{ role: 'user', content: userContent }],
          ...(options?.stop ? { stop_sequences: options.stop } : {}),
        }),
        signal: controller.signal,
      })

      clearTimeout(timeoutId)

      if (!response.ok) {
        const errorText = await response.text()
        const err = new Error(
          `Anthropic API error (${response.status}): ${errorText}`
        )
        // Attach status for classifyLlmError extractHttpStatus
        ;(err as Error & { status?: number }).status = response.status
        throw err
      }

      const data: AnthropicMessagesResponse = await response.json()

      if (data.error?.message) {
        throw new Error(`Anthropic API error: ${data.error.message}`)
      }

      const text = (data.content || [])
        .filter(block => block.type === 'text' && block.text)
        .map(block => block.text as string)
        .join('\n')
        .trim()

      if (!text) {
        throw new Error('No text response from Anthropic API')
      }

      return text
    } catch (error) {
      clearTimeout(timeoutId)

      if (error instanceof Error && error.name === 'AbortError') {
        throw new Error(`Request timeout after ${timeout}ms`)
      }

      throw error
    }
  }

  async isAvailable(): Promise<boolean> {
    if (!this.config.apiKey) {
      return false
    }

    try {
      // Lightweight auth probe — Messages with max_tokens=1 is billed;
      // use models-less HEAD-style by sending a minimal messages call only when needed.
      // Anthropic has no public /models list equivalent to OpenAI; probe with a tiny request.
      const response = await fetch(`${this.config.endpoint}/v1/messages`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': this.config.apiKey,
          'anthropic-version': this.config.apiVersion || '2023-06-01',
        },
        body: JSON.stringify({
          model: this.config.model,
          max_tokens: 1,
          messages: [{ role: 'user', content: 'ping' }],
        }),
        signal: AbortSignal.timeout(5000),
      })

      // 200 = ok; 401/403 = bad key; 429/402 = auth/quota (key accepted but limited)
      if (response.status === 401 || response.status === 403) {
        return false
      }
      return response.ok || response.status === 429 || response.status === 402
    } catch (error) {
      console.warn('Anthropic provider not available:', error)
      return false
    }
  }

  getModel(): string {
    return this.config.model
  }

  setModel(model: string): void {
    this.config.model = model
  }

  getEndpoint(): string {
    return this.config.endpoint
  }

  protected isNonRetryableError(error: unknown): boolean {
    if (super.isNonRetryableError(error)) {
      return true
    }
    const message = error instanceof Error ? error.message : String(error ?? '')
    // Insufficient credits / payment required
    if (message.includes('402') || message.includes('insufficient')) {
      return true
    }
    return false
  }
}
