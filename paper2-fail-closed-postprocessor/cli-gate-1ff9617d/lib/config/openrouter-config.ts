/**
 * OpenRouter environment configuration
 *
 * Server-only. Never import this from client components — the API key
 * must stay on the server.
 */

export const OPENROUTER_DEFAULT_BASE_URL = 'https://openrouter.ai/api/v1'
/**
 * Zero-credit default. A specific fast free model, not the `openrouter/free`
 * random router — that router can land on any free model on OpenRouter,
 * including large/slow ones, making latency unpredictable (seen up to ~14s).
 */
export const OPENROUTER_DEFAULT_MODEL = 'openai/gpt-oss-20b:free'
/** Last-resort fallback on 402 — the resilient random router, not a single
 * pinned slug, so a retired/renamed OPENROUTER_DEFAULT_MODEL still recovers. */
export const OPENROUTER_FREE_FALLBACK_MODEL = 'openrouter/free'
/**
 * Default model for code analysis (both LLM paths): JSON-capable and fast.
 * Kept apart from OPENROUTER_MODEL, which selects the chat model.
 */
export const OPENROUTER_ANALYSIS_DEFAULT_MODEL = 'deepseek/deepseek-chat'
export const OPENROUTER_CHAT_COMPLETIONS_PATH = '/chat/completions'

export interface OpenRouterEnvConfig {
  apiKey: string | undefined
  apiUrl: string
  model: string
  extraModels: string[]
  timeout: number
  siteUrl: string
  appName: string
}

function stripTrailingSlash(url: string): string {
  return url.replace(/\/+$/, '')
}

/**
 * Normalize a configured OpenRouter base URL.
 * Accepts host root, `/api/v1`, or a full `/chat/completions` URL.
 */
export function normalizeOpenRouterBaseUrl(raw?: string): string {
  const fallback = OPENROUTER_DEFAULT_BASE_URL
  if (!raw) return fallback

  let url = raw.trim().replace(/\/+$/, '')
  if (!url) return fallback

  url = url.replace(/\/chat\/completions$/i, '')
  if (/openrouter\.ai$/i.test(url)) {
    url = `${url}/api/v1`
  }
  return stripTrailingSlash(url)
}

export function parseOpenRouterExtraModels(raw?: string): string[] {
  if (!raw) return []
  return raw
    .split(',')
    .map(id => id.trim())
    .filter(Boolean)
}

export function getOpenRouterConfig(): OpenRouterEnvConfig {
  return {
    apiKey: process.env.OPENROUTER_API_KEY?.trim() || undefined,
    apiUrl: normalizeOpenRouterBaseUrl(process.env.OPENROUTER_API_URL),
    model: process.env.OPENROUTER_MODEL?.trim() || OPENROUTER_DEFAULT_MODEL,
    extraModels: parseOpenRouterExtraModels(
      process.env.OPENROUTER_EXTRA_MODELS
    ),
    timeout: parseInt(process.env.OPENROUTER_TIMEOUT || '120000', 10),
    siteUrl:
      process.env.OPENROUTER_HTTP_REFERER ||
      process.env.NEXT_PUBLIC_SITE_URL ||
      'https://jokalala.com',
    appName: process.env.OPENROUTER_APP_NAME || 'Jokalala AI Dev Chat',
  }
}

export function isOpenRouterConfigured(): boolean {
  return Boolean(getOpenRouterConfig().apiKey)
}
