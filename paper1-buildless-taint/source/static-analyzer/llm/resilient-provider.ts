/**
 * Stage-2 LLM resilience.
 *
 * Stage-2 used to fire one HTTP request per finding, all at once, each wrapped
 * in the provider's own multi-attempt backoff. A burst of 5-7 parallel calls
 * trips transient 429 / 5xx responses, and most findings then fell back to
 * `SERVER_ERROR`. This module provides the pieces that stop that:
 *
 * - `mapWithConcurrency`: a small bounded-parallelism helper (p-limit style).
 * - `ResilientLLMProvider`: ONE jittered retry on a transient failure
 *   (HTTP 429 / 5xx / network / timeout), and only after that retry has failed
 *   an optional second provider (e.g. OpenAI) is tried. A transient blip on the
 *   primary never reaches the fallback key, so it is not spent needlessly.
 */

import type { ILLMProvider, LLMRequestOptions } from './types'

/** HTTP status from an error object or its message, if any. */
export function extractLlmErrorStatus(error: unknown): number | null {
  if (error && typeof error === 'object') {
    const e = error as {
      status?: unknown
      statusCode?: unknown
      response?: { status?: unknown }
    }
    for (const candidate of [e.status, e.statusCode, e.response?.status]) {
      if (
        typeof candidate === 'number' &&
        candidate >= 100 &&
        candidate < 600
      ) {
        return candidate
      }
    }
  }
  const message = error instanceof Error ? error.message : String(error ?? '')
  const m = message.match(/\b([45]\d{2})\b/)
  return m ? Number(m[1]) : null
}

const NETWORK_OR_TIMEOUT_RE =
  /timeout|timed out|aborted|econnreset|econnrefused|etimedout|enotfound|eai_again|socket hang up|fetch failed|network/i

/**
 * Worth one retry: rate limit, server error, or a dropped / timed-out
 * connection. Auth, billing, and malformed-request errors are not.
 */
export function isTransientLlmError(error: unknown): boolean {
  const status = extractLlmErrorStatus(error)
  if (status !== null) return status === 429 || status >= 500
  const message = error instanceof Error ? error.message : String(error ?? '')
  return NETWORK_OR_TIMEOUT_RE.test(message)
}

/**
 * The primary provider cannot serve this request right now (bad key, no
 * credit, forbidden, retired model). Retrying it is pointless; a different
 * provider may work.
 */
export function isProviderUnavailableError(error: unknown): boolean {
  const status = extractLlmErrorStatus(error)
  return (
    status === 401 || status === 402 || status === 403 || status === 404
  )
}

/** 400ms plus 0-300ms of jitter, so parallel callers do not retry in lockstep. */
export function jitteredRetryDelayMs(random: () => number = Math.random) {
  return 400 + Math.floor(random() * 300)
}

/**
 * Run `fn` over `items` with at most `limit` in flight at once, preserving
 * result order. Never rejects for an individual item: `fn` decides what a
 * failure means (callers here convert failures into Stage-1 fallbacks).
 */
export async function mapWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>
): Promise<R[]> {
  const results = new Array<R>(items.length)
  let next = 0
  const workerCount = Math.max(1, Math.min(limit, items.length))
  const worker = async () => {
    while (true) {
      const index = next++
      if (index >= items.length) return
      results[index] = await fn(items[index]!, index)
    }
  }
  await Promise.all(Array.from({ length: workerCount }, worker))
  return results
}

export interface ResilientProviderOptions {
  /** Injectable for tests. */
  sleep?: (ms: number) => Promise<void>
  random?: () => number
  /** Called when the fallback provider is used (logging / metrics). */
  onFallback?: (reason: unknown) => void
}

/**
 * Primary provider with a single jittered retry, then an optional fallback.
 *
 * Sequence on a transient failure of the primary:
 *   1. wait 400ms + jitter, retry the primary once
 *   2. if that also fails, call the fallback provider once
 *   3. if there is no fallback (or it fails too), throw the last error
 *
 * Auth / billing / missing-model errors skip step 1 and go straight to the fallback.
 * Bad-request errors (400 / 422) are thrown immediately: no provider helps.
 */
export class ResilientLLMProvider implements ILLMProvider {
  readonly name: string
  private readonly sleep: (ms: number) => Promise<void>
  private readonly random: () => number

  constructor(
    private readonly primary: ILLMProvider,
    private readonly fallback?: ILLMProvider,
    private readonly options: ResilientProviderOptions = {}
  ) {
    this.name = primary.name
    this.sleep =
      options.sleep ?? ((ms: number) => new Promise(r => setTimeout(r, ms)))
    this.random = options.random ?? Math.random
  }

  async complete(prompt: string, options?: LLMRequestOptions): Promise<string> {
    try {
      return await this.primary.complete(prompt, options)
    } catch (firstError) {
      if (isProviderUnavailableError(firstError)) {
        return this.useFallbackOrThrow(prompt, options, firstError)
      }
      if (!isTransientLlmError(firstError)) throw firstError

      await this.sleep(jitteredRetryDelayMs(this.random))
      try {
        return await this.primary.complete(prompt, options)
      } catch (secondError) {
        if (
          !isTransientLlmError(secondError) &&
          !isProviderUnavailableError(secondError)
        ) {
          throw secondError
        }
        return this.useFallbackOrThrow(prompt, options, secondError)
      }
    }
  }

  async isAvailable(): Promise<boolean> {
    if (await this.primary.isAvailable()) return true
    return this.fallback ? this.fallback.isAvailable() : false
  }

  private async useFallbackOrThrow(
    prompt: string,
    options: LLMRequestOptions | undefined,
    cause: unknown
  ): Promise<string> {
    if (!this.fallback) throw cause
    this.options.onFallback?.(cause)
    try {
      return await this.fallback.complete(prompt, options)
    } catch {
      // Report the primary's failure: it is the configured provider, and the
      // fallback error would hide why Stage-2 had to leave it.
      throw cause
    }
  }
}
