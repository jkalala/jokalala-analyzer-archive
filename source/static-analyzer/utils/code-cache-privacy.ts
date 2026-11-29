/**
 * Code Cache Privacy Helpers
 *
 * The analysis response embeds verbatim excerpts of the user's submitted
 * code wherever a finding is reported (EnhancedSecurityIssue.codeSnippet,
 * and the V2 report's affectedCode.snippet / fix.vulnerableCode). That
 * response is cached in Redis for 7-30 days keyed by a hash of the code -
 * so those excerpts were persisting long after the request completed,
 * contradicting the "code is never stored" privacy claim.
 *
 * redactCodeForCache() strips those excerpts before a result is written to
 * cache. rehydrateCachedCodeSnippets() restores them on a cache hit by
 * re-extracting from the *current* request's code, which is guaranteed to
 * be byte-identical to what produced the cache entry (the cache key is a
 * hash of the code itself).
 *
 * LLM-authored fix suggestions (fix.secureCode, fix.alternatives[].code)
 * are intentionally left untouched: they aren't excerpts of the user's
 * code, and unlike the excerpts above they can't be regenerated without
 * re-invoking the LLM, so stripping them would degrade cache hits for no
 * privacy benefit.
 */

import { codeSnippetFormatter } from './code-snippet-formatter'
import type { EnhancedSecurityIssue } from '../types'

export const REDACTED_SNIPPET_PLACEHOLDER =
  '[redacted-for-privacy: re-derived from request on cache hit]'

const CODE_EXCERPT_KEYS = new Set(['codeSnippet', 'snippet', 'vulnerableCode'])

/**
 * Deep-clones `value` with every string found under a code-excerpt key
 * (codeSnippet/snippet/vulnerableCode, anywhere in the tree) replaced by a
 * placeholder. Safe to call on the full API response before caching it.
 */
export function redactCodeForCache<T>(value: T): T {
  return redact(value) as T
}

function redact(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(redact)
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      out[key] =
        CODE_EXCERPT_KEYS.has(key) && typeof val === 'string'
          ? REDACTED_SNIPPET_PLACEHOLDER
          : redact(val)
    }
    return out
  }
  return value
}

function extractAt(code: string, language: string, line: number): string {
  return codeSnippetFormatter.extractSnippet(
    code,
    {
      line,
      column: 0,
      severity: 'medium',
      description: '',
    } as EnhancedSecurityIssue,
    language
  ).code
}

/**
 * Mutates a cached (redacted) analysis result in place, restoring the
 * code-excerpt fields from the raw `code` supplied on the current request.
 * Only valid to call when `code`/`language` are known to be identical to
 * whatever produced this cache entry (true for any cache hit here, since
 * the cache key is a hash of the code).
 */
export function rehydrateCachedCodeSnippets<T>(
  cached: T,
  code: string,
  language: string
): T {
  const rehydrateIssue = (issue: unknown) => {
    if (!issue || typeof issue !== 'object') return
    const obj = issue as Record<string, unknown>
    if (
      typeof obj.line === 'number' &&
      obj.codeSnippet === REDACTED_SNIPPET_PLACEHOLDER
    ) {
      obj.codeSnippet = extractAt(code, language, obj.line)
    }
  }

  const data = cached as any
  data?.static?.securityIssues?.forEach(rehydrateIssue)
  data?.llm?.complexVulnerabilities?.forEach(rehydrateIssue)

  data?.v2Report?.vulnerabilities?.forEach((vuln: any) => {
    const line = vuln?.affectedCode?.lines?.[0]
    if (typeof line !== 'number') return

    if (vuln.affectedCode?.snippet === REDACTED_SNIPPET_PLACEHOLDER) {
      vuln.affectedCode.snippet = extractAt(code, language, line)
    }
    if (vuln.fix?.vulnerableCode === REDACTED_SNIPPET_PLACEHOLDER) {
      vuln.fix.vulnerableCode = extractAt(code, language, line)
    }
  })

  return cached
}
