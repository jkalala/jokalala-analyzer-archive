/**
 * LLM Post-Processor - AI-Powered Vulnerability Assessment
 *
 * This component uses large language models to:
 * - Score confidence (0-100) for each vulnerability candidate
 * - Generate natural-language explanations
 * - Provide detailed remediation guidance
 * - Reduce false positives by 30-50%
 *
 * Prompt Engineering Strategy:
 * - Structured prompts with code context
 * - Data flow and taint information
 * - Framework and sanitizer context
 * - JSON response format for parsing
 *
 * Implements Requirements:
 * - 13.1: LLM-enhanced post-processing
 * - 13.2: Confidence scoring and explanations
 * - 13.3: Low confidence annotates a finding; it does not remove one
 * - 13.4: Natural-language explanations
 * - 16.4: Retry logic and rate limiting
 */

import { EnhancedSecurityIssue } from '../types'
import { redactSecretsForEgress } from '../utils/redact-secrets-for-egress'
import {
  ILLMProvider,
  LLMAnalysisContext,
  LLMEnhancedResult,
  LLMPostProcessorConfig,
  LLMResponse,
  STAGE2_JSON_SYSTEM_PROMPT,
  normalizeLlmErrorCategory,
  type LLMErrorCategory,
} from './types'
import { getCWEPrompt } from './cwe-prompts'
import { frameworkDetector } from './framework-detector'
import { mapWithConcurrency } from './resilient-provider'
import { stage2BatchSize, stage2Concurrency } from './stage2-config'
import { groundableCveIds } from './rag/grounding/citation'
import { groundJudgeOutput } from './rag/grounding/judge'
import {
  degradedPathFor,
  deriveSuppressionRecord,
  findingRemovalKey,
  mayDropFinding,
  mintRemovalCapability,
} from './rag/grounding/decision-contract'
import {
  wrapAdvisory,
  wrapCveRecord,
  wrapUntrustedCode,
} from './rag/grounding/prompt-isolation'

export { STAGE2_JSON_SYSTEM_PROMPT }

export interface ClassifiedLlmError {
  category: LLMErrorCategory
  rawMessage: string
}

/**
 * Map thrown Stage-2 errors to a concrete LLMErrorCategory.
 * Never returns an unclassified bucket — residual errors → SERVER_ERROR.
 */
export function classifyLlmError(error: unknown): ClassifiedLlmError {
  const rawMessage = truncateErrorMessage(
    error instanceof Error ? error.message : String(error ?? 'unknown error')
  )
  const lower = rawMessage.toLowerCase()
  const status = extractHttpStatus(error, rawMessage)

  if (status === 401 || status === 403 || status === 429 || status === 402) {
    return { category: 'AUTH_OR_QUOTA_ERROR', rawMessage }
  }
  if (status === 400 || status === 413 || status === 422) {
    return { category: 'MALFORMED_REQUEST', rawMessage }
  }
  if (status === 500 || status === 502 || status === 503 || status === 504) {
    return { category: 'SERVER_ERROR', rawMessage }
  }

  if (
    lower.includes('timeout') ||
    lower.includes('timed out') ||
    lower.includes('aborted') ||
    lower.includes('aborterror') ||
    lower.includes('deadline exceeded')
  ) {
    return { category: 'TIMEOUT_ERROR', rawMessage }
  }

  if (
    lower.includes('fetch failed') ||
    lower.includes('econnrefused') ||
    lower.includes('econnreset') ||
    lower.includes('enotfound') ||
    lower.includes('eai_again') ||
    lower.includes('socket hang up') ||
    lower.includes('network') ||
    lower.includes('unreachable') ||
    lower.includes('dns') ||
    lower.includes('getaddrinfo')
  ) {
    return { category: 'NETWORK_FAILURE', rawMessage }
  }

  if (
    lower.includes('json') ||
    lower.includes('unexpected token') ||
    lower.includes('parse') ||
    lower.includes('unterminated') ||
    lower.includes('invalid response format') ||
    lower.includes('invalid response')
  ) {
    return { category: 'PARSE_FAILURE', rawMessage }
  }

  if (
    lower.includes('rate limit') ||
    lower.includes('quota') ||
    lower.includes('insufficient credits') ||
    lower.includes('billing') ||
    lower.includes('unauthorized') ||
    lower.includes('forbidden') ||
    lower.includes('invalid api key') ||
    lower.includes('incorrect api key')
  ) {
    return { category: 'AUTH_OR_QUOTA_ERROR', rawMessage }
  }

  if (lower.includes('bad request') || lower.includes('invalid_request')) {
    return { category: 'MALFORMED_REQUEST', rawMessage }
  }

  // Legacy / residual — still categorized (never UNKNOWN)
  return { category: normalizeLlmErrorCategory('SERVER_ERROR'), rawMessage }
}

/** @deprecated Prefer classifyLlmError — returns category only */
export function classifyLlmFallbackReason(error: unknown): LLMErrorCategory {
  return classifyLlmError(error).category
}

function extractHttpStatus(error: unknown, message: string): number | null {
  if (error && typeof error === 'object') {
    const anyErr = error as {
      status?: number
      statusCode?: number
      response?: { status?: number }
    }
    const direct = anyErr.status ?? anyErr.statusCode ?? anyErr.response?.status
    if (typeof direct === 'number' && direct >= 100 && direct < 600) {
      return direct
    }
  }
  const m = message.match(/\b([45]\d{2})\b/)
  return m ? Number(m[1]) : null
}

function truncateErrorMessage(msg: string, max = 240): string {
  const cleaned = msg.replace(/\s+/g, ' ').trim()
  // Light redaction of long API keys
  const redacted = cleaned.replace(
    /\b(jkl_|sk-|sk-proj-)[A-Za-z0-9_-]{8,}/g,
    (_, p) => `${p}***`
  )
  return redacted.length > max ? `${redacted.slice(0, max)}…` : redacted
}

/**
 * Strip wrapping ``` / ```json fences that sit *outside* the root object.
 * Inner fences in `remediation_code` / markdown explanations must stay intact —
 * a global ```…``` replace eats the JSON around multi-line code fixes.
 */
export function stripWrappingMarkdownFences(raw: string): string {
  let s = raw.replace(/^\uFEFF/, '')
  const firstBrace = s.indexOf('{')
  if (firstBrace === -1) {
    return s
      .replace(/```(?:json)?\s*([\s\S]*?)\s*```/gi, '$1')
      .replace(/```[a-zA-Z]*\n?/g, '')
      .replace(/```/g, '')
  }

  const head = s.slice(0, firstBrace)
  const fenceInHead = head.lastIndexOf('```')
  if (fenceInHead !== -1) {
    const afterFence = head
      .slice(fenceInHead + 3)
      .replace(/^(?:json|javascript|js)?/i, '')
    s = head.slice(0, fenceInHead) + afterFence + s.slice(firstBrace)
  }

  const lastBrace = s.lastIndexOf('}')
  if (lastBrace !== -1) {
    s = s.slice(0, lastBrace + 1) + s.slice(lastBrace + 1).replace(/```/g, '')
  }
  return s
}

/**
 * Sanitizes a raw LLM completion into a parseable JSON payload:
 * strips wrapping markdown fences only, slices to the outermost `{...}` object,
 * repairs unescaped control chars / invalid backslashes / interior quotes
 * across ALL string fields (not just the first), then strips trailing commas.
 */
export function sanitizeAndExtractJson(rawOutput: string): string {
  if (!rawOutput) return '{}'

  let cleaned = stripWrappingMarkdownFences(rawOutput).trim()

  const firstBrace = cleaned.indexOf('{')
  const lastBrace = cleaned.lastIndexOf('}')
  if (firstBrace !== -1 && lastBrace !== -1 && lastBrace > firstBrace) {
    cleaned = cleaned.substring(firstBrace, lastBrace + 1)
  }

  cleaned = repairJsonStrings(cleaned)
  cleaned = cleaned.replace(/,\s*([}\]])/g, '$1')
  return cleaned.trim()
}

/** @deprecated Use repairJsonStrings — kept as alias for existing imports/tests */
export function escapeControlCharsInStrings(jsonStr: string): string {
  return repairJsonStrings(jsonStr)
}

const VALID_JSON_ESCAPES = new Set([
  '"',
  '\\',
  '/',
  'b',
  'f',
  'n',
  'r',
  't',
  'u',
])

/**
 * Walk the JSON text and repair string literals in-place:
 * - raw `\n`/`\r`/`\t`/C0 → escaped
 * - invalid `\` escapes (e.g. Windows paths) → `\\`
 * - unescaped interior `"` → `\"` (key/value-aware; does not treat `":` inside values as terminators)
 */
export function repairJsonStrings(str: string): string {
  let inString = false
  /** Whether the current string is an object key (vs a value). */
  let stringIsKey = false
  /** Next string we open should be a key (object) or a value (array / after `:`). */
  let expectKey = true
  const stack: Array<'{' | '['> = []
  let out = ''

  for (let i = 0; i < str.length; i++) {
    const char = str[i]!
    const code = str.charCodeAt(i)

    if (!inString) {
      // Drop C0/C1 junk between tokens (trailing NULs, etc.) — keep JSON whitespace
      if (
        (code < 0x20 && char !== '\n' && char !== '\r' && char !== '\t') ||
        (code >= 0x7f && code <= 0x9f)
      ) {
        continue
      }
      if (char === '"') {
        inString = true
        stringIsKey =
          expectKey && (stack.length === 0 || stack[stack.length - 1] === '{')
        out += char
        continue
      }
      if (char === '{') {
        stack.push('{')
        expectKey = true
        out += char
        continue
      }
      if (char === '[') {
        stack.push('[')
        expectKey = false
        out += char
        continue
      }
      if (char === '}' || char === ']') {
        stack.pop()
        expectKey = stack[stack.length - 1] === '{'
        out += char
        continue
      }
      if (char === ':') {
        expectKey = false
        out += char
        continue
      }
      if (char === ',') {
        expectKey = stack[stack.length - 1] !== '['
        out += char
        continue
      }
      out += char
      continue
    }

    // ── inside a string literal ──────────────────────────────────────────
    if (char === '\\') {
      const next = str[i + 1]
      if (next === undefined) {
        // Trailing lone backslash → escape it
        out += '\\\\'
        continue
      }
      // LLM line-continuation: backslash immediately before a real newline
      if (next === '\n' || next === '\r') {
        out += '\\n'
        if (next === '\r' && str[i + 2] === '\n') {
          i += 2
        } else {
          i += 1
        }
        continue
      }
      if (VALID_JSON_ESCAPES.has(next)) {
        // Keep a valid escape; for \uXXXX consume the 4 hex digits when present
        out += char
        out += next
        i += 1
        if (next === 'u') {
          const hex = str.slice(i + 1, i + 5)
          if (/^[0-9a-fA-F]{4}$/.test(hex)) {
            out += hex
            i += 4
          }
        }
        continue
      }
      // Invalid escape (e.g. `\U` in Windows paths) → escape the backslash
      out += '\\\\'
      continue
    }

    if (char === '"') {
      if (isLikelyStringTerminator(str, i, stringIsKey)) {
        inString = false
        // After a key, expect value next; after a value, expectKey depends on container
        if (stringIsKey) {
          expectKey = false
        } else {
          expectKey = stack[stack.length - 1] !== '['
        }
        out += char
      } else {
        out += '\\"'
      }
      continue
    }

    if (code < 0x20 || char === '\u2028' || char === '\u2029') {
      switch (char) {
        case '\n':
        case '\u2028':
        case '\u2029':
          out += '\\n'
          break
        case '\r':
          out += '\\r'
          break
        case '\t':
          out += '\\t'
          break
        default:
          out += `\\u${code.toString(16).padStart(4, '0')}`
      }
      continue
    }
    if (code >= 0x7f && code <= 0x9f) {
      out += `\\u${code.toString(16).padStart(4, '0')}`
      continue
    }

    out += char
  }

  return out
}

/**
 * Decide whether a `"` closes the current string.
 * Keys terminate before `:`; values terminate before `,` / `}` / `]`.
 * Treating `:` as a value terminator caused mid-explanation `"foo": bar` to
 * desync the state machine and leave later newlines unescaped (pos ~516).
 */
function looksLikeNextJsonToken(jsonStr: string, start: number): boolean {
  let k = start
  while (k < jsonStr.length && /[ \t\r\n]/.test(jsonStr[k]!)) {
    k++
  }
  if (k >= jsonStr.length) return true
  const rest = jsonStr.slice(k)
  const c = rest[0]!
  if (c === '"' || c === '{' || c === '[' || c === '}' || c === ']') return true
  if (c === '-' || (c >= '0' && c <= '9')) return true
  return /^(true|false|null)(?=[\s,}\]]|$)/.test(rest)
}

/**
 * Decide whether a `"` closes the current string.
 * Keys terminate before `:`; values terminate before `,` / `}` / `]`.
 * Treating `:` as a value terminator caused mid-explanation `"foo": bar` to
 * desync the state machine and leave later newlines unescaped (pos ~516).
 * Treating every `",` as a terminator broke prose like `"path.join", not concat`.
 */
function isLikelyStringTerminator(
  jsonStr: string,
  quoteIndex: number,
  stringIsKey: boolean
): boolean {
  let j = quoteIndex + 1
  while (j < jsonStr.length && /[ \t\r\n]/.test(jsonStr[j]!)) {
    j++
  }
  if (j >= jsonStr.length) return true
  const c = jsonStr[j]!
  if (stringIsKey) {
    return c === ':'
  }
  if (c === '}' || c === ']') return true
  if (c === ',') return looksLikeNextJsonToken(jsonStr, j + 1)
  return false
}

/**
 * Parse LLM JSON into the Stage-2 response shape.
 * Throws on failure so callers attribute PARSE_FAILURE (never fabricate scores).
 */
export function parseLlmJsonResponse(rawOutput: string): LLMResponse {
  // Candidates, best first: the whole-response slice (historical behaviour),
  // then every balanced `{...}` object in the text. A model that repeats its
  // answer, or mentions `{id}` in trailing prose, breaks first-`{`-to-last-`}`
  // slicing but still contains one clean object.
  const candidates: string[] = [sanitizeAndExtractJson(rawOutput)]
  for (const obj of extractBalancedObjects(
    stripWrappingMarkdownFences(rawOutput)
  )) {
    candidates.push(obj)
  }

  let firstError: unknown
  let sawParsed = false
  for (const candidate of candidates) {
    const parsed = parseJsonCandidate(candidate)
    if (parsed.ok) {
      sawParsed = true
      const result = coerceLlmResponse(parsed.value)
      if (result) return result
    } else if ('error' in parsed && firstError === undefined) {
      firstError = parsed.error
    }
  }

  if (sawParsed) throw new Error('Invalid response format')
  const msg =
    firstError instanceof Error ? firstError.message : String(firstError)
  throw new Error(`PARSE_FAILURE: ${msg}`)
}

/**
 * Parse a batched Stage-2 response into verdicts keyed by finding id.
 *
 * Accepts `{"results": [...]}` (also `findings` / `items` / `verdicts`), a bare
 * array of entries, or an object keyed by id. Every entry goes through the same
 * validation as a single response (`coerceLlmResponse`), so a verdict without a
 * confidence is dropped, never invented. Ids the model did not use fall back to
 * positional order only when the model returned exactly as many entries as asked.
 */
export function parseLlmBatchResponse(
  rawOutput: string,
  ids: string[]
): Map<string, LLMResponse> {
  const verdicts = new Map<string, LLMResponse>()
  const idSet = new Set(ids)

  const candidates: string[] = [sanitizeAndExtractJson(rawOutput)]
  for (const obj of extractBalancedObjects(
    stripWrappingMarkdownFences(rawOutput)
  )) {
    candidates.push(obj)
  }

  const entries: Array<{ id?: string; value: unknown }> = []
  const collect = (value: unknown) => {
    if (Array.isArray(value)) {
      for (const item of value) collect(item)
      return
    }
    if (!value || typeof value !== 'object') return
    const rec = value as Record<string, unknown>
    for (const key of ['results', 'findings', 'items', 'verdicts']) {
      if (Array.isArray(rec[key])) {
        for (const item of rec[key] as unknown[]) collect(item)
        return
      }
    }
    const idField = rec.findingId ?? rec.finding_id ?? rec.id
    if (typeof idField === 'string') {
      entries.push({ id: idField, value })
      return
    }
    // Object keyed by finding id: {"f1": {...}, "f2": {...}}
    const keyed = Object.keys(rec).filter(k => idSet.has(k))
    if (keyed.length > 0) {
      for (const k of keyed) entries.push({ id: k, value: rec[k] })
      return
    }
    entries.push({ value }) // unlabelled entry: positional fallback below
  }

  // The whole-response slice and the balanced-object scan often yield the same
  // object; collect each distinct parsed value once so entries are not doubled.
  const seenParsed = new Set<string>()
  for (const candidate of candidates) {
    const parsed = parseJsonCandidate(candidate)
    if (!parsed.ok) continue
    const key = JSON.stringify(parsed.value)
    if (seenParsed.has(key)) continue
    seenParsed.add(key)
    collect(parsed.value)
  }

  const unlabelled: LLMResponse[] = []
  for (const { id, value } of entries) {
    const coerced = coerceLlmResponse(value)
    if (!coerced) continue
    if (id !== undefined && idSet.has(id)) {
      if (!verdicts.has(id)) verdicts.set(id, coerced)
    } else if (id === undefined) {
      unlabelled.push(coerced)
    }
  }
  if (verdicts.size === 0 && unlabelled.length === ids.length) {
    unlabelled.forEach((v, i) => verdicts.set(ids[i]!, v))
  }
  return verdicts
}

/** Strict parse, then progressively more forgiving repairs. */
function parseJsonCandidate(
  text: string
): { ok: true; value: unknown } | { ok: false; error: unknown } {
  const normalized = (s: string) =>
    s
      .replace(/[\u201C\u201D]/g, '"')
      .replace(/[\u2018\u2019]/g, "'")
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, ' ')

  const attempts: Array<() => string> = [
    () => text,
    () => repairJsonStrings(normalized(text)).replace(/,\s*([}\]])/g, '$1'),
    () => closeTruncatedJson(repairJsonStrings(text)),
    () =>
      repairJsonStrings(lenientJsonRepair(normalized(text))).replace(
        /,\s*([}\]])/g,
        '$1'
      ),
    () =>
      closeTruncatedJson(
        repairJsonStrings(lenientJsonRepair(normalized(text)))
      ),
  ]

  let firstError: unknown
  for (const attempt of attempts) {
    try {
      return { ok: true, value: JSON.parse(attempt()) }
    } catch (error) {
      if (firstError === undefined) firstError = error
    }
  }
  return { ok: false, error: firstError }
}

/**
 * Every top-level balanced `{...}` span in `text`, in order. String-aware so a
 * brace inside a quoted value does not unbalance it. Objects that mention the
 * verdict fields come first, since prose braces (`{id}`) never do.
 */
export function extractBalancedObjects(text: string): string[] {
  const spans: string[] = []
  let depth = 0
  let start = -1
  let inString = false
  let escape = false
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!
    if (inString) {
      if (escape) escape = false
      else if (ch === '\\') escape = true
      else if (ch === '"') inString = false
      continue
    }
    if (ch === '"') {
      inString = true
      continue
    }
    if (ch === '{') {
      if (depth === 0) start = i
      depth++
    } else if (ch === '}' && depth > 0) {
      depth--
      if (depth === 0 && start !== -1) {
        spans.push(text.slice(start, i + 1))
        start = -1
      }
    }
  }
  // A truncated final object (never closed) is still worth a repair attempt.
  if (depth > 0 && start !== -1) spans.push(text.slice(start))
  const looksLikeVerdict = (s: string) =>
    /["']?(?:isVulnerable|is_vulnerable|vulnerable|confidence)["']?\s*:/.test(s)
  return [
    ...spans.filter(looksLikeVerdict),
    ...spans.filter(s => !looksLikeVerdict(s)),
  ]
}

/**
 * Last-resort repair for JSON-ish model output: strips `//` and block
 * comments, converts single-quoted strings, quotes bare keys, maps Python
 * `True`/`False`/`None` and `NaN`/`undefined` to JSON, and inserts a missing
 * comma between adjacent values. Double-quoted strings are copied verbatim
 * (repairJsonStrings handles those afterwards).
 */
export function lenientJsonRepair(input: string): string {
  let out = ''
  let i = 0
  const n = input.length
  // True when the previous significant token ended a value (so a following
  // string / object / array start needs a comma between them).
  let valueEnded = false
  const needComma = () => {
    if (valueEnded) out += ','
  }

  while (i < n) {
    const ch = input[i]!

    if (ch === '/' && input[i + 1] === '/') {
      while (i < n && input[i] !== '\n') i++
      continue
    }
    if (ch === '/' && input[i + 1] === '*') {
      const end = input.indexOf('*/', i + 2)
      i = end === -1 ? n : end + 2
      continue
    }

    if (ch === '"') {
      needComma()
      let j = i + 1
      while (j < n && input[j] !== '"') {
        if (input[j] === '\\') j++
        j++
      }
      out += input.slice(i, Math.min(j + 1, n))
      i = j + 1
      valueEnded = true
      continue
    }

    if (ch === "'") {
      needComma()
      let j = i + 1
      let content = ''
      while (j < n && input[j] !== "'") {
        if (input[j] === '\\' && j + 1 < n) {
          const next = input[j + 1]!
          content += next === "'" ? "'" : `\\${next}`
          j += 2
          continue
        }
        content += input[j] === '"' ? '\\"' : input[j]
        j++
      }
      out += `"${content}"`
      i = j + 1
      valueEnded = true
      continue
    }

    if (/[A-Za-z_$]/.test(ch)) {
      let j = i
      while (j < n && /[\w$]/.test(input[j]!)) j++
      const word = input.slice(i, j)
      let k = j
      while (k < n && /\s/.test(input[k]!)) k++
      if (input[k] === ':') {
        needComma()
        out += `"${word}"` // bare key
        valueEnded = true
      } else {
        const mapped =
          word === 'True'
            ? 'true'
            : word === 'False'
              ? 'false'
              : word === 'None' || word === 'NaN' || word === 'undefined'
                ? 'null'
                : word
        needComma()
        out += mapped
        valueEnded = true
      }
      i = j
      continue
    }

    if (ch === '{' || ch === '[') {
      needComma()
      out += ch
      valueEnded = false
    } else if (ch === '}' || ch === ']') {
      out += ch
      valueEnded = true
    } else if (ch === ',' || ch === ':') {
      out += ch
      valueEnded = false
    } else if (/[\d.\-+]/.test(ch)) {
      // Number: consume the whole literal so `1e5` stays one token.
      let j = i
      while (j < n && /[\d.\-+eE]/.test(input[j]!)) j++
      needComma()
      out += input.slice(i, j)
      i = j
      valueEnded = true
      continue
    } else {
      out += ch // whitespace and anything else
    }
    i++
  }
  return out
}

/** Close dangling strings / braces from a truncated LLM JSON payload. */
export function closeTruncatedJson(jsonStr: string): string {
  let inString = false
  let escape = false
  const stack: Array<'{' | '['> = []

  for (let i = 0; i < jsonStr.length; i++) {
    const ch = jsonStr[i]!
    if (inString) {
      if (escape) {
        escape = false
        continue
      }
      if (ch === '\\') {
        escape = true
        continue
      }
      if (ch === '"') inString = false
      continue
    }
    if (ch === '"') {
      inString = true
      continue
    }
    if (ch === '{') stack.push('{')
    else if (ch === '[') stack.push('[')
    else if (ch === '}' || ch === ']') stack.pop()
  }

  let out = jsonStr
  if (inString) out += '"'
  while (stack.length > 0) {
    const open = stack.pop()
    out += open === '{' ? '}' : ']'
  }
  return out.replace(/,\s*([}\]])/g, '$1')
}

function pickString(
  rec: Record<string, unknown>,
  keys: string[]
): string | undefined {
  for (const key of keys) {
    const v = rec[key]
    if (typeof v === 'string' && v.trim()) return v
  }
  return undefined
}

function coerceConfidence(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) {
    if (value > 0 && value <= 1) return Math.round(value * 100)
    return value
  }
  if (typeof value === 'string' && value.trim()) {
    const n = Number.parseFloat(value)
    if (!Number.isFinite(n)) return null
    if (n > 0 && n <= 1) return Math.round(n * 100)
    return n
  }
  return null
}

function coerceBoolean(value: unknown): boolean | null {
  if (typeof value === 'boolean') return value
  if (typeof value === 'number') {
    if (value === 1) return true
    if (value === 0) return false
    return null
  }
  if (typeof value === 'string') {
    const s = value.trim().toLowerCase()
    if (['true', 'yes', 'vulnerable', 'true_positive'].includes(s)) return true
    if (['false', 'no', 'safe', 'false_positive'].includes(s)) return false
  }
  return null
}

function unwrapLlmObject(parsed: unknown): Record<string, unknown> | null {
  let cur: unknown = parsed
  if (typeof cur === 'string') {
    try {
      cur = JSON.parse(cur)
    } catch {
      return null
    }
  }
  if (Array.isArray(cur)) {
    cur = cur.find(item => item && typeof item === 'object') ?? cur[0]
  }
  if (!cur || typeof cur !== 'object') return null
  const rec = cur as Record<string, unknown>
  for (const nest of ['result', 'data', 'analysis', 'response', 'finding']) {
    const inner = rec[nest]
    if (inner && typeof inner === 'object' && !Array.isArray(inner)) {
      const nested = inner as Record<string, unknown>
      if (
        nested.confidence != null ||
        nested.isVulnerable != null ||
        nested.is_vulnerable != null ||
        nested.explanation != null
      ) {
        return nested
      }
    }
  }
  return rec
}

/**
 * Normalize common LLM JSON variants (snake_case, string scores, wrappers)
 * into the Stage-2 schema. Returns null when required fields cannot be recovered.
 */
export function coerceLlmResponse(parsed: unknown): LLMResponse | null {
  const rec = unwrapLlmObject(parsed)
  if (!rec) return null

  const confidence = coerceConfidence(
    rec.confidence ?? rec.confidence_score ?? rec.score ?? rec.mlConfidence
  )
  const isVulnerable = coerceBoolean(
    rec.isVulnerable ??
      rec.is_vulnerable ??
      rec.vulnerable ??
      rec.isTruePositive ??
      rec.true_positive
  )
  const explicitExplanation = pickString(rec, [
    'explanation',
    'why_not_fp',
    'analysis',
    'reason',
    'rationale',
    'summary',
  ])

  if (confidence == null || isVulnerable == null) {
    return null
  }

  let reasoning: string[] = []
  if (Array.isArray(rec.reasoning)) {
    reasoning = rec.reasoning.filter((x): x is string => typeof x === 'string')
  } else if (typeof rec.reasoning === 'string' && rec.reasoning.trim()) {
    reasoning = [rec.reasoning]
  }

  const remediation = pickString(rec, [
    'remediation',
    'remediation_code',
    'fix',
    'recommendation',
  ])

  // A verdict + confidence without the prose field is still a usable answer;
  // derive the explanation from the reasoning or fix text the model did send.
  // With none of them there is nothing to show, so it stays rejected.
  const explanation =
    explicitExplanation ??
    (reasoning.length > 0 ? reasoning.join(' ') : undefined) ??
    remediation
  if (!explanation) return null

  let relatedCVEs: string[] | undefined
  if (Array.isArray(rec.relatedCVEs)) {
    relatedCVEs = rec.relatedCVEs.filter(
      (x): x is string => typeof x === 'string'
    )
  } else if (Array.isArray(rec.related_cves)) {
    relatedCVEs = rec.related_cves.filter(
      (x): x is string => typeof x === 'string'
    )
  }

  // Drop fabricated / malformed CVE IDs — only keep well-formed CVE-YYYY-N{4,}
  if (relatedCVEs?.length) {
    relatedCVEs = relatedCVEs.filter(id => /\bCVE-\d{4}-\d{4,}\b/i.test(id))
    if (!relatedCVEs.length) relatedCVEs = undefined
  }

  return {
    confidence: Math.max(0, Math.min(100, confidence)),
    isVulnerable,
    explanation,
    reasoning,
    ...(remediation ? { remediation } : {}),
    ...(relatedCVEs?.length ? { relatedCVEs } : {}),
  }
}

/**
 * Rate Limiter
 */
class RateLimiter {
  private tokens: number
  private lastRefill: number
  private readonly maxTokens: number
  private readonly refillRate: number

  constructor(requestsPerMinute: number) {
    this.maxTokens = requestsPerMinute
    this.tokens = requestsPerMinute
    this.lastRefill = Date.now()
    this.refillRate = requestsPerMinute / 60 // tokens per second
  }

  async acquire(): Promise<void> {
    this.refill()

    if (this.tokens < 1) {
      const waitTime = ((1 - this.tokens) / this.refillRate) * 1000
      await new Promise(resolve => setTimeout(resolve, waitTime))
      this.refill()
    }

    this.tokens -= 1
  }

  private refill(): void {
    const now = Date.now()
    const elapsed = (now - this.lastRefill) / 1000
    this.tokens = Math.min(
      this.maxTokens,
      this.tokens + elapsed * this.refillRate
    )
    this.lastRefill = now
  }
}

/**
 * LLM Post-Processor
 *
 * Uses LLMs to enhance Stage 1 vulnerability candidates with:
 * - Confidence scores
 * - Natural-language explanations
 * - Detailed remediation
 * - Optional CVE context
 */
export class LLMPostProcessor {
  private config: LLMPostProcessorConfig
  private provider: ILLMProvider
  private rateLimiter: RateLimiter
  private responseCache: Map<string, LLMEnhancedResult>

  constructor(config: LLMPostProcessorConfig, provider: ILLMProvider) {
    this.config = config
    this.provider = provider
    this.rateLimiter = new RateLimiter(config.rateLimit)
    this.responseCache = new Map()
  }

  /**
   * Enhances multiple vulnerability candidates
   *
   * PERFORMANCE OPTIMIZATION: Uses Promise.all() to process issues in parallel
   * instead of sequentially. This reduces total analysis time from O(n * latency)
   * to O(latency) where n = number of issues.
   *
   * Example: 30 issues at 4s each = 120s sequential vs ~4s parallel (30x faster)
   *
   * @param issues - Candidate issues from Stage 1
   * @param code - Original source code
   * @param context - Analysis context
   * @returns Enhanced results with confidence scores
   */
  async enhanceFindings(
    issues: EnhancedSecurityIssue[],
    code: string,
    context: LLMAnalysisContext
  ): Promise<LLMEnhancedResult[]> {
    code = redactSecretsForEgress(code)
    // Firing one HTTP call per finding, all at once, tripped transient 429 / 5xx
    // responses and sent most findings to the SERVER_ERROR fallback. Instead:
    //   1. answer repeats from the cache,
    //   2. group the rest into batches (one prompt per `stage2BatchSize()`
    //      findings, keyed by finding id),
    //   3. run at most `stage2Concurrency()` batches at a time.
    // Retry + the OpenAI fallback live in ResilientLLMProvider (the provider).
    const results = new Array<LLMEnhancedResult>(issues.length)
    const pending: number[] = []
    issues.forEach((issue, i) => {
      const cached = this.responseCache.get(this.getCacheKey(issue, code))
      if (cached) results[i] = cached
      else pending.push(i)
    })

    const batchSize = stage2BatchSize()
    const batches: number[][] = []
    for (let i = 0; i < pending.length; i += batchSize) {
      batches.push(pending.slice(i, i + batchSize))
    }

    await mapWithConcurrency(batches, stage2Concurrency(), async indexes => {
      const batchIssues = indexes.map(i => issues[i]!)
      const outcomes =
        batchIssues.length === 1
          ? [await this.settleSingle(batchIssues[0]!, code, context)]
          : await this.enhanceBatch(batchIssues, code, context)
      indexes.forEach((issueIndex, k) => {
        results[issueIndex] = outcomes[k]!
      })
    })

    return results
  }

  /** Single-finding call that never throws: failure becomes a Stage-1 fallback. */
  private async settleSingle(
    issue: EnhancedSecurityIssue,
    code: string,
    context: LLMAnalysisContext
  ): Promise<LLMEnhancedResult> {
    try {
      return await this.enhanceSingleFinding(issue, code, context)
    } catch (error) {
      return this.fallbackResult(issue, error)
    }
  }

  /**
   * Stage-2 unavailable: fall back to Stage-1 confidence. Never fabricate a
   * fixed "vulnerable at 70%" verdict (that would bypass the FP filter).
   */
  private fallbackResult(
    issue: EnhancedSecurityIssue,
    error: unknown
  ): LLMEnhancedResult {
    console.warn(
      `Failed to enhance finding ${issue.cweId} at line ${issue.line}:`,
      error
    )
    const fallbackConfidence = Math.round((issue.confidence ?? 0.5) * 100)
    const classified = classifyLlmError(error)
    const degradedReason = degradedPathFor({
      llmStatus: 'FALLBACK',
      fallbackReason: classified.category,
      confidence: fallbackConfidence,
      threshold: this.config.confidenceThreshold,
    })
    return {
      originalIssue: issue,
      mlConfidence: fallbackConfidence,
      shouldSuppress: false,
      degraded: true,
      degradedReason: degradedReason ?? 'unavailable',
      mlExplanation: 'LLM enhancement unavailable, using rule-based detection',
      reasoning: [
        'Deterministic rule match',
        `Stage-2 fallback: ${classified.category}`,
      ],
      llmStatus: 'FALLBACK' as const,
      fallbackReason: classified.category,
      rawErrorMessage: classified.rawMessage,
    }
  }

  /**
   * One LLM call for several findings. The model answers with a JSON array
   * keyed by finding id. A finding the model skipped (or garbled) is retried
   * once on its own; if the whole call fails, every finding in the batch falls
   * back to its Stage-1 result with the classified reason.
   */
  private async enhanceBatch(
    batchIssues: EnhancedSecurityIssue[],
    code: string,
    context: LLMAnalysisContext
  ): Promise<LLMEnhancedResult[]> {
    await this.rateLimiter.acquire()

    const ids = batchIssues.map((_, i) => `f${i + 1}`)
    const prompt = this.buildBatchPrompt(batchIssues, ids, code, context)

    let raw: string
    try {
      raw = await this.provider.complete(prompt, {
        temperature: this.config.temperature,
        maxTokens: Math.min(this.config.maxTokens * batchIssues.length, 4000),
        timeout: Math.min(this.config.timeout * 2, 30000),
        jsonObject: true,
        systemPrompt: STAGE2_JSON_SYSTEM_PROMPT,
      })
    } catch (error) {
      return batchIssues.map(issue => this.fallbackResult(issue, error))
    }

    const parsed = parseLlmBatchResponse(raw, ids)
    if (parsed.size === 0) {
      // Nothing usable at all: do not multiply calls, fall back for the batch.
      const error = new Error(
        'PARSE_FAILURE: batch response had no usable findings'
      )
      return batchIssues.map(issue => this.fallbackResult(issue, error))
    }

    const out: LLMEnhancedResult[] = []
    for (let k = 0; k < batchIssues.length; k++) {
      const issue = batchIssues[k]!
      const verdict = parsed.get(ids[k]!)
      if (verdict) {
        const enhanced = this.buildEnhancedResult(
          issue,
          this.applyGrounding(issue, code, context, verdict)
        )
        this.responseCache.set(this.getCacheKey(issue, code), enhanced)
        out.push(enhanced)
      } else {
        out.push(await this.settleSingle(issue, code, context))
      }
    }
    return out
  }

  /** Several findings in one prompt: shared context once, per-finding detail. */
  private buildBatchPrompt(
    batchIssues: EnhancedSecurityIssue[],
    ids: string[],
    code: string,
    context: LLMAnalysisContext
  ): string {
    const dataFlowPath = context.taintFlow
      ? this.formatDataFlowPath(context.taintFlow)
      : 'N/A'
    const frameworkDetection = frameworkDetector.detect(code, context.language)

    const guidanceByCwe = new Map<string, string>()
    const sections = batchIssues.map((issue, k) => {
      const snippet = this.extractSnippet(code, issue.line, 5)
      const cwePrompt = issue.cweId ? getCWEPrompt(issue.cweId) : null
      if (issue.cweId && !guidanceByCwe.has(issue.cweId)) {
        guidanceByCwe.set(
          issue.cweId,
          this.buildCWEGuidance(cwePrompt, context.language)
        )
      }
      return `### Finding ${ids[k]}
**Type:** ${issue.type}
**CWE:** ${issue.cweId || 'N/A'}${cwePrompt ? ` (${cwePrompt.category})` : ''}
**Severity:** ${issue.severity}
**Description:** ${issue.description}
**Execution Context:** ${issue.context || 'unknown'}
**Sanitizers Present:** ${issue.sanitizers?.join(', ') || 'none'}

Code (line ${issue.line}):
${wrapUntrustedCode(snippet)}
${this.buildFrameworkInfo(frameworkDetection, issue.cweId)}
${this.buildDbClientContext(snippet, issue.cweId)}`
    })

    const guidance = [...guidanceByCwe.entries()]
      .filter(([, g]) => g.trim())
      .map(([cwe, g]) => `#### ${cwe}\n${g}`)
      .join('\n')

    return `Analyze these ${batchIssues.length} potential security findings. Judge each one independently.

## Shared Context
**Language:** ${context.language}
**Framework:** ${context.framework?.name || frameworkDetection.primary?.name || 'unknown'}
**Data Flow:** ${dataFlowPath}
${this.buildFpRagContext(context)}
${this.buildCVEContext(context)}
${guidance ? `\n## CWE Guidance\n${guidance}\n` : ''}
## Findings
${sections.join('\n\n')}

## Your Task
For EACH finding decide whether it is a **true vulnerability** or a **false positive**, and give:
- confidence 0-100 (0-30 very likely false positive, 31-50 uncertain, 51-70 likely vulnerable, 71-90 high, 91-100 definite)
- a 2-3 sentence explanation
- specific remediation if it is a vulnerability
- relatedCVEs only if they appear in the CVE context above; otherwise an empty array. Never invent CVE IDs.

## Response Format
Respond with ONLY valid JSON, exactly one entry per finding, using the finding ids above:

{"results": [
  {"findingId": "f1", "confidence": <0-100>, "isVulnerable": <true|false>, "explanation": "<text>", "reasoning": ["<factor>"], "remediation": "<steps>", "relatedCVEs": []}
]}

IMPORTANT: Return ONLY the JSON object. Escape every newline inside string values as \\n and every double-quote as \\". No markdown fences.`
  }

  /** Shared by the single and batch paths. */
  private buildEnhancedResult(
    issue: EnhancedSecurityIssue,
    llmResponse: LLMResponse
  ): LLMEnhancedResult {
    const degradedReason = degradedPathFor({
      llmStatus: 'SUCCESS',
      confidence: llmResponse.confidence,
      threshold: this.config.confidenceThreshold,
      emptyRetrieval: Boolean(llmResponse.fallbackSignal),
    })
    const removalKey = findingRemovalKey(issue)
    const removal = mintRemovalCapability(
      {
        degraded: degradedReason != null,
        keepFinding: llmResponse.keepFinding === true,
        suppression: deriveSuppressionRecord({
          cweId: issue.cweId || issue.cwe,
          path: issue.filePath,
          line: issue.line,
          sanitized: issue.sanitized,
          sanitizers: issue.sanitizers,
          approvals: this.config.trustedSuppressionApprovals,
        }),
      },
      removalKey
    )
    const shouldSuppress = mayDropFinding(removal, removalKey)
    return {
      originalIssue: issue,
      mlConfidence: llmResponse.confidence,
      shouldSuppress,
      removal,
      ...(degradedReason ? { degraded: true, degradedReason } : {}),
      mlExplanation: llmResponse.explanation,
      adjustedSeverity: this.adjustSeverity(
        issue.severity,
        llmResponse.confidence,
        llmResponse.isVulnerable
      ),
      reasoning: llmResponse.reasoning,
      remediation: llmResponse.remediation,
      cveReferences: llmResponse.relatedCVEs,
      ...(llmResponse.fallbackSignal
        ? { fallbackSignal: llmResponse.fallbackSignal }
        : {}),
      llmStatus: 'SUCCESS',
    }
  }

  /**
   * Drop CVE ids the model was not given, and ignore instructions planted in
   * the repository text. Empty retrieval does not invent a CVE id.
   */
  private applyGrounding(
    issue: EnhancedSecurityIssue & { cveMatches?: Array<{ id?: string }> },
    code: string,
    context: LLMAnalysisContext,
    llmResponse: LLMResponse
  ): LLMResponse {
    try {
      const grounded = groundJudgeOutput({
        model: {
          confidence: llmResponse.confidence,
          isVulnerable: llmResponse.isVulnerable,
          explanation: llmResponse.explanation,
          reasoning: llmResponse.reasoning,
          ...(llmResponse.remediation
            ? { remediation: llmResponse.remediation }
            : {}),
          relatedCVEs: llmResponse.relatedCVEs || [],
        },
        retrievedCveIds: groundableCveIds(issue, context),
        untrustedPayload: code,
      })
      return {
        ...llmResponse,
        relatedCVEs: grounded.relatedCVEs,
        ...(grounded.fallbackSignal
          ? { fallbackSignal: grounded.fallbackSignal }
          : {}),
        ...(grounded.injectionRejected
          ? {
              isVulnerable: true,
              keepFinding: true,
              confidence: Math.max(
                llmResponse.confidence,
                this.config.confidenceThreshold
              ),
            }
          : {}),
      }
    } catch {
      return { ...llmResponse, relatedCVEs: [] }
    }
  }

  /**
   * Enhances a single vulnerability candidate
   *
   * @param issue - Candidate issue
   * @param code - Source code
   * @param context - Analysis context
   * @returns Enhanced result
   */
  private async enhanceSingleFinding(
    issue: EnhancedSecurityIssue,
    code: string,
    context: LLMAnalysisContext
  ): Promise<LLMEnhancedResult> {
    // Check cache first
    const cacheKey = this.getCacheKey(issue, code)
    const cached = this.responseCache.get(cacheKey)
    if (cached) {
      return cached
    }

    // Rate limiting
    await this.rateLimiter.acquire()

    // Build structured prompt
    const prompt = this.buildPrompt(issue, code, context)

    // Call LLM with timeout
    const response = await this.provider.complete(prompt, {
      temperature: this.config.temperature,
      maxTokens: this.config.maxTokens,
      timeout: this.config.timeout,
      jsonObject: true,
      systemPrompt: STAGE2_JSON_SYSTEM_PROMPT,
    })

    // Parse LLM response
    const llmResponse = this.parseLLMResponse(response)

    // Build enhanced result
    const enhanced = this.buildEnhancedResult(
      issue,
      this.applyGrounding(issue, code, context, llmResponse)
    )

    // Cache result
    this.responseCache.set(cacheKey, enhanced)

    return enhanced
  }

  /**
   * Builds structured prompt for LLM
   *
   * Includes:
   * - Vulnerability details
   * - Code snippet with context
   * - Data flow information
   * - Framework and sanitizer context
   * - CVE context (if available)
   * - CWE-specific detection guidance
   * - Expected response format
   */
  private buildPrompt(
    issue: EnhancedSecurityIssue,
    code: string,
    context: LLMAnalysisContext
  ): string {
    const codeSnippet = this.extractSnippet(code, issue.line, 5)
    const dataFlowPath = context.taintFlow
      ? this.formatDataFlowPath(context.taintFlow)
      : 'N/A'

    // Build CVE context section if available
    const cveContext = this.buildCVEContext(context)
    const fpRagContext = this.buildFpRagContext(context)

    // Get CWE-specific prompt guidance
    const cwePrompt = issue.cweId ? getCWEPrompt(issue.cweId) : null
    const cweGuidance = this.buildCWEGuidance(cwePrompt, context.language)

    // Detect frameworks and check for built-in protections
    const frameworkDetection = frameworkDetector.detect(code, context.language)
    const frameworkInfo = this.buildFrameworkInfo(
      frameworkDetection,
      issue.cweId
    )
    const dbClientContext = this.buildDbClientContext(codeSnippet, issue.cweId)

    return `Analyze this potential security vulnerability:

## Vulnerability Details
**Type:** ${issue.type}
**CWE:** ${issue.cweId || 'N/A'}${cwePrompt ? ` (${cwePrompt.category})` : ''}
**Severity:** ${issue.severity}
**Description:** ${issue.description}

## Code Snippet (Line ${issue.line})
${wrapUntrustedCode(codeSnippet)}

## Context
**Language:** ${context.language}
**Framework:** ${context.framework?.name || frameworkDetection.primary?.name || 'unknown'}
**Execution Context:** ${issue.context || 'unknown'}
**Sanitizers Present:** ${issue.sanitizers?.join(', ') || 'none'}
**Data Flow:** ${dataFlowPath}
${frameworkInfo}
${dbClientContext}
${fpRagContext}
${cveContext}
${cweGuidance}

## Your Task
1. Determine if this is a **true vulnerability** or **false positive**
2. Provide a **confidence score (0-100)**:
   - 0-30: Very likely false positive (e.g., sanitizers present, safe context)
   - 31-50: Uncertain, needs manual review (e.g., complex data flow)
   - 51-70: Likely vulnerability (e.g., missing validation, weak sanitization)
   - 71-90: High confidence vulnerability (e.g., direct injection, no protection)
   - 91-100: Definite vulnerability (e.g., matches known CVE pattern, critical path)

3. Explain your reasoning in natural language (2-3 sentences)
4. Provide specific remediation steps if it's a vulnerability
5. Only cite CVEs that appear in the "## Similar CVEs" / RAG context above. If none are provided, return an empty relatedCVEs array — do NOT invent CVE IDs.

## Response Format
Respond with ONLY valid JSON (no markdown, no extra text):

{
  "confidence": <0-100>,
  "isVulnerable": <true|false>,
  "explanation": "<natural language explanation>",
  "reasoning": ["<factor 1>", "<factor 2>", "<factor 3>"],
  "remediation": "<specific remediation steps if vulnerable>",
  "relatedCVEs": ["<CVE-YYYY-XXXXX>"]
}

IMPORTANT: Return ONLY the JSON object, no additional text.
Escape every newline inside string values as \\n and every double-quote as \\".
Do not wrap the object in markdown fences. Put code fixes in "remediation" as a single escaped string — no raw line breaks.`
  }

  /**
   * Static stack hints so the LLM does not guess whether sql\`\` / neon() is safe.
   */
  private buildDbClientContext(snippet: string, cweId?: string): string {
    if (!cweId || !/89|sql/i.test(cweId + (snippet || ''))) {
      // Still useful for SQL-shaped snippets without CWE set
      if (
        !/\bsql`|\.query\s*\(|neon\s*\(|postgres\s*\(|@Query\b/.test(snippet)
      ) {
        return ''
      }
    }
    const hints: string[] = []
    if (/\bsql(?:<[^>]+>)?\s*`|\bneon\s*\(|\bpostgres\s*\(/.test(snippet)) {
      hints.push(
        'Detected Neon / postgres.js / sql tagged-template usage — interpolations are bound parameters, not string concatenation.'
      )
    }
    if (/\.(?:query|execute)\s*\([^)]*,\s*[\[(]/.test(snippet)) {
      hints.push(
        'Detected query(text, paramsArray) style — values in the params array are parameterized.'
      )
    }
    if (/@Query\s*\(/.test(snippet) && /:[A-Za-z_]/.test(snippet)) {
      hints.push(
        'Detected Spring Data @Query with named :params — literal SQL fragment concat with bind params is typically safe.'
      )
    }
    if (!hints.length) return ''
    return (
      '\n## Detected DB / Query Mechanism\n' +
      hints.map(h => `- ${h}`).join('\n') +
      '\nTreat these as strong false-positive signals unless user input is concatenated outside the bind API.\n'
    )
  }

  /**
   * Builds framework protection information for prompt
   */
  private buildFrameworkInfo(
    frameworkDetection: any,
    cweId: string | undefined
  ): string {
    if (
      !frameworkDetection.frameworks ||
      frameworkDetection.frameworks.length === 0
    ) {
      return ''
    }

    // Check if framework has protection for this CWE
    const protection = cweId
      ? frameworkDetector.hasProtectionFor(frameworkDetection.frameworks, cweId)
      : { protected: false }

    if (!protection.protected && !frameworkDetection.primary) {
      return ''
    }

    let info = '\n## Framework Security Features\n'

    if (frameworkDetection.primary) {
      info += `**Detected Framework:** ${frameworkDetection.primary.name} (${frameworkDetection.primary.confidence}% confidence)\n\n`

      if (frameworkDetection.primary.securityFeatures.length > 0) {
        info += '**Built-in Security Features:**\n'
        frameworkDetection.primary.securityFeatures.forEach(
          (feature: string) => {
            info += `- ${feature}\n`
          }
        )
        info += '\n'
      }
    }

    if (protection.protected) {
      info += `**⚠️ IMPORTANT: ${protection.framework} provides built-in protection for ${cweId}**\n`
      info += `Protection: ${protection.protection}\n\n`
      info += `**This significantly reduces the likelihood of this being a true vulnerability.**\n`
      info += `Lower your confidence score if the framework's protection is being used correctly.\n`
    }

    return info
  }

  /**
   * Builds CWE-specific detection guidance section for prompt
   */
  private buildCWEGuidance(cwePrompt: any | null, language: string): string {
    if (!cwePrompt) {
      return ''
    }

    // Get language-specific guidance if available
    const langKey = language.toLowerCase()
    const langGuidance = cwePrompt.languageSpecific?.[langKey] || ''

    return `

## CWE-Specific Detection Guidance

**Category:** ${cwePrompt.category}

${cwePrompt.detectionGuidance}

### True Positive Patterns (Look for these)
${cwePrompt.truePositivePatterns.map((p: string) => `- ${p}`).join('\n')}

### False Positive Patterns (Safe code that may trigger detection)
${cwePrompt.falsePositivePatterns.map((p: string) => `- ${p}`).join('\n')}

${langGuidance ? `### Language-Specific (${language})\n${langGuidance}\n` : ''}

### Severity Guidelines
${cwePrompt.severityGuidelines}

### Confidence Scoring Guidelines
${cwePrompt.confidenceGuidelines}

### Recommended Remediation
${cwePrompt.remediationGuidance}
`
  }

  /**
   * Builds CVE context section for prompt
   */
  private buildCVEContext(context: LLMAnalysisContext): string {
    if (!context.cveContext || context.cveContext.length === 0) {
      return ''
    }

    const cveList = context.cveContext
      .map((cve, idx) => {
        const body = [
          `Similarity: ${(cve.similarity * 100).toFixed(0)}%`,
          cve.description,
          `CVSS: ${cve.cvssScore || 'N/A'}${cve.cisaKev ? ' | CISA KEV' : ''}${cve.hasKnownExploit ? ' | Known Exploit' : ''}`,
          `Framework: ${cve.framework || 'N/A'}`,
        ].join('\n')
        return `${idx + 1}. ${wrapCveRecord(cve.id, body)}`
      })
      .join('\n')

    return `

## Similar Known Vulnerabilities (CVE Context)
${cveList}

**Note:** Cite only CVE ids that appear in these cve_record tags. If this section is empty, relatedCVEs must be [].`
  }

  /**
   * Builds FP / sanitizer RAG context (advisory only — never auto-suppress).
   */
  private buildFpRagContext(context: LLMAnalysisContext): string {
    const fp = context.fpRagContext
    if (
      !fp ||
      (fp.fpPatterns.length === 0 && fp.knownSanitizers.length === 0)
    ) {
      return ''
    }

    const patterns =
      fp.fpPatterns.length > 0
        ? fp.fpPatterns.map((p, i) => `${i + 1}. ${p}`).join('\n')
        : 'None'
    const sanitizers =
      fp.knownSanitizers.length > 0
        ? fp.knownSanitizers.map((s, i) => `${i + 1}. ${s}`).join('\n')
        : 'None'

    return (
      '\n' +
      wrapAdvisory(
        [
          'Known FP patterns for this CWE/snippet:',
          patterns,
          'Known sanitizers / trusted checks:',
          sanitizers,
        ].join('\n')
      )
    )
  }

  /**
   * Extracts code snippet around vulnerability line
   */
  private extractSnippet(
    code: string,
    targetLine: number,
    contextLines: number
  ): string {
    const lines = code.split('\n')
    const start = Math.max(0, targetLine - contextLines - 1)
    const end = Math.min(lines.length, targetLine + contextLines)

    return lines
      .slice(start, end)
      .map((line, idx) => {
        const lineNum = start + idx + 1
        const marker = lineNum === targetLine ? '>>> ' : '    '
        return `${marker}${lineNum.toString().padStart(4, ' ')} | ${line}`
      })
      .join('\n')
  }

  /**
   * Formats data flow path for prompt
   */
  private formatDataFlowPath(taintFlow: {
    source: string
    sink: string
    pathLength: number
    sanitized: boolean
    sanitizers: string[]
  }): string {
    if (taintFlow.pathLength === 0) {
      return 'Direct flow'
    }

    let flow = `${taintFlow.source} → (${taintFlow.pathLength} steps)`

    if (taintFlow.sanitized && taintFlow.sanitizers.length > 0) {
      flow += ` → [${taintFlow.sanitizers.join(', ')}] → ${taintFlow.sink}`
    } else {
      flow += ` → ${taintFlow.sink}`
    }

    return flow
  }

  /**
   * Sanitizes a raw LLM completion into a parseable JSON payload:
   * strips markdown code fences (any language tag, anywhere in the string),
   * slices to the outermost {...} object, then escapes any literal control
   * characters found inside string literals (LLMs frequently emit raw
   * newlines inside `explanation`/`remediation` string values, which is
   * invalid JSON even though the fence-stripped text otherwise looks fine).
   */
  private sanitizeAndExtractJson(response: string): string {
    return sanitizeAndExtractJson(response)
  }

  /**
   * Parses LLM JSON response. Throws on failure — callers must treat a
   * parse failure as "Stage-2 unavailable for this finding" and fall back
   * to Stage-1 (deterministic) confidence rather than fabricating a verdict,
   * since silently injecting a fake high-confidence "vulnerable" result lets
   * genuine false positives bypass the LLM FP filter undetected.
   */
  private parseLLMResponse(response: string): LLMResponse {
    return parseLlmJsonResponse(response)
  }

  /**
   * Adjusts severity based on confidence and LLM assessment
   */
  private adjustSeverity(
    originalSeverity: string,
    confidence: number,
    isVulnerable: boolean
  ): 'critical' | 'high' | 'medium' | 'low' {
    if (!isVulnerable || confidence < 30) {
      return 'low'
    }

    if (confidence < 50 && originalSeverity === 'critical') {
      return 'high'
    }

    if (confidence < 70 && originalSeverity === 'high') {
      return 'medium'
    }

    return originalSeverity as 'critical' | 'high' | 'medium' | 'low'
  }

  /**
   * Generates cache key for response caching
   */
  private getCacheKey(issue: EnhancedSecurityIssue, code: string): string {
    const snippet = this.extractSnippet(code, issue.line, 2)
    return `${issue.type}-${issue.cweId}-${issue.line}-${snippet.substring(0, 50)}`
  }

  /**
   * Clears response cache
   */
  clearCache(): void {
    this.responseCache.clear()
  }

  /**
   * Gets cache size
   */
  getCacheSize(): number {
    return this.responseCache.size
  }
}
