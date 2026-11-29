/**
 * Entropy + keyword-context secret detector.
 *
 * Catches hardcoded secrets that don't match a known vendor prefix (no
 * "sk_live_"/"AKIA" etc.) by scoring quoted string literals for randomness
 * and requiring proximity to a secret-shaped identifier before flagging.
 * Runs as a bespoke pass alongside the `jokalala.secrets` rule pack — pure
 * JSON regex rules can't express entropy math or a continuous confidence
 * formula (same reasoning that keeps `jokalala.ai-code` out of RuleEngine).
 */

import type { Severity } from '../types'
import { calculateEntropy } from './entropy'

export type KeywordTier = 'A' | 'B' | 'C'

export interface EntropySecretHit {
  line: number
  column: number
  endLine: number
  endColumn: number
  matchedTextRedacted: string
  entropy: number
  entropyNormalized: number
  charset: string
  keyword: { term: string; tier: KeywordTier; distance: number }
  confidence: number
  severity: Severity
}

const CANDIDATE_RE =
  /['"]([A-Za-z0-9+/=\-_]{20,})['"]|`([A-Za-z0-9+/=\-_]{20,})`/g
const PATH_OR_URL_RE = /^[/\\]|^https?:\/\/|^\.\//i
/** Env / config identifier names — not secret *values*. */
const SCREAMING_SNAKE_RE = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/
const ENV_LOOKUP_PARAM_RE =
  /(?:process\.env|getenv|getEnv(?:Var|ironmentVariable)?|env(?:Config)?\.get|config\.get(?:Env)?)\s*[\[(]\s*$/i
const ENV_HELPER_CALL_RE =
  /\b(?:getEnvVar|getEnv|requireEnv|readEnv|envVar|lookupEnv)\s*\(\s*(?:['"`][^'"`]*['"`]\s*,\s*)?$/i
/** Jackson/Gson-style (de)serialization annotations - their string argument
 * is a JSON property *name*, not a secret value, even when it happens to
 * contain a secret-shaped word like "PrivateKey" or "Secret". */
const SERIALIZATION_ANNOTATION_RE =
  /@(?:JsonProperty|JsonAlias|JsonGetter|JsonSetter|SerializedName)\s*\(\s*$/

const MIN_ENTROPY = 3.5
const MAX_ENTROPY = 6.0
const KEYWORD_WINDOW = 50

// Tier A: highest-risk identifiers — service-role/private-key material.
const TIER_A_RE = /SERVICE[_-]?ROLE|PRIVATE[_-]?KEY/i
// Tier B: standard secret-shaped identifiers/assignments.
const TIER_B_RE =
  /[A-Za-z_][A-Za-z0-9_]*(?:_SECRET|_TOKEN|_KEY|_PASSWORD)\b|\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|password)\s*[:=]/i
// Tier C: loose keyword anywhere nearby (ported from the original heuristic).
const TIER_C_RE = /(?:secret|key|token|password|credential|auth|api)/i

const TIER_WEIGHT: Record<KeywordTier, number> = { A: 1.0, B: 0.75, C: 0.5 }

const FP_INDICATORS = [
  /example/i,
  /placeholder/i,
  /dummy/i,
  /test/i,
  /sample/i,
  /fixture/i,
  /mock/i,
  /challenge/i,
  /juiceshop/i,
  /lorem/i,
  /xxx+/i,
  /\*{3,}/,
  /changeme/i,
  /your[-_]?/i,
]

/** Minimum confidence for loose Tier-C keyword hits (e.g. bare "key"/"auth"). */
const TIER_C_MIN_CONFIDENCE = 0.75

function isFalsePositive(value: string): boolean {
  return FP_INDICATORS.some(re => re.test(value))
}

/**
 * High-entropy SCREAMING_SNAKE strings passed as env-var *names* (e.g.
 * process.env['NEXT_PUBLIC_PADDLE_CLIENT_TOKEN_PRODUCTION'] or
 * getEnvVar('HMAC_SECRET', …)) are identifiers, not secret values.
 */
export function isEnvVarNameIdentifier(
  code: string,
  matchStart: number,
  value: string
): boolean {
  if (!SCREAMING_SNAKE_RE.test(value)) return false
  const before = code.slice(Math.max(0, matchStart - 80), matchStart)
  if (ENV_LOOKUP_PARAM_RE.test(before) || ENV_HELPER_CALL_RE.test(before)) {
    return true
  }
  // getEnvVar(name, name) / Object keys that are clearly env identifiers
  if (/\b(?:envVar|envKey|envName|key|name)\s*[:=]\s*$/i.test(before)) {
    return true
  }
  if (
    /\(\s*(?:['"`][^'"`]*['"`]\s*,\s*)?$/.test(before) &&
    /\b(?:getEnv|requireEnv|env)\w*\s*$/i.test(before.replace(/\(\s*$/, ''))
  ) {
    return true
  }
  return false
}

/** True when the candidate string is a (de)serialization annotation's
 * property-name argument, e.g. `@JsonProperty("complianceSigningPrivateKey")`. */
export function isSerializationAnnotationArgument(
  code: string,
  matchStart: number
): boolean {
  const before = code.slice(Math.max(0, matchStart - 40), matchStart)
  return SERIALIZATION_ANNOTATION_RE.test(before)
}

function redactSecret(value: string): string {
  if (value.length <= 8) return '*'.repeat(value.length)
  return `${value.slice(0, 4)}${'*'.repeat(Math.min(value.length - 8, 24))}${value.slice(-4)}`
}

function findKeyword(
  code: string,
  matchStart: number,
  matchEnd: number
): { term: string; tier: KeywordTier; distance: number } | null {
  const windowStart = Math.max(0, matchStart - KEYWORD_WINDOW)
  const windowEnd = Math.min(code.length, matchEnd + KEYWORD_WINDOW)
  const before = code.slice(windowStart, matchStart)
  const after = code.slice(matchEnd, windowEnd)

  for (const [tier, re] of [
    ['A', TIER_A_RE],
    ['B', TIER_B_RE],
    ['C', TIER_C_RE],
  ] as const) {
    const beforeMatch = re.exec(before)
    const afterMatch = re.exec(after)
    // Distance = characters between the keyword match and the candidate string.
    const beforeDistance =
      beforeMatch != null
        ? before.length - (beforeMatch.index + beforeMatch[0].length)
        : null
    const afterDistance = afterMatch != null ? afterMatch.index : null

    if (beforeDistance === null && afterDistance === null) continue
    if (
      beforeDistance !== null &&
      (afterDistance === null || beforeDistance <= afterDistance)
    ) {
      return {
        term: beforeMatch![0],
        tier,
        distance: Math.max(0, beforeDistance),
      }
    }
    return {
      term: afterMatch![0],
      tier,
      distance: Math.max(0, afterDistance as number),
    }
  }
  return null
}

function lineColumnAt(
  code: string,
  offset: number
): { line: number; column: number } {
  const before = code.slice(0, offset)
  const lastNewline = before.lastIndexOf('\n')
  const line = before.split('\n').length
  const column = offset - lastNewline - 1
  return { line, column }
}

function clamp(n: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, n))
}

function computeConfidence(
  bits: number,
  value: string,
  keyword: { tier: KeywordTier; distance: number }
): number {
  const entropyTerm = clamp((bits - 3.0) / 2.5, 0, 1)
  const keywordScore =
    TIER_WEIGHT[keyword.tier] *
    clamp(1 - keyword.distance / KEYWORD_WINDOW, 0, 1)
  const lengthTerm = clamp((value.length - 20) / 40, 0, 1)
  const uniqueChars = new Set(value).size
  const diversityTerm = clamp(uniqueChars / value.length, 0, 1)

  const confidence =
    0.35 +
    0.2 * entropyTerm +
    0.2 * keywordScore +
    0.1 * lengthTerm +
    0.1 * diversityTerm
  return clamp(confidence, 0, 0.95)
}

function severityFor(
  keyword: { tier: KeywordTier },
  confidence: number
): Severity {
  if (keyword.tier === 'A') return 'high'
  if (keyword.tier === 'B') return confidence >= 0.6 ? 'high' : 'medium'
  return 'medium'
}

/**
 * Scan code for hardcoded secrets that no vendor-prefix regex would catch:
 * a high-entropy string literal near a secret-shaped identifier.
 */
export function detectEntropySecrets(code: string): EntropySecretHit[] {
  const hits: EntropySecretHit[] = []
  CANDIDATE_RE.lastIndex = 0

  let match: RegExpExecArray | null
  while ((match = CANDIDATE_RE.exec(code)) !== null) {
    const value = match[1] ?? match[2]
    if (!value) continue
    if (PATH_OR_URL_RE.test(value)) continue
    if (isFalsePositive(value)) continue

    const matchStart = match.index
    const matchEnd = match.index + match[0].length
    if (isEnvVarNameIdentifier(code, matchStart, value)) continue
    if (isSerializationAnnotationArgument(code, matchStart)) continue

    const { bits, normalized, charset } = calculateEntropy(value)
    if (bits < MIN_ENTROPY || bits > MAX_ENTROPY) continue

    const keyword = findKeyword(code, matchStart, matchEnd)
    if (!keyword) continue

    const confidence = computeConfidence(bits, value, keyword)
    // Tier C ("secret|key|token|…") matches too many non-secret identifiers in
    // local-pack scans (Juice Shop: 47 entropy-C hits). Keep A/B; only emit C
    // when confidence is clearly high.
    if (keyword.tier === 'C' && confidence < TIER_C_MIN_CONFIDENCE) continue
    // CamelCase / dotted property *names* next to high-entropy hashes are
    // usually IDs, not credentials (e.g. challengeKey: "aB3x…").
    if (
      keyword.tier === 'C' &&
      /(?:Id|Hash|Checksum|Digest|Nonce|Uuid|Slug)\b/i.test(keyword.term)
    ) {
      continue
    }
    const severity = severityFor(keyword, confidence)
    const start = lineColumnAt(code, matchStart)
    const end = lineColumnAt(code, matchEnd)

    hits.push({
      line: start.line,
      column: start.column,
      endLine: end.line,
      endColumn: end.column,
      matchedTextRedacted: redactSecret(value),
      entropy: bits,
      entropyNormalized: normalized,
      charset,
      keyword,
      confidence,
      severity,
    })
  }

  return hits
}
