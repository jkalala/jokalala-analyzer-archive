/**
 * CVE citation guard.
 * The model may name only ids that were injected into the prompt.
 * A miss is not a false positive, and a synthetic neighbor is never a CVE id.
 */

import { emitRagTelemetry } from './telemetry'

export const CVE_ID_PATTERN = /^CVE-\d{4}-\d{4,}$/i

export const SYNTHETIC_CONFIDENCE_CAP = 0.4 as const

export interface FallbackSignal {
  confidenceCap: typeof SYNTHETIC_CONFIDENCE_CAP
  source: 'synthetic'
}

export interface JudgeModelOutput {
  confidence: number
  isVulnerable: boolean
  explanation: string
  reasoning: string[]
  remediation?: string
  relatedCVEs: string[]
}

export interface CitationSettlement {
  relatedCVEs: string[]
  status: 'active'
  shouldSuppress: boolean
  isVulnerable: boolean
  fallbackSignal?: FallbackSignal
  strippedHallucinatedCves: number
  injectionRejected: boolean
  keepFinding: boolean
}

export function isRealCveId(value: string): boolean {
  return CVE_ID_PATTERN.test(value.trim())
}

export function normalizeCveId(value: string): string {
  return value.trim().toUpperCase()
}

/**
 * Strict judge schema. Unknown CVE-shaped strings are kept for the citation
 * filter; this parser does not invent ids and does not accept non-objects.
 */
export function parseJudgeSchema(
  raw: unknown
): { ok: true; value: JudgeModelOutput } | { ok: false; error: string } {
  let value = raw
  if (typeof value === 'string') {
    try {
      value = JSON.parse(value)
    } catch {
      return { ok: false, error: 'judge output is not valid JSON' }
    }
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return { ok: false, error: 'judge output must be a JSON object' }
  }
  const rec = value as Record<string, unknown>
  const confidence = rec.confidence
  if (typeof confidence !== 'number' || !Number.isFinite(confidence)) {
    return { ok: false, error: 'confidence must be a number' }
  }
  if (confidence < 0 || confidence > 100) {
    return { ok: false, error: 'confidence must be between 0 and 100' }
  }
  if (typeof rec.isVulnerable !== 'boolean') {
    return { ok: false, error: 'isVulnerable must be a boolean' }
  }
  if (typeof rec.explanation !== 'string' || !rec.explanation.trim()) {
    return { ok: false, error: 'explanation must be a non-empty string' }
  }
  let reasoning: string[] = []
  if (rec.reasoning !== undefined) {
    if (
      !Array.isArray(rec.reasoning) ||
      rec.reasoning.some(x => typeof x !== 'string')
    ) {
      return { ok: false, error: 'reasoning must be an array of strings' }
    }
    reasoning = rec.reasoning
  }
  let relatedCVEs: string[] = []
  if (rec.relatedCVEs !== undefined) {
    if (
      !Array.isArray(rec.relatedCVEs) ||
      rec.relatedCVEs.some(x => typeof x !== 'string')
    ) {
      return { ok: false, error: 'relatedCVEs must be an array of strings' }
    }
    relatedCVEs = rec.relatedCVEs
  }
  return {
    ok: true,
    value: {
      confidence,
      isVulnerable: rec.isVulnerable,
      explanation: rec.explanation,
      reasoning,
      ...(typeof rec.remediation === 'string'
        ? { remediation: rec.remediation }
        : {}),
      relatedCVEs,
    },
  }
}

export function syntheticFallbackSignal(): FallbackSignal {
  return { confidenceCap: SYNTHETIC_CONFIDENCE_CAP, source: 'synthetic' }
}

/** Real CVE ids injected for this finding. SYNTH-* neighbors are not citable. */
export function groundableCveIds(
  issue: { cveMatches?: Array<{ id?: string }> },
  context: { cveContext?: Array<{ id?: string }> }
): string[] {
  const source = Array.isArray(issue.cveMatches)
    ? issue.cveMatches
    : Array.isArray(context.cveContext)
      ? context.cveContext
      : []
  return source.map(item => item.id || '').filter(isRealCveId)
}

/**
 * Intersect cited ids with the ids actually injected.
 * Zero retrieved ids → relatedCVEs [] and the finding stays active.
 * Synthetic fallback is metadata only. No CVE-YYYY-NNNN string is minted.
 */
export function settleCveCitation(options: {
  cited?: string[]
  retrievedIds: string[]
  syntheticFallback?: boolean
  modelIsVulnerable?: boolean
}): CitationSettlement {
  const allowed = new Set(
    options.retrievedIds.filter(isRealCveId).map(normalizeCveId)
  )
  const cited = (options.cited || []).map(normalizeCveId)
  const kept: string[] = []
  let stripped = 0
  for (const id of cited) {
    if (!isRealCveId(id) || !allowed.has(id)) {
      stripped += 1
      continue
    }
    if (!kept.includes(id)) kept.push(id)
  }
  if (stripped > 0) {
    emitRagTelemetry({ stripped_hallucinated_cves: stripped })
  }

  const emptyRetrieval = allowed.size === 0
  const useSynthetic = emptyRetrieval || options.syntheticFallback === true
  return {
    relatedCVEs: emptyRetrieval ? [] : kept,
    status: 'active',
    shouldSuppress: false,
    isVulnerable: emptyRetrieval ? true : options.modelIsVulnerable !== false,
    ...(useSynthetic && emptyRetrieval
      ? { fallbackSignal: syntheticFallbackSignal() }
      : {}),
    strippedHallucinatedCves: stripped,
    injectionRejected: false,
    keepFinding: emptyRetrieval,
  }
}
