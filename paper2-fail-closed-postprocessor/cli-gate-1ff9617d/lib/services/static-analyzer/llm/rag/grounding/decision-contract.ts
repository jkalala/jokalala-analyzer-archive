/**
 * Fail-safe adjudication. A degraded Stage-2 path annotates a static finding.
 * It does not remove one. Suppression requires local safety evidence and a
 * trusted policy approval, and the reason is logged.
 */

import { emitRagTelemetry } from './telemetry'

export type DegradedPath =
  | 'unparseable'
  | 'empty_retrieval'
  | 'low_confidence'
  | 'budget_exhaustion'
  | 'timeout'
  | 'unavailable'

export interface SuppressionAuthorization {
  localSafetyEvidence: boolean
  policyApproved: boolean
  reason: string
}

/**
 * An approval the host supplies from outside the candidate tree.
 * This module does not read a file. A list loaded from the pull request
 * is not a trusted-base approval.
 */
export interface TrustedSuppressionApproval {
  cweId: string
  path: string
  line: number
  reason: string
}

export interface LocalSafetyInput {
  cweId?: string
  path?: string
  line?: number
  sanitized?: boolean
  sanitizers?: string[]
  approvals?: readonly TrustedSuppressionApproval[] | null
}

function normalizePath(value: string): string {
  return value.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '')
}

/**
 * Stage-1 sanitizer flags only. Model JSON is not an input.
 * Both flags are required: a sanitizer name with no sanitized bit is not evidence.
 */
export function localSafetyEvidence(input: LocalSafetyInput): boolean {
  if (input.sanitized !== true) return false
  return (input.sanitizers || []).some(name => name.trim().length > 0)
}

/**
 * Exact match on CWE, path, and line against the host list.
 * Returns null when the list is missing or no row matches.
 */
export function matchingApproval(
  input: LocalSafetyInput
): TrustedSuppressionApproval | null {
  const cwe = (input.cweId || '').trim().toUpperCase()
  const file = normalizePath(input.path || '')
  if (!cwe || !file || !input.line || input.line < 1) return null
  for (const approval of input.approvals || []) {
    if ((approval.cweId || '').trim().toUpperCase() !== cwe) continue
    if (normalizePath(approval.path || '') !== file) continue
    if (approval.line !== input.line) continue
    if (approval.reason.trim().length === 0) continue
    return approval
  }
  return null
}

/**
 * The only constructor used by the post-processor.
 * Null unless Stage-1 recorded a sanitizer and the host list names this finding.
 */
export function deriveSuppressionRecord(
  input: LocalSafetyInput
): SuppressionAuthorization | null {
  const approval = matchingApproval(input)
  if (!approval || !localSafetyEvidence(input)) return null
  return {
    localSafetyEvidence: true,
    policyApproved: true,
    reason: approval.reason.trim(),
  }
}

export function authorizeSuppression(
  request: SuppressionAuthorization
): boolean {
  const reason = request.reason.trim()
  const authorized =
    request.localSafetyEvidence === true &&
    request.policyApproved === true &&
    reason.length > 0
  emitRagTelemetry({
    level: authorized ? 'info' : 'warn',
    message: authorized ? 'suppression_authorized' : 'suppression_refused',
    suppression_authorized: authorized,
    suppression_reason: reason || 'missing',
    local_safety_evidence: request.localSafetyEvidence === true,
    policy_approved: request.policyApproved === true,
  })
  return authorized
}

/**
 * The only predicate that may remove a finding.
 * A degraded path, a keep-finding flag, or a missing record returns false
 * before the authorization booleans are consulted.
 * Local safety and policy approval are booleans on that record.
 * The post-processor builds the record with deriveSuppressionRecord.
 * This function does not read model JSON.
 */
export function suppressionAllowed(input: {
  degraded: boolean
  keepFinding: boolean
  suppression?: SuppressionAuthorization | null
}): boolean {
  if (input.degraded || input.keepFinding || input.suppression == null) {
    return false
  }
  return authorizeSuppression(input.suppression)
}

/** A drop token. Only mintRemovalCapability inserts one into the live set. */
export interface RemovalCapability {
  findingKey: string
  reason: string
}

const mintedRemovals = new WeakSet<object>()

export function findingRemovalKey(issue: {
  cweId?: string
  cwe?: string
  line?: number
  filePath?: string
}): string {
  const cwe = (issue.cweId || issue.cwe || '').trim().toUpperCase()
  const file = normalizePath(issue.filePath || '')
  return `${cwe}|${file}|${issue.line ?? 0}`
}

/**
 * Mints a capability only when suppressionAllowed is true.
 * A plain object with the same fields is not in the live set.
 */
export function mintRemovalCapability(
  input: {
    degraded: boolean
    keepFinding: boolean
    suppression?: SuppressionAuthorization | null
  },
  findingKey: string
): RemovalCapability | null {
  if (!suppressionAllowed(input) || findingKey.length === 0) return null
  const capability: RemovalCapability = {
    findingKey,
    reason: input.suppression?.reason.trim() || '',
  }
  mintedRemovals.add(capability)
  return capability
}

/** True only for a capability this module minted for this finding. */
export function mayDropFinding(
  capability: RemovalCapability | null | undefined,
  findingKey: string
): boolean {
  if (!capability || !mintedRemovals.has(capability)) return false
  return capability.findingKey === findingKey
}

export function degradedPathFor(input: {
  llmStatus: 'SUCCESS' | 'FALLBACK' | 'SKIPPED'
  fallbackReason?: string
  confidence: number
  threshold: number
  emptyRetrieval?: boolean
}): DegradedPath | null {
  if (input.llmStatus === 'FALLBACK') {
    if (input.fallbackReason === 'PARSE_FAILURE') return 'unparseable'
    if (input.fallbackReason === 'TIMEOUT_ERROR') return 'timeout'
    if (input.fallbackReason === 'AUTH_OR_QUOTA_ERROR')
      return 'budget_exhaustion'
    return 'unavailable'
  }
  if (input.emptyRetrieval) return 'empty_retrieval'
  if (input.confidence < input.threshold) return 'low_confidence'
  return null
}
