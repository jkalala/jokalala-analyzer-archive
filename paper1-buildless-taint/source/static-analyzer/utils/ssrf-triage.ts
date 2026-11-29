/**
 * SSRF (CWE-918) exploitability triage for TypeScript / Node.js.
 *
 * Generic rules: separates trusted configuration taint (process.env, static URLs)
 * from user-controlled destination taint (request params, webhook URLs).
 */

import type { EnhancedSecurityIssue, Severity } from '../types'
import { linesAround } from './safe-twin-suppressions'
import {
  hasUserControlledInput,
  hasWebhookSsrfVector,
  hasPathTraversalBypassRisk,
  isEnvConfiguredOutboundRequest,
  userControlsHostOrScheme,
  userControlsPathOrQueryOnly,
} from './ssrf-patterns'

export type SsrfTriageClassification =
  | 'CONFIGURATION_NOISE'
  | 'CONFIRMED_HOST_CONTROL'
  | 'CONFIRMED_PATH_PROXY'
  | 'OPERATIONAL_SMELL'

export interface SsrfTriageResult {
  classification: SsrfTriageClassification
  suppress: boolean
  confidence: number
  severity: Severity
  context: string
  exploitability: string
  remediation: string
}

export interface SsrfTriageOptions {
  includeConfigurationNoise?: boolean
}

export {
  TRUSTED_SSRF_BASE_PATTERNS,
  USER_SSRF_INPUT_PATTERNS,
  hasTrustedBaseUrl,
  hasUserControlledInput,
  userControlsHostOrScheme,
  isEnvConfiguredOutboundRequest,
} from './ssrf-patterns'

export function isSsrfIssue(issue: EnhancedSecurityIssue): boolean {
  const cwe = (issue.cweId || issue.cwe || '').toUpperCase()
  const type = (issue.type || issue.title || '').toLowerCase()
  return cwe.includes('918') || type.includes('ssrf')
}

export function windowForSsrfTriage(
  code: string,
  line: number,
  matchedText?: string
): string {
  const { window } = linesAround(code, line, 25, 15)
  if (matchedText && !window.includes(matchedText)) {
    return `${window}\n${matchedText}`
  }
  return window
}

export function triageSsrfFinding(
  code: string,
  line: number,
  options: SsrfTriageOptions = {},
  matchedText?: string
): SsrfTriageResult {
  const window = windowForSsrfTriage(code, line, matchedText)
  const includeNoise = options.includeConfigurationNoise === true

  if (hasWebhookSsrfVector(window) || userControlsHostOrScheme(window)) {
    return {
      classification: 'CONFIRMED_HOST_CONTROL',
      suppress: false,
      confidence: 92,
      severity: 'critical',
      context:
        'User-controlled destination host or scheme allows arbitrary SSRF.',
      exploitability:
        'Attacker can supply any http(s) URL or scheme to reach internal services, cloud metadata (169.254.169.254), or file handlers.',
      remediation:
        'Reject user-supplied hosts/schemes. Allowlist trusted domains, block RFC1918/link-local ranges, and disable redirects. Never pass request-derived URLs directly to fetch/axios.',
    }
  }

  if (hasPathTraversalBypassRisk(window)) {
    return {
      classification: 'CONFIRMED_PATH_PROXY',
      suppress: false,
      confidence: 78,
      severity: 'medium',
      context:
        'Dynamic path concatenation on a configured base URL may bypass boundaries via ../ or scheme injection.',
      exploitability:
        'Path segments like ../../admin or //evil.com appended to a trusted base can escape the intended route.',
      remediation:
        'Reject .. segments, validate paths with an allowlist, and use new URL(relativePath, trustedBase) instead of string concatenation.',
    }
  }

  if (userControlsPathOrQueryOnly(window)) {
    return {
      classification: 'CONFIRMED_PATH_PROXY',
      suppress: false,
      confidence: 72,
      severity: 'medium',
      context:
        'Internal proxy accepts dynamic path or query parameters on a fixed host.',
      exploitability:
        'Host is operator-configured, but attacker controls path/query and may reach unintended backend routes or internal resources.',
      remediation:
        'Validate path/query parameters with an allowlist before the outbound request; avoid raw template concatenation of req.query or req.params.',
    }
  }

  if (isEnvConfiguredOutboundRequest(window)) {
    return {
      classification: 'CONFIGURATION_NOISE',
      suppress: !includeNoise,
      confidence: 15,
      severity: 'low',
      context:
        'Fixed outbound request using environment configuration or static base URL — not actionable SSRF.',
      exploitability:
        'Destination host/scheme comes from process.env or a static literal. No request taint reaches the host in this span.',
      remediation:
        'No SSRF remediation required for this call site. Document trusted URL sources in a shared HTTP client module.',
    }
  }

  if (
    /\b(?:fetch|axios\.(?:get|post))\s*\(\s*[A-Za-z_$][\w$]*\s*[,)]/.test(
      window
    ) &&
    !hasUserControlledInput(window)
  ) {
    return {
      classification: 'OPERATIONAL_SMELL',
      suppress: !includeNoise,
      confidence: 25,
      severity: 'low',
      context:
        'Variable URL fetch without visible user input — review manually; may be internal service wiring.',
      exploitability:
        'Static analysis cannot prove user taint. If the variable is populated from request data elsewhere, SSRF may still apply.',
      remediation:
        'Centralize outbound HTTP in one module, document trusted URL sources, and add host allowlisting if any caller accepts external URLs.',
    }
  }

  if (hasUserControlledInput(window)) {
    return {
      classification: 'CONFIRMED_PATH_PROXY',
      suppress: false,
      confidence: 65,
      severity: 'medium',
      context: 'User input incorporated into outbound HTTP request.',
      exploitability:
        'Review whether user input affects host, path, or query. Path-only control is lower risk than host control but may still reach unintended resources.',
      remediation:
        'Validate path/query parameters with an allowlist; block private IP ranges if the host can ever be influenced.',
    }
  }

  return {
    classification: 'CONFIGURATION_NOISE',
    suppress: !includeNoise,
    confidence: 15,
    severity: 'low',
    context: 'No user-controlled URL taint detected in local window.',
    exploitability:
      'Not exploitable as SSRF based on visible taint in this span.',
    remediation:
      'No action required unless taint originates outside the analyzed window.',
  }
}

export interface ApplySsrfTriageResult {
  kept: EnhancedSecurityIssue[]
  suppressed: EnhancedSecurityIssue[]
}

export function applySsrfTriageToIssues(
  issues: EnhancedSecurityIssue[],
  code: string,
  options: SsrfTriageOptions = {}
): ApplySsrfTriageResult {
  const kept: EnhancedSecurityIssue[] = []
  const suppressed: EnhancedSecurityIssue[] = []

  for (const issue of issues) {
    if (!isSsrfIssue(issue)) {
      kept.push(issue)
      continue
    }
    // A detector that followed user input to the request (Java taint) has
    // already decided; the heuristics below look for JS idioms (req.query,
    // process.env) and would call a Java @RequestParam "configuration noise".
    if (issue.additionalInfo?.taintConfirmed === true) {
      kept.push(issue)
      continue
    }

    const triage = triageSsrfFinding(code, issue.line, options, issue.pattern)

    if (triage.suppress) {
      suppressed.push({
        ...issue,
        confidence: triage.confidence,
        severity: triage.severity,
        tags: [
          ...(issue.tags || []),
          'ssrf-triage',
          triage.classification.toLowerCase(),
        ],
        additionalInfo: {
          ...(issue.additionalInfo || {}),
          ssrfTriage: triage,
          suppressedReason: triage.classification,
        },
      })
      continue
    }

    kept.push({
      ...issue,
      severity: triage.severity,
      confidence: triage.confidence,
      description: issue.description?.includes(triage.context)
        ? issue.description
        : `${issue.description} — ${triage.context}`,
      recommendation: triage.remediation,
      tags: [
        ...(issue.tags || []),
        'ssrf-triage',
        triage.classification.toLowerCase(),
      ],
      additionalInfo: {
        ...(issue.additionalInfo || {}),
        ssrfTriage: triage,
        exploitability: triage.exploitability,
      },
      falsePositiveLikelihood:
        triage.classification === 'CONFIGURATION_NOISE' ? 0.85 : 0.15,
    })
  }

  return { kept, suppressed }
}
