/**
 * Stage-2 Precision Gate — deterministic DFG/triage filter before findings are emitted.
 *
 * Pipeline position: after comment suppressions + SSRF triage, before optional LLM.
 * Enriches each kept finding with mandatory precision metadata.
 */

import type { EnhancedSecurityIssue, Severity } from '../types'
import {
  meetsSeverityFloor,
  resolvePrecisionConfig,
  type PrecisionGateConfig,
  type PrecisionMode,
} from './precision-config'
import { shouldSuppressSafeTwin } from '../utils/safe-twin-suppressions'
import {
  calibrateSecretSeverity,
  classifyCwe117LogInjection,
  classifyCwe20ValidatedInput,
  classifyCwe22PathTraversal,
  classifyCwe352NextApiCsrf,
  classifyCwe400ReDos,
  classifyCwe778MissingLogging,
  classifyCwe79Xss,
  classifyCwe835RouteLoop,
  classifyCwe918PathOnly,
  classifyBenignStorageKeyName,
  classifyCwe95MlEval,
  classifyCwe1275SameSitePresent,
  classifyCwe613SessionExpiryPresent,
  classifyGuardedMath,
  classifyWeakRandomness,
  inferSinkKind,
  inferSourceKind,
  type Exploitability,
  type SinkKind,
  type SourceKind,
} from '../utils/fp-classifiers'

export interface PrecisionGateEnrichment {
  cwe: string
  severity: Severity
  confidence: number
  source_kind: SourceKind
  sink_kind: SinkKind
  exploitability: Exploitability
  fp_classifier_applied?: string
  why_not_fp?: string
}

export interface PrecisionGateResult {
  kept: EnhancedSecurityIssue[]
  suppressed: Array<{
    issue: EnhancedSecurityIssue
    classifierId: string
    reason: string
  }>
  enriched: number
}

export interface PrecisionGateOptions {
  mode?: PrecisionMode | string | null
  config?: Partial<PrecisionGateConfig>
  language?: string
  /** True when running offline/heuristic backend (CLI --offline) */
  offlineMode?: boolean
  /** Repo has a lockfile. Used only to suppress the unresolved-import heuristic. */
  hasLockfile?: boolean
  /** Source file path for path-aware classifiers */
  entryPath?: string
}

const UNRESOLVED_IMPORT_RULES = new Set([
  'ai-hallucinated-package-import',
  'ai-hallucinated-python-import',
])

function isUnresolvedImportHeuristic(issue: EnhancedSecurityIssue): boolean {
  const ruleId = issue.ruleId || issue.rule?.id || ''
  return UNRESOLVED_IMPORT_RULES.has(ruleId)
}

function secretRuleKey(ruleId?: string): string {
  if (!ruleId) return ''
  const slash = Math.max(ruleId.lastIndexOf('/'), ruleId.lastIndexOf(':'))
  return (slash >= 0 ? ruleId.slice(slash + 1) : ruleId).toLowerCase()
}

/** Pack rules in jokalala.secrets whose authored severity is critical. */
const CRITICAL_SECRET_RULES = new Set([
  'aws-access-key-id',
  'github-token',
  'slack-token',
  'stripe-secret-key',
  'private-key-block',
  'aws-secret-access-key',
  'connection-string-credentials',
])

function isCriticalSecretRule(issue: EnhancedSecurityIssue): boolean {
  return (
    CRITICAL_SECRET_RULES.has(secretRuleKey(issue.ruleId)) ||
    CRITICAL_SECRET_RULES.has(secretRuleKey(issue.rule?.id))
  )
}

function normalizeCwe(raw?: string): string {
  const c = (raw || '').trim()
  if (!c) return 'CWE-000'
  return c.toUpperCase().startsWith('CWE-') ? c.toUpperCase() : `CWE-${c}`
}

function normalizeConfidence(issue: EnhancedSecurityIssue): number {
  const raw =
    issue.confidence ??
    (issue.mlConfidence != null ? issue.mlConfidence / 100 : undefined) ??
    (issue.falsePositiveLikelihood != null
      ? 1 - issue.falsePositiveLikelihood
      : 0.75)
  return raw <= 1 ? raw : raw / 100
}

function applyClassifierForIssue(
  issue: EnhancedSecurityIssue,
  code: string,
  language?: string,
  entryPath?: string
): {
  suppress: boolean
  classifierId?: string
  whyNotFp?: string
  sourceKind?: SourceKind
  sinkKind?: SinkKind
  exploitability?: Exploitability
  severityOverride?: Severity
  confidenceOverride?: number
  downgrade?: boolean
} {
  const cwe = normalizeCwe(issue.cweId || issue.cwe)
  const cweNum = cwe.replace('CWE-', '')
  const line = issue.line || 1
  const type = issue.type || issue.title || ''
  const matched = issue.pattern || issue.codeSnippet

  const twin = shouldSuppressSafeTwin({
    code,
    line,
    cweId: cwe,
    type,
    matchedText: matched,
    language,
  })
  if (twin.suppress) {
    return {
      suppress: true,
      classifierId: `SAFE_TWIN_${(twin.reason || 'unknown').toUpperCase()}`,
    }
  }

  const classifiers: Array<() => ReturnType<typeof classifyCwe95MlEval>> = []

  if (cweNum === '95' || /eval|code.?inject/i.test(type)) {
    classifiers.push(() => classifyCwe95MlEval(code, line, matched))
  }
  if (cweNum === '22' || /path|traversal/i.test(type)) {
    classifiers.push(() => classifyCwe22PathTraversal(code, line))
  }
  if (cweNum === '330' || cweNum === '338' || /random/i.test(type)) {
    classifiers.push(() => classifyWeakRandomness(code, line, entryPath))
  }
  if (cweNum === '79' || /xss/i.test(type)) {
    classifiers.push(() => classifyCwe79Xss(code, line))
  }
  if (
    cweNum === '798' ||
    cweNum === '259' ||
    /secret|credential|hardcoded/i.test(type)
  ) {
    classifiers.push(() => classifyBenignStorageKeyName(code, line, matched))
    classifiers.push(() =>
      calibrateSecretSeverity(
        code,
        line,
        issue.description || issue.message,
        matched
      )
    )
  }
  if (cweNum === '117' || /log.?inject/i.test(type)) {
    classifiers.push(() => classifyCwe117LogInjection(code, line))
  }
  if (cweNum === '400' || /redos|catastrophic.?backtrack/i.test(type)) {
    classifiers.push(() => classifyCwe400ReDos(code, line))
  }
  if (cweNum === '20' || /input.?valid/i.test(type)) {
    classifiers.push(() => classifyCwe20ValidatedInput(code, line))
  }
  if (cweNum === '778' || /insufficient.?log|missing.?log/i.test(type)) {
    classifiers.push(() => classifyCwe778MissingLogging())
  }
  if (cweNum === '918' || /ssrf/i.test(type)) {
    classifiers.push(() => classifyCwe918PathOnly(code, line))
  }
  if (cweNum === '1275' || /samesite|cookie/i.test(type)) {
    classifiers.push(() => classifyCwe1275SameSitePresent(code, line))
  }
  if (cweNum === '613' || /session.?expir|insufficient.?session/i.test(type)) {
    classifiers.push(() => classifyCwe613SessionExpiryPresent(code, line))
  }

  classifiers.push(() => classifyGuardedMath(code, line))
  classifiers.push(() => classifyCwe352NextApiCsrf(code, line, entryPath))
  classifiers.push(() => classifyCwe835RouteLoop(code, line, entryPath))

  for (const run of classifiers) {
    const decision = run()
    if (!decision) continue
    if (decision.suppress) {
      return {
        suppress: true,
        classifierId: decision.classifierId,
      }
    }
    if (
      decision.severityOverride ||
      decision.confidenceOverride != null ||
      decision.whyNotFp ||
      decision.downgrade
    ) {
      return {
        suppress: false,
        classifierId: decision.classifierId,
        whyNotFp: decision.whyNotFp,
        sourceKind: decision.sourceKind,
        sinkKind: decision.sinkKind,
        exploitability: decision.exploitability,
        severityOverride: decision.severityOverride as Severity | undefined,
        confidenceOverride: decision.confidenceOverride,
        downgrade: decision.downgrade,
      }
    }
  }

  return { suppress: false }
}

function buildEnrichment(
  issue: EnhancedSecurityIssue,
  code: string,
  classifierResult: ReturnType<typeof applyClassifierForIssue>
): PrecisionGateEnrichment {
  const cwe = normalizeCwe(issue.cweId || issue.cwe)
  const confidence =
    classifierResult.confidenceOverride ?? normalizeConfidence(issue)
  const sourceKind =
    classifierResult.sourceKind ?? inferSourceKind(code, issue.line || 1)
  const sinkKind =
    classifierResult.sinkKind ??
    inferSinkKind(issue.cweId || issue.cwe, issue.type || issue.title)

  let severity = (classifierResult.severityOverride ||
    issue.severity ||
    'medium') as Severity

  let exploitability: Exploitability =
    classifierResult.exploitability ??
    (confidence >= 0.85 ? 'high' : confidence >= 0.6 ? 'medium' : 'low')

  if (sourceKind === 'env_var' && sinkKind === 'network_request') {
    exploitability = 'none'
  }

  return {
    cwe,
    severity,
    confidence,
    source_kind: sourceKind,
    sink_kind: sinkKind,
    exploitability,
    fp_classifier_applied: classifierResult.classifierId,
    why_not_fp: classifierResult.whyNotFp,
  }
}

/**
 * Apply Stage-2 precision gate to candidate findings.
 */
export function applyPrecisionGate(
  issues: EnhancedSecurityIssue[],
  code: string,
  options: PrecisionGateOptions = {}
): PrecisionGateResult {
  const config = resolvePrecisionConfig(options.mode, options.config)
  const kept: EnhancedSecurityIssue[] = []
  const suppressed: PrecisionGateResult['suppressed'] = []
  let enriched = 0

  for (const issue of issues) {
    const cwe = normalizeCwe(issue.cweId || issue.cwe)

    if (
      !config.cwe1104Enabled &&
      isUnresolvedImportHeuristic(issue) &&
      options.hasLockfile !== false
    ) {
      suppressed.push({
        issue,
        classifierId: 'CWE1104_LOCKFILE_RESOLVED',
        reason:
          'Unresolved-import heuristic suppressed because a lockfile is present. This does not decide that a component is maintained.',
      })
      continue
    }

    if (!config.stage2FpFilter) {
      kept.push(issue)
      continue
    }

    // Proven value-by-value by the Java servlet flow pass (constants folded,
    // sanitizers applied, helper calls bound). The classifiers below judge by
    // line proximity and would only re-introduce false negatives here.
    if (
      (issue.additionalInfo as { servletFlow?: boolean } | undefined)
        ?.servletFlow
    ) {
      kept.push(issue)
      continue
    }

    // Precision-high: drop quality/noise CWEs that are not exploit sinks
    if (config.mode === 'high') {
      const noise = new Set([
        '117', // log injection — rarely actionable in structured Next.js logs
        '778', // missing logging
        '532', // info exposure via logs
        '209', // error message disclosure
        '200', // information exposure
        '208', // observable timing
        '476', // NULL deref (often TS-guarded)
        '312', // cleartext storage heuristic
        '639', // IDOR heuristic without authz proof
        '191', // integer underflow (prefer guarded-math classifier)
        '400', // ReDoS heuristics without nested quantifiers
      ])
      const num = cwe.replace('CWE-', '')
      if (noise.has(num)) {
        suppressed.push({
          issue,
          classifierId: 'PRECISION_HIGH_NOISE_CWE',
          reason: `CWE-${num} suppressed under --precision high`,
        })
        continue
      }
    }

    const classifierResult = applyClassifierForIssue(
      issue,
      code,
      options.language,
      options.entryPath
    )

    if (classifierResult.suppress) {
      suppressed.push({
        issue,
        classifierId: classifierResult.classifierId || 'FP_CLASSIFIER',
        reason: 'Stage-2 precision gate suppression',
      })
      continue
    }

    // Spec: path-only SSRF on fixed base → informational (dropped by severity floor)
    if (config.mode === 'high' && cwe.replace('CWE-', '') === '918') {
      const triage = issue.additionalInfo?.ssrfTriage as
        | { classification?: string }
        | undefined
      if (
        triage?.classification === 'CONFIRMED_PATH_PROXY' ||
        triage?.classification === 'OPERATIONAL_SMELL'
      ) {
        suppressed.push({
          issue,
          classifierId: 'SSRF_PATH_PROXY_DOWNGRADE',
          reason:
            'Path-only SSRF on fixed host suppressed under precision high',
        })
        continue
      }
    }

    let working = { ...issue }
    const gateMeta = buildEnrichment(issue, code, classifierResult)

    if (isCriticalSecretRule(issue)) {
      working.severity = 'critical'
      gateMeta.severity = 'critical'
    } else if (classifierResult.severityOverride) {
      working.severity = classifierResult.severityOverride
      gateMeta.severity = classifierResult.severityOverride
    }

    if (
      options.offlineMode &&
      config.offlineCriticalSuppression &&
      working.severity === 'critical' &&
      !isCriticalSecretRule(issue) &&
      !working.detectionSources?.includes('dfg-taint')
    ) {
      working.severity = 'high'
      gateMeta.severity = 'high'
    }

    const confidence = gateMeta.confidence
    const cweNum = normalizeCwe(issue.cweId || issue.cwe).replace('CWE-', '')
    const isSecretFinding =
      cweNum === '798' ||
      cweNum === '259' ||
      /secret|credential|hardcoded/i.test(issue.type || issue.title || '')
    const isHighSignalCrypto =
      cweNum === '330' ||
      cweNum === '338' ||
      working.severity === 'critical' ||
      working.detectionSources?.includes('dfg-taint')

    const effectiveConfidence =
      isSecretFinding || isHighSignalCrypto
        ? Math.max(confidence, config.minConfidence || 0)
        : confidence

    if (effectiveConfidence < config.minConfidence) {
      suppressed.push({
        issue,
        classifierId: 'MIN_CONFIDENCE_FLOOR',
        reason: `Confidence ${confidence.toFixed(2)} < ${config.minConfidence}`,
      })
      continue
    }

    if (!meetsSeverityFloor(working.severity, config.severityFloor)) {
      suppressed.push({
        issue,
        classifierId: 'SEVERITY_FLOOR',
        reason: `Severity ${working.severity} below floor ${config.severityFloor}`,
      })
      continue
    }

    // Precision-high final cut: prefer exploit sinks (command/SQLi/secrets/RCE/XSS/SSRF host)
    if (config.mode === 'high') {
      const highSignal = new Set([
        '78',
        '89',
        '798',
        '259',
        '502',
        '95',
        '94',
        '22',
        '79',
        '918',
        '917', // expression-language injection (SpEL): code execution
        '330',
        '77',
        '90',
        '915', // Prisma/ORM mass-assignment (client body spread into privileged writes)
      ])
      const num = normalizeCwe(working.cweId || working.cwe).replace('CWE-', '')
      const sev = (working.severity || 'medium').toLowerCase()
      const isCritHigh = sev === 'critical' || sev === 'high'
      const keep =
        (highSignal.has(num) && isCritHigh) ||
        (num === '338' && sev === 'high') || // auth-context weak PRNG elevated to high
        (working.detectionSources?.includes('dfg-taint') &&
          highSignal.has(num) &&
          isCritHigh)
      if (!keep) {
        suppressed.push({
          issue: working,
          classifierId: 'PRECISION_HIGH_SIGNAL_FILTER',
          reason: `Not high-signal under --precision high (cwe=${num}, sev=${sev})`,
        })
        continue
      }
    }

    working.confidence = effectiveConfidence
    gateMeta.confidence = effectiveConfidence
    working.additionalInfo = {
      ...(working.additionalInfo || {}),
      precisionGate: gateMeta,
    }
    enriched++
    kept.push(working)
  }

  return { kept, suppressed, enriched }
}

export { resolvePrecisionConfig, type PrecisionGateConfig, type PrecisionMode }
