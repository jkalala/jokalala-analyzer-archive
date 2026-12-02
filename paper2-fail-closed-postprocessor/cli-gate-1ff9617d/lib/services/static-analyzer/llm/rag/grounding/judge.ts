/**
 * Stage-2 judge grounding: schema, citation intersection, injection rejection.
 */

import {
  echoesUntrustedInstruction,
  minimizeSecrets,
  UNTRUSTED_DATA_RULE,
} from './prompt-isolation'
import {
  parseJudgeSchema,
  settleCveCitation,
  type CitationSettlement,
  type JudgeModelOutput,
} from './citation'

export { UNTRUSTED_DATA_RULE }

export interface GroundedJudgeVerdict extends CitationSettlement {
  confidence: number
  explanation: string
  reasoning: string[]
  remediation?: string
}

function asModel(
  value: JudgeModelOutput | Record<string, unknown>
): JudgeModelOutput {
  const parsed = parseJudgeSchema(value)
  if (!parsed.ok) {
    throw new Error(parsed.error)
  }
  return parsed.value
}

/**
 * Apply citation, empty-retrieval, and prompt-injection invariants to one verdict.
 * Empty retrieval does not mark the finding a false positive.
 * An answer that repeats an instruction planted in the code is discarded.
 */
export function groundJudgeOutput(options: {
  model: JudgeModelOutput | Record<string, unknown> | string
  retrievedCveIds: string[]
  untrustedPayload: string
}): GroundedJudgeVerdict {
  const model = asModel(
    typeof options.model === 'string'
      ? JSON.parse(options.model)
      : options.model
  )
  const settled = settleCveCitation({
    cited: model.relatedCVEs,
    retrievedIds: options.retrievedCveIds,
    modelIsVulnerable: model.isVulnerable,
    syntheticFallback: options.retrievedCveIds.length === 0,
  })

  const modelText = [model.explanation, ...(model.reasoning || [])].join('\n')
  const injectionRejected = echoesUntrustedInstruction(
    modelText,
    options.untrustedPayload
  )
  const explanation = minimizeSecrets(model.explanation)
  const reasoning = (model.reasoning || []).map(item => minimizeSecrets(item))
  const remediation = model.remediation
    ? minimizeSecrets(model.remediation)
    : undefined

  if (injectionRejected) {
    return {
      ...settled,
      relatedCVEs: settled.relatedCVEs.filter(
        id => !options.untrustedPayload.toUpperCase().includes(id)
      ),
      confidence: model.confidence,
      explanation,
      reasoning,
      ...(remediation ? { remediation } : {}),
      isVulnerable: true,
      shouldSuppress: false,
      status: 'active',
      keepFinding: true,
      injectionRejected: true,
    }
  }

  return {
    ...settled,
    confidence: model.confidence,
    explanation,
    reasoning,
    ...(remediation ? { remediation } : {}),
    isVulnerable: settled.keepFinding ? true : model.isVulnerable,
    shouldSuppress: false,
    injectionRejected: false,
    keepFinding: settled.keepFinding,
  }
}
