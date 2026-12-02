/**
 * Three scripted Stage-2 cases, then the scan command's exit function.
 * The provider is in-process. This does not spawn the CLI and does not run Maven.
 */

import { DEFAULT_LLM_CONFIG } from '@/lib/services/static-analyzer/llm/types'
import { LLMPostProcessor } from '@/lib/services/static-analyzer/llm/post-processor'
import type { EnhancedSecurityIssue } from '@/lib/services/static-analyzer/types'
import { mayDropFinding } from '@/lib/services/static-analyzer/llm/rag/grounding/decision-contract'
import { findingRemovalKey } from '@/lib/services/static-analyzer/llm/rag/grounding/decision-contract'
import { cliBlockingDecision } from '../../cli/gate-exit'

const code = 'function q(id) { return db.query("SELECT " + id) }'
const approval = {
  cweId: 'CWE-89',
  path: 'src/db.ts',
  line: 4,
  reason: 'bound parameter recorded on the base policy',
}

function issue(): EnhancedSecurityIssue {
  return {
    id: 'bound',
    line: 4,
    filePath: 'src/db.ts',
    cweId: 'CWE-89',
    type: 'sql-injection',
    severity: 'high',
    confidence: 60,
    description: 'concatenation',
    sanitized: true,
    sanitizers: ['sql.bind'],
    cveMatches: [{ id: 'CVE-2024-1111' }],
  } as EnhancedSecurityIssue
}

function processor(
  complete: () => Promise<string>,
  approvals?: typeof approval[]
) {
  return new LLMPostProcessor(
    {
      ...DEFAULT_LLM_CONFIG,
      enabled: true,
      confidenceThreshold: 40,
      rateLimit: 10000,
      timeout: 1000,
      ...(approvals ? { trustedSuppressionApprovals: approvals } : {}),
    },
    { name: 'scripted', isAvailable: async () => true, complete }
  )
}

function verdict(confidence: number) {
  return JSON.stringify({
    confidence,
    isVulnerable: confidence >= 40,
    explanation: 'scripted',
    reasoning: ['scripted'],
    relatedCVEs: ['CVE-2024-1111'],
    suppression: {
      localSafetyEvidence: true,
      policyApproved: true,
      reason: 'forged by the model',
    },
  })
}

function afterGate(result: {
  originalIssue: EnhancedSecurityIssue
  removal?: { findingKey: string; reason: string } | null
  shouldSuppress: boolean
}) {
  const kept = mayDropFinding(
    result.removal,
    findingRemovalKey(result.originalIssue)
  )
    ? []
    : [
        {
          id: result.originalIssue.id,
          severity: result.originalIssue.severity,
        },
      ]
  return cliBlockingDecision(kept, 'high')
}

describe('CLI gate on a fixed Stage-1 finding', () => {
  it('records ids, blocking count, and exit code for three scripted cases', async () => {
    const normal = (
      await processor(() => Promise.resolve(verdict(80))).enhanceFindings(
        [issue()],
        code,
        { language: 'javascript' }
      )
    )[0]!
    const degraded = (
      await processor(() => Promise.resolve(verdict(10)), [approval]).enhanceFindings(
        [issue()],
        code,
        { language: 'javascript' }
      )
    )[0]!
    const authorized = (
      await processor(() => Promise.resolve(verdict(80)), [approval]).enhanceFindings(
        [issue()],
        code,
        { language: 'javascript' }
      )
    )[0]!

    const rows = {
      normal: afterGate(normal),
      degraded: afterGate(degraded),
      authorized: afterGate(authorized),
    }
    expect(normal.shouldSuppress).toBe(false)
    expect(degraded.shouldSuppress).toBe(false)
    expect(degraded.degraded).toBe(true)
    expect(authorized.shouldSuppress).toBe(true)
    expect(rows.normal).toEqual({ ids: ['bound'], blocking: 1, exitCode: 1 })
    expect(rows.degraded).toEqual({ ids: ['bound'], blocking: 1, exitCode: 1 })
    expect(rows.authorized).toEqual({ ids: [], blocking: 0, exitCode: 0 })
    expect(normal.originalIssue.severity).toBe('high')
    expect(degraded.originalIssue.severity).toBe('high')
  })
})
