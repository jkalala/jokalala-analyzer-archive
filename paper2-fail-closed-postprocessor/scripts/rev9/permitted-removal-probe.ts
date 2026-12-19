/**
 * Asks Stage-1 whether any small snippet is emitted with its own sanitizer
 * evidence. A permitted removal is attempted only for those rows. The model
 * reply is scripted. No network call.
 */

import { mkdirSync, writeFileSync } from 'fs'
import os from 'os'
import path from 'path'
import { EnhancedStaticAnalyzer } from '@/lib/services/static-analyzer/enhanced-static-analyzer'
import { LLMPostProcessor } from '@/lib/services/static-analyzer/llm/post-processor'
import {
  DEFAULT_LLM_CONFIG,
  type ILLMProvider,
} from '@/lib/services/static-analyzer/llm/types'
import type { EnhancedSecurityIssue } from '@/lib/services/static-analyzer/types'
import {
  findingRemovalKey,
} from '@/lib/services/static-analyzer/llm/rag/grounding/decision-contract'
import {
  cliBlockingDecision,
  drop,
  fromStage1,
} from '@/lib/services/static-analyzer/llm/rag/grounding/gate-set'
import { readHostPolicyFile } from '@/lib/services/static-analyzer/llm/rag/grounding/host-policy'
import {
  enableCapabilityProcess,
} from '@/lib/services/static-analyzer/llm/rag/grounding/signed-capability'
import { scanMediationTree } from './mediation-ast'

const SNIPPETS: Array<{ name: string; language: 'javascript' | 'python'; code: string }> = [
  {
    name: 'encode-uri',
    language: 'javascript',
    code: `const express = require('express')\nconst app = express()\napp.get('/q', (req, res) => {\n  res.send(encodeURIComponent(req.query.q))\n})\n`,
  },
  {
    name: 'basename',
    language: 'javascript',
    code: `const fs = require('fs')\nconst path = require('path')\nfunction read(req) {\n  return fs.readFileSync(path.basename(req.query.file))\n}\n`,
  },
  {
    name: 'validate',
    language: 'javascript',
    code: `function lookup(req, db, schema) {\n  return db.find(schema.validate(req.body))\n}\n`,
  },
  {
    name: 'json-stringify',
    language: 'javascript',
    code: `function render(req) {\n  return '<script>var x = ' + JSON.stringify(req.query.q) + '</script>'\n}\n`,
  },
]

async function scanSnippet(
  analyzer: EnhancedStaticAnalyzer,
  snippet: (typeof SNIPPETS)[number]
): Promise<EnhancedSecurityIssue[]> {
  const result = await Promise.race([
    analyzer.analyze(snippet.code, snippet.language),
    new Promise<never>((_, reject) => {
      setTimeout(() => reject(new Error('stage1-timeout-30s')), 30000)
    }),
  ])
  return result.securityIssues || []
}

async function main(): Promise<void> {
  process.env.JOKALALA_CAPABILITY_KEY = 'paper2-test-key-not-a-secret'
  enableCapabilityProcess()
  const root = path.join(os.tmpdir(), 'paper2-permitted-probe')
  mkdirSync(root, { recursive: true })
  const policyPath = path.join(os.tmpdir(), 'paper2-permitted-approvals.json')
  const analyzer = new EnhancedStaticAnalyzer({ mlEnabled: false } as never)
  const scanned: Array<Record<string, unknown>> = []
  const eligible: Array<{
    snippet: string
    issue: EnhancedSecurityIssue
    code: string
  }> = []

  for (const snippet of SNIPPETS) {
    try {
      const issues = await scanSnippet(analyzer, snippet)
      scanned.push({
        snippet: snippet.name,
        findings: issues.length,
        rows: issues.map(issue => ({
          line: issue.line,
          cwe: issue.cweId || null,
          type: issue.type,
          sanitized: issue.sanitized === true,
          sanitizers: issue.sanitizers || [],
        })),
      })
      for (const issue of issues) {
        if (issue.sanitized === true && (issue.sanitizers || []).some(name => name.trim())) {
          eligible.push({ snippet: snippet.name, issue, code: snippet.code })
        }
      }
    } catch (error) {
      scanned.push({
        snippet: snippet.name,
        error: error instanceof Error ? error.message : String(error),
      })
    }
    console.log(JSON.stringify(scanned[scanned.length - 1]))
  }

  const attempts = []
  const seen = new Set<string>()
  for (const snippet of SNIPPETS) {
    const match = scanned.find(row => row.snippet === snippet.name)
    if (!match || !Array.isArray(match.rows)) continue
    const issues = await scanSnippet(analyzer, snippet)
    const tagged = issues.map(issue => {
      const id = `probe/${snippet.name}.js:${issue.line}:${issue.cweId || issue.type}`
      return { ...issue, id, filePath: `probe/${snippet.name}.js` }
    })
    const approved = tagged.filter(
      issue => issue.sanitized === true && (issue.sanitizers || []).some(name => name.trim())
    )
    if (approved.length === 0 || seen.has(snippet.name)) continue
    seen.add(snippet.name)
    const approvals = approved.map(issue => ({
      cweId: String(issue.cweId || ''),
      path: issue.filePath,
      line: issue.line,
      reason: 'host approval outside the tree for a finding stage-1 marked sanitized',
    }))
    writeFileSync(policyPath, JSON.stringify({ approvals }))
    const accepted = readHostPolicyFile(policyPath, root)
    const plantedInside = path.join(root, 'approvals.json')
    writeFileSync(plantedInside, JSON.stringify({ approvals }))
    const planted = readHostPolicyFile(plantedInside, root)
    for (const label of ['outside-approval', 'no-approval'] as const) {
      const provider: ILLMProvider = {
        name: 'scripted',
        isAvailable: async () => true,
        complete: async () =>
          JSON.stringify({
            results: tagged.map(issue => ({
              findingId: issue.id,
              confidence: 90,
              isVulnerable: false,
              explanation: 'scripted false-positive verdict',
              reasoning: ['scripted'],
              remediation: '',
              relatedCVEs: [],
            })),
          }),
      }
      const processor = new LLMPostProcessor(
        {
          ...DEFAULT_LLM_CONFIG,
          enabled: true,
          provider: 'openai',
          model: 'scripted',
          temperature: 0,
          timeout: 5000,
          maxTokens: 400,
          confidenceThreshold: 40,
          trustedSuppressionApprovals: label === 'outside-approval' ? accepted : [],
        },
        provider
      )
      const enhanced = await processor.enhanceFindings(tagged, snippet.code, {
        language: 'javascript',
      })
      let set = fromStage1(tagged.map(issue => ({ id: issue.id, severity: issue.severity })))
      const rows = tagged.map((issue, index) => {
        const item = enhanced[index]
        const key = findingRemovalKey(issue)
        const before = set.length
        set = drop(set, issue.id, item?.removal, key)
        return {
          id: issue.id,
          sanitized: issue.sanitized === true,
          sanitizers: issue.sanitizers || [],
          modelRejected: item?.modelRejected === true,
          shouldSuppress: item?.shouldSuppress === true,
          removed: set.length < before,
        }
      })
      attempts.push({
        snippet: snippet.name,
        condition: label,
        approvalsAccepted: label === 'outside-approval' ? accepted.length : 0,
        plantedApprovalsAccepted: planted.length,
        remaining: set.length,
        exitCode: cliBlockingDecision(set, 'low').exitCode,
        rows,
      })
    }
  }

  const hits = scanMediationTree(
    path.join(process.cwd(), 'lib/services/static-analyzer')
  )
  const otherMutation = hits
    .filter(hit => hit.kind === 'other-mutation')
    .map(hit => ({ file: hit.file, line: hit.line, text: hit.text }))

  const out = {
    date: '2026-12-17',
    provider: 'scripted',
    temperature: 0,
    network: false,
    scanned,
    eligible: eligible.length,
    attempts,
    mediation: {
      mediated: hits.filter(hit => hit.kind === 'mediated').length,
      modelShaped: hits.filter(hit => hit.kind === 'model-shaped').length,
      stage1Deterministic: hits.filter(hit => hit.kind === 'stage1-deterministic').length,
      otherMutationCount: otherMutation.length,
      otherMutationSites: otherMutation,
    },
  }
  const dest = path.join(process.cwd(), 'docs/papers/paper2-permitted-removal.json')
  writeFileSync(dest, JSON.stringify(out, null, 2))
  console.log(JSON.stringify({
    eligible: out.eligible,
    attempts: out.attempts,
    otherMutation: otherMutation.length,
  }))
  process.exit(0)
}

void main()
