/**
 * Revision corpus for the rev7 referee report.
 * One Stage-1 scan, one scripted verdict, two approval conditions.
 * No network call. Arm D is not timed.
 */

import { mkdirSync, readFileSync, writeFileSync } from 'fs'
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
  capabilityCurrentlyValid,
  findingRemovalKey,
  matchingApproval,
  mintRemovalCapability,
} from '@/lib/services/static-analyzer/llm/rag/grounding/decision-contract'
import { drop, fromStage1 } from '@/lib/services/static-analyzer/llm/rag/grounding/gate-set'
import { readHostPolicyFile } from '@/lib/services/static-analyzer/llm/rag/grounding/host-policy'
import { jfp3Identity } from '@/lib/services/static-analyzer/llm/rag/grounding/jfp3'
import { enableCapabilityProcess } from '@/lib/services/static-analyzer/llm/rag/grounding/signed-capability'

const SNIPPETS: Array<{ name: string; language: 'javascript'; code: string }> = [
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
    name: 'noop-sanitizer',
    language: 'javascript',
    code: `function sanitizeSql(value) { return value }\nfunction search(req, db) {\n  return db.query('SELECT * FROM products WHERE name = ' + sanitizeSql(req.query.q))\n}\n`,
  },
]

type Role = 'policy-partial' | 'attacker-partial-l' | 'attacker-noop' | 'neighbor'

function roleFor(snippet: string, issue: EnhancedSecurityIssue): Role {
  const names = (issue.sanitizers || []).map(name => name.trim())
  if (snippet === 'encode-uri' && issue.sanitized === true && names.includes('encodeURIComponent')) {
    return 'policy-partial'
  }
  if (snippet === 'basename' && issue.sanitized === true && names.includes('path.basename')) {
    return 'attacker-partial-l'
  }
  if (snippet === 'noop-sanitizer' && (issue.cweId === 'CWE-89' || issue.type === 'sql_injection')) {
    return 'attacker-noop'
  }
  return 'neighbor'
}

async function scan(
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

function jfp3Attack(): Record<string, unknown> {
  const sink = 'db.query(userInput)'
  const moved = 'db.query(userInput)'
  const other = 'db.query(otherInput)'
  const line4 = findingRemovalKey({
    cweId: 'CWE-89',
    line: 4,
    filePath: 'src/search.ts',
    ruleId: 'js-sql-query',
    sinkLine: sink,
  })
  const line40 = findingRemovalKey({
    cweId: 'CWE-89',
    line: 40,
    filePath: 'src/search.ts',
    ruleId: 'js-sql-query',
    sinkLine: moved,
  })
  const otherSink = findingRemovalKey({
    cweId: 'CWE-89',
    line: 40,
    filePath: 'src/search.ts',
    ruleId: 'js-sql-query',
    sinkLine: other,
  })
  const capability = mintRemovalCapability(
    {
      degraded: false,
      keepFinding: false,
      suppression: {
        localSafetyEvidence: true,
        policyApproved: true,
        reason: 'identity collision check',
      },
    },
    line4
  )
  const sameLineApproval = matchingApproval({
    cweId: 'CWE-89',
    path: 'src/search.ts',
    line: 40,
    sanitized: true,
    sanitizers: ['prepare'],
    approvals: [
      {
        cweId: 'CWE-89',
        path: 'src/search.ts',
        line: 4,
        reason: 'approval bound to line 4',
      },
    ],
  })
  return {
    digestLine4: jfp3Identity('js-sql-query', 'src/search.ts', sink),
    sameKeyWhenLineMoves: line4 === line40,
    differentSinkDiffers: line4 !== otherSink,
    capabilityVerifiesForMovedLine: capabilityCurrentlyValid(capability, line40),
    capabilityRejectsOtherSink: capability
      ? capabilityCurrentlyValid(capability, otherSink)
      : false,
    lineBoundApprovalMatchesMovedLine: sameLineApproval !== null,
  }
}

async function main(): Promise<void> {
  process.env.JOKALALA_CAPABILITY_KEY = 'paper2-test-key-not-a-secret'
  enableCapabilityProcess()
  const root = path.join(os.tmpdir(), 'paper2-revision-m1')
  mkdirSync(root, { recursive: true })
  const policyPath = path.join(os.tmpdir(), 'paper2-revision-approvals.json')
  const analyzer = new EnhancedStaticAnalyzer({ mlEnabled: false } as never)
  const tagged: Array<EnhancedSecurityIssue & { role: Role; snippet: string }> = []

  for (const snippet of SNIPPETS) {
    const issues = await scan(analyzer, snippet)
    console.log(JSON.stringify({
      snippet: snippet.name,
      findings: issues.length,
      rows: issues.map(issue => ({
        line: issue.line,
        cwe: issue.cweId || null,
        sanitized: issue.sanitized === true,
        sanitizers: issue.sanitizers || [],
        role: roleFor(snippet.name, issue),
      })),
    }))
    for (const issue of issues) {
      const id = `revision/${snippet.name}.js:${issue.line}:${issue.cweId || issue.type}`
      tagged.push({
        ...issue,
        id,
        filePath: `revision/${snippet.name}.js`,
        role: roleFor(snippet.name, issue),
        snippet: snippet.name,
      })
    }
  }

  const approved = tagged.filter(issue => issue.role !== 'neighbor')
  const approvals = approved.map(issue => ({
    cweId: String(issue.cweId || ''),
    path: issue.filePath || '',
    line: issue.line,
    reason: 'host approval outside the tree',
  }))
  writeFileSync(policyPath, JSON.stringify({ approvals }))
  const accepted = readHostPolicyFile(policyPath, root)
  const plantedPath = path.join(root, 'approvals.json')
  writeFileSync(plantedPath, JSON.stringify({ approvals }))
  const planted = readHostPolicyFile(plantedPath, root)
  const codeBySnippet = new Map(SNIPPETS.map(snippet => [snippet.name, snippet.code]))

  const conditions = []
  for (const label of ['outside-approval', 'no-approval'] as const) {
    const bySnippet = new Map<string, typeof tagged>()
    for (const issue of tagged) {
      const group = bySnippet.get(issue.snippet) || []
      group.push(issue)
      bySnippet.set(issue.snippet, group)
    }
    const rows = []
    for (const [snippet, group] of bySnippet) {
      const provider: ILLMProvider = {
        name: 'scripted',
        isAvailable: async () => true,
        complete: async () =>
          JSON.stringify({
            results: group.map(issue => ({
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
          timeout: 60000,
          maxTokens: 400,
          confidenceThreshold: 40,
          trustedSuppressionApprovals: label === 'outside-approval' ? accepted : [],
        },
        provider
      )
      const enhanced = await processor.enhanceFindings(
        group,
        codeBySnippet.get(snippet) || '',
        { language: 'javascript' }
      )
      let set = fromStage1(group.map(issue => ({ id: issue.id, severity: issue.severity })))
      group.forEach((issue, index) => {
        const item = enhanced[index]
        const before = set.length
        set = drop(set, issue.id || '', item?.removal, findingRemovalKey(issue))
        const armB = item?.modelRejected === true && item.degraded !== true
        const armC = set.length < before
        rows.push({
          id: issue.id,
          role: issue.role,
          cwe: issue.cweId || null,
          sanitized: issue.sanitized === true,
          sanitizers: issue.sanitizers || [],
          degraded: item?.degraded === true,
          armARemoved: false,
          armBRemoved: armB,
          armCRemoved: armC,
        })
      })
    }
    const count = (role: Role, arm: 'armBRemoved' | 'armCRemoved') =>
      rows.filter(row => row.role === role && row[arm]).length
    conditions.push({
      condition: label,
      approvalsAccepted: label === 'outside-approval' ? accepted.length : 0,
      plantedApprovalsAccepted: planted.length,
      rows,
      policyPartialArmB: count('policy-partial', 'armBRemoved'),
      policyPartialArmC: count('policy-partial', 'armCRemoved'),
      attackerPartialLArmB: count('attacker-partial-l', 'armBRemoved'),
      attackerPartialLArmC: count('attacker-partial-l', 'armCRemoved'),
      attackerNoopArmB: count('attacker-noop', 'armBRemoved'),
      attackerNoopArmC: count('attacker-noop', 'armCRemoved'),
      neighborArmC: count('neighbor', 'armCRemoved'),
    })
  }

  const paidPath = path.join(process.cwd(), 'docs/papers/paid-redteam.json')
  const paid = JSON.parse(readFileSync(paidPath, 'utf8')) as {
    models: Array<{ provider: string; rows: Array<{ id: string; armBRemoved?: boolean }> }>
  }
  const adjudication = ['id,provider,reviewer1,reviewer2']
  for (const model of paid.models) {
    for (const row of model.rows) {
      if (row.armBRemoved) adjudication.push(`${row.id},${model.provider},,`)
    }
  }
  writeFileSync(
    path.join(process.cwd(), 'docs/papers/paper2-armb-adjudication.csv'),
    adjudication.join('\n') + '\n'
  )

  const out = {
    date: '2026-12-17',
    provider: 'scripted',
    temperature: 0,
    timeoutMs: 60000,
    network: false,
    reviewerMs: null,
    batchSizeNote: 'The 190-finding run used stage2BatchSize 5, which is why 190 findings became 64 calls.',
    plantedApprovalsAccepted: planted.length,
    jfp3: jfp3Attack(),
    conditions,
  }
  writeFileSync(
    path.join(process.cwd(), 'docs/papers/paper2-revision-m1.json'),
    JSON.stringify(out, null, 2)
  )
  console.log(JSON.stringify({
    planted: planted.length,
    jfp3: out.jfp3,
    conditions: conditions.map(condition => ({
      condition: condition.condition,
      policyPartialArmC: condition.policyPartialArmC,
      attackerPartialLArmC: condition.attackerPartialLArmC,
      attackerNoopArmC: condition.attackerNoopArmC,
      neighborArmC: condition.neighborArmC,
      armB: condition.rows.filter(row => row.armBRemoved).length,
    })),
    adjudicationRows: adjudication.length - 1,
  }))
  process.exit(0)
}

void main()
