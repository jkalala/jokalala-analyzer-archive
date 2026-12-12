#!/usr/bin/env node
/**
 * Paper 2 — Experiment B: Inter-rater agreement + adjudication queue.
 *
 * Still blinded to Stage-2 / treatments / blind-key. Operates only on
 * reviewer label JSONL + the frozen packet (for repo stratification).
 *
 * Usage:
 *   # After both reviewers finish:
 *   node adjudicate.mjs prepare \
 *     --packet reviewer-1.jsonl \
 *     --r1 labels/reviewer-1-labels.jsonl \
 *     --r2 labels/reviewer-2-labels.jsonl \
 *     --out-dir labels/adjudication
 *
 *   # After adjudicator fills adjudication-decisions.jsonl:
 *   node adjudicate.mjs apply \
 *     --packet reviewer-1.jsonl \
 *     --r1 labels/reviewer-1-labels.jsonl \
 *     --r2 labels/reviewer-2-labels.jsonl \
 *     --decisions labels/adjudication/adjudication-decisions.jsonl \
 *     --out-dir labels/adjudication
 */

import fs from 'node:fs'
import path from 'node:path'
import { cohensKappa } from './analyze-experiment-b.mjs'

const ALLOWED_LABELS = new Set(['true_finding', 'false_positive', 'uncertain'])
const ALLOWED_METHODS = new Set(['third_reviewer', 'consensus'])

function parseArgs(argv) {
  const cmd = argv[0]
  const out = {
    cmd,
    packet: null,
    r1: null,
    r2: null,
    decisions: null,
    outDir: null,
  }
  for (let i = 1; i < argv.length; i++) {
    if (argv[i] === '--packet' && argv[i + 1]) out.packet = path.resolve(argv[++i])
    else if (argv[i] === '--r1' && argv[i + 1]) out.r1 = path.resolve(argv[++i])
    else if (argv[i] === '--r2' && argv[i + 1]) out.r2 = path.resolve(argv[++i])
    else if (argv[i] === '--decisions' && argv[i + 1]) out.decisions = path.resolve(argv[++i])
    else if (argv[i] === '--out-dir' && argv[i + 1]) out.outDir = path.resolve(argv[++i])
  }
  return out
}

function readJsonl(filePath) {
  if (!fs.existsSync(filePath)) throw new Error(`File not found: ${filePath}`)
  return fs
    .readFileSync(filePath, 'utf8')
    .split(/\r?\n/)
    .filter(Boolean)
    .map((line, i) => {
      try {
        return JSON.parse(line)
      } catch (err) {
        throw new Error(`${filePath}:${i + 1}: ${err.message}`)
      }
    })
}

function labelMap(rows, who) {
  const map = new Map()
  for (const row of rows) {
    if (!row.blind_id) throw new Error(`${who}: row missing blind_id`)
    if (map.has(row.blind_id)) throw new Error(`${who}: duplicate blind_id ${row.blind_id}`)
    if (!ALLOWED_LABELS.has(row.label)) throw new Error(`${who}: bad label on ${row.blind_id}`)
    map.set(row.blind_id, row)
  }
  return map
}

function cweEqual(a, b) {
  const na = a == null ? null : a
  const nb = b == null ? null : b
  return na === nb
}

function agrees(a, b) {
  return a.label === b.label && cweEqual(a.adjudicated_cwe, b.adjudicated_cwe)
}

function writeJson(filePath, obj) {
  fs.writeFileSync(filePath, JSON.stringify(obj, null, 2) + '\n', 'utf8')
}

function writeJsonl(filePath, rows) {
  fs.writeFileSync(
    filePath,
    rows.map((r) => JSON.stringify(r)).join('\n') + (rows.length ? '\n' : ''),
    'utf8'
  )
}

function buildAgreement(packet, r1Map, r2Map) {
  const metaById = new Map(packet.map((p) => [p.blind_id, p]))
  const orderedIds = packet.map((p) => p.blind_id)

  for (const id of orderedIds) {
    if (!r1Map.has(id)) throw new Error(`reviewer-1 missing ${id}`)
    if (!r2Map.has(id)) throw new Error(`reviewer-2 missing ${id}`)
  }
  if (r1Map.size !== orderedIds.length || r2Map.size !== orderedIds.length) {
    throw new Error('Label file size does not match packet size')
  }

  const r1Labels = []
  const r2Labels = []
  const agreements = []
  const disagreements = []
  const byRepo = new Map()

  for (const id of orderedIds) {
    const a = r1Map.get(id)
    const b = r2Map.get(id)
    const meta = metaById.get(id) || {}
    r1Labels.push(a.label)
    r2Labels.push(b.label)

    const repo = meta.repo || 'UNKNOWN'
    if (!byRepo.has(repo)) byRepo.set(repo, { r1: [], r2: [], n: 0, disagree: 0 })
    const bucket = byRepo.get(repo)
    bucket.r1.push(a.label)
    bucket.r2.push(b.label)
    bucket.n++

    if (agrees(a, b)) {
      agreements.push({
        blind_id: id,
        label: a.label,
        adjudicated_cwe: a.label === 'true_finding' ? a.adjudicated_cwe : null,
        adjudication_method: 'agreement',
        repo,
        commit: meta.commit,
        path: meta.path,
        line: meta.line,
        candidate_cwe: meta.candidate_cwe,
        stage1_message: meta.stage1_message,
        context: meta.context,
        reviewer_1: {
          label: a.label,
          adjudicated_cwe: a.adjudicated_cwe ?? null,
          rationale: a.rationale,
          review_duration_sec: a.review_duration_sec,
        },
        reviewer_2: {
          label: b.label,
          adjudicated_cwe: b.adjudicated_cwe ?? null,
          rationale: b.rationale,
          review_duration_sec: b.review_duration_sec,
        },
      })
    } else {
      bucket.disagree++
      disagreements.push({
        blind_id: id,
        repo,
        commit: meta.commit,
        language: meta.language,
        path: meta.path,
        line: meta.line,
        candidate_cwe: meta.candidate_cwe,
        stage1_message: meta.stage1_message,
        context: meta.context,
        reviewer_1: {
          label: a.label,
          adjudicated_cwe: a.adjudicated_cwe ?? null,
          rationale: a.rationale,
          review_duration_sec: a.review_duration_sec,
        },
        reviewer_2: {
          label: b.label,
          adjudicated_cwe: b.adjudicated_cwe ?? null,
          rationale: b.rationale,
          review_duration_sec: b.review_duration_sec,
        },
      })
    }
  }

  const pooled = cohensKappa(r1Labels, r2Labels)
  const perRepo = {}
  for (const [repo, b] of [...byRepo.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    perRepo[repo] = {
      ...cohensKappa(b.r1, b.r2),
      disagreements: b.disagree,
      disagreementRate: b.n > 0 ? b.disagree / b.n : null,
    }
  }

  return {
    pooled,
    perRepo,
    agreements,
    disagreements,
    counts: {
      total: orderedIds.length,
      agreements: agreements.length,
      disagreements: disagreements.length,
      disagreementRate: orderedIds.length ? disagreements.length / orderedIds.length : null,
    },
  }
}

function cmdPrepare(opts) {
  if (!opts.packet || !opts.r1 || !opts.r2 || !opts.outDir) {
    console.error(
      'Usage: adjudicate.mjs prepare --packet <jsonl> --r1 <jsonl> --r2 <jsonl> --out-dir <dir>'
    )
    process.exit(2)
  }
  fs.mkdirSync(opts.outDir, { recursive: true })
  const packet = readJsonl(opts.packet)
  const r1Map = labelMap(readJsonl(opts.r1), 'reviewer-1')
  const r2Map = labelMap(readJsonl(opts.r2), 'reviewer-2')
  const result = buildAgreement(packet, r1Map, r2Map)

  writeJsonl(path.join(opts.outDir, 'agreements.jsonl'), result.agreements)
  writeJsonl(path.join(opts.outDir, 'disagreements.jsonl'), result.disagreements)

  const decisionTemplate = result.disagreements.map((d) => ({
    blind_id: d.blind_id,
    label: null,
    adjudicated_cwe: null,
    adjudication_method: 'third_reviewer',
    adjudicator_id: 'adjudicator-1',
    rationale: '',
  }))
  writeJsonl(path.join(opts.outDir, 'adjudication-decisions.template.jsonl'), decisionTemplate)

  const agreementReport = {
    preparedAtUtc: new Date().toISOString(),
    packetCandidates: result.counts.total,
    agreements: result.counts.agreements,
    disagreements: result.counts.disagreements,
    disagreementRate: result.counts.disagreementRate,
    pooled: result.pooled,
    perRepo: result.perRepo,
    note: 'Fill adjudication-decisions.jsonl (copy from template) then run: adjudicate.mjs apply',
  }
  writeJson(path.join(opts.outDir, 'agreement-report.json'), agreementReport)

  console.log(
    JSON.stringify(
      {
        ok: true,
        ...result.counts,
        kappa: result.pooled.kappa,
        rawAgreement: result.pooled.rawAgreement,
        outDir: opts.outDir,
      },
      null,
      2
    )
  )
}

function cmdApply(opts) {
  if (!opts.packet || !opts.r1 || !opts.r2 || !opts.decisions || !opts.outDir) {
    console.error(
      'Usage: adjudicate.mjs apply --packet <jsonl> --r1 <jsonl> --r2 <jsonl> --decisions <jsonl> --out-dir <dir>'
    )
    process.exit(2)
  }
  fs.mkdirSync(opts.outDir, { recursive: true })
  const packet = readJsonl(opts.packet)
  const r1Map = labelMap(readJsonl(opts.r1), 'reviewer-1')
  const r2Map = labelMap(readJsonl(opts.r2), 'reviewer-2')
  const result = buildAgreement(packet, r1Map, r2Map)
  const decisions = readJsonl(opts.decisions)
  const decisionMap = new Map()
  for (const d of decisions) {
    if (!d.blind_id) throw new Error('decision missing blind_id')
    if (decisionMap.has(d.blind_id)) throw new Error(`duplicate decision ${d.blind_id}`)
    if (!ALLOWED_LABELS.has(d.label)) throw new Error(`bad decision label on ${d.blind_id}`)
    if (!ALLOWED_METHODS.has(d.adjudication_method)) {
      throw new Error(`bad adjudication_method on ${d.blind_id}`)
    }
    if (d.label === 'true_finding') {
      if (typeof d.adjudicated_cwe !== 'string' || !/^CWE-\d+$/.test(d.adjudicated_cwe)) {
        throw new Error(`true_finding decision needs CWE on ${d.blind_id}`)
      }
    } else if (d.adjudicated_cwe != null) {
      throw new Error(`${d.label} decision requires adjudicated_cwe null on ${d.blind_id}`)
    }
    if (typeof d.rationale !== 'string' || d.rationale.trim().length < 8) {
      throw new Error(`decision rationale too short on ${d.blind_id}`)
    }
    decisionMap.set(d.blind_id, d)
  }

  const disagreeIds = new Set(result.disagreements.map((d) => d.blind_id))
  for (const id of disagreeIds) {
    if (!decisionMap.has(id)) throw new Error(`missing adjudication decision for ${id}`)
  }
  for (const id of decisionMap.keys()) {
    if (!disagreeIds.has(id)) throw new Error(`unexpected decision for agreed blind_id ${id}`)
  }

  const adjudicated = []
  for (const row of result.agreements) {
    adjudicated.push({
      blind_id: row.blind_id,
      label: row.label,
      adjudicated_cwe: row.adjudicated_cwe,
      adjudication_method: 'agreement',
      repo: row.repo,
    })
  }
  const methodCounts = { agreement: result.agreements.length, third_reviewer: 0, consensus: 0 }
  const labelCounts = { true_finding: 0, false_positive: 0, uncertain: 0 }
  for (const row of adjudicated) labelCounts[row.label]++

  for (const d of result.disagreements) {
    const dec = decisionMap.get(d.blind_id)
    const cwe = dec.label === 'true_finding' ? dec.adjudicated_cwe : null
    adjudicated.push({
      blind_id: d.blind_id,
      label: dec.label,
      adjudicated_cwe: cwe,
      adjudication_method: dec.adjudication_method,
      adjudicator_id: dec.adjudicator_id || null,
      rationale: dec.rationale,
      repo: d.repo,
    })
    methodCounts[dec.adjudication_method]++
    labelCounts[dec.label]++
  }

  adjudicated.sort((a, b) => a.blind_id.localeCompare(b.blind_id))
  writeJsonl(path.join(opts.outDir, 'adjudicated.jsonl'), adjudicated)

  const byProject = {}
  for (const row of adjudicated) {
    const repo = row.repo || 'UNKNOWN'
    if (!byProject[repo]) {
      byProject[repo] = {
        n: 0,
        true_finding: 0,
        false_positive: 0,
        uncertain: 0,
        adjudicatedDisagreements: 0,
      }
    }
    byProject[repo].n++
    byProject[repo][row.label]++
    if (row.adjudication_method !== 'agreement') byProject[repo].adjudicatedDisagreements++
  }

  const report = {
    sealedAtUtc: new Date().toISOString(),
    packetCandidates: result.counts.total,
    disagreementRate: result.counts.disagreementRate,
    pooledAgreement: result.pooled,
    perRepoAgreement: result.perRepo,
    labelCounts,
    adjudicationMethodCounts: methodCounts,
    byProject,
    note: 'adjudicated.jsonl is sealed for analyze-experiment-b.mjs; unseal blind-key only after this file and analysis code are frozen.',
  }
  writeJson(path.join(opts.outDir, 'adjudication-report.json'), report)

  console.log(
    JSON.stringify(
      {
        ok: true,
        adjudicated: adjudicated.length,
        labelCounts,
        adjudicationMethodCounts: methodCounts,
        kappa: result.pooled.kappa,
        outDir: opts.outDir,
      },
      null,
      2
    )
  )
}

const opts = parseArgs(process.argv.slice(2))
try {
  if (opts.cmd === 'prepare') cmdPrepare(opts)
  else if (opts.cmd === 'apply') cmdApply(opts)
  else {
    console.error('Usage: adjudicate.mjs prepare|apply …')
    process.exit(2)
  }
} catch (err) {
  console.error(String(err?.stack || err))
  process.exit(1)
}
