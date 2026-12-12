#!/usr/bin/env node
/**
 * Paper 2 — Experiment B: apply the pre-registered max-share rule
 * (power-analysis.md §4.3): no repository may exceed 25% of the pooled sample.
 *
 * Stratified deterministic sampling within over-represented repositories
 * (preserve CWE strata, seed recorded). Regenerates candidates-frozen.jsonl,
 * blind-key.json, reviewer packets, and patches extraction-manifest.json.
 *
 * Usage:
 *   node apply-max-share-cap.mjs --in-dir <extraction-dir> [--max-share 0.25] [--seed 20261211]
 */

import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))

function parseArgs(argv) {
  let inDir = path.join(here, '..', 'results', 'experiment-b', 'extraction-v2-panel20')
  let maxShare = 0.25
  let seed = 20261211
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--in-dir' && argv[i + 1]) inDir = path.resolve(argv[++i])
    else if (argv[i] === '--max-share' && argv[i + 1]) maxShare = Number(argv[++i])
    else if (argv[i] === '--seed' && argv[i + 1]) seed = Number(argv[++i])
  }
  return { inDir, maxShare, seed }
}

function sha256Str(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex')
}

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex')
}

function mulberry32(seed) {
  let a = seed >>> 0
  return () => {
    a |= 0
    a = (a + 0x6d2b79f5) | 0
    let t = Math.imul(a ^ (a >>> 15), 1 | a)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

function deterministicShuffle(items, seed) {
  const arr = [...items]
  const rng = mulberry32(seed)
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1))
    ;[arr[i], arr[j]] = [arr[j], arr[i]]
  }
  return arr
}

/** Proportional CWE strata sample of exactly `target` items from `items`. */
function stratifiedSample(items, target, seed) {
  if (target >= items.length) return [...items]
  if (target <= 0) return []

  const byCwe = new Map()
  for (const item of items) {
    const k = item.cwe || 'CWE-UNKNOWN'
    if (!byCwe.has(k)) byCwe.set(k, [])
    byCwe.get(k).push(item)
  }

  const strata = [...byCwe.entries()].sort((a, b) => a[0].localeCompare(b[0]))
  const n = items.length
  const quotas = strata.map(([cwe, arr]) => {
    const exact = (arr.length / n) * target
    return { cwe, arr, floor: Math.floor(exact), frac: exact - Math.floor(exact) }
  })

  let allocated = quotas.reduce((s, q) => s + q.floor, 0)
  const byFrac = [...quotas].sort((a, b) => b.frac - a.frac || a.cwe.localeCompare(b.cwe))
  let i = 0
  while (allocated < target && i < byFrac.length) {
    byFrac[i].floor++
    allocated++
    i++
  }

  const picked = []
  for (const q of quotas) {
    const shuffled = deterministicShuffle(q.arr, seed ^ sha256Str(q.cwe).slice(0, 8).split('').reduce((a, c) => a + c.charCodeAt(0), 0))
    picked.push(...shuffled.slice(0, Math.min(q.floor, shuffled.length)))
  }

  // Guard against off-by-one from empty strata; trim or top-up deterministically.
  if (picked.length > target) {
    return deterministicShuffle(picked, seed + 17).slice(0, target)
  }
  if (picked.length < target) {
    const pickedKeys = new Set(picked.map((c) => `${c.repoId}|${c.path}|${c.line}|${c.cwe}|${c.ruleId}`))
    const remaining = deterministicShuffle(
      items.filter((c) => !pickedKeys.has(`${c.repoId}|${c.path}|${c.line}|${c.cwe}|${c.ruleId}`)),
      seed + 19
    )
    picked.push(...remaining.slice(0, target - picked.length))
  }
  return picked
}

function applyCaps(candidates, maxShare, seed) {
  const byRepo = new Map()
  for (const c of candidates) {
    if (!byRepo.has(c.repoId)) byRepo.set(c.repoId, [])
    byRepo.get(c.repoId).push(c)
  }

  let counts = Object.fromEntries([...byRepo.entries()].map(([k, v]) => [k, v.length]))
  const samplingLog = []
  let guard = 0

  while (guard++ < 50) {
    const N = Object.values(counts).reduce((a, b) => a + b, 0)
    const shares = Object.entries(counts)
      .map(([repoId, n]) => ({ repoId, n, share: n / N }))
      .sort((a, b) => b.share - a.share || a.repoId.localeCompare(b.repoId))
    const worst = shares[0]
    if (!worst || worst.share <= maxShare + 1e-12) break

    // Cap so worst.repoId / N' == maxShare after replacement: target = maxShare/(1-maxShare) * (N - m)
    const others = N - worst.n
    const target = Math.floor((maxShare / (1 - maxShare)) * others)
    if (target >= worst.n) break

    const original = byRepo.get(worst.repoId)
    const sampled = stratifiedSample(original, target, seed + samplingLog.length * 101)
    byRepo.set(worst.repoId, sampled)
    counts[worst.repoId] = sampled.length
    samplingLog.push({
      repoId: worst.repoId,
      before: worst.n,
      after: sampled.length,
      shareBefore: Number(worst.share.toFixed(6)),
      shareAfter: Number((sampled.length / (others + sampled.length)).toFixed(6)),
      method: 'stratified_cwe_proportional',
    })
  }

  const kept = []
  for (const [repoId, items] of [...byRepo.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    kept.push(...items)
  }
  return { kept, samplingLog, counts }
}

const opts = parseArgs(process.argv.slice(2))
const candidatesPath = path.join(opts.inDir, 'candidates-frozen.jsonl')
const manifestPath = path.join(opts.inDir, 'extraction-manifest.json')
const packetsDir = path.join(opts.inDir, 'reviewer-packets')

if (!fs.existsSync(candidatesPath) || !fs.existsSync(manifestPath)) {
  console.error(`Missing extraction artifacts under ${opts.inDir}`)
  process.exit(2)
}

const preCapCandidates = fs
  .readFileSync(candidatesPath, 'utf8')
  .split('\n')
  .filter(Boolean)
  .map((line) => JSON.parse(line))

const preCapN = preCapCandidates.length
const { kept, samplingLog, counts } = applyCaps(preCapCandidates, opts.maxShare, opts.seed)

if (samplingLog.length === 0) {
  console.log(JSON.stringify({ skipped: true, reason: 'already_within_max_share', n: preCapN }, null, 2))
  process.exit(0)
}

const keptKeys = new Set(kept.map((c) => c.blindId))
const blindKeyPath = path.join(opts.inDir, 'blind-key.json')
const preBlind = JSON.parse(fs.readFileSync(blindKeyPath, 'utf8'))
const blindKey = preBlind.filter((b) => keptKeys.has(b.blindId))

const frozenJsonl = kept.map((c) => JSON.stringify(c)).join('\n') + (kept.length ? '\n' : '')
fs.writeFileSync(candidatesPath, frozenJsonl, 'utf8')
fs.writeFileSync(blindKeyPath, JSON.stringify(blindKey, null, 2), 'utf8')

const blindedView = kept.map((c) => ({
  blind_id: c.blindId,
  repo: c.repo,
  commit: c.commit,
  language: c.language,
  path: c.path,
  line: c.line,
  candidate_cwe: c.cwe,
  stage1_message: c.message,
  context: c.context,
}))
const r1 = deterministicShuffle(blindedView, opts.seed + 1)
const r2 = deterministicShuffle(blindedView, opts.seed + 2)
fs.mkdirSync(packetsDir, { recursive: true })
fs.writeFileSync(
  path.join(packetsDir, 'reviewer-1.jsonl'),
  r1.map((x) => JSON.stringify(x)).join('\n') + (r1.length ? '\n' : ''),
  'utf8'
)
fs.writeFileSync(
  path.join(packetsDir, 'reviewer-2.jsonl'),
  r2.map((x) => JSON.stringify(x)).join('\n') + (r2.length ? '\n' : ''),
  'utf8'
)

const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
const N = kept.length
const mBar = N / manifest.repositoriesExtracted
const cvM = (() => {
  const vals = Object.values(counts)
  const mean = vals.reduce((a, b) => a + b, 0) / vals.length
  const var_ = vals.reduce((a, b) => a + (b - mean) ** 2, 0) / vals.length
  return mean === 0 ? 0 : Math.sqrt(var_) / mean
})()

for (const repo of manifest.repositories) {
  const after = counts[repo.repoId] ?? 0
  repo.distinctKeptPreCap = repo.distinctKept
  repo.distinctKept = after
  const log = samplingLog.find((s) => s.repoId === repo.repoId)
  if (log) {
    repo.sampledForMaxShare = true
    repo.samplingWeight = log.before === 0 ? 1 : log.before / log.after
  } else {
    repo.sampledForMaxShare = false
    repo.samplingWeight = 1
  }
}

manifest.totalDistinctCandidatesPreCap = preCapN
manifest.totalDistinctCandidates = N
manifest.meetsMinFindingsTarget = N >= 1000
manifest.maxShareCap = {
  maxShare: opts.maxShare,
  seed: opts.seed,
  appliedAtUtc: new Date().toISOString(),
  samplingLog,
  meanCandidatesPerRepo: Number(mBar.toFixed(3)),
  cvM: Number(cvM.toFixed(6)),
  maxShareObserved: Number(Math.max(...Object.values(counts).map((n) => n / N)).toFixed(6)),
}
manifest.candidatesFrozenSha256 = sha256Str(frozenJsonl)
manifest.blindKeySha256 = sha256File(blindKeyPath)

fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2), 'utf8')

console.log(
  JSON.stringify(
    {
      preCapN,
      postCapN: N,
      meetsMinFindingsTarget: manifest.meetsMinFindingsTarget,
      maxShareObserved: manifest.maxShareCap.maxShareObserved,
      cvM: manifest.maxShareCap.cvM,
      samplingLog,
    },
    null,
    2
  )
)
