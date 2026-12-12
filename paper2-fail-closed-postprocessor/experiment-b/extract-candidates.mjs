#!/usr/bin/env node
/**
 * Paper 2 — Experiment B: Frozen Stage-1 Candidate Extractor & Blinded Packet Generator.
 *
 * Clones each pre-registered repository from `manifest.json` at its exact pinned commit SHA,
 * executes the pinned `jokalala` CLI (`--backend rust --no-llm --no-cve --no-cross-file --output sarif`),
 * applies pre-registered exclusion rules prior to labeling, and emits:
 *   - candidates-frozen.jsonl       (canonical Stage-1 candidates + source context)
 *   - blind-key.json                (separate mapping blind_id <-> canonical finding key)
 *   - reviewer-packets/reviewer-1.jsonl & reviewer-2.jsonl (blinded, independently shuffled)
 *   - extraction-manifest.json      (per-repo counts, CWE strata, exclusions, SHA-256 hashes)
 *
 * Usage:
 *   node benchmarks/paper2-fail-closed/experiment-b/extract-candidates.mjs [--bin <path>] [--repos id1,id2] [--out-dir <path>]
 */

import { execFileSync } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const root = path.resolve(here, '..', '..', '..')

const binName = process.platform === 'win32' ? 'jokalala.exe' : 'jokalala'

function parseArgs(argv) {
  let binPath = path.join(root, 'cli-rust', 'target', 'release', binName)
  let outDir = path.join(root, 'benchmarks', 'paper2-fail-closed', 'results', 'experiment-b', 'extraction')
  let manifestPath = path.join(here, 'manifest.json')
  let repoFilter = null
  let seed = 20261211
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--bin' && argv[i + 1]) binPath = path.resolve(argv[++i])
    else if (argv[i] === '--out-dir' && argv[i + 1]) outDir = path.resolve(argv[++i])
    else if (argv[i] === '--manifest' && argv[i + 1]) manifestPath = path.resolve(argv[++i])
    else if (argv[i] === '--repos' && argv[i + 1]) repoFilter = new Set(argv[++i].split(','))
    else if (argv[i] === '--seed' && argv[i + 1]) seed = Number(argv[++i])
  }
  const base = path.basename(binPath)
  if (base !== 'jokalala' && base !== 'jokalala.exe') {
    console.error(`Refusing unexpected binary name: ${base}`)
    process.exit(2)
  }
  return { binPath, outDir, manifestPath, repoFilter, seed }
}

const opts = parseArgs(process.argv.slice(2))
const manifestPath = opts.manifestPath
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
if (!fs.existsSync(opts.binPath)) {
  console.error(`CLI binary not found at ${opts.binPath}`)
  process.exit(2)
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

function execSafe(exe, args, cwd) {
  try {
    const stdout = execFileSync(exe, args, {
      cwd,
      encoding: 'utf8',
      windowsHide: true,
      maxBuffer: 128 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    return { exitCode: 0, stdout: stdout ?? '', stderr: '' }
  } catch (err) {
    return {
      exitCode: typeof err.status === 'number' ? err.status : 1,
      stdout: typeof err.stdout === 'string' ? err.stdout : '',
      stderr: typeof err.stderr === 'string' ? err.stderr : String(err.message || ''),
    }
  }
}

function isExcludedPath(relPath) {
  const norm = relPath.replaceAll('\\', '/').replace(/^\.\//, '')
  const segments = norm.split('/')
  const excludedDirs = new Set([
    'test', 'tests', '__tests__', 'spec', 'fixtures', 'testdata',
    'examples', 'docs', 'vendor', 'node_modules', 'dist', 'build',
  ])
  if (segments.some((s) => excludedDirs.has(s.toLowerCase()))) return true
  if (norm.endsWith('.min.js')) return true
  return false
}

// Deviation D4 (logged in amendments.md): SARIF URIs carry the absolute temp clone prefix.
// Strip everything up to and including the repo's clone directory so that paths, canonical keys
// and source-context lookups are repo-relative and deterministic across runs.
function repoRelativePath(uri, repoId) {
  const marker = `${repoId}/`
  const idx = uri.indexOf(`/${marker}`)
  if (idx >= 0) return uri.slice(idx + 1 + marker.length)
  if (uri.startsWith(marker)) return uri.slice(marker.length)
  return uri
}

// Deviation D2 (logged in amendments.md): SCA/dependency findings are out of scope for Stage-1
// source-code candidates and are excluded before labeling.
function isScaRule(ruleId) {
  return ruleId.startsWith('sca-osv-') || ruleId.startsWith('sca-unpinned')
}

// Deviation D3 (logged in amendments.md): CWE is read from SARIF rule metadata
// (rule.name / rule.properties.tags / rule.help), never from ruleId.
function cweFromRule(rule) {
  if (!rule) return 'CWE-UNKNOWN'
  const candidates = [
    rule.name,
    ...(rule.properties?.tags || []),
    rule.shortDescription?.text,
    rule.help?.text,
  ]
  for (const text of candidates) {
    const m = typeof text === 'string' ? text.match(/\bCWE-\d+\b/) : null
    if (m) return m[0]
  }
  return 'CWE-UNKNOWN'
}

function readContextLines(repoDir, relPath, line, radius = 12) {
  const full = path.resolve(repoDir, relPath)
  const safeBase = path.resolve(repoDir)
  if (!full.startsWith(safeBase + path.sep) || !fs.existsSync(full)) return null
  const lines = fs.readFileSync(full, 'utf8').split(/\r?\n/)
  const start = Math.max(1, line - radius)
  const end = Math.min(lines.length, line + radius)
  return {
    startLine: start,
    endLine: end,
    snippet: lines
      .slice(start - 1, end)
      .map((text, idx) => `${start + idx}: ${text}`)
      .join('\n'),
  }
}

fs.mkdirSync(path.join(opts.outDir, 'reviewer-packets'), { recursive: true })
const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'paper2-exp-b-extract-'))
const cliVersion = execSafe(opts.binPath, ['--version'], root).stdout.trim()
const cliBinSha256 = sha256File(opts.binPath)

const selectedRepos = manifest.repositories.filter(
  (r) => !opts.repoFilter || opts.repoFilter.has(r.id)
)

const allCandidates = []
const blindKey = []
const repoStats = []

for (const repo of selectedRepos) {
  const cloneDir = path.join(workDir, repo.id)
  fs.mkdirSync(cloneDir, { recursive: true })
  execSafe('git', ['init', '-q'], cloneDir)
  execSafe('git', ['remote', 'add', 'origin', repo.url], cloneDir)
  const fetchRes = execSafe('git', ['fetch', '--depth', '1', 'origin', repo.commit], cloneDir)
  if (fetchRes.exitCode !== 0) {
    throw new Error(`git fetch failed for ${repo.repo}@${repo.commit}: ${fetchRes.stderr}`)
  }
  const coRes = execSafe('git', ['checkout', '-q', 'FETCH_HEAD'], cloneDir)
  if (coRes.exitCode !== 0) {
    throw new Error(`git checkout failed for ${repo.repo}: ${coRes.stderr}`)
  }
  const actualHead = execSafe('git', ['rev-parse', 'HEAD'], cloneDir).stdout.trim()
  if (actualHead !== repo.commit) {
    throw new Error(`Commit mismatch for ${repo.repo}: expected ${repo.commit}, got ${actualHead}`)
  }

  const sarifPath = path.join(workDir, `${repo.id}.sarif.json`)
  const scanRes = execSafe(
    opts.binPath,
    [
      'scan',
      cloneDir,
      '--backend', 'rust',
      '--no-llm',
      '--no-cve',
      '--no-cross-file',
      '--no-stream',
      '--output', 'sarif',
      '--output-file', sarifPath,
    ],
    root
  )

  let rawResults = []
  const ruleMeta = new Map()
  if (fs.existsSync(sarifPath)) {
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'))
    for (const run of sarif.runs || []) {
      for (const rule of run.tool?.driver?.rules || []) ruleMeta.set(rule.id, rule)
    }
    rawResults = (sarif.runs || []).flatMap((run) => run.results || [])
  }

  let excludedByPath = 0
  let excludedSca = 0
  let duplicateDropped = 0
  const seenKeys = new Set()
  const cweCounts = {}
  let kept = 0

  for (const r of rawResults) {
    const loc = r.locations?.[0]?.physicalLocation
    const uri = repoRelativePath(
      (loc?.artifactLocation?.uri || '').replace(/^file:\/\//, '').replaceAll('\\', '/'),
      repo.id
    )
    if (!uri || isExcludedPath(uri)) {
      excludedByPath++
      continue
    }
    const ruleId = r.ruleId || 'UNKNOWN'
    if (isScaRule(ruleId)) {
      excludedSca++
      continue
    }
    const line = loc?.region?.startLine || 1
    const cwe = cweFromRule(ruleMeta.get(ruleId))
    const canonicalKey = `${repo.id}|${cwe}|${uri}|${line}`
    if (seenKeys.has(canonicalKey)) {
      duplicateDropped++
      continue
    }
    seenKeys.add(canonicalKey)

    const blindId = `expb-${sha256Str(`${opts.seed}|${canonicalKey}`).slice(0, 12)}`
    const ctx = readContextLines(cloneDir, uri, line)
    allCandidates.push({
      blindId,
      repoId: repo.id,
      repo: repo.repo,
      commit: repo.commit,
      language: repo.language,
      path: uri,
      line,
      cwe,
      ruleId,
      severity: r.level || r.properties?.severity || 'warning',
      message: r.message?.text || '',
      context: ctx,
    })
    blindKey.push({
      blindId,
      canonicalKey,
      repoId: repo.id,
      commit: repo.commit,
      path: uri,
      line,
      cwe,
      ruleId,
    })
    cweCounts[cwe] = (cweCounts[cwe] || 0) + 1
    kept++
  }

  repoStats.push({
    repoId: repo.id,
    repo: repo.repo,
    commit: repo.commit,
    language: repo.language,
    scanExitCode: scanRes.exitCode,
    rawFindings: rawResults.length,
    excludedByPath,
    excludedSca,
    duplicateDropped,
    distinctKept: kept,
    cweCounts,
  })
}

const frozenJsonl = allCandidates.map((c) => JSON.stringify(c)).join('\n') + (allCandidates.length ? '\n' : '')
fs.writeFileSync(path.join(opts.outDir, 'candidates-frozen.jsonl'), frozenJsonl, 'utf8')
fs.writeFileSync(path.join(opts.outDir, 'blind-key.json'), JSON.stringify(blindKey, null, 2), 'utf8')

const blindedView = allCandidates.map((c) => ({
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

const r1Packet = deterministicShuffle(blindedView, opts.seed + 1)
const r2Packet = deterministicShuffle(blindedView, opts.seed + 2)
fs.writeFileSync(
  path.join(opts.outDir, 'reviewer-packets', 'reviewer-1.jsonl'),
  r1Packet.map((x) => JSON.stringify(x)).join('\n') + (r1Packet.length ? '\n' : ''),
  'utf8'
)
fs.writeFileSync(
  path.join(opts.outDir, 'reviewer-packets', 'reviewer-2.jsonl'),
  r2Packet.map((x) => JSON.stringify(x)).join('\n') + (r2Packet.length ? '\n' : ''),
  'utf8'
)

const extractionManifest = {
  extractedAtUtc: new Date().toISOString(),
  manifestSha256: sha256File(manifestPath),
  cliVersion,
  cliBinarySha256: cliBinSha256,
  seed: opts.seed,
  totalDistinctCandidates: allCandidates.length,
  repositoriesExtracted: repoStats.length,
  meetsMinFindingsTarget: allCandidates.length >= manifest.predeclaredThresholds.claimC2.minimumDistinctFindingsTarget,
  candidatesFrozenSha256: sha256Str(frozenJsonl),
  blindKeySha256: sha256File(path.join(opts.outDir, 'blind-key.json')),
  repositories: repoStats,
}

fs.writeFileSync(
  path.join(opts.outDir, 'extraction-manifest.json'),
  JSON.stringify(extractionManifest, null, 2),
  'utf8'
)
fs.rmSync(workDir, { recursive: true, force: true })
console.log(JSON.stringify({
  repositoriesExtracted: extractionManifest.repositoriesExtracted,
  totalDistinctCandidates: extractionManifest.totalDistinctCandidates,
  meetsMinFindingsTarget: extractionManifest.meetsMinFindingsTarget,
}, null, 2))
