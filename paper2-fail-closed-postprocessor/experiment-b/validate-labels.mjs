#!/usr/bin/env node
/**
 * Validate Experiment B reviewer label JSONL against a frozen packet.
 *
 * Usage:
 *   node validate-labels.mjs --packet reviewer-1.jsonl --labels reviewer-1-labels.jsonl --reviewer-id reviewer-1
 */

import fs from 'node:fs'
import path from 'node:path'

const ALLOWED_LABELS = new Set(['true_finding', 'false_positive', 'uncertain'])
const ALLOWED_REVIEWERS = new Set(['reviewer-1', 'reviewer-2'])

function parseArgs(argv) {
  let packet = null
  let labels = null
  let reviewerId = null
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--packet' && argv[i + 1]) packet = path.resolve(argv[++i])
    else if (argv[i] === '--labels' && argv[i + 1]) labels = path.resolve(argv[++i])
    else if (argv[i] === '--reviewer-id' && argv[i + 1]) reviewerId = argv[++i]
  }
  if (!packet || !labels || !reviewerId) {
    console.error(
      'Usage: validate-labels.mjs --packet <packet.jsonl> --labels <labels.jsonl> --reviewer-id reviewer-1|reviewer-2'
    )
    process.exit(2)
  }
  if (!ALLOWED_REVIEWERS.has(reviewerId)) {
    console.error(`Invalid --reviewer-id: ${reviewerId}`)
    process.exit(2)
  }
  return { packet, labels, reviewerId }
}

function readJsonl(filePath) {
  if (!fs.existsSync(filePath)) {
    console.error(`File not found: ${filePath}`)
    process.exit(2)
  }
  const rows = []
  const text = fs.readFileSync(filePath, 'utf8')
  const lines = text.split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim()
    if (!line) continue
    try {
      rows.push({ lineNo: i + 1, row: JSON.parse(line) })
    } catch (err) {
      console.error(`JSON parse error at ${filePath}:${i + 1}: ${err.message}`)
      process.exit(1)
    }
  }
  return rows
}

const opts = parseArgs(process.argv.slice(2))
const packetRows = readJsonl(opts.packet)
const labelRows = readJsonl(opts.labels)

const packetIds = new Set()
for (const { row } of packetRows) {
  if (!row.blind_id) {
    console.error('Packet row missing blind_id')
    process.exit(1)
  }
  packetIds.add(row.blind_id)
}

const errors = []
const seen = new Set()
const labelCounts = { true_finding: 0, false_positive: 0, uncertain: 0 }
let durationSum = 0
let durationN = 0

for (const { lineNo, row } of labelRows) {
  const loc = `labels:${lineNo}`
  if (typeof row.blind_id !== 'string' || !row.blind_id) {
    errors.push(`${loc}: missing blind_id`)
    continue
  }
  if (!packetIds.has(row.blind_id)) {
    errors.push(`${loc}: blind_id not in packet: ${row.blind_id}`)
  }
  if (seen.has(row.blind_id)) {
    errors.push(`${loc}: duplicate blind_id: ${row.blind_id}`)
  }
  seen.add(row.blind_id)

  if (row.reviewer_id !== opts.reviewerId) {
    errors.push(`${loc}: reviewer_id is "${row.reviewer_id}", expected "${opts.reviewerId}"`)
  }
  if (!ALLOWED_LABELS.has(row.label)) {
    errors.push(`${loc}: invalid label "${row.label}"`)
  } else {
    labelCounts[row.label]++
  }

  if (row.label === 'true_finding') {
    if (typeof row.adjudicated_cwe !== 'string' || !/^CWE-\d+$/.test(row.adjudicated_cwe)) {
      errors.push(`${loc}: true_finding requires adjudicated_cwe like CWE-89`)
    }
  } else if (row.adjudicated_cwe !== null && row.adjudicated_cwe !== undefined) {
    errors.push(`${loc}: ${row.label} requires adjudicated_cwe: null`)
  }

  if (typeof row.review_duration_sec !== 'number' || !(row.review_duration_sec > 0)) {
    errors.push(`${loc}: review_duration_sec must be a positive number`)
  } else {
    durationSum += row.review_duration_sec
    durationN++
  }

  if (typeof row.rationale !== 'string' || row.rationale.trim().length < 8) {
    errors.push(`${loc}: rationale must be a non-trivial string`)
  }
}

const missing = [...packetIds].filter((id) => !seen.has(id))
if (missing.length) {
  errors.push(`missing ${missing.length} packet blind_id(s); first: ${missing.slice(0, 5).join(', ')}`)
}

const complete = errors.length === 0 && missing.length === 0 && seen.size === packetIds.size
const report = {
  complete,
  packetCandidates: packetIds.size,
  labeled: seen.size,
  missing: missing.length,
  labelCounts,
  meanReviewDurationSec: durationN ? Number((durationSum / durationN).toFixed(2)) : null,
  totalReviewDurationHours: durationN ? Number((durationSum / 3600).toFixed(2)) : null,
  errorCount: errors.length,
  errors: errors.slice(0, 50),
}

console.log(JSON.stringify(report, null, 2))
process.exit(complete ? 0 : 1)
