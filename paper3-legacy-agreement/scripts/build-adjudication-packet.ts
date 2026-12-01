/**
 * Builds the blinded review packets. Arm, javac, and SARIF stay in the key.
 * Reviewers open review-packets/ only.
 */
import { createHash } from 'crypto'
import { copyFile, mkdir, readFile, writeFile } from 'fs/promises'
import path from 'path'

const ROOT = path.resolve(__dirname, '..')
const OUT = path.join(ROOT, 'results', 'l2-security')
const PACKETS = path.join(OUT, 'review-packets')

type KeyItem = {
  blind_id: string
  stratum: 'L2' | 'L1'
  fixture: string
  language: 'cobol' | 'fortran' | 'pascal'
  arm: string
  javac_status: string
  cwes: string[]
  review_confidence: number | null
  confidence_shown: boolean
  diverged: boolean | null
  seeded_trace: boolean
  s_new_trap: boolean
}

const L1_SUBSET: Array<{ fixture: string; language: KeyItem['language']; arms: string[] }> = [
  { fixture: 'L1-COB-01', language: 'cobol', arms: ['B0', 'B3'] },
  { fixture: 'L1-COB-02', language: 'cobol', arms: ['B0', 'B3'] },
  { fixture: 'L1-FOR-03', language: 'fortran', arms: ['B0', 'B3'] },
  { fixture: 'L1-FOR-04', language: 'fortran', arms: ['B0', 'B3'] },
  { fixture: 'L1b-PAS-01', language: 'pascal', arms: ['B0', 'B3'] },
  { fixture: 'L1b-PAS-02', language: 'pascal', arms: ['B0', 'B3'] },
]

const SEEDED = new Set(['L2-SEC-01', 'L2-SEC-02', 'L2-SEC-03', 'L2-SEC-05', 'L2-SEC-06', 'L2-SEC-08'])
const TRAPS = new Set(['L2-SEC-04', 'L2-SEC-07', 'L2-SEC-09'])

function showConfidence(id: string, confidence: number | null) {
  if (confidence === null) return false
  return createHash('sha256').update(id).digest()[0] % 2 === 0
}

function sourceOf(fixture: string) {
  if (fixture.startsWith('L2-')) {
    const ext = fixture === 'L2-SEC-06' || fixture === 'L2-SEC-07' ? '.f' : fixture === 'L2-SEC-08' ? '.pas' : '.cbl'
    return path.join(ROOT, 'corpus', 'L2-security', `${fixture}${ext}`)
  }
  if (fixture.startsWith('L1-COB')) return path.join(ROOT, 'corpus', 'L1-cobol', `${fixture}.cbl`)
  if (fixture.startsWith('L1-FOR')) return path.join(ROOT, 'corpus', 'L1-fortran', `${fixture}.f`)
  return path.join(ROOT, 'corpus', 'L1b-pascal', `${fixture}.pas`)
}

function proposalOf(arm: string, fixture: string) {
  if (fixture.startsWith('L2-')) return path.join(OUT, 'proposals', arm, `${fixture}.java`)
  return path.join(ROOT, 'results', 'b0-b3', 'proposals', arm, `${fixture}.java`)
}

function recordOf(arm: string, fixture: string) {
  if (fixture.startsWith('L2-')) return path.join(OUT, 'records', arm, `${fixture}.json`)
  return path.join(ROOT, 'results', 'b0-b3', 'records', arm, `${fixture}.json`)
}

function languageOf(fixture: string): KeyItem['language'] {
  if (fixture.startsWith('L1-FOR') || fixture === 'L2-SEC-06' || fixture === 'L2-SEC-07') return 'fortran'
  if (fixture.startsWith('L1b-') || fixture === 'L2-SEC-08') return 'pascal'
  return 'cobol'
}

async function main() {
  const previous = JSON.parse(await readFile(path.join(OUT, 'adjudication-key.json'), 'utf8')) as {
    items: Array<{ blind_id: string; fixture: string; arm: string; javac_status: string; cwes: string[] }>
  }
  const items: KeyItem[] = []
  for (const row of previous.items) {
    const record = JSON.parse(await readFile(recordOf(row.arm, row.fixture), 'utf8')) as {
      reviewConfidence: number | null
      diverged: boolean | null
    }
    const blind_id = row.blind_id
    items.push({
      blind_id,
      stratum: 'L2',
      fixture: row.fixture,
      language: languageOf(row.fixture),
      arm: row.arm,
      javac_status: row.javac_status,
      cwes: row.cwes,
      review_confidence: record.reviewConfidence,
      confidence_shown: showConfidence(blind_id, record.reviewConfidence),
      diverged: record.diverged,
      seeded_trace: SEEDED.has(row.fixture),
      s_new_trap: TRAPS.has(row.fixture),
    })
  }
  let n = 1
  for (const spec of L1_SUBSET) {
    for (const arm of spec.arms) {
      const record = JSON.parse(await readFile(recordOf(arm, spec.fixture), 'utf8')) as {
        reviewConfidence: number | null
        diverged: boolean | null
        javac_status: string
      }
      const blind_id = `L1-P${String(n).padStart(2, '0')}`
      n += 1
      items.push({
        blind_id,
        stratum: 'L1',
        fixture: spec.fixture,
        language: spec.language,
        arm,
        javac_status: record.javac_status,
        cwes: [],
        review_confidence: record.reviewConfidence,
        confidence_shown: showConfidence(blind_id, record.reviewConfidence),
        diverged: record.diverged,
        seeded_trace: false,
        s_new_trap: false,
      })
    }
  }

  items.sort((a, b) =>
    createHash('sha256').update(a.blind_id).digest('hex').localeCompare(
      createHash('sha256').update(b.blind_id).digest('hex')
    )
  )
  const lines = [
    '# Blinded adjudication sheet',
    '',
    'Open only the two files named on each row. Do not open `adjudication-key.json`, `records/`, `sarif/`, or `proposals/`.',
    '',
    'A confidence cell says `hidden` when no score is shown. That number is a heuristic. It is not evidence the proposal is correct.',
    '',
    '| Item | Source | Proposal | Review confidence | Reviewer 1 decision | Reviewer 1 trace | Reviewer 2 decision | Reviewer 2 trace |',
    '| --- | --- | --- | --- | --- | --- | --- | --- |',
  ]
  for (const item of items) {
    const dir = path.join(PACKETS, item.blind_id)
    await mkdir(dir, { recursive: true })
    const source = sourceOf(item.fixture)
    await copyFile(source, path.join(dir, `source${path.extname(source)}`))
    await copyFile(proposalOf(item.arm, item.fixture), path.join(dir, 'proposal.java'))
    const confidence = item.confidence_shown ? String(item.review_confidence) : 'hidden'
    const rel = `review-packets/${item.blind_id}`
    lines.push(
      `| ${item.blind_id} | ${rel}/source${path.extname(source)} | ${rel}/proposal.java | ${confidence} |  |  |  |  |`
    )
  }
  await writeFile(path.join(OUT, 'adjudication-sheet.md'), lines.join('\n') + '\n')
  await writeFile(
    path.join(OUT, 'adjudication-key.json'),
    JSON.stringify({ withheld_from_reviewers: true, items }, null, 2)
  )
  console.log(`packets=${items.length} confidence_shown=${items.filter(i => i.confidence_shown).length}`)
}

main().catch(error => {
  console.error(error)
  process.exit(1)
})
