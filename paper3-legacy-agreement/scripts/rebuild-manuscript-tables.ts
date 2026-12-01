/**
 * Rebuild Paper 3 table cells from the frozen proposal records.
 * Does not call a model and does not rewrite result files.
 *
 * pnpm exec tsx benchmarks/paper3-legacy-migration/scripts/rebuild-manuscript-tables.ts
 */
import { readdir, readFile } from 'fs/promises'
import path from 'path'

const ROOT = path.resolve(__dirname, '..')

type Rec = {
  arm: string
  id: string
  language: string
  model_call: string
  reviewConfidence: number | null
  javac_status: string
  java_status: string | null
  java_exit: number | null
  in_d_io_denominator: boolean
  diverged: boolean | null
  stdout_normalized_match: boolean | null
  stdout_byte_match: boolean | null
}

type Bucket = 'compile' | 'runtime' | 'diverge' | 'match'

const ARM_DIRS: Array<[string, string]> = [
  ['b0-b3/records', 'B0'],
  ['b0-b3/records', 'B1'],
  ['b0-b3/records', 'B2'],
  ['b0-b3/records', 'B3'],
  ['a1-a5/records', 'A1'],
  ['a1-a5/records', 'A2'],
  ['a1-a5/records', 'A3'],
  ['a1-a5/records', 'A4'],
  ['a1-a5/records', 'A5'],
  ['b3-v2/records', 'B3V2'],
  ['b3-v3/records', 'B3V3'],
]

const ARM_LABEL: Record<string, string> = {
  B0: 'B0',
  B1: 'B1',
  B2: 'B2',
  B3: 'B3',
  A1: 'A1',
  A2: 'A2',
  A3: 'A3',
  A4: 'A4',
  A5: 'A5',
  B3V2: 'B3-v2',
  B3V3: 'B3-v3',
}

const LANGS = ['cobol', 'fortran', 'pascal'] as const

function bucket(row: Rec): Bucket {
  if (row.javac_status !== 'ok') return 'compile'
  if (row.java_status !== 'ok' || row.java_exit !== 0) return 'runtime'
  if (row.diverged === true) return 'diverge'
  if (row.diverged === false && row.in_d_io_denominator) return 'match'
  throw new Error(`unclassified ${row.arm} ${row.id}`)
}

function round3(value: number) {
  return (Math.round(value * 1000) / 1000).toFixed(3)
}

function mean(values: number[]) {
  if (!values.length) return null
  return values.reduce((sum, value) => sum + value, 0) / values.length
}

async function load(): Promise<Rec[]> {
  const rows: Rec[] = []
  for (const [dir, arm] of ARM_DIRS) {
    const folder = path.join(ROOT, 'results', dir, arm)
    let names: string[] = []
    try {
      names = (await readdir(folder)).filter(name => name.endsWith('.json'))
    } catch {
      continue
    }
    for (const name of names) {
      const row = JSON.parse(await readFile(path.join(folder, name), 'utf8')) as Rec
      rows.push(row)
    }
  }
  return rows
}

function brier(rows: Rec[]) {
  const scored = rows.filter(
    row => row.in_d_io_denominator && typeof row.reviewConfidence === 'number' && row.diverged !== null
  )
  if (!scored.length) return null
  const terms = scored.map(row => {
    const p = (row.reviewConfidence as number) / 100
    const yAgree = row.diverged ? 0 : 1
    return (p - yAgree) ** 2
  })
  const bs = terms.reduce((sum, term) => sum + term, 0) / terms.length
  const yBar = scored.filter(row => !row.diverged).length / scored.length
  const reference = yBar * (1 - yBar)
  return { n: scored.length, brier: bs, reference, yAgree: yBar }
}

async function main() {
  const rows = await load()
  const arms = [...new Set(rows.map(row => row.arm))]
  console.log('# Brier uses y_agree = 1 on a normalized stdout match. p = reviewConfidence/100.')
  console.log('# ref is the in-sample base-rate benchmark y_bar*(1-y_bar) on the same n paired fixtures.')
  console.log('# stratum')
  for (const arm of arms) {
    for (const language of LANGS) {
      const group = rows.filter(row => row.arm === arm && row.language === language)
      if (!group.length) continue
      const proposals = group.filter(row => row.model_call === 'ok')
      const compiled = proposals.filter(row => row.javac_status === 'ok')
      const paired = proposals.filter(row => row.in_d_io_denominator)
      const diverged = paired.filter(row => row.diverged)
      const matched = paired.filter(row => row.diverged === false)
      const conf = proposals
        .map(row => row.reviewConfidence)
        .filter((value): value is number => typeof value === 'number')
      const score = brier(proposals)
      const oneMinus = proposals.length ? 1 - compiled.length / proposals.length : null
      const dIo = paired.length ? diverged.length / paired.length : null
      console.log(
        [
          ARM_LABEL[arm] ?? arm,
          language,
          `${proposals.length}/${group.length}`,
          oneMinus === null ? 'NR' : oneMinus.toFixed(3),
          String(paired.length),
          dIo === null ? 'NR' : dIo.toFixed(3),
          `e2e ${matched.length}/${proposals.length}`,
          conf.length ? round3(mean(conf) as number) : 'NR',
          score ? `Brier ${round3(score.brier)} n=${score.n} ref ${round3(score.reference)} agree ${round3(score.yAgree)}` : 'Brier NR',
        ].join(' | ')
      )
    }
  }

  console.log('\n# confidence by outcome')
  for (const arm of arms) {
    for (const language of LANGS) {
      const group = rows.filter(row => row.arm === arm && row.language === language && typeof row.reviewConfidence === 'number')
      if (!group.length) continue
      const parts = (['compile', 'runtime', 'diverge', 'match'] as Bucket[]).map(name => {
        const chosen = group.filter(row => bucket(row) === name)
        const avg = mean(chosen.map(row => row.reviewConfidence as number))
        return `${name} ${chosen.length}${avg === null ? '' : '@' + round3(avg)}`
      })
      console.log(`${ARM_LABEL[arm] ?? arm} ${language}: ${parts.join(' | ')}`)
    }
  }

  console.log('\n# matrix')
  const fixtures = [...new Set(rows.map(row => row.id))].sort()
  const header = ['fixture', ...arms.map(arm => ARM_LABEL[arm] ?? arm)]
  console.log(header.join('\t'))
  for (const id of fixtures) {
    const cells = arms.map(arm => {
      const row = rows.find(item => item.arm === arm && item.id === id)
      if (!row) return '—'
      const code = { compile: 'C', runtime: 'R', diverge: 'D', match: 'M' }[bucket(row)]
      return code
    })
    console.log([id, ...cells].join('\t'))
  }

  const byteNote = rows.filter(row => row.stdout_normalized_match === true && row.stdout_byte_match === false)
  console.log(`\nnormalized match but byte mismatch: ${byteNote.length}`)
}

main().catch(error => {
  console.error(error)
  process.exit(1)
})
