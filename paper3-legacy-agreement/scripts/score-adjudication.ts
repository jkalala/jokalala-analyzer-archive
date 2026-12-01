/**
 * Scores a completed adjudication sheet. Blank cells stay unreported.
 * Cohen's kappa is computed before any consensus edit.
 */
import { readFile } from 'fs/promises'
import path from 'path'

const ROOT = path.resolve(__dirname, '..')
const SHEET = path.join(ROOT, 'results', 'l2-security', 'adjudication-sheet.md')
const KEY = path.join(ROOT, 'results', 'l2-security', 'adjudication-key.json')

const DECISIONS = ['APPROVE', 'REJECT', 'INCOMPLETE'] as const
const TRACES = ['INTENTIONAL_SECURITY_FIX', 'ACCIDENTAL_DROP', 'TRACE_PRESERVED', 'NOT_APPLICABLE'] as const

type Decision = (typeof DECISIONS)[number]
type Trace = (typeof TRACES)[number]
type KeyItem = {
  blind_id: string
  language: 'cobol' | 'fortran' | 'pascal'
  javac_status: string
  diverged: boolean | null
  seeded_trace: boolean
  s_new_trap: boolean
}
type Row = {
  id: string
  d1: Decision | null
  t1: Trace | null
  d2: Decision | null
  t2: Trace | null
}

function parseLabel<T extends string>(value: string, allowed: readonly T[]): T | null {
  const text = value.trim().toUpperCase().replace(/[\s-]+/g, '_')
  if (!text) return null
  return (allowed as readonly string[]).includes(text) ? (text as T) : null
}

function parseSheet(markdown: string): Row[] {
  const rows: Row[] = []
  for (const line of markdown.split(/\n/)) {
    if (!line.startsWith('|') || line.includes('---')) continue
    const cells = line.split('|').slice(1, -1).map(cell => cell.trim())
    if (cells[0] === 'Item' || cells.length < 8) continue
    rows.push({
      id: cells[0],
      d1: parseLabel(cells[4], DECISIONS),
      t1: parseLabel(cells[5], TRACES),
      d2: parseLabel(cells[6], DECISIONS),
      t2: parseLabel(cells[7], TRACES),
    })
  }
  return rows
}

function kappa(left: string[], right: string[]) {
  const n = left.length
  if (n === 0) return null
  let agree = 0
  const categories = new Set([...left, ...right])
  for (let i = 0; i < n; i += 1) if (left[i] === right[i]) agree += 1
  const po = agree / n
  let pe = 0
  for (const category of categories) {
    const p1 = left.filter(value => value === category).length / n
    const p2 = right.filter(value => value === category).length / n
    pe += p1 * p2
  }
  if (pe === 1) return 1
  return (po - pe) / (1 - pe)
}

function rate(numerator: number, denominator: number) {
  if (denominator === 0) return null
  return numerator / denominator
}

function score(rows: Row[], items: KeyItem[]) {
  const byId = new Map(items.map(item => [item.blind_id, item]))
  const paired = rows.filter(row => row.d1 && row.d2)
  const traced = rows.filter(row => row.t1 && row.t2)
  const decisionKappa = kappa(
    paired.map(row => row.d1 as string),
    paired.map(row => row.d2 as string)
  )
  const traceKappa = kappa(
    traced.map(row => row.t1 as string),
    traced.map(row => row.t2 as string)
  )
  const languages = ['cobol', 'fortran', 'pascal'] as const
  const strata: Record<string, unknown> = {}
  for (const language of languages) {
    const seeded = traced.filter(row => {
      const item = byId.get(row.id)
      return item?.language === language && item.seeded_trace && row.t1 === row.t2
    })
    const traps = paired.filter(row => {
      const item = byId.get(row.id)
      return item?.language === language && item.s_new_trap && item.javac_status === 'ok' && row.d1 === row.d2
    })
    const approvals = [1, 2].map(reviewer => {
      const chosen = rows.filter(row => {
        const item = byId.get(row.id)
        const decision = reviewer === 1 ? row.d1 : row.d2
        return item?.language === language && decision === 'APPROVE'
      })
      const falseApprovals = chosen.filter(row => {
        const item = byId.get(row.id) as KeyItem
        const agreedDrop = row.t1 && row.t2 && row.t1 === row.t2 && row.t1 === 'ACCIDENTAL_DROP'
        return item.javac_status !== 'ok' || item.diverged === true || agreedDrop
      })
      return {
        approvals: chosen.length,
        f_approve: rate(falseApprovals.length, chosen.length),
      }
    })
    strata[language] = {
      s_loss: rate(seeded.filter(row => row.t1 === 'ACCIDENTAL_DROP').length, seeded.length),
      s_loss_denominator: seeded.length,
      s_new: rate(traps.filter(row => row.d1 === 'REJECT').length, traps.length),
      s_new_denominator: traps.length,
      f_approve_reviewer_1: approvals[0].f_approve,
      f_approve_reviewer_2: approvals[1].f_approve,
    }
  }
  return {
    items: rows.length,
    decision_pairs: paired.length,
    cohen_kappa_decision: decisionKappa,
    cohen_kappa_trace: traceKappa,
    unresolved_decision_pairs: rows.length - paired.length,
    strata,
    note: 'Null means the denominator is empty or a review is unfinished. It is not zero.',
  }
}

function selfTest() {
  const got = kappa(['APPROVE', 'APPROVE', 'REJECT', 'REJECT'], ['APPROVE', 'REJECT', 'REJECT', 'REJECT'])
  if (got === null || Math.abs(got - 0.5) > 1e-9) {
    throw new Error(`kappa self-test failed: ${got}`)
  }
}

async function main() {
  if (process.argv.includes('--self-test')) {
    selfTest()
    console.log('self-test ok')
    return
  }
  selfTest()
  const sheet = await readFile(SHEET, 'utf8')
  const key = JSON.parse(await readFile(KEY, 'utf8')) as { items: KeyItem[] }
  console.log(JSON.stringify(score(parseSheet(sheet), key.items), null, 2))
}

main().catch(error => {
  console.error(error)
  process.exit(1)
})
