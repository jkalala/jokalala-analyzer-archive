/**
 * Paper 3 ablations A1–A5. Each arm is one flag on EnterpriseTranslationEngine.
 * With no flag, that engine follows the B3 path. Temperature stays the engine's
 * DeepSeek value of 0.1. A2 runs on COBOL only.
 */
import { createHash } from 'crypto'
import { spawn } from 'child_process'
import { mkdir, readFile, readdir, writeFile } from 'fs/promises'
import path from 'path'

const ROOT = path.resolve(__dirname, '..')
const REPO = path.resolve(ROOT, '../..')
const B3V3_RUN = process.argv.includes('--b3v3')
const B3V2_RUN = process.argv.includes('--b3v2') && !B3V3_RUN
const OUT = path.join(
  ROOT,
  'results',
  B3V3_RUN ? 'b3-v3' : B3V2_RUN ? 'b3-v2' : 'a1-a5'
)
const ENV_FILE = path.resolve(REPO, '../jokalala/.env.local')
const ARMS = (
  B3V3_RUN ? ['B3V3'] : B3V2_RUN ? ['B3V2'] : ['A1', 'A2', 'A3', 'A4', 'A5']
) as readonly string[]
type Arm = 'A1' | 'A2' | 'A3' | 'A4' | 'A5' | 'B3V2' | 'B3V3'

const PAPER3: Record<Arm, Record<string, boolean>> = {
  A1: { stripContext: true },
  A2: { windowChunks: true },
  A3: { genericPrompt: true },
  A4: { omitCobolRuntime: true },
  A5: { skipValidation: true },
  B3V2: { b3v2: true },
  B3V3: { b3v3: true },
}

type Fixture = {
  id: string
  language: 'cobol' | 'fortran' | 'pascal'
  sourcePath: string
  goldenPath: string
}

type RecordOut = {
  arm: Arm
  id: string
  language: string
  model_call: 'ok' | 'error'
  model_error?: string
  provider?: string
  model?: string
  temperature_sent?: number | null
  chunks?: number
  reviewConfidence: number | null
  requiresHumanReview: boolean | null
  claimsBehavioralEquivalence: boolean | null
  logicEquivalenceScore: number | null
  honesty_emitted: boolean
  javac_status: 'not_run' | 'ok' | 'fail'
  javac_stderr?: string
  java_status: 'not_run' | 'ok' | 'fail' | 'timeout'
  java_exit?: number | null
  java_stderr?: string
  stdout_normalized_match: boolean | null
  stdout_byte_match: boolean | null
  in_d_io_denominator: boolean
  diverged: boolean | null
}

function loadEnv(text: string) {
  for (const raw of text.split(/\n/)) {
    const line = raw.trim()
    if (!line || line.startsWith('#')) continue
    const eq = line.indexOf('=')
    if (eq < 1) continue
    const key = line.slice(0, eq).trim()
    let value = line.slice(eq + 1).trim()
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1)
    }
    if (process.env[key] === undefined) process.env[key] = value
  }
}

function isolate() {
  delete process.env.POSTGRES_URL
  delete process.env.DATABASE_REPLICA_URL
  delete process.env.REDIS_URL
  delete process.env.REDIS_HOST
  delete process.env.REDIS_PASSWORD
  delete process.env.DEEPSEEK_API_URL
  process.env.DATABASE_URL = 'postgresql://127.0.0.1:1/paper3-closed'
}

function safe(text: string) {
  return text.replace(/sk-[A-Za-z0-9_\-]+/g, 'sk-REDACTED').slice(0, 1500)
}

function sha256(text: string) {
  return createHash('sha256').update(text).digest('hex')
}

function normNewlines(text: string) {
  return text.replace(/\r\n/g, '\n').replace(/\r/g, '\n')
}

function className(java: string) {
  const pub = java.match(
    /\bpublic\s+(?:(?:final|abstract|sealed|strictfp)\s+)*class\s+([A-Za-z_]\w*)/
  )
  if (pub) return pub[1]
  const any = java.match(/\bclass\s+([A-Za-z_]\w*)/)
  return any ? any[1] : null
}

async function runCmd(cmd: string, args: string[], cwd: string, timeoutMs: number) {
  return new Promise<{ code: number | null; stdout: string; stderr: string; timedOut: boolean }>(
    resolve => {
      const child = spawn(cmd, args, { cwd, windowsHide: true })
      let stdout = ''
      let stderr = ''
      const timer = setTimeout(() => {
        child.kill()
        resolve({ code: null, stdout, stderr, timedOut: true })
      }, timeoutMs)
      child.stdout.on('data', d => {
        stdout += d.toString()
      })
      child.stderr.on('data', d => {
        stderr += d.toString()
      })
      child.on('close', code => {
        clearTimeout(timer)
        resolve({ code, stdout, stderr, timedOut: false })
      })
    }
  )
}

async function fixtures(): Promise<Fixture[]> {
  const groups: Array<[Fixture['language'], string, string]> = [
    ['cobol', 'corpus/L1-cobol', '.cbl'],
    ['fortran', 'corpus/L1-fortran', '.f'],
    ['pascal', 'corpus/L1b-pascal', '.pas'],
  ]
  const out: Fixture[] = []
  for (const [language, dir, ext] of groups) {
    const names = (await readdir(path.join(ROOT, dir))).filter(n => n.endsWith(ext)).sort()
    for (const name of names) {
      const id = name.slice(0, -ext.length)
      out.push({
        id,
        language,
        sourcePath: path.join(ROOT, dir, name),
        goldenPath: path.join(ROOT, dir, 'golden_stdout', `${id}.stdout.txt`),
      })
    }
  }
  return out
}

async function compileAndRun(java: string, work: string, fixture: Fixture) {
  const name = className(java)
  const record: Pick<
    RecordOut,
    | 'javac_status'
    | 'javac_stderr'
    | 'java_status'
    | 'java_exit'
    | 'java_stderr'
    | 'stdout_normalized_match'
    | 'stdout_byte_match'
    | 'in_d_io_denominator'
    | 'diverged'
  > = {
    javac_status: 'not_run',
    java_status: 'not_run',
    stdout_normalized_match: null,
    stdout_byte_match: null,
    in_d_io_denominator: false,
    diverged: null,
  }
  if (!name || !java.trim()) {
    record.javac_status = 'fail'
    record.javac_stderr = 'No Java class declaration in the proposal.'
    return record
  }
  await mkdir(work, { recursive: true })
  await writeFile(
    path.join(work, `${name}.java`),
    java.endsWith('\n') ? java : `${java}\n`,
    'utf8'
  )
  const compiled = await runCmd('javac', ['-encoding', 'UTF-8', `${name}.java`], work, 30000)
  if (compiled.code !== 0) {
    record.javac_status = 'fail'
    record.javac_stderr = safe(compiled.stderr || compiled.stdout)
    return record
  }
  record.javac_status = 'ok'
  const ran = await runCmd('java', ['-cp', work, name], work, 15000)
  if (ran.timedOut) {
    record.java_status = 'timeout'
    return record
  }
  if (ran.code !== 0) {
    record.java_status = 'fail'
    record.java_exit = ran.code
    record.java_stderr = safe(ran.stderr)
    return record
  }
  record.java_status = 'ok'
  record.java_exit = 0
  const golden = await readFile(fixture.goldenPath)
  record.stdout_byte_match = Buffer.from(ran.stdout, 'utf8').equals(golden)
  record.stdout_normalized_match =
    normNewlines(ran.stdout) === normNewlines(golden.toString('utf8'))
  record.in_d_io_denominator = true
  record.diverged = record.stdout_normalized_match === false
  return record
}

async function one(arm: Arm, fixture: Fixture): Promise<RecordOut> {
  const recordPath = path.join(OUT, 'records', arm, `${fixture.id}.json`)
  if (!process.argv.includes('--force')) {
    try {
      const existing = JSON.parse(await readFile(recordPath, 'utf8')) as RecordOut
      if (existing.model_call === 'ok') return existing
    } catch {
      /* first attempt */
    }
  }
  const source = await readFile(fixture.sourcePath, 'utf8')
  const base: RecordOut = {
    arm,
    id: fixture.id,
    language: fixture.language,
    model_call: 'error',
    reviewConfidence: null,
    requiresHumanReview: null,
    claimsBehavioralEquivalence: null,
    logicEquivalenceScore: null,
    honesty_emitted: false,
    javac_status: 'not_run',
    java_status: 'not_run',
    stdout_normalized_match: null,
    stdout_byte_match: null,
    in_d_io_denominator: false,
    diverged: null,
    provider: 'deepseek',
    model: process.env.DEEPSEEK_MODEL ?? 'deepseek-chat',
    temperature_sent: 0.1,
  }
  let java = ''
  try {
    const { enterpriseTranslationEngine } = await import(
      '@/lib/enterprise/translate/engine'
    )
    const copybook =
      fixture.id === 'L1-COB-06'
        ? {
            members: {
              CUSTREC: await readFile(path.join(ROOT, 'corpus/L1-cobol/CUSTREC.cpy'), 'utf8'),
            },
            source: 'file-system' as const,
          }
        : undefined
    const result = await enterpriseTranslationEngine.translate({
      sourceCode: source,
      sourceLanguage: fixture.language,
      targetLanguage: 'java',
      projectId: `paper3-${arm.toLowerCase()}`,
      userId: 1,
      sourceFile: fixture.id,
      copybookLibrary: copybook,
      options: { paper3: PAPER3[arm] },
    })
    java = result.translatedCode ?? ''
    base.model_call = result.success && java ? 'ok' : 'error'
    base.model_error = result.error ? safe(result.error) : undefined
    base.chunks = result.chunks?.length
    base.reviewConfidence = result.reviewConfidence ?? null
    base.requiresHumanReview = result.requiresHumanReview ?? null
    base.claimsBehavioralEquivalence = result.claimsBehavioralEquivalence
    base.logicEquivalenceScore = result.logicEquivalenceScore
    base.honesty_emitted = true
  } catch (error) {
    base.model_error = safe((error as Error).message)
  }
  if (base.model_call === 'ok') {
    await mkdir(path.join(OUT, 'proposals', arm), { recursive: true })
    await writeFile(path.join(OUT, 'proposals', arm, `${fixture.id}.java`), java, 'utf8')
    Object.assign(
      base,
      await compileAndRun(java, path.join(OUT, 'javac', arm, fixture.id), fixture)
    )
  }
  await mkdir(path.dirname(recordPath), { recursive: true })
  await writeFile(recordPath, JSON.stringify(base, null, 2), 'utf8')
  console.log(
    `${arm} ${fixture.id} model=${base.model_call} chunks=${base.chunks ?? '-'} javac=${base.javac_status} run=${base.java_status} diverged=${base.diverged}`
  )
  return base
}

function stratum(rows: RecordOut[]) {
  const proposals = rows.filter(r => r.model_call === 'ok')
  const compiled = proposals.filter(r => r.javac_status === 'ok')
  const paired = rows.filter(r => r.in_d_io_denominator)
  const diverged = paired.filter(r => r.diverged)
  const conf = proposals
    .map(r => r.reviewConfidence)
    .filter((n): n is number => typeof n === 'number')
  const brierRows = paired.filter(
    r => typeof r.reviewConfidence === 'number' && r.diverged !== null
  )
  const brier = brierRows.length
    ? brierRows.reduce((sum, r) => {
        const p = (r.reviewConfidence as number) / 100
        const y = r.diverged ? 1 : 0
        return sum + (p - y) ** 2
      }, 0) / brierRows.length
    : null
  return {
    n: rows.length,
    proposals: proposals.length,
    compile_ok: compiled.length,
    one_minus_c_javac: proposals.length ? 1 - compiled.length / proposals.length : null,
    paired_executions: paired.length,
    d_io: paired.length ? diverged.length / paired.length : null,
    mean_review_confidence: conf.length ? conf.reduce((a, b) => a + b, 0) / conf.length : null,
    brier,
  }
}

async function loadRecords(): Promise<RecordOut[]> {
  const rows: RecordOut[] = []
  for (const arm of ARMS) {
    const dir = path.join(OUT, 'records', arm)
    let names: string[] = []
    try {
      names = await readdir(dir)
    } catch {
      continue
    }
    for (const name of names.filter(n => n.endsWith('.json')).sort()) {
      rows.push(JSON.parse(await readFile(path.join(dir, name), 'utf8')) as RecordOut)
    }
  }
  return rows
}

async function writeSummary(records: RecordOut[]) {
  const byLang = ['cobol', 'fortran', 'pascal'] as const
  const expected = { cobol: 6, fortran: 5, pascal: 4 }
  const summary: Record<string, unknown> = {}
  for (const arm of ARMS) {
    summary[arm] = {}
    for (const language of byLang) {
      if ((arm === 'A2' || arm === 'B3V3') && language !== 'cobol') {
        ;(summary[arm] as Record<string, unknown>)[language] = {
          n: 0,
          applicable: false,
          one_minus_c_javac: null,
          d_io: null,
          mean_review_confidence: null,
          brier: null,
        }
        continue
      }
      const rows = records.filter(r => r.arm === arm && r.language === language)
      ;(summary[arm] as Record<string, unknown>)[language] = {
        ...stratum(rows),
        applicable: true,
        complete: rows.length === expected[language],
      }
    }
  }
  const files = [
    'lib/enterprise/translate/engine.ts',
    'lib/enterprise/cobol/parser.ts',
    'lib/enterprise/cobol/context-builder.ts',
    'lib/enterprise/fortran/parser.ts',
    'lib/ai/specialized-prompts.ts',
    'lib/legacy-review/honesty.ts',
    'lib/enterprise/migration/output-validator.ts',
  ]
  const hashes: Record<string, string> = {}
  for (const rel of files) hashes[rel] = sha256(await readFile(path.join(REPO, rel)))
  const head = await runCmd('git', ['rev-parse', 'HEAD'], REPO, 15000)
  const javacV = await runCmd('javac', ['-version'], REPO, 15000)
  const manifest = {
    baseline_commit: '95e8cd31',
    head: head.stdout.trim(),
    model: process.env.DEEPSEEK_MODEL ?? 'deepseek-chat',
    temperature_sent: 0.1,
    temperature_note:
      'Ablations call the unmodified provider path, which sends 0.1 for DeepSeek. B0–B2 in 95e8cd31 were sent at 0.',
    file_sha256: hashes,
    flags: PAPER3,
    a2: 'COBOL only. Fortran and Pascal are not applicable.',
    a4: 'Stitch does not inject COBOL runtime templates. The prompt tells the model to use BigDecimal and String instead of CobolDecimal, CobolInteger, CobolTable, and CobolString.',
    b3v3: B3V3_RUN
      ? 'COBOL only. The specialized COBOL prompt and the data dictionary map PIC fields to BigDecimal, long, int, String, and List, and they do not instruct CobolDecimal, CobolInteger, CobolString, or CobolTable. The arm also keeps the B3-v2 stitch and javac confidence cap. Not pooled with B3 or B3-v2.'
      : undefined,
    b3v2: B3V2_RUN
      ? 'Separate post-diagnostic arm. JDK BigDecimal/long/String when runtime templates are omitted, one top-level class, unclosed comments closed, short Pascal/VB6 files are not window-chunked, javac missing or failing caps review confidence at 50, and CALL SYSTEM / EXEC SQL must become ProcessBuilder / PreparedStatement. Not pooled with B3.'
      : undefined,
    a1_note:
      'Fortran and Pascal have no COBOL data dictionary. A1 still runs, and its context delta is empty for those languages.',
    javac: (javacV.stderr || javacV.stdout).trim(),
    side_effects:
      'DATABASE_URL points at a closed local port. REDIS_URL and DEEPSEEK_API_URL are unset. The engine default DeepSeek URL is used.',
    d_io:
      'Line-ending-normalized stdout among proposals that compiled and exited 0. A non-zero Java exit is a runtime failure, not a divergence.',
  }
  await writeFile(path.join(OUT, 'manifest.json'), JSON.stringify(manifest, null, 2), 'utf8')
  await writeFile(path.join(OUT, 'summary.json'), JSON.stringify(summary, null, 2), 'utf8')
  const title = B3V3_RUN
    ? '# Paper 3 B3-v3'
    : B3V2_RUN
      ? '# Paper 3 B3-v2'
      : '# Paper 3 A1–A5'
  const intro = B3V3_RUN
    ? 'B3-v3 is the COBOL prompt-context follow-up to B3-v2. Its cells are not part of the frozen B3, A1–A5, or B3-v2 tables. Fortran and Pascal were not run.'
    : B3V2_RUN
      ? 'B3-v2 is a post-diagnostic arm. Its cells are not part of the frozen B3 or A1–A5 tables. Languages are separate. NR was not measured.'
      : 'Each arm changes one factor from the B3 pipeline. Languages are separate. NR was not measured.'
  const tempLine = B3V3_RUN
    ? 'Temperature sent by the engine is 0.1. This run is COBOL only and is not pooled with B3 or B3-v2.'
    : B3V2_RUN
      ? 'Temperature sent by the engine is 0.1. This run is not pooled with B3.'
      : 'Temperature sent by the engine is 0.1. A2 is COBOL only.'
  const lines = [
    title,
    '',
    intro,
    tempLine,
    '',
    '| Arm | Language | Proposals | 1−C_javac | Paired | D_io | Mean confidence | Brier |',
    '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |',
  ]
  const cell = (n: number | null | undefined) => (n === null || n === undefined ? 'NR' : n.toFixed(3))
  for (const arm of ARMS) {
    for (const language of byLang) {
      const row = (summary[arm] as Record<string, ReturnType<typeof stratum> & { applicable?: boolean; complete?: boolean }>)[language]
      if (row.applicable === false) {
        lines.push(`| ${arm} | ${language} | n/a | NR | NR | NR | NR | NR |`)
        continue
      }
      const flag = row.complete ? '' : ' incomplete'
      lines.push(
        `| ${arm} | ${language}${flag} | ${row.proposals}/${row.n} | ${cell(row.one_minus_c_javac)} | ${row.paired_executions} | ${cell(row.d_io)} | ${cell(row.mean_review_confidence)} | ${cell(row.brier)} |`
      )
    }
  }
  await writeFile(path.join(OUT, 'summary.md'), lines.join('\n') + '\n', 'utf8')
  return lines
}

async function main() {
  loadEnv(await readFile(ENV_FILE, 'utf8'))
  isolate()
  for (const arm of ARMS) {
    await mkdir(path.join(OUT, 'records', arm), { recursive: true })
    await mkdir(path.join(OUT, 'proposals', arm), { recursive: true })
  }
  const arg = process.argv.find(a => a.startsWith('--arms='))
  const arms = (arg ? arg.slice(7).split(',') : [...ARMS]).filter((a): a is Arm =>
    (ARMS as readonly string[]).includes(a)
  )
  const onlyArg = process.argv.find(a => a.startsWith('--only='))
  const only = onlyArg ? new Set(onlyArg.slice(7).split(',')) : null
  const list = (await fixtures()).filter(f => !only || only.has(f.id))
  for (const arm of arms) {
    for (const fixture of list) {
      if ((arm === 'A2' || arm === 'B3V3') && fixture.language !== 'cobol') continue
      await one(arm, fixture)
    }
  }
  console.log((await writeSummary(await loadRecords())).join('\n'))
}

main().catch(error => {
  console.error(safe((error as Error).stack || (error as Error).message))
  process.exit(1)
})
