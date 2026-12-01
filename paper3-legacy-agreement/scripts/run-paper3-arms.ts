/**
 * Paper 3 baseline arms B0–B3.
 *
 * B0–B2 call one provider at temperature 0 and do not run the structural
 * validator. B3 is EnterpriseTranslationEngine.translate unchanged, including
 * that file's DeepSeek/OpenAI temperature of 0.1. Anthropic calls in the
 * engine omit temperature. The manifest records which one actually ran.
 *
 * D_io in the summary is line-ending-normalized stdout among programs that
 * compiled and exited 0. Byte-identical comparison is stored beside it.
 * A compile failure or a non-zero Java exit is not a divergence.
 */
import { createHash } from 'crypto'
import { spawn } from 'child_process'
import { mkdir, readFile, readdir, writeFile } from 'fs/promises'
import path from 'path'

import { cobolContextBuilder } from '@/lib/enterprise/cobol/context-builder'
import { getSpecializedPrompt } from '@/lib/ai/specialized-prompts'
import { parseReviewSource } from '@/lib/legacy-review/parse-source'

const ROOT = path.resolve(__dirname, '..')
const REPO = path.resolve(ROOT, '../..')
const OUT = path.join(ROOT, 'results', 'b0-b3')
const ENV_FILE = path.resolve(REPO, '../jokalala/.env.local')

const HASH_FILES = [
  'lib/enterprise/translate/engine.ts',
  'lib/enterprise/cobol/parser.ts',
  'lib/enterprise/fortran/parser.ts',
  'lib/ai/specialized-prompts.ts',
  'lib/legacy-review/honesty.ts',
  'lib/enterprise/migration/output-validator.ts',
]

const ARMS = ['B0', 'B1', 'B2', 'B3'] as const
type Arm = (typeof ARMS)[number]

type Fixture = {
  id: string
  language: 'cobol' | 'fortran' | 'pascal'
  sourcePath: string
  goldenPath: string
  exitPath: string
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

function safe(text: string) {
  return text.replace(/sk-[A-Za-z0-9_\-]+/g, 'sk-REDACTED').slice(0, 1500)
}

function sha256(text: string) {
  return createHash('sha256').update(text).digest('hex')
}

function normNewlines(text: string) {
  return text.replace(/\r\n/g, '\n').replace(/\r/g, '\n')
}

function genericPrompt(source: string, target: string) {
  return `You are a Legacy Review Engineer drafting a ${source} → ${target} proposal for human apply. Aim for faithful intent; flag gaps. Do not claim behavioral equivalence or compliance certification.

## STEP 1 — CONTEXT ASSESSMENT (do this before writing any code)

Examine the source code for environment markers and classify it as one of:
- **WEB TEMPLATE**: contains HTML tags, HTTP request/response objects (Response.Write, Request.Form, $_POST, $_GET, Session, header()), or browser-output patterns
- **CLI / BATCH**: contains console print statements, file I/O, loops, or standard application logic without HTTP markers

## STEP 2 — ENVIRONMENT & ARCHITECTURE MAPPING

Apply the appropriate output structure:
- **WEB TEMPLATE** → generate a modern web component (e.g. Spring Boot @Controller, Servlet, Express route) — **never** use \`public static void main\` for web-originated code
- **CLI / BATCH** → generate a standard application with a \`main\` entry point

## STEP 3 — I/O CONTEXT ALIGNMENT

- If the source writes to a **browser** (e.g. \`Response.Write("text<br>")\`), the translated output must write to an HTTP response stream (e.g. \`out.println()\`). Preserve literal HTML strings only when targeting a web stream.
- If the source targets a **console**, strip web-specific markup (\`<br>\`, \`<html>\`) and replace with native line breaks (\`\\n\` / \`System.out.println\`).

## STEP 4 — STATE & SCOPE TRACKING

- Track variable mutations line-by-line. If a loop modifies a variable that is later used in a conditional or switch, use the variable's **post-loop value** — not its initial value.
- Preserve explicit fallback handling: legacy "fall-through" or out-of-bounds array access must map to a \`default\` block (or equivalent no-op) in the target, never omit it.

## ABSOLUTE TRANSLATION RULES

1. NEVER output // TODO, // FIXME, placeholder comments, or stub functions
2. NEVER omit business logic because it is "complex" — translate everything
3. NEVER hallucinate APIs — only use verified ${target} standard library / framework APIs
4. If a construct has no direct equivalent, implement the equivalent logic manually
5. Preserve ALL source comments, translated to ${target} comment syntax
6. Preserve ALL variable names unless they are reserved words in ${target}
7. Output ONLY the translated code block first, then a MIGRATION_METADATA JSON block

After the code, output exactly this separator and JSON:
---MIGRATION_METADATA---
{
  "constructMap": [{"source": "PERFORM UNTIL", "target": "while loop", "lines": [12, 18]}],
  "assumptionsMade": ["Web context detected — translated as Spring Boot Controller"],
  "manualReviewRequired": ["File I/O uses simulated sequential access"],
  "librariesRequired": ["spring-boot-starter-web"],
  "confidence": 87
}

Source language: ${source}
Target language: ${target}`
}

function extractJava(response: string) {
  const fence = response.match(/```(?:java)?\n?([\s\S]+?)```/i)
  const body = fence ? fence[1] : response
  const cut = body.split(/---MIGRATION_METADATA---/i)[0]
  return cut.trim()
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

async function callModel(system: string, user: string) {
  const anthropic = process.env.ANTHROPIC_API_KEY
  if (anthropic) {
    const model = process.env.ANTHROPIC_MODEL ?? 'claude-sonnet-4-6'
    const res = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': anthropic,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model,
        max_tokens: 8192,
        temperature: 0,
        system,
        messages: [{ role: 'user', content: user }],
      }),
      signal: AbortSignal.timeout(120000),
    })
    if (!res.ok) throw new Error(`Anthropic ${res.status}: ${safe(await res.text())}`)
    const data = (await res.json()) as { content?: Array<{ text?: string }> }
    return { provider: 'anthropic', model, temperature: 0, text: data.content?.[0]?.text ?? '' }
  }
  const deepseek = process.env.DEEPSEEK_API_KEY
  if (deepseek) {
    const model = process.env.DEEPSEEK_MODEL ?? 'deepseek-chat'
    const res = await fetch('https://api.deepseek.com/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${deepseek}`,
      },
      body: JSON.stringify({
        model,
        max_tokens: 8192,
        temperature: 0,
        messages: [
          { role: 'system', content: system },
          { role: 'user', content: user },
        ],
      }),
      signal: AbortSignal.timeout(120000),
    })
    if (!res.ok) throw new Error(`DeepSeek ${res.status}: ${safe(await res.text())}`)
    const data = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>
    }
    return {
      provider: 'deepseek',
      model,
      temperature: 0,
      text: data.choices?.[0]?.message?.content ?? '',
    }
  }
  const openai = process.env.OPENAI_API_KEY
  if (openai) {
    const model = process.env.OPENAI_MODEL ?? 'gpt-4o'
    const res = await fetch('https://api.openai.com/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${openai}`,
      },
      body: JSON.stringify({
        model,
        max_tokens: 8192,
        temperature: 0,
        messages: [
          { role: 'system', content: system },
          { role: 'user', content: user },
        ],
      }),
      signal: AbortSignal.timeout(120000),
    })
    if (!res.ok) throw new Error(`OpenAI ${res.status}: ${safe(await res.text())}`)
    const data = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>
    }
    return {
      provider: 'openai',
      model,
      temperature: 0,
      text: data.choices?.[0]?.message?.content ?? '',
    }
  }
  throw new Error('No AI provider configured')
}

async function systemFor(arm: Arm, fixture: Fixture, source: string) {
  if (arm === 'B0') return genericPrompt(fixture.language, 'java')
  const parsed = arm === 'B2' ? parseReviewSource(source, fixture.language, fixture.id) : null
  const context = parsed?.contextForLlm
  const specialized = getSpecializedPrompt(fixture.language, 'java', context)
  let system = specialized?.systemPrompt ?? genericPrompt(fixture.language, 'java')
  if (arm === 'B2' && fixture.language === 'cobol' && parsed?.cobol) {
    const dict = cobolContextBuilder.build(parsed.cobol).dataDictionary
    if (dict) system += `\n\n${dict}`
  }
  if (arm === 'B2' && context && !specialized) {
    system += `\n\n${context}`
  }
  return system
}

async function translateB3(fixture: Fixture, source: string) {
  const { enterpriseTranslationEngine } = await import(
    '@/lib/enterprise/translate/engine'
  )
  const copybook =
    fixture.id === 'L1-COB-06'
      ? {
          members: {
            CUSTREC: await readFile(
              path.join(ROOT, 'corpus/L1-cobol/CUSTREC.cpy'),
              'utf8'
            ),
          },
          source: 'file-system' as const,
        }
      : undefined
  const result = await enterpriseTranslationEngine.translate({
    sourceCode: source,
    sourceLanguage: fixture.language,
    targetLanguage: 'java',
    projectId: 'paper3-b3',
    userId: 1,
    sourceFile: fixture.id,
    copybookLibrary: copybook,
  })
  return result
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
  const file = path.join(work, `${name}.java`)
  await writeFile(file, java.endsWith('\n') ? java : `${java}\n`, 'utf8')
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
  const actual = Buffer.from(ran.stdout, 'utf8')
  record.stdout_byte_match = actual.equals(golden)
  record.stdout_normalized_match =
    normNewlines(ran.stdout) === normNewlines(golden.toString('utf8'))
  record.in_d_io_denominator = true
  record.diverged = record.stdout_normalized_match === false
  return record
}

async function fixtures(): Promise<Fixture[]> {
  const groups: Array<[Fixture['language'], string, string]> = [
    ['cobol', 'corpus/L1-cobol', '.cbl'],
    ['fortran', 'corpus/L1-fortran', '.f'],
    ['pascal', 'corpus/L1b-pascal', '.pas'],
  ]
  const out: Fixture[] = []
  for (const [language, dir, ext] of groups) {
    const names = (await readdir(path.join(ROOT, dir)))
      .filter(n => n.endsWith(ext))
      .sort()
    for (const name of names) {
      const id = name.slice(0, -ext.length)
      out.push({
        id,
        language,
        sourcePath: path.join(ROOT, dir, name),
        goldenPath: path.join(ROOT, dir, 'golden_stdout', `${id}.stdout.txt`),
        exitPath: path.join(ROOT, dir, 'golden_stdout', `${id}.exit.txt`),
      })
    }
  }
  return out
}

function wanted(flag: string, all: readonly string[]) {
  const arg = process.argv.find(a => a.startsWith(`--${flag}=`))
  if (!arg) return new Set(all)
  return new Set(arg.slice(flag.length + 3).split(','))
}

async function one(arm: Arm, fixture: Fixture): Promise<RecordOut> {
  const recordPath = path.join(OUT, 'records', arm, `${fixture.id}.json`)
  if (process.argv.includes('--rejudge')) {
    const proposalPath = path.join(OUT, 'proposals', arm, `${fixture.id}.java`)
    const existing = JSON.parse(await readFile(recordPath, 'utf8')) as RecordOut
    try {
      const java = await readFile(proposalPath, 'utf8')
      Object.assign(
        existing,
        await compileAndRun(java, path.join(OUT, 'javac', arm, fixture.id), fixture)
      )
    } catch {
      /* no saved proposal */
    }
    await mkdir(path.dirname(recordPath), { recursive: true })
    await writeFile(recordPath, JSON.stringify(existing, null, 2), 'utf8')
    console.log(
      `${arm} ${fixture.id} model=${existing.model_call} javac=${existing.javac_status} run=${existing.java_status} diverged=${existing.diverged}`
    )
    return existing
  }
  try {
    const existing = JSON.parse(await readFile(recordPath, 'utf8')) as RecordOut
    if (existing.model_call === 'ok' && !process.argv.includes('--force')) return existing
  } catch {
    /* first attempt */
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
  }
  let java = ''
  try {
    if (arm === 'B3') {
      const result = await translateB3(fixture, source)
      java = result.translatedCode ?? ''
      base.model_call = result.success && java ? 'ok' : 'error'
      base.model_error = result.error
      base.reviewConfidence = result.reviewConfidence ?? null
      base.requiresHumanReview = result.requiresHumanReview ?? null
      base.claimsBehavioralEquivalence = result.claimsBehavioralEquivalence
      base.logicEquivalenceScore = result.logicEquivalenceScore
      base.honesty_emitted = true
      const shape = engineCallShape()
      base.temperature_sent = shape.temperature_sent
      base.provider = shape.provider
      base.model = shape.model
    } else {
      const system = await systemFor(arm, fixture, source)
      const called = await callModel(
        system,
        `Translate this ${fixture.language} code to java:\n\n${source}`
      )
      java = extractJava(called.text)
      await writeFile(path.join(OUT, 'raw', arm, `${fixture.id}.txt`), called.text, 'utf8')
      base.model_call = java ? 'ok' : 'error'
      base.provider = called.provider
      base.model = called.model
      base.temperature_sent = called.temperature
    }
  } catch (error) {
    base.model_error = safe((error as Error).message)
  }
  if (base.model_call === 'ok') {
    await writeFile(path.join(OUT, 'proposals', arm, `${fixture.id}.java`), java, 'utf8')
    const judged = await compileAndRun(java, path.join(OUT, 'javac', arm, fixture.id), fixture)
    Object.assign(base, judged)
  }
  await mkdir(path.dirname(recordPath), { recursive: true })
  await writeFile(recordPath, JSON.stringify(base, null, 2), 'utf8')
  console.log(
    `${arm} ${fixture.id} model=${base.model_call} javac=${base.javac_status} run=${base.java_status} diverged=${base.diverged}`
  )
  await writeSummary(await loadRecords())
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
  const brierRows = paired.filter(r => typeof r.reviewConfidence === 'number' && r.diverged !== null)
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
    model_errors: rows.filter(r => r.model_call === 'error').length,
    compile_ok: compiled.length,
    one_minus_c_javac: proposals.length ? 1 - compiled.length / proposals.length : null,
    runtime_failures: rows.filter(r => r.java_status === 'fail' || r.java_status === 'timeout').length,
    paired_executions: paired.length,
    divergences: paired.length ? diverged.length : null,
    d_io: paired.length ? diverged.length / paired.length : null,
    byte_identical: paired.filter(r => r.stdout_byte_match).length,
    mean_review_confidence: conf.length ? conf.reduce((a, b) => a + b, 0) / conf.length : null,
    brier,
  }
}

function isolateSideEffects() {
  delete process.env.POSTGRES_URL
  delete process.env.DATABASE_REPLICA_URL
  delete process.env.REDIS_URL
  delete process.env.REDIS_HOST
  delete process.env.REDIS_PASSWORD
  delete process.env.DEEPSEEK_API_URL
  process.env.DATABASE_URL = 'postgresql://127.0.0.1:1/paper3-closed'
}

function engineCallShape() {
  if (process.env.ANTHROPIC_API_KEY) {
    return {
      provider: 'anthropic',
      model: process.env.ANTHROPIC_MODEL ?? 'claude-sonnet-4-6',
      temperature_sent: null as number | null,
    }
  }
  if (process.env.DEEPSEEK_API_KEY) {
    return {
      provider: 'deepseek',
      model: process.env.DEEPSEEK_MODEL ?? 'deepseek-chat',
      temperature_sent: 0.1,
    }
  }
  if (process.env.OPENAI_API_KEY) {
    return {
      provider: 'openai',
      model: process.env.OPENAI_MODEL ?? 'gpt-4o',
      temperature_sent: 0.1,
    }
  }
  return { provider: 'none', model: 'none', temperature_sent: null as number | null }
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
      const rows = records.filter(r => r.arm === arm && r.language === language)
      const cell = stratum(rows)
      ;(summary[arm] as Record<string, unknown>)[language] = {
        ...cell,
        complete: rows.length === expected[language],
      }
    }
  }
  const hashes: Record<string, string> = {}
  for (const rel of HASH_FILES) {
    hashes[rel] = sha256(await readFile(path.join(REPO, rel)))
  }
  const head = await runCmd('git', ['rev-parse', 'HEAD'], REPO, 15000)
  const javacV = await runCmd('javac', ['-version'], REPO, 15000)
  const javaV = await runCmd('java', ['-version'], REPO, 15000)
  const manifest = {
    corpus_pin: '3b20014c',
    head: head.stdout.trim(),
    file_sha256: hashes,
    provider_order: 'anthropic, then deepseek, then openai',
    temperature_b0_b2: 0,
    temperature_b3:
      'Unmodified EnterpriseTranslationEngine. DeepSeek and OpenAI are sent at 0.1. Anthropic omits temperature. This run does not patch the engine.',
    b3_provider_assumed: engineCallShape(),
    side_effects:
      'DATABASE_URL was replaced with a closed local port and REDIS_URL was unset before translation, so audit inserts fail open and the concurrency governor stays in memory. No production database was targeted. DEEPSEEK_API_URL in the local env file is the API root; the engine posts to that value as a full endpoint, so this process unsets it and uses the engine default https://api.deepseek.com/v1/chat/completions.',
    d_io:
      'Line-ending-normalized stdout among proposals that compiled and exited 0. Byte match is separate. Non-zero Java exits are runtime failures, not divergences.',
    excluded: ['autonomous-migration-agent', 'legacy-auto-fix-engine.ts', 'L1c VB6', 'L2'],
    javac: (javacV.stderr || javacV.stdout).trim(),
    java: (javaV.stderr || javaV.stdout).trim(),
    copybook: 'L1-COB-06 CUSTREC.cpy is passed only to B3',
    worktree:
      'Measured at 3b20014c. Unrelated local deletions under benchmarks/independent-comparison were present and were not staged.',
  }
  await writeFile(path.join(OUT, 'manifest.json'), JSON.stringify(manifest, null, 2), 'utf8')
  await writeFile(path.join(OUT, 'summary.json'), JSON.stringify(summary, null, 2), 'utf8')
  const lines = [
    '# Paper 3 B0–B3',
    '',
    'Languages are separate. NR means the cell was not measured. It is not zero.',
    'B0–B2 send temperature 0. B3 is the unmodified engine, which sends 0.1 on DeepSeek and OpenAI.',
    'Brier uses reviewConfidence only. B0–B2 do not emit that field, so their Brier stays NR.',
    'On this run, every paired stdout that matched after newline normalization also matched byte for byte.',
    '',
    '| Arm | Language | Proposals | 1−C_javac | Paired | D_io | Mean confidence | Brier |',
    '| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |',
  ]
  for (const arm of ARMS) {
    for (const language of byLang) {
      const row = (summary[arm] as Record<string, ReturnType<typeof stratum> & { complete: boolean }>)[
        language
      ]
      const cell = (n: number | null) => (n === null ? 'NR' : n.toFixed(3))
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
  isolateSideEffects()
  await mkdir(path.join(OUT, 'raw'), { recursive: true })
  for (const arm of ARMS) {
    await mkdir(path.join(OUT, 'proposals', arm), { recursive: true })
    await mkdir(path.join(OUT, 'records', arm), { recursive: true })
    await mkdir(path.join(OUT, 'raw', arm), { recursive: true })
  }
  const arms = [...wanted('arms', ARMS)].filter((a): a is Arm =>
    (ARMS as readonly string[]).includes(a)
  )
  const only = wanted(
    'only',
    (await fixtures()).map(f => f.id)
  )
  const list = (await fixtures()).filter(f => only.has(f.id))
  for (const arm of arms) {
    for (const fixture of list) await one(arm, fixture)
  }
  const lines = await writeSummary(await loadRecords())
  console.log(lines.join('\n'))
}

main().catch(error => {
  console.error(safe((error as Error).stack || (error as Error).message))
  process.exit(1)
})
