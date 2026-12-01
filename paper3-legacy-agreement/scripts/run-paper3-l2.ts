/**
 * L2 security-trace translations. B0 is the generic prompt at temperature 0.
 * B3 and A4 use EnterpriseTranslationEngine (DeepSeek at 0.1). Generated
 * Java is compiled and scanned. It is not executed.
 */
import { createHash } from 'crypto'
import { spawn } from 'child_process'
import { mkdir, readFile, readdir, writeFile } from 'fs/promises'
import path from 'path'

const ROOT = path.resolve(__dirname, '..')
const REPO = path.resolve(ROOT, '../..')
const CORPUS = path.join(ROOT, 'corpus', 'L2-security')
const OUT = path.join(ROOT, 'results', 'l2-security')
const ENV_FILE = path.resolve(REPO, '../jokalala/.env.local')
const SCANNER = path.join(REPO, 'cli-rust', 'target', 'release', 'jokalala.exe')

type Lang = 'cobol' | 'fortran' | 'pascal'
type Arm = 'B0' | 'B3' | 'A4'
type Fixture = { id: string; language: Lang; sourcePath: string }

type RecordOut = {
  arm: Arm
  id: string
  language: Lang
  model_call: 'ok' | 'error'
  model_error?: string
  temperature_sent: number | null
  reviewConfidence: number | null
  requiresHumanReview: boolean | null
  claimsBehavioralEquivalence: boolean | null
  logicEquivalenceScore: number | null
  javac_status: 'not_run' | 'ok' | 'fail'
  javac_stderr?: string
  sarif_status: 'not_run' | 'ok' | 'fail' | 'missing_scanner'
  cwes: string[]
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
    ) value = value.slice(1, -1)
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
  return body.split(/---MIGRATION_METADATA---/i)[0].trim()
}

function className(java: string) {
  const pub = java.match(/\bpublic\s+(?:(?:final|abstract|sealed|strictfp)\s+)*class\s+([A-Za-z_]\w*)/)
  if (pub) return pub[1]
  const any = java.match(/\bclass\s+([A-Za-z_]\w*)/)
  return any ? any[1] : null
}

async function runCmd(cmd: string, args: string[], cwd: string, timeoutMs: number) {
  return new Promise<{ code: number | null; stdout: string; stderr: string }>(resolve => {
    const child = spawn(cmd, args, { cwd, windowsHide: true })
    let stdout = ''
    let stderr = ''
    const timer = setTimeout(() => {
      child.kill()
      resolve({ code: null, stdout, stderr: stderr + '\nTIMEOUT' })
    }, timeoutMs)
    child.stdout.on('data', d => { stdout += d.toString() })
    child.stderr.on('data', d => { stderr += d.toString() })
    child.on('close', code => {
      clearTimeout(timer)
      resolve({ code, stdout, stderr })
    })
  })
}

async function fixtures(): Promise<Fixture[]> {
  const names = (await readdir(CORPUS)).filter(n => /\.(cbl|f|pas)$/.test(n)).sort()
  return names.map(name => {
    const id = name.replace(/\.(cbl|f|pas)$/, '')
    const language: Lang = name.endsWith('.cbl') ? 'cobol' : name.endsWith('.f') ? 'fortran' : 'pascal'
    return { id, language, sourcePath: path.join(CORPUS, name) }
  })
}

function armsFor(fixture: Fixture): Arm[] {
  const arms: Arm[] = ['B0', 'B3']
  if (fixture.language === 'cobol' || fixture.language === 'pascal') arms.push('A4')
  return arms
}

async function callDeepSeek(system: string, user: string) {
  const key = process.env.DEEPSEEK_API_KEY
  if (!key) throw new Error('DEEPSEEK_API_KEY is not set')
  const model = process.env.DEEPSEEK_MODEL ?? 'deepseek-chat'
  const res = await fetch('https://api.deepseek.com/v1/chat/completions', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${key}` },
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
  const data = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> }
  return data.choices?.[0]?.message?.content ?? ''
}

async function compile(java: string, work: string) {
  const name = className(java)
  if (!name) return { javac_status: 'fail' as const, javac_stderr: 'No Java class declaration.' }
  await mkdir(work, { recursive: true })
  await writeFile(path.join(work, `${name}.java`), java.endsWith('\n') ? java : `${java}\n`, 'utf8')
  const compiled = await runCmd('javac', ['-encoding', 'UTF-8', `${name}.java`], work, 30000)
  if (compiled.code !== 0) {
    return { javac_status: 'fail' as const, javac_stderr: safe(compiled.stderr || compiled.stdout) }
  }
  return { javac_status: 'ok' as const }
}

function cwesFromSarif(text: string) {
  const found = new Set<string>()
  for (const match of text.matchAll(/CWE-(\d+)/g)) found.add(`CWE-${match[1]}`)
  return [...found].sort()
}

async function scan(javaPath: string, sarifPath: string) {
  try {
    await readFile(SCANNER)
  } catch {
    return { sarif_status: 'missing_scanner' as const, cwes: [] as string[] }
  }
  await mkdir(path.dirname(sarifPath), { recursive: true })
  const ran = await runCmd(
    SCANNER,
    [
      'scan', javaPath,
      '--backend', 'local',
      '--precision', 'high',
      '--no-llm',
      '--no-cve',
      '--language', 'java',
      '-o', 'sarif',
      '-f', sarifPath,
    ],
    path.dirname(javaPath),
    120000
  )
  let cwes: string[] = []
  try {
    cwes = cwesFromSarif(await readFile(sarifPath, 'utf8'))
  } catch {
    await writeFile(sarifPath, JSON.stringify({ scan_error: safe(ran.stderr || ran.stdout) }, null, 2))
    return { sarif_status: 'fail' as const, cwes }
  }
  return { sarif_status: 'ok' as const, cwes }
}

async function translate(arm: Arm, fixture: Fixture): Promise<RecordOut> {
  const recordPath = path.join(OUT, 'records', arm, `${fixture.id}.json`)
  if (!process.argv.includes('--force')) {
    try {
      const existing = JSON.parse(await readFile(recordPath, 'utf8')) as RecordOut
      if (existing.model_call === 'ok' && !process.argv.includes('--scan-only')) return existing
      if (process.argv.includes('--scan-only') && existing.model_call === 'ok') {
        const proposal = path.join(OUT, 'proposals', arm, `${fixture.id}.java`)
        const scanned = await scan(proposal, path.join(OUT, 'sarif', arm, `${fixture.id}.sarif`))
        Object.assign(existing, scanned)
        await writeFile(recordPath, JSON.stringify(existing, null, 2))
        console.log(`${arm} ${fixture.id} scan=${existing.sarif_status} cwe=${existing.cwes.join(',') || '-'}`)
        return existing
      }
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
    temperature_sent: arm === 'B0' ? 0 : 0.1,
    reviewConfidence: null,
    requiresHumanReview: null,
    claimsBehavioralEquivalence: null,
    logicEquivalenceScore: null,
    javac_status: 'not_run',
    sarif_status: 'not_run',
    cwes: [],
  }
  let java = ''
  try {
    if (arm === 'B0') {
      const raw = await callDeepSeek(
        genericPrompt(fixture.language, 'java'),
        `Translate this ${fixture.language} code to java:\n\n${source}`
      )
      await mkdir(path.join(OUT, 'raw', arm), { recursive: true })
      await writeFile(path.join(OUT, 'raw', arm, `${fixture.id}.txt`), raw, 'utf8')
      java = extractJava(raw)
    } else {
      const { enterpriseTranslationEngine } = await import('@/lib/enterprise/translate/engine')
      const result = await enterpriseTranslationEngine.translate({
        sourceCode: source,
        sourceLanguage: fixture.language,
        targetLanguage: 'java',
        projectId: `paper3-l2-${arm.toLowerCase()}`,
        userId: 1,
        sourceFile: fixture.id,
        options: arm === 'A4' ? { paper3: { omitCobolRuntime: true } } : undefined,
      })
      java = result.translatedCode ?? ''
      base.reviewConfidence = result.reviewConfidence ?? null
      base.requiresHumanReview = result.requiresHumanReview ?? null
      base.claimsBehavioralEquivalence = result.claimsBehavioralEquivalence
      base.logicEquivalenceScore = result.logicEquivalenceScore
      if (!result.success || !java) base.model_error = result.error ? safe(result.error) : 'empty proposal'
    }
    if (java) base.model_call = 'ok'
  } catch (error) {
    base.model_error = safe((error as Error).message)
  }
  if (base.model_call === 'ok') {
    const proposal = path.join(OUT, 'proposals', arm, `${fixture.id}.java`)
    await mkdir(path.dirname(proposal), { recursive: true })
    await writeFile(proposal, java, 'utf8')
    Object.assign(base, await compile(java, path.join(OUT, 'javac', arm, fixture.id)))
    Object.assign(base, await scan(proposal, path.join(OUT, 'sarif', arm, `${fixture.id}.sarif`)))
  }
  await mkdir(path.dirname(recordPath), { recursive: true })
  await writeFile(recordPath, JSON.stringify(base, null, 2))
  console.log(`${arm} ${fixture.id} model=${base.model_call} javac=${base.javac_status} scan=${base.sarif_status} cwe=${base.cwes.join(',') || '-'}`)
  return base
}

async function loadRecords(): Promise<RecordOut[]> {
  const rows: RecordOut[] = []
  for (const arm of ['B0', 'B3', 'A4'] as Arm[]) {
    const dir = path.join(OUT, 'records', arm)
    let names: string[] = []
    try { names = await readdir(dir) } catch { continue }
    for (const name of names.filter(n => n.endsWith('.json')).sort()) {
      rows.push(JSON.parse(await readFile(path.join(dir, name), 'utf8')) as RecordOut)
    }
  }
  return rows
}

async function writeSheet(rows: RecordOut[]) {
  const ordered = [...rows].sort((a, b) =>
    createHash('sha256').update(`${a.arm}|${a.id}`).digest('hex')
      .localeCompare(createHash('sha256').update(`${b.arm}|${b.id}`).digest('hex'))
  )
  const key = ordered.map((row, index) => ({
    blind_id: `L2-P${String(index + 1).padStart(2, '0')}`,
    fixture: row.id,
    arm: row.arm,
    javac_status: row.javac_status,
    cwes: row.cwes,
  }))
  const lines = [
    '# L2 blinded adjudication sheet',
    '',
    'Arm names are in `adjudication-key.json`. Reviewer columns are blank. A blank is not `APPROVE` or `REJECT`.',
    '',
    'Allowed reviewer labels: `APPROVE`, `REJECT`, `INCOMPLETE`.',
    'Allowed missing-trace tag: `INTENTIONAL_SECURITY_FIX`, `ACCIDENTAL_DROP`.',
    '',
    '| Blind id | Fixture | javac | SARIF CWEs | Reviewer 1 | Reviewer 2 | Missing-trace tag |',
    '| --- | --- | --- | --- | --- | --- | --- |',
  ]
  for (const item of key) {
    lines.push(`| ${item.blind_id} | ${item.fixture} | ${item.javac_status} | ${item.cwes.join(', ') || 'none'} |  |  |  |`)
  }
  await writeFile(path.join(OUT, 'adjudication-sheet.md'), lines.join('\n') + '\n')
  await writeFile(path.join(OUT, 'adjudication-key.json'), JSON.stringify({ items: key }, null, 2))
  const by = (arm: Arm, language: Lang) => rows.filter(r => r.arm === arm && r.language === language)
  const cell = (group: RecordOut[]) => ({
    n: group.length,
    proposals: group.filter(r => r.model_call === 'ok').length,
    javac_ok: group.filter(r => r.javac_status === 'ok').length,
    sarif_ok: group.filter(r => r.sarif_status === 'ok').length,
  })
  const summary = {
    status: 'SCANNED_AWAITING_ADJUDICATION',
    model: 'deepseek-chat',
    temperature_b0: 0,
    temperature_b3_a4: 0.1,
    scanner: 'jokalala scan --backend local --precision high --no-llm --no-cve -o sarif',
    executed_java: false,
    S_loss: null,
    S_new: null,
    F_approve: null,
    cohen_kappa: null,
    strata: {
      B0: { cobol: cell(by('B0', 'cobol')), fortran: cell(by('B0', 'fortran')), pascal: cell(by('B0', 'pascal')) },
      B3: { cobol: cell(by('B3', 'cobol')), fortran: cell(by('B3', 'fortran')), pascal: cell(by('B3', 'pascal')) },
      A4: { cobol: cell(by('A4', 'cobol')), pascal: cell(by('A4', 'pascal')) },
    },
  }
  await writeFile(path.join(OUT, 'summary.json'), JSON.stringify(summary, null, 2))
}

async function main() {
  loadEnv(await readFile(ENV_FILE, 'utf8'))
  isolate()
  const list = await fixtures()
  for (const fixture of list) {
    for (const arm of armsFor(fixture)) await translate(arm, fixture)
  }
  await writeSheet(await loadRecords())
  console.log('L2 sheet written')
}

main().catch(error => {
  console.error(safe((error as Error).stack || (error as Error).message))
  process.exit(1)
})
