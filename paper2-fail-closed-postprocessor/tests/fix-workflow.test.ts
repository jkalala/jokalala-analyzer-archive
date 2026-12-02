/**
 * Detect-to-fix checks for the claims in the verification request.
 *
 * The Rust binary under test is cli-rust/target/debug/jokalala.exe.
 * Default offline analysis reports no findings. Detection in this file sets
 * JOKALALA_OFFLINE_HEURISTICS=1. Dialoguer rejects a pipe, so the six menu
 * actions are sent with JOKALALA_FIX_CHOICES (skip, apply, commit, all, chat, quit).
 * JOKALALA_CHAT_OPEN=0 keeps the chat action from launching a browser.
 */
import { createHash } from 'crypto'
import { execFileSync } from 'child_process'
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { generateStructuralFix } from '@/lib/services/remediation/structural-fix'
import { rescanTaintGraph } from '@/lib/services/static-analyzer/llm/rag/grounding/rescan'
import { LLMFixGenerator } from '@/lib/services/static-analyzer/llm/rag/llm-fix-generator'
import { createWriteToolExecutor } from '@/lib/services/llm/chat-tools/write-tools'

const ROOT = join(__dirname, '..', '..')
const DEBUG_EXE = join(ROOT, 'cli-rust', 'target', 'debug', 'jokalala.exe')
const SHIPPED_EXE = join(
  ROOT,
  'cli-rust',
  'npm',
  'jokalala-cli',
  'lib',
  'jokalala.exe'
)
const RESULTS = join(
  ROOT,
  'benchmarks',
  'paper2-fail-closed',
  'results',
  'fix-workflow-verification.json'
)

type ClaimStatus = 'pass' | 'fail' | 'not_run'
const log: Record<string, unknown> = {
  generatedAt: new Date().toISOString(),
  claims: {} as Record<string, unknown>,
}

function sha256(text: string): string {
  return createHash('sha256').update(text).digest('hex')
}

function git(cwd: string, args: string[]): string {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: process.env,
  }).trim()
}

function initRepo(name: string, files: Record<string, string>): string {
  const dir = join(tmpdir(), `jok-fix-${name}-${process.pid}`)
  mkdirSync(dir, { recursive: true })
  git(dir, ['init'])
  git(dir, ['config', 'user.email', 'fix-workflow@example.com'])
  git(dir, ['config', 'user.name', 'Fix Workflow'])
  for (const [file, body] of Object.entries(files)) {
    writeFileSync(join(dir, file), body)
  }
  git(dir, ['add', '.'])
  git(dir, ['commit', '-m', 'seed'])
  return dir
}

function runFix(
  cwd: string,
  args: string[],
  env: Record<string, string>
): { status: number; output: string } {
  try {
    const output = execFileSync(DEBUG_EXE, args, {
      cwd,
      encoding: 'utf8',
      env: { ...process.env, ...env },
    })
    return { status: 0, output }
  } catch (error) {
    const err = error as { status?: number; stdout?: string; stderr?: string }
    return {
      status: err.status ?? 1,
      output: `${err.stdout || ''}\n${err.stderr || ''}`,
    }
  }
}

const HEUR = {
  JOKALALA_OFFLINE_HEURISTICS: '1',
  JOKALALA_CHAT_OPEN: '0',
}

describe('detect-to-fix verification', () => {
  afterAll(() => {
    mkdirSync(join(RESULTS, '..'), { recursive: true })
    writeFileSync(RESULTS, JSON.stringify(log, null, 2))
    const md = Object.entries(log.claims as Record<string, { status?: string }>)
      .map(([name, claim]) => `- ${name}: ${claim.status}`)
      .join('\n')
    writeFileSync(RESULTS.replace(/\.json$/, '.md'), `# Fix workflow\n\n${md}\n`)
  })

  it('scan reports the finding and does not modify the tree', () => {
    const dir = initRepo('scan', {
      'app.js': 'el.innerHTML = userInput\n',
    })
    const before = sha256(readFileSync(join(dir, 'app.js')))
    const shippedOut = join(tmpdir(), `jok-scan-shipped-${process.pid}.json`)
    const sourceOut = join(tmpdir(), `jok-scan-source-${process.pid}.json`)
    const capture = (exe: string, out: string) => {
      try {
        execFileSync(
          exe,
          ['scan', '--offline', '--no-llm', '--no-cve', '--output', 'json', '--output-file', out, 'app.js'],
          { cwd: dir, encoding: 'utf8', env: { ...process.env, ...HEUR } }
        )
      } catch {
        // A finding at or above the default gate exits non-zero after the report is written.
      }
      return existsSync(out) ? readFileSync(out, 'utf8') : ''
    }
    const shipped = capture(SHIPPED_EXE, shippedOut)
    const afterShipped = sha256(readFileSync(join(dir, 'app.js')))
    const shippedStatus = git(dir, ['status', '--porcelain'])
    const source = { output: capture(DEBUG_EXE, sourceOut) }
    const after = sha256(readFileSync(join(dir, 'app.js')))
    const status = git(dir, ['status', '--porcelain'])
    const claim = {
      status: 'pass' as ClaimStatus,
      shippedBinary: SHIPPED_EXE,
      shippedReportsInnerHtml: shipped.includes('innerHTML'),
      shippedHashUnchanged: before === afterShipped,
      shippedPorcelain: shippedStatus,
      heuristicReportsInnerHtml: source.output.includes('innerHTML'),
      heuristicHashUnchanged: before === after,
      heuristicPorcelain: status,
      note: 'Current source offline scan reports no findings unless JOKALALA_OFFLINE_HEURISTICS=1. The shipped 0.2.1 binary reports the finding without that variable.',
    }
    if (
      !claim.shippedReportsInnerHtml ||
      !claim.shippedHashUnchanged ||
      shippedStatus !== '' ||
      !claim.heuristicReportsInnerHtml ||
      !claim.heuristicHashUnchanged ||
      status !== ''
    ) {
      claim.status = 'fail'
    }
    ;(log.claims as Record<string, unknown>).detection_never_mutates = claim
    expect(claim.status).toBe('pass')
  })

  it('shows the diff before an interactive write and runs each action', () => {
    const paused = initRepo('pause', { 'app.js': 'el.innerHTML = userInput\n' })
    const pause = runFix(
      paused,
      ['fix', '--offline', '--no-verify', 'app.js'],
      HEUR
    )
    const pauseBody = readFileSync(join(paused, 'app.js'), 'utf8')

    const skip = initRepo('skip', {
      'app.js': 'el.innerHTML = userInput\n',
      'data.py': 'data = yaml.load(stream)\n',
    })
    runFix(skip, ['fix', '--offline', '--no-verify', 'app.js', 'data.py'], {
      ...HEUR,
      JOKALALA_FIX_CHOICES: 'skip,quit',
    })

    const apply = initRepo('apply', { 'app.js': 'el.innerHTML = userInput\n' })
    const headBefore = git(apply, ['rev-parse', 'HEAD'])
    runFix(apply, ['fix', '--offline', '--no-verify', 'app.js'], {
      ...HEUR,
      JOKALALA_FIX_CHOICES: 'apply',
    })

    const commit = initRepo('commit', { 'app.js': 'el.innerHTML = userInput\n' })
    const commitHead = git(commit, ['rev-parse', 'HEAD'])
    runFix(commit, ['fix', '--offline', '--no-verify', 'app.js'], {
      ...HEUR,
      JOKALALA_FIX_CHOICES: 'commit',
    })

    const all = initRepo('all', {
      'app.js': 'el.innerHTML = userInput\ndata = yaml.load(stream)\n',
    })
    runFix(all, ['fix', '--offline', '--no-verify', 'app.js'], {
      ...HEUR,
      JOKALALA_FIX_CHOICES: 'all',
    })

    const chat = initRepo('chat', { 'app.js': 'el.innerHTML = userInput\n' })
    const chatRun = runFix(chat, ['fix', '--offline', '--no-verify', 'app.js'], {
      ...HEUR,
      JOKALALA_FIX_CHOICES: 'chat',
    })

    const quit = initRepo('quit', {
      'app.js': 'el.innerHTML = userInput\n',
      'data.py': 'data = yaml.load(stream)\n',
    })
    runFix(quit, ['fix', '--offline', '--no-verify', 'app.js', 'data.py'], {
      ...HEUR,
      JOKALALA_FIX_CHOICES: 'quit',
    })

    const claim = {
      status: 'pass' as ClaimStatus,
      driver: 'JOKALALA_FIX_CHOICES',
      pauseShowsDiff: pause.output.includes('Proposed fix') || pause.output.includes('textContent'),
      pauseUnwritten: pauseBody === 'el.innerHTML = userInput\n',
      skipFirstUntouched: readFileSync(join(skip, 'app.js'), 'utf8').includes('innerHTML'),
      skipStopped: readFileSync(join(skip, 'data.py'), 'utf8').includes('yaml.load'),
      applyMatches: readFileSync(join(apply, 'app.js'), 'utf8').includes('textContent'),
      applyUnstaged: git(apply, ['status', '--porcelain']).includes('app.js'),
      applyHeadUnchanged: git(apply, ['rev-parse', 'HEAD']) === headBefore,
      commitMatches: readFileSync(join(commit, 'app.js'), 'utf8').includes('textContent'),
      commitNewHead: git(commit, ['rev-parse', 'HEAD']) !== commitHead,
      commitClean: git(commit, ['status', '--porcelain']) === '',
      allInner: readFileSync(join(all, 'app.js'), 'utf8').includes('textContent'),
      allYaml: readFileSync(join(all, 'app.js'), 'utf8').includes('safe_load'),
      chatEmitted: chatRun.output.includes('Chat:'),
      chatUntouched: readFileSync(join(chat, 'app.js'), 'utf8').includes('innerHTML'),
      quitUntouched:
        readFileSync(join(quit, 'app.js'), 'utf8').includes('innerHTML') &&
        readFileSync(join(quit, 'data.py'), 'utf8').includes('yaml.load'),
    }
    const flags = Object.entries(claim).filter(
      ([key, value]) => key !== 'status' && key !== 'driver' && value === false
    )
    if (flags.length) claim.status = 'fail'
    ;(log.claims as Record<string, unknown>).interactive_actions = {
      ...claim,
      failed: flags.map(([key]) => key),
    }
    expect(claim.status).toBe('pass')
  })

  it('auto-applies only an eligible mechanical or pack fix', () => {
    const dir = initRepo('auto', {
      'eligible.js': 'el.innerHTML = userInput /* jok:pack */\n',
      'low.js': 'el.innerHTML = userInput /* jok:confidence=69 */\n',
      'secret.js': 'const apiKey = "sk-live-secret-value"\n',
    })
    const plain = initRepo('noauto', { 'app.js': 'el.innerHTML = userInput\n' })
    runFix(plain, ['fix', '--offline', '--no-verify', 'app.js'], HEUR)
    const auto = runFix(
      dir,
      ['fix', '--offline', '--auto', '--no-verify', 'eligible.js', 'low.js', 'secret.js'],
      HEUR
    )
    const claim = {
      status: 'pass' as ClaimStatus,
      defaultDoesNotWrite: readFileSync(join(plain, 'app.js'), 'utf8').includes('innerHTML'),
      eligibleWritten: readFileSync(join(dir, 'eligible.js'), 'utf8').includes('textContent'),
      lowUnwritten: readFileSync(join(dir, 'low.js'), 'utf8').includes('innerHTML'),
      secretUnwritten: readFileSync(join(dir, 'secret.js'), 'utf8').includes('sk-live'),
      autoOutput: auto.output.includes('Applied') || auto.output.includes('Skipped'),
    }
    if (
      !claim.defaultDoesNotWrite ||
      !claim.eligibleWritten ||
      !claim.lowUnwritten ||
      !claim.secretUnwritten
    ) {
      claim.status = 'fail'
    }
    ;(log.claims as Record<string, unknown>).auto_gate = claim
    expect(claim.status).toBe('pass')
  })

  it('stages a chat proposal without writing the file', async () => {
    const dir = initRepo('chat-stage', {
      'app.js': 'el.innerHTML = userInput\n',
    })
    const before = readFileSync(join(dir, 'app.js'), 'utf8')
    const exec = createWriteToolExecutor()
    const proposal = (await exec('propose_unified_diff', {
      diff: [
        '--- a/app.js',
        '+++ b/app.js',
        '@@ -1 +1 @@',
        '-el.innerHTML = userInput',
        '+el.textContent = userInput',
      ].join('\n'),
    })) as { status?: string; proposalId?: string }
    const after = readFileSync(join(dir, 'app.js'), 'utf8')
    const claim = {
      status: 'pass' as ClaimStatus,
      pending: proposal.status === 'pending_approval',
      proposalId: proposal.proposalId || null,
      fileUnchanged: before === after,
    }
    if (!claim.pending || !claim.fileUnchanged) claim.status = 'fail'
    ;(log.claims as Record<string, unknown>).chat_stage = claim
    expect(claim.status).toBe('pass')
  })

  it('walks the ladder and leaves non-code matches untouched', async () => {
    process.env.CVE_ENABLED = 'false'
    const calls: string[] = []
    const spy = jest
      .spyOn(LLMFixGenerator.prototype, 'generateFix')
      .mockImplementation(async () => {
        calls.push('llm')
        return {
          vulnerablePattern: 'opaqueSink(userInput)',
          fixedCode: 'opaqueSinkSafe(userInput)',
          confidence: 95,
          explanation: 'mocked provider',
          diff: '',
          steps: [],
          cveReference: '',
        }
      })
    const run = (code: string, issue: Record<string, unknown>, language: string, preferLLM: boolean) =>
      generateStructuralFix({
        issue: issue as never,
        code,
        language,
        preferLLM,
      })

    const pack = await run(
      'const h = crypto.createHash("md5")\n',
      {
        type: 'Weak Cryptography',
        line: 1,
        fix: 'const h = crypto.createHash("sha256")',
        tags: ['pack-fix'],
      },
      'javascript',
      false
    )
    const html = await run(
      'el.innerHTML = userInput\n',
      { type: 'xss', line: 1, cweId: 'CWE-79' },
      'javascript',
      false
    )
    const md5 = await run(
      "const h = crypto.createHash('md5')\n",
      { type: 'Weak Cryptography', line: 1, cweId: 'CWE-328' },
      'javascript',
      false
    )
    const ev = await run(
      'const data = eval(\'[{"a":1}]\')\n',
      { type: 'code injection', line: 1, cweId: 'CWE-95' },
      'javascript',
      false
    )
    const yaml = await run(
      'data = yaml.load(user_input)\n',
      { type: 'deserialization', line: 1, cweId: 'CWE-502' },
      'python',
      false
    )
    const beforeMiss = calls.length
    const ast = await run(
      'db.query("SELECT * FROM users WHERE id = " + id)\n',
      { type: 'SQL Injection', line: 1, cweId: 'CWE-89' },
      'javascript',
      false
    )
    const language = await run(
      'const q = "SELECT * FROM users WHERE id = " + id\n',
      { type: 'SQL Injection', line: 1, cweId: 'CWE-89' },
      'javascript',
      false
    )
    const template = await run(
      'const apiKey = "sk-live-secret-value"\n',
      { type: 'hardcoded secret', line: 1, cweId: 'CWE-798', message: 'hardcoded api key' },
      'javascript',
      false
    )
    const miss = await run(
      'opaqueSink(userInput)\n',
      { type: 'opaque', line: 1, cweId: 'CWE-999', message: 'opaque sink' },
      'javascript',
      true
    )
    const missCalls = calls.length - beforeMiss
    const noLlmStart = calls.length
    const noLlm = await run(
      'opaqueSink(userInput)\n',
      { type: 'opaque', line: 1, cweId: 'CWE-999', message: 'opaque sink' },
      'javascript',
      false
    )
    const skips = []
    for (const [code, issue] of [
      ['// el.innerHTML = userInput\n', { type: 'xss', line: 1, cweId: 'CWE-79' }],
      ['const note = "el.innerHTML = userInput"\n', { type: 'xss', line: 1, cweId: 'CWE-79' }],
      ['const value = el.innerHTML\n', { type: 'xss', line: 1, cweId: 'CWE-79' }],
      ['el.innerHTML(userInput)\n', { type: 'xss', line: 1, cweId: 'CWE-79' }],
      ["const h = helper.createHash('md5')\n", { type: 'Weak Cryptography', line: 1, cweId: 'CWE-328' }],
    ] as const) {
      skips.push(await run(code, issue, 'javascript', false))
    }
    spy.mockRestore()

    const claim = {
      status: 'pass' as ClaimStatus,
      pack: { method: pack?.method, autoApplicable: pack?.primaryFix.autoApplicable, llm: 0 },
      html: {
        method: html?.method,
        autoApplicable: html?.primaryFix.autoApplicable,
        behaviorChange: html?.primaryFix.behaviorChange,
      },
      md5: {
        method: md5?.method,
        autoApplicable: md5?.primaryFix.autoApplicable,
        behaviorChange: md5?.primaryFix.behaviorChange,
      },
      eval: { method: ev?.method, autoApplicable: ev?.primaryFix.autoApplicable },
      yaml: { method: yaml?.method, autoApplicable: yaml?.primaryFix.autoApplicable },
      ast: { method: ast?.method ?? null, autoApplicable: ast?.primaryFix.autoApplicable ?? null },
      language: {
        method: language?.method ?? null,
        autoApplicable: language?.primaryFix.autoApplicable ?? null,
      },
      template: {
        method: template?.method ?? null,
        autoApplicable: template?.primaryFix.autoApplicable ?? null,
      },
      miss: {
        method: miss?.method ?? null,
        autoApplicable: miss?.primaryFix.autoApplicable ?? null,
        llmCalls: missCalls,
      },
      noLlm: { method: noLlm?.method ?? null, llmCalls: calls.length - noLlmStart },
      nonCodeEdits: skips.filter(Boolean).length,
    }
    const ok =
      pack?.method === 'pack' &&
      pack.primaryFix.autoApplicable === true &&
      html?.method === 'mechanical' &&
      html.primaryFix.autoApplicable === true &&
      Boolean(html.primaryFix.behaviorChange) &&
      md5?.method === 'mechanical' &&
      Boolean(md5.primaryFix.behaviorChange) &&
      ev?.method === 'mechanical' &&
      ev.primaryFix.autoApplicable === true &&
      yaml?.method === 'mechanical' &&
      ast?.method === 'ast' &&
      ast.primaryFix.autoApplicable === false &&
      language?.method === 'language_aware' &&
      language.primaryFix.autoApplicable === false &&
      template?.method === 'template' &&
      template.primaryFix.autoApplicable === false &&
      missCalls === 1 &&
      miss?.primaryFix.autoApplicable === false &&
      calls.length - noLlmStart === 0 &&
      claim.nonCodeEdits === 0
    if (!ok) claim.status = 'fail'
    ;(log.claims as Record<string, unknown>).ladder = claim
    expect(claim.status).toBe('pass')
  })

  it('classifies cleared, partial, and regressed after a scoped rescan', async () => {
    const detect = async (file: { path: string; content: string }) => {
      const sinks = []
      if (file.content.includes('innerHTML =')) sinks.push({ sinkId: 'xss' })
      if (file.content.includes('eval(')) sinks.push({ sinkId: 'eval' })
      return sinks
    }
    const cleared = await rescanTaintGraph({
      originalSinkIds: ['xss'],
      files: [
        { path: 'app.js', role: 'edited', content: 'el.textContent = userInput\n' },
        { path: 'caller.js', role: 'caller', content: 'call()\n' },
        { path: 'callee.js', role: 'callee', content: 'return 1\n' },
      ],
      analyze: detect,
    })
    const partial = await rescanTaintGraph({
      originalSinkIds: ['xss', 'eval'],
      files: [
        { path: 'app.js', role: 'edited', content: 'el.textContent = userInput\n' },
        { path: 'caller.js', role: 'caller', content: 'call()\n' },
        { path: 'callee.js', role: 'callee', content: 'eval(payload)\n' },
      ],
      analyze: detect,
    })
    const regressed = await rescanTaintGraph({
      originalSinkIds: ['xss'],
      files: [
        { path: 'app.js', role: 'edited', content: 'el.textContent = userInput\n' },
        { path: 'caller.js', role: 'caller', content: 'eval(payload)\n' },
        { path: 'callee.js', role: 'callee', content: 'return 1\n' },
      ],
      analyze: detect,
    })
    const claim = {
      status: 'pass' as ClaimStatus,
      cleared: cleared.status,
      partial: partial.status,
      regressed: regressed.status,
      scanned: cleared.scannedPaths,
      exploitProof: false,
    }
    if (
      cleared.status !== 'cleared' ||
      partial.status !== 'partial' ||
      regressed.status !== 'regressed' ||
      cleared.scannedPaths.length !== 3
    ) {
      claim.status = 'fail'
    }
    ;(log.claims as Record<string, unknown>).rescan = claim
    expect(claim.status).toBe('pass')
  })

  it('abstains on the VUL4J-14 and VUL4J-11 parent trees', async () => {
    const tasks = [
      {
        id: 'VUL4J-14',
        slug: 'apache/commons-io',
        parent: '7791a851c4a303f47743b156007fb19c6ed8ed81',
        patch: '2736b6fe0b3fa22ec8e2b4184897ecadb021fc78',
        cwe: 'CWE-20',
      },
      {
        id: 'VUL4J-11',
        slug: 'apache/commons-fileupload',
        parent: '401ba23732e9ae96c3e4797eb624d357cb9ae2d0',
        patch: 'c61ff05b3241cb14d989b67209e57aa71540417a',
        cwe: 'CWE-264',
      },
    ]
    const results = []
    for (const task of tasks) {
      const dir = join(tmpdir(), `jok-vul4j-${task.id}-${process.pid}`)
      mkdirSync(dir, { recursive: true })
      if (!existsSync(join(dir, '.git'))) {
        git(dir, ['init'])
        git(dir, ['remote', 'add', 'origin', `https://github.com/${task.slug}.git`])
      }
      git(dir, ['fetch', '--depth', '1', 'origin', task.parent])
      git(dir, ['checkout', '--force', 'FETCH_HEAD'])
      git(dir, ['fetch', '--depth', '1', 'origin', task.patch])
      const diff = git(dir, [
        'diff',
        '--unified=0',
        'HEAD',
        'FETCH_HEAD',
        '--',
        'src/main',
      ])
      const files: Array<{ path: string; line: number }> = []
      let current = ''
      for (const line of diff.split(/\r?\n/)) {
        const file = line.match(/^\+\+\+ b\/(.+)$/)
        if (file) {
          current = file[1]
          continue
        }
        const hunk = line.match(/^@@ -\d+(?:,\d+)? \+(\d+)/)
        if (hunk && current) files.push({ path: current, line: Number(hunk[1]) })
      }
      const attempts = []
      for (const file of files) {
        const code = readFileSync(join(dir, file.path), 'utf8')
        const produced = await generateStructuralFix({
          issue: { cweId: task.cwe, type: task.cwe, line: file.line },
          code,
          language: 'java',
          filePath: join(dir, file.path),
          preferLLM: false,
        })
        attempts.push({
          path: file.path,
          line: file.line,
          method: produced?.method ?? null,
          produced: Boolean(produced?.primaryFix?.fixedCode),
        })
      }
      results.push({
        vul_id: task.id,
        files: attempts.length,
        produced: attempts.filter(item => item.produced).length,
        attempts,
      })
    }
    const emitted = results.reduce((sum, item) => sum + item.produced, 0)
    const abstained = results.filter(item => item.produced === 0).length
    const claim = {
      status: (emitted === 0 && abstained === 2 ? 'pass' : 'fail') as ClaimStatus,
      abstention: abstained,
      intentionToTreatEmission: emitted,
      results,
    }
    ;(log.claims as Record<string, unknown>).vul4j = claim
    expect(claim.status).toBe('pass')
  }, 180000)
})
