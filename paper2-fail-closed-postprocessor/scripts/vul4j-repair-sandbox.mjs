/**
 * Sandbox Vul4J proof-of-vulnerability comparison.
 *
 * The oracle is the failing test named in the Vul4J CSV, run in Docker.
 * A repair succeeds only when that test passes after a patch this script applied.
 * Scanner output is not an input. The model arm is not called.
 */
import { spawnSync } from 'child_process'
import { mkdirSync, writeFileSync, readFileSync, existsSync } from 'fs'
import path from 'path'
import { fileURLToPath } from 'url'

const here = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(here, '..')
const csvPath = path.resolve(
  repoRoot,
  '../sprint-p2-wt/benchmarks/independent-comparison/round3-2026-11-26/vul4j_dataset.csv'
)
const fifteenPath = path.resolve(
  repoRoot,
  '../sprint-p2-wt/benchmarks/independent-comparison/round3-freeze/vul4j-fifteen.json'
)
const image = 'jokalala-vul4j-sandbox:jdk8'
const workRoot = path.resolve(repoRoot, 'tmp/vul4j-sandbox')

function parseCsv(text) {
  const rows = []
  let row = []
  let cell = ''
  let quoted = false
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (quoted) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          cell += '"'
          i++
        } else quoted = false
      } else cell += ch
      continue
    }
    if (ch === '"') quoted = true
    else if (ch === ',') {
      row.push(cell)
      cell = ''
    } else if (ch === '\n') {
      row.push(cell)
      rows.push(row)
      row = []
      cell = ''
    } else if (ch !== '\r') cell += ch
  }
  if (cell.length || row.length) {
    row.push(cell)
    rows.push(row)
  }
  const header = rows[0]
  return rows.slice(1).filter(r => r.length > 1).map(r => {
    const item = {}
    header.forEach((name, index) => {
      item[name] = r[index] ?? ''
    })
    return item
  })
}

function docker(args, timeoutMs) {
  const result = spawnSync('docker', args, {
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 20 * 1024 * 1024,
  })
  return {
    status: result.status,
    stdout: result.stdout || '',
    stderr: result.stderr || '',
    error: result.error ? String(result.error.message || result.error) : null,
  }
}

function summary(log) {
  const lines = log.split(/\r?\n/)
  const tests = [...lines].reverse().find(line => /Tests run:/.test(line)) || ''
  const build = [...lines].reverse().find(line => /BUILD (SUCCESS|FAILURE)/.test(line)) || ''
  return { tests: tests.trim(), build: build.trim() }
}

function povStatus(run) {
  if (run.error && /ETIMEDOUT|timed out/i.test(run.error)) return 'untestable'
  if (run.status == null) return 'untestable'
  const text = `${run.stdout}\n${run.stderr}`
  if (/BUILD SUCCESS/.test(text) && /Failures: 0/.test(text) && /Errors: 0/.test(text)) {
    return 'pass'
  }
  if (/BUILD FAILURE/.test(text) || /Failures: [1-9]/.test(text) || /Errors: [1-9]/.test(text)) {
    return 'fail'
  }
  if (/There are test failures|COMPILATION ERROR|Could not resolve dependencies|Non-resolvable/.test(text)) {
    return /COMPILATION ERROR|Could not resolve|Non-resolvable/.test(text) ? 'untestable' : 'fail'
  }
  return 'untestable'
}

function runPov(caseDir, testCmd, options) {
  const command = ['bash', '-lc', `cd /src && ${testCmd} ${options}`]
  const run = docker(
    [
      'run', '--rm',
      '--network', 'bridge',
      '--memory', '4g',
      '--cpus', '2',
      '-v', `${caseDir.replace(/\\/g, '/')}:/src`,
      '-v', `${(process.env.VUL4J_M2 || path.join(workRoot, 'm2')).replace(/\\/g, '/')}:/root/.m2`,
      '-w', '/src',
      image,
      ...command,
    ],
    20 * 60 * 1000
  )
  return {
    status: povStatus(run),
    exitCode: run.status,
    error: run.error,
    ...summary(`${run.stdout}\n${run.stderr}`),
  }
}

function prepareCheckout(caseDir, slug, commit) {
  mkdirSync(caseDir, { recursive: true })
  const script = [
    'set -eu',
    'if [ ! -d /src/.git ]; then git init /src; git -C /src remote add origin "https://github.com/${SLUG}.git"; fi',
    'git -C /src fetch --depth 1 origin "$COMMIT"',
    'git -C /src checkout --force FETCH_HEAD',
  ].join('\n')
  return docker(
    [
      'run', '--rm',
      '--network', 'bridge',
      '-e', `SLUG=${slug}`,
      '-e', `COMMIT=${commit}`,
      '-v', `${caseDir.replace(/\\/g, '/')}:/src`,
      image,
      'bash', '-lc', script,
    ],
    10 * 60 * 1000
  )
}

function overlayFixedTests(caseDir, patch) {
  const script = [
    'set -eu',
    `git -C /src fetch --depth 1 origin ${patch}`,
    'mapfile -t tests < <(git -C /src diff --name-only HEAD FETCH_HEAD -- "src/test")',
    'if [ ${#tests[@]} -eq 0 ]; then echo "NO_TEST_OVERLAY"; exit 0; fi',
    'git -C /src checkout FETCH_HEAD -- "${tests[@]}"',
    'printf "%s\\n" "${tests[@]}"',
  ].join('\n')
  return docker(
    [
      'run', '--rm',
      '--network', 'bridge',
      '-v', `${caseDir.replace(/\\/g, '/')}:/src`,
      image,
      'bash', '-lc', script,
    ],
    5 * 60 * 1000
  )
}

function changedLines(caseDir, parent, patch) {
  const run = docker(
    [
      'run', '--rm',
      '-v', `${caseDir.replace(/\\/g, '/')}:/src`,
      image,
      'bash', '-lc',
      `git -C /src fetch --depth 1 origin ${patch} && git -C /src diff --unified=0 HEAD FETCH_HEAD -- '*.java'`,
    ],
    5 * 60 * 1000
  )
  const files = []
  let current = null
  for (const line of run.stdout.split(/\r?\n/)) {
    const file = line.match(/^\+\+\+ b\/(.+)$/)
    if (file) {
      current = file[1]
      continue
    }
    const hunk = line.match(/^@@ -\d+(?:,\d+)? \+(\d+)/)
    if (hunk && current) files.push({ path: current, line: Number(hunk[1]) })
  }
  return { files, exitCode: run.status, error: run.error }
}

function probe(cweId, files) {
  const input = JSON.stringify({
    cweId,
    language: 'java',
    files: files.map(file => ({
      path: file.hostPath,
      line: file.line,
    })),
  })
  const run = spawnSync(
    'npx',
    ['tsx', path.join(here, 'vul4j-repair-probe.ts')],
    {
      cwd: repoRoot,
      input,
      encoding: 'utf8',
      env: { ...process.env, CVE_ENABLED: 'false' },
      timeout: 120000,
      shell: true,
    }
  )
  if (run.status !== 0) {
    return { produced: false, error: (run.stderr || run.stdout || '').slice(0, 500) }
  }
  const parsed = JSON.parse(run.stdout)
  return {
    produced: parsed.attempts.some(item => item.produced),
    attempts: parsed.attempts,
  }
}

function armResult(pov, produced) {
  if (!produced) {
    return {
      patch: 'abstained',
      intentionToTreat: 'not_success',
      conditionalOnPatch: 'undefined',
      pov: null,
    }
  }
  if (pov === 'pass') {
    return {
      patch: 'produced',
      intentionToTreat: 'success',
      conditionalOnPatch: 'success',
      pov,
    }
  }
  if (pov === 'fail') {
    return {
      patch: 'produced',
      intentionToTreat: 'not_success',
      conditionalOnPatch: 'not_success',
      pov,
    }
  }
  return {
    patch: 'produced',
    intentionToTreat: 'untestable',
    conditionalOnPatch: 'untestable',
    pov,
  }
}

function main() {
  const ids = process.argv.slice(2)
  if (ids.length === 0) {
    console.error('usage: node scripts/vul4j-repair-sandbox.mjs VUL4J-14')
    process.exit(2)
  }
  const csv = parseCsv(readFileSync(csvPath, 'utf8'))
  const fifteen = JSON.parse(readFileSync(fifteenPath, 'utf8'))
  mkdirSync(process.env.VUL4J_M2 || path.join(workRoot, 'm2'), { recursive: true })
  const imageBuild = docker(
    ['build', '-t', image, path.join(here, 'vul4j-sandbox')],
    30 * 60 * 1000
  )
  if (imageBuild.status !== 0) {
    console.error(imageBuild.stderr.slice(-2000))
    process.exit(1)
  }

  const outPath = path.resolve(
    repoRoot,
    '../sprint-p2-wt/docs/papers/paper2-vul4j-repair.json'
  )
  let results = []
  if (existsSync(outPath)) {
    try {
      results = JSON.parse(readFileSync(outPath, 'utf8')).results || []
    } catch {
      results = []
    }
  }
  const save = record => {
    results = results.filter(item => item.vul_id !== record.vul_id)
    results.push(record)
    writeFileSync(
      outPath,
      JSON.stringify({ generatedAt: new Date().toISOString(), results }, null, 2)
    )
  }
  for (const id of ids) {
    const row = csv.find(item => item.vul_id === id)
    const meta = fifteen.selected.find(item => item.vul_id === id)
    const record = {
      vul_id: id,
      oracle: 'vul4j_failing_test',
      scannerUsed: false,
      modelCalled: false,
    }
    if (!row || !meta || !meta.vulnerable_commit) {
      record.outcome = 'untestable'
      record.reason = !meta
        ? 'not in the frozen fifteen'
        : 'no vulnerable commit'
      save(record)
      continue
    }
    record.cve_id = row.cve_id
    record.failing_tests = row.failing_tests
    record.repo = meta.patch_url_owner_repo
    const caseDir = path.join(workRoot, id)
    const checkout = prepareCheckout(caseDir, meta.patch_url_owner_repo, meta.vulnerable_commit)
    if (checkout.status !== 0) {
      record.outcome = 'untestable'
      record.reason = 'checkout failed'
      record.detail = (checkout.stderr || checkout.error || '').slice(-400)
      save(record)
      continue
    }
    const overlay = overlayFixedTests(caseDir, meta.patch_commit)
    record.testOverlay = overlay.status === 0
      ? overlay.stdout.trim().split(/\r?\n/).filter(Boolean)
      : []
    if (overlay.status !== 0) {
      record.outcome = 'untestable'
      record.reason = 'test overlay failed'
      record.detail = (overlay.stderr || overlay.error || '').slice(-400)
      save(record)
      continue
    }
    const vulnerable = runPov(caseDir, row.test_cmd, row.cmd_options)
    record.vulnerablePov = vulnerable
    const diff = changedLines(caseDir, meta.vulnerable_commit, meta.patch_commit)
    const hostFiles = diff.files.map(file => ({
      ...file,
      hostPath: path.join(caseDir, file.path),
    })).filter(file => existsSync(file.hostPath) && !file.path.includes('/src/test/'))
    const local = hostFiles.length
      ? probe(row.cwe_id, hostFiles)
      : { produced: false, attempts: [], error: diff.error }
    record.deterministic = armResult(null, local.produced)
    record.ruleOnly = record.deterministic
    record.modelOnly = { status: 'not_run' }
    record.noPatch = {
      patch: 'none',
      pov: vulnerable.status,
      intentionToTreat: vulnerable.status === 'pass' ? 'oracle_did_not_fail' : vulnerable.status,
    }
    const fixedDir = path.join(workRoot, `${id}-fixed`)
    const fixedCheckout = prepareCheckout(fixedDir, meta.patch_url_owner_repo, meta.patch_commit)
    record.humanPatch = fixedCheckout.status !== 0
      ? { outcome: 'untestable', reason: 'fixed checkout failed' }
      : { outcome: 'control', pov: runPov(fixedDir, row.test_cmd, row.cmd_options) }
    record.oracleDiscriminates =
      vulnerable.status === 'fail' && record.humanPatch.pov?.status === 'pass'
    save(record)
  }
  console.log(JSON.stringify(results, null, 2))
}

main()
