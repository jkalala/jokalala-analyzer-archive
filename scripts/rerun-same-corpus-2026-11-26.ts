/**
 * Same-corpus rescore of the trees the P2 proxy already used.
 * This is not a fresh Round 3 draw. Output does not overwrite the P2 CSVs.
 * Findings are emitted only. This script does not label them.
 */
import fs from 'node:fs'
import path from 'node:path'
import { runJavaFlow } from '../packages/vscode-code-analysis/src/core/java/java-engine'
import { analyzeJavaProject } from '../packages/vscode-code-analysis/src/core/java/java-project'

const TESTS = process.env.JOKALALA_TESTS
if (!TESTS) {
  console.error('Set JOKALALA_TESTS to the directory that contains juliet2, trackc2, and trackc_truth.json.')
  process.exit(2)
}
const OUT = path.join(
  __dirname,
  '..',
  'benchmarks',
  'independent-comparison',
  'rerun-2026-11-26',
  'jokalala'
)
fs.mkdirSync(OUT, { recursive: true })

function stamp(label: string) {
  console.error(`[${new Date().toISOString()}] ${label}`)
}

function collectJava(dir: string, out: string[] = []): string[] {
  if (!fs.existsSync(dir)) return out
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, ent.name)
    if (ent.isDirectory()) {
      if (
        ent.name === 'target' ||
        ent.name === '.git' ||
        ent.name === 'node_modules' ||
        ent.name === 'test-classes'
      )
        continue
      collectJava(p, out)
    } else if (ent.name.endsWith('.java')) {
      out.push(p)
    }
  }
  return out
}

function sev(s?: string): string {
  const v = (s || 'medium').toLowerCase()
  if (['critical', 'high', 'medium', 'low', 'info'].includes(v)) return v
  return 'medium'
}

async function scanJuliet2() {
  const started = Date.now()
  const scanRoot = path.join(TESTS, 'juliet2', 'scan')
  const files = collectJava(scanRoot).filter(
    f => !f.includes(`${path.sep}testcasesupport${path.sep}`)
  )
  stamp(`[juliet2] files=${files.length} (testcasesupport excluded)`)

  const byDir = new Map<string, string[]>()
  for (const f of files) {
    const d = path.dirname(f)
    if (!byDir.has(d)) byDir.set(d, [])
    byDir.get(d)!.push(f)
  }

  const rows: Array<{ file: string; line: number; cwe: string; message: string }> =
    []
  const seen = new Set<string>()
  const add = (file: string, line: number, cwe: string, message: string) => {
    if (!cwe) return
    const key = `${file}|${line}|${cwe}`
    if (seen.has(key)) return
    seen.add(key)
    rows.push({ file, line, cwe, message })
  }

  for (const [, group] of byDir) {
    const inputs = group.map(f => ({
      abs: f,
      path: path.relative(scanRoot, f).replace(/\\/g, '/'),
      content: fs.readFileSync(f, 'utf8'),
    }))

    for (const inp of inputs) {
      try {
        const r = runJavaFlow(inp.content, { includeQualityChecks: false })
        for (const f of r.emitted || []) {
          add(
            path.basename(inp.path),
            Number(f.line) || 0,
            String(f.cweId || ''),
            String(f.description || f.type || f.cweId || '')
          )
        }
      } catch (e) {
        console.error('juliet flow fail', inp.path, (e as Error).message)
      }
    }

    if (inputs.length > 1) {
      try {
        const scan = await analyzeJavaProject(
          inputs.map(i => ({ path: i.path, content: i.content }))
        )
        for (const f of scan.findings || []) {
          add(
            path.basename(String(f.filePath || f.file || '')),
            Number(f.line) || 0,
            String(f.cweId || ''),
            String(f.description || f.type || f.cweId || '')
          )
        }
      } catch (e) {
        console.error('juliet project fail', (e as Error).message)
      }
    }
  }

  const csvPath = path.join(OUT, 'jok-juliet2.csv')
  const header = 'file,line,cwe,message'
  const body = rows
    .map(
      r =>
        `"${r.file}",${r.line},"${r.cwe}","${r.message.replace(/"/g, '""')}"`
    )
    .join('\n')
  fs.writeFileSync(csvPath, header + '\n' + body + '\n')
  const elapsedMs = Date.now() - started
  stamp(`[juliet2] findings=${rows.length} elapsedMs=${elapsedMs} -> ${csvPath}`)
  return { csvPath, findings: rows.length, files: files.length, elapsedMs }
}

async function scanTrackc2() {
  const started = Date.now()
  const truth = JSON.parse(
    fs.readFileSync(path.join(TESTS, 'trackc_truth.json'), 'utf8')
  ) as Record<string, { cwe: string; files: string[]; modules: string[] }>
  const root = path.join(TESTS, 'trackc2')
  const outDir = path.join(OUT, 'trackc2')
  fs.mkdirSync(outDir, { recursive: true })
  const counts: Record<string, number> = {}

  for (const vid of Object.keys(truth).sort(
    (a, b) => Number(a.split('-')[1]) - Number(b.split('-')[1])
  )) {
    const info = truth[vid]!
    for (const tag of ['vuln', 'fixed'] as const) {
      const tagDir = tag === 'fixed' ? 'fixed' : 'vuln'
      const lines: string[] = []
      const seen = new Set<string>()
      const inputs: Array<{ path: string; content: string }> = []

      for (const rel of info.files) {
        const abs = path.join(root, vid, tagDir, rel)
        if (!fs.existsSync(abs)) {
          console.error(`[trackc2] missing ${vid}/${tag}/${rel}`)
          continue
        }
        const relN = rel.replace(/\\/g, '/')
        inputs.push({ path: relN, content: fs.readFileSync(abs, 'utf8') })
        const dir = path.dirname(abs)
        for (const ent of fs.readdirSync(dir)) {
          if (!ent.endsWith('.java')) continue
          const p = path.join(dir, ent)
          const n = path
            .relative(path.join(root, vid, tagDir), p)
            .replace(/\\/g, '/')
          if (inputs.some(i => i.path === n)) continue
          inputs.push({ path: n, content: fs.readFileSync(p, 'utf8') })
        }
      }

      for (const inp of inputs) {
        try {
          const r = runJavaFlow(inp.content, { includeQualityChecks: false })
          for (const f of r.emitted || []) {
            const key = `${inp.path}|${f.line}|${f.cweId}`
            if (seen.has(key)) continue
            seen.add(key)
            const desc = String(f.description || f.type || '').replace(
              /\s+/g,
              ' '
            )
            lines.push(
              `${sev(f.severity)} ${inp.path}:${f.line || 0} ${f.cweId || 'CWE-0'} ${desc || 'finding'}`.trim()
            )
          }
        } catch (e) {
          console.error(`[trackc2] flow fail ${vid}/${tag}`, (e as Error).message)
        }
      }

      if (inputs.length > 1) {
        try {
          const scan = await analyzeJavaProject(inputs)
          for (const f of scan.findings || []) {
            const file = String(f.filePath || f.file || '').replace(/\\/g, '/')
            const key = `${file}|${f.line}|${f.cweId}`
            if (seen.has(key)) continue
            seen.add(key)
            const desc = String(f.description || f.type || '').replace(
              /\s+/g,
              ' '
            )
            lines.push(
              `${sev('high')} ${file}:${f.line || 0} ${f.cweId || ''} ${desc}`.trim()
            )
          }
        } catch (e) {
          console.error(`[trackc2] proj fail ${vid}/${tag}`, (e as Error).message)
        }
      }

      fs.writeFileSync(
        path.join(outDir, `${vid}-${tag}.txt`),
        lines.join('\n') + (lines.length ? '\n' : '')
      )
      counts[`${vid}-${tag}`] = lines.length
      stamp(`[trackc2] ${vid}-${tag} files=${inputs.length} findings=${lines.length}`)
    }
  }
  return { outDir, counts, elapsedMs: Date.now() - started }
}

async function main() {
  const started = new Date().toISOString()
  const which = process.argv[2] || 'juliet'
  const summary: Record<string, unknown> = {
    kind: 'same-corpus-rescore',
    note: 'These trees were already scored by the P2 proxy. This file is not a fresh Round 3.',
    started,
    which,
  }
  if (which === 'juliet' || which === 'all') summary.juliet = await scanJuliet2()
  if (which === 'trackc' || which === 'all') summary.trackc = await scanTrackc2()
  summary.finished = new Date().toISOString()
  const name = which === 'trackc' ? 'trackc-summary.json' : 'summary.json'
  fs.writeFileSync(path.join(OUT, name), JSON.stringify(summary, null, 2))
  console.log(JSON.stringify(summary, null, 2))
}

main().catch(e => {
  console.error(e)
  process.exit(1)
})
