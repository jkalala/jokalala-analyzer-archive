/**
 * Build the `fileMap` for a Python entry file: the entry plus the project-local modules it
 * imports (transitively, bounded). This is the TypeScript twin of the CLI's
 * `cli-rust/src/analyzer/file_map.rs::build_python_import_map` — keep the two in step. Used by
 * the benchmark runners so in-process scoring sees exactly what the real CLI would send.
 *
 * Resolution mirrors Python's: an absolute `import a.b` is looked up from the importing file's
 * directory and each ancestor (the source root is unknown, so every ancestor is tried);
 * a relative import is anchored at the importing file. Only files that exist on disk and are
 * `.py` are included; third-party / stdlib imports simply don't resolve and are skipped.
 */

import fs from 'fs'
import path from 'path'
import { analyzeTemplate, collectTemplateNames } from './python-template'

export interface PythonFileMapLimits {
  maxDepth: number
  maxEntries: number
  maxFileBytes: number
  maxTotalBytes: number
}

export const DEFAULT_PYTHON_FILE_MAP_LIMITS: PythonFileMapLimits = {
  maxDepth: 2,
  maxEntries: 50,
  maxFileBytes: 512 * 1024,
  maxTotalBytes: 4 * 1024 * 1024,
}

interface ImportRef {
  module: string
  level: number
  /** names after `from module import` (each may itself be a submodule) */
  names: string[]
}

export function collectPythonImports(code: string): ImportRef[] {
  const out: ImportRef[] = []
  for (const raw of code.split('\n')) {
    const line = raw.trim()
    let m = /^import\s+(.+)$/.exec(line)
    if (m) {
      for (const part of m[1].split(',')) {
        const mod = part
          .trim()
          .split(/\s+as\s+/)[0]
          .trim()
        if (/^[\w.]+$/.test(mod)) out.push({ module: mod, level: 0, names: [] })
      }
      continue
    }
    m = /^from\s+(\.*)([\w.]*)\s+import\s+(.+)$/.exec(line)
    if (m) {
      const names = m[3]
        .replace(/[()]/g, '')
        .split(',')
        .map(s =>
          s
            .trim()
            .split(/\s+as\s+/)[0]
            .trim()
        )
        .filter(s => s && s !== '*' && /^\w+$/.test(s))
      out.push({ module: m[2], level: m[1].length, names })
    }
  }
  return out
}

const norm = (p: string): string => p.split(path.sep).join('/')

/** The key `buildPythonFileMap` uses for the entry file (pass this as `entryPath`). */
export const pythonEntryKey = (p: string): string => norm(path.resolve(p))

function candidatePaths(fromFile: string, ref: ImportRef): string[] {
  const rels: string[] = []
  const base = ref.module ? ref.module.split('.').join('/') : ''
  const add = (rel: string) => {
    if (rel) rels.push(`${rel}.py`, `${rel}/__init__.py`)
    else rels.push('__init__.py')
  }
  add(base)
  for (const n of ref.names) add(base ? `${base}/${n}` : n) // `from pkg import submodule`
  const roots: string[] = []
  let dir = path.dirname(fromFile)
  if (ref.level > 0) {
    for (let i = 1; i < ref.level; i++) dir = path.dirname(dir)
    roots.push(dir)
  } else {
    for (let i = 0; i < 8; i++) {
      roots.push(dir)
      const parent = path.dirname(dir)
      if (parent === dir) break
      dir = parent
    }
  }
  const out: string[] = []
  for (const r of roots) for (const rel of rels) out.push(path.join(r, rel))
  return out
}

export function buildPythonFileMap(
  entryPath: string,
  entryCode: string,
  limits: PythonFileMapLimits = DEFAULT_PYTHON_FILE_MAP_LIMITS
): Map<string, string> | undefined {
  const entry = path.resolve(entryPath)
  const map = new Map<string, string>([[norm(entry), entryCode]])
  const seen = new Set<string>([norm(entry)])
  const queue: Array<{ file: string; code: string; depth: number }> = [
    { file: entry, code: entryCode, depth: 0 },
  ]
  let total = entryCode.length

  while (queue.length) {
    const { file, code, depth } = queue.shift()!
    if (depth >= limits.maxDepth) continue
    for (const ref of collectPythonImports(code)) {
      for (const cand of candidatePaths(file, ref)) {
        const key = norm(cand)
        if (seen.has(key)) continue
        let src: string
        try {
          if (!fs.existsSync(cand) || !fs.statSync(cand).isFile()) continue
          src = fs.readFileSync(cand, 'utf8')
        } catch {
          continue
        }
        seen.add(key)
        if (
          src.length > limits.maxFileBytes ||
          total + src.length > limits.maxTotalBytes
        )
          continue
        if (map.size >= limits.maxEntries) return map.size > 1 ? map : undefined
        total += src.length
        map.set(key, src)
        queue.push({ file: cand, code: src, depth: depth + 1 })
      }
    }
  }
  addTemplates(entry, map, total, limits)
  return map.size > 1 ? map : undefined
}

const ROOT_MARKERS = [
  '.git',
  'pyproject.toml',
  'setup.py',
  'setup.cfg',
  'requirements.txt',
  'Pipfile',
  'manage.py',
]
const SKIP_DIRS = new Set([
  'node_modules',
  'venv',
  '.venv',
  'env',
  '__pycache__',
  'site-packages',
  'dist',
  'build',
])

/** Nearest ancestor with a project marker, else the entry's directory (mirrors the Rust twin). */
function projectRoot(entry: string): string {
  let dir = path.dirname(entry)
  for (let i = 0; i < 8; i++) {
    if (ROOT_MARKERS.some(m => fs.existsSync(path.join(dir, m)))) return dir
    const parent = path.dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  return path.dirname(entry)
}

/**
 * Templates the map's Python files render with a literal name (`render(request, 'a/b.html', ...)`,
 * `render_template('b.html')`, ...), plus the templates they `{% extends %}` / `{% include %}`.
 * Found under `<dir>/templates/` for each ancestor `dir` up to the project root and for each
 * child directory of those (Django app layout: `<app>/templates/`). The flow pass uses them to see
 * which context variables a template renders unescaped.
 */
function addTemplates(
  entry: string,
  map: Map<string, string>,
  totalIn: number,
  limits: PythonFileMapLimits
): void {
  const names = new Set<string>()
  for (const [k, code] of map) {
    if (k.endsWith('.py'))
      for (const n of collectTemplateNames(code)) names.add(n)
  }
  if (!names.size) return
  const root = projectRoot(entry)
  const dirs: string[] = []
  let dir = path.dirname(entry)
  for (let i = 0; i < 8; i++) {
    dirs.push(dir)
    if (dir === root) break
    const parent = path.dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  const childCache = new Map<string, string[]>()
  const children = (d: string): string[] => {
    let c = childCache.get(d)
    if (!c) {
      try {
        c = fs
          .readdirSync(d, { withFileTypes: true })
          .filter(
            e =>
              e.isDirectory() &&
              !e.name.startsWith('.') &&
              !SKIP_DIRS.has(e.name)
          )
          .map(e => e.name)
      } catch {
        c = []
      }
      childCache.set(d, c)
    }
    return c
  }
  let total = totalIn
  const findTemplate = (name: string): string | null => {
    for (const d of dirs) {
      const direct = path.join(d, 'templates', name)
      if (fs.existsSync(direct)) return direct
      for (const c of children(d)) {
        const cand = path.join(d, c, 'templates', name)
        if (fs.existsSync(cand)) return cand
      }
    }
    return null
  }
  // Read every template reachable from the views (bounded), then ship only the RELEVANT ones: a
  // template that can render something unescaped (|safe, autoescape off, `{{ }}` inside <script>),
  // or that extends/includes one that can. The map is capped at 50 files and a Django views.py
  // easily renders 70 templates, so most slots would otherwise go to templates that cannot matter.
  interface Tpl {
    key: string
    src: string
    refs: string[]
  }
  const found = new Map<string, Tpl>()
  const queue: Array<[string, number]> = [...names].map(n => [n, 0])
  while (queue.length && found.size < 300) {
    const [name, depth] = queue.shift()!
    if (found.has(name)) continue
    const file = findTemplate(name)
    if (!file) continue
    let src: string
    try {
      if (!fs.statSync(file).isFile()) continue
      src = fs.readFileSync(file, 'utf8')
    } catch {
      continue
    }
    const refs = analyzeTemplate(src).refs
    found.set(name, { key: norm(file), src, refs })
    if (depth < 2) for (const r of refs) queue.push([r, depth + 1])
  }
  const relevant = new Map<string, boolean>()
  const isRelevant = (name: string, guard = new Set<string>()): boolean => {
    if (relevant.has(name)) return relevant.get(name)!
    const t = found.get(name)
    if (!t || guard.has(name)) return false
    guard.add(name)
    const r =
      analyzeTemplate(t.src).unsafe.length > 0 ||
      t.refs.some(x => isRelevant(x, guard))
    relevant.set(name, r)
    return r
  }
  for (const [name, t] of found) {
    if (!isRelevant(name) || map.has(t.key)) continue
    if (
      t.src.length > limits.maxFileBytes ||
      total + t.src.length > limits.maxTotalBytes ||
      map.size >= limits.maxEntries
    )
      continue
    total += t.src.length
    map.set(t.key, t.src)
  }
}
