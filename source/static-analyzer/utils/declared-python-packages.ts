/**
 * Resolve Python dependency names from nearest requirements / pyproject / Pipfile.
 * Used by cloud / CLI / IDE for AI hallucinated-import checks. Fail-open.
 */

import fs from 'fs'
import path from 'path'
import { normalizeFsPath } from './declared-packages'

const cache = new Map<string, { names: string[]; mtimeMs: number }>()

const REQ_LINE_RE =
  /^\s*(?:-e\s+)?(?:[^\s;#]+@)?([A-Za-z0-9][A-Za-z0-9_.-]*)\s*(?:[<>=!~]|\[|$)/

function parseRequirementName(line: string): string | null {
  const t = line.trim()
  if (!t || t.startsWith('#') || t.startsWith('-r') || t.startsWith('--')) {
    return null
  }
  const m = t.match(REQ_LINE_RE)
  return m?.[1]?.toLowerCase() || null
}

function readRequirementsFile(filePath: string): string[] {
  try {
    const names: string[] = []
    for (const line of fs.readFileSync(filePath, 'utf8').split(/\r?\n/)) {
      const n = parseRequirementName(line)
      if (n) names.push(n)
    }
    return names
  } catch {
    return []
  }
}

function readPyprojectNames(filePath: string): string[] {
  try {
    const raw = fs.readFileSync(filePath, 'utf8')
    const names: string[] = []
    // [project] dependencies = [ "foo>=1", ... ]
    const depArrays = raw.matchAll(
      /(?:^|\n)\s*(?:dependencies|dev-dependencies)\s*=\s*\[([\s\S]*?)\]/gim
    )
    for (const block of depArrays) {
      for (const m of block[1].matchAll(/['"]([A-Za-z0-9][A-Za-z0-9_.-]*)/g)) {
        names.push(m[1].toLowerCase())
      }
    }
    // [tool.poetry.dependencies] foo = "^1"
    const poetry = raw.match(
      /\[tool\.poetry\.(?:dev-)?dependencies\]([\s\S]*?)(?:\n\[|$)/i
    )
    if (poetry) {
      for (const m of poetry[1].matchAll(
        /^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)\s*=/gm
      )) {
        const n = m[1].toLowerCase()
        if (n !== 'python') names.push(n)
      }
    }
    return names
  } catch {
    return []
  }
}

function readPipfileNames(filePath: string): string[] {
  try {
    const raw = fs.readFileSync(filePath, 'utf8')
    const names: string[] = []
    const sections = raw.matchAll(
      /\[(?:packages|dev-packages)\]([\s\S]*?)(?:\n\[|$)/gi
    )
    for (const sec of sections) {
      for (const m of sec[1].matchAll(
        /^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)\s*=/gm
      )) {
        names.push(m[1].toLowerCase())
      }
    }
    return names
  } catch {
    return []
  }
}

function collectFromDir(dir: string): { key: string; names: string[] } | null {
  const names: string[] = []
  let key = ''
  let newest = 0

  const tryFile = (file: string, reader: (p: string) => string[]) => {
    const p = path.join(dir, file)
    if (!fs.existsSync(p)) return
    try {
      const st = fs.statSync(p)
      names.push(...reader(p))
      if (st.mtimeMs >= newest) {
        newest = st.mtimeMs
        key = p
      }
    } catch {
      /* ignore */
    }
  }

  tryFile('pyproject.toml', readPyprojectNames)
  tryFile('Pipfile', readPipfileNames)
  tryFile('requirements.txt', readRequirementsFile)
  tryFile('requirements-dev.txt', readRequirementsFile)
  tryFile('requirements-test.txt', readRequirementsFile)

  // requirements/*.txt
  const reqDir = path.join(dir, 'requirements')
  if (fs.existsSync(reqDir) && fs.statSync(reqDir).isDirectory()) {
    try {
      for (const f of fs.readdirSync(reqDir)) {
        if (f.endsWith('.txt')) {
          tryFile(path.join('requirements', f), readRequirementsFile)
        }
      }
    } catch {
      /* ignore */
    }
  }

  if (!names.length) return null
  const uniq = [...new Set(names)]
  return { key: key || path.join(dir, 'requirements.txt'), names: uniq }
}

const localCache = new Map<string, { names: string[]; mtimeMs: number }>()
const SKIP_LOCAL_DIRS = new Set([
  'node_modules',
  'venv',
  '.venv',
  'env',
  '__pycache__',
  'site-packages',
  'dist',
  'build',
])

/** Top-level module names defined directly in `dir`: `*.py` files and package directories. */
function listLocalModules(dir: string): string[] {
  try {
    const st = fs.statSync(dir)
    const hit = localCache.get(dir)
    if (hit && hit.mtimeMs === st.mtimeMs) return hit.names
    const names: string[] = []
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (e.isFile() && e.name.endsWith('.py')) {
        names.push(e.name.slice(0, -3).toLowerCase())
      } else if (
        e.isDirectory() &&
        !e.name.startsWith('.') &&
        !SKIP_LOCAL_DIRS.has(e.name)
      ) {
        const p = path.join(dir, e.name)
        let isPackage = fs.existsSync(path.join(p, '__init__.py'))
        if (!isPackage) {
          try {
            isPackage = fs.readdirSync(p).some(f => f.endsWith('.py')) // namespace package
          } catch {
            /* unreadable: not a package */
          }
        }
        if (isPackage) names.push(e.name.toLowerCase())
      }
    }
    localCache.set(dir, { names, mtimeMs: st.mtimeMs })
    return names
  } catch {
    return []
  }
}

/**
 * Project-local module names visible from `fromDir` up to the project root: an
 * import of one of these is not a PyPI package, so it can never be a hallucinated
 * dependency. Fail-open (unreadable dirs contribute nothing).
 */
function collectLocalModules(fromDir: string, rootDir: string): string[] {
  const out: string[] = []
  let dir = fromDir
  for (let i = 0; i < 16; i++) {
    out.push(...listLocalModules(dir))
    if (dir === rootDir) break
    const parent = path.dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  return out
}

/**
 * Declared Python package names near a file path, plus project-local module
 * names (so `import helpers.utils` for a sibling `helpers/` package is not
 * flagged as an undeclared / hallucinated dependency).
 * Empty when no requirements/pyproject/Pipfile found.
 */
export function getDeclaredPythonPackageNamesForPath(
  filePath: string
): string[] {
  if (!filePath) return []
  const fileDir = path.dirname(normalizeFsPath(filePath))
  let dir = fileDir
  for (let i = 0; i < 16; i++) {
    const found = collectFromDir(dir)
    if (found) {
      let names = found.names
      try {
        const st = fs.statSync(found.key)
        const hit = cache.get(found.key)
        if (hit && hit.mtimeMs === st.mtimeMs) names = hit.names
        else cache.set(found.key, { names: found.names, mtimeMs: st.mtimeMs })
      } catch {
        /* ignore cache */
      }
      return [...names, ...collectLocalModules(fileDir, dir)]
    }
    const parent = path.dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  const repoRoot = process.env.JOKALALA_REPO_ROOT
  if (repoRoot) {
    const found = collectFromDir(normalizeFsPath(repoRoot))
    if (found) return found.names
  }
  return []
}
