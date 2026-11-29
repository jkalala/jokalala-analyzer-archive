/**
 * Import-neighbor scope for post-patch verification.
 * Callers and callees are re-scanned with the patched file in the map.
 * A sink that appears on a caller only after the patch is a regression.
 * The same CWE still present on a neighbor, after the edited sink is gone, is partial.
 */

export interface CorpusFile {
  path: string
  content: string
}

export interface ImportNeighbor {
  path: string
  role: 'caller' | 'callee'
  content: string
}

export type GraphStatus = 'cleared' | 'partial' | 'regressed'

export interface NeighborIssue {
  role: 'caller' | 'callee'
  key: string
  cwe: string
}

const MAX_NEIGHBORS = 6

export function normalizeRepoPath(value: string): string {
  return value
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/^\/+/, '')
    .trim()
}

function stripExt(value: string): string {
  return value.replace(/\.(tsx?|jsx?|mjs|cjs|py|java|go|php|rb|cs|rs)$/i, '')
}

function dirname(value: string): string {
  const normalized = normalizeRepoPath(value)
  const index = normalized.lastIndexOf('/')
  return index === -1 ? '' : normalized.slice(0, index)
}

function basename(value: string): string {
  const normalized = stripExt(normalizeRepoPath(value))
  const index = normalized.lastIndexOf('/')
  return index === -1 ? normalized : normalized.slice(index + 1)
}

function resolveRelative(fromFile: string, spec: string): string | null {
  if (!spec.startsWith('.')) return null
  const base = dirname(fromFile)
  const parts = `${base ? `${base}/` : ''}${spec}`.split('/')
  const out: string[] = []
  for (const part of parts) {
    if (!part || part === '.') continue
    if (part === '..') out.pop()
    else out.push(part)
  }
  return out.join('/')
}

function moduleSpecs(source: string): string[] {
  const specs = new Set<string>()
  const imported =
    /(?:import\s+(?:[^'";]*?\s+from\s+)?|export\s+[^'";]*?\s+from\s+|require\(\s*|import\(\s*)['"]([^'"]+)['"]/g
  for (const match of source.matchAll(imported)) {
    if (match[1]) specs.add(match[1])
  }
  const python = /^\s*(?:from\s+([.\w]+)\s+import|import\s+([.\w]+))/gm
  for (const match of source.matchAll(python)) {
    const spec = match[1] || match[2]
    if (spec) specs.add(spec)
  }
  return [...specs]
}

function matchesModule(specOrPath: string, filePath: string): boolean {
  const target = stripExt(normalizeRepoPath(specOrPath))
  const name = stripExt(normalizeRepoPath(filePath))
  if (!target || !name) return false
  if (name === target || name.endsWith(`/${target}`)) return true
  const targetBase = target.split('/').pop() || target
  return !target.includes('/') && basename(filePath) === targetBase
}

function findBySpec(
  spec: string,
  fromFile: string,
  corpus: CorpusFile[]
): CorpusFile | null {
  const resolved = spec.startsWith('.') ? resolveRelative(fromFile, spec) : spec
  if (!resolved) return null
  return corpus.find(file => matchesModule(resolved, file.path)) || null
}

/**
 * Files that import the edited module (callers) and files the edited module imports (callees).
 */
export function discoverImportNeighbors(
  editedPath: string,
  editedSource: string,
  corpus: CorpusFile[]
): ImportNeighbor[] {
  const edited = normalizeRepoPath(editedPath)
  const others = corpus.filter(
    file => normalizeRepoPath(file.path) !== edited && file.content.trim()
  )
  const found = new Map<string, ImportNeighbor>()

  for (const spec of moduleSpecs(editedSource)) {
    const callee = findBySpec(spec, edited, others)
    if (!callee) continue
    const path = normalizeRepoPath(callee.path)
    if (!found.has(path)) {
      found.set(path, { path, role: 'callee', content: callee.content })
    }
  }

  for (const file of others) {
    const path = normalizeRepoPath(file.path)
    if (found.has(path)) continue
    const importsEdited = moduleSpecs(file.content).some(spec => {
      const resolved = spec.startsWith('.') ? resolveRelative(path, spec) : spec
      return Boolean(resolved) && matchesModule(resolved, edited)
    })
    if (importsEdited) {
      found.set(path, { path, role: 'caller', content: file.content })
    }
  }

  return [...found.values()].slice(0, MAX_NEIGHBORS)
}

/**
 * When the analyzer recorded a taint path, keep only neighbors on that path.
 * Files on the path that import discovery missed are still included.
 */
export function selectTaintNeighbors(
  editedPath: string,
  corpus: CorpusFile[],
  importNeighbors: ImportNeighbor[],
  taintFiles: string[] | undefined
): ImportNeighbor[] {
  const wanted = (taintFiles || [])
    .map(normalizeRepoPath)
    .filter(path => path && path !== normalizeRepoPath(editedPath))
  if (wanted.length === 0) return importNeighbors

  const byPath = new Map<string, ImportNeighbor>()
  for (const neighbor of importNeighbors) {
    if (wanted.includes(neighbor.path)) byPath.set(neighbor.path, neighbor)
  }
  for (const path of wanted) {
    if (byPath.has(path)) continue
    const file = corpus.find(item => normalizeRepoPath(item.path) === path)
    if (!file) continue
    const source = wanted[0]
    byPath.set(path, {
      path,
      role: path === source ? 'caller' : 'callee',
      content: file.content,
    })
  }
  return [...byPath.values()].slice(0, MAX_NEIGHBORS)
}

function cweKey(value: string | undefined): string {
  return (value || '').replace(/^CWE-/i, '').trim().toLowerCase()
}

/**
 * Combine the edited-file verdict with the before/after neighbor delta.
 * A caller sink that exists only after the patch wins and is a regression.
 */
export function classifyNeighborDelta(options: {
  editedMatched: number
  editedOther: number
  originalCwe?: string
  before: NeighborIssue[]
  after: NeighborIssue[]
}): { status: GraphStatus; introducedKeys: string[] } {
  const beforeKeys = new Set(options.before.map(issue => issue.key))
  const introducedKeys = options.after
    .filter(issue => issue.role === 'caller' && !beforeKeys.has(issue.key))
    .map(issue => issue.key)

  if (introducedKeys.length > 0 || options.editedMatched > 0) {
    return { status: 'regressed', introducedKeys }
  }

  const original = cweKey(options.originalCwe)
  const sameCweRemains =
    Boolean(original) &&
    options.after.some(issue => cweKey(issue.cwe) === original)
  if (sameCweRemains || options.editedOther > 0) {
    return { status: 'partial', introducedKeys: [] }
  }
  return { status: 'cleared', introducedKeys: [] }
}
