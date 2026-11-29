/**
 * Thin repo-idiom bag for hybrid LLM autofix prompts.
 * Fail-open: never throws; returns empty lists when unavailable.
 */

import * as fs from 'fs'
import * as path from 'path'

export interface FixIdiomBag {
  /** Local import/require module specifiers or binding names from the file */
  imports: string[]
  /** Dependency names from nearest package.json */
  dependencies: string[]
  /** Optional framework hint */
  framework?: string
}

const IMPORT_RE =
  /(?:import\s+(?:[\w*{}\s,$]+\s+from\s+)?['"]([^'"]+)['"]|require\s*\(\s*['"]([^'"]+)['"]\s*\))/g

/**
 * Collect import/require targets from a single source file (best-effort).
 */
export function collectFileImports(code: string, limit = 40): string[] {
  const out: string[] = []
  const seen = new Set<string>()
  let m: RegExpExecArray | null
  const re = new RegExp(IMPORT_RE.source, 'g')
  while ((m = re.exec(code)) !== null && out.length < limit) {
    const spec = (m[1] || m[2] || '').trim()
    if (!spec || seen.has(spec)) continue
    seen.add(spec)
    out.push(spec)
  }
  return out
}

/**
 * Walk up from filePath / cwd to find package.json dependency names.
 */
export function collectNearestDependencies(
  startDir?: string,
  limit = 80
): string[] {
  try {
    let dir = startDir
      ? path.resolve(startDir)
      : process.env.JOKALALA_REPO_ROOT || process.cwd()
    for (let i = 0; i < 8; i++) {
      const pkgPath = path.join(dir, 'package.json')
      if (fs.existsSync(pkgPath)) {
        const raw = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
          dependencies?: Record<string, string>
          devDependencies?: Record<string, string>
        }
        const names = [
          ...Object.keys(raw.dependencies || {}),
          ...Object.keys(raw.devDependencies || {}),
        ]
        const seen = new Set<string>()
        const out: string[] = []
        for (const n of names) {
          if (seen.has(n)) continue
          seen.add(n)
          out.push(n)
          if (out.length >= limit) break
        }
        return out
      }
      const parent = path.dirname(dir)
      if (parent === dir) break
      dir = parent
    }
  } catch {
    /* fail-open */
  }
  return []
}

/**
 * Build an idiom bag for LLM fix prompts.
 */
export function buildFixIdiomBag(opts: {
  code: string
  filePath?: string
  framework?: string
}): FixIdiomBag {
  const imports = collectFileImports(opts.code)
  const startDir = opts.filePath
    ? path.dirname(path.resolve(opts.filePath))
    : undefined
  const dependencies = collectNearestDependencies(startDir)
  return {
    imports,
    dependencies,
    framework: opts.framework,
  }
}

/**
 * Render a short prompt section (empty string if nothing useful).
 */
export function formatIdiomBagForPrompt(bag: FixIdiomBag): string {
  const parts: string[] = []
  if (bag.framework) {
    parts.push(`- Framework: ${bag.framework}`)
  }
  if (bag.imports.length) {
    parts.push(
      `- Existing imports/requires in this file: ${bag.imports.slice(0, 25).join(', ')}`
    )
  }
  if (bag.dependencies.length) {
    parts.push(
      `- Declared package.json dependencies (prefer these; do not invent new ones): ${bag.dependencies.slice(0, 40).join(', ')}`
    )
  }
  if (!parts.length) return ''
  return `## Repo idioms (prefer existing helpers/imports)
${parts.join('\n')}
- Prefer existing imports and helpers already in the file
- Do not add new dependencies unless they already appear in package.json
`
}
