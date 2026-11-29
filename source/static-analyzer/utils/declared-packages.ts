/**
 * Resolve dependency names from the nearest package.json (no IDE deps).
 * Used by cloud / CLI local analyzer for AI hallucinated-import checks.
 */

import fs from 'fs'
import path from 'path'

const cache = new Map<string, { names: string[]; mtimeMs: number }>()

/** Strip Windows extended-length / UNC prefixes so fs walks work. */
export function normalizeFsPath(filePath: string): string {
  if (!filePath) return filePath
  let p = filePath
  if (p.startsWith('\\\\?\\UNC\\')) {
    p = '\\\\' + p.slice('\\\\?\\UNC\\'.length)
  } else if (p.startsWith('\\\\?\\')) {
    p = p.slice(4)
  } else if (p.startsWith('//?/')) {
    p = p.slice(4)
  }
  return path.resolve(p)
}

function readPackageNames(pkgPath: string): string[] {
  try {
    const raw = fs.readFileSync(pkgPath, 'utf8')
    const json = JSON.parse(raw) as {
      dependencies?: Record<string, string>
      devDependencies?: Record<string, string>
      optionalDependencies?: Record<string, string>
      peerDependencies?: Record<string, string>
    }
    return [
      ...Object.keys(json.dependencies || {}),
      ...Object.keys(json.devDependencies || {}),
      ...Object.keys(json.optionalDependencies || {}),
      ...Object.keys(json.peerDependencies || {}),
    ]
  } catch {
    return []
  }
}

function findPackageJson(startDir: string): string | undefined {
  let dir = normalizeFsPath(startDir)
  for (let i = 0; i < 16; i++) {
    const candidate = path.join(dir, 'package.json')
    if (fs.existsSync(candidate)) return candidate
    const parent = path.dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  return undefined
}

/**
 * Declared package names near a file path (walks up for package.json).
 * Empty array when none found (skips hallucinated-import checks).
 */
export function getDeclaredPackageNamesForPath(filePath: string): string[] {
  if (!filePath) return []
  const normalized = normalizeFsPath(filePath)
  const startDir = path.dirname(normalized)
  const pkgPath = findPackageJson(startDir)
  if (!pkgPath) {
    const repoRoot = process.env.JOKALALA_REPO_ROOT
    if (repoRoot) {
      const rootPkg = findPackageJson(repoRoot)
      if (rootPkg) {
        return getCachedNames(rootPkg)
      }
    }
    return []
  }
  return getCachedNames(pkgPath)
}

function getCachedNames(pkgPath: string): string[] {
  try {
    const st = fs.statSync(pkgPath)
    const hit = cache.get(pkgPath)
    if (hit && hit.mtimeMs === st.mtimeMs) return hit.names
    const names = readPackageNames(pkgPath)
    cache.set(pkgPath, { names, mtimeMs: st.mtimeMs })
    return names
  } catch {
    return []
  }
}
