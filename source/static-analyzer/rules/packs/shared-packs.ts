/**
 * Thin re-export of shared rule-pack manifests (source of truth:
 * packages/analyzer-rule-packs/packs).
 *
 * Cloud Stage-1 continues to compile via load-rule-pack.ts (CWERule pipeline);
 * pack JSON is synchronized from the shared package.
 */

import fs from 'fs'
import path from 'path'
import type { RulePackManifest } from './types'

/**
 * Prefer explicit env (CLI analyzer-service sets these), then process.cwd().
 * Local service often starts with cwd=analyzer-service/, so packs would miss
 * without JOKALALA_REPO_ROOT.
 */
function resolveRepoRoot(): string {
  const fromEnv =
    process.env.JOKALALA_REPO_ROOT || process.env.JOKALALA_MONOREPO_ROOT || ''
  if (fromEnv && fs.existsSync(fromEnv)) {
    return path.resolve(fromEnv)
  }
  return process.cwd()
}

const REPO_ROOT = resolveRepoRoot()

const SHARED_PACKS_DIR = process.env.JOKALALA_PACKS_DIR
  ? path.resolve(process.env.JOKALALA_PACKS_DIR)
  : path.join(REPO_ROOT, 'packages/analyzer-rule-packs/packs')

const LEGACY_BUILTIN_DIR = path.join(
  REPO_ROOT,
  'lib/services/static-analyzer/rules/packs/builtin'
)

/** Prefer shared package packs; fall back to legacy builtin/ for deployments that only ship lib/. */
export function getSharedOrBuiltinPacksDir(): string {
  if (fs.existsSync(SHARED_PACKS_DIR)) {
    return SHARED_PACKS_DIR
  }
  return LEGACY_BUILTIN_DIR
}

export function listSharedPackVersions(): Array<{
  id: string
  version: string
  name: string
}> {
  const dir = getSharedOrBuiltinPacksDir()
  if (!fs.existsSync(dir)) return []
  const out: Array<{ id: string; version: string; name: string }> = []
  for (const file of fs.readdirSync(dir)) {
    if (!file.endsWith('.json')) continue
    try {
      const raw = JSON.parse(
        fs.readFileSync(path.join(dir, file), 'utf8')
      ) as RulePackManifest
      if (raw?.id && raw?.version) {
        out.push({ id: raw.id, version: raw.version, name: raw.name || raw.id })
      }
    } catch {
      /* skip invalid */
    }
  }
  return out
}

export { SHARED_PACKS_DIR, LEGACY_BUILTIN_DIR }
