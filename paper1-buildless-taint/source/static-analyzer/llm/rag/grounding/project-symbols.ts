/**
 * Project symbols and real CVE neighbors that an LLM patch is allowed to copy.
 * Synthetic CVE ids are omitted. The edited file is omitted because the
 * original source is already in the prompt.
 */

import { isRealCveId } from './citation'
import { wrapUntrustedCode } from './prompt-isolation'
import {
  discoverImportNeighbors,
  normalizeRepoPath,
  type CorpusFile,
} from './taint-scope'

const SIGNATURE =
  /^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?(?:function|class|def|interface|type|enum|const|let|var|public|private|protected|func|fn)\b|^\s*(?:import|export|from|require)\b|^\s*@\w+|^\s*(?:module|package)\b/

export interface CveNeighborSource {
  id?: string
  description?: string
  vulnerableCode?: string
  fixedVersion?: string
}

function signatureChunk(path: string, content: string): string {
  const lines = content.split(/\r?\n/)
  const kept = lines.filter(line => SIGNATURE.test(line)).slice(0, 40)
  const body = (kept.length > 0 ? kept : lines.slice(0, 24))
    .join('\n')
    .trim()
    .slice(0, 2500)
  if (!body) return ''
  return `// ${normalizeRepoPath(path)}\n${body}`
}

/** Import neighbors reduced to the symbols a patch may reference. */
export function projectSymbolChunks(
  editedPath: string,
  editedSource: string,
  corpus: CorpusFile[]
): string[] {
  const edited = normalizeRepoPath(editedPath)
  const neighbors = discoverImportNeighbors(editedPath, editedSource, corpus)
  const files =
    neighbors.length > 0
      ? neighbors
      : corpus
          .filter(file => normalizeRepoPath(file.path) !== edited)
          .slice(0, 6)
          .map(file => ({ path: file.path, content: file.content }))
  const chunks: string[] = []
  for (const file of files) {
    const chunk = signatureChunk(file.path, file.content)
    if (chunk) chunks.push(chunk)
    if (chunks.length >= 6) break
  }
  return chunks
}

/** Real CVE vulnerable patterns. SYNTH-* neighbors are not diffs. */
export function cveNeighborContext(cves: CveNeighborSource[]): string[] {
  const diffs: string[] = []
  for (const cve of cves) {
    if (!cve.id || !isRealCveId(cve.id)) continue
    const code = (cve.vulnerableCode || '').trim()
    if (!code) continue
    const lines = [
      cve.id.toUpperCase(),
      (cve.description || '').trim(),
      cve.fixedVersion ? `fixedVersion: ${cve.fixedVersion}` : '',
      '--- vulnerable',
      code.slice(0, 1200),
    ].filter(Boolean)
    diffs.push(lines.join('\n'))
    if (diffs.length >= 3) break
  }
  return diffs
}

export function mergeNeighborDiffs(
  provided: string[] | undefined,
  retrieved: string[]
): string[] {
  const seen = new Set<string>()
  const merged: string[] = []
  for (const diff of [...(provided || []), ...retrieved]) {
    const text = diff.trim()
    if (!text || seen.has(text)) continue
    seen.add(text)
    merged.push(text)
  }
  return merged
}

export function formatGroundingSection(
  projectChunks: string[],
  cveNeighborDiffs: string[]
): string {
  const parts: string[] = []
  if (projectChunks.length > 0) {
    parts.push(
      '## Project symbols',
      ...projectChunks.map(chunk => wrapUntrustedCode(chunk))
    )
  }
  if (cveNeighborDiffs.length > 0) {
    parts.push(
      '## CVE neighbor diffs',
      ...cveNeighborDiffs.map(diff => wrapUntrustedCode(diff))
    )
  }
  return parts.join('\n')
}
