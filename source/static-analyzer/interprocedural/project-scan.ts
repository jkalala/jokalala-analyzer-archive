/**
 * Project-scoped wrapper around analyzeInterprocedural.
 * One program for the JS/TS files already loaded by a project scan.
 */
import { analyzeInterprocedural } from './index'
import type { InterproceduralConfig, InterproceduralFinding } from './types'

const JS_TS_PATH = /\.(tsx|ts|mts|cts|jsx|js|mjs|cjs)$/i

export function collectJsTsFileMap(
  files: Array<{ path: string; content: string }>
): Map<string, string> {
  const fileMap = new Map<string, string>()
  for (const file of files) {
    if (!file.content || !JS_TS_PATH.test(file.path)) continue
    fileMap.set(file.path.replace(/\\/g, '/'), file.content)
  }
  return fileMap
}

function languageForMap(
  fileMap: Map<string, string>
): 'javascript' | 'typescript' {
  for (const filePath of fileMap.keys()) {
    if (/\.(tsx|ts|mts|cts)$/i.test(filePath)) return 'typescript'
  }
  return 'javascript'
}

export function runProjectInterprocedural(
  fileMap: Map<string, string>,
  config?: Partial<InterproceduralConfig>
): {
  findings: InterproceduralFinding[]
  truncated: boolean
  truncationReasons: string[]
} {
  if (fileMap.size === 0) {
    return { findings: [], truncated: false, truncationReasons: [] }
  }
  const entryPath = fileMap.keys().next().value as string
  return analyzeInterprocedural(fileMap, entryPath, {
    allFilesAreEntries: true,
    language: languageForMap(fileMap),
    ...(config ? { config } : {}),
  })
}

/** Diagnostic sits on the source hop so the route that accepted the data is the one flagged. */
export function reportedLocation(finding: InterproceduralFinding): {
  filePath: string
  line: number
  column: number
} {
  const source = finding.callChain[0]
  if (source?.filePath) {
    return {
      filePath: source.filePath.replace(/\\/g, '/'),
      line: source.line,
      column: finding.column,
    }
  }
  return {
    filePath: finding.filePath.replace(/\\/g, '/'),
    line: finding.line,
    column: finding.column,
  }
}

export function interproceduralDedupeKey(
  cweId: string,
  filePath: string,
  line: number
): string {
  return `${cweId}|${filePath.replace(/\\/g, '/')}|${line}`
}
