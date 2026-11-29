/**
 * Public entry point for the JS/TS call-graph taint engine.
 *
 * Builds a real TypeScript program from an in-memory file map, summarizes
 * each function bottom-up, then reports findings where an untrusted source
 * reaches a sink across calls (or an intrinsic sink such as weak hashing).
 */
import { TaintAnalyzer } from '../core/taint-analyzer'
import { RuleEngine } from '../rule-engine'
import { DEFAULT_ANALYZER_CONFIG } from '../types'
import { buildCallGraph } from './call-graph-builder'
import { collectInterproceduralFindings } from './findings'
import { discoverFunctions } from './function-discovery'
import { buildInMemoryProgram } from './program-host'
import { computeAllSummaries } from './summary-builder'
import {
  DEFAULT_INTERPROCEDURAL_CONFIG,
  type InterproceduralConfig,
  type InterproceduralFinding,
} from './types'

export { collectInterproceduralFindings } from './findings'
export { DEFAULT_INTERPROCEDURAL_CONFIG } from './types'
export type {
  InterproceduralConfig,
  InterproceduralFinding,
  FunctionSummary,
  CallGraph,
} from './types'

export interface InterproceduralAnalysisResult {
  findings: InterproceduralFinding[]
  truncated: boolean
  truncationReasons: string[]
}

export interface AnalyzeInterproceduralOptions {
  language?: 'javascript' | 'typescript'
  config?: Partial<InterproceduralConfig>
  /**
   * Treat every function in the file map as an entry.
   * Project scans use this so a source in any file can reach a sink in another.
   * A single-file call keeps the default: only functions in `entryPath` are roots.
   */
  allFilesAreEntries?: boolean
}

function languageForEntry(
  entryPath: string,
  explicit?: 'javascript' | 'typescript'
): 'javascript' | 'typescript' {
  if (explicit) return explicit
  return /\.jsx?$/.test(entryPath) ? 'javascript' : 'typescript'
}

export function analyzeInterprocedural(
  fileMap: Map<string, string>,
  entryPath: string,
  options: AnalyzeInterproceduralOptions = {}
): InterproceduralAnalysisResult {
  const config: InterproceduralConfig = {
    ...DEFAULT_INTERPROCEDURAL_CONFIG,
    ...options.config,
  }
  if (!config.enabled || fileMap.size === 0) {
    return { findings: [], truncated: false, truncationReasons: [] }
  }

  const started = Date.now()
  const inMemory = buildInMemoryProgram(fileMap, config)
  const discovered = discoverFunctions(inMemory, config)
  const graph = buildCallGraph(
    inMemory,
    discovered.functions,
    config,
    options.allFilesAreEntries ? undefined : entryPath
  )
  const language = languageForEntry(entryPath, options.language)
  const summaries = computeAllSummaries(
    graph,
    new TaintAnalyzer(DEFAULT_ANALYZER_CONFIG),
    new RuleEngine(),
    language,
    config
  )

  const truncationReasons = [...discovered.reasons, ...graph.truncationReasons]
  let truncated = discovered.truncated || graph.truncated
  const elapsed = Date.now() - started
  // A non-positive budget is already spent. Findings from this pass are kept.
  if (config.timeBudgetMs <= 0 || elapsed > config.timeBudgetMs) {
    truncated = true
    truncationReasons.push('timeBudgetMs exceeded')
  }

  const findings = collectInterproceduralFindings(
    graph,
    summaries,
    new TaintAnalyzer(DEFAULT_ANALYZER_CONFIG),
    language
  )
  return { findings, truncated, truncationReasons }
}
