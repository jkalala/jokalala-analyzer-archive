/**
 * Inter-procedural (call-graph + function-summary) taint engine — core types.
 *
 * This is an additive JS/TS-only engine that complements (does not replace)
 * the existing regex/DataFlowGraph-based TaintAnalyzer + cross-file-module-graph
 * approach. See lib/services/static-analyzer/interprocedural/index.ts for the
 * public entry point.
 */
import type * as ts from 'typescript'

/** Stable id for a function across the whole fileMap: `${fileMapKey}#${name}@${startLine}`. */
export type FunctionId = string

export type FunctionKind =
  | 'function-declaration'
  | 'function-expression'
  | 'arrow-const'
  | 'method'
  | 'external-unknown'

export interface FunctionGraphNode {
  id: FunctionId
  filePath: string
  name: string
  kind: FunctionKind
  paramNames: string[]
  isAsync: boolean
  isExported: boolean
  sourceText: string
  startLine: number
  tsNode?: ts.Node
}

export interface CallGraphEdge {
  callerId: FunctionId
  calleeId: FunctionId
  callSiteLine: number
  callSiteFilePath: string
  argExpressions: string[]
  isMethodCallOnNamespaceImport?: boolean
}

export interface CallGraph {
  nodes: Map<FunctionId, FunctionGraphNode>
  edgesByCaller: Map<FunctionId, CallGraphEdge[]>
  edgesByCallee: Map<FunctionId, CallGraphEdge[]>
  entryFunctionIds: FunctionId[]
  truncated: boolean
  truncationReasons: string[]
}

/** One dangerous-sink hit found inside a function body, AST-anchored. */
export interface IntraFunctionSinkHit {
  cweId: string
  sinkType: string
  line: number
  column: number
  matchedCallText: string
  /** Parameter indices whose value provably reaches this call's dangerous argument. Empty for intrinsic sinks. */
  reachingParamIndices: number[]
  /** true when danger does not depend on any argument being tainted (e.g. algorithm choice) */
  intrinsic: boolean
  /** File that contains the sink call. Preserved when the hit is copied onto callers. */
  filePath?: string
  /** Populated as a hit propagates upward through callers; nearest caller first. */
  callChain?: Array<{ filePath: string; line: number }>
}

export interface FunctionSummary {
  id: FunctionId
  /** paramIndex -> true if that argument's taint can reach the return value */
  paramReachesReturn: boolean[]
  /** paramIndex -> sink hits reachable from that parameter (directly or via callees) */
  paramReachesSink: Map<number, IntraFunctionSinkHit[]>
  /** sinks that fire regardless of caller-supplied arguments (weak crypto, etc.) */
  intrinsicSinks: IntraFunctionSinkHit[]
  /** true if computed as part of an unresolved recursive cycle (conservatively widened) */
  approximate: boolean
}

export interface InterproceduralFinding {
  cweId: string
  sinkType: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  /** file containing the SINK (which may be several hops from the entry point) */
  filePath: string
  line: number
  column: number
  message: string
  callChain: Array<{ functionId: FunctionId; filePath: string; line: number }>
  confidence: number
  matchedCallText: string
}

export interface InterproceduralConfig {
  enabled: boolean
  maxFunctionsIndexed: number
  maxCallGraphEdges: number
  maxFilesInProgram: number
  maxFileSizeBytes: number
  maxTotalFileMapBytes: number
  maxCallGraphDepth: number
  sccMaxFixpointIterations: number
  maxParamsPerFunction: number
  maxArgsPerCallSite: number
  timeBudgetMs: number
}

export const DEFAULT_INTERPROCEDURAL_CONFIG: InterproceduralConfig = {
  enabled: true,
  maxFunctionsIndexed: 2000,
  maxCallGraphEdges: 8000,
  maxFilesInProgram: 300,
  maxFileSizeBytes: 300_000,
  maxTotalFileMapBytes: 20_000_000,
  maxCallGraphDepth: 30,
  sccMaxFixpointIterations: 5,
  maxParamsPerFunction: 20,
  maxArgsPerCallSite: 20,
  timeBudgetMs: 4000,
}

/** Intrinsic-danger CWEs checked against a function's own source text regardless of arguments. */
export const INTRINSIC_CWE_IDS = [
  'CWE-327',
  'CWE-916',
  'CWE-328',
  'CWE-338',
] as const
