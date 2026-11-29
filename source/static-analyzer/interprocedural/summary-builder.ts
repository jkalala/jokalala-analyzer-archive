/**
 * Per-function taint summaries, computed bottom-up over the call graph's
 * SCCs (see scc.ts) so every callee's summary is already known when its
 * callers are processed (cyclic SCCs use a bounded fixpoint instead).
 *
 * Reuses the EXISTING sink/source catalogs (TaintAnalyzer.identifySinks,
 * RuleEngine CWE patterns via sink-source-catalog.ts) rather than inventing
 * a new taxonomy — this module only anchors those existing regex hits to
 * real AST call sites and composes them across the call graph.
 *
 * Same-function "does paramX reach this expression" reachability is done
 * with a small, self-contained AST reachability helper below rather than by
 * routing through DataFlowAnalyzer's text-reparse pipeline — DataFlowAnalyzer
 * has no public "isReachable(from, to)" query, and its `fn.return`/`fn.param`
 * synthetic-node naming convention is an internal implementation detail of
 * the existing (different) engine; a small dedicated helper is simpler and
 * more robust than depending on that convention for an isolated function
 * source-text slice. `TaintAnalyzer.identifySinks`/`RuleEngine` patterns —
 * the actual source/sink TAXONOMY this engine must not duplicate — are
 * still fully reused, see below.
 */
import * as ts from 'typescript'
import type { TaintAnalyzer } from '../core/taint-analyzer'
import type { RuleEngine } from '../rule-engine'
import { computeSCCs } from './scc'
import {
  collectIntrinsicPatterns,
  cweIdForSinkType,
} from './sink-source-catalog'
import type {
  CallGraph,
  FunctionGraphNode,
  FunctionId,
  FunctionSummary,
  InterproceduralConfig,
  IntraFunctionSinkHit,
} from './types'

const MAX_SINK_HITS_PER_FUNCTION = 20
const IDENTIFIER_RE = /^[A-Za-z_$][\w$]*$/

function emptySummary(id: FunctionId, paramCount: number): FunctionSummary {
  return {
    id,
    paramReachesReturn: new Array(paramCount).fill(false),
    paramReachesSink: new Map(),
    intrinsicSinks: [],
    approximate: false,
  }
}

function offsetWithinSlice(
  sliceText: string,
  line: number,
  column: number
): number {
  const lines = sliceText.split('\n')
  let offset = 0
  for (let i = 0; i < line - 1 && i < lines.length; i++) {
    offset += lines[i].length + 1 // +1 for the newline
  }
  return offset + (column - 1)
}

function findNodeAtOffset(
  root: ts.Node,
  absoluteOffset: number
): ts.Node | undefined {
  if (absoluteOffset < root.getStart() || absoluteOffset >= root.getEnd())
    return undefined
  let found: ts.Node = root
  const visit = (node: ts.Node) => {
    if (node.getStart() <= absoluteOffset && absoluteOffset < node.getEnd()) {
      found = node
      ts.forEachChild(node, visit)
    }
  }
  visit(root)
  return found
}

function findEnclosingCallLikeExpression(
  root: ts.Node,
  absoluteOffset: number
): ts.CallExpression | ts.NewExpression | undefined {
  let node = findNodeAtOffset(root, absoluteOffset)
  while (node) {
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) return node
    if (node === root) break
    node = node.parent
  }
  return undefined
}

function expressionReferencesAny(expr: ts.Node, names: Set<string>): boolean {
  let found = false
  const visit = (node: ts.Node) => {
    if (found) return
    if (ts.isIdentifier(node) && names.has(node.text)) {
      found = true
      return
    }
    ts.forEachChild(node, visit)
  }
  visit(expr)
  return found
}

/**
 * Simple, bounded, single-function-scope "which local names does taint from
 * `seed` reach" propagation: const/let/var declarations and plain `x = expr`
 * assignments whose RHS references an already-tainted name add their LHS
 * name to the reachable set, iterated to a fixpoint (capped) within this one
 * function body. Intentionally not a general dataflow engine — see module
 * doc comment.
 */
export function namesReachableFrom(fnNode: ts.Node, seed: string): Set<string> {
  return computeLocalReachableNames(fnNode, seed)
}

function computeLocalReachableNames(
  fnNode: ts.Node,
  seed: string
): Set<string> {
  const reachable = new Set<string>([seed])
  let changed = true
  let iterations = 0
  while (changed && iterations < 10) {
    changed = false
    iterations++
    const visit = (node: ts.Node) => {
      if (
        ts.isVariableDeclaration(node) &&
        node.initializer &&
        ts.isIdentifier(node.name)
      ) {
        if (
          !reachable.has(node.name.text) &&
          expressionReferencesAny(node.initializer, reachable)
        ) {
          reachable.add(node.name.text)
          changed = true
        }
      } else if (
        ts.isBinaryExpression(node) &&
        node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        ts.isIdentifier(node.left)
      ) {
        if (
          !reachable.has(node.left.text) &&
          expressionReferencesAny(node.right, reachable)
        ) {
          reachable.add(node.left.text)
          changed = true
        }
      }
      ts.forEachChild(node, visit)
    }
    visit(fnNode)
  }
  return reachable
}

/** Every `return <expr>` (block body) or the concise-body expression (arrow). */
function collectReturnExpressions(
  fnNode: ts.Node
): Array<{ expr: ts.Node; line: number }> {
  const sourceFile = fnNode.getSourceFile()
  const out: Array<{ expr: ts.Node; line: number }> = []

  if (
    (ts.isArrowFunction(fnNode) || ts.isFunctionExpression(fnNode)) &&
    fnNode.body &&
    !ts.isBlock(fnNode.body)
  ) {
    out.push({
      expr: fnNode.body,
      line:
        sourceFile.getLineAndCharacterOfPosition(
          fnNode.body.getStart(sourceFile)
        ).line + 1,
    })
  }

  const visit = (node: ts.Node) => {
    if (ts.isReturnStatement(node) && node.expression) {
      out.push({
        expr: node.expression,
        line:
          sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile))
            .line + 1,
      })
    }
    // Don't descend into nested function bodies — their own returns belong
    // to that nested function's own summary, not this one.
    if (node !== fnNode && ts.isFunctionLike(node)) return
    ts.forEachChild(node, visit)
  }
  ts.forEachChild(fnNode, visit)
  return out
}

function computeSingleFunctionSummary(
  node: FunctionGraphNode,
  graph: CallGraph,
  summaries: Map<FunctionId, FunctionSummary>,
  taintAnalyzer: TaintAnalyzer,
  intrinsicPatterns: ReturnType<typeof collectIntrinsicPatterns>,
  language: 'javascript' | 'typescript'
): FunctionSummary {
  const summary = emptySummary(node.id, node.paramNames.length)
  if (!node.tsNode) return summary

  // 1. Intrinsic sinks — danger independent of arguments.
  for (const { cweId, pattern } of intrinsicPatterns) {
    if (summary.intrinsicSinks.length >= MAX_SINK_HITS_PER_FUNCTION) break
    const flags = pattern.flags.includes('g')
      ? pattern.flags
      : pattern.flags + 'g'
    const globalPattern = new RegExp(pattern.source, flags)
    let m: RegExpExecArray | null
    while ((m = globalPattern.exec(node.sourceText)) !== null) {
      const before = node.sourceText.slice(0, m.index)
      const line = node.startLine + before.split('\n').length - 1
      summary.intrinsicSinks.push({
        cweId,
        sinkType: 'weak_crypto',
        line,
        column: m.index + 1,
        matchedCallText: m[0],
        reachingParamIndices: [],
        intrinsic: true,
        filePath: node.filePath,
      })
      if (m[0].length === 0) globalPattern.lastIndex++
      if (summary.intrinsicSinks.length >= MAX_SINK_HITS_PER_FUNCTION) break
    }
  }

  const paramReachableSets = node.paramNames.map(p =>
    computeLocalReachableNames(node.tsNode!, p)
  )

  // 2. Direct sinks inside this function's own body.
  const sinks = taintAnalyzer
    .identifySinks(node.sourceText, language)
    .slice(0, MAX_SINK_HITS_PER_FUNCTION)
  for (const sink of sinks) {
    const absoluteOffset =
      node.tsNode.getStart(node.tsNode.getSourceFile()) +
      offsetWithinSlice(
        node.sourceText,
        sink.location.line,
        sink.location.column
      )
    const callExpr = findEnclosingCallLikeExpression(
      node.tsNode,
      absoluteOffset
    )
    const cweId = cweIdForSinkType(sink.type)
    const reachingParamIndices: number[] = []

    if (callExpr) {
      callExpr.arguments.forEach(arg => {
        if (!ts.isIdentifier(arg)) return
        paramReachableSets.forEach((reachable, i) => {
          if (reachable.has(arg.text) && !reachingParamIndices.includes(i)) {
            reachingParamIndices.push(i)
          }
        })
      })
    }

    const hit: IntraFunctionSinkHit = {
      cweId,
      sinkType: sink.type,
      line: node.startLine + sink.location.line - 1,
      column: sink.location.column,
      matchedCallText: sink.function,
      reachingParamIndices,
      intrinsic: false,
      filePath: node.filePath,
    }

    if (reachingParamIndices.length === 0) {
      // Still recorded via intrinsicSinks-style bucket? No — per design this
      // is a param-independent direct sink with no param attribution; store
      // it under a synthetic index -1 bucket so propagation can still see it
      // fired in this function without falsely tying it to param 0.
      const bucket = summary.paramReachesSink.get(-1) ?? []
      bucket.push(hit)
      summary.paramReachesSink.set(-1, bucket)
    } else {
      for (const i of reachingParamIndices) {
        const bucket = summary.paramReachesSink.get(i) ?? []
        bucket.push(hit)
        summary.paramReachesSink.set(i, bucket)
      }
    }
  }

  // 3 & 4. Merge in resolved callees' summaries (sinks reachable through a
  // callee, and intrinsic sinks propagating transitively through any depth).
  const outgoing = graph.edgesByCaller.get(node.id) ?? []
  for (const edge of outgoing) {
    const calleeSummary = summaries.get(edge.calleeId)
    if (!calleeSummary) continue

    const hop = { filePath: edge.callSiteFilePath, line: edge.callSiteLine }

    // Intrinsic sinks: fire unconditionally regardless of which argument fed what.
    for (const hit of calleeSummary.intrinsicSinks) {
      summary.intrinsicSinks.push({
        ...hit,
        callChain: [hop, ...(hit.callChain ?? [])],
      })
    }

    // Sinks reachable through a specific callee parameter.
    for (const [calleeParamIndex, hits] of calleeSummary.paramReachesSink) {
      const argText = edge.argExpressions[calleeParamIndex]
      if (calleeParamIndex >= 0 && argText && IDENTIFIER_RE.test(argText)) {
        paramReachableSets.forEach((reachable, i) => {
          if (!reachable.has(argText)) return
          const bucket = summary.paramReachesSink.get(i) ?? []
          for (const hit of hits) {
            bucket.push({ ...hit, callChain: [hop, ...(hit.callChain ?? [])] })
          }
          summary.paramReachesSink.set(i, bucket)
        })
      }
    }
  }

  // 5. paramReachesReturn: direct reference, or pass-through composition via
  // a resolved callee's own paramReachesReturn.
  const returns = collectReturnExpressions(node.tsNode)
  node.paramNames.forEach((_paramName, i) => {
    const reachable = paramReachableSets[i]
    const directlyReturned = returns.some(r =>
      expressionReferencesAny(r.expr, reachable)
    )
    if (directlyReturned) {
      summary.paramReachesReturn[i] = true
      return
    }
    // Pass-through: `return callee(x)` where callee's own paramReachesReturn[j]
    // is true for the argument fed by this function's param i. Matched by
    // call-site line (single-call-per-line is the common/tested shape; see
    // module doc comment on scope).
    for (const r of returns) {
      const returnLine = r.line
      const candidateEdges = outgoing.filter(e => e.callSiteLine === returnLine)
      for (const edge of candidateEdges) {
        const calleeSummary = summaries.get(edge.calleeId)
        if (!calleeSummary) continue
        edge.argExpressions.forEach((argText, j) => {
          if (
            calleeSummary.paramReachesReturn[j] &&
            IDENTIFIER_RE.test(argText) &&
            reachable.has(argText)
          ) {
            summary.paramReachesReturn[i] = true
          }
        })
      }
    }
  })

  return summary
}

function hasSelfLoop(graph: CallGraph, id: FunctionId): boolean {
  return (graph.edgesByCaller.get(id) ?? []).some(e => e.calleeId === id)
}

function summarySnapshot(s: FunctionSummary): string {
  return JSON.stringify({
    ret: s.paramReachesReturn,
    sink: Array.from(s.paramReachesSink.entries())
      .sort((a, b) => a[0] - b[0])
      .map(([i, hits]) => [i, hits.length]),
    intrinsic: s.intrinsicSinks.length,
  })
}

export function computeAllSummaries(
  graph: CallGraph,
  taintAnalyzer: TaintAnalyzer,
  ruleEngine: RuleEngine,
  language: 'javascript' | 'typescript',
  config: InterproceduralConfig
): Map<FunctionId, FunctionSummary> {
  const sccs = computeSCCs(graph)
  const summaries = new Map<FunctionId, FunctionSummary>()
  const intrinsicPatterns = collectIntrinsicPatterns(ruleEngine)

  for (const scc of sccs) {
    const realNodes = scc
      .map(id => graph.nodes.get(id))
      .filter((n): n is FunctionGraphNode => !!n)
    if (realNodes.length === 0) continue // pure external-unknown component, no summary needed

    const cyclic = realNodes.length > 1 || hasSelfLoop(graph, realNodes[0].id)

    if (!cyclic) {
      const node = realNodes[0]
      summaries.set(
        node.id,
        computeSingleFunctionSummary(
          node,
          graph,
          summaries,
          taintAnalyzer,
          intrinsicPatterns,
          language
        )
      )
      continue
    }

    for (const node of realNodes) {
      summaries.set(node.id, emptySummary(node.id, node.paramNames.length))
    }

    let converged = false
    for (let iter = 0; iter < config.sccMaxFixpointIterations; iter++) {
      let changed = false
      for (const node of realNodes) {
        const prevSnapshot = summarySnapshot(summaries.get(node.id)!)
        const next = computeSingleFunctionSummary(
          node,
          graph,
          summaries,
          taintAnalyzer,
          intrinsicPatterns,
          language
        )
        summaries.set(node.id, next)
        if (summarySnapshot(next) !== prevSnapshot) changed = true
      }
      if (!changed) {
        converged = true
        break
      }
    }
    if (!converged) {
      for (const node of realNodes) {
        summaries.get(node.id)!.approximate = true
      }
    }
  }

  return summaries
}
