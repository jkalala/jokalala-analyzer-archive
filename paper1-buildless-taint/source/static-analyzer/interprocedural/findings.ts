/**
 * Turns function summaries plus real taint sources into findings.
 *
 * Summaries only say "parameter i can reach a sink". This module is what
 * connects an actual untrusted source (req.body, request params, and the
 * rest of TaintAnalyzer's catalog) to those summaries, and reports intrinsic
 * sinks (weak crypto and similar) that do not need a tainted argument.
 */
import * as ts from 'typescript'
import type { TaintAnalyzer } from '../core/taint-analyzer'
import { cweIdForSinkType } from './sink-source-catalog'
import { namesReachableFrom } from './summary-builder'
import type {
  CallGraph,
  FunctionGraphNode,
  FunctionId,
  FunctionSummary,
  InterproceduralFinding,
  IntraFunctionSinkHit,
} from './types'

const IDENTIFIER_RE = /^[A-Za-z_$][\w$]*$/

function severityFor(
  cweId: string,
  sinkType: string
): InterproceduralFinding['severity'] {
  if (
    /89|78|94|502|918|611/.test(cweId) ||
    /sql|command|code_injection|deserialization|ssrf|xxe/.test(sinkType)
  ) {
    return 'critical'
  }
  if (
    /79|22|327|328|90|943|601|916|338/.test(cweId) ||
    /xss|path|crypto/.test(sinkType)
  ) {
    return 'high'
  }
  return 'medium'
}

function offsetWithinSlice(
  sliceText: string,
  line: number,
  column: number
): number {
  const lines = sliceText.split('\n')
  let offset = 0
  for (let i = 0; i < line - 1 && i < lines.length; i++) {
    offset += lines[i].length + 1
  }
  return offset + (column - 1)
}

function findEnclosingCall(
  root: ts.Node,
  absoluteOffset: number
): ts.CallExpression | ts.NewExpression | undefined {
  const visit = (node: ts.Node): ts.Node | undefined => {
    if (absoluteOffset < node.getStart() || absoluteOffset >= node.getEnd())
      return undefined
    let found: ts.Node = node
    ts.forEachChild(node, child => {
      const deeper = visit(child)
      if (deeper) found = deeper
    })
    return found
  }
  let node = visit(root)
  while (node) {
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) return node
    if (node === root) break
    node = node.parent
  }
  return undefined
}

function pushFinding(
  findings: InterproceduralFinding[],
  seen: Set<string>,
  finding: InterproceduralFinding
): void {
  const key = `${finding.cweId}|${finding.filePath}|${finding.line}|${finding.matchedCallText}`
  if (seen.has(key)) return
  seen.add(key)
  findings.push(finding)
}

function findingFromHit(
  hit: IntraFunctionSinkHit,
  fallbackFile: string,
  callChain: InterproceduralFinding['callChain'],
  confidence: number,
  message: string
): InterproceduralFinding {
  return {
    cweId: hit.cweId,
    sinkType: hit.sinkType,
    severity: severityFor(hit.cweId, hit.sinkType),
    filePath: hit.filePath || fallbackFile,
    line: hit.line,
    column: hit.column,
    message,
    callChain,
    confidence,
    matchedCallText: hit.matchedCallText,
  }
}

function hopChain(
  hit: IntraFunctionSinkHit
): InterproceduralFinding['callChain'] {
  return (hit.callChain ?? []).map(hop => ({
    functionId: `${hop.filePath}@${hop.line}`,
    filePath: hop.filePath,
    line: hop.line,
  }))
}

/**
 * Sources are scanned on entry functions (or every function when the graph
 * has no entry list). Intrinsic sinks are reported once, at the function
 * that contains them, even when no caller passes tainted data.
 */
export function collectInterproceduralFindings(
  graph: CallGraph,
  summaries: Map<FunctionId, FunctionSummary>,
  taintAnalyzer: TaintAnalyzer,
  language: 'javascript' | 'typescript'
): InterproceduralFinding[] {
  const findings: InterproceduralFinding[] = []
  const seen = new Set<string>()

  for (const [id, node] of graph.nodes) {
    const summary = summaries.get(id)
    if (!summary) continue
    for (const hit of summary.intrinsicSinks) {
      if (hit.callChain?.length) continue
      pushFinding(
        findings,
        seen,
        findingFromHit(
          hit,
          node.filePath,
          [{ functionId: id, filePath: node.filePath, line: hit.line }],
          summary.approximate ? 0.55 : 0.75,
          `${hit.cweId} in ${node.name} does not depend on a caller argument`
        )
      )
    }
  }

  const roots = graph.entryFunctionIds.length
    ? graph.entryFunctionIds
    : [...graph.nodes.keys()]

  for (const rootId of roots) {
    const node = graph.nodes.get(rootId)
    const summary = summaries.get(rootId)
    if (!node?.tsNode || !summary) continue

    const sources = taintAnalyzer.identifySources(node.sourceText, language)
    for (const source of sources) {
      if (!source.variable || !IDENTIFIER_RE.test(source.variable)) continue
      const reachable = namesReachableFrom(node.tsNode, source.variable)
      const sourceLine = node.startLine + source.location.line - 1
      const confidence = summary.approximate ? 0.5 : 0.8
      const origin = {
        functionId: rootId,
        filePath: node.filePath,
        line: sourceLine,
      }

      reportSameFunctionSinks(
        node,
        taintAnalyzer,
        language,
        reachable,
        origin,
        confidence,
        source.variable,
        findings,
        seen
      )
      reportCalleeSinks(
        graph,
        summaries,
        rootId,
        reachable,
        origin,
        confidence,
        source.variable,
        findings,
        seen
      )
    }
  }

  return findings
}

function reportSameFunctionSinks(
  node: FunctionGraphNode,
  taintAnalyzer: TaintAnalyzer,
  language: 'javascript' | 'typescript',
  reachable: Set<string>,
  origin: InterproceduralFinding['callChain'][number],
  confidence: number,
  sourceName: string,
  findings: InterproceduralFinding[],
  seen: Set<string>
): void {
  if (!node.tsNode) return
  const sinks = taintAnalyzer.identifySinks(node.sourceText, language)
  const sourceFile = node.tsNode.getSourceFile()
  for (const sink of sinks) {
    const absoluteOffset =
      node.tsNode.getStart(sourceFile) +
      offsetWithinSlice(
        node.sourceText,
        sink.location.line,
        sink.location.column
      )
    const callExpr = findEnclosingCall(node.tsNode, absoluteOffset)
    if (
      !callExpr?.arguments?.some(
        arg => ts.isIdentifier(arg) && reachable.has(arg.text)
      )
    ) {
      continue
    }
    const line = node.startLine + sink.location.line - 1
    pushFinding(findings, seen, {
      cweId: cweIdForSinkType(sink.type),
      sinkType: sink.type,
      severity: sink.dangerLevel,
      filePath: node.filePath,
      line,
      column: sink.location.column,
      message: `Untrusted ${sourceName} reaches ${sink.type} in ${node.name}`,
      callChain: [
        origin,
        { functionId: node.id, filePath: node.filePath, line },
      ],
      confidence,
      matchedCallText: sink.function,
    })
  }
}

function reportCalleeSinks(
  graph: CallGraph,
  summaries: Map<FunctionId, FunctionSummary>,
  rootId: FunctionId,
  reachable: Set<string>,
  origin: InterproceduralFinding['callChain'][number],
  confidence: number,
  sourceName: string,
  findings: InterproceduralFinding[],
  seen: Set<string>
): void {
  for (const edge of graph.edgesByCaller.get(rootId) ?? []) {
    const calleeSummary = summaries.get(edge.calleeId)
    const callee = graph.nodes.get(edge.calleeId)
    if (!calleeSummary || !callee) continue
    edge.argExpressions.forEach((argText, index) => {
      if (!IDENTIFIER_RE.test(argText) || !reachable.has(argText)) return
      for (const hit of calleeSummary.paramReachesSink.get(index) ?? []) {
        pushFinding(
          findings,
          seen,
          findingFromHit(
            hit,
            callee.filePath,
            [
              origin,
              {
                functionId: edge.calleeId,
                filePath: edge.callSiteFilePath,
                line: edge.callSiteLine,
              },
              ...hopChain(hit),
            ],
            confidence,
            `Untrusted ${sourceName} reaches ${hit.sinkType} (${hit.cweId}) through ${callee.name}`
          )
        )
      }
    })
  }
}
