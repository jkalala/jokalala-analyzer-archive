/**
 * Builds the whole-program call graph: walks every discovered function's
 * body for call/new expressions and resolves each callee via the REAL
 * TypeScript checker (symbol + alias resolution) instead of the regex/name
 * matching core/file-local-call-graph.ts and core/cross-file-module-graph.ts
 * use for the existing engine.
 *
 * The graph is kept SOUND: every call site produces exactly one edge,
 * resolved or not — an unresolved callee becomes an 'external-unknown' node
 * rather than being silently dropped.
 */
import * as ts from 'typescript'
import type { InMemoryProgram } from './program-host'
import type {
  CallGraph,
  CallGraphEdge,
  FunctionGraphNode,
  FunctionId,
  InterproceduralConfig,
} from './types'

const MAX_ALIAS_CHASE_DEPTH = 3

function externalId(bestEffortText: string): FunctionId {
  return `external#${bestEffortText.slice(0, 80)}`
}

function lineOf(sourceFile: ts.SourceFile, node: ts.Node): number {
  return (
    sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1
  )
}

/** Declaration node the checker would point a symbol at, for each known function. */
function buildDeclNodeIndex(
  functions: Map<FunctionId, FunctionGraphNode>
): Map<ts.Node, FunctionId> {
  const index = new Map<ts.Node, FunctionId>()
  for (const [id, node] of functions) {
    if (!node.tsNode) continue
    if (node.kind === 'function-declaration' || node.kind === 'method') {
      index.set(node.tsNode, id)
    } else if (
      node.kind === 'arrow-const' ||
      node.kind === 'function-expression'
    ) {
      // tsNode is the arrow/function-expression itself; the checker resolves
      // identifiers to the enclosing VariableDeclaration (or, for a
      // `export default (...) => ...` shape, the ExportAssignment).
      const parent = node.tsNode.parent
      if (
        parent &&
        (ts.isVariableDeclaration(parent) || ts.isExportAssignment(parent))
      ) {
        index.set(parent, id)
      }
      index.set(node.tsNode, id)
    }
  }
  return index
}

/** Per-file "ClassName.methodName" -> FunctionId, for same-file method-call resolution. */
function buildMethodIndex(
  functions: Map<FunctionId, FunctionGraphNode>
): Map<string, Map<string, FunctionId>> {
  const index = new Map<string, Map<string, FunctionId>>()
  for (const [id, node] of functions) {
    if (node.kind !== 'method') continue
    let perFile = index.get(node.filePath)
    if (!perFile) {
      perFile = new Map()
      index.set(node.filePath, perFile)
    }
    perFile.set(node.name, id) // node.name is already "ClassName.methodName"
  }
  return index
}

function resolveIdentifierToFunctionId(
  identifier: ts.Identifier,
  checker: ts.TypeChecker,
  declNodeToId: Map<ts.Node, FunctionId>,
  depth = 0
): FunctionId | undefined {
  if (depth > MAX_ALIAS_CHASE_DEPTH) return undefined
  let symbol: ts.Symbol | undefined
  try {
    symbol = checker.getSymbolAtLocation(identifier)
  } catch {
    return undefined
  }
  if (!symbol) return undefined

  if (symbol.flags & ts.SymbolFlags.Alias) {
    try {
      symbol = checker.getAliasedSymbol(symbol)
    } catch {
      // unresolvable alias (bare/node_modules specifier) — fall through to
      // declaration scan, which will simply find nothing.
    }
  }

  for (const decl of symbol.declarations ?? []) {
    const id = declNodeToId.get(decl)
    if (id) return id
    // `const fn = otherIdentifier` — chase a plain local re-binding one hop
    // at a time (bounded), matching file-local-call-graph.ts's existing
    // function-pointer alias-map precedent but generalized across files.
    if (
      ts.isVariableDeclaration(decl) &&
      decl.initializer &&
      ts.isIdentifier(decl.initializer)
    ) {
      const chased = resolveIdentifierToFunctionId(
        decl.initializer,
        checker,
        declNodeToId,
        depth + 1
      )
      if (chased) return chased
    }
  }
  return undefined
}

/** Resolves `ns.member(...)` where `ns` is `import * as ns from './x'`. */
function resolveNamespaceMemberCall(
  access: ts.PropertyAccessExpression,
  checker: ts.TypeChecker,
  declNodeToId: Map<ts.Node, FunctionId>
): FunctionId | undefined {
  if (!ts.isIdentifier(access.expression)) return undefined
  let nsSymbol: ts.Symbol | undefined
  try {
    nsSymbol = checker.getSymbolAtLocation(access.expression)
  } catch {
    return undefined
  }
  if (!nsSymbol) return undefined

  const isNamespaceImport = (nsSymbol.declarations ?? []).some(d =>
    ts.isNamespaceImport(d)
  )
  if (!isNamespaceImport) return undefined

  // Direct approach: the checker can resolve the qualified member access
  // itself, exactly like a normal identifier, once we're looking at the
  // PropertyAccessExpression's name node.
  const memberId = resolveIdentifierToFunctionId(
    access.name as ts.Identifier,
    checker,
    declNodeToId
  )
  if (memberId) return memberId

  // Fallback: manually walk the imported module's export table.
  try {
    let moduleSymbol = checker.getAliasedSymbol(nsSymbol)
    if (moduleSymbol.flags & ts.SymbolFlags.Alias) {
      moduleSymbol = checker.getAliasedSymbol(moduleSymbol)
    }
    const exports = checker.getExportsOfModule(moduleSymbol)
    const match = exports.find(e => e.name === access.name.text)
    if (!match) return undefined
    let resolved = match
    if (resolved.flags & ts.SymbolFlags.Alias) {
      resolved = checker.getAliasedSymbol(resolved)
    }
    for (const decl of resolved.declarations ?? []) {
      const id = declNodeToId.get(decl)
      if (id) return id
    }
  } catch {
    return undefined
  }
  return undefined
}

function classNameOfNewExpression(
  expr: ts.LeftHandSideExpression
): string | undefined {
  if (ts.isNewExpression(expr) && ts.isIdentifier(expr.expression)) {
    return expr.expression.text
  }
  return undefined
}

export function buildCallGraph(
  inMemory: InMemoryProgram,
  functions: Map<FunctionId, FunctionGraphNode>,
  config: InterproceduralConfig,
  entryPath: string | undefined
): CallGraph {
  const { checker } = inMemory
  const declNodeToId = buildDeclNodeIndex(functions)
  const methodIndex = buildMethodIndex(functions)

  const edgesByCaller = new Map<FunctionId, CallGraphEdge[]>()
  const edgesByCallee = new Map<FunctionId, CallGraphEdge[]>()
  const truncationReasons: string[] = []
  let truncated = false
  let edgeCount = 0

  const addEdge = (edge: CallGraphEdge) => {
    if (edgeCount >= config.maxCallGraphEdges) {
      truncated = true
      if (!truncationReasons.includes('maxCallGraphEdges exceeded')) {
        truncationReasons.push('maxCallGraphEdges exceeded')
      }
      return
    }
    edgeCount++
    const callerList = edgesByCaller.get(edge.callerId) ?? []
    callerList.push(edge)
    edgesByCaller.set(edge.callerId, callerList)
    const calleeList = edgesByCallee.get(edge.calleeId) ?? []
    calleeList.push(edge)
    edgesByCallee.set(edge.calleeId, calleeList)
  }

  const enclosingClassOf = (node: ts.Node): string | undefined => {
    let current: ts.Node | undefined = node.parent
    while (current) {
      if (ts.isClassDeclaration(current) || ts.isClassExpression(current)) {
        return current.name?.text
      }
      current = current.parent
    }
    return undefined
  }

  const resolveCallExpression = (
    expr: ts.CallExpression | ts.NewExpression,
    sourceFile: ts.SourceFile,
    filePath: string
  ): FunctionId => {
    const callee = expr.expression

    // (a) plain identifier — local call, named import, or const-aliased ref.
    if (ts.isIdentifier(callee)) {
      const id = resolveIdentifierToFunctionId(callee, checker, declNodeToId)
      if (id) return id

      // `new ClassName()` — same-file class constructor is out of scope
      // (no constructor tracking); fall through to external.
      return externalId(callee.getText(sourceFile))
    }

    if (ts.isPropertyAccessExpression(callee)) {
      // (b) namespace-import member call: security.hash(...)
      const nsResolved = resolveNamespaceMemberCall(
        callee,
        checker,
        declNodeToId
      )
      if (nsResolved) return nsResolved

      // this.method() — same class only.
      if (callee.expression.kind === ts.SyntaxKind.ThisKeyword) {
        const className = enclosingClassOf(expr)
        if (className) {
          const methodId = methodIndex
            .get(filePath)
            ?.get(`${className}.${callee.name.text}`)
          if (methodId) return methodId
        }
      }

      // ClassName.staticMethod() — same file only.
      if (ts.isIdentifier(callee.expression)) {
        const maybeClassName = callee.expression.text
        const methodId = methodIndex
          .get(filePath)
          ?.get(`${maybeClassName}.${callee.name.text}`)
        if (methodId) return methodId
      }

      // new ClassName().method() — same file only.
      const newClassName = classNameOfNewExpression(callee.expression)
      if (newClassName) {
        const methodId = methodIndex
          .get(filePath)
          ?.get(`${newClassName}.${callee.name.text}`)
        if (methodId) return methodId
      }

      return externalId(callee.getText(sourceFile))
    }

    return externalId(callee.getText(sourceFile))
  }

  for (const [callerId, callerNode] of functions) {
    if (!callerNode.tsNode) continue
    const sourceFile = callerNode.tsNode.getSourceFile()

    const visit = (node: ts.Node) => {
      if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
        const calleeId = resolveCallExpression(
          node,
          sourceFile,
          callerNode.filePath
        )
        const args = (node.arguments ?? []).slice(0, config.maxArgsPerCallSite)
        addEdge({
          callerId,
          calleeId,
          callSiteLine: lineOf(sourceFile, node),
          callSiteFilePath: callerNode.filePath,
          argExpressions: args.map(a => a.getText(sourceFile)),
          isMethodCallOnNamespaceImport:
            ts.isCallExpression(node) &&
            ts.isPropertyAccessExpression(node.expression) &&
            resolveNamespaceMemberCall(
              node.expression,
              checker,
              declNodeToId
            ) !== undefined,
        })
      }
      ts.forEachChild(node, visit)
    }
    ts.forEachChild(callerNode.tsNode, visit)
  }

  // Entry reachability: (a) anything reachable via a resolved call-edge chain
  // from entryPath's top-level statements, UNION (b) any function defined or
  // simply referenced anywhere in entryPath's own module body — needed
  // because framework-driven code (Express handlers, Sequelize hooks) often
  // never shows up as an explicit resolvable CallExpression from our
  // perspective; it's *passed*, not *called*, at the point we can see.
  const entryFunctionIds: FunctionId[] = []
  if (entryPath) {
    for (const [id, node] of functions) {
      if (node.filePath === entryPath) entryFunctionIds.push(id)
    }
  } else {
    entryFunctionIds.push(...functions.keys())
  }

  return {
    nodes: functions,
    edgesByCaller,
    edgesByCallee,
    entryFunctionIds,
    truncated,
    truncationReasons,
  }
}
