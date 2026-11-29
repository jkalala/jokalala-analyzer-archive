/**
 * Data Flow Analyzer - Tracks data flow through code
 *
 * Builds data flow graphs to track how data moves through variables,
 * assignments, function calls, and operations.
 */

import { IDataFlowAnalyzer } from '../interfaces'
import {
  ASTNode,
  CodeLocation,
  DataFlowGraph,
  DataFlowNode,
  SanitizerInfo,
  TaintFlow,
  TaintSink,
  TaintSource,
} from '../types'
import { ASTAnalyzer, ParseError } from './ast-analyzer'
import {
  resolveImportedFunctions,
  expandNestedImportedFunctions,
  type CrossFileContext,
} from './cross-file-module-graph'
import {
  buildFunctionAliasMap,
  collectConstantFalseDeadLines,
  collectLocalCallSites,
  collectLocalFunctions,
  extractMapReceiver,
  extractReturnedVariables,
  extractThenResolveArg,
  higherOrderCallbackKind,
  passThroughParamName,
  resolveLocalCallee,
  type LocalFunctionDef,
} from './file-local-call-graph'

/**
 * Receiver-qualified property key. `a.safe` and `b.safe` stay distinct.
 * `this.prop` keeps the `this` receiver. Bracket form `obj['prop']` uses the
 * same `receiver.prop` spelling as dotted form.
 */
function qualifiedPropertyKey(raw: string): string | undefined {
  const text = raw.trim()
  const dotted = text.match(/^(this|[A-Za-z_$][\w$]*)(?:\.[A-Za-z_$][\w$]*)+$/)
  if (dotted && dotted[0] === text) return text
  const bracket = text.match(
    /^(this|[A-Za-z_$][\w$]*)\[\s*['"]([A-Za-z_$][\w$]*)['"]\s*\]$/
  )
  if (bracket) return `${bracket[1]}.${bracket[2]}`
  const prop = text.match(/\.([A-Za-z_$][\w$]*)$/)
  return prop?.[1] || undefined
}

/** A graph produced because parsing failed, not because the file had no flow.
 * A language with no grammar parser is not coverage loss: YAML, JSON, and
 * extensionless policy files are not taint targets. */
export function parseFailureRecord(
  graph: DataFlowGraph
): { failed: true; message: string } | { failed: false } {
  if (graph.metadata?.parseError !== true) return { failed: false }
  const message =
    typeof graph.metadata.error === 'string' && graph.metadata.error.length > 0
      ? graph.metadata.error
      : 'parse produced no data-flow graph'
  if (/^Unsupported language\b/i.test(message)) return { failed: false }
  return { failed: true, message }
}

/**
 * Data Flow Analyzer implementation
 * Builds data flow graphs and tracks taint propagation
 */
export class DataFlowAnalyzer implements IDataFlowAnalyzer {
  private astAnalyzer: ASTAnalyzer

  constructor() {
    this.astAnalyzer = new ASTAnalyzer()
  }

  /**
   * Analyze code and build data flow graph
   */
  async analyze(
    code: string,
    language: string,
    crossFile?: CrossFileContext
  ): Promise<DataFlowGraph> {
    try {
      // Parse code to AST
      const parseStarted = Date.now()
      const ast = await this.astAnalyzer.parse(code, language)
      const parseMs = Date.now() - parseStarted

      // Build data flow graph from AST
      const dfgStarted = Date.now()
      const graph = this.buildDataFlowGraph(ast, code, language, crossFile)

      // Track string operations
      this.trackStringOperations(graph, code)
      const dfgMs = Date.now() - dfgStarted
      graph.metadata = { ...graph.metadata, parseMs, dfgMs }

      return graph
    } catch (error) {
      if (error instanceof ParseError) {
        // Empty graph, marked so a caller can tell it from a parsed file
        // that simply had no flow.
        const syntaxGap =
          typeof error.syntaxGapCount === 'number' && error.syntaxGapCount > 0
        return {
          nodes: new Map(),
          edges: [],
          metadata: {
            parseError: true,
            error: error.message,
            ...(syntaxGap
              ? {
                  hasParseErrors: true,
                  parseErrorCount: error.syntaxGapCount,
                  // The CLI lists these paths and --fail-on-parse exits 1.
                  unparsedFiles: ['<entry>'],
                }
              : {}),
          },
        }
      }
      throw error
    }
  }

  /**
   * Build data flow graph from AST
   */
  private buildDataFlowGraph(
    ast: ASTNode,
    code: string,
    language: string,
    crossFile?: CrossFileContext
  ): DataFlowGraph {
    const graph: DataFlowGraph = {
      nodes: new Map(),
      edges: [],
      metadata: {},
    }

    const localDefsEarly = collectLocalFunctions(ast)
    const knownEarly = new Set(localDefsEarly.keys())
    const aliasesEarly = buildFunctionAliasMap(ast, knownEarly)
    // X01: lines inside constant-false then / constant-true else
    const deadLines = collectConstantFalseDeadLines(ast)
    if (deadLines.size > 0) {
      graph.metadata = {
        ...graph.metadata,
        deadLines: Array.from(deadLines),
      }
    }

    // Traverse AST and build graph
    this.astAnalyzer.traverse(ast, {
      VariableDeclaration: node => {
        const line = node.loc?.start?.line
        if (typeof line === 'number' && deadLines.has(line)) return
        this.addVariableNode(graph, node, code, knownEarly, aliasesEarly)
      },
      AssignmentExpression: node => {
        const line = node.loc?.start?.line
        if (typeof line === 'number' && deadLines.has(line)) return
        this.addAssignmentEdge(graph, node, code, knownEarly, aliasesEarly)
      },
      CallExpression: node => {
        const line = node.loc?.start?.line
        if (typeof line === 'number' && deadLines.has(line)) return
        this.addFunctionCallEdge(graph, node, code)
      },
      FunctionDeclaration: node => {
        const name = (node.id as { name?: string } | undefined)?.name
        // Skip anonymous arrow/fn-expr inits — collectLocalFunctions renames them
        if (!name || name === '<anonymous>') return
        this.trackFunctionDeclaration(graph, node, code)
        this.wireFunctionReturnEdges(graph, node)
      },
      ReturnStatement: node => {
        // Handled via enclosing FunctionDeclaration walk; keep for completeness
        void node
      },
      // Do not descend into dead IfStatement branches for nested decls/calls
      IfStatement: node => {
        const test = (node as { test?: ASTNode }).test
        const v = String(test?.value ?? test?.name ?? '').trim()
        const consequent = (node as { consequent?: ASTNode[] }).consequent
        const alternate = (node as { alternate?: ASTNode[] }).alternate
        const visitBranch = (nodes?: ASTNode[]) => {
          if (!nodes) return
          for (const child of nodes) {
            this.astAnalyzer.traverse(child, {
              VariableDeclaration: n => {
                this.addVariableNode(graph, n, code, knownEarly, aliasesEarly)
              },
              AssignmentExpression: n => {
                this.addAssignmentEdge(graph, n, code, knownEarly, aliasesEarly)
              },
              CallExpression: n => {
                this.addFunctionCallEdge(graph, n, code)
              },
              FunctionDeclaration: n => {
                const nm = (n.id as { name?: string } | undefined)?.name
                if (!nm || nm === '<anonymous>') return
                this.trackFunctionDeclaration(graph, n, code)
                this.wireFunctionReturnEdges(graph, n)
              },
            })
          }
        }
        if (v === 'false' || v === '0') {
          // Dead then-branch — only live alternate
          visitBranch(alternate)
          return false
        }
        if (v === 'true' || v === '1') {
          visitBranch(consequent)
          return false
        }
        // Unknown condition — both branches (path-insensitive, default)
        visitBranch(consequent)
        visitBranch(alternate)
        return false
      },
    })

    // P2g: track const/let arrow & function-expression bindings by name
    const localDefs = collectLocalFunctions(ast)
    for (const def of localDefs.values()) {
      const name = def.name
      if (!name || graph.nodes.has(`${name}.return`)) continue
      this.trackFunctionDeclaration(graph, def.node, code)
      this.wireFunctionReturnEdges(graph, def.node)
    }

    // P2c/P2f: resolve relative imports (+ nested callees used inside them)
    let importedDefs: Map<string, LocalFunctionDef> | undefined
    if (crossFile?.fileMap?.size) {
      importedDefs = resolveImportedFunctions(crossFile, language)
      importedDefs = expandNestedImportedFunctions(
        importedDefs,
        crossFile,
        language,
        2
      )
      for (const def of importedDefs.values()) {
        this.trackFunctionDeclaration(graph, def.node, code)
        this.wireFunctionReturnEdges(graph, def.node)
      }
      if (importedDefs.size > 0) {
        graph.metadata = {
          ...graph.metadata,
          crossFileImports: importedDefs.size,
        }
      }
    }

    // P2: wire local fn.return → call-site result variables
    this.wireLocalCallReturnEdges(graph, ast, importedDefs, aliasesEarly)
    // P2b: wire call args → callee parameters
    this.wireLocalCallArgParamEdges(graph, ast, importedDefs, aliasesEarly)
    // P2j: .then / .map callback params (B01, B02)
    this.wireHigherOrderCallbackEdges(graph, ast)
    // P2f: return getFoo() → wire getFoo.return → currentFn.return
    this.wireReturnOfCalleeEdges(graph, ast, importedDefs)

    // Track control flow
    this.trackControlFlow(graph, ast, code)

    return graph
  }

  /**
   * Track function declarations and their parameters
   */
  private trackFunctionDeclaration(
    graph: DataFlowGraph,
    node: ASTNode,
    code: string
  ): void {
    const id = node.id as any
    const params = node.params as any[]

    if (!id || !id.name) return

    const functionName = id.name
    const location = this.getLocation(node)

    // Add node for function
    graph.nodes.set(functionName, {
      variable: functionName,
      location,
      type: 'operation',
      metadata: { nodeType: 'function' },
    })

    // Track parameters as sources within the function
    if (params && Array.isArray(params)) {
      for (const param of params) {
        if (param.name) {
          const qualified = `${functionName}.${param.name}`
          graph.nodes.set(qualified, {
            variable: qualified,
            location,
            type: 'source',
            metadata: { nodeType: 'parameter', function: functionName },
          })
          // Bare name used inside the function body
          if (!graph.nodes.has(param.name)) {
            graph.nodes.set(param.name, {
              variable: param.name,
              location,
              type: 'source',
              metadata: {
                nodeType: 'parameter',
                function: functionName,
                bare: true,
              },
            })
          }
          graph.edges.push({
            from: qualified,
            to: param.name,
            operation: 'assign',
            location,
            metadata: { paramAlias: true },
          })
        }
      }
    }

    // P2: synthetic return node for file-local interprocedural edges
    const returnName = `${functionName}.return`
    if (!graph.nodes.has(returnName)) {
      graph.nodes.set(returnName, {
        variable: returnName,
        location,
        type: 'operation',
        metadata: { nodeType: 'function_return', function: functionName },
      })
    }
  }

  /**
   * Wire variables returned from a function body into `${fn}.return`.
   */
  private wireFunctionReturnEdges(graph: DataFlowGraph, fnNode: ASTNode): void {
    const id = fnNode.id as { name?: string } | undefined
    const functionName = id?.name
    if (!functionName || functionName === '<anonymous>') return

    const returnName = `${functionName}.return`
    if (!graph.nodes.has(returnName)) {
      graph.nodes.set(returnName, {
        variable: returnName,
        location: this.getLocation(fnNode),
        type: 'operation',
        metadata: { nodeType: 'function_return', function: functionName },
      })
    }

    const addReturnEdge = (
      expr: ASTNode | undefined,
      loc: ReturnType<typeof this.getLocation>
    ) => {
      const vars = extractReturnedVariables(expr)
      // Also treat call results that return known sources
      if (expr?.type === 'CallExpression') {
        const callee = expr.callee as { name?: string } | undefined
        const cname = String(callee?.name || '')
        if (
          /req\.(?:body|query|params|headers)|document\.cookie|location\./.test(
            cname
          ) ||
          /req\.(?:body|query|params)/.test(String(expr.value || ''))
        ) {
          const src = cname || String(expr.value || 'call')
          if (!graph.nodes.has(src)) {
            graph.nodes.set(src, {
              variable: src,
              location: loc,
              type: 'source',
              metadata: { nodeType: 'taint_source' },
            })
          }
          graph.edges.push({
            from: src,
            to: returnName,
            operation: 'return',
            location: loc,
          })
        }
      }
      for (const v of vars) {
        if (!graph.nodes.has(v)) {
          graph.nodes.set(v, {
            variable: v,
            location: loc,
            type: 'source',
            metadata: { nodeType: 'returned_var' },
          })
        }
        graph.edges.push({
          from: v,
          to: returnName,
          operation: 'return',
          location: loc,
        })
      }
    }

    const body = Array.isArray(fnNode.body) ? fnNode.body : []
    // Expression-bodied arrow: single non-ReturnStatement expression
    if (
      body.length === 1 &&
      body[0] &&
      body[0].type !== 'ReturnStatement' &&
      body[0].type !== 'FunctionDeclaration'
    ) {
      addReturnEdge(body[0] as ASTNode, this.getLocation(body[0] as ASTNode))
    }

    this.astAnalyzer.traverse(fnNode, {
      ReturnStatement: ret => {
        const argument = (ret as { argument?: ASTNode }).argument
        addReturnEdge(argument, this.getLocation(ret))
      },
    })
  }

  /**
   * P2f: when `function wrap() { return getComment(...) }`, edge
   * `getComment.return → wrap.return` so multi-hop chains stay connected.
   */
  private wireReturnOfCalleeEdges(
    graph: DataFlowGraph,
    ast: ASTNode,
    extraDefs?: Map<string, LocalFunctionDef>
  ): void {
    const defs = collectLocalFunctions(ast)
    if (extraDefs) {
      for (const [name, def] of extraDefs) {
        if (!defs.has(name)) defs.set(name, def)
      }
    }
    if (defs.size === 0) return

    for (const [fnName, def] of defs) {
      const returnName = `${fnName}.return`
      if (!graph.nodes.has(returnName)) {
        graph.nodes.set(returnName, {
          variable: returnName,
          location: this.getLocation(def.node),
          type: 'operation',
          metadata: { nodeType: 'function_return', function: fnName },
        })
      }

      this.astAnalyzer.traverse(def.node, {
        ReturnStatement: ret => {
          const argument = (ret as { argument?: ASTNode }).argument
          if (!argument || argument.type !== 'CallExpression') return
          const callee = argument.callee as { name?: string } | undefined
          const calleeName = String(callee?.name || '')
          if (!calleeName || !defs.has(calleeName)) return
          const calleeReturn = `${calleeName}.return`
          if (!graph.nodes.has(calleeReturn)) {
            graph.nodes.set(calleeReturn, {
              variable: calleeReturn,
              location: this.getLocation(argument),
              type: 'operation',
              metadata: {
                nodeType: 'function_return',
                function: calleeName,
              },
            })
          }
          graph.edges.push({
            from: calleeReturn,
            to: returnName,
            operation: 'return',
            location: this.getLocation(ret),
            metadata: { returnedCall: calleeName, function: fnName },
          })
        },
      })
    }
  }

  /**
   * For local calls `foo()`, edge `foo.return → foo_result_L_C`.
   */
  private wireLocalCallReturnEdges(
    graph: DataFlowGraph,
    ast: ASTNode,
    extraDefs?: Map<string, LocalFunctionDef>,
    aliases?: Map<string, string>
  ): void {
    const defs = collectLocalFunctions(ast)
    if (extraDefs) {
      for (const [name, def] of extraDefs) {
        if (!defs.has(name)) defs.set(name, def)
      }
    }
    if (defs.size === 0) return
    const known = new Set(defs.keys())
    const aliasMap = aliases ?? buildFunctionAliasMap(ast, known)
    const sites = [
      ...collectLocalCallSites(ast, known, aliasMap),
      // P2f: also calls inside imported/local function bodies (A→B→C)
      ...Array.from(defs.values()).flatMap(def =>
        collectLocalCallSites(def.node, known, aliasMap)
      ),
    ]

    for (const site of sites) {
      const returnName = `${site.callee}.return`
      const loc = this.getLocation(site.node)
      const resultVar = `${site.callee}_result_${loc.line}_${loc.column}`
      if (!graph.nodes.has(resultVar)) {
        graph.nodes.set(resultVar, {
          variable: resultVar,
          location: loc,
          type: 'operation',
          metadata: { function: site.callee, nodeType: 'function_call' },
        })
      }

      // X02: pass-through (identity) — wire this call's arg → result directly
      // so a later tainted call cannot pollute an earlier safe call-site.
      const def = defs.get(site.callee)
      const passParam = def ? passThroughParamName(def) : undefined
      if (passParam && def) {
        const params = (def.node.params || []) as Array<{ name?: string }>
        const args = (site.node.arguments || []) as ASTNode[]
        const idx = params.findIndex(p => p?.name === passParam)
        if (idx >= 0 && args[idx]) {
          const argVars = extractReturnedVariables(args[idx])
          if (args[idx].type === 'CallExpression') {
            const argCallee = args[idx].callee as { name?: string } | undefined
            const argCalleeName = String(argCallee?.name || '')
            const resolved =
              resolveLocalCallee(argCalleeName, known, aliasMap) ||
              (known.has(argCalleeName) ? argCalleeName : undefined)
            if (resolved) argVars.push(`${resolved}.return`)
          }
          for (const v of new Set(argVars)) {
            if (!v) continue
            if (!graph.nodes.has(v)) {
              graph.nodes.set(v, {
                variable: v,
                location: loc,
                type: 'source',
              })
            }
            graph.edges.push({
              from: v,
              to: resultVar,
              operation: 'return',
              location: loc,
              metadata: {
                passThrough: true,
                function: site.callee,
                param: passParam,
              },
            })
          }
          continue // skip shared fn.return → result (avoids context conflation)
        }
      }

      if (!graph.nodes.has(returnName)) {
        graph.nodes.set(returnName, {
          variable: returnName,
          location: loc,
          type: 'operation',
          metadata: { nodeType: 'function_return', function: site.callee },
        })
      }
      graph.edges.push({
        from: returnName,
        to: resultVar,
        operation: 'return',
        location: loc,
      })
    }
  }

  /**
   * For local calls `foo(x)`, edge `x → foo.param` and `x → param` (body name).
   */
  private wireLocalCallArgParamEdges(
    graph: DataFlowGraph,
    ast: ASTNode,
    extraDefs?: Map<string, LocalFunctionDef>,
    aliases?: Map<string, string>
  ): void {
    const defs = collectLocalFunctions(ast)
    if (extraDefs) {
      for (const [name, def] of extraDefs) {
        if (!defs.has(name)) defs.set(name, def)
      }
    }
    if (defs.size === 0) return
    const known = new Set(defs.keys())
    const aliasMap = aliases ?? buildFunctionAliasMap(ast, known)
    const sites = [
      ...collectLocalCallSites(ast, known, aliasMap),
      ...Array.from(defs.values()).flatMap(def =>
        collectLocalCallSites(def.node, known, aliasMap)
      ),
    ]

    for (const site of sites) {
      const def = defs.get(site.callee)
      if (!def) continue
      const params = (def.node.params || []) as Array<{ name?: string }>
      const args = (site.node.arguments || []) as ASTNode[]
      const loc = this.getLocation(site.node)

      // Skip known sanitizer wrappers as call targets (args should not taint body)
      if (/sanitize|escapeHtml|escape/i.test(site.callee)) continue

      for (let i = 0; i < params.length && i < args.length; i++) {
        const pname = params[i]?.name
        if (!pname) continue
        const arg = args[i]
        const argVars = extractReturnedVariables(arg)
        const qualified = `${site.callee}.${pname}`

        // P2h: nested CallExpression args — edge callee.return → param
        // so paint(wrap(getComment(req))) keeps DFG without intermediates.
        if (arg?.type === 'CallExpression') {
          const argCallee = arg.callee as { name?: string } | undefined
          const argCalleeName = String(argCallee?.name || '')
          const resolvedArgCallee =
            resolveLocalCallee(argCalleeName, known, aliasMap) ||
            (known.has(argCalleeName) ? argCalleeName : undefined)
          if (resolvedArgCallee) {
            const nestedReturn = `${resolvedArgCallee}.return`
            if (!graph.nodes.has(nestedReturn)) {
              graph.nodes.set(nestedReturn, {
                variable: nestedReturn,
                location: this.getLocation(arg),
                type: 'operation',
                metadata: {
                  nodeType: 'function_return',
                  function: resolvedArgCallee,
                },
              })
            }
            argVars.push(nestedReturn)
          }
        }

        if (!graph.nodes.has(qualified)) {
          graph.nodes.set(qualified, {
            variable: qualified,
            location: loc,
            type: 'source',
            metadata: { nodeType: 'parameter', function: site.callee },
          })
        }
        if (!graph.nodes.has(pname)) {
          graph.nodes.set(pname, {
            variable: pname,
            location: loc,
            type: 'source',
            metadata: {
              nodeType: 'parameter',
              function: site.callee,
              bare: true,
            },
          })
        }

        const seen = new Set<string>()
        for (const v of argVars) {
          if (!v || seen.has(v)) continue
          seen.add(v)
          if (!graph.nodes.has(v)) {
            graph.nodes.set(v, {
              variable: v,
              location: loc,
              type: 'source',
              metadata: { nodeType: 'call_arg' },
            })
          }
          graph.edges.push({
            from: v,
            to: qualified,
            operation: 'call',
            location: loc,
            metadata: { argumentIndex: i, function: site.callee },
          })
          graph.edges.push({
            from: v,
            to: pname,
            operation: 'call',
            location: loc,
            metadata: { argumentIndex: i, function: site.callee, bare: true },
          })
        }
      }
    }
  }

  /**
   * B01/B02: wire `.then(cb)` / `.map(cb)` callback params from resolve arg or receiver.
   */
  private wireHigherOrderCallbackEdges(
    graph: DataFlowGraph,
    ast: ASTNode
  ): void {
    this.astAnalyzer.traverse(ast, {
      CallExpression: node => {
        const callee = node.callee as { name?: string } | undefined
        const calleeName = String(callee?.name || '')
        const kind = higherOrderCallbackKind(calleeName)
        if (!kind) return

        const args = (node.arguments || []) as ASTNode[]
        const callback = args[0]
        if (!callback || callback.type !== 'FunctionDeclaration') return
        const params = (callback.params || []) as Array<{ name?: string }>
        const paramName = params[0]?.name
        if (!paramName) return

        const loc = this.getLocation(node)
        if (!graph.nodes.has(paramName)) {
          graph.nodes.set(paramName, {
            variable: paramName,
            location: loc,
            type: 'source',
            metadata: { nodeType: 'callback_param', higherOrder: kind },
          })
        }

        const sourceVars = new Set<string>()
        if (kind === 'then') {
          const resolveArg = extractThenResolveArg(calleeName)
          if (resolveArg) {
            for (const v of extractReturnedVariables({
              type: 'Literal',
              value: resolveArg,
            })) {
              sourceVars.add(v)
            }
          }
        } else if (kind === 'map') {
          const recv = extractMapReceiver(calleeName)
          if (recv) {
            if (/^[A-Za-z_$][\w$]*$/.test(recv)) sourceVars.add(recv)
            for (const v of extractReturnedVariables({
              type: 'Literal',
              value: recv,
            })) {
              sourceVars.add(v)
            }
          }
        }

        for (const v of sourceVars) {
          if (!v) continue
          if (!graph.nodes.has(v)) {
            graph.nodes.set(v, {
              variable: v,
              location: loc,
              type: 'source',
            })
          }
          graph.edges.push({
            from: v,
            to: paramName,
            operation: 'call',
            location: loc,
            metadata: { higherOrder: kind },
          })
        }
      },
    })
  }

  /**
   * Track control flow (if/else, loops)
   */
  private trackControlFlow(
    graph: DataFlowGraph,
    ast: ASTNode,
    code: string
  ): void {
    // Extract control flow patterns from code
    const lines = code.split('\n')

    // Track if/else statements
    lines.forEach((line, index) => {
      const lineNum = index + 1

      // If statement
      if (line.match(/\bif\s*\(/)) {
        const condition = this.extractCondition(line)
        if (condition) {
          const vars = this.extractVariablesFromExpression(condition)
          for (const varName of vars) {
            if (graph.nodes.has(varName)) {
              // Mark this variable as used in control flow
              const node = graph.nodes.get(varName)!
              node.metadata = {
                ...node.metadata,
                usedInControlFlow: true,
                controlFlowLine: lineNum,
              }
            }
          }
        }
      }

      // Loop statements
      if (line.match(/\b(?:for|while)\s*\(/)) {
        const condition = this.extractCondition(line)
        if (condition) {
          const vars = this.extractVariablesFromExpression(condition)
          for (const varName of vars) {
            if (graph.nodes.has(varName)) {
              const node = graph.nodes.get(varName)!
              node.metadata = {
                ...node.metadata,
                usedInLoop: true,
                loopLine: lineNum,
              }
            }
          }
        }
      }
    })
  }

  /**
   * Extract condition from control flow statement
   */
  private extractCondition(line: string): string | null {
    const match = line.match(/\(([^)]+)\)/)
    return match ? match[1] : null
  }

  /**
   * Extract variables from an expression
   */
  private extractVariablesFromExpression(expr: string): string[] {
    const vars: string[] = []
    const varPattern = /\b([a-zA-Z_$][a-zA-Z0-9_$.]*)\b/g
    let match

    while ((match = varPattern.exec(expr)) !== null) {
      const varName = match[1]
      // Skip keywords
      if (
        ![
          'if',
          'else',
          'for',
          'while',
          'return',
          'true',
          'false',
          'null',
          'undefined',
        ].includes(varName)
      ) {
        vars.push(varName)
      }
    }

    return vars
  }

  /**
   * Add a variable declaration node to the graph
   */
  private addVariableNode(
    graph: DataFlowGraph,
    node: ASTNode,
    code: string,
    localNames?: Set<string>,
    aliases?: Map<string, string>
  ): void {
    const id = node.id as any
    const init = node.init as any

    if (!id || !id.name) return

    const variableName = id.name
    const location = this.getLocation(node)

    // Add node for the variable
    const dataFlowNode: DataFlowNode = {
      variable: variableName,
      location,
      type: 'source',
      value: init?.value || undefined,
    }

    graph.nodes.set(variableName, dataFlowNode)

    // B02: array literal init — `[req.body.comment]` → items
    if (
      init?.type === 'Literal' &&
      typeof init.value === 'string' &&
      init.value.trim().startsWith('[')
    ) {
      const inner = init.value.trim().slice(1, -1)
      for (const v of extractReturnedVariables({
        type: 'Literal',
        value: inner,
      })) {
        if (!graph.nodes.has(v)) {
          graph.nodes.set(v, {
            variable: v,
            location,
            type: 'source',
          })
        }
        graph.edges.push({
          from: v,
          to: variableName,
          operation: 'assign',
          location,
          metadata: { fromArrayLiteral: true },
        })
      }
    }

    // If initialized with another variable, add edge.
    // `const a = getComment(req)` is not an assignment from `req`: the call
    // result below is the value that flows into `a`. Unwrapping the argument
    // here made the first assign edge start at `req` and let `const b = wrap(a)`
    // skip `wrap` on the taint path.
    const initIsLocalCall = this.isLocalFunctionCall(init, localNames, aliases)
    if (
      init &&
      init.value &&
      typeof init.value === 'string' &&
      !initIsLocalCall
    ) {
      const sourceVar = this.extractVariableName(init.value)
      if (sourceVar && graph.nodes.has(sourceVar)) {
        graph.edges.push({
          from: sourceVar,
          to: variableName,
          operation: 'assign',
          location,
        })
      }
    }

    // P1: CallExpression initializer (e.g. DOMPurify.sanitize(x) → sanitized)
    // P2f: use the CallExpression's own location so result vars match
    // wireLocalCallReturnEdges (`fn.return → fn_result_L_C`).
    if (init && (init.type === 'CallExpression' || init.callee)) {
      const callee = init.callee as
        | { name?: string; value?: string }
        | undefined
      const calleeName =
        (localNames && aliases
          ? resolveLocalCallee(
              callee?.name ||
                (typeof callee?.value === 'string' ? callee.value : '') ||
                (typeof init.value === 'string' ? init.value : ''),
              localNames,
              aliases
            )
          : undefined) ||
        callee?.name ||
        (typeof callee?.value === 'string' ? callee.value : '') ||
        (typeof init.value === 'string' ? init.value : '')
      const callLoc = this.getLocation(init as ASTNode)
      const resultVar = `${calleeName || 'call'}_result_${callLoc.line}_${callLoc.column}`
      if (!graph.nodes.has(resultVar)) {
        graph.nodes.set(resultVar, {
          variable: resultVar,
          location: callLoc,
          type: 'operation',
          metadata: {
            function: calleeName,
            nodeType: 'function_call',
            sanitizer: /sanitize|escape|encode/i.test(String(calleeName)),
          },
        })
      }
      graph.edges.push({
        from: resultVar,
        to: variableName,
        operation: 'assign',
        location,
        metadata: { fromCall: true },
      })
      const args = (init.arguments || []) as Array<{ value?: string }>
      for (const arg of args) {
        if (arg?.value && typeof arg.value === 'string') {
          // Nested constructors (`new ObjectInputStream(new ByteArrayInputStream(data.getBytes()))`)
          // hide the tainted identifier inside the argument text. Link every
          // name that is already a graph node, not only the outermost token.
          const linked = new Set<string>()
          const argVar = this.extractVariableName(arg.value)
          if (argVar && !/^(?:new|null|true|false|this)$/.test(argVar)) {
            linked.add(argVar)
          }
          for (const name of this.extractVariablesFromExpression(arg.value)) {
            // `serializedData.getBytes()` is one dotted token. Link the
            // receiver when that name is already a graph node.
            const parts = name.split('.')
            for (let i = 1; i <= parts.length; i++) {
              const candidate = parts.slice(0, i).join('.')
              if (
                graph.nodes.has(candidate) &&
                candidate !== variableName &&
                !/^(?:new|null|true|false|this)$/.test(candidate)
              ) {
                linked.add(candidate)
              }
            }
          }
          for (const name of linked) {
            if (!graph.nodes.has(name)) {
              graph.nodes.set(name, {
                variable: name,
                location: callLoc,
                type: 'source',
              })
            }
            graph.edges.push({
              from: name,
              to: resultVar,
              operation: 'call',
              location: callLoc,
              metadata: { function: calleeName },
            })
          }
        }
      }
    }
  }

  /**
   * Add an assignment edge to the graph
   */
  private addAssignmentEdge(
    graph: DataFlowGraph,
    node: ASTNode,
    code: string,
    localNames?: Set<string>,
    aliases?: Map<string, string>
  ): void {
    const left = node.left as any
    const right = node.right as any

    // Identifier target, or a member/property write. The receiver stays on the
    // key, so a property write is not stored under the bare property name.
    // The key keeps the receiver (`a.safe` vs `b.safe`, including `this.prop`)
    // so two objects that share a property name do not collapse.
    let targetVar: string | undefined = left?.name
    if (!targetVar && left?.value && typeof left.value === 'string') {
      targetVar =
        qualifiedPropertyKey(String(left.value)) ||
        this.extractVariableName(left.value) ||
        undefined
    }
    if (!targetVar) return

    const location = this.getLocation(node)

    // Ensure target node exists
    if (!graph.nodes.has(targetVar)) {
      graph.nodes.set(targetVar, {
        variable: targetVar,
        location,
        type: 'assignment',
      })
    }

    // P2i: RHS CallExpression — join call result into assignment target
    // (mirrors VariableDeclaration init wiring for `const html = wrap(req)`).
    if (right && (right.type === 'CallExpression' || right.callee)) {
      const callee = right.callee as
        | { name?: string; value?: string }
        | undefined
      const rawCallee =
        callee?.name ||
        (typeof callee?.value === 'string' ? callee.value : '') ||
        ''
      const calleeName =
        (localNames && aliases
          ? resolveLocalCallee(rawCallee, localNames, aliases)
          : undefined) || rawCallee
      if (
        calleeName &&
        (/^[A-Za-z_$][\w$]*$/.test(calleeName) ||
          resolveLocalCallee(calleeName, localNames ?? new Set(), aliases))
      ) {
        const resolved =
          resolveLocalCallee(calleeName, localNames ?? new Set(), aliases) ||
          calleeName
        const callLoc = this.getLocation(right as ASTNode)
        const resultVar = `${resolved}_result_${callLoc.line}_${callLoc.column}`
        if (!graph.nodes.has(resultVar)) {
          graph.nodes.set(resultVar, {
            variable: resultVar,
            location: callLoc,
            type: 'operation',
            metadata: { function: resolved, nodeType: 'function_call' },
          })
        }
        graph.edges.push({
          from: resultVar,
          to: targetVar,
          operation: 'assign',
          location,
          metadata: { fromCall: true },
        })
      }
    }

    // Handle different right-hand side types
    if (right) {
      if (right.value && typeof right.value === 'string') {
        // Check if it's a variable reference
        const sourceVar = this.extractVariableName(right.value)
        if (sourceVar) {
          // Ensure source node exists
          if (!graph.nodes.has(sourceVar)) {
            graph.nodes.set(sourceVar, {
              variable: sourceVar,
              location,
              type: 'source',
            })
          }

          // Add edge
          graph.edges.push({
            from: sourceVar,
            to: targetVar,
            operation: 'assign',
            location,
          })
        }

        // Check for concatenation
        if (this.isConcatenation(right.value)) {
          const parts = this.extractConcatenationParts(right.value)
          for (const part of parts) {
            if (graph.nodes.has(part)) {
              graph.edges.push({
                from: part,
                to: targetVar,
                operation: 'concat',
                location,
              })
            }
          }
        }
      }
    }
  }

  /**
   * Add a function call edge to the graph
   */
  private addFunctionCallEdge(
    graph: DataFlowGraph,
    node: ASTNode,
    code: string
  ): void {
    const callee = node.callee as any
    const args = node.arguments as any[]

    if (!callee || !callee.name) return

    const functionName = callee.name
    const location = this.getLocation(node)

    // Create a node for the function call result
    const resultVar = `${functionName}_result_${location.line}_${location.column}`

    if (!graph.nodes.has(resultVar)) {
      graph.nodes.set(resultVar, {
        variable: resultVar,
        location,
        type: 'operation',
        metadata: { function: functionName, nodeType: 'function_call' },
      })
    }

    // Process arguments
    if (args && Array.isArray(args)) {
      for (let i = 0; i < args.length; i++) {
        const arg = args[i]
        if (arg.value && typeof arg.value === 'string') {
          const argVar = this.extractVariableName(arg.value)
          if (argVar && graph.nodes.has(argVar)) {
            // Add edge from argument to function result
            graph.edges.push({
              from: argVar,
              to: resultVar,
              operation: 'call',
              location,
              metadata: {
                function: functionName,
                argumentIndex: i,
              },
            })
          }
        }
      }
    }

    // Track return value flow
    this.trackFunctionReturn(graph, functionName, resultVar, location)
  }

  /**
   * True when `init` is a call to a function defined in this file.
   * Builtins (`String(x)`, `decodeURIComponent(x)`) stay unwrapped so the
   * argument still flows into the assignment.
   */
  private isLocalFunctionCall(
    init: { type?: string; callee?: { name?: string; value?: string } } | undefined,
    localNames?: Set<string>,
    aliases?: Map<string, string>
  ): boolean {
    if (!init || !localNames || localNames.size === 0) return false
    if (init.type !== 'CallExpression' && !init.callee) return false
    const raw =
      init.callee?.name ||
      (typeof init.callee?.value === 'string' ? init.callee.value : '') ||
      ''
    if (!raw) return false
    const simple = raw.split('.').pop() || raw
    return (
      localNames.has(raw) ||
      localNames.has(simple) ||
      Boolean(resolveLocalCallee(raw, localNames, aliases)) ||
      Boolean(resolveLocalCallee(simple, localNames, aliases))
    )
  }

  /**
   * Extract variable name from a string expression
   */
  private extractVariableName(expr: string): string | null {
    // Remove whitespace
    expr = expr.trim()

    // Check if it's a simple variable name
    if (/^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(expr)) {
      return expr
    }

    // Single-argument function-call wrapper (`String(value)`, `Number(x)`,
    // `decodeURIComponent(x)`, `sanitize(x)`, etc.) — the data-flow-relevant
    // variable is the argument, not the function name. Without this, a
    // property-access match below greedily returns the function name itself
    // (stops at the `(`), silently dropping the dataflow edge for
    // assignments like `param = String(value)` — a common, realistic
    // type-coercion pattern, not just a benchmark artifact. Anchored at both
    // ends so it only unwraps a single whole-expression call, not a prefix
    // of something more complex (`foo(x) + y`).
    const callMatch = expr.match(/^[a-zA-Z_$][a-zA-Z0-9_$.]*\(\s*(.+)\s*\)$/)
    if (callMatch) {
      const inner = this.extractVariableName(callMatch[1])
      if (inner) return inner
    }

    // Check for property access (e.g., req.body). Bounded by a proper
    // identifier boundary (next char not itself an identifier char) rather
    // than requiring whitespace/end-of-string immediately after — the old
    // bound made this fail on any leading reference followed by bracket
    // indexing/computed access (`paramValues[0] || ''`, `arr[i]`), silently
    // dropping the dataflow edge for that assignment.
    const propMatch = expr.match(
      /^([a-zA-Z_$][a-zA-Z0-9_$.]*)(?![a-zA-Z0-9_$])/
    )
    if (propMatch) {
      return propMatch[1]
    }

    return null
  }

  /**
   * Check if expression is a concatenation
   */
  private isConcatenation(expr: string): boolean {
    return expr.includes('+') || expr.includes('${')
  }

  /**
   * Extract parts from a concatenation expression
   */
  private extractConcatenationParts(expr: string): string[] {
    const parts: string[] = []

    // Handle template literals
    const templateMatches = Array.from(expr.matchAll(/\$\{([^}]+)\}/g))
    for (const match of templateMatches) {
      const varName = this.extractVariableName(match[1])
      if (varName) {
        parts.push(varName)
      }
    }

    // Handle + concatenation
    const plusParts = expr.split('+')
    for (const part of plusParts) {
      const varName = this.extractVariableName(part)
      if (varName) {
        parts.push(varName)
      }
    }

    return parts
  }

  /**
   * Get code location from AST node
   */
  private getLocation(node: ASTNode): CodeLocation {
    if (node.loc) {
      return {
        line: node.loc.start.line,
        column: node.loc.start.column,
      }
    }
    return { line: 0, column: 0 }
  }

  /**
   * Track taint propagation through the data flow graph
   */
  trackTaint(
    graph: DataFlowGraph,
    sources: string[],
    sinks: string[]
  ): TaintFlow[] {
    const flows: TaintFlow[] = []

    // For each source, find paths to sinks
    for (const source of sources) {
      if (!graph.nodes.has(source)) continue

      const sourceNode = graph.nodes.get(source)!
      const taintSource: TaintSource = {
        type: 'request',
        location: sourceNode.location,
        variable: source,
        trustLevel: 'untrusted',
      }

      // Find all paths from this source to any sink
      const paths = this.findPathsToSinks(graph, source, sinks, 5)

      for (const path of paths) {
        const sinkNode = graph.nodes.get(path[path.length - 1])
        if (!sinkNode) continue

        const taintSink: TaintSink = {
          type: 'xss', // Default, should be determined by sink type
          location: sinkNode.location,
          function: path[path.length - 1],
          context: 'html_content',
          dangerLevel: 'high',
        }

        flows.push({
          source: taintSource,
          sink: taintSink,
          path: path.map((varName, index) => ({
            variable: varName,
            location: graph.nodes.get(varName)?.location || {
              line: 0,
              column: 0,
            },
            operation: index > 0 ? 'assign' : 'assign',
            depth: index,
          })),
          sanitized: false,
          sanitizers: [],
          confidence: 0.8,
        })
      }
    }

    return flows
  }

  /**
   * Find all paths from source to sinks using BFS
   */
  private findPathsToSinks(
    graph: DataFlowGraph,
    source: string,
    sinks: string[],
    maxDepth: number
  ): string[][] {
    const paths: string[][] = []
    const queue: { node: string; path: string[]; depth: number }[] = [
      { node: source, path: [source], depth: 0 },
    ]
    const visited = new Set<string>()

    while (queue.length > 0) {
      const current = queue.shift()!

      if (current.depth > maxDepth) continue

      // Check if we reached a sink
      if (sinks.some(sink => current.node.includes(sink))) {
        paths.push(current.path)
        continue
      }

      // Mark as visited
      if (visited.has(current.node)) continue
      visited.add(current.node)

      // Find outgoing edges
      const outgoingEdges = graph.edges.filter(
        edge => edge.from === current.node
      )

      for (const edge of outgoingEdges) {
        if (!current.path.includes(edge.to)) {
          queue.push({
            node: edge.to,
            path: [...current.path, edge.to],
            depth: current.depth + 1,
          })
        }
      }
    }

    return paths
  }

  /**
   * Check if a taint flow is sanitized
   */
  checkSanitization(
    flow: TaintFlow,
    sanitizers: SanitizerInfo[]
  ): SanitizerInfo | null {
    // Check each node in the path for sanitization
    for (const node of flow.path) {
      for (const sanitizer of sanitizers) {
        if (node.variable.includes(sanitizer.function)) {
          return sanitizer
        }
      }
    }

    return null
  }

  /**
   * Get targets (variables that receive data from a variable)
   */
  getTargets(graph: DataFlowGraph, variable: string): string[] {
    return graph.edges
      .filter(edge => edge.from === variable)
      .map(edge => edge.to)
  }

  /**
   * Get sources (variables that provide data to a variable)
   */
  getSources(graph: DataFlowGraph, variable: string): string[] {
    return graph.edges
      .filter(edge => edge.to === variable)
      .map(edge => edge.from)
  }

  /**
   * Track function return value flow
   */
  private trackFunctionReturn(
    graph: DataFlowGraph,
    functionName: string,
    resultVar: string,
    location: CodeLocation
  ): void {
    // If the function is known to return tainted data, mark it
    const taintedFunctions = [
      'req.query',
      'req.body',
      'req.params',
      'req.headers',
      'request.GET',
      'request.POST',
      'request.FILES',
      'input',
      'readline',
      'argv',
      'localStorage.getItem',
      'sessionStorage.getItem',
      'location.search',
      'location.hash',
      'document.cookie',
    ]

    if (taintedFunctions.some(tf => functionName.includes(tf))) {
      const node = graph.nodes.get(resultVar)
      if (node) {
        node.metadata = {
          ...node.metadata,
          tainted: true,
          taintSource: functionName,
        }
      }
    }
  }

  /**
   * Track string operations (concatenation, interpolation)
   */
  trackStringOperations(graph: DataFlowGraph, code: string): void {
    const lines = code.split('\n')

    lines.forEach((line, index) => {
      const lineNum = index + 1

      // Track string concatenation with +
      const concatPattern = /(\w+)\s*=\s*([^;]+\+[^;]+)/g
      let match

      while ((match = concatPattern.exec(line)) !== null) {
        const targetVar = match[1]
        const expression = match[2]

        const parts = this.extractConcatenationParts(expression)

        for (const part of parts) {
          if (graph.nodes.has(part)) {
            // Ensure target exists
            if (!graph.nodes.has(targetVar)) {
              graph.nodes.set(targetVar, {
                variable: targetVar,
                location: { line: lineNum, column: 0 },
                type: 'operation',
                metadata: { nodeType: 'concatenation' },
              })
            }

            graph.edges.push({
              from: part,
              to: targetVar,
              operation: 'concat',
              location: { line: lineNum, column: 0 },
            })
          }
        }
      }

      // Track template literals
      const templatePattern = /(\w+)\s*=\s*`([^`]*)`/g
      while ((match = templatePattern.exec(line)) !== null) {
        const targetVar = match[1]
        const template = match[2]

        const vars = this.extractVariablesFromExpression(template)

        for (const varName of vars) {
          if (graph.nodes.has(varName)) {
            if (!graph.nodes.has(targetVar)) {
              graph.nodes.set(targetVar, {
                variable: targetVar,
                location: { line: lineNum, column: 0 },
                type: 'operation',
                metadata: { nodeType: 'template_literal' },
              })
            }

            graph.edges.push({
              from: varName,
              to: targetVar,
              operation: 'concat',
              location: { line: lineNum, column: 0 },
            })
          }
        }
      }
    })
  }
}
