/**
 * Walks a real ts.Program's source files (built by program-host.ts) and
 * collects every function-like declaration into a FunctionGraphNode, keyed
 * by a line-qualified FunctionId so shadowed same-named functions in
 * different scopes don't collide (a real gap in the existing intra-procedural
 * engine's name-only-keyed collectLocalFunctions in file-local-call-graph.ts).
 */
import * as ts from 'typescript'
import type { InMemoryProgram } from './program-host'
import type {
  FunctionGraphNode,
  FunctionKind,
  FunctionId,
  InterproceduralConfig,
} from './types'

function paramNamesOf(
  params: ts.NodeArray<ts.ParameterDeclaration>,
  maxParams: number
): string[] {
  const names: string[] = []
  params.forEach((p, i) => {
    if (i >= maxParams) return
    names.push(ts.isIdentifier(p.name) ? p.name.text : `__param${i}__`)
  })
  return names
}

function isExported(node: ts.Node): boolean {
  const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined
  return !!mods?.some(m => m.kind === ts.SyntaxKind.ExportKeyword)
}

function isAsync(node: ts.FunctionLikeDeclarationBase): boolean {
  const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined
  return !!mods?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword)
}

function makeNode(
  id: FunctionId,
  filePath: string,
  name: string,
  kind: FunctionKind,
  fnLike: ts.FunctionLikeDeclarationBase,
  sourceFile: ts.SourceFile,
  startLine: number,
  config: InterproceduralConfig
): FunctionGraphNode {
  return {
    id,
    filePath,
    name,
    kind,
    paramNames: paramNamesOf(fnLike.parameters, config.maxParamsPerFunction),
    isAsync: isAsync(fnLike),
    isExported: isExported(fnLike),
    sourceText: fnLike.getText(sourceFile),
    startLine,
    tsNode: fnLike as unknown as ts.Node,
  }
}

/**
 * Discovers every function-like declaration in every virtual (fileMap-backed)
 * source file of `inMemory`. Declaration (.d.ts) files are skipped.
 */
export function discoverFunctions(
  inMemory: InMemoryProgram,
  config: InterproceduralConfig
): {
  functions: Map<FunctionId, FunctionGraphNode>
  truncated: boolean
  reasons: string[]
} {
  const functions = new Map<FunctionId, FunctionGraphNode>()
  const reasons: string[] = []
  let truncated = false

  const overCap = () => functions.size >= config.maxFunctionsIndexed

  for (const sourceFile of inMemory.program.getSourceFiles()) {
    if (truncated) break
    const filePath = inMemory.fileMapKeyOf(sourceFile.fileName)
    if (!filePath) continue // ambient lib file, not one of ours
    if (sourceFile.isDeclarationFile) continue

    const visit = (node: ts.Node, enclosingClassName?: string) => {
      if (overCap()) {
        truncated = true
        reasons.push('maxFunctionsIndexed exceeded')
        return
      }

      if (ts.isFunctionDeclaration(node) && node.body) {
        const startLine =
          sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile))
            .line + 1
        const name = node.name?.text ?? 'default'
        const id: FunctionId = `${filePath}#${name}@${startLine}`
        functions.set(
          id,
          makeNode(
            id,
            filePath,
            name,
            'function-declaration',
            node,
            sourceFile,
            startLine,
            config
          )
        )
      } else if (
        ts.isVariableDeclaration(node) &&
        node.initializer &&
        ts.isIdentifier(node.name)
      ) {
        const init = node.initializer
        if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
          const startLine =
            sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile))
              .line + 1
          const name = node.name.text
          const id: FunctionId = `${filePath}#${name}@${startLine}`
          const kind: FunctionKind = ts.isArrowFunction(init)
            ? 'arrow-const'
            : 'function-expression'
          functions.set(
            id,
            makeNode(
              id,
              filePath,
              name,
              kind,
              init,
              sourceFile,
              startLine,
              config
            )
          )
        }
      } else if (ts.isExportAssignment(node)) {
        const expr = node.expression
        if (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) {
          const startLine =
            sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile))
              .line + 1
          const id: FunctionId = `${filePath}#default@${startLine}`
          const kind: FunctionKind = ts.isArrowFunction(expr)
            ? 'arrow-const'
            : 'function-expression'
          functions.set(
            id,
            makeNode(
              id,
              filePath,
              'default',
              kind,
              expr,
              sourceFile,
              startLine,
              config
            )
          )
        }
      } else if (ts.isClassDeclaration(node)) {
        const className = node.name?.text ?? '<anonymous class>'
        for (const member of node.members) {
          if (
            ts.isMethodDeclaration(member) &&
            member.body &&
            ts.isIdentifier(member.name)
          ) {
            if (overCap()) {
              truncated = true
              reasons.push('maxFunctionsIndexed exceeded')
              break
            }
            const startLine =
              sourceFile.getLineAndCharacterOfPosition(
                member.getStart(sourceFile)
              ).line + 1
            const methodName = member.name.text
            const displayName = `${className}.${methodName}`
            const id: FunctionId = `${filePath}#${displayName}@${startLine}`
            functions.set(
              id,
              makeNode(
                id,
                filePath,
                displayName,
                'method',
                member,
                sourceFile,
                startLine,
                config
              )
            )
          }
        }
        // still recurse into the class body to catch nested arrow/function
        // consts inside method bodies etc.
        ts.forEachChild(node, child => visit(child, className))
        return
      }

      ts.forEachChild(node, child => visit(child, enclosingClassName))
    }

    visit(sourceFile)
  }

  return { functions, truncated, reasons }
}
