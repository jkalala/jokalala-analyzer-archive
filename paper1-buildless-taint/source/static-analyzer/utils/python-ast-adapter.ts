/**
 * Tree-sitter-backed Python AST adapter
 *
 * Converts a real tree-sitter Python parse tree into the same
 * `ASTNode { type, body, loc }` shape core/ast-analyzer.ts's regex-based
 * `buildSimpleAST` used to fabricate for Python, so
 * core/data-flow-analyzer.ts (the only consumer of this shape) keeps
 * working unmodified. Mirrors ts-ast-adapter.ts's approach: only
 * `assignment`/`function_definition`/`call` map to the four special type
 * strings data-flow-analyzer.ts dispatches on (VariableDeclaration,
 * FunctionDeclaration, AssignmentExpression is not distinguished from
 * VariableDeclaration in Python source - see note below - and
 * CallExpression); every other construct (if/for/while/try/class/...)
 * becomes a generic passthrough whose children are still recursively
 * converted, so nested declarations/calls at any depth are still found.
 *
 * Uses vendored tree-sitter runtime + grammar WASMs under `../wasm/`
 * (not pnpm-symlinked node_modules) so Vercel packaging does not fail on
 * symlink traversal. See `web-tree-sitter-runtime.ts` (Ruby-safe core).
 *
 * Note: Python doesn't syntactically distinguish "first assignment" from
 * "reassignment" the way `const`/`let x = ...` vs `x = ...` does in JS, so
 * every `name = expr` becomes a VariableDeclaration here (as the fake AST
 * did before it too) - AssignmentExpression is reserved for augmented
 * assignment (`x += ...`) which core/data-flow-analyzer.ts doesn't
 * specially handle anyway (it falls through to the generic passthrough).
 */

import type Parser from 'web-tree-sitter'
import { assertNoSyntaxGaps, withParsedTree } from './tree-sitter-loader'
import { ASTNode } from '../types'

/** Vendored WASM grammar — see tree-sitter-loader.ts for the shared parser cache. */
const PYTHON_GRAMMAR = 'tree-sitter-python.wasm'

function locOf(node: Parser.SyntaxNode): NonNullable<ASTNode['loc']> {
  return {
    start: {
      line: node.startPosition.row + 1,
      column: node.startPosition.column,
    },
    end: { line: node.endPosition.row + 1, column: node.endPosition.column },
  }
}

function namedChildren(node: Parser.SyntaxNode): Parser.SyntaxNode[] {
  const children: Parser.SyntaxNode[] = []
  for (let i = 0; i < node.namedChildCount; i++) {
    const child = node.namedChild(i)
    if (child) children.push(child)
  }
  return children
}

function convertExpression(node: Parser.SyntaxNode): ASTNode {
  const loc = locOf(node)
  const text = node.text

  if (node.type === 'call') {
    const callee = node.childForFieldName('function')
    const args = node.childForFieldName('arguments')
    return {
      type: 'CallExpression',
      callee: callee
        ? convertCallee(callee)
        : {
            type: 'Identifier',
            name: text,
          },
      arguments: args ? namedChildren(args).map(convertArg) : [],
      value: text,
      start: node.startIndex,
      end: node.endIndex,
      loc,
    }
  }

  if (node.type === 'attribute') {
    return convertCallee(node)
  }

  if (node.type === 'true' || text === 'True') {
    return {
      type: 'BooleanLiteral',
      name: text,
      value: true,
      start: node.startIndex,
      end: node.endIndex,
      loc,
    }
  }

  if (node.type === 'false' || text === 'False') {
    return {
      type: 'BooleanLiteral',
      name: text,
      value: false,
      start: node.startIndex,
      end: node.endIndex,
      loc,
    }
  }

  if (node.type === 'none' || text === 'None') {
    return {
      type: 'NullLiteral',
      name: text,
      value: null,
      start: node.startIndex,
      end: node.endIndex,
      loc,
    }
  }

  if (node.type === 'identifier') {
    return {
      type: 'Identifier',
      name: text,
      value: text,
      start: node.startIndex,
      end: node.endIndex,
      loc,
    }
  }

  if (node.type === 'lambda') {
    const bodyNode = node.childForFieldName('body')
    const paramsNode = node.childForFieldName('parameters')
    return {
      type: 'FunctionDeclaration',
      id: { type: 'Identifier', name: '<lambda>' },
      params: paramsNode
        ? namedChildren(paramsNode)
            .filter(p => p.type === 'identifier')
            .map(p => ({ type: 'Identifier', name: p.text }))
        : [],
      body: bodyNode ? [convertExpression(bodyNode)] : [],
      value: text,
      loc,
    }
  }

  // Fallback: literal-ish node, but still recurse into named children so
  // calls nested in compound expressions (e.g. `a + foo(b)`) aren't lost.
  const nested = namedChildren(node).map(convertExpression)
  return {
    type: 'Literal',
    value: text,
    loc,
    ...(nested.length > 0 ? { expressions: nested } : {}),
  }
}

function convertCallee(node: Parser.SyntaxNode): ASTNode {
  const loc = locOf(node)
  if (node.type === 'attribute') {
    const obj = node.childForFieldName('object')
    const attr = node.childForFieldName('attribute')
    return {
      type: 'MemberExpression',
      object: obj ? convertCallee(obj) : { type: 'Identifier', name: '?' },
      property: {
        type: 'Identifier',
        name: attr?.text || '?',
        value: attr?.text,
      },
      computed: false,
      value: node.text,
      start: node.startIndex,
      end: node.endIndex,
      loc,
    }
  }
  if (node.type === 'call') {
    return convertExpression(node)
  }
  if (node.type === 'identifier') {
    return {
      type: 'Identifier',
      name: node.text,
      value: node.text,
      start: node.startIndex,
      end: node.endIndex,
      loc,
    }
  }
  return {
    type: 'Identifier',
    name: node.text,
    value: node.text,
    start: node.startIndex,
    end: node.endIndex,
    loc,
  }
}

function convertArg(node: Parser.SyntaxNode): ASTNode {
  const loc = locOf(node)
  if (node.type === 'keyword_argument') {
    const nameNode = node.childForFieldName('name')
    const valueNode = node.childForFieldName('value')
    return {
      type: 'KeywordArgument',
      name: nameNode?.text || '',
      keyword: nameNode?.text || '',
      value: valueNode ? convertExpression(valueNode) : undefined,
      start: node.startIndex,
      end: node.endIndex,
      loc,
    }
  }
  return convertExpression(node)
}

function convertNode(node: Parser.SyntaxNode): ASTNode[] {
  const loc = locOf(node)

  if (node.type === 'expression_statement') {
    const inner = node.namedChild(0)
    if (!inner) return []

    if (inner.type === 'assignment') {
      const left = inner.childForFieldName('left')
      const right = inner.childForFieldName('right')
      if (left && left.type === 'identifier') {
        return [
          {
            type: 'VariableDeclaration',
            id: { type: 'Identifier', name: left.text },
            init: right ? convertExpression(right) : undefined,
            loc,
          },
        ]
      }
      // Non-identifier targets (tuple unpacking, attribute/subscript
      // assignment) - fall through to the generic passthrough below so
      // any calls on the right-hand side are still discovered.
    }

    return [convertExpression(inner)]
  }

  if (node.type === 'function_definition') {
    const nameNode = node.childForFieldName('name')
    const paramsNode = node.childForFieldName('parameters')
    const bodyNode = node.childForFieldName('body')

    return [
      {
        type: 'FunctionDeclaration',
        id: { type: 'Identifier', name: nameNode?.text || '<anonymous>' },
        params: paramsNode
          ? namedChildren(paramsNode)
              .filter(p => p.type === 'identifier')
              .map(p => ({ type: 'Identifier', name: p.text }))
          : [],
        body: bodyNode ? convertStatements(bodyNode) : [],
        loc,
      },
    ]
  }

  // Generic fallback for if/for/while/try/class/with/etc: recurse into
  // every named child so nested declarations, assignments, and calls at
  // any depth are still discovered, even for constructs not specially
  // modeled above.
  return [
    {
      type: `PySyntax:${node.type}`,
      body: namedChildren(node).flatMap(convertNode),
      loc,
    },
  ]
}

function convertStatements(blockOrModule: Parser.SyntaxNode): ASTNode[] {
  return namedChildren(blockOrModule).flatMap(convertNode)
}

/**
 * Parses Python source into the ASTNode shape core/ast-analyzer.ts and
 * core/data-flow-analyzer.ts expect.
 */
export async function parsePythonToASTNode(code: string): Promise<ASTNode> {
  const lines = code.split('\n')
  return withParsedTree(PYTHON_GRAMMAR, code, root => {
    assertNoSyntaxGaps(root)
    return {
    type: 'Program',
    body: convertStatements(root),
    loc: {
      start: { line: 1, column: 0 },
      end: {
        line: lines.length,
        column: lines[lines.length - 1]?.length || 0,
      },
    },
    }
  })
}
