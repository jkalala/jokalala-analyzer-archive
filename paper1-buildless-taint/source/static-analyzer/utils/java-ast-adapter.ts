/**
 * Tree-sitter-backed Java AST adapter (P1d)
 *
 * Converts a real tree-sitter Java parse tree into the shared
 * `ASTNode { type, body, loc }` shape used by data-flow / CWE passes.
 * Mirrors python-ast-adapter.ts: method invocations → CallExpression,
 * local vars → VariableDeclaration, methods → FunctionDeclaration.
 *
 * Uses vendored WASM under `../wasm/` (not pnpm symlinks) for Vercel packaging.
 */

import type Parser from 'web-tree-sitter'
import { assertNoSyntaxGaps, withParsedTree } from './tree-sitter-loader'
import { ASTNode } from '../types'

const JAVA_GRAMMAR = 'tree-sitter-java.wasm'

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

/** Flatten method_invocation object.name into a dotted callee string. */
function methodCalleeText(node: Parser.SyntaxNode): string {
  const name = node.childForFieldName('name')
  const object = node.childForFieldName('object')
  if (object && name) return `${object.text}.${name.text}`
  if (name) return name.text
  return node.text
}

/** Build nested MemberExpression / CallExpression for method receivers. */
function convertJavaCallee(
  object: Parser.SyntaxNode | null,
  name: Parser.SyntaxNode | null,
  fallbackText: string
): ASTNode {
  const propName = name?.text || '?'
  if (!object) {
    return { type: 'Identifier', name: propName, value: propName }
  }
  if (object.type === 'method_invocation') {
    return {
      type: 'MemberExpression',
      object: convertExpression(object),
      property: { type: 'Identifier', name: propName, value: propName },
      computed: false,
      value: fallbackText,
    }
  }
  if (object.type === 'identifier' || object.type === 'this') {
    return {
      type: 'MemberExpression',
      object: {
        type: 'Identifier',
        name: object.text,
        value: object.text,
      },
      property: { type: 'Identifier', name: propName, value: propName },
      computed: false,
      value: fallbackText,
    }
  }
  if (object.type === 'field_access') {
    const obj = object.childForFieldName('object')
    const field = object.childForFieldName('field')
    return {
      type: 'MemberExpression',
      object: convertJavaCallee(obj, field, object.text),
      property: { type: 'Identifier', name: propName, value: propName },
      computed: false,
      value: fallbackText,
    }
  }
  // Flat fallback preserves Runtime.getRuntime().exec text matching
  return {
    type: 'Identifier',
    name: `${object.text}.${propName}`,
    value: `${object.text}.${propName}`,
  }
}

function convertExpression(node: Parser.SyntaxNode): ASTNode {
  const loc = locOf(node)
  const text = node.text

  if (node.type === 'method_invocation') {
    const args = node.childForFieldName('arguments')
    const name = node.childForFieldName('name')
    const object = node.childForFieldName('object')
    // Callee value must be object.method (no args) so CWE matchers
    // like /\.sendError$/ and /\.executeQuery$/ work.
    const calleeText = methodCalleeText(node)
    return {
      type: 'CallExpression',
      callee: convertJavaCallee(object, name, calleeText),
      arguments: args ? namedChildren(args).map(convertExpression) : [],
      value: text,
      start: node.startIndex,
      end: node.endIndex,
      loc,
    }
  }

  if (node.type === 'object_creation_expression') {
    const typeNode = node.childForFieldName('type')
    const args = node.childForFieldName('arguments')
    const typeName = typeNode?.text || 'Object'
    return {
      type: 'CallExpression',
      callee: { type: 'Identifier', name: `new ${typeName}` },
      arguments: args ? namedChildren(args).map(convertExpression) : [],
      value: text,
      start: node.startIndex,
      end: node.endIndex,
      loc,
    }
  }

  if (node.type === 'identifier' || node.type === 'this') {
    return {
      type: 'Identifier',
      name: text,
      value: text,
      start: node.startIndex,
      end: node.endIndex,
      loc,
    }
  }

  if (
    node.type === 'string_literal' ||
    node.type === 'character_literal' ||
    node.type === 'decimal_integer_literal' ||
    node.type === 'null_literal' ||
    node.type === 'true' ||
    node.type === 'false'
  ) {
    return { type: 'Literal', value: text, loc }
  }

  if (node.type === 'binary_expression') {
    const nested = namedChildren(node).map(convertExpression)
    return {
      type: 'BinaryExpression',
      value: text,
      loc,
      expressions: nested,
      operator: node.childForFieldName('operator')?.text,
    }
  }

  if (node.type === 'assignment_expression') {
    const left = node.childForFieldName('left')
    const right = node.childForFieldName('right')
    return {
      type: 'AssignmentExpression',
      id: left
        ? { type: 'Identifier', name: left.text }
        : { type: 'Identifier', name: '?' },
      init: right ? convertExpression(right) : undefined,
      value: text,
      loc,
    }
  }

  const nested = namedChildren(node).map(convertExpression)
  return {
    type: 'Literal',
    value: text,
    loc,
    ...(nested.length > 0 ? { expressions: nested } : {}),
  }
}

function convertVariableDeclarators(
  declaratorList: Parser.SyntaxNode | null,
  loc: NonNullable<ASTNode['loc']>
): ASTNode[] {
  if (!declaratorList) return []
  const out: ASTNode[] = []
  for (const d of namedChildren(declaratorList)) {
    if (d.type !== 'variable_declarator') continue
    const name = d.childForFieldName('name')
    const value = d.childForFieldName('value')
    if (!name) continue
    out.push({
      type: 'VariableDeclaration',
      id: { type: 'Identifier', name: name.text },
      init: value ? convertExpression(value) : undefined,
      loc: locOf(d) || loc,
    })
  }
  return out
}

function convertNode(node: Parser.SyntaxNode): ASTNode[] {
  const loc = locOf(node)

  if (
    node.type === 'local_variable_declaration' ||
    node.type === 'field_declaration'
  ) {
    const declarators = node.childForFieldName('declarator')
    // Some grammar versions use multiple declarator children without field
    const fromField = convertVariableDeclarators(declarators, loc)
    if (fromField.length > 0) return fromField
    return convertVariableDeclarators(node, loc)
  }

  if (node.type === 'expression_statement') {
    const inner = node.namedChild(0)
    if (!inner) return []
    return [convertExpression(inner)]
  }

  if (
    node.type === 'method_declaration' ||
    node.type === 'constructor_declaration'
  ) {
    const nameNode = node.childForFieldName('name')
    const paramsNode = node.childForFieldName('parameters')
    const bodyNode = node.childForFieldName('body')
    const params: ASTNode[] = []
    if (paramsNode) {
      for (const p of namedChildren(paramsNode)) {
        if (p.type === 'formal_parameter' || p.type === 'spread_parameter') {
          const pname = p.childForFieldName('name')
          if (pname) params.push({ type: 'Identifier', name: pname.text })
        }
      }
    }
    return [
      {
        type: 'FunctionDeclaration',
        id: {
          type: 'Identifier',
          name: nameNode?.text || '<anonymous>',
        },
        params,
        body: bodyNode ? convertStatements(bodyNode) : [],
        loc,
      },
    ]
  }

  // class / interface / if / for / try / block: recurse
  return [
    {
      type: `JavaSyntax:${node.type}`,
      body: namedChildren(node).flatMap(convertNode),
      loc,
    },
  ]
}

function convertStatements(blockOrProgram: Parser.SyntaxNode): ASTNode[] {
  return namedChildren(blockOrProgram).flatMap(convertNode)
}

/**
 * Parse Java source into the shared ASTNode shape.
 */
export async function parseJavaToASTNode(code: string): Promise<ASTNode> {
  const lines = code.split(/\r?\n/)
  // The tree is freed (and a faulted parser replaced) inside withParsedTree;
  // convertStatements copies everything it needs into plain ASTNode objects.
  return withParsedTree(JAVA_GRAMMAR, code, root => {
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
