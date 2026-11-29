/**
 * Config-driven tree-sitter → shared ASTNode adapter for data-flow analysis.
 * Maps calls / functions / assignments into the four node kinds
 * data-flow-analyzer.ts dispatches on; everything else is a recursive passthrough.
 */

import type Parser from 'web-tree-sitter'
import { ASTNode } from '../types'
import { assertNoSyntaxGaps, locOf, namedChildren, withParsedTree } from './tree-sitter-loader'

export interface TreeSitterLangProfile {
  /** Display / passthrough prefix, e.g. 'Go' */
  label: string
  /** Vendored grammar file under wasm/ */
  grammarFile: string
  /** Node types treated as CallExpression */
  callTypes: string[]
  /** Node types treated as FunctionDeclaration */
  functionTypes: string[]
  /** Node types treated as VariableDeclaration / assignment */
  assignmentTypes: string[]
  /** Identifier-like leaf types */
  identifierTypes: string[]
}

export const GO_PROFILE: TreeSitterLangProfile = {
  label: 'Go',
  grammarFile: 'tree-sitter-go.wasm',
  callTypes: ['call_expression'],
  functionTypes: ['function_declaration', 'method_declaration'],
  assignmentTypes: [
    'short_var_declaration',
    'assignment_statement',
    'var_declaration',
  ],
  identifierTypes: ['identifier'],
}

export const PHP_PROFILE: TreeSitterLangProfile = {
  label: 'Php',
  grammarFile: 'tree-sitter-php.wasm',
  callTypes: [
    'function_call_expression',
    'member_call_expression',
    'scoped_call_expression',
    'nullsafe_member_call_expression',
  ],
  functionTypes: ['function_definition', 'method_declaration'],
  assignmentTypes: ['assignment_expression', 'augmented_assignment_expression'],
  identifierTypes: ['name', 'variable_name'],
}

export const RUBY_PROFILE: TreeSitterLangProfile = {
  label: 'Ruby',
  grammarFile: 'tree-sitter-ruby.wasm',
  callTypes: ['call', 'command', 'command_call'],
  functionTypes: ['method', 'singleton_method'],
  assignmentTypes: ['assignment', 'operator_assignment'],
  identifierTypes: ['identifier', 'constant'],
}

export const CSHARP_PROFILE: TreeSitterLangProfile = {
  label: 'CSharp',
  grammarFile: 'tree-sitter-c_sharp.wasm',
  callTypes: ['invocation_expression', 'object_creation_expression'],
  functionTypes: [
    'method_declaration',
    'local_function_statement',
    'constructor_declaration',
  ],
  assignmentTypes: [
    'assignment_expression',
    'variable_declaration',
    'local_declaration_statement',
  ],
  identifierTypes: ['identifier'],
}

export const RUST_PROFILE: TreeSitterLangProfile = {
  label: 'Rust',
  grammarFile: 'tree-sitter-rust.wasm',
  callTypes: [
    'call_expression',
    'macro_invocation',
    'scoped_identifier', // not a call; kept out — see convertExpression
  ].filter(t => t !== 'scoped_identifier'),
  functionTypes: ['function_item'],
  assignmentTypes: ['let_declaration', 'assignment_expression'],
  identifierTypes: ['identifier'],
}

function field(
  node: Parser.SyntaxNode,
  ...names: string[]
): Parser.SyntaxNode | null {
  for (const n of names) {
    const child = node.childForFieldName(n)
    if (child) return child
  }
  return null
}

function convertExpression(
  node: Parser.SyntaxNode,
  profile: TreeSitterLangProfile
): ASTNode {
  const loc = locOf(node)
  const text = node.text

  if (profile.callTypes.includes(node.type)) {
    const calleeNode =
      field(node, 'function', 'method', 'name') || node.namedChild(0)
    const argsNode = field(node, 'arguments', 'argument_list')
    return {
      type: 'CallExpression',
      callee: {
        type: 'Identifier',
        name: calleeNode?.text || text,
      },
      arguments: argsNode
        ? namedChildren(argsNode).map(c => convertExpression(c, profile))
        : [],
      value: text,
      loc,
    }
  }

  if (profile.identifierTypes.includes(node.type)) {
    return { type: 'Identifier', name: text, value: text, loc }
  }

  const nested = namedChildren(node).map(c => convertExpression(c, profile))
  return {
    type: 'Literal',
    value: text,
    loc,
    ...(nested.length > 0 ? { expressions: nested } : {}),
  }
}

function extractAssignment(
  node: Parser.SyntaxNode,
  profile: TreeSitterLangProfile
): ASTNode | null {
  const loc = locOf(node)
  const left =
    field(node, 'left', 'name') ||
    namedChildren(node).find(c => profile.identifierTypes.includes(c.type)) ||
    node.namedChild(0)
  const right =
    field(node, 'right', 'value', 'initializer') ||
    node.namedChild(node.namedChildCount > 1 ? 1 : 0)

  // C# local_declaration_statement wraps variable_declaration
  if (node.type === 'local_declaration_statement') {
    const inner = namedChildren(node).find(
      c => c.type === 'variable_declaration'
    )
    if (inner) return extractAssignment(inner, profile)
  }

  // C# / Go var declarations may have multiple declarators — take first name
  if (
    node.type === 'variable_declaration' ||
    node.type === 'var_declaration' ||
    node.type === 'let_declaration' ||
    node.type === 'short_var_declaration'
  ) {
    const nameNode =
      field(node, 'name') ||
      namedChildren(node).find(c => profile.identifierTypes.includes(c.type))
    const init =
      field(node, 'value', 'initializer') ||
      namedChildren(node).find(
        c =>
          !profile.identifierTypes.includes(c.type) &&
          c.type !== 'type_identifier' &&
          c.type !== 'primitive_type'
      )
    if (nameNode) {
      return {
        type: 'VariableDeclaration',
        id: { type: 'Identifier', name: nameNode.text },
        init: init ? convertExpression(init, profile) : undefined,
        loc,
      }
    }
  }

  if (left && profile.identifierTypes.includes(left.type)) {
    return {
      type: 'VariableDeclaration',
      id: { type: 'Identifier', name: left.text },
      init: right ? convertExpression(right, profile) : undefined,
      loc,
    }
  }

  // Non-identifier LHS — still surface RHS calls via passthrough
  return null
}

function convertNode(
  node: Parser.SyntaxNode,
  profile: TreeSitterLangProfile
): ASTNode[] {
  const loc = locOf(node)

  if (profile.assignmentTypes.includes(node.type)) {
    const assign = extractAssignment(node, profile)
    if (assign) return [assign]
    // Fall through so RHS calls are still found
  }

  if (profile.functionTypes.includes(node.type)) {
    const nameNode =
      field(node, 'name') ||
      namedChildren(node).find(c => profile.identifierTypes.includes(c.type))
    const paramsNode = field(node, 'parameters', 'parameter_list')
    const bodyNode = field(node, 'body', 'block')
    return [
      {
        type: 'FunctionDeclaration',
        id: {
          type: 'Identifier',
          name: nameNode?.text || '<anonymous>',
        },
        params: paramsNode
          ? namedChildren(paramsNode)
              .flatMap(p =>
                profile.identifierTypes.includes(p.type)
                  ? [p]
                  : namedChildren(p).filter(c =>
                      profile.identifierTypes.includes(c.type)
                    )
              )
              .map(p => ({ type: 'Identifier', name: p.text }))
          : [],
        body: bodyNode
          ? namedChildren(bodyNode).flatMap(c => convertNode(c, profile))
          : namedChildren(node).flatMap(c => convertNode(c, profile)),
        loc,
      },
    ]
  }

  if (profile.callTypes.includes(node.type)) {
    return [convertExpression(node, profile)]
  }

  // expression_statement / expression_statement wrappers
  if (node.type === 'expression_statement' || node.type === 'expression_list') {
    return namedChildren(node).flatMap(c => convertNode(c, profile))
  }

  return [
    {
      type: `${profile.label}Syntax:${node.type}`,
      body: namedChildren(node).flatMap(c => convertNode(c, profile)),
      loc,
    },
  ]
}

export async function parseWithTreeSitterProfile(
  code: string,
  profile: TreeSitterLangProfile
): Promise<ASTNode> {
  const lines = code.split('\n')
  return withParsedTree(profile.grammarFile, code, root => {
    assertNoSyntaxGaps(root)
    return {
    type: 'Program',
    body: namedChildren(root).flatMap(c => convertNode(c, profile)),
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

export async function parseGoToASTNode(code: string): Promise<ASTNode> {
  return parseWithTreeSitterProfile(code, GO_PROFILE)
}

export async function parsePhpToASTNode(code: string): Promise<ASTNode> {
  return parseWithTreeSitterProfile(code, PHP_PROFILE)
}

export async function parseRubyToASTNode(code: string): Promise<ASTNode> {
  return parseWithTreeSitterProfile(code, RUBY_PROFILE)
}

export async function parseCSharpToASTNode(code: string): Promise<ASTNode> {
  return parseWithTreeSitterProfile(code, CSHARP_PROFILE)
}

export async function parseRustToASTNode(code: string): Promise<ASTNode> {
  return parseWithTreeSitterProfile(code, RUST_PROFILE)
}
