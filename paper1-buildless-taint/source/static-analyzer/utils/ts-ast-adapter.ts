/**
 * TypeScript-compiler-backed AST adapter
 *
 * Converts a real `ts.SourceFile` into the `ASTNode { type, body, loc }`
 * shape that core/ast-analyzer.ts's regex-based `buildSimpleAST` used to
 * fabricate, so core/data-flow-analyzer.ts (the only consumer of this
 * shape) keeps working unmodified while JS/TS actually get parsed instead
 * of pattern-matched.
 *
 * Only four node kinds carry the specific type strings data-flow-analyzer.ts
 * dispatches on: VariableDeclaration, FunctionDeclaration,
 * AssignmentExpression, CallExpression. Every other TS construct (if/for/
 * while/try/class members/blocks/arrow bodies, ...) becomes a generic
 * passthrough node whose children are still recursively converted, so a
 * declaration/assignment/call nested inside any of those constructs is
 * still found - `traverse()` in ast-analyzer.ts walks `body` arrays and any
 * other object/array-valued property that carries a `.type`, at any depth.
 *
 * `init`/`right`/argument nodes always carry a `.value` string (the
 * initializer's raw source text) so the existing string-based "is this
 * assigned from another variable" checks in data-flow-analyzer.ts keep
 * working exactly as before, in addition to (when the initializer is
 * itself a call) carrying real `callee`/`arguments` so that nested call is
 * also discovered.
 */

import * as ts from 'typescript'
import { ASTNode } from '../types'

function locOf(
  node: ts.Node,
  sourceFile: ts.SourceFile
): NonNullable<ASTNode['loc']> {
  const start = sourceFile.getLineAndCharacterOfPosition(
    node.getStart(sourceFile)
  )
  const end = sourceFile.getLineAndCharacterOfPosition(node.getEnd())
  return {
    start: { line: start.line + 1, column: start.character },
    end: { line: end.line + 1, column: end.character },
  }
}

function convertExpression(
  expr: ts.Expression,
  sourceFile: ts.SourceFile
): ASTNode {
  const loc = locOf(expr, sourceFile)
  const text = expr.getText(sourceFile)

  if (ts.isCallExpression(expr)) {
    return {
      type: 'CallExpression',
      callee: { type: 'Identifier', name: expr.expression.getText(sourceFile) },
      arguments: expr.arguments.map(arg => convertExpression(arg, sourceFile)),
      value: text,
      loc,
    }
  }

  if (ts.isIdentifier(expr)) {
    return { type: 'Identifier', name: text, value: text, loc }
  }

  if (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) {
    return {
      type: 'FunctionDeclaration',
      id: {
        type: 'Identifier',
        name: expr.name?.getText(sourceFile) || '<anonymous>',
      },
      params: expr.parameters.map(p => ({
        type: 'Identifier',
        name: p.name.getText(sourceFile),
      })),
      body: ts.isBlock(expr.body)
        ? convertStatements(expr.body.statements, sourceFile)
        : [convertExpression(expr.body, sourceFile)],
      value: text,
      loc,
    }
  }

  // Fallback: literal-ish node. Still recurse into any nested expressions
  // (e.g. the `foo(b)` inside `a + foo(b)`) so calls buried in compound
  // expressions aren't lost, without duplicating them elsewhere in the tree.
  const nested: ASTNode[] = []
  ts.forEachChild(expr, child => {
    if (ts.isExpression(child)) {
      nested.push(convertExpression(child, sourceFile))
    }
  })

  return {
    type: 'Literal',
    value: text,
    loc,
    ...(nested.length > 0 ? { expressions: nested } : {}),
  }
}

function convertStatement(
  stmt: ts.Statement,
  sourceFile: ts.SourceFile
): ASTNode[] {
  const loc = locOf(stmt, sourceFile)

  if (ts.isVariableStatement(stmt)) {
    return stmt.declarationList.declarations
      .filter(decl => ts.isIdentifier(decl.name))
      .map(decl => ({
        type: 'VariableDeclaration',
        id: { type: 'Identifier', name: (decl.name as ts.Identifier).text },
        init: decl.initializer
          ? convertExpression(decl.initializer, sourceFile)
          : undefined,
        loc: locOf(decl, sourceFile),
      }))
  }

  if (ts.isFunctionDeclaration(stmt)) {
    return [
      {
        type: 'FunctionDeclaration',
        id: {
          type: 'Identifier',
          name: stmt.name?.getText(sourceFile) || '<anonymous>',
        },
        params: stmt.parameters.map(p => ({
          type: 'Identifier',
          name: p.name.getText(sourceFile),
        })),
        body: stmt.body
          ? convertStatements(stmt.body.statements, sourceFile)
          : [],
        loc,
      },
    ]
  }

  // X01: preserve if/else structure for constant-false dead-branch pruning
  if (ts.isIfStatement(stmt)) {
    const consequent: ASTNode[] = ts.isBlock(stmt.thenStatement)
      ? convertStatements(stmt.thenStatement.statements, sourceFile)
      : convertStatement(stmt.thenStatement, sourceFile)
    const alternate: ASTNode[] | undefined = stmt.elseStatement
      ? ts.isBlock(stmt.elseStatement)
        ? convertStatements(stmt.elseStatement.statements, sourceFile)
        : convertStatement(stmt.elseStatement, sourceFile)
      : undefined
    return [
      {
        type: 'IfStatement',
        test: convertExpression(stmt.expression, sourceFile),
        consequent,
        alternate,
        value: stmt.getText(sourceFile),
        loc,
      },
    ]
  }

  // P01: class methods → FunctionDeclaration so collectLocalFunctions finds them
  if (ts.isClassDeclaration(stmt)) {
    const members: ASTNode[] = []
    for (const member of stmt.members) {
      if (
        ts.isMethodDeclaration(member) &&
        member.name &&
        ts.isIdentifier(member.name)
      ) {
        members.push({
          type: 'FunctionDeclaration',
          id: { type: 'Identifier', name: member.name.text },
          params: member.parameters.map(p => ({
            type: 'Identifier',
            name: p.name.getText(sourceFile),
          })),
          body: member.body
            ? convertStatements(member.body.statements, sourceFile)
            : [],
          loc: locOf(member, sourceFile),
        })
      } else {
        ts.forEachChild(member, child => {
          if (ts.isStatement(child)) {
            members.push(...convertStatement(child, sourceFile))
          }
        })
      }
    }
    return [
      {
        type: 'Syntax:ClassDeclaration',
        body: members,
        loc,
      },
    ]
  }

  if (ts.isReturnStatement(stmt)) {
    return [
      {
        type: 'ReturnStatement',
        argument: stmt.expression
          ? convertExpression(stmt.expression, sourceFile)
          : undefined,
        value: stmt.getText(sourceFile),
        loc,
      },
    ]
  }

  if (ts.isExpressionStatement(stmt)) {
    const expr = stmt.expression
    if (
      ts.isBinaryExpression(expr) &&
      expr.operatorToken.kind === ts.SyntaxKind.EqualsToken
    ) {
      return [
        {
          type: 'AssignmentExpression',
          left: convertExpression(expr.left, sourceFile),
          right: convertExpression(expr.right, sourceFile),
          operator: '=',
          loc,
        },
      ]
    }
    return [convertExpression(expr, sourceFile)]
  }

  // Generic fallback for control-flow / blocks / classes / try-catch / etc:
  // recurse into every child statement/expression one level at a time so
  // nested declarations, assignments, and calls at any depth are still
  // discovered, even for constructs not specially modeled above.
  const children: ASTNode[] = []
  ts.forEachChild(stmt, child => {
    if (ts.isStatement(child)) {
      children.push(...convertStatement(child, sourceFile))
    } else if (ts.isExpression(child)) {
      children.push(convertExpression(child, sourceFile))
    } else {
      // e.g. catch clauses, case blocks, class members - walk one level
      // deeper to reach their statements.
      ts.forEachChild(child, grandchild => {
        if (ts.isStatement(grandchild)) {
          children.push(...convertStatement(grandchild, sourceFile))
        }
      })
    }
  })

  return [
    {
      type: `Syntax:${ts.SyntaxKind[stmt.kind]}`,
      body: children,
      loc,
    },
  ]
}

function convertStatements(
  statements: readonly ts.Statement[],
  sourceFile: ts.SourceFile
): ASTNode[] {
  const result: ASTNode[] = []
  for (const stmt of statements) {
    result.push(...convertStatement(stmt, sourceFile))
  }
  return result
}

/**
 * Parses JS/TS/JSX/TSX source into the ASTNode shape core/ast-analyzer.ts
 * and core/data-flow-analyzer.ts expect. `createSourceFile` never
 * type-checks, so it's equally valid for plain JavaScript.
 */
export function parseJsOrTsToASTNode(
  code: string,
  language: 'javascript' | 'typescript'
): ASTNode {
  const scriptKind =
    language === 'typescript' ? ts.ScriptKind.TSX : ts.ScriptKind.JSX
  const sourceFile = ts.createSourceFile(
    language === 'typescript' ? 'input.tsx' : 'input.jsx',
    code,
    ts.ScriptTarget.Latest,
    true,
    scriptKind
  )

  const lines = code.split('\n')
  return {
    type: 'Program',
    body: convertStatements(sourceFile.statements, sourceFile),
    loc: {
      start: { line: 1, column: 0 },
      end: {
        line: lines.length,
        column: lines[lines.length - 1]?.length || 0,
      },
    },
  }
}
