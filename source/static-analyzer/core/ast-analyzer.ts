/**
 * AST Analyzer - Abstract Syntax Tree parsing and analysis
 *
 * Provides AST parsing infrastructure for JavaScript/TypeScript, Python, Java,
 * Go, PHP, Ruby, C#, and Rust with error handling and traversal capabilities.
 *
 * JavaScript/TypeScript are parsed with the real TypeScript compiler API
 * (`typescript`, already a project dependency - createSourceFile only
 * parses, it never type-checks, so it accepts plain JS/JSX/TSX too). Python
 * and Java use WASM tree-sitter grammars (shared vendored runtime). Go / PHP /
 * Ruby / C# / Rust use the shared tree-sitter data-flow adapter
 * (../utils/tree-sitter-dataflow-adapter.ts).
 */

import { ASTVisitor, IASTAnalyzer, NodePattern } from '../interfaces'
import { ASTNode } from '../types'
import { parseJsOrTsToASTNode } from '../utils/ts-ast-adapter'
import { parsePythonToASTNode } from '../utils/python-ast-adapter'
import { parseJavaToASTNode } from '../utils/java-ast-adapter'
import {
  parseCSharpToASTNode,
  parseGoToASTNode,
  parsePhpToASTNode,
  parseRubyToASTNode,
  parseRustToASTNode,
} from '../utils/tree-sitter-dataflow-adapter'

/**
 * Parse error thrown when code cannot be parsed
 */
export class ParseError extends Error {
  constructor(
    message: string,
    public language: string,
    public line?: number,
    public column?: number,
    /** Set when tree-sitter recovered a tree that still has ERROR/MISSING nodes. */
    public syntaxGapCount?: number
  ) {
    super(message)
    this.name = 'ParseError'
  }
}

function asSyntaxGap(error: unknown): number | undefined {
  if (!error || typeof error !== 'object') return undefined
  const count = (error as { parseErrorCount?: unknown }).parseErrorCount
  return typeof count === 'number' && count > 0 ? count : undefined
}

/**
 * Languages with a real grammar-backed AST (not regex fabrication).
 */
export const FULLY_PARSED_LANGUAGES = [
  'javascript',
  'typescript',
  'python',
  'java',
  'go',
  'php',
  'ruby',
  'csharp',
  'rust',
] as const

export type FullyParsedLanguage = (typeof FULLY_PARSED_LANGUAGES)[number]

/**
 * AST Analyzer implementation
 * Parses code into Abstract Syntax Trees for multiple languages
 */
export class ASTAnalyzer implements IASTAnalyzer {
  private parsers: Map<string, (code: string) => ASTNode | Promise<ASTNode>>

  constructor() {
    this.parsers = new Map()
    this.initializeParsers()
  }

  /**
   * Initialize language-specific parsers
   */
  private initializeParsers(): void {
    this.parsers.set('javascript', this.parseJavaScript.bind(this))
    this.parsers.set('typescript', this.parseTypeScript.bind(this))
    this.parsers.set('python', this.parsePython.bind(this))
    this.parsers.set('java', this.parseJava.bind(this))
    this.parsers.set('go', this.parseGo.bind(this))
    this.parsers.set('php', this.parsePhp.bind(this))
    this.parsers.set('ruby', this.parseRuby.bind(this))
    this.parsers.set('csharp', this.parseCSharp.bind(this))
    this.parsers.set('c#', this.parseCSharp.bind(this))
    this.parsers.set('rust', this.parseRust.bind(this))
  }

  /**
   * Parse code into an AST
   */
  async parse(code: string, language: string): Promise<ASTNode> {
    const normalizedLang = language.toLowerCase()
    const parser = this.parsers.get(normalizedLang)

    if (!parser) {
      throw new ParseError(`Unsupported language: ${language}`, language)
    }

    try {
      return await parser(code)
    } catch (error) {
      if (error instanceof ParseError) {
        throw error
      }
      throw new ParseError(
        `Failed to parse ${language} code: ${error instanceof Error ? error.message : String(error)}`,
        language
      )
    }
  }

  /**
   * Parse JavaScript code with the TypeScript compiler's parser (accepts
   * plain JS - createSourceFile never type-checks).
   */
  private parseJavaScript(code: string): ASTNode {
    try {
      return parseJsOrTsToASTNode(code, 'javascript')
    } catch (error) {
      throw new ParseError(
        `JavaScript parse error: ${error instanceof Error ? error.message : String(error)}`,
        'javascript'
      )
    }
  }

  /**
   * Parse TypeScript code with the real TypeScript compiler API.
   */
  private parseTypeScript(code: string): ASTNode {
    try {
      return parseJsOrTsToASTNode(code, 'typescript')
    } catch (error) {
      throw new ParseError(
        `TypeScript parse error: ${error instanceof Error ? error.message : String(error)}`,
        'typescript'
      )
    }
  }

  /**
   * Parse Python code with a real WASM tree-sitter grammar.
   */
  private async parsePython(code: string): Promise<ASTNode> {
    try {
      return await parsePythonToASTNode(code)
    } catch (error) {
      throw new ParseError(
        `Python parse error: ${error instanceof Error ? error.message : String(error)}`,
        'python',
        undefined,
        undefined,
        asSyntaxGap(error)
      )
    }
  }

  /**
   * Parse Java code with a real WASM tree-sitter grammar.
   */
  private async parseJava(code: string): Promise<ASTNode> {
    try {
      return await parseJavaToASTNode(code)
    } catch (error) {
      throw new ParseError(
        `Java parse error: ${error instanceof Error ? error.message : String(error)}`,
        'java',
        undefined,
        undefined,
        asSyntaxGap(error)
      )
    }
  }

  private async parseGo(code: string): Promise<ASTNode> {
    try {
      return await parseGoToASTNode(code)
    } catch (error) {
      throw new ParseError(
        `Go parse error: ${error instanceof Error ? error.message : String(error)}`,
        'go',
        undefined,
        undefined,
        asSyntaxGap(error)
      )
    }
  }

  private async parsePhp(code: string): Promise<ASTNode> {
    try {
      return await parsePhpToASTNode(code)
    } catch (error) {
      throw new ParseError(
        `PHP parse error: ${error instanceof Error ? error.message : String(error)}`,
        'php',
        undefined,
        undefined,
        asSyntaxGap(error)
      )
    }
  }

  private async parseRuby(code: string): Promise<ASTNode> {
    try {
      return await parseRubyToASTNode(code)
    } catch (error) {
      throw new ParseError(
        `Ruby parse error: ${error instanceof Error ? error.message : String(error)}`,
        'ruby',
        undefined,
        undefined,
        asSyntaxGap(error)
      )
    }
  }

  private async parseCSharp(code: string): Promise<ASTNode> {
    try {
      return await parseCSharpToASTNode(code)
    } catch (error) {
      throw new ParseError(
        `C# parse error: ${error instanceof Error ? error.message : String(error)}`,
        'csharp',
        undefined,
        undefined,
        asSyntaxGap(error)
      )
    }
  }

  private async parseRust(code: string): Promise<ASTNode> {
    try {
      return await parseRustToASTNode(code)
    } catch (error) {
      throw new ParseError(
        `Rust parse error: ${error instanceof Error ? error.message : String(error)}`,
        'rust',
        undefined,
        undefined,
        asSyntaxGap(error)
      )
    }
  }

  /**
   * Build a simple AST from code using regex patterns.
   * Legacy fallback — prefer grammar parsers via parse().
   */
  private buildSimpleAST(code: string, language: string): ASTNode {
    const lines = code.split('\n')
    const root: ASTNode = {
      type: 'Program',
      body: [],
      loc: {
        start: { line: 1, column: 0 },
        end: {
          line: lines.length,
          column: lines[lines.length - 1]?.length || 0,
        },
      },
    }

    // Extract variable declarations
    const varDeclarations = this.extractVariableDeclarations(code, language)

    // Extract function declarations
    const funcDeclarations = this.extractFunctionDeclarations(code, language)

    // Extract assignments
    const assignments = this.extractAssignments(code, language)

    // Extract function calls
    const functionCalls = this.extractFunctionCalls(code, language)

    root.body = [
      ...varDeclarations,
      ...funcDeclarations,
      ...assignments,
      ...functionCalls,
    ]

    return root
  }

  /**
   * Extract variable declarations from code
   */
  private extractVariableDeclarations(
    code: string,
    language: string
  ): ASTNode[] {
    const declarations: ASTNode[] = []

    let patterns: RegExp[]
    if (language === 'python') {
      patterns = [/^(\w+)\s*=\s*(.+)/gm]
    } else if (language === 'java') {
      patterns = [
        /(?:int|String|boolean|double|float|long)\s+(\w+)\s*=\s*(.+)/g,
      ]
    } else {
      return declarations
    }

    patterns.forEach(pattern => {
      let match
      while ((match = pattern.exec(code)) !== null) {
        const lineNum = code.substring(0, match.index).split('\n').length
        declarations.push({
          type: 'VariableDeclaration',
          id: { type: 'Identifier', name: match[1] },
          init: { type: 'Literal', value: match[2]?.trim() },
          loc: {
            start: {
              line: lineNum,
              column: match.index - code.lastIndexOf('\n', match.index) - 1,
            },
            end: {
              line: lineNum,
              column:
                match.index +
                match[0].length -
                code.lastIndexOf('\n', match.index) -
                1,
            },
          },
        })
      }
    })

    return declarations
  }

  /**
   * Extract function declarations from code
   */
  private extractFunctionDeclarations(
    code: string,
    language: string
  ): ASTNode[] {
    const declarations: ASTNode[] = []

    let patterns: RegExp[]
    if (language === 'python') {
      patterns = [/def\s+(\w+)\s*\(([^)]*)\)/g]
    } else if (language === 'java') {
      patterns = [
        /(?:public|private|protected)?\s*(?:static)?\s*\w+\s+(\w+)\s*\(([^)]*)\)/g,
      ]
    } else {
      return declarations
    }

    patterns.forEach(pattern => {
      let match
      while ((match = pattern.exec(code)) !== null) {
        const lineNum = code.substring(0, match.index).split('\n').length
        declarations.push({
          type: 'FunctionDeclaration',
          id: { type: 'Identifier', name: match[1] },
          params:
            match[2]?.split(',').map(p => ({
              type: 'Identifier',
              name: p.trim(),
            })) || [],
          loc: {
            start: {
              line: lineNum,
              column: match.index - code.lastIndexOf('\n', match.index) - 1,
            },
            end: {
              line: lineNum,
              column:
                match.index +
                match[0].length -
                code.lastIndexOf('\n', match.index) -
                1,
            },
          },
        })
      }
    })

    return declarations
  }

  /**
   * Extract assignments from code
   */
  private extractAssignments(code: string, language: string): ASTNode[] {
    const assignments: ASTNode[] = []

    let patterns: RegExp[]
    if (language === 'python') {
      patterns = [/(\w+)\s*=\s*(.+)/g]
    } else if (language === 'java') {
      patterns = [/(\w+)\s*=\s*([^;]+)/g]
    } else {
      return assignments
    }

    patterns.forEach(pattern => {
      let match
      while ((match = pattern.exec(code)) !== null) {
        // Skip variable declarations (already captured)
        if (
          code
            .substring(Math.max(0, match.index - 10), match.index)
            .match(
              /(?:const|let|var|int|String|boolean|double|float|long|def)\s*$/
            )
        ) {
          continue
        }

        const lineNum = code.substring(0, match.index).split('\n').length
        assignments.push({
          type: 'AssignmentExpression',
          left: { type: 'Identifier', name: match[1] },
          right: { type: 'Literal', value: match[2]?.trim() },
          operator: '=',
          loc: {
            start: {
              line: lineNum,
              column: match.index - code.lastIndexOf('\n', match.index) - 1,
            },
            end: {
              line: lineNum,
              column:
                match.index +
                match[0].length -
                code.lastIndexOf('\n', match.index) -
                1,
            },
          },
        })
      }
    })

    return assignments
  }

  /**
   * Extract function calls from code
   */
  private extractFunctionCalls(code: string, language: string): ASTNode[] {
    const calls: ASTNode[] = []

    const pattern = /(\w+(?:\.\w+)*)\s*\(([^)]*)\)/g
    let match

    while ((match = pattern.exec(code)) !== null) {
      const lineNum = code.substring(0, match.index).split('\n').length

      // Skip function declarations
      if (
        code
          .substring(Math.max(0, match.index - 20), match.index)
          .match(/(?:function|def|public|private|protected)\s+$/)
      ) {
        continue
      }

      calls.push({
        type: 'CallExpression',
        callee: { type: 'Identifier', name: match[1] },
        arguments:
          match[2]?.split(',').map(arg => ({
            type: 'Literal',
            value: arg.trim(),
          })) || [],
        loc: {
          start: {
            line: lineNum,
            column: match.index - code.lastIndexOf('\n', match.index) - 1,
          },
          end: {
            line: lineNum,
            column:
              match.index +
              match[0].length -
              code.lastIndexOf('\n', match.index) -
              1,
          },
        },
      })
    }

    return calls
  }

  /**
   * Traverse the AST with visitor pattern
   */
  traverse(node: ASTNode, visitor: ASTVisitor): void {
    // Call enter callback
    if (visitor.enter) {
      const shouldContinue = visitor.enter(node)
      if (shouldContinue === false) {
        return
      }
    }

    // Call type-specific callback
    if (visitor[node.type]) {
      const callback = visitor[node.type]
      if (typeof callback === 'function') {
        const shouldContinue = callback(node)
        if (shouldContinue === false) {
          return
        }
      }
    }

    // Traverse children
    if (Array.isArray(node.body)) {
      for (const child of node.body) {
        if (child && typeof child === 'object') {
          this.traverse(child as ASTNode, visitor)
        }
      }
    }

    // Traverse other child properties
    for (const key of Object.keys(node)) {
      if (key === 'body' || key === 'type' || key === 'loc') continue

      const value = node[key]
      if (value && typeof value === 'object') {
        if (Array.isArray(value)) {
          for (const item of value) {
            if (item && typeof item === 'object') {
              this.traverse(item as ASTNode, visitor)
            }
          }
        } else if ('type' in value) {
          this.traverse(value as ASTNode, visitor)
        }
      }
    }

    // Call exit callback
    if (visitor.exit) {
      visitor.exit(node)
    }
  }

  /**
   * Find nodes matching a pattern
   */
  findNodes(node: ASTNode, pattern: NodePattern): ASTNode[] {
    const matches: ASTNode[] = []

    this.traverse(node, {
      enter: currentNode => {
        if (this.matchesPattern(currentNode, pattern)) {
          matches.push(currentNode)
        }
      },
    })

    return matches
  }

  /**
   * Check if a node matches a pattern
   */
  private matchesPattern(node: ASTNode, pattern: NodePattern): boolean {
    // Check type
    if (pattern.type && node.type !== pattern.type) {
      return false
    }

    // Check properties
    if (pattern.properties) {
      for (const [key, value] of Object.entries(pattern.properties)) {
        if (node[key] !== value) {
          return false
        }
      }
    }

    // Check children (simplified)
    if (pattern.children && Array.isArray(node.body)) {
      if (pattern.children.length !== node.body.length) {
        return false
      }
    }

    return true
  }

  /**
   * Extract security-relevant patterns from AST
   */
  extractPatterns(node: ASTNode): any {
    const patterns = {
      variableDeclarations: 0,
      functionDeclarations: 0,
      assignments: 0,
      functionCalls: 0,
      dangerousFunctions: [] as string[],
    }

    this.traverse(node, {
      VariableDeclaration: () => {
        patterns.variableDeclarations++
      },
      FunctionDeclaration: () => {
        patterns.functionDeclarations++
      },
      AssignmentExpression: () => {
        patterns.assignments++
      },
      CallExpression: callNode => {
        patterns.functionCalls++

        // Check for dangerous functions
        const callee = (callNode as any).callee
        if (callee && callee.name) {
          const dangerousFuncs = [
            'eval',
            'exec',
            'system',
            'innerHTML',
            'document.write',
          ]
          if (dangerousFuncs.some(df => callee.name.includes(df))) {
            patterns.dangerousFunctions.push(callee.name)
          }
        }
      },
    })

    return patterns
  }
}
