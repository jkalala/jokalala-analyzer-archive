/**
 * Code Snippet Formatter for Security Issues
 *
 * Extracts and formats code snippets around vulnerabilities with
 * syntax highlighting markers, line numbers, and context.
 */

import { CodeLocation, EnhancedSecurityIssue } from '../types'

/**
 * Formatted code snippet with context
 */
export interface FormattedSnippet {
  code: string
  startLine: number
  endLine: number
  highlightLine: number
  language: string
  contextLines: number
  syntaxHighlighting?: SyntaxHighlightToken[]
}

/**
 * Syntax highlighting token
 */
export interface SyntaxHighlightToken {
  type:
    | 'keyword'
    | 'string'
    | 'comment'
    | 'function'
    | 'variable'
    | 'operator'
    | 'number'
  value: string
  line: number
  column: number
}

/**
 * Snippet extraction options
 */
export interface SnippetOptions {
  contextLines?: number
  maxLines?: number
  includeLineNumbers?: boolean
  includeSyntaxHighlighting?: boolean
  highlightVulnerableLine?: boolean
  showColumnMarker?: boolean
}

/**
 * Default snippet options
 */
const DEFAULT_SNIPPET_OPTIONS: Required<SnippetOptions> = {
  contextLines: 3,
  maxLines: 15,
  includeLineNumbers: true,
  includeSyntaxHighlighting: false,
  highlightVulnerableLine: true,
  showColumnMarker: true,
}

/**
 * Formats code snippets for security issues
 */
export class CodeSnippetFormatter {
  /**
   * Extracts and formats a code snippet for a security issue
   */
  public extractSnippet(
    code: string,
    issue: EnhancedSecurityIssue,
    language: string,
    options: SnippetOptions = {}
  ): FormattedSnippet {
    const opts = { ...DEFAULT_SNIPPET_OPTIONS, ...options }
    const lines = code.split('\n')

    // Calculate snippet boundaries
    const { startLine, endLine } = this.calculateBoundaries(
      issue.line,
      lines.length,
      opts.contextLines,
      opts.maxLines
    )

    // Extract the snippet
    const snippetLines = lines.slice(startLine - 1, endLine)
    const snippetCode = snippetLines.join('\n')

    // Format with line numbers if requested
    const formattedCode = opts.includeLineNumbers
      ? this.addLineNumbers(
          snippetLines,
          startLine,
          issue.line,
          issue.column,
          opts
        )
      : snippetCode

    return {
      code: formattedCode,
      startLine,
      endLine,
      highlightLine: issue.line,
      language,
      contextLines: opts.contextLines,
      syntaxHighlighting: opts.includeSyntaxHighlighting
        ? this.generateSyntaxHighlighting(snippetCode, language)
        : undefined,
    }
  }

  /**
   * Formats multiple snippets for data flow visualization
   */
  public extractDataFlowSnippets(
    code: string,
    locations: CodeLocation[],
    language: string,
    options: SnippetOptions = {}
  ): FormattedSnippet[] {
    return locations.map(location => {
      const issue: EnhancedSecurityIssue = {
        type: 'data_flow',
        severity: 'medium',
        line: location.line,
        column: location.column,
        description: 'Data flow point',
        pattern: '',
        recommendation: '',
      }
      return this.extractSnippet(code, issue, language, options)
    })
  }

  /**
   * Formats a snippet with markdown syntax highlighting
   */
  public formatAsMarkdown(snippet: FormattedSnippet): string {
    return `\`\`\`${snippet.language}\n${snippet.code}\n\`\`\``
  }

  /**
   * Formats a snippet with HTML syntax highlighting
   */
  public formatAsHTML(snippet: FormattedSnippet): string {
    const lines = snippet.code.split('\n')
    const htmlLines = lines.map((line, index) => {
      const lineNumber = snippet.startLine + index
      const isHighlighted = lineNumber === snippet.highlightLine
      const className = isHighlighted ? 'highlighted-line' : ''

      return `<div class="code-line ${className}" data-line="${lineNumber}">
        <span class="line-number">${lineNumber}</span>
        <span class="line-content">${this.escapeHTML(line)}</span>
      </div>`
    })

    return `<div class="code-snippet" data-language="${snippet.language}">
      ${htmlLines.join('\n')}
    </div>`
  }

  /**
   * Formats a snippet with ANSI color codes for terminal output
   */
  public formatAsANSI(snippet: FormattedSnippet): string {
    const lines = snippet.code.split('\n')
    const coloredLines = lines.map((line, index) => {
      const lineNumber = snippet.startLine + index
      const isHighlighted = lineNumber === snippet.highlightLine

      // ANSI color codes
      const reset = '\x1b[0m'
      const gray = '\x1b[90m'
      const red = '\x1b[91m'
      const yellow = '\x1b[93m'

      const lineNumColor = isHighlighted ? red : gray
      const lineColor = isHighlighted ? yellow : reset

      return `${lineNumColor}${lineNumber.toString().padStart(4)}${reset} ${lineColor}${line}${reset}`
    })

    return coloredLines.join('\n')
  }

  /**
   * Calculates snippet boundaries with context
   */
  private calculateBoundaries(
    targetLine: number,
    totalLines: number,
    contextLines: number,
    maxLines: number
  ): { startLine: number; endLine: number } {
    let startLine = Math.max(1, targetLine - contextLines)
    let endLine = Math.min(totalLines, targetLine + contextLines)

    // Ensure we don't exceed maxLines
    const snippetSize = endLine - startLine + 1
    if (snippetSize > maxLines) {
      // Prefer showing more context before the issue
      const linesAfter = Math.floor(maxLines / 3)
      const linesBefore = maxLines - linesAfter - 1

      startLine = Math.max(1, targetLine - linesBefore)
      endLine = Math.min(totalLines, targetLine + linesAfter)
    }

    return { startLine, endLine }
  }

  /**
   * Adds line numbers and highlights to code
   */
  private addLineNumbers(
    lines: string[],
    startLine: number,
    highlightLine: number,
    highlightColumn: number,
    options: Required<SnippetOptions>
  ): string {
    const maxLineNumWidth = (startLine + lines.length - 1).toString().length

    return lines
      .map((line, index) => {
        const lineNumber = startLine + index
        const lineNumStr = lineNumber.toString().padStart(maxLineNumWidth)
        const isHighlighted = lineNumber === highlightLine

        let formattedLine = `${lineNumStr} | ${line}`

        // Add column marker if this is the highlighted line
        if (isHighlighted && options.showColumnMarker && highlightColumn > 0) {
          const markerLine =
            ' '.repeat(maxLineNumWidth + 3 + highlightColumn - 1) + '^'
          formattedLine += `\n${markerLine}`
        }

        // Add visual indicator for highlighted line
        if (isHighlighted && options.highlightVulnerableLine) {
          formattedLine = `> ${formattedLine}`
        } else {
          formattedLine = `  ${formattedLine}`
        }

        return formattedLine
      })
      .join('\n')
  }

  /**
   * Generates basic syntax highlighting tokens
   */
  private generateSyntaxHighlighting(
    code: string,
    language: string
  ): SyntaxHighlightToken[] {
    const tokens: SyntaxHighlightToken[] = []
    const lines = code.split('\n')

    // Basic keyword patterns by language
    const keywordPatterns = this.getKeywordPatterns(language)

    lines.forEach((line, lineIndex) => {
      // Match keywords
      keywordPatterns.keywords.forEach(keyword => {
        const regex = new RegExp(`\\b${keyword}\\b`, 'g')
        let match
        while ((match = regex.exec(line)) !== null) {
          tokens.push({
            type: 'keyword',
            value: match[0],
            line: lineIndex + 1,
            column: match.index + 1,
          })
        }
      })

      // Match strings
      const stringRegex = /(['"`])(?:(?=(\\?))\2.)*?\1/g
      let match
      while ((match = stringRegex.exec(line)) !== null) {
        tokens.push({
          type: 'string',
          value: match[0],
          line: lineIndex + 1,
          column: match.index + 1,
        })
      }

      // Match comments
      const commentRegex = this.getCommentPattern(language)
      if (commentRegex) {
        const commentMatch = line.match(commentRegex)
        if (commentMatch) {
          tokens.push({
            type: 'comment',
            value: commentMatch[0],
            line: lineIndex + 1,
            column: commentMatch.index! + 1,
          })
        }
      }

      // Match numbers
      const numberRegex = /\b\d+(\.\d+)?\b/g
      while ((match = numberRegex.exec(line)) !== null) {
        tokens.push({
          type: 'number',
          value: match[0],
          line: lineIndex + 1,
          column: match.index + 1,
        })
      }

      // Match function calls
      const functionRegex = /\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\(/g
      while ((match = functionRegex.exec(line)) !== null) {
        tokens.push({
          type: 'function',
          value: match[1],
          line: lineIndex + 1,
          column: match.index + 1,
        })
      }
    })

    return tokens
  }

  /**
   * Gets keyword patterns for a language
   */
  private getKeywordPatterns(language: string): { keywords: string[] } {
    const patterns: Record<string, { keywords: string[] }> = {
      javascript: {
        keywords: [
          'const',
          'let',
          'var',
          'function',
          'return',
          'if',
          'else',
          'for',
          'while',
          'do',
          'switch',
          'case',
          'break',
          'continue',
          'try',
          'catch',
          'finally',
          'throw',
          'async',
          'await',
          'class',
          'extends',
          'import',
          'export',
          'default',
          'new',
          'this',
          'super',
        ],
      },
      typescript: {
        keywords: [
          'const',
          'let',
          'var',
          'function',
          'return',
          'if',
          'else',
          'for',
          'while',
          'do',
          'switch',
          'case',
          'break',
          'continue',
          'try',
          'catch',
          'finally',
          'throw',
          'async',
          'await',
          'class',
          'extends',
          'import',
          'export',
          'default',
          'new',
          'this',
          'super',
          'interface',
          'type',
          'enum',
          'namespace',
          'public',
          'private',
          'protected',
          'readonly',
          'static',
        ],
      },
      python: {
        keywords: [
          'def',
          'class',
          'return',
          'if',
          'elif',
          'else',
          'for',
          'while',
          'break',
          'continue',
          'pass',
          'try',
          'except',
          'finally',
          'raise',
          'import',
          'from',
          'as',
          'with',
          'lambda',
          'yield',
          'async',
          'await',
          'True',
          'False',
          'None',
          'and',
          'or',
          'not',
          'in',
          'is',
        ],
      },
      java: {
        keywords: [
          'public',
          'private',
          'protected',
          'static',
          'final',
          'class',
          'interface',
          'extends',
          'implements',
          'return',
          'if',
          'else',
          'for',
          'while',
          'do',
          'switch',
          'case',
          'break',
          'continue',
          'try',
          'catch',
          'finally',
          'throw',
          'throws',
          'new',
          'this',
          'super',
          'void',
          'int',
          'String',
          'boolean',
          'true',
          'false',
        ],
      },
      php: {
        keywords: [
          'function',
          'return',
          'if',
          'else',
          'elseif',
          'for',
          'foreach',
          'while',
          'do',
          'switch',
          'case',
          'break',
          'continue',
          'try',
          'catch',
          'finally',
          'throw',
          'class',
          'extends',
          'implements',
          'public',
          'private',
          'protected',
          'static',
          'new',
          'this',
          'true',
          'false',
          'null',
          'echo',
          'print',
          'require',
          'include',
        ],
      },
    }

    return patterns[language.toLowerCase()] || { keywords: [] }
  }

  /**
   * Gets comment pattern for a language
   */
  private getCommentPattern(language: string): RegExp | null {
    const patterns: Record<string, RegExp> = {
      javascript: /\/\/.*$/,
      typescript: /\/\/.*$/,
      python: /#.*$/,
      java: /\/\/.*$/,
      php: /\/\/.*$/,
    }

    return patterns[language.toLowerCase()] || null
  }

  /**
   * Escapes HTML special characters
   */
  private escapeHTML(text: string): string {
    const htmlEscapes: Record<string, string> = {
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    }

    return text.replace(/[&<>"']/g, char => htmlEscapes[char])
  }

  /**
   * Creates a diff-style snippet showing vulnerable vs secure code
   */
  public createDiffSnippet(
    vulnerableCode: string,
    secureCode: string,
    language: string
  ): string {
    const vulnerableLines = vulnerableCode.split('\n')
    const secureLines = secureCode.split('\n')

    let diff = `\`\`\`diff\n`

    // Show vulnerable code with - prefix
    vulnerableLines.forEach(line => {
      diff += `- ${line}\n`
    })

    diff += '\n'

    // Show secure code with + prefix
    secureLines.forEach(line => {
      diff += `+ ${line}\n`
    })

    diff += '```'

    return diff
  }

  /**
   * Creates a side-by-side comparison snippet
   */
  public createComparisonSnippet(
    vulnerableCode: string,
    secureCode: string,
    language: string
  ): string {
    const vulnerableLines = vulnerableCode.split('\n')
    const secureLines = secureCode.split('\n')
    const maxLines = Math.max(vulnerableLines.length, secureLines.length)

    let comparison =
      '┌─ Vulnerable ─────────────────┬─ Secure ──────────────────────┐\n'

    for (let i = 0; i < maxLines; i++) {
      const vulnLine = vulnerableLines[i] || ''
      const secureLine = secureLines[i] || ''

      comparison += `│ ${vulnLine.padEnd(28)} │ ${secureLine.padEnd(28)} │\n`
    }

    comparison +=
      '└──────────────────────────────┴───────────────────────────────┘'

    return comparison
  }

  /**
   * Extracts a snippet with data flow path visualization
   */
  public extractDataFlowVisualization(
    code: string,
    dataFlowPath: CodeLocation[],
    language: string
  ): string {
    const lines = code.split('\n')
    const minLine = Math.min(...dataFlowPath.map(loc => loc.line))
    const maxLine = Math.max(...dataFlowPath.map(loc => loc.line))

    const startLine = Math.max(1, minLine - 2)
    const endLine = Math.min(lines.length, maxLine + 2)

    const snippetLines = lines.slice(startLine - 1, endLine)
    const maxLineNumWidth = endLine.toString().length

    let visualization = `Data Flow Path:\n\n`

    snippetLines.forEach((line, index) => {
      const lineNumber = startLine + index
      const lineNumStr = lineNumber.toString().padStart(maxLineNumWidth)

      // Check if this line is in the data flow path
      const pathIndex = dataFlowPath.findIndex(loc => loc.line === lineNumber)
      const isInPath = pathIndex !== -1

      if (isInPath) {
        const marker =
          pathIndex === 0
            ? '→ SOURCE'
            : pathIndex === dataFlowPath.length - 1
              ? '→ SINK'
              : `→ STEP ${pathIndex}`
        visualization += `${lineNumStr} | ${line}  ${marker}\n`
      } else {
        visualization += `${lineNumStr} | ${line}\n`
      }
    })

    return visualization
  }
}

// Export singleton instance
export const codeSnippetFormatter = new CodeSnippetFormatter()
