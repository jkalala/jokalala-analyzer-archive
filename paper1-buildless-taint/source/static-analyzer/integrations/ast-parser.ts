/**
 * AST Parser for Code Analysis
 *
 * Provides Abstract Syntax Tree parsing for more accurate code analysis.
 * Currently uses simple regex-based parsing as a lightweight alternative.
 * Can be extended with full AST parsers (@babel/parser, acorn) when needed.
 */

export interface ASTNode {
  type: string
  value?: string
  children?: ASTNode[]
  start: number
  end: number
  line?: number
  column?: number
}

export interface SQLQueryInfo {
  query: string
  isSafe: boolean
  isDynamic: boolean
  variables: string[]
  start: number
  end: number
  line: number
  confidence: number
  reason: string
}

/**
 * Analyze SQL queries in code for injection vulnerabilities
 */
export class SQLQueryAnalyzer {
  /**
   * Extract and analyze SQL queries from JavaScript/TypeScript code
   */
  analyzeSQLQueries(code: string, language: string): SQLQueryInfo[] {
    const queries: SQLQueryInfo[] = []
    const lines = code.split('\n')

    // Pattern 1: Detect template literals with SQL keywords
    const templateLiteralPattern = /`([^`]*(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)[^`]*)`/gi
    let match

    while ((match = templateLiteralPattern.exec(code)) !== null) {
      const query = match[1]
      const start = match.index
      const end = start + match[0].length
      const line = this.getLineNumber(code, start)

      // Check if query uses variable interpolation
      const hasInterpolation = /\$\{[^}]+\}/.test(query)
      const variables = this.extractTemplateVariables(query)

      // Safe if no interpolation or uses parameterized format
      const isSafe = !hasInterpolation || this.isParameterized(code, start, end)

      queries.push({
        query,
        isSafe,
        isDynamic: hasInterpolation,
        variables,
        start,
        end,
        line,
        confidence: hasInterpolation ? 0.9 : 0.7,
        reason: hasInterpolation
          ? isSafe
            ? 'Uses template literal but appears parameterized'
            : 'Template literal with variable interpolation - potential SQL injection'
          : 'Static SQL query',
      })
    }

    // Pattern 2: Detect string concatenation with SQL keywords
    const concatenationPattern = /(['"])([^'"]*(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)[^'"]*)\1\s*\+\s*(\w+)/gi

    while ((match = concatenationPattern.exec(code)) !== null) {
      const query = match[2]
      const variable = match[3]
      const start = match.index
      const end = start + match[0].length
      const line = this.getLineNumber(code, start)

      queries.push({
        query,
        isSafe: false,
        isDynamic: true,
        variables: [variable],
        start,
        end,
        line,
        confidence: 0.95,
        reason: `String concatenation with variable "${variable}" - high risk SQL injection`,
      })
    }

    // Pattern 3: Detect Python f-strings
    if (language === 'python') {
      const fstringPattern = /f(['"])([^'"]*(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)[^'"]*)\1/gi

      while ((match = fstringPattern.exec(code)) !== null) {
        const query = match[2]
        const start = match.index
        const end = start + match[0].length
        const line = this.getLineNumber(code, start)
        const variables = this.extractPythonFStringVariables(query)

        queries.push({
          query,
          isSafe: false,
          isDynamic: true,
          variables,
          start,
          end,
          line,
          confidence: 0.95,
          reason: 'Python f-string with SQL query - potential SQL injection',
        })
      }
    }

    return queries
  }

  /**
   * Check if code uses parameterized queries
   */
  private isParameterized(code: string, start: number, end: number): boolean {
    // Look for safe patterns like db.query(query, [params])
    const contextStart = Math.max(0, start - 200)
    const contextEnd = Math.min(code.length, end + 200)
    const context = code.substring(contextStart, contextEnd)

    // Check for array parameter pattern
    if (/\[[^\]]*\]/.test(context)) {
      return true
    }

    // Check for ? placeholders
    if (/\?/.test(context)) {
      return true
    }

    // Check for PreparedStatement in Java
    if (/PreparedStatement|setString|setInt/.test(context)) {
      return true
    }

    return false
  }

  /**
   * Extract template literal variables
   */
  private extractTemplateVariables(template: string): string[] {
    const variables: string[] = []
    const pattern = /\$\{([^}]+)\}/g
    let match

    while ((match = pattern.exec(template)) !== null) {
      variables.push(match[1].trim())
    }

    return variables
  }

  /**
   * Extract Python f-string variables
   */
  private extractPythonFStringVariables(fstring: string): string[] {
    const variables: string[] = []
    const pattern = /\{([^}]+)\}/g
    let match

    while ((match = pattern.exec(fstring)) !== null) {
      variables.push(match[1].trim())
    }

    return variables
  }

  /**
   * Get line number from character position
   */
  private getLineNumber(code: string, position: number): number {
    return code.substring(0, position).split('\n').length
  }
}

/**
 * Generate parameterized query from unsafe query
 */
export function generateParameterizedQuery(
  queryInfo: SQLQueryInfo,
  language: string
): { fixedCode: string; imports: string[]; confidence: number } {
  const { query, variables } = queryInfo
  const imports: string[] = []
  let fixedCode = ''
  let confidence = 0.8

  if (['javascript', 'typescript'].includes(language)) {
    // Replace template literal interpolation with placeholders
    let parameterizedQuery = query
    const params: string[] = []

    variables.forEach((variable, index) => {
      parameterizedQuery = parameterizedQuery.replace(
        new RegExp(`\\$\\{${variable.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\}`, 'g'),
        '?'
      )
      params.push(variable)
    })

    fixedCode = `'${parameterizedQuery}', [${params.join(', ')}]`
    confidence = 0.85
  } else if (language === 'python') {
    // Convert f-string to parameterized query
    let parameterizedQuery = query
    const params: string[] = []

    variables.forEach((variable) => {
      parameterizedQuery = parameterizedQuery.replace(
        new RegExp(`\\{${variable.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\}`, 'g'),
        '%s'
      )
      params.push(variable)
    })

    fixedCode = `"${parameterizedQuery}", (${params.join(', ')},)`
    confidence = 0.85
  } else if (language === 'java') {
    // Use PreparedStatement
    fixedCode = query.replace(/\+\s*(\w+)/g, '?')
    imports.push('import java.sql.PreparedStatement;')
    confidence = 0.75 // Lower confidence for Java as more context is needed
  }

  return { fixedCode, imports, confidence }
}
