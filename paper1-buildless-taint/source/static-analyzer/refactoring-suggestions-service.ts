/**
 * Automatic Refactoring Suggestions Service
 *
 * Provides intelligent code refactoring recommendations based on
 * architectural analysis, SOLID principles, and best practices.
 *
 * Key Features:
 * - God function detection and splitting suggestions
 * - Dependency injection patterns
 * - SOLID principle violations
 * - Architectural improvement diagrams
 * - Code complexity reduction
 */

import { EnhancedSecurityIssue, Severity } from './types'

/**
 * Refactoring suggestion types
 */
export type RefactoringType =
  | 'extract_method'
  | 'extract_class'
  | 'dependency_injection'
  | 'factory_pattern'
  | 'strategy_pattern'
  | 'single_responsibility'
  | 'interface_segregation'
  | 'reduce_complexity'
  | 'remove_duplication'
  | 'modularize'

/**
 * SOLID principle violation types
 */
export type SolidViolation =
  | 'single_responsibility'
  | 'open_closed'
  | 'liskov_substitution'
  | 'interface_segregation'
  | 'dependency_inversion'

/**
 * Code smell detection
 */
export interface CodeSmell {
  type: string
  severity: 'critical' | 'major' | 'minor'
  location: {
    file?: string
    line: number
    column: number
    endLine?: number
  }
  description: string
  codeSnippet: string
}

/**
 * Refactoring step
 */
export interface RefactoringStep {
  order: number
  action: string
  description: string
  beforeCode?: string
  afterCode?: string
  affectedFiles?: string[]
  estimatedEffort: 'low' | 'medium' | 'high'
}

/**
 * Refactoring suggestion
 */
export interface RefactoringSuggestion {
  id: string
  type: RefactoringType
  title: string
  description: string
  rationale: string
  impact: {
    maintainability: number // 0-10 improvement
    readability: number
    testability: number
    security: number
  }
  codeSmells: CodeSmell[]
  steps: RefactoringStep[]
  solidViolations?: SolidViolation[]
  estimatedEffort: 'low' | 'medium' | 'high'
  priority: number // 1-10
  beforeDiagram?: string // ASCII or mermaid diagram
  afterDiagram?: string
}

/**
 * Function complexity analysis
 */
interface FunctionComplexity {
  name: string
  lines: number
  cyclomaticComplexity: number
  parameters: number
  dependencies: string[]
  responsibilities: string[]
  isGodFunction: boolean
}

/**
 * Refactoring Suggestions Service
 */
export class RefactoringSuggestionsService {
  /**
   * Thresholds for detecting issues
   */
  private readonly thresholds = {
    maxFunctionLines: 50,
    maxCyclomaticComplexity: 10,
    maxParameters: 5,
    maxDependencies: 7,
    maxClassMethods: 20,
    maxClassLines: 300,
    maxFileLines: 500,
  }

  /**
   * Analyze code and generate refactoring suggestions
   */
  analyzeAndSuggest(
    code: string,
    language: string,
    issues: EnhancedSecurityIssue[]
  ): RefactoringSuggestion[] {
    const suggestions: RefactoringSuggestion[] = []

    // Detect god functions
    const godFunctions = this.detectGodFunctions(code, language)
    for (const func of godFunctions) {
      suggestions.push(this.generateGodFunctionSuggestion(func, language))
    }

    // Detect missing dependency injection
    const diSuggestions = this.detectDependencyInjectionOpportunities(code, language)
    suggestions.push(...diSuggestions)

    // Detect SOLID violations from security issues
    const solidViolations = this.detectSolidViolationsFromIssues(issues)
    suggestions.push(...solidViolations)

    // Detect code duplication patterns
    const duplicationSuggestions = this.detectDuplicationPatterns(code, language)
    suggestions.push(...duplicationSuggestions)

    // Sort by priority
    suggestions.sort((a, b) => b.priority - a.priority)

    return suggestions
  }

  /**
   * Detect god functions (functions doing too much)
   */
  private detectGodFunctions(code: string, language: string): FunctionComplexity[] {
    const godFunctions: FunctionComplexity[] = []
    const functions = this.extractFunctions(code, language)

    for (const func of functions) {
      const complexity = this.analyzeFunctionComplexity(func, code, language)

      const isGodFunction =
        complexity.lines > this.thresholds.maxFunctionLines ||
        complexity.cyclomaticComplexity > this.thresholds.maxCyclomaticComplexity ||
        complexity.parameters > this.thresholds.maxParameters ||
        complexity.responsibilities.length > 3

      if (isGodFunction) {
        complexity.isGodFunction = true
        godFunctions.push(complexity)
      }
    }

    return godFunctions
  }

  /**
   * Extract function definitions from code
   */
  private extractFunctions(code: string, language: string): string[] {
    const functions: string[] = []

    // Language-specific function patterns
    const patterns: Record<string, RegExp[]> = {
      javascript: [
        /function\s+(\w+)\s*\([^)]*\)\s*\{/g,
        /(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?function\s*\([^)]*\)\s*\{/g,
        /(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?\([^)]*\)\s*=>/g,
        /(\w+)\s*\([^)]*\)\s*\{/g, // Method definitions
      ],
      typescript: [
        /function\s+(\w+)\s*[<(][^)]*\)\s*(?::\s*\w+)?\s*\{/g,
        /(?:async\s+)?(\w+)\s*\([^)]*\)\s*(?::\s*\w+)?\s*\{/g,
      ],
      python: [
        /def\s+(\w+)\s*\([^)]*\):/g,
        /async\s+def\s+(\w+)\s*\([^)]*\):/g,
      ],
      java: [
        /(?:public|private|protected)?\s*(?:static)?\s*\w+\s+(\w+)\s*\([^)]*\)\s*(?:throws\s+\w+)?\s*\{/g,
      ],
      go: [
        /func\s+(?:\([^)]+\)\s+)?(\w+)\s*\([^)]*\)/g,
      ],
    }

    const langPatterns = patterns[language.toLowerCase()] || patterns.javascript

    for (const pattern of langPatterns) {
      let match
      while ((match = pattern.exec(code)) !== null) {
        functions.push(match[1])
      }
    }

    return [...new Set(functions)]
  }

  /**
   * Analyze function complexity
   */
  private analyzeFunctionComplexity(
    funcName: string,
    code: string,
    language: string
  ): FunctionComplexity {
    // Find function body
    const funcBody = this.extractFunctionBody(funcName, code, language)

    const lines = funcBody.split('\n').length
    const cyclomaticComplexity = this.calculateCyclomaticComplexity(funcBody)
    const parameters = this.countParameters(funcBody, language)
    const dependencies = this.extractDependencies(funcBody, language)
    const responsibilities = this.identifyResponsibilities(funcBody)

    return {
      name: funcName,
      lines,
      cyclomaticComplexity,
      parameters,
      dependencies,
      responsibilities,
      isGodFunction: false,
    }
  }

  /**
   * Extract function body from code
   */
  private extractFunctionBody(funcName: string, code: string, language: string): string {
    // Simple extraction - in production would use AST
    const funcStart = code.indexOf(funcName)
    if (funcStart === -1) return ''

    let braceCount = 0
    let started = false
    let bodyStart = funcStart
    let bodyEnd = funcStart

    for (let i = funcStart; i < code.length; i++) {
      if (code[i] === '{' || (language === 'python' && code[i] === ':')) {
        if (!started) {
          bodyStart = i + 1
          started = true
        }
        if (code[i] === '{') braceCount++
      }
      if (code[i] === '}') {
        braceCount--
        if (braceCount === 0 && started) {
          bodyEnd = i
          break
        }
      }
    }

    // For Python, use indentation
    if (language === 'python' && started) {
      const lines = code.slice(bodyStart).split('\n')
      let endLine = 0
      for (let i = 1; i < lines.length; i++) {
        if (lines[i].trim() && !lines[i].startsWith(' ') && !lines[i].startsWith('\t')) {
          endLine = i
          break
        }
        endLine = i
      }
      return lines.slice(0, endLine).join('\n')
    }

    return code.slice(bodyStart, bodyEnd)
  }

  /**
   * Calculate cyclomatic complexity
   */
  private calculateCyclomaticComplexity(funcBody: string): number {
    let complexity = 1 // Base complexity

    // Decision points that increase complexity
    const decisionPatterns = [
      /\bif\b/g,
      /\belse\s+if\b/g,
      /\bwhile\b/g,
      /\bfor\b/g,
      /\bcase\b/g,
      /\bcatch\b/g,
      /\b\?\s*:/g, // Ternary
      /\&\&/g,
      /\|\|/g,
    ]

    for (const pattern of decisionPatterns) {
      const matches = funcBody.match(pattern)
      if (matches) complexity += matches.length
    }

    return complexity
  }

  /**
   * Count function parameters
   */
  private countParameters(funcBody: string, language: string): number {
    // Look for parameter list in first line
    const firstLine = funcBody.split('\n')[0] || ''
    const paramMatch = firstLine.match(/\(([^)]*)\)/)

    if (paramMatch && paramMatch[1]) {
      const params = paramMatch[1].split(',').filter(p => p.trim())
      return params.length
    }

    return 0
  }

  /**
   * Extract dependencies from function body
   */
  private extractDependencies(funcBody: string, language: string): string[] {
    const dependencies: Set<string> = new Set()

    // Common dependency patterns
    const patterns = [
      /require\(['"]([^'"]+)['"]\)/g,
      /import\s+.*\s+from\s+['"]([^'"]+)['"]/g,
      /new\s+(\w+)\s*\(/g,
      /\.(\w+)\s*\(/g,
    ]

    for (const pattern of patterns) {
      let match
      while ((match = pattern.exec(funcBody)) !== null) {
        dependencies.add(match[1])
      }
    }

    return Array.from(dependencies).slice(0, 20)
  }

  /**
   * Identify responsibilities in function
   */
  private identifyResponsibilities(funcBody: string): string[] {
    const responsibilities: string[] = []

    // Check for different types of operations
    if (/fetch|axios|http|request/i.test(funcBody)) {
      responsibilities.push('HTTP/Network operations')
    }
    if (/query|select|insert|update|delete/i.test(funcBody)) {
      responsibilities.push('Database operations')
    }
    if (/fs\.|readFile|writeFile|open\(|close\(/i.test(funcBody)) {
      responsibilities.push('File I/O operations')
    }
    if (/log|console\.|logger|debug/i.test(funcBody)) {
      responsibilities.push('Logging')
    }
    if (/validate|check|verify|assert/i.test(funcBody)) {
      responsibilities.push('Validation')
    }
    if (/transform|map|reduce|filter|convert/i.test(funcBody)) {
      responsibilities.push('Data transformation')
    }
    if (/render|display|show|hide|html|dom/i.test(funcBody)) {
      responsibilities.push('UI/Rendering')
    }
    if (/auth|login|logout|session|token/i.test(funcBody)) {
      responsibilities.push('Authentication')
    }
    if (/cache|redis|memcache/i.test(funcBody)) {
      responsibilities.push('Caching')
    }
    if (/encrypt|decrypt|hash|bcrypt/i.test(funcBody)) {
      responsibilities.push('Encryption')
    }

    return responsibilities
  }

  /**
   * Generate suggestion for god function
   */
  private generateGodFunctionSuggestion(
    func: FunctionComplexity,
    language: string
  ): RefactoringSuggestion {
    const steps: RefactoringStep[] = []
    let stepOrder = 1

    // Group responsibilities
    const groupedResponsibilities = this.groupResponsibilities(func.responsibilities)

    for (const [groupName, responsibilities] of Object.entries(groupedResponsibilities)) {
      steps.push({
        order: stepOrder++,
        action: 'extract_method',
        description: `Extract ${groupName} logic into separate function`,
        beforeCode: this.generateBeforeCode(func.name, responsibilities, language),
        afterCode: this.generateAfterCode(func.name, groupName, responsibilities, language),
        estimatedEffort: 'medium',
      })
    }

    // Add final composition step
    steps.push({
      order: stepOrder,
      action: 'compose',
      description: 'Update original function to compose extracted functions',
      afterCode: this.generateCompositionCode(func.name, groupedResponsibilities, language),
      estimatedEffort: 'low',
    })

    return {
      id: `refactor-${func.name}-${Date.now()}`,
      type: 'extract_method',
      title: `Split God Function: ${func.name}`,
      description: `The function "${func.name}" has ${func.lines} lines and handles ${func.responsibilities.length} different responsibilities. This violates the Single Responsibility Principle.`,
      rationale: `
• Function is ${func.lines} lines (threshold: ${this.thresholds.maxFunctionLines})
• Cyclomatic complexity: ${func.cyclomaticComplexity} (threshold: ${this.thresholds.maxCyclomaticComplexity})
• Responsibilities: ${func.responsibilities.join(', ')}
• Parameters: ${func.parameters} (threshold: ${this.thresholds.maxParameters})`,
      impact: {
        maintainability: 8,
        readability: 9,
        testability: 9,
        security: 5,
      },
      codeSmells: [
        {
          type: 'god_function',
          severity: 'major',
          location: { line: 1, column: 1 },
          description: `Function "${func.name}" does too much`,
          codeSnippet: `function ${func.name}(...) { /* ${func.lines} lines */ }`,
        },
      ],
      steps,
      solidViolations: ['single_responsibility'],
      estimatedEffort: func.lines > 100 ? 'high' : 'medium',
      priority: Math.min(func.cyclomaticComplexity + func.responsibilities.length, 10),
      beforeDiagram: this.generateBeforeDiagram(func),
      afterDiagram: this.generateAfterDiagram(func, groupedResponsibilities),
    }
  }

  /**
   * Group responsibilities by category
   */
  private groupResponsibilities(
    responsibilities: string[]
  ): Record<string, string[]> {
    const groups: Record<string, string[]> = {}

    const categoryMap: Record<string, string> = {
      'HTTP/Network operations': 'networkService',
      'Database operations': 'dataService',
      'File I/O operations': 'fileService',
      'Logging': 'loggingService',
      'Validation': 'validationService',
      'Data transformation': 'transformService',
      'UI/Rendering': 'uiService',
      'Authentication': 'authService',
      'Caching': 'cacheService',
      'Encryption': 'cryptoService',
    }

    for (const resp of responsibilities) {
      const category = categoryMap[resp] || 'utilityService'
      if (!groups[category]) {
        groups[category] = []
      }
      groups[category].push(resp)
    }

    return groups
  }

  /**
   * Generate before code example
   */
  private generateBeforeCode(
    funcName: string,
    responsibilities: string[],
    language: string
  ): string {
    if (language === 'javascript' || language === 'typescript') {
      return `// Before: All responsibilities in one function
async function ${funcName}(data) {
  // ${responsibilities.join('\n  // ')}
  // ... ${responsibilities.length * 20} lines of mixed concerns
}`
    }

    return `# Before: All responsibilities in one function
def ${funcName}(data):
    # ${responsibilities.join('\n    # ')}
    # ... ${responsibilities.length * 20} lines of mixed concerns`
  }

  /**
   * Generate after code example
   */
  private generateAfterCode(
    funcName: string,
    groupName: string,
    responsibilities: string[],
    language: string
  ): string {
    if (language === 'javascript' || language === 'typescript') {
      return `// After: Extracted ${groupName}
async function ${groupName}(data) {
  // ${responsibilities.join('\n  // ')}
  // Single responsibility, easier to test
}`
    }

    return `# After: Extracted ${groupName}
async def ${groupName}(data):
    # ${responsibilities.join('\n    # ')}
    # Single responsibility, easier to test`
  }

  /**
   * Generate composition code
   */
  private generateCompositionCode(
    funcName: string,
    groups: Record<string, string[]>,
    language: string
  ): string {
    const groupNames = Object.keys(groups)

    if (language === 'javascript' || language === 'typescript') {
      const calls = groupNames.map(g => `  await ${g}(data);`).join('\n')
      return `// After: Clean composition
async function ${funcName}(data) {
${calls}
}`
    }

    const calls = groupNames.map(g => `    await ${g}(data)`).join('\n')
    return `# After: Clean composition
async def ${funcName}(data):
${calls}`
  }

  /**
   * Generate before diagram
   */
  private generateBeforeDiagram(func: FunctionComplexity): string {
    const responsibilityBoxes = func.responsibilities
      .map(r => `    [${r}]`)
      .join('\n')

    return `
┌─────────────────────────────────────┐
│         ${func.name.padEnd(20)}        │
│  (${func.lines} lines, CC: ${func.cyclomaticComplexity})          │
├─────────────────────────────────────┤
${responsibilityBoxes}
└─────────────────────────────────────┘
`
  }

  /**
   * Generate after diagram
   */
  private generateAfterDiagram(
    func: FunctionComplexity,
    groups: Record<string, string[]>
  ): string {
    const boxes = Object.entries(groups)
      .map(([name, resps]) => `│  ├──► ${name}: ${resps.join(', ')}`)
      .join('\n')

    return `
┌─────────────────────┐
│  ${func.name.padEnd(15)}    │
│  (Coordinator)      │
└─────────┬───────────┘
          │
${boxes}
`
  }

  /**
   * Detect dependency injection opportunities
   */
  private detectDependencyInjectionOpportunities(
    code: string,
    language: string
  ): RefactoringSuggestion[] {
    const suggestions: RefactoringSuggestion[] = []

    // Detect hardcoded instantiations
    const hardcodedPatterns = [
      /new\s+(\w+)\s*\(\s*\)/g,
      /(\w+)\.getInstance\(\)/g,
      /require\(['"]([^'"]+)['"]\)/g,
    ]

    const hardcodedDeps: string[] = []

    for (const pattern of hardcodedPatterns) {
      let match
      while ((match = pattern.exec(code)) !== null) {
        hardcodedDeps.push(match[1])
      }
    }

    const uniqueDeps = [...new Set(hardcodedDeps)]

    if (uniqueDeps.length >= 3) {
      suggestions.push({
        id: `di-suggestion-${Date.now()}`,
        type: 'dependency_injection',
        title: 'Implement Dependency Injection',
        description: `Found ${uniqueDeps.length} hardcoded dependencies that could be injected`,
        rationale: `Hardcoded dependencies (${uniqueDeps.slice(0, 5).join(', ')}) make the code harder to test and violate the Dependency Inversion Principle.`,
        impact: {
          maintainability: 7,
          readability: 6,
          testability: 10,
          security: 3,
        },
        codeSmells: uniqueDeps.slice(0, 5).map(dep => ({
          type: 'hardcoded_dependency',
          severity: 'major' as const,
          location: { line: 1, column: 1 },
          description: `Hardcoded dependency: ${dep}`,
          codeSnippet: `new ${dep}()`,
        })),
        steps: [
          {
            order: 1,
            action: 'Define interfaces for dependencies',
            description: 'Create interfaces for each dependency',
            beforeCode: `const db = new Database();
const logger = new Logger();`,
            afterCode: `interface IDatabase { query(sql: string): Promise<any>; }
interface ILogger { log(msg: string): void; }`,
            estimatedEffort: 'medium',
          },
          {
            order: 2,
            action: 'Accept dependencies via constructor',
            description: 'Modify class to accept dependencies',
            beforeCode: `class UserService {
  constructor() {
    this.db = new Database();
  }
}`,
            afterCode: `class UserService {
  constructor(private db: IDatabase) {}
}`,
            estimatedEffort: 'low',
          },
          {
            order: 3,
            action: 'Create dependency container or factory',
            description: 'Set up dependency injection container',
            afterCode: `const container = new Container();
container.register('db', Database);
container.register('logger', Logger);

const userService = container.resolve(UserService);`,
            estimatedEffort: 'medium',
          },
        ],
        solidViolations: ['dependency_inversion'],
        estimatedEffort: 'medium',
        priority: 7,
      })
    }

    return suggestions
  }

  /**
   * Detect SOLID violations from security issues
   */
  private detectSolidViolationsFromIssues(
    issues: EnhancedSecurityIssue[]
  ): RefactoringSuggestion[] {
    const suggestions: RefactoringSuggestion[] = []

    // Group issues by type to detect patterns
    const issuesByType = new Map<string, EnhancedSecurityIssue[]>()
    for (const issue of issues) {
      const type = issue.type
      if (!issuesByType.has(type)) {
        issuesByType.set(type, [])
      }
      issuesByType.get(type)!.push(issue)
    }

    // Check for repeated security issues indicating architectural problems
    for (const [type, typeIssues] of issuesByType) {
      if (typeIssues.length >= 3) {
        suggestions.push({
          id: `solid-${type}-${Date.now()}`,
          type: 'single_responsibility',
          title: `Centralize ${type.replace(/_/g, ' ')} Handling`,
          description: `Found ${typeIssues.length} instances of ${type} vulnerability. This suggests a need for centralized security handling.`,
          rationale: `Multiple instances of the same vulnerability type across the codebase indicates a lack of centralized security controls.`,
          impact: {
            maintainability: 8,
            readability: 6,
            testability: 7,
            security: 9,
          },
          codeSmells: typeIssues.slice(0, 3).map(issue => ({
            type: 'scattered_security_handling',
            severity: 'critical' as const,
            location: { line: issue.line, column: issue.column },
            description: issue.description,
            codeSnippet: issue.pattern,
          })),
          steps: [
            {
              order: 1,
              action: 'Create security middleware/interceptor',
              description: `Create a centralized handler for ${type}`,
              estimatedEffort: 'medium',
            },
            {
              order: 2,
              action: 'Apply middleware to all affected routes',
              description: 'Configure middleware in routing layer',
              estimatedEffort: 'low',
            },
            {
              order: 3,
              action: 'Remove scattered implementations',
              description: 'Remove individual security checks now handled by middleware',
              estimatedEffort: 'medium',
            },
          ],
          solidViolations: ['single_responsibility', 'open_closed'],
          estimatedEffort: 'medium',
          priority: 8,
        })
      }
    }

    return suggestions
  }

  /**
   * Detect code duplication patterns
   */
  private detectDuplicationPatterns(
    code: string,
    language: string
  ): RefactoringSuggestion[] {
    const suggestions: RefactoringSuggestion[] = []

    // Simple duplication detection - look for repeated patterns
    const lines = code.split('\n')
    const lineGroups = new Map<string, number[]>()

    for (let i = 0; i < lines.length; i++) {
      const normalized = lines[i].trim()
      if (normalized.length > 20) { // Ignore short lines
        if (!lineGroups.has(normalized)) {
          lineGroups.set(normalized, [])
        }
        lineGroups.get(normalized)!.push(i + 1)
      }
    }

    // Find duplicated logic blocks
    const duplicates = Array.from(lineGroups.entries())
      .filter(([, positions]) => positions.length >= 3)
      .slice(0, 5)

    if (duplicates.length > 0) {
      suggestions.push({
        id: `duplication-${Date.now()}`,
        type: 'remove_duplication',
        title: 'Remove Code Duplication',
        description: `Found ${duplicates.length} patterns that are repeated multiple times in the codebase.`,
        rationale: 'Code duplication increases maintenance burden and risk of inconsistent fixes.',
        impact: {
          maintainability: 9,
          readability: 7,
          testability: 6,
          security: 4,
        },
        codeSmells: duplicates.map(([code, positions]) => ({
          type: 'code_duplication',
          severity: 'major' as const,
          location: { line: positions[0], column: 1 },
          description: `Pattern repeated at lines: ${positions.join(', ')}`,
          codeSnippet: code.substring(0, 100),
        })),
        steps: [
          {
            order: 1,
            action: 'Identify common abstraction',
            description: 'Determine the common functionality being duplicated',
            estimatedEffort: 'low',
          },
          {
            order: 2,
            action: 'Extract to utility function',
            description: 'Create a shared utility function or class',
            estimatedEffort: 'medium',
          },
          {
            order: 3,
            action: 'Replace duplicates with calls',
            description: 'Replace all duplicate instances with calls to the new utility',
            estimatedEffort: 'medium',
          },
        ],
        estimatedEffort: 'medium',
        priority: 6,
      })
    }

    return suggestions
  }

  /**
   * Get refactoring priority score
   */
  calculatePriorityScore(suggestion: RefactoringSuggestion): number {
    const impactScore =
      suggestion.impact.maintainability * 0.3 +
      suggestion.impact.testability * 0.3 +
      suggestion.impact.security * 0.25 +
      suggestion.impact.readability * 0.15

    const effortMultiplier =
      suggestion.estimatedEffort === 'low' ? 1.2 :
      suggestion.estimatedEffort === 'medium' ? 1.0 : 0.8

    return Math.round(impactScore * effortMultiplier * 10) / 10
  }

  /**
   * Generate refactoring report
   */
  generateReport(suggestions: RefactoringSuggestion[]): string {
    let report = '# Code Refactoring Suggestions Report\n\n'

    report += `## Summary\n`
    report += `Total suggestions: ${suggestions.length}\n`
    report += `- High priority: ${suggestions.filter(s => s.priority >= 8).length}\n`
    report += `- Medium priority: ${suggestions.filter(s => s.priority >= 5 && s.priority < 8).length}\n`
    report += `- Low priority: ${suggestions.filter(s => s.priority < 5).length}\n\n`

    for (const suggestion of suggestions) {
      report += `## ${suggestion.title}\n\n`
      report += `**Priority:** ${suggestion.priority}/10\n`
      report += `**Effort:** ${suggestion.estimatedEffort}\n`
      report += `**Type:** ${suggestion.type}\n\n`
      report += `### Description\n${suggestion.description}\n\n`
      report += `### Rationale\n${suggestion.rationale}\n\n`

      if (suggestion.solidViolations && suggestion.solidViolations.length > 0) {
        report += `### SOLID Violations\n`
        report += suggestion.solidViolations.map(v => `- ${v}`).join('\n')
        report += '\n\n'
      }

      report += `### Steps\n`
      for (const step of suggestion.steps) {
        report += `${step.order}. **${step.action}**\n`
        report += `   ${step.description}\n`
        if (step.beforeCode) {
          report += `   \`\`\`\n   ${step.beforeCode}\n   \`\`\`\n`
        }
        if (step.afterCode) {
          report += `   After:\n   \`\`\`\n   ${step.afterCode}\n   \`\`\`\n`
        }
      }
      report += '\n'

      if (suggestion.beforeDiagram) {
        report += `### Architecture Before\n\`\`\`\n${suggestion.beforeDiagram}\`\`\`\n\n`
      }
      if (suggestion.afterDiagram) {
        report += `### Architecture After\n\`\`\`\n${suggestion.afterDiagram}\`\`\`\n\n`
      }

      report += '---\n\n'
    }

    return report
  }
}

/**
 * Singleton instance
 */
let refactoringSuggestionsService: RefactoringSuggestionsService | null = null

/**
 * Get or create the refactoring suggestions service
 */
export function getRefactoringSuggestionsService(): RefactoringSuggestionsService {
  if (!refactoringSuggestionsService) {
    refactoringSuggestionsService = new RefactoringSuggestionsService()
  }
  return refactoringSuggestionsService
}
