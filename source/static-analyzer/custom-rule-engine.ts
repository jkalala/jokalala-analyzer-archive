/**
 * Custom Rule Engine for Domain-Specific Rules
 *
 * Allows teams to define domain-specific security and quality rules.
 * This addresses Phase 2 requirements from the industry comparison:
 * - Custom rule creation
 * - Industry-specific compliance (HIPAA, PCI DSS)
 * - Organization-specific standards
 */

import { Severity, EnhancedSecurityIssue } from './types'

/**
 * Rule condition operators
 */
export type ConditionOperator =
  | 'contains'
  | 'not_contains'
  | 'matches'
  | 'not_matches'
  | 'starts_with'
  | 'ends_with'
  | 'equals'
  | 'not_equals'
  | 'greater_than'
  | 'less_than'
  | 'in_list'
  | 'not_in_list'

/**
 * Rule condition target
 */
export type ConditionTarget =
  | 'code'
  | 'filename'
  | 'function_name'
  | 'class_name'
  | 'variable_name'
  | 'import_name'
  | 'comment'
  | 'string_literal'
  | 'line_count'
  | 'complexity'

/**
 * Rule condition definition
 */
export interface RuleCondition {
  target: ConditionTarget
  operator: ConditionOperator
  value: string | string[] | number | RegExp
  caseSensitive?: boolean
}

/**
 * Custom rule definition
 */
export interface CustomRule {
  id: string
  name: string
  description: string
  category: string
  severity: Severity
  enabled: boolean
  conditions: RuleCondition[]
  conditionLogic: 'all' | 'any'
  message: string
  recommendation: string
  cweId?: string
  owaspCategory?: string
  compliance?: string[]
  tags?: string[]
  examples?: {
    bad: string[]
    good: string[]
  }
  metadata?: Record<string, unknown>
}

/**
 * Rule template for common patterns
 */
export interface RuleTemplate {
  id: string
  name: string
  description: string
  baseRule: Partial<CustomRule>
  parameters: {
    name: string
    type: 'string' | 'number' | 'boolean' | 'string[]'
    description: string
    default?: unknown
  }[]
}

/**
 * Rule match result
 */
export interface RuleMatch {
  rule: CustomRule
  line: number
  column: number
  matchedText: string
  context: string
}

/**
 * Rule validation result
 */
export interface RuleValidation {
  valid: boolean
  errors: string[]
  warnings: string[]
}

/**
 * Industry-specific rule presets
 */
export const INDUSTRY_RULE_PRESETS: Record<string, CustomRule[]> = {
  hipaa: [
    {
      id: 'hipaa-phi-logging',
      name: 'PHI Data Logging Detection',
      description: 'Detects potential logging of Protected Health Information',
      category: 'HIPAA',
      severity: 'critical',
      enabled: true,
      conditions: [
        {
          target: 'code',
          operator: 'matches',
          value:
            /(log|print|console)\s*\([^)]*\b(patient|diagnosis|medical|health|ssn|dob|mrn)\b/i,
        },
      ],
      conditionLogic: 'all',
      message: 'Potential PHI data being logged',
      recommendation:
        'Remove PHI from logs or use HIPAA-compliant logging with redaction',
      cweId: 'CWE-532',
      compliance: ['HIPAA §164.502', 'HIPAA §164.528'],
      tags: ['phi', 'logging', 'hipaa'],
    },
    {
      id: 'hipaa-unencrypted-storage',
      name: 'Unencrypted PHI Storage',
      description: 'Detects potential storage of PHI without encryption',
      category: 'HIPAA',
      severity: 'critical',
      enabled: true,
      conditions: [
        {
          target: 'code',
          operator: 'matches',
          value:
            /(save|store|write|insert)\s*\([^)]*\b(patient|diagnosis|medical|health)\b/i,
        },
        {
          target: 'code',
          operator: 'not_contains',
          value: 'encrypt',
        },
      ],
      conditionLogic: 'all',
      message: 'PHI may be stored without encryption',
      recommendation: 'Encrypt all PHI at rest using AES-256 or stronger',
      cweId: 'CWE-311',
      compliance: ['HIPAA §164.312(a)(2)(iv)', 'HIPAA §164.312(e)(2)(ii)'],
      tags: ['phi', 'encryption', 'hipaa'],
    },
    {
      id: 'hipaa-access-control',
      name: 'PHI Access Without Authorization Check',
      description:
        'Detects PHI access without proper authorization verification',
      category: 'HIPAA',
      severity: 'high',
      enabled: true,
      conditions: [
        {
          target: 'code',
          operator: 'matches',
          value: /\b(patient|medical|health)Record/i,
        },
        {
          target: 'code',
          operator: 'not_contains',
          value: 'authorize',
        },
        {
          target: 'code',
          operator: 'not_contains',
          value: 'permission',
        },
      ],
      conditionLogic: 'all',
      message: 'PHI accessed without apparent authorization check',
      recommendation: 'Implement role-based access control for all PHI access',
      cweId: 'CWE-862',
      compliance: ['HIPAA §164.312(a)(1)', 'HIPAA §164.312(d)'],
      tags: ['phi', 'access-control', 'hipaa'],
    },
  ],
  pci_dss: [
    {
      id: 'pci-pan-logging',
      name: 'PAN Data in Logs',
      description: 'Detects potential logging of Primary Account Numbers',
      category: 'PCI DSS',
      severity: 'critical',
      enabled: true,
      conditions: [
        {
          target: 'code',
          operator: 'matches',
          value:
            /(log|print|console)\s*\([^)]*\b(card_?number|pan|credit_?card|cc_?num)\b/i,
        },
      ],
      conditionLogic: 'all',
      message: 'Potential PAN data being logged',
      recommendation:
        'Never log PANs. Use masked values (first 6, last 4 digits only)',
      cweId: 'CWE-532',
      compliance: ['PCI DSS 3.4', 'PCI DSS 10.3'],
      tags: ['pan', 'logging', 'pci'],
    },
    {
      id: 'pci-cvv-storage',
      name: 'CVV/CVC Storage Detection',
      description: 'Detects potential storage of card verification codes',
      category: 'PCI DSS',
      severity: 'critical',
      enabled: true,
      conditions: [
        {
          target: 'code',
          operator: 'matches',
          value:
            /(store|save|write|insert|database)\s*\([^)]*\b(cvv|cvc|cvv2|cvc2|security_?code)\b/i,
        },
      ],
      conditionLogic: 'all',
      message: 'CVV/CVC must never be stored after authorization',
      recommendation:
        'CVV/CVC must only be used for transaction authorization, never stored',
      cweId: 'CWE-312',
      compliance: ['PCI DSS 3.2.2'],
      tags: ['cvv', 'storage', 'pci'],
    },
    {
      id: 'pci-weak-encryption',
      name: 'Weak Encryption for Card Data',
      description: 'Detects use of weak encryption algorithms for card data',
      category: 'PCI DSS',
      severity: 'high',
      enabled: true,
      conditions: [
        {
          target: 'code',
          operator: 'matches',
          value: /\b(des|3des|rc4|md5|sha1)\b/i,
        },
        {
          target: 'code',
          operator: 'matches',
          value: /\b(card|payment|pan|encrypt)\b/i,
        },
      ],
      conditionLogic: 'all',
      message: 'Weak encryption algorithm detected for payment data',
      recommendation:
        'Use AES-256 for encryption. Use SHA-256 or stronger for hashing',
      cweId: 'CWE-327',
      compliance: ['PCI DSS 3.5.1', 'PCI DSS 4.1'],
      tags: ['encryption', 'weak-crypto', 'pci'],
    },
  ],
  gdpr: [
    {
      id: 'gdpr-pii-logging',
      name: 'PII in Logs',
      description: 'Detects logging of personally identifiable information',
      category: 'GDPR',
      severity: 'high',
      enabled: true,
      conditions: [
        {
          target: 'code',
          operator: 'matches',
          value:
            /(log|print|console)\s*\([^)]*\b(email|phone|address|ip_?address|user_?id|name)\b/i,
        },
      ],
      conditionLogic: 'all',
      message: 'PII detected in log statement',
      recommendation: 'Anonymize or pseudonymize PII before logging',
      cweId: 'CWE-532',
      compliance: ['GDPR Article 5(1)(c)', 'GDPR Article 32'],
      tags: ['pii', 'logging', 'gdpr'],
    },
    {
      id: 'gdpr-consent-check',
      name: 'Data Processing Without Consent Check',
      description:
        'Detects data processing without apparent consent verification',
      category: 'GDPR',
      severity: 'medium',
      enabled: true,
      conditions: [
        {
          target: 'code',
          operator: 'matches',
          value: /\b(process|analyze|share|export)\s*\(\s*user/i,
        },
        {
          target: 'code',
          operator: 'not_contains',
          value: 'consent',
        },
      ],
      conditionLogic: 'all',
      message: 'User data processing without consent verification',
      recommendation: 'Verify user consent before processing personal data',
      cweId: 'CWE-285',
      compliance: ['GDPR Article 6', 'GDPR Article 7'],
      tags: ['consent', 'gdpr'],
    },
  ],
  soc2: [
    {
      id: 'soc2-audit-logging',
      name: 'Missing Audit Logging',
      description: 'Detects sensitive operations without audit logging',
      category: 'SOC 2',
      severity: 'medium',
      enabled: true,
      conditions: [
        {
          target: 'code',
          operator: 'matches',
          value:
            /\b(delete|update|create|modify)\s*(user|account|permission|role)/i,
        },
        {
          target: 'code',
          operator: 'not_contains',
          value: 'audit',
        },
        {
          target: 'code',
          operator: 'not_contains',
          value: 'log',
        },
      ],
      conditionLogic: 'all',
      message: 'Sensitive operation without audit logging',
      recommendation: 'Add audit logging for all sensitive operations',
      compliance: ['SOC 2 CC7.2', 'SOC 2 CC7.3'],
      tags: ['audit', 'logging', 'soc2'],
    },
  ],
}

/**
 * Built-in rule templates
 */
export const RULE_TEMPLATES: RuleTemplate[] = [
  {
    id: 'forbidden-function',
    name: 'Forbidden Function Call',
    description: 'Detects calls to forbidden/dangerous functions',
    baseRule: {
      category: 'Security',
      severity: 'high',
      conditionLogic: 'any',
    },
    parameters: [
      {
        name: 'functions',
        type: 'string[]',
        description: 'List of forbidden function names',
        default: ['eval', 'exec'],
      },
    ],
  },
  {
    id: 'required-import',
    name: 'Required Import Check',
    description: 'Ensures specific modules are imported in certain files',
    baseRule: {
      category: 'Code Quality',
      severity: 'medium',
      conditionLogic: 'all',
    },
    parameters: [
      {
        name: 'module',
        type: 'string',
        description: 'Required module name',
      },
      {
        name: 'filePattern',
        type: 'string',
        description: 'File pattern to check',
        default: '*.ts',
      },
    ],
  },
  {
    id: 'sensitive-data-pattern',
    name: 'Sensitive Data Pattern',
    description: 'Detects patterns that might indicate sensitive data exposure',
    baseRule: {
      category: 'Security',
      severity: 'high',
      conditionLogic: 'any',
    },
    parameters: [
      {
        name: 'patterns',
        type: 'string[]',
        description: 'Regex patterns to detect',
        default: ['password', 'secret', 'api_key'],
      },
      {
        name: 'context',
        type: 'string',
        description: 'Context description',
        default: 'hardcoded secrets',
      },
    ],
  },
]

/**
 * Custom Rule Engine
 */
export class CustomRuleEngine {
  private rules: Map<string, CustomRule> = new Map()

  constructor() {
    // Load default industry presets
    this.loadIndustryPresets()
  }

  /**
   * Load industry rule presets
   */
  private loadIndustryPresets(): void {
    // All presets are available but disabled by default
    for (const [industry, rules] of Object.entries(INDUSTRY_RULE_PRESETS)) {
      for (const rule of rules) {
        this.rules.set(rule.id, { ...rule, enabled: false })
      }
    }
  }

  /**
   * Enable rules for a specific industry
   */
  enableIndustryRules(industry: keyof typeof INDUSTRY_RULE_PRESETS): void {
    const industryRules = INDUSTRY_RULE_PRESETS[industry]
    if (industryRules) {
      for (const rule of industryRules) {
        const existing = this.rules.get(rule.id)
        if (existing) {
          existing.enabled = true
        }
      }
    }
  }

  /**
   * Add a custom rule
   */
  addRule(rule: CustomRule): RuleValidation {
    const validation = this.validateRule(rule)

    if (validation.valid) {
      this.rules.set(rule.id, rule)
    }

    return validation
  }

  /**
   * Remove a rule
   */
  removeRule(ruleId: string): boolean {
    return this.rules.delete(ruleId)
  }

  /**
   * Enable/disable a rule
   */
  setRuleEnabled(ruleId: string, enabled: boolean): boolean {
    const rule = this.rules.get(ruleId)
    if (rule) {
      rule.enabled = enabled
      return true
    }
    return false
  }

  /**
   * Validate a rule definition
   */
  validateRule(rule: CustomRule): RuleValidation {
    const errors: string[] = []
    const warnings: string[] = []

    // Required fields
    if (!rule.id) errors.push('Rule ID is required')
    if (!rule.name) errors.push('Rule name is required')
    if (!rule.message) errors.push('Rule message is required')
    if (!rule.conditions || rule.conditions.length === 0) {
      errors.push('At least one condition is required')
    }

    // Validate conditions
    for (let i = 0; i < (rule.conditions?.length || 0); i++) {
      const cond = rule.conditions[i]

      if (!cond.target) {
        errors.push(`Condition ${i + 1}: target is required`)
      }
      if (!cond.operator) {
        errors.push(`Condition ${i + 1}: operator is required`)
      }
      if (cond.value === undefined || cond.value === null) {
        errors.push(`Condition ${i + 1}: value is required`)
      }

      // Validate regex patterns
      if (cond.operator === 'matches' || cond.operator === 'not_matches') {
        try {
          if (typeof cond.value === 'string') {
            new RegExp(cond.value)
          }
        } catch (e) {
          errors.push(`Condition ${i + 1}: invalid regex pattern`)
        }
      }
    }

    // Warnings
    if (!rule.recommendation) {
      warnings.push(
        'Recommendation is missing - consider adding remediation guidance'
      )
    }
    if (!rule.cweId) {
      warnings.push(
        'CWE ID is missing - consider adding for better classification'
      )
    }

    return {
      valid: errors.length === 0,
      errors,
      warnings,
    }
  }

  /**
   * Create a rule from a template
   */
  createRuleFromTemplate(
    templateId: string,
    parameters: Record<string, unknown>,
    overrides?: Partial<CustomRule>
  ): CustomRule | null {
    const template = RULE_TEMPLATES.find(t => t.id === templateId)
    if (!template) return null

    const rule: CustomRule = {
      id: `${templateId}-${Date.now()}`,
      name: template.name,
      description: template.description,
      category: template.baseRule.category || 'Custom',
      severity: template.baseRule.severity || 'medium',
      enabled: true,
      conditions: [],
      conditionLogic: template.baseRule.conditionLogic || 'all',
      message: '',
      recommendation: '',
      ...overrides,
    }

    // Apply parameters based on template type
    switch (templateId) {
      case 'forbidden-function':
        const functions = (parameters.functions as string[]) || ['eval', 'exec']
        rule.conditions = functions.map(fn => ({
          target: 'code' as ConditionTarget,
          operator: 'matches' as ConditionOperator,
          value: new RegExp(`\\b${fn}\\s*\\(`),
        }))
        rule.message = `Forbidden function call detected: ${functions.join(', ')}`
        rule.recommendation = `Avoid using dangerous functions like ${functions.join(', ')}`
        break

      case 'sensitive-data-pattern':
        const patterns = (parameters.patterns as string[]) || [
          'password',
          'secret',
        ]
        const context = (parameters.context as string) || 'sensitive data'
        rule.conditions = patterns.map(pattern => ({
          target: 'code' as ConditionTarget,
          operator: 'matches' as ConditionOperator,
          value: new RegExp(`\\b${pattern}\\s*=\\s*['"]`, 'i'),
        }))
        rule.message = `Potential ${context} detected`
        rule.recommendation = `Do not hardcode ${context}. Use environment variables or secure vaults.`
        break

      case 'required-import':
        const requiredModule = parameters.module as string
        rule.conditions = [
          {
            target: 'import_name' as ConditionTarget,
            operator: 'not_contains' as ConditionOperator,
            value: requiredModule,
          },
        ]
        rule.message = `Required import "${requiredModule}" is missing`
        rule.recommendation = `Add import for "${requiredModule}"`
        break
    }

    return rule
  }

  /**
   * Run rules against code
   */
  runRules(code: string, filename: string): RuleMatch[] {
    const matches: RuleMatch[] = []
    const lines = code.split('\n')

    for (const rule of this.rules.values()) {
      if (!rule.enabled) continue

      const ruleMatches = this.evaluateRule(rule, code, lines, filename)
      matches.push(...ruleMatches)
    }

    return matches
  }

  /**
   * Evaluate a single rule against code
   */
  private evaluateRule(
    rule: CustomRule,
    code: string,
    lines: string[],
    filename: string
  ): RuleMatch[] {
    const matches: RuleMatch[] = []

    for (let lineIndex = 0; lineIndex < lines.length; lineIndex++) {
      const line = lines[lineIndex]
      const lineNumber = lineIndex + 1

      const conditionResults = rule.conditions.map(cond =>
        this.evaluateCondition(cond, line, code, filename, lineNumber)
      )

      const ruleMatches =
        rule.conditionLogic === 'all'
          ? conditionResults.every(r => r.matches)
          : conditionResults.some(r => r.matches)

      if (ruleMatches) {
        const matchedCondition = conditionResults.find(r => r.matches)
        matches.push({
          rule,
          line: lineNumber,
          column: matchedCondition?.column || 1,
          matchedText: matchedCondition?.matchedText || line.trim(),
          context: this.getContext(lines, lineIndex),
        })
      }
    }

    return matches
  }

  /**
   * Evaluate a single condition
   */
  private evaluateCondition(
    condition: RuleCondition,
    line: string,
    fullCode: string,
    filename: string,
    lineNumber: number
  ): { matches: boolean; column?: number; matchedText?: string } {
    let targetValue: string
    let searchIn: string

    // Get target value
    switch (condition.target) {
      case 'code':
        targetValue = line
        searchIn = fullCode
        break
      case 'filename':
        targetValue = filename
        searchIn = filename
        break
      case 'function_name':
        const funcMatch = line.match(
          /function\s+(\w+)|(\w+)\s*[=:]\s*(?:async\s+)?function|(\w+)\s*\(/
        )
        targetValue = funcMatch
          ? funcMatch[1] || funcMatch[2] || funcMatch[3] || ''
          : ''
        searchIn = targetValue
        break
      case 'class_name':
        const classMatch = line.match(/class\s+(\w+)/)
        targetValue = classMatch ? classMatch[1] : ''
        searchIn = targetValue
        break
      case 'variable_name':
        const varMatch = line.match(/(?:const|let|var)\s+(\w+)/)
        targetValue = varMatch ? varMatch[1] : ''
        searchIn = targetValue
        break
      case 'import_name':
        const importMatch = line.match(
          /import\s+.*from\s+['"]([^'"]+)['"]|require\s*\(\s*['"]([^'"]+)['"]/
        )
        targetValue = importMatch ? importMatch[1] || importMatch[2] || '' : ''
        searchIn = fullCode
        break
      case 'comment':
        const commentMatch = line.match(/\/\/(.*)$|\/\*(.*)$/)
        targetValue = commentMatch
          ? commentMatch[1] || commentMatch[2] || ''
          : ''
        searchIn = targetValue
        break
      case 'string_literal':
        const stringMatches = line.match(/['"`]([^'"`]+)['"`]/g) || []
        targetValue = stringMatches.join(' ')
        searchIn = targetValue
        break
      default:
        targetValue = line
        searchIn = line
    }

    // Apply case sensitivity
    const searchValue = condition.caseSensitive
      ? targetValue
      : targetValue.toLowerCase()
    const condValue =
      typeof condition.value === 'string' && !condition.caseSensitive
        ? condition.value.toLowerCase()
        : condition.value

    // Evaluate operator
    let matches = false
    let column = 1
    let matchedText = ''

    switch (condition.operator) {
      case 'contains':
        matches = searchValue.includes(condValue as string)
        if (matches) {
          column = targetValue.indexOf(condValue as string) + 1
          matchedText = condValue as string
        }
        break

      case 'not_contains':
        matches = !searchIn.includes(condValue as string)
        break

      case 'matches':
        const regex =
          condValue instanceof RegExp
            ? condValue
            : new RegExp(
                condValue as string,
                condition.caseSensitive ? '' : 'i'
              )
        const regexMatch = targetValue.match(regex)
        matches = regexMatch !== null
        if (matches && regexMatch) {
          column = (regexMatch.index || 0) + 1
          matchedText = regexMatch[0]
        }
        break

      case 'not_matches':
        const notRegex =
          condValue instanceof RegExp
            ? condValue
            : new RegExp(
                condValue as string,
                condition.caseSensitive ? '' : 'i'
              )
        matches = !notRegex.test(searchIn)
        break

      case 'starts_with':
        matches = searchValue.startsWith(condValue as string)
        if (matches) matchedText = condValue as string
        break

      case 'ends_with':
        matches = searchValue.endsWith(condValue as string)
        if (matches) matchedText = condValue as string
        break

      case 'equals':
        matches = searchValue === condValue
        if (matches) matchedText = targetValue
        break

      case 'not_equals':
        matches = searchValue !== condValue
        break

      case 'in_list':
        matches = (condValue as string[]).some(v =>
          condition.caseSensitive
            ? searchValue === v
            : searchValue === v.toLowerCase()
        )
        break

      case 'not_in_list':
        matches = !(condValue as string[]).some(v =>
          condition.caseSensitive
            ? searchValue === v
            : searchValue === v.toLowerCase()
        )
        break

      case 'greater_than':
        const numValue = parseFloat(targetValue)
        matches = !isNaN(numValue) && numValue > (condValue as number)
        break

      case 'less_than':
        const numValue2 = parseFloat(targetValue)
        matches = !isNaN(numValue2) && numValue2 < (condValue as number)
        break
    }

    return { matches, column, matchedText }
  }

  /**
   * Get context around a line
   */
  private getContext(
    lines: string[],
    lineIndex: number,
    contextLines: number = 2
  ): string {
    const start = Math.max(0, lineIndex - contextLines)
    const end = Math.min(lines.length - 1, lineIndex + contextLines)

    return lines.slice(start, end + 1).join('\n')
  }

  /**
   * Convert rule matches to security issues
   */
  matchesToSecurityIssues(
    matches: RuleMatch[],
    filename: string
  ): EnhancedSecurityIssue[] {
    return matches.map(match => ({
      type: match.rule.category.toLowerCase().replace(/\s+/g, '_'),
      severity: match.rule.severity,
      line: match.line,
      column: match.column,
      description: match.rule.message,
      pattern: match.matchedText,
      recommendation: match.rule.recommendation,
      cweId: match.rule.cweId,
      confidence: 0.8, // Custom rules have high confidence by design
      file: filename,
      framework: undefined,
      context: undefined,
      dataFlow: undefined,
      sanitizers: undefined,
      relatedTypes: match.rule.tags,
    }))
  }

  /**
   * Get all rules
   */
  getAllRules(): CustomRule[] {
    return Array.from(this.rules.values())
  }

  /**
   * Get rules by category
   */
  getRulesByCategory(category: string): CustomRule[] {
    return Array.from(this.rules.values()).filter(r => r.category === category)
  }

  /**
   * Get enabled rules
   */
  getEnabledRules(): CustomRule[] {
    return Array.from(this.rules.values()).filter(r => r.enabled)
  }

  /**
   * Export rules to JSON
   */
  exportRules(): string {
    const rules = Array.from(this.rules.values())
    return JSON.stringify(rules, null, 2)
  }

  /**
   * Import rules from JSON
   */
  importRules(json: string): RuleValidation[] {
    try {
      const rules = JSON.parse(json) as CustomRule[]
      const validations: RuleValidation[] = []

      for (const rule of rules) {
        const validation = this.addRule(rule)
        validations.push(validation)
      }

      return validations
    } catch (e) {
      return [
        {
          valid: false,
          errors: [`Failed to parse JSON: ${(e as Error).message}`],
          warnings: [],
        },
      ]
    }
  }
}

/**
 * Singleton instance
 */
let customRuleEngine: CustomRuleEngine | null = null

/**
 * Get or create the custom rule engine
 */
export function getCustomRuleEngine(): CustomRuleEngine {
  if (!customRuleEngine) {
    customRuleEngine = new CustomRuleEngine()
  }
  return customRuleEngine
}
