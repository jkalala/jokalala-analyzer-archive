/**
 * Language-specific security analyzer dispatch
 *
 * Wires per-language runners (Scala/Dart/Vue/… plus P3b IaC: Dockerfile,
 * Terraform, Kubernetes) into DeterministicEngine Stage 1 via
 * `runLanguageSpecificAnalysis`. Unlisted languages return [].
 *
 * kotlin.ts / swift.ts only export CWE rule data (no runners) — deferred.
 */

import type { EnhancedSecurityIssue } from '../types'
import type { StaticSecurityIssue } from '../../static-code-analyzer'
import { analyzeKubernetesSecurity } from '../iac/kubernetes'
import { analyzeTerraformSecurity } from '../iac/terraform'
import { analyzeHelmSecurity } from '../iac/helm'
import { analyzeCloudFormationSecurity } from '../iac/cloudformation'
import { analyzeDartCode } from './dart'
import { analyzeDockerfileSecurity } from './dockerfile'
import { analyzeDockerComposeSecurity } from './docker-compose'
import { analyzeObjectiveCCode } from './objective-c'
import { analyzeRustSecurity } from './rust'
import { analyzeScalaCode } from './scala'
import { analyzeSolidityCode } from './solidity'
import { analyzeSvelteCode } from './svelte'
import { analyzeVueCode } from './vue'

/** Languages with a real per-language analyzer wired up here. */
export const LANGUAGE_SPECIFIC_ANALYZERS = [
  'scala',
  'dart',
  'vue',
  'svelte',
  'solidity',
  'objective-c',
  'rust',
  // P3b/P3c IaC
  'dockerfile',
  'terraform',
  'kubernetes',
  'helm',
  'docker-compose',
  'cloudformation',
] as const

export function runLanguageSpecificAnalysis(
  code: string,
  language: string,
  filePath?: string
): EnhancedSecurityIssue[] {
  try {
    let issues: EnhancedSecurityIssue[] = []
    switch (language.toLowerCase()) {
      case 'scala':
        issues = analyzeScalaCode(code, filePath).issues || []
        break
      case 'dart':
        issues = analyzeDartCode(code, filePath).issues || []
        break
      case 'vue':
        issues = analyzeVueCode(code, filePath).issues || []
        break
      case 'svelte':
        issues = analyzeSvelteCode(code, filePath).issues || []
        break
      case 'solidity':
        issues = analyzeSolidityCode(code, filePath).issues || []
        break
      case 'objective-c':
        issues = analyzeObjectiveCCode(code, filePath).issues || []
        break
      case 'rust':
        issues = analyzeRustSecurity(code, filePath)
        break
      case 'dockerfile':
      case 'docker':
        issues = analyzeDockerfileSecurity(code)
        break
      case 'terraform':
      case 'hcl':
      case 'tf':
        issues = analyzeTerraformSecurity(code)
        break
      case 'kubernetes':
      case 'k8s':
        issues = analyzeKubernetesSecurity(code)
        break
      case 'helm':
        issues = analyzeHelmSecurity(code, filePath)
        break
      case 'docker-compose':
      case 'compose':
        issues = analyzeDockerComposeSecurity(code)
        break
      case 'cloudformation':
      case 'cfn':
        issues = analyzeCloudFormationSecurity(code)
        break
      default:
        break
    }

    issues = issues.concat(supplementalFindings(code, language.toLowerCase()))
    if (issues.length === 0) return []

    // None of these modules set `.pattern`/`.type` on their issues, but
    // VulnerabilityAggregator (used by enhanced-static-analyzer.ts) calls
    // `.replace()`/`.toLowerCase()` on both unconditionally - give every
    // issue a fallback for each so that doesn't throw.
    return issues.map(issue => {
      const cweId = (issue.cwe as string) || issue.cweId
      return {
        ...issue,
        pattern:
          issue.pattern || cweId || issue.type || 'language-specific-finding',
        type: issue.type || toIssueType(cweId),
        confidence: issue.confidence ?? 0.85,
      }
    })
  } catch (error) {
    console.error(
      `[LanguageSpecificAnalyzer] Failed to analyze ${language} code:`,
      error
    )
    return []
  }
}

const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low'])

/**
 * Maps the CWE ids actually used across scala/dart/vue/svelte/solidity/
 * objective-c/rust's pattern sets to StaticSecurityIssue's SecurityIssueType
 * enum. Not every CWE these modules reference has a matching enum value;
 * unmapped ones fall back to 'security_misconfiguration'. Severity,
 * description, cweId, and recommendation always carry through regardless -
 * this mapping only affects how a finding is categorized/grouped.
 */
const CWE_TO_ISSUE_TYPE: Record<string, StaticSecurityIssue['type']> = {
  'CWE-78': 'command_injection',
  'CWE-79': 'xss',
  'CWE-89': 'sql_injection',
  'CWE-90': 'insecure_direct_object_reference',
  'CWE-94': 'code_injection',
  'CWE-95': 'code_injection',
  'CWE-22': 'path_traversal',
  'CWE-119': 'buffer_overflow',
  'CWE-190': 'buffer_overflow',
  'CWE-134': 'code_injection',
  'CWE-200': 'information_exposure',
  'CWE-312': 'information_exposure',
  'CWE-319': 'information_exposure',
  'CWE-532': 'information_exposure',
  'CWE-295': 'insecure_authentication',
  'CWE-287': 'insecure_authentication',
  'CWE-798': 'hardcoded_secret',
  'CWE-259': 'hardcoded_secret',
  'CWE-326': 'weak_crypto',
  'CWE-327': 'weak_crypto',
  'CWE-328': 'weak_crypto',
  'CWE-330': 'insecure_random',
  'CWE-347': 'jwt_manipulation',
  'CWE-352': 'csrf',
  'CWE-353': 'csrf',
  'CWE-359': 'information_exposure',
  'CWE-362': 'race_condition',
  'CWE-400': 'security_misconfiguration',
  'CWE-416': 'buffer_overflow',
  'CWE-476': 'buffer_overflow',
  'CWE-502': 'insecure_deserialization',
  'CWE-601': 'open_redirect',
  'CWE-611': 'xxe',
  'CWE-614': 'insecure_cookie',
  'CWE-693': 'security_misconfiguration',
  'CWE-862': 'missing_authorization',
  'CWE-863': 'missing_authorization',
  'CWE-918': 'ssrf',
  'CWE-922': 'insecure_storage',
  'CWE-942': 'security_misconfiguration',
  'CWE-943': 'nosql_injection',
}

function lineOf(code: string, index: number): number {
  return code.slice(0, index).split('\n').length
}

function hit(
  code: string,
  pattern: RegExp,
  fields: {
    cweId: string
    severity: 'critical' | 'high' | 'medium' | 'low'
    description: string
    recommendation: string
  }
): EnhancedSecurityIssue | null {
  pattern.lastIndex = 0
  const match = pattern.exec(code)
  if (!match || match.index === undefined) return null
  return {
    type: fields.cweId,
    cweId: fields.cweId,
    severity: fields.severity,
    line: lineOf(code, match.index),
    column: 1,
    description: fields.description,
    pattern: match[0],
    recommendation: fields.recommendation,
    confidence: 0.8,
  }
}

/**
 * Clear sinks the shared rule packs do not cover: unchecked C indexes,
 * unused malloc, eval of an identifier, predictable /tmp files, PHP query
 * concatenation, and Go shell commands.
 */
function supplementalFindings(
  code: string,
  language: string
): EnhancedSecurityIssue[] {
  const found: EnhancedSecurityIssue[] = []
  code = code.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '').replace(/#[^\n]*/g, '')
  const add = (
    pattern: RegExp,
    fields: Parameters<typeof hit>[2]
  ) => {
    const issue = hit(code, pattern, fields)
    if (issue) found.push(issue)
  }

  if (language === 'c' || language === 'cpp' || language === 'c++') {
    add(/return\s+\w+\s*\[\s*(?:index|idx|offset)\s*\]/, {
      cweId: 'CWE-125',
      severity: 'high',
      description: 'Array read uses an unchecked index',
      recommendation: 'Check the index against the array length before reading.',
    })
    if (/\bmalloc\s*\(/.test(code) && !/\bfree\s*\(/.test(code) && !/\b(?:strcpy|memcpy|memmove)\s*\(/.test(code)) {
      add(/\bmalloc\s*\(/, {
        cweId: 'CWE-401',
        severity: 'medium',
        description: 'Allocated memory is never released',
        recommendation: 'Free every malloc before the function returns.',
      })
    }
    if (/\bprintf\s*\(\s*"%s/.test(code) && !/\bNULL\b/.test(code)) {
      add(/\bprintf\s*\(\s*"%s/, {
        cweId: 'CWE-476',
        severity: 'high',
        description: 'Pointer is passed to printf without a NULL check',
        recommendation: 'Return early when the pointer is NULL.',
      })
    }
    add(/unsigned\s+int\s+\w+\s*=\s*\w+\s*-\s*\d+/, {
      cweId: 'CWE-191',
      severity: 'high',
      description: 'Unsigned subtraction can wrap below zero',
      recommendation: 'Compare the operand with the subtrahend before subtracting.',
    })
  }

  if (language === 'javascript' || language === 'typescript') {
    if (
      /readFileSync\s*\(/.test(code) &&
      /['"][^'"]*['"]\s*\+\s*[A-Za-z_$]/.test(code) &&
      !/basename\s*\(/.test(code)
    ) {
      add(/readFileSync\s*\(/, {
        cweId: 'CWE-22',
        severity: 'high',
        description: 'File path is built by concatenating untrusted input',
        recommendation: 'Use path.basename and check the resolved path stays inside the base directory.',
      })
    }
    add(/\beval\s*\(\s*[A-Za-z_$]/, {
      cweId: 'CWE-94',
      severity: 'critical',
      description: 'eval executes an untrusted string',
      recommendation: 'Do not pass untrusted data to eval. Use a parser or a fixed dispatch table.',
    })
  }

  if (language === 'python') {
    if (/\blxml\b/.test(code) && !/defusedxml/.test(code)) {
      add(/\bfromstring\s*\(/, {
        cweId: 'CWE-611',
        severity: 'high',
        description: 'XML parsed with lxml, which resolves external entities',
        recommendation: 'Parse untrusted XML with defusedxml.',
      })
    }
    if (!/mkstemp\s*\(/.test(code)) {
      add(/['"]\/tmp\/[^'"]+['"]/, {
        cweId: 'CWE-377',
        severity: 'medium',
        description: 'Temporary file uses a predictable path',
        recommendation: 'Create temporary files with tempfile.mkstemp.',
      })
    }
  }

  if (language === 'php') {
    if (/mysqli_query\s*\(/.test(code) && /\$\w+/.test(code)) {
      add(/mysqli_query\s*\(/, {
        cweId: 'CWE-89',
        severity: 'critical',
        description: 'SQL query is built with concatenated input',
        recommendation: 'Use mysqli_prepare and bind parameters.',
      })
    }
  }

  if (language === 'go') {
    add(/exec\.Command\s*\([^)]*\+/, {
      cweId: 'CWE-78',
      severity: 'critical',
      description: 'Shell command is built with concatenated input',
      recommendation: 'Pass arguments as a list and do not use sh -c with untrusted text.',
    })
  }

  return found
}

function toIssueType(cwe: string | undefined): StaticSecurityIssue['type'] {
  if (!cwe) return 'security_misconfiguration'
  return CWE_TO_ISSUE_TYPE[cwe] || 'security_misconfiguration'
}

/**
 * Adapts the loosely-typed EnhancedSecurityIssue[] the language modules
 * return into StaticSecurityIssue[], the stricter shape
 * lib/services/static-code-analyzer.ts (the analyzer behind the main web
 * scanner's `/api/agents/dev-assistant/analyze-enhanced` route) uses.
 */
export function toStaticSecurityIssues(
  issues: EnhancedSecurityIssue[]
): StaticSecurityIssue[] {
  return issues.map(issue => {
    const cweId = (issue.cwe as string) || issue.cweId
    return {
      type: toIssueType(cweId),
      severity: VALID_SEVERITIES.has(issue.severity as string)
        ? (issue.severity as StaticSecurityIssue['severity'])
        : 'medium',
      line: typeof issue.line === 'number' ? issue.line : 0,
      column: typeof issue.column === 'number' ? issue.column : 0,
      description:
        issue.description ||
        (issue.title as string) ||
        'Security issue detected',
      pattern:
        (issue.pattern as string) ||
        cweId ||
        (issue.type as string) ||
        'language-specific-pattern',
      cweId,
      recommendation:
        issue.recommendation ||
        (issue.fix as string) ||
        'Review this finding and remediate according to the linked CWE guidance.',
    }
  })
}
