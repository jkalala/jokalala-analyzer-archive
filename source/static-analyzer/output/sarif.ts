/**
 * SARIF (Static Analysis Results Interchange Format) Output Module
 *
 * Implements SARIF 2.1.0 specification for standardized security analysis output.
 * Compatible with:
 * - GitHub Code Scanning
 * - GitLab SAST
 * - Azure DevOps
 * - VS Code SARIF Viewer
 * - SonarQube
 *
 * @see https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
 */

import fs from 'fs'
import { computeFindingFingerprint } from '../finding-fingerprint'
import { EnhancedSecurityIssue, Severity } from '../types'

// ============================================================================
// SARIF TYPES (v2.1.0)
// ============================================================================

export interface SarifLog {
  $schema: string
  version: '2.1.0'
  runs: SarifRun[]
}

export interface SarifRun {
  tool: SarifTool
  results: SarifResult[]
  artifacts?: SarifArtifact[]
  invocations?: SarifInvocation[]
  automationDetails?: SarifAutomationDetails
  taxonomies?: SarifTaxonomy[]
}

export interface SarifTool {
  driver: SarifToolComponent
  extensions?: SarifToolComponent[]
}

export interface SarifToolComponent {
  name: string
  version: string
  informationUri?: string
  organization?: string
  fullName?: string
  semanticVersion?: string
  downloadUri?: string
  rules?: SarifRule[]
  notifications?: SarifReportingDescriptor[]
  taxa?: SarifReportingDescriptor[]
}

export interface SarifRule {
  id: string
  name?: string
  shortDescription?: SarifMultiformatMessageString
  fullDescription?: SarifMultiformatMessageString
  helpUri?: string
  help?: SarifMultiformatMessageString
  defaultConfiguration?: SarifRuleConfiguration
  properties?: SarifPropertyBag
  relationships?: SarifRelationship[]
}

export interface SarifRuleConfiguration {
  level?: SarifLevel
  enabled?: boolean
  rank?: number
  parameters?: SarifPropertyBag
}

export interface SarifRelationship {
  target: SarifReportingDescriptorReference
  kinds?: string[]
}

export interface SarifReportingDescriptorReference {
  id: string
  index?: number
  guid?: string
  toolComponent?: SarifToolComponentReference
}

export interface SarifToolComponentReference {
  name?: string
  index?: number
  guid?: string
}

export interface SarifReportingDescriptor {
  id: string
  name?: string
  shortDescription?: SarifMultiformatMessageString
  fullDescription?: SarifMultiformatMessageString
}

export interface SarifResult {
  ruleId: string
  ruleIndex?: number
  rule?: SarifReportingDescriptorReference
  kind?: 'notApplicable' | 'pass' | 'fail' | 'review' | 'open' | 'informational'
  level?: SarifLevel
  message: SarifMessage
  locations?: SarifLocation[]
  analysisTarget?: SarifArtifactLocation
  fingerprints?: Record<string, string>
  partialFingerprints?: Record<string, string>
  codeFlows?: SarifCodeFlow[]
  fixes?: SarifFix[]
  relatedLocations?: SarifLocation[]
  taxa?: SarifReportingDescriptorReference[]
  properties?: SarifPropertyBag
}

export interface SarifMessage {
  text?: string
  markdown?: string
  id?: string
  arguments?: string[]
}

export interface SarifMultiformatMessageString {
  text: string
  markdown?: string
}

export interface SarifLocation {
  id?: number
  physicalLocation?: SarifPhysicalLocation
  logicalLocations?: SarifLogicalLocation[]
  message?: SarifMessage
}

export interface SarifPhysicalLocation {
  artifactLocation?: SarifArtifactLocation
  region?: SarifRegion
  contextRegion?: SarifRegion
}

export interface SarifArtifactLocation {
  uri?: string
  uriBaseId?: string
  index?: number
  description?: SarifMessage
}

export interface SarifRegion {
  startLine?: number
  startColumn?: number
  endLine?: number
  endColumn?: number
  charOffset?: number
  charLength?: number
  byteOffset?: number
  byteLength?: number
  snippet?: SarifArtifactContent
  message?: SarifMessage
}

export interface SarifArtifactContent {
  text?: string
  binary?: string
  rendered?: SarifMultiformatMessageString
}

export interface SarifLogicalLocation {
  name?: string
  index?: number
  fullyQualifiedName?: string
  decoratedName?: string
  parentIndex?: number
  kind?: string
}

export interface SarifArtifact {
  location?: SarifArtifactLocation
  parentIndex?: number
  offset?: number
  length?: number
  roles?: string[]
  mimeType?: string
  contents?: SarifArtifactContent
  encoding?: string
  sourceLanguage?: string
  hashes?: Record<string, string>
  lastModifiedTimeUtc?: string
  description?: SarifMessage
}

export interface SarifInvocation {
  executionSuccessful: boolean
  commandLine?: string
  arguments?: string[]
  responseFiles?: SarifArtifactLocation[]
  startTimeUtc?: string
  endTimeUtc?: string
  exitCode?: number
  ruleConfigurationOverrides?: SarifConfigurationOverride[]
  toolExecutionNotifications?: SarifNotification[]
  toolConfigurationNotifications?: SarifNotification[]
  exitCodeDescription?: string
  exitSignalName?: string
  exitSignalNumber?: number
  processStartFailureMessage?: string
  workingDirectory?: SarifArtifactLocation
  environmentVariables?: Record<string, string>
}

export interface SarifConfigurationOverride {
  configuration: SarifRuleConfiguration
  descriptor: SarifReportingDescriptorReference
}

export interface SarifNotification {
  descriptor?: SarifReportingDescriptorReference
  associatedRule?: SarifReportingDescriptorReference
  locations?: SarifLocation[]
  message: SarifMessage
  level?: SarifLevel
  threadId?: number
  timeUtc?: string
  exception?: SarifException
  properties?: SarifPropertyBag
}

export interface SarifException {
  kind?: string
  message?: string
  stack?: SarifStack
  innerExceptions?: SarifException[]
}

export interface SarifStack {
  message?: SarifMessage
  frames: SarifStackFrame[]
}

export interface SarifStackFrame {
  location?: SarifLocation
  module?: string
  threadId?: number
  parameters?: string[]
}

export interface SarifCodeFlow {
  message?: SarifMessage
  threadFlows: SarifThreadFlow[]
}

export interface SarifThreadFlow {
  id?: string
  message?: SarifMessage
  locations: SarifThreadFlowLocation[]
}

export interface SarifThreadFlowLocation {
  location?: SarifLocation
  stack?: SarifStack
  kinds?: string[]
  taxa?: SarifReportingDescriptorReference[]
  module?: string
  state?: Record<string, SarifMultiformatMessageString>
  nestingLevel?: number
  executionOrder?: number
  executionTimeUtc?: string
  importance?: 'important' | 'essential' | 'unimportant'
}

export interface SarifFix {
  description?: SarifMessage
  artifactChanges: SarifArtifactChange[]
}

export interface SarifArtifactChange {
  artifactLocation: SarifArtifactLocation
  replacements: SarifReplacement[]
}

export interface SarifReplacement {
  deletedRegion: SarifRegion
  insertedContent?: SarifArtifactContent
}

export interface SarifAutomationDetails {
  description?: SarifMessage
  id?: string
  guid?: string
  correlationGuid?: string
}

export interface SarifTaxonomy {
  guid?: string
  name: string
  organization?: string
  shortDescription?: SarifMultiformatMessageString
  fullDescription?: SarifMultiformatMessageString
  downloadUri?: string
  informationUri?: string
  isComprehensive?: boolean
  taxa?: SarifReportingDescriptor[]
}

export interface SarifPropertyBag {
  [key: string]: unknown
  tags?: string[]
}

export type SarifLevel = 'none' | 'note' | 'warning' | 'error'

// ============================================================================
// SARIF CONFIGURATION
// ============================================================================

export interface SarifOutputOptions {
  toolName?: string
  toolVersion?: string
  toolOrganization?: string
  toolInformationUri?: string
  includeRules?: boolean
  includeArtifacts?: boolean
  includeInvocation?: boolean
  includeTaxonomies?: boolean
  baseUri?: string
  runAutomationId?: string
  pretty?: boolean
}

const DEFAULT_OPTIONS: SarifOutputOptions = {
  toolName: 'Jokalala Code Analyzer',
  toolVersion: '1.0.0',
  toolOrganization: 'Jokalala Tecnologias',
  toolInformationUri: 'https://jokalala.com/code-analyzer',
  includeRules: true,
  includeArtifacts: true,
  includeInvocation: true,
  includeTaxonomies: true,
  baseUri: '%SRCROOT%',
  pretty: true,
}

// ============================================================================
// CWE TAXONOMY
// ============================================================================

const CWE_TAXONOMY: SarifTaxonomy = {
  name: 'CWE',
  organization: 'MITRE',
  shortDescription: { text: 'Common Weakness Enumeration' },
  informationUri: 'https://cwe.mitre.org/',
  isComprehensive: false,
  taxa: [
    {
      id: 'CWE-22',
      name: 'Path Traversal',
      shortDescription: {
        text: 'Improper Limitation of a Pathname to a Restricted Directory',
      },
    },
    {
      id: 'CWE-78',
      name: 'OS Command Injection',
      shortDescription: {
        text: 'Improper Neutralization of Special Elements used in an OS Command',
      },
    },
    {
      id: 'CWE-79',
      name: 'Cross-site Scripting (XSS)',
      shortDescription: {
        text: 'Improper Neutralization of Input During Web Page Generation',
      },
    },
    {
      id: 'CWE-89',
      name: 'SQL Injection',
      shortDescription: {
        text: 'Improper Neutralization of Special Elements used in an SQL Command',
      },
    },
    {
      id: 'CWE-94',
      name: 'Code Injection',
      shortDescription: { text: 'Improper Control of Generation of Code' },
    },
    {
      id: 'CWE-250',
      name: 'Execution with Unnecessary Privileges',
      shortDescription: { text: 'Executing with excessive privileges' },
    },
    {
      id: 'CWE-269',
      name: 'Improper Privilege Management',
      shortDescription: { text: 'Incorrect privilege handling' },
    },
    {
      id: 'CWE-284',
      name: 'Improper Access Control',
      shortDescription: { text: 'Improper restriction of operations' },
    },
    {
      id: 'CWE-311',
      name: 'Missing Encryption',
      shortDescription: { text: 'Missing Encryption of Sensitive Data' },
    },
    {
      id: 'CWE-319',
      name: 'Cleartext Transmission',
      shortDescription: {
        text: 'Cleartext Transmission of Sensitive Information',
      },
    },
    {
      id: 'CWE-400',
      name: 'Resource Exhaustion',
      shortDescription: { text: 'Uncontrolled Resource Consumption' },
    },
    {
      id: 'CWE-502',
      name: 'Deserialization of Untrusted Data',
      shortDescription: { text: 'Unsafe object deserialization' },
    },
    {
      id: 'CWE-611',
      name: 'XXE',
      shortDescription: {
        text: 'Improper Restriction of XML External Entity Reference',
      },
    },
    {
      id: 'CWE-693',
      name: 'Protection Mechanism Failure',
      shortDescription: { text: 'Security protection not effective' },
    },
    {
      id: 'CWE-732',
      name: 'Incorrect Permission Assignment',
      shortDescription: { text: 'Permissions assigned incorrectly' },
    },
    {
      id: 'CWE-778',
      name: 'Insufficient Logging',
      shortDescription: { text: 'Insufficient Logging and Monitoring' },
    },
    {
      id: 'CWE-798',
      name: 'Hardcoded Credentials',
      shortDescription: { text: 'Use of Hard-coded Credentials' },
    },
    {
      id: 'CWE-829',
      name: 'Untrusted Functionality',
      shortDescription: {
        text: 'Inclusion of Functionality from Untrusted Control Sphere',
      },
    },
    {
      id: 'CWE-918',
      name: 'SSRF',
      shortDescription: { text: 'Server-Side Request Forgery' },
    },
    {
      id: 'CWE-1104',
      name: 'Unmaintained Components',
      shortDescription: { text: 'Use of Unmaintained Third Party Components' },
    },
  ],
}

// ============================================================================
// SEVERITY MAPPING
// ============================================================================

/**
 * Map internal severity to SARIF level
 */
function severityToSarifLevel(severity: Severity): SarifLevel {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error'
    case 'medium':
      return 'warning'
    case 'low':
      return 'note'
    default:
      return 'warning'
  }
}

/**
 * Map internal severity to SARIF rule rank (0.0 to 100.0)
 */
function severityToRank(severity: Severity): number {
  switch (severity) {
    case 'critical':
      return 100.0
    case 'high':
      return 80.0
    case 'medium':
      return 50.0
    case 'low':
      return 20.0
    default:
      return 50.0
  }
}

// ============================================================================
// SARIF GENERATION
// ============================================================================

/**
 * Convert security issues to SARIF format
 */
export function toSarif(
  issues: EnhancedSecurityIssue[],
  filePath?: string,
  options: SarifOutputOptions = {}
): SarifLog {
  const opts = { ...DEFAULT_OPTIONS, ...options }

  // Build rules from unique issues
  const rulesMap = new Map<string, SarifRule>()
  for (const issue of issues) {
    const ruleId = issue.cweId || issue.pattern || issue.type
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, createRule(issue))
    }
  }
  const rules = Array.from(rulesMap.values())

  // Build results
  const results = issues.map((issue, index) =>
    createResult(issue, filePath, rules, index)
  )

  // Build artifacts
  const artifacts: SarifArtifact[] = []
  if (opts.includeArtifacts && filePath) {
    const firstIssue = issues[0]
    artifacts.push({
      location: {
        uri: filePath,
        uriBaseId: opts.baseUri,
      },
      sourceLanguage: firstIssue?.language || 'unknown',
    } as SarifArtifact)
  }

  // Build invocation
  const invocations: SarifInvocation[] = []
  if (opts.includeInvocation) {
    invocations.push({
      executionSuccessful: true,
      startTimeUtc: new Date().toISOString(),
      endTimeUtc: new Date().toISOString(),
    })
  }

  // Build taxonomies
  const taxonomies: SarifTaxonomy[] = []
  if (opts.includeTaxonomies) {
    taxonomies.push(CWE_TAXONOMY)
  }

  const run: SarifRun = {
    tool: {
      driver: {
        name: opts.toolName!,
        version: opts.toolVersion!,
        organization: opts.toolOrganization,
        informationUri: opts.toolInformationUri,
        rules: opts.includeRules ? rules : undefined,
      },
    },
    results,
    artifacts: artifacts.length > 0 ? artifacts : undefined,
    invocations: invocations.length > 0 ? invocations : undefined,
    taxonomies: taxonomies.length > 0 ? taxonomies : undefined,
    automationDetails: opts.runAutomationId
      ? {
          id: opts.runAutomationId,
        }
      : undefined,
  }

  return {
    $schema:
      'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [run],
  }
}

/**
 * Create a SARIF rule from a security issue
 */
function createRule(issue: EnhancedSecurityIssue): SarifRule {
  const ruleId = issue.cweId || issue.pattern || issue.type

  const rule: SarifRule = {
    id: ruleId,
    name: issue.pattern || issue.type,
    shortDescription: {
      text: issue.type,
    },
    fullDescription: {
      text: issue.description,
    },
    defaultConfiguration: {
      level: severityToSarifLevel(issue.severity),
      enabled: true,
      rank: severityToRank(issue.severity),
    },
    help: issue.recommendation
      ? {
          text: issue.recommendation,
          markdown: `## Recommendation\n\n${issue.recommendation}`,
        }
      : undefined,
    properties: {
      tags: [issue.severity, issue.language || 'unknown'],
      'security-severity': severityToSecuritySeverity(issue.severity),
    },
  }

  // Add CWE relationship
  if (issue.cweId) {
    rule.relationships = [
      {
        target: {
          id: issue.cweId,
          toolComponent: { name: 'CWE' },
        },
        kinds: ['superset'],
      },
    ]
  }

  return rule
}

/**
 * Map severity to security-severity score (0.0 to 10.0)
 */
function severityToSecuritySeverity(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return '9.8'
    case 'high':
      return '7.5'
    case 'medium':
      return '5.0'
    case 'low':
      return '2.5'
    default:
      return '5.0'
  }
}

/**
 * Create a SARIF result from a security issue
 */
function createResult(
  issue: EnhancedSecurityIssue,
  filePath: string | undefined,
  rules: SarifRule[],
  index: number
): SarifResult {
  const ruleId = issue.cweId || issue.pattern || issue.type
  const ruleIndex = rules.findIndex(r => r.id === ruleId)

  const result: SarifResult = {
    ruleId,
    ruleIndex: ruleIndex >= 0 ? ruleIndex : undefined,
    level: severityToSarifLevel(issue.severity),
    kind: 'fail',
    message: {
      text: issue.description,
      markdown: formatMarkdownMessage(issue),
    },
    locations: [],
    partialFingerprints: {
      primaryLocationLineHash: acceptanceFingerprint(issue, filePath),
      jokalalaFingerprintVersion: 'jfp2',
    },
    properties: {
      severity: issue.severity,
      category: issue.language || 'security',
    },
  }

  // Add location
  if (filePath || issue.line) {
    result.locations = [
      {
        physicalLocation: {
          artifactLocation: filePath
            ? {
                uri: filePath,
                uriBaseId: '%SRCROOT%',
              }
            : undefined,
          region: {
            startLine: issue.line || 1,
            startColumn: issue.column || 1,
            endLine: issue.endLine || issue.line || 1,
            endColumn:
              issue.endColumn || (issue.column ? issue.column + 1 : undefined),
          },
        },
      },
    ]
  }

  // Add CWE taxa reference
  if (issue.cweId) {
    result.taxa = [
      {
        id: issue.cweId,
        toolComponent: { name: 'CWE', index: 0 },
      },
    ]
  }

  return result
}

/**
 * Format issue as markdown message
 */
function formatMarkdownMessage(issue: EnhancedSecurityIssue): string {
  let markdown = `**${issue.type}**\n\n${issue.description}`

  if (issue.cweId) {
    markdown += `\n\n**CWE:** [${issue.cweId}](https://cwe.mitre.org/data/definitions/${issue.cweId.replace('CWE-', '')}.html)`
  }

  if (issue.recommendation) {
    markdown += `\n\n**Recommendation:** ${issue.recommendation}`
  }

  return markdown
}

function lineContext(
  filePath: string | undefined,
  line: number | undefined,
  snippet: string
): { before: string; lineText: string; after: string } {
  if (!filePath || !line) return { before: '', lineText: snippet, after: '' }
  try {
    const lines = fs.readFileSync(filePath, 'utf8').split('\n')
    const index = line - 1
    if (index < 0 || index >= lines.length) {
      return { before: '', lineText: snippet, after: '' }
    }
    return {
      before: index > 0 ? (lines[index - 1] ?? '') : '',
      lineText: lines[index] ?? snippet,
      after: lines[index + 1] ?? '',
    }
  } catch {
    return { before: '', lineText: snippet, after: '' }
  }
}

/**
 * Acceptance digest. The version property on the SARIF result names this
 * function as `jfp2`. Neighbor lines come from the file when it can be read.
 */
function acceptanceFingerprint(
  issue: EnhancedSecurityIssue,
  filePath?: string
): string {
  const context = lineContext(filePath, issue.line, issue.codeSnippet || '')
  return computeFindingFingerprint(
    issue.ruleId || issue.cweId || issue.pattern || issue.type || '',
    filePath || '',
    context.lineText,
    {
      before: context.before,
      after: context.after,
      sanitizers: issue.sanitizers,
    }
  )
}

/** Tell `jfp2` apart from the three historical `primaryLocationLineHash` shapes. */
export function sarifFingerprintKind(
  hash: string,
  version?: string
): 'jfp2' | 'legacy-pipe-phi' | 'cli-line-bucket' | 'node-base64-v0' {
  if (version === 'jfp2') return 'jfp2'
  if (/^[0-9a-fA-F]{64}$/.test(hash)) return 'legacy-pipe-phi'
  if (/^[0-9a-fA-F]{1,16}$/.test(hash)) return 'cli-line-bucket'
  return 'node-base64-v0'
}

// ============================================================================
// SERIALIZATION
// ============================================================================

/**
 * Convert SARIF log to JSON string
 */
export function sarifToJson(sarif: SarifLog, pretty = true): string {
  return JSON.stringify(sarif, null, pretty ? 2 : undefined)
}

/**
 * Convert security issues directly to SARIF JSON string
 */
export function issuesToSarifJson(
  issues: EnhancedSecurityIssue[],
  filePath?: string,
  options: SarifOutputOptions = {}
): string {
  const sarif = toSarif(issues, filePath, options)
  return sarifToJson(sarif, options.pretty ?? true)
}

// ============================================================================
// GITHUB CODE SCANNING FORMAT
// ============================================================================

/**
 * Generate SARIF output specifically formatted for GitHub Code Scanning
 */
export function toGitHubSarif(
  issues: EnhancedSecurityIssue[],
  filePath?: string,
  repoPath?: string
): SarifLog {
  const sarif = toSarif(issues, filePath, {
    toolName: 'Jokalala Code Analyzer',
    toolVersion: '1.0.0',
    toolInformationUri: 'https://github.com/jkalala/jokalala',
    includeRules: true,
    includeArtifacts: true,
    includeInvocation: true,
    includeTaxonomies: true,
    baseUri: repoPath || '%SRCROOT%',
  })

  // GitHub requires specific format tweaks
  if (sarif.runs[0]) {
    sarif.runs[0].automationDetails = {
      id: `jokalala-security-scan/${new Date().toISOString()}`,
    }
  }

  return sarif
}

// ============================================================================
// GITLAB SAST FORMAT
// ============================================================================

/**
 * Generate SARIF output formatted for GitLab SAST
 */
export function toGitLabSarif(
  issues: EnhancedSecurityIssue[],
  filePath?: string
): SarifLog {
  return toSarif(issues, filePath, {
    toolName: 'Jokalala Code Analyzer',
    toolVersion: '1.0.0',
    includeRules: true,
    includeArtifacts: true,
    includeInvocation: true,
    includeTaxonomies: false, // GitLab doesn't use taxonomies
  })
}

// ============================================================================
// VALIDATION
// ============================================================================

/**
 * Validate a SARIF log structure
 */
export function validateSarif(sarif: SarifLog): {
  valid: boolean
  errors: string[]
} {
  const errors: string[] = []

  if (!sarif.$schema) {
    errors.push('Missing $schema field')
  }

  if (sarif.version !== '2.1.0') {
    errors.push('Invalid or missing version (must be 2.1.0)')
  }

  if (!Array.isArray(sarif.runs) || sarif.runs.length === 0) {
    errors.push('Missing or empty runs array')
  } else {
    for (let i = 0; i < sarif.runs.length; i++) {
      const run = sarif.runs[i]

      if (!run.tool?.driver?.name) {
        errors.push(`Run ${i}: Missing tool driver name`)
      }

      if (!Array.isArray(run.results)) {
        errors.push(`Run ${i}: Missing results array`)
      } else {
        for (let j = 0; j < run.results.length; j++) {
          const result = run.results[j]

          if (!result.ruleId) {
            errors.push(`Run ${i}, Result ${j}: Missing ruleId`)
          }

          if (!result.message) {
            errors.push(`Run ${i}, Result ${j}: Missing message`)
          }
        }
      }
    }
  }

  return {
    valid: errors.length === 0,
    errors,
  }
}

// ============================================================================
// STATISTICS
// ============================================================================

/**
 * Get statistics from SARIF log
 */
export function getSarifStats(sarif: SarifLog): {
  totalResults: number
  byLevel: Record<string, number>
  byRule: Record<string, number>
  filesAffected: number
} {
  const byLevel: Record<string, number> = {}
  const byRule: Record<string, number> = {}
  const filesSet = new Set<string>()
  let totalResults = 0

  for (const run of sarif.runs) {
    for (const result of run.results) {
      totalResults++

      // Count by level
      const level = result.level || 'warning'
      byLevel[level] = (byLevel[level] || 0) + 1

      // Count by rule
      byRule[result.ruleId] = (byRule[result.ruleId] || 0) + 1

      // Track files
      for (const location of result.locations || []) {
        const uri = location.physicalLocation?.artifactLocation?.uri
        if (uri) filesSet.add(uri)
      }
    }
  }

  return {
    totalResults,
    byLevel,
    byRule,
    filesAffected: filesSet.size,
  }
}
