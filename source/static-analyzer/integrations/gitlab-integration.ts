/**
 * GitLab Security Integration Module
 *
 * Provides integration with GitLab's security features:
 * - SAST (Static Application Security Testing) report format
 * - Merge Request discussions
 * - Security dashboard integration
 * - CI/CD pipeline integration
 * - Vulnerability findings API
 */

import { EnhancedSecurityIssue, Severity } from '../types'

// ============================================================================
// TYPES
// ============================================================================

export interface GitLabConfig {
  token: string
  projectId: string | number
  baseUrl?: string // For self-hosted GitLab
}

export interface GitLabSASTReport {
  version: string
  vulnerabilities: GitLabVulnerability[]
  remediations?: GitLabRemediation[]
  scan: GitLabScanInfo
}

export interface GitLabVulnerability {
  id: string
  category: string
  name: string
  message: string
  description: string
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info' | 'Unknown'
  confidence: 'High' | 'Medium' | 'Low' | 'Unknown' | 'Experimental'
  scanner: {
    id: string
    name: string
  }
  location: {
    file: string
    start_line?: number
    end_line?: number
    class?: string
    method?: string
  }
  identifiers: GitLabIdentifier[]
  links?: Array<{
    name?: string
    url: string
  }>
  tracking?: {
    type: string
    items: Array<{
      file: string
      start_line: number
      end_line: number
    }>
  }
  flags?: Array<{
    type: string
    origin: string
    description: string
  }>
  solution?: string
}

export interface GitLabIdentifier {
  type: string
  name: string
  value: string
  url?: string
}

export interface GitLabRemediation {
  fixes: Array<{
    id: string
    cve?: string
  }>
  summary: string
  diff: string
}

export interface GitLabScanInfo {
  scanner: {
    id: string
    name: string
    url?: string
    vendor: {
      name: string
    }
    version: string
  }
  type: string
  start_time: string
  end_time: string
  status: 'success' | 'failure'
}

export interface GitLabMRDiscussion {
  body: string
  position: {
    base_sha: string
    start_sha: string
    head_sha: string
    position_type: 'text'
    new_path: string
    new_line: number
    old_path?: string
    old_line?: number
  }
}

export interface GitLabSecurityFinding {
  id: number
  report_type: string
  name: string
  severity: string
  confidence: string
  scanner: {
    external_id: string
    name: string
    vendor: string
  }
  identifiers: GitLabIdentifier[]
  project_fingerprint: string
  uuid: string
  create_vulnerability_feedback_issue_path: string
  create_vulnerability_feedback_merge_request_path: string
  create_vulnerability_feedback_dismissal_path: string
}

// ============================================================================
// CONSTANTS
// ============================================================================

const SCANNER_INFO = {
  id: 'jokalala-security-scanner',
  name: 'Jokalala Code Analyzer',
  url: 'https://jokalala.com',
  vendor: {
    name: 'Jokalala Tecnologias',
  },
  version: '1.0.0',
}

const SAST_REPORT_VERSION = '15.0.0'

// ============================================================================
// SEVERITY MAPPING
// ============================================================================

/**
 * Map internal severity to GitLab severity
 */
function severityToGitLab(severity: Severity): GitLabVulnerability['severity'] {
  switch (severity) {
    case 'critical':
      return 'Critical'
    case 'high':
      return 'High'
    case 'medium':
      return 'Medium'
    case 'low':
      return 'Low'
    default:
      return 'Unknown'
  }
}

/**
 * Map internal severity to confidence level
 */
function severityToConfidence(severity: Severity): GitLabVulnerability['confidence'] {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'High'
    case 'medium':
      return 'Medium'
    case 'low':
      return 'Low'
    default:
      return 'Unknown'
  }
}

/**
 * Map internal severity to emoji for MR comments
 */
function severityToEmoji(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return '🔴'
    case 'high':
      return '🟠'
    case 'medium':
      return '🟡'
    case 'low':
      return '🔵'
    default:
      return '⚪'
  }
}

// ============================================================================
// VULNERABILITY CONVERSION
// ============================================================================

/**
 * Generate a unique vulnerability ID
 */
function generateVulnerabilityId(issue: EnhancedSecurityIssue, filePath?: string): string {
  const components = [
    issue.type,
    filePath || 'unknown',
    issue.line.toString(),
    issue.cweId || '',
  ]
  // Simple hash-like ID
  const hash = components.join(':').split('').reduce((acc, char) => {
    return ((acc << 5) - acc) + char.charCodeAt(0)
  }, 0)
  return `JOKA-${Math.abs(hash).toString(16).padStart(8, '0')}`
}

/**
 * Create identifiers for a vulnerability
 */
function createIdentifiers(issue: EnhancedSecurityIssue): GitLabIdentifier[] {
  const identifiers: GitLabIdentifier[] = []

  // Add CWE identifier if present
  if (issue.cweId) {
    const cweNumber = issue.cweId.replace('CWE-', '')
    identifiers.push({
      type: 'cwe',
      name: issue.cweId,
      value: cweNumber,
      url: `https://cwe.mitre.org/data/definitions/${cweNumber}.html`,
    })
  }

  // Add internal identifier
  identifiers.push({
    type: 'jokalala_type',
    name: `Jokalala ${issue.type}`,
    value: issue.type,
  })

  return identifiers
}

/**
 * Convert an EnhancedSecurityIssue to GitLab vulnerability format
 */
export function issueToGitLabVulnerability(
  issue: EnhancedSecurityIssue,
  filePath?: string
): GitLabVulnerability {
  return {
    id: generateVulnerabilityId(issue, filePath),
    category: 'sast',
    name: issue.type.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase()),
    message: issue.message || issue.description,
    description: issue.description,
    severity: severityToGitLab(issue.severity),
    confidence: severityToConfidence(issue.severity),
    scanner: {
      id: SCANNER_INFO.id,
      name: SCANNER_INFO.name,
    },
    location: {
      file: filePath || 'unknown',
      start_line: issue.line,
      end_line: issue.endLine || issue.line,
    },
    identifiers: createIdentifiers(issue),
    links: issue.cweId
      ? [
          {
            name: `CWE ${issue.cweId}`,
            url: `https://cwe.mitre.org/data/definitions/${issue.cweId.replace('CWE-', '')}.html`,
          },
        ]
      : undefined,
    solution: issue.recommendation,
  }
}

/**
 * Convert multiple issues to GitLab vulnerabilities
 */
export function issuesToGitLabVulnerabilities(
  issues: EnhancedSecurityIssue[],
  filePath?: string
): GitLabVulnerability[] {
  return issues.map(issue => issueToGitLabVulnerability(issue, filePath))
}

// ============================================================================
// SAST REPORT GENERATION
// ============================================================================

/**
 * Generate a GitLab SAST report
 */
export function generateSASTReport(
  issues: EnhancedSecurityIssue[],
  filePath?: string,
  startTime?: Date,
  endTime?: Date
): GitLabSASTReport {
  const now = new Date()
  const start = startTime || now
  const end = endTime || now

  return {
    version: SAST_REPORT_VERSION,
    vulnerabilities: issuesToGitLabVulnerabilities(issues, filePath),
    scan: {
      scanner: SCANNER_INFO,
      type: 'sast',
      start_time: start.toISOString(),
      end_time: end.toISOString(),
      status: 'success',
    },
  }
}

/**
 * Convert SAST report to JSON string
 */
export function sastReportToJson(report: GitLabSASTReport): string {
  return JSON.stringify(report, null, 2)
}

/**
 * Generate SAST report JSON directly from issues
 */
export function generateSASTReportJson(
  issues: EnhancedSecurityIssue[],
  filePath?: string
): string {
  return sastReportToJson(generateSASTReport(issues, filePath))
}

// ============================================================================
// MR DISCUSSION GENERATION
// ============================================================================

/**
 * Generate MR discussion body for a security issue
 */
export function generateMRDiscussionBody(issue: EnhancedSecurityIssue): string {
  const emoji = severityToEmoji(issue.severity)
  const cweLink = issue.cweId
    ? `[${issue.cweId}](https://cwe.mitre.org/data/definitions/${issue.cweId.replace('CWE-', '')}.html)`
    : ''

  let body = `${emoji} **Security Issue: ${issue.type.replace(/_/g, ' ')}**\n\n`
  body += `**Severity:** ${issue.severity.toUpperCase()}\n`

  if (cweLink) {
    body += `**CWE:** ${cweLink}\n`
  }

  body += `\n${issue.description}\n`

  if (issue.recommendation) {
    body += `\n**💡 Recommendation:**\n${issue.recommendation}\n`
  }

  body += `\n---\n*Detected by Jokalala Code Analyzer*`

  return body
}

/**
 * Create an MR discussion position object
 */
export function createMRDiscussionPosition(
  issue: EnhancedSecurityIssue,
  filePath: string,
  baseSha: string,
  startSha: string,
  headSha: string
): GitLabMRDiscussion['position'] {
  return {
    base_sha: baseSha,
    start_sha: startSha,
    head_sha: headSha,
    position_type: 'text',
    new_path: filePath,
    new_line: issue.line,
  }
}

/**
 * Create a full MR discussion object
 */
export function createMRDiscussion(
  issue: EnhancedSecurityIssue,
  filePath: string,
  baseSha: string,
  startSha: string,
  headSha: string
): GitLabMRDiscussion {
  return {
    body: generateMRDiscussionBody(issue),
    position: createMRDiscussionPosition(issue, filePath, baseSha, startSha, headSha),
  }
}

/**
 * Convert issues to MR discussions
 */
export function issuesToMRDiscussions(
  issues: EnhancedSecurityIssue[],
  filePath: string,
  baseSha: string,
  startSha: string,
  headSha: string
): GitLabMRDiscussion[] {
  return issues.map(issue =>
    createMRDiscussion(issue, filePath, baseSha, startSha, headSha)
  )
}

// ============================================================================
// CI/CD PIPELINE HELPERS
// ============================================================================

/**
 * Generate GitLab CI configuration snippet
 */
export function generateGitLabCIConfig(): string {
  return `# Jokalala Security Scanning
stages:
  - test
  - security

jokalala-sast:
  stage: security
  image: jokalala/code-analyzer:latest
  script:
    - jokalala-scan --format gitlab-sast --output gl-sast-report.json .
  artifacts:
    reports:
      sast: gl-sast-report.json
    paths:
      - gl-sast-report.json
    expire_in: 1 week
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH

# Optional: Dependency scanning
jokalala-dependency-scan:
  stage: security
  image: jokalala/code-analyzer:latest
  script:
    - jokalala-scan --type dependencies --format gitlab-sast --output gl-dependency-report.json .
  artifacts:
    reports:
      dependency_scanning: gl-dependency-report.json
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
`
}

// ============================================================================
// SECURITY DASHBOARD SUMMARY
// ============================================================================

/**
 * Generate a security summary for GitLab pipelines
 */
export function generateSecuritySummary(
  issues: EnhancedSecurityIssue[],
  scanDuration?: number
): string {
  const criticalCount = issues.filter(i => i.severity === 'critical').length
  const highCount = issues.filter(i => i.severity === 'high').length
  const mediumCount = issues.filter(i => i.severity === 'medium').length
  const lowCount = issues.filter(i => i.severity === 'low').length

  let summary = `# 🔒 Security Scan Results\n\n`

  if (issues.length === 0) {
    summary += `✅ **No security vulnerabilities found!**\n\n`
  } else {
    summary += `⚠️ **Found ${issues.length} security issue${issues.length > 1 ? 's' : ''}**\n\n`
  }

  summary += `| Severity | Count | Status |\n`
  summary += `|----------|-------|--------|\n`
  summary += `| 🔴 Critical | ${criticalCount} | ${criticalCount > 0 ? '❌ Blocking' : '✅ Pass'} |\n`
  summary += `| 🟠 High | ${highCount} | ${highCount > 0 ? '⚠️ Review Required' : '✅ Pass'} |\n`
  summary += `| 🟡 Medium | ${mediumCount} | ${mediumCount > 0 ? '📝 Advisory' : '✅ Pass'} |\n`
  summary += `| 🔵 Low | ${lowCount} | ${lowCount > 0 ? '💡 Info' : '✅ Pass'} |\n`

  if (scanDuration) {
    summary += `\n*Scan completed in ${scanDuration}ms*\n`
  }

  // Critical/High findings section
  if (criticalCount > 0 || highCount > 0) {
    summary += `\n## 🚨 Critical/High Severity Findings\n\n`

    const urgentIssues = issues.filter(i => i.severity === 'critical' || i.severity === 'high')
    for (const issue of urgentIssues.slice(0, 5)) {
      const emoji = severityToEmoji(issue.severity)
      summary += `### ${emoji} ${issue.type.replace(/_/g, ' ')}\n`
      summary += `- **Line:** ${issue.line}\n`
      if (issue.cweId) {
        summary += `- **CWE:** [${issue.cweId}](https://cwe.mitre.org/data/definitions/${issue.cweId.replace('CWE-', '')}.html)\n`
      }
      summary += `- **Description:** ${issue.description}\n`
      if (issue.recommendation) {
        summary += `- **Fix:** ${issue.recommendation}\n`
      }
      summary += '\n'
    }

    if (urgentIssues.length > 5) {
      summary += `*...and ${urgentIssues.length - 5} more critical/high issues*\n`
    }
  }

  summary += `\n---\n*Powered by [Jokalala Code Analyzer](https://jokalala.com)*`

  return summary
}

// ============================================================================
// API HELPERS (Mock implementations)
// ============================================================================

/**
 * Create MR discussion via GitLab API
 * Note: This is a mock implementation
 */
export async function createMRDiscussionAPI(
  config: GitLabConfig,
  mrIid: number,
  discussion: GitLabMRDiscussion
): Promise<{ id: number; url: string }> {
  // Mock implementation
  const baseUrl = config.baseUrl || 'https://gitlab.com'
  return {
    id: Date.now(),
    url: `${baseUrl}/${config.projectId}/-/merge_requests/${mrIid}#note_${Date.now()}`,
  }
}

/**
 * Upload SAST report via GitLab API
 * Note: This is a mock implementation
 */
export async function uploadSASTReportAPI(
  config: GitLabConfig,
  pipelineId: number,
  report: GitLabSASTReport
): Promise<{ success: boolean; reportId: string }> {
  // Mock implementation
  return {
    success: true,
    reportId: `sast-${Date.now()}`,
  }
}

/**
 * Get security findings for a pipeline
 * Note: This is a mock implementation
 */
export async function getSecurityFindingsAPI(
  config: GitLabConfig,
  pipelineId: number
): Promise<GitLabSecurityFinding[]> {
  // Mock implementation
  return []
}

// ============================================================================
// EXPORTS
// ============================================================================

export {
  severityToGitLab,
  severityToConfidence,
  severityToEmoji,
  generateVulnerabilityId,
  SCANNER_INFO,
  SAST_REPORT_VERSION,
}
