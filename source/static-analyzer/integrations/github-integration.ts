/**
 * GitHub Security Integration Module
 *
 * Provides integration with GitHub's security features:
 * - Code Scanning (via SARIF upload)
 * - Pull Request comments
 * - Security alerts
 * - Check runs
 * - Actions workflow integration
 */

import { EnhancedSecurityIssue, Severity } from '../types'
import { toGitHubSarif, sarifToJson, SarifLog } from '../output/sarif'

// ============================================================================
// TYPES
// ============================================================================

export interface GitHubConfig {
  token: string
  owner: string
  repo: string
  baseUrl?: string // For GitHub Enterprise
}

export interface GitHubPRComment {
  path: string
  line: number
  side: 'LEFT' | 'RIGHT'
  body: string
}

export interface GitHubCheckRun {
  name: string
  head_sha: string
  status: 'queued' | 'in_progress' | 'completed'
  conclusion?: 'success' | 'failure' | 'neutral' | 'cancelled' | 'skipped' | 'timed_out' | 'action_required'
  output?: GitHubCheckOutput
}

export interface GitHubCheckOutput {
  title: string
  summary: string
  text?: string
  annotations?: GitHubAnnotation[]
}

export interface GitHubAnnotation {
  path: string
  start_line: number
  end_line: number
  start_column?: number
  end_column?: number
  annotation_level: 'notice' | 'warning' | 'failure'
  message: string
  title?: string
  raw_details?: string
}

export interface GitHubSecurityAlert {
  number: number
  state: 'open' | 'dismissed' | 'fixed'
  dependency?: {
    package: {
      ecosystem: string
      name: string
    }
    manifest_path: string
  }
  security_advisory?: {
    ghsa_id: string
    cve_id: string
    summary: string
    description: string
    severity: string
    cvss: {
      score: number
      vector_string: string
    }
  }
}

export interface GitHubCodeScanningUploadResult {
  id: string
  url: string
  processing_status: 'pending' | 'complete' | 'failed'
}

// ============================================================================
// SEVERITY MAPPING
// ============================================================================

/**
 * Map internal severity to GitHub annotation level
 */
function severityToAnnotationLevel(severity: Severity): 'notice' | 'warning' | 'failure' {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'failure'
    case 'medium':
      return 'warning'
    case 'low':
      return 'notice'
    default:
      return 'warning'
  }
}

/**
 * Map internal severity to emoji for PR comments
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
// PR COMMENT GENERATION
// ============================================================================

/**
 * Generate a PR comment body for a security issue
 */
export function generatePRCommentBody(issue: EnhancedSecurityIssue): string {
  const emoji = severityToEmoji(issue.severity)
  const cweLink = issue.cweId
    ? `[${issue.cweId}](https://cwe.mitre.org/data/definitions/${issue.cweId.replace('CWE-', '')}.html)`
    : ''

  let body = `${emoji} **Security Issue: ${issue.type}**\n\n`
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
 * Convert security issues to PR comments
 */
export function issuesToPRComments(
  issues: EnhancedSecurityIssue[],
  filePath: string
): GitHubPRComment[] {
  return issues.map(issue => ({
    path: filePath,
    line: issue.line,
    side: 'RIGHT' as const,
    body: generatePRCommentBody(issue),
  }))
}

// ============================================================================
// CHECK RUN GENERATION
// ============================================================================

/**
 * Convert security issues to GitHub annotations
 */
export function issuesToAnnotations(
  issues: EnhancedSecurityIssue[],
  filePath: string
): GitHubAnnotation[] {
  return issues.slice(0, 50).map(issue => ({ // GitHub limits to 50 annotations
    path: filePath,
    start_line: issue.line,
    end_line: issue.endLine || issue.line,
    start_column: issue.column > 0 ? issue.column : undefined,
    end_column: issue.endColumn || undefined,
    annotation_level: severityToAnnotationLevel(issue.severity),
    message: issue.description,
    title: `${issue.type} (${issue.severity.toUpperCase()})`,
    raw_details: issue.recommendation,
  }))
}

/**
 * Generate check run output from security issues
 */
export function generateCheckOutput(
  issues: EnhancedSecurityIssue[],
  filePath?: string
): GitHubCheckOutput {
  const criticalCount = issues.filter(i => i.severity === 'critical').length
  const highCount = issues.filter(i => i.severity === 'high').length
  const mediumCount = issues.filter(i => i.severity === 'medium').length
  const lowCount = issues.filter(i => i.severity === 'low').length

  const title = issues.length === 0
    ? '✅ No security issues found'
    : `🔒 Found ${issues.length} security issue${issues.length > 1 ? 's' : ''}`

  let summary = `## Security Scan Results\n\n`
  summary += `| Severity | Count |\n`
  summary += `|----------|-------|\n`
  summary += `| 🔴 Critical | ${criticalCount} |\n`
  summary += `| 🟠 High | ${highCount} |\n`
  summary += `| 🟡 Medium | ${mediumCount} |\n`
  summary += `| 🔵 Low | ${lowCount} |\n`
  summary += `| **Total** | **${issues.length}** |\n`

  let text = ''
  if (issues.length > 0) {
    text += `## Detailed Findings\n\n`

    // Group by severity
    const bySeverity = {
      critical: issues.filter(i => i.severity === 'critical'),
      high: issues.filter(i => i.severity === 'high'),
      medium: issues.filter(i => i.severity === 'medium'),
      low: issues.filter(i => i.severity === 'low'),
    }

    for (const [severity, severityIssues] of Object.entries(bySeverity)) {
      if (severityIssues.length > 0) {
        const emoji = severityToEmoji(severity as Severity)
        text += `### ${emoji} ${severity.toUpperCase()} (${severityIssues.length})\n\n`

        for (const issue of severityIssues.slice(0, 10)) { // Limit per severity
          text += `- **${issue.type}** (line ${issue.line})`
          if (issue.cweId) {
            text += ` - ${issue.cweId}`
          }
          text += `\n  ${issue.description}\n`
        }

        if (severityIssues.length > 10) {
          text += `\n*...and ${severityIssues.length - 10} more*\n`
        }
        text += '\n'
      }
    }
  }

  return {
    title,
    summary,
    text,
    annotations: filePath ? issuesToAnnotations(issues, filePath) : undefined,
  }
}

/**
 * Create a check run configuration
 */
export function createCheckRun(
  headSha: string,
  issues: EnhancedSecurityIssue[],
  filePath?: string
): GitHubCheckRun {
  const output = generateCheckOutput(issues, filePath)
  const hasFailures = issues.some(i => i.severity === 'critical' || i.severity === 'high')

  return {
    name: 'Jokalala Security Scan',
    head_sha: headSha,
    status: 'completed',
    conclusion: hasFailures ? 'failure' : issues.length > 0 ? 'neutral' : 'success',
    output,
  }
}

// ============================================================================
// SARIF UPLOAD HELPERS
// ============================================================================

/**
 * Generate SARIF for GitHub Code Scanning upload
 */
export function generateGitHubSarif(
  issues: EnhancedSecurityIssue[],
  filePath?: string,
  commitSha?: string,
  ref?: string
): string {
  const sarif = toGitHubSarif(issues, filePath, undefined)

  // Add commit info if provided
  if (sarif.runs[0] && commitSha) {
    sarif.runs[0].automationDetails = {
      id: `jokalala-security-scan/${commitSha}/${new Date().toISOString()}`,
    }
  }

  return sarifToJson(sarif)
}

/**
 * Compress SARIF for upload (gzip base64)
 */
export function compressSarifForUpload(sarifJson: string): string {
  // In a real implementation, this would use zlib/gzip
  // For now, return base64 encoded
  return Buffer.from(sarifJson).toString('base64')
}

// ============================================================================
// WORKFLOW HELPERS
// ============================================================================

/**
 * Generate GitHub Actions workflow snippet
 */
export function generateGitHubActionsWorkflow(): string {
  return `name: Security Scan

on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read

    steps:
      - uses: actions/checkout@v4

      - name: Run Jokalala Security Scan
        uses: jokalala/code-analyzer-action@v1
        with:
          github-token: \${{ secrets.GITHUB_TOKEN }}
          sarif-file: results.sarif

      - name: Upload SARIF results
        uses: github/codeql-action/upload-sarif@v2
        with:
          sarif_file: results.sarif
`
}

// ============================================================================
// SUMMARY GENERATION
// ============================================================================

/**
 * Generate a markdown summary for GitHub Actions
 */
export function generateJobSummary(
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
  summary += `| 🔴 Critical | ${criticalCount} | ${criticalCount > 0 ? '❌ Action Required' : '✅ Pass'} |\n`
  summary += `| 🟠 High | ${highCount} | ${highCount > 0 ? '⚠️ Review' : '✅ Pass'} |\n`
  summary += `| 🟡 Medium | ${mediumCount} | ${mediumCount > 0 ? '📝 Note' : '✅ Pass'} |\n`
  summary += `| 🔵 Low | ${lowCount} | ${lowCount > 0 ? '💡 Info' : '✅ Pass'} |\n`

  if (scanDuration) {
    summary += `\n*Scan completed in ${scanDuration}ms*\n`
  }

  if (criticalCount > 0 || highCount > 0) {
    summary += `\n## 🚨 Critical/High Severity Issues\n\n`

    const urgentIssues = issues.filter(i => i.severity === 'critical' || i.severity === 'high')
    for (const issue of urgentIssues.slice(0, 5)) {
      const emoji = severityToEmoji(issue.severity)
      summary += `### ${emoji} ${issue.type}\n`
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
// API HELPERS (Mock implementations - would use actual GitHub API in production)
// ============================================================================

/**
 * Upload SARIF to GitHub Code Scanning API
 * Note: This is a mock implementation. Real implementation would use @octokit/rest
 */
export async function uploadSarifToGitHub(
  config: GitHubConfig,
  sarifJson: string,
  commitSha: string,
  ref: string
): Promise<GitHubCodeScanningUploadResult> {
  // Mock implementation
  const baseUrl = config.baseUrl || 'https://api.github.com'
  const endpoint = `${baseUrl}/repos/${config.owner}/${config.repo}/code-scanning/sarifs`

  // In production, this would be:
  // const response = await fetch(endpoint, {
  //   method: 'POST',
  //   headers: {
  //     'Authorization': `token ${config.token}`,
  //     'Accept': 'application/sarif+json',
  //     'Content-Type': 'application/json',
  //   },
  //   body: JSON.stringify({
  //     commit_sha: commitSha,
  //     ref,
  //     sarif: compressSarifForUpload(sarifJson),
  //   }),
  // })

  return {
    id: `mock-${Date.now()}`,
    url: `${baseUrl}/repos/${config.owner}/${config.repo}/code-scanning/sarifs/${Date.now()}`,
    processing_status: 'pending',
  }
}

/**
 * Create a PR review comment
 * Note: This is a mock implementation
 */
export async function createPRComment(
  config: GitHubConfig,
  prNumber: number,
  comment: GitHubPRComment
): Promise<{ id: number; url: string }> {
  // Mock implementation
  return {
    id: Date.now(),
    url: `https://github.com/${config.owner}/${config.repo}/pull/${prNumber}#discussion_r${Date.now()}`,
  }
}

/**
 * Create a check run
 * Note: This is a mock implementation
 */
export async function createGitHubCheckRun(
  config: GitHubConfig,
  checkRun: GitHubCheckRun
): Promise<{ id: number; url: string }> {
  // Mock implementation
  return {
    id: Date.now(),
    url: `https://github.com/${config.owner}/${config.repo}/runs/${Date.now()}`,
  }
}
