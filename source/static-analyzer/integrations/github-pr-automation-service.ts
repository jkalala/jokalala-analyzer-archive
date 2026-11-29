/**
 * GitHub PR Automation Service
 *
 * Automatically creates Pull Requests with CVE RAG-generated fixes.
 * Provides seamless integration with GitHub for security vulnerability remediation.
 *
 * Features:
 * - Automated PR creation with fix commits
 * - Inline code review comments with before/after snippets
 * - CVE references and security test recommendations in PR descriptions
 * - GitHub Actions workflow integration
 * - GitHub Security Advisories integration
 * - Dependabot compatibility
 * - Support for GitHub.com and GitHub Enterprise
 *
 * Security Enhancements (CWE Remediation):
 * - Token validation before operations (CWE-754)
 * - Repository permission verification (CWE-285)
 * - Rate limit handling with exponential backoff (CWE-400)
 * - Input sanitization for XSS/injection (CWE-79, CWE-116)
 * - Automatic error handling and cleanup (CWE-755)
 * - Security audit logging (CWE-778)
 *
 * Requirements:
 * - GitHub Personal Access Token with repo and workflow permissions
 * - Repository write access
 * - Redis for rate limit caching
 */

import { Octokit } from '@octokit/rest'
import type { FixRecommendation } from '../llm/rag/cve-fix-generator'
import type { EnhancedSecurityIssue } from '../types'
import { EnhancedStaticCodeAnalyzer } from '../enhanced-static-analyzer-v2'
import { githubRateLimiter, RateLimitError } from '../../github-rate-limiter'
import {
  githubPermissionVerifier,
  PermissionError,
} from '../../github-permission-verifier'
import { githubTokenManager } from '../../github-secure-token-manager'

/**
 * GitHub PR configuration
 */
export interface GitHubPRConfig {
  /** GitHub Personal Access Token */
  token: string

  /** Repository owner (username or organization) */
  owner: string

  /** Repository name */
  repo: string

  /** Base branch to create PR against (default: 'main') */
  baseBranch?: string

  /** Branch name prefix for fix branches (default: 'security-fix') */
  branchPrefix?: string

  /** Whether to create draft PRs (default: false) */
  draft?: boolean

  /** Whether to auto-assign reviewers (default: false) */
  autoAssignReviewers?: boolean

  /** Reviewers to assign (GitHub usernames) */
  reviewers?: string[]

  /** Labels to add to PR (default: ['security', 'automated-fix']) */
  labels?: string[]

  /** GitHub Enterprise Server URL (optional) */
  baseUrl?: string
}

/**
 * PR creation result
 */
export interface PRCreationResult {
  /** PR number */
  number: number

  /** PR URL */
  url: string

  /** Branch name */
  branch: string

  /** Commit SHA */
  commitSha: string

  /** Number of files changed */
  filesChanged: number

  /** Number of inline comments added */
  commentsAdded: number
}

/**
 * File change for PR
 */
export interface FileChange {
  /** File path */
  path: string

  /** Original content */
  originalContent: string

  /** Fixed content */
  fixedContent: string

  /** Security issues fixed in this file */
  issuesFixed: Array<{
    issue: EnhancedSecurityIssue
    fix: FixRecommendation
  }>
}

/**
 * GitHub PR Automation Service
 */
export class GitHubPRAutomationService {
  private octokit: Octokit
  private config: Required<GitHubPRConfig>
  private analyzer: EnhancedStaticCodeAnalyzer

  constructor(config: GitHubPRConfig) {
    this.config = {
      baseBranch: 'main',
      branchPrefix: 'security-fix',
      draft: false,
      autoAssignReviewers: false,
      reviewers: [],
      labels: ['security', 'automated-fix'],
      baseUrl: 'https://api.github.com',
      ...config,
    }

    this.octokit = new Octokit({
      auth: this.config.token,
      baseUrl: this.config.baseUrl,
    })

    this.analyzer = new EnhancedStaticCodeAnalyzer()
  }

  /**
   * Creates a Pull Request with automated security fixes
   *
   * @param fileChanges - Files to change with their fixes
   * @param title - PR title (optional, auto-generated if not provided)
   * @param description - PR description (optional, auto-generated if not provided)
   * @returns PR creation result
   */
  async createSecurityFixPR(
    fileChanges: FileChange[],
    title?: string,
    description?: string
  ): Promise<PRCreationResult> {
    let branchCreated = false
    let branchName = ''

    try {
      // SECURITY: Step 1 - Validate token
      const isTokenValid = await githubTokenManager.validateTokenWithGitHub(
        this.config.token
      )
      if (!isTokenValid) {
        throw new Error(
          'GitHub token is invalid or expired. Please refresh your token and try again.'
        )
      }

      // SECURITY: Step 2 - Check rate limits
      await githubRateLimiter.checkRateLimit(this.octokit, 'core')

      // SECURITY: Step 3 - Verify repository permissions
      await githubPermissionVerifier.verifyWriteAccess(
        this.octokit,
        this.config.owner,
        this.config.repo
      )

      // SECURITY: Step 4 - Sanitize inputs
      const sanitizedTitle = this.sanitizeInput(
        title || this.generatePRTitle(fileChanges)
      )
      const sanitizedDescription = this.sanitizeMarkdown(
        description || this.generatePRDescription(fileChanges)
      )

      // Generate branch name
      const timestamp = Date.now()
      branchName = `${this.config.branchPrefix}/${timestamp}`

      // Get base branch SHA
      const baseBranchRef = await githubRateLimiter.executeWithRetry(
        async () =>
          this.octokit.git.getRef({
            owner: this.config.owner,
            repo: this.config.repo,
            ref: `heads/${this.config.baseBranch}`,
          }),
        this.octokit
      )

      const baseSha = baseBranchRef.data.object.sha

      // Create new branch
      await githubRateLimiter.executeWithRetry(
        async () =>
          this.octokit.git.createRef({
            owner: this.config.owner,
            repo: this.config.repo,
            ref: `refs/heads/${branchName}`,
            sha: baseSha,
          }),
        this.octokit
      )
      branchCreated = true

      // Create commits for file changes
      const commitSha = await this.createFixCommits(
        branchName,
        fileChanges,
        baseSha
      )

      // Create Pull Request
      const pr = await githubRateLimiter.executeWithRetry(
        async () =>
          this.octokit.pulls.create({
            owner: this.config.owner,
            repo: this.config.repo,
            title: sanitizedTitle,
            body: sanitizedDescription,
            head: branchName,
            base: this.config.baseBranch,
            draft: this.config.draft,
          }),
        this.octokit
      )

      // Add labels
      if (this.config.labels.length > 0) {
        await githubRateLimiter.executeWithRetry(
          async () =>
            this.octokit.issues.addLabels({
              owner: this.config.owner,
              repo: this.config.repo,
              issue_number: pr.data.number,
              labels: this.config.labels,
            }),
          this.octokit
        )
      }

      // Add reviewers
      if (this.config.autoAssignReviewers && this.config.reviewers.length > 0) {
        await githubRateLimiter.executeWithRetry(
          async () =>
            this.octokit.pulls.requestReviewers({
              owner: this.config.owner,
              repo: this.config.repo,
              pull_number: pr.data.number,
              reviewers: this.config.reviewers,
            }),
          this.octokit
        )
      }

      // Add inline code review comments
      const commentsAdded = await this.addInlineComments(
        pr.data.number,
        fileChanges
      )

      // Log success
      this.logSecurityEvent('pr_created', {
        prNumber: pr.data.number,
        branch: branchName,
        filesChanged: fileChanges.length,
      })

      return {
        number: pr.data.number,
        url: pr.data.html_url,
        branch: branchName,
        commitSha,
        filesChanged: fileChanges.length,
        commentsAdded,
      }
    } catch (error) {
      // Log error
      this.logSecurityEvent('pr_creation_failed', {
        branch: branchName,
        error: error instanceof Error ? error.message : 'Unknown error',
      })

      // Cleanup: Delete orphaned branch if created
      if (branchCreated && branchName) {
        try {
          await this.deleteBranch(branchName)
          console.log(`Cleaned up orphaned branch: ${branchName}`)
        } catch (cleanupError) {
          console.error(`Failed to cleanup branch ${branchName}:`, cleanupError)
        }
      }

      // Re-throw with context
      if (error instanceof RateLimitError) {
        throw new Error(
          `Rate limit exceeded: ${error.message}. Please try again after ${error.resetTime.toISOString()}`
        )
      }

      if (error instanceof PermissionError) {
        throw new Error(
          `Permission denied: ${error.message}. Required: ${error.requiredPermission}`
        )
      }

      throw error
    }
  }

  /**
   * Creates commits for file changes
   */
  private async createFixCommits(
    branchName: string,
    fileChanges: FileChange[],
    baseSha: string
  ): Promise<string> {
    // Get base tree
    const baseCommit = await this.octokit.git.getCommit({
      owner: this.config.owner,
      repo: this.config.repo,
      commit_sha: baseSha,
    })

    const baseTreeSha = baseCommit.data.tree.sha

    // Create blobs for changed files
    const tree = await Promise.all(
      fileChanges.map(async change => {
        const blob = await this.octokit.git.createBlob({
          owner: this.config.owner,
          repo: this.config.repo,
          content: Buffer.from(change.fixedContent).toString('base64'),
          encoding: 'base64',
        })

        return {
          path: change.path,
          mode: '100644' as const,
          type: 'blob' as const,
          sha: blob.data.sha,
        }
      })
    )

    // Create new tree
    const newTree = await this.octokit.git.createTree({
      owner: this.config.owner,
      repo: this.config.repo,
      base_tree: baseTreeSha,
      tree,
    })

    // Create commit
    const totalIssues = fileChanges.reduce(
      (sum, change) => sum + change.issuesFixed.length,
      0
    )

    const commitMessage = this.generateCommitMessage(fileChanges, totalIssues)

    const commit = await this.octokit.git.createCommit({
      owner: this.config.owner,
      repo: this.config.repo,
      message: commitMessage,
      tree: newTree.data.sha,
      parents: [baseSha],
    })

    // Update branch reference
    await this.octokit.git.updateRef({
      owner: this.config.owner,
      repo: this.config.repo,
      ref: `heads/${branchName}`,
      sha: commit.data.sha,
    })

    return commit.data.sha
  }

  /**
   * Generates commit message
   */
  private generateCommitMessage(
    fileChanges: FileChange[],
    totalIssues: number
  ): string {
    const issueTypes = new Set<string>()
    const cveReferences = new Set<string>()

    fileChanges.forEach(change => {
      change.issuesFixed.forEach(({ issue, fix }) => {
        issueTypes.add(issue.type)
        if (fix.primaryFix.cveReference) {
          cveReferences.add(fix.primaryFix.cveReference)
        }
      })
    })

    const issueTypesList = Array.from(issueTypes).slice(0, 3).join(', ')
    const cveList = Array.from(cveReferences).slice(0, 3).join(', ')

    let message = `fix: Automated security fixes for ${totalIssues} vulnerabilities\n\n`
    message += `Fixed vulnerability types: ${issueTypesList}\n`

    if (cveList) {
      message += `CVE references: ${cveList}\n`
    }

    message += `\nFiles changed: ${fileChanges.length}\n`
    message += `\nThis PR was automatically generated by Jokalala Static Code Analyzer\n`
    message += `with CVE RAG-powered fix recommendations.\n`

    return message
  }

  /**
   * Generates PR title
   */
  private generatePRTitle(fileChanges: FileChange[]): string {
    const totalIssues = fileChanges.reduce(
      (sum, change) => sum + change.issuesFixed.length,
      0
    )

    const issueTypes = new Set<string>()
    fileChanges.forEach(change => {
      change.issuesFixed.forEach(({ issue }) => {
        issueTypes.add(issue.type)
      })
    })

    const primaryType = Array.from(issueTypes)[0]

    if (issueTypes.size === 1) {
      return `🔒 Security: Fix ${totalIssues} ${primaryType} vulnerabilities`
    } else {
      return `🔒 Security: Fix ${totalIssues} vulnerabilities across ${fileChanges.length} files`
    }
  }

  /**
   * Generates PR description with CVE references and security tests
   */
  private generatePRDescription(fileChanges: FileChange[]): string {
    const totalIssues = fileChanges.reduce(
      (sum, change) => sum + change.issuesFixed.length,
      0
    )

    let description = `## 🔒 Automated Security Fixes\n\n`
    description += `This PR automatically fixes **${totalIssues} security vulnerabilities** detected by the Jokalala Static Code Analyzer.\n\n`
    description += `All fixes are based on **real CVE intelligence** from the CVE RAG system, ensuring high accuracy and credibility.\n\n`

    // Summary table
    description += `### 📊 Summary\n\n`
    description += `| Metric | Value |\n`
    description += `|--------|-------|\n`
    description += `| Files Changed | ${fileChanges.length} |\n`
    description += `| Vulnerabilities Fixed | ${totalIssues} |\n`

    const issueTypes = new Set<string>()
    const cvssScores: number[] = []
    const cveReferences = new Set<string>()

    fileChanges.forEach(change => {
      change.issuesFixed.forEach(({ issue, fix }) => {
        issueTypes.add(issue.type)
        if (issue.cvssScore) cvssScores.push(issue.cvssScore)
        if (fix.primaryFix.cveReference) {
          cveReferences.add(fix.primaryFix.cveReference)
        }
      })
    })

    description += `| Vulnerability Types | ${issueTypes.size} |\n`

    if (cvssScores.length > 0) {
      const avgCvss = (
        cvssScores.reduce((a, b) => a + b, 0) / cvssScores.length
      ).toFixed(1)
      description += `| Average CVSS Score | ${avgCvss} |\n`
    }

    description += `\n`

    // Vulnerability breakdown
    description += `### 🐛 Vulnerabilities Fixed\n\n`

    fileChanges.forEach((change, idx) => {
      description += `#### ${idx + 1}. \`${change.path}\`\n\n`

      change.issuesFixed.forEach(({ issue, fix }) => {
        description += `- **${issue.type}** (Line ${issue.line})\n`
        description += `  - Severity: ${issue.severity}\n`

        if (issue.cvssScore) {
          description += `  - CVSS Score: ${issue.cvssScore}\n`
        }

        if (fix.primaryFix.cveReference) {
          description += `  - CVE Reference: ${fix.primaryFix.cveReference}\n`
        }

        description += `  - Confidence: ${fix.primaryFix.confidence}%\n`
        description += `\n`
      })
    })

    // CVE references
    if (cveReferences.size > 0) {
      description += `### 📚 CVE References\n\n`
      description += `This PR includes fixes based on the following CVEs:\n\n`

      Array.from(cveReferences).forEach(cve => {
        description += `- [${cve}](https://nvd.nist.gov/vuln/detail/${cve})\n`
      })

      description += `\n`
    }

    // Security tests
    description += `### 🧪 Security Tests\n\n`
    description += `Please verify the following security tests pass:\n\n`

    const allTests = new Set<string>()
    fileChanges.forEach(change => {
      change.issuesFixed.forEach(({ fix }) => {
        fix.securityTests.forEach(test => allTests.add(test))
      })
    })

    Array.from(allTests)
      .slice(0, 10)
      .forEach(test => {
        description += `- [ ] ${test}\n`
      })

    description += `\n`

    // Footer
    description += `---\n\n`
    description += `🤖 This PR was automatically generated by **Jokalala Static Code Analyzer**\n`
    description += `with CVE RAG-powered fix recommendations.\n\n`
    description += `**Review the changes carefully** and run all security tests before merging.\n`

    return description
  }

  /**
   * Adds inline code review comments with before/after snippets
   */
  private async addInlineComments(
    prNumber: number,
    fileChanges: FileChange[]
  ): Promise<number> {
    let commentsAdded = 0

    // Get PR commits to get the commit SHA for comments
    const commits = await this.octokit.pulls.listCommits({
      owner: this.config.owner,
      repo: this.config.repo,
      pull_number: prNumber,
    })

    const commitSha = commits.data[commits.data.length - 1].sha

    for (const change of fileChanges) {
      for (const { issue, fix } of change.issuesFixed) {
        try {
          const commentBody = this.generateInlineCommentBody(issue, fix)

          await this.octokit.pulls.createReviewComment({
            owner: this.config.owner,
            repo: this.config.repo,
            pull_number: prNumber,
            commit_id: commitSha,
            path: change.path,
            line: issue.line,
            body: commentBody,
          })

          commentsAdded++
        } catch (error) {
          console.warn(
            `Failed to add inline comment for ${change.path}:${issue.line}`,
            error
          )
        }
      }
    }

    return commentsAdded
  }

  /**
   * Generates inline comment body with before/after snippets
   */
  private generateInlineCommentBody(
    issue: EnhancedSecurityIssue,
    fix: FixRecommendation
  ): string {
    let comment = `## 🔒 ${issue.type} Fixed\n\n`
    comment += `**Severity**: ${issue.severity}\n`

    if (issue.cvssScore) {
      comment += `**CVSS Score**: ${issue.cvssScore}\n`
    }

    comment += `**Confidence**: ${fix.primaryFix.confidence}%\n\n`

    // Before/After code
    comment += `### 📝 Code Change\n\n`
    comment += `**Before (Vulnerable)**:\n\`\`\`\n${fix.primaryFix.vulnerablePattern}\n\`\`\`\n\n`
    comment += `**After (Fixed)**:\n\`\`\`\n${fix.primaryFix.fixedCode}\n\`\`\`\n\n`

    // CVE reference
    if (fix.primaryFix.cveReference) {
      comment += `### 📚 CVE Reference\n\n`
      comment += `[${fix.primaryFix.cveReference}](https://nvd.nist.gov/vuln/detail/${fix.primaryFix.cveReference})\n\n`
    }

    // Fix steps
    if (fix.primaryFix.steps.length > 0) {
      comment += `### 🔧 Fix Steps\n\n`
      fix.primaryFix.steps.forEach((step, idx) => {
        comment += `${idx + 1}. ${step}\n`
      })
      comment += `\n`
    }

    // Security tests
    if (fix.securityTests.length > 0) {
      comment += `### 🧪 Security Tests\n\n`
      fix.securityTests.slice(0, 3).forEach(test => {
        comment += `- ${test}\n`
      })
      comment += `\n`
    }

    comment += `---\n`
    comment += `🤖 Automated fix by Jokalala Static Code Analyzer\n`

    return comment
  }

  // ============================================================================
  // Repository Analysis Methods
  // ============================================================================

  /**
   * Analyze entire repository for security vulnerabilities
   */
  async analyzeRepository(options?: {
    branch?: string
    includePatterns?: string[]
    excludePatterns?: string[]
    maxFiles?: number
    onProgress?: (progress: RepositoryAnalysisProgress) => void
  }): Promise<RepositoryAnalysisResult> {
    const branch = options?.branch || this.config.baseBranch
    const maxFiles = options?.maxFiles || 100
    const includePatterns = options?.includePatterns || [
      '**/*.js',
      '**/*.ts',
      '**/*.py',
      '**/*.java',
      '**/*.php',
    ]
    const excludePatterns = options?.excludePatterns || [
      '**/node_modules/**',
      '**/dist/**',
      '**/build/**',
    ]

    // Get branch reference
    const { data: ref } = await this.octokit.git.getRef({
      owner: this.config.owner,
      repo: this.config.repo,
      ref: `heads/${branch}`,
    })

    // Get tree
    const { data: tree } = await this.octokit.git.getTree({
      owner: this.config.owner,
      repo: this.config.repo,
      tree_sha: ref.object.sha,
      recursive: 'true',
    })

    // Filter files
    const allFiles = tree.tree
      .filter(item => item.type === 'blob' && item.path)
      .map(item => item.path!)

    const filesToAnalyze = this.filterFilesByPatterns(
      allFiles,
      includePatterns,
      excludePatterns
    ).slice(0, maxFiles)

    const result: RepositoryAnalysisResult = {
      repository: `${this.config.owner}/${this.config.repo}`,
      branch,
      totalFiles: allFiles.length,
      analyzedFiles: 0,
      issues: [],
      fileResults: [],
      startTime: new Date(),
      endTime: new Date(),
    }

    // Analyze files with progress tracking
    for (let i = 0; i < filesToAnalyze.length; i++) {
      const file = filesToAnalyze[i]

      try {
        const fileResult = await this.analyzeFile(file, ref.object.sha)
        result.fileResults.push(fileResult)
        result.issues.push(...fileResult.issues)
        result.analyzedFiles++

        if (options?.onProgress) {
          options.onProgress({
            currentFile: file,
            filesProcessed: i + 1,
            totalFiles: filesToAnalyze.length,
            issuesFound: result.issues.length,
            percentComplete: Math.round(
              ((i + 1) / filesToAnalyze.length) * 100
            ),
          })
        }
      } catch (error) {
        console.warn(`Failed to analyze ${file}:`, error)
      }
    }

    result.endTime = new Date()
    return result
  }

  /**
   * Analyze a single file
   */
  private async analyzeFile(
    path: string,
    sha: string
  ): Promise<FileAnalysisResult> {
    const { data } = await this.octokit.repos.getContent({
      owner: this.config.owner,
      repo: this.config.repo,
      path,
      ref: sha,
    })

    if (!('content' in data) || data.encoding !== 'base64') {
      return { path, content: '', language: 'unknown', issues: [] }
    }

    const content = Buffer.from(data.content, 'base64').toString('utf-8')
    const language = this.detectLanguage(path)

    const result = await this.analyzer.analyze(content, language)

    return {
      path,
      content,
      language,
      issues: (result.securityIssues || []).map(issue => ({
        type: issue.rule?.name || issue.type || 'Unknown',
        severity: issue.severity,
        line: issue.line,
        message: issue.description,
        cweId: issue.cweId,
      })),
    }
  }

  /**
   * Batch analyze multiple repositories
   */
  async batchAnalyzeRepositories(
    repositories: Array<{ owner: string; repo: string }>,
    options?: {
      onProgress?: (progress: BatchAnalysisProgress) => void
    }
  ): Promise<BatchAnalysisResult> {
    const results: RepositoryAnalysisResult[] = []
    const errors: Array<{ repo: string; error: string }> = []

    for (let i = 0; i < repositories.length; i++) {
      const { owner, repo } = repositories[i]

      try {
        // Create new service instance for each repo
        const service = new GitHubPRAutomationService({
          ...this.config,
          owner,
          repo,
        })

        const result = await service.analyzeRepository()
        results.push(result)

        if (options?.onProgress) {
          options.onProgress({
            currentRepo: `${owner}/${repo}`,
            reposProcessed: i + 1,
            totalRepos: repositories.length,
            totalIssuesFound: results.reduce(
              (sum, r) => sum + r.issues.length,
              0
            ),
            percentComplete: Math.round(((i + 1) / repositories.length) * 100),
          })
        }
      } catch (error) {
        errors.push({
          repo: `${owner}/${repo}`,
          error: error instanceof Error ? error.message : 'Unknown error',
        })
      }
    }

    return {
      totalRepositories: repositories.length,
      successfulAnalyses: results.length,
      failedAnalyses: errors.length,
      results,
      errors,
      totalIssues: results.reduce((sum, r) => sum + r.issues.length, 0),
    }
  }

  /**
   * Create PR with auto-fixes for repository analysis results
   */
  async createAutoFixPR(
    analysisResult: RepositoryAnalysisResult,
    options?: {
      minSeverity?: 'low' | 'medium' | 'high' | 'critical'
      maxFixes?: number
    }
  ): Promise<PRCreationResult | null> {
    const minSeverity = options?.minSeverity || 'medium'
    const maxFixes = options?.maxFixes || 20

    // Filter issues by severity
    const severityOrder = ['critical', 'high', 'medium', 'low']
    const minSeverityIndex = severityOrder.indexOf(minSeverity)

    const fixableIssues = analysisResult.issues
      .filter(
        issue => severityOrder.indexOf(issue.severity) <= minSeverityIndex
      )
      .slice(0, maxFixes)

    if (fixableIssues.length === 0) {
      return null
    }

    // Import AutoFixEngine
    const { AutoFixEngine } = await import('./auto-fix-engine')
    const autoFixEngine = new AutoFixEngine()

    // Group issues by file
    const issuesByFile = new Map<string, typeof fixableIssues>()
    for (const issue of fixableIssues) {
      const fileResult = analysisResult.fileResults.find(f =>
        f.issues.some(i => i.line === issue.line && i.type === issue.type)
      )
      if (fileResult) {
        const existing = issuesByFile.get(fileResult.path) || []
        existing.push(issue)
        issuesByFile.set(fileResult.path, existing)
      }
    }

    // Apply fixes
    const fileChanges: FileChange[] = []

    for (const [path, issues] of issuesByFile) {
      const fileResult = analysisResult.fileResults.find(f => f.path === path)
      if (!fileResult) continue

      // Convert to RuleViolation format for AutoFixEngine
      const violations = issues.map(
        issue =>
          ({
            severity: issue.severity,
            line: issue.line,
            column: 0,
            description: issue.message,
            cweId: issue.cweId,
            ruleId: issue.cweId || 'UNKNOWN',
            message: issue.message,
            location: { file: path, line: issue.line, column: 0 },
            rule: {
              id: issue.cweId || 'UNKNOWN',
              name: issue.type,
              severity: issue.severity as
                | 'low'
                | 'medium'
                | 'high'
                | 'critical',
              cweId: issue.cweId,
            },
          }) as EnhancedSecurityIssue
      )

      const batchResult = await autoFixEngine.applyBatchFixes(violations, {
        language: fileResult.language,
        fileContent: fileResult.content,
        filePath: path,
      })

      if (batchResult.successCount > 0) {
        fileChanges.push({
          path,
          originalContent: fileResult.content,
          fixedContent: batchResult.fixedContent,
          issuesFixed: [],
        })
      }
    }

    if (fileChanges.length === 0) {
      return null
    }

    // Create PR
    return this.createSecurityFixPR(
      fileChanges,
      `🔒 Security: Fix ${fixableIssues.length} vulnerabilities`,
      this.generateAutoFixPRDescription(analysisResult, fixableIssues)
    )
  }

  /**
   * Generate PR description for auto-fix
   */
  private generateAutoFixPRDescription(
    result: RepositoryAnalysisResult,
    fixedIssues: Array<{ type: string; severity: string; cweId?: string }>
  ): string {
    let desc = `## 🔒 Automated Security Fixes\n\n`
    desc += `This PR automatically fixes **${fixedIssues.length}** security vulnerabilities.\n\n`

    desc += `### Analysis Summary\n\n`
    desc += `| Metric | Value |\n`
    desc += `|--------|-------|\n`
    desc += `| Repository | ${result.repository} |\n`
    desc += `| Branch | ${result.branch} |\n`
    desc += `| Files Analyzed | ${result.analyzedFiles} |\n`
    desc += `| Total Issues Found | ${result.issues.length} |\n`
    desc += `| Issues Fixed | ${fixedIssues.length} |\n\n`

    // Group by severity
    const bySeverity = fixedIssues.reduce(
      (acc, issue) => {
        acc[issue.severity] = (acc[issue.severity] || 0) + 1
        return acc
      },
      {} as Record<string, number>
    )

    desc += `### Issues by Severity\n\n`
    for (const [severity, count] of Object.entries(bySeverity)) {
      const emoji =
        severity === 'critical'
          ? '🔴'
          : severity === 'high'
            ? '🟠'
            : severity === 'medium'
              ? '🟡'
              : '🟢'
      desc += `- ${emoji} **${severity.toUpperCase()}**: ${count}\n`
    }

    desc += `\n---\n🤖 Generated by Jokalala Security Analyzer\n`

    return desc
  }

  // ============================================================================
  // Utility Methods
  // ============================================================================

  /**
   * Filter files by include/exclude patterns
   */
  private filterFilesByPatterns(
    files: string[],
    includePatterns: string[],
    excludePatterns: string[]
  ): string[] {
    return files.filter(file => {
      // Check exclude patterns first
      for (const pattern of excludePatterns) {
        if (this.matchGlobPattern(file, pattern)) return false
      }

      // Check include patterns
      if (includePatterns.length === 0) return true

      for (const pattern of includePatterns) {
        if (this.matchGlobPattern(file, pattern)) return true
      }

      return false
    })
  }

  /**
   * Simple glob pattern matching
   */
  private matchGlobPattern(file: string, pattern: string): boolean {
    const regexPattern = pattern
      .replace(/\*\*/g, '.*')
      .replace(/\*/g, '[^/]*')
      .replace(/\?/g, '.')

    return new RegExp(`^${regexPattern}$`).test(file)
  }

  // ============================================================================
  // Security Methods (CWE Remediation)
  // ============================================================================

  /**
   * Sanitize user input to prevent XSS/injection
   * CWE-79, CWE-116
   */
  private sanitizeInput(input: string): string {
    if (!input) return ''

    // Remove HTML tags
    let sanitized = input.replace(/<[^>]*>/g, '')

    // Escape special characters
    sanitized = sanitized
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#x27;')
      .replace(/\//g, '&#x2F;')

    // Limit length
    const MAX_LENGTH = 500
    if (sanitized.length > MAX_LENGTH) {
      sanitized = sanitized.substring(0, MAX_LENGTH) + '...'
    }

    return sanitized.trim()
  }

  /**
   * Sanitize markdown content
   * Allows safe markdown but prevents XSS
   * CWE-79, CWE-116
   */
  private sanitizeMarkdown(markdown: string): string {
    if (!markdown) return ''

    // Remove dangerous markdown patterns
    let sanitized = markdown
      // Remove HTML script tags
      .replace(/<script[^>]*>.*?<\/script>/gi, '')
      // Remove HTML iframe tags
      .replace(/<iframe[^>]*>.*?<\/iframe>/gi, '')
      // Remove HTML object tags
      .replace(/<object[^>]*>.*?<\/object>/gi, '')
      // Remove HTML embed tags
      .replace(/<embed[^>]*>/gi, '')
      // Remove javascript: protocol
      .replace(/javascript:/gi, '')
      // Remove data: URLs (potential XSS vector)
      .replace(/data:text\/html/gi, '')
      // Remove on* event handlers
      .replace(/on\w+\s*=/gi, '')

    // Limit length
    const MAX_LENGTH = 50000 // 50KB for PR descriptions
    if (sanitized.length > MAX_LENGTH) {
      sanitized = sanitized.substring(0, MAX_LENGTH) + '\n\n... (truncated)'
    }

    return sanitized.trim()
  }

  /**
   * Validate and sanitize file path
   * Prevents path traversal attacks
   * CWE-22
   */
  private sanitizeFilePath(filePath: string): string {
    if (!filePath) return ''

    // Remove path traversal attempts
    let sanitized = filePath
      .replace(/\.\./g, '') // Remove ..
      .replace(/\/\//g, '/') // Remove double slashes
      .replace(/^\//, '') // Remove leading slash

    // Ensure path is within repository
    if (sanitized.includes('\\') || sanitized.startsWith('/')) {
      throw new Error(`Invalid file path: ${filePath}`)
    }

    return sanitized
  }

  /**
   * Delete a branch (for cleanup on failure)
   * CWE-755
   */
  private async deleteBranch(branchName: string): Promise<void> {
    try {
      await this.octokit.git.deleteRef({
        owner: this.config.owner,
        repo: this.config.repo,
        ref: `heads/${branchName}`,
      })
    } catch (error) {
      // Log but don't throw - cleanup is best effort
      console.error(
        `Failed to delete branch ${branchName}:`,
        error instanceof Error ? error.message : 'Unknown error'
      )
    }
  }

  /**
   * Log security event
   * CWE-778 (Insufficient Logging)
   */
  private logSecurityEvent(
    eventType: string,
    details: Record<string, unknown>
  ): void {
    const logEntry = {
      timestamp: new Date().toISOString(),
      service: 'GitHubPRAutomationService',
      eventType,
      repository: `${this.config.owner}/${this.config.repo}`,
      ...details,
    }

    // Log to console (in production, send to logging service)
    console.log('[SECURITY_EVENT]', JSON.stringify(logEntry))

    // TODO: Send to centralized logging service (DataDog, Splunk, etc.)
    // await loggingService.log(logEntry)
  }

  /**
   * Detect language from file extension
   */
  private detectLanguage(file: string): string {
    const ext = file.split('.').pop()?.toLowerCase()

    const languageMap: Record<string, string> = {
      js: 'javascript',
      jsx: 'javascript',
      ts: 'typescript',
      tsx: 'typescript',
      py: 'python',
      java: 'java',
      php: 'php',
      go: 'go',
      rb: 'ruby',
      cs: 'csharp',
      c: 'c',
      cpp: 'cpp',
    }

    return languageMap[ext || ''] || 'unknown'
  }
}

// ============================================================================
// Additional Types
// ============================================================================

/**
 * Repository analysis result
 */
export interface RepositoryAnalysisResult {
  repository: string
  branch: string
  totalFiles: number
  analyzedFiles: number
  issues: Array<{
    type: string
    severity: string
    line: number
    message: string
    cweId?: string
    cvssScore?: number
  }>
  fileResults: FileAnalysisResult[]
  startTime: Date
  endTime: Date
}

/**
 * File analysis result
 */
export interface FileAnalysisResult {
  path: string
  content: string
  language: string
  issues: Array<{
    type: string
    severity: string
    line: number
    message: string
    cweId?: string
    cvssScore?: number
  }>
}

/**
 * Repository analysis progress
 */
export interface RepositoryAnalysisProgress {
  currentFile: string
  filesProcessed: number
  totalFiles: number
  issuesFound: number
  percentComplete: number
}

/**
 * Batch analysis progress
 */
export interface BatchAnalysisProgress {
  currentRepo: string
  reposProcessed: number
  totalRepos: number
  totalIssuesFound: number
  percentComplete: number
}

/**
 * Batch analysis result
 */
export interface BatchAnalysisResult {
  totalRepositories: number
  successfulAnalyses: number
  failedAnalyses: number
  results: RepositoryAnalysisResult[]
  errors: Array<{ repo: string; error: string }>
  totalIssues: number
}
