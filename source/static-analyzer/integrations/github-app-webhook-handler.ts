/**
 * GitHub App Webhook Handler
 *
 * Handles GitHub webhook events for automated security analysis.
 * Supports push, pull_request, and scheduled events.
 *
 * Features:
 * - Webhook signature verification
 * - Event-based security scanning
 * - OAuth authentication flow
 * - Repository settings management
 * - Rate limiting and error handling
 * - Multi-repository analysis support
 */

import { Octokit } from '@octokit/rest'
import crypto from 'crypto'
import jwt from 'jsonwebtoken'
import type { RuleViolation } from '../interfaces'
import { EnhancedStaticCodeAnalyzer } from '../enhanced-static-analyzer-v2'
import type { EnhancedSecurityIssue } from '../types'
import { DistributedRateLimiter } from '../../distributed-rate-limiter'
import { withTimeoutAndRetry } from '../../../utils/timeout-guard'
import {
  AutoFixEngine,
  type BatchFixResult,
  type FixContext,
} from './auto-fix-engine'
import {
  GitHubPRAutomationService,
  type FileChange,
  type GitHubPRConfig,
} from './github-pr-automation-service'

// ============================================================================
// Types and Interfaces
// ============================================================================

/**
 * GitHub webhook event types
 */
export type WebhookEventType =
  | 'push'
  | 'pull_request'
  | 'pull_request_review'
  | 'schedule'
  | 'workflow_dispatch'
  | 'repository'
  | 'installation'
  | 'installation_repositories'

/**
 * Push event payload
 */
export interface PushEventPayload {
  ref: string
  before: string
  after: string
  repository: RepositoryInfo
  commits: CommitInfo[]
  pusher: { name: string; email: string }
  sender: { login: string; id: number }
}

/**
 * Pull request event payload
 */
export interface PullRequestEventPayload {
  action: 'opened' | 'synchronize' | 'reopened' | 'closed'
  number: number
  pull_request: {
    id: number
    number: number
    title: string
    head: { ref: string; sha: string }
    base: { ref: string; sha: string }
    user: { login: string }
  }
  repository: RepositoryInfo
  sender: { login: string; id: number }
}

/**
 * Repository information
 */
export interface RepositoryInfo {
  id: number
  name: string
  full_name: string
  owner: { login: string; id: number }
  default_branch: string
  private: boolean
}

/**
 * Commit information
 */
export interface CommitInfo {
  id: string
  message: string
  author: { name: string; email: string }
  added: string[]
  removed: string[]
  modified: string[]
}

/**
 * Webhook handler configuration
 */
export interface WebhookHandlerConfig {
  /** GitHub App webhook secret */
  webhookSecret: string

  /** GitHub App ID */
  appId: string

  /** GitHub App private key (PEM format) */
  privateKey: string

  /** GitHub App client ID for OAuth */
  clientId?: string

  /** GitHub App client secret for OAuth */
  clientSecret?: string

  /** Base URL for GitHub API (for GitHub Enterprise) */
  baseUrl?: string

  /** Whether to auto-create PRs for fixes */
  autoCreatePRs?: boolean

  /** Minimum severity to trigger analysis */
  minSeverity?: 'low' | 'medium' | 'high' | 'critical'

  /** File patterns to include in analysis */
  includePatterns?: string[]

  /** File patterns to exclude from analysis */
  excludePatterns?: string[]

  /** Maximum files to analyze per event */
  maxFilesPerEvent?: number

  /** Rate limit: requests per minute */
  rateLimitPerMinute?: number
}

/**
 * Webhook processing result
 */
export interface WebhookResult {
  success: boolean
  eventType: WebhookEventType
  action?: string
  filesAnalyzed: number
  issuesFound: number
  fixesApplied: number
  prCreated?: { number: number; url: string }
  errors: string[]
  processingTimeMs: number
}

/**
 * Repository analysis result
 */
export interface RepositoryAnalysisResult {
  repository: string
  branch: string
  filesAnalyzed: number
  issues: (EnhancedSecurityIssue | RuleViolation)[]
  fixResults?: BatchFixResult
  timestamp: Date
}

/**
 * OAuth token response
 */
export interface OAuthTokenResponse {
  access_token: string
  token_type: string
  scope: string
  expires_in?: number
  refresh_token?: string
}

/**
 * Default configuration
 */
const DEFAULT_WEBHOOK_CONFIG: Partial<WebhookHandlerConfig> = {
  baseUrl: 'https://api.github.com',
  autoCreatePRs: true,
  minSeverity: 'medium',
  includePatterns: ['**/*.js', '**/*.ts', '**/*.py', '**/*.java', '**/*.php'],
  excludePatterns: [
    '**/node_modules/**',
    '**/dist/**',
    '**/build/**',
    '**/.git/**',
  ],
  maxFilesPerEvent: 50,
  rateLimitPerMinute: 30,
}

// ============================================================================
// GitHub App Webhook Handler Implementation
// ============================================================================

/**
 * GitHub App Webhook Handler
 *
 * Processes GitHub webhook events and triggers security analysis
 */
export class GitHubAppWebhookHandler {
  private config: WebhookHandlerConfig
  private analyzer: EnhancedStaticCodeAnalyzer
  private autoFixEngine: AutoFixEngine
  private rateLimiter: DistributedRateLimiter

  constructor(config: WebhookHandlerConfig) {
    this.config = { ...DEFAULT_WEBHOOK_CONFIG, ...config }
    this.analyzer = new EnhancedStaticCodeAnalyzer()
    this.autoFixEngine = new AutoFixEngine()

    // Initialize distributed rate limiter with Redis backend
    this.rateLimiter = new DistributedRateLimiter({
      maxRequests: this.config.rateLimitPerMinute || 30,
      windowSeconds: 60,
      keyPrefix: 'github:webhook:',
      enableFallback: true, // Enable in-memory fallback for development
    })
  }

  /**
   * Verify webhook signature
   */
  verifySignature(payload: string, signature: string): boolean {
    if (!signature) return false

    const expectedSignature = `sha256=${crypto
      .createHmac('sha256', this.config.webhookSecret)
      .update(payload)
      .digest('hex')}`

    // Check length first to avoid timing attack info leak
    if (signature.length !== expectedSignature.length) {
      return false
    }

    try {
      return crypto.timingSafeEqual(
        Buffer.from(signature),
        Buffer.from(expectedSignature)
      )
    } catch {
      return false
    }
  }

  /**
   * Handle incoming webhook event
   */
  async handleWebhook(
    eventType: WebhookEventType,
    payload: unknown,
    signature: string
  ): Promise<WebhookResult> {
    const startTime = Date.now()
    const errors: string[] = []

    // Verify signature
    const payloadString = JSON.stringify(payload)
    if (!this.verifySignature(payloadString, signature)) {
      return {
        success: false,
        eventType,
        filesAnalyzed: 0,
        issuesFound: 0,
        fixesApplied: 0,
        errors: ['Invalid webhook signature'],
        processingTimeMs: Date.now() - startTime,
      }
    }

    // Rate limiting check with distributed rate limiter
    const rateLimitKey = this.getRateLimitKey(payload)
    const rateLimitResult = await this.rateLimiter.checkRateLimit(rateLimitKey)

    if (!rateLimitResult.allowed) {
      console.warn(
        `[GitHub Webhook] Rate limit exceeded for ${rateLimitKey}: ${rateLimitResult.currentCount}/${rateLimitResult.limit} requests`
      )
      return {
        success: false,
        eventType,
        filesAnalyzed: 0,
        issuesFound: 0,
        fixesApplied: 0,
        errors: [
          `Rate limit exceeded: ${rateLimitResult.currentCount}/${rateLimitResult.limit} requests. Resets in ${rateLimitResult.resetInSeconds}s.`,
        ],
        processingTimeMs: Date.now() - startTime,
      }
    }

    // Log if using fallback rate limiter
    if (rateLimitResult.usingFallback) {
      console.warn(
        `[GitHub Webhook] Using in-memory rate limiter fallback (Redis unavailable)`
      )
    }

    try {
      switch (eventType) {
        case 'push':
          return await this.handlePushEvent(
            payload as PushEventPayload,
            startTime
          )

        case 'pull_request':
          return await this.handlePullRequestEvent(
            payload as PullRequestEventPayload,
            startTime
          )

        case 'schedule':
        case 'workflow_dispatch':
          return await this.handleScheduledEvent(payload, startTime)

        case 'installation':
        case 'installation_repositories':
          return this.handleInstallationEvent(payload, startTime)

        default:
          return {
            success: true,
            eventType,
            filesAnalyzed: 0,
            issuesFound: 0,
            fixesApplied: 0,
            errors: [],
            processingTimeMs: Date.now() - startTime,
          }
      }
    } catch (error) {
      errors.push(error instanceof Error ? error.message : 'Unknown error')
      return {
        success: false,
        eventType,
        filesAnalyzed: 0,
        issuesFound: 0,
        fixesApplied: 0,
        errors,
        processingTimeMs: Date.now() - startTime,
      }
    }
  }

  /**
   * Handle push event
   */
  private async handlePushEvent(
    payload: PushEventPayload,
    startTime: number
  ): Promise<WebhookResult> {
    const { repository, commits, after } = payload
    const errors: string[] = []

    // Get changed files from commits
    const changedFiles = new Set<string>()
    for (const commit of commits) {
      ;[...commit.added, ...commit.modified].forEach(file =>
        changedFiles.add(file)
      )
    }

    // Filter files based on patterns
    const filesToAnalyze = this.filterFiles(Array.from(changedFiles))

    if (filesToAnalyze.length === 0) {
      return {
        success: true,
        eventType: 'push',
        filesAnalyzed: 0,
        issuesFound: 0,
        fixesApplied: 0,
        errors: [],
        processingTimeMs: Date.now() - startTime,
      }
    }

    // Get installation token
    const token = await this.getInstallationToken(repository.owner.id)
    const octokit = new Octokit({ auth: token, baseUrl: this.config.baseUrl })

    // Analyze files
    const analysisResult = await this.analyzeFiles(
      octokit,
      repository.owner.login,
      repository.name,
      after,
      filesToAnalyze
    )

    let prCreated: { number: number; url: string } | undefined

    // Create PR with fixes if configured
    if (
      this.config.autoCreatePRs &&
      analysisResult.issues.length > 0 &&
      analysisResult.fixResults &&
      analysisResult.fixResults.successCount > 0
    ) {
      try {
        const prResult = await this.createFixPR(
          token,
          repository,
          analysisResult
        )
        prCreated = prResult
      } catch (error) {
        errors.push(
          `Failed to create PR: ${error instanceof Error ? error.message : 'Unknown error'}`
        )
      }
    }

    return {
      success: true,
      eventType: 'push',
      filesAnalyzed: filesToAnalyze.length,
      issuesFound: analysisResult.issues.length,
      fixesApplied: analysisResult.fixResults?.successCount || 0,
      prCreated,
      errors,
      processingTimeMs: Date.now() - startTime,
    }
  }

  /**
   * Handle pull request event
   */
  private async handlePullRequestEvent(
    payload: PullRequestEventPayload,
    startTime: number
  ): Promise<WebhookResult> {
    const { action, pull_request, repository } = payload
    const errors: string[] = []

    // Only process opened, synchronize, or reopened actions
    if (!['opened', 'synchronize', 'reopened'].includes(action)) {
      return {
        success: true,
        eventType: 'pull_request',
        action,
        filesAnalyzed: 0,
        issuesFound: 0,
        fixesApplied: 0,
        errors: [],
        processingTimeMs: Date.now() - startTime,
      }
    }

    const token = await this.getInstallationToken(repository.owner.id)
    const octokit = new Octokit({ auth: token, baseUrl: this.config.baseUrl })

    // Get files changed in PR
    const { data: files } = await octokit.pulls.listFiles({
      owner: repository.owner.login,
      repo: repository.name,
      pull_number: pull_request.number,
    })

    const changedFiles = files.map(f => f.filename)
    const filesToAnalyze = this.filterFiles(changedFiles)

    if (filesToAnalyze.length === 0) {
      return {
        success: true,
        eventType: 'pull_request',
        action,
        filesAnalyzed: 0,
        issuesFound: 0,
        fixesApplied: 0,
        errors: [],
        processingTimeMs: Date.now() - startTime,
      }
    }

    // Analyze files
    const analysisResult = await this.analyzeFiles(
      octokit,
      repository.owner.login,
      repository.name,
      pull_request.head.sha,
      filesToAnalyze
    )

    // Add review comments for issues found
    if (analysisResult.issues.length > 0) {
      await this.addPRReviewComments(
        octokit,
        repository.owner.login,
        repository.name,
        pull_request.number,
        pull_request.head.sha,
        analysisResult.issues
      )
    }

    return {
      success: true,
      eventType: 'pull_request',
      action,
      filesAnalyzed: filesToAnalyze.length,
      issuesFound: analysisResult.issues.length,
      fixesApplied: 0,
      errors,
      processingTimeMs: Date.now() - startTime,
    }
  }

  /**
   * Handle scheduled analysis event
   */
  private async handleScheduledEvent(
    payload: unknown,
    startTime: number
  ): Promise<WebhookResult> {
    const repoPayload = payload as { repository: RepositoryInfo }
    const repository = repoPayload.repository
    const errors: string[] = []

    const token = await this.getInstallationToken(repository.owner.id)
    const octokit = new Octokit({ auth: token, baseUrl: this.config.baseUrl })

    // Get all files in repository
    const { data: ref } = await octokit.git.getRef({
      owner: repository.owner.login,
      repo: repository.name,
      ref: `heads/${repository.default_branch}`,
    })

    const { data: tree } = await octokit.git.getTree({
      owner: repository.owner.login,
      repo: repository.name,
      tree_sha: ref.object.sha,
      recursive: 'true',
    })

    const allFiles = tree.tree
      .filter(item => item.type === 'blob' && item.path)
      .map(item => item.path!)

    const filesToAnalyze = this.filterFiles(allFiles)

    const analysisResult = await this.analyzeFiles(
      octokit,
      repository.owner.login,
      repository.name,
      ref.object.sha,
      filesToAnalyze
    )

    let prCreated: { number: number; url: string } | undefined

    if (
      this.config.autoCreatePRs &&
      analysisResult.issues.length > 0 &&
      analysisResult.fixResults?.successCount
    ) {
      try {
        prCreated = await this.createFixPR(token, repository, analysisResult)
      } catch (error) {
        errors.push(
          `Failed to create PR: ${error instanceof Error ? error.message : 'Unknown error'}`
        )
      }
    }

    return {
      success: true,
      eventType: 'schedule',
      filesAnalyzed: filesToAnalyze.length,
      issuesFound: analysisResult.issues.length,
      fixesApplied: analysisResult.fixResults?.successCount || 0,
      prCreated,
      errors,
      processingTimeMs: Date.now() - startTime,
    }
  }

  /**
   * Handle installation events
   */
  private handleInstallationEvent(
    payload: unknown,
    startTime: number
  ): WebhookResult {
    // Log installation event for analytics
    console.log(
      'GitHub App installation event:',
      JSON.stringify(payload, null, 2)
    )

    return {
      success: true,
      eventType: 'installation',
      filesAnalyzed: 0,
      issuesFound: 0,
      fixesApplied: 0,
      errors: [],
      processingTimeMs: Date.now() - startTime,
    }
  }

  /**
   * Analyze files and apply fixes
   */
  private async analyzeFiles(
    octokit: Octokit,
    owner: string,
    repo: string,
    sha: string,
    files: string[]
  ): Promise<RepositoryAnalysisResult> {
    const allIssues: (EnhancedSecurityIssue | RuleViolation)[] = []
    const fileContents: Map<string, { content: string; language: string }> =
      new Map()

    // Fetch file contents
    for (const file of files.slice(0, this.config.maxFilesPerEvent || 50)) {
      try {
        const { data } = await octokit.repos.getContent({
          owner,
          repo,
          path: file,
          ref: sha,
        })

        if ('content' in data && data.encoding === 'base64') {
          const content = Buffer.from(data.content, 'base64').toString('utf-8')
          const language = this.detectLanguage(file)
          fileContents.set(file, { content, language })

          // Analyze file
          const result = await this.analyzer.analyze(content, language)
          const violations = (result.securityIssues || []).map(issue => ({
            ...issue,
            file,
          }))
          allIssues.push(...violations)
        }
      } catch (error) {
        console.warn(`Failed to fetch file ${file}:`, error)
      }
    }

    // Apply fixes
    let fixResults: BatchFixResult | undefined

    if (allIssues.length > 0) {
      const fixPromises: Promise<BatchFixResult>[] = []

      for (const [filePath, { content, language }] of fileContents) {
        const fileIssues = allIssues.filter(issue => {
          if ('file' in issue) return issue.file === filePath
          if ('location' in issue) return issue.location.file === filePath
          return false
        })

        if (fileIssues.length > 0) {
          const context: FixContext = {
            language,
            fileContent: content,
            filePath,
          }

          fixPromises.push(
            this.autoFixEngine.applyBatchFixes(fileIssues, context)
          )
        }
      }

      const allFixResults = await Promise.all(fixPromises)

      // Combine fix results
      fixResults = {
        totalProcessed: allFixResults.reduce(
          (sum, r) => sum + r.totalProcessed,
          0
        ),
        successCount: allFixResults.reduce((sum, r) => sum + r.successCount, 0),
        failedCount: allFixResults.reduce((sum, r) => sum + r.failedCount, 0),
        skippedCount: allFixResults.reduce((sum, r) => sum + r.skippedCount, 0),
        fixes: allFixResults.flatMap(r => r.fixes),
        fixedContent: '',
        allRequiredImports: allFixResults.flatMap(r => r.allRequiredImports),
        allEnvVars: allFixResults.flatMap(r => r.allEnvVars),
      }
    }

    return {
      repository: `${owner}/${repo}`,
      branch: sha,
      filesAnalyzed: files.length,
      issues: allIssues,
      fixResults,
      timestamp: new Date(),
    }
  }

  /**
   * Create a PR with security fixes
   */
  private async createFixPR(
    token: string,
    repository: RepositoryInfo,
    analysisResult: RepositoryAnalysisResult
  ): Promise<{ number: number; url: string }> {
    const prConfig: GitHubPRConfig = {
      token,
      owner: repository.owner.login,
      repo: repository.name,
      baseBranch: repository.default_branch,
      labels: ['security', 'automated-fix'],
      autoAssignReviewers: true,
    }

    const prService = new GitHubPRAutomationService(prConfig)

    // Convert fix results to file changes
    const fileChanges: FileChange[] = []

    for (const fix of analysisResult.fixResults?.fixes || []) {
      if (fix.success) {
        fileChanges.push({
          path: fix.cweId, // Use actual file path from fix
          originalContent: fix.originalCode,
          fixedContent: fix.fixedCode,
          issuesFixed: [],
        })
      }
    }

    const result = await prService.createSecurityFixPR(
      fileChanges,
      `🔒 Security: Fix ${analysisResult.issues.length} vulnerabilities`,
      this.generatePRDescription(analysisResult)
    )

    return { number: result.number, url: result.url }
  }

  /**
   * Add review comments to PR
   */
  private async addPRReviewComments(
    octokit: Octokit,
    owner: string,
    repo: string,
    prNumber: number,
    commitSha: string,
    issues: (EnhancedSecurityIssue | RuleViolation)[]
  ): Promise<void> {
    for (const issue of issues.slice(0, 20)) {
      // Limit comments
      try {
        const line = 'line' in issue ? issue.line : issue.location.line
        const file =
          'file' in issue
            ? String(issue.file)
            : 'location' in issue
              ? issue.location.file
              : undefined

        if (!file) continue

        const body = this.formatIssueComment(issue)

        await octokit.pulls.createReviewComment({
          owner,
          repo,
          pull_number: prNumber,
          commit_id: commitSha,
          path: file,
          line,
          body,
        })
      } catch (error) {
        console.warn('Failed to add review comment:', error)
      }
    }
  }

  /**
   * Format issue as review comment
   */
  private formatIssueComment(
    issue: EnhancedSecurityIssue | RuleViolation
  ): string {
    const severity = 'severity' in issue ? issue.severity : issue.rule?.severity
    const cweId = 'cweId' in issue ? issue.cweId : issue.rule?.cweId
    const name = 'type' in issue ? issue.type : issue.rule?.name

    let comment = `## ⚠️ Security Issue Detected\n\n`
    comment += `**${name}** (${cweId})\n\n`
    comment += `**Severity**: ${severity}\n\n`

    if ('suggestion' in issue) {
      comment += `**Recommendation**: ${issue.suggestion}\n\n`
    }

    if (
      'rule' in issue &&
      'recommendation' in issue.rule &&
      issue.rule.recommendation
    ) {
      comment += `**Recommendation**: ${issue.rule.recommendation}\n\n`
    }

    comment += `---\n🤖 Detected by Jokalala Security Analyzer`

    return comment
  }

  /**
   * Generate PR description
   */
  private generatePRDescription(result: RepositoryAnalysisResult): string {
    let desc = `## 🔒 Automated Security Fixes\n\n`
    desc += `This PR automatically fixes **${result.issues.length}** security vulnerabilities.\n\n`

    desc += `### Summary\n\n`
    desc += `| Metric | Value |\n`
    desc += `|--------|-------|\n`
    desc += `| Files Analyzed | ${result.filesAnalyzed} |\n`
    desc += `| Issues Found | ${result.issues.length} |\n`
    desc += `| Fixes Applied | ${result.fixResults?.successCount || 0} |\n\n`

    if (result.fixResults?.allEnvVars.length) {
      desc += `### Required Environment Variables\n\n`
      desc += `Add the following to your \`.env\` file:\n\n`
      desc += `\`\`\`\n${result.fixResults.allEnvVars.join('\n')}\n\`\`\`\n\n`
    }

    desc += `---\n🤖 Generated by Jokalala Security Analyzer\n`

    return desc
  }

  // ============================================================================
  // Utility Methods
  // ============================================================================

  /**
   * Filter files based on include/exclude patterns
   */
  private filterFiles(files: string[]): string[] {
    const includePatterns = this.config.includePatterns || []
    const excludePatterns = this.config.excludePatterns || []

    return files.filter(file => {
      // Check exclude patterns first
      for (const pattern of excludePatterns) {
        if (this.matchPattern(file, pattern)) return false
      }

      // Check include patterns
      if (includePatterns.length === 0) return true

      for (const pattern of includePatterns) {
        if (this.matchPattern(file, pattern)) return true
      }

      return false
    })
  }

  /**
   * Simple glob pattern matching
   */
  private matchPattern(file: string, pattern: string): boolean {
    const regexPattern = pattern
      .replace(/\*\*/g, '.*')
      .replace(/\*/g, '[^/]*')
      .replace(/\?/g, '.')

    return new RegExp(`^${regexPattern}$`).test(file)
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
      h: 'c',
      hpp: 'cpp',
    }

    return languageMap[ext || ''] || 'unknown'
  }

  /**
   * Get rate limit key from payload
   */
  private getRateLimitKey(payload: unknown): string {
    const p = payload as { repository?: RepositoryInfo }
    return p.repository?.full_name || 'unknown'
  }

  /**
   * Get installation token for GitHub App with timeout protection
   */
  private async getInstallationToken(installationId: number): Promise<string> {
    const jwt = this.generateJWT()
    const octokit = new Octokit({ auth: jwt, baseUrl: this.config.baseUrl })

    // Wrap GitHub API call with timeout and retry
    const { data } = await withTimeoutAndRetry(
      () =>
        octokit.apps.createInstallationAccessToken({
          installation_id: installationId,
        }),
      5000, // 5 second timeout
      {
        maxAttempts: 3,
        initialDelayMs: 500,
      },
      'GitHub installation token request timed out'
    )

    return data.token
  }

  /**
   * Generate JWT for GitHub App authentication
   * Uses RS256 algorithm with private key for secure signing
   */
  private generateJWT(): string {
    const now = Math.floor(Date.now() / 1000)
    const payload = {
      iat: now - 60, // Issued 60 seconds in the past to account for clock drift
      exp: now + 600, // Expires in 10 minutes (GitHub max)
      iss: this.config.appId,
    }

    try {
      // Sign with RS256 algorithm using the GitHub App private key
      return jwt.sign(payload, this.config.privateKey, {
        algorithm: 'RS256',
      })
    } catch (error) {
      console.error('[GitHub App] Failed to generate JWT:', error)
      throw new Error(
        'Failed to generate GitHub App JWT. Ensure GITHUB_APP_PRIVATE_KEY is a valid RSA private key in PEM format.'
      )
    }
  }

  // ============================================================================
  // OAuth Flow Methods
  // ============================================================================

  /**
   * Generate OAuth authorization URL
   */
  getOAuthAuthorizationUrl(state: string, redirectUri?: string): string {
    const params = new URLSearchParams({
      client_id: this.config.clientId || '',
      state,
      ...(redirectUri && { redirect_uri: redirectUri }),
    })

    return `https://github.com/login/oauth/authorize?${params.toString()}`
  }

  /**
   * Exchange OAuth code for access token
   */
  async exchangeOAuthCode(code: string): Promise<OAuthTokenResponse> {
    const response = await fetch(
      'https://github.com/login/oauth/access_token',
      {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          client_id: this.config.clientId,
          client_secret: this.config.clientSecret,
          code,
        }),
      }
    )

    if (!response.ok) {
      throw new Error(`OAuth token exchange failed: ${response.statusText}`)
    }

    return response.json()
  }

  /**
   * Refresh OAuth access token
   */
  async refreshOAuthToken(refreshToken: string): Promise<OAuthTokenResponse> {
    const response = await fetch(
      'https://github.com/login/oauth/access_token',
      {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          client_id: this.config.clientId,
          client_secret: this.config.clientSecret,
          grant_type: 'refresh_token',
          refresh_token: refreshToken,
        }),
      }
    )

    if (!response.ok) {
      throw new Error(`OAuth token refresh failed: ${response.statusText}`)
    }

    return response.json()
  }
}
