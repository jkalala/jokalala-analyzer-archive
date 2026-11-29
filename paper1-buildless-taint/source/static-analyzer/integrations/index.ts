/**
 * Security Integration Modules Index
 *
 * Exports all integration-related modules including:
 * - GitHub Security Integration (SARIF upload, PR comments, Check runs)
 * - GitLab Security Integration (SAST reports, MR discussions)
 * - Auto-fix engines and validation
 */

// GitHub Security Integration
export * from './github-integration'

// GitLab Security Integration
export * from './gitlab-integration'

// Auto-fix Engine
export * from './auto-fix-engine'
export * from './auto-fix-validation'

// AST Parser for code analysis
export * from './ast-parser'

// GitHub PR Automation
export {
  GitHubPRAutomationService,
  type GitHubPRConfig,
  type RepositoryAnalysisResult,
} from './github-pr-automation-service'
export {
  GitHubAppWebhookHandler,
  type WebhookHandlerConfig,
  type WebhookResult,
} from './github-app-webhook-handler'
