/**
 * Configuration Loader for Static Code Analyzer
 *
 * Handles loading, validating, and merging analyzer configurations
 * from files, objects, or environment variables
 */

import * as fs from 'fs'
import * as path from 'path'
import { AnalyzerConfig, RuleConfig, SeverityLevel } from './types'

export interface ConfigurationSource {
  type: 'file' | 'object' | 'environment'
  priority: number
  data: Partial<AnalyzerConfig>
}

export class ConfigurationLoader {
  private configSources: ConfigurationSource[] = []
  private defaultConfig: AnalyzerConfig = {
    rules: {},
    severity: {
      error: 'error',
      warning: 'warning',
      info: 'info',
    },
    excludePatterns: [
      '**/node_modules/**',
      '**/bower_components/**',
      '**/vendor/**',
      '**/dist/**',
      '**/build/**',
      '**/out/**',
      '**/target/**',
      '**/coverage/**',
      '**/.next/**',
      '**/.git/**',
      '**/__pycache__/**',
      '**/.venv/**',
      '**/venv/**',
      '**/*.min.js',
      '**/*.bundle.js',
      '**/*.generated.*',
    ],
    includePatterns: ['**/*.ts', '**/*.tsx', '**/*.js', '**/*.jsx'],
    maxFileSize: 1024 * 1024, // 1MB
    enabledRules: [],
    disabledRules: [],
  }

  /**
   * Load configuration from a file
   */
  loadFromFile(filePath: string, priority: number = 50): void {
    try {
      const absolutePath = path.resolve(filePath)

      if (!fs.existsSync(absolutePath)) {
        throw new Error(`Configuration file not found: ${filePath}`)
      }

      const fileContent = fs.readFileSync(absolutePath, 'utf-8')
      const config = this.parseConfigFile(fileContent, path.extname(filePath))

      this.configSources.push({
        type: 'file',
        priority,
        data: config,
      })
    } catch (error) {
      throw new Error(
        `Failed to load configuration from file: ${error instanceof Error ? error.message : String(error)}`
      )
    }
  }

  /**
   * Load configuration from an object
   */
  loadFromObject(
    config: Partial<AnalyzerConfig>,
    priority: number = 100
  ): void {
    this.configSources.push({
      type: 'object',
      priority,
      data: config,
    })
  }

  /**
   * Load configuration from environment variables
   */
  loadFromEnvironment(priority: number = 25): void {
    const envConfig: Partial<AnalyzerConfig> = {}

    // Load severity levels from environment
    if (process.env.ANALYZER_SEVERITY_ERROR) {
      envConfig.severity = {
        ...envConfig.severity,
        error: process.env.ANALYZER_SEVERITY_ERROR as SeverityLevel,
      }
    }

    // Load exclude patterns
    if (process.env.ANALYZER_EXCLUDE_PATTERNS) {
      envConfig.excludePatterns =
        process.env.ANALYZER_EXCLUDE_PATTERNS.split(',')
    }

    // Load include patterns
    if (process.env.ANALYZER_INCLUDE_PATTERNS) {
      envConfig.includePatterns =
        process.env.ANALYZER_INCLUDE_PATTERNS.split(',')
    }

    // Load max file size
    if (process.env.ANALYZER_MAX_FILE_SIZE) {
      envConfig.maxFileSize = parseInt(process.env.ANALYZER_MAX_FILE_SIZE, 10)
    }

    // Load enabled rules
    if (process.env.ANALYZER_ENABLED_RULES) {
      envConfig.enabledRules = process.env.ANALYZER_ENABLED_RULES.split(',')
    }

    // Load disabled rules
    if (process.env.ANALYZER_DISABLED_RULES) {
      envConfig.disabledRules = process.env.ANALYZER_DISABLED_RULES.split(',')
    }

    if (Object.keys(envConfig).length > 0) {
      this.configSources.push({
        type: 'environment',
        priority,
        data: envConfig,
      })
    }
  }

  /**
   * Merge all configuration sources and return final config
   */
  getMergedConfig(): AnalyzerConfig {
    // Sort sources by priority (higher priority first)
    const sortedSources = [...this.configSources].sort(
      (a, b) => b.priority - a.priority
    )

    // Start with default config
    let mergedConfig: AnalyzerConfig = { ...this.defaultConfig }

    // Merge each source
    for (const source of sortedSources) {
      mergedConfig = this.mergeConfigs(mergedConfig, source.data)
    }

    // Validate final config
    this.validateConfig(mergedConfig)

    return mergedConfig
  }

  /**
   * Parse configuration file based on extension
   */
  private parseConfigFile(
    content: string,
    extension: string
  ): Partial<AnalyzerConfig> {
    try {
      if (extension === '.json') {
        return JSON.parse(content)
      } else if (extension === '.js' || extension === '.mjs') {
        // For JS files, we'd need to use dynamic import or eval (not recommended)
        // For now, we'll just support JSON
        throw new Error('JavaScript configuration files are not yet supported')
      } else {
        throw new Error(
          `Unsupported configuration file extension: ${extension}`
        )
      }
    } catch (error) {
      throw new Error(
        `Failed to parse configuration file: ${error instanceof Error ? error.message : String(error)}`
      )
    }
  }

  /**
   * Merge two configurations with proper precedence
   */
  private mergeConfigs(
    base: AnalyzerConfig,
    override: Partial<AnalyzerConfig>
  ): AnalyzerConfig {
    const merged: AnalyzerConfig = { ...base }

    // Merge rules
    if (override.rules) {
      merged.rules = { ...base.rules, ...override.rules }
    }

    // Merge severity
    if (override.severity) {
      merged.severity = { ...base.severity, ...override.severity }
    }

    // Override arrays (don't merge, replace)
    if (override.excludePatterns) {
      merged.excludePatterns = override.excludePatterns
    }

    if (override.includePatterns) {
      merged.includePatterns = override.includePatterns
    }

    if (override.enabledRules) {
      merged.enabledRules = override.enabledRules
    }

    if (override.disabledRules) {
      merged.disabledRules = override.disabledRules
    }

    // Override primitives
    if (override.maxFileSize !== undefined) {
      merged.maxFileSize = override.maxFileSize
    }

    return merged
  }

  /**
   * Validate configuration
   */
  private validateConfig(config: AnalyzerConfig): void {
    // Validate severity levels
    const validSeverities: SeverityLevel[] = ['error', 'warning', 'info']

    if (config.severity) {
      Object.values(config.severity).forEach(severity => {
        if (!validSeverities.includes(severity)) {
          throw new Error(`Invalid severity level: ${severity}`)
        }
      })
    }

    // Validate max file size
    if (config.maxFileSize !== undefined && config.maxFileSize <= 0) {
      throw new Error('maxFileSize must be greater than 0')
    }

    // Validate patterns
    if (config.excludePatterns && !Array.isArray(config.excludePatterns)) {
      throw new Error('excludePatterns must be an array')
    }

    if (config.includePatterns && !Array.isArray(config.includePatterns)) {
      throw new Error('includePatterns must be an array')
    }

    // Validate rules
    if (config.rules) {
      Object.entries(config.rules).forEach(
        ([ruleId, ruleConfig]: [string, RuleConfig]) => {
          if (typeof ruleConfig !== 'object' || ruleConfig === null) {
            throw new Error(`Invalid rule configuration for ${ruleId}`)
          }

          if (
            ruleConfig.enabled !== undefined &&
            typeof ruleConfig.enabled !== 'boolean'
          ) {
            throw new Error(`Rule ${ruleId}: enabled must be a boolean`)
          }

          if (
            ruleConfig.severity &&
            !validSeverities.includes(ruleConfig.severity)
          ) {
            throw new Error(
              `Rule ${ruleId}: invalid severity level ${ruleConfig.severity}`
            )
          }
        }
      )
    }
  }

  /**
   * Reset all configuration sources
   */
  reset(): void {
    this.configSources = []
  }

  /**
   * Get default configuration
   */
  getDefaultConfig(): AnalyzerConfig {
    return { ...this.defaultConfig }
  }
}
