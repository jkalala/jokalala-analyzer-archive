/**
 * Helm Chart Security Analysis Module
 *
 * Comprehensive security analysis for Helm charts including:
 * - values.yaml security analysis
 * - Chart.yaml validation
 * - Template security patterns
 * - RBAC permissions analysis
 * - Container security settings
 * - Network policy validation
 * - Secret management
 */

import { CWERule, Severity, EnhancedSecurityIssue } from '../types'
import * as yaml from 'js-yaml'

// ============================================================================
// HELM TYPES
// ============================================================================

export interface HelmChart {
  apiVersion: string
  name: string
  version: string
  description?: string
  type?: 'application' | 'library'
  dependencies?: HelmDependency[]
  maintainers?: Array<{ name: string; email?: string }>
  keywords?: string[]
  home?: string
  sources?: string[]
  deprecated?: boolean
}

export interface HelmDependency {
  name: string
  version: string
  repository: string
  condition?: string
  tags?: string[]
}

export interface HelmValues {
  [key: string]: unknown
}

// ============================================================================
// HELM FILE DETECTION
// ============================================================================

export const HELM_EXTENSIONS = ['.yaml', '.yml', '.tpl']
export const HELM_LANGUAGE_ID = 'helm'

/**
 * Check if code is a Helm values.yaml file
 */
export function isHelmValuesFile(code: string, filePath?: string): boolean {
  if (filePath) {
    const lowerPath = filePath.toLowerCase()
    if (
      lowerPath.endsWith('values.yaml') ||
      lowerPath.endsWith('values.yml') ||
      lowerPath.includes('/helm/') ||
      lowerPath.includes('/charts/')
    ) {
      return true
    }
  }

  // Check for common Helm values patterns
  const helmIndicators = [
    /replicaCount:/,
    /image:\s*\n\s+repository:/,
    /service:\s*\n\s+type:/,
    /ingress:\s*\n\s+enabled:/,
    /resources:\s*\n\s+limits:/,
    /podSecurityContext:/,
    /securityContext:/,
    /serviceAccount:/,
  ]

  let matchCount = 0
  for (const pattern of helmIndicators) {
    if (pattern.test(code)) {
      matchCount++
      if (matchCount >= 2) return true
    }
  }

  return false
}

/**
 * Check if code is a Helm Chart.yaml file
 */
export function isHelmChartFile(code: string, filePath?: string): boolean {
  if (filePath?.toLowerCase().endsWith('chart.yaml')) {
    return true
  }

  // Check for Chart.yaml specific fields
  return (
    /apiVersion:\s*v[12]/.test(code) &&
    /name:/.test(code) &&
    /version:/.test(code)
  )
}

/**
 * Check if code is a Helm template file
 */
export function isHelmTemplate(code: string, filePath?: string): boolean {
  if (filePath) {
    const lowerPath = filePath.toLowerCase()
    if (lowerPath.includes('/templates/') && lowerPath.endsWith('.yaml')) {
      return true
    }
  }

  // Check for Helm template syntax
  return /\{\{[-\s]/.test(code) && /\.Values\./.test(code)
}

// ============================================================================
// SECURITY PATTERNS - VALUES.YAML
// ============================================================================

export const VALUES_SECURITY_PATTERNS = {
  // Container running as root
  runAsRoot: {
    check: (values: HelmValues): boolean => {
      const securityContext = values.securityContext as Record<string, unknown>
      const podSecurityContext = values.podSecurityContext as Record<
        string,
        unknown
      >

      // Check if runAsNonRoot is explicitly set to false
      if (securityContext?.runAsNonRoot === false) return true
      if (podSecurityContext?.runAsNonRoot === false) return true

      // Check if runAsUser is 0 (root)
      if (securityContext?.runAsUser === 0) return true
      if (podSecurityContext?.runAsUser === 0) return true

      return false
    },
    severity: 'high' as Severity,
    cweId: 'CWE-250',
    title: 'Container Running as Root',
    description: 'Container is configured to run as root user',
    recommendation: 'Set runAsNonRoot: true and runAsUser to a non-zero value',
  },

  // Privileged container
  privilegedContainer: {
    check: (values: HelmValues): boolean => {
      const securityContext = values.securityContext as Record<string, unknown>
      return securityContext?.privileged === true
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-250',
    title: 'Privileged Container',
    description: 'Container is running in privileged mode',
    recommendation: 'Set privileged: false in securityContext',
  },

  // Allow privilege escalation
  allowPrivilegeEscalation: {
    check: (values: HelmValues): boolean => {
      const securityContext = values.securityContext as Record<string, unknown>
      // allowPrivilegeEscalation defaults to true if not set
      return securityContext?.allowPrivilegeEscalation !== false
    },
    severity: 'high' as Severity,
    cweId: 'CWE-269',
    title: 'Allow Privilege Escalation',
    description: 'Container allows privilege escalation',
    recommendation: 'Set allowPrivilegeEscalation: false',
  },

  // No resource limits
  noResourceLimits: {
    check: (values: HelmValues): boolean => {
      const resources = values.resources as Record<string, unknown>
      return !resources?.limits
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-400',
    title: 'No Resource Limits',
    description: 'Container has no resource limits defined',
    recommendation: 'Define CPU and memory limits in resources.limits',
  },

  // Capabilities not dropped
  capabilitiesNotDropped: {
    check: (values: HelmValues): boolean => {
      const securityContext = values.securityContext as Record<string, unknown>
      const capabilities = securityContext?.capabilities as Record<
        string,
        unknown
      >
      const drop = capabilities?.drop as string[]
      return !drop || !drop.includes('ALL')
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-250',
    title: 'Capabilities Not Dropped',
    description: 'Container does not drop all capabilities',
    recommendation: 'Add capabilities.drop: ["ALL"] to securityContext',
  },

  // Read-only root filesystem not set
  writableRootFs: {
    check: (values: HelmValues): boolean => {
      const securityContext = values.securityContext as Record<string, unknown>
      return securityContext?.readOnlyRootFilesystem !== true
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-732',
    title: 'Writable Root Filesystem',
    description: 'Container has writable root filesystem',
    recommendation: 'Set readOnlyRootFilesystem: true',
  },

  // Host network enabled
  hostNetwork: {
    check: (values: HelmValues): boolean => {
      return values.hostNetwork === true
    },
    severity: 'high' as Severity,
    cweId: 'CWE-284',
    title: 'Host Network Enabled',
    description: 'Pod is using host network namespace',
    recommendation: 'Set hostNetwork: false',
  },

  // Host PID enabled
  hostPID: {
    check: (values: HelmValues): boolean => {
      return values.hostPID === true
    },
    severity: 'high' as Severity,
    cweId: 'CWE-284',
    title: 'Host PID Enabled',
    description: 'Pod is using host PID namespace',
    recommendation: 'Set hostPID: false',
  },

  // Image using latest tag
  latestTag: {
    check: (values: HelmValues): boolean => {
      const image = values.image as Record<string, unknown>
      const tag = image?.tag as string
      return !tag || tag === 'latest' || tag === ''
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-829',
    title: 'Image Using Latest Tag',
    description: 'Container image is using latest tag or no tag',
    recommendation: 'Use a specific version tag for the image',
  },

  // Service type LoadBalancer exposed
  loadBalancerExposed: {
    check: (values: HelmValues): boolean => {
      const service = values.service as Record<string, unknown>
      return service?.type === 'LoadBalancer'
    },
    severity: 'low' as Severity,
    cweId: 'CWE-284',
    title: 'LoadBalancer Service Exposed',
    description: 'Service is exposed via LoadBalancer',
    recommendation: 'Consider using ClusterIP or NodePort with Ingress',
  },

  // Ingress without TLS
  ingressNoTls: {
    check: (values: HelmValues): boolean => {
      const ingress = values.ingress as Record<string, unknown>
      if (!ingress?.enabled) return false
      return !ingress.tls
    },
    severity: 'high' as Severity,
    cweId: 'CWE-319',
    title: 'Ingress Without TLS',
    description: 'Ingress is enabled without TLS configuration',
    recommendation: 'Configure TLS for the Ingress',
  },

  // Auto-mount service account token
  autoMountToken: {
    check: (values: HelmValues): boolean => {
      const serviceAccount = values.serviceAccount as Record<string, unknown>
      // automountServiceAccountToken defaults to true
      return serviceAccount?.automountServiceAccountToken !== false
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-284',
    title: 'Service Account Token Auto-Mounted',
    description: 'Service account token is auto-mounted',
    recommendation: 'Set automountServiceAccountToken: false if not needed',
  },
}

// ============================================================================
// SECURITY PATTERNS - CHART.YAML
// ============================================================================

export const CHART_SECURITY_PATTERNS = {
  // Deprecated chart
  deprecatedChart: {
    check: (chart: HelmChart): boolean => {
      return chart.deprecated === true
    },
    severity: 'high' as Severity,
    cweId: 'CWE-1104',
    title: 'Deprecated Chart',
    description: 'This Helm chart is marked as deprecated',
    recommendation: 'Migrate to the recommended replacement chart',
  },

  // No maintainers
  noMaintainers: {
    check: (chart: HelmChart): boolean => {
      return !chart.maintainers || chart.maintainers.length === 0
    },
    severity: 'low' as Severity,
    cweId: 'CWE-1059',
    title: 'No Maintainers Defined',
    description: 'Chart has no maintainers defined',
    recommendation: 'Add maintainer information for support',
  },

  // Insecure dependency repository
  insecureDependencyRepo: {
    check: (chart: HelmChart): boolean => {
      if (!chart.dependencies) return false
      return chart.dependencies.some(
        dep =>
          dep.repository?.startsWith('http://') ||
          dep.repository?.includes('localhost')
      )
    },
    severity: 'high' as Severity,
    cweId: 'CWE-829',
    title: 'Insecure Dependency Repository',
    description: 'Chart dependency uses insecure HTTP repository',
    recommendation: 'Use HTTPS for all dependency repositories',
  },

  // Wildcard version dependency
  wildcardVersionDep: {
    check: (chart: HelmChart): boolean => {
      if (!chart.dependencies) return false
      return chart.dependencies.some(
        dep => dep.version === '*' || dep.version?.includes('*')
      )
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-829',
    title: 'Wildcard Version Dependency',
    description: 'Chart dependency uses wildcard version',
    recommendation: 'Pin dependency versions explicitly',
  },
}

// ============================================================================
// SECRET DETECTION PATTERNS
// ============================================================================

export const HELM_SECRET_PATTERNS = {
  hardcodedSecrets: {
    patterns: [
      /password:\s*['"][^'"]+['"]/i,
      /secret:\s*['"][^'"]+['"]/i,
      /apiKey:\s*['"][^'"]+['"]/i,
      /token:\s*['"][^'"]+['"]/i,
      /credentials?:\s*['"][^'"]+['"]/i,
      /privateKey:\s*['"][^'"]+['"]/i,
      /accessKey:\s*['"][^'"]+['"]/i,
      /secretKey:\s*['"][^'"]+['"]/i,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-798',
    title: 'Hardcoded Secret',
    description: 'Sensitive value appears to be hardcoded',
    recommendation: 'Use Kubernetes Secrets or external secret management',
  },
}

// ============================================================================
// CWE RULES
// ============================================================================

export const HELM_CWE_RULES: CWERule[] = [
  {
    cweId: 'CWE-250',
    name: 'Execution with Unnecessary Privileges',
    category: 'authorization',
    sources: ['securityContext', 'privileged'],
    sinks: [],
    sanitizers: ['runAsNonRoot', 'readOnlyRootFilesystem'],
    patterns: [],
    severity: 'critical',
    enabled: true,
    description: 'Container runs with excessive privileges',
    recommendation: 'Apply least privilege security context',
  },
  {
    cweId: 'CWE-269',
    name: 'Improper Privilege Management',
    category: 'authorization',
    sources: ['allowPrivilegeEscalation'],
    sinks: [],
    sanitizers: [],
    patterns: [],
    severity: 'high',
    enabled: true,
    description: 'Container allows privilege escalation',
    recommendation: 'Disable privilege escalation',
  },
  {
    cweId: 'CWE-284',
    name: 'Improper Access Control',
    category: 'authorization',
    sources: ['hostNetwork', 'hostPID', 'serviceAccount'],
    sinks: [],
    sanitizers: [],
    patterns: [],
    severity: 'high',
    enabled: true,
    description: 'Improper access to host resources',
    recommendation: 'Restrict access to host namespaces',
  },
  {
    cweId: 'CWE-319',
    name: 'Cleartext Transmission',
    category: 'data_exposure',
    sources: ['ingress'],
    sinks: [],
    sanitizers: ['tls'],
    patterns: [],
    severity: 'high',
    enabled: true,
    description: 'Network traffic not encrypted',
    recommendation: 'Enable TLS for all external traffic',
  },
  {
    cweId: 'CWE-400',
    name: 'Uncontrolled Resource Consumption',
    category: 'availability',
    sources: ['resources'],
    sinks: [],
    sanitizers: ['limits'],
    patterns: [],
    severity: 'medium',
    enabled: true,
    description: 'No resource limits defined',
    recommendation: 'Define resource limits',
  },
  {
    cweId: 'CWE-732',
    name: 'Incorrect Permission Assignment',
    category: 'authorization',
    sources: ['filesystem'],
    sinks: [],
    sanitizers: ['readOnlyRootFilesystem'],
    patterns: [],
    severity: 'medium',
    enabled: true,
    description: 'Writable filesystem enables tampering',
    recommendation: 'Use read-only root filesystem',
  },
  {
    cweId: 'CWE-798',
    name: 'Hardcoded Credentials',
    category: 'credentials',
    sources: [],
    sinks: [],
    sanitizers: ['secretRef', 'existingSecret'],
    patterns: [],
    severity: 'critical',
    enabled: true,
    description: 'Sensitive values hardcoded',
    recommendation: 'Use Kubernetes Secrets',
  },
  {
    cweId: 'CWE-829',
    name: 'Inclusion of Untrusted Functionality',
    category: 'supply_chain',
    sources: ['image', 'repository'],
    sinks: [],
    sanitizers: [],
    patterns: [],
    severity: 'medium',
    enabled: true,
    description: 'Untrusted or unversioned dependencies',
    recommendation: 'Pin versions and use trusted sources',
  },
  {
    cweId: 'CWE-1104',
    name: 'Use of Unmaintained Third Party Components',
    category: 'supply_chain',
    sources: ['deprecated'],
    sinks: [],
    sanitizers: [],
    patterns: [],
    severity: 'high',
    enabled: true,
    description: 'Using deprecated or unmaintained chart',
    recommendation: 'Migrate to maintained alternatives',
  },
]

// ============================================================================
// FIX TEMPLATES
// ============================================================================

export const HELM_FIX_TEMPLATES = {
  'CWE-250': {
    secureSecurityContext: `securityContext:
  runAsNonRoot: true
  runAsUser: 1000
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  capabilities:
    drop:
      - ALL`,
  },

  'CWE-269': {
    disablePrivilegeEscalation: `securityContext:
  allowPrivilegeEscalation: false`,
  },

  'CWE-284': {
    disableHostNamespaces: `# In values.yaml
hostNetwork: false
hostPID: false
hostIPC: false

serviceAccount:
  automountServiceAccountToken: false`,
  },

  'CWE-319': {
    enableTls: `ingress:
  enabled: true
  tls:
    - secretName: my-tls-secret
      hosts:
        - myapp.example.com`,
  },

  'CWE-400': {
    resourceLimits: `resources:
  limits:
    cpu: 500m
    memory: 256Mi
  requests:
    cpu: 100m
    memory: 128Mi`,
  },

  'CWE-798': {
    useSecrets: `# Reference existing secret
existingSecret: "my-app-secrets"
# Or use secretRef
env:
  - name: DB_PASSWORD
    valueFrom:
      secretKeyRef:
        name: my-app-secrets
        key: db-password`,
  },
}

// ============================================================================
// PARSING FUNCTIONS
// ============================================================================

/**
 * Parse Helm values.yaml
 */
export function parseHelmValues(code: string): HelmValues | null {
  try {
    return yaml.load(code) as HelmValues
  } catch {
    return null
  }
}

/**
 * Parse Helm Chart.yaml
 */
export function parseHelmChart(code: string): HelmChart | null {
  try {
    return yaml.load(code) as HelmChart
  } catch {
    return null
  }
}

/**
 * Get line number for a key in YAML
 */
function getKeyLineNumber(code: string, key: string): number {
  const lines = code.split('\n')

  for (let i = 0; i < lines.length; i++) {
    if (lines[i].match(new RegExp(`^\\s*${key}:`))) {
      return i + 1
    }
  }

  return 1
}

// ============================================================================
// ANALYSIS FUNCTIONS
// ============================================================================

/**
 * Analyze Helm values.yaml for security issues
 */
export function analyzeHelmValuesSecurity(
  code: string
): EnhancedSecurityIssue[] {
  const issues: EnhancedSecurityIssue[] = []
  const values = parseHelmValues(code)

  if (!values) {
    return issues
  }

  // Check for hardcoded secrets
  for (const pattern of HELM_SECRET_PATTERNS.hardcodedSecrets.patterns) {
    const matches = code.match(new RegExp(pattern.source, 'gim'))
    if (matches) {
      for (const match of matches) {
        const key = match.split(':')[0].trim()
        const line = getKeyLineNumber(code, key)
        issues.push({
          type: `Helm ${HELM_SECRET_PATTERNS.hardcodedSecrets.title}`,
          severity: HELM_SECRET_PATTERNS.hardcodedSecrets.severity,
          line,
          column: 0,
          description: HELM_SECRET_PATTERNS.hardcodedSecrets.description,
          pattern: 'hardcodedSecrets',
          cweId: HELM_SECRET_PATTERNS.hardcodedSecrets.cweId,
          recommendation: HELM_SECRET_PATTERNS.hardcodedSecrets.recommendation,
          language: 'helm',
        })
      }
    }
  }

  // Check values security patterns
  for (const [patternName, pattern] of Object.entries(
    VALUES_SECURITY_PATTERNS
  )) {
    if (pattern.check(values)) {
      const line = getKeyLineNumber(
        code,
        patternName.includes('image')
          ? 'image'
          : patternName.includes('service')
            ? 'service'
            : patternName.includes('ingress')
              ? 'ingress'
              : patternName.includes('resource')
                ? 'resources'
                : 'securityContext'
      )
      issues.push({
        type: `Helm ${pattern.title}`,
        severity: pattern.severity,
        line,
        column: 0,
        description: pattern.description,
        pattern: patternName,
        cweId: pattern.cweId,
        recommendation: pattern.recommendation,
        language: 'helm',
      })
    }
  }

  return issues
}

/**
 * Analyze Helm Chart.yaml for security issues
 */
export function analyzeHelmChartSecurity(
  code: string
): EnhancedSecurityIssue[] {
  const issues: EnhancedSecurityIssue[] = []
  const chart = parseHelmChart(code)

  if (!chart) {
    return issues
  }

  // Check chart security patterns
  for (const [patternName, pattern] of Object.entries(
    CHART_SECURITY_PATTERNS
  )) {
    if (pattern.check(chart)) {
      const line = patternName.includes('deprecated')
        ? getKeyLineNumber(code, 'deprecated')
        : patternName.includes('maintainer')
          ? getKeyLineNumber(code, 'maintainers')
          : patternName.includes('dependency') || patternName.includes('Dep')
            ? getKeyLineNumber(code, 'dependencies')
            : 1
      issues.push({
        type: `Helm ${pattern.title}`,
        severity: pattern.severity,
        line,
        column: 0,
        description: pattern.description,
        pattern: patternName,
        cweId: pattern.cweId,
        recommendation: pattern.recommendation,
        language: 'helm',
      })
    }
  }

  return issues
}

/**
 * Analyze any Helm file for security issues
 */
export function analyzeHelmSecurity(
  code: string,
  filePath?: string
): EnhancedSecurityIssue[] {
  if (isHelmChartFile(code, filePath)) {
    return analyzeHelmChartSecurity(code)
  }

  if (isHelmValuesFile(code, filePath)) {
    return analyzeHelmValuesSecurity(code)
  }

  // Default to values analysis
  return analyzeHelmValuesSecurity(code)
}

/**
 * Get remediation template for a CWE ID
 */
export function getHelmRemediation(cweId: string): string | null {
  const templates = HELM_FIX_TEMPLATES[cweId as keyof typeof HELM_FIX_TEMPLATES]
  if (!templates) return null

  return Object.values(templates).join('\n\n')
}

/**
 * Validate Helm values structure
 */
export function validateHelmValuesStructure(code: string): {
  valid: boolean
  errors: string[]
  warnings: string[]
} {
  const errors: string[] = []
  const warnings: string[] = []

  const values = parseHelmValues(code)

  if (!values) {
    errors.push('Failed to parse Helm values')
    return { valid: false, errors, warnings }
  }

  // Check for recommended security settings
  if (!values.securityContext) {
    warnings.push('No securityContext defined')
  }

  if (!values.resources) {
    warnings.push('No resources defined')
  }

  const serviceAccount = values.serviceAccount as Record<string, unknown>
  if (!serviceAccount?.create && !serviceAccount?.name) {
    warnings.push('No service account configuration')
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  }
}

/**
 * Calculate security score for Helm values
 */
export function getHelmSecurityScore(code: string): {
  score: number
  breakdown: Record<string, number>
  recommendations: string[]
} {
  const issues = analyzeHelmValuesSecurity(code)
  const recommendations: string[] = []
  const breakdown: Record<string, number> = {}

  let score = 100

  // Calculate deductions
  for (const issue of issues) {
    const deduction =
      issue.severity === 'critical'
        ? 20
        : issue.severity === 'high'
          ? 15
          : issue.severity === 'medium'
            ? 10
            : 5

    score -= deduction
    breakdown[issue.pattern || issue.type] =
      (breakdown[issue.pattern || issue.type] || 0) + deduction

    if (!recommendations.includes(issue.recommendation || '')) {
      recommendations.push(issue.recommendation || issue.description)
    }
  }

  // Ensure score doesn't go below 0
  score = Math.max(0, score)

  return { score, breakdown, recommendations }
}
