/**
 * Kubernetes Manifest Security Analysis Module
 *
 * Comprehensive security analysis for Kubernetes manifests including:
 * - Pod Security Standards (PSS) validation
 * - RBAC security checks
 * - Network policy analysis
 * - Resource limit verification
 * - Secret management validation
 * - Container security context checks
 */

import { CWERule, Severity, EnhancedSecurityIssue } from '../types'
import * as yaml from 'js-yaml'
// Note: Using yaml with JSON_SCHEMA for safe parsing (CWE-502 mitigation)

// ============================================================================
// KUBERNETES TYPES
// ============================================================================

export interface K8sMetadata {
  name?: string
  namespace?: string
  labels?: Record<string, string>
  annotations?: Record<string, string>
}

export interface K8sSecurityContext {
  runAsUser?: number
  runAsGroup?: number
  runAsNonRoot?: boolean
  readOnlyRootFilesystem?: boolean
  allowPrivilegeEscalation?: boolean
  privileged?: boolean
  capabilities?: {
    add?: string[]
    drop?: string[]
  }
  seccompProfile?: {
    type: string
    localhostProfile?: string
  }
  seLinuxOptions?: Record<string, string>
}

export interface K8sContainer {
  name: string
  image?: string
  command?: string[]
  args?: string[]
  ports?: Array<{ containerPort: number; protocol?: string }>
  env?: Array<{
    name: string
    value?: string
    valueFrom?: Record<string, unknown>
  }>
  envFrom?: Array<{
    secretRef?: { name: string }
    configMapRef?: { name: string }
  }>
  resources?: {
    limits?: { cpu?: string; memory?: string }
    requests?: { cpu?: string; memory?: string }
  }
  securityContext?: K8sSecurityContext
  volumeMounts?: Array<{ name: string; mountPath: string; readOnly?: boolean }>
  livenessProbe?: Record<string, unknown>
  readinessProbe?: Record<string, unknown>
}

export interface K8sVolume {
  name: string
  hostPath?: { path: string; type?: string }
  emptyDir?: Record<string, unknown>
  secret?: { secretName: string }
  configMap?: { name: string }
  persistentVolumeClaim?: { claimName: string }
}

export interface K8sPodSpec {
  containers: K8sContainer[]
  initContainers?: K8sContainer[]
  volumes?: K8sVolume[]
  serviceAccountName?: string
  automountServiceAccountToken?: boolean
  hostNetwork?: boolean
  hostPID?: boolean
  hostIPC?: boolean
  securityContext?: K8sSecurityContext
  nodeSelector?: Record<string, string>
  tolerations?: Array<Record<string, unknown>>
  affinity?: Record<string, unknown>
}

export interface K8sManifest {
  apiVersion: string
  kind: string
  metadata?: K8sMetadata
  spec?: K8sPodSpec | Record<string, unknown>
  data?: Record<string, string>
  stringData?: Record<string, string>
  rules?: Array<Record<string, unknown>>
  roleRef?: Record<string, string>
  subjects?: Array<Record<string, string>>
}

// ============================================================================
// KUBERNETES FILE EXTENSIONS
// ============================================================================

export const KUBERNETES_EXTENSIONS = ['.yaml', '.yml']
export const KUBERNETES_LANGUAGE_ID = 'yaml'

// ============================================================================
// KUBERNETES SECURITY PATTERNS
// ============================================================================

export const KUBERNETES_SECURITY_PATTERNS = {
  // Pod Security - Privileged containers
  privilegedContainer: {
    check: (container: K8sContainer): boolean => {
      return container.securityContext?.privileged === true
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-250',
    title: 'Privileged Container',
    description:
      'Container runs in privileged mode, allowing access to host resources',
    recommendation: 'Remove privileged: true from container securityContext',
  },

  // Pod Security - Allow privilege escalation
  allowPrivilegeEscalation: {
    check: (container: K8sContainer): boolean => {
      // Default is true if not specified
      return container.securityContext?.allowPrivilegeEscalation !== false
    },
    severity: 'high' as Severity,
    cweId: 'CWE-250',
    title: 'Privilege Escalation Allowed',
    description: 'Container allows privilege escalation via setuid binaries',
    recommendation:
      'Set allowPrivilegeEscalation: false in container securityContext',
  },

  // Pod Security - Running as root
  runningAsRoot: {
    check: (
      container: K8sContainer,
      podSecurityContext?: K8sSecurityContext
    ): boolean => {
      const containerRunAsNonRoot = container.securityContext?.runAsNonRoot
      const podRunAsNonRoot = podSecurityContext?.runAsNonRoot
      const containerRunAsUser = container.securityContext?.runAsUser
      const podRunAsUser = podSecurityContext?.runAsUser

      // If runAsNonRoot is true at either level, it's safe
      if (containerRunAsNonRoot === true || podRunAsNonRoot === true)
        return false

      // If runAsUser is explicitly set to non-root (> 0), it's safe
      if (
        (containerRunAsUser !== undefined && containerRunAsUser > 0) ||
        (podRunAsUser !== undefined && podRunAsUser > 0)
      )
        return false

      return true
    },
    severity: 'high' as Severity,
    cweId: 'CWE-250',
    title: 'Container May Run as Root',
    description: 'Container does not explicitly prevent running as root user',
    recommendation: 'Set runAsNonRoot: true or runAsUser to a non-zero value',
  },

  // Pod Security - No read-only root filesystem
  writableRootFilesystem: {
    check: (container: K8sContainer): boolean => {
      return container.securityContext?.readOnlyRootFilesystem !== true
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-732',
    title: 'Writable Root Filesystem',
    description:
      'Container filesystem is writable, allowing potential persistence',
    recommendation:
      'Set readOnlyRootFilesystem: true in container securityContext',
  },

  // Pod Security - Dangerous capabilities
  dangerousCapabilities: {
    check: (container: K8sContainer): boolean => {
      const dangerousCaps = [
        'SYS_ADMIN',
        'NET_ADMIN',
        'SYS_PTRACE',
        'ALL',
        'NET_RAW',
        'SYS_RAWIO',
        'DAC_OVERRIDE',
        'SETUID',
        'SETGID',
      ]
      return (
        container.securityContext?.capabilities?.add?.some(cap =>
          dangerousCaps.includes(cap.toUpperCase())
        ) || false
      )
    },
    severity: 'high' as Severity,
    cweId: 'CWE-250',
    title: 'Dangerous Capabilities Added',
    description:
      'Container has dangerous Linux capabilities that could enable escapes',
    recommendation:
      'Remove dangerous capabilities and use minimal required set',
  },

  // Pod Security - No capabilities dropped
  noCapabilitiesDrop: {
    check: (container: K8sContainer): boolean => {
      const dropped = container.securityContext?.capabilities?.drop || []
      return !dropped.includes('ALL') && dropped.length === 0
    },
    severity: 'low' as Severity,
    cweId: 'CWE-250',
    title: 'No Capabilities Dropped',
    description: 'Container does not drop any capabilities',
    recommendation:
      'Add capabilities.drop: ["ALL"] and add back only required capabilities',
  },

  // Host namespaces
  hostNetwork: {
    check: (podSpec: K8sPodSpec): boolean => {
      return podSpec.hostNetwork === true
    },
    severity: 'high' as Severity,
    cweId: 'CWE-668',
    title: 'Host Network Namespace',
    description:
      'Pod shares host network namespace, bypassing network isolation',
    recommendation: 'Remove hostNetwork: true unless absolutely necessary',
  },

  hostPID: {
    check: (podSpec: K8sPodSpec): boolean => {
      return podSpec.hostPID === true
    },
    severity: 'high' as Severity,
    cweId: 'CWE-668',
    title: 'Host PID Namespace',
    description:
      'Pod shares host PID namespace, can see and signal host processes',
    recommendation: 'Remove hostPID: true unless absolutely necessary',
  },

  hostIPC: {
    check: (podSpec: K8sPodSpec): boolean => {
      return podSpec.hostIPC === true
    },
    severity: 'high' as Severity,
    cweId: 'CWE-668',
    title: 'Host IPC Namespace',
    description: 'Pod shares host IPC namespace, potential for data exposure',
    recommendation: 'Remove hostIPC: true unless absolutely necessary',
  },

  // Volume security - hostPath
  hostPathVolume: {
    check: (volume: K8sVolume): boolean => {
      return volume.hostPath !== undefined
    },
    checkSensitive: (volume: K8sVolume): boolean => {
      const sensitivePaths = [
        '/etc',
        '/var/run/docker.sock',
        '/proc',
        '/sys',
        '/dev',
        '/boot',
        '/lib/modules',
        '/root',
        '/home',
      ]
      const path = volume.hostPath?.path || ''
      return sensitivePaths.some(sp => path.startsWith(sp))
    },
    severity: 'high' as Severity,
    cweId: 'CWE-552',
    title: 'hostPath Volume Mount',
    description: 'Pod mounts host filesystem path, potential for data exposure',
    recommendation: 'Use PersistentVolumeClaims instead of hostPath mounts',
  },

  // Resource limits
  noResourceLimits: {
    check: (container: K8sContainer): boolean => {
      return (
        !container.resources?.limits?.cpu ||
        !container.resources?.limits?.memory
      )
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-770',
    title: 'Missing Resource Limits',
    description:
      'Container has no CPU or memory limits, vulnerable to resource exhaustion',
    recommendation: 'Set resources.limits.cpu and resources.limits.memory',
  },

  // Image security
  latestTag: {
    check: (container: K8sContainer): boolean => {
      const image = container.image || ''
      return image.endsWith(':latest') || !image.includes(':')
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-829',
    title: 'Using Latest or No Tag',
    description:
      'Container uses :latest tag or no tag, which is non-deterministic',
    recommendation: 'Pin container images to specific versions or digests',
  },

  // Service account
  defaultServiceAccount: {
    check: (podSpec: K8sPodSpec): boolean => {
      return (
        !podSpec.serviceAccountName || podSpec.serviceAccountName === 'default'
      )
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-269',
    title: 'Using Default Service Account',
    description:
      'Pod uses default service account which may have excessive permissions',
    recommendation:
      'Create and use a dedicated service account with minimal permissions',
  },

  // Auto-mount service account token
  automountServiceAccountToken: {
    check: (podSpec: K8sPodSpec): boolean => {
      return podSpec.automountServiceAccountToken !== false
    },
    severity: 'low' as Severity,
    cweId: 'CWE-269',
    title: 'Service Account Token Auto-mounted',
    description: 'Service account token is auto-mounted, may not be needed',
    recommendation: 'Set automountServiceAccountToken: false if not needed',
  },

  // Secrets in environment variables
  secretInEnv: {
    check: (container: K8sContainer): boolean => {
      const secretPatterns = [
        /password/i,
        /secret/i,
        /api[_-]?key/i,
        /token/i,
        /credential/i,
      ]
      return (
        container.env?.some(env => {
          // Check if env var name looks like a secret and has hardcoded value
          return (
            secretPatterns.some(p => p.test(env.name)) &&
            env.value !== undefined &&
            !env.valueFrom
          )
        }) || false
      )
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-798',
    title: 'Hardcoded Secret in Environment',
    description: 'Sensitive value hardcoded in environment variable',
    recommendation:
      'Use Kubernetes Secrets with secretKeyRef instead of hardcoded values',
  },

  // No probes
  noHealthProbes: {
    check: (container: K8sContainer): boolean => {
      return !container.livenessProbe && !container.readinessProbe
    },
    severity: 'low' as Severity,
    cweId: 'CWE-693',
    title: 'Missing Health Probes',
    description: 'Container has no liveness or readiness probes',
    recommendation:
      'Add livenessProbe and readinessProbe for proper health checking',
  },

  // Seccomp profile
  noSeccompProfile: {
    check: (
      container: K8sContainer,
      podSecurityContext?: K8sSecurityContext
    ): boolean => {
      return (
        !container.securityContext?.seccompProfile &&
        !podSecurityContext?.seccompProfile
      )
    },
    severity: 'low' as Severity,
    cweId: 'CWE-693',
    title: 'No Seccomp Profile',
    description: 'No seccomp profile specified to restrict system calls',
    recommendation: 'Set seccompProfile.type: RuntimeDefault or Localhost',
  },
}

// ============================================================================
// RBAC SECURITY PATTERNS
// ============================================================================

export const RBAC_SECURITY_PATTERNS = {
  // Wildcard permissions
  wildcardPermissions: {
    check: (rule: Record<string, unknown>): boolean => {
      const verbs = (rule.verbs as string[]) || []
      const resources = (rule.resources as string[]) || []
      const apiGroups = (rule.apiGroups as string[]) || []
      return (
        verbs.includes('*') ||
        resources.includes('*') ||
        apiGroups.includes('*')
      )
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-269',
    title: 'Wildcard RBAC Permissions',
    description:
      'Role grants wildcard (*) permissions which is overly permissive',
    recommendation:
      'Specify explicit verbs, resources, and apiGroups instead of wildcards',
  },

  // Cluster-admin binding
  clusterAdminBinding: {
    check: (manifest: K8sManifest): boolean => {
      return (
        manifest.kind === 'ClusterRoleBinding' &&
        manifest.roleRef?.name === 'cluster-admin'
      )
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-269',
    title: 'Cluster-Admin Role Binding',
    description:
      'Binding grants cluster-admin privileges which is extremely powerful',
    recommendation:
      'Create a custom ClusterRole with minimal required permissions',
  },

  // Dangerous verbs
  dangerousVerbs: {
    check: (rule: Record<string, unknown>): boolean => {
      const verbs = (rule.verbs as string[]) || []
      const resources = (rule.resources as string[]) || []
      const dangerousCombos = [
        {
          verbs: ['create', 'update'],
          resources: ['pods/exec', 'pods/attach'],
        },
        { verbs: ['create'], resources: ['serviceaccounts/token'] },
        {
          verbs: ['impersonate'],
          resources: ['users', 'groups', 'serviceaccounts'],
        },
        { verbs: ['escalate'], resources: ['clusterroles', 'roles'] },
        { verbs: ['bind'], resources: ['clusterroles', 'roles'] },
      ]
      return dangerousCombos.some(
        combo =>
          combo.verbs.some(v => verbs.includes(v)) &&
          combo.resources.some(r => resources.includes(r))
      )
    },
    severity: 'high' as Severity,
    cweId: 'CWE-269',
    title: 'Dangerous RBAC Permissions',
    description:
      'Role grants permissions that could lead to privilege escalation',
    recommendation: 'Review and remove dangerous verb/resource combinations',
  },

  // Secrets access
  secretsAccess: {
    check: (rule: Record<string, unknown>): boolean => {
      const verbs = (rule.verbs as string[]) || []
      const resources = (rule.resources as string[]) || []
      return (
        resources.includes('secrets') &&
        (verbs.includes('*') || verbs.includes('get') || verbs.includes('list'))
      )
    },
    severity: 'high' as Severity,
    cweId: 'CWE-269',
    title: 'Secrets Access Permission',
    description:
      'Role grants access to read secrets which may contain sensitive data',
    recommendation:
      'Limit secrets access to specific namespaces and use RBAC carefully',
  },
}

// ============================================================================
// CWE RULES FOR KUBERNETES
// ============================================================================

export const KUBERNETES_CWE_RULES: CWERule[] = [
  {
    cweId: 'CWE-250',
    name: 'Container Privilege Escalation',
    category: 'authorization',
    sources: ['securityContext'],
    sinks: [],
    sanitizers: ['runAsNonRoot', 'allowPrivilegeEscalation: false'],
    patterns: [],
    severity: 'critical',
    enabled: true,
    description: 'Container configured with excessive privileges',
    recommendation: 'Apply Pod Security Standards (PSS) restricted profile',
  },
  {
    cweId: 'CWE-668',
    name: 'Host Namespace Sharing',
    category: 'isolation',
    sources: ['hostNetwork', 'hostPID', 'hostIPC'],
    sinks: [],
    sanitizers: [],
    patterns: [],
    severity: 'high',
    enabled: true,
    description: 'Pod shares namespaces with host',
    recommendation:
      'Remove hostNetwork, hostPID, and hostIPC unless absolutely necessary',
  },
  {
    cweId: 'CWE-552',
    name: 'Sensitive Volume Mount',
    category: 'data_exposure',
    sources: ['hostPath'],
    sinks: [],
    sanitizers: ['readOnly: true'],
    patterns: [],
    severity: 'high',
    enabled: true,
    description: 'Pod mounts sensitive host paths',
    recommendation: 'Use PersistentVolumeClaims instead of hostPath',
  },
  {
    cweId: 'CWE-798',
    name: 'Hardcoded Credentials',
    category: 'credentials',
    sources: ['env', 'data', 'stringData'],
    sinks: [],
    sanitizers: ['secretKeyRef', 'external-secrets'],
    patterns: [],
    severity: 'critical',
    enabled: true,
    description: 'Secrets hardcoded in manifest',
    recommendation: 'Use Kubernetes Secrets or external secret management',
  },
  {
    cweId: 'CWE-269',
    name: 'Excessive RBAC Permissions',
    category: 'authorization',
    sources: ['rules', 'roleRef'],
    sinks: [],
    sanitizers: [],
    patterns: [],
    severity: 'high',
    enabled: true,
    description: 'Role grants excessive permissions',
    recommendation: 'Apply principle of least privilege to RBAC rules',
  },
  {
    cweId: 'CWE-770',
    name: 'Resource Exhaustion',
    category: 'availability',
    sources: [],
    sinks: [],
    sanitizers: ['resources.limits'],
    patterns: [],
    severity: 'medium',
    enabled: true,
    description: 'Container has no resource limits',
    recommendation: 'Define CPU and memory limits for all containers',
  },
  {
    cweId: 'CWE-829',
    name: 'Non-Deterministic Images',
    category: 'supply_chain',
    sources: ['image'],
    sinks: [],
    sanitizers: ['@sha256'],
    patterns: [],
    severity: 'medium',
    enabled: true,
    description: 'Using unpinned image versions',
    recommendation: 'Pin images to specific versions or digests',
  },
  {
    cweId: 'CWE-693',
    name: 'Missing Security Controls',
    category: 'configuration',
    sources: [],
    sinks: [],
    sanitizers: ['seccompProfile', 'livenessProbe', 'readinessProbe'],
    patterns: [],
    severity: 'low',
    enabled: true,
    description: 'Missing security best practices',
    recommendation: 'Enable seccomp profiles and health probes',
  },
  {
    cweId: 'CWE-732',
    name: 'Writable Filesystem',
    category: 'persistence',
    sources: [],
    sinks: [],
    sanitizers: ['readOnlyRootFilesystem'],
    patterns: [],
    severity: 'medium',
    enabled: true,
    description: 'Container has writable root filesystem',
    recommendation: 'Set readOnlyRootFilesystem: true',
  },
]

// ============================================================================
// FIX TEMPLATES
// ============================================================================

export const KUBERNETES_FIX_TEMPLATES = {
  'CWE-250': {
    securityContext: `securityContext:
  runAsNonRoot: true
  runAsUser: 1000
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop:
      - ALL`,
  },

  'CWE-668': {
    removeHostNamespaces: `spec:
  # Remove these lines:
  # hostNetwork: true
  # hostPID: true
  # hostIPC: true`,
  },

  'CWE-552': {
    useVolumeClaim: `volumes:
  - name: data
    persistentVolumeClaim:
      claimName: my-pvc
# Instead of:
# - name: data
#   hostPath:
#     path: /data`,
  },

  'CWE-798': {
    useSecretRef: `env:
  - name: DATABASE_PASSWORD
    valueFrom:
      secretKeyRef:
        name: db-credentials
        key: password`,
  },

  'CWE-269': {
    minimalRbac: `rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "list"]  # Specific verbs, not "*"
    resourceNames: ["my-pod"]  # Limit to specific resources`,
  },

  'CWE-770': {
    resourceLimits: `resources:
  requests:
    cpu: "100m"
    memory: "128Mi"
  limits:
    cpu: "500m"
    memory: "512Mi"`,
  },

  'CWE-829': {
    pinnedImage: `image: nginx:1.25.3@sha256:abc123...`,
  },

  'CWE-693': {
    healthProbes: `livenessProbe:
  httpGet:
    path: /health
    port: 8080
  initialDelaySeconds: 15
  periodSeconds: 10
readinessProbe:
  httpGet:
    path: /ready
    port: 8080
  initialDelaySeconds: 5
  periodSeconds: 5`,
    seccompProfile: `securityContext:
  seccompProfile:
    type: RuntimeDefault`,
  },
}

// ============================================================================
// ANALYSIS FUNCTIONS
// ============================================================================

/**
 * Check if content is a Kubernetes manifest
 */
export function isKubernetesManifest(code: string, filePath?: string): boolean {
  // Check file extension
  if (filePath) {
    const ext = filePath.slice(filePath.lastIndexOf('.')).toLowerCase()
    if (!KUBERNETES_EXTENSIONS.includes(ext)) return false
  }

  // Check content for Kubernetes indicators
  try {
    // Use safe YAML parsing with JSON schema to prevent code injection (CWE-502)
    const docs = yaml.loadAll(code, undefined, { schema: yaml.JSON_SCHEMA }) as K8sManifest[]
    return docs.some(
      doc =>
        doc && typeof doc === 'object' && 'apiVersion' in doc && 'kind' in doc
    )
  } catch {
    return false
  }
}

/**
 * Parse Kubernetes YAML (supports multi-document)
 *
 * Uses safe YAML parsing with JSON schema to prevent code injection (CWE-502)
 */
export function parseKubernetesManifests(code: string): K8sManifest[] {
  try {
    // Use JSON_SCHEMA to prevent YAML tag-based code execution
    // This is safe for K8s manifests which only contain data
    const docs = yaml.loadAll(code, undefined, { schema: yaml.JSON_SCHEMA }) as K8sManifest[]
    return docs.filter(
      doc =>
        doc && typeof doc === 'object' && 'apiVersion' in doc && 'kind' in doc
    )
  } catch {
    return []
  }
}

/**
 * Get pod spec from various resource types
 */
function getPodSpec(manifest: K8sManifest): K8sPodSpec | null {
  const spec = manifest.spec as Record<string, unknown>

  switch (manifest.kind) {
    case 'Pod':
      return spec as unknown as K8sPodSpec
    case 'Deployment':
    case 'ReplicaSet':
    case 'StatefulSet':
    case 'DaemonSet':
    case 'Job':
      return (
        ((spec?.template as Record<string, unknown>)?.spec as K8sPodSpec) ||
        null
      )
    case 'CronJob':
      const jobTemplateSpec = (spec?.jobTemplate as Record<string, unknown>)
        ?.spec as Record<string, unknown> | undefined
      const templateSpec = jobTemplateSpec?.template as
        | Record<string, unknown>
        | undefined
      return (templateSpec?.spec as K8sPodSpec) || null
    default:
      return null
  }
}

/**
 * Analyze Kubernetes manifests for security issues
 */
export function analyzeKubernetesSecurity(
  code: string
): EnhancedSecurityIssue[] {
  const issues: EnhancedSecurityIssue[] = []
  const manifests = parseKubernetesManifests(code)
  const lines = code.split('\n')

  // Find line number for a resource
  const findResourceLine = (name: string, kind: string): number => {
    for (let i = 0; i < lines.length; i++) {
      if (
        lines[i].includes(`kind: ${kind}`) ||
        lines[i].includes(`name: ${name}`)
      ) {
        return i + 1
      }
    }
    return 1
  }

  for (const manifest of manifests) {
    const resourceName = manifest.metadata?.name || 'unnamed'
    const resourceKind = manifest.kind
    const baseLine = findResourceLine(resourceName, resourceKind)

    // Check RBAC resources
    if (['Role', 'ClusterRole'].includes(resourceKind)) {
      const rules = (manifest.rules as Array<Record<string, unknown>>) || []
      for (const rule of rules) {
        for (const [patternName, patternDef] of Object.entries(
          RBAC_SECURITY_PATTERNS
        )) {
          if (patternName === 'clusterAdminBinding') continue
          if (patternDef.check(rule as Record<string, unknown> & K8sManifest)) {
            issues.push({
              type: `Kubernetes ${patternDef.title}`,
              severity: patternDef.severity,
              line: baseLine,
              column: 0,
              description: `${resourceKind} "${resourceName}": ${patternDef.description}`,
              pattern: patternName,
              cweId: patternDef.cweId,
              recommendation: patternDef.recommendation,
              language: 'yaml',
            })
          }
        }
      }
    }

    // Check ClusterRoleBinding for cluster-admin
    if (RBAC_SECURITY_PATTERNS.clusterAdminBinding.check(manifest)) {
      issues.push({
        type: `Kubernetes ${RBAC_SECURITY_PATTERNS.clusterAdminBinding.title}`,
        severity: RBAC_SECURITY_PATTERNS.clusterAdminBinding.severity,
        line: baseLine,
        column: 0,
        description: `${resourceKind} "${resourceName}": ${RBAC_SECURITY_PATTERNS.clusterAdminBinding.description}`,
        pattern: 'clusterAdminBinding',
        cweId: RBAC_SECURITY_PATTERNS.clusterAdminBinding.cweId,
        recommendation:
          RBAC_SECURITY_PATTERNS.clusterAdminBinding.recommendation,
        language: 'yaml',
      })
    }

    // Check Secret resources for hardcoded data
    if (resourceKind === 'Secret') {
      const data = manifest.data || manifest.stringData
      if (data && Object.keys(data).length > 0) {
        issues.push({
          type: 'Kubernetes Hardcoded Secret Data',
          severity: 'high',
          line: baseLine,
          column: 0,
          description: `Secret "${resourceName}" contains inline data - consider using external secret management`,
          pattern: 'hardcodedSecret',
          cweId: 'CWE-798',
          recommendation:
            'Use external secret management like Sealed Secrets, External Secrets, or Vault',
          language: 'yaml',
        })
      }
    }

    // Check workload resources (Pod, Deployment, etc.)
    const podSpec = getPodSpec(manifest)
    if (podSpec) {
      // Check pod-level security
      if (KUBERNETES_SECURITY_PATTERNS.hostNetwork.check(podSpec)) {
        issues.push({
          type: `Kubernetes ${KUBERNETES_SECURITY_PATTERNS.hostNetwork.title}`,
          severity: KUBERNETES_SECURITY_PATTERNS.hostNetwork.severity,
          line: baseLine,
          column: 0,
          description: `${resourceKind} "${resourceName}": ${KUBERNETES_SECURITY_PATTERNS.hostNetwork.description}`,
          pattern: 'hostNetwork',
          cweId: KUBERNETES_SECURITY_PATTERNS.hostNetwork.cweId,
          recommendation:
            KUBERNETES_SECURITY_PATTERNS.hostNetwork.recommendation,
          language: 'yaml',
        })
      }

      if (KUBERNETES_SECURITY_PATTERNS.hostPID.check(podSpec)) {
        issues.push({
          type: `Kubernetes ${KUBERNETES_SECURITY_PATTERNS.hostPID.title}`,
          severity: KUBERNETES_SECURITY_PATTERNS.hostPID.severity,
          line: baseLine,
          column: 0,
          description: `${resourceKind} "${resourceName}": ${KUBERNETES_SECURITY_PATTERNS.hostPID.description}`,
          pattern: 'hostPID',
          cweId: KUBERNETES_SECURITY_PATTERNS.hostPID.cweId,
          recommendation: KUBERNETES_SECURITY_PATTERNS.hostPID.recommendation,
          language: 'yaml',
        })
      }

      if (KUBERNETES_SECURITY_PATTERNS.hostIPC.check(podSpec)) {
        issues.push({
          type: `Kubernetes ${KUBERNETES_SECURITY_PATTERNS.hostIPC.title}`,
          severity: KUBERNETES_SECURITY_PATTERNS.hostIPC.severity,
          line: baseLine,
          column: 0,
          description: `${resourceKind} "${resourceName}": ${KUBERNETES_SECURITY_PATTERNS.hostIPC.description}`,
          pattern: 'hostIPC',
          cweId: KUBERNETES_SECURITY_PATTERNS.hostIPC.cweId,
          recommendation: KUBERNETES_SECURITY_PATTERNS.hostIPC.recommendation,
          language: 'yaml',
        })
      }

      if (KUBERNETES_SECURITY_PATTERNS.defaultServiceAccount.check(podSpec)) {
        issues.push({
          type: `Kubernetes ${KUBERNETES_SECURITY_PATTERNS.defaultServiceAccount.title}`,
          severity: KUBERNETES_SECURITY_PATTERNS.defaultServiceAccount.severity,
          line: baseLine,
          column: 0,
          description: `${resourceKind} "${resourceName}": ${KUBERNETES_SECURITY_PATTERNS.defaultServiceAccount.description}`,
          pattern: 'defaultServiceAccount',
          cweId: KUBERNETES_SECURITY_PATTERNS.defaultServiceAccount.cweId,
          recommendation:
            KUBERNETES_SECURITY_PATTERNS.defaultServiceAccount.recommendation,
          language: 'yaml',
        })
      }

      // Check volumes
      for (const volume of podSpec.volumes || []) {
        if (KUBERNETES_SECURITY_PATTERNS.hostPathVolume.check(volume)) {
          const isSensitive =
            KUBERNETES_SECURITY_PATTERNS.hostPathVolume.checkSensitive(volume)
          issues.push({
            type: `Kubernetes ${KUBERNETES_SECURITY_PATTERNS.hostPathVolume.title}`,
            severity: isSensitive
              ? 'critical'
              : KUBERNETES_SECURITY_PATTERNS.hostPathVolume.severity,
            line: baseLine,
            column: 0,
            description: `${resourceKind} "${resourceName}": Volume "${volume.name}" mounts hostPath ${volume.hostPath?.path}${isSensitive ? ' (SENSITIVE PATH!)' : ''}`,
            pattern: 'hostPathVolume',
            cweId: KUBERNETES_SECURITY_PATTERNS.hostPathVolume.cweId,
            recommendation:
              KUBERNETES_SECURITY_PATTERNS.hostPathVolume.recommendation,
            language: 'yaml',
          })
        }
      }

      // Check containers
      const allContainers = [
        ...(podSpec.containers || []),
        ...(podSpec.initContainers || []),
      ]

      for (const container of allContainers) {
        const containerPatterns = [
          'privilegedContainer',
          'allowPrivilegeEscalation',
          'runningAsRoot',
          'writableRootFilesystem',
          'dangerousCapabilities',
          'noCapabilitiesDrop',
          'noResourceLimits',
          'latestTag',
          'secretInEnv',
          'noHealthProbes',
          'noSeccompProfile',
        ] as const

        for (const patternName of containerPatterns) {
          const pattern = KUBERNETES_SECURITY_PATTERNS[patternName]
          let matches = false

          if (
            patternName === 'runningAsRoot' ||
            patternName === 'noSeccompProfile'
          ) {
            matches = pattern.check(container, podSpec.securityContext)
          } else {
            matches = (pattern.check as (c: K8sContainer) => boolean)(container)
          }

          if (matches) {
            issues.push({
              type: `Kubernetes ${pattern.title}`,
              severity: pattern.severity,
              line: baseLine,
              column: 0,
              description: `${resourceKind} "${resourceName}", container "${container.name}": ${pattern.description}`,
              pattern: patternName,
              cweId: pattern.cweId,
              recommendation: pattern.recommendation,
              language: 'yaml',
            })
          }
        }
      }
    }
  }

  return issues
}

/**
 * Get remediation for a specific CWE
 */
export function getKubernetesRemediation(cweId: string): string | null {
  const templates =
    KUBERNETES_FIX_TEMPLATES[cweId as keyof typeof KUBERNETES_FIX_TEMPLATES]
  if (!templates) return null

  if (typeof templates === 'string') return templates

  const values = Object.values(templates)
  return (values[0] as string) || null
}

/**
 * Validate Kubernetes manifest structure
 */
export function validateKubernetesStructure(code: string): {
  valid: boolean
  errors: string[]
  warnings: string[]
} {
  const errors: string[] = []
  const warnings: string[] = []

  try {
    const manifests = parseKubernetesManifests(code)

    if (manifests.length === 0) {
      errors.push('No valid Kubernetes manifests found')
      return { valid: false, errors, warnings }
    }

    for (const manifest of manifests) {
      const name = manifest.metadata?.name || 'unnamed'

      if (!manifest.apiVersion) {
        errors.push(`Resource "${name}": Missing apiVersion`)
      }

      if (!manifest.kind) {
        errors.push(`Resource "${name}": Missing kind`)
      }

      if (!manifest.metadata?.name) {
        warnings.push(
          `Resource of kind "${manifest.kind}": Missing metadata.name`
        )
      }

      // Check for deprecated API versions
      const deprecatedAPIs: Record<string, string> = {
        'extensions/v1beta1': 'apps/v1',
        'apps/v1beta1': 'apps/v1',
        'apps/v1beta2': 'apps/v1',
        'networking.k8s.io/v1beta1': 'networking.k8s.io/v1',
      }

      if (manifest.apiVersion && deprecatedAPIs[manifest.apiVersion]) {
        warnings.push(
          `Resource "${name}": apiVersion ${manifest.apiVersion} is deprecated, use ${deprecatedAPIs[manifest.apiVersion]}`
        )
      }
    }
  } catch (e) {
    errors.push(
      `YAML parse error: ${e instanceof Error ? e.message : String(e)}`
    )
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  }
}

/**
 * Get security score for Kubernetes manifests (0-100)
 */
export function getKubernetesSecurityScore(code: string): {
  score: number
  breakdown: Record<string, number>
  recommendations: string[]
} {
  const issues = analyzeKubernetesSecurity(code)
  const recommendations: string[] = []
  let totalPoints = 100
  const breakdown: Record<string, number> = {}

  for (const issue of issues) {
    let deduction = 0
    switch (issue.severity) {
      case 'critical':
        deduction = 15
        break
      case 'high':
        deduction = 10
        break
      case 'medium':
        deduction = 5
        break
      case 'low':
        deduction = 2
        break
    }

    const key = `${issue.pattern}:${issue.description?.slice(0, 30)}`
    breakdown[key] = -deduction
    totalPoints -= deduction

    if (
      issue.recommendation &&
      !recommendations.includes(issue.recommendation)
    ) {
      recommendations.push(issue.recommendation)
    }
  }

  return {
    score: Math.max(0, totalPoints),
    breakdown,
    recommendations: recommendations.slice(0, 10), // Top 10 recommendations
  }
}

// ============================================================================
// EXPORTS
// ============================================================================

export const KubernetesAnalyzer = {
  isKubernetesManifest,
  parseKubernetesManifests,
  analyzeKubernetesSecurity,
  getKubernetesRemediation,
  validateKubernetesStructure,
  getKubernetesSecurityScore,
  KUBERNETES_SECURITY_PATTERNS,
  KUBERNETES_CWE_RULES,
  RBAC_SECURITY_PATTERNS,
  KUBERNETES_FIX_TEMPLATES,
}

export default KubernetesAnalyzer
