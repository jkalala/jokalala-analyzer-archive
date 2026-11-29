/**
 * Docker Compose Security Analysis Module
 *
 * Comprehensive security analysis for Docker Compose files including:
 * - Privileged container detection
 * - Volume mount security
 * - Network configuration analysis
 * - Secret management validation
 * - Resource limit checks
 * - Service isolation verification
 */

import { CWERule, Severity, EnhancedSecurityIssue } from '../types'
import * as yaml from 'js-yaml'
import { safeYamlParseJson } from '@/lib/utils/safe-deserialize'

// ============================================================================
// DOCKER COMPOSE FILE DEFINITION
// ============================================================================

export const DOCKER_COMPOSE_EXTENSIONS = [
  'docker-compose.yml',
  'docker-compose.yaml',
  'compose.yml',
  'compose.yaml',
]
export const DOCKER_COMPOSE_LANGUAGE_ID = 'yaml'

/**
 * Docker Compose service configuration type
 */
export interface ComposeService {
  image?: string
  build?: string | { context?: string; dockerfile?: string }
  command?: string | string[]
  environment?: Record<string, string> | string[]
  env_file?: string | string[]
  ports?: string[]
  expose?: string[]
  volumes?: string[]
  networks?: string[] | Record<string, unknown>
  privileged?: boolean
  cap_add?: string[]
  cap_drop?: string[]
  security_opt?: string[]
  user?: string
  restart?: string
  healthcheck?: {
    test?: string | string[]
    interval?: string
    timeout?: string
    retries?: number
  }
  deploy?: {
    resources?: {
      limits?: { cpus?: string; memory?: string }
      reservations?: { cpus?: string; memory?: string }
    }
  }
  secrets?: string[]
  configs?: string[]
  depends_on?: string[] | Record<string, { condition: string }>
  links?: string[]
  read_only?: boolean
  tmpfs?: string | string[]
  pid?: string
  ipc?: string
  sysctls?: Record<string, string | number>
  [key: string]: unknown
}

/**
 * Docker Compose file structure
 */
export interface ComposeFile {
  version?: string
  services?: Record<string, ComposeService>
  networks?: Record<string, unknown>
  volumes?: Record<string, unknown>
  secrets?: Record<string, unknown>
  configs?: Record<string, unknown>
}

// ============================================================================
// DOCKER COMPOSE SECURITY PATTERNS
// ============================================================================

/**
 * Security vulnerability patterns for Docker Compose
 */
export const DOCKER_COMPOSE_SECURITY_PATTERNS = {
  // Privileged container
  privilegedContainer: {
    check: (service: ComposeService): boolean => {
      return service.privileged === true
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-250',
    title: 'Privileged Container',
    description: 'Container runs in privileged mode, disabling security features',
    recommendation: 'Remove privileged: true and use specific capabilities if needed',
  },

  // Dangerous capabilities
  dangerousCapabilities: {
    check: (service: ComposeService): boolean => {
      const dangerousCaps = ['SYS_ADMIN', 'NET_ADMIN', 'SYS_PTRACE', 'ALL']
      return service.cap_add?.some(cap => dangerousCaps.includes(cap.toUpperCase())) || false
    },
    severity: 'high' as Severity,
    cweId: 'CWE-250',
    title: 'Dangerous Capabilities Added',
    description: 'Container has dangerous Linux capabilities that could enable escapes',
    recommendation: 'Remove dangerous capabilities and use minimal required capabilities',
  },

  // No capability drop
  noCapabilityDrop: {
    check: (service: ComposeService): boolean => {
      return !service.cap_drop || service.cap_drop.length === 0
    },
    severity: 'low' as Severity,
    cweId: 'CWE-250',
    title: 'No Capabilities Dropped',
    description: 'Container does not drop any capabilities, retaining default set',
    recommendation: 'Add cap_drop: [ALL] and then add back only required capabilities',
  },

  // Host network mode
  hostNetworkMode: {
    check: (service: ComposeService): boolean => {
      if (typeof service.networks === 'string') {
        return service.networks === 'host'
      }
      if (service.network_mode === 'host') return true
      return false
    },
    severity: 'high' as Severity,
    cweId: 'CWE-668',
    title: 'Host Network Mode',
    description: 'Container shares host network namespace, bypassing network isolation',
    recommendation: 'Use bridge or custom networks for isolation',
  },

  // Host PID namespace
  hostPidNamespace: {
    check: (service: ComposeService): boolean => {
      return service.pid === 'host'
    },
    severity: 'high' as Severity,
    cweId: 'CWE-668',
    title: 'Host PID Namespace',
    description: 'Container shares host PID namespace, can see and signal host processes',
    recommendation: 'Remove pid: host unless absolutely necessary',
  },

  // Host IPC namespace
  hostIpcNamespace: {
    check: (service: ComposeService): boolean => {
      return service.ipc === 'host'
    },
    severity: 'high' as Severity,
    cweId: 'CWE-668',
    title: 'Host IPC Namespace',
    description: 'Container shares host IPC namespace, potential for data exposure',
    recommendation: 'Remove ipc: host unless absolutely necessary',
  },

  // Sensitive volume mounts
  sensitiveVolumeMounts: {
    check: (service: ComposeService): boolean => {
      const sensitivePaths = [
        '/etc/shadow',
        '/etc/passwd',
        '/var/run/docker.sock',
        '/proc',
        '/sys',
        '/dev',
        '/boot',
        '/lib/modules',
        '/etc/kubernetes',
        '/root/.ssh',
        '/home',
      ]
      return service.volumes?.some(vol => {
        const hostPath = typeof vol === 'string' ? vol.split(':')[0] : ''
        return sensitivePaths.some(sp => hostPath.startsWith(sp))
      }) || false
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-552',
    title: 'Sensitive Volume Mount',
    description: 'Container mounts sensitive host paths that could enable privilege escalation',
    recommendation: 'Avoid mounting sensitive host paths like /var/run/docker.sock',
  },

  // Docker socket mount
  dockerSocketMount: {
    check: (service: ComposeService): boolean => {
      return service.volumes?.some(vol => {
        const hostPath = typeof vol === 'string' ? vol.split(':')[0] : ''
        return hostPath.includes('docker.sock')
      }) || false
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-250',
    title: 'Docker Socket Mounted',
    description: 'Docker socket is mounted, allowing full control over Docker daemon',
    recommendation: 'Never mount Docker socket. Use Docker API with TLS if needed.',
  },

  // Hardcoded secrets in environment
  hardcodedSecretsEnv: {
    check: (service: ComposeService): boolean => {
      const secretPatterns = [
        /password/i,
        /secret/i,
        /api[_-]?key/i,
        /token/i,
        /credential/i,
        /private[_-]?key/i,
        /auth/i,
      ]

      if (service.environment) {
        if (Array.isArray(service.environment)) {
          return service.environment.some(env => {
            const [key, value] = env.split('=')
            return (
              secretPatterns.some(p => p.test(key)) &&
              value &&
              !value.startsWith('${') &&
              value.length > 3
            )
          })
        } else {
          return Object.entries(service.environment).some(([key, value]) => {
            return (
              secretPatterns.some(p => p.test(key)) &&
              value &&
              !value.startsWith('${') &&
              String(value).length > 3
            )
          })
        }
      }
      return false
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-798',
    title: 'Hardcoded Secrets in Environment',
    description: 'Sensitive credentials hardcoded in environment variables',
    recommendation: 'Use Docker secrets or external secret management. Reference with ${VAR}',
  },

  // No resource limits
  noResourceLimits: {
    check: (service: ComposeService): boolean => {
      return !service.deploy?.resources?.limits
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-770',
    title: 'No Resource Limits',
    description: 'Container has no CPU/memory limits, vulnerable to resource exhaustion',
    recommendation: 'Add deploy.resources.limits with cpus and memory constraints',
  },

  // Running as root
  runningAsRoot: {
    check: (service: ComposeService): boolean => {
      return !service.user || service.user === 'root' || service.user === '0'
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-250',
    title: 'Container Running as Root',
    description: 'Container may run as root user, violating least privilege principle',
    recommendation: 'Specify a non-root user with user: "uid:gid"',
  },

  // No healthcheck
  noHealthcheck: {
    check: (service: ComposeService): boolean => {
      return !service.healthcheck
    },
    severity: 'low' as Severity,
    cweId: 'CWE-693',
    title: 'No Healthcheck Defined',
    description: 'Service has no healthcheck for monitoring container health',
    recommendation: 'Add healthcheck with appropriate test, interval, and timeout',
  },

  // No read-only root filesystem
  writableRootFilesystem: {
    check: (service: ComposeService): boolean => {
      return service.read_only !== true
    },
    severity: 'low' as Severity,
    cweId: 'CWE-732',
    title: 'Writable Root Filesystem',
    description: 'Container filesystem is writable, allowing potential persistence',
    recommendation: 'Set read_only: true and use volumes for writable data',
  },

  // Using latest tag
  usingLatestTag: {
    check: (service: ComposeService): boolean => {
      if (!service.image) return false
      return (
        service.image.endsWith(':latest') ||
        !service.image.includes(':')
      )
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-829',
    title: 'Using Latest or No Tag',
    description: 'Image uses :latest tag or no tag, which is non-deterministic',
    recommendation: 'Pin to specific image version or digest',
  },

  // Disabled security options
  disabledSecurityOptions: {
    check: (service: ComposeService): boolean => {
      const disablingOptions = [
        'apparmor=unconfined',
        'seccomp=unconfined',
        'label=disable',
        'no-new-privileges:false',
      ]
      return service.security_opt?.some(opt =>
        disablingOptions.some(d => opt.toLowerCase().includes(d))
      ) || false
    },
    severity: 'high' as Severity,
    cweId: 'CWE-693',
    title: 'Security Features Disabled',
    description: 'Security features like AppArmor or Seccomp are disabled',
    recommendation: 'Keep security features enabled. Use custom profiles if needed.',
  },

  // Published ports without explicit binding
  unboundPublishedPorts: {
    check: (service: ComposeService): boolean => {
      return service.ports?.some(port => {
        const portStr = String(port)
        // Pattern: "80:80" binds to 0.0.0.0, "127.0.0.1:80:80" is explicit
        return !portStr.includes('.') && portStr.includes(':')
      }) || false
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-668',
    title: 'Ports Bound to All Interfaces',
    description: 'Ports are published to 0.0.0.0, accessible from any network',
    recommendation: 'Bind to specific interface: "127.0.0.1:8080:80"',
  },

  // Using deprecated links
  usingDeprecatedLinks: {
    check: (service: ComposeService): boolean => {
      return !!service.links && service.links.length > 0
    },
    severity: 'low' as Severity,
    cweId: 'CWE-693',
    title: 'Using Deprecated Links',
    description: 'Service uses deprecated links directive instead of networks',
    recommendation: 'Use user-defined networks for service communication',
  },

  // Always restart policy
  alwaysRestartPolicy: {
    check: (service: ComposeService): boolean => {
      return service.restart === 'always'
    },
    severity: 'info' as Severity,
    cweId: 'CWE-693',
    title: 'Always Restart Policy',
    description: 'Container will always restart, potentially masking crashes',
    recommendation: 'Consider using "unless-stopped" or "on-failure" with max retries',
  },
}

// ============================================================================
// CWE RULES FOR DOCKER COMPOSE
// ============================================================================

export const DOCKER_COMPOSE_CWE_RULES: CWERule[] = [
  {
    cweId: 'CWE-250',
    name: 'Container Privilege Escalation',
    category: 'authorization',
    sources: ['privileged', 'cap_add'],
    sinks: [],
    sanitizers: ['cap_drop', 'user'],
    patterns: [],
    severity: 'critical',
    enabled: true,
    description: 'Container configured with excessive privileges',
    recommendation: 'Remove privileged mode and dangerous capabilities',
  },
  {
    cweId: 'CWE-552',
    name: 'Sensitive File Exposure via Volumes',
    category: 'data_exposure',
    sources: ['volumes'],
    sinks: [],
    sanitizers: [],
    patterns: [],
    severity: 'critical',
    enabled: true,
    description: 'Sensitive host files exposed to container',
    recommendation: 'Avoid mounting sensitive paths like /etc, /var/run/docker.sock',
  },
  {
    cweId: 'CWE-668',
    name: 'Namespace Sharing',
    category: 'isolation',
    sources: ['pid', 'ipc', 'network_mode'],
    sinks: [],
    sanitizers: [],
    patterns: [],
    severity: 'high',
    enabled: true,
    description: 'Container shares namespaces with host',
    recommendation: 'Use isolated namespaces unless absolutely necessary',
  },
  {
    cweId: 'CWE-798',
    name: 'Hardcoded Credentials',
    category: 'credentials',
    sources: ['environment'],
    sinks: [],
    sanitizers: ['secrets', '${VAR}'],
    patterns: [],
    severity: 'critical',
    enabled: true,
    description: 'Secrets hardcoded in compose file',
    recommendation: 'Use Docker secrets or environment variable references',
  },
  {
    cweId: 'CWE-770',
    name: 'Resource Exhaustion',
    category: 'availability',
    sources: [],
    sinks: [],
    sanitizers: ['deploy.resources.limits'],
    patterns: [],
    severity: 'medium',
    enabled: true,
    description: 'Container has no resource limits',
    recommendation: 'Define CPU and memory limits under deploy.resources.limits',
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
    name: 'Security Features Disabled',
    category: 'configuration',
    sources: ['security_opt'],
    sinks: [],
    sanitizers: [],
    patterns: [],
    severity: 'high',
    enabled: true,
    description: 'Container security features are disabled',
    recommendation: 'Keep AppArmor, Seccomp, and other protections enabled',
  },
  {
    cweId: 'CWE-732',
    name: 'Writable Filesystem',
    category: 'persistence',
    sources: [],
    sinks: [],
    sanitizers: ['read_only'],
    patterns: [],
    severity: 'low',
    enabled: true,
    description: 'Container has writable root filesystem',
    recommendation: 'Set read_only: true for immutable containers',
  },
]

// ============================================================================
// FIX TEMPLATES
// ============================================================================

export const DOCKER_COMPOSE_FIX_TEMPLATES = {
  'CWE-250': {
    removePrivileged: `# Remove privileged mode
services:
  myservice:
    # privileged: true  # REMOVE THIS
    cap_drop:
      - ALL
    cap_add:
      - CHOWN  # Add only required capabilities`,
    addUser: `services:
  myservice:
    user: "1000:1000"  # Run as non-root`,
  },

  'CWE-552': {
    safeVolumes: `services:
  myservice:
    volumes:
      - app-data:/app/data  # Named volume (safe)
      - ./config:/app/config:ro  # Read-only bind mount
      # AVOID: /var/run/docker.sock, /etc, /proc, etc.`,
  },

  'CWE-668': {
    isolatedNetworking: `services:
  myservice:
    # Remove network_mode: host
    networks:
      - internal
networks:
  internal:
    driver: bridge`,
  },

  'CWE-798': {
    useSecrets: `services:
  myservice:
    environment:
      - DATABASE_URL=\${DATABASE_URL}  # Reference external var
    secrets:
      - db_password
secrets:
  db_password:
    external: true  # Or file: ./secrets/db_password.txt`,
  },

  'CWE-770': {
    addResourceLimits: `services:
  myservice:
    deploy:
      resources:
        limits:
          cpus: '0.5'
          memory: 512M
        reservations:
          cpus: '0.25'
          memory: 256M`,
  },

  'CWE-829': {
    pinVersion: `services:
  myservice:
    # Use specific version
    image: nginx:1.25.3-alpine
    # Or use digest for immutability
    # image: nginx@sha256:abc123...`,
  },

  'CWE-693': {
    enableSecurity: `services:
  myservice:
    security_opt:
      - no-new-privileges:true
      # Keep AppArmor/Seccomp enabled (default)
    read_only: true
    tmpfs:
      - /tmp
      - /var/run`,
  },

  healthcheck: `services:
  myservice:
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost/health"]
      interval: 30s
      timeout: 10s
      retries: 3
      start_period: 40s`,
}

// ============================================================================
// ANALYSIS FUNCTIONS
// ============================================================================

/**
 * Check if content is a Docker Compose file
 */
export function isDockerCompose(code: string, filePath?: string): boolean {
  // Check file path
  if (filePath) {
    const fileName = filePath.split(/[/\\]/).pop()?.toLowerCase() || ''
    if (DOCKER_COMPOSE_EXTENSIONS.some(ext => fileName === ext || fileName.endsWith(ext))) {
      return true
    }
  }

  // Check content for Docker Compose indicators
  try {
    // Use safe YAML parsing with JSON schema to prevent code execution
    const parsed = yaml.load(code, { schema: yaml.JSON_SCHEMA }) as Record<string, unknown>
    return !!(
      parsed &&
      typeof parsed === 'object' &&
      ('services' in parsed || 'version' in parsed)
    )
  } catch {
    return false
  }
}

/**
 * Parse Docker Compose YAML content
 *
 * Uses safe YAML parsing with JSON schema to prevent code injection (CWE-502)
 */
export function parseDockerCompose(code: string): ComposeFile | null {
  try {
    // Use JSON_SCHEMA to prevent YAML tag-based code execution
    // This is safe for Docker Compose files which only contain data
    const parsed = yaml.load(code, { schema: yaml.JSON_SCHEMA }) as ComposeFile
    if (!parsed || typeof parsed !== 'object') return null
    return parsed
  } catch {
    return null
  }
}

/**
 * Analyze Docker Compose file for security issues
 */
export function analyzeDockerComposeSecurity(code: string): EnhancedSecurityIssue[] {
  const issues: EnhancedSecurityIssue[] = []
  const compose = parseDockerCompose(code)

  if (!compose || !compose.services) {
    return issues
  }

  const lines = code.split('\n')

  // Find line number for a service
  const findServiceLine = (serviceName: string): number => {
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].trim().startsWith(`${serviceName}:`)) {
        return i + 1
      }
    }
    return 1
  }

  // Check each service
  for (const [serviceName, service] of Object.entries(compose.services)) {
    if (!service) continue

    const serviceLine = findServiceLine(serviceName)

    for (const [patternName, patternDef] of Object.entries(DOCKER_COMPOSE_SECURITY_PATTERNS)) {
      if (patternDef.check(service)) {
        issues.push({
          type: `Docker Compose ${patternDef.title}`,
          severity: patternDef.severity,
          line: serviceLine,
          column: 0,
          description: `Service "${serviceName}": ${patternDef.description}`,
          pattern: patternName,
          cweId: patternDef.cweId,
          recommendation: patternDef.recommendation,
          language: 'yaml',
        })
      }
    }
  }

  // Check for global issues
  if (!compose.secrets && hasServicesWithSecretEnvs(compose)) {
    issues.push({
      type: 'Docker Compose Missing Secrets Section',
      severity: 'medium',
      line: 1,
      column: 0,
      description: 'Services have sensitive environment variables but no secrets section defined',
      pattern: 'missing_secrets',
      cweId: 'CWE-798',
      recommendation: 'Define a secrets section and use Docker secrets for sensitive data',
      language: 'yaml',
    })
  }

  return issues
}

/**
 * Check if any services have secret-like environment variables
 */
function hasServicesWithSecretEnvs(compose: ComposeFile): boolean {
  if (!compose.services) return false

  const secretPatterns = [/password/i, /secret/i, /api[_-]?key/i, /token/i]

  for (const service of Object.values(compose.services)) {
    if (!service?.environment) continue

    if (Array.isArray(service.environment)) {
      if (service.environment.some(env => secretPatterns.some(p => p.test(env)))) {
        return true
      }
    } else {
      if (Object.keys(service.environment).some(key => secretPatterns.some(p => p.test(key)))) {
        return true
      }
    }
  }

  return false
}

/**
 * Extract all services from Docker Compose file
 */
export function extractServices(code: string): Array<{
  name: string
  image?: string
  ports?: string[]
  volumes?: string[]
  privileged?: boolean
}> {
  const compose = parseDockerCompose(code)
  if (!compose?.services) return []

  return Object.entries(compose.services).map(([name, service]) => ({
    name,
    image: service?.image,
    ports: service?.ports,
    volumes: service?.volumes,
    privileged: service?.privileged,
  }))
}

/**
 * Get remediation for a specific CWE
 */
export function getDockerComposeRemediation(cweId: string): string | null {
  const templates = DOCKER_COMPOSE_FIX_TEMPLATES[cweId as keyof typeof DOCKER_COMPOSE_FIX_TEMPLATES]
  if (!templates) return null

  if (typeof templates === 'string') return templates

  // Return first available template
  const values = Object.values(templates)
  return values[0] as string || null
}

/**
 * Validate Docker Compose structure
 */
export function validateDockerComposeStructure(code: string): {
  valid: boolean
  errors: string[]
  warnings: string[]
} {
  const errors: string[] = []
  const warnings: string[] = []

  try {
    // Use safe YAML parsing with JSON schema to prevent code injection (CWE-502)
    const compose = yaml.load(code, { schema: yaml.JSON_SCHEMA }) as ComposeFile

    if (!compose || typeof compose !== 'object') {
      errors.push('Invalid YAML structure')
      return { valid: false, errors, warnings }
    }

    // Check for services section
    if (!compose.services) {
      errors.push('Missing required "services" section')
    }

    // Check version deprecation
    if (compose.version) {
      warnings.push('Version field is deprecated in modern Docker Compose')
    }

    // Check for empty services
    if (compose.services) {
      for (const [name, service] of Object.entries(compose.services)) {
        if (!service || Object.keys(service).length === 0) {
          warnings.push(`Service "${name}" has no configuration`)
        }
        if (!service?.image && !service?.build) {
          errors.push(`Service "${name}" must have either "image" or "build"`)
        }
      }
    }
  } catch (e) {
    errors.push(`YAML parse error: ${e instanceof Error ? e.message : String(e)}`)
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  }
}

/**
 * Get security score for a Docker Compose file (0-100)
 */
export function getSecurityScore(code: string): {
  score: number
  breakdown: Record<string, number>
  recommendations: string[]
} {
  const compose = parseDockerCompose(code)
  const recommendations: string[] = []
  let totalPoints = 100
  const breakdown: Record<string, number> = {}

  if (!compose?.services) {
    return { score: 0, breakdown: {}, recommendations: ['Invalid Docker Compose file'] }
  }

  const services = Object.entries(compose.services)

  for (const [serviceName, service] of services) {
    if (!service) continue

    // Check privileged
    if (service.privileged) {
      totalPoints -= 20
      breakdown[`${serviceName}:privileged`] = -20
      recommendations.push(`Remove privileged: true from "${serviceName}"`)
    }

    // Check docker socket
    if (service.volumes?.some(v => String(v).includes('docker.sock'))) {
      totalPoints -= 15
      breakdown[`${serviceName}:docker-socket`] = -15
      recommendations.push(`Remove Docker socket mount from "${serviceName}"`)
    }

    // Check resource limits
    if (!service.deploy?.resources?.limits) {
      totalPoints -= 5
      breakdown[`${serviceName}:no-limits`] = -5
      recommendations.push(`Add resource limits to "${serviceName}"`)
    }

    // Check user
    if (!service.user || service.user === 'root') {
      totalPoints -= 5
      breakdown[`${serviceName}:root-user`] = -5
      recommendations.push(`Specify non-root user for "${serviceName}"`)
    }

    // Check image tag
    if (service.image && (!service.image.includes(':') || service.image.endsWith(':latest'))) {
      totalPoints -= 3
      breakdown[`${serviceName}:unpinned-image`] = -3
      recommendations.push(`Pin image version for "${serviceName}"`)
    }
  }

  return {
    score: Math.max(0, totalPoints),
    breakdown,
    recommendations,
  }
}
