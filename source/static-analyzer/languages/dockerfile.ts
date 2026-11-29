/**
 * Dockerfile Security Analysis Module
 *
 * Comprehensive security analysis for Dockerfiles including:
 * - CIS Docker Benchmark compliance checks
 * - Best practice validation
 * - Vulnerability pattern detection
 * - Base image security analysis
 * - Build-time secret detection
 * - Multi-stage build security
 */

import { CWERule, Severity, EnhancedSecurityIssue } from '../types'

// ============================================================================
// DOCKERFILE LANGUAGE DEFINITION
// ============================================================================

export const DOCKERFILE_EXTENSIONS = ['Dockerfile', '.dockerfile', 'Containerfile']
export const DOCKERFILE_LANGUAGE_ID = 'dockerfile'

/**
 * Dockerfile instruction patterns
 */
export const DOCKERFILE_INSTRUCTIONS = {
  FROM: /^FROM\s+/im,
  RUN: /^RUN\s+/im,
  CMD: /^CMD\s+/im,
  LABEL: /^LABEL\s+/im,
  EXPOSE: /^EXPOSE\s+/im,
  ENV: /^ENV\s+/im,
  ADD: /^ADD\s+/im,
  COPY: /^COPY\s+/im,
  ENTRYPOINT: /^ENTRYPOINT\s+/im,
  VOLUME: /^VOLUME\s+/im,
  USER: /^USER\s+/im,
  WORKDIR: /^WORKDIR\s+/im,
  ARG: /^ARG\s+/im,
  ONBUILD: /^ONBUILD\s+/im,
  STOPSIGNAL: /^STOPSIGNAL\s+/im,
  HEALTHCHECK: /^HEALTHCHECK\s+/im,
  SHELL: /^SHELL\s+/im,
}

// ============================================================================
// DOCKERFILE SECURITY PATTERNS
// ============================================================================

/**
 * Security vulnerability patterns for Dockerfiles
 */
export const DOCKERFILE_SECURITY_PATTERNS = {
  // CIS Docker Benchmark 4.1: Ensure a user for the container has been created
  runAsRoot: {
    patterns: [
      /^FROM\s+(?!.*AS\s+\w+$).*$/im, // FROM without subsequent USER
    ],
    checkFunction: (code: string): boolean => {
      const hasFrom = /^FROM\s+/im.test(code)
      const hasUser = /^USER\s+(?!root)/im.test(code)
      return hasFrom && !hasUser
    },
    severity: 'high' as Severity,
    cweId: 'CWE-250',
    title: 'Container Running as Root',
    description: 'Container may run as root user, violating principle of least privilege',
    recommendation: 'Add a USER instruction to run the container as a non-root user',
  },

  // CIS Docker Benchmark 4.2: Ensure that containers use only trusted base images
  untrustedBaseImage: {
    patterns: [
      /^FROM\s+(?!(?:docker\.io\/|gcr\.io\/|quay\.io\/|mcr\.microsoft\.com\/|public\.ecr\.aws\/|ghcr\.io\/))[^:\s]+(?::[^\s]+)?$/im,
      /^FROM\s+\w+$/im, // No registry prefix
    ],
    severity: 'medium' as Severity,
    cweId: 'CWE-829',
    title: 'Potentially Untrusted Base Image',
    description: 'Base image may not be from a trusted registry',
    recommendation: 'Use images from trusted registries (Docker Hub official, gcr.io, quay.io, etc.)',
  },

  // CIS Docker Benchmark 4.3: Ensure unnecessary packages are not installed
  unnecessaryPackages: {
    patterns: [
      /apt-get\s+install.*(?:vim|nano|curl|wget|telnet|netcat|nc|nmap|tcpdump)/i,
      /yum\s+install.*(?:vim|nano|curl|wget|telnet|netcat|nc|nmap|tcpdump)/i,
      /apk\s+add.*(?:vim|nano|curl|wget|telnet|netcat|nc|nmap|tcpdump)/i,
    ],
    severity: 'low' as Severity,
    cweId: 'CWE-1104',
    title: 'Unnecessary Packages Installed',
    description: 'Debug or network tools installed in production container',
    recommendation: 'Remove unnecessary packages to reduce attack surface',
  },

  // CIS Docker Benchmark 4.6: Ensure HEALTHCHECK instructions have been added
  missingHealthcheck: {
    patterns: [],
    checkFunction: (code: string): boolean => {
      return !DOCKERFILE_INSTRUCTIONS.HEALTHCHECK.test(code)
    },
    severity: 'low' as Severity,
    cweId: 'CWE-693',
    title: 'Missing HEALTHCHECK Instruction',
    description: 'No HEALTHCHECK instruction defined for container health monitoring',
    recommendation: 'Add HEALTHCHECK instruction to enable container health monitoring',
  },

  // Hardcoded secrets in Dockerfile
  hardcodedSecrets: {
    patterns: [
      /ENV\s+(?:\w*(?:PASSWORD|SECRET|KEY|TOKEN|CREDENTIAL|API_KEY|APIKEY|AUTH)\w*)\s*=\s*["']?[^"'\s]+["']?/i,
      /ARG\s+(?:\w*(?:PASSWORD|SECRET|KEY|TOKEN|CREDENTIAL|API_KEY|APIKEY|AUTH)\w*)\s*=\s*["']?[^"'\s]+["']?/i,
      /RUN\s+.*(?:--password|--token|--secret|--key)\s*[=\s]["']?[^"'\s]+/i,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-798',
    title: 'Hardcoded Secrets in Dockerfile',
    description: 'Sensitive credentials or secrets hardcoded in Dockerfile',
    recommendation: 'Use Docker secrets, build args without defaults, or external secret management',
  },

  // Using ADD instead of COPY
  useAddInsteadOfCopy: {
    patterns: [
      /^ADD\s+(?!https?:\/\/)[^\s]+\s+/im,
    ],
    severity: 'low' as Severity,
    cweId: 'CWE-693',
    title: 'Using ADD Instead of COPY',
    description: 'ADD instruction used for local files, which has implicit tar extraction',
    recommendation: 'Use COPY for local files, reserve ADD for URLs or tar extraction',
  },

  // Running package managers without cleanup
  noPackageCleanup: {
    patterns: [
      /apt-get\s+install(?!.*&&.*(?:apt-get\s+clean|rm\s+-rf\s+\/var\/lib\/apt\/lists))/i,
      /yum\s+install(?!.*&&.*yum\s+clean\s+all)/i,
      /apk\s+add(?!.*--no-cache)/i,
    ],
    severity: 'low' as Severity,
    cweId: 'CWE-459',
    title: 'Package Manager Cache Not Cleaned',
    description: 'Package manager cache not cleaned after install, increasing image size',
    recommendation: 'Clean package manager cache in the same RUN instruction',
  },

  // Using latest tag
  latestTag: {
    patterns: [
      /^FROM\s+[^:\s]+:latest\s*$/im,
      /^FROM\s+[^:\s]+\s*$/im, // No tag implies latest
    ],
    severity: 'medium' as Severity,
    cweId: 'CWE-829',
    title: 'Using Latest Tag or No Tag',
    description: 'Base image uses :latest tag or no tag, which is non-deterministic',
    recommendation: 'Pin to a specific image version/digest for reproducible builds',
  },

  // Exposing privileged ports
  privilegedPorts: {
    patterns: [
      /^EXPOSE\s+(?:[1-9]|[1-9]\d|[1-9]\d{2}|10(?:[0-1]\d|2[0-3]))(?:\s|$)/im,
    ],
    severity: 'medium' as Severity,
    cweId: 'CWE-269',
    title: 'Exposing Privileged Port',
    description: 'Container exposes a privileged port (< 1024), which requires root',
    recommendation: 'Use non-privileged ports (>= 1024) and map to privileged ports at runtime',
  },

  // Curl/wget piped to shell
  curlPipeShell: {
    patterns: [
      /curl\s+[^|]*\|\s*(?:bash|sh|zsh)/i,
      /wget\s+[^|]*-O\s*-\s*\|\s*(?:bash|sh|zsh)/i,
      /curl\s+[^|]*\|\s*sudo\s+(?:bash|sh)/i,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-494',
    title: 'Remote Script Execution via Pipe',
    description: 'Downloading and executing scripts directly is a security risk',
    recommendation: 'Download scripts, verify checksums, then execute',
  },

  // Running sudo in container
  sudoInContainer: {
    patterns: [
      /^RUN\s+.*sudo\s+/im,
      /apt-get\s+install.*\bsudo\b/i,
      /yum\s+install.*\bsudo\b/i,
    ],
    severity: 'medium' as Severity,
    cweId: 'CWE-250',
    title: 'sudo Used in Container',
    description: 'Using sudo in containers is generally unnecessary and a security risk',
    recommendation: 'Run as root during build, then switch to non-root user',
  },

  // SSH keys or private keys in image
  sshKeysInImage: {
    patterns: [
      /COPY\s+.*(?:id_rsa|id_dsa|id_ecdsa|id_ed25519|\.pem|\.key)/i,
      /ADD\s+.*(?:id_rsa|id_dsa|id_ecdsa|id_ed25519|\.pem|\.key)/i,
      /RUN\s+.*(?:ssh-keygen|mkdir\s+.*\.ssh)/i,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-312',
    title: 'SSH Keys or Private Keys in Image',
    description: 'Private keys copied into image, which may be exposed in image layers',
    recommendation: 'Use multi-stage builds or Docker secrets for sensitive keys',
  },

  // Chmod 777
  insecurePermissions: {
    patterns: [
      /chmod\s+777/i,
      /chmod\s+a\+rwx/i,
      /chmod\s+-R\s+777/i,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-732',
    title: 'Insecure File Permissions',
    description: 'Files or directories set to world-writable (777)',
    recommendation: 'Use minimal permissions required (e.g., 755 for directories, 644 for files)',
  },

  // Disabling GPG verification
  disabledGpgVerification: {
    patterns: [
      /apt-get\s+.*--allow-unauthenticated/i,
      /yum\s+.*--nogpgcheck/i,
      /rpm\s+.*--nosignature/i,
      /apk\s+.*--allow-untrusted/i,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-494',
    title: 'Package Signature Verification Disabled',
    description: 'GPG/signature verification disabled for package installation',
    recommendation: 'Always verify package signatures to prevent supply chain attacks',
  },

  // Writing to /tmp or world-writable locations
  writableLocations: {
    patterns: [
      /WORKDIR\s+\/tmp/i,
      /COPY\s+.*\s+\/tmp\//i,
      /RUN\s+.*>\s*\/tmp\//i,
    ],
    severity: 'low' as Severity,
    cweId: 'CWE-377',
    title: 'Using /tmp for Application Data',
    description: '/tmp is world-writable and may have security implications',
    recommendation: 'Use application-specific directories with proper permissions',
  },
}

// ============================================================================
// CWE RULES FOR DOCKERFILE
// ============================================================================

export const DOCKERFILE_CWE_RULES: CWERule[] = [
  {
    cweId: 'CWE-250',
    name: 'Container Running with Excessive Privileges',
    category: 'authorization',
    sources: [],
    sinks: [],
    sanitizers: ['USER'],
    patterns: [/^FROM\s+.*$/im],
    severity: 'high',
    enabled: true,
    description: 'Container runs as root or with excessive privileges',
    recommendation: 'Add USER instruction to run as non-root user',
  },
  {
    cweId: 'CWE-798',
    name: 'Hardcoded Credentials in Dockerfile',
    category: 'credentials',
    sources: ['ENV', 'ARG'],
    sinks: [],
    sanitizers: ['--mount=type=secret'],
    patterns: DOCKERFILE_SECURITY_PATTERNS.hardcodedSecrets.patterns,
    severity: 'critical',
    enabled: true,
    description: 'Secrets or credentials hardcoded in Dockerfile',
    recommendation: 'Use Docker secrets or build-time secrets',
  },
  {
    cweId: 'CWE-829',
    name: 'Untrusted Base Image',
    category: 'data_exposure',
    sources: ['FROM'],
    sinks: [],
    sanitizers: [],
    patterns: DOCKERFILE_SECURITY_PATTERNS.untrustedBaseImage.patterns,
    severity: 'medium',
    enabled: true,
    description: 'Using base image from untrusted source',
    recommendation: 'Use images from trusted registries with verified publishers',
  },
  {
    cweId: 'CWE-494',
    name: 'Insecure Download and Execute',
    category: 'injection',
    sources: ['curl', 'wget'],
    sinks: ['bash', 'sh'],
    sanitizers: ['checksum', 'gpg'],
    patterns: DOCKERFILE_SECURITY_PATTERNS.curlPipeShell.patterns,
    severity: 'high',
    enabled: true,
    description: 'Downloading and executing remote scripts without verification',
    recommendation: 'Verify checksums/signatures before executing downloaded scripts',
  },
  {
    cweId: 'CWE-312',
    name: 'Private Keys in Container Image',
    category: 'credentials',
    sources: ['COPY', 'ADD'],
    sinks: [],
    sanitizers: ['multi-stage'],
    patterns: DOCKERFILE_SECURITY_PATTERNS.sshKeysInImage.patterns,
    severity: 'critical',
    enabled: true,
    description: 'Private keys or sensitive files copied into image layers',
    recommendation: 'Use multi-stage builds or Docker secrets for sensitive files',
  },
  {
    cweId: 'CWE-732',
    name: 'Insecure File Permissions',
    category: 'authorization',
    sources: [],
    sinks: ['chmod'],
    sanitizers: [],
    patterns: DOCKERFILE_SECURITY_PATTERNS.insecurePermissions.patterns,
    severity: 'high',
    enabled: true,
    description: 'Files set with overly permissive permissions (777)',
    recommendation: 'Use minimal permissions (755 for directories, 644 for files)',
  },
  {
    cweId: 'CWE-269',
    name: 'Privileged Port Exposure',
    category: 'authorization',
    sources: ['EXPOSE'],
    sinks: [],
    sanitizers: [],
    patterns: DOCKERFILE_SECURITY_PATTERNS.privilegedPorts.patterns,
    severity: 'medium',
    enabled: true,
    description: 'Container exposes privileged port requiring root',
    recommendation: 'Use non-privileged ports (>= 1024)',
  },
  {
    cweId: 'CWE-1104',
    name: 'Unnecessary Packages',
    category: 'code_quality',
    sources: ['apt-get', 'yum', 'apk'],
    sinks: [],
    sanitizers: [],
    patterns: DOCKERFILE_SECURITY_PATTERNS.unnecessaryPackages.patterns,
    severity: 'low',
    enabled: true,
    description: 'Debug or unnecessary tools installed in production image',
    recommendation: 'Remove unnecessary packages to minimize attack surface',
  },
  {
    cweId: 'CWE-693',
    name: 'Missing Security Controls',
    category: 'configuration',
    sources: [],
    sinks: [],
    sanitizers: ['HEALTHCHECK', 'USER'],
    patterns: [],
    severity: 'low',
    enabled: true,
    description: 'Missing HEALTHCHECK or other security best practices',
    recommendation: 'Add HEALTHCHECK instruction and follow CIS Docker Benchmark',
  },
  {
    cweId: 'CWE-459',
    name: 'Incomplete Cleanup',
    category: 'code_quality',
    sources: [],
    sinks: [],
    sanitizers: ['--no-cache', 'apt-get clean', 'yum clean all'],
    patterns: DOCKERFILE_SECURITY_PATTERNS.noPackageCleanup.patterns,
    severity: 'low',
    enabled: true,
    description: 'Package manager cache not cleaned after installation',
    recommendation: 'Clean caches in the same RUN layer to reduce image size',
  },
]

// ============================================================================
// DOCKERFILE BEST PRACTICES
// ============================================================================

export const DOCKERFILE_BEST_PRACTICES = {
  // Multi-stage build detection
  multiStageBuild: {
    check: (code: string): boolean => {
      const fromMatches = code.match(/^FROM\s+/gim)
      return fromMatches !== null && fromMatches.length > 1
    },
    recommendation: 'Use multi-stage builds to minimize final image size and remove build dependencies',
  },

  // Layer optimization
  layerOptimization: {
    check: (code: string): boolean => {
      const runCount = (code.match(/^RUN\s+/gim) || []).length
      return runCount <= 10 // Arbitrary threshold
    },
    recommendation: 'Combine RUN commands to reduce layers (use && and \\)',
  },

  // .dockerignore usage
  dockerignore: {
    check: (_code: string): boolean => {
      // Would need file system access to check this
      return true
    },
    recommendation: 'Use .dockerignore to exclude unnecessary files from build context',
  },

  // COPY before RUN for caching
  copyOrdering: {
    check: (code: string): boolean => {
      const lines = code.split('\n')
      let sawRun = false
      for (const line of lines) {
        if (/^RUN\s+/i.test(line)) sawRun = true
        if (/^COPY\s+(?!--from)/i.test(line) && sawRun) return false
      }
      return true
    },
    recommendation: 'Place COPY instructions after RUN for better layer caching',
  },
}

// ============================================================================
// FIX TEMPLATES
// ============================================================================

export const DOCKERFILE_FIX_TEMPLATES = {
  'CWE-250': {
    addUser: `# Create non-root user
RUN groupadd -r appgroup && useradd -r -g appgroup appuser
USER appuser`,
    alpineUser: `# For Alpine-based images
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
USER appuser`,
  },

  'CWE-798': {
    buildSecrets: `# Use build secrets (Docker BuildKit)
# syntax=docker/dockerfile:1.2
RUN --mount=type=secret,id=my_secret \\
    cat /run/secrets/my_secret > /app/config`,
    argWithoutDefault: `# Use ARG without default, pass at build time
ARG DATABASE_PASSWORD
# Pass via: docker build --build-arg DATABASE_PASSWORD=\$SECRET`,
  },

  'CWE-829': {
    pinnedVersion: `# Pin to specific version with digest
FROM node:18.17.0-alpine@sha256:abc123...`,
    trustedRegistry: `# Use trusted registry
FROM docker.io/library/node:18-alpine
# Or: gcr.io/distroless/nodejs18`,
  },

  'CWE-494': {
    verifyDownload: `# Download, verify, then execute
RUN curl -fsSL https://example.com/script.sh -o /tmp/script.sh && \\
    echo "expected_sha256  /tmp/script.sh" | sha256sum -c - && \\
    chmod +x /tmp/script.sh && \\
    /tmp/script.sh && \\
    rm /tmp/script.sh`,
  },

  'CWE-312': {
    multiStage: `# Multi-stage build for secrets
FROM node:18 AS builder
COPY --from=secrets id_rsa /root/.ssh/id_rsa
RUN git clone git@github.com:private/repo.git
RUN rm -rf /root/.ssh

FROM node:18-alpine
COPY --from=builder /app /app
# Final image has no secrets`,
  },

  'CWE-732': {
    minimalPermissions: `# Use minimal permissions
RUN chmod 755 /app && \\
    chmod 644 /app/config/* && \\
    chown -R appuser:appgroup /app`,
  },

  cleanup: {
    apt: `RUN apt-get update && \\
    apt-get install -y --no-install-recommends package && \\
    apt-get clean && \\
    rm -rf /var/lib/apt/lists/*`,
    yum: `RUN yum install -y package && \\
    yum clean all && \\
    rm -rf /var/cache/yum`,
    apk: `RUN apk add --no-cache package`,
  },
}

// ============================================================================
// ANALYSIS FUNCTIONS
// ============================================================================

/**
 * Check if content is a Dockerfile
 */
export function isDockerfile(code: string, filePath?: string): boolean {
  // Check file path
  if (filePath) {
    const fileName = filePath.split(/[/\\]/).pop() || ''
    if (
      fileName === 'Dockerfile' ||
      fileName.endsWith('.dockerfile') ||
      fileName === 'Containerfile'
    ) {
      return true
    }
  }

  // Check content for Dockerfile syntax
  const dockerfileIndicators = [
    DOCKERFILE_INSTRUCTIONS.FROM,
    DOCKERFILE_INSTRUCTIONS.RUN,
    DOCKERFILE_INSTRUCTIONS.CMD,
    DOCKERFILE_INSTRUCTIONS.COPY,
    DOCKERFILE_INSTRUCTIONS.ENTRYPOINT,
  ]

  let matchCount = 0
  for (const pattern of dockerfileIndicators) {
    if (pattern.test(code)) {
      matchCount++
      if (matchCount >= 2) return true
    }
  }

  return false
}

/**
 * Analyze Dockerfile for security issues
 */
export function analyzeDockerfileSecurity(code: string): EnhancedSecurityIssue[] {
  const issues: EnhancedSecurityIssue[] = []
  const lines = code.split('\n')

  for (const [patternName, patternDef] of Object.entries(DOCKERFILE_SECURITY_PATTERNS)) {
    // Check using custom function if available
    if ('checkFunction' in patternDef && patternDef.checkFunction) {
      if (patternDef.checkFunction(code)) {
        issues.push({
          type: `Dockerfile ${patternDef.title}`,
          severity: patternDef.severity,
          line: 1,
          column: 0,
          description: patternDef.description,
          pattern: patternName,
          cweId: patternDef.cweId,
          recommendation: patternDef.recommendation,
          language: 'dockerfile',
        })
      }
    }

    // Check using regex patterns
    for (const pattern of patternDef.patterns) {
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]
        if (pattern.test(line)) {
          issues.push({
            type: `Dockerfile ${patternDef.title}`,
            severity: patternDef.severity,
            line: i + 1,
            column: 0,
            description: patternDef.description,
            pattern: line.trim(),
            cweId: patternDef.cweId,
            recommendation: patternDef.recommendation,
            language: 'dockerfile',
          })
        }
      }
    }
  }

  // Check for missing USER instruction
  if (!hasNonRootUser(code)) {
    issues.push({
      type: 'Dockerfile Container Running as Root',
      severity: 'high',
      line: 1,
      column: 0,
      description: 'No USER instruction found - container will run as root',
      pattern: 'Missing USER instruction',
      cweId: 'CWE-250',
      recommendation: 'Add USER instruction to run container as non-root user',
      language: 'dockerfile',
    })
  }

  return issues
}

/**
 * Check if Dockerfile specifies a non-root user
 */
function hasNonRootUser(code: string): boolean {
  const userMatch = code.match(/^USER\s+(\S+)/im)
  if (!userMatch) return false
  const user = userMatch[1].toLowerCase()
  return user !== 'root' && user !== '0'
}

/**
 * Extract base images from Dockerfile
 */
export function extractBaseImages(code: string): Array<{
  image: string
  tag?: string
  digest?: string
  alias?: string
  line: number
}> {
  const images: Array<{
    image: string
    tag?: string
    digest?: string
    alias?: string
    line: number
  }> = []

  const lines = code.split('\n')
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    const match = line.match(/^FROM\s+([^:\s@]+)(?::([^@\s]+))?(?:@(\S+))?(?:\s+AS\s+(\S+))?/i)
    if (match) {
      images.push({
        image: match[1],
        tag: match[2],
        digest: match[3],
        alias: match[4],
        line: i + 1,
      })
    }
  }

  return images
}

/**
 * Check if Dockerfile uses multi-stage build
 */
export function isMultiStageBuild(code: string): boolean {
  const fromMatches = code.match(/^FROM\s+/gim)
  return fromMatches !== null && fromMatches.length > 1
}

/**
 * Get remediation for a specific CWE
 */
export function getDockerfileRemediation(cweId: string): string | null {
  const templates = DOCKERFILE_FIX_TEMPLATES[cweId as keyof typeof DOCKERFILE_FIX_TEMPLATES]
  if (!templates) return null

  if (typeof templates === 'string') return templates

  // Return first available template
  const values = Object.values(templates)
  return values[0] as string || null
}

/**
 * Validate Dockerfile structure
 */
export function validateDockerfileStructure(code: string): {
  valid: boolean
  errors: string[]
  warnings: string[]
} {
  const errors: string[] = []
  const warnings: string[] = []
  const lines = code.split('\n')

  let hasFrom = false
  let lastInstruction = ''

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim()

    // Skip comments and empty lines
    if (line.startsWith('#') || line === '') continue

    // Check for FROM instruction
    if (/^FROM\s+/i.test(line)) {
      hasFrom = true
    }

    // Check for instructions before FROM
    if (!hasFrom && /^(RUN|CMD|COPY|ADD|ENV|EXPOSE|WORKDIR)\s+/i.test(line)) {
      errors.push(`Line ${i + 1}: Instruction before FROM: ${line}`)
    }

    // Track last instruction for warnings
    const instructionMatch = line.match(/^(\w+)\s+/)
    if (instructionMatch) {
      lastInstruction = instructionMatch[1].toUpperCase()
    }
  }

  if (!hasFrom) {
    errors.push('Dockerfile must start with FROM instruction')
  }

  // Warn if last instruction is not CMD or ENTRYPOINT
  if (lastInstruction && !['CMD', 'ENTRYPOINT'].includes(lastInstruction)) {
    warnings.push('Consider adding CMD or ENTRYPOINT as the final instruction')
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  }
}
