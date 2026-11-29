/**
 * Container Image Vulnerability Scanner
 *
 * Provides vulnerability scanning for container images including:
 * - Base image version analysis
 * - Known CVE detection for popular base images
 * - Image tag pinning recommendations
 * - Distroless/minimal image recommendations
 * - Multi-architecture support detection
 */

import { Severity, EnhancedSecurityIssue } from '../types'

// ============================================================================
// TYPES
// ============================================================================

export interface ImageReference {
  registry?: string
  repository: string
  tag?: string
  digest?: string
}

export interface ImageVulnerability {
  cveId: string
  severity: Severity
  affectedVersions: string[]
  fixedVersion?: string
  description: string
  publishedDate?: string
  cvssScore?: number
}

export interface ImageScanResult {
  image: ImageReference
  vulnerabilities: ImageVulnerability[]
  recommendations: string[]
  securityScore: number
  isDeprecated: boolean
  isEndOfLife: boolean
  latestVersion?: string
  analysisDate: string
}

export interface KnownImageData {
  name: string
  aliases?: string[]
  currentStable: string
  endOfLife: Record<string, string>  // version -> EOL date
  vulnerabilities: Record<string, ImageVulnerability[]>  // version -> vulnerabilities
  recommendations: string[]
  isOfficial: boolean
  minimalAlternative?: string
}

// ============================================================================
// KNOWN VULNERABLE IMAGES DATABASE
// ============================================================================

/**
 * Database of known image vulnerabilities and EOL information
 * In production, this would be fetched from an external vulnerability database
 */
export const KNOWN_IMAGES: Record<string, KnownImageData> = {
  'ubuntu': {
    name: 'ubuntu',
    currentStable: '24.04',
    endOfLife: {
      '14.04': '2024-04-25',
      '16.04': '2024-04-30',
      '18.04': '2028-04-26',
      '19.04': '2020-01-23',
      '19.10': '2020-07-17',
      '20.04': '2030-04-09',
      '21.04': '2022-01-20',
      '21.10': '2022-07-14',
      '22.04': '2032-04-21',
      '22.10': '2023-07-20',
      '23.04': '2024-01-20',
      '23.10': '2024-07-11',
    },
    vulnerabilities: {
      '18.04': [
        {
          cveId: 'CVE-2023-4911',
          severity: 'critical',
          affectedVersions: ['18.04', '20.04', '22.04'],
          fixedVersion: '2.31-0ubuntu9.12',
          description: 'glibc buffer overflow (Looney Tunables)',
          cvssScore: 7.8,
        },
      ],
      '20.04': [
        {
          cveId: 'CVE-2024-0567',
          severity: 'high',
          affectedVersions: ['20.04', '22.04'],
          description: 'GnuTLS vulnerability in certificate verification',
          cvssScore: 7.5,
        },
      ],
    },
    recommendations: [
      'Use Ubuntu LTS versions (20.04, 22.04, 24.04)',
      'Consider using ubuntu-minimal for smaller images',
      'Pin to specific version rather than using :latest',
    ],
    isOfficial: true,
    minimalAlternative: 'ubuntu-minimal',
  },

  'alpine': {
    name: 'alpine',
    currentStable: '3.20',
    endOfLife: {
      '3.13': '2022-11-01',
      '3.14': '2023-05-01',
      '3.15': '2023-11-01',
      '3.16': '2024-05-23',
      '3.17': '2024-11-22',
      '3.18': '2025-05-09',
      '3.19': '2025-11-01',
      '3.20': '2026-04-01',
    },
    vulnerabilities: {},
    recommendations: [
      'Alpine is already minimal - good choice for security',
      'Pin to specific version for reproducibility',
      'Use --no-cache with apk add to reduce image size',
    ],
    isOfficial: true,
  },

  'node': {
    name: 'node',
    currentStable: '22',
    endOfLife: {
      '12': '2022-04-30',
      '14': '2023-04-30',
      '16': '2023-09-11',
      '17': '2022-06-01',
      '18': '2025-04-30',
      '19': '2023-06-01',
      '20': '2026-04-30',
      '21': '2024-06-01',
      '22': '2027-04-30',
    },
    vulnerabilities: {
      '16': [
        {
          cveId: 'CVE-2023-32002',
          severity: 'high',
          affectedVersions: ['16', '18', '20'],
          fixedVersion: '16.20.2',
          description: 'Permissions policies bypassed via Module._load',
          cvssScore: 9.8,
        },
      ],
      '18': [
        {
          cveId: 'CVE-2024-22019',
          severity: 'high',
          affectedVersions: ['18', '20', '21'],
          description: 'HTTP Request Smuggling',
          cvssScore: 7.5,
        },
      ],
    },
    recommendations: [
      'Use LTS versions (18, 20, 22) for stability',
      'Prefer -alpine or -slim variants',
      'Consider distroless/nodejs for minimal attack surface',
    ],
    isOfficial: true,
    minimalAlternative: 'gcr.io/distroless/nodejs',
  },

  'python': {
    name: 'python',
    currentStable: '3.12',
    endOfLife: {
      '2.7': '2020-01-01',
      '3.6': '2021-12-23',
      '3.7': '2023-06-27',
      '3.8': '2024-10-14',
      '3.9': '2025-10-05',
      '3.10': '2026-10-04',
      '3.11': '2027-10-24',
      '3.12': '2028-10-02',
    },
    vulnerabilities: {
      '3.9': [
        {
          cveId: 'CVE-2023-24329',
          severity: 'high',
          affectedVersions: ['3.7', '3.8', '3.9', '3.10', '3.11'],
          fixedVersion: '3.9.17',
          description: 'URL parser blocklist bypass',
          cvssScore: 7.5,
        },
      ],
    },
    recommendations: [
      'Use Python 3.10+ for security',
      'Prefer -slim or -alpine variants',
      'Consider distroless/python for production',
    ],
    isOfficial: true,
    minimalAlternative: 'gcr.io/distroless/python3',
  },

  'nginx': {
    name: 'nginx',
    currentStable: '1.27',
    endOfLife: {
      '1.18': '2021-04-13',
      '1.20': '2022-05-24',
      '1.22': '2023-05-30',
      '1.24': '2024-05-29',
      '1.26': '2025-05-01',
    },
    vulnerabilities: {
      '1.20': [
        {
          cveId: 'CVE-2022-41741',
          severity: 'high',
          affectedVersions: ['1.18', '1.20', '1.22'],
          fixedVersion: '1.22.1',
          description: 'ngx_http_mp4_module vulnerability',
          cvssScore: 7.8,
        },
      ],
    },
    recommendations: [
      'Use nginx-alpine for smaller images',
      'Keep nginx updated to latest stable',
      'Consider nginx-unprivileged for rootless containers',
    ],
    isOfficial: true,
    minimalAlternative: 'nginx:alpine',
  },

  'postgres': {
    name: 'postgres',
    aliases: ['postgresql'],
    currentStable: '16',
    endOfLife: {
      '10': '2022-11-10',
      '11': '2023-11-09',
      '12': '2024-11-14',
      '13': '2025-11-13',
      '14': '2026-11-12',
      '15': '2027-11-11',
      '16': '2028-11-09',
    },
    vulnerabilities: {
      '13': [
        {
          cveId: 'CVE-2023-5869',
          severity: 'high',
          affectedVersions: ['11', '12', '13', '14', '15', '16'],
          fixedVersion: '13.13',
          description: 'Buffer overflow in aggregate function calls',
          cvssScore: 8.8,
        },
      ],
    },
    recommendations: [
      'Use PostgreSQL 15 or 16 for latest security fixes',
      'Prefer -alpine variant for smaller images',
      'Ensure regular security updates',
    ],
    isOfficial: true,
    minimalAlternative: 'postgres:alpine',
  },

  'redis': {
    name: 'redis',
    currentStable: '7.4',
    endOfLife: {
      '5': '2021-10-01',
      '6.0': '2023-10-01',
      '6.2': '2024-10-01',
      '7.0': '2025-01-01',
      '7.2': '2026-01-01',
      '7.4': '2027-01-01',
    },
    vulnerabilities: {
      '6.2': [
        {
          cveId: 'CVE-2023-41056',
          severity: 'high',
          affectedVersions: ['6.0', '6.2', '7.0'],
          fixedVersion: '6.2.14',
          description: 'Integer overflow in pattern matching',
          cvssScore: 8.8,
        },
      ],
    },
    recommendations: [
      'Use Redis 7.x for latest security features',
      'Enable TLS for production',
      'Use -alpine variant for smaller images',
    ],
    isOfficial: true,
    minimalAlternative: 'redis:alpine',
  },

  'mysql': {
    name: 'mysql',
    currentStable: '8.4',
    endOfLife: {
      '5.6': '2021-02-05',
      '5.7': '2023-10-21',
      '8.0': '2026-04-30',
      '8.4': '2032-04-30',
    },
    vulnerabilities: {
      '5.7': [
        {
          cveId: 'CVE-2023-22008',
          severity: 'medium',
          affectedVersions: ['5.7', '8.0'],
          description: 'Vulnerability in MySQL Server optimizer',
          cvssScore: 4.9,
        },
      ],
    },
    recommendations: [
      'Migrate from MySQL 5.7 to 8.0 or 8.4',
      'Use mysql:8.0-oracle for Oracle-maintained builds',
      'Enable SSL/TLS for connections',
    ],
    isOfficial: true,
  },

  'golang': {
    name: 'golang',
    aliases: ['go'],
    currentStable: '1.23',
    endOfLife: {
      '1.18': '2023-02-01',
      '1.19': '2023-08-08',
      '1.20': '2024-02-06',
      '1.21': '2024-08-13',
      '1.22': '2025-02-01',
      '1.23': '2025-08-01',
    },
    vulnerabilities: {
      '1.20': [
        {
          cveId: 'CVE-2023-45283',
          severity: 'high',
          affectedVersions: ['1.20', '1.21'],
          fixedVersion: '1.20.11',
          description: 'Path traversal on Windows',
          cvssScore: 7.5,
        },
      ],
    },
    recommendations: [
      'Use multi-stage builds - final image doesn\'t need Go',
      'Use scratch or distroless for final image',
      'Always use latest patch version',
    ],
    isOfficial: true,
    minimalAlternative: 'gcr.io/distroless/static',
  },

  'openjdk': {
    name: 'openjdk',
    aliases: ['java'],
    currentStable: '21',
    endOfLife: {
      '8': '2030-12-31',
      '11': '2024-10-01',
      '17': '2027-10-01',
      '21': '2031-10-01',
    },
    vulnerabilities: {
      '11': [
        {
          cveId: 'CVE-2024-20918',
          severity: 'high',
          affectedVersions: ['8', '11', '17', '21'],
          description: 'Vulnerability in Hotspot',
          cvssScore: 7.4,
        },
      ],
    },
    recommendations: [
      'Use Eclipse Temurin instead of deprecated openjdk',
      'Use LTS versions (8, 11, 17, 21)',
      'Consider distroless/java for minimal attack surface',
    ],
    isOfficial: false,  // openjdk is deprecated
    minimalAlternative: 'gcr.io/distroless/java',
  },
}

// ============================================================================
// TRUSTED REGISTRIES
// ============================================================================

export const TRUSTED_REGISTRIES = [
  'docker.io',
  'registry.hub.docker.com',
  'gcr.io',
  'ghcr.io',
  'quay.io',
  'mcr.microsoft.com',
  'public.ecr.aws',
  'registry.k8s.io',
]

// ============================================================================
// IMAGE PARSING
// ============================================================================

/**
 * Parse an image reference string into components
 */
export function parseImageReference(image: string): ImageReference {
  let remaining = image

  // Extract digest if present
  let digest: string | undefined
  if (remaining.includes('@')) {
    const parts = remaining.split('@')
    remaining = parts[0]
    digest = parts[1]
  }

  // Extract tag if present
  let tag: string | undefined
  if (remaining.includes(':')) {
    // Handle port numbers in registry (e.g., localhost:5000/image)
    const lastColon = remaining.lastIndexOf(':')
    const lastSlash = remaining.lastIndexOf('/')
    if (lastColon > lastSlash) {
      tag = remaining.slice(lastColon + 1)
      remaining = remaining.slice(0, lastColon)
    }
  }

  // Extract registry and repository
  let registry: string | undefined
  let repository: string

  const parts = remaining.split('/')
  if (parts.length === 1) {
    // Just image name: library image
    repository = parts[0]
  } else if (parts.length === 2) {
    // Could be user/image or registry/image
    if (parts[0].includes('.') || parts[0].includes(':') || parts[0] === 'localhost') {
      registry = parts[0]
      repository = parts[1]
    } else {
      repository = remaining
    }
  } else {
    // registry/namespace/image or registry.io/namespace/image
    registry = parts[0]
    repository = parts.slice(1).join('/')
  }

  return { registry, repository, tag, digest }
}

/**
 * Get the base image name (without registry/namespace)
 */
export function getBaseImageName(image: ImageReference): string {
  const parts = image.repository.split('/')
  return parts[parts.length - 1]
}

/**
 * Extract major version from tag
 */
export function extractMajorVersion(tag: string | undefined): string | null {
  if (!tag) return null

  // Handle common tag patterns
  // 22.04, 3.18, 1.25.3, 18-alpine, 3.12-slim, etc.
  const versionMatch = tag.match(/^(\d+(?:\.\d+)?)/)
  if (versionMatch) {
    return versionMatch[1]
  }

  return null
}

// ============================================================================
// IMAGE SCANNING
// ============================================================================

/**
 * Scan a container image for vulnerabilities
 */
export function scanImage(imageRef: string): ImageScanResult {
  const image = parseImageReference(imageRef)
  const baseName = getBaseImageName(image)
  const version = extractMajorVersion(image.tag)

  const vulnerabilities: ImageVulnerability[] = []
  const recommendations: string[] = []
  let isDeprecated = false
  let isEndOfLife = false
  let latestVersion: string | undefined

  // Check if image is from a trusted registry
  if (image.registry && !TRUSTED_REGISTRIES.some(r => image.registry?.includes(r))) {
    recommendations.push(`Consider using images from trusted registries: ${TRUSTED_REGISTRIES.slice(0, 3).join(', ')}`)
  }

  // Check for known image data
  const knownImage = KNOWN_IMAGES[baseName.toLowerCase()]

  if (knownImage) {
    latestVersion = knownImage.currentStable

    // Add image-specific recommendations
    recommendations.push(...knownImage.recommendations)

    // Check if using deprecated image
    if (!knownImage.isOfficial) {
      isDeprecated = true
      recommendations.unshift(`The ${baseName} image is deprecated. Consider alternatives.`)
    }

    // Check EOL status
    if (version && knownImage.endOfLife[version]) {
      const eolDate = new Date(knownImage.endOfLife[version])
      if (eolDate < new Date()) {
        isEndOfLife = true
        recommendations.unshift(`Version ${version} reached EOL on ${knownImage.endOfLife[version]}. Update to ${latestVersion}.`)
      }
    }

    // Check for known vulnerabilities
    if (version && knownImage.vulnerabilities[version]) {
      vulnerabilities.push(...knownImage.vulnerabilities[version])
    }

    // Suggest minimal alternative
    if (knownImage.minimalAlternative) {
      recommendations.push(`Consider using ${knownImage.minimalAlternative} for smaller attack surface`)
    }
  }

  // Check for :latest tag
  if (!image.tag || image.tag === 'latest') {
    recommendations.unshift('Pin image to a specific version instead of using :latest')
  }

  // Check for missing digest
  if (!image.digest) {
    recommendations.push('Consider using image digest (@sha256:...) for immutable deployments')
  }

  // Calculate security score
  let score = 100

  // Deduct for vulnerabilities
  for (const vuln of vulnerabilities) {
    switch (vuln.severity) {
      case 'critical': score -= 25; break
      case 'high': score -= 15; break
      case 'medium': score -= 8; break
      case 'low': score -= 3; break
    }
  }

  // Deduct for other issues
  if (isEndOfLife) score -= 20
  if (isDeprecated) score -= 10
  if (!image.tag || image.tag === 'latest') score -= 10
  if (!image.digest) score -= 5
  if (image.registry && !TRUSTED_REGISTRIES.some(r => image.registry?.includes(r))) score -= 10

  return {
    image,
    vulnerabilities,
    recommendations,
    securityScore: Math.max(0, score),
    isDeprecated,
    isEndOfLife,
    latestVersion,
    analysisDate: new Date().toISOString(),
  }
}

/**
 * Scan multiple images (e.g., from a Dockerfile or Compose file)
 */
export function scanImages(imageRefs: string[]): ImageScanResult[] {
  return imageRefs.map(ref => scanImage(ref))
}

/**
 * Convert scan results to security issues
 */
export function scanResultsToIssues(results: ImageScanResult[], lineNumber = 1): EnhancedSecurityIssue[] {
  const issues: EnhancedSecurityIssue[] = []

  for (const result of results) {
    const imageStr = `${result.image.repository}${result.image.tag ? ':' + result.image.tag : ''}`

    // Add vulnerability issues
    for (const vuln of result.vulnerabilities) {
      issues.push({
        type: 'Container Image Vulnerability',
        severity: vuln.severity,
        line: lineNumber,
        column: 0,
        description: `Image "${imageStr}" has ${vuln.cveId}: ${vuln.description}`,
        pattern: vuln.cveId,
        cweId: 'CWE-1395',  // Dependency on Vulnerable Third-Party Component
        recommendation: vuln.fixedVersion
          ? `Update to version ${vuln.fixedVersion} or later`
          : 'Update to the latest patched version',
        language: 'dockerfile',
      })
    }

    // Add EOL issue
    if (result.isEndOfLife) {
      issues.push({
        type: 'End-of-Life Container Image',
        severity: 'high',
        line: lineNumber,
        column: 0,
        description: `Image "${imageStr}" has reached end-of-life and no longer receives security updates`,
        pattern: 'eol_image',
        cweId: 'CWE-1104',  // Use of Unmaintained Third Party Components
        recommendation: `Update to ${result.latestVersion || 'the latest supported version'}`,
        language: 'dockerfile',
      })
    }

    // Add deprecated image issue
    if (result.isDeprecated) {
      issues.push({
        type: 'Deprecated Container Image',
        severity: 'medium',
        line: lineNumber,
        column: 0,
        description: `Image "${imageStr}" is deprecated and should be replaced`,
        pattern: 'deprecated_image',
        cweId: 'CWE-1104',
        recommendation: result.recommendations[0] || 'Use an actively maintained alternative',
        language: 'dockerfile',
      })
    }

    // Add unpinned version issue
    if (!result.image.tag || result.image.tag === 'latest') {
      issues.push({
        type: 'Unpinned Container Image',
        severity: 'medium',
        line: lineNumber,
        column: 0,
        description: `Image "${imageStr}" uses :latest or no tag, which is non-deterministic`,
        pattern: 'unpinned_image',
        cweId: 'CWE-829',  // Inclusion of Functionality from Untrusted Control Sphere
        recommendation: `Pin to specific version: ${result.image.repository}:${result.latestVersion || 'x.y.z'}`,
        language: 'dockerfile',
      })
    }
  }

  return issues
}

// ============================================================================
// IMAGE RECOMMENDATIONS
// ============================================================================

/**
 * Get recommendations for improving image security
 */
export function getImageSecurityRecommendations(imageRef: string): string[] {
  const result = scanImage(imageRef)
  return result.recommendations
}

/**
 * Suggest minimal/distroless alternatives
 */
export function suggestMinimalAlternative(imageRef: string): string | null {
  const image = parseImageReference(imageRef)
  const baseName = getBaseImageName(image)
  const knownImage = KNOWN_IMAGES[baseName.toLowerCase()]

  // Check if already using a minimal variant
  const isAlreadyMinimal = image.tag?.includes('alpine') ||
                           image.tag?.includes('slim') ||
                           image.tag?.includes('distroless')

  if (isAlreadyMinimal) {
    return null
  }

  if (knownImage?.minimalAlternative) {
    return knownImage.minimalAlternative
  }

  // Suggest alpine variant if exists
  return `${image.repository}:${image.tag || 'latest'}-alpine`
}

/**
 * Check if image is from a trusted registry
 */
export function isFromTrustedRegistry(imageRef: string): boolean {
  const image = parseImageReference(imageRef)

  // Docker Hub official images (no registry specified) are trusted
  if (!image.registry) return true

  return TRUSTED_REGISTRIES.some(r => image.registry?.includes(r))
}

// ============================================================================
// EXPORTS
// ============================================================================

export const ImageScanner = {
  parseImageReference,
  getBaseImageName,
  extractMajorVersion,
  scanImage,
  scanImages,
  scanResultsToIssues,
  getImageSecurityRecommendations,
  suggestMinimalAlternative,
  isFromTrustedRegistry,
  KNOWN_IMAGES,
  TRUSTED_REGISTRIES,
}

export default ImageScanner
