/**
 * Container Security Analysis Modules Index
 *
 * Exports all container-related security analysis modules including:
 * - Image vulnerability scanning
 * - Dockerfile analysis (exported from languages)
 * - Docker Compose analysis (exported from languages)
 */

// Image vulnerability scanning
export * from './image-scanner'

// Re-export Dockerfile and Docker Compose analysis for convenience
export {
  // Dockerfile exports
  isDockerfile,
  analyzeDockerfileSecurity,
  extractBaseImages,
  isMultiStageBuild,
  getDockerfileRemediation,
  validateDockerfileStructure,
  DOCKERFILE_SECURITY_PATTERNS,
  DOCKERFILE_CWE_RULES,
  DOCKERFILE_BEST_PRACTICES,
  DOCKERFILE_FIX_TEMPLATES,
} from '../languages/dockerfile'

export {
  // Docker Compose exports
  isDockerCompose,
  parseDockerCompose,
  analyzeDockerComposeSecurity,
  extractServices,
  getDockerComposeRemediation,
  validateDockerComposeStructure,
  getSecurityScore as getComposeSecurityScore,
  DOCKER_COMPOSE_SECURITY_PATTERNS,
  DOCKER_COMPOSE_CWE_RULES,
  DOCKER_COMPOSE_FIX_TEMPLATES,
} from '../languages/docker-compose'

// Combined types
export type { ComposeFile, ComposeService } from '../languages/docker-compose'
