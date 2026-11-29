/**
 * Language Support Modules Index
 *
 * Exports all language-specific security analysis modules.
 */

// Kotlin language support
export * from './kotlin'

// Swift language support
export * from './swift'

// Scala language support
export * from './scala'

// Dart/Flutter language support
export * from './dart'

// Vue SFC language support
export * from './vue'

// Svelte language support
export * from './svelte'

// Solidity (Smart Contracts) language support
export * from './solidity'

// Objective-C language support
export * from './objective-c'

// Dockerfile support
export * from './dockerfile'

// Docker Compose support
export * from './docker-compose'

// Rust language support
export * from './rust'

// Language detection utilities
import {
  isKotlinCode,
  detectKotlinFramework,
  KOTLIN_EXTENSIONS,
} from './kotlin'
import { isSwiftCode, detectSwiftFramework, SWIFT_EXTENSIONS } from './swift'
import { isScalaCode, detectScalaFramework, SCALA_EXTENSIONS } from './scala'
import { isDartCode, detectDartFramework, DART_EXTENSIONS } from './dart'
import { isVueCode, detectVueContext, VUE_EXTENSIONS } from './vue'
import { isSvelteCode, detectSvelteContext, SVELTE_EXTENSIONS } from './svelte'
import {
  isSolidityCode,
  detectSolidityContext,
  SOLIDITY_EXTENSIONS,
} from './solidity'
import {
  isObjectiveCCode,
  detectObjectiveCContext,
  OBJECTIVE_C_EXTENSIONS,
} from './objective-c'
import {
  isDockerfile,
  DOCKERFILE_EXTENSIONS,
  analyzeDockerfileSecurity,
} from './dockerfile'
import {
  isDockerCompose,
  DOCKER_COMPOSE_EXTENSIONS,
  analyzeDockerComposeSecurity,
} from './docker-compose'
import { isRustCode, detectRustFramework, RUST_EXTENSIONS } from './rust'
import { isTerraformFile } from '../iac/terraform'
import { isKubernetesManifest } from '../iac/kubernetes'
import { isCloudFormationTemplate } from '../iac/cloudformation'
import { isHelmValuesFile, isHelmChartFile, isHelmTemplate } from '../iac/helm'

/**
 * Supported language identifiers
 */
export const SUPPORTED_LANGUAGES = [
  'javascript',
  'typescript',
  'python',
  'java',
  'csharp',
  'php',
  'go',
  'ruby',
  'kotlin',
  'swift',
  'scala',
  'dart',
  'rust',
  'vue',
  'svelte',
  'solidity',
  'objective-c',
  'yaml',
  'json',
  'dockerfile',
  'terraform',
  'kubernetes',
  'helm',
  'docker-compose',
  'cloudformation',
] as const

export type SupportedLanguage = (typeof SUPPORTED_LANGUAGES)[number]

/**
 * Language extension mapping
 */
export const LANGUAGE_EXTENSIONS: Record<string, SupportedLanguage> = {
  '.js': 'javascript',
  '.jsx': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.ts': 'typescript',
  '.tsx': 'typescript',
  '.mts': 'typescript',
  '.cts': 'typescript',
  '.py': 'python',
  '.pyw': 'python',
  '.java': 'java',
  '.cs': 'csharp',
  '.php': 'php',
  '.go': 'go',
  '.rb': 'ruby',
  '.kt': 'kotlin',
  '.kts': 'kotlin',
  '.swift': 'swift',
  '.scala': 'scala',
  '.sc': 'scala',
  '.dart': 'dart',
  '.rs': 'rust',
  '.vue': 'vue',
  '.svelte': 'svelte',
  '.sol': 'solidity',
  '.m': 'objective-c',
  '.mm': 'objective-c',
  '.yaml': 'yaml',
  '.yml': 'yaml',
  '.json': 'json',
  '.tf': 'terraform',
  '.tfvars': 'terraform',
}

/**
 * Detect language from file path
 */
export function detectLanguageFromPath(
  filePath: string
): SupportedLanguage | null {
  const base = filePath.replace(/\\/g, '/').split('/').pop() || filePath
  if (
    /^Dockerfile$/i.test(base) ||
    /^Containerfile$/i.test(base) ||
    /\.dockerfile$/i.test(base)
  ) {
    return 'dockerfile'
  }
  if (/\.(?:tf|tfvars)$/i.test(base)) {
    return 'terraform'
  }
  if (/^docker-compose\.ya?ml$/i.test(base) || /^compose\.ya?ml$/i.test(base)) {
    return 'docker-compose'
  }
  if (/^Chart\.ya?ml$/i.test(base) || /^values\.ya?ml$/i.test(base)) {
    return 'helm'
  }
  if (
    /template\.ya?ml$/i.test(base) &&
    /cloudformation|cfn|aws/i.test(filePath)
  ) {
    return 'cloudformation'
  }
  const ext = filePath.slice(filePath.lastIndexOf('.')).toLowerCase()
  return LANGUAGE_EXTENSIONS[ext] || null
}

/**
 * Detect language from code content
 */
export function detectLanguageFromCode(
  code: string,
  filePath?: string
): SupportedLanguage | null {
  // Path first — except generic yaml/json, which may be IaC flavors
  if (filePath) {
    const langFromPath = detectLanguageFromPath(filePath)
    if (langFromPath && langFromPath !== 'yaml' && langFromPath !== 'json') {
      return langFromPath
    }
  }

  // Try Dockerfile detection
  if (isDockerfile(code, filePath)) {
    return 'dockerfile'
  }

  // P3b/P3c IaC — order: terraform → cfn → helm → compose → k8s
  if (isTerraformFile(code, filePath)) {
    return 'terraform'
  }
  if (isCloudFormationTemplate(code, filePath)) {
    return 'cloudformation'
  }
  if (
    isHelmChartFile(code, filePath) ||
    isHelmValuesFile(code, filePath) ||
    isHelmTemplate(code, filePath)
  ) {
    return 'helm'
  }
  if (isDockerCompose(code, filePath)) {
    return 'docker-compose'
  }
  if (isKubernetesManifest(code, filePath)) {
    return 'kubernetes'
  }

  if (filePath) {
    const langFromPath = detectLanguageFromPath(filePath)
    if (langFromPath) return langFromPath
  }

  // Try Kotlin detection
  if (isKotlinCode(code, filePath)) {
    return 'kotlin'
  }

  // Try Swift detection
  if (isSwiftCode(code, filePath)) {
    return 'swift'
  }

  // Try Scala detection
  if (isScalaCode(code, filePath)) {
    return 'scala'
  }

  // Try Dart detection
  if (isDartCode(code, filePath)) {
    return 'dart'
  }

  // Try Vue SFC detection
  if (isVueCode(code, filePath)) {
    return 'vue'
  }

  // Try Svelte detection
  if (isSvelteCode(code, filePath)) {
    return 'svelte'
  }

  // Try Solidity detection
  if (isSolidityCode(code, filePath)) {
    return 'solidity'
  }

  // Try Objective-C detection
  if (isObjectiveCCode(code, filePath)) {
    return 'objective-c'
  }

  // Try Rust detection
  if (isRustCode(code, filePath)) {
    return 'rust'
  }

  // Check for other language indicators
  const languageIndicators: Array<{
    patterns: RegExp[]
    language: SupportedLanguage
  }> = [
    {
      patterns: [
        /import\s+(?:React|Vue|Angular)/,
        /(?:const|let|var)\s+\w+\s*=\s*(?:require|import)/,
        /export\s+(?:default|const|function)/,
      ],
      language: 'javascript',
    },
    {
      patterns: [
        /interface\s+\w+\s*\{/,
        /type\s+\w+\s*=/,
        /:\s*(?:string|number|boolean|void|any)\s*[;=)]/,
      ],
      language: 'typescript',
    },
    {
      patterns: [
        /def\s+\w+\s*\(/,
        /import\s+(?:os|sys|json|re)\b/,
        /from\s+\w+\s+import/,
        /if\s+__name__\s*==\s*['"]__main__['"]/,
      ],
      language: 'python',
    },
    {
      patterns: [
        /public\s+(?:class|interface|enum)/,
        /import\s+java\./,
        /System\.out\.println/,
      ],
      language: 'java',
    },
    {
      patterns: [
        /using\s+System/,
        /namespace\s+\w+/,
        /public\s+(?:class|interface)\s+\w+/,
      ],
      language: 'csharp',
    },
    {
      patterns: [/<\?php/, /\$\w+\s*=/, /function\s+\w+\s*\(.*\$/, /echo\s+/],
      language: 'php',
    },
    {
      patterns: [
        /package\s+main/,
        /import\s+\(/,
        /func\s+\w+\s*\(/,
        /fmt\.Print/,
      ],
      language: 'go',
    },
    {
      patterns: [
        /class\s+\w+\s*</,
        /def\s+\w+\s*$/,
        /require\s+['"]/,
        /puts\s+/,
      ],
      language: 'ruby',
    },
  ]

  for (const { patterns, language } of languageIndicators) {
    let matchCount = 0
    for (const pattern of patterns) {
      if (pattern.test(code)) {
        matchCount++
        if (matchCount >= 2) {
          return language
        }
      }
    }
  }

  return null
}

/**
 * Get framework for detected language
 */
export function detectFramework(
  code: string,
  language: SupportedLanguage
): string | null {
  switch (language) {
    case 'kotlin':
      return detectKotlinFramework(code)
    case 'swift':
      return detectSwiftFramework(code)
    case 'scala':
      return detectScalaFramework(code)
    case 'dart':
      return detectDartFramework(code).framework || null
    case 'vue':
      return detectVueContext(code).usesNuxt ? 'nuxt' : 'vue'
    case 'svelte':
      return detectSvelteContext(code).usesSvelteKit ? 'sveltekit' : 'svelte'
    case 'solidity':
      return detectSolidityContext(code).usesOpenZeppelin
        ? 'openzeppelin'
        : null
    case 'objective-c':
      const ctx = detectObjectiveCContext(code)
      return ctx.usesUIKit ? 'uikit' : ctx.usesAppKit ? 'appkit' : null
    case 'rust':
      return detectRustFramework(code)
    default:
      return null
  }
}

/**
 * Check if a language is supported
 */
export function isLanguageSupported(
  language: string
): language is SupportedLanguage {
  return SUPPORTED_LANGUAGES.includes(
    language.toLowerCase() as SupportedLanguage
  )
}
