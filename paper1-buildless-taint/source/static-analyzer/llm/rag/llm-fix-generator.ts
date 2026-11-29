/**
 * LLM-Powered Automated Fix Generator
 *
 * Uses DeepSeek LLM to generate context-aware, intelligent code fixes
 * that actually parse and understand the vulnerable code structure.
 *
 * Benefits over template-based fixes:
 * 1. Context-aware - understands variable names, code structure
 * 2. Language-appropriate - generates fixes in the correct language
 * 3. Complete - includes all necessary imports and error handling
 * 4. Validated - can be syntax-checked before application
 */

import { DeepSeekConfigManager } from '../../../../config/deepseek-config'
import { DeepSeekProvider } from '../../../deepseek-provider'
import { CVESimilarityResult } from '../types'
import { AutomatedFix } from './cve-fix-generator'
import {
  UNTRUSTED_DATA_RULE,
  wrapCveRecord,
  wrapUntrustedCode,
} from './grounding/prompt-isolation'

export interface LLMFixRequest {
  vulnerableCode: string
  language: string
  framework?: string
  cve: CVESimilarityResult
  vulnerabilityType: string
  context?: {
    fileName?: string
    lineNumbers?: { start: number; end: number }
    surroundingCode?: string
    /** Thin repo-idiom constraints for hybrid autofix */
    idiomBagSection?: string
  }
}

export interface LLMFixResult extends AutomatedFix {
  explanation: string
  testCases?: string[]
  securityChecklist?: string[]
}

/**
 * LLM-powered fix generator that produces context-aware, working code fixes
 */
export class LLMFixGenerator {
  private llmProvider: DeepSeekProvider

  constructor() {
    const config = DeepSeekConfigManager.getInstance().getConfig()
    this.llmProvider = new DeepSeekProvider(config)
  }

  /**
   * Generate a context-aware fix using LLM
   */
  async generateFix(request: LLMFixRequest): Promise<LLMFixResult | null> {
    try {
      console.log('[LLM Fix Generator] Generating fix for:', {
        language: request.language,
        vulnType: request.vulnerabilityType,
        cve: request.cve.id,
      })

      const prompt = this.buildFixPrompt(request)
      const response = await this.llmProvider.generateResponse({
        message: prompt,
        systemPrompt: this.getSystemPrompt(),
        temperature: 0.2, // Low temperature for consistent, focused fixes
        maxTokens: 2048,
      })

      const fixResult = this.parseFixResponse(response.content, request)

      if (!fixResult) {
        console.warn('[LLM Fix Generator] Failed to parse fix response')
        return null
      }

      console.log('[LLM Fix Generator] Successfully generated fix')
      return fixResult
    } catch (error) {
      console.error('[LLM Fix Generator] Error generating fix:', error)
      return null
    }
  }

  /**
   * Build the prompt for fix generation
   */
  private buildFixPrompt(request: LLMFixRequest): string {
    const {
      vulnerableCode,
      language,
      framework,
      cve,
      vulnerabilityType,
      context,
    } = request

    return `# Code Security Fix Request

## Vulnerability Information
- **CVE**: ${cve.id}
- **Type**: ${vulnerabilityType}
- **Description**:
${wrapCveRecord(cve.id, cve.description || '')}
- **CVSS Score**: ${cve.cvssScore}
- **Severity**: ${this.getSeverityLevel(cve.cvssScore)}

## Code Context
- **Language**: ${language}${framework ? `\n- **Framework**: ${framework}` : ''}${
      context?.fileName ? `\n- **File**: ${context.fileName}` : ''
    }${
      context?.lineNumbers
        ? `\n- **Lines**: ${context.lineNumbers.start}-${context.lineNumbers.end}`
        : ''
    }

## Vulnerable Code
${wrapUntrustedCode(vulnerableCode.trim())}

${
  context?.surroundingCode
    ? `## Surrounding Context
${wrapUntrustedCode(context.surroundingCode)}`
    : ''
}

${context?.idiomBagSection ? `${context.idiomBagSection}\n` : ''}
## Your Task
Generate a secure, production-ready fix for the above vulnerability. Your response MUST be in JSON format with the following structure:

\`\`\`json
{
  "fixedCode": "// The complete fixed code that replaces the vulnerable code",
  "explanation": "Clear explanation of what was vulnerable and how the fix addresses it",
  "steps": [
    "Step 1: Describe the first change",
    "Step 2: Describe the second change",
    "..."
  ],
  "requiredImports": ["import statements or dependencies needed"],
  "testCases": ["Test case 1", "Test case 2"],
  "securityChecklist": ["Security consideration 1", "Security consideration 2"]
}
\`\`\`

## Requirements
1. **Preserve Variable Names**: Use the exact variable names from the vulnerable code
2. **Maintain Code Structure**: Keep the same control flow unless changing it is necessary for security
3. **Language-Appropriate**: Generate code in ${language}, not any other language
4. **Complete Solution**: Include all necessary imports, error handling, and validation
5. **Production-Ready**: The code should be ready to use without modification
6. **No Placeholders**: Don't use placeholders like \`baseDir\` or \`safetyCheck()\` - implement everything
7. **Concrete Implementation**: If you need a base directory, derive it from the code or use a reasonable default

## Common Fixes by Vulnerability Type
${this.getVulnerabilityFixGuidance(vulnerabilityType, language)}

Generate the fix now in JSON format only.`
  }

  /**
   * System prompt for the LLM
   */
  private getSystemPrompt(): string {
    return `You are an expert security engineer and code reviewer specializing in automated vulnerability remediation. Your task is to generate secure, production-ready code fixes that:

1. Actually work when applied to the codebase
2. Use concrete implementations, never placeholders
3. Preserve the original code's variable names and structure
4. Are written in the correct programming language
5. Include all necessary imports and error handling
6. Follow security best practices for the specific vulnerability type
7. Can be directly copy-pasted to replace the vulnerable code
8. Import only modules that already appear in the untrusted code or project context. Do not invent package names.

${UNTRUSTED_DATA_RULE}

You must respond with valid JSON only. Do not include any text before or after the JSON object.`
  }

  /**
   * Get vulnerability-specific fix guidance
   */
  private getVulnerabilityFixGuidance(
    vulnType: string,
    language: string
  ): string {
    const vulnLower = vulnType.toLowerCase()

    if (vulnLower.includes('sql injection') || vulnLower.includes('sqli')) {
      return this.getSQLInjectionGuidance(language)
    }

    if (
      vulnLower.includes('xss') ||
      vulnLower.includes('cross-site scripting')
    ) {
      return this.getXSSGuidance(language)
    }

    if (
      vulnLower.includes('path traversal') ||
      vulnLower.includes('directory traversal')
    ) {
      return this.getPathTraversalGuidance(language)
    }

    if (
      vulnLower.includes('command injection') ||
      vulnLower.includes('code injection')
    ) {
      return this.getCommandInjectionGuidance(language)
    }

    if (
      vulnLower.includes('csrf') ||
      vulnLower.includes('cross-site request forgery')
    ) {
      return this.getCSRFGuidance(language)
    }

    return '- Follow OWASP secure coding guidelines\n- Validate and sanitize all user input\n- Use framework-provided security features'
  }

  /**
   * SQL Injection fix guidance
   */
  private getSQLInjectionGuidance(language: string): string {
    if (language === 'javascript' || language === 'typescript') {
      return `**SQL Injection Fix (JavaScript/TypeScript)**:
- Use parameterized queries with placeholders (?)
- For mysql2: \`db.query('SELECT * FROM users WHERE id = ?', [userId])\`
- For pg (PostgreSQL): \`pool.query('SELECT * FROM users WHERE id = $1', [userId])\`
- Never concatenate user input into SQL queries
- Use ORM methods (Sequelize, TypeORM, Prisma) when possible`
    }

    if (language === 'python') {
      return `**SQL Injection Fix (Python)**:
- Use parameterized queries with %s or named placeholders
- For mysql: \`cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))\`
- For psycopg2: \`cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))\`
- Use ORM methods (SQLAlchemy, Django ORM) when possible
- Never use f-strings or string concatenation for SQL`
    }

    if (language === 'java') {
      return `**SQL Injection Fix (Java)**:
- Use PreparedStatement with setString/setInt methods
- Example: \`PreparedStatement stmt = conn.prepareStatement("SELECT * FROM users WHERE id = ?"); stmt.setString(1, userId);\`
- Use JPA/Hibernate named queries when possible
- Never concatenate user input into SQL strings`
    }

    return '- Use parameterized queries\n- Never concatenate user input into SQL\n- Validate input types'
  }

  /**
   * XSS fix guidance
   */
  private getXSSGuidance(language: string): string {
    if (language === 'javascript' || language === 'typescript') {
      return `**XSS Fix (JavaScript/TypeScript)**:
- Escape HTML entities: \`const escapeHtml = str => str.replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#x27;'}[m]))\`
- Use textContent instead of innerHTML when possible
- For React: JSX automatically escapes
- For template literals in HTML: Use DOMPurify or escape functions
- Set Content-Security-Policy headers`
    }

    if (language === 'python') {
      return `**XSS Fix (Python)**:
- Use template auto-escaping (Jinja2, Django templates)
- Import: \`from markupsafe import escape\` and use \`escape(user_input)\`
- For Flask: \`{{ user_input | e }}\` in templates
- For Django: Auto-escaping is enabled by default
- Set Content-Security-Policy headers in middleware`
    }

    return '- Escape all user input before rendering in HTML\n- Use framework auto-escaping features\n- Implement Content-Security-Policy'
  }

  /**
   * Path Traversal fix guidance
   */
  private getPathTraversalGuidance(language: string): string {
    if (language === 'javascript' || language === 'typescript') {
      return `**Path Traversal Fix (JavaScript/TypeScript)**:
- Use path.normalize() and path.resolve() to normalize paths
- Validate path is within allowed directory:
  \`const safePath = path.resolve(baseDir, userInput);\`
  \`if (!safePath.startsWith(path.resolve(baseDir))) throw new Error('Invalid path');\`
- Whitelist allowed file names or use UUIDs
- Reject paths containing '../' or absolute paths
- Use path.basename() to strip directory components`
    }

    if (language === 'python') {
      return `**Path Traversal Fix (Python)**:
- Use os.path.normpath() and os.path.realpath() to normalize paths
- Validate path is within allowed directory:
  \`safe_path = os.path.realpath(os.path.join(base_dir, user_input))\`
  \`if not safe_path.startswith(os.path.realpath(base_dir)): raise ValueError('Invalid path')\`
- Use pathlib.Path().resolve() for safer path operations
- Whitelist allowed file names
- Reject paths containing '../'`
    }

    return '- Normalize and validate all file paths\n- Check path is within allowed directory\n- Reject relative path components'
  }

  /**
   * Command Injection fix guidance
   */
  private getCommandInjectionGuidance(language: string): string {
    if (language === 'javascript' || language === 'typescript') {
      return `**Command Injection Fix (JavaScript/TypeScript)**:
- Use spawn() or execFile() with array arguments instead of exec()
- Good: \`spawn('ls', ['-la', userDir])\`
- Bad: \`exec(\`ls -la \${userDir}\`)\`
- Validate input against whitelist
- Use shell: false option
- Escape shell metacharacters if shell is necessary`
    }

    if (language === 'python') {
      return `**Command Injection Fix (Python)**:
- Use subprocess.run() with list arguments, not shell=True
- Good: \`subprocess.run(['ls', '-la', user_dir])\`
- Bad: \`subprocess.run(f'ls -la {user_dir}', shell=True)\`
- Use shlex.quote() to escape if shell is necessary
- Validate input against whitelist
- Never use os.system() with user input`
    }

    return '- Use array-based command execution\n- Never use shell=True or shell mode\n- Validate input against whitelist'
  }

  /**
   * CSRF fix guidance
   */
  private getCSRFGuidance(language: string): string {
    if (language === 'javascript' || language === 'typescript') {
      return `**CSRF Fix (JavaScript/TypeScript)**:
- Use csurf middleware for Express
- Generate and validate CSRF tokens
- Include token in forms: \`<input type="hidden" name="_csrf" value="<%= csrfToken %>">\`
- Check SameSite cookie attribute
- Validate Origin and Referer headers`
    }

    if (language === 'python') {
      return `**CSRF Fix (Python)**:
- Use framework CSRF protection (Flask-WTF, Django middleware)
- Flask: Use CSRFProtect extension
- Django: Ensure django.middleware.csrf.CsrfViewMiddleware is enabled
- Include {% csrf_token %} in forms
- Check SameSite cookie attribute`
    }

    return '- Enable framework CSRF protection\n- Use CSRF tokens in state-changing operations\n- Validate Origin header'
  }

  /**
   * Parse the LLM response and extract fix
   */
  private parseFixResponse(
    content: string,
    request: LLMFixRequest
  ): LLMFixResult | null {
    try {
      // Extract JSON from markdown code blocks if present
      let jsonStr = content.trim()
      const jsonMatch = jsonStr.match(/```(?:json)?\s*\n?([\s\S]*?)\n?```/)
      if (jsonMatch) {
        jsonStr = jsonMatch[1].trim()
      }

      const parsed = JSON.parse(jsonStr)

      // Validate required fields
      if (
        !parsed.fixedCode ||
        !parsed.explanation ||
        !Array.isArray(parsed.steps)
      ) {
        console.warn('[LLM Fix Generator] Invalid response structure:', parsed)
        return null
      }

      // Generate diff
      const diff = this.generateDiff(request.vulnerableCode, parsed.fixedCode)

      return {
        vulnerablePattern: request.vulnerableCode,
        fixedCode: parsed.fixedCode,
        diff,
        steps: parsed.steps,
        cveReference: request.cve.id,
        confidence: request.cve.similarity * 0.9, // Slightly lower confidence for LLM-generated fixes
        framework: request.framework,
        requiredImports: parsed.requiredImports || [],
        migrationNotes: parsed.migrationNotes || [],
        explanation: parsed.explanation,
        testCases: parsed.testCases,
        securityChecklist: parsed.securityChecklist,
      }
    } catch (error) {
      console.error('[LLM Fix Generator] Failed to parse LLM response:', error)
      console.error('[LLM Fix Generator] Raw content:', content)
      return null
    }
  }

  /**
   * Generate unified diff
   */
  private generateDiff(original: string, fixed: string): string {
    const originalLines = original.split('\n')
    const fixedLines = fixed.split('\n')

    const diff: string[] = ['--- vulnerable.code', '+++ fixed.code']

    const maxLines = Math.max(originalLines.length, fixedLines.length)
    let addedCount = 0
    let removedCount = 0

    diff.push(`@@ -1,${originalLines.length} +1,${fixedLines.length} @@`)

    for (let i = 0; i < maxLines; i++) {
      if (i < originalLines.length) {
        diff.push(`- ${originalLines[i]}`)
        removedCount++
      }
      if (i < fixedLines.length) {
        diff.push(`+ ${fixedLines[i]}`)
        addedCount++
      }
    }

    return diff.join('\n')
  }

  /**
   * Get severity level from CVSS score
   */
  private getSeverityLevel(cvssScore: number): string {
    if (cvssScore >= 9.0) return 'Critical'
    if (cvssScore >= 7.0) return 'High'
    if (cvssScore >= 4.0) return 'Medium'
    return 'Low'
  }
}
