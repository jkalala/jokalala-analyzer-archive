/**
 * Recommendation Generator for Security Issues
 *
 * Generates context-specific, actionable recommendations with code examples
 * and references to security documentation.
 */

import { CWECategory, EnhancedSecurityIssue, ExecutionContext } from '../types'

/**
 * Recommendation template with code examples
 */
export interface RecommendationTemplate {
  title: string
  description: string
  codeExamples: CodeExample[]
  references: SecurityReference[]
  priority: 'immediate' | 'high' | 'medium' | 'low'
}

/**
 * Code example for remediation
 */
export interface CodeExample {
  language: string
  vulnerable: string
  secure: string
  explanation: string
}

/**
 * Security documentation reference
 */
export interface SecurityReference {
  title: string
  url: string
  type: 'documentation' | 'guide' | 'standard' | 'tool'
}

/**
 * Generates actionable recommendations for security issues
 */
export class RecommendationGenerator {
  private contextRecommendations: Map<ExecutionContext, RecommendationTemplate>
  private cweRecommendations: Map<string, RecommendationTemplate>
  private categoryRecommendations: Map<CWECategory, RecommendationTemplate>

  constructor() {
    this.contextRecommendations = new Map()
    this.cweRecommendations = new Map()
    this.categoryRecommendations = new Map()
    this.initializeRecommendations()
  }

  /**
   * Generates a comprehensive recommendation for a security issue
   */
  public generateRecommendation(issue: EnhancedSecurityIssue): string {
    const template = this.getRecommendationTemplate(issue)

    if (!template) {
      return this.generateGenericRecommendation(issue)
    }

    return this.formatRecommendation(template, issue)
  }

  /**
   * Gets a detailed recommendation template for an issue
   */
  public getDetailedRecommendation(
    issue: EnhancedSecurityIssue
  ): RecommendationTemplate | null {
    return this.getRecommendationTemplate(issue)
  }

  /**
   * Gets code examples for fixing an issue
   */
  public getCodeExamples(issue: EnhancedSecurityIssue): CodeExample[] {
    const template = this.getRecommendationTemplate(issue)
    return template?.codeExamples || []
  }

  /**
   * Gets security references for an issue
   */
  public getSecurityReferences(
    issue: EnhancedSecurityIssue
  ): SecurityReference[] {
    const template = this.getRecommendationTemplate(issue)
    return template?.references || []
  }

  /**
   * Gets the appropriate recommendation template for an issue
   */
  private getRecommendationTemplate(
    issue: EnhancedSecurityIssue
  ): RecommendationTemplate | null {
    // Try CWE-specific recommendation first
    if (issue.cweId && this.cweRecommendations.has(issue.cweId)) {
      return this.cweRecommendations.get(issue.cweId)!
    }

    // Try context-specific recommendation
    if (issue.context && this.contextRecommendations.has(issue.context)) {
      return this.contextRecommendations.get(issue.context)!
    }

    // Try category-based recommendation
    const category = this.getCategoryFromType(issue.type)
    if (category && this.categoryRecommendations.has(category)) {
      return this.categoryRecommendations.get(category)!
    }

    return null
  }

  /**
   * Formats a recommendation template into a readable string
   */
  private formatRecommendation(
    template: RecommendationTemplate,
    issue: EnhancedSecurityIssue
  ): string {
    let recommendation = `${template.title}\n\n${template.description}\n\n`

    // Add code examples
    if (template.codeExamples.length > 0) {
      recommendation += 'Code Examples:\n\n'
      template.codeExamples.forEach((example, index) => {
        recommendation += `Example ${index + 1} (${example.language}):\n`
        recommendation += `Vulnerable:\n${example.vulnerable}\n\n`
        recommendation += `Secure:\n${example.secure}\n\n`
        recommendation += `${example.explanation}\n\n`
      })
    }

    // Add references
    if (template.references.length > 0) {
      recommendation += 'References:\n'
      template.references.forEach(ref => {
        recommendation += `- ${ref.title}: ${ref.url}\n`
      })
    }

    return recommendation
  }

  /**
   * Generates a generic recommendation when no specific template exists
   */
  private generateGenericRecommendation(issue: EnhancedSecurityIssue): string {
    let recommendation = `Security Issue: ${issue.description}\n\n`

    recommendation += 'General Recommendations:\n'
    recommendation += '1. Validate and sanitize all user input\n'
    recommendation += '2. Use security libraries and frameworks\n'
    recommendation += '3. Follow the principle of least privilege\n'
    recommendation += '4. Keep dependencies up to date\n\n'

    if (issue.cweId) {
      recommendation += `For more information, see: https://cwe.mitre.org/data/definitions/${issue.cweId.replace('CWE-', '')}.html\n`
    }

    return recommendation
  }

  /**
   * Gets the category from issue type
   */
  private getCategoryFromType(type: string): CWECategory | null {
    const typeMap: Record<string, CWECategory> = {
      xss: 'injection',
      sql_injection: 'injection',
      command_injection: 'injection',
      path_traversal: 'file',
      hardcoded_credentials: 'configuration',
      weak_crypto: 'cryptography',
      csrf: 'authentication',
      insecure_deserialization: 'data_exposure',
    }

    return typeMap[type] || null
  }

  /**
   * Initializes all recommendation templates
   */
  private initializeRecommendations(): void {
    this.initializeContextRecommendations()
    this.initializeCWERecommendations()
    this.initializeCategoryRecommendations()
  }

  /**
   * Initializes context-specific recommendations
   */
  private initializeContextRecommendations(): void {
    // HTML Content Context
    this.contextRecommendations.set('html_content', {
      title: 'HTML Content Injection Prevention',
      description:
        'User input is being inserted into HTML content without proper encoding. This can lead to Cross-Site Scripting (XSS) attacks.',
      codeExamples: [
        {
          language: 'JavaScript',
          vulnerable: `// Vulnerable
element.innerHTML = userInput;`,
          secure: `// Secure
element.textContent = userInput;
// Or use a sanitization library
element.innerHTML = DOMPurify.sanitize(userInput);`,
          explanation:
            'Use textContent instead of innerHTML, or sanitize with DOMPurify before inserting.',
        },
        {
          language: 'Python',
          vulnerable: `# Vulnerable
return f"<div>{user_input}</div>"`,
          secure: `# Secure
from html import escape
return f"<div>{escape(user_input)}</div>"`,
          explanation: 'Use html.escape() to encode HTML entities.',
        },
      ],
      references: [
        {
          title: 'OWASP XSS Prevention Cheat Sheet',
          url: 'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
          type: 'guide',
        },
        {
          title: 'DOMPurify Library',
          url: 'https://github.com/cure53/DOMPurify',
          type: 'tool',
        },
      ],
      priority: 'immediate',
    })

    // SQL Context
    this.contextRecommendations.set('sql', {
      title: 'SQL Injection Prevention',
      description:
        'User input is being concatenated into SQL queries. This can lead to SQL injection attacks.',
      codeExamples: [
        {
          language: 'JavaScript',
          vulnerable: `// Vulnerable
const query = "SELECT * FROM users WHERE id = " + userId;
db.query(query);`,
          secure: `// Secure
const query = "SELECT * FROM users WHERE id = ?";
db.query(query, [userId]);`,
          explanation: 'Use parameterized queries with placeholders.',
        },
        {
          language: 'Python',
          vulnerable: `# Vulnerable
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")`,
          secure: `# Secure
cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))`,
          explanation: 'Use parameterized queries with parameter binding.',
        },
      ],
      references: [
        {
          title: 'OWASP SQL Injection Prevention Cheat Sheet',
          url: 'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
          type: 'guide',
        },
      ],
      priority: 'immediate',
    })

    // Shell Context
    this.contextRecommendations.set('shell', {
      title: 'Command Injection Prevention',
      description:
        'User input is being used in shell commands. This can lead to command injection attacks.',
      codeExamples: [
        {
          language: 'JavaScript',
          vulnerable: `// Vulnerable
exec(\`ping \${hostname}\`);`,
          secure: `// Secure
execFile('ping', [hostname]);
// Or validate input
const safeHostname = hostname.replace(/[^a-zA-Z0-9.-]/g, '');
exec(\`ping \${safeHostname}\`);`,
          explanation:
            'Use execFile with array arguments or validate input strictly.',
        },
        {
          language: 'Python',
          vulnerable: `# Vulnerable
os.system(f"ping {hostname}")`,
          secure: `# Secure
import subprocess
subprocess.run(['ping', hostname])
# Or use shlex.quote
import shlex
os.system(f"ping {shlex.quote(hostname)}")`,
          explanation:
            'Use subprocess with list arguments or shlex.quote for escaping.',
        },
      ],
      references: [
        {
          title: 'OWASP Command Injection',
          url: 'https://owasp.org/www-community/attacks/Command_Injection',
          type: 'documentation',
        },
      ],
      priority: 'immediate',
    })

    // JavaScript Context
    this.contextRecommendations.set('javascript', {
      title: 'JavaScript Injection Prevention',
      description:
        'User input is being inserted into JavaScript code. This can lead to code injection.',
      codeExamples: [
        {
          language: 'JavaScript',
          vulnerable: `// Vulnerable
eval("var x = '" + userInput + "'");`,
          secure: `// Secure
const x = JSON.parse(JSON.stringify(userInput));
// Or avoid eval entirely
const x = userInput;`,
          explanation:
            'Never use eval with user input. Use JSON.stringify for safe serialization.',
        },
      ],
      references: [
        {
          title: 'MDN - eval() Security',
          url: 'https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/eval#never_use_eval!',
          type: 'documentation',
        },
      ],
      priority: 'immediate',
    })

    // File Path Context
    this.contextRecommendations.set('file_path', {
      title: 'Path Traversal Prevention',
      description:
        'User input is being used in file paths. This can lead to path traversal attacks.',
      codeExamples: [
        {
          language: 'JavaScript',
          vulnerable: `// Vulnerable
fs.readFile('./uploads/' + filename);`,
          secure: `// Secure
const path = require('path');
const safePath = path.join('./uploads', path.basename(filename));
if (!safePath.startsWith('./uploads')) {
  throw new Error('Invalid path');
}
fs.readFile(safePath);`,
          explanation: 'Use path.basename() and validate the resolved path.',
        },
        {
          language: 'Python',
          vulnerable: `# Vulnerable
open(f"./uploads/{filename}")`,
          secure: `# Secure
import os
safe_path = os.path.join('./uploads', os.path.basename(filename))
if not os.path.realpath(safe_path).startswith(os.path.realpath('./uploads')):
    raise ValueError('Invalid path')
open(safe_path)`,
          explanation: 'Use os.path.basename() and validate with realpath().',
        },
      ],
      references: [
        {
          title: 'OWASP Path Traversal',
          url: 'https://owasp.org/www-community/attacks/Path_Traversal',
          type: 'documentation',
        },
      ],
      priority: 'high',
    })
  }

  /**
   * Initializes CWE-specific recommendations
   */
  private initializeCWERecommendations(): void {
    // CWE-79: Cross-Site Scripting
    this.cweRecommendations.set('CWE-79', {
      title: 'Cross-Site Scripting (XSS) Prevention',
      description:
        'Untrusted data is being rendered in a web page without proper encoding, allowing attackers to inject malicious scripts.',
      codeExamples: [
        {
          language: 'JavaScript/React',
          vulnerable: `// Vulnerable
<div dangerouslySetInnerHTML={{__html: userInput}} />`,
          secure: `// Secure
<div>{userInput}</div>
// Or sanitize first
import DOMPurify from 'dompurify';
<div dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(userInput)}} />`,
          explanation:
            'React escapes content by default. Only use dangerouslySetInnerHTML with sanitized content.',
        },
      ],
      references: [
        {
          title: 'CWE-79: Cross-site Scripting',
          url: 'https://cwe.mitre.org/data/definitions/79.html',
          type: 'standard',
        },
        {
          title: 'OWASP XSS Prevention',
          url: 'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
          type: 'guide',
        },
      ],
      priority: 'immediate',
    })

    // CWE-89: SQL Injection
    this.cweRecommendations.set('CWE-89', {
      title: 'SQL Injection Prevention',
      description:
        'SQL queries are being constructed with untrusted data, allowing attackers to manipulate database operations.',
      codeExamples: [
        {
          language: 'JavaScript/TypeScript',
          vulnerable: `// Vulnerable
const query = \`SELECT * FROM users WHERE email = '\${email}'\`;
await db.query(query);`,
          secure: `// Secure - Parameterized Query
const query = 'SELECT * FROM users WHERE email = $1';
await db.query(query, [email]);

// Secure - ORM
const user = await User.findOne({ where: { email } });`,
          explanation:
            'Always use parameterized queries or ORMs that handle escaping automatically.',
        },
      ],
      references: [
        {
          title: 'CWE-89: SQL Injection',
          url: 'https://cwe.mitre.org/data/definitions/89.html',
          type: 'standard',
        },
        {
          title: 'OWASP SQL Injection Prevention',
          url: 'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
          type: 'guide',
        },
      ],
      priority: 'immediate',
    })

    // CWE-78: OS Command Injection
    this.cweRecommendations.set('CWE-78', {
      title: 'OS Command Injection Prevention',
      description:
        'System commands are being executed with untrusted data, allowing attackers to execute arbitrary commands.',
      codeExamples: [
        {
          language: 'Node.js',
          vulnerable: `// Vulnerable
const { exec } = require('child_process');
exec(\`convert \${filename} output.pdf\`);`,
          secure: `// Secure
const { execFile } = require('child_process');
execFile('convert', [filename, 'output.pdf']);

// Or validate strictly
const safeFilename = filename.replace(/[^a-zA-Z0-9._-]/g, '');
execFile('convert', [safeFilename, 'output.pdf']);`,
          explanation:
            'Use execFile with array arguments to prevent shell interpretation.',
        },
      ],
      references: [
        {
          title: 'CWE-78: OS Command Injection',
          url: 'https://cwe.mitre.org/data/definitions/78.html',
          type: 'standard',
        },
      ],
      priority: 'immediate',
    })

    // CWE-22: Path Traversal
    this.cweRecommendations.set('CWE-22', {
      title: 'Path Traversal Prevention',
      description:
        'File paths are being constructed with untrusted data, allowing attackers to access files outside the intended directory.',
      codeExamples: [
        {
          language: 'Node.js',
          vulnerable: `// Vulnerable
const filePath = path.join(uploadDir, req.query.filename);
fs.readFile(filePath);`,
          secure: `// Secure
const filename = path.basename(req.query.filename);
const filePath = path.join(uploadDir, filename);
const realPath = fs.realpathSync(filePath);
if (!realPath.startsWith(uploadDir)) {
  throw new Error('Access denied');
}
fs.readFile(realPath);`,
          explanation:
            'Use path.basename() and validate the resolved path stays within bounds.',
        },
      ],
      references: [
        {
          title: 'CWE-22: Path Traversal',
          url: 'https://cwe.mitre.org/data/definitions/22.html',
          type: 'standard',
        },
      ],
      priority: 'high',
    })

    // CWE-798: Hardcoded Credentials
    this.cweRecommendations.set('CWE-798', {
      title: 'Hardcoded Credentials Removal',
      description:
        'Credentials are hardcoded in the source code, making them accessible to anyone with code access.',
      codeExamples: [
        {
          language: 'JavaScript',
          vulnerable: `// Vulnerable
const password = 'MySecretPassword123';
const apiKey = 'sk_live_abc123xyz';`,
          secure: `// Secure
const password = process.env.DB_PASSWORD;
const apiKey = process.env.API_KEY;

// Use a secrets manager
const { SecretManagerServiceClient } = require('@google-cloud/secret-manager');
const client = new SecretManagerServiceClient();
const [version] = await client.accessSecretVersion({ name: secretName });
const apiKey = version.payload.data.toString();`,
          explanation:
            'Store credentials in environment variables or a secrets manager.',
        },
      ],
      references: [
        {
          title: 'CWE-798: Hardcoded Credentials',
          url: 'https://cwe.mitre.org/data/definitions/798.html',
          type: 'standard',
        },
        {
          title: 'OWASP Secrets Management',
          url: 'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
          type: 'guide',
        },
      ],
      priority: 'high',
    })

    // CWE-327: Weak Cryptography
    this.cweRecommendations.set('CWE-327', {
      title: 'Strong Cryptography Implementation',
      description:
        'Weak or broken cryptographic algorithms are being used, making data vulnerable to attacks.',
      codeExamples: [
        {
          language: 'JavaScript',
          vulnerable: `// Vulnerable
const crypto = require('crypto');
const hash = crypto.createHash('md5').update(password).digest('hex');`,
          secure: `// Secure
const crypto = require('crypto');
const bcrypt = require('bcrypt');

// For passwords
const hash = await bcrypt.hash(password, 10);

// For general hashing
const hash = crypto.createHash('sha256').update(data).digest('hex');`,
          explanation:
            'Use bcrypt for passwords and SHA-256 or stronger for general hashing.',
        },
      ],
      references: [
        {
          title: 'CWE-327: Broken or Risky Crypto',
          url: 'https://cwe.mitre.org/data/definitions/327.html',
          type: 'standard',
        },
        {
          title: 'OWASP Cryptographic Storage',
          url: 'https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html',
          type: 'guide',
        },
      ],
      priority: 'high',
    })
  }

  /**
   * Initializes category-based recommendations
   */
  private initializeCategoryRecommendations(): void {
    this.categoryRecommendations.set('injection', {
      title: 'Injection Attack Prevention',
      description:
        'Untrusted data is being used in a context where it can be interpreted as code or commands.',
      codeExamples: [
        {
          language: 'General',
          vulnerable: `// Vulnerable pattern
operation(untrustedData)`,
          secure: `// Secure pattern
operation(sanitize(untrustedData))
// Or use parameterized/prepared statements
operation(?, [untrustedData])`,
          explanation: 'Always sanitize input or use parameterized operations.',
        },
      ],
      references: [
        {
          title: 'OWASP Injection Flaws',
          url: 'https://owasp.org/www-community/Injection_Flaws',
          type: 'documentation',
        },
      ],
      priority: 'immediate',
    })

    this.categoryRecommendations.set('authentication', {
      title: 'Authentication Security',
      description:
        'Authentication mechanisms may be weak or improperly implemented.',
      codeExamples: [
        {
          language: 'JavaScript',
          vulnerable: `// Vulnerable
if (password === storedPassword) {
  // login
}`,
          secure: `// Secure
const bcrypt = require('bcrypt');
const match = await bcrypt.compare(password, storedHash);
if (match) {
  // login with session/JWT
}`,
          explanation:
            'Use proper password hashing and secure session management.',
        },
      ],
      references: [
        {
          title: 'OWASP Authentication Cheat Sheet',
          url: 'https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html',
          type: 'guide',
        },
      ],
      priority: 'high',
    })

    this.categoryRecommendations.set('configuration', {
      title: 'Secure Configuration',
      description: 'Security-sensitive configuration may be weak or exposed.',
      codeExamples: [
        {
          language: 'JavaScript',
          vulnerable: `// Vulnerable
const config = {
  secret: 'hardcoded-secret',
  debug: true
};`,
          secure: `// Secure
const config = {
  secret: process.env.SECRET_KEY,
  debug: process.env.NODE_ENV !== 'production'
};`,
          explanation:
            'Use environment variables and disable debug mode in production.',
        },
      ],
      references: [
        {
          title: 'OWASP Secure Configuration',
          url: 'https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration',
          type: 'documentation',
        },
      ],
      priority: 'medium',
    })
  }
}

// Export singleton instance
export const recommendationGenerator = new RecommendationGenerator()
