/**
 * Language-Aware Remediation Service
 *
 * Provides language-specific code fixes for security vulnerabilities.
 * Addresses the critical issue from expert audit: "Language Mismatch in Fixes"
 *
 * Key Features:
 * - Detects source code language
 * - Provides fixes in the SAME language as the vulnerable code
 * - Supports Python, JavaScript, TypeScript, Java, PHP, Go, Ruby, C#
 * - Framework-aware fixes (Flask, Express, Spring, Laravel, etc.)
 */

export interface LanguageAwareFix {
  language: string
  framework?: string
  vulnerableCode: string
  fixedCode: string
  explanation: string
  imports: string[]
  verificationTest: string
}

export interface RemediationContext {
  language: string
  framework?: string
  vulnerabilityType: string
  cweId?: string
  code: string
  line: number
}

/** Exact CWE id match — `includes('79')` falsely hits CWE-798. */
function cweIs(cweRaw: string, id: string): boolean {
  const digits = String(cweRaw || '')
    .replace(/^cwe-?/i, '')
    .replace(/\D/g, '')
  return digits === String(id)
}

function cweIsAny(cweRaw: string, ids: string[]): boolean {
  return ids.some(id => cweIs(cweRaw, id))
}

/**
 * Language-Aware Remediation Generator
 */
export class LanguageAwareRemediationService {
  /**
   * Generate language-specific fix for a vulnerability
   */
  generateFix(context: RemediationContext): LanguageAwareFix | null {
    const language = context.language.toLowerCase()
    const vulnType = context.vulnerabilityType.toLowerCase()
    const cwe = context.cweId || ''

    // Route carefully: generic "injection" must not steal command/code injection
    const isSql =
      vulnType.includes('sql') ||
      cweIs(cwe, '89') ||
      (vulnType.includes('injection') &&
        !vulnType.includes('command') &&
        !vulnType.includes('code') &&
        !vulnType.includes('os') &&
        !cweIsAny(cwe, ['78', '94', '95']))

    if (isSql) {
      return this.generateSQLInjectionFix(context)
    }

    if (
      vulnType.includes('xss') ||
      vulnType.includes('cross-site') ||
      cweIs(cwe, '79')
    ) {
      return this.generateXSSFix(context)
    }

    if (
      vulnType.includes('command') ||
      vulnType.includes('os_command') ||
      cweIsAny(cwe, ['78', '77'])
    ) {
      return this.generateCommandInjectionFix(context)
    }

    if (
      vulnType.includes('path') ||
      vulnType.includes('traversal') ||
      cweIs(cwe, '22')
    ) {
      return this.generatePathTraversalFix(context)
    }

    if (vulnType.includes('csrf') || cweIs(cwe, '352')) {
      return this.generateCSRFFix(context)
    }

    if (vulnType.includes('timing') || cweIs(cwe, '208')) {
      return this.generateTimingAttackFix(context)
    }

    if (
      vulnType.includes('missing_authentication') ||
      vulnType.includes('authentication') ||
      cweIsAny(cwe, ['306', '287'])
    ) {
      return this.generateMissingAuthenticationFix(context)
    }

    if (
      vulnType.includes('missing_authorization') ||
      vulnType.includes('authorization') ||
      cweIsAny(cwe, ['862', '863'])
    ) {
      return this.generateMissingAuthorizationFix(context)
    }

    if (
      vulnType.includes('idor') ||
      vulnType.includes('insecure direct object') ||
      vulnType.includes('bola') ||
      vulnType.includes('broken object level') ||
      cweIs(cwe, '639')
    ) {
      return this.generateIDORFix(context)
    }

    if (
      vulnType.includes('session fixation') ||
      vulnType.includes('weak_session') ||
      cweIs(cwe, '384') ||
      (vulnType.includes('session') &&
        (vulnType.includes('fixation') || vulnType.includes('weak')))
    ) {
      return this.generateWeakSessionFix(context)
    }

    if (
      vulnType.includes('hardcoded') ||
      vulnType.includes('secret') ||
      vulnType.includes('credential') ||
      vulnType.includes('api_key') ||
      vulnType.includes('apikey') ||
      cweIsAny(cwe, ['798', '259', '321'])
    ) {
      return this.generateHardcodedSecretFix(context)
    }

    if (
      vulnType.includes('weak crypt') ||
      vulnType.includes('weak_hash') ||
      vulnType.includes('insecure random') ||
      vulnType.includes('md5') ||
      vulnType.includes('sha1') ||
      cweIsAny(cwe, ['327', '328', '330', '916'])
    ) {
      return this.generateWeakCryptoFix(context)
    }

    if (
      vulnType.includes('xxe') ||
      vulnType.includes('xml external') ||
      cweIs(cwe, '611')
    ) {
      return this.generateXXEFix(context)
    }

    if (
      vulnType.includes('open redirect') ||
      vulnType.includes('unvalidated redirect') ||
      cweIs(cwe, '601')
    ) {
      return this.generateOpenRedirectFix(context)
    }

    if (
      vulnType.includes('deserial') ||
      vulnType.includes('pickle') ||
      vulnType.includes('unserialize') ||
      vulnType.includes('yaml.load') ||
      cweIs(cwe, '502')
    ) {
      return this.generateDeserializationFix(context)
    }

    if (
      vulnType.includes('ssrf') ||
      vulnType.includes('server-side request') ||
      vulnType.includes('server side request') ||
      cweIs(cwe, '918')
    ) {
      return this.generateSSRFFix(context)
    }

    // Unknown type — do not emit a stub "// Generic security fix"
    void language
    return null
  }

  /**
   * SQL Injection fixes - language-specific
   */
  private generateSQLInjectionFix(
    context: RemediationContext
  ): LanguageAwareFix {
    const { language, framework, code } = context

    switch (language) {
      case 'python':
        return this.getPythonSQLFix(code, framework)
      case 'javascript':
      case 'typescript':
        return this.getJavaScriptSQLFix(code, framework)
      case 'java':
        return this.getJavaSQLFix(code, framework)
      case 'php':
        return this.getPHPSQLFix(code, framework)
      case 'go':
        return this.getGoSQLFix(code, framework)
      case 'ruby':
        return this.getRubySQLFix(code, framework)
      case 'csharp':
        return this.getCSharpSQLFix(code, framework)
      default:
        return this.getGenericSQLFix(language, code)
    }
  }

  /**
   * Python SQL Injection Fix
   */
  private getPythonSQLFix(code: string, framework?: string): LanguageAwareFix {
    // Detect if using SQLAlchemy, Django ORM, or raw SQL
    if (framework === 'django' || code.includes('django')) {
      return {
        language: 'python',
        framework: 'django',
        vulnerableCode: code.trim(),
        fixedCode: `# Use Django ORM parameterized queries
from django.db import connection

# SECURE: Use parameterized query
with connection.cursor() as cursor:
    cursor.execute(
        "SELECT * FROM users WHERE name LIKE %s",
        [f"%{name}%"]
    )
    results = cursor.fetchall()`,
        explanation:
          'Django ORM automatically escapes parameters when using %s placeholders',
        imports: ['from django.db import connection'],
        verificationTest: `# Test SQL injection prevention
def test_sql_injection_prevented():
    malicious_input = "'; DROP TABLE users; --"
    # This should NOT execute the DROP TABLE
    results = User.objects.filter(name__icontains=malicious_input)
    assert len(results) == 0  # No results, table still exists`,
      }
    }

    if (code.includes('sqlalchemy') || framework === 'sqlalchemy') {
      return {
        language: 'python',
        framework: 'sqlalchemy',
        vulnerableCode: code.trim(),
        fixedCode: `# Use SQLAlchemy parameterized queries
from sqlalchemy import text

# SECURE: Use bound parameters
query = text("SELECT * FROM users WHERE name LIKE :name")
results = db.execute(query, {"name": f"%{name}%"})`,
        explanation:
          'SQLAlchemy text() with bound parameters prevents SQL injection',
        imports: ['from sqlalchemy import text'],
        verificationTest: `# Test SQL injection prevention
def test_sql_injection_prevented():
    malicious_input = "'; DROP TABLE users; --"
    query = text("SELECT * FROM users WHERE name LIKE :name")
    results = db.execute(query, {"name": f"%{malicious_input}%"})
    # Query executes safely, no tables dropped
    assert results is not None`,
      }
    }

    // Default Python fix (raw SQL with parameterization)
    return {
      language: 'python',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `# Use parameterized queries with placeholders
import sqlite3

# SECURE: Use ? placeholders for parameters
cursor.execute(
    "SELECT * FROM users WHERE name LIKE ?",
    (f"%{name}%",)
)
results = cursor.fetchall()`,
      explanation:
        'Use ? placeholders and pass parameters as tuple to prevent SQL injection',
      imports: ['import sqlite3'],
      verificationTest: `# Test SQL injection prevention
def test_sql_injection_prevented():
    malicious_input = "'; DROP TABLE users; --"
    cursor.execute(
        "SELECT * FROM users WHERE name LIKE ?",
        (f"%{malicious_input}%",)
    )
    results = cursor.fetchall()
    # Query executes safely, no tables dropped
    assert results is not None`,
    }
  }

  /**
   * JavaScript/TypeScript SQL Injection Fix
   */
  private getJavaScriptSQLFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    if (framework === 'sequelize' || code.includes('sequelize')) {
      return {
        language: 'javascript',
        framework: 'sequelize',
        vulnerableCode: code.trim(),
        fixedCode: `// Use Sequelize parameterized queries
const { Op } = require('sequelize');

// SECURE: Use Sequelize query with replacements
const results = await User.findAll({
  where: {
    name: {
      [Op.like]: \`%\${name}%\`
    }
  }
});`,
        explanation:
          'Sequelize ORM automatically escapes parameters and prevents SQL injection',
        imports: ["const { Op } = require('sequelize');"],
        verificationTest: `// Test SQL injection prevention
test('SQL injection prevented', async () => {
  const maliciousInput = "'; DROP TABLE users; --";
  const results = await User.findAll({
    where: { name: { [Op.like]: \`%\${maliciousInput}%\` } }
  });
  // Query executes safely, no tables dropped
  expect(results).toBeDefined();
});`,
      }
    }

    // Default Node.js fix (pg, mysql2, etc.)
    return {
      language: 'javascript',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// Use parameterized queries with placeholders
const { Pool } = require('pg');
const pool = new Pool();

// SECURE: Use $1, $2 placeholders for parameters
const query = 'SELECT * FROM users WHERE name LIKE $1';
const values = [\`%\${name}%\`];
const result = await pool.query(query, values);`,
      explanation:
        'Use parameterized queries with $1, $2 placeholders to prevent SQL injection',
      imports: ["const { Pool } = require('pg');"],
      verificationTest: `// Test SQL injection prevention
test('SQL injection prevented', async () => {
  const maliciousInput = "'; DROP TABLE users; --";
  const query = 'SELECT * FROM users WHERE name LIKE $1';
  const values = [\`%\${maliciousInput}%\`];
  const result = await pool.query(query, values);
  // Query executes safely, no tables dropped
  expect(result).toBeDefined();
});`,
    }
  }

  /**
   * Java SQL Injection Fix
   */
  private getJavaSQLFix(code: string, framework?: string): LanguageAwareFix {
    if (framework === 'spring' || code.includes('JdbcTemplate')) {
      return {
        language: 'java',
        framework: 'spring',
        vulnerableCode: code.trim(),
        fixedCode: `// Use Spring JdbcTemplate with parameterized queries
import org.springframework.jdbc.core.JdbcTemplate;

// SECURE: Use ? placeholders for parameters
String sql = "SELECT * FROM users WHERE name LIKE ?";
List<User> results = jdbcTemplate.query(
    sql,
    new Object[]{"%" + name + "%"},
    new UserRowMapper()
);`,
        explanation:
          'Spring JdbcTemplate automatically escapes parameters when using ? placeholders',
        imports: ['import org.springframework.jdbc.core.JdbcTemplate;'],
        verificationTest: `// Test SQL injection prevention
@Test
public void testSqlInjectionPrevented() {
    String maliciousInput = "'; DROP TABLE users; --";
    String sql = "SELECT * FROM users WHERE name LIKE ?";
    List<User> results = jdbcTemplate.query(
        sql,
        new Object[]{"%" + maliciousInput + "%"},
        new UserRowMapper()
    );
    // Query executes safely, no tables dropped
    assertNotNull(results);
}`,
      }
    }

    // Default Java fix (PreparedStatement)
    return {
      language: 'java',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// Use PreparedStatement with parameterized queries
import java.sql.PreparedStatement;
import java.sql.ResultSet;

// SECURE: Use ? placeholders for parameters
String sql = "SELECT * FROM users WHERE name LIKE ?";
PreparedStatement stmt = connection.prepareStatement(sql);
stmt.setString(1, "%" + name + "%");
ResultSet rs = stmt.executeQuery();`,
      explanation:
        'PreparedStatement automatically escapes parameters and prevents SQL injection',
      imports: [
        'import java.sql.PreparedStatement;',
        'import java.sql.ResultSet;',
      ],
      verificationTest: `// Test SQL injection prevention
@Test
public void testSqlInjectionPrevented() throws SQLException {
    String maliciousInput = "'; DROP TABLE users; --";
    String sql = "SELECT * FROM users WHERE name LIKE ?";
    PreparedStatement stmt = connection.prepareStatement(sql);
    stmt.setString(1, "%" + maliciousInput + "%");
    ResultSet rs = stmt.executeQuery();
    // Query executes safely, no tables dropped
    assertNotNull(rs);
}`,
    }
  }

  /**
   * PHP SQL Injection Fix
   */
  private getPHPSQLFix(code: string, framework?: string): LanguageAwareFix {
    if (framework === 'laravel' || code.includes('DB::')) {
      return {
        language: 'php',
        framework: 'laravel',
        vulnerableCode: code.trim(),
        fixedCode: `// Use Laravel Query Builder with parameter binding
use Illuminate\\Support\\Facades\\DB;

// SECURE: Use parameter binding with ?
$results = DB::select(
    'SELECT * FROM users WHERE name LIKE ?',
    ['%' . $name . '%']
);`,
        explanation:
          'Laravel Query Builder automatically escapes bound parameters',
        imports: ['use Illuminate\\Support\\Facades\\DB;'],
        verificationTest: `// Test SQL injection prevention
public function testSqlInjectionPrevented() {
    $maliciousInput = "'; DROP TABLE users; --";
    $results = DB::select(
        'SELECT * FROM users WHERE name LIKE ?',
        ['%' . $maliciousInput . '%']
    );
    // Query executes safely, no tables dropped
    $this->assertNotNull($results);
}`,
      }
    }

    // Default PHP fix (PDO)
    return {
      language: 'php',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// Use PDO with prepared statements
$pdo = new PDO($dsn, $user, $password);

// SECURE: Use :name placeholders for parameters
$stmt = $pdo->prepare('SELECT * FROM users WHERE name LIKE :name');
$stmt->execute(['name' => '%' . $name . '%']);
$results = $stmt->fetchAll();`,
      explanation:
        'PDO prepared statements automatically escape parameters and prevent SQL injection',
      imports: [],
      verificationTest: `// Test SQL injection prevention
function testSqlInjectionPrevented() {
    $maliciousInput = "'; DROP TABLE users; --";
    $stmt = $pdo->prepare('SELECT * FROM users WHERE name LIKE :name');
    $stmt->execute(['name' => '%' . $maliciousInput . '%']);
    $results = $stmt->fetchAll();
    // Query executes safely, no tables dropped
    assert($results !== false);
}`,
    }
  }

  /**
   * Go SQL Injection Fix
   */
  private getGoSQLFix(code: string, framework?: string): LanguageAwareFix {
    return {
      language: 'go',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// Use database/sql with parameterized queries
import "database/sql"

// SECURE: Use $1 placeholders for parameters
query := "SELECT * FROM users WHERE name LIKE $1"
rows, err := db.Query(query, "%"+name+"%")
if err != nil {
    log.Fatal(err)
}
defer rows.Close()`,
      explanation:
        'database/sql automatically escapes parameters when using $1, $2 placeholders',
      imports: ['import "database/sql"'],
      verificationTest: `// Test SQL injection prevention
func TestSqlInjectionPrevented(t *testing.T) {
    maliciousInput := "'; DROP TABLE users; --"
    query := "SELECT * FROM users WHERE name LIKE $1"
    rows, err := db.Query(query, "%"+maliciousInput+"%")
    // Query executes safely, no tables dropped
    assert.NoError(t, err)
    assert.NotNil(t, rows)
}`,
    }
  }

  /**
   * Ruby SQL Injection Fix
   */
  private getRubySQLFix(code: string, framework?: string): LanguageAwareFix {
    if (framework === 'rails' || code.includes('ActiveRecord')) {
      return {
        language: 'ruby',
        framework: 'rails',
        vulnerableCode: code.trim(),
        fixedCode: `# Use ActiveRecord with parameterized queries
# SECURE: Use ? placeholders for parameters
results = User.where("name LIKE ?", "%#{name}%")`,
        explanation:
          'ActiveRecord automatically escapes parameters when using ? placeholders',
        imports: [],
        verificationTest: `# Test SQL injection prevention
def test_sql_injection_prevented
  malicious_input = "'; DROP TABLE users; --"
  results = User.where("name LIKE ?", "%#{malicious_input}%")
  # Query executes safely, no tables dropped
  assert_not_nil results
end`,
      }
    }

    return {
      language: 'ruby',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `# Use parameterized queries with placeholders
require 'pg'

# SECURE: Use $1 placeholders for parameters
conn = PG.connect(dbname: 'mydb')
results = conn.exec_params(
  'SELECT * FROM users WHERE name LIKE $1',
  ["%#{name}%"]
)`,
      explanation:
        'PG gem automatically escapes parameters when using $1 placeholders',
      imports: ["require 'pg'"],
      verificationTest: `# Test SQL injection prevention
def test_sql_injection_prevented
  malicious_input = "'; DROP TABLE users; --"
  results = conn.exec_params(
    'SELECT * FROM users WHERE name LIKE $1',
    ["%#{malicious_input}%"]
  )
  # Query executes safely, no tables dropped
  assert_not_nil results
end`,
    }
  }

  /**
   * C# SQL Injection Fix
   */
  private getCSharpSQLFix(code: string, framework?: string): LanguageAwareFix {
    if (framework === 'entityframework' || code.includes('DbContext')) {
      return {
        language: 'csharp',
        framework: 'entityframework',
        vulnerableCode: code.trim(),
        fixedCode: `// Use Entity Framework with parameterized queries
using Microsoft.EntityFrameworkCore;

// SECURE: Use LINQ or FromSqlRaw with parameters
var results = context.Users
    .FromSqlRaw("SELECT * FROM Users WHERE Name LIKE {0}", $"%{name}%")
    .ToList();`,
        explanation:
          'Entity Framework automatically escapes parameters when using {0} placeholders',
        imports: ['using Microsoft.EntityFrameworkCore;'],
        verificationTest: `// Test SQL injection prevention
[Test]
public void TestSqlInjectionPrevented()
{
    string maliciousInput = "'; DROP TABLE Users; --";
    var results = context.Users
        .FromSqlRaw("SELECT * FROM Users WHERE Name LIKE {0}", $"%{maliciousInput}%")
        .ToList();
    // Query executes safely, no tables dropped
    Assert.IsNotNull(results);
}`,
      }
    }

    return {
      language: 'csharp',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// Use SqlCommand with parameterized queries
using System.Data.SqlClient;

// SECURE: Use @name placeholders for parameters
using (SqlCommand cmd = new SqlCommand(
    "SELECT * FROM Users WHERE Name LIKE @name", connection))
{
    cmd.Parameters.AddWithValue("@name", $"%{name}%");
    using (SqlDataReader reader = cmd.ExecuteReader())
    {
        // Process results
    }
}`,
      explanation:
        'SqlCommand automatically escapes parameters when using @name placeholders',
      imports: ['using System.Data.SqlClient;'],
      verificationTest: `// Test SQL injection prevention
[Test]
public void TestSqlInjectionPrevented()
{
    string maliciousInput = "'; DROP TABLE Users; --";
    using (SqlCommand cmd = new SqlCommand(
        "SELECT * FROM Users WHERE Name LIKE @name", connection))
    {
        cmd.Parameters.AddWithValue("@name", $"%{maliciousInput}%");
        using (SqlDataReader reader = cmd.ExecuteReader())
        {
            // Query executes safely, no tables dropped
            Assert.IsNotNull(reader);
        }
    }
}`,
    }
  }

  /**
   * Generic SQL Injection Fix (fallback)
   */
  private getGenericSQLFix(language: string, code: string): LanguageAwareFix {
    return {
      language,
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// Use parameterized queries with placeholders
// Replace string concatenation with parameter binding
// Example: query("SELECT * FROM users WHERE id = ?", [userId])`,
      explanation:
        'Use parameterized queries instead of string concatenation to prevent SQL injection',
      imports: [],
      verificationTest: `// Test that malicious input doesn't execute SQL commands
// Verify that tables are not dropped and data is not leaked`,
    }
  }

  /**
   * XSS (Cross-Site Scripting) fixes - language-specific
   */
  private generateXSSFix(context: RemediationContext): LanguageAwareFix {
    const { language, framework, code } = context

    switch (language) {
      case 'python':
        return this.getPythonXSSFix(code, framework)
      case 'javascript':
      case 'typescript':
        return this.getJavaScriptXSSFix(code, framework)
      case 'java':
        return this.getJavaXSSFix(code, framework)
      case 'php':
        return this.getPHPXSSFix(code, framework)
      case 'go':
        return this.getGoXSSFix(code, framework)
      case 'ruby':
        return this.getRubyXSSFix(code, framework)
      case 'csharp':
        return this.getCSharpXSSFix(code, framework)
      default:
        return this.getGenericXSSFix(language, code)
    }
  }

  /**
   * Python XSS Fix
   */
  private getPythonXSSFix(code: string, framework?: string): LanguageAwareFix {
    if (framework === 'django' || code.includes('django')) {
      return {
        language: 'python',
        framework: 'django',
        vulnerableCode: code.trim(),
        fixedCode: `# Use Django's built-in escaping (automatic in templates)
from django.utils.html import escape
from django.template.defaultfilters import safe

# SECURE: Escape user input before rendering
user_input = escape(user_input)

# In templates, Django auto-escapes by default:
# {{ user_input }} - auto-escaped
# {{ user_input|safe }} - only use for trusted content`,
        explanation:
          'Django templates auto-escape by default. Use escape() for manual escaping.',
        imports: ['from django.utils.html import escape'],
        verificationTest: `def test_xss_prevention():
    malicious_input = '<script>alert("XSS")</script>'
    escaped = escape(malicious_input)
    assert '<script>' not in escaped
    assert '&lt;script&gt;' in escaped`,
      }
    }

    if (framework === 'flask' || code.includes('flask')) {
      return {
        language: 'python',
        framework: 'flask',
        vulnerableCode: code.trim(),
        fixedCode: `# Use Flask/Jinja2's built-in escaping
from markupsafe import escape, Markup

# SECURE: Escape user input before rendering
@app.route('/user/<name>')
def show_user(name):
    safe_name = escape(name)
    return f"Hello, {safe_name}"

# Or use render_template (auto-escapes in Jinja2)
# return render_template('user.html', name=name)`,
        explanation:
          'Flask/Jinja2 auto-escapes in templates. Use escape() for manual escaping.',
        imports: ['from markupsafe import escape'],
        verificationTest: `def test_xss_prevention():
    malicious_input = '<script>alert("XSS")</script>'
    escaped = escape(malicious_input)
    assert '<script>' not in str(escaped)`,
      }
    }

    return {
      language: 'python',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `# Use html.escape for safe output
import html

# SECURE: Escape user input before rendering
safe_output = html.escape(user_input)

# For URLs, use urllib.parse.quote
from urllib.parse import quote
safe_url_param = quote(user_input, safe='')`,
      explanation: 'Use html.escape() to prevent XSS attacks',
      imports: ['import html'],
      verificationTest: `def test_xss_prevention():
    import html
    malicious_input = '<script>alert("XSS")</script>'
    escaped = html.escape(malicious_input)
    assert '<script>' not in escaped`,
    }
  }

  /**
   * JavaScript/TypeScript XSS Fix
   */
  private getJavaScriptXSSFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    if (
      framework === 'react' ||
      code.includes('React') ||
      code.includes('jsx')
    ) {
      return {
        language: 'javascript',
        framework: 'react',
        vulnerableCode: code.trim(),
        fixedCode: `// React auto-escapes by default - AVOID dangerouslySetInnerHTML
// VULNERABLE (don't do this):
// <div dangerouslySetInnerHTML={{ __html: userInput }} />

// SECURE: Use text content (auto-escaped)
function SafeComponent({ userInput }) {
  return <div>{userInput}</div>; // Auto-escaped
}

// If HTML is needed, use DOMPurify
import DOMPurify from 'dompurify';

function SafeHTMLComponent({ htmlContent }) {
  const sanitized = DOMPurify.sanitize(htmlContent);
  return <div dangerouslySetInnerHTML={{ __html: sanitized }} />;
}`,
        explanation:
          'React auto-escapes JSX. Use DOMPurify for HTML sanitization.',
        imports: ["import DOMPurify from 'dompurify';"],
        verificationTest: `test('XSS prevention', () => {
  const malicious = '<script>alert("XSS")</script>';
  const sanitized = DOMPurify.sanitize(malicious);
  expect(sanitized).not.toContain('<script>');
});`,
      }
    }

    if (framework === 'express' || code.includes('express')) {
      return {
        language: 'javascript',
        framework: 'express',
        vulnerableCode: code.trim(),
        fixedCode: `// Use a templating engine with auto-escaping or sanitize manually
const escapeHtml = require('escape-html');
const createDOMPurify = require('dompurify');
const { JSDOM } = require('jsdom');

const window = new JSDOM('').window;
const DOMPurify = createDOMPurify(window);

// SECURE: Escape plain text
app.get('/user/:name', (req, res) => {
  const safeName = escapeHtml(req.params.name);
  res.send(\`Hello, \${safeName}\`);
});

// SECURE: Sanitize HTML content
app.post('/content', (req, res) => {
  const safeContent = DOMPurify.sanitize(req.body.content);
  res.json({ content: safeContent });
});`,
        explanation:
          'Use escape-html for text, DOMPurify for HTML sanitization.',
        imports: [
          "const escapeHtml = require('escape-html');",
          "const DOMPurify = require('dompurify');",
        ],
        verificationTest: `test('XSS prevention', async () => {
  const malicious = '<script>alert("XSS")</script>';
  const res = await request(app).get(\`/user/\${encodeURIComponent(malicious)}\`);
  expect(res.text).not.toContain('<script>');
});`,
      }
    }

    return {
      language: 'javascript',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// Use textContent instead of innerHTML for plain text
// VULNERABLE: element.innerHTML = userInput;

// SECURE: Use textContent (no HTML parsing)
element.textContent = userInput;

// SECURE: Create text nodes
const textNode = document.createTextNode(userInput);
element.appendChild(textNode);

// If HTML is needed, use DOMPurify
import DOMPurify from 'dompurify';
element.innerHTML = DOMPurify.sanitize(userInput);`,
      explanation:
        'Use textContent instead of innerHTML. Use DOMPurify for HTML.',
      imports: ["import DOMPurify from 'dompurify';"],
      verificationTest: `test('XSS prevention', () => {
  const malicious = '<script>alert("XSS")</script>';
  const div = document.createElement('div');
  div.textContent = malicious;
  expect(div.innerHTML).not.toContain('<script>');
});`,
    }
  }

  /**
   * Java XSS Fix
   */
  private getJavaXSSFix(code: string, framework?: string): LanguageAwareFix {
    if (framework === 'spring' || code.includes('Spring')) {
      return {
        language: 'java',
        framework: 'spring',
        vulnerableCode: code.trim(),
        fixedCode: `// Use Spring's HtmlUtils or OWASP Java Encoder
import org.springframework.web.util.HtmlUtils;
import org.owasp.encoder.Encode;

// SECURE: Escape HTML entities
String safeOutput = HtmlUtils.htmlEscape(userInput);

// SECURE: Use OWASP Encoder for context-aware encoding
String htmlSafe = Encode.forHtml(userInput);
String jsSafe = Encode.forJavaScript(userInput);
String urlSafe = Encode.forUriComponent(userInput);

// In Thymeleaf templates, use th:text (auto-escapes)
// <span th:text="\${userInput}"></span>`,
        explanation:
          'Use HtmlUtils or OWASP Encoder. Thymeleaf auto-escapes th:text.',
        imports: [
          'import org.springframework.web.util.HtmlUtils;',
          'import org.owasp.encoder.Encode;',
        ],
        verificationTest: `@Test
public void testXssPrevention() {
    String malicious = "<script>alert('XSS')</script>";
    String escaped = HtmlUtils.htmlEscape(malicious);
    assertFalse(escaped.contains("<script>"));
    assertTrue(escaped.contains("&lt;script&gt;"));
}`,
      }
    }

    return {
      language: 'java',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// Use Apache Commons Text or OWASP Java Encoder
import org.apache.commons.text.StringEscapeUtils;
import org.owasp.encoder.Encode;

// SECURE: Escape HTML entities
String safeHtml = StringEscapeUtils.escapeHtml4(userInput);

// SECURE: Context-aware encoding with OWASP
String htmlSafe = Encode.forHtml(userInput);
String jsSafe = Encode.forJavaScript(userInput);
String cssSafe = Encode.forCssString(userInput);`,
      explanation: 'Use OWASP Encoder for context-aware XSS prevention.',
      imports: ['import org.owasp.encoder.Encode;'],
      verificationTest: `@Test
public void testXssPrevention() {
    String malicious = "<script>alert('XSS')</script>";
    String escaped = Encode.forHtml(malicious);
    assertFalse(escaped.contains("<script>"));
}`,
    }
  }

  /**
   * PHP XSS Fix
   */
  private getPHPXSSFix(code: string, framework?: string): LanguageAwareFix {
    if (framework === 'laravel' || code.includes('Laravel')) {
      return {
        language: 'php',
        framework: 'laravel',
        vulnerableCode: code.trim(),
        fixedCode: `// Laravel Blade auto-escapes {{ }} syntax
// VULNERABLE: {!! $userInput !!} - unescaped
// SECURE: {{ $userInput }} - auto-escaped

// In PHP code, use e() helper
$safeOutput = e($userInput);

// For manual escaping
$safeOutput = htmlspecialchars($userInput, ENT_QUOTES, 'UTF-8');`,
        explanation:
          'Blade {{ }} auto-escapes. Use {!! !!} only for trusted content.',
        imports: [],
        verificationTest: `public function testXssPrevention() {
    $malicious = '<script>alert("XSS")</script>';
    $escaped = e($malicious);
    $this->assertStringNotContainsString('<script>', $escaped);
}`,
      }
    }

    return {
      language: 'php',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// SECURE: Use htmlspecialchars with proper flags
$safeOutput = htmlspecialchars(
    $userInput,
    ENT_QUOTES | ENT_HTML5,
    'UTF-8'
);

// For URLs
$safeUrl = urlencode($userInput);

// For JavaScript context
$safeJs = json_encode($userInput);`,
      explanation: 'Use htmlspecialchars() with ENT_QUOTES for HTML context.',
      imports: [],
      verificationTest: `function testXssPrevention() {
    $malicious = '<script>alert("XSS")</script>';
    $escaped = htmlspecialchars($malicious, ENT_QUOTES, 'UTF-8');
    assert(strpos($escaped, '<script>') === false);
}`,
    }
  }

  /**
   * Go XSS Fix
   */
  private getGoXSSFix(code: string, framework?: string): LanguageAwareFix {
    return {
      language: 'go',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// Use html/template (auto-escapes) instead of text/template
import "html/template"

// SECURE: html/template auto-escapes based on context
tmpl := template.Must(template.New("page").Parse(\`
    <div>{{.UserInput}}</div>
    <script>var data = {{.JsonData}};</script>
\`))

// For manual escaping
import "html"
safeOutput := html.EscapeString(userInput)

// For JSON context
import "encoding/json"
jsonBytes, _ := json.Marshal(userInput)`,
      explanation:
        'Use html/template which auto-escapes. Use html.EscapeString() for manual.',
      imports: ['import "html/template"', 'import "html"'],
      verificationTest: `func TestXssPrevention(t *testing.T) {
    malicious := "<script>alert('XSS')</script>"
    escaped := html.EscapeString(malicious)
    if strings.Contains(escaped, "<script>") {
        t.Error("XSS not prevented")
    }
}`,
    }
  }

  /**
   * Ruby XSS Fix
   */
  private getRubyXSSFix(code: string, framework?: string): LanguageAwareFix {
    if (framework === 'rails' || code.includes('Rails')) {
      return {
        language: 'ruby',
        framework: 'rails',
        vulnerableCode: code.trim(),
        fixedCode: `# Rails ERB auto-escapes <%= %>
# VULNERABLE: <%== user_input %> - unescaped (raw)
# SECURE: <%= user_input %> - auto-escaped

# For manual escaping in Ruby code
safe_output = ERB::Util.html_escape(user_input)
# Or use h() helper in views
<%= h(user_input) %>

# For JavaScript context
<script>
  var data = <%= user_input.to_json.html_safe %>;
</script>`,
        explanation:
          'Rails ERB auto-escapes <%= %>. Avoid raw() and html_safe on user input.',
        imports: [],
        verificationTest: `def test_xss_prevention
    malicious = '<script>alert("XSS")</script>'
    escaped = ERB::Util.html_escape(malicious)
    refute_includes escaped, '<script>'
end`,
      }
    }

    return {
      language: 'ruby',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `# Use CGI.escapeHTML or ERB::Util.html_escape
require 'cgi'
require 'erb'

# SECURE: Escape HTML entities
safe_output = CGI.escapeHTML(user_input)
# Or
safe_output = ERB::Util.html_escape(user_input)

# For URLs
safe_url = CGI.escape(user_input)`,
      explanation:
        'Use CGI.escapeHTML() or ERB::Util.html_escape() for XSS prevention.',
      imports: ["require 'cgi'"],
      verificationTest: `def test_xss_prevention
    require 'cgi'
    malicious = '<script>alert("XSS")</script>'
    escaped = CGI.escapeHTML(malicious)
    refute_includes escaped, '<script>'
end`,
    }
  }

  /**
   * C# XSS Fix
   */
  private getCSharpXSSFix(code: string, framework?: string): LanguageAwareFix {
    if (
      framework === 'aspnet' ||
      code.includes('ASP.NET') ||
      code.includes('Razor')
    ) {
      return {
        language: 'csharp',
        framework: 'aspnet',
        vulnerableCode: code.trim(),
        fixedCode: `// Razor auto-escapes @variable
// VULNERABLE: @Html.Raw(userInput) - unescaped
// SECURE: @userInput - auto-escaped

// For manual encoding
using System.Web;
using System.Text.Encodings.Web;

// SECURE: HTML encoding
string safeHtml = HtmlEncoder.Default.Encode(userInput);

// SECURE: JavaScript encoding
string safeJs = JavaScriptEncoder.Default.Encode(userInput);

// SECURE: URL encoding
string safeUrl = UrlEncoder.Default.Encode(userInput);`,
        explanation:
          'Razor auto-escapes @variable. Use HtmlEncoder for manual encoding.',
        imports: ['using System.Text.Encodings.Web;'],
        verificationTest: `[Test]
public void TestXssPrevention()
{
    string malicious = "<script>alert('XSS')</script>";
    string escaped = HtmlEncoder.Default.Encode(malicious);
    Assert.IsFalse(escaped.Contains("<script>"));
}`,
      }
    }

    return {
      language: 'csharp',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// Use System.Text.Encodings.Web for encoding
using System.Text.Encodings.Web;
using System.Web;

// SECURE: HTML encoding
string safeHtml = HtmlEncoder.Default.Encode(userInput);

// SECURE: Or use HttpUtility
string safeOutput = HttpUtility.HtmlEncode(userInput);

// SECURE: JavaScript encoding
string safeJs = JavaScriptEncoder.Default.Encode(userInput);`,
      explanation:
        'Use HtmlEncoder or HttpUtility.HtmlEncode() for XSS prevention.',
      imports: ['using System.Text.Encodings.Web;'],
      verificationTest: `[Test]
public void TestXssPrevention()
{
    string malicious = "<script>alert('XSS')</script>";
    string escaped = HtmlEncoder.Default.Encode(malicious);
    Assert.IsFalse(escaped.Contains("<script>"));
}`,
    }
  }

  /**
   * Generic XSS Fix (fallback)
   */
  private getGenericXSSFix(language: string, code: string): LanguageAwareFix {
    return {
      language,
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// SECURE: Encode special HTML characters before output
// Replace: < > & " ' with HTML entities
// < becomes &lt;
// > becomes &gt;
// & becomes &amp;
// " becomes &quot;
// ' becomes &#x27;

// Use your language's built-in HTML encoding function
// or a trusted library like OWASP Encoder`,
      explanation:
        'Encode HTML special characters before rendering user input.',
      imports: [],
      verificationTest: `// Test that script tags are escaped
// Input: <script>alert("XSS")</script>
// Output: &lt;script&gt;alert(&quot;XSS&quot;)&lt;/script&gt;`,
    }
  }

  /**
   * Command Injection fixes - language-specific
   */
  private generateCommandInjectionFix(
    context: RemediationContext
  ): LanguageAwareFix {
    const { language, framework, code } = context

    switch (language) {
      case 'python':
        return this.getPythonCommandInjectionFix(code, framework)
      case 'javascript':
      case 'typescript':
        return this.getJavaScriptCommandInjectionFix(code, framework)
      case 'java':
        return this.getJavaCommandInjectionFix(code, framework)
      case 'php':
        return this.getPHPCommandInjectionFix(code, framework)
      case 'go':
        return this.getGoCommandInjectionFix(code, framework)
      case 'ruby':
        return this.getRubyCommandInjectionFix(code, framework)
      case 'csharp':
        return this.getCSharpCommandInjectionFix(code, framework)
      default:
        return this.getGenericCommandInjectionFix(language, code)
    }
  }

  /**
   * Python Command Injection Fix
   */
  private getPythonCommandInjectionFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    return {
      language: 'python',
      framework: framework,
      vulnerableCode: code.trim(),
      fixedCode: `# VULNERABLE: Using shell=True with user input
# os.system(f"ping {user_input}")
# subprocess.run(f"ls {user_input}", shell=True)

# SECURE: Use subprocess with shell=False and list arguments
import subprocess
import shlex

# Option 1: Use list arguments (RECOMMENDED)
subprocess.run(["ping", "-c", "4", validated_host], shell=False)

# Option 2: Use shlex.quote for shell escaping (if shell=True is unavoidable)
safe_input = shlex.quote(user_input)
subprocess.run(f"echo {safe_input}", shell=True)

# Option 3: Whitelist allowed commands
ALLOWED_COMMANDS = {"ping", "ls", "cat"}
if command in ALLOWED_COMMANDS:
    subprocess.run([command, *validated_args], shell=False)`,
      explanation:
        'Use subprocess.run() with shell=False and pass arguments as a list.',
      imports: ['import subprocess', 'import shlex'],
      verificationTest: `def test_command_injection_prevention():
    import subprocess
    import shlex
    malicious_input = "; rm -rf /"
    safe_input = shlex.quote(malicious_input)
    # Command will not execute rm -rf
    result = subprocess.run(["echo", safe_input], capture_output=True, text=True)
    assert "rm" not in result.stdout or safe_input in result.stdout`,
    }
  }

  /**
   * JavaScript/TypeScript Command Injection Fix
   */
  private getJavaScriptCommandInjectionFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    return {
      language: 'javascript',
      framework: framework,
      vulnerableCode: code.trim(),
      fixedCode: `// VULNERABLE: Using shell with user input
// exec(\`ls \${userInput}\`)
// execSync(\`cat \${filename}\`)

// SECURE: Use execFile with array arguments
const { execFile, spawn } = require('child_process');

// Option 1: Use execFile (no shell, arguments as array)
execFile('ping', ['-c', '4', validatedHost], (error, stdout, stderr) => {
  if (error) {
    console.error('Error:', error);
    return;
  }
  console.log(stdout);
});

// Option 2: Use spawn with explicit args
const process = spawn('ls', ['-la', validatedPath]);

// Option 3: Validate against whitelist
const ALLOWED_COMMANDS = new Set(['ping', 'ls', 'cat']);
if (ALLOWED_COMMANDS.has(command)) {
  execFile(command, validatedArgs, callback);
}

// Option 4: Use shell-quote for escaping (if shell is unavoidable)
const { quote } = require('shell-quote');
const safeArgs = quote([userInput]);`,
      explanation:
        'Use execFile() or spawn() instead of exec(). Pass arguments as array.',
      imports: ["const { execFile, spawn } = require('child_process');"],
      verificationTest: `test('command injection prevention', () => {
  const { execFile } = require('child_process');
  const malicious = '; rm -rf /';
  // execFile doesn't interpret shell metacharacters
  execFile('echo', [malicious], (error, stdout) => {
    expect(stdout.trim()).toBe(malicious);
  });
});`,
    }
  }

  /**
   * Java Command Injection Fix
   */
  private getJavaCommandInjectionFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    return {
      language: 'java',
      framework: framework,
      vulnerableCode: code.trim(),
      fixedCode: `// VULNERABLE: Using Runtime.exec with string concatenation
// Runtime.getRuntime().exec("ping " + userInput);

// SECURE: Use ProcessBuilder with argument list
import java.lang.ProcessBuilder;
import java.util.List;
import java.util.Arrays;

// Option 1: Use ProcessBuilder with separate arguments
ProcessBuilder pb = new ProcessBuilder("ping", "-c", "4", validatedHost);
pb.redirectErrorStream(true);
Process process = pb.start();

// Option 2: Use Runtime.exec with array arguments
String[] command = {"ping", "-c", "4", validatedHost};
Process process = Runtime.getRuntime().exec(command);

// Option 3: Validate against whitelist
Set<String> ALLOWED = Set.of("ping", "ls", "cat");
if (ALLOWED.contains(command)) {
    new ProcessBuilder(command, validatedArgs).start();
}`,
      explanation:
        'Use ProcessBuilder with argument list instead of string concatenation.',
      imports: ['import java.lang.ProcessBuilder;'],
      verificationTest: `@Test
public void testCommandInjectionPrevention() {
    String malicious = "; rm -rf /";
    ProcessBuilder pb = new ProcessBuilder("echo", malicious);
    // Arguments are not interpreted as shell commands
    // "echo" receives the literal string "; rm -rf /"
}`,
    }
  }

  /**
   * PHP Command Injection Fix
   */
  private getPHPCommandInjectionFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    return {
      language: 'php',
      framework: framework,
      vulnerableCode: code.trim(),
      fixedCode: `// VULNERABLE: Using shell functions with user input
// exec("ping " . $userInput);
// system("cat " . $filename);
// shell_exec("ls " . $directory);

// SECURE: Use escapeshellarg() and escapeshellcmd()

// Option 1: Escape arguments
$safeHost = escapeshellarg($userInput);
$output = shell_exec("ping -c 4 " . $safeHost);

// Option 2: Escape entire command
$safeCommand = escapeshellcmd($userCommand);
exec($safeCommand, $output, $returnCode);

// Option 3: Use proc_open with argument array (PHP 7.4+)
$process = proc_open(
    ['ping', '-c', '4', $validatedHost],
    $descriptors,
    $pipes
);

// Option 4: Whitelist validation
$ALLOWED = ['ping', 'ls', 'cat'];
if (in_array($command, $ALLOWED, true)) {
    $safeArgs = array_map('escapeshellarg', $args);
    exec($command . ' ' . implode(' ', $safeArgs));
}`,
      explanation:
        'Use escapeshellarg() for arguments and escapeshellcmd() for commands.',
      imports: [],
      verificationTest: `public function testCommandInjectionPrevention() {
    $malicious = "; rm -rf /";
    $safe = escapeshellarg($malicious);
    // $safe = "'; rm -rf /'" (quoted and escaped)
    $this->assertStringNotContainsString(';', $safe);
}`,
    }
  }

  /**
   * Go Command Injection Fix
   */
  private getGoCommandInjectionFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    return {
      language: 'go',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// VULNERABLE: Using shell with user input
// exec.Command("sh", "-c", "ping " + userInput)

// SECURE: Use exec.Command with separate arguments
import "os/exec"

// Option 1: Pass arguments separately (RECOMMENDED)
cmd := exec.Command("ping", "-c", "4", validatedHost)
output, err := cmd.Output()
if err != nil {
    log.Fatal(err)
}

// Option 2: Whitelist validation
allowedCommands := map[string]bool{"ping": true, "ls": true}
if allowedCommands[command] {
    cmd := exec.Command(command, validatedArgs...)
    cmd.Run()
}

// AVOID: exec.Command("sh", "-c", ...) with user input`,
      explanation:
        'Use exec.Command() with arguments as separate parameters, not shell concatenation.',
      imports: ['import "os/exec"'],
      verificationTest: `func TestCommandInjectionPrevention(t *testing.T) {
    malicious := "; rm -rf /"
    cmd := exec.Command("echo", malicious)
    output, _ := cmd.Output()
    // Output contains literal string, not executed command
    if !strings.Contains(string(output), malicious) {
        t.Error("Expected literal output")
    }
}`,
    }
  }

  /**
   * Ruby Command Injection Fix
   */
  private getRubyCommandInjectionFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    return {
      language: 'ruby',
      framework: framework,
      vulnerableCode: code.trim(),
      fixedCode: `# VULNERABLE: Using backticks or system with user input
# \`ping #{user_input}\`
# system("cat #{filename}")
# %x(ls #{directory})

# SECURE: Use array form of system or Open3

require 'open3'
require 'shellwords'

# Option 1: Use system with array arguments (RECOMMENDED)
system('ping', '-c', '4', validated_host)

# Option 2: Use Open3 for capturing output
stdout, stderr, status = Open3.capture3('ping', '-c', '4', validated_host)

# Option 3: Use Shellwords.escape for escaping
safe_input = Shellwords.escape(user_input)
system("echo #{safe_input}")

# Option 4: Whitelist validation
ALLOWED = %w[ping ls cat].freeze
if ALLOWED.include?(command)
  system(command, *validated_args)
end`,
      explanation:
        'Use system() with array arguments or Open3. Use Shellwords.escape for escaping.',
      imports: ["require 'open3'", "require 'shellwords'"],
      verificationTest: `def test_command_injection_prevention
    require 'shellwords'
    malicious = '; rm -rf /'
    safe = Shellwords.escape(malicious)
    # safe = '\\;\\ rm\\ -rf\\ /' (escaped)
    refute_includes safe, ';'
end`,
    }
  }

  /**
   * C# Command Injection Fix
   */
  private getCSharpCommandInjectionFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    return {
      language: 'csharp',
      framework: framework,
      vulnerableCode: code.trim(),
      fixedCode: `// VULNERABLE: Using shell with user input
// Process.Start("cmd.exe", "/c ping " + userInput);

// SECURE: Use ProcessStartInfo with argument handling
using System.Diagnostics;

// Option 1: Use ArgumentList (recommended in .NET Core 2.1+)
var startInfo = new ProcessStartInfo
{
    FileName = "ping",
    UseShellExecute = false,
    RedirectStandardOutput = true
};
startInfo.ArgumentList.Add("-c");
startInfo.ArgumentList.Add("4");
startInfo.ArgumentList.Add(validatedHost);

using var process = Process.Start(startInfo);
string output = process.StandardOutput.ReadToEnd();

// Option 2: Escape arguments manually
string EscapeArgument(string arg)
{
    return "\\"" + arg.Replace("\\"", "\\\\\\"") + "\\"";
}

// Option 3: Whitelist validation
var allowed = new HashSet<string> { "ping", "ipconfig" };
if (allowed.Contains(command))
{
    Process.Start(command, validatedArgs);
}`,
      explanation:
        'Use ProcessStartInfo.ArgumentList to avoid shell interpretation.',
      imports: ['using System.Diagnostics;'],
      verificationTest: `[Test]
public void TestCommandInjectionPrevention()
{
    string malicious = "; rm -rf /";
    var startInfo = new ProcessStartInfo("echo");
    startInfo.ArgumentList.Add(malicious);
    // Argument is passed literally, not interpreted
}`,
    }
  }

  /**
   * Generic Command Injection Fix (fallback)
   */
  private getGenericCommandInjectionFix(
    language: string,
    code: string
  ): LanguageAwareFix {
    return {
      language,
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// SECURE: Prevent command injection

// 1. NEVER concatenate user input into shell commands
// 2. Use array-based command execution (arguments as separate elements)
// 3. Validate input against a whitelist of allowed values
// 4. Use language-specific escaping functions
// 5. Avoid shell=true or cmd.exe /c when possible

// Example pattern:
// BAD:  shell("ping " + userInput)
// GOOD: execute(["ping", "-c", "4", validatedHost])`,
      explanation:
        'Use array-based command execution and validate input against whitelist.',
      imports: [],
      verificationTest: `// Test that shell metacharacters are not interpreted
// Input: "; rm -rf /"
// Expected: Command fails or treats input as literal argument`,
    }
  }

  /**
   * Path Traversal fixes - language-specific
   */
  private generatePathTraversalFix(
    context: RemediationContext
  ): LanguageAwareFix {
    const { language, framework, code } = context

    switch (language) {
      case 'python':
        return this.getPythonPathTraversalFix(code, framework)
      case 'javascript':
      case 'typescript':
        return this.getJavaScriptPathTraversalFix(code, framework)
      case 'java':
        return this.getJavaPathTraversalFix(code, framework)
      case 'php':
        return this.getPHPPathTraversalFix(code, framework)
      case 'go':
        return this.getGoPathTraversalFix(code, framework)
      case 'ruby':
        return this.getRubyPathTraversalFix(code, framework)
      case 'csharp':
        return this.getCSharpPathTraversalFix(code, framework)
      default:
        return this.getGenericPathTraversalFix(language, code)
    }
  }

  /**
   * Python Path Traversal Fix
   */
  private getPythonPathTraversalFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    return {
      language: 'python',
      framework: framework,
      vulnerableCode: code.trim(),
      fixedCode: `# VULNERABLE: Directly using user input in file paths
# open(f"/uploads/{user_filename}")
# os.path.join(base_dir, user_input)  # Still vulnerable!

import os
from pathlib import Path

# SECURE: Validate path stays within allowed directory
def safe_file_path(base_dir: str, user_filename: str) -> Path:
    base = Path(base_dir).resolve()

    # Remove path traversal attempts
    clean_filename = os.path.basename(user_filename)

    # Construct and resolve the full path
    full_path = (base / clean_filename).resolve()

    # Verify path is within base directory
    if not str(full_path).startswith(str(base)):
        raise ValueError("Path traversal attempt detected")

    return full_path

# Usage
try:
    safe_path = safe_file_path("/uploads", user_input)
    with open(safe_path, 'r') as f:
        content = f.read()
except ValueError:
    print("Invalid file path")`,
      explanation:
        'Use Path.resolve() to canonicalize paths and verify they stay within allowed directory.',
      imports: ['from pathlib import Path', 'import os'],
      verificationTest: `def test_path_traversal_prevention():
    from pathlib import Path
    base = "/uploads"
    malicious = "../../../etc/passwd"

    clean = os.path.basename(malicious)
    assert clean == "passwd"  # No directory traversal

    full = (Path(base) / clean).resolve()
    assert str(full).startswith(base)`,
    }
  }

  /**
   * JavaScript/TypeScript Path Traversal Fix
   */
  private getJavaScriptPathTraversalFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    return {
      language: 'javascript',
      framework: framework,
      vulnerableCode: code.trim(),
      fixedCode: `// VULNERABLE: Directly using user input in file paths
// fs.readFile(\`/uploads/\${userFilename}\`)
// path.join(baseDir, userInput)  // Still vulnerable!

const path = require('path');
const fs = require('fs');

// SECURE: Validate path stays within allowed directory
function safeFilePath(baseDir, userFilename) {
  // Get absolute base path
  const base = path.resolve(baseDir);

  // Extract just the filename (removes directory traversal)
  const cleanFilename = path.basename(userFilename);

  // Construct full path
  const fullPath = path.resolve(base, cleanFilename);

  // Verify path is within base directory
  if (!fullPath.startsWith(base + path.sep) && fullPath !== base) {
    throw new Error('Path traversal attempt detected');
  }

  return fullPath;
}

// Usage
try {
  const safePath = safeFilePath('/uploads', userInput);
  const content = fs.readFileSync(safePath, 'utf8');
} catch (error) {
  console.error('Invalid file path:', error.message);
}`,
      explanation:
        'Use path.resolve() and path.basename() to sanitize paths and verify boundaries.',
      imports: ["const path = require('path');", "const fs = require('fs');"],
      verificationTest: `test('path traversal prevention', () => {
  const path = require('path');
  const malicious = '../../../etc/passwd';

  const clean = path.basename(malicious);
  expect(clean).toBe('passwd');

  const base = '/uploads';
  const full = path.resolve(base, clean);
  expect(full.startsWith(base)).toBe(true);
});`,
    }
  }

  /**
   * Java Path Traversal Fix
   */
  private getJavaPathTraversalFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    return {
      language: 'java',
      framework: framework,
      vulnerableCode: code.trim(),
      fixedCode: `// VULNERABLE: Directly using user input in file paths
// new File(baseDir + "/" + userFilename)
// Paths.get(baseDir, userFilename)  // Still vulnerable!

import java.nio.file.Path;
import java.nio.file.Paths;
import java.io.File;

// SECURE: Validate path stays within allowed directory
public Path safeFilePath(String baseDir, String userFilename) {
    Path base = Paths.get(baseDir).toAbsolutePath().normalize();

    // Extract just the filename
    String cleanFilename = new File(userFilename).getName();

    // Construct and normalize full path
    Path fullPath = base.resolve(cleanFilename).normalize();

    // Verify path is within base directory
    if (!fullPath.startsWith(base)) {
        throw new SecurityException("Path traversal attempt detected");
    }

    return fullPath;
}

// Usage
try {
    Path safePath = safeFilePath("/uploads", userInput);
    String content = Files.readString(safePath);
} catch (SecurityException e) {
    System.err.println("Invalid file path");
}`,
      explanation:
        'Use Path.normalize() to canonicalize and verify path starts with base directory.',
      imports: [
        'import java.nio.file.Path;',
        'import java.nio.file.Paths;',
        'import java.nio.file.Files;',
      ],
      verificationTest: `@Test
public void testPathTraversalPrevention() {
    String malicious = "../../../etc/passwd";
    String clean = new File(malicious).getName();
    assertEquals("passwd", clean);

    Path base = Paths.get("/uploads").toAbsolutePath();
    Path full = base.resolve(clean).normalize();
    assertTrue(full.startsWith(base));
}`,
    }
  }

  /**
   * PHP Path Traversal Fix
   */
  private getPHPPathTraversalFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    return {
      language: 'php',
      framework: framework,
      vulnerableCode: code.trim(),
      fixedCode: `// VULNERABLE: Directly using user input in file paths
// file_get_contents("/uploads/" . $userFilename);
// include($userInput);

// SECURE: Validate path stays within allowed directory
function safeFilePath(string $baseDir, string $userFilename): string {
    // Get real path of base directory
    $base = realpath($baseDir);
    if ($base === false) {
        throw new Exception("Invalid base directory");
    }

    // Extract just the filename
    $cleanFilename = basename($userFilename);

    // Construct full path
    $fullPath = realpath($base . DIRECTORY_SEPARATOR . $cleanFilename);

    // If realpath returns false, file doesn't exist or is invalid
    if ($fullPath === false) {
        throw new Exception("Invalid file path");
    }

    // Verify path is within base directory
    if (strpos($fullPath, $base) !== 0) {
        throw new Exception("Path traversal attempt detected");
    }

    return $fullPath;
}

// Usage
try {
    $safePath = safeFilePath('/uploads', $userInput);
    $content = file_get_contents($safePath);
} catch (Exception $e) {
    error_log("Invalid file path: " . $e->getMessage());
}`,
      explanation:
        'Use realpath() to canonicalize and basename() to extract filename.',
      imports: [],
      verificationTest: `public function testPathTraversalPrevention() {
    $malicious = '../../../etc/passwd';
    $clean = basename($malicious);
    $this->assertEquals('passwd', $clean);

    // realpath returns false for non-existent paths
    $base = '/uploads';
    $full = realpath($base . '/' . $clean);
    if ($full !== false) {
        $this->assertStringStartsWith($base, $full);
    }
}`,
    }
  }

  /**
   * Go Path Traversal Fix
   */
  private getGoPathTraversalFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    return {
      language: 'go',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// VULNERABLE: Directly using user input in file paths
// ioutil.ReadFile(baseDir + "/" + userFilename)
// filepath.Join(baseDir, userInput)  // Still vulnerable!

import (
    "path/filepath"
    "strings"
    "errors"
)

// SECURE: Validate path stays within allowed directory
func safeFilePath(baseDir, userFilename string) (string, error) {
    // Get absolute base path
    base, err := filepath.Abs(baseDir)
    if err != nil {
        return "", err
    }

    // Extract just the filename
    cleanFilename := filepath.Base(userFilename)

    // Construct and clean full path
    fullPath := filepath.Clean(filepath.Join(base, cleanFilename))

    // Verify path is within base directory
    if !strings.HasPrefix(fullPath, base + string(filepath.Separator)) {
        if fullPath != base {
            return "", errors.New("path traversal attempt detected")
        }
    }

    return fullPath, nil
}

// Usage
safePath, err := safeFilePath("/uploads", userInput)
if err != nil {
    log.Printf("Invalid file path: %v", err)
    return
}
content, _ := ioutil.ReadFile(safePath)`,
      explanation:
        'Use filepath.Abs(), filepath.Clean(), and verify path prefix.',
      imports: ['import "path/filepath"', 'import "strings"'],
      verificationTest: `func TestPathTraversalPrevention(t *testing.T) {
    malicious := "../../../etc/passwd"
    clean := filepath.Base(malicious)
    if clean != "passwd" {
        t.Error("Expected filename only")
    }

    base := "/uploads"
    full := filepath.Clean(filepath.Join(base, clean))
    if !strings.HasPrefix(full, base) {
        t.Error("Path should start with base")
    }
}`,
    }
  }

  /**
   * Ruby Path Traversal Fix
   */
  private getRubyPathTraversalFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    return {
      language: 'ruby',
      framework: framework,
      vulnerableCode: code.trim(),
      fixedCode: `# VULNERABLE: Directly using user input in file paths
# File.read("/uploads/#{user_filename}")
# File.join(base_dir, user_input)  # Still vulnerable!

require 'pathname'

# SECURE: Validate path stays within allowed directory
def safe_file_path(base_dir, user_filename)
  base = Pathname.new(base_dir).realpath

  # Extract just the filename
  clean_filename = File.basename(user_filename)

  # Construct full path
  full_path = (base + clean_filename).realpath

  # Verify path is within base directory
  unless full_path.to_s.start_with?(base.to_s)
    raise SecurityError, "Path traversal attempt detected"
  end

  full_path
rescue Errno::ENOENT
  raise SecurityError, "Invalid file path"
end

# Usage
begin
  safe_path = safe_file_path('/uploads', user_input)
  content = File.read(safe_path)
rescue SecurityError => e
  puts "Invalid file path: #{e.message}"
end`,
      explanation:
        'Use Pathname.realpath to canonicalize and verify path stays in base directory.',
      imports: ["require 'pathname'"],
      verificationTest: `def test_path_traversal_prevention
    require 'pathname'
    malicious = '../../../etc/passwd'
    clean = File.basename(malicious)
    assert_equal 'passwd', clean

    base = Pathname.new('/uploads')
    # Test would verify full path starts with base
end`,
    }
  }

  /**
   * C# Path Traversal Fix
   */
  private getCSharpPathTraversalFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    return {
      language: 'csharp',
      framework: framework,
      vulnerableCode: code.trim(),
      fixedCode: `// VULNERABLE: Directly using user input in file paths
// File.ReadAllText("/uploads/" + userFilename);
// Path.Combine(baseDir, userInput);  // Still vulnerable!

using System.IO;

// SECURE: Validate path stays within allowed directory
public string SafeFilePath(string baseDir, string userFilename)
{
    // Get full path of base directory
    string basePath = Path.GetFullPath(baseDir);

    // Extract just the filename
    string cleanFilename = Path.GetFileName(userFilename);

    // Construct full path
    string fullPath = Path.GetFullPath(Path.Combine(basePath, cleanFilename));

    // Verify path is within base directory
    if (!fullPath.StartsWith(basePath + Path.DirectorySeparatorChar)
        && fullPath != basePath)
    {
        throw new SecurityException("Path traversal attempt detected");
    }

    return fullPath;
}

// Usage
try
{
    string safePath = SafeFilePath("/uploads", userInput);
    string content = File.ReadAllText(safePath);
}
catch (SecurityException ex)
{
    Console.WriteLine($"Invalid file path: {ex.Message}");
}`,
      explanation:
        'Use Path.GetFullPath() to canonicalize and verify path starts with base.',
      imports: ['using System.IO;', 'using System.Security;'],
      verificationTest: `[Test]
public void TestPathTraversalPrevention()
{
    string malicious = "../../../etc/passwd";
    string clean = Path.GetFileName(malicious);
    Assert.AreEqual("passwd", clean);

    string basePath = Path.GetFullPath("/uploads");
    string fullPath = Path.GetFullPath(Path.Combine(basePath, clean));
    Assert.IsTrue(fullPath.StartsWith(basePath));
}`,
    }
  }

  /**
   * Generic Path Traversal Fix (fallback)
   */
  private getGenericPathTraversalFix(
    language: string,
    code: string
  ): LanguageAwareFix {
    return {
      language,
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// SECURE: Prevent path traversal

// 1. Extract filename only (remove directory components)
//    Use: basename(), Path.GetFileName(), etc.

// 2. Canonicalize the full path
//    Use: realpath(), Path.resolve(), GetFullPath()

// 3. Verify path stays within allowed base directory
//    Check: fullPath.startsWith(baseDir)

// 4. Reject paths containing:
//    - ".." (parent directory)
//    - Absolute paths (if expecting relative)
//    - Null bytes (can truncate paths)

// 5. Use allowlists for permitted file extensions`,
      explanation:
        'Extract filename, canonicalize path, and verify it stays within allowed directory.',
      imports: [],
      verificationTest: `// Test that path traversal sequences are rejected
// Input: "../../../etc/passwd"
// Expected: Only "passwd" is used, or request is rejected`,
    }
  }

  /**
   * CSRF fixes - language-specific
   */
  private generateCSRFFix(context: RemediationContext): LanguageAwareFix {
    const { language, framework, code } = context

    switch (language) {
      case 'python':
        return this.getPythonCSRFFix(code, framework)
      case 'javascript':
      case 'typescript':
        return this.getJavaScriptCSRFFix(code, framework)
      case 'java':
        return this.getJavaCSRFFix(code, framework)
      case 'php':
        return this.getPHPCSRFFix(code, framework)
      case 'go':
        return this.getGoCSRFFix(code, framework)
      case 'ruby':
        return this.getRubyCSRFFix(code, framework)
      case 'csharp':
        return this.getCSharpCSRFFix(code, framework)
      default:
        return this.getGenericCSRFFix(language, code)
    }
  }

  /**
   * Python CSRF Fix
   */
  private getPythonCSRFFix(code: string, framework?: string): LanguageAwareFix {
    if (framework === 'django' || code.includes('django')) {
      return {
        language: 'python',
        framework: 'django',
        vulnerableCode: code.trim(),
        fixedCode: `# Django has built-in CSRF protection

# 1. Ensure middleware is enabled (settings.py)
MIDDLEWARE = [
    'django.middleware.csrf.CsrfViewMiddleware',
    # ... other middleware
]

# 2. Include CSRF token in forms
<form method="post">
    {% csrf_token %}
    <!-- form fields -->
</form>

# 3. For AJAX requests, include token in headers
// JavaScript:
const csrftoken = document.querySelector('[name=csrfmiddlewaretoken]').value;
fetch('/api/endpoint', {
    method: 'POST',
    headers: {
        'X-CSRFToken': csrftoken,
        'Content-Type': 'application/json',
    },
    body: JSON.stringify(data),
});

# 4. If you need to exempt a view (not recommended)
from django.views.decorators.csrf import csrf_protect

@csrf_protect
def my_view(request):
    # This view requires CSRF token
    pass`,
        explanation:
          'Django provides built-in CSRF protection via middleware and {% csrf_token %}.',
        imports: ['from django.views.decorators.csrf import csrf_protect'],
        verificationTest: `def test_csrf_protection(self):
    response = self.client.post('/api/endpoint', data={})
    self.assertEqual(response.status_code, 403)  # CSRF validation failed`,
      }
    }

    if (framework === 'flask' || code.includes('flask')) {
      return {
        language: 'python',
        framework: 'flask',
        vulnerableCode: code.trim(),
        fixedCode: `# Use Flask-WTF for CSRF protection
from flask_wtf import FlaskForm, CSRFProtect

# 1. Initialize CSRF protection
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY')
csrf = CSRFProtect(app)

# 2. Include token in forms
<form method="post">
    {{ form.csrf_token }}
    <!-- or -->
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}"/>
</form>

# 3. For AJAX, include token in meta tag
<meta name="csrf-token" content="{{ csrf_token() }}">

// JavaScript:
const csrfToken = document.querySelector('meta[name="csrf-token"]').content;
fetch('/api/endpoint', {
    method: 'POST',
    headers: {
        'X-CSRFToken': csrfToken,
    },
    body: JSON.stringify(data),
});`,
        explanation:
          'Use Flask-WTF CSRFProtect for automatic CSRF token validation.',
        imports: ['from flask_wtf import CSRFProtect'],
        verificationTest: `def test_csrf_protection():
    response = client.post('/api/endpoint', data={})
    assert response.status_code == 400  # Missing CSRF token`,
      }
    }

    return {
      language: 'python',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `# Implement CSRF protection manually
import secrets
from functools import wraps

def generate_csrf_token():
    """Generate a random CSRF token"""
    return secrets.token_urlsafe(32)

def csrf_protect(f):
    """Decorator to validate CSRF tokens"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        token = request.form.get('csrf_token') or \\
                request.headers.get('X-CSRF-Token')
        session_token = session.get('csrf_token')

        if not token or not session_token or token != session_token:
            abort(403, 'CSRF validation failed')

        return f(*args, **kwargs)
    return decorated_function

# Store token in session on page load
@app.before_request
def setup_csrf():
    if 'csrf_token' not in session:
        session['csrf_token'] = generate_csrf_token()`,
      explanation:
        'Generate per-session CSRF tokens and validate on state-changing requests.',
      imports: ['import secrets'],
      verificationTest: `def test_csrf_protection():
    # Request without token should fail
    response = client.post('/api/endpoint')
    assert response.status_code == 403`,
    }
  }

  /**
   * JavaScript/TypeScript CSRF Fix
   */
  private getJavaScriptCSRFFix(
    code: string,
    framework?: string
  ): LanguageAwareFix {
    if (framework === 'express' || code.includes('express')) {
      return {
        language: 'javascript',
        framework: 'express',
        vulnerableCode: code.trim(),
        fixedCode: `// Use csurf middleware for CSRF protection
const csrf = require('csurf');
const cookieParser = require('cookie-parser');

// 1. Setup middleware
app.use(cookieParser());
app.use(csrf({ cookie: true }));

// 2. Provide token to templates/API
app.get('/form', (req, res) => {
  res.render('form', { csrfToken: req.csrfToken() });
});

// 3. Include in forms
<form method="POST" action="/submit">
  <input type="hidden" name="_csrf" value="{{csrfToken}}">
  <!-- form fields -->
</form>

// 4. For AJAX/fetch requests
app.get('/api/csrf-token', (req, res) => {
  res.json({ csrfToken: req.csrfToken() });
});

// Client-side:
const { csrfToken } = await fetch('/api/csrf-token').then(r => r.json());
fetch('/api/data', {
  method: 'POST',
  headers: {
    'CSRF-Token': csrfToken,
    'Content-Type': 'application/json',
  },
  body: JSON.stringify(data),
});`,
        explanation: 'Use csurf middleware for automatic CSRF token handling.',
        imports: ["const csrf = require('csurf');"],
        verificationTest: `test('CSRF protection', async () => {
  const res = await request(app)
    .post('/api/data')
    .send({ data: 'test' });
  expect(res.status).toBe(403); // Missing CSRF token
});`,
      }
    }

    return {
      language: 'javascript',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// Implement CSRF protection
const crypto = require('crypto');

// Generate CSRF token
function generateCsrfToken() {
  return crypto.randomBytes(32).toString('hex');
}

// Middleware to set and validate tokens
function csrfProtection(req, res, next) {
  if (req.method === 'GET') {
    // Generate and store token
    const token = generateCsrfToken();
    req.session.csrfToken = token;
    res.locals.csrfToken = token;
    return next();
  }

  // Validate token for state-changing requests
  const token = req.body._csrf || req.headers['x-csrf-token'];
  if (!token || token !== req.session.csrfToken) {
    return res.status(403).json({ error: 'Invalid CSRF token' });
  }

  next();
}

app.use(csrfProtection);`,
      explanation:
        'Generate per-session tokens and validate on POST/PUT/DELETE.',
      imports: ["const crypto = require('crypto');"],
      verificationTest: `test('CSRF protection', () => {
  // Request without token should fail
  const res = await request(app).post('/api/data');
  expect(res.status).toBe(403);
});`,
    }
  }

  /**
   * Java CSRF Fix
   */
  private getJavaCSRFFix(code: string, framework?: string): LanguageAwareFix {
    if (framework === 'spring' || code.includes('Spring')) {
      return {
        language: 'java',
        framework: 'spring',
        vulnerableCode: code.trim(),
        fixedCode: `// Spring Security provides CSRF protection by default

// 1. Ensure CSRF is enabled (it is by default)
@Configuration
@EnableWebSecurity
public class SecurityConfig extends WebSecurityConfigurerAdapter {
    @Override
    protected void configure(HttpSecurity http) throws Exception {
        http
            .csrf()
                .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
            // ... other config
    }
}

// 2. Include token in Thymeleaf forms (automatic)
<form th:action="@{/submit}" method="post">
    <!-- Token is added automatically -->
</form>

// 3. For AJAX requests
<meta name="_csrf" th:content="\${_csrf.token}"/>
<meta name="_csrf_header" th:content="\${_csrf.headerName}"/>

// JavaScript:
const token = document.querySelector('meta[name="_csrf"]').content;
const header = document.querySelector('meta[name="_csrf_header"]').content;
fetch('/api/data', {
    method: 'POST',
    headers: {
        [header]: token,
        'Content-Type': 'application/json',
    },
    body: JSON.stringify(data),
});`,
        explanation:
          'Spring Security enables CSRF by default. Use CookieCsrfTokenRepository for SPA.',
        imports: [
          'import org.springframework.security.web.csrf.CookieCsrfTokenRepository;',
        ],
        verificationTest: `@Test
public void testCsrfProtection() throws Exception {
    mockMvc.perform(post("/api/data"))
        .andExpect(status().isForbidden()); // Missing CSRF token
}`,
      }
    }

    return {
      language: 'java',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// Manual CSRF protection implementation
import java.security.SecureRandom;
import java.util.Base64;

public class CsrfProtection {
    private static final SecureRandom random = new SecureRandom();

    public static String generateToken() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().encodeToString(bytes);
    }

    public static boolean validateToken(String sessionToken, String requestToken) {
        return sessionToken != null &&
               requestToken != null &&
               sessionToken.equals(requestToken);
    }
}

// In servlet filter
@Override
protected void doFilterInternal(HttpServletRequest request,
        HttpServletResponse response, FilterChain chain) {

    if (!request.getMethod().equals("GET")) {
        String sessionToken = (String) request.getSession().getAttribute("csrfToken");
        String requestToken = request.getHeader("X-CSRF-Token");

        if (!CsrfProtection.validateToken(sessionToken, requestToken)) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN, "Invalid CSRF token");
            return;
        }
    }

    chain.doFilter(request, response);
}`,
      explanation: 'Generate per-session tokens and validate via filter.',
      imports: ['import java.security.SecureRandom;'],
      verificationTest: `@Test
public void testCsrfProtection() {
    // POST without token should fail
    Response response = client.post("/api/data");
    assertEquals(403, response.getStatus());
}`,
    }
  }

  /**
   * PHP CSRF Fix
   */
  private getPHPCSRFFix(code: string, framework?: string): LanguageAwareFix {
    if (framework === 'laravel' || code.includes('Laravel')) {
      return {
        language: 'php',
        framework: 'laravel',
        vulnerableCode: code.trim(),
        fixedCode: `// Laravel provides built-in CSRF protection

// 1. Token is automatically generated for sessions
// 2. Include in Blade forms
<form method="POST" action="/submit">
    @csrf
    <!-- form fields -->
</form>

// 3. For AJAX requests, include token in meta tag
<meta name="csrf-token" content="{{ csrf_token() }}">

// JavaScript:
$.ajaxSetup({
    headers: {
        'X-CSRF-TOKEN': $('meta[name="csrf-token"]').attr('content')
    }
});

// Or with fetch:
fetch('/api/data', {
    method: 'POST',
    headers: {
        'X-CSRF-TOKEN': document.querySelector('meta[name="csrf-token"]').content,
        'Content-Type': 'application/json',
    },
    body: JSON.stringify(data),
});

// 4. Exclude routes if needed (in VerifyCsrfToken middleware)
protected $except = [
    'api/webhook/*',  // Only for trusted webhooks with other auth
];`,
        explanation:
          'Laravel includes CSRF middleware by default. Use @csrf in forms.',
        imports: [],
        verificationTest: `public function testCsrfProtection() {
    $response = $this->post('/api/data', ['data' => 'test']);
    $response->assertStatus(419); // CSRF token mismatch
}`,
      }
    }

    return {
      language: 'php',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// Manual CSRF protection implementation

// 1. Generate token
function generateCsrfToken(): string {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

// 2. Validate token
function validateCsrfToken(string $token): bool {
    return isset($_SESSION['csrf_token']) &&
           hash_equals($_SESSION['csrf_token'], $token);
}

// 3. Include in forms
<form method="POST" action="/submit">
    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(generateCsrfToken()) ?>">
    <!-- form fields -->
</form>

// 4. Validate on POST
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';

    if (!validateCsrfToken($token)) {
        http_response_code(403);
        die('Invalid CSRF token');
    }

    // Process request...

    // Regenerate token after successful request (optional)
    unset($_SESSION['csrf_token']);
}`,
      explanation:
        'Generate per-session tokens using random_bytes() and validate with hash_equals().',
      imports: [],
      verificationTest: `public function testCsrfProtection() {
    // Request without token should fail
    $response = $this->post('/api/data');
    $this->assertEquals(403, $response->getStatusCode());
}`,
    }
  }

  /**
   * Go CSRF Fix
   */
  private getGoCSRFFix(code: string, framework?: string): LanguageAwareFix {
    return {
      language: 'go',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// Use gorilla/csrf for CSRF protection
import (
    "github.com/gorilla/csrf"
    "github.com/gorilla/mux"
)

func main() {
    r := mux.NewRouter()

    // Setup CSRF protection
    csrfMiddleware := csrf.Protect(
        []byte(os.Getenv("CSRF_KEY")), // 32-byte key
        csrf.Secure(true),              // HTTPS only
        csrf.HttpOnly(true),
    )

    r.HandleFunc("/form", showForm)
    r.HandleFunc("/submit", handleSubmit).Methods("POST")

    http.ListenAndServe(":8000", csrfMiddleware(r))
}

// Include token in templates
func showForm(w http.ResponseWriter, r *http.Request) {
    tmpl.Execute(w, map[string]interface{}{
        csrf.TemplateTag: csrf.TemplateField(r),
    })
}

// Template:
<form method="POST" action="/submit">
    {{ .csrfField }}
    <!-- form fields -->
</form>

// For AJAX, get token from cookie or header
// The package sets X-CSRF-Token header automatically`,
      explanation: 'Use gorilla/csrf middleware for automatic CSRF protection.',
      imports: ['"github.com/gorilla/csrf"'],
      verificationTest: `func TestCsrfProtection(t *testing.T) {
    // POST without token should fail
    req := httptest.NewRequest("POST", "/submit", nil)
    w := httptest.NewRecorder()
    handler.ServeHTTP(w, req)

    if w.Code != http.StatusForbidden {
        t.Errorf("Expected 403, got %d", w.Code)
    }
}`,
    }
  }

  /**
   * Ruby CSRF Fix
   */
  private getRubyCSRFFix(code: string, framework?: string): LanguageAwareFix {
    if (framework === 'rails' || code.includes('Rails')) {
      return {
        language: 'ruby',
        framework: 'rails',
        vulnerableCode: code.trim(),
        fixedCode: `# Rails provides built-in CSRF protection

# 1. Enable in ApplicationController (default)
class ApplicationController < ActionController::Base
  protect_from_forgery with: :exception
end

# 2. Token is automatically included in forms
<%= form_with url: '/submit', method: :post do |f| %>
  <!-- CSRF token included automatically -->
<% end %>

# 3. For AJAX requests, include token in meta tag
<%= csrf_meta_tags %>

# JavaScript:
const token = document.querySelector('meta[name="csrf-token"]').content;
fetch('/api/data', {
  method: 'POST',
  headers: {
    'X-CSRF-Token': token,
    'Content-Type': 'application/json',
  },
  body: JSON.stringify(data),
});

# 4. For API-only endpoints, you can skip (with proper auth)
class ApiController < ApplicationController
  skip_before_action :verify_authenticity_token
  # Ensure proper API authentication instead
end`,
        explanation:
          'Rails enables CSRF protection by default with protect_from_forgery.',
        imports: [],
        verificationTest: `test "CSRF protection" do
  post '/api/data', params: { data: 'test' }
  assert_response :unprocessable_entity # 422 for missing token
end`,
      }
    }

    return {
      language: 'ruby',
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `# Manual CSRF protection with Sinatra
require 'securerandom'

# Enable sessions
enable :sessions
set :session_secret, ENV['SESSION_SECRET']

# Generate token helper
helpers do
  def csrf_token
    session[:csrf_token] ||= SecureRandom.hex(32)
  end

  def csrf_tag
    %Q{<input type="hidden" name="csrf_token" value="#{csrf_token}">}
  end
end

# Validate on POST/PUT/DELETE
before do
  if ['POST', 'PUT', 'DELETE'].include?(request.request_method)
    token = params[:csrf_token] || request.env['HTTP_X_CSRF_TOKEN']

    unless token && Rack::Utils.secure_compare(token, session[:csrf_token])
      halt 403, 'Invalid CSRF token'
    end
  end
end

# In views
<form method="post">
  <%= csrf_tag %>
  <!-- form fields -->
</form>`,
      explanation:
        'Generate per-session tokens and validate using secure comparison.',
      imports: ["require 'securerandom'"],
      verificationTest: `def test_csrf_protection
  post '/api/data'
  assert_equal 403, last_response.status
end`,
    }
  }

  /**
   * C# CSRF Fix
   */
  private getCSharpCSRFFix(code: string, framework?: string): LanguageAwareFix {
    return {
      language: 'csharp',
      framework: framework || 'aspnet',
      vulnerableCode: code.trim(),
      fixedCode: `// ASP.NET Core provides built-in anti-forgery tokens

// 1. Add to Startup.cs
public void ConfigureServices(IServiceCollection services)
{
    services.AddControllersWithViews();
    services.AddAntiforgery(options =>
    {
        options.HeaderName = "X-CSRF-TOKEN";
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    });
}

// 2. Include in Razor forms (automatic with form tag helpers)
<form asp-controller="Home" asp-action="Submit" method="post">
    @Html.AntiForgeryToken()
    <!-- or with tag helper: token is automatic -->
</form>

// 3. Validate in controller
[HttpPost]
[ValidateAntiForgeryToken]
public IActionResult Submit(FormModel model)
{
    // Token validated automatically
    return Ok();
}

// 4. For AJAX requests
@inject Microsoft.AspNetCore.Antiforgery.IAntiforgery Antiforgery
<meta name="csrf-token" content="@Antiforgery.GetAndStoreTokens(Context).RequestToken">

// JavaScript:
const token = document.querySelector('meta[name="csrf-token"]').content;
fetch('/api/submit', {
    method: 'POST',
    headers: {
        'X-CSRF-TOKEN': token,
        'Content-Type': 'application/json',
    },
    body: JSON.stringify(data),
});`,
      explanation:
        'ASP.NET Core provides AntiForgery tokens. Use [ValidateAntiForgeryToken] attribute.',
      imports: [
        'using Microsoft.AspNetCore.Antiforgery;',
        'using Microsoft.AspNetCore.Mvc;',
      ],
      verificationTest: `[Fact]
public async Task TestCsrfProtection()
{
    var response = await _client.PostAsync("/api/submit", null);
    Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
}`,
    }
  }

  /**
   * Generic CSRF Fix (fallback)
   */
  private getGenericCSRFFix(language: string, code: string): LanguageAwareFix {
    return {
      language,
      framework: undefined,
      vulnerableCode: code.trim(),
      fixedCode: `// SECURE: Implement CSRF protection

// 1. Generate a cryptographically random token per session
//    Use: crypto.randomBytes(), SecureRandom, random_bytes()

// 2. Store token in session (server-side)

// 3. Include token in forms as hidden field or in meta tag
//    <input type="hidden" name="csrf_token" value="...">

// 4. For AJAX, send token in custom header
//    X-CSRF-Token: <token>

// 5. Validate token on all state-changing requests (POST, PUT, DELETE)
//    Use constant-time comparison to prevent timing attacks

// 6. Regenerate token after sensitive operations (optional)

// 7. Use SameSite=Strict/Lax cookie attribute for additional protection`,
      explanation:
        'Generate per-session tokens and validate on state-changing requests.',
      imports: [],
      verificationTest: `// Test that requests without valid CSRF token are rejected
// POST /api/data without token -> 403 Forbidden`,
    }
  }

  /**
   * Missing Authentication fixes - language-specific
   */
  private generateMissingAuthenticationFix(
    context: RemediationContext
  ): LanguageAwareFix {
    const { language, framework, code } = context

    if (language === 'python') {
      if (framework === 'flask') {
        return {
          language: 'python',
          framework: 'flask',
          vulnerableCode: code.trim(),
          fixedCode: `@app.route('/api/data', methods=['POST'])
@login_required  # Add authentication
def create_data():
    # Only authenticated users can access
    pass`,
          explanation:
            'Add @login_required decorator to protect Flask routes from unauthenticated access',
          imports: ['from flask_login import login_required'],
          verificationTest: `def test_authentication_required():
    response = client.post('/api/data')
    assert response.status_code == 401  # Unauthorized`,
        }
      }
      if (framework === 'django') {
        return {
          language: 'python',
          framework: 'django',
          vulnerableCode: code.trim(),
          fixedCode: `@login_required  # Add authentication
def my_view(request):
    # Only authenticated users can access
    pass`,
          explanation: 'Add @login_required decorator to protect Django views',
          imports: [
            'from django.contrib.auth.decorators import login_required',
          ],
          verificationTest: `def test_authentication_required():
    response = client.get('/my-view/')
    assert response.status_code == 302  # Redirect to login`,
        }
      }
    }

    if (language === 'javascript' || language === 'typescript') {
      return {
        language,
        framework: framework || 'express',
        vulnerableCode: code.trim(),
        fixedCode: `app.post('/api/data', authenticate, (req, res) => {
  // Only authenticated users can access
  res.json({ success: true })
})`,
        explanation: 'Add authentication middleware to protect Express routes',
        imports: ['const authenticate = require("./middleware/auth")'],
        verificationTest: `test('requires authentication', async () => {
  const res = await request(app).post('/api/data')
  expect(res.status).toBe(401)
})`,
      }
    }

    return this.generateGenericFix(context)
  }

  /**
   * Missing Authorization fixes - language-specific
   */
  private generateMissingAuthorizationFix(
    context: RemediationContext
  ): LanguageAwareFix {
    const { language, framework, code } = context

    if (language === 'python') {
      return {
        language: 'python',
        framework: framework || 'flask',
        vulnerableCode: code.trim(),
        fixedCode: `@app.route('/api/users/<int:user_id>', methods=['DELETE'])
@login_required
@admin_required  # Add authorization check
def delete_user(user_id):
    # Only admins can delete users
    pass`,
        explanation:
          'Add role-based authorization to restrict access to privileged operations',
        imports: ['from app.decorators import admin_required'],
        verificationTest: `def test_admin_required():
    response = client.delete('/api/users/1')
    assert response.status_code == 403  # Forbidden`,
      }
    }

    if (language === 'javascript' || language === 'typescript') {
      return {
        language,
        framework: framework || 'express',
        vulnerableCode: code.trim(),
        fixedCode: `app.delete('/api/users/:id', authenticate, authorize('admin'), (req, res) => {
  // Only admins can delete users
  res.json({ success: true })
})`,
        explanation:
          'Add role-based authorization middleware to restrict privileged operations',
        imports: ['const authorize = require("./middleware/authorize")'],
        verificationTest: `test('requires admin role', async () => {
  const res = await request(app).delete('/api/users/1').set('Authorization', 'Bearer user-token')
  expect(res.status).toBe(403)
})`,
      }
    }

    return this.generateGenericFix(context)
  }

  /**
   * Timing-attack fixes - constant-time secret comparison
   */
  private generateTimingAttackFix(
    context: RemediationContext
  ): LanguageAwareFix {
    const { language, framework, code } = context
    const lang = language.toLowerCase()

    if (lang === 'python') {
      return {
        language: 'python',
        framework: framework || 'python',
        vulnerableCode: code.trim(),
        fixedCode: `import hmac

# Constant-time compare for secrets / signatures
if hmac.compare_digest(provided, expected):
    accept()
else:
    reject()`,
        explanation:
          'Use hmac.compare_digest() so secret comparison does not leak timing information',
        imports: ['import hmac'],
        verificationTest: `def test_compare_digest_used():
    assert 'compare_digest' in open(__file__).read()`,
      }
    }

    return {
      language: lang === 'typescript' ? 'typescript' : 'javascript',
      framework: framework || 'node',
      vulnerableCode: code.trim(),
      fixedCode: `import crypto from 'crypto'

const a = Buffer.from(provided)
const b = Buffer.from(expected)
if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
  accept()
} else {
  reject()
}`,
      explanation:
        'Use crypto.timingSafeEqual on equal-length Buffers instead of === for secrets',
      imports: ["import crypto from 'crypto'"],
      verificationTest: `test('uses timingSafeEqual', () => {
  expect(source).toContain('timingSafeEqual')
})`,
    }
  }

  /**
   * Weak Session / Session Fixation fixes - language-specific
   */
  private generateWeakSessionFix(
    context: RemediationContext
  ): LanguageAwareFix {
    const { language, framework, code, cweId, vulnerabilityType } = context
    const isFixation =
      (cweId || '').includes('384') ||
      vulnerabilityType.toLowerCase().includes('fixation')

    if (language === 'python') {
      return {
        language: 'python',
        framework: framework || 'django',
        vulnerableCode: code.trim(),
        fixedCode: isFixation
          ? `# After successful authentication — rotate the session key
request.session.cycle_key()
request.session["user_id"] = user.id
request.session.save()`
          : `# settings.py
SECRET_KEY = os.environ.get('SECRET_KEY')  # Use environment variable
SESSION_COOKIE_SECURE = True  # HTTPS only
SESSION_COOKIE_HTTPONLY = True  # Prevent JavaScript access
SESSION_COOKIE_SAMESITE = 'Strict'  # CSRF protection`,
        explanation: isFixation
          ? 'Regenerate the session identifier after login to prevent session fixation'
          : 'Use strong session configuration with secure cookies and environment-based secrets',
        imports: isFixation ? [] : ['import os'],
        verificationTest: isFixation
          ? `def test_session_rotated_on_login():
    assert 'cycle_key' in open(__file__).read()`
          : `def test_secure_session():
    assert settings.SESSION_COOKIE_SECURE is True
    assert settings.SESSION_COOKIE_HTTPONLY is True`,
      }
    }

    if (language === 'javascript' || language === 'typescript') {
      return {
        language,
        framework: framework || 'express',
        vulnerableCode: code.trim(),
        fixedCode: isFixation
          ? `// Regenerate session ID after successful authentication
req.session.regenerate((err) => {
  if (err) return next(err)
  req.session.userId = user.id
  req.session.save(next)
})`
          : `app.use(session({
  secret: process.env.SESSION_SECRET,  // Strong random secret
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: true,  // HTTPS only
    httpOnly: true,  // Prevent JavaScript access
    sameSite: 'strict',  // CSRF protection
    maxAge: 3600000  // 1 hour expiration
  }
}))`,
        explanation: isFixation
          ? 'Call req.session.regenerate() after authentication; never accept session IDs from user input'
          : 'Configure session with strong secret, secure cookies, and proper expiration',
        imports: isFixation
          ? []
          : ['const session = require("express-session")'],
        verificationTest: isFixation
          ? `test('regenerates session after login', () => {
  expect(source).toContain('session.regenerate')
})`
          : `test('session has secure configuration', () => {
  expect(sessionConfig.cookie.secure).toBe(true)
  expect(sessionConfig.cookie.httpOnly).toBe(true)
})`,
      }
    }

    return this.generateGenericFix(context)
  }

  /**
   * IDOR / BOLA — require ownership check before object access (JS/TS + Python)
   */
  private generateIDORFix(
    context: RemediationContext
  ): LanguageAwareFix | null {
    const code = context.code.trim()
    const lang = context.language.toLowerCase()
    if (!code) return null

    // Already has an ownership / authz guard
    if (
      /owner|user_id|userId|current_user|req\.user|session\.user|assert_owner|authorize/i.test(
        code
      ) &&
      /===|==|!=|if\s*\(/.test(code)
    ) {
      return null
    }

    if (lang === 'python') {
      // Find object fetch by id and prepend ownership assert
      const fetch =
        code.match(
          /\b(\w+)\s*=\s*.*(?:get|objects\.get|filter)\s*\([^)]*(?:id|pk)\s*=\s*([^)]+)\)/
        ) || code.match(/\b(\w+)\s*=\s*.*\.get\s*\(\s*([^)]+)\s*\)/)
      if (!fetch) return null
      const obj = fetch[1]
      const fixed = [
        code,
        `if getattr(${obj}, "owner_id", None) != current_user.id:`,
        '    raise PermissionError("Forbidden")',
      ].join('\n')
      return {
        language: context.language,
        framework: context.framework,
        vulnerableCode: code,
        fixedCode: fixed,
        explanation:
          'Verify the authenticated user owns the object before returning or mutating it',
        imports: [],
        verificationTest: '',
      }
    }

    if (lang === 'javascript' || lang === 'typescript') {
      const fetch =
        code.match(
          /\b(?:const|let|var)\s+(\w+)\s*=\s*await\s+[^;]+(?:findById|findOne|get)\s*\([^)]+\)/
        ) ||
        code.match(
          /\b(?:const|let|var)\s+(\w+)\s*=\s*[^;]+(?:findById|findOne)\s*\([^)]+\)/
        )
      if (!fetch) return null
      const obj = fetch[1]
      const fixed = [
        code,
        `if (String(${obj}.userId ?? ${obj}.ownerId) !== String(req.user.id)) {`,
        "  return res.status(403).json({ error: 'Forbidden' })",
        '}',
      ].join('\n')
      return {
        language: context.language,
        framework: context.framework,
        vulnerableCode: code,
        fixedCode: fixed,
        explanation:
          'Compare object owner to the authenticated user before access',
        imports: [],
        verificationTest: '',
      }
    }

    return null
  }

  /**
   * Unsafe deserialization → safe loaders (JS/TS + Python)
   *
   * Declines pickle→json (format migration required). Only emits drop-in
   * safe_load / JSON.parse rewrites that preserve the input contract.
   */
  private generateDeserializationFix(
    context: RemediationContext
  ): LanguageAwareFix | null {
    const code = context.code
    const lang = context.language.toLowerCase()
    let fixed = code
    const imports: string[] = []

    if (lang === 'python') {
      // pickle.load(s) → json.loads breaks file objects and pickle bytes; defer.
      if (/pickle\.loads?\s*\(/.test(code)) {
        return null
      }
      if (/yaml\.load\s*\(/.test(code) && !/safe_load|Loader\s*=/.test(code)) {
        fixed = fixed.replace(/yaml\.load\s*\(/g, 'yaml.safe_load(')
      } else {
        return null
      }
    } else if (lang === 'javascript' || lang === 'typescript') {
      // Replace receiver.unserialize(...) with JSON.parse(...) — never
      // receiver.parse (wrong for aliased node-serialize imports).
      if (/\b[A-Za-z_$][\w$]*\.unserialize\s*\(/.test(code)) {
        fixed = fixed.replace(
          /\b[A-Za-z_$][\w$]*\.unserialize\s*\(/g,
          'JSON.parse('
        )
      } else {
        return null
      }
    } else {
      return null
    }

    if (fixed === code) return null
    return {
      language: context.language,
      framework: context.framework,
      vulnerableCode: code.trim(),
      fixedCode: fixed.trim(),
      explanation:
        'Use a safe deserializer (JSON / yaml.safe_load); never unpickle untrusted data',
      imports,
      verificationTest: '',
    }
  }

  /** Hostname literals embedded in the snippet (for SSRF allowlists). */
  private extractHostnameLiterals(code: string): string[] {
    const hosts = new Set<string>()
    const re = /https?:\/\/([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)/gi
    let m: RegExpExecArray | null
    while ((m = re.exec(code)) !== null) {
      const host = m[1].toLowerCase()
      if (
        !host ||
        host === 'localhost' ||
        host.endsWith('.local') ||
        /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)
      ) {
        continue
      }
      hosts.add(host)
    }
    return [...hosts]
  }

  /** First URL/target argument of a JS/TS outbound call. */
  private extractJsOutboundUrlExpr(code: string): string | null {
    const patterns = [
      /\bfetch\s*\(\s*([^,)\n]+)/,
      /\baxios\.(?:get|post|put|delete|patch|request)\s*\(\s*([^,)\n]+)/,
      /\bhttps?\.get\s*\(\s*([^,)\n]+)/,
      /\bhttp\.request\s*\(\s*([^,)\n]+)/,
    ]
    for (const re of patterns) {
      const m = code.match(re)
      if (m?.[1]?.trim()) return m[1].trim()
    }
    return null
  }

  /** First URL argument of a Python requests.* call. */
  private extractPyOutboundUrlExpr(code: string): string | null {
    const m = code.match(
      /\brequests\.(?:get|post|put|delete|head|request)\s*\(\s*([^,)\n]+)/
    )
    return m?.[1]?.trim() || null
  }

  /**
   * SSRF — allowlist host before outbound fetch (JS/TS + Python).
   *
   * Only emits a deterministic fix when the snippet contains concrete hostname
   * literals to allowlist, and validates the actual outbound URL expression
   * (not a presumed `url` binding) so guards cannot hit TDZ / wrong vars.
   */
  private generateSSRFFix(
    context: RemediationContext
  ): LanguageAwareFix | null {
    const code = context.code.trim()
    const lang = context.language.toLowerCase()
    if (!code) return null

    // Already allowlisted
    if (/allowlist|whitelist|ALLOWED_HOSTS|trusted.?host/i.test(code)) {
      return null
    }

    const hosts = this.extractHostnameLiterals(code)
    if (hosts.length === 0) {
      // Unknown permitted destinations — defer to LLM / config-aware path
      return null
    }

    if (
      lang === 'python' &&
      /requests\.(get|post|put|delete|head|request)\s*\(/.test(code)
    ) {
      const urlExpr = this.extractPyOutboundUrlExpr(code)
      if (!urlExpr) return null
      const hostLit = hosts.map(h => `"${h}"`).join(', ')
      // Bind + validate the real target, then substitute into the call.
      const guardedCall = code.replace(
        /\brequests\.(get|post|put|delete|head|request)\s*\(\s*([^,)\n]+)/,
        `requests.$1(__ssrf_url`
      )
      const fixed = [
        'from urllib.parse import urlparse',
        `ALLOWED_HOSTS = {${hostLit}}`,
        `__ssrf_url = ${urlExpr}`,
        'parsed = urlparse(__ssrf_url)',
        'if parsed.scheme not in ("http", "https") or parsed.hostname not in ALLOWED_HOSTS:',
        '    raise ValueError("Blocked SSRF target")',
        guardedCall,
      ].join('\n')
      return {
        language: context.language,
        framework: context.framework,
        vulnerableCode: code,
        fixedCode: fixed,
        explanation:
          'Allowlist destination hosts derived from the snippet before server-side requests',
        imports: ['from urllib.parse import urlparse'],
        verificationTest: '',
      }
    }

    if (
      (lang === 'javascript' || lang === 'typescript') &&
      /\bfetch\s*\(|axios\.(get|post|put|delete|patch|request)|https?\.get|http\.request/.test(
        code
      )
    ) {
      const urlExpr = this.extractJsOutboundUrlExpr(code)
      if (!urlExpr) return null
      const hostLit = hosts.map(h => `'${h}'`).join(', ')
      // Validate the outbound argument in place so init order cannot TDZ.
      const validated = `((() => { const __ssrfUrl = ${urlExpr}; const __ssrfParsed = new URL(__ssrfUrl); if (!['http:', 'https:'].includes(__ssrfParsed.protocol) || !ALLOWED_HOSTS.has(__ssrfParsed.hostname)) { throw new Error('Blocked SSRF target') } return __ssrfUrl })())`
      let fixedCall = code
      if (/\bfetch\s*\(/.test(code)) {
        fixedCall = code.replace(
          /\bfetch\s*\(\s*[^,)\n]+/,
          `fetch(${validated}`
        )
      } else if (
        /\baxios\.(?:get|post|put|delete|patch|request)\s*\(/.test(code)
      ) {
        fixedCall = code.replace(
          /\baxios\.(get|post|put|delete|patch|request)\s*\(\s*[^,)\n]+/,
          `axios.$1(${validated}`
        )
      } else if (/\bhttps?\.get\s*\(/.test(code)) {
        fixedCall = code.replace(
          /\b(https?\.get)\s*\(\s*[^,)\n]+/,
          `$1(${validated}`
        )
      } else if (/\bhttp\.request\s*\(/.test(code)) {
        fixedCall = code.replace(
          /\bhttp\.request\s*\(\s*[^,)\n]+/,
          `http.request(${validated}`
        )
      } else {
        return null
      }
      const fixed = [
        `const ALLOWED_HOSTS = new Set([${hostLit}])`,
        fixedCall,
      ].join('\n')
      return {
        language: context.language,
        framework: context.framework,
        vulnerableCode: code,
        fixedCode: fixed,
        explanation:
          'Allowlist destination hosts derived from the snippet before server-side fetches',
        imports: [],
        verificationTest: '',
      }
    }

    return null
  }

  /**
   * Hardcoded secrets → environment variables (JS/TS + Python)
   */
  private generateHardcodedSecretFix(
    context: RemediationContext
  ): LanguageAwareFix | null {
    const code = context.code
    const lang = context.language.toLowerCase()
    let fixed: string | null = null
    let imports: string[] = []

    if (lang === 'python') {
      const m = code.match(
        /\b(password|api_key|apikey|secret|token|API_KEY|SECRET)\b\s*=\s*['"][^'"]+['"]/i
      )
      if (!m) return null
      const ident = m[1]
      const envKey = ident
        .replace(/([a-z])([A-Z])/g, '$1_$2')
        .toUpperCase()
        .replace(/[^A-Z0-9_]/g, '_')
      fixed = code.replace(m[0], `${ident} = os.environ["${envKey}"]`)
      imports = ['import os']
    } else if (lang === 'javascript' || lang === 'typescript') {
      const m = code.match(
        /\b(const|let|var)?\s*(password|apiKey|api_key|secret|token|API_KEY)\b\s*=\s*['"][^'"]+['"]/i
      )
      if (!m) return null
      const decl = m[1] ? `${m[1]} ` : ''
      const ident = m[2]
      const envKey = ident
        .replace(/([a-z])([A-Z])/g, '$1_$2')
        .toUpperCase()
        .replace(/[^A-Z0-9_]/g, '_')
      fixed = code.replace(m[0], `${decl}${ident} = process.env.${envKey}`)
    } else {
      return null
    }

    if (!fixed || fixed === code) return null
    return {
      language: context.language,
      framework: context.framework,
      vulnerableCode: code.trim(),
      fixedCode: fixed.trim(),
      explanation: 'Load secrets from environment variables, not source',
      imports,
      verificationTest: '',
    }
  }

  /**
   * Weak crypto / insecure random → SHA-256 / secrets
   */
  private generateWeakCryptoFix(
    context: RemediationContext
  ): LanguageAwareFix | null {
    const code = context.code
    const lang = context.language.toLowerCase()
    let fixed = code
    let imports: string[] = []

    if (lang === 'python') {
      fixed = fixed.replace(/hashlib\.md5\s*\(/gi, 'hashlib.sha256(')
      fixed = fixed.replace(/hashlib\.sha1\s*\(/gi, 'hashlib.sha256(')
      imports = ['import hashlib']
    } else if (lang === 'javascript' || lang === 'typescript') {
      fixed = fixed.replace(
        /createHash\(\s*['"]md5['"]\s*\)/gi,
        "createHash('sha256')"
      )
      fixed = fixed.replace(
        /createHash\(\s*['"]sha1['"]\s*\)/gi,
        "createHash('sha256')"
      )
      fixed = fixed.replace(
        /Math\.random\s*\(\s*\)/g,
        'crypto.randomInt(0, 1e9) / 1e9'
      )
      imports = ["const crypto = require('crypto')"]
    } else {
      return null
    }

    if (fixed === code) return null
    return {
      language: context.language,
      framework: context.framework,
      vulnerableCode: code.trim(),
      fixedCode: fixed.trim(),
      explanation:
        'Replace weak hashing / insecure randomness with modern crypto',
      imports,
      verificationTest: '',
    }
  }

  /**
   * XXE — prefer defusedxml / disable external entities
   */
  private generateXXEFix(context: RemediationContext): LanguageAwareFix | null {
    const code = context.code
    const lang = context.language.toLowerCase()
    let fixed: string | null = null
    let imports: string[] = []

    if (lang === 'python') {
      if (/from\s+xml\.etree/.test(code) || /import\s+xml\.etree/.test(code)) {
        fixed = code
          .replace(
            /from\s+xml\.etree(?:\.ElementTree)?\s+import\s+ElementTree\s+as\s+ET/g,
            'from defusedxml import ElementTree as ET'
          )
          .replace(
            /from\s+xml\.etree\s+import\s+ElementTree/g,
            'from defusedxml import ElementTree'
          )
        imports = ['from defusedxml import ElementTree as ET']
      }
    } else if (lang === 'javascript' || lang === 'typescript') {
      if (/parseXml\s*\(/.test(code)) {
        fixed = code.replace(
          /parseXml\s*\(\s*([^)]+)\s*\)/,
          'parseXml($1, { noent: false, nonet: true, dtdload: false })'
        )
      }
    }

    if (!fixed || fixed === code) return null
    return {
      language: context.language,
      framework: context.framework,
      vulnerableCode: code.trim(),
      fixedCode: fixed.trim(),
      explanation: 'Disable XML external entity resolution',
      imports,
      verificationTest: '',
    }
  }

  /**
   * Open redirect — allowlist relative destinations
   */
  private generateOpenRedirectFix(
    context: RemediationContext
  ): LanguageAwareFix | null {
    const code = context.code
    const lang = context.language.toLowerCase()

    if (lang === 'python' && /redirect\s*\(/.test(code)) {
      const fixed = [
        'next_url = request.GET.get("next", "/")',
        'parsed = urlparse(next_url)',
        'if parsed.netloc or not next_url.startswith("/"):',
        '    next_url = "/"',
        'return redirect(next_url)',
      ].join('\n')
      // Only when the vulnerable line is a direct redirect of user input
      if (!/redirect\s*\(\s*(request\.|.*GET|.*query)/i.test(code)) {
        return null
      }
      return {
        language: context.language,
        framework: context.framework,
        vulnerableCode: code.trim(),
        fixedCode: fixed,
        explanation: 'Allowlist redirect targets to same-origin relative paths',
        imports: ['from urllib.parse import urlparse'],
        verificationTest: '',
      }
    }

    if (
      (lang === 'javascript' || lang === 'typescript') &&
      /res\.redirect\s*\(/.test(code)
    ) {
      if (!/res\.redirect\s*\(\s*(req\.|.*query|.*body)/i.test(code)) {
        return null
      }
      const fixed = [
        'const nextUrl = String(req.query.next || "/")',
        'const safe = nextUrl.startsWith("/") && !nextUrl.startsWith("//") ? nextUrl : "/"',
        'res.redirect(safe)',
      ].join('\n')
      return {
        language: context.language,
        framework: context.framework,
        vulnerableCode: code.trim(),
        fixedCode: fixed,
        explanation: 'Allowlist redirect targets to relative paths',
        imports: [],
        verificationTest: '',
      }
    }

    return null
  }

  /**
   * Generic fix (fallback) — kept for internal callers; generateFix no longer
   * returns this as an applyable patch (returns null instead).
   */
  private generateGenericFix(context: RemediationContext): LanguageAwareFix {
    return {
      language: context.language,
      framework: context.framework,
      vulnerableCode: context.code.trim(),
      fixedCode: '',
      explanation: 'No language-specific template for this vulnerability type',
      imports: [],
      verificationTest: '',
    }
  }

  /**
   * Detect framework from code
   */
  detectFramework(code: string, language: string): string | undefined {
    const normalizedLang = language.toLowerCase()

    // Python frameworks
    if (normalizedLang === 'python') {
      if (code.includes('from flask') || code.includes('import flask'))
        return 'flask'
      if (code.includes('from django') || code.includes('import django'))
        return 'django'
      if (code.includes('sqlalchemy')) return 'sqlalchemy'
      if (code.includes('fastapi')) return 'fastapi'
    }

    // JavaScript/TypeScript frameworks
    if (normalizedLang === 'javascript' || normalizedLang === 'typescript') {
      if (code.includes('express')) return 'express'
      if (code.includes('sequelize')) return 'sequelize'
      if (code.includes('typeorm')) return 'typeorm'
      if (code.includes('prisma')) return 'prisma'
      if (code.includes('next')) return 'nextjs'
      if (code.includes('react')) return 'react'
    }

    // Java frameworks
    if (normalizedLang === 'java') {
      if (code.includes('springframework') || code.includes('JdbcTemplate'))
        return 'spring'
      if (code.includes('hibernate')) return 'hibernate'
    }

    // PHP frameworks
    if (normalizedLang === 'php') {
      if (code.includes('Laravel') || code.includes('Illuminate'))
        return 'laravel'
      if (code.includes('Symfony')) return 'symfony'
    }

    // Ruby frameworks
    if (normalizedLang === 'ruby') {
      if (code.includes('ActiveRecord') || code.includes('Rails'))
        return 'rails'
    }

    // C# frameworks
    if (normalizedLang === 'csharp') {
      if (code.includes('EntityFramework') || code.includes('DbContext'))
        return 'entityframework'
      if (code.includes('ASP.NET')) return 'aspnet'
    }

    return undefined
  }
}

/**
 * Singleton instance
 */
let languageAwareRemediationService: LanguageAwareRemediationService | null =
  null

/**
 * Get or create the language-aware remediation service
 */
export function getLanguageAwareRemediationService(): LanguageAwareRemediationService {
  if (!languageAwareRemediationService) {
    languageAwareRemediationService = new LanguageAwareRemediationService()
  }
  return languageAwareRemediationService
}
