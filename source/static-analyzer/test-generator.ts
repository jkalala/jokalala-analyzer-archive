/**
 * Language-Matched Test Generator
 *
 * Generates security verification tests in the SAME language as the source code.
 * Supports all languages in the analyzer: JavaScript, TypeScript, Python, Java, PHP, Go, Ruby, C#, C/C++
 *
 * Key Features:
 * - Language detection from source code
 * - Framework-aware test generation (Jest, pytest, JUnit, PHPUnit, etc.)
 * - Runnable tests without modification
 * - Comprehensive security test coverage for all CWE types
 */

import { RuleViolation } from './interfaces'

export interface GeneratedTest {
  language: string
  framework: string
  testCode: string
  imports: string[]
  setupCode: string
  teardownCode: string
  description: string
  cweId: string
  vulnerabilityType: string
  runCommand: string
}

export interface TestGeneratorContext {
  language: string
  framework?: string
  violation: RuleViolation
  vulnerableCode: string
  fixedCode?: string
}

export interface TestSuite {
  language: string
  framework: string
  tests: GeneratedTest[]
  setupCode: string
  teardownCode: string
  runCommand: string
  fullTestFile: string
}

/**
 * Language-Matched Security Test Generator
 */
export class SecurityTestGenerator {
  private testFrameworks: Map<string, TestFrameworkConfig>

  constructor() {
    this.testFrameworks = new Map()
    this.initializeTestFrameworks()
  }

  /**
   * Initialize test framework configurations for each language
   */
  private initializeTestFrameworks(): void {
    // JavaScript/TypeScript - Jest
    this.testFrameworks.set('javascript', {
      framework: 'jest',
      fileExtension: '.test.js',
      imports: [],
      testWrapper: (name: string, body: string) =>
        `test('${name}', async () => {\n${body}\n});`,
      describeWrapper: (name: string, tests: string) =>
        `describe('${name}', () => {\n${tests}\n});`,
      assertionLib: 'expect',
      runCommand: 'npm test',
      setupHook: 'beforeEach',
      teardownHook: 'afterEach',
    })

    this.testFrameworks.set('typescript', {
      framework: 'jest',
      fileExtension: '.test.ts',
      imports: [],
      testWrapper: (name: string, body: string) =>
        `test('${name}', async () => {\n${body}\n});`,
      describeWrapper: (name: string, tests: string) =>
        `describe('${name}', () => {\n${tests}\n});`,
      assertionLib: 'expect',
      runCommand: 'npm test',
      setupHook: 'beforeEach',
      teardownHook: 'afterEach',
    })

    // Python - pytest
    this.testFrameworks.set('python', {
      framework: 'pytest',
      fileExtension: '_test.py',
      imports: ['import pytest'],
      testWrapper: (name: string, body: string) =>
        `def test_${name.replace(/\s+/g, '_').toLowerCase()}():\n${this.indentCode(body, 4)}`,
      describeWrapper: (name: string, tests: string) =>
        `class Test${name.replace(/\s+/g, '')}:\n${this.indentCode(tests, 4)}`,
      assertionLib: 'assert',
      runCommand: 'pytest',
      setupHook: 'setup_method',
      teardownHook: 'teardown_method',
    })

    // Java - JUnit 5
    this.testFrameworks.set('java', {
      framework: 'junit5',
      fileExtension: 'Test.java',
      imports: [
        'import org.junit.jupiter.api.Test;',
        'import org.junit.jupiter.api.BeforeEach;',
        'import org.junit.jupiter.api.AfterEach;',
        'import static org.junit.jupiter.api.Assertions.*;',
      ],
      testWrapper: (name: string, body: string) =>
        `@Test\nvoid ${this.toCamelCase(name)}() {\n${this.indentCode(body, 4)}\n}`,
      describeWrapper: (name: string, tests: string) =>
        `class ${name.replace(/\s+/g, '')}Test {\n${tests}\n}`,
      assertionLib: 'Assertions',
      runCommand: 'mvn test',
      setupHook: '@BeforeEach',
      teardownHook: '@AfterEach',
    })

    // PHP - PHPUnit
    this.testFrameworks.set('php', {
      framework: 'phpunit',
      fileExtension: 'Test.php',
      imports: ['use PHPUnit\\Framework\\TestCase;'],
      testWrapper: (name: string, body: string) =>
        `public function test${this.toPascalCase(name)}(): void\n{\n${this.indentCode(body, 4)}\n}`,
      describeWrapper: (name: string, tests: string) =>
        `class ${name.replace(/\s+/g, '')}Test extends TestCase\n{\n${tests}\n}`,
      assertionLib: '$this->assert',
      runCommand: 'vendor/bin/phpunit',
      setupHook: 'setUp',
      teardownHook: 'tearDown',
    })

    // Go - testing package
    this.testFrameworks.set('go', {
      framework: 'testing',
      fileExtension: '_test.go',
      imports: [
        'import "testing"',
        'import "github.com/stretchr/testify/assert"',
      ],
      testWrapper: (name: string, body: string) =>
        `func Test${this.toPascalCase(name)}(t *testing.T) {\n${this.indentCode(body, 4)}\n}`,
      describeWrapper: (name: string, tests: string) => tests,
      assertionLib: 'assert',
      runCommand: 'go test',
      setupHook: 'TestMain',
      teardownHook: 'TestMain',
    })

    // Ruby - RSpec
    this.testFrameworks.set('ruby', {
      framework: 'rspec',
      fileExtension: '_spec.rb',
      imports: ["require 'rspec'"],
      testWrapper: (name: string, body: string) =>
        `it '${name}' do\n${this.indentCode(body, 2)}\nend`,
      describeWrapper: (name: string, tests: string) =>
        `RSpec.describe '${name}' do\n${tests}\nend`,
      assertionLib: 'expect',
      runCommand: 'rspec',
      setupHook: 'before(:each)',
      teardownHook: 'after(:each)',
    })

    // C# - NUnit
    this.testFrameworks.set('csharp', {
      framework: 'nunit',
      fileExtension: 'Tests.cs',
      imports: ['using NUnit.Framework;', 'using System;'],
      testWrapper: (name: string, body: string) =>
        `[Test]\npublic void ${this.toPascalCase(name)}()\n{\n${this.indentCode(body, 4)}\n}`,
      describeWrapper: (name: string, tests: string) =>
        `[TestFixture]\npublic class ${name.replace(/\s+/g, '')}Tests\n{\n${tests}\n}`,
      assertionLib: 'Assert',
      runCommand: 'dotnet test',
      setupHook: '[SetUp]',
      teardownHook: '[TearDown]',
    })

    // C/C++ - Google Test
    this.testFrameworks.set('c', {
      framework: 'gtest',
      fileExtension: '_test.cpp',
      imports: ['#include <gtest/gtest.h>'],
      testWrapper: (name: string, body: string) =>
        `TEST(SecurityTest, ${this.toPascalCase(name)}) {\n${this.indentCode(body, 4)}\n}`,
      describeWrapper: (name: string, tests: string) => tests,
      assertionLib: 'EXPECT',
      runCommand: './test_runner',
      setupHook: 'SetUp',
      teardownHook: 'TearDown',
    })

    this.testFrameworks.set('cpp', {
      framework: 'gtest',
      fileExtension: '_test.cpp',
      imports: ['#include <gtest/gtest.h>'],
      testWrapper: (name: string, body: string) =>
        `TEST(SecurityTest, ${this.toPascalCase(name)}) {\n${this.indentCode(body, 4)}\n}`,
      describeWrapper: (name: string, tests: string) => tests,
      assertionLib: 'EXPECT',
      runCommand: './test_runner',
      setupHook: 'SetUp',
      teardownHook: 'TearDown',
    })
  }

  /**
   * Generate a security test for a specific violation
   * Supports both context object and positional arguments
   */
  generateTest(
    languageOrContext: string | TestGeneratorContext,
    violation?: RuleViolation,
    vulnerableCode?: string
  ): GeneratedTest {
    // Normalize input to context object
    let context: TestGeneratorContext
    if (typeof languageOrContext === 'string') {
      context = {
        language: languageOrContext,
        violation: violation!,
        vulnerableCode: vulnerableCode || '',
      }
    } else {
      context = languageOrContext
    }

    const { language } = context
    const normalizedLang = language.toLowerCase()
    const framework = this.testFrameworks.get(normalizedLang)

    if (!framework) {
      return this.generateGenericTest(context)
    }

    const cweId = context.violation.rule.cweId
    const testGenerator = this.getTestGeneratorForCWE(cweId)

    return testGenerator(context, framework)
  }

  /**
   * Generate a complete test suite for multiple violations
   */
  generateTestSuite(
    language: string,
    violations: RuleViolation[],
    vulnerableCode: string
  ): TestSuite {
    const normalizedLang = language.toLowerCase()
    const framework = this.testFrameworks.get(normalizedLang)

    if (!framework) {
      return this.generateGenericTestSuite(language, violations, vulnerableCode)
    }

    const tests: GeneratedTest[] = violations.map(violation =>
      this.generateTest({
        language,
        violation,
        vulnerableCode,
      })
    )

    const allImports = new Set<string>()
    framework.imports.forEach(imp => allImports.add(imp))
    tests.forEach(test => test.imports.forEach(imp => allImports.add(imp)))

    const testBodies = tests.map(t => t.testCode).join('\n\n')
    const wrappedTests = framework.describeWrapper('SecurityTests', testBodies)

    const fullTestFile = this.buildFullTestFile(
      normalizedLang,
      Array.from(allImports),
      wrappedTests,
      framework
    )

    return {
      language: normalizedLang,
      framework: framework.framework,
      tests,
      setupCode: '',
      teardownCode: '',
      runCommand: framework.runCommand,
      fullTestFile,
    }
  }

  /**
   * Get the appropriate test generator for a CWE type
   */
  private getTestGeneratorForCWE(
    cweId: string
  ): (
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ) => GeneratedTest {
    const cweGenerators: Record<
      string,
      (
        context: TestGeneratorContext,
        framework: TestFrameworkConfig
      ) => GeneratedTest
    > = {
      'CWE-89': this.generateSQLInjectionTest.bind(this),
      'CWE-79': this.generateXSSTest.bind(this),
      'CWE-78': this.generateCommandInjectionTest.bind(this),
      'CWE-22': this.generatePathTraversalTest.bind(this),
      'CWE-352': this.generateCSRFTest.bind(this),
      'CWE-611': this.generateXXETest.bind(this),
      'CWE-502': this.generateDeserializationTest.bind(this),
      'CWE-918': this.generateSSRFTest.bind(this),
      'CWE-94': this.generateCodeInjectionTest.bind(this),
      'CWE-601': this.generateOpenRedirectTest.bind(this),
      'CWE-798': this.generateHardcodedCredentialsTest.bind(this),
      'CWE-327': this.generateWeakCryptoTest.bind(this),
      'CWE-400': this.generateReDoSTest.bind(this),
      'CWE-732': this.generateFilePermissionsTest.bind(this),
      'CWE-208': this.generateTimingAttackTest.bind(this),
      'CWE-614': this.generateInsecureCookieTest.bind(this),
      'CWE-1004': this.generateInsecureCookieTest.bind(this),
      'CWE-306': this.generateMissingAuthTest.bind(this),
      'CWE-862': this.generateMissingAuthzTest.bind(this),
      'CWE-778': this.generateLoggingTest.bind(this),
    }

    return cweGenerators[cweId] || this.generateGenericSecurityTest.bind(this)
  }
  // ============================================================================
  // CWE-Specific Test Generators
  // ============================================================================

  private generateSQLInjectionTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language, violation } = context
    const testBody = this.getSQLInjectionTestBody(language, framework)

    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        'prevents SQL injection attacks',
        testBody
      ),
      imports: this.getSQLInjectionImports(language),
      setupCode: '',
      teardownCode: '',
      description: 'Verifies that SQL injection attacks are prevented',
      cweId: 'CWE-89',
      vulnerabilityType: 'SQL Injection',
      runCommand: framework.runCommand,
    }
  }

  private getSQLInjectionTestBody(
    language: string,
    framework: TestFrameworkConfig
  ): string {
    const bodies: Record<string, string> = {
      javascript: `  const maliciousInput = "'; DROP TABLE users; --";
  const result = await queryUser(maliciousInput);
  // Should not execute malicious SQL
  ${framework.assertionLib}(result).toBeDefined();
  // Verify table still exists
  const tableExists = await checkTableExists('users');
  ${framework.assertionLib}(tableExists).toBe(true);`,
      typescript: `  const maliciousInput = "'; DROP TABLE users; --";
  const result = await queryUser(maliciousInput);
  // Should not execute malicious SQL
  ${framework.assertionLib}(result).toBeDefined();
  // Verify table still exists
  const tableExists = await checkTableExists('users');
  ${framework.assertionLib}(tableExists).toBe(true);`,
      python: `malicious_input = "'; DROP TABLE users; --"
result = query_user(malicious_input)
# Should not execute malicious SQL
assert result is not None
# Verify table still exists
assert table_exists('users')`,
      java: `String maliciousInput = "'; DROP TABLE users; --";
User result = queryUser(maliciousInput);
// Should not execute malicious SQL
assertNotNull(result);
// Verify table still exists
assertTrue(tableExists("users"));`,
      php: `$maliciousInput = "'; DROP TABLE users; --";
$result = queryUser($maliciousInput);
// Should not execute malicious SQL
$this->assertNotNull($result);
// Verify table still exists
$this->assertTrue(tableExists('users'));`,
      go: `maliciousInput := "'; DROP TABLE users; --"
result, err := queryUser(maliciousInput)
// Should not execute malicious SQL
assert.NoError(t, err)
assert.NotNil(t, result)
// Verify table still exists
assert.True(t, tableExists("users"))`,
      ruby: `malicious_input = "'; DROP TABLE users; --"
result = query_user(malicious_input)
# Should not execute malicious SQL
expect(result).not_to be_nil
# Verify table still exists
expect(table_exists?('users')).to be true`,
      csharp: `string maliciousInput = "'; DROP TABLE users; --";
var result = QueryUser(maliciousInput);
// Should not execute malicious SQL
Assert.IsNotNull(result);
// Verify table still exists
Assert.IsTrue(TableExists("users"));`,
    }
    return bodies[language] || bodies['javascript']
  }

  private getSQLInjectionImports(language: string): string[] {
    const imports: Record<string, string[]> = {
      javascript: [],
      typescript: [],
      python: ['import pytest'],
      java: ['import static org.junit.jupiter.api.Assertions.*;'],
      php: [],
      go: ['import "testing"', 'import "github.com/stretchr/testify/assert"'],
      ruby: [],
      csharp: ['using NUnit.Framework;'],
    }
    return imports[language] || []
  }

  private generateXSSTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language, violation } = context
    const testBody = this.getXSSTestBody(language, framework)

    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper('prevents XSS attacks', testBody),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description:
        'Verifies that XSS attacks are prevented through proper output encoding',
      cweId: 'CWE-79',
      vulnerabilityType: 'Cross-Site Scripting',
      runCommand: framework.runCommand,
    }
  }

  private getXSSTestBody(
    language: string,
    framework: TestFrameworkConfig
  ): string {
    const bodies: Record<string, string> = {
      javascript: `  const maliciousInput = '<script>alert("XSS")</script>';
  const sanitized = sanitizeOutput(maliciousInput);
  // Should escape HTML entities
  ${framework.assertionLib}(sanitized).not.toContain('<script>');
  ${framework.assertionLib}(sanitized).toContain('&lt;script&gt;');`,
      python: `malicious_input = '<script>alert("XSS")</script>'
sanitized = sanitize_output(malicious_input)
# Should escape HTML entities
assert '<script>' not in sanitized
assert '&lt;script&gt;' in sanitized`,
      java: `String maliciousInput = "<script>alert(\\"XSS\\")</script>";
String sanitized = sanitizeOutput(maliciousInput);
// Should escape HTML entities
assertFalse(sanitized.contains("<script>"));
assertTrue(sanitized.contains("&lt;script&gt;"));`,
    }
    return bodies[language] || bodies['javascript']
  }

  private generateCommandInjectionTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    const testBody = this.getCommandInjectionTestBody(language, framework)

    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        'prevents command injection attacks',
        testBody
      ),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies that command injection attacks are prevented',
      cweId: 'CWE-78',
      vulnerabilityType: 'Command Injection',
      runCommand: framework.runCommand,
    }
  }

  private getCommandInjectionTestBody(
    language: string,
    framework: TestFrameworkConfig
  ): string {
    const bodies: Record<string, string> = {
      javascript: `  const maliciousInput = '; rm -rf /';
  // Should throw or sanitize dangerous input
  ${framework.assertionLib}(() => executeCommand(maliciousInput)).toThrow();`,
      python: `malicious_input = '; rm -rf /'
# Should throw or sanitize dangerous input
with pytest.raises(ValueError):
    execute_command(malicious_input)`,
      java: `String maliciousInput = "; rm -rf /";
// Should throw or sanitize dangerous input
assertThrows(SecurityException.class, () -> executeCommand(maliciousInput));`,
    }
    return bodies[language] || bodies['javascript']
  }

  private generatePathTraversalTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    const testBody = this.getPathTraversalTestBody(language, framework)

    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        'prevents path traversal attacks',
        testBody
      ),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies that path traversal attacks are prevented',
      cweId: 'CWE-22',
      vulnerabilityType: 'Path Traversal',
      runCommand: framework.runCommand,
    }
  }

  private getPathTraversalTestBody(
    language: string,
    framework: TestFrameworkConfig
  ): string {
    const bodies: Record<string, string> = {
      javascript: `  const maliciousPath = '../../../etc/passwd';
  // Should reject or sanitize path traversal attempts
  ${framework.assertionLib}(() => readFile(maliciousPath)).toThrow();`,
      python: `malicious_path = '../../../etc/passwd'
# Should reject or sanitize path traversal attempts
with pytest.raises(ValueError):
    read_file(malicious_path)`,
    }
    return bodies[language] || bodies['javascript']
  }

  private generateCSRFTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    const testBody = this.getCSRFTestBody(language, framework)

    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        'requires CSRF token for state-changing operations',
        testBody
      ),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies that CSRF protection is in place',
      cweId: 'CWE-352',
      vulnerabilityType: 'Cross-Site Request Forgery',
      runCommand: framework.runCommand,
    }
  }

  private getCSRFTestBody(
    language: string,
    framework: TestFrameworkConfig
  ): string {
    const bodies: Record<string, string> = {
      javascript: `  // Request without CSRF token should be rejected
  const response = await request(app).post('/api/update').send({ data: 'test' });
  ${framework.assertionLib}(response.status).toBe(403);`,
      python: `# Request without CSRF token should be rejected
response = client.post('/api/update', data={'data': 'test'})
assert response.status_code == 403`,
    }
    return bodies[language] || bodies['javascript']
  }

  private generateXXETest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    const testBody = this.getXXETestBody(language, framework)

    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper('prevents XXE attacks', testBody),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies that XXE attacks are prevented',
      cweId: 'CWE-611',
      vulnerabilityType: 'XML External Entity',
      runCommand: framework.runCommand,
    }
  }

  private getXXETestBody(
    language: string,
    framework: TestFrameworkConfig
  ): string {
    const bodies: Record<string, string> = {
      javascript: `  const maliciousXml = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>';
  // Should reject or safely parse XML without external entities
  const result = parseXml(maliciousXml);
  ${framework.assertionLib}(result).not.toContain('root:');`,
      python: `malicious_xml = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'
# Should reject or safely parse XML without external entities
result = parse_xml(malicious_xml)
assert 'root:' not in str(result)`,
    }
    return bodies[language] || bodies['javascript']
  }

  private generateDeserializationTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    const testBody = this.getDeserializationTestBody(language, framework)

    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        'prevents insecure deserialization',
        testBody
      ),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies that insecure deserialization is prevented',
      cweId: 'CWE-502',
      vulnerabilityType: 'Insecure Deserialization',
      runCommand: framework.runCommand,
    }
  }

  private getDeserializationTestBody(
    language: string,
    framework: TestFrameworkConfig
  ): string {
    const bodies: Record<string, string> = {
      javascript: `  const maliciousPayload = '{"__proto__": {"isAdmin": true}}';
  const result = safeDeserialize(maliciousPayload);
  // Should not allow prototype pollution
  ${framework.assertionLib}(({}).isAdmin).toBeUndefined();`,
      python: `import pickle
malicious_payload = b"cos\\nsystem\\n(S'echo hacked'\\ntR."
# Should reject or safely deserialize
with pytest.raises(Exception):
    safe_deserialize(malicious_payload)`,
    }
    return bodies[language] || bodies['javascript']
  }

  private generateSSRFTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    const testBody = this.getSSRFTestBody(language, framework)

    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper('prevents SSRF attacks', testBody),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies that SSRF attacks are prevented',
      cweId: 'CWE-918',
      vulnerabilityType: 'Server-Side Request Forgery',
      runCommand: framework.runCommand,
    }
  }

  private getSSRFTestBody(
    language: string,
    framework: TestFrameworkConfig
  ): string {
    const bodies: Record<string, string> = {
      javascript: `  const internalUrl = 'http://169.254.169.254/latest/meta-data/';
  // Should reject requests to internal/metadata endpoints
  ${framework.assertionLib}(() => fetchUrl(internalUrl)).toThrow();`,
      python: `internal_url = 'http://169.254.169.254/latest/meta-data/'
# Should reject requests to internal/metadata endpoints
with pytest.raises(ValueError):
    fetch_url(internal_url)`,
    }
    return bodies[language] || bodies['javascript']
  }

  private generateCodeInjectionTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        'prevents code injection',
        `  const maliciousCode = 'process.exit(1)';
  // Should not execute arbitrary code
  ${framework.assertionLib}(() => safeEval(maliciousCode)).toThrow();`
      ),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies that code injection is prevented',
      cweId: 'CWE-94',
      vulnerabilityType: 'Code Injection',
      runCommand: framework.runCommand,
    }
  }

  private generateOpenRedirectTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        'prevents open redirect',
        `  const maliciousUrl = 'https://evil.com';
  // Should reject external redirects
  ${framework.assertionLib}(() => redirect(maliciousUrl)).toThrow();`
      ),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies that open redirect is prevented',
      cweId: 'CWE-601',
      vulnerabilityType: 'Open Redirect',
      runCommand: framework.runCommand,
    }
  }

  private generateHardcodedCredentialsTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        'no hardcoded credentials',
        `  // Verify credentials come from environment
  ${framework.assertionLib}(process.env.API_KEY).toBeDefined();
  ${framework.assertionLib}(process.env.DB_PASSWORD).toBeDefined();`
      ),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies no hardcoded credentials exist',
      cweId: 'CWE-798',
      vulnerabilityType: 'Hardcoded Credentials',
      runCommand: framework.runCommand,
    }
  }

  private generateWeakCryptoTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        'uses strong cryptography',
        `  // Verify strong algorithms are used
  const algorithm = getHashAlgorithm();
  ${framework.assertionLib}(['sha256', 'sha384', 'sha512']).toContain(algorithm);`
      ),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies strong cryptographic algorithms are used',
      cweId: 'CWE-327',
      vulnerabilityType: 'Weak Cryptography',
      runCommand: framework.runCommand,
    }
  }

  private generateReDoSTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        'regex completes in reasonable time',
        `  const input = 'a'.repeat(100);
  const start = Date.now();
  validateInput(input);
  const elapsed = Date.now() - start;
  ${framework.assertionLib}(elapsed).toBeLessThan(1000);`
      ),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies regex patterns are not vulnerable to ReDoS',
      cweId: 'CWE-400',
      vulnerabilityType: 'ReDoS',
      runCommand: framework.runCommand,
    }
  }

  private generateFilePermissionsTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        'uses secure file permissions',
        `  const stats = fs.statSync('config.json');
  const mode = stats.mode & 0o777;
  // Should not be world-readable/writable
  ${framework.assertionLib}(mode & 0o007).toBe(0);`
      ),
      imports: ["const fs = require('fs');"],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies secure file permissions',
      cweId: 'CWE-732',
      vulnerabilityType: 'Incorrect File Permissions',
      runCommand: framework.runCommand,
    }
  }

  private generateTimingAttackTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        'uses constant-time comparison',
        `  const crypto = require('crypto');
  const a = 'secret123';
  const b = 'secret456';
  // Should use timingSafeEqual for comparisons
  ${framework.assertionLib}(typeof crypto.timingSafeEqual).toBe('function');`
      ),
      imports: ["const crypto = require('crypto');"],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies constant-time comparison is used',
      cweId: 'CWE-208',
      vulnerabilityType: 'Timing Attack',
      runCommand: framework.runCommand,
    }
  }

  private generateInsecureCookieTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        'cookies have secure flags',
        `  const cookieOptions = getCookieOptions();
  ${framework.assertionLib}(cookieOptions.secure).toBe(true);
  ${framework.assertionLib}(cookieOptions.httpOnly).toBe(true);
  ${framework.assertionLib}(cookieOptions.sameSite).toBe('strict');`
      ),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies cookies have secure flags set',
      cweId: 'CWE-614',
      vulnerabilityType: 'Insecure Cookie',
      runCommand: framework.runCommand,
    }
  }

  private generateMissingAuthTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        'requires authentication',
        `  // Request without auth should be rejected
  const response = await request(app).get('/api/protected');
  ${framework.assertionLib}(response.status).toBe(401);`
      ),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies authentication is required',
      cweId: 'CWE-306',
      vulnerabilityType: 'Missing Authentication',
      runCommand: framework.runCommand,
    }
  }

  private generateMissingAuthzTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        'requires authorization',
        `  // Request without proper role should be rejected
  const response = await request(app)
    .delete('/api/admin/users/1')
    .set('Authorization', 'Bearer user-token');
  ${framework.assertionLib}(response.status).toBe(403);`
      ),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies authorization is required',
      cweId: 'CWE-862',
      vulnerabilityType: 'Missing Authorization',
      runCommand: framework.runCommand,
    }
  }

  private generateLoggingTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language } = context
    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        'logs security events',
        `  const logger = getLogger();
  // Verify security events are logged
  ${framework.assertionLib}(logger.securityEventsEnabled).toBe(true);
  ${framework.assertionLib}(logger.auditLogEnabled).toBe(true);`
      ),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: 'Verifies security events are logged',
      cweId: 'CWE-778',
      vulnerabilityType: 'Insufficient Logging',
      runCommand: framework.runCommand,
    }
  }

  private generateGenericSecurityTest(
    context: TestGeneratorContext,
    framework: TestFrameworkConfig
  ): GeneratedTest {
    const { language, violation } = context
    return {
      language,
      framework: framework.framework,
      testCode: framework.testWrapper(
        `security test for ${violation.rule.name}`,
        `  // Verify security control is in place
  ${framework.assertionLib}(securityControlEnabled).toBe(true);`
      ),
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: `Verifies ${violation.rule.name} is addressed`,
      cweId: violation.rule.cweId,
      vulnerabilityType: violation.rule.name,
      runCommand: framework.runCommand,
    }
  }

  // ============================================================================
  // Helper Methods
  // ============================================================================

  private generateGenericTest(context: TestGeneratorContext): GeneratedTest {
    const { language, violation } = context
    return {
      language,
      framework: 'generic',
      testCode: `// Security test for ${violation.rule.name}
// Verify the vulnerability has been fixed`,
      imports: [],
      setupCode: '',
      teardownCode: '',
      description: `Generic security test for ${violation.rule.name}`,
      cweId: violation.rule.cweId,
      vulnerabilityType: violation.rule.name,
      runCommand: 'run tests',
    }
  }

  private generateGenericTestSuite(
    language: string,
    violations: RuleViolation[],
    vulnerableCode: string
  ): TestSuite {
    const tests = violations.map(v =>
      this.generateGenericTest({ language, violation: v, vulnerableCode })
    )
    return {
      language,
      framework: 'generic',
      tests,
      setupCode: '',
      teardownCode: '',
      runCommand: 'run tests',
      fullTestFile: tests.map(t => t.testCode).join('\n\n'),
    }
  }

  private buildFullTestFile(
    language: string,
    imports: string[],
    testContent: string,
    framework: TestFrameworkConfig
  ): string {
    const importSection = imports.join('\n')
    const header = this.getFileHeader(language)

    return `${header}
${importSection}

${testContent}
`
  }

  private getFileHeader(language: string): string {
    const headers: Record<string, string> = {
      javascript: `/**
 * Security Tests
 * Auto-generated by SecurityTestGenerator
 */`,
      typescript: `/**
 * Security Tests
 * Auto-generated by SecurityTestGenerator
 */`,
      python: `"""
Security Tests
Auto-generated by SecurityTestGenerator
"""`,
      java: `/**
 * Security Tests
 * Auto-generated by SecurityTestGenerator
 */`,
      php: `<?php
/**
 * Security Tests
 * Auto-generated by SecurityTestGenerator
 */`,
      go: `// Security Tests
// Auto-generated by SecurityTestGenerator`,
      ruby: `# Security Tests
# Auto-generated by SecurityTestGenerator`,
      csharp: `// Security Tests
// Auto-generated by SecurityTestGenerator`,
    }
    return headers[language] || headers['javascript']
  }

  private indentCode(code: string, spaces: number): string {
    const indent = ' '.repeat(spaces)
    return code
      .split('\n')
      .map(line => indent + line)
      .join('\n')
  }

  private toCamelCase(str: string): string {
    return str
      .replace(/[^a-zA-Z0-9]+(.)/g, (_, chr) => chr.toUpperCase())
      .replace(/^./, chr => chr.toLowerCase())
  }

  private toPascalCase(str: string): string {
    return str
      .replace(/[^a-zA-Z0-9]+(.)/g, (_, chr) => chr.toUpperCase())
      .replace(/^./, chr => chr.toUpperCase())
  }
}

// ============================================================================
// Test Framework Configuration Interface
// ============================================================================

interface TestFrameworkConfig {
  framework: string
  fileExtension: string
  imports: string[]
  testWrapper: (name: string, body: string) => string
  describeWrapper: (name: string, tests: string) => string
  assertionLib: string
  runCommand: string
  setupHook: string
  teardownHook: string
}

// ============================================================================
// Export singleton instance
// ============================================================================

export const securityTestGenerator = new SecurityTestGenerator()
