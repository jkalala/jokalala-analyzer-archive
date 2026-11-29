/**
 * Sanitizer Recognizer Usage Examples
 *
 * Demonstrates how to use the SanitizerRecognizer to detect sanitization
 * and filter false positives from security analysis results.
 */

import { SanitizerRecognizer } from '../core/sanitizer-recognizer'
import { EnhancedSecurityIssue, SanitizerInfo, TaintFlow } from '../types'

// ============================================================================
// Example 1: Basic Sanitizer Detection
// ============================================================================

function example1_BasicSanitization() {
  console.log('=== Example 1: Basic Sanitizer Detection ===\n')

  const recognizer = new SanitizerRecognizer()

  const code = `
    const userInput = req.query.name;
    const safe = escapeHtml(userInput);
    res.send(safe);
  `

  const issue: EnhancedSecurityIssue = {
    type: 'xss',
    severity: 'high',
    line: 4,
    column: 5,
    description: 'Potential XSS vulnerability',
    pattern: 'res.send',
    recommendation: 'Sanitize user input before output',
    context: 'html_content',
  }

  const result = recognizer.isSanitized(issue, code)

  console.log('Issue:', issue.description)
  console.log('Is Sanitized:', result.isSanitized)
  console.log('Sanitizer:', result.sanitizer)
  console.log('Effectiveness:', result.effectiveness)
  console.log('Confidence:', result.confidence)
  console.log()
}

// ============================================================================
// Example 2: Filtering Security Issues
// ============================================================================

function example2_FilteringIssues() {
  console.log('=== Example 2: Filtering Security Issues ===\n')

  const recognizer = new SanitizerRecognizer()

  const code = `
    const name = req.query.name;
    const email = req.query.email;
    const comment = req.query.comment;

    // Properly sanitized
    const safeName = escapeHtml(name);
    res.send(safeName);

    // Partially sanitized
    const partialPath = path.resolve(email);
    fs.readFile(partialPath);

    // Not sanitized
    res.send(comment);
  `

  const issues: EnhancedSecurityIssue[] = [
    {
      type: 'xss',
      severity: 'high',
      line: 8,
      column: 5,
      description: 'XSS in name output',
      pattern: 'res.send',
      recommendation: 'Sanitize input',
      context: 'html_content',
    },
    {
      type: 'path_traversal',
      severity: 'critical',
      line: 11,
      column: 5,
      description: 'Path traversal in file read',
      pattern: 'fs.readFile',
      recommendation: 'Validate file paths',
      context: 'file_path',
    },
    {
      type: 'xss',
      severity: 'high',
      line: 14,
      column: 5,
      description: 'XSS in comment output',
      pattern: 'res.send',
      recommendation: 'Sanitize input',
      context: 'html_content',
    },
  ]

  console.log('Original issues:', issues.length)
  issues.forEach((issue, i) => {
    console.log(
      `  ${i + 1}. Line ${issue.line}: ${issue.description} (${issue.severity})`
    )
  })

  const filtered = recognizer.filter(issues, code)

  console.log('\nFiltered issues:', filtered.length)
  filtered.forEach((issue, i) => {
    console.log(
      `  ${i + 1}. Line ${issue.line}: ${issue.description} (${issue.severity})`
    )
    if (issue.sanitized) {
      console.log(`     Sanitized by: ${issue.sanitizers?.join(', ')}`)
    }
  })
  console.log()
}

// ============================================================================
// Example 3: Custom Sanitizers
// ============================================================================

function example3_CustomSanitizers() {
  console.log('=== Example 3: Custom Sanitizers ===\n')

  // Define custom sanitizers for your application
  const customSanitizers: SanitizerInfo[] = [
    {
      function: 'sanitizeUserInput',
      protectsAgainst: ['xss', 'sql_injection'],
      effectiveness: 'full',
      contexts: ['html_content', 'sql'],
      language: 'javascript',
    },
    {
      function: 'validateEmail',
      protectsAgainst: ['xss', 'injection'],
      effectiveness: 'partial',
      contexts: ['html_content'],
      language: 'javascript',
    },
  ]

  const recognizer = new SanitizerRecognizer(customSanitizers)

  const code = `
    const userInput = req.body.data;
    const clean = sanitizeUserInput(userInput);
    db.query("INSERT INTO data VALUES ('" + clean + "')");
  `

  const issue: EnhancedSecurityIssue = {
    type: 'sql_injection',
    severity: 'critical',
    line: 4,
    column: 5,
    description: 'SQL injection vulnerability',
    pattern: 'db.query',
    recommendation: 'Use parameterized queries',
    context: 'sql',
  }

  const result = recognizer.isSanitized(issue, code)

  console.log('Custom sanitizer detected:', result.sanitizer)
  console.log('Effectiveness:', result.effectiveness)
  console.log(
    'Issue will be removed:',
    result.isSanitized && result.effectiveness === 'full'
  )
  console.log()
}

// ============================================================================
// Example 4: Taint Flow Sanitization
// ============================================================================

function example4_TaintFlowSanitization() {
  console.log('=== Example 4: Taint Flow Sanitization ===\n')

  const recognizer = new SanitizerRecognizer()

  const code = `
    const userInput = req.query.name;
    const safe = escapeHtml(userInput);
    const message = "Hello, " + safe;
    res.send(message);
  `

  const taintFlow: TaintFlow = {
    source: {
      type: 'request',
      location: { line: 2, column: 23 },
      variable: 'userInput',
      trustLevel: 'untrusted',
    },
    sink: {
      type: 'xss',
      location: { line: 5, column: 5 },
      function: 'res.send',
      context: 'html_content',
      dangerLevel: 'high',
    },
    path: [
      {
        variable: 'userInput',
        location: { line: 2, column: 23 },
        operation: 'assign',
        depth: 0,
      },
      {
        variable: 'safe',
        location: { line: 3, column: 15 },
        operation: 'call',
        depth: 1,
      },
      {
        variable: 'message',
        location: { line: 4, column: 19 },
        operation: 'concat',
        depth: 2,
      },
    ],
    sanitized: false,
    sanitizers: [],
    confidence: 0.9,
  }

  const result = recognizer.isTaintFlowSanitized(taintFlow, code)

  console.log('Taint flow from:', taintFlow.source.variable)
  console.log('To sink:', taintFlow.sink.function)
  console.log('Path length:', taintFlow.path.length)
  console.log('\nSanitization detected:', result.isSanitized)
  console.log('Sanitizer:', result.sanitizer)
  console.log('Location:', result.location)
  console.log()
}

// ============================================================================
// Example 5: Context-Aware Sanitization
// ============================================================================

function example5_ContextAwareSanitization() {
  console.log('=== Example 5: Context-Aware Sanitization ===\n')

  const recognizer = new SanitizerRecognizer()

  // HTML context - escapeHtml is appropriate
  const htmlCode = `
    const input = req.query.name;
    const safe = escapeHtml(input);
    res.send(safe);
  `

  const htmlIssue: EnhancedSecurityIssue = {
    type: 'xss',
    severity: 'high',
    line: 4,
    column: 5,
    description: 'XSS in HTML context',
    pattern: 'res.send',
    recommendation: 'Sanitize',
    context: 'html_content',
  }

  const htmlResult = recognizer.isSanitized(htmlIssue, htmlCode)
  console.log('HTML Context:')
  console.log('  Sanitizer:', htmlResult.sanitizer)
  console.log('  Effectiveness:', htmlResult.effectiveness)
  console.log('  Appropriate:', htmlResult.effectiveness === 'full')

  // SQL context - escapeHtml is NOT appropriate
  const sqlCode = `
    const input = req.query.name;
    const safe = escapeHtml(input);
    db.query("SELECT * FROM users WHERE name = '" + safe + "'");
  `

  const sqlIssue: EnhancedSecurityIssue = {
    type: 'sql_injection',
    severity: 'critical',
    line: 4,
    column: 5,
    description: 'SQL injection',
    pattern: 'db.query',
    recommendation: 'Use parameterized queries',
    context: 'sql',
  }

  const sqlResult = recognizer.isSanitized(sqlIssue, sqlCode)
  console.log('\nSQL Context:')
  console.log('  Sanitizer found:', sqlResult.sanitizer || 'none')
  console.log('  Is sanitized:', sqlResult.isSanitized)
  console.log('  Appropriate:', sqlResult.isSanitized)
  console.log()
}

// ============================================================================
// Example 6: Sanitizer Statistics
// ============================================================================

function example6_SanitizerStatistics() {
  console.log('=== Example 6: Sanitizer Statistics ===\n')

  const recognizer = new SanitizerRecognizer()
  const stats = recognizer.getStatistics()

  console.log('Total sanitizers:', stats.totalSanitizers)
  console.log('\nBy Language:')
  Object.entries(stats.byLanguage)
    .sort(([, a], [, b]) => b - a)
    .forEach(([lang, count]) => {
      console.log(`  ${lang}: ${count}`)
    })

  console.log('\nBy Vulnerability Type:')
  Object.entries(stats.byVulnerabilityType)
    .sort(([, a], [, b]) => b - a)
    .forEach(([type, count]) => {
      console.log(`  ${type}: ${count}`)
    })

  console.log('\nBy Context:')
  Object.entries(stats.byContext)
    .sort(([, a], [, b]) => b - a)
    .forEach(([context, count]) => {
      console.log(`  ${context}: ${count}`)
    })
  console.log()
}

// ============================================================================
// Example 7: Querying Sanitizers
// ============================================================================

function example7_QueryingSanitizers() {
  console.log('=== Example 7: Querying Sanitizers ===\n')

  const recognizer = new SanitizerRecognizer()

  // Get sanitizers for XSS
  const xssSanitizers = recognizer.getSanitizersForVulnerability('xss')
  console.log('XSS Sanitizers:', xssSanitizers.length)
  xssSanitizers.slice(0, 5).forEach(s => {
    console.log(`  - ${s.function} (${s.effectiveness})`)
  })

  // Get sanitizers for HTML context
  const htmlSanitizers = recognizer.getSanitizersForContext('html_content')
  console.log('\nHTML Context Sanitizers:', htmlSanitizers.length)
  htmlSanitizers.slice(0, 5).forEach(s => {
    console.log(`  - ${s.function} (${s.language})`)
  })

  // Get specific sanitizer
  const escapeHtml = recognizer.getSanitizer('escapeHtml')
  if (escapeHtml) {
    console.log('\nescapeHtml Details:')
    console.log('  Protects against:', escapeHtml.protectsAgainst.join(', '))
    console.log('  Effectiveness:', escapeHtml.effectiveness)
    console.log('  Contexts:', escapeHtml.contexts.join(', '))
    console.log('  Language:', escapeHtml.language)
  }
  console.log()
}

// ============================================================================
// Example 8: Severity Reduction
// ============================================================================

function example8_SeverityReduction() {
  console.log(
    '=== Example 8: Severity Reduction for Partial Sanitization ===\n'
  )

  const recognizer = new SanitizerRecognizer()

  const code = `
    const filename = req.query.file;
    const resolved = path.resolve(filename);
    fs.readFile(resolved);
  `

  const issue: EnhancedSecurityIssue = {
    type: 'path_traversal',
    severity: 'critical',
    line: 4,
    column: 5,
    description: 'Path traversal vulnerability',
    pattern: 'fs.readFile',
    recommendation: 'Validate file paths',
    context: 'file_path',
  }

  console.log('Original issue:')
  console.log('  Severity:', issue.severity)
  console.log('  Description:', issue.description)

  const filtered = recognizer.filter([issue], code)

  if (filtered.length > 0) {
    console.log('\nFiltered issue:')
    console.log('  Severity:', filtered[0].severity, '(reduced)')
    console.log('  Sanitized:', filtered[0].sanitized)
    console.log('  Sanitizers:', filtered[0].sanitizers?.join(', '))
    console.log('  Description:', filtered[0].description)
  }
  console.log()
}

// ============================================================================
// Run All Examples
// ============================================================================

export function runAllExamples() {
  console.log('╔════════════════════════════════════════════════════════════╗')
  console.log('║       Sanitizer Recognizer Usage Examples                 ║')
  console.log('╚════════════════════════════════════════════════════════════╝')
  console.log()

  example1_BasicSanitization()
  example2_FilteringIssues()
  example3_CustomSanitizers()
  example4_TaintFlowSanitization()
  example5_ContextAwareSanitization()
  example6_SanitizerStatistics()
  example7_QueryingSanitizers()
  example8_SeverityReduction()

  console.log('╔════════════════════════════════════════════════════════════╗')
  console.log('║                    Examples Complete                       ║')
  console.log('╚════════════════════════════════════════════════════════════╝')
}

// Run examples if executed directly
if (require.main === module) {
  runAllExamples()
}
