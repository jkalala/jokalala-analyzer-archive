/**
 * Configuration Application Example
 *
 * Demonstrates how to apply configuration to the Enhanced Static Analyzer
 * to enable/disable features, customize rules, and add custom sanitizers.
 */

import { EnhancedStaticAnalyzer } from '../enhanced-static-analyzer'
import { AnalyzerConfiguration, SanitizerInfo } from '../types'

async function demonstrateConfigurationApplication() {
  console.log('=== Configuration Application Example ===\n')

  // Example 1: Enable only specific CWEs
  console.log('1. Enable only XSS detection (CWE-79):')
  const config1: Partial<AnalyzerConfiguration> = {
    enabledCWEs: ['CWE-79'],
  }

  const analyzer1 = new EnhancedStaticAnalyzer(config1)
  const code1 = `
    const userInput = req.query.name;
    res.send('<div>' + userInput + '</div>'); // XSS
    db.query('SELECT * FROM users WHERE id = ' + req.query.id); // SQL Injection
  `

  const result1 = await analyzer1.analyze(code1, 'javascript')
  console.log(`  - Total issues found: ${result1.securityIssues.length}`)
  console.log(
    `  - XSS issues: ${result1.securityIssues.filter(i => i.cweId === 'CWE-79').length}`
  )
  console.log(
    `  - SQL issues: ${result1.securityIssues.filter(i => i.cweId === 'CWE-89').length}\n`
  )

  // Example 2: Disable specific CWEs
  console.log('2. Disable SQL injection detection (CWE-89):')
  const config2: Partial<AnalyzerConfiguration> = {
    disabledCWEs: ['CWE-89'],
  }

  const analyzer2 = new EnhancedStaticAnalyzer(config2)
  const result2 = await analyzer2.analyze(code1, 'javascript')
  console.log(`  - Total issues found: ${result2.securityIssues.length}`)
  console.log(
    `  - SQL issues: ${result2.securityIssues.filter(i => i.cweId === 'CWE-89').length}\n`
  )

  // Example 3: Custom severity overrides
  console.log('3. Override XSS severity to low:')
  const config3: Partial<AnalyzerConfiguration> = {
    severityOverrides: {
      'CWE-79': 'low',
    },
  }

  const analyzer3 = new EnhancedStaticAnalyzer(config3)
  const result3 = await analyzer3.analyze(code1, 'javascript')
  const xssIssues = result3.securityIssues.filter(i => i.cweId === 'CWE-79')
  if (xssIssues.length > 0) {
    console.log(`  - XSS severity: ${xssIssues[0].severity}\n`)
  }

  // Example 4: Custom sanitizers
  console.log('4. Add custom sanitizer:')
  const customSanitizer: SanitizerInfo = {
    function: 'mySanitize',
    protectsAgainst: ['xss', 'CWE-79'],
    effectiveness: 'full',
    contexts: ['html_content'],
    language: 'javascript',
  }

  const config4: Partial<AnalyzerConfiguration> = {
    customSanitizers: [customSanitizer],
  }

  const analyzer4 = new EnhancedStaticAnalyzer(config4)
  const code4 = `
    const userInput = req.query.name;
    const sanitized = mySanitize(userInput);
    res.send('<div>' + sanitized + '</div>');
  `

  const result4 = await analyzer4.analyze(code4, 'javascript')
  console.log(`  - Issues found: ${result4.securityIssues.length}`)
  console.log('  - Custom sanitizer recognized!\n')

  // Example 5: Disable taint analysis
  console.log('5. Disable taint analysis:')
  const config5: Partial<AnalyzerConfiguration> = {
    taintAnalysis: {
      enabled: false,
      maxDepth: 5,
      trackThroughFunctions: true,
    },
  }

  const analyzer5 = new EnhancedStaticAnalyzer(config5)
  const result5 = await analyzer5.analyze(code1, 'javascript')
  console.log(
    `  - Taint analysis enabled: ${result5.metadata?.configurationApplied?.taintAnalysisEnabled}`
  )
  console.log(`  - Issues found: ${result5.securityIssues.length}\n`)

  // Example 6: Runtime configuration updates
  console.log('6. Runtime configuration updates:')
  const analyzer6 = new EnhancedStaticAnalyzer()

  const result6a = await analyzer6.analyze(code1, 'javascript')
  console.log(`  - Before update: ${result6a.securityIssues.length} issues`)

  analyzer6.updateConfiguration({
    disabledCWEs: ['CWE-79', 'CWE-89'],
  })

  const result6b = await analyzer6.analyze(code1, 'javascript')
  console.log(`  - After update: ${result6b.securityIssues.length} issues\n`)

  // Example 7: Get current configuration
  console.log('7. Get current configuration:')
  const currentConfig = analyzer6.getConfiguration()
  console.log(`  - Disabled CWEs: ${currentConfig.disabledCWEs.join(', ')}`)
  console.log(
    `  - Taint analysis enabled: ${currentConfig.taintAnalysis.enabled}`
  )
  console.log(
    `  - Parallel analysis: ${currentConfig.performance.parallelAnalysis}\n`
  )

  console.log('=== Configuration Application Complete ===')
}

// Run the example
demonstrateConfigurationApplication().catch(console.error)
