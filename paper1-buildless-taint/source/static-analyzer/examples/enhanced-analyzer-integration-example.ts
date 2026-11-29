/**
 * Enhanced Analyzer Integration Example
 *
 * Demonstrates how to use the enhanced static analyzer with all enterprise features:
 * - Duplicate consolidation
 * - Context-aware fix recommendations
 * - Architectural recommendations
 * - Compliance mapping
 * - Security monitoring
 */

import {
  EnhancedStaticCodeAnalyzer,
  analyzerEnhancements,
  type EnhancedAnalysisResult,
} from '../index'

/**
 * Example 1: Basic enhanced analysis with all features
 */
async function basicEnhancedAnalysis() {
  console.log('=== Example 1: Basic Enhanced Analysis ===\n')

  const code = `
// Vulnerable code example
const express = require('express');
const app = express();

app.get('/user/:id', (req, res) => {
  const userId = req.params.id;
  const query = "SELECT * FROM users WHERE id = '" + userId + "'";

  connection.query(query, (error, results) => {
    if (error) throw error;
    res.json(results);
  });
});

app.post('/transfer', (req, res) => {
  const { from, to, amount } = req.body;

  const fromAccount = db.accounts.findOne({ id: from });
  if (fromAccount.balance < amount) {
    return res.status(400).json({ error: 'Insufficient funds' });
  }

  db.accounts.update({ id: from }, { $inc: { balance: -amount } });
  db.accounts.update({ id: to }, { $inc: { balance: amount } });

  res.json({ success: true });
});
`

  // Step 1: Run static analysis
  const analyzer = new EnhancedStaticCodeAnalyzer()
  const analysisResults = await analyzer.analyzeCode(code, 'javascript')

  // Step 2: Apply all enhancements
  const enhanced: EnhancedAnalysisResult = analyzerEnhancements.enhance(
    analysisResults.issues as any,
    {
      enableConsolidation: true,
      enableFixRecommendations: true,
      enableArchitecturalRecommendations: true,
      enableComplianceMapping: true,
      enableMonitoring: true,
    }
  )

  // Step 3: Display results
  console.log(`Original findings: ${enhanced.originalCount}`)
  console.log(`Consolidated findings: ${enhanced.consolidatedCount}`)
  console.log(`Noise reduction: ${enhanced.noiseReduction.toFixed(1)}%\n`)

  console.log('=== Summary ===')
  console.log(`Critical: ${enhanced.summary.critical}`)
  console.log(`High: ${enhanced.summary.high}`)
  console.log(`Medium: ${enhanced.summary.medium}`)
  console.log(`Low: ${enhanced.summary.low}`)
  console.log(`Fixable: ${enhanced.summary.fixableIssues}\n`)

  // Display consolidated findings
  console.log('=== Consolidated Findings ===')
  for (const finding of enhanced.consolidatedFindings) {
    console.log(`\n${finding.title}`)
    console.log(`Severity: ${finding.severity}`)
    console.log(`Category: ${finding.category}`)
    console.log(`Occurrences: ${finding.occurrences}`)
    console.log(`CWE: ${finding.cweId}`)
    console.log(`OWASP: ${finding.owaspCategory}`)

    // Display fix recommendation
    const fix = enhanced.fixRecommendations.get(finding.id)
    if (fix) {
      console.log(`\nFix Available: ${fix.title}`)
      console.log(`Safe Libraries: ${fix.safeLibraries?.join(', ')}`)
    }
  }

  // Display compliance report
  console.log('\n=== Compliance Report ===')
  console.log(`Affected OWASP: ${enhanced.complianceReport.summary.affectedCompliance.owasp.size}`)
  console.log(`Affected CWE: ${enhanced.complianceReport.summary.affectedCompliance.cwe.size}`)
  console.log(`Affected NIST: ${enhanced.complianceReport.summary.affectedCompliance.nist.size}`)
  console.log(`Affected PCI DSS: ${enhanced.complianceReport.summary.affectedCompliance.pciDss.size}`)

  // Display architectural recommendations
  console.log('\n=== Architectural Recommendations ===')
  for (const rec of enhanced.architecturalRecommendations) {
    console.log(`\n${rec.title}`)
    console.log(`Pattern: ${rec.pattern}`)
    console.log(`Benefits: ${rec.benefits.length}`)
  }
}

/**
 * Example 2: Industry-specific analysis (Financial Services)
 */
async function industrySpecificAnalysis() {
  console.log('\n=== Example 2: Financial Services Analysis ===\n')

  const code = `
// Payment processing code
app.post('/process-payment', (req, res) => {
  const { cardNumber, cvv, amount } = req.body;

  // Vulnerable: Storing CVV (PCI DSS violation)
  db.payments.insert({
    cardNumber: cardNumber,
    cvv: cvv, // CRITICAL: CVV must not be stored
    amount: amount,
    timestamp: new Date()
  });

  res.json({ success: true });
});
`

  const analyzer = new EnhancedStaticCodeAnalyzer()
  const analysisResults = await analyzer.analyzeCode(code, 'javascript')

  // Apply enhancements with industry context
  const enhanced = analyzerEnhancements.enhance(analysisResults.issues as any, {
    industry: 'finance', // Adds PCI DSS requirements
  })

  console.log('=== Financial Services Compliance ===')
  console.log(`Critical Standards: ${enhanced.complianceReport.summary.criticalStandards.join(', ')}`)

  // Get industry-specific requirements
  const financeReqs = analyzerEnhancements.getIndustryRequirements('finance')
  if (financeReqs) {
    console.log(`\nApplicable Standards:`)
    for (const standard of financeReqs.applicableStandards) {
      console.log(`  - ${standard}`)
    }

    console.log(`\nCritical Vulnerabilities:`)
    for (const vuln of financeReqs.criticalVulnerabilities) {
      console.log(`  - ${vuln}`)
    }

    console.log(`\nSpecific Requirements:`)
    for (const req of financeReqs.specificRequirements) {
      console.log(`  - ${req}`)
    }
  }
}

/**
 * Example 3: Get specific fix recommendation
 */
function getSpecificFixExample() {
  console.log('\n=== Example 3: Get Specific Fix Recommendation ===\n')

  // Get fix for SQL injection
  const sqlFix = analyzerEnhancements.getFixForVulnerability('parameterizedQueries')
  if (sqlFix) {
    console.log(`Title: ${sqlFix.title}`)
    console.log(`Vulnerability: ${sqlFix.vulnerabilityType}`)
    console.log(`Safe Libraries: ${sqlFix.safeLibraries?.join(', ')}`)
    console.log(`\nVulnerable Code Example:`)
    console.log(sqlFix.vulnerableCode.substring(0, 200) + '...')
    console.log(`\nSecure Code Example:`)
    console.log(sqlFix.secureCode.substring(0, 200) + '...')
    console.log(`\nCompliance References:`)
    for (const ref of sqlFix.complianceReferences) {
      console.log(`  - ${ref}`)
    }
  }
}

/**
 * Example 4: Get all fixes by category
 */
function getAllFixesByCategoryExample() {
  console.log('\n=== Example 4: Get Fixes by Category ===\n')

  const categories = [
    'code_injection',
    'sql_injection',
    'xss',
    'command_injection',
    'path_traversal',
    'ssrf',
    'csrf',
  ]

  for (const category of categories) {
    const fixes = analyzerEnhancements.getFixesByCategory(category)
    console.log(`${category}: ${fixes.length} fix(es) available`)

    for (const fix of fixes) {
      console.log(`  - ${fix.title}`)
    }
  }
}

/**
 * Example 5: Security monitoring implementation
 */
function getMonitoringImplementationsExample() {
  console.log('\n=== Example 5: Security Monitoring Implementations ===\n')

  const implementations = analyzerEnhancements.getMonitoringImplementations()

  for (const impl of implementations) {
    console.log(`\n${impl.title}`)
    console.log(`Type: ${impl.type}`)
    console.log(`Description: ${impl.description}`)
    console.log(`\nUse Cases:`)
    for (const useCase of impl.useCases) {
      console.log(`  - ${useCase}`)
    }
    console.log(`\nCompliance References:`)
    for (const ref of impl.complianceReferences) {
      console.log(`  - ${ref}`)
    }
  }
}

/**
 * Example 6: Complete workflow with reporting
 */
async function completeWorkflowExample() {
  console.log('\n=== Example 6: Complete Enhanced Analysis Workflow ===\n')

  const vulnerableCode = `
const vm = require('vm');
const express = require('express');
const app = express();

app.post('/execute', (req, res) => {
  const userScript = req.body.script;
  const result = vm.runInNewContext(userScript, {});
  res.json({ result });
});

app.get('/download/:filename', (req, res) => {
  const filename = req.params.filename;
  const filePath = path.join(__dirname, 'uploads', filename);
  fs.readFile(filePath, (err, data) => {
    res.send(data);
  });
});

app.post('/fetch-url', async (req, res) => {
  const { url } = req.body;
  const response = await axios.get(url);
  res.json({ data: response.data });
});
`

  // Run analysis
  const analyzer = new EnhancedStaticCodeAnalyzer()
  const results = await analyzer.analyzeCode(vulnerableCode, 'javascript')

  // Apply enhancements
  const enhanced = analyzerEnhancements.enhance(results.issues as any, {
    industry: 'saas',
  })

  // Generate comprehensive report
  console.log('=== SECURITY ANALYSIS REPORT ===\n')
  console.log(`Analysis Date: ${new Date().toISOString()}`)
  console.log(`Code Lines Analyzed: ${vulnerableCode.split('\n').length}`)
  console.log(`Original Issues Found: ${enhanced.originalCount}`)
  console.log(`After Consolidation: ${enhanced.consolidatedCount}`)
  console.log(`Noise Reduction: ${enhanced.noiseReduction.toFixed(1)}%\n`)

  console.log('=== SEVERITY BREAKDOWN ===')
  console.log(`Critical: ${enhanced.summary.critical}`)
  console.log(`High: ${enhanced.summary.high}`)
  console.log(`Medium: ${enhanced.summary.medium}`)
  console.log(`Low: ${enhanced.summary.low}`)
  console.log(`Average Confidence: ${(enhanced.summary.averageConfidence * 100).toFixed(1)}%\n`)

  console.log('=== CONSOLIDATED FINDINGS ===')
  for (const [index, finding] of enhanced.consolidatedFindings.entries()) {
    console.log(`\n${index + 1}. ${finding.title}`)
    console.log(`   Severity: ${finding.severity} | Category: ${finding.category}`)
    console.log(`   Occurrences: ${finding.occurrences} locations`)
    console.log(`   CWE: ${finding.cweId} | OWASP: ${finding.owaspCategory}`)

    const fix = enhanced.fixRecommendations.get(finding.id)
    if (fix) {
      console.log(`   ✅ Fix Available: ${fix.safeLibraries?.join(', ')}`)
    }
  }

  console.log('\n=== COMPLIANCE IMPACT ===')
  const compliance = enhanced.complianceReport.summary.affectedCompliance
  console.log(`OWASP Top 10: ${compliance.owasp.size} categories`)
  console.log(`CWE: ${compliance.cwe.size} weaknesses`)
  console.log(`NIST SP 800-53: ${compliance.nist.size} controls`)
  console.log(`PCI DSS: ${compliance.pciDss.size} requirements`)
  console.log(`HIPAA: ${compliance.hipaa.size} requirements`)
  console.log(`SOC 2: ${compliance.soc2.size} criteria`)

  console.log('\n=== ARCHITECTURAL RECOMMENDATIONS ===')
  for (const rec of enhanced.architecturalRecommendations) {
    console.log(`\n📐 ${rec.title}`)
    console.log(`   Pattern: ${rec.pattern}`)
    console.log(`   When to Use:`)
    for (const when of rec.whenToUse) {
      console.log(`     - ${when}`)
    }
  }

  console.log('\n=== NEXT STEPS ===')
  console.log(`1. Review ${enhanced.summary.critical} critical issues immediately`)
  console.log(`2. Implement fixes using provided code examples`)
  console.log(`3. Apply architectural recommendations`)
  console.log(`4. Set up security monitoring (${enhanced.monitoringRecommendations.length} implementations available)`)
  console.log(`5. Ensure compliance with ${enhanced.complianceReport.summary.criticalStandards.length} standards`)
}

/**
 * Run all examples
 */
async function runAllExamples() {
  try {
    await basicEnhancedAnalysis()
    await industrySpecificAnalysis()
    getSpecificFixExample()
    getAllFixesByCategoryExample()
    getMonitoringImplementationsExample()
    await completeWorkflowExample()

    console.log('\n✅ All examples completed successfully!')
  } catch (error) {
    console.error('Error running examples:', error)
  }
}

// Run examples if executed directly
if (require.main === module) {
  runAllExamples()
}

export {
  basicEnhancedAnalysis,
  industrySpecificAnalysis,
  getSpecificFixExample,
  getAllFixesByCategoryExample,
  getMonitoringImplementationsExample,
  completeWorkflowExample,
}
