/**
 * Compliance Reporting Module
 *
 * Maps security findings to compliance frameworks:
 * - SOC2 (Service Organization Control 2)
 * - HIPAA (Health Insurance Portability and Accountability Act)
 * - PCI-DSS (Payment Card Industry Data Security Standard)
 * - GDPR (General Data Protection Regulation)
 * - OWASP Top 10 (Web Application Security)
 */

import { EnhancedSecurityIssue, Severity } from '../types'

// ============================================================================
// TYPES
// ============================================================================

export type ComplianceFramework = 'SOC2' | 'HIPAA' | 'PCI-DSS' | 'GDPR' | 'OWASP'

export interface ComplianceControl {
  id: string
  name: string
  description: string
  framework: ComplianceFramework
  category?: string
}

export interface ComplianceMapping {
  cweId: string
  controls: ComplianceControl[]
}

export interface ComplianceViolation {
  issue: EnhancedSecurityIssue
  controls: ComplianceControl[]
  frameworks: ComplianceFramework[]
}

export interface ComplianceReport {
  generatedAt: string
  framework: ComplianceFramework
  summary: ComplianceSummary
  violations: ComplianceViolation[]
  controlStatus: ControlStatus[]
  recommendations: string[]
}

export interface ComplianceSummary {
  totalIssues: number
  controlsAffected: number
  criticalViolations: number
  highViolations: number
  mediumViolations: number
  lowViolations: number
  complianceScore: number // 0-100
}

export interface ControlStatus {
  control: ComplianceControl
  status: 'pass' | 'fail' | 'warning'
  violationCount: number
  severity: Severity | null
}

// ============================================================================
// SOC2 CONTROLS
// ============================================================================

export const SOC2_CONTROLS: ComplianceControl[] = [
  // Common Criteria (CC) - Security
  {
    id: 'CC6.1',
    name: 'Logical and Physical Access Controls',
    description: 'The entity implements logical access security software, infrastructure, and architectures',
    framework: 'SOC2',
    category: 'Security',
  },
  {
    id: 'CC6.2',
    name: 'System Boundaries',
    description: 'Prior to issuing system credentials, the entity registers and authorizes new users',
    framework: 'SOC2',
    category: 'Security',
  },
  {
    id: 'CC6.6',
    name: 'System Operations',
    description: 'The entity implements controls to prevent or detect unauthorized software',
    framework: 'SOC2',
    category: 'Security',
  },
  {
    id: 'CC6.7',
    name: 'Transmission Security',
    description: 'The entity restricts transmission, movement, and removal of information',
    framework: 'SOC2',
    category: 'Security',
  },
  {
    id: 'CC7.1',
    name: 'Threat Detection',
    description: 'The entity detects, analyzes, and responds to security incidents',
    framework: 'SOC2',
    category: 'Security',
  },
  {
    id: 'CC7.2',
    name: 'Incident Response',
    description: 'The entity monitors system components for anomalies',
    framework: 'SOC2',
    category: 'Security',
  },
  {
    id: 'CC8.1',
    name: 'Change Management',
    description: 'The entity authorizes, designs, develops, configures, documents, tests, approves changes',
    framework: 'SOC2',
    category: 'Security',
  },
]

// ============================================================================
// HIPAA CONTROLS
// ============================================================================

export const HIPAA_CONTROLS: ComplianceControl[] = [
  // Administrative Safeguards
  {
    id: '164.308(a)(1)',
    name: 'Security Management Process',
    description: 'Implement policies and procedures to prevent, detect, contain, and correct security violations',
    framework: 'HIPAA',
    category: 'Administrative Safeguards',
  },
  {
    id: '164.308(a)(3)',
    name: 'Workforce Security',
    description: 'Implement policies and procedures to ensure appropriate access to ePHI',
    framework: 'HIPAA',
    category: 'Administrative Safeguards',
  },
  {
    id: '164.308(a)(4)',
    name: 'Information Access Management',
    description: 'Implement policies and procedures for authorizing access to ePHI',
    framework: 'HIPAA',
    category: 'Administrative Safeguards',
  },
  {
    id: '164.308(a)(5)',
    name: 'Security Awareness and Training',
    description: 'Implement a security awareness and training program',
    framework: 'HIPAA',
    category: 'Administrative Safeguards',
  },
  // Technical Safeguards
  {
    id: '164.312(a)(1)',
    name: 'Access Control',
    description: 'Implement technical policies and procedures for electronic information systems',
    framework: 'HIPAA',
    category: 'Technical Safeguards',
  },
  {
    id: '164.312(b)',
    name: 'Audit Controls',
    description: 'Implement hardware, software, and procedural mechanisms to record and examine activity',
    framework: 'HIPAA',
    category: 'Technical Safeguards',
  },
  {
    id: '164.312(c)(1)',
    name: 'Integrity Controls',
    description: 'Implement policies and procedures to protect ePHI from improper alteration or destruction',
    framework: 'HIPAA',
    category: 'Technical Safeguards',
  },
  {
    id: '164.312(d)',
    name: 'Person or Entity Authentication',
    description: 'Implement procedures to verify person or entity seeking access to ePHI',
    framework: 'HIPAA',
    category: 'Technical Safeguards',
  },
  {
    id: '164.312(e)(1)',
    name: 'Transmission Security',
    description: 'Implement technical security measures to guard against unauthorized access',
    framework: 'HIPAA',
    category: 'Technical Safeguards',
  },
]

// ============================================================================
// PCI-DSS CONTROLS
// ============================================================================

export const PCI_DSS_CONTROLS: ComplianceControl[] = [
  // Build and Maintain a Secure Network
  {
    id: 'PCI-1.1',
    name: 'Install and Maintain Firewall',
    description: 'Install and maintain a firewall configuration to protect cardholder data',
    framework: 'PCI-DSS',
    category: 'Network Security',
  },
  {
    id: 'PCI-2.1',
    name: 'Change Default Credentials',
    description: 'Do not use vendor-supplied defaults for system passwords and security parameters',
    framework: 'PCI-DSS',
    category: 'Network Security',
  },
  // Protect Cardholder Data
  {
    id: 'PCI-3.1',
    name: 'Protect Stored Data',
    description: 'Protect stored cardholder data using encryption, truncation, masking',
    framework: 'PCI-DSS',
    category: 'Data Protection',
  },
  {
    id: 'PCI-4.1',
    name: 'Encrypt Transmission',
    description: 'Encrypt transmission of cardholder data across open, public networks',
    framework: 'PCI-DSS',
    category: 'Data Protection',
  },
  // Maintain Vulnerability Management Program
  {
    id: 'PCI-5.1',
    name: 'Use Anti-Virus Software',
    description: 'Use and regularly update anti-virus software or programs',
    framework: 'PCI-DSS',
    category: 'Vulnerability Management',
  },
  {
    id: 'PCI-6.1',
    name: 'Develop Secure Systems',
    description: 'Develop and maintain secure systems and applications',
    framework: 'PCI-DSS',
    category: 'Vulnerability Management',
  },
  {
    id: 'PCI-6.5',
    name: 'Address Common Vulnerabilities',
    description: 'Address common coding vulnerabilities in software development',
    framework: 'PCI-DSS',
    category: 'Vulnerability Management',
  },
  // Implement Strong Access Control
  {
    id: 'PCI-7.1',
    name: 'Restrict Access to Cardholder Data',
    description: 'Restrict access to cardholder data by business need to know',
    framework: 'PCI-DSS',
    category: 'Access Control',
  },
  {
    id: 'PCI-8.1',
    name: 'Identify and Authenticate',
    description: 'Identify and authenticate access to system components',
    framework: 'PCI-DSS',
    category: 'Access Control',
  },
  // Monitor and Test Networks
  {
    id: 'PCI-10.1',
    name: 'Track and Monitor Access',
    description: 'Track and monitor all access to network resources and cardholder data',
    framework: 'PCI-DSS',
    category: 'Monitoring',
  },
  {
    id: 'PCI-11.1',
    name: 'Regularly Test Security',
    description: 'Regularly test security systems and processes',
    framework: 'PCI-DSS',
    category: 'Monitoring',
  },
]

// ============================================================================
// GDPR CONTROLS
// ============================================================================

export const GDPR_CONTROLS: ComplianceControl[] = [
  {
    id: 'GDPR-Art25',
    name: 'Data Protection by Design',
    description: 'Implement appropriate technical measures to protect personal data',
    framework: 'GDPR',
    category: 'Data Protection',
  },
  {
    id: 'GDPR-Art32',
    name: 'Security of Processing',
    description: 'Implement appropriate technical and organizational security measures',
    framework: 'GDPR',
    category: 'Security',
  },
  {
    id: 'GDPR-Art33',
    name: 'Breach Notification',
    description: 'Notification of personal data breach to supervisory authority',
    framework: 'GDPR',
    category: 'Incident Response',
  },
  {
    id: 'GDPR-Art5.1f',
    name: 'Integrity and Confidentiality',
    description: 'Personal data shall be processed in a manner ensuring security',
    framework: 'GDPR',
    category: 'Data Protection',
  },
]

// ============================================================================
// OWASP TOP 10 CONTROLS
// ============================================================================

export const OWASP_CONTROLS: ComplianceControl[] = [
  {
    id: 'A01:2021',
    name: 'Broken Access Control',
    description: 'Access control enforces policy such that users cannot act outside permissions',
    framework: 'OWASP',
    category: 'Access Control',
  },
  {
    id: 'A02:2021',
    name: 'Cryptographic Failures',
    description: 'Failures related to cryptography leading to sensitive data exposure',
    framework: 'OWASP',
    category: 'Cryptography',
  },
  {
    id: 'A03:2021',
    name: 'Injection',
    description: 'SQL, NoSQL, OS, LDAP injection vulnerabilities',
    framework: 'OWASP',
    category: 'Input Validation',
  },
  {
    id: 'A04:2021',
    name: 'Insecure Design',
    description: 'Missing or ineffective control design',
    framework: 'OWASP',
    category: 'Design',
  },
  {
    id: 'A05:2021',
    name: 'Security Misconfiguration',
    description: 'Missing appropriate security hardening',
    framework: 'OWASP',
    category: 'Configuration',
  },
  {
    id: 'A06:2021',
    name: 'Vulnerable and Outdated Components',
    description: 'Using components with known vulnerabilities',
    framework: 'OWASP',
    category: 'Dependencies',
  },
  {
    id: 'A07:2021',
    name: 'Identification and Authentication Failures',
    description: 'Confirmation of user identity, authentication, session management',
    framework: 'OWASP',
    category: 'Authentication',
  },
  {
    id: 'A08:2021',
    name: 'Software and Data Integrity Failures',
    description: 'Code and infrastructure that does not protect against integrity violations',
    framework: 'OWASP',
    category: 'Integrity',
  },
  {
    id: 'A09:2021',
    name: 'Security Logging and Monitoring Failures',
    description: 'Insufficient logging, detection, monitoring, and active response',
    framework: 'OWASP',
    category: 'Logging',
  },
  {
    id: 'A10:2021',
    name: 'Server-Side Request Forgery',
    description: 'SSRF flaws when fetching remote resources without validation',
    framework: 'OWASP',
    category: 'Input Validation',
  },
]

// ============================================================================
// CWE TO COMPLIANCE MAPPING
// ============================================================================

export const CWE_COMPLIANCE_MAP: Record<string, { controls: string[]; frameworks: ComplianceFramework[] }> = {
  // Injection vulnerabilities
  'CWE-78': { // Command Injection
    controls: ['CC6.1', 'CC6.6', '164.312(a)(1)', 'PCI-6.5', 'GDPR-Art32', 'A03:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'GDPR', 'OWASP'],
  },
  'CWE-79': { // XSS
    controls: ['CC6.1', 'CC6.6', '164.312(c)(1)', 'PCI-6.5', 'GDPR-Art32', 'A03:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'GDPR', 'OWASP'],
  },
  'CWE-89': { // SQL Injection
    controls: ['CC6.1', 'CC6.6', '164.312(a)(1)', '164.312(c)(1)', 'PCI-6.5', 'GDPR-Art32', 'A03:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'GDPR', 'OWASP'],
  },
  'CWE-94': { // Code Injection
    controls: ['CC6.1', 'CC6.6', '164.312(a)(1)', 'PCI-6.5', 'A03:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'OWASP'],
  },

  // Authentication/Authorization
  'CWE-287': { // Improper Authentication
    controls: ['CC6.1', 'CC6.2', '164.312(d)', 'PCI-8.1', 'A07:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'OWASP'],
  },
  'CWE-306': { // Missing Authentication
    controls: ['CC6.1', 'CC6.2', '164.312(d)', 'PCI-8.1', 'A07:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'OWASP'],
  },
  'CWE-862': { // Missing Authorization
    controls: ['CC6.1', '164.308(a)(4)', 'PCI-7.1', 'A01:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'OWASP'],
  },
  'CWE-863': { // Incorrect Authorization
    controls: ['CC6.1', '164.308(a)(4)', 'PCI-7.1', 'A01:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'OWASP'],
  },

  // Cryptographic Issues
  'CWE-259': { // Hard-coded Password
    controls: ['CC6.1', 'CC6.7', '164.312(d)', 'PCI-2.1', 'PCI-8.1', 'A02:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'OWASP'],
  },
  'CWE-327': { // Broken Crypto Algorithm
    controls: ['CC6.7', '164.312(e)(1)', 'PCI-4.1', 'GDPR-Art32', 'A02:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'GDPR', 'OWASP'],
  },
  'CWE-328': { // Weak Hash
    controls: ['CC6.7', '164.312(c)(1)', 'PCI-3.1', 'A02:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'OWASP'],
  },
  'CWE-798': { // Hard-coded Credentials
    controls: ['CC6.1', 'CC6.7', '164.312(d)', 'PCI-2.1', 'A07:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'OWASP'],
  },

  // Data Exposure
  'CWE-200': { // Information Exposure
    controls: ['CC6.7', '164.312(e)(1)', 'PCI-3.1', 'GDPR-Art25', 'A02:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'GDPR', 'OWASP'],
  },
  'CWE-311': { // Missing Encryption
    controls: ['CC6.7', '164.312(e)(1)', 'PCI-3.1', 'PCI-4.1', 'GDPR-Art32', 'A02:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'GDPR', 'OWASP'],
  },
  'CWE-312': { // Cleartext Storage
    controls: ['CC6.7', '164.312(c)(1)', 'PCI-3.1', 'GDPR-Art32', 'A02:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'GDPR', 'OWASP'],
  },
  'CWE-319': { // Cleartext Transmission
    controls: ['CC6.7', '164.312(e)(1)', 'PCI-4.1', 'GDPR-Art32', 'A02:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'GDPR', 'OWASP'],
  },

  // Path Traversal
  'CWE-22': { // Path Traversal
    controls: ['CC6.1', 'CC6.6', '164.312(a)(1)', 'PCI-6.5', 'A01:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'OWASP'],
  },

  // SSRF
  'CWE-918': { // SSRF
    controls: ['CC6.1', 'PCI-6.5', 'A10:2021'],
    frameworks: ['SOC2', 'PCI-DSS', 'OWASP'],
  },

  // XXE
  'CWE-611': { // XXE
    controls: ['CC6.1', 'CC6.6', 'PCI-6.5', 'A03:2021'],
    frameworks: ['SOC2', 'PCI-DSS', 'OWASP'],
  },

  // Deserialization
  'CWE-502': { // Deserialization
    controls: ['CC6.1', 'CC6.6', 'PCI-6.5', 'A08:2021'],
    frameworks: ['SOC2', 'PCI-DSS', 'OWASP'],
  },

  // Logging
  'CWE-117': { // Log Injection
    controls: ['CC7.1', 'CC7.2', '164.312(b)', 'PCI-10.1', 'A09:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'OWASP'],
  },
  'CWE-778': { // Insufficient Logging
    controls: ['CC7.1', 'CC7.2', '164.312(b)', 'PCI-10.1', 'A09:2021'],
    frameworks: ['SOC2', 'HIPAA', 'PCI-DSS', 'OWASP'],
  },
}

// ============================================================================
// COMPLIANCE FUNCTIONS
// ============================================================================

/**
 * Get all controls for a framework
 */
export function getControlsForFramework(framework: ComplianceFramework): ComplianceControl[] {
  switch (framework) {
    case 'SOC2':
      return SOC2_CONTROLS
    case 'HIPAA':
      return HIPAA_CONTROLS
    case 'PCI-DSS':
      return PCI_DSS_CONTROLS
    case 'GDPR':
      return GDPR_CONTROLS
    case 'OWASP':
      return OWASP_CONTROLS
    default:
      return []
  }
}

/**
 * Get control by ID
 */
export function getControlById(controlId: string): ComplianceControl | undefined {
  const allControls = [
    ...SOC2_CONTROLS,
    ...HIPAA_CONTROLS,
    ...PCI_DSS_CONTROLS,
    ...GDPR_CONTROLS,
    ...OWASP_CONTROLS,
  ]
  return allControls.find(c => c.id === controlId)
}

/**
 * Map a CWE to compliance controls
 */
export function mapCweToControls(cweId: string): ComplianceControl[] {
  const cweNum = cweId.replace('CWE-', '')
  const fullCwe = `CWE-${cweNum}`

  const mapping = CWE_COMPLIANCE_MAP[fullCwe]
  if (!mapping) {
    return []
  }

  return mapping.controls
    .map(controlId => getControlById(controlId))
    .filter((c): c is ComplianceControl => c !== undefined)
}

/**
 * Map an issue to compliance violations
 */
export function mapIssueToViolation(issue: EnhancedSecurityIssue): ComplianceViolation {
  const controls = issue.cweId ? mapCweToControls(issue.cweId) : []
  const frameworks = [...new Set(controls.map(c => c.framework))]

  return {
    issue,
    controls,
    frameworks,
  }
}

/**
 * Map multiple issues to compliance violations
 */
export function mapIssuesToViolations(issues: EnhancedSecurityIssue[]): ComplianceViolation[] {
  return issues.map(mapIssueToViolation)
}

/**
 * Filter violations by framework
 */
export function filterViolationsByFramework(
  violations: ComplianceViolation[],
  framework: ComplianceFramework
): ComplianceViolation[] {
  return violations.filter(v => v.frameworks.includes(framework))
}

/**
 * Calculate compliance score (0-100)
 */
export function calculateComplianceScore(
  violations: ComplianceViolation[],
  framework: ComplianceFramework
): number {
  const allControls = getControlsForFramework(framework)
  const frameworkViolations = filterViolationsByFramework(violations, framework)

  if (allControls.length === 0) return 100

  // Get affected control IDs
  const affectedControlIds = new Set<string>()
  for (const violation of frameworkViolations) {
    for (const control of violation.controls) {
      if (control.framework === framework) {
        affectedControlIds.add(control.id)
      }
    }
  }

  // Calculate score: percentage of controls not affected
  const passedControls = allControls.length - affectedControlIds.size
  const score = Math.round((passedControls / allControls.length) * 100)

  return Math.max(0, score)
}

/**
 * Generate control status for a framework
 */
export function generateControlStatus(
  violations: ComplianceViolation[],
  framework: ComplianceFramework
): ControlStatus[] {
  const allControls = getControlsForFramework(framework)
  const frameworkViolations = filterViolationsByFramework(violations, framework)

  return allControls.map(control => {
    const controlViolations = frameworkViolations.filter(v =>
      v.controls.some(c => c.id === control.id)
    )

    const violationCount = controlViolations.length
    let severity: Severity | null = null
    let status: 'pass' | 'fail' | 'warning' = 'pass'

    if (violationCount > 0) {
      // Find highest severity
      const severities = controlViolations.map(v => v.issue.severity)
      if (severities.includes('critical')) {
        severity = 'critical'
        status = 'fail'
      } else if (severities.includes('high')) {
        severity = 'high'
        status = 'fail'
      } else if (severities.includes('medium')) {
        severity = 'medium'
        status = 'warning'
      } else {
        severity = 'low'
        status = 'warning'
      }
    }

    return {
      control,
      status,
      violationCount,
      severity,
    }
  })
}

/**
 * Generate compliance summary
 */
export function generateComplianceSummary(
  violations: ComplianceViolation[],
  framework: ComplianceFramework
): ComplianceSummary {
  const frameworkViolations = filterViolationsByFramework(violations, framework)

  // Count affected controls
  const affectedControlIds = new Set<string>()
  for (const violation of frameworkViolations) {
    for (const control of violation.controls) {
      if (control.framework === framework) {
        affectedControlIds.add(control.id)
      }
    }
  }

  return {
    totalIssues: frameworkViolations.length,
    controlsAffected: affectedControlIds.size,
    criticalViolations: frameworkViolations.filter(v => v.issue.severity === 'critical').length,
    highViolations: frameworkViolations.filter(v => v.issue.severity === 'high').length,
    mediumViolations: frameworkViolations.filter(v => v.issue.severity === 'medium').length,
    lowViolations: frameworkViolations.filter(v => v.issue.severity === 'low').length,
    complianceScore: calculateComplianceScore(violations, framework),
  }
}

/**
 * Generate recommendations based on violations
 */
export function generateRecommendations(
  violations: ComplianceViolation[],
  framework: ComplianceFramework
): string[] {
  const recommendations: string[] = []
  const frameworkViolations = filterViolationsByFramework(violations, framework)

  // Group by control
  const controlGroups = new Map<string, ComplianceViolation[]>()
  for (const violation of frameworkViolations) {
    for (const control of violation.controls) {
      if (control.framework === framework) {
        const existing = controlGroups.get(control.id) || []
        existing.push(violation)
        controlGroups.set(control.id, existing)
      }
    }
  }

  // Generate recommendations per control
  for (const [controlId, controlViolations] of controlGroups) {
    const control = getControlById(controlId)
    if (!control) continue

    const criticalCount = controlViolations.filter(v => v.issue.severity === 'critical').length
    const highCount = controlViolations.filter(v => v.issue.severity === 'high').length

    if (criticalCount > 0 || highCount > 0) {
      recommendations.push(
        `[${control.id}] ${control.name}: Address ${criticalCount + highCount} critical/high severity issues affecting this control`
      )
    }
  }

  // Add general recommendations based on violation types
  const hasInjection = frameworkViolations.some(v =>
    ['CWE-78', 'CWE-79', 'CWE-89', 'CWE-94'].includes(v.issue.cweId || '')
  )
  if (hasInjection) {
    recommendations.push('Implement input validation and parameterized queries to prevent injection attacks')
  }

  const hasCryptoIssues = frameworkViolations.some(v =>
    ['CWE-327', 'CWE-328', 'CWE-311', 'CWE-312', 'CWE-319'].includes(v.issue.cweId || '')
  )
  if (hasCryptoIssues) {
    recommendations.push('Review and update cryptographic implementations to use current standards')
  }

  const hasAuthIssues = frameworkViolations.some(v =>
    ['CWE-287', 'CWE-306', 'CWE-862', 'CWE-863'].includes(v.issue.cweId || '')
  )
  if (hasAuthIssues) {
    recommendations.push('Strengthen authentication and authorization controls')
  }

  return recommendations
}

/**
 * Generate full compliance report
 */
export function generateComplianceReport(
  issues: EnhancedSecurityIssue[],
  framework: ComplianceFramework
): ComplianceReport {
  const violations = mapIssuesToViolations(issues)

  return {
    generatedAt: new Date().toISOString(),
    framework,
    summary: generateComplianceSummary(violations, framework),
    violations: filterViolationsByFramework(violations, framework),
    controlStatus: generateControlStatus(violations, framework),
    recommendations: generateRecommendations(violations, framework),
  }
}

/**
 * Generate compliance report for all frameworks
 */
export function generateAllComplianceReports(
  issues: EnhancedSecurityIssue[]
): Record<ComplianceFramework, ComplianceReport> {
  return {
    'SOC2': generateComplianceReport(issues, 'SOC2'),
    'HIPAA': generateComplianceReport(issues, 'HIPAA'),
    'PCI-DSS': generateComplianceReport(issues, 'PCI-DSS'),
    'GDPR': generateComplianceReport(issues, 'GDPR'),
    'OWASP': generateComplianceReport(issues, 'OWASP'),
  }
}

// ============================================================================
// REPORT FORMATTING
// ============================================================================

/**
 * Format compliance report as markdown
 */
export function formatComplianceReportMarkdown(report: ComplianceReport): string {
  let md = `# ${report.framework} Compliance Report\n\n`
  md += `*Generated: ${report.generatedAt}*\n\n`

  // Summary
  md += `## Summary\n\n`
  md += `| Metric | Value |\n`
  md += `|--------|-------|\n`
  md += `| Compliance Score | ${report.summary.complianceScore}% |\n`
  md += `| Total Issues | ${report.summary.totalIssues} |\n`
  md += `| Controls Affected | ${report.summary.controlsAffected} |\n`
  md += `| Critical Violations | ${report.summary.criticalViolations} |\n`
  md += `| High Violations | ${report.summary.highViolations} |\n`
  md += `| Medium Violations | ${report.summary.mediumViolations} |\n`
  md += `| Low Violations | ${report.summary.lowViolations} |\n\n`

  // Score badge
  const scoreEmoji = report.summary.complianceScore >= 90 ? '🟢' :
    report.summary.complianceScore >= 70 ? '🟡' :
      report.summary.complianceScore >= 50 ? '🟠' : '🔴'
  md += `### Compliance Score: ${scoreEmoji} ${report.summary.complianceScore}%\n\n`

  // Control Status
  md += `## Control Status\n\n`
  md += `| Control | Name | Status | Issues |\n`
  md += `|---------|------|--------|--------|\n`
  for (const status of report.controlStatus) {
    const statusEmoji = status.status === 'pass' ? '✅' :
      status.status === 'warning' ? '⚠️' : '❌'
    md += `| ${status.control.id} | ${status.control.name} | ${statusEmoji} ${status.status} | ${status.violationCount} |\n`
  }
  md += '\n'

  // Violations
  if (report.violations.length > 0) {
    md += `## Violations\n\n`
    for (const violation of report.violations.slice(0, 20)) {
      const severityEmoji = {
        critical: '🔴',
        high: '🟠',
        medium: '🟡',
        low: '🔵',
      }[violation.issue.severity] || '⚪'

      md += `### ${severityEmoji} ${violation.issue.type}\n`
      md += `- **Line:** ${violation.issue.line}\n`
      md += `- **Severity:** ${violation.issue.severity.toUpperCase()}\n`
      if (violation.issue.cweId) {
        md += `- **CWE:** ${violation.issue.cweId}\n`
      }
      md += `- **Affected Controls:** ${violation.controls.map(c => c.id).join(', ')}\n`
      md += `- **Description:** ${violation.issue.description}\n`
      if (violation.issue.recommendation) {
        md += `- **Recommendation:** ${violation.issue.recommendation}\n`
      }
      md += '\n'
    }
    if (report.violations.length > 20) {
      md += `*...and ${report.violations.length - 20} more violations*\n\n`
    }
  }

  // Recommendations
  if (report.recommendations.length > 0) {
    md += `## Recommendations\n\n`
    for (const rec of report.recommendations) {
      md += `- ${rec}\n`
    }
    md += '\n'
  }

  md += `---\n*Report generated by Jokalala Code Analyzer*`

  return md
}

/**
 * Format compliance report as JSON
 */
export function formatComplianceReportJson(report: ComplianceReport): string {
  return JSON.stringify(report, null, 2)
}
