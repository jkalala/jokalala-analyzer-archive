/**
 * Compliance Requirement Mapping
 *
 * Maps vulnerabilities to compliance requirements across
 * OWASP, CWE, NIST, PCI DSS, HIPAA, SOC 2, and other standards.
 */

export interface ComplianceMapping {
  vulnerabilityType: string
  cwe: string[]
  owasp: string[]
  nist: string[]
  pciDss: string[]
  hipaa?: string[]
  soc2?: string[]
  iso27001?: string[]
  gdpr?: string[]
}

export interface IndustryComplianceRequirements {
  industry: string
  applicableStandards: string[]
  criticalVulnerabilities: string[]
  specificRequirements: string[]
}

/**
 * Comprehensive vulnerability to compliance mapping
 */
export const COMPLIANCE_MAPPINGS: Record<string, ComplianceMapping> = {
  sqlInjection: {
    vulnerabilityType: 'SQL Injection',
    cwe: ['CWE-89: SQL Injection'],
    owasp: [
      'OWASP Top 10 2021: A03 - Injection',
      'OWASP ASVS: V5.3 - Output Encoding and Injection Prevention',
    ],
    nist: [
      'NIST SP 800-53: SI-10 - Information Input Validation',
      'NIST SP 800-53: SI-15 - Information Output Filtering',
    ],
    pciDss: [
      'PCI DSS 4.0: 6.2.4 - Software Engineering Techniques',
      'PCI DSS 4.0: 6.5.1 - Injection Flaws',
      'PCI DSS 4.0: 11.6.1 - Detect Unauthorized Changes',
    ],
    hipaa: [
      'HIPAA Security Rule: 164.308(a)(1)(ii)(B) - Risk Management',
      'HIPAA Security Rule: 164.312(a)(1) - Access Control',
    ],
    soc2: [
      'CC6.1 - Logical and Physical Access Controls',
      'CC7.2 - System Monitoring',
    ],
    iso27001: [
      'ISO 27001: A.12.6.1 - Management of Technical Vulnerabilities',
      'ISO 27001: A.14.2.1 - Secure Development Policy',
    ],
    gdpr: ['GDPR Article 32: Security of Processing'],
  },

  xss: {
    vulnerabilityType: 'Cross-Site Scripting (XSS)',
    cwe: [
      'CWE-79: Cross-site Scripting (XSS)',
      'CWE-80: Improper Neutralization of Script-Related HTML Tags',
      'CWE-83: Improper Neutralization of Script in Attributes',
    ],
    owasp: [
      'OWASP Top 10 2021: A03 - Injection',
      'OWASP ASVS: V5.3 - Output Encoding and Injection Prevention',
    ],
    nist: [
      'NIST SP 800-53: SI-10 - Information Input Validation',
      'NIST SP 800-53: SI-15 - Information Output Filtering',
    ],
    pciDss: [
      'PCI DSS 4.0: 6.2.4 - Software Engineering Techniques',
      'PCI DSS 4.0: 6.5.7 - Cross-site Scripting',
    ],
    soc2: ['CC6.1 - Logical and Physical Access Controls'],
    iso27001: ['ISO 27001: A.14.2.1 - Secure Development Policy'],
    gdpr: ['GDPR Article 32: Security of Processing'],
  },

  codeInjection: {
    vulnerabilityType: 'Code Injection',
    cwe: [
      'CWE-94: Improper Control of Generation of Code',
      'CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code',
      'CWE-96: Improper Neutralization of Directives in Statically Saved Code',
    ],
    owasp: [
      'OWASP Top 10 2021: A03 - Injection',
      'OWASP ASVS: V5.2 - Sanitization and Sandboxing',
    ],
    nist: [
      'NIST SP 800-53: SI-10 - Information Input Validation',
      'NIST SP 800-53: SC-3 - Security Function Isolation',
    ],
    pciDss: ['PCI DSS 4.0: 6.5.1 - Injection Flaws'],
    hipaa: ['HIPAA Security Rule: 164.308(a)(1)(ii)(B) - Risk Management'],
    soc2: ['CC6.1 - Logical and Physical Access Controls'],
    iso27001: ['ISO 27001: A.14.2.1 - Secure Development Policy'],
  },

  commandInjection: {
    vulnerabilityType: 'Command Injection',
    cwe: [
      'CWE-78: OS Command Injection',
      'CWE-77: Command Injection',
      'CWE-88: Argument Injection',
    ],
    owasp: [
      'OWASP Top 10 2021: A03 - Injection',
      'OWASP ASVS: V5.3 - Output Encoding and Injection Prevention',
    ],
    nist: [
      'NIST SP 800-53: SI-10 - Information Input Validation',
      'NIST SP 800-53: CM-7 - Least Functionality',
    ],
    pciDss: ['PCI DSS 4.0: 6.5.1 - Injection Flaws'],
    soc2: ['CC6.1 - Logical and Physical Access Controls'],
    iso27001: ['ISO 27001: A.14.2.1 - Secure Development Policy'],
    gdpr: ['GDPR Article 32: Security of Processing'],
  },

  pathTraversal: {
    vulnerabilityType: 'Path Traversal',
    cwe: [
      'CWE-22: Path Traversal',
      'CWE-23: Relative Path Traversal',
      'CWE-36: Absolute Path Traversal',
    ],
    owasp: [
      'OWASP Top 10 2021: A01 - Broken Access Control',
      'OWASP ASVS: V12.3 - File Execution',
    ],
    nist: [
      'NIST SP 800-53: AC-3 - Access Enforcement',
      'NIST SP 800-53: AC-6 - Least Privilege',
    ],
    pciDss: [
      'PCI DSS 4.0: 6.5.8 - Improper Access Control',
      'PCI DSS 4.0: 7.2.1 - Access Control Systems',
    ],
    hipaa: [
      'HIPAA Security Rule: 164.312(a)(1) - Access Control',
      'HIPAA Security Rule: 164.312(a)(2)(i) - Unique User Identification',
    ],
    soc2: ['CC6.1 - Logical and Physical Access Controls'],
    iso27001: ['ISO 27001: A.9.4.1 - Information Access Restriction'],
    gdpr: ['GDPR Article 32: Security of Processing'],
  },

  ssrf: {
    vulnerabilityType: 'Server-Side Request Forgery (SSRF)',
    cwe: [
      'CWE-918: Server-Side Request Forgery (SSRF)',
      'CWE-441: Unintended Proxy or Intermediary',
    ],
    owasp: [
      'OWASP Top 10 2021: A10 - Server-Side Request Forgery',
      'OWASP ASVS: V12.6 - SSRF Protection',
    ],
    nist: [
      'NIST SP 800-53: SC-7 - Boundary Protection',
      'NIST SP 800-53: SI-10 - Information Input Validation',
    ],
    pciDss: ['PCI DSS 4.0: 1.3 - Network Segmentation'],
    soc2: ['CC6.6 - Logical and Physical Access Controls'],
    iso27001: ['ISO 27001: A.13.1.3 - Segregation in Networks'],
  },

  csrf: {
    vulnerabilityType: 'Cross-Site Request Forgery (CSRF)',
    cwe: ['CWE-352: Cross-Site Request Forgery'],
    owasp: [
      'OWASP Top 10 2021: A01 - Broken Access Control',
      'OWASP ASVS: V4.2 - Operation Level Access Control',
    ],
    nist: [
      'NIST SP 800-53: SC-8 - Transmission Confidentiality and Integrity',
      'NIST SP 800-53: AC-3 - Access Enforcement',
    ],
    pciDss: ['PCI DSS 4.0: 6.5.9 - Improper Authentication'],
    soc2: ['CC6.1 - Logical and Physical Access Controls'],
    iso27001: ['ISO 27001: A.14.2.1 - Secure Development Policy'],
    gdpr: ['GDPR Article 32: Security of Processing'],
  },

  deserializationVulnerability: {
    vulnerabilityType: 'Insecure Deserialization',
    cwe: [
      'CWE-502: Deserialization of Untrusted Data',
      'CWE-1321: Improperly Controlled Modification of Object Prototype Attributes',
    ],
    owasp: [
      'OWASP Top 10 2021: A08 - Software and Data Integrity Failures',
      'OWASP ASVS: V5.5 - Deserialization Prevention',
    ],
    nist: [
      'NIST SP 800-53: SI-10 - Information Input Validation',
      'NIST SP 800-53: SI-7 - Software Integrity',
    ],
    pciDss: ['PCI DSS 4.0: 6.5.1 - Injection Flaws'],
    soc2: ['CC7.2 - System Monitoring'],
    iso27001: ['ISO 27001: A.14.2.1 - Secure Development Policy'],
  },

  weakAuthentication: {
    vulnerabilityType: 'Weak Authentication',
    cwe: [
      'CWE-287: Improper Authentication',
      'CWE-798: Use of Hard-coded Credentials',
      'CWE-521: Weak Password Requirements',
    ],
    owasp: [
      'OWASP Top 10 2021: A07 - Identification and Authentication Failures',
      'OWASP ASVS: V2.1 - Password Security',
    ],
    nist: [
      'NIST SP 800-53: IA-2 - Identification and Authentication',
      'NIST SP 800-53: IA-5 - Authenticator Management',
      'NIST SP 800-63B - Digital Identity Guidelines',
    ],
    pciDss: [
      'PCI DSS 4.0: 8.2 - User Authentication',
      'PCI DSS 4.0: 8.3 - Multi-Factor Authentication',
    ],
    hipaa: [
      'HIPAA Security Rule: 164.308(a)(5)(ii)(D) - Password Management',
      'HIPAA Security Rule: 164.312(a)(2)(i) - Unique User Identification',
    ],
    soc2: ['CC6.1 - Logical and Physical Access Controls'],
    iso27001: [
      'ISO 27001: A.9.2.1 - User Registration and De-registration',
      'ISO 27001: A.9.4.3 - Password Management System',
    ],
  },

  sensitiveDataExposure: {
    vulnerabilityType: 'Sensitive Data Exposure',
    cwe: [
      'CWE-200: Exposure of Sensitive Information',
      'CWE-311: Missing Encryption of Sensitive Data',
      'CWE-312: Cleartext Storage of Sensitive Information',
    ],
    owasp: [
      'OWASP Top 10 2021: A02 - Cryptographic Failures',
      'OWASP ASVS: V6.2 - Algorithms',
      'OWASP ASVS: V8.1 - General Data Protection',
    ],
    nist: [
      'NIST SP 800-53: SC-28 - Protection of Information at Rest',
      'NIST SP 800-53: SC-8 - Transmission Confidentiality and Integrity',
      'NIST SP 800-53: MP-6 - Media Sanitization',
    ],
    pciDss: [
      'PCI DSS 4.0: 3.1 - Account Data Storage',
      'PCI DSS 4.0: 3.5 - Secure Storage of Account Data',
      'PCI DSS 4.0: 4.2 - Encryption of Cardholder Data',
    ],
    hipaa: [
      'HIPAA Security Rule: 164.312(a)(2)(iv) - Encryption and Decryption',
      'HIPAA Security Rule: 164.312(e)(2)(ii) - Encryption',
    ],
    soc2: [
      'CC6.1 - Logical and Physical Access Controls',
      'CC6.7 - Encryption of Data',
    ],
    iso27001: [
      'ISO 27001: A.10.1.1 - Policy on the Use of Cryptographic Controls',
      'ISO 27001: A.10.1.2 - Key Management',
    ],
    gdpr: [
      'GDPR Article 32: Security of Processing',
      'GDPR Article 5(1)(f): Integrity and Confidentiality',
    ],
  },

  xmlExternalEntity: {
    vulnerabilityType: 'XML External Entity (XXE)',
    cwe: [
      'CWE-611: Improper Restriction of XML External Entity Reference',
      'CWE-827: Improper Control of Document Type Definition',
    ],
    owasp: [
      'OWASP Top 10 2021: A05 - Security Misconfiguration',
      'OWASP ASVS: V5.5 - Deserialization Prevention',
    ],
    nist: [
      'NIST SP 800-53: SI-10 - Information Input Validation',
      'NIST SP 800-53: CM-7 - Least Functionality',
    ],
    pciDss: ['PCI DSS 4.0: 6.5.1 - Injection Flaws'],
    soc2: ['CC6.1 - Logical and Physical Access Controls'],
    iso27001: ['ISO 27001: A.14.2.1 - Secure Development Policy'],
  },
}

/**
 * Industry-specific compliance requirements
 */
export const INDUSTRY_REQUIREMENTS: Record<
  string,
  IndustryComplianceRequirements
> = {
  finance: {
    industry: 'Financial Services',
    applicableStandards: [
      'PCI DSS 4.0',
      'SOC 2 Type II',
      'ISO 27001',
      'NIST CSF',
      'GLBA (Gramm-Leach-Bliley Act)',
    ],
    criticalVulnerabilities: [
      'SQL Injection',
      'Sensitive Data Exposure',
      'Weak Authentication',
      'CSRF',
      'Insecure Deserialization',
    ],
    specificRequirements: [
      'Multi-factor authentication required for all privileged accounts',
      'Encryption of all cardholder data at rest and in transit',
      'Annual penetration testing and vulnerability scanning',
      'Segregation of cardholder data environment',
      'Secure key management and rotation',
      'Comprehensive audit logging retained for 1 year minimum',
    ],
  },

  healthcare: {
    industry: 'Healthcare',
    applicableStandards: [
      'HIPAA Security Rule',
      'HIPAA Privacy Rule',
      'HITECH Act',
      'SOC 2 Type II',
      'ISO 27001',
    ],
    criticalVulnerabilities: [
      'Sensitive Data Exposure',
      'Weak Authentication',
      'Broken Access Control',
      'SQL Injection',
      'XSS',
    ],
    specificRequirements: [
      'Encryption of all ePHI at rest and in transit',
      'Unique user identification for all system users',
      'Automatic logoff after inactivity period',
      'Audit controls tracking all PHI access',
      'Business Associate Agreements with third parties',
      'Annual risk assessments',
      'Breach notification within 60 days',
    ],
  },

  ecommerce: {
    industry: 'E-commerce',
    applicableStandards: ['PCI DSS 4.0', 'GDPR', 'CCPA', 'SOC 2', 'ISO 27001'],
    criticalVulnerabilities: [
      'SQL Injection',
      'XSS',
      'CSRF',
      'Sensitive Data Exposure',
      'Weak Authentication',
      'Payment Card Data Leakage',
    ],
    specificRequirements: [
      'No storage of CVV/CVC after authorization',
      'Tokenization of payment card data',
      'PCI DSS compliance for payment processing',
      'Quarterly vulnerability scans',
      'Annual penetration testing',
      'Secure coding practices for all custom code',
      'Web application firewall (WAF) implementation',
    ],
  },

  saas: {
    industry: 'SaaS/Cloud Services',
    applicableStandards: [
      'SOC 2 Type II',
      'ISO 27001',
      'GDPR',
      'CCPA',
      'CSA STAR',
    ],
    criticalVulnerabilities: [
      'SQL Injection',
      'XSS',
      'Broken Access Control',
      'SSRF',
      'Weak Authentication',
      'API Security Issues',
    ],
    specificRequirements: [
      'Multi-tenancy data isolation',
      'Regular third-party security audits',
      'Data residency compliance',
      'Secure API authentication (OAuth 2.0, JWT)',
      'Rate limiting and DDoS protection',
      'Customer data encryption with customer-managed keys',
      'Service Level Agreements (SLAs) for security',
    ],
  },

  government: {
    industry: 'Government/Public Sector',
    applicableStandards: [
      'NIST SP 800-53',
      'FedRAMP',
      'FISMA',
      'ITAR',
      'CMMC',
      'ISO 27001',
    ],
    criticalVulnerabilities: [
      'All injection vulnerabilities',
      'Sensitive Data Exposure',
      'Weak Authentication',
      'Broken Access Control',
      'Security Misconfiguration',
    ],
    specificRequirements: [
      'FIPS 140-2 validated cryptographic modules',
      'Continuous monitoring and risk assessment',
      'Multi-factor authentication for all users',
      'Comprehensive audit logging',
      'Segregation of duties',
      'Configuration management and change control',
      'Incident response plan',
    ],
  },
}

/**
 * Get compliance mapping for vulnerability
 */
export function getComplianceMapping(
  vulnerabilityType: string
): ComplianceMapping | null {
  const key = Object.keys(COMPLIANCE_MAPPINGS).find(
    k =>
      k.toLowerCase() === vulnerabilityType.toLowerCase().replace(/[\s-]/g, '')
  )

  return key ? COMPLIANCE_MAPPINGS[key] : null
}

/**
 * Get industry-specific requirements
 */
export function getIndustryRequirements(
  industry: string
): IndustryComplianceRequirements | null {
  return INDUSTRY_REQUIREMENTS[industry.toLowerCase()] || null
}

/**
 * Get all compliance standards referenced
 */
export function getAllComplianceStandards(): string[] {
  const standards = new Set<string>()

  Object.values(COMPLIANCE_MAPPINGS).forEach(mapping => {
    mapping.owasp.forEach(s => standards.add(s))
    mapping.cwe.forEach(s => standards.add(s))
    mapping.nist.forEach(s => standards.add(s))
    mapping.pciDss.forEach(s => standards.add(s))
    mapping.hipaa?.forEach(s => standards.add(s))
    mapping.soc2?.forEach(s => standards.add(s))
    mapping.iso27001?.forEach(s => standards.add(s))
    mapping.gdpr?.forEach(s => standards.add(s))
  })

  return Array.from(standards).sort()
}

/**
 * Generate compliance report for findings
 */
export function generateComplianceReport(vulnerabilities: string[]): {
  summary: {
    totalVulnerabilities: number
    criticalStandards: string[]
    affectedCompliance: {
      owasp: Set<string>
      cwe: Set<string>
      nist: Set<string>
      pciDss: Set<string>
      hipaa: Set<string>
      soc2: Set<string>
    }
  }
  details: Array<{
    vulnerability: string
    compliance: ComplianceMapping
  }>
} {
  const affectedCompliance = {
    owasp: new Set<string>(),
    cwe: new Set<string>(),
    nist: new Set<string>(),
    pciDss: new Set<string>(),
    hipaa: new Set<string>(),
    soc2: new Set<string>(),
  }

  const details = vulnerabilities
    .map(vuln => {
      const mapping = getComplianceMapping(vuln)
      if (!mapping) return null

      mapping.owasp.forEach(s => affectedCompliance.owasp.add(s))
      mapping.cwe.forEach(s => affectedCompliance.cwe.add(s))
      mapping.nist.forEach(s => affectedCompliance.nist.add(s))
      mapping.pciDss.forEach(s => affectedCompliance.pciDss.add(s))
      mapping.hipaa?.forEach(s => affectedCompliance.hipaa.add(s))
      mapping.soc2?.forEach(s => affectedCompliance.soc2.add(s))

      return {
        vulnerability: vuln,
        compliance: mapping,
      }
    })
    .filter(Boolean) as Array<{
    vulnerability: string
    compliance: ComplianceMapping
  }>

  return {
    summary: {
      totalVulnerabilities: vulnerabilities.length,
      criticalStandards: [
        ...affectedCompliance.pciDss,
        ...affectedCompliance.hipaa,
      ],
      affectedCompliance,
    },
    details,
  }
}

/**
 * Compliance-oriented report sections for review (not an audit attestation)
 */
export interface AuditReadyReport {
  metadata: {
    reportId: string
    generatedAt: string
    version: string
    organization?: string
    assessor?: string
    scope: string[]
  }
  executiveSummary: {
    overallRiskLevel: 'critical' | 'high' | 'medium' | 'low'
    complianceScore: number
    totalFindings: number
    criticalFindings: number
    highFindings: number
    mediumFindings: number
    lowFindings: number
    remediationEstimate: string
  }
  complianceStatus: {
    framework: string
    controlsAssessed: number
    controlsPassing: number
    controlsFailing: number
    percentage: number
    status: 'compliant' | 'non_compliant' | 'partially_compliant'
  }[]
  findings: AuditFinding[]
  remediationPlan: RemediationItem[]
  attestation: {
    statement: string
    limitations: string[]
    recommendations: string[]
  }
}

/**
 * Individual audit finding
 */
export interface AuditFinding {
  id: string
  title: string
  description: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  category: string
  cweId?: string
  affectedAssets: string[]
  evidence: {
    description: string
    codeSnippet?: string
    location?: string
  }
  complianceMapping: {
    framework: string
    control: string
    requirement: string
  }[]
  risk: {
    likelihood: 'high' | 'medium' | 'low'
    impact: 'high' | 'medium' | 'low'
    score: number
  }
  status: 'open' | 'in_progress' | 'remediated' | 'accepted_risk'
  dueDate?: string
}

/**
 * Remediation plan item
 */
export interface RemediationItem {
  findingId: string
  priority: number
  action: string
  owner?: string
  deadline?: string
  estimatedEffort: string
  status: 'planned' | 'in_progress' | 'completed'
  verificationMethod: string
}

/**
 * Generate audit-ready compliance report
 */
export function generateAuditReadyReport(
  vulnerabilities: Array<{
    type: string
    severity: 'critical' | 'high' | 'medium' | 'low'
    description: string
    file?: string
    line?: number
    cweId?: string
    pattern?: string
    recommendation?: string
  }>,
  options: {
    organization?: string
    assessor?: string
    scope?: string[]
    frameworks?: string[]
  } = {}
): AuditReadyReport {
  const reportId = `AUDIT-${Date.now()}-${Math.random().toString(36).substr(2, 9).toUpperCase()}`
  const now = new Date().toISOString()

  // Count findings by severity
  const severityCounts = {
    critical: vulnerabilities.filter(v => v.severity === 'critical').length,
    high: vulnerabilities.filter(v => v.severity === 'high').length,
    medium: vulnerabilities.filter(v => v.severity === 'medium').length,
    low: vulnerabilities.filter(v => v.severity === 'low').length,
  }

  // Determine overall risk level
  let overallRiskLevel: 'critical' | 'high' | 'medium' | 'low'
  if (severityCounts.critical > 0) overallRiskLevel = 'critical'
  else if (severityCounts.high > 3) overallRiskLevel = 'high'
  else if (severityCounts.high > 0 || severityCounts.medium > 5)
    overallRiskLevel = 'medium'
  else overallRiskLevel = 'low'

  // Calculate compliance score (0-100)
  const baseScore = 100
  const deductions =
    severityCounts.critical * 15 +
    severityCounts.high * 8 +
    severityCounts.medium * 3 +
    severityCounts.low * 1
  const complianceScore = Math.max(0, Math.min(100, baseScore - deductions))

  // Generate findings
  const findings: AuditFinding[] = vulnerabilities.map((vuln, index) => {
    const mapping = getComplianceMapping(vuln.type)
    const complianceMapping: AuditFinding['complianceMapping'] = []

    if (mapping) {
      mapping.owasp.forEach(o => {
        complianceMapping.push({
          framework: 'OWASP',
          control: o.split(':')[0] || o,
          requirement: o,
        })
      })
      mapping.pciDss.forEach(p => {
        complianceMapping.push({
          framework: 'PCI DSS',
          control: p.split(':')[0] || p,
          requirement: p,
        })
      })
      mapping.nist.forEach(n => {
        complianceMapping.push({
          framework: 'NIST',
          control: n.split(':')[0] || n,
          requirement: n,
        })
      })
      if (mapping.hipaa) {
        mapping.hipaa.forEach(h => {
          complianceMapping.push({
            framework: 'HIPAA',
            control: h.split(':')[0] || h,
            requirement: h,
          })
        })
      }
    }

    // Calculate risk score
    const likelihoodMap = {
      critical: 'high',
      high: 'high',
      medium: 'medium',
      low: 'low',
    } as const
    const impactMap = {
      critical: 'high',
      high: 'high',
      medium: 'medium',
      low: 'low',
    } as const
    const likelihood = likelihoodMap[vuln.severity]
    const impact = impactMap[vuln.severity]

    const riskMatrix: Record<string, Record<string, number>> = {
      high: { high: 9, medium: 7, low: 5 },
      medium: { high: 7, medium: 5, low: 3 },
      low: { high: 5, medium: 3, low: 1 },
    }

    return {
      id: `FIND-${reportId}-${(index + 1).toString().padStart(4, '0')}`,
      title: formatVulnerabilityTitle(vuln.type),
      description: vuln.description,
      severity: vuln.severity,
      category: mapping?.vulnerabilityType || vuln.type,
      cweId: vuln.cweId,
      affectedAssets: vuln.file ? [vuln.file] : [],
      evidence: {
        description: `Vulnerability detected at ${vuln.file || 'unknown file'}${vuln.line ? `:${vuln.line}` : ''}`,
        codeSnippet: vuln.pattern,
        location: vuln.file ? `${vuln.file}:${vuln.line || 0}` : undefined,
      },
      complianceMapping,
      risk: {
        likelihood,
        impact,
        score: riskMatrix[likelihood][impact],
      },
      status: 'open',
    }
  })

  // Calculate compliance status per framework
  const frameworksToCheck = options.frameworks || [
    'OWASP',
    'PCI DSS',
    'NIST',
    'HIPAA',
  ]
  const complianceStatus: AuditReadyReport['complianceStatus'] =
    frameworksToCheck.map(framework => {
      const frameworkFindings = findings.filter(f =>
        f.complianceMapping.some(m => m.framework === framework)
      )
      const criticalOrHigh = frameworkFindings.filter(
        f => f.severity === 'critical' || f.severity === 'high'
      ).length

      const controlsAssessed = getControlCount(framework)
      const controlsFailing = Math.min(
        frameworkFindings.length,
        controlsAssessed
      )
      const controlsPassing = controlsAssessed - controlsFailing
      const percentage = Math.round((controlsPassing / controlsAssessed) * 100)

      let status: 'compliant' | 'non_compliant' | 'partially_compliant'
      if (criticalOrHigh > 0) status = 'non_compliant'
      else if (frameworkFindings.length > 0) status = 'partially_compliant'
      else status = 'compliant'

      return {
        framework,
        controlsAssessed,
        controlsPassing,
        controlsFailing,
        percentage,
        status,
      }
    })

  // Generate remediation plan
  const remediationPlan: RemediationItem[] = findings
    .sort((a, b) => b.risk.score - a.risk.score)
    .map((finding, index) => ({
      findingId: finding.id,
      priority: index + 1,
      action: finding.description.includes('recommendation')
        ? finding.description
        : `Remediate ${finding.title}: ${getDefaultRemediation(finding.category)}`,
      estimatedEffort: estimateEffort(finding.severity),
      status: 'planned' as const,
      verificationMethod: `Re-scan affected files and verify ${finding.title} is resolved`,
    }))

  // Estimate total remediation time
  const totalHours = remediationPlan.reduce((sum, item) => {
    const hours = { critical: 16, high: 8, medium: 4, low: 2 }
    const finding = findings.find(f => f.id === item.findingId)
    return sum + (finding ? hours[finding.severity] : 4)
  }, 0)
  const remediationEstimate =
    totalHours > 40
      ? `${Math.ceil(totalHours / 40)} weeks`
      : `${totalHours} hours`

  return {
    metadata: {
      reportId,
      generatedAt: now,
      version: '2.0',
      organization: options.organization,
      assessor: options.assessor,
      scope: options.scope || ['Full codebase scan'],
    },
    executiveSummary: {
      overallRiskLevel,
      complianceScore,
      totalFindings: vulnerabilities.length,
      criticalFindings: severityCounts.critical,
      highFindings: severityCounts.high,
      mediumFindings: severityCounts.medium,
      lowFindings: severityCounts.low,
      remediationEstimate,
    },
    complianceStatus,
    findings,
    remediationPlan,
    attestation: {
      statement:
        `This security assessment was performed on ${now.split('T')[0]} using automated static analysis. ` +
        `The assessment identified ${vulnerabilities.length} findings across ${complianceStatus.length} compliance frameworks.`,
      limitations: [
        'Automated analysis may not detect all vulnerability types',
        'Business logic flaws require manual review',
        'Runtime behavior may differ from static analysis predictions',
        'Third-party dependencies analyzed separately via SCA',
      ],
      recommendations: generateRecommendations(
        overallRiskLevel,
        severityCounts
      ),
    },
  }
}

/**
 * Format vulnerability type to title
 */
function formatVulnerabilityTitle(type: string): string {
  return type.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase())
}

/**
 * Get control count for framework
 */
function getControlCount(framework: string): number {
  const controlCounts: Record<string, number> = {
    OWASP: 10,
    'PCI DSS': 12,
    NIST: 20,
    HIPAA: 18,
    'SOC 2': 15,
    'ISO 27001': 14,
    GDPR: 8,
  }
  return controlCounts[framework] || 10
}

/**
 * Get default remediation for category
 */
function getDefaultRemediation(category: string): string {
  const remediations: Record<string, string> = {
    'SQL Injection': 'Use parameterized queries or prepared statements',
    'Cross-Site Scripting (XSS)':
      'Encode output and use Content Security Policy',
    'Command Injection': 'Avoid shell execution, use safe APIs',
    'Path Traversal': 'Validate and canonicalize file paths',
    CSRF: 'Implement CSRF tokens for state-changing operations',
    'Sensitive Data Exposure': 'Encrypt data at rest and in transit',
    'Weak Authentication': 'Implement MFA and strong password policies',
  }
  return (
    remediations[category] ||
    'Review and remediate according to security best practices'
  )
}

/**
 * Estimate effort based on severity
 */
function estimateEffort(
  severity: 'critical' | 'high' | 'medium' | 'low'
): string {
  const estimates: Record<string, string> = {
    critical: '2-4 days',
    high: '1-2 days',
    medium: '4-8 hours',
    low: '1-4 hours',
  }
  return estimates[severity]
}

/**
 * Generate recommendations based on findings
 */
function generateRecommendations(
  riskLevel: string,
  counts: { critical: number; high: number; medium: number; low: number }
): string[] {
  const recommendations: string[] = []

  if (counts.critical > 0) {
    recommendations.push(
      'IMMEDIATE: Address all critical findings before production deployment'
    )
    recommendations.push(
      'Implement emergency response procedures for critical vulnerabilities'
    )
  }

  if (counts.high > 0) {
    recommendations.push('Prioritize high-severity findings in the next sprint')
    recommendations.push('Review architecture for systemic security issues')
  }

  if (counts.critical + counts.high > 5) {
    recommendations.push('Consider security training for development team')
    recommendations.push('Implement security gates in CI/CD pipeline')
  }

  recommendations.push('Schedule follow-up assessment after remediation')
  recommendations.push('Maintain continuous security monitoring')

  return recommendations
}

/**
 * Generate HTML audit report
 */
export function generateHTMLAuditReport(report: AuditReadyReport): string {
  const riskColors: Record<string, string> = {
    critical: '#dc2626',
    high: '#ea580c',
    medium: '#ca8a04',
    low: '#65a30d',
  }

  const statusColors: Record<string, string> = {
    compliant: '#22c55e',
    partially_compliant: '#eab308',
    non_compliant: '#ef4444',
  }

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Security Audit Report - ${report.metadata.reportId}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 0; padding: 20px; background: #f5f5f5; }
    .container { max-width: 1200px; margin: 0 auto; background: white; padding: 40px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
    h1 { color: #1e293b; border-bottom: 3px solid #3b82f6; padding-bottom: 10px; }
    h2 { color: #334155; margin-top: 30px; }
    .metadata { background: #f8fafc; padding: 20px; border-radius: 8px; margin-bottom: 30px; }
    .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin: 20px 0; }
    .summary-card { background: white; border: 1px solid #e2e8f0; border-radius: 8px; padding: 20px; text-align: center; }
    .summary-card h3 { margin: 0 0 10px 0; color: #64748b; font-size: 14px; }
    .summary-card .value { font-size: 32px; font-weight: bold; }
    .risk-critical { color: ${riskColors.critical}; }
    .risk-high { color: ${riskColors.high}; }
    .risk-medium { color: ${riskColors.medium}; }
    .risk-low { color: ${riskColors.low}; }
    table { width: 100%; border-collapse: collapse; margin: 20px 0; }
    th, td { padding: 12px; text-align: left; border-bottom: 1px solid #e2e8f0; }
    th { background: #f8fafc; font-weight: 600; }
    .badge { display: inline-block; padding: 4px 12px; border-radius: 20px; font-size: 12px; font-weight: 600; }
    .badge-critical { background: #fef2f2; color: ${riskColors.critical}; }
    .badge-high { background: #fff7ed; color: ${riskColors.high}; }
    .badge-medium { background: #fefce8; color: ${riskColors.medium}; }
    .badge-low { background: #f0fdf4; color: ${riskColors.low}; }
    .status-compliant { color: ${statusColors.compliant}; }
    .status-partially_compliant { color: ${statusColors.partially_compliant}; }
    .status-non_compliant { color: ${statusColors.non_compliant}; }
    .finding { background: #f8fafc; border-radius: 8px; padding: 20px; margin: 15px 0; border-left: 4px solid #3b82f6; }
    .code { background: #1e293b; color: #e2e8f0; padding: 15px; border-radius: 4px; font-family: monospace; overflow-x: auto; }
    .attestation { background: #fffbeb; border: 1px solid #fcd34d; padding: 20px; border-radius: 8px; margin-top: 30px; }
    @media print { body { background: white; } .container { box-shadow: none; } }
  </style>
</head>
<body>
  <div class="container">
    <h1>Security Audit Report</h1>

    <div class="metadata">
      <strong>Report ID:</strong> ${report.metadata.reportId}<br>
      <strong>Generated:</strong> ${new Date(report.metadata.generatedAt).toLocaleString()}<br>
      ${report.metadata.organization ? `<strong>Organization:</strong> ${report.metadata.organization}<br>` : ''}
      ${report.metadata.assessor ? `<strong>Assessor:</strong> ${report.metadata.assessor}<br>` : ''}
      <strong>Scope:</strong> ${report.metadata.scope.join(', ')}
    </div>

    <h2>Executive Summary</h2>
    <div class="summary-grid">
      <div class="summary-card">
        <h3>Overall Risk Level</h3>
        <div class="value risk-${report.executiveSummary.overallRiskLevel}">${report.executiveSummary.overallRiskLevel.toUpperCase()}</div>
      </div>
      <div class="summary-card">
        <h3>Compliance Score</h3>
        <div class="value">${report.executiveSummary.complianceScore}%</div>
      </div>
      <div class="summary-card">
        <h3>Total Findings</h3>
        <div class="value">${report.executiveSummary.totalFindings}</div>
      </div>
      <div class="summary-card">
        <h3>Critical</h3>
        <div class="value risk-critical">${report.executiveSummary.criticalFindings}</div>
      </div>
      <div class="summary-card">
        <h3>High</h3>
        <div class="value risk-high">${report.executiveSummary.highFindings}</div>
      </div>
      <div class="summary-card">
        <h3>Remediation Estimate</h3>
        <div class="value" style="font-size: 24px;">${report.executiveSummary.remediationEstimate}</div>
      </div>
    </div>

    <h2>Compliance Status</h2>
    <table>
      <thead>
        <tr>
          <th>Framework</th>
          <th>Controls Assessed</th>
          <th>Passing</th>
          <th>Failing</th>
          <th>Percentage</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        ${report.complianceStatus
          .map(
            cs => `
          <tr>
            <td><strong>${cs.framework}</strong></td>
            <td>${cs.controlsAssessed}</td>
            <td>${cs.controlsPassing}</td>
            <td>${cs.controlsFailing}</td>
            <td>${cs.percentage}%</td>
            <td class="status-${cs.status}">${cs.status.replace('_', ' ').toUpperCase()}</td>
          </tr>
        `
          )
          .join('')}
      </tbody>
    </table>

    <h2>Findings (${report.findings.length})</h2>
    ${report.findings
      .slice(0, 20)
      .map(
        f => `
      <div class="finding">
        <div style="display: flex; justify-content: space-between; align-items: center;">
          <strong>${f.id}: ${f.title}</strong>
          <span class="badge badge-${f.severity}">${f.severity.toUpperCase()}</span>
        </div>
        <p>${f.description}</p>
        ${f.evidence.codeSnippet ? `<div class="code">${f.evidence.codeSnippet}</div>` : ''}
        <p><strong>Location:</strong> ${f.evidence.location || 'N/A'}</p>
        <p><strong>Risk Score:</strong> ${f.risk.score}/9 (Likelihood: ${f.risk.likelihood}, Impact: ${f.risk.impact})</p>
        ${f.complianceMapping.length > 0 ? `<p><strong>Compliance:</strong> ${f.complianceMapping.map(m => `${m.framework}: ${m.control}`).join(', ')}</p>` : ''}
      </div>
    `
      )
      .join('')}
    ${report.findings.length > 20 ? `<p><em>... and ${report.findings.length - 20} more findings. See full report for details.</em></p>` : ''}

    <h2>Remediation Plan</h2>
    <table>
      <thead>
        <tr>
          <th>Priority</th>
          <th>Finding</th>
          <th>Action</th>
          <th>Estimated Effort</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        ${report.remediationPlan
          .slice(0, 15)
          .map(
            r => `
          <tr>
            <td>${r.priority}</td>
            <td>${r.findingId}</td>
            <td>${r.action.substring(0, 100)}${r.action.length > 100 ? '...' : ''}</td>
            <td>${r.estimatedEffort}</td>
            <td>${r.status}</td>
          </tr>
        `
          )
          .join('')}
      </tbody>
    </table>

    <div class="attestation">
      <h2>Attestation</h2>
      <p>${report.attestation.statement}</p>
      <h3>Limitations</h3>
      <ul>
        ${report.attestation.limitations.map(l => `<li>${l}</li>`).join('')}
      </ul>
      <h3>Recommendations</h3>
      <ul>
        ${report.attestation.recommendations.map(r => `<li>${r}</li>`).join('')}
      </ul>
    </div>

    <footer style="margin-top: 40px; padding-top: 20px; border-top: 1px solid #e2e8f0; color: #64748b; font-size: 12px;">
      Generated by JOKALALA Security Analyzer v2.0 | Report ID: ${report.metadata.reportId}
    </footer>
  </div>
</body>
</html>`
}
