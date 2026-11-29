/**
 * CVSS v3.1 Calculator for Static Code Analysis
 *
 * Implements the Common Vulnerability Scoring System (CVSS) v3.1 specification
 * for calculating vulnerability severity scores.
 *
 * Reference: https://www.first.org/cvss/v3.1/specification-document
 */

// ============================================================================
// CVSS Metric Types
// ============================================================================

export type AttackVector = 'N' | 'A' | 'L' | 'P' // Network, Adjacent, Local, Physical
export type AttackComplexity = 'L' | 'H' // Low, High
export type PrivilegesRequired = 'N' | 'L' | 'H' // None, Low, High
export type UserInteraction = 'N' | 'R' // None, Required
export type Scope = 'U' | 'C' // Unchanged, Changed
export type Impact = 'N' | 'L' | 'H' // None, Low, High

export type SeverityRating = 'None' | 'Low' | 'Medium' | 'High' | 'Critical'

// ============================================================================
// CVSS Interfaces
// ============================================================================

export interface CVSSMetrics {
  attackVector: AttackVector
  attackComplexity: AttackComplexity
  privilegesRequired: PrivilegesRequired
  userInteraction: UserInteraction
  scope: Scope
  confidentialityImpact: Impact
  integrityImpact: Impact
  availabilityImpact: Impact
}

export interface CVSSScore {
  score: number
  vector: string
  severity: SeverityRating
  metrics: CVSSMetrics
  justification: CVSSJustification
}

export interface CVSSJustification {
  attackVector: string
  attackComplexity: string
  privilegesRequired: string
  userInteraction: string
  scope: string
  confidentialityImpact: string
  integrityImpact: string
  availabilityImpact: string
}

// ============================================================================
// CVSS Constants (from CVSS v3.1 specification)
// ============================================================================

const ATTACK_VECTOR_WEIGHTS: Record<AttackVector, number> = {
  N: 0.85, // Network
  A: 0.62, // Adjacent
  L: 0.55, // Local
  P: 0.2, // Physical
}

const ATTACK_COMPLEXITY_WEIGHTS: Record<AttackComplexity, number> = {
  L: 0.77, // Low
  H: 0.44, // High
}

const PRIVILEGES_REQUIRED_WEIGHTS_UNCHANGED: Record<
  PrivilegesRequired,
  number
> = {
  N: 0.85, // None
  L: 0.62, // Low
  H: 0.27, // High
}

const PRIVILEGES_REQUIRED_WEIGHTS_CHANGED: Record<PrivilegesRequired, number> =
  {
    N: 0.85, // None
    L: 0.68, // Low
    H: 0.5, // High
  }

const USER_INTERACTION_WEIGHTS: Record<UserInteraction, number> = {
  N: 0.85, // None
  R: 0.62, // Required
}

const IMPACT_WEIGHTS: Record<Impact, number> = {
  N: 0, // None
  L: 0.22, // Low
  H: 0.56, // High
}

// ============================================================================
// CVSS Calculator Class
// ============================================================================

export class CVSSCalculator {
  /**
   * Calculates CVSS v3.1 base score from metrics
   */
  static calculate(metrics: CVSSMetrics): CVSSScore {
    const baseScore = this.calculateBaseScore(metrics)
    const vector = this.generateVector(metrics)
    const severity = this.getSeverityRating(baseScore)
    const justification = this.generateJustification(metrics)

    return {
      score: baseScore,
      vector,
      severity,
      metrics,
      justification,
    }
  }

  /**
   * Calculates the CVSS base score using the v3.1 formula
   */
  private static calculateBaseScore(metrics: CVSSMetrics): number {
    const iss = this.calculateImpactSubScore(metrics)
    const impact = this.calculateImpact(iss, metrics.scope)
    const exploitability = this.calculateExploitability(metrics)

    if (impact <= 0) return 0

    let baseScore: number
    if (metrics.scope === 'U') {
      baseScore = Math.min(impact + exploitability, 10)
    } else {
      baseScore = Math.min(1.08 * (impact + exploitability), 10)
    }

    return Math.ceil(baseScore * 10) / 10 // Round up to 1 decimal
  }

  private static calculateImpactSubScore(metrics: CVSSMetrics): number {
    const c = IMPACT_WEIGHTS[metrics.confidentialityImpact]
    const i = IMPACT_WEIGHTS[metrics.integrityImpact]
    const a = IMPACT_WEIGHTS[metrics.availabilityImpact]
    return 1 - (1 - c) * (1 - i) * (1 - a)
  }

  private static calculateImpact(iss: number, scope: Scope): number {
    if (scope === 'U') {
      return 6.42 * iss
    } else {
      return 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    }
  }

  private static calculateExploitability(metrics: CVSSMetrics): number {
    const av = ATTACK_VECTOR_WEIGHTS[metrics.attackVector]
    const ac = ATTACK_COMPLEXITY_WEIGHTS[metrics.attackComplexity]
    const pr =
      metrics.scope === 'U'
        ? PRIVILEGES_REQUIRED_WEIGHTS_UNCHANGED[metrics.privilegesRequired]
        : PRIVILEGES_REQUIRED_WEIGHTS_CHANGED[metrics.privilegesRequired]
    const ui = USER_INTERACTION_WEIGHTS[metrics.userInteraction]
    return 8.22 * av * ac * pr * ui
  }

  /**
   * Generates CVSS vector string
   */
  private static generateVector(metrics: CVSSMetrics): string {
    return `CVSS:3.1/AV:${metrics.attackVector}/AC:${metrics.attackComplexity}/PR:${metrics.privilegesRequired}/UI:${metrics.userInteraction}/S:${metrics.scope}/C:${metrics.confidentialityImpact}/I:${metrics.integrityImpact}/A:${metrics.availabilityImpact}`
  }

  /**
   * Maps score to severity rating
   */
  static getSeverityRating(score: number): SeverityRating {
    if (score === 0) return 'None'
    if (score <= 3.9) return 'Low'
    if (score <= 6.9) return 'Medium'
    if (score <= 8.9) return 'High'
    return 'Critical'
  }

  /**
   * Generates human-readable justification for each metric
   */
  private static generateJustification(
    metrics: CVSSMetrics
  ): CVSSJustification {
    const avJustifications: Record<AttackVector, string> = {
      N: 'Network: The vulnerability is exploitable remotely over the network',
      A: 'Adjacent: Attack requires access to the local network segment',
      L: 'Local: Attack requires local system access or user interaction',
      P: 'Physical: Attack requires physical access to the device',
    }

    const acJustifications: Record<AttackComplexity, string> = {
      L: 'Low: No special conditions needed; attack is straightforward',
      H: 'High: Attack requires specific conditions or configurations',
    }

    const prJustifications: Record<PrivilegesRequired, string> = {
      N: 'None: No authentication or privileges required',
      L: 'Low: Basic user-level privileges required',
      H: 'High: Administrative or elevated privileges required',
    }

    const uiJustifications: Record<UserInteraction, string> = {
      N: 'None: Exploitation requires no user interaction',
      R: 'Required: User must perform some action for exploit to succeed',
    }

    const scopeJustifications: Record<Scope, string> = {
      U: 'Unchanged: Impact limited to vulnerable component',
      C: 'Changed: Impact extends beyond vulnerable component',
    }

    const impactJustifications: Record<Impact, string> = {
      N: 'None: No impact',
      L: 'Low: Limited impact with some information disclosure or modification',
      H: 'High: Total loss or significant impact',
    }

    return {
      attackVector: avJustifications[metrics.attackVector],
      attackComplexity: acJustifications[metrics.attackComplexity],
      privilegesRequired: prJustifications[metrics.privilegesRequired],
      userInteraction: uiJustifications[metrics.userInteraction],
      scope: scopeJustifications[metrics.scope],
      confidentialityImpact: `Confidentiality: ${impactJustifications[metrics.confidentialityImpact]}`,
      integrityImpact: `Integrity: ${impactJustifications[metrics.integrityImpact]}`,
      availabilityImpact: `Availability: ${impactJustifications[metrics.availabilityImpact]}`,
    }
  }

  /**
   * Parses a CVSS vector string into metrics
   */
  static parseVector(vector: string): CVSSMetrics | null {
    const pattern =
      /CVSS:3\.1\/AV:([NALP])\/AC:([LH])\/PR:([NLH])\/UI:([NR])\/S:([UC])\/C:([NLH])\/I:([NLH])\/A:([NLH])/
    const match = vector.match(pattern)

    if (!match) return null

    return {
      attackVector: match[1] as AttackVector,
      attackComplexity: match[2] as AttackComplexity,
      privilegesRequired: match[3] as PrivilegesRequired,
      userInteraction: match[4] as UserInteraction,
      scope: match[5] as Scope,
      confidentialityImpact: match[6] as Impact,
      integrityImpact: match[7] as Impact,
      availabilityImpact: match[8] as Impact,
    }
  }
}

// ============================================================================
// Predefined CVSS Scores for Common CWE Types
// ============================================================================

export const CWE_CVSS_MAPPING: Record<string, CVSSMetrics> = {
  // Critical Severity
  'CWE-89': {
    // SQL Injection
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'H',
  },
  'CWE-78': {
    // OS Command Injection
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'H',
  },
  'CWE-502': {
    // Insecure Deserialization
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'H',
  },
  'CWE-94': {
    // Code Injection
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'H',
  },
  'CWE-120': {
    // Buffer Overflow
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'H',
  },
  'CWE-134': {
    // Format String Vulnerability
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'H',
  },
  'CWE-416': {
    // Use After Free
    attackVector: 'L',
    attackComplexity: 'H',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'H',
  },
  'CWE-90': {
    // LDAP Injection
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'N',
  },

  // High Severity
  'CWE-79': {
    // XSS
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'R',
    scope: 'C',
    confidentialityImpact: 'L',
    integrityImpact: 'L',
    availabilityImpact: 'N',
  },
  'CWE-22': {
    // Path Traversal
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'N',
    availabilityImpact: 'N',
  },
  'CWE-611': {
    // XXE
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'N',
    availabilityImpact: 'L',
  },
  'CWE-798': {
    // Hardcoded Credentials
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'N',
  },
  'CWE-327': {
    // Weak Cryptography
    attackVector: 'N',
    attackComplexity: 'H',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'N',
    availabilityImpact: 'N',
  },
  'CWE-918': {
    // SSRF
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'L',
    availabilityImpact: 'N',
  },
  'CWE-1321': {
    // Prototype Pollution
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'L',
    integrityImpact: 'H',
    availabilityImpact: 'L',
  },
  'CWE-190': {
    // Integer Overflow
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'L',
    integrityImpact: 'L',
    availabilityImpact: 'H',
  },
  'CWE-732': {
    // Incorrect File Permissions
    attackVector: 'L',
    attackComplexity: 'L',
    privilegesRequired: 'L',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'N',
  },
  'CWE-776': {
    // XML Bomb
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'N',
    integrityImpact: 'N',
    availabilityImpact: 'H',
  },
  'CWE-409': {
    // Compression Bomb
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'N',
    integrityImpact: 'N',
    availabilityImpact: 'H',
  },
  'CWE-434': {
    // Unrestricted File Upload
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'L',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'H',
  },

  // Medium Severity
  'CWE-601': {
    // Open Redirect
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'R',
    scope: 'C',
    confidentialityImpact: 'L',
    integrityImpact: 'L',
    availabilityImpact: 'N',
  },
  'CWE-400': {
    // ReDoS
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'N',
    integrityImpact: 'N',
    availabilityImpact: 'H',
  },
  'CWE-476': {
    // NULL Pointer Dereference
    attackVector: 'L',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'N',
    integrityImpact: 'N',
    availabilityImpact: 'H',
  },
  'CWE-401': {
    // Memory Leak
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'N',
    integrityImpact: 'N',
    availabilityImpact: 'H',
  },
  'CWE-352': {
    // CSRF
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'R',
    scope: 'U',
    confidentialityImpact: 'N',
    integrityImpact: 'H',
    availabilityImpact: 'N',
  },
  'CWE-209': {
    // Error Message Info Leak
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'L',
    integrityImpact: 'N',
    availabilityImpact: 'N',
  },
  'CWE-532': {
    // Sensitive Info in Logs
    attackVector: 'L',
    attackComplexity: 'L',
    privilegesRequired: 'L',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'N',
    availabilityImpact: 'N',
  },
  'CWE-208': {
    // Timing Attack
    attackVector: 'N',
    attackComplexity: 'H',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'N',
    availabilityImpact: 'N',
  },
  'CWE-614': {
    // Cookie Without Secure
    attackVector: 'N',
    attackComplexity: 'H',
    privilegesRequired: 'N',
    userInteraction: 'R',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'N',
    availabilityImpact: 'N',
  },
  'CWE-1004': {
    // Cookie Without HttpOnly
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'R',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'N',
    availabilityImpact: 'N',
  },
  'CWE-287': {
    // Improper Authentication
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'N',
  },
  'CWE-200': {
    // Information Exposure
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'L',
    integrityImpact: 'N',
    availabilityImpact: 'N',
  },
  'CWE-840': {
    // Business Logic Errors
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'L',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'L',
    integrityImpact: 'L',
    availabilityImpact: 'N',
  },
  'CWE-117': {
    // Log Injection
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'N',
    integrityImpact: 'L',
    availabilityImpact: 'N',
  },

  // OWASP Top 10 2021 - A01: Broken Access Control
  'CWE-284': {
    // Improper Access Control
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'L',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'N',
  },
  'CWE-285': {
    // Improper Authorization
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'L',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'N',
  },
  'CWE-639': {
    // IDOR
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'L',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'N',
  },
  'CWE-269': {
    // Improper Privilege Management
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'L',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'H',
  },

  // OWASP Top 10 2021 - A05: Security Misconfiguration
  'CWE-16': {
    // Configuration
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'L',
    integrityImpact: 'L',
    availabilityImpact: 'N',
  },
  'CWE-1188': {
    // Insecure Default Config
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'H',
    availabilityImpact: 'N',
  },
  'CWE-942': {
    // Permissive CORS
    attackVector: 'N',
    attackComplexity: 'L',
    privilegesRequired: 'N',
    userInteraction: 'R',
    scope: 'U',
    confidentialityImpact: 'H',
    integrityImpact: 'L',
    availabilityImpact: 'N',
  },

  // OWASP Top 10 2021 - A09: Security Logging and Monitoring Failures
  'CWE-778': {
    // Insufficient Logging
    attackVector: 'N',
    attackComplexity: 'H',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'N',
    integrityImpact: 'L',
    availabilityImpact: 'N',
  },
  'CWE-223': {
    // Omission of Security-Relevant Info
    attackVector: 'N',
    attackComplexity: 'H',
    privilegesRequired: 'N',
    userInteraction: 'N',
    scope: 'U',
    confidentialityImpact: 'N',
    integrityImpact: 'L',
    availabilityImpact: 'N',
  },
}

/**
 * Gets CVSS score for a CWE ID
 */
export function getCVSSForCWE(cweId: string): CVSSScore | null {
  const metrics = CWE_CVSS_MAPPING[cweId]
  if (!metrics) return null
  return CVSSCalculator.calculate(metrics)
}
