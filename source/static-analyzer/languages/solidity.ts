/**
 * Solidity Smart Contract Security Analyzer
 *
 * Provides security analysis for Ethereum smart contracts including:
 * - Reentrancy vulnerabilities
 * - Integer overflow/underflow
 * - Access control issues
 * - Gas optimization
 * - Common smart contract vulnerabilities (SCWE)
 */

import type { AnalysisResult, EnhancedSecurityIssue } from '../types'

type SecurityIssue = any

// =============================================================================
// Types
// =============================================================================

export interface SolidityAnalysisContext {
  solidityVersion?: string
  usesOpenZeppelin?: boolean
  hasUpgradeability?: boolean
  contractType?: 'token' | 'defi' | 'nft' | 'governance' | 'general'
}

// =============================================================================
// Constants
// =============================================================================

export const SOLIDITY_EXTENSIONS = ['.sol'] as const

const SOLIDITY_VULNERABILITY_PATTERNS = [
  // Reentrancy Vulnerabilities
  {
    pattern:
      /\.call\{value:\s*[^}]+\}\s*\([^)]*\)(?!.*ReentrancyGuard|nonReentrant)/gi,
    title: 'Potential Reentrancy Vulnerability',
    description:
      'External call before state update may enable reentrancy attacks',
    severity: 'critical' as const,
    cwe: 'CWE-841',
    swcId: 'SWC-107',
    fix: 'Use ReentrancyGuard or checks-effects-interactions pattern',
  },
  {
    pattern: /\.send\s*\([^)]+\)|\.transfer\s*\([^)]+\)/gi,
    title: 'Gas-Limited External Call',
    description:
      'send() and transfer() have 2300 gas limit which may fail with gas price changes',
    severity: 'medium' as const,
    cwe: 'CWE-400',
    swcId: 'SWC-134',
    fix: 'Use call{value: amount}("") with reentrancy protection',
  },
  {
    pattern:
      /balances\[[^\]]+\]\s*-=|balances\[[^\]]+\]\s*=\s*balances\[[^\]]+\]\s*-(?!.*require.*>=)/gi,
    title: 'State Change Before External Call',
    description:
      'Balance updated before external call may be vulnerable to reentrancy',
    severity: 'high' as const,
    cwe: 'CWE-841',
    swcId: 'SWC-107',
    fix: 'Update state after external calls or use ReentrancyGuard',
  },

  // Integer Overflow/Underflow
  {
    pattern: /pragma\s+solidity\s+(?:0\.[0-6]\.|[\^~]?0\.[0-6]\.)/gi,
    title: 'Solidity Version Without Built-in Overflow Protection',
    description:
      'Solidity versions before 0.8.0 do not have built-in overflow checks',
    severity: 'high' as const,
    cwe: 'CWE-190',
    swcId: 'SWC-101',
    fix: 'Upgrade to Solidity 0.8.0+ or use SafeMath library',
  },
  {
    pattern: /unchecked\s*\{[^}]*(?:\+\+|\-\-|\+|\-|\*)[^}]*\}/gi,
    title: 'Unchecked Arithmetic Operations',
    description: 'Unchecked blocks bypass overflow protection',
    severity: 'medium' as const,
    cwe: 'CWE-190',
    swcId: 'SWC-101',
    fix: 'Verify that overflow is impossible or intentional',
  },

  // Access Control
  {
    pattern:
      /function\s+\w+\s*\([^)]*\)\s*(?:external|public)(?!.*(?:onlyOwner|require|modifier|auth|access))/gi,
    title: 'Public Function Without Access Control',
    description: 'Public/external function may lack proper access control',
    severity: 'medium' as const,
    cwe: 'CWE-862',
    swcId: 'SWC-105',
    fix: 'Add access control modifiers (onlyOwner, onlyRole, etc.)',
  },
  {
    pattern: /tx\.origin/gi,
    title: 'Use of tx.origin for Authorization',
    description: 'tx.origin can be spoofed via phishing attacks',
    severity: 'high' as const,
    cwe: 'CWE-284',
    swcId: 'SWC-115',
    fix: 'Use msg.sender instead of tx.origin',
  },
  {
    pattern: /selfdestruct\s*\(|suicide\s*\(/gi,
    title: 'Self-Destruct Function',
    description: 'selfdestruct can permanently destroy contract and send Ether',
    severity: 'high' as const,
    cwe: 'CWE-284',
    swcId: 'SWC-106',
    fix: 'Remove selfdestruct or add strict access controls',
  },

  // Front-Running
  {
    pattern: /block\.timestamp|now(?=\s*[<>=])/gi,
    title: 'Timestamp Dependence',
    description: 'Miners can manipulate block.timestamp within limits',
    severity: 'medium' as const,
    cwe: 'CWE-829',
    swcId: 'SWC-116',
    fix: 'Avoid using timestamp for critical logic',
  },
  {
    pattern: /blockhash\s*\(|block\.blockhash/gi,
    title: 'Block Hash Usage',
    description:
      'blockhash is predictable and should not be used for randomness',
    severity: 'high' as const,
    cwe: 'CWE-330',
    swcId: 'SWC-120',
    fix: 'Use Chainlink VRF or commit-reveal schemes for randomness',
  },

  // Denial of Service
  {
    pattern: /for\s*\([^)]*;\s*[^;]*\.length\s*;/gi,
    title: 'Unbounded Loop',
    description: 'Loop with dynamic length may cause out-of-gas',
    severity: 'medium' as const,
    cwe: 'CWE-400',
    swcId: 'SWC-128',
    fix: 'Implement pagination or limit iterations',
  },
  {
    pattern: /require\s*\([^)]*gasleft\s*\(\)/gi,
    title: 'Gas Left Check',
    description: 'Gas checks may be manipulated by miners',
    severity: 'low' as const,
    cwe: 'CWE-400',
    swcId: 'SWC-134',
    fix: 'Design functions to work regardless of gas amount',
  },

  // Visibility Issues
  {
    pattern:
      /function\s+\w+\s*\([^)]*\)\s*(?!.*(?:public|private|internal|external))/gi,
    title: 'Function Without Visibility Specifier',
    description: 'Functions default to public if visibility is not specified',
    severity: 'medium' as const,
    cwe: 'CWE-710',
    swcId: 'SWC-100',
    fix: 'Explicitly specify function visibility',
  },
  {
    pattern: /address\s+\w+\s*(?!=\s*private|public|internal)/gi,
    title: 'State Variable Without Visibility',
    description: 'State variables should have explicit visibility',
    severity: 'low' as const,
    cwe: 'CWE-710',
    swcId: 'SWC-108',
    fix: 'Add visibility specifier to state variables',
  },

  // Low-Level Calls
  {
    pattern: /\.delegatecall\s*\(/gi,
    title: 'Delegatecall Usage',
    description:
      'delegatecall executes code in caller context, risky with untrusted targets',
    severity: 'high' as const,
    cwe: 'CWE-829',
    swcId: 'SWC-112',
    fix: 'Ensure delegatecall target is trusted and immutable',
  },
  {
    pattern: /assembly\s*\{/gi,
    title: 'Inline Assembly Usage',
    description: 'Inline assembly bypasses Solidity safety checks',
    severity: 'medium' as const,
    cwe: 'CWE-710',
    swcId: 'SWC-127',
    fix: 'Minimize assembly usage and document thoroughly',
  },

  // Token Issues
  {
    pattern: /approve\s*\([^,]+,\s*(?:type\(uint256\)\.max|2\s*\*\*\s*256)/gi,
    title: 'Unlimited Token Approval',
    description: 'Infinite approval allows spender to drain all tokens',
    severity: 'medium' as const,
    cwe: 'CWE-287',
    swcId: 'SWC-114',
    fix: 'Approve only required amount',
  },
  {
    pattern: /transferFrom\s*\([^)]+\)(?!.*require|SafeERC20)/gi,
    title: 'Unchecked transferFrom',
    description: 'transferFrom may fail silently on some tokens',
    severity: 'medium' as const,
    cwe: 'CWE-252',
    swcId: 'SWC-104',
    fix: 'Use SafeERC20.safeTransferFrom',
  },

  // Signature Issues
  {
    pattern: /ecrecover\s*\([^)]+\)(?!.*!= address\(0\)|require)/gi,
    title: 'Unchecked ecrecover Result',
    description: 'ecrecover returns 0 for invalid signatures',
    severity: 'high' as const,
    cwe: 'CWE-347',
    swcId: 'SWC-117',
    fix: 'Check ecrecover result is not address(0)',
  },
  {
    pattern: /abi\.encodePacked\s*\([^)]*,(?:[^)]*,)+[^)]*\)/gi,
    title: 'Multiple Dynamic Arguments in encodePacked',
    description:
      'abi.encodePacked with multiple dynamic types may cause hash collision',
    severity: 'medium' as const,
    cwe: 'CWE-327',
    swcId: 'SWC-133',
    fix: 'Use abi.encode for multiple dynamic arguments',
  },

  // Deprecated Patterns
  {
    pattern: /throw\s*;/gi,
    title: 'Deprecated throw Statement',
    description: 'throw is deprecated, use revert() or require()',
    severity: 'low' as const,
    cwe: 'CWE-710',
    swcId: 'SWC-111',
    fix: 'Replace throw with revert() or require()',
  },
  {
    pattern: /sha3\s*\(/gi,
    title: 'Deprecated sha3 Function',
    description: 'sha3 is deprecated, use keccak256',
    severity: 'low' as const,
    cwe: 'CWE-710',
    swcId: 'SWC-127',
    fix: 'Replace sha3 with keccak256',
  },

  // Hardcoded Values
  {
    pattern: /address\s*\(\s*0x[a-fA-F0-9]{40}\s*\)/gi,
    title: 'Hardcoded Address',
    description:
      'Hardcoded addresses reduce flexibility and may cause issues on different networks',
    severity: 'low' as const,
    cwe: 'CWE-798',
    swcId: 'SWC-100',
    fix: 'Use constructor parameters or configuration for addresses',
  },

  // Price Oracle Issues
  {
    pattern: /getReserves\s*\(\)|uniswapV2Pair|getPair/gi,
    title: 'Potential Price Oracle Manipulation',
    description:
      'Using spot prices from DEX reserves is vulnerable to flash loan attacks',
    severity: 'high' as const,
    cwe: 'CWE-829',
    swcId: 'SWC-136',
    fix: 'Use TWAP oracles or Chainlink price feeds',
  },

  // Flash Loan Vulnerability
  {
    pattern: /balanceOf\s*\([^)]+\).*(?:require|if)(?!.*timelock|delay)/gi,
    title: 'Balance-Based Logic Without Time Lock',
    description:
      'Balance checks without time locks may be exploited via flash loans',
    severity: 'medium' as const,
    cwe: 'CWE-362',
    swcId: 'SWC-136',
    fix: 'Add time-weighted checks or snapshot-based voting',
  },
]

// =============================================================================
// Analysis Functions
// =============================================================================

/**
 * Check if code is Solidity
 */
export function isSolidityCode(code: string, filePath?: string): boolean {
  if (filePath) {
    const ext = filePath.slice(filePath.lastIndexOf('.')).toLowerCase()
    if (
      SOLIDITY_EXTENSIONS.includes(ext as (typeof SOLIDITY_EXTENSIONS)[number])
    ) {
      return true
    }
  }

  // Check for Solidity-specific patterns
  const solidityIndicators = [
    /pragma\s+solidity/, // Pragma statement
    /contract\s+\w+\s*(?:is|{)/, // Contract definition
    /interface\s+\w+\s*{/, // Interface definition
    /library\s+\w+\s*{/, // Library definition
    /function\s+\w+\s*\([^)]*\)\s*(?:public|private|internal|external)/, // Function with visibility
    /mapping\s*\([^)]+\s*=>\s*[^)]+\)/, // Mapping type
    /event\s+\w+\s*\(/, // Event definition
    /modifier\s+\w+/, // Modifier definition
    /emit\s+\w+\s*\(/, // Event emission
    /require\s*\([^)]+\)/, // Require statement
  ]

  let matchCount = 0
  for (const pattern of solidityIndicators) {
    if (pattern.test(code)) {
      matchCount++
      if (matchCount >= 2) {
        return true
      }
    }
  }

  return false
}

/**
 * Detect Solidity version and patterns
 */
export function detectSolidityContext(code: string): SolidityAnalysisContext {
  const context: SolidityAnalysisContext = {
    solidityVersion: undefined,
    usesOpenZeppelin: false,
    hasUpgradeability: false,
    contractType: 'general',
  }

  // Extract Solidity version
  const versionMatch = code.match(
    /pragma\s+solidity\s+(?:\^|>=|~)?(\d+\.\d+\.\d+)/
  )
  if (versionMatch) {
    context.solidityVersion = versionMatch[1]
  }

  // Check for OpenZeppelin
  context.usesOpenZeppelin = /@openzeppelin/.test(code)

  // Check for upgradeable patterns
  context.hasUpgradeability =
    /Initializable|upgradeable|UUPS|TransparentProxy/i.test(code)

  // Detect contract type
  if (/ERC20|ERC721|ERC1155|IERC20|IERC721/.test(code)) {
    if (/ERC721|ERC1155/.test(code)) {
      context.contractType = 'nft'
    } else {
      context.contractType = 'token'
    }
  } else if (/swap|liquidity|pool|amm|uniswap|sushiswap|curve/i.test(code)) {
    context.contractType = 'defi'
  } else if (/Governor|Voting|Proposal|Timelock/i.test(code)) {
    context.contractType = 'governance'
  }

  return context
}

/**
 * Analyze Solidity code for security issues
 */
export function analyzeSolidityCode(
  code: string,
  filePath?: string
): AnalysisResult {
  const issues: SecurityIssue[] = []
  const lines = code.split('\n')
  const context = detectSolidityContext(code)

  // Check each vulnerability pattern
  for (const vuln of SOLIDITY_VULNERABILITY_PATTERNS) {
    const matches = code.matchAll(
      new RegExp(vuln.pattern.source, vuln.pattern.flags)
    )

    for (const match of matches) {
      const matchIndex = match.index || 0
      const lineNumber = code.substring(0, matchIndex).split('\n').length

      issues.push({
        id: `solidity-${vuln.swcId}-${lineNumber}`,
        title: vuln.title,
        description: vuln.description,
        severity: vuln.severity,
        confidence: 'high',
        cwe: vuln.cwe,
        line: lineNumber,
        column: match.index
          ? match.index - code.lastIndexOf('\n', match.index)
          : 0,
        codeSnippet: lines[lineNumber - 1] || '',
        fix: vuln.fix,
        category: 'security',
        language: 'solidity',
        framework: context.usesOpenZeppelin ? 'openzeppelin' : undefined,
        additionalInfo: { swcId: vuln.swcId },
      })
    }
  }

  // Add Solidity-specific checks
  issues.push(...analyzeSoliditySpecific(code, lines, context))

  return {
    success: true,
    issues,
    metadata: {
      language: 'solidity',
      framework: context.usesOpenZeppelin ? 'openzeppelin' : undefined,
      solidityVersion: context.solidityVersion,
      contractType: context.contractType,
      linesAnalyzed: lines.length,
      issuesFound: issues.length,
    },
  }
}

/**
 * Solidity-specific security checks
 */
function analyzeSoliditySpecific(
  code: string,
  _lines: string[],
  context: SolidityAnalysisContext
): SecurityIssue[] {
  const issues: SecurityIssue[] = []

  // Check for missing license identifier
  if (!/\/\/\s*SPDX-License-Identifier:/.test(code)) {
    issues.push({
      id: 'solidity-license-001',
      title: 'Missing SPDX License Identifier',
      description: 'Contract should include SPDX license identifier',
      severity: 'low',
      confidence: 'high',
      cwe: 'CWE-1110',
      line: 1,
      column: 0,
      codeSnippet: '',
      fix: 'Add // SPDX-License-Identifier: MIT (or appropriate license)',
      category: 'security',
      language: 'solidity',
    })
  }

  // Check for floating pragma
  if (/pragma\s+solidity\s+[\^~]/.test(code)) {
    issues.push({
      id: 'solidity-pragma-001',
      title: 'Floating Pragma Version',
      description:
        'Using ^ or ~ in pragma may compile with untested compiler versions',
      severity: 'low',
      confidence: 'high',
      cwe: 'CWE-710',
      line: 1,
      column: 0,
      codeSnippet: '',
      fix: 'Lock pragma to specific version (e.g., pragma solidity 0.8.19;)',
      category: 'security',
      language: 'solidity',
    })
  }

  // Check for upgradeable contracts without storage gaps
  if (
    context.hasUpgradeability &&
    !/uint256\[\d+\]\s+private\s+__gap/.test(code)
  ) {
    issues.push({
      id: 'solidity-upgrade-001',
      title: 'Upgradeable Contract Without Storage Gap',
      description:
        'Upgradeable contracts should include storage gaps for future variables',
      severity: 'medium',
      confidence: 'medium',
      cwe: 'CWE-710',
      line: 1,
      column: 0,
      codeSnippet: '',
      fix: 'Add uint256[50] private __gap; at end of contract',
      category: 'security',
      language: 'solidity',
    })
  }

  // Check for constructor in upgradeable contract
  if (context.hasUpgradeability && /constructor\s*\(/.test(code)) {
    issues.push({
      id: 'solidity-upgrade-002',
      title: 'Constructor in Upgradeable Contract',
      description:
        'Upgradeable contracts should use initializer instead of constructor',
      severity: 'high',
      confidence: 'high',
      cwe: 'CWE-665',
      line: 1,
      column: 0,
      codeSnippet: '',
      fix: 'Use initialize() function with initializer modifier',
      category: 'security',
      language: 'solidity',
    })
  }

  // Check for missing zero address validation
  if (
    /function\s+\w+\s*\([^)]*address\s+\w+[^)]*\)/.test(code) &&
    !/require\s*\([^)]*!=\s*address\s*\(\s*0\s*\)/.test(code)
  ) {
    issues.push({
      id: 'solidity-validation-001',
      title: 'Missing Zero Address Validation',
      description:
        'Address parameters should be validated against zero address',
      severity: 'low',
      confidence: 'low',
      cwe: 'CWE-20',
      line: 1,
      column: 0,
      codeSnippet: '',
      fix: 'Add require(_address != address(0), "Zero address");',
      category: 'security',
      language: 'solidity',
    })
  }

  return issues
}

// =============================================================================
// Exports
// =============================================================================

export { analyzeSolidityCode as default }
