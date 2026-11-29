/**
 * Terraform Security Analysis Module
 *
 * Comprehensive security analysis for Terraform configurations including:
 * - AWS security best practices
 * - Azure security checks
 * - GCP security validation
 * - Network security analysis
 * - IAM policy analysis
 * - Encryption validation
 * - Secret detection
 */

import { CWERule, Severity, EnhancedSecurityIssue } from '../types'

// ============================================================================
// TERRAFORM TYPES
// ============================================================================

export interface TerraformBlock {
  type: 'resource' | 'data' | 'variable' | 'output' | 'provider' | 'module' | 'locals' | 'terraform'
  resourceType?: string
  name: string
  attributes: Record<string, unknown>
  line: number
}

export interface TerraformFile {
  blocks: TerraformBlock[]
  variables: Record<string, unknown>
  outputs: Record<string, unknown>
}

// ============================================================================
// TERRAFORM FILE EXTENSIONS
// ============================================================================

export const TERRAFORM_EXTENSIONS = ['.tf', '.tfvars']
export const TERRAFORM_LANGUAGE_ID = 'terraform'

// ============================================================================
// AWS SECURITY PATTERNS
// ============================================================================

export const AWS_SECURITY_PATTERNS = {
  // S3 Bucket - Public Access
  s3PublicAccess: {
    resourceTypes: ['aws_s3_bucket', 'aws_s3_bucket_acl'],
    check: (attributes: Record<string, unknown>): boolean => {
      const acl = attributes.acl as string
      return acl === 'public-read' || acl === 'public-read-write'
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-732',
    title: 'S3 Bucket Public Access',
    description: 'S3 bucket has public access enabled, exposing data to the internet',
    recommendation: 'Set acl to "private" and use bucket policies for access control',
  },

  // S3 Bucket - No encryption
  s3NoEncryption: {
    resourceTypes: ['aws_s3_bucket'],
    check: (attributes: Record<string, unknown>): boolean => {
      const serverSideEncryption = attributes.server_side_encryption_configuration
      return !serverSideEncryption
    },
    severity: 'high' as Severity,
    cweId: 'CWE-311',
    title: 'S3 Bucket Not Encrypted',
    description: 'S3 bucket does not have server-side encryption enabled',
    recommendation: 'Enable server_side_encryption_configuration with AES256 or aws:kms',
  },

  // S3 Bucket - No versioning
  s3NoVersioning: {
    resourceTypes: ['aws_s3_bucket', 'aws_s3_bucket_versioning'],
    check: (attributes: Record<string, unknown>): boolean => {
      const versioning = attributes.versioning as Record<string, unknown> | undefined
      return !versioning || versioning.enabled !== true
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-693',
    title: 'S3 Bucket Versioning Disabled',
    description: 'S3 bucket versioning is disabled, preventing recovery from accidental deletion',
    recommendation: 'Enable versioning for data protection and recovery',
  },

  // Security Group - Unrestricted Ingress
  sgUnrestrictedIngress: {
    resourceTypes: ['aws_security_group', 'aws_security_group_rule'],
    check: (attributes: Record<string, unknown>): boolean => {
      const ingress = attributes.ingress as Array<Record<string, unknown>> | undefined
      if (ingress) {
        return ingress.some(rule =>
          (rule.cidr_blocks as string[])?.includes('0.0.0.0/0') ||
          (rule.ipv6_cidr_blocks as string[])?.includes('::/0')
        )
      }
      const cidrBlocks = attributes.cidr_blocks as string[]
      return cidrBlocks?.includes('0.0.0.0/0') || false
    },
    severity: 'high' as Severity,
    cweId: 'CWE-284',
    title: 'Security Group Unrestricted Ingress',
    description: 'Security group allows unrestricted ingress from 0.0.0.0/0',
    recommendation: 'Restrict ingress to specific IP ranges or security groups',
  },

  // Security Group - SSH open to world
  sgSshOpenToWorld: {
    resourceTypes: ['aws_security_group', 'aws_security_group_rule'],
    check: (attributes: Record<string, unknown>): boolean => {
      const ingress = attributes.ingress as Array<Record<string, unknown>> | undefined
      if (ingress) {
        return ingress.some(rule =>
          ((rule.from_port as number) <= 22 && (rule.to_port as number) >= 22) &&
          ((rule.cidr_blocks as string[])?.includes('0.0.0.0/0'))
        )
      }
      const fromPort = attributes.from_port as number
      const toPort = attributes.to_port as number
      const cidrBlocks = attributes.cidr_blocks as string[]
      return fromPort <= 22 && toPort >= 22 && cidrBlocks?.includes('0.0.0.0/0')
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-284',
    title: 'SSH Open to World',
    description: 'Security group allows SSH (port 22) from 0.0.0.0/0',
    recommendation: 'Restrict SSH access to known IP ranges or use bastion hosts',
  },

  // RDS - No encryption
  rdsNoEncryption: {
    resourceTypes: ['aws_db_instance', 'aws_rds_cluster'],
    check: (attributes: Record<string, unknown>): boolean => {
      return attributes.storage_encrypted !== true
    },
    severity: 'high' as Severity,
    cweId: 'CWE-311',
    title: 'RDS Not Encrypted',
    description: 'RDS instance does not have storage encryption enabled',
    recommendation: 'Set storage_encrypted = true',
  },

  // RDS - Publicly accessible
  rdsPubliclyAccessible: {
    resourceTypes: ['aws_db_instance'],
    check: (attributes: Record<string, unknown>): boolean => {
      return attributes.publicly_accessible === true
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-284',
    title: 'RDS Publicly Accessible',
    description: 'RDS instance is publicly accessible from the internet',
    recommendation: 'Set publicly_accessible = false and use VPC for access',
  },

  // EC2 - IMDSv1 enabled
  ec2ImdsV1: {
    resourceTypes: ['aws_instance', 'aws_launch_template'],
    check: (attributes: Record<string, unknown>): boolean => {
      const metadataOptions = attributes.metadata_options as Record<string, unknown> | undefined
      return !metadataOptions || metadataOptions.http_tokens !== 'required'
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-284',
    title: 'EC2 IMDSv1 Enabled',
    description: 'EC2 instance allows IMDSv1 which is vulnerable to SSRF attacks',
    recommendation: 'Set metadata_options.http_tokens = "required" to enforce IMDSv2',
  },

  // IAM - Wildcard actions
  iamWildcardActions: {
    resourceTypes: ['aws_iam_policy', 'aws_iam_role_policy', 'aws_iam_user_policy'],
    check: (attributes: Record<string, unknown>): boolean => {
      const policy = attributes.policy as string | undefined
      if (policy) {
        try {
          const parsed = JSON.parse(policy)
          const statements = parsed.Statement || []
          return statements.some((s: Record<string, unknown>) =>
            (s.Action as string | string[]) === '*' ||
            (s.Action as string[])?.includes('*')
          )
        } catch {
          return false
        }
      }
      return false
    },
    severity: 'high' as Severity,
    cweId: 'CWE-269',
    title: 'IAM Wildcard Actions',
    description: 'IAM policy grants wildcard (*) actions which is overly permissive',
    recommendation: 'Specify explicit actions following least privilege principle',
  },

  // IAM - Wildcard resources
  iamWildcardResources: {
    resourceTypes: ['aws_iam_policy', 'aws_iam_role_policy', 'aws_iam_user_policy'],
    check: (attributes: Record<string, unknown>): boolean => {
      const policy = attributes.policy as string | undefined
      if (policy) {
        try {
          const parsed = JSON.parse(policy)
          const statements = parsed.Statement || []
          return statements.some((s: Record<string, unknown>) =>
            (s.Resource as string) === '*' ||
            (s.Resource as string[])?.includes('*')
          )
        } catch {
          return false
        }
      }
      return false
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-269',
    title: 'IAM Wildcard Resources',
    description: 'IAM policy grants access to all resources (*)',
    recommendation: 'Specify explicit resource ARNs',
  },

  // CloudTrail - Not enabled
  cloudTrailDisabled: {
    resourceTypes: ['aws_cloudtrail'],
    check: (attributes: Record<string, unknown>): boolean => {
      return attributes.enable_logging === false
    },
    severity: 'high' as Severity,
    cweId: 'CWE-778',
    title: 'CloudTrail Logging Disabled',
    description: 'CloudTrail logging is disabled, preventing audit trail',
    recommendation: 'Set enable_logging = true',
  },

  // EBS - Not encrypted
  ebsNotEncrypted: {
    resourceTypes: ['aws_ebs_volume'],
    check: (attributes: Record<string, unknown>): boolean => {
      return attributes.encrypted !== true
    },
    severity: 'high' as Severity,
    cweId: 'CWE-311',
    title: 'EBS Volume Not Encrypted',
    description: 'EBS volume does not have encryption enabled',
    recommendation: 'Set encrypted = true',
  },

  // Lambda - No VPC
  lambdaNoVpc: {
    resourceTypes: ['aws_lambda_function'],
    check: (attributes: Record<string, unknown>): boolean => {
      return !attributes.vpc_config
    },
    severity: 'low' as Severity,
    cweId: 'CWE-693',
    title: 'Lambda Not in VPC',
    description: 'Lambda function is not deployed in a VPC',
    recommendation: 'Consider deploying Lambda in VPC for network isolation',
  },
}

// ============================================================================
// AZURE SECURITY PATTERNS
// ============================================================================

export const AZURE_SECURITY_PATTERNS = {
  // Storage Account - HTTP enabled
  storageHttpEnabled: {
    resourceTypes: ['azurerm_storage_account'],
    check: (attributes: Record<string, unknown>): boolean => {
      return attributes.enable_https_traffic_only !== true
    },
    severity: 'high' as Severity,
    cweId: 'CWE-319',
    title: 'Azure Storage HTTP Enabled',
    description: 'Storage account allows unencrypted HTTP traffic',
    recommendation: 'Set enable_https_traffic_only = true',
  },

  // Storage Account - Public access
  storagePublicAccess: {
    resourceTypes: ['azurerm_storage_account'],
    check: (attributes: Record<string, unknown>): boolean => {
      return attributes.allow_blob_public_access === true
    },
    severity: 'high' as Severity,
    cweId: 'CWE-732',
    title: 'Azure Storage Public Access',
    description: 'Storage account allows public blob access',
    recommendation: 'Set allow_blob_public_access = false',
  },

  // SQL Server - No auditing
  sqlNoAuditing: {
    resourceTypes: ['azurerm_sql_server', 'azurerm_mssql_server'],
    check: (attributes: Record<string, unknown>): boolean => {
      return !attributes.extended_auditing_policy
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-778',
    title: 'Azure SQL No Auditing',
    description: 'SQL server does not have auditing enabled',
    recommendation: 'Configure extended_auditing_policy',
  },

  // Network Security Group - Open to internet
  nsgOpenToInternet: {
    resourceTypes: ['azurerm_network_security_rule'],
    check: (attributes: Record<string, unknown>): boolean => {
      const sourceAddressPrefix = attributes.source_address_prefix as string
      return sourceAddressPrefix === '*' || sourceAddressPrefix === 'Internet'
    },
    severity: 'high' as Severity,
    cweId: 'CWE-284',
    title: 'Azure NSG Open to Internet',
    description: 'Network security rule allows traffic from the internet',
    recommendation: 'Restrict source_address_prefix to specific IP ranges',
  },
}

// ============================================================================
// GCP SECURITY PATTERNS
// ============================================================================

export const GCP_SECURITY_PATTERNS = {
  // GCS Bucket - Public access
  gcsPublicAccess: {
    resourceTypes: ['google_storage_bucket_access_control', 'google_storage_bucket_iam_member'],
    check: (attributes: Record<string, unknown>): boolean => {
      const member = attributes.member as string || attributes.entity as string
      return member?.includes('allUsers') || member?.includes('allAuthenticatedUsers')
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-732',
    title: 'GCS Bucket Public Access',
    description: 'GCS bucket is publicly accessible',
    recommendation: 'Remove allUsers and allAuthenticatedUsers from bucket IAM',
  },

  // Compute Instance - Public IP
  computePublicIp: {
    resourceTypes: ['google_compute_instance'],
    check: (attributes: Record<string, unknown>): boolean => {
      const networkInterfaces = attributes.network_interface as Array<Record<string, unknown>> | undefined
      return networkInterfaces?.some(ni => ni.access_config !== undefined) || false
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-284',
    title: 'GCP Instance Public IP',
    description: 'Compute instance has a public IP address',
    recommendation: 'Remove access_config to disable public IP, use Cloud NAT',
  },

  // Firewall - SSH open to world
  firewallSshOpen: {
    resourceTypes: ['google_compute_firewall'],
    check: (attributes: Record<string, unknown>): boolean => {
      const sourceRanges = attributes.source_ranges as string[] | undefined
      const allow = attributes.allow as Array<Record<string, unknown>> | undefined
      const hasOpenSsh = allow?.some(a =>
        (a.protocol === 'tcp') &&
        ((a.ports as string[])?.includes('22') || (a.ports as string[])?.includes('0-65535'))
      ) || false
      return hasOpenSsh && sourceRanges?.includes('0.0.0.0/0')
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-284',
    title: 'GCP Firewall SSH Open',
    description: 'Firewall rule allows SSH from 0.0.0.0/0',
    recommendation: 'Restrict source_ranges to specific IP ranges',
  },

  // SQL Instance - Public IP
  sqlPublicIp: {
    resourceTypes: ['google_sql_database_instance'],
    check: (attributes: Record<string, unknown>): boolean => {
      const settings = attributes.settings as Record<string, unknown> | undefined
      const ipConfig = settings?.ip_configuration as Record<string, unknown> | undefined
      return ipConfig?.ipv4_enabled === true
    },
    severity: 'high' as Severity,
    cweId: 'CWE-284',
    title: 'GCP SQL Public IP',
    description: 'SQL instance has public IP enabled',
    recommendation: 'Set ipv4_enabled = false and use private IP',
  },
}

// ============================================================================
// GENERAL TERRAFORM SECURITY PATTERNS
// ============================================================================

export const TERRAFORM_SECURITY_PATTERNS = {
  // Hardcoded secrets
  hardcodedSecrets: {
    patterns: [
      /password\s*=\s*"[^"]+"/i,
      /secret\s*=\s*"[^"]+"/i,
      /api_key\s*=\s*"[^"]+"/i,
      /access_key\s*=\s*"[^"]+"/i,
      /secret_key\s*=\s*"[^"]+"/i,
      /private_key\s*=\s*"[^"]+"/i,
      /token\s*=\s*"[^"]+"/i,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-798',
    title: 'Hardcoded Secret',
    description: 'Sensitive value hardcoded in Terraform configuration',
    recommendation: 'Use variables with sensitive = true, or use a secrets manager',
  },

  // Default tags missing
  missingTags: {
    resourceTypes: ['aws_instance', 'aws_s3_bucket', 'azurerm_resource_group', 'google_compute_instance'],
    check: (attributes: Record<string, unknown>): boolean => {
      const tags = attributes.tags as Record<string, string> | undefined
      return !tags || Object.keys(tags).length === 0
    },
    severity: 'low' as Severity,
    cweId: 'CWE-693',
    title: 'Missing Resource Tags',
    description: 'Resource does not have tags for identification and cost allocation',
    recommendation: 'Add tags for environment, owner, project, and cost center',
  },

  // No remote state
  noRemoteState: {
    check: (code: string): boolean => {
      return !code.includes('backend "') && !code.includes('backend"')
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-693',
    title: 'No Remote State Backend',
    description: 'Terraform state is stored locally, not suitable for team collaboration',
    recommendation: 'Configure a remote backend (S3, Azure Blob, GCS, Terraform Cloud)',
  },

  // State not encrypted
  stateNotEncrypted: {
    check: (code: string): boolean => {
      return code.includes('backend "s3"') && !code.includes('encrypt')
    },
    severity: 'high' as Severity,
    cweId: 'CWE-311',
    title: 'State Not Encrypted',
    description: 'Terraform state in S3 is not encrypted',
    recommendation: 'Add encrypt = true to S3 backend configuration',
  },
}

// ============================================================================
// CWE RULES FOR TERRAFORM
// ============================================================================

export const TERRAFORM_CWE_RULES: CWERule[] = [
  {
    cweId: 'CWE-311',
    name: 'Missing Encryption',
    category: 'data_exposure',
    sources: [],
    sinks: [],
    sanitizers: ['encrypted', 'kms_key_id', 'server_side_encryption'],
    patterns: [],
    severity: 'high',
    enabled: true,
    description: 'Resource does not have encryption enabled',
    recommendation: 'Enable encryption for storage and data resources',
  },
  {
    cweId: 'CWE-284',
    name: 'Improper Access Control',
    category: 'authorization',
    sources: ['cidr_blocks', 'source_address_prefix', 'source_ranges'],
    sinks: [],
    sanitizers: [],
    patterns: [],
    severity: 'high',
    enabled: true,
    description: 'Resource has overly permissive access controls',
    recommendation: 'Restrict access to known IP ranges or resources',
  },
  {
    cweId: 'CWE-732',
    name: 'Incorrect Permission Assignment',
    category: 'authorization',
    sources: ['acl', 'public_access'],
    sinks: [],
    sanitizers: [],
    patterns: [],
    severity: 'critical',
    enabled: true,
    description: 'Resource has public access enabled',
    recommendation: 'Disable public access and use proper IAM',
  },
  {
    cweId: 'CWE-269',
    name: 'Improper Privilege Management',
    category: 'authorization',
    sources: ['policy', 'iam_policy'],
    sinks: [],
    sanitizers: [],
    patterns: [],
    severity: 'high',
    enabled: true,
    description: 'IAM policy grants excessive permissions',
    recommendation: 'Follow least privilege principle in IAM policies',
  },
  {
    cweId: 'CWE-798',
    name: 'Hardcoded Credentials',
    category: 'credentials',
    sources: [],
    sinks: [],
    sanitizers: ['var.', 'data.'],
    patterns: [],
    severity: 'critical',
    enabled: true,
    description: 'Sensitive values hardcoded in configuration',
    recommendation: 'Use variables, secrets manager, or environment variables',
  },
  {
    cweId: 'CWE-778',
    name: 'Insufficient Logging',
    category: 'configuration',
    sources: [],
    sinks: [],
    sanitizers: ['logging', 'audit', 'cloudtrail'],
    patterns: [],
    severity: 'medium',
    enabled: true,
    description: 'Resource does not have logging/auditing enabled',
    recommendation: 'Enable logging and auditing for compliance',
  },
  {
    cweId: 'CWE-319',
    name: 'Cleartext Transmission',
    category: 'data_exposure',
    sources: [],
    sinks: [],
    sanitizers: ['https', 'tls', 'ssl'],
    patterns: [],
    severity: 'high',
    enabled: true,
    description: 'Resource allows unencrypted communication',
    recommendation: 'Enforce HTTPS/TLS for all communications',
  },
  {
    cweId: 'CWE-693',
    name: 'Missing Security Controls',
    category: 'configuration',
    sources: [],
    sinks: [],
    sanitizers: [],
    patterns: [],
    severity: 'low',
    enabled: true,
    description: 'Missing security best practices',
    recommendation: 'Follow cloud provider security best practices',
  },
]

// ============================================================================
// FIX TEMPLATES
// ============================================================================

export const TERRAFORM_FIX_TEMPLATES = {
  'CWE-311': {
    s3Encryption: `resource "aws_s3_bucket_server_side_encryption_configuration" "example" {
  bucket = aws_s3_bucket.example.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}`,
    rdsEncryption: `resource "aws_db_instance" "example" {
  # ... other config
  storage_encrypted = true
  kms_key_id        = aws_kms_key.example.arn
}`,
  },

  'CWE-284': {
    restrictedSecurityGroup: `resource "aws_security_group_rule" "ssh" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["10.0.0.0/8"]  # Internal only
  security_group_id = aws_security_group.example.id
}`,
  },

  'CWE-732': {
    privateS3Bucket: `resource "aws_s3_bucket" "example" {
  bucket = "my-bucket"
}

resource "aws_s3_bucket_public_access_block" "example" {
  bucket = aws_s3_bucket.example.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}`,
  },

  'CWE-269': {
    leastPrivilegePolicy: `data "aws_iam_policy_document" "example" {
  statement {
    actions   = ["s3:GetObject", "s3:PutObject"]  # Specific actions
    resources = ["arn:aws:s3:::my-bucket/*"]      # Specific resources
  }
}`,
  },

  'CWE-798': {
    useVariables: `variable "db_password" {
  type        = string
  sensitive   = true
  description = "Database password"
}

resource "aws_db_instance" "example" {
  password = var.db_password
}`,
  },

  'CWE-778': {
    enableCloudTrail: `resource "aws_cloudtrail" "example" {
  name                          = "example-trail"
  s3_bucket_name                = aws_s3_bucket.logs.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_logging                = true
}`,
  },
}

// ============================================================================
// PARSING FUNCTIONS
// ============================================================================

/**
 * Check if content is a Terraform file
 */
export function isTerraformFile(code: string, filePath?: string): boolean {
  if (filePath) {
    const ext = filePath.slice(filePath.lastIndexOf('.')).toLowerCase()
    if (TERRAFORM_EXTENSIONS.includes(ext)) return true
  }

  // Check for Terraform syntax indicators
  const terraformIndicators = [
    /resource\s+"[^"]+"\s+"[^"]+"/,
    /provider\s+"[^"]+"/,
    /variable\s+"[^"]+"/,
    /output\s+"[^"]+"/,
    /data\s+"[^"]+"\s+"[^"]+"/,
    /module\s+"[^"]+"/,
    /terraform\s*\{/,
  ]

  let matchCount = 0
  for (const pattern of terraformIndicators) {
    if (pattern.test(code)) {
      matchCount++
      if (matchCount >= 2) return true
    }
  }

  return false
}

/**
 * Parse Terraform blocks from HCL content
 * Note: This is a simplified parser for security analysis
 */
export function parseTerraformBlocks(code: string): TerraformBlock[] {
  const blocks: TerraformBlock[] = []
  const lines = code.split('\n')

  const blockPattern = /^(resource|data|variable|output|provider|module|locals|terraform)\s+"?([^"\s]+)"?\s*"?([^"\s{]+)?"?\s*\{/
  let currentBlock: TerraformBlock | null = null
  let braceCount = 0
  let blockContent = ''

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]

    if (!currentBlock) {
      const match = line.match(blockPattern)
      if (match) {
        currentBlock = {
          type: match[1] as TerraformBlock['type'],
          resourceType: match[2],
          name: match[3] || match[2],
          attributes: {},
          line: i + 1,
        }
        braceCount = 1
        blockContent = line
        continue
      }
    } else {
      blockContent += '\n' + line
      braceCount += (line.match(/\{/g) || []).length
      braceCount -= (line.match(/\}/g) || []).length

      if (braceCount === 0) {
        // Parse attributes from block content
        currentBlock.attributes = parseAttributes(blockContent)
        blocks.push(currentBlock)
        currentBlock = null
        blockContent = ''
      }
    }
  }

  return blocks
}

/**
 * Simple attribute parser for Terraform blocks
 */
function parseAttributes(content: string): Record<string, unknown> {
  const attributes: Record<string, unknown> = {}

  // Parse simple key = value pairs
  const simplePattern = /(\w+)\s*=\s*"([^"]+)"/g
  let match
  while ((match = simplePattern.exec(content)) !== null) {
    attributes[match[1]] = match[2]
  }

  // Parse boolean values
  const boolPattern = /(\w+)\s*=\s*(true|false)/g
  while ((match = boolPattern.exec(content)) !== null) {
    attributes[match[1]] = match[2] === 'true'
  }

  // Parse number values
  const numberPattern = /(\w+)\s*=\s*(\d+)/g
  while ((match = numberPattern.exec(content)) !== null) {
    if (!(match[1] in attributes)) {
      attributes[match[1]] = parseInt(match[2], 10)
    }
  }

  // Parse list values (simplified)
  const listPattern = /(\w+)\s*=\s*\[([\s\S]*?)\]/g
  while ((match = listPattern.exec(content)) !== null) {
    const items = match[2].match(/"[^"]+"/g)
    if (items) {
      attributes[match[1]] = items.map(s => s.replace(/"/g, ''))
    }
  }

  // Check for specific nested blocks
  if (content.includes('ingress {')) {
    attributes.ingress = parseIngressRules(content)
  }

  // Parse GCP firewall allow blocks
  if (content.includes('allow {')) {
    attributes.allow = parseAllowRules(content)
  }

  if (content.includes('policy')) {
    const policyMatch = content.match(/policy\s*=\s*<<([A-Z]+)([\s\S]*?)\1/i) ||
                        content.match(/policy\s*=\s*jsonencode\(([\s\S]*?)\)\s*\n/)
    if (policyMatch) {
      attributes.policy = policyMatch[2] || policyMatch[1]
    }
  }

  return attributes
}

/**
 * Parse ingress rules from security group
 */
function parseIngressRules(content: string): Array<Record<string, unknown>> {
  const rules: Array<Record<string, unknown>> = []
  const ingressPattern = /ingress\s*\{([\s\S]*?)\}/g
  let match

  while ((match = ingressPattern.exec(content)) !== null) {
    const rule: Record<string, unknown> = {}
    const ruleContent = match[1]

    const fromPortMatch = ruleContent.match(/from_port\s*=\s*(\d+)/)
    const toPortMatch = ruleContent.match(/to_port\s*=\s*(\d+)/)
    const cidrMatch = ruleContent.match(/cidr_blocks\s*=\s*\[([\s\S]*?)\]/)

    if (fromPortMatch) rule.from_port = parseInt(fromPortMatch[1], 10)
    if (toPortMatch) rule.to_port = parseInt(toPortMatch[1], 10)
    if (cidrMatch) {
      const cidrs = cidrMatch[1].match(/"[^"]+"/g)
      if (cidrs) {
        rule.cidr_blocks = cidrs.map(s => s.replace(/"/g, ''))
      }
    }

    rules.push(rule)
  }

  return rules
}

/**
 * Parse GCP firewall allow rules
 */
function parseAllowRules(content: string): Array<Record<string, unknown>> {
  const rules: Array<Record<string, unknown>> = []
  const allowPattern = /allow\s*\{([\s\S]*?)\}/g
  let match: RegExpExecArray | null

  while ((match = allowPattern.exec(content)) !== null) {
    const rule: Record<string, unknown> = {}
    const ruleContent = match[1]

    const protocolMatch = ruleContent.match(/protocol\s*=\s*"([^"]+)"/)
    const portsMatch = ruleContent.match(/ports\s*=\s*\[([\s\S]*?)\]/)

    if (protocolMatch) rule.protocol = protocolMatch[1]
    if (portsMatch) {
      const ports = portsMatch[1].match(/"[^"]+"/g)
      if (ports) {
        rule.ports = ports.map((s: string) => s.replace(/"/g, ''))
      }
    }

    rules.push(rule)
  }

  return rules
}

// ============================================================================
// ANALYSIS FUNCTIONS
// ============================================================================

/**
 * Analyze Terraform configuration for security issues
 */
export function analyzeTerraformSecurity(code: string): EnhancedSecurityIssue[] {
  const issues: EnhancedSecurityIssue[] = []
  const blocks = parseTerraformBlocks(code)
  const lines = code.split('\n')

  // Check for hardcoded secrets
  for (const pattern of TERRAFORM_SECURITY_PATTERNS.hardcodedSecrets.patterns) {
    for (let i = 0; i < lines.length; i++) {
      if (pattern.test(lines[i])) {
        issues.push({
          type: `Terraform ${TERRAFORM_SECURITY_PATTERNS.hardcodedSecrets.title}`,
          severity: TERRAFORM_SECURITY_PATTERNS.hardcodedSecrets.severity,
          line: i + 1,
          column: 0,
          description: TERRAFORM_SECURITY_PATTERNS.hardcodedSecrets.description,
          pattern: 'hardcodedSecrets',
          cweId: TERRAFORM_SECURITY_PATTERNS.hardcodedSecrets.cweId,
          recommendation: TERRAFORM_SECURITY_PATTERNS.hardcodedSecrets.recommendation,
          language: 'terraform',
        })
      }
    }
  }

  // Check for no remote state
  if (TERRAFORM_SECURITY_PATTERNS.noRemoteState.check(code)) {
    issues.push({
      type: `Terraform ${TERRAFORM_SECURITY_PATTERNS.noRemoteState.title}`,
      severity: TERRAFORM_SECURITY_PATTERNS.noRemoteState.severity,
      line: 1,
      column: 0,
      description: TERRAFORM_SECURITY_PATTERNS.noRemoteState.description,
      pattern: 'noRemoteState',
      cweId: TERRAFORM_SECURITY_PATTERNS.noRemoteState.cweId,
      recommendation: TERRAFORM_SECURITY_PATTERNS.noRemoteState.recommendation,
      language: 'terraform',
    })
  }

  // Check resource blocks
  for (const block of blocks) {
    if (block.type !== 'resource') continue

    const resourceType = block.resourceType || ''

    // Check AWS patterns
    for (const [patternName, pattern] of Object.entries(AWS_SECURITY_PATTERNS)) {
      if (pattern.resourceTypes.includes(resourceType)) {
        if (pattern.check(block.attributes)) {
          issues.push({
            type: `Terraform ${pattern.title}`,
            severity: pattern.severity,
            line: block.line,
            column: 0,
            description: `Resource "${block.name}" (${resourceType}): ${pattern.description}`,
            pattern: patternName,
            cweId: pattern.cweId,
            recommendation: pattern.recommendation,
            language: 'terraform',
          })
        }
      }
    }

    // Check Azure patterns
    for (const [patternName, pattern] of Object.entries(AZURE_SECURITY_PATTERNS)) {
      if (pattern.resourceTypes.includes(resourceType)) {
        if (pattern.check(block.attributes)) {
          issues.push({
            type: `Terraform ${pattern.title}`,
            severity: pattern.severity,
            line: block.line,
            column: 0,
            description: `Resource "${block.name}" (${resourceType}): ${pattern.description}`,
            pattern: patternName,
            cweId: pattern.cweId,
            recommendation: pattern.recommendation,
            language: 'terraform',
          })
        }
      }
    }

    // Check GCP patterns
    for (const [patternName, pattern] of Object.entries(GCP_SECURITY_PATTERNS)) {
      if (pattern.resourceTypes.includes(resourceType)) {
        if (pattern.check(block.attributes)) {
          issues.push({
            type: `Terraform ${pattern.title}`,
            severity: pattern.severity,
            line: block.line,
            column: 0,
            description: `Resource "${block.name}" (${resourceType}): ${pattern.description}`,
            pattern: patternName,
            cweId: pattern.cweId,
            recommendation: pattern.recommendation,
            language: 'terraform',
          })
        }
      }
    }

    // Check missing tags
    if (TERRAFORM_SECURITY_PATTERNS.missingTags.resourceTypes.includes(resourceType)) {
      if (TERRAFORM_SECURITY_PATTERNS.missingTags.check(block.attributes)) {
        issues.push({
          type: `Terraform ${TERRAFORM_SECURITY_PATTERNS.missingTags.title}`,
          severity: TERRAFORM_SECURITY_PATTERNS.missingTags.severity,
          line: block.line,
          column: 0,
          description: `Resource "${block.name}" (${resourceType}): ${TERRAFORM_SECURITY_PATTERNS.missingTags.description}`,
          pattern: 'missingTags',
          cweId: TERRAFORM_SECURITY_PATTERNS.missingTags.cweId,
          recommendation: TERRAFORM_SECURITY_PATTERNS.missingTags.recommendation,
          language: 'terraform',
        })
      }
    }
  }

  return issues
}

/**
 * Get remediation for a specific CWE
 */
export function getTerraformRemediation(cweId: string): string | null {
  const templates = TERRAFORM_FIX_TEMPLATES[cweId as keyof typeof TERRAFORM_FIX_TEMPLATES]
  if (!templates) return null

  if (typeof templates === 'string') return templates

  const values = Object.values(templates)
  return values[0] as string || null
}

/**
 * Validate Terraform configuration structure
 */
export function validateTerraformStructure(code: string): {
  valid: boolean
  errors: string[]
  warnings: string[]
} {
  const errors: string[] = []
  const warnings: string[] = []

  // Check for basic HCL syntax
  const braceCount = (code.match(/\{/g) || []).length - (code.match(/\}/g) || []).length
  if (braceCount !== 0) {
    errors.push('Unbalanced braces in configuration')
  }

  // Check for required terraform block
  if (!code.includes('terraform {')) {
    warnings.push('Missing terraform block with required_providers')
  }

  // Check for required_version
  if (!code.includes('required_version')) {
    warnings.push('Consider adding required_version constraint')
  }

  // Parse blocks and check for issues
  const blocks = parseTerraformBlocks(code)

  for (const block of blocks) {
    if (block.type === 'resource' && !block.resourceType) {
      errors.push(`Resource at line ${block.line}: Missing resource type`)
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  }
}

/**
 * Get security score for Terraform configuration (0-100)
 */
export function getTerraformSecurityScore(code: string): {
  score: number
  breakdown: Record<string, number>
  recommendations: string[]
} {
  const issues = analyzeTerraformSecurity(code)
  const recommendations: string[] = []
  let totalPoints = 100
  const breakdown: Record<string, number> = {}

  for (const issue of issues) {
    let deduction = 0
    switch (issue.severity) {
      case 'critical': deduction = 20; break
      case 'high': deduction = 12; break
      case 'medium': deduction = 6; break
      case 'low': deduction = 2; break
    }

    const key = `${issue.pattern}:${issue.description?.slice(0, 30)}`
    breakdown[key] = -deduction
    totalPoints -= deduction

    if (issue.recommendation && !recommendations.includes(issue.recommendation)) {
      recommendations.push(issue.recommendation)
    }
  }

  return {
    score: Math.max(0, totalPoints),
    breakdown,
    recommendations: recommendations.slice(0, 10),
  }
}

// ============================================================================
// EXPORTS
// ============================================================================

export const TerraformAnalyzer = {
  isTerraformFile,
  parseTerraformBlocks,
  analyzeTerraformSecurity,
  getTerraformRemediation,
  validateTerraformStructure,
  getTerraformSecurityScore,
  AWS_SECURITY_PATTERNS,
  AZURE_SECURITY_PATTERNS,
  GCP_SECURITY_PATTERNS,
  TERRAFORM_SECURITY_PATTERNS,
  TERRAFORM_CWE_RULES,
  TERRAFORM_FIX_TEMPLATES,
}

export default TerraformAnalyzer
