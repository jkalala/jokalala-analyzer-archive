/**
 * AWS CloudFormation Security Analysis Module
 *
 * Comprehensive security analysis for CloudFormation templates including:
 * - S3 bucket security
 * - IAM policy analysis
 * - Security group validation
 * - RDS/Database security
 * - Lambda security
 * - EC2 instance security
 * - Encryption validation
 * - Network security
 * - Secret management
 */

import { CWERule, Severity, EnhancedSecurityIssue } from '../types'
import * as yaml from 'js-yaml'

// ============================================================================
// CLOUDFORMATION TYPES
// ============================================================================

export interface CloudFormationTemplate {
  AWSTemplateFormatVersion?: string
  Description?: string
  Metadata?: Record<string, unknown>
  Parameters?: Record<string, CloudFormationParameter>
  Mappings?: Record<string, unknown>
  Conditions?: Record<string, unknown>
  Resources?: Record<string, CloudFormationResource>
  Outputs?: Record<string, unknown>
}

export interface CloudFormationParameter {
  Type: string
  Default?: unknown
  AllowedValues?: unknown[]
  Description?: string
  NoEcho?: boolean
}

export interface CloudFormationResource {
  Type: string
  Properties?: Record<string, unknown>
  DependsOn?: string | string[]
  Condition?: string
  Metadata?: Record<string, unknown>
}

// ============================================================================
// CLOUDFORMATION FILE DETECTION
// ============================================================================

export const CLOUDFORMATION_EXTENSIONS = ['.yaml', '.yml', '.json', '.template']
export const CLOUDFORMATION_LANGUAGE_ID = 'cloudformation'

/**
 * Check if code is a CloudFormation template
 */
export function isCloudFormationTemplate(
  code: string,
  filePath?: string
): boolean {
  // Check for CloudFormation-specific indicators
  const cfnIndicators = [
    /AWSTemplateFormatVersion/i,
    /AWS::/,
    /Resources:\s*\n/,
    /"Type"\s*:\s*"AWS::/,
  ]

  let matchCount = 0
  for (const pattern of cfnIndicators) {
    if (pattern.test(code)) {
      matchCount++
      if (matchCount >= 2) return true
    }
  }

  // Check filename patterns
  if (filePath) {
    const lowerPath = filePath.toLowerCase()
    if (
      lowerPath.includes('cloudformation') ||
      lowerPath.includes('cfn') ||
      lowerPath.endsWith('.template')
    ) {
      return matchCount >= 1
    }
  }

  return false
}

// ============================================================================
// S3 SECURITY PATTERNS
// ============================================================================

export const S3_SECURITY_PATTERNS = {
  // S3 Bucket - Public Access
  publicAccess: {
    resourceType: 'AWS::S3::Bucket',
    check: (properties: Record<string, unknown>): boolean => {
      const accessControl = properties.AccessControl as string
      return (
        accessControl === 'PublicRead' ||
        accessControl === 'PublicReadWrite' ||
        accessControl === 'AuthenticatedRead'
      )
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-732',
    title: 'S3 Bucket Public Access',
    description: 'S3 bucket has public access enabled via ACL',
    recommendation:
      'Set AccessControl to Private and use bucket policies for access control',
  },

  // S3 Bucket - No encryption
  noEncryption: {
    resourceType: 'AWS::S3::Bucket',
    check: (properties: Record<string, unknown>): boolean => {
      const encryptionConfig = properties.BucketEncryption as Record<
        string,
        unknown
      >
      return !encryptionConfig
    },
    severity: 'high' as Severity,
    cweId: 'CWE-311',
    title: 'S3 Bucket Not Encrypted',
    description: 'S3 bucket does not have server-side encryption enabled',
    recommendation:
      'Add BucketEncryption with ServerSideEncryptionConfiguration',
  },

  // S3 Bucket - No versioning
  noVersioning: {
    resourceType: 'AWS::S3::Bucket',
    check: (properties: Record<string, unknown>): boolean => {
      const versioningConfig = properties.VersioningConfiguration as Record<
        string,
        unknown
      >
      return !versioningConfig || versioningConfig.Status !== 'Enabled'
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-693',
    title: 'S3 Bucket Versioning Disabled',
    description: 'S3 bucket versioning is not enabled',
    recommendation: 'Enable VersioningConfiguration with Status: Enabled',
  },

  // S3 Bucket - No logging
  noLogging: {
    resourceType: 'AWS::S3::Bucket',
    check: (properties: Record<string, unknown>): boolean => {
      return !properties.LoggingConfiguration
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-778',
    title: 'S3 Bucket Logging Disabled',
    description: 'S3 bucket access logging is not enabled',
    recommendation: 'Configure LoggingConfiguration with a destination bucket',
  },

  // S3 Bucket - No public access block
  noPublicAccessBlock: {
    resourceType: 'AWS::S3::Bucket',
    check: (properties: Record<string, unknown>): boolean => {
      const publicAccessBlock =
        properties.PublicAccessBlockConfiguration as Record<string, unknown>
      if (!publicAccessBlock) return true
      return !(
        publicAccessBlock.BlockPublicAcls === true &&
        publicAccessBlock.BlockPublicPolicy === true &&
        publicAccessBlock.IgnorePublicAcls === true &&
        publicAccessBlock.RestrictPublicBuckets === true
      )
    },
    severity: 'high' as Severity,
    cweId: 'CWE-732',
    title: 'S3 Public Access Block Not Configured',
    description: 'S3 bucket does not have all public access blocks enabled',
    recommendation: 'Enable all four PublicAccessBlockConfiguration settings',
  },
}

// ============================================================================
// IAM SECURITY PATTERNS
// ============================================================================

export const IAM_SECURITY_PATTERNS = {
  // IAM Policy - Wildcard actions
  wildcardActions: {
    resourceTypes: [
      'AWS::IAM::Policy',
      'AWS::IAM::Role',
      'AWS::IAM::ManagedPolicy',
    ],
    check: (properties: Record<string, unknown>): boolean => {
      // Check direct PolicyDocument (for IAM::Policy and IAM::ManagedPolicy)
      let policyDocument = properties.PolicyDocument as Record<string, unknown>

      // For IAM::Role, check inline Policies array
      if (!policyDocument && properties.Policies) {
        const policies = properties.Policies as Array<Record<string, unknown>>
        for (const policy of policies) {
          policyDocument = policy.PolicyDocument as Record<string, unknown>
          if (policyDocument) {
            const statements = policyDocument.Statement as Array<
              Record<string, unknown>
            >
            if (
              statements?.some(stmt => {
                const actions = stmt.Action
                if (typeof actions === 'string') return actions === '*'
                if (Array.isArray(actions))
                  return actions.some(a => a === '*' || a.endsWith(':*'))
                return false
              })
            ) {
              return true
            }
          }
        }
        return false
      }

      if (!policyDocument) return false

      const statements = policyDocument.Statement as Array<
        Record<string, unknown>
      >
      if (!statements) return false

      return statements.some(stmt => {
        const actions = stmt.Action
        if (typeof actions === 'string') return actions === '*'
        if (Array.isArray(actions))
          return actions.some(a => a === '*' || a.endsWith(':*'))
        return false
      })
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-269',
    title: 'IAM Wildcard Actions',
    description: 'IAM policy grants wildcard (*) actions',
    recommendation:
      'Specify explicit actions following least privilege principle',
  },

  // IAM Policy - Wildcard resources
  wildcardResources: {
    resourceTypes: [
      'AWS::IAM::Policy',
      'AWS::IAM::Role',
      'AWS::IAM::ManagedPolicy',
    ],
    check: (properties: Record<string, unknown>): boolean => {
      // Check direct PolicyDocument (for IAM::Policy and IAM::ManagedPolicy)
      let policyDocument = properties.PolicyDocument as Record<string, unknown>

      // For IAM::Role, check inline Policies array
      if (!policyDocument && properties.Policies) {
        const policies = properties.Policies as Array<Record<string, unknown>>
        for (const policy of policies) {
          policyDocument = policy.PolicyDocument as Record<string, unknown>
          if (policyDocument) {
            const statements = policyDocument.Statement as Array<
              Record<string, unknown>
            >
            if (
              statements?.some(stmt => {
                if (stmt.Effect !== 'Allow') return false
                const resources = stmt.Resource
                if (typeof resources === 'string') return resources === '*'
                if (Array.isArray(resources)) return resources.includes('*')
                return false
              })
            ) {
              return true
            }
          }
        }
        return false
      }

      if (!policyDocument) return false

      const statements = policyDocument.Statement as Array<
        Record<string, unknown>
      >
      if (!statements) return false

      return statements.some(stmt => {
        if (stmt.Effect !== 'Allow') return false
        const resources = stmt.Resource
        if (typeof resources === 'string') return resources === '*'
        if (Array.isArray(resources)) return resources.includes('*')
        return false
      })
    },
    severity: 'high' as Severity,
    cweId: 'CWE-269',
    title: 'IAM Wildcard Resources',
    description: 'IAM policy allows actions on all resources (*)',
    recommendation: 'Restrict Resource to specific ARNs',
  },

  // IAM Role - No trust policy restrictions
  unrestrictedAssumeRole: {
    resourceTypes: ['AWS::IAM::Role'],
    check: (properties: Record<string, unknown>): boolean => {
      const assumeRolePolicy = properties.AssumeRolePolicyDocument as Record<
        string,
        unknown
      >
      if (!assumeRolePolicy) return false

      const statements = assumeRolePolicy.Statement as Array<
        Record<string, unknown>
      >
      if (!statements) return false

      return statements.some(stmt => {
        const principal = stmt.Principal
        return (
          principal === '*' ||
          (typeof principal === 'object' &&
            (principal as Record<string, unknown>).AWS === '*')
        )
      })
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-284',
    title: 'Unrestricted IAM AssumeRole',
    description: 'IAM role can be assumed by any AWS principal',
    recommendation: 'Restrict Principal to specific accounts or services',
  },

  // IAM User - Inline policy
  userInlinePolicy: {
    resourceTypes: ['AWS::IAM::User'],
    check: (properties: Record<string, unknown>): boolean => {
      return !!properties.Policies
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-269',
    title: 'IAM User Inline Policy',
    description: 'IAM user has inline policies attached',
    recommendation: 'Use managed policies or groups instead of inline policies',
  },
}

// ============================================================================
// SECURITY GROUP PATTERNS
// ============================================================================

export const SECURITY_GROUP_PATTERNS = {
  // Security Group - SSH open to world
  sshOpenToWorld: {
    resourceType: 'AWS::EC2::SecurityGroup',
    check: (properties: Record<string, unknown>): boolean => {
      const ingress = properties.SecurityGroupIngress as Array<
        Record<string, unknown>
      >
      if (!ingress) return false

      return ingress.some(rule => {
        const fromPort = rule.FromPort as number
        const toPort = rule.ToPort as number
        const cidr = rule.CidrIp as string
        const cidrv6 = rule.CidrIpv6 as string

        const isSSH = (fromPort <= 22 && toPort >= 22) || fromPort === -1
        const isOpen = cidr === '0.0.0.0/0' || cidrv6 === '::/0'

        return isSSH && isOpen
      })
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-284',
    title: 'SSH Open to World',
    description: 'Security group allows SSH (port 22) from 0.0.0.0/0',
    recommendation: 'Restrict SSH access to specific IP ranges',
  },

  // Security Group - RDP open to world
  rdpOpenToWorld: {
    resourceType: 'AWS::EC2::SecurityGroup',
    check: (properties: Record<string, unknown>): boolean => {
      const ingress = properties.SecurityGroupIngress as Array<
        Record<string, unknown>
      >
      if (!ingress) return false

      return ingress.some(rule => {
        const fromPort = rule.FromPort as number
        const toPort = rule.ToPort as number
        const cidr = rule.CidrIp as string
        const cidrv6 = rule.CidrIpv6 as string

        const isRDP = (fromPort <= 3389 && toPort >= 3389) || fromPort === -1
        const isOpen = cidr === '0.0.0.0/0' || cidrv6 === '::/0'

        return isRDP && isOpen
      })
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-284',
    title: 'RDP Open to World',
    description: 'Security group allows RDP (port 3389) from 0.0.0.0/0',
    recommendation: 'Restrict RDP access to specific IP ranges',
  },

  // Security Group - All ports open
  allPortsOpen: {
    resourceType: 'AWS::EC2::SecurityGroup',
    check: (properties: Record<string, unknown>): boolean => {
      const ingress = properties.SecurityGroupIngress as Array<
        Record<string, unknown>
      >
      if (!ingress) return false

      return ingress.some(rule => {
        const fromPort = rule.FromPort as number
        const toPort = rule.ToPort as number
        const cidr = rule.CidrIp as string

        const isAllPorts =
          fromPort === -1 || (fromPort === 0 && toPort === 65535)
        const isOpen = cidr === '0.0.0.0/0'

        return isAllPorts && isOpen
      })
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-284',
    title: 'All Ports Open to World',
    description: 'Security group allows all ports from 0.0.0.0/0',
    recommendation: 'Restrict to specific ports and IP ranges',
  },

  // Security Group - Database ports open
  databasePortsOpen: {
    resourceType: 'AWS::EC2::SecurityGroup',
    check: (properties: Record<string, unknown>): boolean => {
      const ingress = properties.SecurityGroupIngress as Array<
        Record<string, unknown>
      >
      if (!ingress) return false

      const dbPorts = [3306, 5432, 1433, 27017, 6379, 9042] // MySQL, PostgreSQL, MSSQL, MongoDB, Redis, Cassandra

      return ingress.some(rule => {
        const fromPort = rule.FromPort as number
        const toPort = rule.ToPort as number
        const cidr = rule.CidrIp as string

        const isDbPort = dbPorts.some(p => fromPort <= p && toPort >= p)
        const isOpen = cidr === '0.0.0.0/0'

        return isDbPort && isOpen
      })
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-284',
    title: 'Database Ports Open to World',
    description: 'Security group exposes database ports to the internet',
    recommendation:
      'Restrict database access to application security groups only',
  },
}

// ============================================================================
// RDS SECURITY PATTERNS
// ============================================================================

export const RDS_SECURITY_PATTERNS = {
  // RDS - Publicly accessible
  publiclyAccessible: {
    resourceType: 'AWS::RDS::DBInstance',
    check: (properties: Record<string, unknown>): boolean => {
      return properties.PubliclyAccessible === true
    },
    severity: 'critical' as Severity,
    cweId: 'CWE-284',
    title: 'RDS Publicly Accessible',
    description: 'RDS instance is publicly accessible',
    recommendation: 'Set PubliclyAccessible to false',
  },

  // RDS - No encryption
  noEncryption: {
    resourceType: 'AWS::RDS::DBInstance',
    check: (properties: Record<string, unknown>): boolean => {
      return properties.StorageEncrypted !== true
    },
    severity: 'high' as Severity,
    cweId: 'CWE-311',
    title: 'RDS Not Encrypted',
    description: 'RDS instance storage is not encrypted',
    recommendation: 'Set StorageEncrypted to true',
  },

  // RDS - No backup
  noBackup: {
    resourceType: 'AWS::RDS::DBInstance',
    check: (properties: Record<string, unknown>): boolean => {
      const retention = properties.BackupRetentionPeriod as number
      return retention === 0 || retention === undefined
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-693',
    title: 'RDS Backup Disabled',
    description: 'RDS instance has no automated backups',
    recommendation: 'Set BackupRetentionPeriod to at least 7 days',
  },

  // RDS - Deletion protection disabled
  noDeletionProtection: {
    resourceType: 'AWS::RDS::DBInstance',
    check: (properties: Record<string, unknown>): boolean => {
      return properties.DeletionProtection !== true
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-693',
    title: 'RDS Deletion Protection Disabled',
    description: 'RDS instance can be accidentally deleted',
    recommendation: 'Set DeletionProtection to true',
  },

  // RDS - Default port
  defaultPort: {
    resourceType: 'AWS::RDS::DBInstance',
    check: (properties: Record<string, unknown>): boolean => {
      const port = properties.Port as number
      const engine = properties.Engine as string

      const defaultPorts: Record<string, number> = {
        mysql: 3306,
        mariadb: 3306,
        postgres: 5432,
        'sqlserver-ee': 1433,
        'sqlserver-se': 1433,
        'sqlserver-ex': 1433,
        'sqlserver-web': 1433,
        oracle: 1521,
      }

      return port === undefined || port === defaultPorts[engine?.toLowerCase()]
    },
    severity: 'low' as Severity,
    cweId: 'CWE-693',
    title: 'RDS Using Default Port',
    description: 'RDS instance is using the default database port',
    recommendation:
      'Consider using a non-default port for security through obscurity',
  },
}

// ============================================================================
// EC2 SECURITY PATTERNS
// ============================================================================

export const EC2_SECURITY_PATTERNS = {
  // EC2 - No IMDSv2
  noIMDSv2: {
    resourceType: 'AWS::EC2::Instance',
    check: (properties: Record<string, unknown>): boolean => {
      const metadataOptions = properties.MetadataOptions as Record<
        string,
        unknown
      >
      return !metadataOptions || metadataOptions.HttpTokens !== 'required'
    },
    severity: 'high' as Severity,
    cweId: 'CWE-284',
    title: 'IMDSv2 Not Required',
    description: 'EC2 instance does not require IMDSv2',
    recommendation: 'Set MetadataOptions.HttpTokens to required',
  },

  // EC2 - No EBS encryption
  noEbsEncryption: {
    resourceType: 'AWS::EC2::Instance',
    check: (properties: Record<string, unknown>): boolean => {
      const blockDevices = properties.BlockDeviceMappings as Array<
        Record<string, unknown>
      >
      if (!blockDevices) return true

      return blockDevices.some(bd => {
        const ebs = bd.Ebs as Record<string, unknown>
        return ebs && ebs.Encrypted !== true
      })
    },
    severity: 'high' as Severity,
    cweId: 'CWE-311',
    title: 'EC2 EBS Not Encrypted',
    description: 'EC2 instance has unencrypted EBS volumes',
    recommendation: 'Set Encrypted to true for all EBS volumes',
  },

  // EC2 - Detailed monitoring disabled
  noDetailedMonitoring: {
    resourceType: 'AWS::EC2::Instance',
    check: (properties: Record<string, unknown>): boolean => {
      return properties.Monitoring !== true
    },
    severity: 'low' as Severity,
    cweId: 'CWE-778',
    title: 'EC2 Detailed Monitoring Disabled',
    description: 'EC2 instance does not have detailed monitoring enabled',
    recommendation: 'Set Monitoring to true for better observability',
  },
}

// ============================================================================
// LAMBDA SECURITY PATTERNS
// ============================================================================

export const LAMBDA_SECURITY_PATTERNS = {
  // Lambda - Not in VPC
  notInVpc: {
    resourceType: 'AWS::Lambda::Function',
    check: (properties: Record<string, unknown>): boolean => {
      return !properties.VpcConfig
    },
    severity: 'medium' as Severity,
    cweId: 'CWE-693',
    title: 'Lambda Not in VPC',
    description: 'Lambda function is not deployed in a VPC',
    recommendation: 'Configure VpcConfig for network isolation',
  },

  // Lambda - Tracing disabled
  noTracing: {
    resourceType: 'AWS::Lambda::Function',
    check: (properties: Record<string, unknown>): boolean => {
      const tracingConfig = properties.TracingConfig as Record<string, unknown>
      return !tracingConfig || tracingConfig.Mode !== 'Active'
    },
    severity: 'low' as Severity,
    cweId: 'CWE-778',
    title: 'Lambda Tracing Disabled',
    description: 'Lambda function does not have X-Ray tracing enabled',
    recommendation: 'Set TracingConfig.Mode to Active',
  },

  // Lambda - Environment variables with secrets
  envSecrets: {
    resourceType: 'AWS::Lambda::Function',
    check: (properties: Record<string, unknown>): boolean => {
      const environment = properties.Environment as Record<string, unknown>
      if (!environment) return false

      const variables = environment.Variables as Record<string, string>
      if (!variables) return false

      const secretPatterns = [
        /password/i,
        /secret/i,
        /key/i,
        /token/i,
        /credential/i,
        /api_key/i,
      ]

      return Object.keys(variables).some(key =>
        secretPatterns.some(p => p.test(key))
      )
    },
    severity: 'high' as Severity,
    cweId: 'CWE-798',
    title: 'Lambda Environment Secrets',
    description: 'Lambda function may have secrets in environment variables',
    recommendation: 'Use AWS Secrets Manager or Parameter Store for secrets',
  },

  // Lambda - Reserved concurrency not set
  noReservedConcurrency: {
    resourceType: 'AWS::Lambda::Function',
    check: (properties: Record<string, unknown>): boolean => {
      return properties.ReservedConcurrentExecutions === undefined
    },
    severity: 'low' as Severity,
    cweId: 'CWE-693',
    title: 'Lambda No Reserved Concurrency',
    description:
      'Lambda function does not have reserved concurrency configured',
    recommendation:
      'Set ReservedConcurrentExecutions to prevent resource exhaustion',
  },
}

// ============================================================================
// SECRETS DETECTION PATTERNS
// ============================================================================

export const SECRETS_PATTERNS = {
  hardcodedSecrets: {
    patterns: [
      /Password:\s*['"][^'"]+['"]/i,
      /SecretKey:\s*['"][^'"]+['"]/i,
      /AccessKey:\s*['"][A-Z0-9]{20}['"]/,
      /MasterUserPassword:\s*['"][^'"]+['"]/i,
      /AdminPassword:\s*['"][^'"]+['"]/i,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-798',
    title: 'Hardcoded Secret',
    description: 'Sensitive value appears to be hardcoded in template',
    recommendation:
      'Use Parameters with NoEcho, Secrets Manager, or Parameter Store',
  },
}

// ============================================================================
// CWE RULES
// ============================================================================

export const CLOUDFORMATION_CWE_RULES: CWERule[] = [
  {
    cweId: 'CWE-311',
    name: 'Missing Encryption of Sensitive Data',
    category: 'data_exposure',
    sources: ['S3', 'RDS', 'EBS'],
    sinks: [],
    sanitizers: ['BucketEncryption', 'StorageEncrypted', 'Encrypted'],
    patterns: [],
    severity: 'high',
    enabled: true,
    description: 'Data at rest should be encrypted',
    recommendation: 'Enable encryption for all data storage resources',
  },
  {
    cweId: 'CWE-284',
    name: 'Improper Access Control',
    category: 'authorization',
    sources: ['SecurityGroup', 'IAM', 'S3'],
    sinks: [],
    sanitizers: [],
    patterns: [],
    severity: 'critical',
    enabled: true,
    description: 'Resource has overly permissive access controls',
    recommendation: 'Apply least privilege principle',
  },
  {
    cweId: 'CWE-732',
    name: 'Incorrect Permission Assignment',
    category: 'authorization',
    sources: ['S3', 'ACL'],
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
    sources: ['IAM', 'Policy'],
    sinks: [],
    sanitizers: [],
    patterns: [],
    severity: 'high',
    enabled: true,
    description: 'IAM policy grants excessive permissions',
    recommendation: 'Follow least privilege principle',
  },
  {
    cweId: 'CWE-798',
    name: 'Hardcoded Credentials',
    category: 'credentials',
    sources: [],
    sinks: [],
    sanitizers: ['!Ref', '!Sub', 'Fn::Ref'],
    patterns: [],
    severity: 'critical',
    enabled: true,
    description: 'Sensitive values hardcoded in template',
    recommendation: 'Use Parameters with NoEcho or Secrets Manager',
  },
  {
    cweId: 'CWE-778',
    name: 'Insufficient Logging',
    category: 'configuration',
    sources: [],
    sinks: [],
    sanitizers: ['Logging', 'Monitoring', 'Tracing'],
    patterns: [],
    severity: 'medium',
    enabled: true,
    description: 'Resource does not have logging enabled',
    recommendation: 'Enable logging for audit and security',
  },
  {
    cweId: 'CWE-693',
    name: 'Protection Mechanism Failure',
    category: 'configuration',
    sources: [],
    sinks: [],
    sanitizers: [],
    patterns: [],
    severity: 'medium',
    enabled: true,
    description: 'Missing security best practices',
    recommendation: 'Follow AWS security best practices',
  },
]

// ============================================================================
// FIX TEMPLATES
// ============================================================================

export const CLOUDFORMATION_FIX_TEMPLATES = {
  'CWE-311': {
    s3Encryption: `BucketEncryption:
  ServerSideEncryptionConfiguration:
    - ServerSideEncryptionByDefault:
        SSEAlgorithm: aws:kms
        KMSMasterKeyID: !Ref KMSKey`,
    rdsEncryption: `StorageEncrypted: true
KmsKeyId: !Ref KMSKey`,
  },

  'CWE-284': {
    restrictedSecurityGroup: `SecurityGroupIngress:
  - IpProtocol: tcp
    FromPort: 22
    ToPort: 22
    CidrIp: 10.0.0.0/8  # Internal only`,
  },

  'CWE-732': {
    privateS3Bucket: `PublicAccessBlockConfiguration:
  BlockPublicAcls: true
  BlockPublicPolicy: true
  IgnorePublicAcls: true
  RestrictPublicBuckets: true`,
  },

  'CWE-269': {
    leastPrivilegePolicy: `PolicyDocument:
  Statement:
    - Effect: Allow
      Action:
        - s3:GetObject
        - s3:PutObject
      Resource:
        - !Sub arn:aws:s3:::\${BucketName}/*`,
  },

  'CWE-798': {
    useParameters: `Parameters:
  DatabasePassword:
    Type: String
    NoEcho: true
    Description: Database password (use Secrets Manager in production)`,
  },
}

// ============================================================================
// PARSING FUNCTIONS
// ============================================================================

/**
 * Parse CloudFormation template from YAML or JSON
 */
export function parseCloudFormationTemplate(
  code: string
): CloudFormationTemplate | null {
  try {
    // Try JSON first
    if (code.trim().startsWith('{')) {
      return JSON.parse(code) as CloudFormationTemplate
    }

    // Try YAML
    return yaml.load(code) as CloudFormationTemplate
  } catch {
    return null
  }
}

/**
 * Get line number for a resource in the template
 */
function getResourceLineNumber(code: string, resourceName: string): number {
  const lines = code.split('\n')

  for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes(resourceName) && lines[i].includes(':')) {
      return i + 1
    }
  }

  return 1
}

// ============================================================================
// ANALYSIS FUNCTIONS
// ============================================================================

/**
 * Analyze CloudFormation template for security issues
 */
export function analyzeCloudFormationSecurity(
  code: string
): EnhancedSecurityIssue[] {
  const issues: EnhancedSecurityIssue[] = []
  const template = parseCloudFormationTemplate(code)

  if (!template || !template.Resources) {
    return issues
  }

  // Check for hardcoded secrets
  for (const pattern of SECRETS_PATTERNS.hardcodedSecrets.patterns) {
    const matches = code.match(new RegExp(pattern.source, 'gim'))
    if (matches) {
      for (const match of matches) {
        const line = getResourceLineNumber(code, match.split(':')[0])
        issues.push({
          type: `CloudFormation ${SECRETS_PATTERNS.hardcodedSecrets.title}`,
          severity: SECRETS_PATTERNS.hardcodedSecrets.severity,
          line,
          column: 0,
          description: SECRETS_PATTERNS.hardcodedSecrets.description,
          pattern: 'hardcodedSecrets',
          cweId: SECRETS_PATTERNS.hardcodedSecrets.cweId,
          recommendation: SECRETS_PATTERNS.hardcodedSecrets.recommendation,
          language: 'cloudformation',
        })
      }
    }
  }

  // Analyze each resource
  for (const [resourceName, resource] of Object.entries(template.Resources)) {
    const resourceType = resource.Type
    const properties = resource.Properties || {}
    const line = getResourceLineNumber(code, resourceName)

    // Check S3 patterns
    if (resourceType === 'AWS::S3::Bucket') {
      for (const [patternName, pattern] of Object.entries(
        S3_SECURITY_PATTERNS
      )) {
        if (pattern.check(properties)) {
          issues.push({
            type: `CloudFormation ${pattern.title}`,
            severity: pattern.severity,
            line,
            column: 0,
            description: `${pattern.description} in resource ${resourceName}`,
            pattern: patternName,
            cweId: pattern.cweId,
            recommendation: pattern.recommendation,
            language: 'cloudformation',
          })
        }
      }
    }

    // Check IAM patterns
    if (
      [
        'AWS::IAM::Policy',
        'AWS::IAM::Role',
        'AWS::IAM::ManagedPolicy',
        'AWS::IAM::User',
      ].includes(resourceType)
    ) {
      for (const [patternName, pattern] of Object.entries(
        IAM_SECURITY_PATTERNS
      )) {
        if (
          pattern.resourceTypes.includes(resourceType) &&
          pattern.check(properties)
        ) {
          issues.push({
            type: `CloudFormation ${pattern.title}`,
            severity: pattern.severity,
            line,
            column: 0,
            description: `${pattern.description} in resource ${resourceName}`,
            pattern: patternName,
            cweId: pattern.cweId,
            recommendation: pattern.recommendation,
            language: 'cloudformation',
          })
        }
      }
    }

    // Check Security Group patterns
    if (resourceType === 'AWS::EC2::SecurityGroup') {
      for (const [patternName, pattern] of Object.entries(
        SECURITY_GROUP_PATTERNS
      )) {
        if (pattern.check(properties)) {
          issues.push({
            type: `CloudFormation ${pattern.title}`,
            severity: pattern.severity,
            line,
            column: 0,
            description: `${pattern.description} in resource ${resourceName}`,
            pattern: patternName,
            cweId: pattern.cweId,
            recommendation: pattern.recommendation,
            language: 'cloudformation',
          })
        }
      }
    }

    // Check RDS patterns
    if (resourceType === 'AWS::RDS::DBInstance') {
      for (const [patternName, pattern] of Object.entries(
        RDS_SECURITY_PATTERNS
      )) {
        if (pattern.check(properties)) {
          issues.push({
            type: `CloudFormation ${pattern.title}`,
            severity: pattern.severity,
            line,
            column: 0,
            description: `${pattern.description} in resource ${resourceName}`,
            pattern: patternName,
            cweId: pattern.cweId,
            recommendation: pattern.recommendation,
            language: 'cloudformation',
          })
        }
      }
    }

    // Check EC2 patterns
    if (resourceType === 'AWS::EC2::Instance') {
      for (const [patternName, pattern] of Object.entries(
        EC2_SECURITY_PATTERNS
      )) {
        if (pattern.check(properties)) {
          issues.push({
            type: `CloudFormation ${pattern.title}`,
            severity: pattern.severity,
            line,
            column: 0,
            description: `${pattern.description} in resource ${resourceName}`,
            pattern: patternName,
            cweId: pattern.cweId,
            recommendation: pattern.recommendation,
            language: 'cloudformation',
          })
        }
      }
    }

    // Check Lambda patterns
    if (resourceType === 'AWS::Lambda::Function') {
      for (const [patternName, pattern] of Object.entries(
        LAMBDA_SECURITY_PATTERNS
      )) {
        if (pattern.check(properties)) {
          issues.push({
            type: `CloudFormation ${pattern.title}`,
            severity: pattern.severity,
            line,
            column: 0,
            description: `${pattern.description} in resource ${resourceName}`,
            pattern: patternName,
            cweId: pattern.cweId,
            recommendation: pattern.recommendation,
            language: 'cloudformation',
          })
        }
      }
    }
  }

  return issues
}

/**
 * Get remediation template for a CWE ID
 */
export function getCloudFormationRemediation(cweId: string): string | null {
  const templates =
    CLOUDFORMATION_FIX_TEMPLATES[
      cweId as keyof typeof CLOUDFORMATION_FIX_TEMPLATES
    ]
  if (!templates) return null

  return Object.values(templates).join('\n\n')
}

/**
 * Validate CloudFormation template structure
 */
export function validateCloudFormationStructure(code: string): {
  valid: boolean
  errors: string[]
  warnings: string[]
} {
  const errors: string[] = []
  const warnings: string[] = []

  const template = parseCloudFormationTemplate(code)

  if (!template) {
    errors.push('Failed to parse CloudFormation template')
    return { valid: false, errors, warnings }
  }

  // Check for required sections
  if (!template.Resources || Object.keys(template.Resources).length === 0) {
    errors.push('Template must have at least one resource')
  }

  // Check for missing AWSTemplateFormatVersion
  if (!template.AWSTemplateFormatVersion) {
    warnings.push('Missing AWSTemplateFormatVersion (recommended)')
  }

  // Check for missing Description
  if (!template.Description) {
    warnings.push('Missing Description (recommended)')
  }

  // Validate resource types
  if (template.Resources) {
    for (const [name, resource] of Object.entries(template.Resources)) {
      if (!resource.Type) {
        errors.push(`Resource ${name} missing Type`)
      } else if (
        !resource.Type.startsWith('AWS::') &&
        !resource.Type.startsWith('Custom::')
      ) {
        warnings.push(
          `Resource ${name} has non-standard type: ${resource.Type}`
        )
      }
    }
  }

  // Check for sensitive parameters without NoEcho
  if (template.Parameters) {
    const sensitivePatterns = [/password/i, /secret/i, /key/i, /token/i]
    for (const [name, param] of Object.entries(template.Parameters)) {
      if (sensitivePatterns.some(p => p.test(name)) && !param.NoEcho) {
        warnings.push(
          `Parameter ${name} appears sensitive but NoEcho is not set`
        )
      }
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  }
}

/**
 * Calculate security score for CloudFormation template
 */
export function getCloudFormationSecurityScore(code: string): {
  score: number
  breakdown: Record<string, number>
  recommendations: string[]
} {
  const issues = analyzeCloudFormationSecurity(code)
  const recommendations: string[] = []
  const breakdown: Record<string, number> = {}

  let score = 100

  // Calculate deductions
  for (const issue of issues) {
    const deduction =
      issue.severity === 'critical'
        ? 20
        : issue.severity === 'high'
          ? 15
          : issue.severity === 'medium'
            ? 10
            : 5

    score -= deduction
    breakdown[issue.pattern || issue.type] =
      (breakdown[issue.pattern || issue.type] || 0) + deduction

    if (!recommendations.includes(issue.recommendation || '')) {
      recommendations.push(issue.recommendation || issue.description)
    }
  }

  // Ensure score doesn't go below 0
  score = Math.max(0, score)

  return { score, breakdown, recommendations }
}
