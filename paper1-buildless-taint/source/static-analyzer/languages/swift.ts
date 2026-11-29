/**
 * Swift Language Support Module
 *
 * Comprehensive security analysis support for Swift including:
 * - iOS/macOS security patterns
 * - SwiftUI security considerations
 * - Vapor framework patterns (server-side Swift)
 * - Memory safety issues
 * - Keychain and data protection
 * - Language-aware remediation
 */

import { CWERule, Severity } from '../types'

// ============================================================================
// SWIFT LANGUAGE DEFINITION
// ============================================================================

export const SWIFT_EXTENSION = '.swift'
export const SWIFT_EXTENSIONS = ['.swift']

export const SWIFT_LANGUAGE_ID = 'swift'

/**
 * Swift file detection patterns
 */
export const SWIFT_FILE_PATTERNS = {
  importFoundation: /import\s+Foundation/,
  importUIKit: /import\s+UIKit/,
  importSwiftUI: /import\s+SwiftUI/,
  swiftClass: /class\s+\w+(?:\s*:\s*[\w<>,\s]+)?/,
  swiftStruct: /struct\s+\w+/,
  swiftEnum: /enum\s+\w+/,
  swiftProtocol: /protocol\s+\w+/,
  swiftExtension: /extension\s+\w+/,
  swiftFunc: /func\s+\w+\s*\(/,
  swiftProperty: /(?:let|var)\s+\w+\s*:/,
  asyncAwait: /async\s+(?:func|throws|->)/,
  actor: /actor\s+\w+/,
  propertyWrapper: /@\w+\s+(?:var|let)/,
}

/**
 * Swift frameworks detection patterns
 */
export const SWIFT_FRAMEWORK_PATTERNS = {
  swiftUI: {
    patterns: [
      /import\s+SwiftUI/,
      /struct\s+\w+\s*:\s*View/,
      /@State\s+/,
      /@Binding\s+/,
      /@ObservedObject/,
      /@EnvironmentObject/,
      /some\s+View/,
    ],
    name: 'SwiftUI',
  },
  uiKit: {
    patterns: [
      /import\s+UIKit/,
      /class\s+\w+\s*:\s*UIViewController/,
      /class\s+\w+\s*:\s*UITableViewController/,
      /@IBOutlet/,
      /@IBAction/,
    ],
    name: 'UIKit',
  },
  vapor: {
    patterns: [
      /import\s+Vapor/,
      /app\.routes/,
      /req\.content\.decode/,
      /req\.parameters\.get/,
      /Response\s*\(/,
    ],
    name: 'Vapor',
  },
  combine: {
    patterns: [
      /import\s+Combine/,
      /Publisher/,
      /Subscriber/,
      /\.sink\s*\{/,
      /\.eraseToAnyPublisher/,
    ],
    name: 'Combine',
  },
  coreData: {
    patterns: [
      /import\s+CoreData/,
      /NSManagedObject/,
      /NSFetchRequest/,
      /NSPersistentContainer/,
    ],
    name: 'Core Data',
  },
}

// ============================================================================
// SWIFT SECURITY PATTERNS
// ============================================================================

/**
 * Swift-specific security vulnerability patterns
 */
export const SWIFT_SECURITY_PATTERNS = {
  // SQL Injection (SQLite, Core Data raw queries)
  sqlInjection: {
    patterns: [
      // SQLite string interpolation
      /sqlite3_exec\s*\([^,]+,\s*["'].*?\\\([^)]+\)/gi,
      /sqlite3_prepare\s*\([^,]+,\s*["'].*?\\\([^)]+\)/gi,
      // Core Data raw predicate
      /NSPredicate\s*\(\s*format:\s*["'].*?\\\([^)]+\)/gi,
      // GRDB raw SQL
      /execute\s*\(\s*sql:\s*["'].*?\\\([^)]+\)/gi,
      // String interpolation in SQL
      /"""[\s\S]*?(?:SELECT|INSERT|UPDATE|DELETE)[\s\S]*?\\\(.*?"""/gi,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-89',
    description: 'SQL Injection vulnerability',
  },

  // Command Injection
  commandInjection: {
    patterns: [
      // Process with string interpolation
      /Process\s*\(\s*\)[\s\S]*?arguments\s*=\s*\[.*?\\\(/gi,
      /Process\s*\(\s*\)[\s\S]*?launchPath\s*=.*?\\\(/gi,
      // shell command with user input
      /shell\s*\(\s*["'].*?\\\(/gi,
      /NSTask[\s\S]*?arguments.*?\\\(/gi,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-78',
    description: 'OS Command Injection',
  },

  // Path Traversal
  pathTraversal: {
    patterns: [
      // FileManager with string interpolation
      /FileManager[\s\S]*?(?:contents|createFile|removeItem|copyItem)\s*\(.*?\\\(/gi,
      // URL file path
      /URL\s*\(\s*fileURLWithPath:\s*.*?\\\(/gi,
      // Data write
      /\.write\s*\(\s*to:\s*URL\s*\(.*?\\\(/gi,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-22',
    description: 'Path Traversal vulnerability',
  },

  // XSS in WebView
  xss: {
    patterns: [
      // WKWebView loadHTMLString
      /loadHTMLString\s*\(\s*.*?\\\([^)]+\)/gi,
      // evaluateJavaScript
      /evaluateJavaScript\s*\(\s*["'].*?\\\(/gi,
      // JavaScript string with interpolation
      /evaluateJavaScript\s*\(\s*"""[\s\S]*?\\\([\s\S]*?"""/gi,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-79',
    description: 'Cross-Site Scripting in WebView',
  },

  // Insecure Data Storage
  insecureStorage: {
    patterns: [
      // UserDefaults for sensitive data
      /UserDefaults[\s\S]*?set\s*\([^,]*(?:password|token|secret|key|credential)/gi,
      // Unencrypted file storage
      /\.write\s*\(.*?atomically:\s*true.*?\)(?![\s\S]*?\.encrypt)/gi,
      // NSKeyedArchiver without encryption
      /NSKeyedArchiver\.archivedData.*?(?:password|token|secret)/gi,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-922',
    description: 'Insecure Storage of Sensitive Information',
  },

  // Hardcoded Credentials
  hardcodedCredentials: {
    patterns: [
      // Password/secret literals
      /(?:password|passwd|pwd|secret|api[_-]?key|apikey|token|auth[_-]?token)\s*[=:]\s*["'][^"']{8,}["']/gi,
      // API keys
      /let\s+\w*(?:api|secret|key|token)\w*\s*=\s*["'][A-Za-z0-9+/=]{16,}["']/gi,
      // Connection strings
      /(?:mongodb|postgresql|mysql):\/\/\w+:[^@]+@/gi,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-798',
    description: 'Hardcoded Credentials',
  },

  // Weak Cryptography
  weakCrypto: {
    patterns: [
      // MD5/SHA1
      /CC_MD5\s*\(/gi,
      /CC_SHA1\s*\(/gi,
      /Insecure\.MD5/gi,
      /Insecure\.SHA1/gi,
      // DES/3DES
      /kCCAlgorithmDES/gi,
      /kCCAlgorithm3DES/gi,
      // ECB mode
      /kCCOptionECBMode/gi,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-327',
    description: 'Use of Weak Cryptographic Algorithm',
  },

  // Insecure TLS
  insecureTLS: {
    patterns: [
      // Disable ATS
      /NSAllowsArbitraryLoads.*?true/gi,
      // Trust all certificates
      /URLCredential\.Persistence\.none[\s\S]*?URLSession/gi,
      /ServerTrustPolicy\.disableEvaluation/gi,
      // Skip certificate validation
      /didReceiveChallenge[\s\S]*?completionHandler\s*\(\s*\.useCredential/gi,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-295',
    description: 'Improper Certificate Validation',
  },

  // Insecure Deserialization
  insecureDeserialization: {
    patterns: [
      // NSKeyedUnarchiver without class list
      /NSKeyedUnarchiver\.unarchiveObject\s*\(/gi,
      /NSKeyedUnarchiver\.unarchivedObject\s*\([\s\S]*?ofClass:\s*NSObject/gi,
      // JSONDecoder with arbitrary type
      /JSONDecoder\s*\(\s*\)\.decode\s*\(\s*Any\.Type/gi,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-502',
    description: 'Insecure Deserialization',
  },

  // Jailbreak Detection Bypass
  jailbreakDetectionBypass: {
    patterns: [
      // Common jailbreak paths
      /\/Applications\/Cydia\.app/gi,
      /\/Library\/MobileSubstrate/gi,
      /\/bin\/bash/gi,
      // File exist checks without obfuscation
      /FileManager\.default\.fileExists.*?(?:Cydia|substrate|bash)/gi,
    ],
    severity: 'medium' as Severity,
    cweId: 'CWE-693',
    description: 'Insufficient Jailbreak Detection (easily bypassed)',
  },

  // Debug/Logging Sensitive Data
  sensitiveLogs: {
    patterns: [
      // print/NSLog with sensitive data
      /(?:print|NSLog|os_log)\s*\(.*?(?:password|token|secret|api[_-]?key|credit[_-]?card)/gi,
      // Debug flag left enabled
      /#if\s+DEBUG[\s\S]*?(?:password|token|secret)/gi,
    ],
    severity: 'medium' as Severity,
    cweId: 'CWE-532',
    description: 'Sensitive Information in Logs',
  },

  // Clipboard Data Exposure
  clipboardExposure: {
    patterns: [
      // Write sensitive data to clipboard
      /UIPasteboard\.general\.string\s*=.*?(?:password|token|secret)/gi,
      // Long clipboard persistence
      /UIPasteboard\.general[\s\S]*?setItems.*?expirationDate:\s*nil/gi,
    ],
    severity: 'medium' as Severity,
    cweId: 'CWE-200',
    description: 'Sensitive Data Exposure via Clipboard',
  },

  // Unsafe Memory Operations
  unsafeMemory: {
    patterns: [
      // Force unwrap
      /!\s*\./g,
      // Unsafe pointer operations
      /UnsafePointer/gi,
      /UnsafeMutablePointer/gi,
      /UnsafeBufferPointer/gi,
      // withUnsafeBytes without proper handling
      /withUnsafeBytes\s*\{[^}]*\}(?!.*?\.pointee)/gi,
    ],
    severity: 'low' as Severity,
    cweId: 'CWE-119',
    description: 'Unsafe Memory Operations',
  },

  // Biometric Authentication Bypass
  biometricBypass: {
    patterns: [
      // LAContext without fallback handling
      /LAContext\s*\(\s*\)[\s\S]*?evaluatePolicy(?![\s\S]*?localizedFallbackTitle)/gi,
      // Touch ID/Face ID without deviceOwnerAuthentication
      /\.deviceOwnerAuthenticationWithBiometrics(?![\s\S]*?\.deviceOwnerAuthentication)/gi,
    ],
    severity: 'medium' as Severity,
    cweId: 'CWE-287',
    description: 'Improper Biometric Authentication',
  },
}

// ============================================================================
// SWIFT CWE RULES
// ============================================================================

/**
 * Swift-specific CWE detection rules for the Rule Engine
 */
export const SWIFT_CWE_RULES: CWERule[] = [
  // SQL Injection
  {
    cweId: 'CWE-89',
    name: 'Swift SQL Injection',
    category: 'injection',
    sources: [
      'req.content.decode',
      'req.parameters.get',
      'textField.text',
      'URLQueryItem.value',
    ],
    sinks: [
      'sqlite3_exec',
      'sqlite3_prepare',
      'NSPredicate',
      'execute',
      'raw',
    ],
    sanitizers: ['?', 'sqlite3_bind', 'StatementArguments'],
    patterns: SWIFT_SECURITY_PATTERNS.sqlInjection.patterns,
    severity: 'critical',
    enabled: true,
    description: 'SQL Injection in Swift application',
    recommendation: `Use parameterized queries:
// SQLite - use bound parameters
var statement: OpaquePointer?
sqlite3_prepare_v2(db, "SELECT * FROM users WHERE id = ?", -1, &statement, nil)
sqlite3_bind_text(statement, 1, userId, -1, nil)

// Core Data - use format arguments
let predicate = NSPredicate(format: "name == %@", userInput)

// GRDB - use SQL interpolation
try db.execute(sql: "SELECT * FROM users WHERE id = ?", arguments: [userId])`,
  },

  // Command Injection
  {
    cweId: 'CWE-78',
    name: 'Swift Command Injection',
    category: 'injection',
    sources: ['textField.text', 'req.parameters', 'ProcessInfo.arguments'],
    sinks: ['Process', 'NSTask', 'shell'],
    sanitizers: ['allowlist', 'escape'],
    patterns: SWIFT_SECURITY_PATTERNS.commandInjection.patterns,
    severity: 'critical',
    enabled: true,
    description: 'OS Command Injection in Swift',
    recommendation: `Avoid shell commands with user input:
// Use Process with explicit arguments (safer)
let process = Process()
process.executableURL = URL(fileURLWithPath: "/usr/bin/ls")
process.arguments = ["-la", sanitizedPath] // Don't use shell interpolation

// Validate against allowlist
let allowedCommands = Set(["list", "status"])
guard allowedCommands.contains(command) else { throw SecurityError() }`,
  },

  // Path Traversal
  {
    cweId: 'CWE-22',
    name: 'Swift Path Traversal',
    category: 'path_traversal',
    sources: ['textField.text', 'req.parameters', 'URLQueryItem.value'],
    sinks: ['FileManager', 'URL', 'Data.write'],
    sanitizers: [
      'standardizedFileURL',
      'resolvingSymlinksInPath',
      'hasPrefix',
    ],
    patterns: SWIFT_SECURITY_PATTERNS.pathTraversal.patterns,
    severity: 'high',
    enabled: true,
    description: 'Path Traversal vulnerability in Swift',
    recommendation: `Validate and canonicalize file paths:
let baseURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
let requestedURL = baseURL.appendingPathComponent(userInput).standardized
let resolvedPath = requestedURL.resolvingSymlinksInPath().path

guard resolvedPath.hasPrefix(baseURL.path) else {
    throw SecurityError.pathTraversal
}`,
  },

  // XSS
  {
    cweId: 'CWE-79',
    name: 'Swift XSS',
    category: 'xss',
    sources: ['textField.text', 'req.content', 'URLQueryItem.value'],
    sinks: ['loadHTMLString', 'evaluateJavaScript'],
    sanitizers: ['NSAttributedString', 'escapeHTML'],
    patterns: SWIFT_SECURITY_PATTERNS.xss.patterns,
    severity: 'high',
    enabled: true,
    description: 'Cross-Site Scripting in Swift WebView',
    recommendation: `Sanitize HTML content:
// Escape HTML entities
func escapeHTML(_ string: String) -> String {
    return string
        .replacingOccurrences(of: "&", with: "&amp;")
        .replacingOccurrences(of: "<", with: "&lt;")
        .replacingOccurrences(of: ">", with: "&gt;")
        .replacingOccurrences(of: "\"", with: "&quot;")
        .replacingOccurrences(of: "'", with: "&#39;")
}

// Or use NSAttributedString for rich text
let data = userHTML.data(using: .utf8)!
let attributed = try NSAttributedString(data: data, options: [...], documentAttributes: nil)`,
  },

  // Insecure Storage
  {
    cweId: 'CWE-922',
    name: 'Swift Insecure Storage',
    category: 'storage',
    sources: [],
    sinks: ['UserDefaults', 'FileManager', 'NSKeyedArchiver'],
    sanitizers: ['Keychain', 'SecKeychain', 'CryptoKit'],
    patterns: SWIFT_SECURITY_PATTERNS.insecureStorage.patterns,
    severity: 'high',
    enabled: true,
    description: 'Insecure Storage of Sensitive Information',
    recommendation: `Store sensitive data in Keychain:
import Security

func saveToKeychain(key: String, data: Data) throws {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrAccount as String: key,
        kSecValueData as String: data,
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    ]

    let status = SecItemAdd(query as CFDictionary, nil)
    guard status == errSecSuccess else { throw KeychainError.saveFailed }
}`,
  },

  // Hardcoded Credentials
  {
    cweId: 'CWE-798',
    name: 'Swift Hardcoded Credentials',
    category: 'credentials',
    sources: [],
    sinks: [],
    sanitizers: ['Keychain', 'environment', 'Info.plist'],
    patterns: SWIFT_SECURITY_PATTERNS.hardcodedCredentials.patterns,
    severity: 'critical',
    enabled: true,
    description: 'Hardcoded credentials in Swift source code',
    recommendation: `Use secure credential storage:
// Store in Keychain
let apiKey = try KeychainService.shared.get("API_KEY")

// Or use build configuration
#if DEBUG
let apiURL = "https://dev-api.example.com"
#else
let apiURL = "https://api.example.com"
#endif

// Or environment from scheme
let apiKey = ProcessInfo.processInfo.environment["API_KEY"]`,
  },

  // Weak Cryptography
  {
    cweId: 'CWE-327',
    name: 'Swift Weak Cryptography',
    category: 'crypto',
    sources: [],
    sinks: ['CC_MD5', 'CC_SHA1', 'CCCrypt'],
    sanitizers: ['SHA256', 'SHA512', 'CryptoKit', 'AES.GCM'],
    patterns: SWIFT_SECURITY_PATTERNS.weakCrypto.patterns,
    severity: 'high',
    enabled: true,
    description: 'Use of weak cryptographic algorithm',
    recommendation: `Use strong cryptographic algorithms with CryptoKit:
import CryptoKit

// Hashing - use SHA-256 or better
let hash = SHA256.hash(data: data)

// Encryption - use AES-GCM
let sealedBox = try AES.GCM.seal(plaintext, using: key)
let ciphertext = sealedBox.combined!

// Key derivation
let derivedKey = SymmetricKey(data: SHA256.hash(data: password))`,
  },

  // Insecure TLS
  {
    cweId: 'CWE-295',
    name: 'Swift Insecure TLS',
    category: 'crypto',
    sources: [],
    sinks: ['URLSession', 'URLCredential', 'ServerTrustPolicy'],
    sanitizers: ['certificate_pinning', 'TrustKit'],
    patterns: SWIFT_SECURITY_PATTERNS.insecureTLS.patterns,
    severity: 'critical',
    enabled: true,
    description: 'Improper SSL/TLS Certificate Validation',
    recommendation: `Implement proper certificate validation:
// Implement URLSessionDelegate properly
func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {

    guard let serverTrust = challenge.protectionSpace.serverTrust else {
        completionHandler(.cancelAuthenticationChallenge, nil)
        return
    }

    // Validate against pinned certificate
    let pinnedCertificates = ... // Load pinned certificates
    if validateCertificate(serverTrust, against: pinnedCertificates) {
        completionHandler(.useCredential, URLCredential(trust: serverTrust))
    } else {
        completionHandler(.cancelAuthenticationChallenge, nil)
    }
}

// Or use TrustKit library for certificate pinning`,
  },

  // Insecure Deserialization
  {
    cweId: 'CWE-502',
    name: 'Swift Insecure Deserialization',
    category: 'deserialization',
    sources: [],
    sinks: ['NSKeyedUnarchiver', 'JSONDecoder', 'PropertyListDecoder'],
    sanitizers: ['Codable', 'unarchivedObject:ofClass:', 'setRequiresSecureCoding'],
    patterns: SWIFT_SECURITY_PATTERNS.insecureDeserialization.patterns,
    severity: 'critical',
    enabled: true,
    description: 'Insecure Deserialization in Swift',
    recommendation: `Use secure deserialization:
// Use Codable with explicit types
struct SafeData: Codable {
    let name: String
    let value: Int
}
let decoded = try JSONDecoder().decode(SafeData.self, from: data)

// For NSKeyedUnarchiver, use secure coding
NSKeyedUnarchiver.setClass(SafeClass.self, forClassName: "SafeClass")
let obj = try NSKeyedUnarchiver.unarchivedObject(ofClass: SafeClass.self, from: data)`,
  },

  // Sensitive Logging
  {
    cweId: 'CWE-532',
    name: 'Swift Sensitive Logging',
    category: 'logging',
    sources: [],
    sinks: ['print', 'NSLog', 'os_log', 'Logger'],
    sanitizers: ['masking', 'redacted'],
    patterns: SWIFT_SECURITY_PATTERNS.sensitiveLogs.patterns,
    severity: 'medium',
    enabled: true,
    description: 'Sensitive information logged in Swift',
    recommendation: `Remove sensitive data from logs:
// Use os_log with privacy
import os.log
let logger = Logger(subsystem: "com.app", category: "auth")
logger.info("User logged in: \\(email, privacy: .private)")

// Mask sensitive data
print("Password: ***") // Never log actual password

// Compile out debug logs
#if !DEBUG
// Remove all debug prints in release
#endif`,
  },
]

// ============================================================================
// SWIFT TAINT SOURCES AND SINKS
// ============================================================================

/**
 * Swift-specific taint sources
 */
export const SWIFT_TAINT_SOURCES = {
  // iOS UI
  uiKit: [
    'textField.text',
    'textView.text',
    'searchBar.text',
    'UITextField.text',
    'UITextView.text',
  ],

  // SwiftUI
  swiftUI: ['@Binding', '@State', 'TextField', 'SecureField', '@ObservedObject'],

  // Vapor framework
  vapor: [
    'req.content.decode',
    'req.parameters.get',
    'req.query',
    'req.headers',
    'req.cookies',
  ],

  // Network
  network: [
    'URLSession',
    'URLResponse',
    'HTTPURLResponse',
    'URLQueryItem.value',
  ],

  // General
  general: [
    'ProcessInfo.processInfo.environment',
    'CommandLine.arguments',
    'UIPasteboard.general.string',
    'FileManager.default.contents',
  ],
}

/**
 * Swift-specific taint sinks
 */
export const SWIFT_TAINT_SINKS = {
  sql: [
    'sqlite3_exec',
    'sqlite3_prepare',
    'sqlite3_prepare_v2',
    'NSPredicate',
    'execute',
  ],

  command: ['Process', 'NSTask', 'system', 'popen'],

  file: [
    'FileManager.createFile',
    'FileManager.contentsOfDirectory',
    'Data.write',
    'String.write',
    'URL.init(fileURLWithPath:)',
  ],

  network: [
    'URLSession.dataTask',
    'URLRequest',
    'URL.init(string:)',
  ],

  html: [
    'loadHTMLString',
    'loadData',
    'evaluateJavaScript',
    'callAsyncJavaScript',
  ],

  deserialization: [
    'NSKeyedUnarchiver.unarchiveObject',
    'JSONDecoder.decode',
    'PropertyListDecoder.decode',
  ],
}

// ============================================================================
// SWIFT SANITIZERS
// ============================================================================

/**
 * Swift-specific sanitization functions
 */
export const SWIFT_SANITIZERS = {
  sql: [
    'sqlite3_bind_text',
    'sqlite3_bind_int',
    'sqlite3_bind_double',
    'sqlite3_bind_blob',
    'StatementArguments',
    '%@', // NSPredicate argument
  ],

  html: [
    'NSAttributedString',
    'escapeHTML',
    'addingPercentEncoding',
  ],

  path: [
    'standardized',
    'standardizedFileURL',
    'resolvingSymlinksInPath',
    'hasPrefix',
    'pathComponents',
  ],

  crypto: [
    'CryptoKit',
    'SHA256',
    'SHA384',
    'SHA512',
    'AES.GCM',
    'ChaChaPoly',
    'SecureRandom',
  ],
}

// ============================================================================
// SWIFT REMEDIATION TEMPLATES
// ============================================================================

/**
 * Language-specific fix templates for Swift vulnerabilities
 */
export const SWIFT_FIX_TEMPLATES = {
  'CWE-89': {
    sqlite: `// Before (vulnerable)
let query = "SELECT * FROM users WHERE name = '\\(userName)'"
sqlite3_exec(db, query, nil, nil, nil)

// After (secure with bound parameters)
var statement: OpaquePointer?
sqlite3_prepare_v2(db, "SELECT * FROM users WHERE name = ?", -1, &statement, nil)
sqlite3_bind_text(statement, 1, userName, -1, SQLITE_TRANSIENT)
sqlite3_step(statement)`,

    coreData: `// Before (vulnerable)
let predicate = NSPredicate(format: "name == '\\(userInput)'")

// After (secure with format arguments)
let predicate = NSPredicate(format: "name == %@", userInput)`,
  },

  'CWE-78': {
    default: `// Before (vulnerable)
let process = Process()
process.arguments = ["-c", "ls \\(userPath)"]

// After (secure)
let process = Process()
process.executableURL = URL(fileURLWithPath: "/usr/bin/ls")
process.arguments = ["-la", sanitizedPath] // No shell interpolation`,
  },

  'CWE-22': {
    default: `// Before (vulnerable)
let fileURL = documentsURL.appendingPathComponent(userInput)

// After (secure)
let baseURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
let requestedURL = baseURL.appendingPathComponent(userInput).standardized
let resolvedPath = requestedURL.resolvingSymlinksInPath().path

guard resolvedPath.hasPrefix(baseURL.path) else {
    throw SecurityError.pathTraversal
}`,
  },

  'CWE-922': {
    default: `// Before (vulnerable - UserDefaults for sensitive data)
UserDefaults.standard.set(password, forKey: "password")

// After (secure - use Keychain)
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrAccount as String: "password",
    kSecValueData as String: password.data(using: .utf8)!,
    kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
]
SecItemAdd(query as CFDictionary, nil)`,
  },

  'CWE-295': {
    default: `// Before (vulnerable - trust all certificates)
func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
    completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
}

// After (secure - certificate pinning)
func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
    guard let serverTrust = challenge.protectionSpace.serverTrust,
          validateAgainstPinnedCertificate(serverTrust) else {
        completionHandler(.cancelAuthenticationChallenge, nil)
        return
    }
    completionHandler(.useCredential, URLCredential(trust: serverTrust))
}`,
  },

  'CWE-327': {
    default: `// Before (vulnerable)
var digest = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
CC_MD5(data, CC_LONG(data.count), &digest)

// After (secure with CryptoKit)
import CryptoKit
let hash = SHA256.hash(data: data)`,
  },
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

/**
 * Detect if code is Swift
 */
export function isSwiftCode(code: string, filePath?: string): boolean {
  // Check file extension
  if (filePath && SWIFT_EXTENSIONS.some((ext) => filePath.toLowerCase().endsWith(ext))) {
    return true
  }

  // Check for Swift syntax patterns
  const swiftIndicators = [
    /import\s+(?:Foundation|UIKit|SwiftUI|Combine)/,
    /func\s+\w+\s*\([^)]*\)\s*(?:->|throws|async)/,
    /let\s+\w+\s*[=:]/,
    /var\s+\w+\s*[=:]/,
    /class\s+\w+\s*(?::|{)/,
    /struct\s+\w+\s*(?::|{)/,
    /enum\s+\w+\s*(?::|{)/,
    /protocol\s+\w+/,
    /extension\s+\w+/,
    /guard\s+let/,
    /if\s+let/,
    /\?\./,  // Optional chaining
    /!\./,   // Force unwrap
  ]

  let matchCount = 0
  for (const pattern of swiftIndicators) {
    if (pattern.test(code)) {
      matchCount++
      if (matchCount >= 2) return true
    }
  }

  return false
}

/**
 * Detect which Swift framework is being used
 */
export function detectSwiftFramework(code: string): string | null {
  for (const [framework, config] of Object.entries(SWIFT_FRAMEWORK_PATTERNS)) {
    for (const pattern of config.patterns) {
      if (pattern.test(code)) {
        return config.name
      }
    }
  }
  return null
}

/**
 * Get remediation template for a specific CWE and context
 */
export function getSwiftRemediation(
  cweId: string,
  framework?: string
): string | null {
  const templates = SWIFT_FIX_TEMPLATES[cweId as keyof typeof SWIFT_FIX_TEMPLATES]
  if (!templates) return null

  if (framework) {
    const frameworkKey = framework.toLowerCase().replace(/\s+/g, '')
    if (templates[frameworkKey as keyof typeof templates]) {
      return templates[frameworkKey as keyof typeof templates]
    }
  }

  return (
    templates['default' as keyof typeof templates] ||
    Object.values(templates)[0]
  )
}
