/**
 * Kotlin Language Support Module
 *
 * Comprehensive security analysis support for Kotlin including:
 * - Security vulnerability patterns (SQL injection, XSS, etc.)
 * - Android-specific security patterns
 * - Kotlin coroutines security patterns
 * - Framework-specific patterns (Ktor, Spring Boot Kotlin)
 * - Language-aware remediation
 */

import { CWERule, Severity } from '../types'

// ============================================================================
// KOTLIN LANGUAGE DEFINITION
// ============================================================================

export const KOTLIN_EXTENSION = '.kt'
export const KOTLIN_SCRIPT_EXTENSION = '.kts'
export const KOTLIN_EXTENSIONS = ['.kt', '.kts']

export const KOTLIN_LANGUAGE_ID = 'kotlin'

/**
 * Kotlin file detection patterns
 */
export const KOTLIN_FILE_PATTERNS = {
  mainFile: /fun\s+main\s*\(/,
  kotlinClass: /class\s+\w+(?:\s*:\s*[\w<>,\s]+)?/,
  kotlinObject: /object\s+\w+/,
  kotlinInterface: /interface\s+\w+/,
  dataClass: /data\s+class\s+\w+/,
  sealedClass: /sealed\s+class\s+\w+/,
  enumClass: /enum\s+class\s+\w+/,
  coroutine: /suspend\s+fun/,
  companion: /companion\s+object/,
}

/**
 * Kotlin frameworks detection patterns
 */
export const KOTLIN_FRAMEWORK_PATTERNS = {
  ktor: {
    patterns: [
      /import\s+io\.ktor\./,
      /Application\./,
      /routing\s*\{/,
      /get\s*\(\s*["']/,
      /post\s*\(\s*["']/,
      /call\.respond/,
    ],
    name: 'Ktor',
  },
  springBoot: {
    patterns: [
      /import\s+org\.springframework\./,
      /@RestController/,
      /@GetMapping/,
      /@PostMapping/,
      /@RequestBody/,
      /@Autowired/,
    ],
    name: 'Spring Boot',
  },
  android: {
    patterns: [
      /import\s+android\./,
      /import\s+androidx\./,
      /class\s+\w+\s*:\s*(?:Activity|Fragment|Service|BroadcastReceiver)/,
      /override\s+fun\s+onCreate/,
      /@Composable/,
    ],
    name: 'Android',
  },
  exposed: {
    patterns: [
      /import\s+org\.jetbrains\.exposed\./,
      /object\s+\w+\s*:\s*Table/,
      /transaction\s*\{/,
    ],
    name: 'Exposed (ORM)',
  },
  kotlinxSerialization: {
    patterns: [
      /import\s+kotlinx\.serialization\./,
      /@Serializable/,
      /Json\.decodeFromString/,
    ],
    name: 'Kotlinx Serialization',
  },
}

// ============================================================================
// KOTLIN SECURITY PATTERNS
// ============================================================================

/**
 * Kotlin-specific security vulnerability patterns
 */
export const KOTLIN_SECURITY_PATTERNS = {
  // SQL Injection patterns for Kotlin
  sqlInjection: {
    patterns: [
      // Raw SQL string interpolation
      /(?:executeQuery|execute|prepareStatement)\s*\(\s*["'`].*?\$\{?\w+/gi,
      /(?:executeQuery|execute|prepareStatement)\s*\(\s*["'`].*?\s*\+\s*\w+/gi,
      // Exposed ORM unsafe queries
      /exec\s*\(\s*["'](?:SELECT|INSERT|UPDATE|DELETE).*?\$\{/gi,
      // JDBC unsafe patterns
      /createStatement\s*\(\s*\)[\s\S]*?execute(?:Query|Update)?\s*\(\s*["'].*?\$\{/gi,
      // String template SQL
      /"""[\s\S]*?(?:SELECT|INSERT|UPDATE|DELETE)[\s\S]*?\$\{.*?"""\.trimIndent\(\)/gi,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-89',
    description: 'SQL Injection vulnerability - untrusted data in SQL query',
  },

  // Command Injection patterns
  commandInjection: {
    patterns: [
      // Runtime.exec with string interpolation
      /Runtime\.getRuntime\(\)\.exec\s*\(\s*["'].*?\$\{/gi,
      /Runtime\.getRuntime\(\)\.exec\s*\(\s*.*?\+/gi,
      // ProcessBuilder with user input
      /ProcessBuilder\s*\(.*?\$\{/gi,
      /ProcessBuilder\s*\(.*?listOf\s*\(.*?\+/gi,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-78',
    description: 'OS Command Injection - untrusted data in command execution',
  },

  // Path Traversal patterns
  pathTraversal: {
    patterns: [
      // File operations with user input
      /File\s*\(\s*["']?.*?\$\{/gi,
      /File\s*\(\s*.*?\+\s*\w+/gi,
      /Paths\.get\s*\(\s*.*?\$\{/gi,
      /Paths\.get\s*\(\s*.*?\+\s*\w+/gi,
      // Android file access
      /openFileInput\s*\(\s*.*?\$\{/gi,
      /openFileOutput\s*\(\s*.*?\$\{/gi,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-22',
    description: 'Path Traversal - untrusted data in file path',
  },

  // XSS patterns (especially for Ktor/web frameworks)
  xss: {
    patterns: [
      // Direct HTML output
      /call\.respondHtml\s*\{[\s\S]*?unsafe\s*\{/gi,
      /call\.respondText\s*\(.*?\$\{.*?ContentType\.Text\.Html/gi,
      // WebView vulnerabilities (Android)
      /loadData\s*\(.*?\$\{/gi,
      /loadDataWithBaseURL\s*\(.*?\$\{/gi,
      /evaluateJavascript\s*\(.*?\$\{/gi,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-79',
    description: 'Cross-Site Scripting (XSS) - untrusted data in HTML output',
  },

  // Insecure Deserialization
  insecureDeserialization: {
    patterns: [
      // ObjectInputStream without validation
      /ObjectInputStream\s*\(.*?\)[\s\S]*?readObject\s*\(\s*\)/gi,
      // Kotlinx Serialization with arbitrary input
      /Json\.decodeFromString<Any>/gi,
      // Jackson without type validation
      /objectMapper\.readValue\s*\(.*?,\s*Any::class/gi,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-502',
    description: 'Insecure Deserialization - arbitrary object deserialization',
  },

  // Hardcoded Credentials
  hardcodedCredentials: {
    patterns: [
      // Password/secret in string
      /(?:password|passwd|pwd|secret|api[_-]?key|apikey|token|auth[_-]?token)\s*=\s*["'][^"']{8,}["']/gi,
      // Connection strings with embedded credentials
      /(?:jdbc|mongodb|redis):\/\/\w+:[^@]+@/gi,
      // AWS/API keys
      /(?:AKIA|aws_access_key_id)\s*=\s*["'][A-Z0-9]{16,}["']/gi,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-798',
    description: 'Hardcoded Credentials - sensitive data in source code',
  },

  // Weak Cryptography
  weakCrypto: {
    patterns: [
      // MD5/SHA1 usage
      /MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']\s*\)/gi,
      // DES/3DES/RC4
      /Cipher\.getInstance\s*\(\s*["'](?:DES|DESede|RC4|RC2|Blowfish)(?:\/|\s*["'])/gi,
      // ECB mode
      /Cipher\.getInstance\s*\(\s*["'][^"']+\/ECB\//gi,
      // Insecure random
      /java\.util\.Random\s*\(\s*\)/gi,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-327',
    description: 'Use of Broken or Risky Cryptographic Algorithm',
  },

  // Android-specific: Insecure WebView
  insecureWebView: {
    patterns: [
      // JavaScript enabled without proper controls
      /setJavaScriptEnabled\s*\(\s*true\s*\)/gi,
      // JavaScript interface (potential XSS)
      /addJavascriptInterface\s*\(/gi,
      // Allow file access
      /setAllowFileAccess\s*\(\s*true\s*\)/gi,
      /setAllowFileAccessFromFileURLs\s*\(\s*true\s*\)/gi,
      /setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)/gi,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-749',
    description: 'Insecure WebView configuration',
  },

  // Android-specific: Insecure Intent handling
  insecureIntent: {
    patterns: [
      // Implicit intent for sensitive data
      /Intent\s*\(\s*["'](?!android\.intent).*?["']\s*\)[\s\S]*?putExtra/gi,
      // Exported components without permission
      /android:exported\s*=\s*["']true["'](?![\s\S]*?android:permission)/gi,
    ],
    severity: 'medium' as Severity,
    cweId: 'CWE-927',
    description: 'Improper Intent handling - potential data exposure',
  },

  // Insecure SSL/TLS
  insecureTLS: {
    patterns: [
      // Trust all certificates
      /TrustManager[\s\S]*?checkServerTrusted[\s\S]*?\{\s*\}/gi,
      // Hostname verifier disabled
      /HostnameVerifier[\s\S]*?verify[\s\S]*?return\s+true/gi,
      /setHostnameVerifier\s*\(\s*HostnameVerifier\s*\{[^}]*true[^}]*\}/gi,
      // SSL context with no verification
      /SSLContext\.getInstance\s*\(\s*["']SSL["']\s*\)/gi,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-295',
    description: 'Improper Certificate Validation - SSL/TLS bypass',
  },

  // Logging sensitive data
  sensitiveLogs: {
    patterns: [
      // Logging passwords/tokens
      /(?:Log\.|logger\.|println|print)\s*\(.*?(?:password|token|secret|api[_-]?key|credit[_-]?card)/gi,
      // Android Log with sensitive data
      /Log\.(?:d|i|v|w|e)\s*\([^,]+,\s*["'].*?(?:password|token|secret)/gi,
    ],
    severity: 'medium' as Severity,
    cweId: 'CWE-532',
    description: 'Insertion of Sensitive Information into Log File',
  },

  // Kotlin Coroutines: Uncaught exceptions
  coroutineExceptionHandling: {
    patterns: [
      // GlobalScope without exception handler
      /GlobalScope\.launch\s*\{(?![^}]*CoroutineExceptionHandler)/gi,
      // async without proper error handling
      /async\s*\{(?![^}]*try)/gi,
    ],
    severity: 'low' as Severity,
    cweId: 'CWE-755',
    description: 'Improper Handling of Exceptional Conditions in Coroutines',
  },

  // Null Safety bypass
  unsafeNullHandling: {
    patterns: [
      // Force unwrap (!!) overuse
      /!!\s*\./g,
      // lateinit without initialization check
      /lateinit\s+var\s+\w+(?![^}]*::isInitialized)/gi,
    ],
    severity: 'low' as Severity,
    cweId: 'CWE-476',
    description: 'Potential Null Pointer Dereference',
  },
}

// ============================================================================
// KOTLIN CWE RULES
// ============================================================================

/**
 * Kotlin-specific CWE detection rules for the Rule Engine
 */
export const KOTLIN_CWE_RULES: CWERule[] = [
  // SQL Injection
  {
    cweId: 'CWE-89',
    name: 'Kotlin SQL Injection',
    category: 'injection',
    sources: [
      'request.receive',
      'call.parameters',
      'call.receiveParameters',
      'request.queryParameters',
      '@RequestParam',
      '@PathVariable',
      '@RequestBody',
      'intent.getStringExtra',
      'intent.extras',
    ],
    sinks: [
      'executeQuery',
      'execute',
      'prepareStatement',
      'createStatement',
      'exec',
      'transaction',
    ],
    sanitizers: [
      'prepareStatement',
      'setString',
      'setInt',
      'parameterized',
      'exposed DSL',
    ],
    patterns: KOTLIN_SECURITY_PATTERNS.sqlInjection.patterns,
    severity: 'critical',
    enabled: true,
    description: 'SQL Injection in Kotlin application',
    recommendation: `Use Exposed DSL or parameterized queries:
// Exposed DSL (safe)
Users.select { Users.name eq userName }

// JDBC prepared statement (safe)
prepareStatement("SELECT * FROM users WHERE name = ?").apply {
    setString(1, userName)
}`,
  },

  // Command Injection
  {
    cweId: 'CWE-78',
    name: 'Kotlin Command Injection',
    category: 'injection',
    sources: ['request.receive', 'call.parameters', 'intent.getStringExtra'],
    sinks: ['Runtime.exec', 'ProcessBuilder'],
    sanitizers: ['allowlist', 'escape'],
    patterns: KOTLIN_SECURITY_PATTERNS.commandInjection.patterns,
    severity: 'critical',
    enabled: true,
    description: 'OS Command Injection in Kotlin application',
    recommendation: `Avoid shell commands with user input:
// Use ProcessBuilder with array (safer)
ProcessBuilder(listOf("cmd", "--safe-arg", sanitizedInput)).start()

// Validate against allowlist
val allowedCommands = setOf("list", "status")
if (command !in allowedCommands) throw SecurityException()`,
  },

  // Path Traversal
  {
    cweId: 'CWE-22',
    name: 'Kotlin Path Traversal',
    category: 'path_traversal',
    sources: ['request.receive', 'call.parameters', 'intent.getStringExtra'],
    sinks: ['File', 'Paths.get', 'openFileInput', 'openFileOutput'],
    sanitizers: ['canonicalPath', 'normalize', 'startsWith'],
    patterns: KOTLIN_SECURITY_PATTERNS.pathTraversal.patterns,
    severity: 'high',
    enabled: true,
    description: 'Path Traversal vulnerability in Kotlin',
    recommendation: `Validate and canonicalize file paths:
val basePath = File("/safe/base/path").canonicalPath
val requestedFile = File(basePath, userInput).canonicalFile
if (!requestedFile.path.startsWith(basePath)) {
    throw SecurityException("Path traversal detected")
}`,
  },

  // XSS
  {
    cweId: 'CWE-79',
    name: 'Kotlin XSS',
    category: 'xss',
    sources: ['request.receive', 'call.parameters', 'call.receiveText'],
    sinks: ['respondHtml', 'respondText', 'loadData', 'evaluateJavascript'],
    sanitizers: ['escapeHtml', 'HtmlCompat.toHtml', 'textContent'],
    patterns: KOTLIN_SECURITY_PATTERNS.xss.patterns,
    severity: 'high',
    enabled: true,
    description: 'Cross-Site Scripting in Kotlin application',
    recommendation: `Escape HTML output properly:
// Ktor - use kotlinx.html safely
call.respondHtml {
    body {
        +userInput // Auto-escaped by kotlinx.html
    }
}

// Android WebView - sanitize content
webView.loadData(HtmlCompat.toHtml(content), "text/html", "UTF-8")`,
  },

  // Insecure Deserialization
  {
    cweId: 'CWE-502',
    name: 'Kotlin Insecure Deserialization',
    category: 'deserialization',
    sources: ['readObject', 'decodeFromString', 'readValue'],
    sinks: ['ObjectInputStream', 'Json.decodeFromString', 'objectMapper'],
    sanitizers: ['allowlist', 'type_validation'],
    patterns: KOTLIN_SECURITY_PATTERNS.insecureDeserialization.patterns,
    severity: 'critical',
    enabled: true,
    description: 'Insecure Deserialization in Kotlin',
    recommendation: `Use type-safe deserialization:
// Kotlinx Serialization with explicit type
@Serializable
data class User(val name: String, val email: String)
val user: User = Json.decodeFromString(jsonString)

// Never deserialize to Any or Object`,
  },

  // Hardcoded Credentials
  {
    cweId: 'CWE-798',
    name: 'Kotlin Hardcoded Credentials',
    category: 'credentials',
    sources: [],
    sinks: [],
    sanitizers: ['environment', 'secrets_manager', 'keystore'],
    patterns: KOTLIN_SECURITY_PATTERNS.hardcodedCredentials.patterns,
    severity: 'critical',
    enabled: true,
    description: 'Hardcoded credentials in Kotlin source code',
    recommendation: `Use secure credential storage:
// Environment variables
val apiKey = System.getenv("API_KEY")

// Android KeyStore
val keyStore = KeyStore.getInstance("AndroidKeyStore")

// Spring Boot application.yml (encrypted)
@Value("\${db.password}") lateinit var dbPassword: String`,
  },

  // Weak Cryptography
  {
    cweId: 'CWE-327',
    name: 'Kotlin Weak Cryptography',
    category: 'crypto',
    sources: [],
    sinks: ['MessageDigest', 'Cipher', 'SecretKeySpec'],
    sanitizers: ['SHA-256', 'SHA-512', 'AES/GCM'],
    patterns: KOTLIN_SECURITY_PATTERNS.weakCrypto.patterns,
    severity: 'high',
    enabled: true,
    description: 'Use of weak cryptographic algorithm',
    recommendation: `Use strong cryptographic algorithms:
// Hashing - use SHA-256 or better
MessageDigest.getInstance("SHA-256")

// Encryption - use AES-GCM
Cipher.getInstance("AES/GCM/NoPadding")

// Secure random
SecureRandom()`,
  },

  // Insecure TLS
  {
    cweId: 'CWE-295',
    name: 'Kotlin Insecure TLS',
    category: 'crypto',
    sources: [],
    sinks: ['TrustManager', 'HostnameVerifier', 'SSLContext'],
    sanitizers: ['certificate_pinning', 'default_trust_manager'],
    patterns: KOTLIN_SECURITY_PATTERNS.insecureTLS.patterns,
    severity: 'critical',
    enabled: true,
    description: 'Improper SSL/TLS Certificate Validation',
    recommendation: `Implement proper certificate validation:
// OkHttp certificate pinning
val client = OkHttpClient.Builder()
    .certificatePinner(CertificatePinner.Builder()
        .add("api.example.com", "sha256/AAAA...")
        .build())
    .build()

// Never disable hostname verification or trust all certificates`,
  },

  // Android WebView
  {
    cweId: 'CWE-749',
    name: 'Android Insecure WebView',
    category: 'mobile',
    sources: [],
    sinks: [
      'setJavaScriptEnabled',
      'addJavascriptInterface',
      'setAllowFileAccess',
    ],
    sanitizers: ['@JavascriptInterface', 'file_access_disabled'],
    patterns: KOTLIN_SECURITY_PATTERNS.insecureWebView.patterns,
    severity: 'high',
    enabled: true,
    description: 'Insecure Android WebView configuration',
    recommendation: `Secure WebView configuration:
webView.settings.apply {
    javaScriptEnabled = false // Only enable if necessary
    allowFileAccess = false
    allowFileAccessFromFileURLs = false
    allowUniversalAccessFromFileURLs = false
}

// If JavaScript needed, use @JavascriptInterface annotation
@JavascriptInterface
fun safeMethod(data: String): String { ... }`,
  },

  // Sensitive Logging
  {
    cweId: 'CWE-532',
    name: 'Kotlin Sensitive Logging',
    category: 'logging',
    sources: [],
    sinks: ['Log', 'logger', 'println'],
    sanitizers: ['masking', 'redact'],
    patterns: KOTLIN_SECURITY_PATTERNS.sensitiveLogs.patterns,
    severity: 'medium',
    enabled: true,
    description: 'Sensitive information logged',
    recommendation: `Mask sensitive data in logs:
// Never log passwords, tokens, or PII
Log.d(TAG, "User logged in: \${user.email.mask()}")

// Android - use ProGuard/R8 to strip logs in release
// Use a logging library with automatic redaction`,
  },
]

// ============================================================================
// KOTLIN TAINT SOURCES AND SINKS
// ============================================================================

/**
 * Kotlin-specific taint sources (untrusted data entry points)
 */
export const KOTLIN_TAINT_SOURCES = {
  // Ktor framework
  ktor: [
    'call.receive',
    'call.receiveText',
    'call.receiveChannel',
    'call.receiveMultipart',
    'call.parameters',
    'call.request.queryParameters',
    'call.request.headers',
    'call.request.cookies',
  ],

  // Spring Boot Kotlin
  springBoot: [
    '@RequestParam',
    '@PathVariable',
    '@RequestBody',
    '@RequestHeader',
    '@CookieValue',
    'request.getParameter',
  ],

  // Android
  android: [
    'intent.getStringExtra',
    'intent.getIntExtra',
    'intent.extras',
    'intent.data',
    'getSharedPreferences',
    'Environment.getExternalStorageDirectory',
    'ContentResolver.query',
  ],

  // General Kotlin
  general: [
    'System.getenv',
    'System.getProperty',
    'readLine',
    'BufferedReader.readLine',
    'File.readText',
    'URL.readText',
  ],
}

/**
 * Kotlin-specific taint sinks (dangerous operations)
 */
export const KOTLIN_TAINT_SINKS = {
  sql: [
    'executeQuery',
    'execute',
    'executeUpdate',
    'prepareStatement',
    'createStatement',
    'transaction',
    'exec',
  ],

  command: ['Runtime.exec', 'ProcessBuilder', 'Process.start'],

  file: [
    'File',
    'FileInputStream',
    'FileOutputStream',
    'Paths.get',
    'openFileInput',
    'openFileOutput',
  ],

  network: [
    'URL',
    'HttpURLConnection',
    'OkHttpClient',
    'HttpClient',
    'call.respondRedirect',
  ],

  html: [
    'respondHtml',
    'respondText',
    'loadData',
    'loadDataWithBaseURL',
    'evaluateJavascript',
  ],

  deserialization: [
    'ObjectInputStream.readObject',
    'Json.decodeFromString',
    'objectMapper.readValue',
    'Gson.fromJson',
  ],
}

// ============================================================================
// KOTLIN SANITIZERS
// ============================================================================

/**
 * Kotlin-specific sanitization functions
 */
export const KOTLIN_SANITIZERS = {
  sql: [
    'prepareStatement',
    'setString',
    'setInt',
    'setLong',
    'setDouble',
    // Exposed ORM
    'select',
    'insert',
    'update',
    'deleteWhere',
    // JPA/Hibernate
    'createQuery',
    'setParameter',
  ],

  html: [
    'escapeHtml',
    'HtmlCompat.toHtml',
    'TextUtils.htmlEncode',
    // kotlinx.html (auto-escapes)
    '+', // Unary plus in kotlinx.html
  ],

  path: [
    'canonicalPath',
    'canonicalFile',
    'normalize',
    'toRealPath',
    'startsWith',
  ],

  command: ['ProcessBuilder', 'listOf'], // Using array form is safer

  crypto: [
    'SecureRandom',
    'SHA-256',
    'SHA-384',
    'SHA-512',
    'AES/GCM',
    'AES/CBC/PKCS5Padding',
  ],
}

// ============================================================================
// KOTLIN REMEDIATION TEMPLATES
// ============================================================================

/**
 * Language-specific fix templates for Kotlin vulnerabilities
 */
export const KOTLIN_FIX_TEMPLATES = {
  'CWE-89': {
    ktor: `// Before (vulnerable)
transaction {
    exec("SELECT * FROM users WHERE name = '\$userInput'")
}

// After (secure with Exposed DSL)
transaction {
    Users.select { Users.name eq userInput }.forEach { ... }
}`,

    jdbc: `// Before (vulnerable)
connection.createStatement().executeQuery("SELECT * FROM users WHERE id = \$userId")

// After (secure with PreparedStatement)
connection.prepareStatement("SELECT * FROM users WHERE id = ?").apply {
    setInt(1, userId)
}.executeQuery()`,
  },

  'CWE-78': {
    default: `// Before (vulnerable)
Runtime.getRuntime().exec("ls \$userPath")

// After (secure)
val allowedPaths = setOf("/safe/path1", "/safe/path2")
if (userPath !in allowedPaths) throw SecurityException()
ProcessBuilder(listOf("ls", userPath)).start()`,
  },

  'CWE-22': {
    default: `// Before (vulnerable)
File(userInput).readText()

// After (secure)
val baseDir = File("/safe/base/dir").canonicalFile
val requestedFile = File(baseDir, userInput).canonicalFile
require(requestedFile.path.startsWith(baseDir.path)) { "Path traversal detected" }
requestedFile.readText()`,
  },

  'CWE-79': {
    ktor: `// Before (vulnerable)
call.respondText("<html><body>\$userInput</body></html>", ContentType.Text.Html)

// After (secure with kotlinx.html)
call.respondHtml {
    body {
        +userInput // Auto-escaped
    }
}`,

    android: `// Before (vulnerable)
webView.loadData(userContent, "text/html", "UTF-8")

// After (secure)
val sanitized = HtmlCompat.toHtml(Html.fromHtml(userContent, Html.FROM_HTML_MODE_LEGACY), HtmlCompat.TO_HTML_PARAGRAPH_LINES_CONSECUTIVE)
webView.loadData(sanitized, "text/html", "UTF-8")`,
  },

  'CWE-502': {
    default: `// Before (vulnerable)
val obj = ObjectInputStream(inputStream).readObject()

// After (secure with Kotlinx Serialization)
@Serializable
data class SafeData(val field: String)
val data: SafeData = Json.decodeFromString(jsonString)`,
  },

  'CWE-295': {
    okhttp: `// Before (vulnerable - trust all)
val unsafeClient = OkHttpClient.Builder()
    .hostnameVerifier { _, _ -> true }
    .build()

// After (secure with certificate pinning)
val secureClient = OkHttpClient.Builder()
    .certificatePinner(CertificatePinner.Builder()
        .add("api.example.com", "sha256/XXXXXXXXXXX=")
        .add("api.example.com", "sha256/YYYYYYYYYYY=")
        .build())
    .build()`,
  },

  'CWE-327': {
    default: `// Before (vulnerable)
val md = MessageDigest.getInstance("MD5")
val cipher = Cipher.getInstance("DES/ECB/PKCS5Padding")

// After (secure)
val md = MessageDigest.getInstance("SHA-256")
val cipher = Cipher.getInstance("AES/GCM/NoPadding")`,
  },
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

/**
 * Detect if code is Kotlin
 */
export function isKotlinCode(code: string, filePath?: string): boolean {
  // Check file extension
  if (
    filePath &&
    KOTLIN_EXTENSIONS.some((ext) => filePath.toLowerCase().endsWith(ext))
  ) {
    return true
  }

  // Check for Kotlin syntax patterns
  const kotlinIndicators = [
    /^package\s+[\w.]+/m,
    /fun\s+\w+\s*\(/,
    /val\s+\w+\s*[=:]/,
    /var\s+\w+\s*[=:]/,
    /class\s+\w+\s*(?:\(|:|\{)/,
    /object\s+\w+/,
    /data\s+class/,
    /sealed\s+class/,
    /companion\s+object/,
    /suspend\s+fun/,
    /inline\s+fun/,
    /:\s*\w+\?/, // Nullable type
  ]

  let matchCount = 0
  for (const pattern of kotlinIndicators) {
    if (pattern.test(code)) {
      matchCount++
      if (matchCount >= 2) return true
    }
  }

  return false
}

/**
 * Detect which Kotlin framework is being used
 */
export function detectKotlinFramework(code: string): string | null {
  for (const [framework, config] of Object.entries(KOTLIN_FRAMEWORK_PATTERNS)) {
    for (const pattern of config.patterns) {
      if (pattern.test(code)) {
        return config.name
      }
    }
  }
  return null
}

/**
 * Get remediation template for a specific CWE and framework
 */
export function getKotlinRemediation(
  cweId: string,
  framework?: string
): string | null {
  const templates =
    KOTLIN_FIX_TEMPLATES[cweId as keyof typeof KOTLIN_FIX_TEMPLATES]
  if (!templates) return null

  if (framework) {
    const frameworkKey = framework.toLowerCase().replace(/\s+/g, '')
    if (templates[frameworkKey as keyof typeof templates]) {
      return templates[frameworkKey as keyof typeof templates]
    }
  }

  // Return default template
  return (
    templates['default' as keyof typeof templates] ||
    Object.values(templates)[0]
  )
}
