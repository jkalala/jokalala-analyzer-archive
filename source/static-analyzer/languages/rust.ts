/**
 * Rust Language Support Module
 *
 * Comprehensive security analysis support for Rust including:
 * - Memory safety vulnerability patterns (despite Rust's safety guarantees)
 * - Unsafe code analysis
 * - Cryptographic security patterns
 * - Web framework patterns (Actix, Rocket, Axum, Warp)
 * - SQL injection patterns (Diesel, SQLx, Sea-ORM)
 * - Command injection and path traversal
 * - Deserialization vulnerabilities (Serde)
 * - FFI security patterns
 * - Async/await security concerns
 * - Language-aware remediation with idiomatic Rust fixes
 */

import { CWERule, Severity, EnhancedSecurityIssue, CodeLocation } from '../types'

// ============================================================================
// RUST LANGUAGE DEFINITION
// ============================================================================

export const RUST_EXTENSION = '.rs'
export const RUST_EXTENSIONS = ['.rs']
export const RUST_LANGUAGE_ID = 'rust'

/**
 * Rust file detection patterns
 */
export const RUST_FILE_PATTERNS = {
  mainFile: /fn\s+main\s*\(\s*\)/,
  libFile: /pub\s+mod\s+\w+/,
  rustStruct: /(?:pub\s+)?struct\s+\w+(?:<[^>]+>)?/,
  rustEnum: /(?:pub\s+)?enum\s+\w+/,
  rustTrait: /(?:pub\s+)?trait\s+\w+/,
  rustImpl: /impl(?:<[^>]+>)?\s+(?:\w+(?:<[^>]+>)?\s+for\s+)?\w+/,
  rustMacro: /macro_rules!\s+\w+/,
  asyncFn: /async\s+fn/,
  unsafeBlock: /unsafe\s*\{/,
  unsafeFn: /unsafe\s+fn/,
  derive: /#\[derive\([^\]]+\)\]/,
}

/**
 * Rust framework detection patterns
 */
export const RUST_FRAMEWORK_PATTERNS = {
  actix: {
    patterns: [
      /use\s+actix_web/,
      /#\[actix_web::main\]/,
      /#\[get\s*\(/,
      /#\[post\s*\(/,
      /HttpResponse::/,
      /web::(?:Json|Query|Path|Data)/,
    ],
    name: 'Actix Web',
  },
  rocket: {
    patterns: [
      /use\s+rocket/,
      /#\[rocket::main\]/,
      /#\[launch\]/,
      /#\[get\s*\(/,
      /#\[post\s*\(/,
      /rocket::serde::json::Json/,
    ],
    name: 'Rocket',
  },
  axum: {
    patterns: [
      /use\s+axum/,
      /axum::Router/,
      /axum::extract::/,
      /axum::response::/,
      /\.route\s*\(\s*["']/,
    ],
    name: 'Axum',
  },
  warp: {
    patterns: [
      /use\s+warp/,
      /warp::Filter/,
      /warp::path!/,
      /warp::reply/,
    ],
    name: 'Warp',
  },
  diesel: {
    patterns: [
      /use\s+diesel/,
      /#\[derive\([^)]*Queryable/,
      /diesel::prelude/,
      /\.filter\s*\(/,
      /\.select\s*\(/,
    ],
    name: 'Diesel (ORM)',
  },
  sqlx: {
    patterns: [
      /use\s+sqlx/,
      /sqlx::query!/,
      /sqlx::query_as!/,
      /PgPool|MySqlPool|SqlitePool/,
    ],
    name: 'SQLx',
  },
  seaorm: {
    patterns: [
      /use\s+sea_orm/,
      /sea_orm::entity/,
      /DeriveEntityModel/,
      /ActiveModel/,
    ],
    name: 'Sea-ORM',
  },
  tokio: {
    patterns: [
      /use\s+tokio/,
      /#\[tokio::main\]/,
      /tokio::spawn/,
      /tokio::select!/,
    ],
    name: 'Tokio',
  },
  serde: {
    patterns: [
      /use\s+serde/,
      /#\[derive\([^)]*(?:Serialize|Deserialize)/,
      /serde_json::/,
    ],
    name: 'Serde',
  },
}

// ============================================================================
// RUST SECURITY PATTERNS
// ============================================================================

/**
 * Rust-specific security vulnerability patterns
 */
export const RUST_SECURITY_PATTERNS = {
  // Unsafe code usage
  unsafeCode: {
    patterns: [
      // Unsafe blocks
      /unsafe\s*\{/gi,
      // Unsafe functions
      /unsafe\s+fn\s+\w+/gi,
      // Unsafe traits
      /unsafe\s+impl/gi,
      // Raw pointer dereferencing
      /\*(?:mut\s+|\s*)[\w:]+\s*(?:as\s+\*|\.\w+)/gi,
    ],
    severity: 'medium' as Severity,
    cweId: 'CWE-119',
    description: 'Unsafe code block - bypasses Rust safety guarantees',
  },

  // SQL Injection (raw queries)
  sqlInjection: {
    patterns: [
      // Raw SQL with format! or string concatenation
      /(?:execute|query|query_one|query_all)\s*\(\s*&?format!\s*\(/gi,
      // format!("SELECT ...") bound to a variable, then passed to the driver
      /format!\s*\(\s*"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b/gi,
      /"(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*"\s*\.to_string\(\)\s*\+/gi,
      /(?:execute|query)\s*\(\s*&?\(.*?\+.*?\)/gi,
      // sqlx::query with non-macro string
      /sqlx::query\s*\(\s*&?(?!r#)[^)]*\+/gi,
      // Diesel raw_sql with format
      /sql_query\s*\(\s*&?format!/gi,
      /diesel::sql_query\s*\(\s*&?format!/gi,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-89',
    description: 'SQL Injection - untrusted data in SQL query string',
  },

  // Command Injection
  commandInjection: {
    patterns: [
      // std::process::Command with format!
      /Command::new\s*\(\s*&?format!\s*\(/gi,
      /Command::new\s*\(\s*&?[^)]*\+/gi,
      // .arg() with format!
      /\.arg\s*\(\s*&?format!\s*\(/gi,
      /\.arg\s*\(\s*&?[^)]*\+/gi,
      // .arg(String::from("/data/") + filename) — one level of nested calls
      /\.arg\s*\((?:[^()]|\([^()]*\))*\+/gi,
      // shell execution
      /Command::new\s*\(\s*["'](?:sh|bash|cmd|powershell)["']\s*\)[\s\S]*?\.arg\s*\(\s*["']-c["']\s*\)[\s\S]*?\.arg\s*\(\s*&?(?:format!|[^)]*\+)/gi,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-78',
    description: 'Command Injection - untrusted data in shell command',
  },

  // Path Traversal
  pathTraversal: {
    patterns: [
      // File operations with user input
      /std::fs::(?:read_to_string|read|write|open|create|remove|copy)\s*\(\s*&?format!\s*\(/gi,
      /std::fs::(?:read_to_string|read|write|open|create|remove|copy)\s*\(\s*&?[^)]*\+/gi,
      /Path::new\s*\(\s*&?format!/gi,
      /PathBuf::from\s*\(\s*&?format!/gi,
      // tokio fs operations
      /tokio::fs::(?:read_to_string|read|write|open|create|remove|copy)\s*\(\s*&?format!/gi,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-22',
    description: 'Path Traversal - untrusted data in file path',
  },

  // Insecure Deserialization
  insecureDeserialization: {
    patterns: [
      // Deserializing arbitrary types
      /serde_json::from_(?:str|slice|reader)\s*::\s*<\s*(?:Value|Box<dyn|serde_json::Value)/gi,
      // Bincode without validation
      /bincode::deserialize\s*::\s*<\s*(?:Vec<u8>|Box<dyn)/gi,
      // Pickle equivalent (if used)
      /rmp_serde::from_(?:slice|read)/gi,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-502',
    description: 'Insecure Deserialization - arbitrary type deserialization',
  },

  // Hardcoded Credentials
  hardcodedCredentials: {
    patterns: [
      // Password/secret literals
      /(?:password|passwd|pwd|secret|api_key|apikey|token|auth_token)\s*(?::|=)\s*["'][^"']{8,}["']/gi,
      // const DB_PASSWORD: &str = "..." — type annotation between name and value
      /(?:password|passwd|pwd|secret|api_key|apikey|token|auth_token)\b[^;\n]{0,48}=\s*["'][^"']{8,}["']/gi,
      // Connection strings with credentials
      /(?:postgres|mysql|mongodb|redis):\/\/\w+:[^@]+@/gi,
      // AWS/API key patterns
      /(?:AKIA|aws_access_key_id)\s*(?::|=)\s*["'][A-Z0-9]{16,}["']/gi,
      // Private keys
      /-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----/gi,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-798',
    description: 'Hardcoded Credentials in source code',
  },

  // Weak Cryptography
  weakCrypto: {
    patterns: [
      // MD5 usage
      /md5::(?:Md5|compute|digest)/gi,
      /use\s+md5/gi,
      // SHA1 usage
      /sha1::(?:Sha1|digest)/gi,
      /use\s+sha1(?!_)/gi,
      // RC4/DES
      /(?:rc4|des)::(?:Rc4|Des)/gi,
      // Weak random (not cryptographically secure)
      /rand::thread_rng\(\)(?![\s\S]*?use\s+rand::rngs::OsRng)/gi,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-327',
    description: 'Use of weak or broken cryptographic algorithm',
  },

  // Insecure TLS/SSL
  insecureTLS: {
    patterns: [
      // Disabled certificate verification
      /danger_accept_invalid_certs\s*\(\s*true\s*\)/gi,
      /danger_accept_invalid_hostnames\s*\(\s*true\s*\)/gi,
      // Custom verifier that always accepts
      /ServerCertVerifier[\s\S]*?fn\s+verify_server_cert[\s\S]*?Ok\s*\(\s*ServerCertVerified::assertion\s*\(\s*\)\s*\)/gi,
      // TLS 1.0/1.1
      /TlsVersion::(?:TLS_1_0|TLS_1_1)/gi,
      /min_protocol_version.*?Tls10/gi,
    ],
    severity: 'critical' as Severity,
    cweId: 'CWE-295',
    description: 'Improper Certificate Validation - TLS bypass',
  },

  // Integer Overflow (in unsafe contexts)
  integerOverflow: {
    patterns: [
      // Unchecked arithmetic in unsafe
      /unsafe\s*\{[\s\S]*?(?:\+|\*|-)\s*(?!\.\s*(?:checked_|saturating_|wrapping_|overflowing_))/gi,
      // as casts that could truncate
      /as\s+(?:u8|u16|i8|i16)\b/gi,
    ],
    severity: 'medium' as Severity,
    cweId: 'CWE-190',
    description: 'Potential Integer Overflow - unchecked arithmetic',
  },

  // Memory Safety (FFI)
  ffiSafety: {
    patterns: [
      // Raw pointer from FFI
      /extern\s+"C"\s*\{[\s\S]*?\*(?:mut|const)\s+/gi,
      // CString without null check
      /CString::new\s*\([^)]+\)\.unwrap\(\)/gi,
      // Transmute usage
      /std::mem::transmute(?:_copy)?\s*[(<:]/gi,
      // forget() which can cause memory leaks
      /std::mem::forget\s*\(/gi,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-416',
    description: 'FFI Safety - potential memory safety issues at FFI boundary',
  },

  // Panic in Production
  panicInProduction: {
    patterns: [
      // unwrap() on Result/Option (potential panic)
      /\.unwrap\(\)/gi,
      // expect() with generic message
      /\.expect\s*\(\s*["'][^"']*["']\s*\)/gi,
      // panic! macro
      /panic!\s*\(/gi,
      // unreachable! in reachable code
      /unreachable!\s*\(/gi,
      // todo! in production
      /todo!\s*\(/gi,
      // Array index without bounds check
      /\[\s*\w+\s*\](?!\s*\.get)/gi,
    ],
    severity: 'medium' as Severity,
    cweId: 'CWE-248',
    description: 'Potential panic - unhandled error or assertion',
  },

  // Race Conditions
  raceConditions: {
    patterns: [
      // Mutable static without synchronization
      /static\s+mut\s+\w+/gi,
      // Rc in multithreaded context
      /Rc<[\s\S]*?>[\s\S]*?(?:spawn|thread|tokio)/gi,
      // RefCell across threads
      /RefCell<[\s\S]*?>[\s\S]*?(?:spawn|thread|tokio)/gi,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-362',
    description: 'Race Condition - unsafe concurrent access',
  },

  // Sensitive Data Exposure in Logs
  sensitiveLogging: {
    patterns: [
      // Logging sensitive fields
      /(?:log|tracing)::(?:info|debug|warn|error)!\s*\([^)]*(?:password|token|secret|api_key|credential)/gi,
      /println!\s*\([^)]*(?:password|token|secret|api_key|credential)/gi,
      // Debug trait on sensitive structs
      /#\[derive\([^)]*Debug[^)]*\)\][\s\S]*?(?:password|secret|token|key)\s*:/gi,
    ],
    severity: 'medium' as Severity,
    cweId: 'CWE-532',
    description: 'Sensitive Information in Logs',
  },

  // Regex DoS
  regexDos: {
    patterns: [
      // Nested quantifiers
      /Regex::new\s*\(\s*r?["'][^"']*\([^)]*[+*]\)[^"']*[+*][^"']*["']\s*\)/gi,
      // Exponential backtracking patterns
      /Regex::new\s*\(\s*r?["'][^"']*(?:\.\*){2,}[^"']*["']\s*\)/gi,
    ],
    severity: 'medium' as Severity,
    cweId: 'CWE-1333',
    description: 'Regular Expression Denial of Service (ReDoS)',
  },

  // SSRF
  ssrf: {
    patterns: [
      // HTTP client with user-controlled URL
      /(?:reqwest|hyper|surf)::(?:get|post|Client)[\s\S]*?\(\s*&?(?:format!|[^)]*\+)/gi,
      // URL parsing with user input
      /Url::parse\s*\(\s*&?(?:format!|[^)]*\+)/gi,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-918',
    description: 'Server-Side Request Forgery (SSRF)',
  },

  // XSS in Web Frameworks
  xss: {
    patterns: [
      // Direct HTML response with user data
      /HttpResponse::Ok\(\)\.body\s*\(\s*format!/gi,
      /Html\s*\(\s*format!/gi,
      // Actix web html response
      /\.content_type\s*\(\s*["']text\/html["']\s*\)[\s\S]*?\.body\s*\(\s*format!/gi,
    ],
    severity: 'high' as Severity,
    cweId: 'CWE-79',
    description: 'Cross-Site Scripting (XSS) - unescaped user input in HTML',
  },
}

// ============================================================================
// RUST CWE RULES
// ============================================================================

/**
 * Rust-specific CWE detection rules
 */
export const RUST_CWE_RULES: CWERule[] = [
  // Unsafe Code
  {
    cweId: 'CWE-119',
    name: 'Rust Unsafe Code',
    category: 'memory',
    sources: [],
    sinks: ['unsafe'],
    sanitizers: [],
    patterns: RUST_SECURITY_PATTERNS.unsafeCode.patterns,
    severity: 'medium',
    enabled: true,
    description: 'Unsafe code block bypasses Rust memory safety guarantees',
    recommendation: `Minimize unsafe code usage:
// Prefer safe alternatives
let slice = &vec[..]; // Safe slice

// If unsafe is necessary, document invariants
/// SAFETY: ptr is guaranteed to be valid and aligned
unsafe {
    *ptr = value;
}

// Use safe abstractions
use std::cell::UnsafeCell; // For interior mutability
use std::sync::atomic::*;   // For atomic operations`,
  },

  // SQL Injection
  {
    cweId: 'CWE-89',
    name: 'Rust SQL Injection',
    category: 'injection',
    sources: ['Path', 'Query', 'Json', 'Form', 'request'],
    sinks: ['query', 'execute', 'sql_query'],
    sanitizers: ['query!', 'query_as!', 'bind', 'filter', 'eq'],
    patterns: RUST_SECURITY_PATTERNS.sqlInjection.patterns,
    severity: 'critical',
    enabled: true,
    description: 'SQL Injection vulnerability in Rust application',
    recommendation: `Use parameterized queries:
// SQLx with compile-time checked macros (BEST)
let user = sqlx::query_as!(User,
    "SELECT * FROM users WHERE id = $1",
    user_id
).fetch_one(&pool).await?;

// Diesel ORM (safe by design)
users.filter(id.eq(user_id)).first::<User>(&conn)?;

// SQLx runtime query with bind
sqlx::query("SELECT * FROM users WHERE id = $1")
    .bind(user_id)
    .fetch_one(&pool).await?;`,
  },

  // Command Injection
  {
    cweId: 'CWE-78',
    name: 'Rust Command Injection',
    category: 'injection',
    sources: ['Path', 'Query', 'Json', 'args'],
    sinks: ['Command::new', 'arg', 'args'],
    sanitizers: ['allowlist', 'escape_shell'],
    patterns: RUST_SECURITY_PATTERNS.commandInjection.patterns,
    severity: 'critical',
    enabled: true,
    description: 'OS Command Injection in Rust application',
    recommendation: `Use Command with separate arguments:
// WRONG - command injection possible
Command::new("sh")
    .arg("-c")
    .arg(format!("echo {}", user_input)) // Vulnerable!

// CORRECT - use arguments array
Command::new("echo")
    .arg(&sanitized_input) // Each arg is separate
    .output()?;

// Validate against allowlist
let allowed = ["list", "status", "info"];
if !allowed.contains(&cmd.as_str()) {
    return Err(SecurityError::InvalidCommand);
}`,
  },

  // Path Traversal
  {
    cweId: 'CWE-22',
    name: 'Rust Path Traversal',
    category: 'path_traversal',
    sources: ['Path', 'Query', 'args'],
    sinks: ['std::fs', 'tokio::fs', 'Path::new', 'PathBuf'],
    sanitizers: ['canonicalize', 'starts_with', 'strip_prefix'],
    patterns: RUST_SECURITY_PATTERNS.pathTraversal.patterns,
    severity: 'high',
    enabled: true,
    description: 'Path Traversal vulnerability',
    recommendation: `Validate and canonicalize paths:
use std::path::{Path, PathBuf};

fn safe_path(base: &Path, user_input: &str) -> Result<PathBuf, Error> {
    let base = base.canonicalize()?;
    let requested = base.join(user_input).canonicalize()?;

    // Ensure path is within base directory
    if !requested.starts_with(&base) {
        return Err(Error::PathTraversal);
    }

    Ok(requested)
}`,
  },

  // Insecure Deserialization
  {
    cweId: 'CWE-502',
    name: 'Rust Insecure Deserialization',
    category: 'deserialization',
    sources: ['request.body', 'read'],
    sinks: ['from_str', 'from_slice', 'deserialize'],
    sanitizers: ['validate', 'typed deserialization'],
    patterns: RUST_SECURITY_PATTERNS.insecureDeserialization.patterns,
    severity: 'high',
    enabled: true,
    description: 'Insecure Deserialization in Rust',
    recommendation: `Use strongly-typed deserialization:
// Define explicit types
#[derive(Deserialize)]
struct UserInput {
    name: String,
    age: u32,
}

// Type-safe deserialization
let user: UserInput = serde_json::from_str(&json_str)?;

// Add validation
impl UserInput {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.name.len() > 100 {
            return Err(ValidationError::NameTooLong);
        }
        Ok(())
    }
}`,
  },

  // Hardcoded Credentials
  {
    cweId: 'CWE-798',
    name: 'Rust Hardcoded Credentials',
    category: 'credentials',
    sources: [],
    sinks: [],
    sanitizers: ['env::var', 'config', 'secrets'],
    patterns: RUST_SECURITY_PATTERNS.hardcodedCredentials.patterns,
    severity: 'critical',
    enabled: true,
    description: 'Hardcoded credentials in Rust source code',
    recommendation: `Use environment variables or secret management:
// Environment variables
let api_key = std::env::var("API_KEY")
    .expect("API_KEY must be set");

// Config crate with environment override
use config::Config;
let settings = Config::builder()
    .add_source(config::File::with_name("config"))
    .add_source(config::Environment::with_prefix("APP"))
    .build()?;

// Use secret management services
// AWS Secrets Manager, HashiCorp Vault, etc.`,
  },

  // Weak Cryptography
  {
    cweId: 'CWE-327',
    name: 'Rust Weak Cryptography',
    category: 'crypto',
    sources: [],
    sinks: ['md5', 'sha1', 'rc4', 'des'],
    sanitizers: ['sha2', 'sha3', 'blake2', 'aes-gcm'],
    patterns: RUST_SECURITY_PATTERNS.weakCrypto.patterns,
    severity: 'high',
    enabled: true,
    description: 'Use of weak cryptographic algorithm',
    recommendation: `Use strong cryptographic algorithms:
// Hashing - use SHA-256 or better
use sha2::{Sha256, Digest};
let hash = Sha256::digest(data);

// Password hashing - use Argon2
use argon2::{Argon2, PasswordHasher};
let salt = SaltString::generate(&mut OsRng);
let hash = Argon2::default().hash_password(password, &salt)?;

// Encryption - use AES-GCM
use aes_gcm::{Aes256Gcm, KeyInit};
let cipher = Aes256Gcm::new(&key);

// Secure random - use OsRng
use rand::rngs::OsRng;
let random_bytes: [u8; 32] = OsRng.gen();`,
  },

  // Insecure TLS
  {
    cweId: 'CWE-295',
    name: 'Rust Insecure TLS',
    category: 'crypto',
    sources: [],
    sinks: ['danger_accept_invalid_certs', 'danger_accept_invalid_hostnames'],
    sanitizers: ['rustls', 'native-tls with defaults'],
    patterns: RUST_SECURITY_PATTERNS.insecureTLS.patterns,
    severity: 'critical',
    enabled: true,
    description: 'Improper Certificate Validation',
    recommendation: `Use secure TLS configuration:
// reqwest with proper TLS
let client = reqwest::Client::builder()
    .use_rustls_tls()
    .min_tls_version(reqwest::tls::Version::TLS_1_2)
    // Only disable for development, NEVER in production
    // .danger_accept_invalid_certs(true) // DO NOT USE
    .build()?;

// Certificate pinning
use reqwest::Certificate;
let cert = Certificate::from_pem(&pem_bytes)?;
let client = reqwest::Client::builder()
    .add_root_certificate(cert)
    .build()?;`,
  },

  // Race Conditions
  {
    cweId: 'CWE-362',
    name: 'Rust Race Condition',
    category: 'memory',
    sources: [],
    sinks: ['static mut', 'Rc', 'RefCell'],
    sanitizers: ['Mutex', 'RwLock', 'Arc', 'Atomic'],
    patterns: RUST_SECURITY_PATTERNS.raceConditions.patterns,
    severity: 'high',
    enabled: true,
    description: 'Potential race condition in concurrent code',
    recommendation: `Use thread-safe types:
// Instead of static mut
use std::sync::OnceLock;
static CONFIG: OnceLock<Config> = OnceLock::new();

// Instead of Rc for shared ownership across threads
use std::sync::Arc;
let shared = Arc::new(data);

// Instead of RefCell for interior mutability across threads
use std::sync::Mutex;
let shared = Arc::new(Mutex::new(data));

// For simple values, use atomics
use std::sync::atomic::{AtomicUsize, Ordering};
static COUNTER: AtomicUsize = AtomicUsize::new(0);`,
  },

  // Panic Handling
  {
    cweId: 'CWE-248',
    name: 'Rust Uncontrolled Panic',
    category: 'code_quality',
    sources: [],
    sinks: ['unwrap', 'expect', 'panic!', 'unreachable!'],
    sanitizers: ['?', 'ok_or', 'unwrap_or', 'match', 'if let'],
    patterns: RUST_SECURITY_PATTERNS.panicInProduction.patterns,
    severity: 'medium',
    enabled: true,
    description: 'Potential panic in production code',
    recommendation: `Handle errors gracefully:
// Instead of .unwrap()
let value = result.unwrap_or_default();
let value = result.unwrap_or_else(|_| default_value());

// Use ? operator for propagation
fn process() -> Result<Value, Error> {
    let data = fetch_data()?;
    Ok(data)
}

// Pattern matching
match result {
    Ok(v) => process(v),
    Err(e) => handle_error(e),
}

// For index access, use .get()
let item = vec.get(index).ok_or(Error::IndexOutOfBounds)?;`,
  },

  // FFI Safety
  {
    cweId: 'CWE-416',
    name: 'Rust FFI Safety',
    category: 'memory',
    sources: ['extern "C"', 'CString', 'CStr'],
    sinks: ['transmute', 'forget', 'from_raw'],
    sanitizers: ['into_raw', 'as_ptr', 'ManuallyDrop'],
    patterns: RUST_SECURITY_PATTERNS.ffiSafety.patterns,
    severity: 'high',
    enabled: true,
    description: 'FFI boundary safety issue',
    recommendation: `Use safe FFI patterns:
use std::ffi::{CString, CStr};

// Safe CString creation
let c_string = CString::new(rust_string)
    .map_err(|_| Error::NullInString)?;

// Use as_ptr for temporary pointer
let ptr = c_string.as_ptr();
// c_string must stay alive while ptr is used!

// For callbacks, use Box::into_raw/from_raw
let boxed = Box::new(callback);
let raw = Box::into_raw(boxed);
// Later, to reclaim:
let _boxed = unsafe { Box::from_raw(raw) };

// Prefer bindgen for FFI bindings`,
  },

  // Sensitive Logging
  {
    cweId: 'CWE-532',
    name: 'Rust Sensitive Logging',
    category: 'logging',
    sources: [],
    sinks: ['log', 'tracing', 'println', 'eprintln'],
    sanitizers: ['redact', 'mask'],
    patterns: RUST_SECURITY_PATTERNS.sensitiveLogging.patterns,
    severity: 'medium',
    enabled: true,
    description: 'Sensitive information in logs',
    recommendation: `Redact sensitive data:
// Custom Debug impl that hides secrets
struct ApiKey(String);

impl std::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ApiKey([REDACTED])")
    }
}

// Or use secrecy crate
use secrecy::{Secret, ExposeSecret};
let password: Secret<String> = Secret::new(pw);
// Only expose when absolutely needed
let raw = password.expose_secret();`,
  },

  // SSRF
  {
    cweId: 'CWE-918',
    name: 'Rust SSRF',
    category: 'network',
    sources: ['Path', 'Query', 'Json'],
    sinks: ['reqwest', 'hyper', 'surf', 'Url::parse'],
    sanitizers: ['url_allowlist', 'validate_url'],
    patterns: RUST_SECURITY_PATTERNS.ssrf.patterns,
    severity: 'high',
    enabled: true,
    description: 'Server-Side Request Forgery',
    recommendation: `Validate URLs against allowlist:
use url::Url;

fn validate_url(input: &str) -> Result<Url, Error> {
    let url = Url::parse(input)?;

    // Only allow HTTPS
    if url.scheme() != "https" {
        return Err(Error::InvalidScheme);
    }

    // Check against allowlist
    let allowed_hosts = ["api.trusted.com", "cdn.trusted.com"];
    match url.host_str() {
        Some(host) if allowed_hosts.contains(&host) => Ok(url),
        _ => Err(Error::HostNotAllowed),
    }
}`,
  },

  // XSS
  {
    cweId: 'CWE-79',
    name: 'Rust XSS',
    category: 'xss',
    sources: ['Path', 'Query', 'Form', 'Json'],
    sinks: ['Html', 'body', 'content_type("text/html")'],
    sanitizers: ['html_escape', 'askama', 'tera', 'maud'],
    patterns: RUST_SECURITY_PATTERNS.xss.patterns,
    severity: 'high',
    enabled: true,
    description: 'Cross-Site Scripting (XSS)',
    recommendation: `Use templating engines with auto-escaping:
// Askama (compile-time templates, auto-escape)
#[derive(Template)]
#[template(path = "user.html")]
struct UserTemplate<'a> {
    name: &'a str, // Auto-escaped
}

// Maud (type-safe HTML)
use maud::{html, Markup};
fn page(name: &str) -> Markup {
    html! {
        p { (name) } // Auto-escaped
    }
}

// Manual escaping
use html_escape::encode_text;
let safe = encode_text(&user_input);`,
  },
]

// ============================================================================
// RUST TAINT SOURCES AND SINKS
// ============================================================================

/**
 * Rust-specific taint sources
 */
export const RUST_TAINT_SOURCES = {
  actix: [
    'web::Path',
    'web::Query',
    'web::Json',
    'web::Form',
    'HttpRequest::headers',
    'HttpRequest::cookies',
    'HttpRequest::query_string',
    'HttpRequest::uri',
  ],
  rocket: [
    'rocket::form::Form',
    'rocket::serde::json::Json',
    'Request::uri',
    'Request::headers',
    'Request::cookies',
  ],
  axum: [
    'axum::extract::Path',
    'axum::extract::Query',
    'axum::extract::Json',
    'axum::extract::Form',
    'axum::extract::RawBody',
  ],
  warp: [
    'warp::path::param',
    'warp::query',
    'warp::body::json',
    'warp::header',
  ],
  general: [
    'std::env::args',
    'std::env::var',
    'std::io::stdin',
    'std::fs::read_to_string',
    'tokio::fs::read_to_string',
  ],
}

/**
 * Rust-specific taint sinks
 */
export const RUST_TAINT_SINKS = {
  sql: [
    'query',
    'query_one',
    'query_all',
    'execute',
    'sql_query',
    'SqlQuery::new',
  ],
  command: [
    'Command::new',
    'Command::arg',
    'Command::args',
    'std::process::Command',
  ],
  file: [
    'std::fs::read',
    'std::fs::write',
    'std::fs::remove_file',
    'std::fs::create_dir',
    'tokio::fs::read',
    'tokio::fs::write',
    'std::fs::File::open',
    'std::fs::File::create',
  ],
  network: [
    'reqwest::get',
    'reqwest::Client::get',
    'hyper::Client::get',
    'surf::get',
  ],
  html: [
    'HttpResponse::body',
    'Html::new',
    'format!', // When used in HTML context
  ],
}

// ============================================================================
// RUST SANITIZERS
// ============================================================================

/**
 * Rust-specific sanitization patterns
 */
export const RUST_SANITIZERS = {
  sql: [
    'sqlx::query!',
    'sqlx::query_as!',
    '.bind(',
    'diesel::dsl',
    'filter(',
    '.eq(',
    'sea_orm::Condition',
  ],
  html: [
    'html_escape::encode_text',
    'html_escape::encode_safe',
    'askama::Template',
    'maud::html!',
    'tera::Tera',
  ],
  path: [
    '.canonicalize()',
    '.starts_with(',
    'strip_prefix',
    'Path::is_absolute',
  ],
  command: [
    // Using argument arrays instead of shell strings
    '.args(&[',
    '.args(vec![',
  ],
  crypto: [
    'sha2::',
    'sha3::',
    'blake2::',
    'aes_gcm::',
    'ring::',
    'argon2::',
    'rand::rngs::OsRng',
  ],
}

// ============================================================================
// RUST FIX TEMPLATES
// ============================================================================

/**
 * Language-specific fix templates for Rust vulnerabilities
 */
export const RUST_FIX_TEMPLATES = {
  'CWE-89': {
    sqlx: `// Before (vulnerable)
let query = format!("SELECT * FROM users WHERE id = {}", user_id);
sqlx::query(&query).fetch_one(&pool).await?;

// After (secure with compile-time macro)
sqlx::query_as!(User, "SELECT * FROM users WHERE id = $1", user_id)
    .fetch_one(&pool)
    .await?;`,

    diesel: `// Before (vulnerable)
diesel::sql_query(format!("SELECT * FROM users WHERE name = '{}'", name))

// After (secure with Diesel DSL)
use schema::users::dsl::*;
users.filter(name.eq(&user_name)).first::<User>(&conn)?;`,
  },

  'CWE-78': {
    default: `// Before (vulnerable)
Command::new("sh")
    .arg("-c")
    .arg(format!("process {}", user_input))
    .output()?;

// After (secure)
Command::new("process")
    .arg(&validated_input)  // Each argument separate
    .output()?;`,
  },

  'CWE-22': {
    default: `// Before (vulnerable)
let path = PathBuf::from(format!("/data/{}", user_input));
std::fs::read_to_string(path)?;

// After (secure)
fn safe_read(base: &Path, filename: &str) -> Result<String, Error> {
    let base = base.canonicalize()?;
    let full_path = base.join(filename).canonicalize()?;

    if !full_path.starts_with(&base) {
        return Err(Error::PathTraversal);
    }

    Ok(std::fs::read_to_string(full_path)?)
}`,
  },

  'CWE-327': {
    default: `// Before (vulnerable)
use md5;
let hash = md5::compute(data);

// After (secure)
use sha2::{Sha256, Digest};
let hash = Sha256::digest(data);

// For passwords:
use argon2::{Argon2, PasswordHasher};
let salt = SaltString::generate(&mut OsRng);
let hash = Argon2::default().hash_password(password, &salt)?;`,
  },

  'CWE-248': {
    default: `// Before (may panic)
let value = result.unwrap();
let item = vec[index];

// After (graceful handling)
let value = result.unwrap_or_default();
let value = result?;  // Propagate error
let item = vec.get(index).ok_or(Error::NotFound)?;`,
  },

  'CWE-295': {
    reqwest: `// Before (insecure - NEVER use in production)
let client = reqwest::Client::builder()
    .danger_accept_invalid_certs(true)
    .build()?;

// After (secure)
let client = reqwest::Client::builder()
    .use_rustls_tls()
    .min_tls_version(reqwest::tls::Version::TLS_1_2)
    .build()?;`,
  },
}

// ============================================================================
// ENHANCED ERROR MESSAGES
// ============================================================================

/**
 * Enhanced error message generator for Rust vulnerabilities
 */
export interface RustErrorContext {
  cweId: string
  pattern: string
  line: number
  column: number
  codeSnippet: string
  framework?: string
}

/**
 * Generate enhanced error message with context and suggestions
 */
export function generateRustErrorMessage(context: RustErrorContext): EnhancedSecurityIssue {
  const rule = RUST_CWE_RULES.find(r => r.cweId === context.cweId)

  if (!rule) {
    return {
      severity: 'medium',
      line: context.line,
      column: context.column,
      description: `Security issue detected: ${context.pattern}`,
      cweId: context.cweId,
    }
  }

  // Get framework-specific fix if available
  const fixes = RUST_FIX_TEMPLATES[context.cweId as keyof typeof RUST_FIX_TEMPLATES]
  let fixExample = ''
  if (fixes) {
    const fixesObj = fixes as Record<string, string>
    if (context.framework && fixesObj[context.framework.toLowerCase()]) {
      fixExample = fixesObj[context.framework.toLowerCase()]
    } else if (fixesObj['default']) {
      fixExample = fixesObj['default']
    } else {
      fixExample = Object.values(fixesObj)[0]
    }
  }

  // Build detailed message
  const message = buildDetailedMessage(rule, context)

  return {
    severity: rule.severity,
    line: context.line,
    column: context.column,
    description: rule.description || '',
    message: message.summary,
    cweId: rule.cweId,
    title: rule.name,
    category: rule.category,
    codeSnippet: context.codeSnippet,
    recommendation: rule.recommendation,
    fix: fixExample,
    framework: context.framework,
    confidence: calculateConfidence(context),
    reasoning: message.reasoning,
    additionalInfo: {
      sources: rule.sources,
      sinks: rule.sinks,
      sanitizers: rule.sanitizers,
      owaspMapping: getOwaspMapping(rule.cweId),
    },
  }
}

function buildDetailedMessage(rule: CWERule, context: RustErrorContext): { summary: string; reasoning: string[] } {
  const reasoning: string[] = []

  // Add pattern-specific reasoning
  if (context.pattern.includes('unsafe')) {
    reasoning.push('Unsafe blocks bypass Rust\'s memory safety guarantees')
    reasoning.push('Consider if there\'s a safe alternative or document safety invariants')
  } else if (context.pattern.includes('unwrap')) {
    reasoning.push('Using .unwrap() can cause panics if the Result/Option is Err/None')
    reasoning.push('In production code, prefer error handling with ? or match')
  } else if (context.pattern.includes('format!')) {
    reasoning.push('String formatting with user input can lead to injection vulnerabilities')
    reasoning.push('Use parameterized APIs instead of string interpolation')
  }

  // Framework-specific reasoning
  if (context.framework) {
    reasoning.push(`Detected ${context.framework} framework - using framework-specific recommendations`)
  }

  const summary = `[${rule.cweId}] ${rule.name}: ${rule.description}`

  return { summary, reasoning }
}

function calculateConfidence(context: RustErrorContext): number {
  let confidence = 0.7 // Base confidence

  // Increase confidence for clear vulnerability patterns
  if (context.pattern.includes('danger_accept_invalid')) confidence = 0.95
  if (context.pattern.includes('password') && context.pattern.includes('=')) confidence = 0.9
  if (context.pattern.includes('format!') && context.pattern.includes('query')) confidence = 0.85

  // Decrease confidence for patterns that might be false positives
  if (context.pattern.includes('unwrap')) confidence = 0.6 // May be intentional in tests
  if (context.pattern.includes('unsafe')) confidence = 0.65 // May be necessary

  return Math.min(confidence, 0.99)
}

function getOwaspMapping(cweId: string): string | undefined {
  const mappings: Record<string, string> = {
    'CWE-89': 'A03:2021 - Injection',
    'CWE-78': 'A03:2021 - Injection',
    'CWE-79': 'A03:2021 - Injection',
    'CWE-22': 'A01:2021 - Broken Access Control',
    'CWE-502': 'A08:2021 - Software and Data Integrity Failures',
    'CWE-798': 'A07:2021 - Identification and Authentication Failures',
    'CWE-327': 'A02:2021 - Cryptographic Failures',
    'CWE-295': 'A02:2021 - Cryptographic Failures',
    'CWE-362': 'A04:2021 - Insecure Design',
    'CWE-918': 'A10:2021 - Server-Side Request Forgery',
  }
  return mappings[cweId]
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

/**
 * Detect if code is Rust
 */
export function isRustCode(code: string, filePath?: string): boolean {
  // Check file extension
  if (filePath && RUST_EXTENSIONS.some(ext => filePath.toLowerCase().endsWith(ext))) {
    return true
  }

  // Check for Rust syntax patterns
  const rustIndicators = [
    /^\s*use\s+(?:std|crate|super|self)::/m,
    /fn\s+\w+\s*(?:<[^>]+>)?\s*\([^)]*\)\s*(?:->\s*[^{]+)?\s*\{/,
    /let\s+(?:mut\s+)?\w+(?:\s*:\s*[^=]+)?\s*=/,
    /impl(?:<[^>]+>)?\s+(?:\w+(?:<[^>]+>)?\s+for\s+)?\w+/,
    /pub\s+(?:struct|enum|trait|fn|mod|type|const|static)\s+/,
    /match\s+\w+\s*\{/,
    /(?:Ok|Err|Some|None)\s*\(/,
    /#\[derive\([^\]]+\)\]/,
    /->(?:&|\s*impl|\s*dyn|\s*Result|\s*Option)/,
    /&(?:mut\s+)?(?:'[\w]+\s+)?\w+/,
  ]

  let matchCount = 0
  for (const pattern of rustIndicators) {
    if (pattern.test(code)) {
      matchCount++
      if (matchCount >= 3) return true
    }
  }

  return false
}

/**
 * Detect which Rust framework is being used
 */
export function detectRustFramework(code: string): string | null {
  for (const [, config] of Object.entries(RUST_FRAMEWORK_PATTERNS)) {
    let matchCount = 0
    for (const pattern of config.patterns) {
      if (pattern.test(code)) {
        matchCount++
        if (matchCount >= 2) return config.name
      }
    }
  }
  return null
}

/**
 * Get remediation template for a specific CWE and framework
 */
export function getRustRemediation(cweId: string, framework?: string): string | null {
  const templates = RUST_FIX_TEMPLATES[cweId as keyof typeof RUST_FIX_TEMPLATES]
  if (!templates) return null

  const templatesObj = templates as Record<string, string>

  if (framework) {
    const frameworkKey = framework.toLowerCase().replace(/[^a-z]/g, '')
    if (templatesObj[frameworkKey]) {
      return templatesObj[frameworkKey]
    }
  }

  // Return default template
  return templatesObj['default'] || Object.values(templatesObj)[0]
}

/**
 * Analyze Rust code for security vulnerabilities
 */
export function analyzeRustSecurity(code: string, _filePath?: string): EnhancedSecurityIssue[] {
  const issues: EnhancedSecurityIssue[] = []
  const framework = detectRustFramework(code)
  const lines = code.split('\n')

  for (const [_patternName, config] of Object.entries(RUST_SECURITY_PATTERNS)) {
    for (const pattern of config.patterns) {
      // Reset regex lastIndex for global patterns
      if (pattern.global) {
        pattern.lastIndex = 0
      }

      let match: RegExpExecArray | null
      const regex = new RegExp(pattern.source, pattern.flags)

      while ((match = regex.exec(code)) !== null) {
        // Calculate line number
        const upToMatch = code.substring(0, match.index)
        const lineNumber = upToMatch.split('\n').length
        const column = match.index - upToMatch.lastIndexOf('\n')

        // Get code snippet (3 lines of context)
        const startLine = Math.max(0, lineNumber - 2)
        const endLine = Math.min(lines.length, lineNumber + 2)
        const snippet = lines.slice(startLine, endLine).join('\n')

        const issue = generateRustErrorMessage({
          cweId: config.cweId,
          pattern: match[0],
          line: lineNumber,
          column,
          codeSnippet: snippet,
          framework: framework || undefined,
        })

        issues.push(issue)

        // Prevent infinite loops for non-global regexes
        if (!pattern.global) break
      }
    }
  }

  return issues
}

/**
 * Get Rust-specific context for a location in code
 */
export function getRustContext(code: string, location: CodeLocation): {
  inUnsafe: boolean
  inAsync: boolean
  framework: string | null
  nearbyPatterns: string[]
} {
  const lines = code.split('\n')
  const contextLines = lines.slice(
    Math.max(0, location.line - 10),
    Math.min(lines.length, location.line + 5)
  ).join('\n')

  return {
    inUnsafe: /unsafe\s*\{/.test(contextLines),
    inAsync: /async\s+(?:fn|move|\{)/.test(contextLines),
    framework: detectRustFramework(code),
    nearbyPatterns: detectNearbyPatterns(contextLines),
  }
}

function detectNearbyPatterns(code: string): string[] {
  const patterns: string[] = []

  if (/\.unwrap\(\)/.test(code)) patterns.push('unwrap usage')
  if (/unsafe\s*\{/.test(code)) patterns.push('unsafe block')
  if (/extern\s+"C"/.test(code)) patterns.push('FFI')
  if (/async\s+fn/.test(code)) patterns.push('async function')
  if (/transmute/.test(code)) patterns.push('memory transmute')
  if (/raw\s+pointer/.test(code) || /\*(?:mut|const)/.test(code)) patterns.push('raw pointer')

  return patterns
}
