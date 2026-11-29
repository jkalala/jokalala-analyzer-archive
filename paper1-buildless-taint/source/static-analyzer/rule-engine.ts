/**
 * Rule Engine for CWE-based Security Vulnerability Detection
 *
 * This module implements a comprehensive rule-based detection engine that:
 * - Manages CWE (Common Weakness Enumeration) detection rules
 * - Evaluates code against security rules
 * - Supports custom rule definitions
 * - Provides rule-based vulnerability detection
 */

import { CodeLocation, IRuleEngine, RuleViolation } from './interfaces'
import { AnalysisContext, CWECategory, CWERule, Severity } from './types'
import {
  isMatchInsideAll,
  isMatchInsideAny,
} from './rules/packs/pattern-inside'
import { passesMetavariablePatterns } from './rules/packs/metavariable-pattern'
import { passesMetavariableComparisons } from './rules/packs/metavariable-comparison'
import { matchAndGroup } from './rules/packs/pattern-and'
import {
  DEFAULT_PATTERN_MATCH_BUDGET_MS,
  TimeBudget,
} from './utils/analysis-time-budget'
import { blankOutComments } from './utils/comment-safe-text'
import { isCallSiteMatch } from './utils/call-site-guard'
import { isLiteralOnlyConcat } from './utils/literal-concat'
import { orderByPriority } from './core/rule-priority'

/**
 * Rule Engine implementation for managing and evaluating CWE rules
 */
export class RuleEngine implements IRuleEngine {
  private rules: Map<string, CWERule>

  constructor() {
    this.rules = new Map()
    this.loadDefaultRules()
  }

  /**
   * Loads default CWE detection rules
   */
  private loadDefaultRules(): void {
    // CWE-78: OS Command Injection
    this.addRule({
      cweId: 'CWE-78',
      name: 'OS Command Injection',
      category: 'injection',
      sources: ['request', 'input', 'argv', 'environment'],
      sinks: [
        'os.system',
        'subprocess.call',
        'subprocess.run',
        'exec',
        'popen',
        'spawn',
        'child_process.exec',
        'child_process.spawn',
      ],
      sanitizers: ['shlex.quote', 'escapeshellarg', 'shellwords.escape'],
      patterns: [
        /(?:^|[^\w.])(?:exec|spawn|system|popen)\s*\([^)]*\+[^)]*\)/gi,
        /(?:^|[^\w.])(?:exec|spawn|system|popen)\s*\([^)]*\$\{/gi,
        /child_process\.exec\s*\([^)]*\$\{[^}]+\}/gi,
        /os\.system\s*\([^)]*\+[^)]*\)/gi,
        // exec/execSync first arg is an identifier (command built earlier), not a string literal.
        // Negative lookbehind avoids RegExp.prototype.exec / parser.exec false positives.
        /(?<![.\w])(?:exec|execSync)\s*\(\s*[A-Za-z_$][\w$]*\s*[,)]/gi,
        // Template literal with interpolation assigned, then passed to exec (multiline)
        /(?:const|let|var)\s+(\w+)\s*=\s*`[^`]*\$\{[^}]+\}[^`]*`[\s\S]{0,500}\b(?:exec|execSync|spawn|spawnSync)\s*\(\s*\1\b/gim,
        // Inline template / concat near shell sinks even when split across statements
        /`[^`]*\$\{[^}]+\}[^`]*`[\s\S]{0,300}(?<![.\w])(?:exec|execSync)\s*\(/gim,
      ],
      patternNot: [
        /(?:RegExp|regex|tokenizer|lexer|parser)\b/gi,
        /new\s+RegExp/gi,
        /(?:^|[^\w])(?:re|rx|tokenRe|pattern)\.exec\s*\(/gi,
      ],
      severity: 'critical',
      enabled: true,
      description: 'Untrusted data used in OS command execution',
      recommendation:
        'Avoid executing shell commands with user input, use allowlists or parameterized commands',
    })

    // CWE-89: SQL Injection
    this.addRule({
      cweId: 'CWE-89',
      name: 'SQL Injection',
      category: 'injection',
      sources: [
        'req.body',
        'req.query',
        'req.params',
        'request.GET',
        'request.POST',
        '$_GET',
        '$_POST',
      ],
      sinks: [
        '.query',
        '.execute',
        'mysql_query',
        'pg_query',
        'cursor.execute',
        'db.exec',
        '$queryRawUnsafe',
      ],
      sanitizers: ['parameterized_queries', 'prepared_statements', 'ORM'],
      patterns: [
        /(?:query|execute)\s*\([^)]*\+[^)]*\)/gi,
        /(?:query|execute)\s*\([^)]*\$\{/gi,
        /(?:query|execute)\s*\(\s*f["']/gi,
        // Require real SQL shape — bare "Update" in English must not match.
        /['"]\s*\b(?:SELECT|INSERT|UPDATE|DELETE)\b\s+(?:FROM|INTO|SET|[\w*`["'])[\s\S]{0,120}?['"]\s*\+/gi,
        /\b(?:SELECT|INSERT)\b[\s\S]{0,80}\bFROM\b[\s\S]{0,120}?\$\{[^}]+\}/gi,
        /\bUPDATE\b\s+[\w.`"]+\s+SET\b[\s\S]{0,120}?\$\{[^}]+\}/gi,
        /\bDELETE\b\s+FROM\b[\s\S]{0,120}?\$\{[^}]+\}/gi,
        /f["']\s*\b(?:SELECT|INSERT|UPDATE|DELETE)\b.*?\{/gi,
        // Template literal SQL injection (keyword + FROM/SET/INTO)
        /`\s*\b(?:SELECT|INSERT)\b[^`]*\bFROM\b[^`]*\$\{[^}]+\}[^`]*`/gi,
        /`\s*\bUPDATE\b[^`]*\bSET\b[^`]*\$\{[^}]+\}[^`]*`/gi,
        /`\s*\bDELETE\b[^`]*\bFROM\b[^`]*\$\{[^}]+\}[^`]*`/gi,
        // Template assigned with SQL keywords and interpolation near a sink
        /\.(?:query|execute|raw)\s*\(\s*`[^`]*(?:\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b)[^`]*\$\{/gi,
        // db.query with string concatenation
        /\.query\s*\(\s*['"][^'"]*(?:\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b)[^'"]*['"]\s*\+/gi,
        // query/execute with SELECT and concatenation
        /\.?(?:query|execute)\s*\(\s*['"]SELECT\b[^'"]*['"]\s*\+/gi,
        // PHP mysqli_query with concatenation
        /mysqli_query\s*\([^)]*,\s*["'][^"']*["']\s*\.\s*\$/gi,
        /mysqli_query\s*\([^)]*["']SELECT\b[^"']*\.\s*\$/gi,
        // PHP mysqli_query with $id directly
        /mysqli_query\s*\([^)]*\.\s*\$\w+/gi,
        // Query built with `.` then passed to mysqli_query
        /["']SELECT\b[^"']*["']\s*\.\s*\$\w+[\s\S]{0,200}mysqli_query\s*\(/gi,
      ],
      patternNot: [
        /\bsql(?:<[^>]+>)?\s*`/,
        /\bneon\s*(?:\(|`)/,
        /\bpostgres\s*(?:\(|`)/,
      ],
      severity: 'critical',
      enabled: true,
      description: 'Untrusted data used in SQL query',
      recommendation:
        'Use parameterized queries or prepared statements to prevent SQL injection',
    })

    // CWE-79: Cross-Site Scripting (XSS)
    this.addRule({
      cweId: 'CWE-79',
      name: 'Cross-Site Scripting (XSS)',
      category: 'injection',
      sources: [
        'req.query',
        'req.body',
        'req.params',
        'request.GET',
        'request.POST',
        'request.args',
        '$_GET',
        '$_POST',
        'location',
        'document.referrer',
        'URLSearchParams',
        'window.location',
      ],
      sinks: [
        '.innerHTML',
        'document.write',
        'res.send',
        'echo',
        'print',
        'HttpResponse',
        'render_template_string',
        'make_response',
        'dangerouslySetInnerHTML',
      ],
      sanitizers: [
        'htmlspecialchars',
        'escapeHtml',
        'DOMPurify.sanitize',
        'textContent',
        'escape',
      ],
      patterns: [
        // innerHTML assignment
        /\.innerHTML\s*=\s*[^'"]/gi,
        // res.send with concatenation - various forms
        /res\.send\s*\(\s*['"]<[^'"]*['"]\s*\+[^)]*\)/gi,
        /res\.send\s*\(\s*['"][^'"]*['"]\s*\+[^)]*\+[^)]*\)/gi,
        // res.send with template literals
        /res\.send\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`\s*\)/gi,
        // HttpResponse with concatenation - Python Django
        /HttpResponse\s*\(\s*['"]<[^'"]*['"]\s*\+[^)]*\)/gi,
        /HttpResponse\s*\(\s*['"][^'"]*['"]\s*\+[^)]*\+[^)]*\)/gi,
        // PHP echo with concatenation
        /echo\s+['"]<[^'"]*['"]\s*\.\s*\$/gi,
        // PHP echo with . concatenation (more generic)
        /echo\s+["'][^"']*["']\s*\.\s*\$\w+/gi,
        // PHP echo direct variable in HTML context
        /echo\s*["']<\w+>.*?["']\s*\.\s*\$/gi,
        // render_template_string with concatenation - Flask
        /render_template_string\s*\(\s*['"]<[^'"]*['"]\s*\+[^)]*\)/gi,
        /render_template_string\s*\(\s*template\s*\)/gi,
        /return\s+render_template_string\s*\([^)]*\+[^)]*\)/gi,
        // dangerouslySetInnerHTML - JSX syntax (={{) and React.createElement (: {)
        /dangerouslySetInnerHTML\s*[=:]\s*\{/gi,
        // __html property (the actual dangerous part)
        /__html\s*:\s*[`'"]/gi,
        // Generic HTML output with user input
        /(?:send|write|echo|print)\s*\([^)]*<[^>]*>[^)]*\+[^)]*\)/gi,
        // String concatenation with HTML tags and variables
        /['"]<[^'"]*>['"]\s*\+\s*\w+/gi,
        /['"][^'"]*['"]\s*\+\s*\w+\s*\+/gi,
        // Python string concatenation with HTML
        /=\s*['"]<[^'"]*>['"]\s*\+\s*\w+/gi,
        // Flask Markup() wrapping untrusted concatenation (disables escaping)
        /Markup\s*\(\s*['"]<[^'"]*['"]\s*\+/gi,
        /Markup\s*\([^)]*request\.(?:args|form|data|json)/gi,
        /Markup\s*\([^)]*\+\s*request\./gi,
        // Response with HTML and concatenation
        /(?:res|response)\.(?:send|write)\s*\([^)]*\+[^)]*\)/gi,
      ],
      severity: 'critical',
      enabled: true,
      description: 'Untrusted data rendered in HTML context',
      recommendation: 'Use HTML encoding or textContent for user input',
    })

    // CWE-95: Code Injection (eval)
    this.addRule({
      cweId: 'CWE-95',
      name: 'Code Injection',
      category: 'injection',
      sources: ['req.body', 'req.query', 'req.params', 'input'],
      sinks: ['eval', 'Function', 'setTimeout', 'setInterval'],
      sanitizers: [],
      patterns: [
        /eval\s*\(/gi,
        /new\s+Function\s*\(/gi,
        /setTimeout\s*\(\s*['"`]/gi,
        /setInterval\s*\(\s*['"`]/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Potential code injection through eval or Function constructor',
      recommendation: 'Never use eval with user input, use safer alternatives',
    })

    // CWE-22: Path Traversal
    this.addRule({
      cweId: 'CWE-22',
      name: 'Path Traversal',
      category: 'file',
      sources: [
        'req.query',
        'req.params',
        'req.body',
        'input',
        '$_GET',
        '$_POST',
        '$_REQUEST',
      ],
      sinks: [
        'fs.readFile',
        'fs.writeFile',
        'open',
        'file_get_contents',
        'readfile',
        'include',
        'require',
        'require_once',
        'include_once',
        'fopen',
      ],
      sanitizers: ['path.basename', 'realpath', 'startsWith'],
      patterns: [
        // Directory traversal with ../ or ..\
        /(?:readFile|writeFile|open)\s*\([^)]*\.\.[\/\\]/gi,
        // Template literals with file operations
        /(?:readFile|writeFile)\s*\([^)]*\$\{/gi,
        // PHP file operations with concatenation
        /(?:include|require|include_once|require_once)\s*\([^)]*\+[^)]*\)/gi,
        /(?:include|require|include_once|require_once)\s*\([^)]*\.[^)]*\)/gi,
        // PHP file functions with $_GET/$_POST/$_REQUEST
        /(?:readfile|file_get_contents|fopen)\s*\([^)]*\$_(?:GET|POST|REQUEST)/gi,
        // Path concatenation with user input (PHP)
        /['"][^'"]*[\/\\]['"]\s*\.\s*\$/gi,
        // Include/require with user input
        /(?:include|require)\s*\([^)]*\$/gi,
        // PHP include with string concatenation (pages/ . $page)
        /(?:include|require)\s*\(\s*["'][^"']*["']\s*\.\s*\$/gi,
        // Variable assignment from $_GET/$_POST followed by file operation
        /\$\w+\s*=\s*\$_(?:GET|POST|REQUEST)[\s\S]{0,100}(?:readfile|file_get_contents|fopen|include|require)\s*\(\s*\$\w+/gi,
        // PHP file_get_contents with variable (multiline: var assignment from user input then use)
        /\$\w+\s*=\s*\$_(?:GET|POST|REQUEST)\s*\[[^\]]+\]\s*;[\s\S]{0,100}file_get_contents\s*\(\s*\$\w+\s*\)/gim,
        // PHP include with variable concatenation (multiline pattern)
        /\$\w+\s*=\s*\$_(?:GET|POST|REQUEST)\s*\[[^\]]+\]\s*;[\s\S]{0,100}include\s*\(/gim,
        // PHP include with string + variable + string concatenation
        /include\s*\(\s*['"][^'"]+['"]\s*\.\s*\$\w+\s*\.\s*['"][^'"]+['"]\s*\)/gi,
        // ========== JAVA PATH TRAVERSAL PATTERNS ==========
        // File/Paths constructors with user input
        /new\s+File\s*\([^)]*request\.getParameter/gi,
        /new\s+File\s*\([^)]*\+[^)]*\)/gi,
        /Paths\.get\s*\([^)]*request\.getParameter/gi,
        /Paths\.get\s*\([^)]*\+[^)]*\)/gi,
        // Paths.get with comma-separated paths (matches: Paths.get("/dir/", filename))
        /Paths\.get\s*\(\s*["'][^"']+["']\s*,\s*\w+/gi,
        /Paths\.get\s*\(\s*["'][^"']+["']\s*,\s*\w+\s*,/gi, // Multiple args
        /new\s+File\s*\(\s*["'][^"']+["']\s*,\s*\w+\s*\)/gi,
        // FileInputStream/FileOutputStream with user input
        /new\s+FileInputStream\s*\([^)]*request\.getParameter/gi,
        /new\s+(?:java\.io\.)?FileInputStream\s*\([^)]*\+\s*\w+/gi,
        /new\s+(?:java\.io\.)?FileInputStream\s*\(\s*"[^"]*"\s*\+\s*\w+/gi,
        /new\s+FileOutputStream\s*\([^)]*\+[^)]*\)/gi,
        // Java file read operations with ANY path variable (relaxed pattern)
        /Files\.(?:readAllBytes|readString|readAllLines|write)\s*\(\s*[a-zA-Z_]\w*\s*\)/gi,
        /Files\.(?:readAllBytes|readString|readAllLines|write)\s*\(\s*\w+\.toPath\s*\(\s*\)\s*\)/gi,
        // Path traversal with .. in Java
        /new\s+File\s*\([^)]*\.\.[\/\\]/gi,
        /Paths\.get\s*\([^)]*\.\.[\/\\]/gi,
        // MultipartFile transfer
        /\.transferTo\s*\(\s*\w+Path\.toFile\s*\(\s*\)\s*\)/gi,
      ],
      severity: 'high',
      enabled: true,
      description: 'Untrusted data used in file path',
      recommendation:
        'Validate file paths against whitelist, use basename() to strip directory components, and use realpath() to resolve paths safely',
    })

    // CWE-798: Hard-coded Credentials
    this.addRule({
      cweId: 'CWE-798',
      name: 'Hard-coded Credentials',
      category: 'authentication',
      sources: [],
      sinks: [],
      sanitizers: [],
      matchInStrings: true,
      patterns: [
        /(?:password|passwd|pwd)\s*=\s*['"][^'"]+['"]/gi,
        /(?:api_key|apikey|secret)\s*=\s*['"][^'"]+['"]/gi,
        /(?:token|auth)\s*=\s*['"][a-zA-Z0-9]{20,}['"]/gi,
        // Multiline secret assignments
        /(?:const|let|var)\s+\w*(?:PASSWORD|SECRET|KEY|TOKEN|API_KEY)\w*\s*=\s*\r?\n\s*['"`][^'"`]{4,}['"`]/gim,
        // JWT secret patterns
        /jwt\.sign\s*\([^)]*,\s*['"][^'"]{5,}['"]/gi,
        // API keys with common vendor secret-value prefixes (not generic identifier
        // words like "api_key"/"secret_key", which collide with column/event names)
        /['"](?:sk_live|pk_live|sk_test|pk_test)_[a-zA-Z0-9]{10,}['"]/gi,
        // Supabase service_role JWTs
        /['"`]eyJ[A-Za-z0-9_-]*\.[^'"`]*service[_-]?role[^'"`]*['"`]/gi,
        // ========== ENHANCED HARDCODED CREDENTIALS PATTERNS ==========
        // Database credentials
        /(?:DB_PASSWORD|DATABASE_PASSWORD|MYSQL_PASSWORD|POSTGRES_PASSWORD)\s*=\s*['"][^'"]+['"]/gi,
        /(?:db_pass|dbpass|db_pwd)\s*=\s*['"][^'"]+['"]/gi,
        // API and secret keys
        /(?:API_KEY|SECRET_KEY|PRIVATE_KEY|ACCESS_KEY)\s*=\s*['"][^'"]+['"]/gi,
        /(?:aws_secret|aws_access_key|azure_key|gcp_key)\s*=\s*['"][^'"]+['"]/gi,
        // Java-specific patterns
        /String\s+(?:password|passwd|pwd|secret|apiKey|secretKey)\s*=\s*["'][^"']+["']/gi,
        /private\s+(?:static\s+)?(?:final\s+)?String\s+(?:PASSWORD|SECRET|API_KEY)\s*=\s*["'][^"']+["']/gi,
        /final\s+String\s+(?:password|secret|key)\s*=\s*["'][^"']+["']/gi,
        // Java connection strings with embedded credentials
        /DriverManager\.getConnection\s*\([^)]*,\s*["'][^"']+["']\s*,\s*["'][^"']+["']\s*\)/gi,
        /jdbc:[^"']*password\s*=\s*[^"'\s&]+/gi,
        // Java properties with credentials
        /\.setProperty\s*\(\s*["'](?:password|secret|apiKey)["']\s*,\s*["'][^"']+["']\s*\)/gi,
        /properties\.put\s*\(\s*["'](?:password|secret)["']\s*,\s*["'][^"']+["']\s*\)/gi,
        // OAuth/Bearer tokens
        /(?:bearer|oauth|access_token)\s*[=:]\s*['"][a-zA-Z0-9._-]{20,}['"]/gi,
        // SSH/RSA private keys
        /-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----/gi,
        // Generic credential patterns
        /(?:credentials|creds)\s*=\s*\{[^}]*password\s*:/gi,
        /(?:auth|authentication)\s*=\s*\{[^}]*secret\s*:/gi,
        /sk-[A-Za-z0-9]{16,}/gi,
      ],
      severity: 'high',
      enabled: true,
      description: 'Hard-coded credentials found in source code',
      recommendation: 'Use environment variables or secure credential storage',
    })

    // CWE-327: Weak Cryptography
    this.addRule({
      cweId: 'CWE-327',
      name: 'Use of Broken or Risky Cryptographic Algorithm',
      category: 'cryptography',
      sources: [],
      sinks: ['md5', 'sha1', 'DES', 'RC4'],
      sanitizers: [],
      patterns: [
        // JavaScript/Node.js weak hash
        /(?:md5|sha1)\s*\(/gi,
        /crypto\.createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)/gi,
        // Python weak hash
        /hashlib\.(?:md5|sha1)\s*\(/gi,
        // ========== JAVA WEAK CRYPTOGRAPHY PATTERNS ==========
        // Java MD5/SHA1
        /MessageDigest\.getInstance\s*\(\s*['"](?:MD5|SHA-1|SHA1)['"]\s*\)/gi,
        /\.digest\s*\(\s*['"](?:MD5|SHA-1)['"]/gi,
        // Java DES/3DES/RC4
        /Cipher\.getInstance\s*\(\s*['"](?:DES|DESede|RC4|RC2)['"]/gi,
        /Cipher\.getInstance\s*\(\s*['"]DES\//gi,
        /SecretKeyFactory\.getInstance\s*\(\s*['"]DES['"]/gi,
        // ECB mode (insecure)
        /Cipher\.getInstance\s*\(\s*['"][^'"]*\/ECB\//gi,
        // Weak key sizes
        /KeyGenerator\.getInstance.*?init\s*\(\s*(?:56|64|128)\s*\)/gi,
      ],
      severity: 'medium',
      enabled: true,
      description: 'Weak cryptographic algorithm detected',
      recommendation: 'Use SHA-256 or stronger algorithms',
    })

    // CWE-502: Deserialization of Untrusted Data
    this.addRule({
      cweId: 'CWE-502',
      name: 'Deserialization of Untrusted Data',
      category: 'injection',
      sources: [
        'req.body',
        'req.query',
        'input',
        'request.getParameter',
        'getInputStream',
      ],
      sinks: [
        'pickle.loads',
        'unserialize',
        'eval',
        'yaml.load',
        'ObjectInputStream',
        'readObject',
        'XMLDecoder',
        'XStream',
      ],
      sanitizers: ['validate', 'schema.validate', 'ObjectInputFilter'],
      patterns: [
        // Python patterns
        /pickle\.loads\s*\([^)]*\)/gi,
        /yaml\.load\s*\([^)]*,\s*Loader\s*=\s*yaml\.Loader\s*\)/gi,
        /yaml\.load\s*\([^)]*\)(?!\s*,\s*Loader\s*=\s*yaml\.(?:SafeLoader|BaseLoader))/gi,
        // PHP patterns
        /unserialize\s*\([^)]*\)/gi,
        // Java patterns - CRITICAL for RCE
        /new\s+ObjectInputStream\s*\(/gi,
        /\.readObject\s*\(\s*\)/gi,
        /XMLDecoder\s*\([^)]*\)/gi,
        /xstream\.fromXML\s*\(/gi,
        /XStream\s*\(\s*\)\.fromXML/gi,
        // .NET patterns
        /BinaryFormatter\s*\(\s*\)\.Deserialize/gi,
        /JsonConvert\.DeserializeObject\s*\(/gi,
        /XmlSerializer\s*\([^)]*\)\.Deserialize/gi,
        // Node.js patterns
        /node-serialize/gi,
        /serialize-javascript/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Untrusted data deserialized without validation - may lead to Remote Code Execution (RCE)',
      recommendation:
        'Never deserialize untrusted data. For Java, use ObjectInputFilter or avoid ObjectInputStream entirely. For Python, use yaml.safe_load() instead of yaml.load(). For PHP, avoid unserialize() with user input.',
    })

    // CWE-611: XML External Entity (XXE)
    this.addRule({
      cweId: 'CWE-611',
      name: 'Improper Restriction of XML External Entity Reference',
      category: 'injection',
      sources: ['req.body', 'input', 'file'],
      sinks: ['parseString', 'parse', 'fromstring'],
      sanitizers: ['disable_entities', 'secure_parser'],
      patterns: [
        /parseString\s*\([^)]*\)/gi,
        /xml\.etree\.ElementTree\.fromstring/gi,
        /\bET\.fromstring\s*\(/gi,
      ],
      severity: 'high',
      enabled: true,
      description: 'XML parsing without XXE protection',
      recommendation: 'Disable external entity processing in XML parser',
    })

    // CWE-352: Cross-Site Request Forgery (CSRF)
    this.addRule({
      cweId: 'CWE-352',
      name: 'Cross-Site Request Forgery (CSRF)',
      category: 'authentication',
      sources: ['$_POST', '$_REQUEST', 'req.body'],
      sinks: [
        'app.post',
        'app.put',
        'app.delete',
        '@PostMapping',
        'transfer_money',
        'update_profile',
        'delete_account',
      ],
      sanitizers: [
        'csrf',
        'csrfProtection',
        '@CsrfToken',
        'csrf_token',
        'verify_csrf',
        'csurf',
        'lusca',
      ],
      patterns: [
        // ========== EXPRESS.JS CSRF PATTERNS ==========
        // Require a state-changing body (update/delete/create/…) — bare
        // `app.post(...)` / `router.put(...)` fired on every Express route and
        // dominated Juice Shop local-pack noise (CWE-352).
        /app\.post\s*\([^)]*,\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{[^}]*(?:update|delete|create|insert|transfer|modify|change|remove)(?![\s\S]{0,120}(?:csurf|csrf[_-]?token|csrfProtection))/gi,
        /app\.post\s*\([^)]*,\s*function\s*\([^)]*\)\s*\{[^}]*(?:update|delete|create|insert|transfer|modify|change|remove)(?![\s\S]{0,120}(?:csurf|csrf[_-]?token|csrfProtection))/gi,
        /router\.(?:post|put|delete|patch)\s*\([^)]*,\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{[^}]*(?:update|delete|create|insert|transfer|modify|change|remove)(?![\s\S]{0,120}(?:csurf|csrf[_-]?token|csrfProtection))/gi,
        // Express without csurf middleware, but only when a later post handler
        // also performs a mutating op (keeps signal without flagging every mount).
        /app\.use\s*\([^)]*\)[\s\S]{0,500}app\.post\s*\([^)]*\)[\s\S]{0,300}(?:update|delete|create|insert|transfer)(?![\s\S]{0,200}csurf|csrf)/gi,
        // Form submission handlers without CSRF
        /req\.body\.(?:action|submit|form)[\s\S]{0,100}(?:update|delete|create|transfer)/gi,
        // ========== NEXT.JS/REACT CSRF PATTERNS ==========
        // Do not flag every `export async function POST` — cookie-less JSON APIs
        // are common. Require a mutating body op without a CSRF check nearby.
        /export\s+(?:async\s+)?function\s+(?:POST|PUT|DELETE|PATCH)\s*\([^)]*\)\s*\{[\s\S]{0,400}(?:update|delete|create|insert|transfer|modify)(?![\s\S]{0,160}(?:csrf|xsrf|_token))/gi,
        /export\s+const\s+(?:POST|PUT|DELETE|PATCH)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{[\s\S]{0,400}(?:update|delete|create|insert|transfer|modify)(?![\s\S]{0,160}(?:csrf|xsrf|_token))/gi,
        // React form submission without CSRF token
        /onSubmit\s*=\s*\{[^}]*fetch\s*\([^)]*method\s*:\s*['"](?:POST|PUT|DELETE|PATCH)['"](?![\s\S]{0,100}csrf)/gi,
        // ========== DJANGO/FLASK CSRF PATTERNS ==========
        // Django CSRF exemption
        /@csrf_exempt/gi,
        // Flask without CSRF protection
        /@app\.route\s*\([^)]*methods\s*=\s*\[['"]POST['"]/gi,
        // Flask-WTF without CSRF
        /request\.form\[[\s\S]{0,100}(?:update|delete|create|transfer)(?![\s\S]{0,100}csrf_token)/gi,
        // ========== PHP CSRF PATTERNS ==========
        // PHP $_POST without CSRF token check
        /if\s*\(\s*\$_POST\[['"][^'"]+['"]\]\s*==\s*['"][^'"]+['"]\s*\)\s*\{(?![\s\S]*(?:csrf_token|token|_token))/gi,
        // PHP state-changing operations with $_POST
        /\$_POST\[['"]action['"]\][\s\S]{0,200}(?:transfer|delete|update|change)[\s\S]{0,100}\(/gi,
        // PHP form processing without CSRF
        /if\s*\(\s*\$_SERVER\[['"]REQUEST_METHOD['"]\]\s*===?\s*['"]POST['"]\s*\)(?![\s\S]{0,200}csrf)/gi,
        // Laravel without CSRF middleware
        /Route::(?:post|put|delete|patch)\s*\([^)]*\)(?![\s\S]{0,100}@csrf|csrf_field)/gi,
        // ========== JAVA/SPRING CSRF PATTERNS ==========
        // (Removed: unconditional `@(Post|Put|Delete|Patch)Mapping` match - fired on
        // every single state-changing endpoint with zero signal, since Spring Security
        // CSRF is a framework-level config, not a per-endpoint concern, and stateless
        // JWT-bearer APIs correctly disable it entirely via `.csrf(...disable())`.)
        // Spring Security CSRF disabled
        /\.csrf\s*\(\s*\)\s*\.disable\s*\(\s*\)/gi,
        /http\.csrf\s*\(\s*csrf\s*->\s*csrf\.disable\s*\(\s*\)\s*\)/gi,
        // Spring form without CSRF token
        /<form[^>]*method\s*=\s*['"]post['"][^>]*>(?![\s\S]{0,200}<input[^>]*name\s*=\s*['"]_csrf['"])/gi,
        // ========== GENERAL STATE-CHANGING PATTERNS ==========
        // Database operations in POST handlers
        /\.(?:post|put|delete)\s*\([^)]*\)[\s\S]{0,300}(?:INSERT|UPDATE|DELETE)\s+(?:INTO|FROM)/gi,
        // Money/financial operations without CSRF
        /(?:transfer|withdraw|deposit|payment|purchase)\s*\([^)]*req\.body/gi,
        // Account operations without CSRF
        /(?:deleteAccount|updateProfile|changePassword|updateEmail)\s*\([^)]*req\.body/gi,
        // Form action handlers
        /action\s*=\s*['"][^'"]*(?:delete|update|create|transfer)[^'"]*['"](?![\s\S]{0,100}csrf)/gi,
      ],
      severity: 'medium',
      enabled: true,
      description: 'State-changing operation without CSRF protection',
      recommendation:
        'Implement CSRF token validation for all state-changing operations. Use csurf middleware for Express, @csrf_token for Django, csrf_field() for Laravel. Generate a unique token per session and validate it on the server before processing requests.',
    })

    // CWE-918: Server-Side Request Forgery (SSRF)
    this.addRule({
      cweId: 'CWE-918',
      name: 'Server-Side Request Forgery (SSRF)',
      category: 'injection',
      sources: [
        'req.query',
        'req.body',
        'req.params',
        'request.GET',
        'request.POST',
      ],
      sinks: [
        'fetch',
        'axios',
        'request',
        'urllib.request',
        'http.get',
        'https.get',
      ],
      sanitizers: ['url_whitelist', 'validate_url'],
      patterns: [
        // axios.get with user input
        /axios\.get\s*\(\s*(?:req\.query\.|req\.body\.|req\.params\.)/gi,
        // fetch with user input
        /fetch\s*\(\s*(?:req\.query\.|req\.body\.|req\.params\.)/gi,
        // Generic HTTP request with concatenation
        /(?:fetch|axios|request)\.(?:get|post)\s*\([^)]*\+[^)]*\)/gi,
        // urllib with user input
        /urllib\.request\.urlopen\s*\([^)]*\+[^)]*\)/gi,
        // http/https module with user input
        /https?\.get\s*\([^)]*req\.query\./gi,
        // Variable URL only when clearly bound from request input nearby
        // (bare `axios.get(url)` / `fetch.get(x)` dominated Juice Shop SSRF noise).
        /(?:req\.(?:query|body|params)\.\w+|request\.(?:GET|POST|args)\[[^\]]+\])[\s\S]{0,120}(?:axios|fetch)\.(?:get|post)\s*\(\s*\w+\s*\)/gi,
        /(?:const|let|var)\s+url\s*=\s*(?:req\.(?:query|body|params)|request\.(?:GET|POST))[\s\S]{0,80}(?:axios|fetch|requests)\.(?:get|post)\s*\(\s*url\s*\)/gi,
        // PHP file_get_contents with request-derived URL
        /\$url\s*=\s*\$_(?:GET|POST|REQUEST)\[[^\]]+\][\s\S]{0,80}file_get_contents\s*\(\s*\$url\s*\)/gi,
      ],
      severity: 'high',
      enabled: true,
      description: 'Untrusted URL used in server-side request',
      recommendation:
        'Validate URLs against whitelist and restrict to known safe domains',
    })

    // CWE-434: Unrestricted Upload of File with Dangerous Type
    this.addRule({
      cweId: 'CWE-434',
      name: 'Unrestricted Upload of File with Dangerous Type',
      category: 'file',
      sources: ['req.file', 'req.files', 'request.FILES', 'multipart'],
      sinks: [
        'fs.writeFile',
        'fs.createWriteStream',
        'move',
        'mv',
        'save',
        'upload',
      ],
      sanitizers: [
        'file_type_validation',
        'mime_type_check',
        'extension_whitelist',
      ],
      patterns: [
        // File operations with req.file/req.files without validation
        /(?:writeFile|createWriteStream|save|mv)\s*\([^)]*req\.files?\./gi,
        // .mv() method calls (express-fileupload)
        /\.mv\s*\([^)]*\)/gi,
        // Dangerous file extensions
        /\.save\s*\([^)]*\).*?(?:\.exe|\.sh|\.bat|\.php|\.jsp)/gi,
        // Weak validation using only endsWith
        /if\s*\([^)]*\.endsWith\s*\([^)]*\)\s*\)\s*\{[^}]*\.(?:mv|save|writeFile)/gi,
        // File name concatenation without validation
        /['"]\/[^'"]*['"]\s*\+\s*(?:file\.name|req\.files?\.[^.]+\.name)/gi,
      ],
      severity: 'high',
      enabled: true,
      description: 'File upload without proper type validation',
      recommendation:
        'Validate file types using whitelist, check MIME types, and sanitize file names. Use libraries like file-type to verify actual file content.',
    })

    // CWE-287: Improper Authentication
    this.addRule({
      cweId: 'CWE-287',
      name: 'Improper Authentication',
      category: 'authentication',
      sources: ['req.body', 'req.query', 'input'],
      sinks: ['authenticate', 'login', 'verify', 'check_password'],
      sanitizers: ['bcrypt', 'scrypt', 'argon2', 'pbkdf2'],
      patterns: [
        // Weak password comparison - RHS must be a hardcoded string literal
        // (a genuine plaintext-comparison vuln); the old bare `password ===?
        // [^&|]+` variant of this pattern had no \b (matched inside
        // mustChangePassword/databasePassword) and no literal-RHS requirement
        // (matched `password == null`/`databasePassword == null` guard
        // clauses, which are the opposite of a vulnerability).
        /\b(?:password|passwd)\s*===?\s*['"][^'"]+['"]/gi,
        // Plaintext compare of a stored password with the submitted password.
        // `password == null` stays unmatched; that is a guard, not a login check.
        /\.password\s*===?\s*(?:password|passwd)\b/gi,
        /if\s*\(\s*\b(?:password|passwd)\s*===?\s*['"][^'"]+['"]/gi,
        /authenticate\s*\([^)]*\)\s*\{[^}]*===?[^}]*\}/gi,
        // Admin routes without authentication middleware
        /app\.get\s*\(\s*['"]\/admin[^'"]*['"]\s*,\s*\([^)]*\)\s*=>/gi,
        /app\.(?:get|post|put|delete)\s*\(\s*['"]\/admin[^'"]*['"]\s*,\s*function/gi,
        // Routes without authentication check
        /app\.get\s*\(\s*['"][^'"]*['"]\s*,\s*\([^)]*\)\s*=>\s*\{[^}]*res\.send\([^)]*[Aa]dmin/gi,
      ],
      severity: 'critical',
      enabled: true,
      description: 'Weak or improper authentication mechanism',
      recommendation:
        'Use secure password hashing (bcrypt, argon2) and avoid plaintext comparison. Add authentication middleware to protected routes.',
    })

    // CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
    this.addRule({
      cweId: 'CWE-200',
      name: 'Exposure of Sensitive Information',
      category: 'data_exposure',
      sources: [
        'error',
        'exception',
        'stack',
        'env',
        'config',
        'user',
        'entity',
      ],
      sinks: [
        'res.send',
        'res.json',
        'console.log',
        'print',
        'echo',
        'log.error',
        'ResponseEntity.ok',
        'printStackTrace',
      ],
      sanitizers: ['sanitize_error', 'filter_sensitive', 'redact', 'DTO'],
      patterns: [
        // JavaScript/Node.js patterns
        /res\.(?:send|json)\s*\([^)]*(?:error|exception|stack)/gi,
        /console\.log\s*\([^)]*(?:password|token|secret|key)/gi,
        /(?:print|echo)\s*\([^)]*\$_(?:ENV|SERVER|SESSION)/gi,
        /res\.(?:send|json)\s*\([^)]*process\.env/gi,
        // Exposing environment variables or config
        /res\.json\s*\(\s*\{[^}]*(?:env|config)\s*:\s*(?:process\.env|require\([^)]*config)/gi,
        /res\.json\s*\([^)]*process\.env/gi,
        /res\.json\s*\([^)]*require\([^)]*config/gi,
        // Simpler pattern for env exposure
        /env\s*:\s*process\.env/gi,
        /config\s*:\s*require\(/gi,
        // Java patterns - printStackTrace
        /\.printStackTrace\s*\(\s*\)/gi,
        // Java patterns - logging exception details
        /logger\.(?:error|warn|info)\s*\([^)]*\+\s*e\.(?:toString|getMessage)\s*\)/gi,
        // Java patterns - returning entire entity objects
        /ResponseEntity\.ok\s*\(\s*(?:user|customer|account|entity|[a-z]+Repository\.find)/gi,
        /return\s+(?:ResponseEntity\.ok|new ResponseEntity)\s*\(\s*(?:user|customer|account)\s*[,)]/gi,
        // ========== JAVA CONFIGURATION EXPOSURE PATTERNS ==========
        // Method returning Map with password/secret/key
        /public\s+Map\s*<[^>]*>\s+get\w*Config\s*\([^)]*\)[\s\S]{0,300}\.put\s*\(\s*["'][^"']*(?:password|secret|key)[^"']*["']/gi,
        // Adding sensitive data to Map
        /config\.put\s*\(\s*["'](?:db_password|api_secret|encryption_key|password|secret)[^"']*["']\s*,/gi,
        // Returning HashMap containing sensitive constants
        /return\s+config[\s\S]{0,100}\.put\s*\(\s*["'][^"']*(?:PASSWORD|SECRET|KEY)[^"']*["']/gi,
        // @GetMapping endpoint returning config with passwords
        /@GetMapping\s*\(\s*["'][^"']*config[^"']*["']\s*\)[\s\S]{0,300}(?:PASSWORD|SECRET|API_KEY)/gi,
        // Exposing private static final credentials in response - case
        // SENSITIVE deliberately: the /i flag let this match a lowercase
        // local variable like `.put("secret", secret)` where `secret` is a
        // freshly-generated per-request value (e.g. TOTP enrollment
        // legitimately returning the user's own new 2FA secret), not the
        // uppercase SCREAMING_SNAKE constant this pattern is meant to catch.
        /\.put\s*\([^)]*,\s*(?:DB_PASSWORD|API_SECRET|ENCRYPTION_KEY|PASSWORD|SECRET)\s*\)/g,
      ],
      // Suppress the "returning entire entity" patterns above when the
      // returned variable was declared with a Response/Dto/DTO/View-suffixed
      // type - this codebase's (and most Spring codebases') convention for a
      // mapped, already-sanitized DTO, e.g. `UserResponse user = ...` then
      // `return ResponseEntity.ok(user)` is not a raw-entity leak.
      patternNotInside: [
        // Span must extend through the closing `[,)]` - the flagging patterns
        // above (`return ResponseEntity.ok(user)` etc.) consume that trailing
        // char too, and isMatchInsideAny requires full containment: a span
        // ending right after the bare identifier (one char short) fails the
        // containment check and the match doesn't get suppressed.
        /\b\w*(?:Response|Dto|DTO|View)\s+\w+\s*=[\s\S]{0,300}ResponseEntity\.ok\s*\(\s*\w+\s*[,)]/gi,
      ],
      severity: 'medium',
      enabled: true,
      description: 'Sensitive information exposed in output',
      recommendation:
        'Sanitize error messages, avoid exposing stack traces or credentials. Use DTOs to control what data is exposed in API responses. Replace printStackTrace() with proper logging.',
    })

    // CWE-840: Business Logic Errors
    this.addRule({
      cweId: 'CWE-840',
      name: 'Business Logic Errors',
      category: 'business_logic',
      sources: ['req.body', 'req.query', 'input'],
      sinks: ['price', 'amount', 'quantity', 'balance', 'discount'],
      sanitizers: ['validate_range', 'check_bounds', 'verify_logic'],
      patterns: [
        /(?:price|amount|quantity)\s*=\s*req\.(?:body|query)\./gi,
        /(?:balance|credit)\s*[+\-]=\s*[^;]*req\./gi,
        /if\s*\([^)]*(?:price|amount)\s*[<>]=?\s*0\s*\)/gi,
        /(?:discount|coupon)\s*=\s*(?:100|[1-9]\d{2,})/gi,
      ],
      severity: 'high',
      enabled: true,
      description: 'Potential business logic vulnerability detected',
      recommendation:
        'Validate business logic constraints (price > 0, quantity limits, etc.)',
    })

    // =========================================================================
    // ADDITIONAL REAL-WORLD VULNERABILITY PATTERNS
    // =========================================================================

    // CWE-90: LDAP Injection
    this.addRule({
      cweId: 'CWE-90',
      name: 'LDAP Injection',
      category: 'injection',
      sources: ['req.body', 'req.query', 'input', '$_GET', '$_POST'],
      sinks: ['ldap_search', 'ldap.search', 'search_s', 'search_ext_s'],
      sanitizers: ['ldap.filter.escape_filter_chars', 'escape_ldap', 'escape'],
      patterns: [
        // Python ldap3
        /search_filter\s*=\s*[f'"`].*?\{.*?\}/gi,
        /connection\.search\s*\([^)]*[f'"`].*?\{.*?\}[^)]*\)/gi,
        // Java LDAP
        /search\s*\([^)]*["']\([^)]*\)\s*\+/gi,
        /NamingEnumeration.*?search\s*\([^)]*\+[^)]*\)/gi,
        // PHP LDAP
        /ldap_search\s*\([^)]*\.\s*\$/gi,
        /ldap_search\s*\([^)]*\$_(?:GET|POST|REQUEST)/gi,
        /ldap_search\s*\([^,]+,\s*\$\w+/gi,
        // Node.js ldapjs
        /client\.search\s*\([^)]*\+[^)]*\)/gi,
        /filter:\s*[`'"].*?\$\{/gi,
        // Template literal LDAP filter
        /filter\s*=\s*`[^`]*\$\{/gi,
        // LDAP filter with uid= pattern
        /\(uid=.*?\$\{/gi,
        /['"]?\(uid=['"]?\s*\+/gi,
      ],
      severity: 'critical',
      enabled: true,
      description: 'User input used in LDAP query without proper escaping',
      recommendation:
        'Use parameterized LDAP queries or escape special LDAP characters (*()\\)',
    })

    // CWE-643: XPath Injection
    this.addRule({
      cweId: 'CWE-643',
      name: 'XPath Injection',
      category: 'injection',
      sources: ['req.body', 'req.query', 'req.params', 'request.args'],
      sinks: ['xpath.select', 'xpath', 'evaluate', 'selectNodes'],
      sanitizers: ['escape', 'sanitize'],
      patterns: [
        /xpath\.select\s*\([^)]*\+/gi,
        /xpath\.select\s*\(\s*["'`][^"'`]*\$\{/gi,
        /xpath\.select\s*\(\s*[`'"][^`'"]*[`'"]\s*\+/gi,
        /\.selectNodes\s*\(\s*["'][^"']*\+/gi,
        /evaluate\s*\(\s*["']\/\/[^"']*\+/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'User-controlled values interpolated into XPath queries enable injection',
      recommendation:
        'Use parameterized XPath APIs or strictly validate/escape XPath metacharacters',
    })

    // CWE-943: NoSQL Injection
    this.addRule({
      cweId: 'CWE-943',
      name: 'NoSQL Injection',
      category: 'injection',
      sources: ['req.body', 'req.query', 'req.params'],
      sinks: [
        'find',
        'findOne',
        'aggregate',
        'where',
        '$where',
        'update',
        'updateOne',
        'updateMany',
        'deleteOne',
        'deleteMany',
        'remove',
        'replaceOne',
      ],
      sanitizers: ['sanitize', 'escape', 'validator'],
      patterns: [
        // MongoDB $where with user input
        /\$where\s*:\s*[`'"][^`'"]*\$\{/gi,
        /\$where\s*:\s*[^,}]*req\./gi,
        // MongoDB query with direct user input
        /\.find\s*\(\s*\{[^}]*:\s*req\.(?:body|query|params)\./gi,
        /\.findOne\s*\(\s*\{[^}]*:\s*req\.(?:body|query|params)\./gi,
        // Intermediate object from req.body.* used in find/findOne filters
        /(?:const|let|var)\s+(\w+)\s*=\s*req\.(?:body|query|params)(?:\.\w+)?\s*;?[\s\S]{0,240}\.(?:find|findOne)\s*\(\s*\{[^}]*:\s*\1\./gi,
        // Mongoose query injection
        /\.find\s*\(\s*req\.body\s*\)/gi,
        /\.findOne\s*\(\s*req\.body\s*\)/gi,
        // $regex injection
        /\$regex\s*:\s*req\./gi,
        // MongoDB operator injection via user input
        /\{\s*\$(?:gt|gte|lt|lte|ne|in|nin|or|and)\s*:\s*req\./gi,
        // Aggregation pipeline injection
        /\.aggregate\s*\(\s*req\.body/gi,
        // MongoDB write APIs (update/updateOne/deleteOne/remove/replaceOne)
        // called with a filter object whose value is a bare request field —
        // same shape as the find/findOne patterns above but for write
        // methods, and multiline-capable ([\s\S], bounded to avoid
        // catastrophic backtracking) since real call sites commonly wrap the
        // filter object onto its own line, e.g.:
        //   db.reviewsCollection.update(
        //     { _id: req.body.id },
        //     { $set: { message: req.body.message } })
        /\.(?:update|updateOne|updateMany|deleteOne|deleteMany|remove|replaceOne)\s*\([\s\S]{0,200}?\{[\s\S]{0,150}?:\s*req\.(?:body|query|params)\b/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'User input directly used in NoSQL query - may allow query manipulation',
      recommendation:
        'Validate and sanitize user input, avoid passing req.body directly to queries, use schema validation',
    })

    // CWE-1336: Server-Side Template Injection (SSTI)
    this.addRule({
      cweId: 'CWE-1336',
      name: 'Server-Side Template Injection (SSTI)',
      category: 'injection',
      sources: ['req.body', 'req.query', 'input', 'request.args'],
      sinks: [
        'render_template_string',
        'Template',
        'Jinja2',
        'render',
        'compile',
      ],
      sanitizers: ['escape', 'autoescape', 'sandbox'],
      patterns: [
        // Python Jinja2/Flask SSTI
        /render_template_string\s*\([^)]*\+/gi,
        /render_template_string\s*\(\s*[f'"`]/gi,
        /render_template_string\s*\(\s*\w+\s*\)/gi,
        /Template\s*\([^)]*\+[^)]*\)\.render/gi,
        /Template\s*\([^)]*request\.(?:args|form|data)/gi,
        // Python string formatting in templates
        /\.format\s*\([^)]*\).*?Template/gi,
        // Node.js — direct req into engine APIs
        /ejs\.(?:render|compile)\s*\([^)]*req\./gi,
        /pug\.(?:render|compile|renderFile)\s*\([^)]*req\./gi,
        /jade\.(?:render|compile)\s*\([^)]*req\./gi,
        /handlebars\.compile\s*\([^)]*req\./gi,
        /nunjucks\.renderString\s*\([^)]*req\./gi,
        /mustache\.render\s*\([^)]*req\./gi,
        // Node.js — compile/render of a variable template source (often user-tainted)
        /ejs\.(?:render|compile)\s*\(\s*\w+\s*[,)]/gi,
        /pug\.(?:render|compile)\s*\(\s*\w+\s*[,)]/gi,
        /jade\.(?:render|compile)\s*\(\s*\w+\s*[,)]/gi,
        /(?:Handlebars|handlebars)\.compile\s*\(\s*\w+\s*[,)]/gi,
        /nunjucks\.renderString\s*\(\s*\w+\s*[,)]/gi,
        // Source → pug/ejs compile across statements (sink-anchored)
        /(?:const|let|var)\s+\w+\s*=\s*req\.(?:query|body|params)[\s\S]{0,400}(?:pug|jade|ejs)\.(?:compile|render)\s*\(/gi,
        /(?:const|let|var)\s+\w+\s*=\s*`[\s\S]*?\$\{[\s\S]*?\}[\s\S]*?`[\s\S]{0,200}(?:pug|jade|ejs)\.(?:compile|render)\s*\(/gi,
        // Java Thymeleaf/Freemarker
        /FreeMarkerTemplateUtils\.processTemplateIntoString\s*\([^)]*\+/gi,
        /new\s+Template\s*\([^)]*request\.getParameter/gi,
        // Ruby ERB
        /ERB\.new\s*\([^)]*params\[/gi,
        // PHP Twig
        /\$twig->render\s*\([^)]*\$_(?:GET|POST|REQUEST)/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'User input used as template source - may allow remote code execution (SSTI)',
      recommendation:
        'Never pass user input into template compile/render as source. Use a static template file and pass data as locals with auto-escaping enabled.',
    })

    // CWE-1321: Prototype Pollution
    this.addRule({
      cweId: 'CWE-1321',
      name: 'Prototype Pollution',
      category: 'injection',
      sources: ['req.body', 'req.query', 'JSON.parse'],
      sinks: ['merge', 'extend', 'assign', 'defaultsDeep', 'set'],
      sanitizers: ['Object.freeze', 'Object.seal'],
      patterns: [
        // Direct __proto__ access
        /__proto__/gi,
        /\["__proto__"\]/gi,
        /\['__proto__'\]/gi,
        // constructor.prototype manipulation
        /constructor\s*\.\s*prototype/gi,
        /\["constructor"\]\s*\.\s*\["prototype"\]/gi,
        // Dangerous merge/extend with user input
        /(?:merge|extend|assign|defaultsDeep)\s*\([^)]*,\s*req\.body/gi,
        /Object\.assign\s*\([^)]*,\s*req\.body\)/gi,
        // lodash/underscore vulnerable methods (with _ prefix)
        /_\.(?:merge|extend|defaultsDeep|set)\s*\(/gi,
        /lodash\.(?:merge|extend|defaultsDeep|set)\s*\(/gi,
        // set with user-controlled path
        /\.set\s*\(\s*req\.(?:body|query|params)\./gi,
        // _.merge with any second argument (common pattern)
        /_\.merge\s*\([^,]+,\s*\w+/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Potential prototype pollution via user-controlled object merge',
      recommendation:
        'Validate/sanitize object keys, use Object.create(null) for dictionaries, or use safe-merge libraries',
    })

    // CWE-601: Open Redirect
    this.addRule({
      cweId: 'CWE-601',
      name: 'Open Redirect',
      category: 'injection',
      sources: ['req.query', 'req.body', 'req.params', 'location.search'],
      sinks: [
        'redirect',
        'location.href',
        'location.replace',
        'window.location',
      ],
      sanitizers: ['validateUrl', 'urlWhitelist', 'isValidRedirect'],
      patterns: [
        // Node.js/Express redirect with user input
        /res\.redirect\s*\(\s*req\.(?:query|body|params)\./gi,
        /res\.redirect\s*\([^)]*\+[^)]*req\./gi,
        // Express redirect with simple variable
        /res\.redirect\s*\(\s*url\s*\)/gi,
        /res\.redirect\s*\(\s*\w+\s*\)/gi,
        // Client-side redirect
        // \b before "location" - without it this matched ANY identifier ending
        // in "...location"/"...Location" (e.g. Java's assetsWithLocation =
        // jdbcTemplate.queryForObject(...) - "query" is a substring of
        // "queryForObject"), not just the browser global window.location.
        /(?:window\.)?\blocation(?:\.href)?\s*=\s*[^;]*(?:params|query|search)/gi,
        /location\.replace\s*\([^)]*(?:params|query|searchParams)/gi,
        // PHP header redirect
        /header\s*\(\s*['"]Location:\s*['"]\s*\.\s*\$/gi,
        /header\s*\(\s*['"]Location:\s*['"]\s*\.\s*\$_(?:GET|POST|REQUEST)/gi,
        // Django redirect
        /redirect\s*\(\s*request\.(?:GET|POST)\[/gi,
        /HttpResponseRedirect\s*\(\s*request\.(?:GET|POST)/gi,
        // Java response.sendRedirect
        /sendRedirect\s*\(\s*request\.getParameter/gi,
        /response\.sendRedirect\s*\([^)]*\+[^)]*request\./gi,
      ],
      severity: 'medium',
      enabled: true,
      description: 'User input used in redirect URL without validation',
      recommendation:
        'Validate redirect URLs against a whitelist of allowed domains/paths. Use relative redirects when possible.',
    })

    // CWE-94: Code Injection (broader than CWE-95)
    this.addRule({
      cweId: 'CWE-94',
      name: 'Improper Control of Code Generation',
      category: 'injection',
      sources: ['req.body', 'req.query', 'input', 'file_content'],
      sinks: [
        'exec',
        'eval',
        'compile',
        'vm.runInContext',
        'vm.runInNewContext',
      ],
      sanitizers: [],
      patterns: [
        // Python exec/compile
        /exec\s*\([^)]*(?:input|request\.|open\()/gi,
        /compile\s*\([^)]*(?:input|request\.|open\()/gi,
        // Node.js vm module
        /vm\.runIn(?:This|New)?Context\s*\([^)]*req\./gi,
        /vm\.Script\s*\([^)]*req\./gi,
        // Ruby eval
        /eval\s*\(\s*params\[/gi,
        /eval\s*\(\s*[A-Za-z_$][\w$]*\s*\)/gi,
        /instance_eval\s*\([^)]*params/gi,
        // PHP eval/assert
        /eval\s*\(\s*\$_(?:GET|POST|REQUEST)/gi,
        /assert\s*\(\s*\$_(?:GET|POST|REQUEST)/gi,
        /create_function\s*\([^)]*\$_(?:GET|POST|REQUEST)/gi,
        // C# dynamic compilation
        /CSharpCodeProvider.*?CompileAssemblyFromSource/gi,
        // ========== JAVA SCRIPTENGINE CODE INJECTION ==========
        // Java ScriptEngine eval
        /ScriptEngine.*?\.eval\s*\([^)]*request\.getParameter/gi,
        /ScriptEngineManager.*?getEngineByName.*?\.eval\s*\([^)]*request\./gi,
        /engine\.eval\s*\([^)]*\+[^)]*\)/gi,
        /engine\.eval\s*\([^)]*request\./gi,
        // Java ScriptEngine eval with variable (catches: engine.eval(expression) where expression is @RequestParam)
        /engine\.eval\s*\(\s*\w+\s*\)/gi,
        /ScriptEngine\s+\w+\s*=[\s\S]{0,100}\.eval\s*\(\s*\w+\s*\)/gi,
        // Groovy/JavaScript engine execution
        /\.eval\s*\(\s*request\.getParameter/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'User input used in code execution - Remote Code Execution (RCE) vulnerability',
      recommendation:
        'Never execute user input as code. Use sandboxed environments if dynamic evaluation is necessary.',
    })

    // CWE-94: Code Injection (broader than CWE-95, includes Java ScriptEngine)
    this.addRule({
      cweId: 'CWE-94',
      name: 'Code Injection',
      category: 'injection',
      sources: [
        'req.body',
        'req.query',
        'req.params',
        'input',
        'request.getParameter',
      ],
      sinks: ['eval', 'engine.eval', 'ScriptEngine', 'exec'],
      sanitizers: [],
      patterns: [
        // Java ScriptEngine patterns (broader code injection)
        /engine\.eval\s*\(\s*\w+\s*\)/gi,
        /ScriptEngine\s+\w+\s*=[\s\S]{0,100}\.eval\s*\(\s*\w+\s*\)/gi,
        /ScriptEngine.*?\.eval\s*\([^)]*request\.getParameter/gi,
        /ScriptEngineManager.*?getEngineByName.*?\.eval/gi,
        // Python exec/compile
        /exec\s*\(\s*request\./gi,
        /compile\s*\([^)]*request\./gi,
        // Other code injection vectors
        /\.eval\s*\(\s*\w+\s*\)/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Code injection through dynamic code execution (Java ScriptEngine, Python exec, etc.)',
      recommendation:
        'Never execute user input as code. Avoid ScriptEngine with untrusted input.',
    })

    // CWE-611: Enhanced XXE Patterns
    this.updateRule('CWE-611', {
      patterns: [
        // Python lxml/ElementTree
        /parseString\s*\([^)]*\)/gi,
        /xml\.etree\.ElementTree\.fromstring/gi,
        /etree\.parse\s*\(/gi,
        /lxml\.etree\.parse\s*\(/gi,
        /XMLParser\s*\(\s*\)/gi,
        // Java XXE vulnerable parsers
        /DocumentBuilderFactory\.newInstance\s*\(\s*\)/gi,
        /SAXParserFactory\.newInstance\s*\(\s*\)/gi,
        /XMLInputFactory\.newInstance\s*\(\s*\)/gi,
        /TransformerFactory\.newInstance\s*\(\s*\)/gi,
        /SchemaFactory\.newInstance\s*\(/gi,
        // .NET XXE
        /XmlReader\.Create\s*\([^)]*\)/gi,
        /XmlDocument\s*\(\s*\).*?Load/gi,
        /XDocument\.Load\s*\(/gi,
        // PHP XXE
        /simplexml_load_string\s*\(/gi,
        /simplexml_load_file\s*\(/gi,
        /DOMDocument.*?loadXML/gi,
        // Generic XML with external entity
        /<!ENTITY\s+\w+\s+SYSTEM/gi,
        /<!DOCTYPE[^>]*SYSTEM/gi,
      ],
      severity: 'critical',
      description:
        'XML External Entity (XXE) injection - may allow file reading or SSRF',
      recommendation:
        'Disable external entity processing: setFeature("disallow-doctype-decl", true) for Java, libxml_disable_entity_loader(true) for PHP',
    })

    // CWE-918: Enhanced SSRF Patterns
    this.updateRule('CWE-918', {
      patterns: [
        // ========== ENHANCED NODE.JS SSRF PATTERNS ==========
        // axios - ALL methods with user input
        /axios\s*\(\s*req\.(?:query|body|params)\./gi,
        /axios\s*\(\s*\{[^}]*url\s*:\s*req\.(?:query|body|params)\./gi,
        /axios\.(?:get|post|put|delete|patch|head|options|request)\s*\(\s*req\.(?:query|body|params)\./gi,
        /axios\.(?:get|post|put|delete|patch|head|options|request)\s*\([^)]*\+[^)]*req\./gi,
        /axios\.(?:get|post|put|delete|patch|head|options|request)\s*\(\s*\w+\s*\)/gi,
        /axios\.(?:get|post|put|delete|patch|head|options|request)\s*\(\s*`[^`]*\$\{/gi,
        // fetch — user-controlled or absolute URL templates (relative /api/ suppressed as safe twin)
        /fetch\s*\(\s*req\.(?:query|body|params)\./gi,
        /fetch\s*\([^)]*\+[^)]*req\./gi,
        /fetch\s*\(\s*`(?:https?:)?\/\/[^`]*\$\{/gi,
        /fetch\s*\(\s*(?:url|targetUrl|remoteUrl|webhookUrl)\s*[,)]/gi,
        // Node.js http/https modules
        /https?\.(?:get|request)\s*\(\s*req\.(?:query|body|params)\./gi,
        /https?\.(?:get|request)\s*\([^)]*\+[^)]*req\./gi,
        /https?\.(?:get|request)\s*\(\s*\w+\s*[,)]/gi,
        /https?\.(?:get|request)\s*\(\s*`[^`]*\$\{/gi,
        /https?\.(?:get|request)\s*\(\s*\{[^}]*(?:host|hostname|url)\s*:\s*\w+/gi,
        // got HTTP client
        /got\s*\(\s*req\./gi,
        /got\.(?:get|post|put|delete)\s*\(\s*\w+\s*\)/gi,
        /got\s*\(\s*\w+\s*\)/gi,
        // request library (deprecated but still used)
        /request\s*\(\s*\{[^}]*url\s*:\s*req\./gi,
        /request\s*\(\s*req\.(?:query|body|params)\./gi,
        /request\.(?:get|post|put|delete)\s*\(\s*\w+\s*\)/gi,
        // node-fetch
        /node-fetch.*?fetch\s*\(\s*\w+\s*\)/gi,
        // superagent
        /superagent\.(?:get|post|put|delete)\s*\(\s*\w+\s*\)/gi,
        /request\s*\(\s*\w+\s*\)/gi,
        // URL construction from request data. A bare `new URL(var)` is parsing
        // (often a host allowlist), not an outbound request.
        /new\s+URL\s*\([^)]*req\.(?:query|body|params)/gi,
        // Variable URL patterns
        /(?:const|let|var)\s+\w*[Uu]rl\w*\s*=\s*req\.(?:query|body|params)\.[\s\S]{0,100}(?:fetch|axios|got|request|https?\.(?:get|request))/gi,
        // Python HTTP clients
        /requests\.(?:get|post|put|delete)\s*\([^)]*\+/gi,
        /requests\.(?:get|post|put|delete)\s*\(\s*\w+\s*\)/gi,
        /urllib\.request\.urlopen\s*\([^)]*\+/gi,
        /urllib2\.urlopen\s*\([^)]*\+/gi,
        /httpx\.(?:get|post)\s*\([^)]*request\./gi,
        // Java HTTP clients - basic
        /new\s+URL\s*\([^)]*request\.getParameter/gi,
        /HttpClient.*?execute\s*\([^)]*request\.getParameter/gi,
        /RestTemplate.*?(?:get|post)ForObject\s*\([^)]*\+/gi,
        // PHP HTTP
        /file_get_contents\s*\([^)]*\$_(?:GET|POST|REQUEST)/gi,
        /curl_setopt\s*\([^)]*CURLOPT_URL[^)]*\$_(?:GET|POST|REQUEST)/gi,
        // Ruby HTTP
        /Net::HTTP\.get\s*\([^)]*params\[/gi,
        /open-uri.*?open\s*\([^)]*params/gi,
        // ========== ENHANCED JAVA SSRF PATTERNS ==========
        // Java URL.openConnection with user input
        /new\s+URL\s*\([^)]*\)\.openConnection\s*\(/gi,
        /URL\s+\w+\s*=\s*new\s+URL\s*\([^)]*request[\s\S]{0,100}\.openConnection/gi,
        // Java HttpURLConnection from user URL
        /HttpURLConnection[\s\S]{0,50}new\s+URL\s*\([^)]*request/gi,
        /\(HttpURLConnection\)\s*new\s+URL\s*\([^)]*\+/gi,
        // Java URL with string concatenation
        /new\s+URL\s*\([^)]*\+[^)]*\)/gi,
        // Java Apache HttpClient
        /HttpGet\s*\([^)]*request\.getParameter/gi,
        /HttpPost\s*\([^)]*request\.getParameter/gi,
        /new\s+HttpGet\s*\([^)]*\+/gi,
        /new\s+HttpPost\s*\([^)]*\+/gi,
        // Java OkHttp
        /Request\.Builder\s*\(\s*\)\.url\s*\([^)]*request/gi,
        /\.url\s*\(\s*\w+\s*\)[\s\S]{0,50}build\s*\(\s*\)/gi,
        // Java URLConnection
        /URLConnection\s+\w+\s*=[\s\S]{0,50}openConnection/gi,
        // Java Spring WebClient
        /WebClient.*?\.get\s*\(\s*\)\.uri\s*\([^)]*request/gi,
        // Java image download (common SSRF vector)
        /ImageIO\.read\s*\(\s*new\s+URL/gi,
        // Java fetching with variable URL
        /String\s+\w*[Uu]rl\w*\s*=\s*request\.getParameter[\s\S]{0,150}new\s+URL\s*\(\s*\w*[Uu]rl/gi,
      ],
      severity: 'critical',
    })

    // CWE-117: Log Injection
    this.addRule({
      cweId: 'CWE-117',
      name: 'Log Injection',
      category: 'injection',
      sources: ['req.body', 'req.query', 'req.headers', 'input'],
      sinks: [
        'console.log',
        'logger.info',
        'log.info',
        'logging.info',
        'Log.i',
        'winston',
        'bunyan',
        'pino',
      ],
      sanitizers: [
        'sanitize',
        'escape',
        'encode',
        'stripNewlines',
        'replaceAll',
      ],
      patterns: [
        // ========== ENHANCED NODE.JS LOG INJECTION PATTERNS ==========
        // console.log with user input - direct
        /console\.(?:log|info|warn|error|debug)\s*\(\s*req\.(?:query|body|params|headers)\./gi,
        /console\.(?:log|info|warn|error|debug)\s*\(\s*`[^`]*\$\{[^}]*req\.(?:query|body|params)/gi,
        /console\.(?:log|info|warn|error|debug)\s*\([^)]*\+[^)]*req\.(?:query|body|params)/gi,
        // console.log with variable that may contain user input
        /console\.(?:log|info|warn|error|debug)\s*\(\s*\w+\s*\)/gi,
        /console\.(?:log|info|warn|error|debug)\s*\(\s*`[^`]*\$\{[^}]*\w+[^}]*\}`\s*\)/gi,
        // Variable assignment from request followed by logging
        /(?:const|let|var)\s+\w+\s*=\s*req\.(?:query|body|params|headers)[\s\S]{0,100}console\.(?:log|info|warn|error)/gi,
        // Winston logger with user input
        /winston\.(?:log|info|warn|error|debug)\s*\([^)]*req\.(?:query|body|params)/gi,
        /logger\.(?:log|info|warn|error|debug)\s*\([^)]*req\.(?:query|body|params)/gi,
        // Bunyan logger
        /bunyan\.(?:info|warn|error|debug)\s*\([^)]*req\.(?:query|body|params)/gi,
        // Pino logger
        /pino\.(?:info|warn|error|debug)\s*\([^)]*req\.(?:query|body|params)/gi,
        // Template literal logging with user input
        /(?:console|logger|log)\.(?:log|info|warn|error|debug)\s*\(\s*`[^`]*\$\{[^}]*(?:user|input|query|body|params)/gi,
        // Logging HTTP headers (common attack vector)
        /(?:console|logger|log)\.(?:log|info|warn|error|debug)\s*\([^)]*req\.headers\[/gi,
        /(?:console|logger|log)\.(?:log|info|warn|error|debug)\s*\([^)]*req\.get\s*\(\s*['"](?:user-agent|referer|x-forwarded-for)/gi,
        // Express request logging
        /(?:console|logger)\.(?:log|info)\s*\([^)]*req\.(?:ip|originalUrl|path|method)/gi,
        // Python logging
        /logging\.(?:info|warning|error|debug)\s*\([^)]*request\./gi,
        /logger\.(?:info|warning|error|debug)\s*\([^)]*request\./gi,
        // Python f-string logging
        /logging\.(?:info|warning|error|debug)\s*\(\s*f['"][^'"]*\{[^}]*request/gi,
        // ========== ENHANCED JAVA LOG INJECTION PATTERNS ==========
        // Java Logger with user input
        /Logger\.getLogger[\s\S]{0,100}\.(?:info|warning|severe|fine)\s*\([^)]*request\.getParameter/gi,
        /LOGGER\.(?:info|warn|error|debug)\s*\([^)]*request\.getParameter/gi,
        // Java logger with string concatenation (catches: logger.info("text" + variable))
        /logger\.(?:info|warn|error|debug|fine|severe)\s*\(\s*["'][^"']*["']\s*\+/gi,
        /LOGGER\.(?:info|warn|error|debug)\s*\(\s*["'][^"']*["']\s*\+/gi,
        // Logger with variable concatenation
        /logger\.(?:info|warn|error|debug|fine|severe)\s*\([^)]*\+[^)]*\+/gi,
        // Java Log4j patterns
        /log4j\.(?:info|warn|error|debug)\s*\([^)]*request/gi,
        /LogManager\.getLogger[\s\S]{0,100}\.(?:info|warn|error)\s*\([^)]*request/gi,
        // Java SLF4J patterns
        /LoggerFactory\.getLogger[\s\S]{0,100}\.(?:info|warn|error|debug)\s*\([^)]*request/gi,
        /slf4j\.Logger[\s\S]{0,100}\.(?:info|warn|error)\s*\([^)]*request/gi,
        // Java System.out with user input
        /System\.out\.println\s*\([^)]*request\.getParameter/gi,
        /System\.out\.println\s*\([^)]*\+[^)]*request\./gi,
        /System\.err\.println\s*\([^)]*request/gi,
        // Java logging with string format
        /logger\.(?:info|warn|error)\s*\(\s*["'][^"']*\{\}[^"']*["']\s*,\s*request\.getParameter/gi,
        /log\.(?:info|warn|error)\s*\(\s*String\.format\s*\([^)]*request/gi,
        // Java logging headers (common attack vector)
        /logger\.(?:info|debug)\s*\([^)]*getHeader\s*\(\s*["'](?:User-Agent|Referer|X-Forwarded-For)/gi,
        // ========== PHP LOG INJECTION PATTERNS ==========
        // PHP error_log with user input
        /error_log\s*\([^)]*\$_(?:GET|POST|REQUEST|SERVER)/gi,
        /error_log\s*\([^)]*\.\s*\$/gi,
        // PHP syslog
        /syslog\s*\([^)]*\$_(?:GET|POST|REQUEST)/gi,
        // Monolog
        /\$logger->(?:info|warning|error|debug)\s*\([^)]*\$_(?:GET|POST|REQUEST)/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'User input logged without sanitization - may allow log forging/injection attacks that can corrupt log files, inject false entries, or exploit log viewers',
      recommendation:
        'Sanitize log inputs by removing/encoding newlines (\\n, \\r) and control characters. Use structured logging (JSON) instead of string concatenation. Never log raw user input directly.',
    })

    // CWE-78: Enhanced Command Injection for all languages
    this.updateRule('CWE-78', {
      patterns: [
        // JavaScript/Node.js - GENERIC patterns (match ANY variable interpolation)
        // exec/execSync with template literals containing ANY variable
        /\bexec\s*\(\s*`[^`]*\$\{[^}]+\}/gi,
        /\bexecSync\s*\(\s*`[^`]*\$\{[^}]+\}/gi,
        // exec/execSync with string concatenation
        /\bexec(?:Sync)?\s*\([^)]*\+[^)]*\)/gi,
        // child_process.exec with template literals or concatenation
        /child_process\.exec(?:Sync)?\s*\(\s*`[^`]*\$\{[^}]+\}/gi,
        /child_process\.exec(?:Sync)?\s*\([^)]*\+[^)]*\)/gi,
        // Variable command built earlier (template/concat) then exec(cmd).
        // A dotted receiver is RegExp#exec or another method, not a shell call.
        /(?<![.\w])(?:exec|execSync)\s*\(\s*[A-Za-z_$][\w$]*\s*[,)]/gi,
        /child_process\s*\.\s*(?:exec|execSync)\s*\(\s*[A-Za-z_$][\w$]*\s*[,)]/gi,
        /(?:const|let|var)\s+(\w+)\s*=\s*`[^`]*\$\{[^}]+\}[^`]*`[\s\S]{0,500}(?<![.\w])(?:exec|execSync|spawn|spawnSync)\s*\(\s*\1\b/gim,
        /`[^`]*\$\{[^}]+\}[^`]*`[\s\S]{0,300}(?<![.\w])(?:exec|execSync)\s*\(/gim,
        // spawn with shell: true (dangerous)
        /spawn\s*\([^)]*,\s*[^)]*,\s*\{[^}]*shell\s*:\s*true/gi,
        // Shell commands in template literals (backticks in shell context)
        /shell\.exec\s*\([^)]*\+/gi,
        /execa\s*\([^)]*\+/gi,
        // Request-specific patterns (more targeted)
        /exec\s*\(\s*`[^`]*\$\{[^}]*req\./gi,
        /child_process\.spawn\s*\([^)]*,\s*\[[^\]]*req\./gi,
        // Python
        /os\.system\s*\([^)]*\+[^)]*\)/gi,
        /os\.system\s*\([^)]*f["'][^'"]*\{/gi,
        /os\.system\s*\([^)]*request\./gi,
        /os\.popen\s*\([^)]*\+[^)]*\)/gi,
        /subprocess\.(?:call|run|Popen)\s*\([^)]*shell\s*=\s*True/gi,
        /subprocess\.(?:call|run|Popen)\s*\(\s*[f'"][^'"]*\{/gi,
        // PHP
        /(?:exec|system|passthru|shell_exec|popen|proc_open)\s*\([^)]*\$_(?:GET|POST|REQUEST)/gi,
        /(?:exec|system|passthru|shell_exec|popen|proc_open)\s*\([^)]*\.\s*\$/gi,
        /`[^`]*\$_(?:GET|POST|REQUEST)/gi,
        // Java
        /Runtime\.getRuntime\s*\(\s*\)\.exec\s*\([^)]*\+[^)]*\)/gi,
        /Runtime\.getRuntime\s*\(\s*\)\.exec\s*\([^)]*request\.getParameter/gi,
        /Runtime\.getRuntime\s*\(\s*\)\.exec\s*\(\s*command\s*\)/gi,
        // Go os/exec with a concatenated shell string
        /exec\.Command\s*\([^)]*\+/gi,
        /ProcessBuilder\s*\([^)]*request\.getParameter/gi,
        /new\s+ProcessBuilder\s*\([^)]*\+[^)]*\)/gi,
        // Ruby
        /system\s*\([^)]*params\[/gi,
        /`[^`]*#\{[^}]*params/gi,
        /%x\([^)]*#\{[^}]*params/gi,
      ],
      severity: 'critical',
    })

    // CWE-89: Enhanced SQL Injection for all languages
    this.updateRule('CWE-89', {
      patterns: [
        // Generic string concatenation with SQL (require SQL shape, not English "Update")
        /['"]\s*\b(?:SELECT|INSERT|UPDATE|DELETE)\b\s+(?:FROM|INTO|SET|[\w*`["'])[\s\S]{0,120}?['"]\s*\+/gi,
        /\b(?:SELECT|INSERT)\b[\s\S]{0,80}\bFROM\b[\s\S]{0,120}?\$\{[^}]+\}/gi,
        /\bUPDATE\b\s+[\w.`"]+\s+SET\b[\s\S]{0,120}?\$\{[^}]+\}/gi,
        /\bDELETE\b\s+FROM\b[\s\S]{0,120}?\$\{[^}]+\}/gi,
        /f["']\s*\b(?:SELECT|INSERT|UPDATE|DELETE)\b.*?\{/gi,
        // JavaScript/Node.js — sink-anchored
        /\.query\s*\(\s*['"][^'"]*(?:\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b)[^'"]*['"]\s*\+/gi,
        /\.query\s*\(\s*`[^`]*(?:\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b)[^`]*\$\{/gi,
        /db\.(?:query|execute|run)\s*\([^)]*\+[^)]*req\./gi,
        /knex\.raw\s*\([^)]*\+[^)]*\)/gi,
        /sequelize\.query\s*\([^)]*\+[^)]*\)/gi,
        // Python
        /cursor\.execute\s*\([^)]*%\s*\([^)]*request\./gi,
        /cursor\.execute\s*\(\s*f["'][^'"]*\{/gi,
        /cursor\.execute\s*\([^)]*\.format\s*\([^)]*request\./gi,
        /connection\.execute\s*\([^)]*\+[^)]*\)/gi,
        // PHP
        /(?:mysql_query|mysqli_query|pg_query)\s*\([^)]*\.\s*\$_(?:GET|POST|REQUEST)/gi,
        /\$(?:pdo|db|conn)->query\s*\([^)]*\.\s*\$/gi,
        /\$(?:pdo|db|conn)->exec\s*\([^)]*\.\s*\$/gi,
        // Java
        /Statement\.execute(?:Query|Update)?\s*\([^)]*\+[^)]*\)/gi,
        /createStatement\s*\(\s*\).*?execute.*?\+/gi,
        /jdbcTemplate\.(?:query|update)\s*\([^)]*\+[^)]*request/gi,
        // Ruby
        /(?:find_by_sql|execute)\s*\([^)]*#\{[^}]*params/gi,
        /where\s*\([^)]*#\{[^}]*params/gi,
        // C#/.NET
        /SqlCommand\s*\([^)]*\+[^)]*\)/gi,
        /ExecuteReader\s*\(\s*\).*?CommandText\s*=.*?\+/gi,
        // Prisma $queryRawUnsafe takes a plain (non-tagged-template) string,
        // so it bypasses Prisma's own auto-parameterization.
        /\$queryRawUnsafe\s*\([^)]*\+[^)]*\)/gi,
        /\$queryRawUnsafe\s*\([^)]*\$\{/gi,
      ],
      severity: 'critical',
    })

    // CWE-312: Cleartext Storage of Sensitive Information
    this.addRule({
      cweId: 'CWE-312',
      name: 'Cleartext Storage of Sensitive Information',
      category: 'cryptography',
      sources: [],
      sinks: [],
      sanitizers: ['encrypt', 'hash', 'bcrypt'],
      patterns: [
        // Storing passwords in plaintext
        /user\.password\s*=\s*(?:req\.body\.password|password)/gi,
        /password\s*:\s*(?:req\.body\.password|plainPassword)/gi,
        /\.save\s*\(\s*\{[^}]*password\s*:\s*(?!bcrypt|hash)/gi,
        // localStorage/sessionStorage sensitive data
        /localStorage\.setItem\s*\([^)]*(?:password|token|secret|apiKey)/gi,
        /sessionStorage\.setItem\s*\([^)]*(?:password|token|secret)/gi,
        // Cookie without encryption
        /document\.cookie\s*=.*?(?:password|token|secret)=/gi,
        /res\.cookie\s*\([^)]*(?:password|token|secret)/gi,
        // Writing sensitive data to files
        /writeFile.*?(?:password|secret|key|token)/gi,
        /fwrite\s*\([^)]*(?:password|secret|key)/gi,
      ],
      severity: 'high',
      enabled: true,
      description: 'Sensitive information stored in cleartext',
      recommendation:
        'Always encrypt sensitive data before storage. Use bcrypt/argon2 for passwords.',
    })

    // CWE-319: Cleartext Transmission of Sensitive Information
    this.addRule({
      cweId: 'CWE-319',
      name: 'Cleartext Transmission of Sensitive Information',
      category: 'cryptography',
      sources: [],
      sinks: [],
      sanitizers: ['https', 'tls', 'ssl'],
      patterns: [
        // HTTP URLs for sensitive operations
        /http:\/\/[^/]*\/(?:login|auth|payment|checkout|api\/(?:user|account))/gi,
        /fetch\s*\(\s*['"]http:\/\//gi,
        /axios\.(?:get|post)\s*\(\s*['"]http:\/\//gi,
        // Disabled SSL verification
        /rejectUnauthorized\s*:\s*false/gi,
        /verify\s*=\s*False/gi,
        /CURLOPT_SSL_VERIFYPEER.*?false/gi,
        /InsecureRequestWarning/gi,
        // .NET disable certificate validation
        /ServerCertificateValidationCallback\s*=.*?true/gi,
      ],
      severity: 'medium',
      enabled: true,
      description: 'Sensitive data transmitted over unencrypted channel',
      recommendation:
        'Use HTTPS for all sensitive data transmission. Never disable SSL/TLS verification.',
    })

    // CWE-384: Session Fixation
    this.addRule({
      cweId: 'CWE-384',
      name: 'Session Fixation',
      category: 'authentication',
      sources: ['req.query', 'req.body', 'req.cookies'],
      sinks: ['session', 'req.session'],
      sanitizers: [
        'regenerate',
        'destroy',
        'newSession',
        'session_regenerate_id',
      ],
      patterns: [
        // Setting session ID from user-controlled input (classic fixation)
        /req\.session\.id\s*=\s*req\./gi,
        /req\.sessionID\s*=\s*req\./gi,
        /(?:req\.)?session(?:ID|\.id)\s*=\s*(?:req\.(?:query|body|params|cookies)|params\[|request\.(?:query|body|params))/gi,
        /session_id\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/gi,
        /\$session(?:id|Id)\s*=\s*\$_(?:GET|POST|REQUEST|COOKIE)/gi,
        // Express/Passport: assign identity into session without regenerate nearby
        /req\.session\.(?:user|userId|passport|authenticated)\s*=(?![\s\S]{0,250}?(?:req\.session\.regenerate|session\.regenerate|session_regenerate_id))/gi,
        /req\.login\s*\([^)]*\)(?![\s\S]{0,250}?(?:req\.session\.regenerate|session\.regenerate))/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Session ID accepted from user input or not regenerated after authentication',
      recommendation:
        'Regenerate session ID after successful authentication. Never accept session IDs from user input.',
    })

    // CWE-295: Improper Certificate Validation
    this.addRule({
      cweId: 'CWE-295',
      name: 'Improper Certificate Validation',
      category: 'cryptography',
      sources: [],
      sinks: [],
      sanitizers: [],
      patterns: [
        // Node.js
        /rejectUnauthorized\s*:\s*false/gi,
        /process\.env\.NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]/gi,
        /NODE_TLS_REJECT_UNAUTHORIZED=0/gi,
        // Python
        /verify\s*=\s*False/gi,
        /ssl\._create_unverified_context/gi,
        /CERT_NONE/gi,
        // Java
        /TrustManager.*?checkServerTrusted.*?return/gi,
        /HostnameVerifier.*?verify.*?return\s+true/gi,
        /setDefaultHostnameVerifier.*?ALLOW_ALL/gi,
        // PHP
        /CURLOPT_SSL_VERIFYPEER.*?false/gi,
        /CURLOPT_SSL_VERIFYHOST.*?0/gi,
        // C#
        /ServerCertificateValidationCallback\s*=.*?true/gi,
        /ServicePointManager\.ServerCertificateValidationCallback/gi,
        // Go
        /InsecureSkipVerify\s*:\s*true/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'SSL/TLS certificate validation disabled - vulnerable to MITM attacks',
      recommendation:
        'Never disable certificate validation in production. Use proper certificate management.',
    })

    // CWE-330: Use of Insufficiently Random Values
    this.addRule({
      cweId: 'CWE-330',
      name: 'Use of Insufficiently Random Values',
      category: 'cryptography',
      sources: [],
      sinks: [],
      sanitizers: ['crypto.randomBytes', 'secrets', 'SecureRandom'],
      patterns: [
        // JavaScript weak random
        /Math\.random\s*\(\s*\).*?(?:token|session|password|key|secret|id)/gi,
        /(?:token|session|password|key|secret|id).*?Math\.random\s*\(\s*\)/gi,
        // Python weak random - with keywords
        /random\.(?:randint|random|choice)\s*\(.*?(?:token|session|password|key|secret)/gi,
        // Python weak random - generic (catches any usage in security contexts)
        /\brandom\.(?:randint|random|choice|randrange)\s*\(/gi,
        // Java weak random - relaxed patterns
        /new\s+Random\s*\(\s*\)/gi, // Catches any java.util.Random instantiation
        // Instantiation only: a bare `java.util.Random` is also a declared type
        // (`Random numGen = SecureRandom.getInstance(..)`, helper parameters), and
        // SecureRandom extends Random, so the type name alone proves nothing.
        /new\s+java\.util\.Random\s*\(/gi,
        /Random\s+\w+\s*=\s*new\s+Random\s*\(\s*\)/gi,
        // (Removed: bare `Random\b.*?next...` matched any use-site variable
        // literally named "RANDOM"/"random" regardless of its declared type -
        // e.g. `private static final SecureRandom RANDOM = ...` then
        // `RANDOM.nextInt(...)` many lines later, where the same-line-only
        // sanitizer check never sees the SecureRandom declaration. The three
        // patterns above already catch actual java.util.Random instantiation.
        // PHP weak random
        // Word boundary + no member access: `listBrand(keyword, ...)` and
        // `obj.rand(...)` are not PHP rand()/mt_rand().
        /(?<![\w$.>])(?:rand|mt_rand)\s*\(.*?(?:token|session|password|key|secret)/gi,
        // C# weak random
        /new\s+Random\s*\(\s*\)\.Next/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Weak random number generator used for security-sensitive values',
      recommendation:
        'Use cryptographically secure random: crypto.randomBytes (Node.js), secrets (Python), SecureRandom (Java)',
    })

    // CWE-79: Enhanced XSS with more DOM sinks
    this.updateRule('CWE-79', {
      patternNot: [
        // res.json is application/json — not an HTML XSS sink
        /\bres\.json\s*\(/i,
        // Error-message echoes are not classic reflected XSS from user input
        /\$\{(?:err|error)\.(?:message|stack|name)\}/i,
        /(?:err|error)\.(?:message|stack)\s*\)/i,
      ],
      patterns: [
        // innerHTML and similar
        /\.innerHTML\s*=\s*[^'"]/gi,
        /\.outerHTML\s*=\s*[^'"]/gi,
        /\.insertAdjacentHTML\s*\(/gi,
        /document\.write\s*\(/gi,
        /document\.writeln\s*\(/gi,
        // React dangerouslySetInnerHTML
        /dangerouslySetInnerHTML\s*[=:]\s*\{/gi,
        /__html\s*:\s*[`'"]/gi,
        // jQuery sinks
        /\$\([^)]*\)\.(?:html|append|prepend|after|before|replaceWith)\s*\([^)]*\+/gi,
        /\$\([^)]*\)\.(?:html|append|prepend|after|before|replaceWith)\s*\([^)]*req\./gi,
        // DOM sinks via document methods
        /document\.(?:body|head)\.innerHTML/gi,
        /\.setAttribute\s*\(\s*['"](?:onclick|onerror|onload|onmouseover)/gi,
        // Template literals with user input to HTML
        /\.innerHTML\s*=\s*`[^`]*\$\{/gi,
        // Server-side rendering
        /res\.send\s*\(\s*['"]<[^'"]*['"]\s*\+[^)]*\)/gi,
        /res\.send\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`\s*\)/gi,
        // ========== ENHANCED NODE.JS/EXPRESS XSS PATTERNS ==========
        // Express res.status().send() chains with template literals
        /res\.status\s*\(\s*\d+\s*\)\.send\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`\s*\)/gi,
        /res\.status\s*\([^)]*\)\.send\s*\(\s*`[^`]*\$\{/gi,
        /res\.status\s*\([^)]*\)\.send\s*\([^)]*\+[^)]*\)/gi,
        // res.status().json() with HTML context (e.g., error messages with user input)
        /res\.status\s*\([^)]*\)\.json\s*\([^)]*`[^`]*\$\{/gi,
        /res\.status\s*\([^)]*\)\.json\s*\(\s*\{[^}]*:\s*`[^`]*\$\{/gi,
        // Response method chains with user input
        /res\.(?:status|type|set)\s*\([^)]*\)\.send\s*\([^)]*req\.(?:query|body|params|headers)\./gi,
        // Express render with unescaped variables
        /res\.render\s*\([^)]*,\s*\{[^}]*:\s*req\.(?:query|body|params)\./gi,
        // Template string in response with user input
        /res\.(?:send|end|write)\s*\(\s*`[^`]*\$\{[^}]*req\.(?:query|body|params)/gi,
        // Express response with string concatenation including user input
        /res\.send\s*\([^)]*\+[^)]*req\.(?:query|body|params)\./gi,
        /res\.send\s*\(\s*['"][^'"]*['"]\s*\+\s*\w+\s*\)/gi,
        // Koa.js XSS patterns
        /ctx\.body\s*=\s*`[^`]*\$\{/gi,
        /ctx\.body\s*=\s*['"]<[^'"]*['"]\s*\+/gi,
        // Fastify response XSS
        /reply\.send\s*\(\s*`[^`]*\$\{/gi,
        /reply\.type\s*\([^)]*\)\.send\s*\(\s*`[^`]*\$\{/gi,
        // PHP
        /echo\s+.*?\$_(?:GET|POST|REQUEST|COOKIE)/gi,
        /print\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)/gi,
        // Python/Flask/Django
        /render_template_string\s*\([^)]*\+[^)]*\)/gi,
        /HttpResponse\s*\([^)]*\+[^)]*request\./gi,
        /mark_safe\s*\([^)]*request\./gi,
        // Flask Markup() marks HTML as safe — concat with request data is XSS
        /Markup\s*\(\s*['"]<[^'"]*['"]\s*\+/gi,
        /Markup\s*\([^)]*request\.(?:args|form|data|json)/gi,
        /Markup\s*\([^)]*\+\s*request\./gi,
        // Angular bypassSecurityTrust
        /bypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)/gi,
        // Vue v-html with user input
        /v-html\s*=\s*["'][^"']*(?:input|user|query|param)/gi,
        // Spring MVC - Model attribute with unsanitized input
        /model\.addAttribute\s*\([^)]*request\.getParameter/gi,
        // Thymeleaf unsafe expression
        /th:utext\s*=\s*["']\$\{/gi,
      ],
      severity: 'critical',
    })

    // CWE-22: Enhanced Path Traversal
    this.updateRule('CWE-22', {
      patterns: [
        // Explicit path traversal sequences
        /\.\.[\/\\]/gi,
        /%2e%2e[%2f%5c]/gi,
        /\.\.%(?:2f|5c)/gi,
        // Node.js basic patterns
        /fs\.(?:readFile|writeFile|unlink|readdir|stat).*?req\.(?:query|body|params)/gi,
        /fs\.(?:readFile|writeFile|unlink|readdir|stat)\s*\([^)]*\+[^)]*\)/gi,
        /(?:const|let|var)\s+(\w+)\s*=\s*["'][^"']+["']\s*\+[\s\S]{0,200}fs\.readFileSync\s*\(\s*\1\s*\)/gi,
        /path\.join\s*\([^)]*,\s*req\.(?:query|body|params)/gi,
        /require\s*\([^)]*\+[^)]*req\./gi,
        // ========== ENHANCED NODE.JS PATH TRAVERSAL PATTERNS ==========
        // path.join with __dirname and user input - CRITICAL: path.join does NOT sanitize!
        /path\.join\s*\(\s*__dirname\s*,\s*req\.(?:query|body|params)\./gi,
        /path\.join\s*\(\s*__dirname\s*,\s*\w+\s*\)/gi,
        /path\.join\s*\([^)]*,\s*\w+\s*\)[\s\S]{0,100}(?:fs\.readFile|res\.sendFile|fs\.createReadStream)\s*\(/gi,
        // path.resolve with user input - also does NOT sanitize traversal
        /path\.resolve\s*\([^)]*req\.(?:query|body|params)\./gi,
        /path\.resolve\s*\(\s*\w+\s*\+/gi,
        /path\.resolve\s*\([^)]*,\s*\w+\s*\)/gi,
        // File operations after path.join/resolve without validation
        /const\s+\w+\s*=\s*path\.(?:join|resolve)\s*\([^)]*\)[\s\S]{0,150}fs\.(?:readFile|readFileSync|createReadStream)/gi,
        /let\s+\w+\s*=\s*path\.(?:join|resolve)\s*\([^)]*\)[\s\S]{0,150}fs\.(?:readFile|readFileSync|createReadStream)/gi,
        // Textbook plant: readFileSync(join(base, unsanitizedParam)) — bare join/readFileSync imports
        /(?:^|[^\w.])(?:readFileSync|readFile)\s*\(\s*(?:path\.)?join\s*\(\s*[^,)]+\s*,\s*[A-Za-z_$][\w$]*/gi,
        /(?:^|[^\w.])(?:readFileSync|readFile)\s*\(\s*(?:path\.)?(?:join|resolve)\s*\([^)]*\$\{/gi,
        /fs\.(?:readFileSync|readFile)\s*\(\s*(?:path\.)?join\s*\(\s*[^,)]+\s*,\s*[A-Za-z_$][\w$]*/gi,
        // Function-parameter taint: (…, fileName) { … readFileSync(join(base, fileName))
        /function\s+\w+\s*\([^)]*\b([A-Za-z_$][\w$]*)\s*\)\s*\{[\s\S]{0,400}(?:fs\.)?(?:readFileSync|readFile|createReadStream)\s*\(\s*(?:path\.)?join\s*\([^)]*\1/gim,
        /\([^)]*\b([A-Za-z_$][\w$]*)\s*\)\s*(?:=>|\{)[\s\S]{0,300}(?:fs\.)?(?:readFileSync|readFile)\s*\(\s*(?:path\.)?join\s*\([^)]*\1/gim,
        // Express sendFile with path.join
        /res\.sendFile\s*\(\s*path\.join\s*\([^)]*,\s*\w+/gi,
        /res\.sendFile\s*\(\s*path\.resolve\s*\([^)]*,\s*\w+/gi,
        /res\.sendFile\s*\(\s*\w+\s*\)/gi,
        // fs.createReadStream with variable path
        /fs\.createReadStream\s*\(\s*path\.(?:join|resolve)/gi,
        /fs\.createReadStream\s*\(\s*\w+\s*\)/gi,
        // Variable assignment from req followed by file operation (sink-anchored)
        /(?:const|let|var)\s+\w+\s*=\s*req\.(?:query|body|params)\.\w+[\s\S]{0,300}(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|unlink)|res\.(?:sendFile|download)|(?:^|[^\w.])readFile)\s*\(/gi,
        // Template literal paths with user input
        /fs\.(?:readFile|readFileSync|writeFile)\s*\(\s*`[^`]*\$\{/gi,
        // Python
        /open\s*\([^)]*request\./gi,
        /open\s*\([^)]*\+[^)]*\)/gi,
        /os\.path\.join\s*\([^)]*request\./gi,
        /send_file\s*\([^)]*request\./gi,
        // PHP - direct user input
        /(?:include|require|include_once|require_once)\s*\([^)]*\$_(?:GET|POST|REQUEST)/gi,
        /(?:file_get_contents|readfile|fopen)\s*\([^)]*\$_(?:GET|POST|REQUEST)/gi,
        /(?:file_get_contents|readfile|fopen)\s*\([^)]*\.\s*\$/gi,
        // PHP - variable from user input used in file operation (multiline)
        /\$\w+\s*=\s*\$_(?:GET|POST|REQUEST)\s*\[[^\]]+\]\s*;[\s\S]{0,100}file_get_contents\s*\(\s*\$\w+\s*\)/gim,
        /\$\w+\s*=\s*\$_(?:GET|POST|REQUEST)\s*\[[^\]]+\]\s*;[\s\S]{0,100}include\s*\(/gim,
        // PHP - include with string + variable + string concatenation
        /include\s*\(\s*['"][^'"]+['"]\s*\.\s*\$\w+\s*\.\s*['"][^'"]+['"]\s*\)/gi,
        // Java - basic patterns
        /new\s+File\s*\([^)]*request\.getParameter/gi,
        /new\s+FileInputStream\s*\([^)]*request\.getParameter/gi,
        /new\s+(?:java\.io\.)?FileInputStream\s*\([^)]*\+\s*\w+/gi,
        /new\s+(?:java\.io\.)?FileInputStream\s*\(\s*"[^"]*"\s*\+\s*\w+/gi,
        /String\s+\w+\s*=\s*request\.getParameter[\s\S]{0,200}new\s+(?:java\.io\.)?FileInputStream\s*\([^)]*\+/gi,
        /Paths\.get\s*\([^)]*request\.getParameter/gi,
        // Ruby
        /File\.(?:read|open|delete)\s*\([^)]*params\[/gi,
        /send_file\s*\([^)]*params\[/gi,
        // ========== ENHANCED JAVA PATH TRAVERSAL PATTERNS ==========
        // Java FileInputStream with variable from request
        /String\s+\w+\s*=\s*request\.getParameter[\s\S]{0,150}new\s+FileInputStream\s*\(\s*\w+\s*\)/gi,
        /String\s+\w+\s*=\s*request\.getParameter[\s\S]{0,150}new\s+File\s*\(\s*\w+\s*\)/gi,
        // Java BufferedReader with FileReader
        /new\s+BufferedReader\s*\(\s*new\s+FileReader\s*\([^)]*request\.getParameter/gi,
        /new\s+FileReader\s*\([^)]*request\.getParameter/gi,
        // Java Files.readAllBytes with Paths.get
        /Files\.readAllBytes\s*\(\s*Paths\.get\s*\([^)]*request/gi,
        /Files\.readAllLines\s*\(\s*Paths\.get\s*\([^)]*request/gi,
        /Files\.lines\s*\(\s*Paths\.get\s*\([^)]*request/gi,
        // Java resource loading
        /getClass\s*\(\s*\)\.getResource\s*\([^)]*\+/gi,
        /getResourceAsStream\s*\([^)]*\+/gi,
        // Java Spring resource loading
        /new\s+ClassPathResource\s*\([^)]*\+/gi,
        /new\s+FileSystemResource\s*\([^)]*request/gi,
        // Java servlet getRealPath
        /getServletContext\s*\(\s*\)\.getRealPath\s*\([^)]*request/gi,
        /getRealPath\s*\([^)]*\+/gi,
        // Java download file patterns
        /setHeader\s*\(\s*["']Content-Disposition["'][\s\S]{0,100}request\.getParameter/gi,
        // Java File with string concatenation
        /new\s+File\s*\([^)]*\+[^)]*\)/gi,
        // Java FileInputStream without validation
        /new\s+FileInputStream\s*\(\s*\w+\s*\)(?![\s\S]{0,50}(?:normalize|canonical|startsWith))/gi,
        // ========== ADDITIONAL JAVA PATTERNS (RELAXED FOR BETTER DETECTION) ==========
        // Paths.get with comma-separated paths (matches: Paths.get("/dir/", filename))
        /Paths\.get\s*\(\s*["'][^"']+["']\s*,\s*\w+/gi,
        /Paths\.get\s*\(\s*["'][^"']+["']\s*,\s*\w+\s*,/gi, // Multiple args
        /new\s+File\s*\(\s*["'][^"']+["']\s*,\s*\w+\s*\)/gi,
        // FileOutputStream with user input
        /new\s+FileOutputStream\s*\([^)]*\+[^)]*\)/gi,
        // Java file read operations with ANY path variable (relaxed pattern)
        /Files\.(?:readAllBytes|readString|readAllLines|write)\s*\(\s*[a-zA-Z_]\w*\s*\)/gi,
        /Files\.(?:readAllBytes|readString|readAllLines|write)\s*\(\s*\w+\.toPath\s*\(\s*\)\s*\)/gi,
        // MultipartFile transfer (common Spring pattern)
        /\.transferTo\s*\(\s*\w+(?:Path)?\.toFile\s*\(\s*\)\s*\)/gi,
      ],
      severity: 'high',
    })

    // CWE-502: Enhanced Deserialization
    this.updateRule('CWE-502', {
      patterns: [
        // Python
        /pickle\.loads?\s*\(/gi,
        /cPickle\.loads?\s*\(/gi,
        // Unsafe yaml.load only — SafeLoader / safe_load are not RCE sinks
        /yaml\.unsafe_load\s*\(/gi,
        /yaml\.load\s*\((?:(?!SafeLoader|safe_load)[^)])*\)/gi,
        /marshal\.loads?\s*\(/gi,
        /shelve\.open\s*\(/gi,
        // PHP
        /unserialize\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)/gi,
        /unserialize\s*\([^)]*\)/gi,
        // Java - prefer `new ObjectInputStream` (avoid duplicate of bare ObjectInputStream()
        /new\s+ObjectInputStream\s*\(/gi,
        /\.readObject\s*\(\s*\)/gi,
        /XMLDecoder\s*\(/gi,
        /xstream\.fromXML\s*\(/gi,
        /XStream\s*\(\s*\)\.fromXML/gi,
        /JsonParser.*?readValueAs/gi,
        // .NET
        /BinaryFormatter.*?Deserialize/gi,
        /NetDataContractSerializer.*?ReadObject/gi,
        /LosFormatter.*?Deserialize/gi,
        /ObjectStateFormatter.*?Deserialize/gi,
        /SoapFormatter.*?Deserialize/gi,
        /XmlSerializer\s*\([^)]*\)\.Deserialize/gi,
        /JavaScriptSerializer.*?Deserialize/gi,
        // Ruby
        /Marshal\.load/gi,
        /YAML\.load\s*\([^)]*\)(?!.*safe)/gi,
        // Node.js
        /node-serialize/gi,
        /serialize-javascript/gi,
        /funcster/gi,
        // ========== ENHANCED JAVA DESERIALIZATION PATTERNS ==========
        // Java ObjectInputStream from request input stream
        /new\s+ObjectInputStream\s*\(\s*request\.getInputStream/gi,
        /ObjectInputStream\s*\(\s*request\.getInputStream\s*\(\s*\)\s*\)/gi,
        // Java ObjectInputStream from file (common attack vector)
        /new\s+ObjectInputStream\s*\(\s*new\s+FileInputStream/gi,
        // Java deserialization in doPost
        /void\s+doPost[\s\S]{0,300}ObjectInputStream[\s\S]{0,100}readObject/gi,
        // Java Kryo deserialization (unsafe by default)
        /kryo\.readObject\s*\(/gi,
        /kryo\.readClassAndObject\s*\(/gi,
        /new\s+Kryo\s*\(\s*\)(?![\s\S]{0,100}setRegistrationRequired\s*\(\s*true)/gi,
        // Java Jackson polymorphic deserialization.
        // Any receiver: `mapper.enableDefaultTyping()` is the same gadget
        // sink as `objectMapper.enableDefaultTyping()`. Permissive
        // activateDefaultTyping (LaissezFaire) is decided in java-cwe-checks
        // so a strict BasicPolymorphicTypeValidator is not flagged; this
        // pattern only catches the validator written on the call itself.
        /\b\w+\.enableDefaultTyping\s*\(/gi,
        /@JsonTypeInfo\s*\([^)]*Id\.CLASS/gi,
        /activateDefaultTyping\s*\([^)]*LaissezFaireSubTypeValidator/gi,
        // Java JNDI injection via deserialization
        /InitialContext\s*\(\s*\)\.lookup\s*\([^)]*request/gi,
        /new\s+InitialContext\s*\([\s\S]{0,50}lookup/gi,
        // Java XMLDecoder from input
        /XMLDecoder\s*\(\s*request\.getInputStream/gi,
        /new\s+XMLDecoder\s*\(\s*new\s+BufferedInputStream/gi,
        // Java readUnshared (alternative to readObject)
        /\.readUnshared\s*\(\s*\)/gi,
        // Java SnakeYAML unsafe load
        /new\s+Yaml\s*\(\s*\)\.load\s*\(/gi,
        /yaml\.load\s*\(\s*request/gi,
      ],
      severity: 'critical',
    })

    // CWE-326: Inadequate Encryption Strength
    this.addRule({
      cweId: 'CWE-326',
      name: 'Inadequate Encryption Strength',
      category: 'cryptography',
      sources: [],
      sinks: [],
      sanitizers: [],
      patterns: [
        // Weak key sizes. \b before the keyword group - without it this
        // matched compound identifiers ending in "..._BITS" (e.g. Java's
        // KEY_BITS = 256, GCM_TAG_LENGTH_BITS = 128 - an unrelated GCM auth
        // tag length, not a key size). 256 dropped from the "weak" list -
        // AES-256 is the strong end of the range, not weak (see this rule's
        // own recommendation text below).
        /\b(?:key_?size|keySize|bits)\s*[=:]\s*(?:64|128|512|1024)\b/gi,
        /RSA.*?(?:1024|512)/gi,
        /generateKey.*?(?:128|64)/gi,
        // Weak algorithms (word-boundary — bare DES matched "date", "describe", etc.)
        /\b(?:DES|RC4|RC2|Blowfish|3DES|TripleDES|IDEA)\b/gi,
        /algorithm\s*[=:]\s*['"](?:DES|RC4|RC2|3DES)['"]/gi,
        /createCipher\s*\(\s*['"](?:des|rc4|blowfish)/gi,
        // ECB mode (insecure)
        /\b(?:AES|DES)\b.*?ECB/gi,
        /mode\s*[=:]\s*['"]ECB['"]/gi,
        /CipherMode\.ECB/gi,
      ],
      severity: 'high',
      enabled: true,
      description: 'Weak encryption algorithm or key size detected',
      recommendation:
        'Use AES-256-GCM or ChaCha20-Poly1305. Use RSA with at least 2048-bit keys.',
    })

    // CWE-613: Insufficient Session Expiration
    this.addRule({
      cweId: 'CWE-613',
      name: 'Insufficient Session Expiration',
      category: 'authentication',
      sources: [],
      sinks: [],
      sanitizers: [],
      patterns: [
        // Very long session expiry
        /(?:maxAge|expires|expiry|ttl)\s*[=:]\s*(?:\d{8,}|['"]\d+[yd]['"])/gi,
        /cookie.*?(?:maxAge|expires)\s*[=:]\s*(?:Infinity|\d{8,})/gi,
        // jwt.sign without expiresIn/exp in the argument list (multi-line OK).
        // Nearby TOKEN_EXPIRY / spread config is suppressed by the context classifier.
        /jwt\.sign\s*\((?:(?!expiresIn|\bexp\s*:)[\s\S]){0,240}\)/gi,
        // Remember me without limit
        /rememberMe.*?(?:true|1)(?!.*expire)/gi,
      ],
      // jwt.sign without expiresIn is checked via context classifier; the old
      // `(?!exp|expiresIn)` pattern could not see TOKEN_EXPIRY a few lines up.
      patternNot: [
        /expiresIn\s*:/gi,
        /TOKEN_EXPIRY|SESSION_(?:TTL|EXPIRY)|JWT_EXPIRES/gi,
        /maxAge\s*:/gi,
      ],
      severity: 'medium',
      enabled: true,
      description: 'Session or token without proper expiration',
      recommendation:
        'Set reasonable session expiration times. Use short-lived access tokens with refresh tokens.',
    })

    // CWE-863: Incorrect Authorization
    this.addRule({
      cweId: 'CWE-863',
      name: 'Incorrect Authorization / IDOR',
      category: 'authorization',
      sources: ['req.params', 'req.query', 'req.body'],
      sinks: ['findById', 'findOne', 'get', 'delete', 'update'],
      sanitizers: ['authorize', 'checkPermission', 'verifyOwner'],
      patterns: [
        // Direct object reference without authorization check
        /\.findById\s*\(\s*req\.params\./gi,
        /\.findOne\s*\(\s*\{[^}]*:\s*req\.params/gi,
        /\.deleteOne\s*\(\s*\{[^}]*:\s*req\.params/gi,
        /\.updateOne\s*\(\s*\{[^}]*:\s*req\.params/gi,
        // API endpoints using user-provided IDs directly
        /\/api\/users?\/\:id.*?(?:GET|DELETE|PUT)(?![\s\S]*(?:authorize|checkPermission|req\.user))/gi,
        // SQL queries with user ID from request
        /WHERE\s+id\s*=.*?req\.params/gi,
        /WHERE\s+user_?id\s*=.*?req\.(?:params|query)/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Potential Insecure Direct Object Reference (IDOR) vulnerability',
      recommendation:
        'Always verify authorization before accessing resources. Check if the requesting user owns or has access to the resource.',
    })

    // CWE-1275: Sensitive Cookie with Improper SameSite Attribute
    this.addRule({
      cweId: 'CWE-1275',
      name: 'Sensitive Cookie Without SameSite',
      category: 'authentication',
      sources: [],
      sinks: [],
      sanitizers: [],
      patterns: [
        // Express cookies without sameSite — require multi-arg / options object;
        // SameSite present via spread config is handled by fp-classifier.
        /res\.cookie\s*\(\s*[^,)]+,\s*[^,)]+,\s*\{(?:(?!sameSite)[^}])*\}\s*\)/gi,
        /cookie\s*\([^)]*(?:session|auth|token)[^)]*\{(?:(?!sameSite)[^}])*\}\s*\)/gi,
        // PHP setcookie without SameSite
        /setcookie\s*\([^)]*(?:session|auth|token)(?![\s\S]*[Ss]ame[Ss]ite)/gi,
        // Set-Cookie header without SameSite
        /Set-Cookie:.*?(?:session|auth|token)(?!.*SameSite)/gi,
      ],
      patternNot: [/sameSite\s*:\s*['"`](?:lax|strict|none)['"`]/gi],
      severity: 'medium',
      enabled: true,
      description: 'Session/auth cookie without SameSite attribute',
      recommendation:
        'Set SameSite=Strict or SameSite=Lax on sensitive cookies to prevent CSRF attacks.',
    })

    // CWE-074: JNDI Injection (Java)
    this.addRule({
      cweId: 'CWE-074',
      name: 'JNDI Injection',
      category: 'injection',
      sources: ['request.getParameter', 'req.query', 'req.params', 'req.body'],
      sinks: ['lookup', 'InitialContext', 'Context'],
      sanitizers: ['validateJndiName', 'whitelist'],
      patterns: [
        // JNDI lookup with user input
        /(?:InitialContext|Context).*?\.lookup\s*\([^)]*request\.getParameter/gi,
        /\.lookup\s*\([^)]*\+[^)]*\)/gi,
        /new\s+InitialContext\s*\(\s*\).*?\.lookup\s*\([^)]*[+$]/gi,
        // Common JNDI injection patterns - generic (any variable passed to lookup)
        /(?:ctx|context)\.lookup\s*\(\s*\w+\s*\)/gi,
        /jndi.*?lookup\s*\([^)]*\w+/gi,
        // LDAP/RMI/CORBA JNDI
        /lookup\s*\(\s*["'](?:ldap|rmi|corba|dns):\/\//gi,
        // InitialContext with lookup
        /InitialContext\s*\(\s*\)[\s\S]{0,50}\.lookup\s*\(/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'JNDI injection vulnerability - attacker can load malicious classes from remote servers (Log4Shell pattern)',
      recommendation:
        'Never use user input in JNDI lookups. Whitelist allowed JNDI names. Disable JNDI lookups if possible.',
    })

    // CWE-470: Unsafe Reflection (Java)
    this.addRule({
      cweId: 'CWE-470',
      name: 'Unsafe Reflection',
      category: 'injection',
      sources: ['request.getParameter', 'req.query', 'req.params', 'req.body'],
      sinks: ['Class.forName', 'newInstance', 'invoke', 'Method.invoke'],
      sanitizers: ['validateClassName', 'whitelist'],
      patterns: [
        // Class.forName with user input
        /Class\.forName\s*\([^)]*request\.getParameter/gi,
        /Class\.forName\s*\([^)]*\+[^)]*\)/gi,
        // Reflection with user-controlled class names
        /Class\.forName\s*\([^)]*req\./gi,
        /clazz\.newInstance\s*\(\s*\)(?![\s\S]{0,50}whitelist)/gi,
        // Method invocation with user input
        /\.getMethod\s*\([^)]*request\.getParameter/gi,
        /method\.invoke\s*\([^)]*request\./gi,
        // getDeclaredMethod with user input
        /\.getDeclaredMethod\s*\([^)]*request\./gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Unsafe reflection allows attacker to instantiate arbitrary classes and invoke methods',
      recommendation:
        'Never use user input for class names or method names. Use whitelist of allowed classes.',
    })

    // CWE-1333: ReDoS (Regular Expression Denial of Service)
    this.addRule({
      cweId: 'CWE-1333',
      name: 'ReDoS - Regular Expression Denial of Service',
      category: 'injection',
      sources: ['req.body', 'req.query', 'req.params', 'input'],
      sinks: ['Pattern.compile', 'matches', 'RegExp', 're.compile'],
      sanitizers: ['timeout', 'sanitize'],
      patterns: [
        // Catastrophic backtracking patterns
        /Pattern\.compile\s*\([^)]*\(.*?\+.*?\)\*/gi,
        /Pattern\.compile\s*\([^)]*\(.*?\*.*?\)\+/gi,
        // Common ReDoS patterns in regex
        /new\s+RegExp\s*\([^)]*\(.*?\+.*?\)\*/gi,
        /\/\^?\(.*?\+.*?\)\*.*?\$?\/[gim]*/gi,
        // Java regex with exponential complexity
        /matches\s*\([^)]*\(.*?\+.*?\)\+/gi,
        /re\.compile\s*\([^)]*\(.*?\*.*?\)\*/gi,
        // User input as regex pattern
        /Pattern\.compile\s*\([^)]*request\.getParameter/gi,
        /new\s+RegExp\s*\([^)]*req\./gi,
        // ========== JAVA ReDoS PATTERNS ==========
        // String variable containing ReDoS pattern: (a+)+, (a*)+, etc.
        /["']\^?\s*\(\s*\w\+\s*\)\+\s*\$?["']/gi,
        /["']\^?\s*\(\s*\w\*\s*\)\+\s*\$?["']/gi,
        /["']\^?\s*\(\s*\w\+\s*\)\*\s*\$?["']/gi,
        // Pattern with nested quantifiers in string literals
        /String\s+\w+\s*=\s*["'][^"']*\([^)]*\+[^)]*\)\+[^"']*["']/gi,
        // input.matches(variable) where variable may contain ReDoS
        /\.matches\s*\(\s*\w+\s*\)[\s\S]{0,100}String\s+\w+\s*=\s*["'][^"']*\([^)]+\)[+*]/gi,
        // Direct ReDoS regex in matches call
        /\.matches\s*\(\s*["'][^"']*\([^)]+\)[+*][^"']*["']\s*\)/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Regular expression with catastrophic backtracking - can cause CPU exhaustion (DoS)',
      recommendation:
        'Avoid nested quantifiers in regex. Use atomic groups or possessive quantifiers. Set regex timeout.',
    })

    // CWE-91: XSLT Injection (Java)
    this.addRule({
      cweId: 'CWE-91',
      name: 'XSLT Injection',
      category: 'injection',
      sources: ['request.getParameter', 'req.query', 'req.params', 'input'],
      sinks: ['TransformerFactory', 'Transformer', 'transform'],
      sanitizers: ['sanitize', 'validate'],
      patterns: [
        // XSLT transformation with user input
        /TransformerFactory.*?newTransformer\s*\([^)]*request\./gi,
        /transformer\.transform\s*\([^)]*\+[^)]*\)/gi,
        // XSLT with user-controlled stylesheet
        /newTransformer\s*\(\s*new\s+StreamSource\s*\([^)]*request\./gi,
        // XSLT with StreamSource and variable (catches: tf.newTransformer(new StreamSource(new StringReader(xsl))))
        /newTransformer\s*\(\s*new\s+StreamSource\s*\([^)]*new\s+StringReader\s*\(\s*\w+\s*\)/gi,
        /TransformerFactory\s*\.\s*newInstance\s*\(\s*\)[\s\S]{0,100}newTransformer\s*\(\s*new\s+StreamSource/gi,
        /XSLTProcessor.*?importStylesheet.*?user/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'XSLT injection vulnerability - can lead to information disclosure, SSRF, or RCE',
      recommendation:
        'Never use user input in XSLT stylesheets. Disable XSLT extensions and document() function.',
    })

    // CWE-639: Authorization Bypass Through User-Controlled Key (IDOR)
    this.addRule({
      cweId: 'CWE-639',
      name: 'Authorization Bypass / IDOR',
      category: 'authorization',
      sources: ['req.params', 'req.query', 'req.body', 'request.getParameter'],
      sinks: ['findById', 'findOne', 'get', 'delete', 'update', 'executeQuery'],
      sanitizers: ['authorize', 'checkOwnership', 'verifyAccess'],
      patterns: [
        // Direct database access with user-provided ID
        /\.findById\s*\(\s*req\.params\.id\s*\)(?![\s\S]{0,100}(?:authorize|checkOwnership))/gi,
        /findById\s*\(\s*request\.getParameter\s*\(['"']id['"']\s*\)\s*\)(?![\s\S]{0,100}authorize)/gi,
        // API endpoints with ID parameter without auth check
        /\/api\/.*?\/\{?id\}?.*?(?:GET|DELETE|PUT)(?![\s\S]{0,200}(?:authorize|permission|owner))/gi,
        // SQL queries with user ID from request
        /WHERE\s+id\s*=\s*\?.*?setString\s*\(.*?request\.getParameter/gi,
        // File access with user-controlled ID
        /new\s+File\s*\([^)]*request\.getParameter.*?id/gi,
        // ========== JAVA IDOR PATTERNS ==========
        // Spring @PathVariable id used in SQL without authorization check
        /@PathVariable\s+(?:String\s+)?id\s*\)[\s\S]{0,200}WHERE\s+\w+_?id\s*=\s*["']?\s*\+\s*id/gi,
        // SQL query with user_id = id (direct concatenation)
        /WHERE\s+user_id\s*=\s*["']?\s*\+\s*id/gi,
        // getUserProfile-style IDOR pattern: @GetMapping with PathVariable and SQL
        /@GetMapping\s*\(\s*["'][^"']*\{id\}[^"']*["']\s*\)[\s\S]{0,300}WHERE\s+\w+_?id\s*=/gi,
        // Direct object access without @PreAuthorize or authorization annotation
        /public\s+\w+\s+get\w*Profile\s*\(\s*@PathVariable\s+\w+\s+id\s*\)(?![\s\S]{0,300}@PreAuthorize)/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Insecure Direct Object Reference (IDOR) - users can access resources by guessing IDs',
      recommendation:
        'Always verify authorization before accessing resources. Check if the requesting user owns the resource.',
    })

    // CWE-209: Information Exposure Through Error Messages
    this.addRule({
      cweId: 'CWE-209',
      name: 'Information Exposure Through Error Messages',
      category: 'data_exposure',
      sources: ['exception', 'error', 'stack trace'],
      sinks: ['response', 'println', 'print', 'echo', 'console.log'],
      sanitizers: ['sanitize', 'genericError'],
      patterns: [
        // Printing stack trace to response
        /printStackTrace\s*\(\s*response\.getWriter/gi,
        /printStackTrace\s*\(\s*new\s+PrintWriter/gi,
        /e\.printStackTrace\s*\(\s*\)/gi,
        // Sending exception messages to user
        /response\.(?:send|write)\s*\([^)]*exception\.getMessage/gi,
        /response\.(?:send|write)\s*\([^)]*e\.toString/gi,
        // Exposing SQL errors
        /catch\s*\(\s*SQLException.*?response\.(?:send|write)/gi,
        // Node.js error exposure
        /res\.(?:send|json)\s*\([^)]*error\.stack/gi,
        /console\.error\s*\([^)]*error\.stack\s*\)/gi,
        // Python error exposure
        /print\s*\([^)]*traceback\./gi,
        // ========== JAVA ERROR DISCLOSURE PATTERNS ==========
        // StringWriter with PrintWriter for stack trace - then returning as string
        /StringWriter\s+\w+\s*=\s*new\s+StringWriter[\s\S]{0,100}printStackTrace\s*\(\s*new\s+PrintWriter/gi,
        // Return statement including StringWriter.toString() after stack trace
        /\.printStackTrace\s*\([^)]*\)[\s\S]{0,100}return\s+["'][^"']*["']\s*\+\s*\w+\.toString\s*\(\s*\)/gi,
        // Catch block returning exception details
        /catch\s*\(\s*\w*Exception\s+\w+\s*\)\s*\{[\s\S]{0,200}return\s+["'][^"']*["']\s*\+\s*\w+/gi,
        // Returning sw.toString() pattern
        /return\s+["']Error[^"']*["']\s*\+\s*\w+\.toString\s*\(\s*\)/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Error messages expose sensitive information (stack traces, database structure, file paths)',
      recommendation:
        'Use generic error messages for users. Log detailed errors internally. Never expose stack traces.',
    })

    // CWE-114: Unsafe Native Library Loading (Java)
    this.addRule({
      cweId: 'CWE-114',
      name: 'Unsafe Native Library Loading',
      category: 'injection',
      sources: ['request.getParameter', 'req.query', 'user input'],
      sinks: ['System.load', 'System.loadLibrary', 'Runtime.load'],
      sanitizers: ['validateLibraryPath', 'whitelist'],
      patterns: [
        // Loading native library with user input
        /System\.load\s*\([^)]*request\.getParameter/gi,
        /System\.loadLibrary\s*\([^)]*\+[^)]*\)/gi,
        /System\.load\s*\([^)]*\+[^)]*\)/gi,
        // Loading library from user-controlled path
        /Runtime\.getRuntime\s*\(\s*\)\.load\s*\([^)]*request\./gi,
        // JNI loading with user input
        /System\.load\s*\([^)]*user/gi,
        // ========== JAVA NATIVE LIBRARY PATTERNS ==========
        // System.load with variable (not hardcoded string)
        /System\.load\s*\(\s*[a-zA-Z_]\w*\s*\)/gi,
        // System.loadLibrary with variable
        /System\.loadLibrary\s*\(\s*[a-zA-Z_]\w*\s*\)/gi,
        // Path from getProperty used with System.load
        /System\.getProperty\s*\([^)]*\)[\s\S]{0,100}System\.load/gi,
        // Variable assigned from getProperty then used in load
        /\w+\s*=\s*System\.getProperty\s*\([^)]*\)[\s\S]{0,50}\+[\s\S]{0,100}System\.load\s*\(\s*\w+\s*\)/gi,
        // Static block with System.load using variable
        /static\s*\{[\s\S]{0,200}System\.load\s*\(\s*[a-zA-Z_]\w*\s*\)/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Unsafe native library loading - attacker can load malicious native code',
      recommendation:
        'Never use user input for library paths. Whitelist allowed libraries. Verify library signatures.',
    })

    // CWE-362: Race Condition (Concurrent Execution Vulnerability)
    this.addRule({
      cweId: 'CWE-362',
      name: 'Race Condition / TOCTOU',
      category: 'business_logic',
      sources: ['shared variable', 'class field', 'static field'],
      sinks: ['read/write', 'check/use', 'synchronized block'],
      sanitizers: ['atomic', 'lock', 'mutex', 'synchronized', 'volatile'],
      patterns: [
        // Synchronized method with Thread.sleep (can cause race condition)
        /synchronized\s+(?:\w+\s+)?\w+\s*\([^)]*\)\s*\{[\s\S]{0,300}Thread\.sleep\s*\(/gi,
        // Check-then-act pattern without proper synchronization
        /if\s*\([^)]*balance[^)]*\)\s*\{[\s\S]{0,200}balance\s*[-+]=\s*/gi,
        // Non-atomic check and modify
        /if\s*\(\s*\w+\s*(?:>=|<=|==|>|<)\s*\w+\s*\)\s*\{[\s\S]{0,100}Thread\.sleep[\s\S]{0,100}\w+\s*[-+]=\s*/gi,
        // Shared mutable state in concurrent context
        /private\s+(?:double|int|long)\s+\w+\s*=[\s\S]{0,500}synchronized[\s\S]{0,200}Thread\.sleep/gi,
        // Non-thread-safe collection modification
        /private\s+(?:List|ArrayList|HashMap|HashSet)\s*<[\s\S]{0,300}@(?:Post|Get|Put|Delete)Mapping/gi,
        // (Plain lazy initialization `if (x == null) { x = new ... }` was removed:
        // it is ordinary single-threaded code and produced hundreds of findings
        // per Java project with no concurrency signal.)
        // TOCTOU in file operations
        /\.exists\s*\(\s*\)[\s\S]{0,100}(?:new\s+File(?:Writer|OutputStream|InputStream)|Files\.(?:write|read|delete))/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Race condition vulnerability - concurrent access to shared resources without proper synchronization',
      recommendation:
        'Use proper synchronization mechanisms (synchronized, locks, atomic variables). Avoid Thread.sleep in synchronized blocks. Use thread-safe collections.',
    })

    // =========================================================================
    // CRITICAL SEVERITY: C/C++ MEMORY VULNERABILITIES
    // =========================================================================

    // CWE-120: Buffer Copy without Checking Size of Input (Buffer Overflow)
    this.addRule({
      cweId: 'CWE-120',
      name: 'Buffer Overflow',
      category: 'memory',
      sources: ['argv', 'stdin', 'recv', 'read', 'fgets', 'scanf', 'getenv'],
      sinks: [
        'strcpy',
        'strcat',
        'sprintf',
        'gets',
        'scanf',
        'memcpy',
        'memmove',
      ],
      sanitizers: ['strncpy', 'strncat', 'snprintf', 'fgets', 'memcpy_s'],
      patterns: [
        // Dangerous functions - gets() is always unsafe
        /\bgets\s*\(/gi,
        // strcpy without bounds checking
        /\bstrcpy\s*\(\s*\w+\s*,/gi,
        // strcat without bounds checking
        /\bstrcat\s*\(\s*\w+\s*,/gi,
        // sprintf without bounds
        /\bsprintf\s*\(\s*\w+\s*,/gi,
        // scanf with %s without width limit
        /\bscanf\s*\([^)]*%s[^)]*\)/gi,
        /\bsscanf\s*\([^)]*%s[^)]*\)/gi,
        // memcpy with user-controlled size
        /\bmemcpy\s*\([^,]+,\s*[^,]+,\s*(?:argc|argv|strlen\s*\([^)]*\)|sizeof\s*\([^)]*\)\s*\*)/gi,
        // Fixed-size buffer declaration followed by unsafe copy
        /char\s+\w+\s*\[\s*\d+\s*\]\s*;[\s\S]{0,100}(?:strcpy|strcat|sprintf|gets)\s*\(/gim,
        // Buffer operations in loops without bounds check
        /for\s*\([^)]*\)\s*\{[^}]*(?:strcpy|strcat|memcpy)[^}]*\}/gi,
        // vsprintf - variadic unsafe sprintf
        /\bvsprintf\s*\(/gi,
        // wcscpy - wide char unsafe copy
        /\bwcscpy\s*\(/gi,
        /\bwcscat\s*\(/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Buffer copy operation without size validation - may cause buffer overflow',
      recommendation:
        'Use bounded functions: strncpy(), strncat(), snprintf(). Use fgets() instead of gets(). Validate buffer sizes before copy operations.',
    })

    // CWE-134: Use of Externally-Controlled Format String
    this.addRule({
      cweId: 'CWE-134',
      name: 'Format String Vulnerability',
      category: 'memory',
      sources: ['argv', 'stdin', 'recv', 'read', 'getenv', 'fgets'],
      sinks: [
        'printf',
        'fprintf',
        'sprintf',
        'snprintf',
        'syslog',
        'err',
        'warn',
      ],
      sanitizers: [],
      patterns: [
        // printf with user-controlled format string (variable as first arg)
        /\bprintf\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        /\bprintf\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        // fprintf with user-controlled format string
        /\bfprintf\s*\(\s*\w+\s*,\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        /\bfprintf\s*\(\s*\w+\s*,\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        // sprintf/snprintf with user-controlled format string
        /\bsprintf\s*\(\s*\w+\s*,\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        /\bsnprintf\s*\([^,]+,\s*[^,]+,\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        // syslog with user-controlled format string
        /\bsyslog\s*\(\s*\w+\s*,\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        // Format string from user input
        /(?:argv|input|buffer|buf|str|user)\s*\[[^\]]*\][\s\S]{0,50}printf\s*\(/gim,
        // Format string from getenv
        /getenv\s*\([^)]*\)[\s\S]{0,50}(?:printf|fprintf|sprintf)\s*\(/gim,
        // Format string from fgets
        /fgets\s*\([^)]*\)[\s\S]{0,100}(?:printf|fprintf|sprintf)\s*\([^,]*,?\s*(?!["'])\w+\s*\)/gim,
        // err/warn BSD functions
        /\b(?:err|errx|warn|warnx)\s*\(\s*\d+\s*,\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'User-controlled format string may allow arbitrary memory read/write',
      recommendation:
        'Always use a constant format string. Use printf("%s", user_input) instead of printf(user_input).',
    })

    // CWE-416: Use After Free
    this.addRule({
      cweId: 'CWE-416',
      name: 'Use After Free',
      category: 'memory',
      sources: [],
      sinks: [],
      sanitizers: [],
      patterns: [
        // free() followed by use of same pointer
        /\bfree\s*\(\s*(\w+)\s*\)\s*;[\s\S]{0,100}\1\s*(?:\[|\->|\.|\+|-|=(?!=))/gim,
        // delete followed by use of same pointer
        /\bdelete\s+(\w+)\s*;[\s\S]{0,100}\1\s*(?:\[|\->|\.)/gim,
        /\bdelete\s*\[\s*\]\s*(\w+)\s*;[\s\S]{0,100}\1\s*(?:\[|\->|\.)/gim,
        // free in loop without null check
        /(?:for|while)\s*\([^)]*\)\s*\{[^}]*\bfree\s*\([^)]*\)[^}]*\}/gi,
        // free followed by return of same value
        /\bfree\s*\(\s*(\w+)\s*\)\s*;[\s\S]{0,50}return\s+\1\s*;/gim,
        // Conditional free without null assignment
        /if\s*\([^)]*\)\s*\{[^}]*\bfree\s*\(\s*(\w+)\s*\)\s*;[^}]*\}(?![\s\S]{0,20}\1\s*=\s*NULL)/gim,
        // Double free pattern
        /\bfree\s*\(\s*(\w+)\s*\)\s*;[\s\S]{0,200}\bfree\s*\(\s*\1\s*\)/gim,
        // Use in another function after free
        /\bfree\s*\(\s*(\w+)\s*\)\s*;[\s\S]{0,100}\w+\s*\(\s*[^)]*\1[^)]*\)/gim,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Memory accessed after being freed - may cause crash or code execution',
      recommendation:
        'Set pointer to NULL immediately after free(). Use smart pointers in C++. Avoid dangling pointer references.',
    })

    // CWE-190: Integer Overflow or Wraparound
    this.addRule({
      cweId: 'CWE-190',
      name: 'Integer Overflow',
      category: 'memory',
      // malloc/calloc/size_t patterns: C-family only. Java/Python/JS overflow is
      // reported by the dedicated flow detectors, and `[a * b + c]` array indexing
      // matched every image/matrix codec.
      languages: ['c', 'cpp', 'c++'],
      sources: ['argv', 'stdin', 'scanf', 'atoi', 'strtol', 'recv'],
      sinks: ['malloc', 'calloc', 'realloc', 'array index'],
      sanitizers: ['safe_add', 'safe_multiply', '__builtin_add_overflow'],
      patterns: [
        // malloc with multiplication (classic overflow)
        /malloc\s*\(\s*\w+\s*\*\s*\w+\s*\)/gi,
        /malloc\s*\(\s*sizeof\s*\([^)]+\)\s*\*\s*\w+\s*\)/gi,
        // calloc/realloc with potentially overflowing size
        /(?:calloc|realloc)\s*\(\s*\w+\s*,\s*\w+\s*\)/gi,
        // Size calculation without overflow check
        // Allow a short comment or declaration between the overflowing
        // product and the allocation (`size_t size = w * h; /* ... */ malloc(size)`).
        /size\s*=\s*\w+\s*\*\s*\w+\s*;[\s\S]{0,200}(?:malloc|calloc|realloc)\s*\(\s*size/gim,
        // (Removed: generic `int x = a * b;` match - this is completely ordinary,
        // safe arithmetic in every language; multiplication alone is not an
        // overflow signal without an allocation/sizing sink nearby.)
        // Array indexing with calculation
        /\[\s*\w+\s*\*\s*\w+\s*(?:\+|\-)\s*\w*\s*\]/gi,
        // Signed to unsigned conversion before size calculation
        /\(\s*(?:unsigned|size_t)\s*\)\s*\w+\s*(?:\*|\+)/gi,
        // Addition without overflow check used in allocation
        /\w+\s*\+\s*\w+[\s\S]{0,30}malloc\s*\(/gim,
        // (Removed: generic `for (int i = 0; i < n; i++)` match - this is the
        // single most common loop shape in Java/C/C++/JS and does not by itself
        // indicate any overflow risk.)
      ],
      severity: 'high',
      enabled: true,
      description:
        'Integer overflow may lead to buffer overflow or unexpected behavior',
      recommendation:
        'Use safe integer arithmetic functions. Check for overflow before operations. Use size_t for sizes.',
    })

    // CWE-476: NULL Pointer Dereference
    this.addRule({
      cweId: 'CWE-476',
      name: 'NULL Pointer Dereference',
      category: 'memory',
      // C/C++ allocation and libc-return patterns only. This rule used to run
      // on every language, so its message ("Pointer used without NULL check")
      // surfaced on Java/JS getter calls, hundreds of times on servlet code.
      languages: ['c', 'cpp', 'c++'],
      sources: ['malloc', 'calloc', 'realloc', 'fopen', 'strstr', 'getenv'],
      sinks: [],
      sanitizers: ['if', 'assert', '!=', '=='],
      patterns: [
        // malloc without NULL check
        /(\w+)\s*=\s*(?:malloc|calloc|realloc)\s*\([^)]+\)\s*;(?!\s*if\s*\(\s*\1\s*(?:==\s*NULL|!=\s*NULL|!\s*\1)\s*\))/gim,
        // fopen without NULL check
        /(\w+)\s*=\s*fopen\s*\([^)]+\)\s*;(?!\s*if\s*\(\s*\1\s*(?:==\s*NULL|!=\s*NULL|!\s*\1)\s*\))/gim,
        // strstr/strchr result used without check
        /(\w+)\s*=\s*(?:strstr|strchr|strrchr)\s*\([^)]+\)\s*;[\s\S]{0,50}(?:\*\1|\1\s*\[|\1\s*->)/gim,
        // getenv without NULL check
        /(\w+)\s*=\s*getenv\s*\([^)]+\)\s*;(?!\s*if\s*\(\s*\1\s*(?:==\s*NULL|!=\s*NULL|!\s*\1)\s*\))[\s\S]{0,50}\1/gim,
        // Direct dereference of function return
        /\*\s*(?:malloc|calloc|strstr|strchr|getenv|fopen)\s*\(/gi,
        /void\s+\w+\s*\(\s*char\s*\*\s*(\w+)\s*\)\s*\{(?![^}]*NULL)[^}]*printf\s*\([^)]*\1/gi,
        /printf\s*\(\s*"[^"]*"\s*,\s*\w+\s*\)/gi,
        // Pointer arithmetic without check
        /\+\+\s*\*?\s*\w+\s*;[\s\S]{0,30}\*\s*\w+/gim,
      ],
      severity: 'medium',
      enabled: true,
      description: 'Pointer used without NULL check - may cause crash',
      recommendation:
        'Always check return values from memory allocation and search functions. Handle NULL cases gracefully.',
    })

    // CWE-476 (Java): result of a getter used without a null check. Kept as
    // its own Java-only rule so the C pointer message and C patterns never
    // fire on Java sources; low severity because most getters never return null.
    this.addRule({
      cweId: 'CWE-476',
      ruleId: 'CWE-476-java-getter',
      name: 'Possible Null Dereference',
      category: 'memory',
      languages: ['java'],
      sources: [],
      sinks: [],
      sanitizers: ['if', 'assert', '!=', '==', 'Objects.requireNonNull'],
      patterns: [
        // Java null pointer without check (skip if guarded by a null check first,
        // either an `if` statement - allowing the guard to be part of a larger
        // boolean expression like `if (x == null || x.isEmpty())` - or a ternary
        // guard like `return x != null ? x.foo() : bar;`). Also skip when a
        // CollectionUtils/StrUtil emptiness check or Objects.nonNull precedes
        // the dereference in the same block (mall Round-2 FP shape).
        // The receiver is not a platform/servlet API that never returns null
        // (`request.getParameterMap()`, `Runtime.getRuntime()`, `System.getProperty`,
        // `this.getClass()`): those made this rule fire on every servlet.
        // Framework getters that never return null (Spring BindException /
        // MethodSignature / RequestAuthorizationContext) are also suppressed.
        /(?<![\w.])(\w+)\s*=\s*(?!(?:request|req|response|resp|session|Runtime|System|Thread|this|Class|ESAPI|Calendar|Locale|Logger|LogFactory|LoggerFactory|Paths|Files|Objects|Optional|Collections)\s*\.)(?!\w+\.get(?:ParameterMap|ParameterNames|HeaderNames|Runtime|Session|Writer|OutputStream|Class|ClassLoader|Instance|Logger|RequestDispatcher|Request|Response|BindingResult|Message|LocalizedMessage|Method|Parameters|ForEntity|ForObject|Signature|DeclaringType|DeclaringClass|ParameterTypes|Annotations|Authentication|Principal|Authorities)\s*\()\w+\.get\w*\([^)]*\)\s*;(?!\s*if\s*\([^)]*\1\s*(?:==\s*null|!=\s*null|!\s*\1)[^)]*\))(?![\s\S]{0,80}\1\s*(?:==|!=)\s*null\s*\?)(?![\s\S]{0,200}(?:CollectionUtils|CollUtil|StrUtil|StringUtils)\.is(?:Not)?Empty\s*\(\s*\1\s*\))(?![\s\S]{0,200}Objects\.(?:nonNull|requireNonNull)\s*\(\s*\1\s*\))(?![\s\S]{0,200}!\s*(?:CollectionUtils|CollUtil|StrUtil|StringUtils)\.isEmpty\s*\(\s*\1\s*\))(?![\s\S]{0,200}\1\.size\s*\(\s*\)\s*(?:>\s*0|!=\s*0|>=\s*1))[\s\S]{0,80}(?<![\w.])\1\./gim,
      ],
      severity: 'low',
      // Off by default: macrozheng/mall Round-2 had 23/50 findings from this
      // regex (nearly all FPs). Real null-literal / Map.get paths stay with
      // java-null-flow. Re-enable via rule config when hunting getter-NPE noise.
      enabled: false,
      description:
        'Value returned by a getter is dereferenced without a null check',
      recommendation:
        'Check the returned value for null (or use Optional / Objects.requireNonNull) before calling methods on it.',
    })

    // CWE-401: Memory Leak (Missing Release of Memory after Effective Lifetime)
    this.addRule({
      cweId: 'CWE-401',
      name: 'Memory Leak',
      category: 'resource_management',
      languages: ['c', 'cpp', 'c++'],
      sources: [],
      sinks: [],
      sanitizers: ['free', 'delete', 'close', 'fclose'],
      patterns: [
        // malloc in function without corresponding free
        /(?:void|int|char\s*\*|void\s*\*)\s+\w+\s*\([^)]*\)\s*\{[^}]*\bmalloc\s*\([^)]+\)[^}]*return[^}]*\}(?![^}]*\bfree\s*\()/gim,
        // new without delete in C++
        /\bnew\s+\w+(?:\s*\[[^\]]*\])?\s*(?:\([^)]*\))?\s*;[\s\S]{0,500}return\s+\w+\s*;(?![\s\S]*\bdelete\s)/gim,
        // fopen without fclose
        /(\w+)\s*=\s*fopen\s*\([^)]+\)\s*;[\s\S]*return[\s\S]*(?!\bfclose\s*\(\s*\1\s*\))/gim,
        // Socket opened without close
        /(\w+)\s*=\s*socket\s*\([^)]+\)\s*;[\s\S]*return[\s\S]*(?!\bclose\s*\(\s*\1\s*\))/gim,
        // Early return without cleanup
        /if\s*\([^)]*\)\s*\{\s*return[^}]*\}[\s\S]*\bfree\s*\(/gim,
        // Reassignment without free
        /(\w+)\s*=\s*malloc\s*\([^)]+\)\s*;[\s\S]{0,200}\1\s*=\s*malloc\s*\([^)]+\)/gim,
        // strdup without free
        /\bstrdup\s*\([^)]+\)[\s\S]{0,300}return[\s\S]{0,50}(?!\bfree\s*\()/gim,
        /\bmalloc\s*\([^)]+\)\s*;(?![\s\S]{0,300}\bfree\s*\()/gi,
      ],
      severity: 'medium',
      enabled: true,
      description: 'Memory allocated but not freed - causes memory leak',
      recommendation:
        'Always free allocated memory. Use RAII in C++. Consider using smart pointers.',
    })

    // =========================================================================
    // HIGH SEVERITY: ADDITIONAL JAVASCRIPT VULNERABILITIES
    // =========================================================================

    // CWE-1321: Prototype Pollution (Enhanced)
    this.updateRule('CWE-1321', {
      patterns: [
        // Direct __proto__ access
        /__proto__/gi,
        /\["__proto__"\]/gi,
        /\['__proto__'\]/gi,
        // constructor.prototype manipulation
        /constructor\s*\.\s*prototype/gi,
        /\["constructor"\]\s*\.\s*\["prototype"\]/gi,
        // Dangerous merge/extend with user input
        /(?:merge|extend|assign|defaultsDeep)\s*\([^)]*,\s*req\.body/gi,
        /Object\.assign\s*\([^)]*,\s*req\.body\)/gi,
        // lodash/underscore vulnerable methods
        /_\.(?:merge|extend|defaultsDeep|set)\s*\(/gi,
        /lodash\.(?:merge|extend|defaultsDeep|set)\s*\(/gi,
        // set with user-controlled path
        /\.set\s*\(\s*req\.(?:body|query|params)\./gi,
        // Dynamic property assignment from user input
        /\[\s*req\.(?:body|query|params)\./gi,
        /\[\s*\w+\s*\]\s*=[\s\S]{0,30}req\./gi,
        // Object spread with user input
        /\{\s*\.\.\.req\.body\s*\}/gi,
        /\{\s*\.\.\.JSON\.parse\s*\(/gi,
        // Recursive / for-in merge without rejecting prototype keys (line-scoped)
        // Attack: {"__proto__":{"isAdmin":true}} via target[key]=source[key]
        /\w+\[\s*key\s*\]\s*=\s*\w+\[\s*key\s*\]/gi,
        /(?:target|obj|cloned|dest|dst|result|current)\s*\[\s*(?:key|k|prop|property)\s*\]\s*=\s*(?:source|src|updates|input|obj|data)\s*\[\s*(?:key|k|prop|property)\s*\]/gi,
        /function\s+(?:unsafe)?(?:deep)?[Mm]erge\s*\(/gi,
        /(?:deepMerge|unsafeMerge|recursiveMerge)\s*\(\s*\w+\[\s*\w+\s*\]\s*,\s*\w+\[\s*\w+\s*\]\s*\)/gi,
        /for\s*\(\s*(?:let|const|var)\s+key\s+in\s+\w+\s*\)\s*\{?\s*\w+\[\s*key\s*\]\s*=/gi,
      ],
      severity: 'high',
      description:
        'Prototype pollution allows attackers to modify Object.prototype affecting all objects',
      recommendation:
        'Reject keys __proto__, constructor, and prototype before merge. Prefer Object.create(null) maps or Map. Use Object.hasOwn / allowlists — hasOwnProperty alone does not block pollution.',
    })

    // CWE-400: Uncontrolled Resource Consumption (ReDoS)
    this.addRule({
      cweId: 'CWE-400',
      name: 'Regular Expression Denial of Service (ReDoS)',
      category: 'resource_management',
      sources: ['req.body', 'req.query', 'req.params', 'input'],
      sinks: ['RegExp', 'match', 'test', 'replace', 'split'],
      sanitizers: ['timeout', 're2'],
      patterns: [
        // Nested quantifiers - classic ReDoS pattern
        /new\s+RegExp\s*\([^)]*[+*]\s*[+*]/gi,
        /\/[^/]*[+*]\s*[+*][^/]*\//gi,
        // Alternation with overlap
        /\/[^/]*\([^)]*\|[^)]*\)[+*][^/]*\//gi,
        // Backreference with quantifier
        /\/[^/]*\\[1-9][+*][^/]*\//gi,
        // User input directly in RegExp constructor (1+ args; flags like 'i' common)
        /new\s+RegExp\s*\(\s*req\.(?:body|query|params)\./gi,
        /new\s+RegExp\s*\(\s*[A-Za-z_$][\w$]*\s*(?:,|\))/gi,
        // Dangerous patterns: (a+)+ (a*)*  (a|a)+
        /\/[^/]*\([^)]+[+*]\)[+*][^/]*\//gi,
        // Catastrophic backtracking: (\w+\s+)+ or similar
        /\/[^/]*\([^)]*\\[wdsWDS][+*][^)]*\)[+*][^/]*\//gi,
        // Email regex (often vulnerable)
        /\/\^?\[?[a-zA-Z0-9._-]*\]\*@/gi,
        // URL regex patterns (often complex)
        /new\s+RegExp\s*\([^)]*https?:\/\//gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Regular expression vulnerable to catastrophic backtracking (ReDoS)',
      recommendation:
        'Avoid nested quantifiers. Use re2 or safe-regex library. Set regex timeout. Validate regex complexity.',
    })

    // =========================================================================
    // MEDIUM/LOW SEVERITY: INFORMATION DISCLOSURE VULNERABILITIES
    // =========================================================================

    // CWE-532: Insertion of Sensitive Information into Log File
    this.addRule({
      cweId: 'CWE-532',
      name: 'Sensitive Information in Log Files',
      category: 'data_exposure',
      sources: ['password', 'token', 'secret', 'key', 'credit_card', 'ssn'],
      sinks: ['console.log', 'logger', 'log', 'print', 'syslog', 'Log'],
      sanitizers: ['redact', 'mask', 'sanitize', 'filter'],
      patterns: [
        // JavaScript/Node.js - logging sensitive data
        /console\.(?:log|info|warn|error|debug)\s*\([^)]*(?:password|passwd|pwd|secret|token|apiKey|api_key|credit_?card|ssn|social_?security)/gi,
        /logger\.(?:log|info|warn|error|debug)\s*\([^)]*(?:password|passwd|pwd|secret|token|apiKey|api_key|credit_?card|ssn)/gi,
        // Logging entire request body (may contain sensitive data)
        /console\.log\s*\([^)]*req\.body\s*\)/gi,
        /logger\.(?:info|debug)\s*\([^)]*req\.body\s*\)/gi,
        // Python logging sensitive data
        /logging\.(?:info|debug|warning|error)\s*\([^)]*(?:password|secret|token|api_key|credit_card)/gi,
        /print\s*\([^)]*(?:password|secret|token|api_key)/gi,
        // Java logging sensitive data - keyword must appear in the *arguments*
        // (after the format-string literal's closing quote + comma), not just
        // anywhere in the call, so descriptive message text like "...Secrets
        // Manager..." doesn't trip this on the word "Secret" alone.
        /(?:logger|log|LOG)\.(?:info|debug|warn|error)\s*\(\s*"[^"]*"\s*,[^)]*(?:password|secret|token|apiKey|creditCard)/gi,
        /System\.out\.println\s*\([^)]*(?:password|secret|token)/gi,
        // PHP logging sensitive data
        /error_log\s*\([^)]*(?:password|secret|token|\$_POST)/gi,
        /syslog\s*\([^)]*(?:password|secret|token)/gi,
        // Logging authentication headers
        /log.*?(?:authorization|bearer|x-api-key)/gi,
        // Logging session data
        /console\.log\s*\([^)]*(?:session|cookie)/gi,
        // Logging environment variables with secrets
        /console\.log\s*\([^)]*process\.env\./gi,
        /print\s*\([^)]*os\.environ/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Sensitive information (passwords, tokens, keys) logged to files',
      recommendation:
        'Never log sensitive data. Use redaction/masking for sensitive fields. Implement structured logging with sensitive field filtering.',
    })

    // CWE-209: Generation of Error Message Containing Sensitive Information
    this.addRule({
      cweId: 'CWE-209',
      name: 'Sensitive Information in Error Messages',
      category: 'data_exposure',
      sources: ['error', 'exception', 'stack', 'trace'],
      sinks: ['res.send', 'res.json', 'HttpResponse', 'Response', 'render'],
      sanitizers: ['sanitize_error', 'generic_error', 'error_handler'],
      patterns: [
        // JavaScript/Node.js - sending stack traces to client
        /res\.(?:send|json)\s*\([^)]*(?:error\.stack|err\.stack|e\.stack)/gi,
        /res\.(?:send|json)\s*\([^)]*(?:error\.message|err\.message)/gi,
        /res\.status\s*\(\s*\d+\s*\)\.(?:send|json)\s*\(\s*(?:error|err|e)\s*\)/gi,
        // res.status().json with stack trace in object
        /res\.status\s*\([^)]*\)\.json\s*\([^)]*(?:err\.stack|error\.stack|e\.stack)/gi,
        // Sending entire error object
        /res\.json\s*\(\s*\{\s*error\s*:\s*(?:error|err|e)\s*\}\s*\)/gi,
        // Express error handler exposing details
        /app\.use\s*\([^)]*(?:err|error)[^)]*res\.(?:send|json)\s*\([^)]*(?:err|error)/gi,
        // Python - exposing traceback
        /return\s+HttpResponse\s*\([^)]*traceback/gi,
        /return\s+Response\s*\([^)]*(?:str\s*\(\s*e\s*\)|traceback)/gi,
        /render\s*\([^)]*(?:exception|traceback|str\s*\(\s*e\s*\))/gi,
        // Java - exposing stack trace
        /response\.getWriter\s*\(\s*\)\.(?:print|write)\s*\([^)]*(?:printStackTrace|getStackTrace|getMessage)/gi,
        /ResponseEntity\.(?:ok|status)\s*\([^)]*(?:exception|e\.getMessage)/gi,
        // PHP - exposing error details
        /echo\s+\$(?:e|exception)->getMessage\s*\(\s*\)/gi,
        /die\s*\([^)]*\$(?:e|exception)/gi,
        /exit\s*\([^)]*(?:mysql_error|pg_last_error|error_get_last)/gi,
        // Database error exposure
        /res\.(?:send|json)\s*\([^)]*(?:mysql|pg|mongo|sql).*?error/gi,
        // Exposing internal paths
        /res\.(?:send|json)\s*\([^)]*(?:__dirname|__filename|process\.cwd)/gi,
        // Debug mode in production
        /app\.use\s*\([^)]*errorHandler\s*\(\s*\{\s*debug\s*:\s*true/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Error messages expose sensitive information (stack traces, paths, database errors)',
      recommendation:
        'Use generic error messages for clients. Log detailed errors server-side only. Never expose stack traces in production.',
    })

    // CWE-209: Enhanced Information Exposure with Java patterns
    this.updateRule('CWE-209', {
      patterns: [
        // JavaScript/Node.js - sending stack traces to client
        /res\.(?:send|json)\s*\([^)]*(?:error\.stack|err\.stack|e\.stack)/gi,
        /res\.(?:send|json)\s*\([^)]*(?:error\.message|err\.message)/gi,
        /res\.status\s*\(\s*\d+\s*\)\.(?:send|json)\s*\(\s*(?:error|err|e)\s*\)/gi,
        /res\.status\s*\([^)]*\)\.json\s*\([^)]*(?:err\.stack|error\.stack|e\.stack)/gi,
        /res\.json\s*\(\s*\{\s*error\s*:\s*(?:error|err|e)\s*\}\s*\)/gi,
        /app\.use\s*\([^)]*(?:err|error)[^)]*res\.(?:send|json)\s*\([^)]*(?:err|error)/gi,
        // Python - exposing traceback
        /return\s+HttpResponse\s*\([^)]*traceback/gi,
        /return\s+Response\s*\([^)]*(?:str\s*\(\s*e\s*\)|traceback)/gi,
        /render\s*\([^)]*(?:exception|traceback|str\s*\(\s*e\s*\))/gi,
        // PHP - exposing error details
        /echo\s+\$(?:e|exception)->getMessage\s*\(\s*\)/gi,
        /die\s*\([^)]*\$(?:e|exception)/gi,
        /exit\s*\([^)]*(?:mysql_error|pg_last_error|error_get_last)/gi,
        // Database error exposure
        /res\.(?:send|json)\s*\([^)]*(?:mysql|pg|mongo|sql).*?error/gi,
        // Exposing internal paths
        /res\.(?:send|json)\s*\([^)]*(?:__dirname|__filename|process\.cwd)/gi,
        // Debug mode in production
        /app\.use\s*\([^)]*errorHandler\s*\(\s*\{\s*debug\s*:\s*true/gi,
        // ========== ENHANCED JAVA INFORMATION EXPOSURE PATTERNS ==========
        // Java printStackTrace to response
        /\.printStackTrace\s*\(\s*response\.getWriter/gi,
        // (Bare `e.printStackTrace()` writes to stderr, not to the client. It is
        // reported once, by the CWE-200 rule; reporting it here as well doubled
        // every occurrence into a CWE-209 + CWE-200 pair.)
        // Java getWriter with exception message
        /getWriter\s*\(\s*\)\.(?:print|println|write)\s*\([^)]*(?:getMessage|getStackTrace|getCause)/gi,
        /response\.getWriter\s*\(\s*\)\.(?:print|println)\s*\([^)]*e\./gi,
        // Java exception message in response
        /response\.getWriter\s*\(\s*\)\.(?:print|println|write)\s*\([^)]*exception/gi,
        /out\.println\s*\([^)]*(?:e\.getMessage|exception\.getMessage|e\.getStackTrace)/gi,
        // Java Spring ResponseEntity with exception
        /ResponseEntity\.(?:badRequest|status)\s*\(\s*\)\.body\s*\([^)]*(?:e\.getMessage|exception)/gi,
        /return\s+new\s+ResponseEntity\s*<>\s*\([^)]*e\.getMessage/gi,
        // Java Servlet error page with details
        /setAttribute\s*\(\s*["']error["']\s*,\s*(?:e|exception)\s*\)/gi,
        // Java SQL exception exposure
        /SQLException[\s\S]{0,100}getWriter[\s\S]{0,50}(?:print|write)/gi,
        /catch\s*\(\s*SQLException[\s\S]{0,100}getMessage/gi,
        // Java generic exception to output
        /catch\s*\(\s*Exception\s+\w+\s*\)[\s\S]{0,100}getWriter[\s\S]{0,50}(?:print|write)\s*\([^)]*\w+\./gi,
        // ========== JAVA STACK TRACE EXPOSURE PATTERNS ==========
        // StringWriter with PrintWriter for stack trace - then returning as string
        /StringWriter\s+\w+\s*=\s*new\s+StringWriter[\s\S]{0,100}printStackTrace\s*\(\s*new\s+PrintWriter/gi,
        // Return statement including StringWriter.toString() after stack trace
        /\.printStackTrace\s*\([^)]*\)[\s\S]{0,100}return\s+["'][^"']*["']\s*\+\s*\w+\.toString\s*\(\s*\)/gi,
        // Catch block returning exception details
        /catch\s*\(\s*\w*Exception\s+\w+\s*\)\s*\{[\s\S]{0,200}return\s+["'][^"']*["']\s*\+\s*\w+/gi,
        // Returning sw.toString() pattern
        /return\s+["']Error[^"']*["']\s*\+\s*\w+\.toString\s*\(\s*\)/gi,
      ],
      severity: 'medium',
    })

    // =========================================================================
    // ENHANCED SECURITY DETECTION RULES
    // =========================================================================

    // CWE-611: Enhanced XXE Detection with JavaScript/Node.js patterns
    this.updateRule('CWE-611', {
      patterns: [
        // Python lxml/ElementTree
        /parseString\s*\([^)]*\)/gi,
        /xml\.etree\.ElementTree\.fromstring/gi,
        /\bET\.fromstring\s*\(/gi,
        /\.fromstring\s*\(/gi,
        /etree\.parse\s*\(/gi,
        /lxml\.etree\.parse\s*\(/gi,
        /XMLParser\s*\(\s*\)/gi,
        // Java XXE vulnerable parsers - factory creation
        /DocumentBuilderFactory\.newInstance\s*\(\s*\)/gi,
        /SAXParserFactory\.newInstance\s*\(\s*\)/gi,
        /XMLInputFactory\.newInstance\s*\(\s*\)/gi,
        /TransformerFactory\.newInstance\s*\(\s*\)/gi,
        /SchemaFactory\.newInstance\s*\(/gi,
        // .NET XXE
        /XmlReader\.Create\s*\([^)]*\)/gi,
        /XmlDocument\s*\(\s*\).*?Load/gi,
        /XDocument\.Load\s*\(/gi,
        // PHP XXE
        /simplexml_load_string\s*\(/gi,
        /simplexml_load_file\s*\(/gi,
        /DOMDocument.*?loadXML/gi,
        // Generic XML with external entity
        /<!ENTITY\s+\w+\s+SYSTEM/gi,
        /<!DOCTYPE[^>]*SYSTEM/gi,
        // JavaScript/Node.js XML parsers - xml2js with dangerous options
        /xml2js\.Parser\s*\(\s*\{[^}]*(?:explicitRoot|attrkey|charkey)[^}]*\}\s*\)/gi,
        /new\s+xml2js\.Parser\s*\(/gi,
        /parseStringPromise\s*\([^)]*\)/gi,
        // libxmljs with dangerous options
        /libxmljs\.parseXml\s*\([^)]*\)/gi,
        /libxmljs\.parseXmlString\s*\([^)]*\)/gi,
        /parseXml\s*\([^,]+,\s*\{[^}]*noent\s*:\s*true/gi,
        /parseXml\s*\([^,]+,\s*\{[^}]*dtdload\s*:\s*true/gi,
        // xmldom
        /new\s+DOMParser\s*\(\s*\)/gi,
        /DOMParser\s*\(\s*\)\.parseFromString/gi,
        // fast-xml-parser without entity protection
        /new\s+XMLParser\s*\(\s*\{[^}]*(?!processEntities\s*:\s*false)[^}]*\}\s*\)/gi,
        /XMLParser\s*\(\s*\)\.parse\s*\(/gi,
        // sax-js parser
        /sax\.parser\s*\(\s*true\s*\)/gi,
        /sax\.createStream\s*\(/gi,
        // cheerio with XML mode
        /cheerio\.load\s*\([^,]+,\s*\{[^}]*xmlMode\s*:\s*true/gi,
        // Generic dangerous patterns
        /resolveExternalEntities\s*:\s*true/gi,
        /noent\s*:\s*true/gi,
        /dtdload\s*:\s*true/gi,
        /dtdvalid\s*:\s*true/gi,
        // ========== ENHANCED JAVA XXE PATTERNS ==========
        // Java DocumentBuilder.parse without setFeature
        /DocumentBuilder\s+\w+\s*=[\s\S]{0,100}\.parse\s*\(/gi,
        /documentBuilder\.parse\s*\([^)]*request/gi,
        /\.newDocumentBuilder\s*\(\s*\)\.parse\s*\(/gi,
        // Java SAXParser.parse without setFeature
        /SAXParser\s+\w+\s*=[\s\S]{0,100}\.parse\s*\(/gi,
        /saxParser\.parse\s*\([^)]*request/gi,
        /\.newSAXParser\s*\(\s*\)\.parse\s*\(/gi,
        // Java XMLReader without setFeature
        /XMLReader\s+\w+\s*=[\s\S]{0,100}\.parse\s*\(/gi,
        /xmlReader\.parse\s*\(/gi,
        // Java Transformer with user input
        /Transformer\s+\w+\s*=[\s\S]{0,100}\.transform\s*\(/gi,
        /transformer\.transform\s*\([^)]*StreamSource/gi,
        // Java JAXB unmarshalling
        /Unmarshaller\s+\w+[\s\S]{0,100}\.unmarshal\s*\(/gi,
        /unmarshaller\.unmarshal\s*\([^)]*request/gi,
        // Java XMLStreamReader
        /XMLStreamReader\s+\w+\s*=[\s\S]{0,100}createXMLStreamReader/gi,
        /createXMLStreamReader\s*\([^)]*request/gi,
        // Java XPath with user input
        /XPath\s+\w+[\s\S]{0,100}\.evaluate\s*\([^)]*request/gi,
        // Java parsing request body as XML
        /\.parse\s*\(\s*request\.getInputStream\s*\(\s*\)\s*\)/gi,
        /\.parse\s*\(\s*new\s+InputSource\s*\([^)]*request/gi,
        // Java DOM parsing without protection
        /DocumentBuilderFactory[\s\S]{0,50}newDocumentBuilder[\s\S]{0,50}parse(?![\s\S]{0,200}setFeature)/gi,
      ],
      sources: [
        'req.body',
        'input',
        'file',
        'fs.readFileSync',
        'request.body',
        'ctx.request.body',
      ],
      sinks: [
        'parseString',
        'parse',
        'fromstring',
        'parseXml',
        'parseXmlString',
        'parseFromString',
        'loadXML',
      ],
      sanitizers: [
        'disable_entities',
        'secure_parser',
        'noent: false',
        'processEntities: false',
        'dtdload: false',
      ],
      severity: 'critical',
      description:
        'XML External Entity (XXE) injection - may allow file reading, SSRF, or denial of service',
      recommendation:
        'Disable external entity processing: For xml2js use {explicitRoot: false}. For libxmljs use {noent: false, dtdload: false}. For Java use setFeature("disallow-doctype-decl", true). For PHP use libxml_disable_entity_loader(true).',
    })

    // CWE-601: Enhanced Open Redirect Detection
    this.updateRule('CWE-601', {
      patterns: [
        // ========== ENHANCED NODE.JS/EXPRESS OPEN REDIRECT PATTERNS ==========
        // res.redirect with user input - direct from request
        /res\.redirect\s*\(\s*req\.(?:query|body|params)\.\w+\s*\)/gi,
        /res\.redirect\s*\(\s*req\.(?:query|body|params)\[/gi,
        // res.redirect with variable (may contain user input)
        /res\.redirect\s*\(\s*\w+\s*\)/gi,
        /res\.redirect\s*\(\s*url\s*\)/gi,
        /res\.redirect\s*\(\s*redirectUrl\s*\)/gi,
        /res\.redirect\s*\(\s*returnUrl\s*\)/gi,
        /res\.redirect\s*\(\s*next\s*\)/gi,
        // res.redirect with status code and user input
        /res\.redirect\s*\(\s*\d+\s*,\s*req\.(?:query|body|params)\./gi,
        /res\.redirect\s*\(\s*\d+\s*,\s*\w+\s*\)/gi,
        // res.redirect with concatenation
        /res\.redirect\s*\([^)]*\+[^)]*req\./gi,
        /res\.redirect\s*\([^)]*\+[^)]*\)/gi,
        // res.redirect with template literal
        /res\.redirect\s*\(\s*`[^`]*\$\{/gi,
        // response.writeHead with Location header
        /res(?:ponse)?\.writeHead\s*\(\s*3\d\d\s*,\s*\{[^}]*Location\s*:\s*\w+/gi,
        /res(?:ponse)?\.writeHead\s*\(\s*3\d\d\s*,\s*\{[^}]*Location\s*:\s*req\./gi,
        /res\.setHeader\s*\(\s*['"]Location['"]\s*,\s*\w+\s*\)/gi,
        /res\.setHeader\s*\(\s*['"]Location['"]\s*,\s*req\.(?:query|body|params)/gi,
        // Variable assignment from request followed by redirect
        /(?:const|let|var)\s+(?:url|redirect|next|returnUrl|goto)\s*=\s*req\.(?:query|body|params)[\s\S]{0,100}res\.redirect/gi,
        // Client-side redirect
        // \b before "location" - without it this matched ANY identifier ending
        // in "...location"/"...Location" (e.g. Java's assetsWithLocation =
        // jdbcTemplate.queryForObject(...) - "query" is a substring of
        // "queryForObject"), not just the browser global window.location.
        /(?:window\.)?\blocation(?:\.href)?\s*=\s*[^;]*(?:params|query|search)/gi,
        /location\.replace\s*\([^)]*(?:params|query|searchParams)/gi,
        // window.location with variable
        /window\.location(?:\.href)?\s*=\s*\w+/gi,
        // PHP header redirect
        /header\s*\(\s*['"]Location:\s*['"]\s*\.\s*\$/gi,
        /header\s*\(\s*['"]Location:\s*['"]\s*\.\s*\$_(?:GET|POST|REQUEST)/gi,
        // Django redirect
        /redirect\s*\(\s*request\.(?:GET|POST)\[/gi,
        /HttpResponseRedirect\s*\(\s*request\.(?:GET|POST)/gi,
        // Java response.sendRedirect - basic
        /sendRedirect\s*\(\s*request\.getParameter/gi,
        /response\.sendRedirect\s*\([^)]*\+[^)]*request\./gi,
        // Java sendRedirect with any variable (common pattern: response.sendRedirect(url))
        /response\.sendRedirect\s*\(\s*\w+\s*\)/gi,
        /\.sendRedirect\s*\(\s*\w+\s*\)/gi,
        // Enhanced patterns - URL from query string (redirect-intent names only;
        // bare `target`/`url` cause FPs on command-injection sinks like pingTarget)
        /(?:returnUrl|redirectUrl|next|return_to|redirect|goto|destination|redir|return_path|callbackUrl|continue)\s*=\s*req\.(?:query|body|params)/gi,
        // window.location with URL parameters
        /window\.location\s*=\s*(?:new\s+URL|decodeURIComponent|unescape)\s*\(/gi,
        /window\.location\.href\s*=\s*(?:params|searchParams)\.get\s*\(/gi,
        // document.location patterns
        /document\.location\s*=\s*[^;]*(?:params|query|search)/gi,
        /document\.location\.replace\s*\([^)]*(?:params|query)/gi,
        // Next.js router redirect
        /router\.(?:push|replace)\s*\(\s*(?:query|params)\./gi,
        /useRouter\s*\(\s*\)[\s\S]{0,100}router\.push\s*\(\s*\w+\s*\)/gi,
        // React Router navigate
        /navigate\s*\(\s*(?:searchParams|params)\.get\s*\(/gi,
        // Meta refresh redirect
        /<meta[^>]*http-equiv\s*=\s*['"]refresh['"][^>]*url\s*=\s*[^>]*\$\{/gi,
        // JavaScript redirect functions
        /function\s+redirect\s*\([^)]*\)\s*\{[^}]*location/gi,
        // Koa.js redirect
        /ctx\.redirect\s*\(\s*ctx\.(?:query|request\.body)\./gi,
        /ctx\.redirect\s*\(\s*\w+\s*\)/gi,
        // Fastify redirect
        /reply\.redirect\s*\(\s*request\.(?:query|body)\./gi,
        /reply\.redirect\s*\(\s*\w+\s*\)/gi,
        // Hapi.js redirect
        /h\.redirect\s*\(\s*request\.(?:query|payload)\./gi,
        // ========== ENHANCED JAVA OPEN REDIRECT PATTERNS ==========
        // Java sendRedirect with variable from request
        /String\s+\w*[Uu]rl\w*\s*=\s*request\.getParameter[\s\S]{0,150}sendRedirect\s*\(\s*\w*[Uu]rl/gi,
        /String\s+\w+\s*=\s*request\.getParameter[\s\S]{0,100}response\.sendRedirect\s*\(\s*\w+\s*\)/gi,
        // Java sendRedirect with string concatenation - require an actual
        // request-derived operand; a bare `+` concatenation also matches
        // trusted-config + hardcoded-suffix redirects like
        // response.sendRedirect(frontendUrl + "/login?error=...").
        /response\.sendRedirect\s*\([^)]*\+[^)]*request\.[^)]*\)/gi,
        // Java Spring redirect
        /return\s+["']redirect:\s*["']\s*\+\s*\w+/gi,
        /return\s+["']redirect:\s*["']\s*\+\s*request/gi,
        /ModelAndView\s*\(\s*["']redirect:[^"']*["']\s*\+/gi,
        // Java setHeader Location
        /setHeader\s*\(\s*["']Location["']\s*,\s*request\.getParameter/gi,
        /setHeader\s*\(\s*["']Location["']\s*,[^)]*\+/gi,
        // Java forward vs redirect (forward can also be vulnerable)
        /getRequestDispatcher\s*\([^)]*request\.getParameter/gi,
        /request\.getRequestDispatcher\s*\([^)]*\+/gi,
        // Java URL parameter patterns
        /getParameter\s*\(\s*["'](?:url|redirect|returnUrl|next|goto|destination|return_to|redir|callbackUrl)["']\s*\)/gi,
      ],
      sources: [
        'req.query',
        'req.body',
        'req.params',
        'location.search',
        'searchParams',
        'URLSearchParams',
        'ctx.query',
        'request.query',
      ],
      sinks: [
        'redirect',
        'location.href',
        'location.replace',
        'window.location',
        'document.location',
        'router.push',
        'navigate',
        'sendRedirect',
      ],
      sanitizers: [
        'validateUrl',
        'urlWhitelist',
        'isValidRedirect',
        'isSafeUrl',
        'isRelativeUrl',
        'startsWith("/")',
        'allowedDomains',
      ],
      severity: 'medium',
      description:
        'Open redirect vulnerability - user-controlled URL used in redirect without validation',
      recommendation:
        'Validate redirect URLs against a whitelist of allowed domains. Use relative URLs when possible. Check that URLs start with "/" for internal redirects.',
    })

    // CWE-400: Enhanced ReDoS Detection
    this.updateRule('CWE-400', {
      patterns: [
        // ========== USER-CONTROLLED REGEX (CRITICAL) ==========
        // User input directly in RegExp constructor - most dangerous
        /new\s+RegExp\s*\(\s*req\.(?:body|query|params)\.\w+/gi,
        /new\s+RegExp\s*\(\s*req\.(?:body|query|params)\[/gi,
        // Variable pattern (optional flags arg) — ReDoS / regex injection
        /new\s+RegExp\s*\(\s*[A-Za-z_$][\w$]*\s*(?:,|\))/gi,
        /new\s+RegExp\s*\(\s*`[^`]*\$\{/gi,
        // RegExp with variable that may contain user input
        /(?:const|let|var)\s+\w+\s*=\s*req\.(?:query|body|params)[\s\S]{0,100}new\s+RegExp\s*\(\s*\w+/gi,
        // User input in regex without sanitization (common param names)
        /new\s+RegExp\s*\(\s*(?:input|userInput|query|search|pattern|searchTerm|keyword|filterPattern|filter)\s*(?:,|\))/gi,
        // String.match/replace/split/test/search with user-controlled regex
        /\.(?:match|replace|split|test|search)\s*\(\s*new\s+RegExp\s*\(\s*req\./gi,
        /\.(?:match|replace|split|test|search)\s*\(\s*new\s+RegExp\s*\(\s*\w+\s*\)\s*\)/gi,
        // ========== CATASTROPHIC BACKTRACKING PATTERNS ==========
        // Classic nested quantifiers: (a+)+ (a*)* (a+)*
        /\/[^/]*\([^)]+\+\)\+[^/]*\//gi,
        /\/[^/]*\([^)]+\*\)\*[^/]*\//gi,
        /\/[^/]*\([^)]+\+\)\*[^/]*\//gi,
        /\/[^/]*\([^)]+\*\)\+[^/]*\//gi,
        // Nested quantifiers in RegExp constructor
        /new\s+RegExp\s*\([^)]*\([^)]+[+*]\)[+*]/gi,
        /new\s+RegExp\s*\([^)]*[+*]\s*[+*]/gi,
        // Alternation with overlap: (a|a)+
        /\/[^/]*\([^)]*\|[^)]*\)[+*][^/]*\//gi,
        // ========== KNOWN VULNERABLE REGEX PATTERNS ==========
        // Email validation regex (often vulnerable)
        /\/[^/]*\[[\w._-]+\]\+@[^/]*\//gi,
        /\/[^/]*@[^/]*\.[^/]*\+[^/]*\//gi,
        // URL validation regex (often complex and vulnerable)
        /new\s+RegExp\s*\([^)]*https?:\/\//gi,
        /\/[^/]*https?:\/\/[^/]*\+[^/]*\//gi,
        // HTML tag matching (often vulnerable)
        /\/[^/]*<[^>]*>[^/]*\+[^/]*\//gi,
        // Backreference with quantifier
        /\/[^/]*\\[1-9][+*][^/]*\//gi,
        // ========== MORE NESTED QUANTIFIER PATTERNS ==========
        // Dangerous patterns: (\w+\s+)+, (\s*\w+\s*)+
        /\/[^/]*\([^)]*\\[wdsWDS][+*][^)]*\)[+*][^/]*\//gi,
        /\/[^/]*\([^)]*\+\)[^/]*\+[^/]*\//gi,
        /\/[^/]*\([^)]*\*\)[^/]*\*[^/]*\//gi,
        /\/[^/]*\([^)]*\?\)[^/]*\+[^/]*\//gi,
        // Overlapping alternation patterns
        /\/[^/]*\([^|]*\|[^|]*\|[^)]*\)[+*][^/]*\//gi,
        // Greedy quantifiers with backtracking — only RegExp ctor form.
        // Slash-delimited '/.+.+' patterns FPs on comments/paths (/etc/passwd, /api/...).
        /new\s+RegExp\s*\([^)]*\.\+[^)]*\.\+/gi,
        /new\s+RegExp\s*\([^)]*\.\*[^)]*\.\*/gi,
        // Character class with quantifier followed by same class
        /\/[^/]*\[[^\]]+\][+*][^/]*\[[^\]]+\][+*][^/]*\//gi,
        // Exponential backtracking patterns (repeated group-like structures)
        /\/[^/]*\([^)]*[+*]\)[^/]*\([^)]*[+*]\)[^/]*\//gi,
        // Nested groups with quantifiers
        /\/[^/]*\(\([^)]*\)[+*]\)[+*][^/]*\//gi,
        // Adjacent quantifiers
        /\/[^/]*[+*]\s*[+*][^/]*\//gi,
      ],
      sources: [
        'req.body',
        'req.query',
        'req.params',
        'input',
        'userInput',
        'searchTerm',
        'keyword',
        'pattern',
      ],
      sinks: [
        'RegExp',
        'match',
        'test',
        'replace',
        'split',
        'search',
        // RegExp.prototype.exec only — do not use bare 'exec' (child_process.exec = CWE-78)
        'RegExp.prototype.exec',
      ],
      sanitizers: [
        'timeout',
        're2',
        'safe-regex',
        'validator',
        'escape',
        'escapeRegExp',
        'lodash.escaperegexp',
      ],
      severity: 'high',
      description:
        'Regular expression vulnerable to catastrophic backtracking (ReDoS) or uses user-controlled input - may cause denial of service',
      recommendation:
        'Never use user input directly in RegExp. Use re2 library for safe regex. Escape special characters with escapeRegExp(). Avoid nested quantifiers like (a+)+. Set regex timeout. Use safe-regex to validate patterns.',
    })

    // CWE-732: Incorrect Permission Assignment for Critical Resource
    this.addRule({
      cweId: 'CWE-732',
      name: 'Incorrect Permission Assignment for Critical Resource',
      category: 'file',
      sources: [],
      sinks: ['chmod', 'fs.chmod', 'fs.chmodSync', 'os.chmod', 'fchmod'],
      sanitizers: [],
      patterns: [
        // World-writable permissions (0o777, 0o666, 0o776, 0o767) - Node.js fs.chmod
        /(?:fs\.)?chmod(?:Sync)?\s*\([^,]+,\s*0?o?777/gi,
        /(?:fs\.)?chmod(?:Sync)?\s*\([^,]+,\s*0?o?666/gi,
        /(?:fs\.)?chmod(?:Sync)?\s*\([^,]+,\s*0?o?776/gi,
        /(?:fs\.)?chmod(?:Sync)?\s*\([^,]+,\s*0?o?767/gi,
        // Python os.chmod with dangerous permissions
        /os\.chmod\s*\([^,]+,\s*0o?777\s*\)/gi,
        /os\.chmod\s*\([^,]+,\s*0o?666\s*\)/gi,
        /os\.chmod\s*\([^,]+,\s*stat\.S_IRWXU\s*\|\s*stat\.S_IRWXG\s*\|\s*stat\.S_IRWXO/gi,
        // File creation with insecure mode
        /fs\.(?:writeFile|appendFile|open)(?:Sync)?\s*\([^,]+,\s*[^,]+,\s*\{[^}]*mode\s*:\s*0?o?777/gi,
        /fs\.(?:writeFile|appendFile|open)(?:Sync)?\s*\([^,]+,\s*[^,]+,\s*\{[^}]*mode\s*:\s*0?o?666/gi,
        // open() with insecure permissions
        /open\s*\([^,]+,\s*[^,]+,\s*0o?777\s*\)/gi,
        /open\s*\([^,]+,\s*[^,]+,\s*0o?666\s*\)/gi,
        // mkdir with world-writable
        /mkdir(?:Sync)?\s*\([^,]+,\s*0?o?777/gi,
        /mkdirSync\s*\([^,]+,\s*\{[^}]*mode\s*:\s*0?o?777/gi,
        /os\.mkdir\s*\([^,]+,\s*0o?777\s*\)/gi,
        // Sensitive files with insecure permissions
        /(?:fs\.)?chmod(?:Sync)?\s*\([^)]*(?:\.key|\.pem|\.crt|\.p12|password|secret|credential|config)[^)]*,\s*0?o?[67][67][67]/gi,
        // umask set to 0 (no restrictions)
        /umask\s*\(\s*0\s*\)/gi,
        /os\.umask\s*\(\s*0\s*\)/gi,
        // PHP chmod
        /chmod\s*\(\s*\$[^,]+,\s*0777\s*\)/gi,
        /chmod\s*\(\s*\$[^,]+,\s*0666\s*\)/gi,
        // Java file permissions
        /setWritable\s*\(\s*true\s*,\s*false\s*\)/gi,
        /setReadable\s*\(\s*true\s*,\s*false\s*\)/gi,
        /setExecutable\s*\(\s*true\s*,\s*false\s*\)/gi,
        /PosixFilePermissions\.fromString\s*\(\s*['"]rwxrwxrwx['"]\s*\)/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'File or directory created with world-writable or overly permissive permissions',
      recommendation:
        'Use restrictive permissions: 0o600 for sensitive files, 0o700 for directories. Never use 0o777 or 0o666. Set appropriate umask.',
    })

    // CWE-776: Improper Restriction of Recursive Entity References in DTDs (XML Bomb)
    this.addRule({
      cweId: 'CWE-776',
      name: 'XML Bomb (Billion Laughs Attack)',
      category: 'resource_management',
      sources: ['req.body', 'input', 'file', 'upload'],
      sinks: ['parse', 'parseString', 'parseXml', 'loadXML'],
      sanitizers: ['maxExpansionSize', 'entityExpansionLimit', 'setFeature'],
      patterns: [
        // XML parser without entity expansion limit
        /new\s+xml2js\.Parser\s*\(\s*\)/gi,
        /xml2js\.parseString\s*\([^,]+\s*,\s*(?:function|async|\()/gi,
        /libxmljs\.parseXml\s*\([^,]+\s*\)/gi,
        // Java XML parser without limits
        /DocumentBuilderFactory\.newInstance\s*\(\s*\)(?![\s\S]{0,200}setFeature)/gi,
        /SAXParserFactory\.newInstance\s*\(\s*\)(?![\s\S]{0,200}setFeature)/gi,
        // Python XML without defusedxml
        /xml\.etree\.ElementTree\.parse\s*\(/gi,
        /xml\.dom\.minidom\.parse\s*\(/gi,
        /xml\.sax\.parse\s*\(/gi,
        // PHP XML without limits
        /simplexml_load_string\s*\([^,]+\s*\)/gi,
        /DOMDocument\s*\(\s*\)[\s\S]{0,50}loadXML\s*\([^,]+\s*\)/gi,
        // .NET without limits
        /XmlReader\.Create\s*\([^,]+\s*\)(?![\s\S]{0,100}XmlReaderSettings)/gi,
        // Recursive entity definition patterns
        /<!ENTITY\s+\w+\s+['"][^'"]*&\w+;[^'"]*['"]\s*>/gi,
        // Nested entity references
        /<!ENTITY\s+lol\d+\s+['"](?:&lol\d+;)+['"]\s*>/gi,
        // External DTD loading
        /<!DOCTYPE[^>]*\[\s*<!ENTITY/gi,
        // Parser without size limits
        /XMLParser\s*\(\s*\{(?![^}]*(?:maxExpansionSize|entityExpansionLimit))[^}]*\}\s*\)/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'XML parser vulnerable to billion laughs attack (XML bomb) - recursive entity expansion can cause denial of service',
      recommendation:
        'Set entity expansion limits. Use defusedxml in Python. Set XMLConstants.FEATURE_SECURE_PROCESSING in Java. Disable DTD processing when not needed.',
    })

    // CWE-409: Improper Handling of Highly Compressed Data (Compression Bomb)
    this.addRule({
      cweId: 'CWE-409',
      name: 'Compression Bomb (Zip Bomb)',
      category: 'resource_management',
      sources: ['req.body', 'req.file', 'upload', 'file'],
      sinks: [
        'unzip',
        'gunzip',
        'inflate',
        'decompress',
        'extract',
        'extractAll',
      ],
      sanitizers: [
        'maxSize',
        'sizeLimit',
        'checkSize',
        'validateSize',
        'compressionRatio',
      ],
      patterns: [
        // Node.js zlib without size check
        /zlib\.(?:gunzip|inflate|unzip|brotliDecompress)\s*\([^)]+\)/gi,
        /zlib\.create(?:Gunzip|Inflate|Unzip|BrotliDecompress)\s*\(\s*\)/gi,
        // adm-zip without size validation
        /new\s+AdmZip\s*\([^)]*\)[\s\S]{0,100}extractAllTo/gi,
        /admZip\.extractAllTo\s*\(/gi,
        // node-unzipper without limits
        /unzipper\.Extract\s*\(\s*\{[^}]*\}\s*\)/gi,
        /\.pipe\s*\(\s*unzipper\.Parse\s*\(\s*\)\s*\)/gi,
        // decompress library
        // (argument must be request/upload data: a codec's own decompress(buf) is not exposed)
        /decompress\s*\(\s*(?:req\.|request\.|file\b|upload|body)[^)]*\)(?![\s\S]{0,50}(?:maxSize|limit))/gi,
        // Python zipfile without size check
        /zipfile\.ZipFile\s*\([^)]+\)[\s\S]{0,100}extractall\s*\(/gi,
        /with\s+zipfile\.ZipFile\s*\([^)]+\)\s+as\s+\w+:[\s\S]{0,100}\.extractall\s*\(/gi,
        // Python gzip without size limit
        /gzip\.(?:decompress|open)\s*\([^)]+\)/gi,
        // Java ZipInputStream without size check
        /new\s+ZipInputStream\s*\([^)]+\)(?![\s\S]{0,200}getSize)/gi,
        /ZipFile\s*\([^)]+\)[\s\S]{0,100}getInputStream(?![\s\S]{0,100}getSize)/gi,
        // PHP zip without size validation
        /\$zip->extractTo\s*\(/gi,
        /zip_read\s*\([^)]+\)(?![\s\S]{0,100}zip_entry_filesize)/gi,
        // tar extraction without limits
        /tar\.(?:extract|x)\s*\(\s*\{[^}]*\}\s*\)/gi,
        /\.pipe\s*\(\s*tar\.Extract\s*\(/gi,
        // Streaming decompression without size tracking
        /createReadStream\s*\([^)]+\)[\s\S]{0,50}\.pipe\s*\(\s*zlib\.create(?:Gunzip|Inflate)/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Decompression without size validation - vulnerable to compression bomb (zip bomb) attack',
      recommendation:
        'Always check compressed and uncompressed sizes before extraction. Set maximum extraction size limits. Monitor compression ratio (reject if > 10:1 for untrusted input).',
    })

    // CWE-208: Observable Timing Discrepancy (Timing Attack)
    this.addRule({
      cweId: 'CWE-208',
      name: 'Observable Timing Discrepancy (Timing Attack)',
      category: 'cryptography',
      sources: ['password', 'token', 'secret', 'apiKey', 'hash'],
      sinks: ['===', '==', 'equals', 'compare', 'localeCompare'],
      sanitizers: [
        'timingSafeEqual',
        'crypto.timingSafeEqual',
        'constantTimeCompare',
        'secureCompare',
        'hmac.compare_digest',
        'compare_digest',
      ],
      patterns: [
        // Variable-to-variable secret compares (NOT literal blacklists / demos)
        /(?:password|passwd|pwd|secret|token|apiKey|api_key|hash|signature|hmac)\w*\s*===?\s*(?!(?:null|undefined|true|false|['"`]))(?:\w*(?:password|passwd|pwd|secret|token|apiKey|api_key|hash|signature|hmac)\w*)/gi,
        /(?!(?:null|undefined|true|false)\s*===?)(?:\w*(?:password|passwd|pwd|secret|token|apiKey|api_key|hash|signature|hmac)\w*)\s*===?\s*(?:password|passwd|pwd|secret|token|apiKey|api_key|hash|signature|hmac)\w*/gi,
        // Explicit stored/expected vs provided compares
        /(?:storedPassword|expectedToken|validHash|correctSignature|expectedSignature|expectedHash|providedSignature|providedHash)\s*===?\s*\w+/gi,
        /\w+\s*===?\s*(?:storedPassword|expectedToken|validHash|correctSignature|expectedSignature|expectedHash|providedSignature|providedHash)/gi,
        // Signature comparison patterns
        /signature\s*===?\s*expected/gi,
        /expected\w*\s*===?\s*signature/gi,
        // String equals for secrets (Java) — exclude equalsIgnoreCase empty checks
        // Only identifiers that clearly hold a credential: lexer/parser fields named
        // `token` or `hash` (JsonToken, Map hash) are not secrets.
        /\b\w*(?:password|passwd|secret|apiKey|csrfToken|authToken|accessToken|sessionToken|resetToken|hmac|signature)\w*\.equals\s*\(\s*(?![\'"]\s*\))/gi,
        /\.equals\s*\(\s*\w*(?:password|passwd|secret|apiKey|csrfToken|authToken|accessToken|sessionToken|resetToken|hmac|signature)\w*\s*\)/gi,
        // Buffer/string comparison without timing-safe
        /Buffer\.from\s*\([^)]+\)\.toString\s*\([^)]*\)\s*===?/gi,
        /\.toString\s*\([^)]*\)\s*===?\s*(?:password|token|secret|hash)\w*/gi,
        // HMAC verification without timing-safe compare
        /hmac\.digest\s*\([^)]*\)\s*===?/gi,
        /\.digest\s*\([^)]*\)\.toString\s*\([^)]*\)\s*===?/gi,
        /\.digest\s*\([^)]*\);[\s\S]{0,50}===?\s*expected/gi,
        // Early return on mismatch (timing leak) — allow optional braces / multiline
        /if\s*\(\s*\w+\s*\[\s*\w+\s*\]\s*!==?\s*\w+\s*\[\s*\w+\s*\]\s*\)\s*\{?\s*(?:return|break)/gi,
        /for\s*\([^)]+\)\s*\{[\s\S]{0,400}?if\s*\([^)]*!==?[^)]*\)\s*\{?\s*return\s+false/gim,
        // HMAC then byte-loop / equality compare without timingSafeEqual (multiline)
        /createHmac\s*\([\s\S]{0,800}?for\s*\([^)]+\)\s*\{[\s\S]{0,300}?return\s+false/gim,
        /\.digest\s*\(\s*['"]hex['"]\s*\)[\s\S]{0,400}?(?:===|!==|for\s*\([^)]*\)\s*\{)/gim,
        // localeCompare for secrets
        /(?:password|token|secret)\w*\.localeCompare\s*\(/gi,
        // PHP strcmp for passwords
        /strcmp\s*\(\s*\$(?:password|token|secret)/gi,
        // Ruby == for secrets against request params
        /(?:password|token|secret)\w*\s*==\s*params\[/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Non-constant-time comparison of secrets - vulnerable to timing attacks',
      recommendation:
        'Use crypto.timingSafeEqual() in Node.js, hmac.compare_digest() in Python, or MessageDigest.isEqual() in Java for comparing secrets.',
    })

    // CWE-614: Sensitive Cookie in HTTPS Session Without Secure Attribute
    this.addRule({
      cweId: 'CWE-614',
      name: 'Sensitive Cookie Without Secure Flag',
      category: 'authentication',
      sources: [],
      sinks: ['res.cookie', 'setCookie', 'Set-Cookie', 'document.cookie'],
      sanitizers: ['secure: true', 'Secure'],
      patterns: [
        // Express res.cookie without secure flag
        /res\.cookie\s*\(\s*['"](?:session|auth|token|jwt|access_token|refresh_token|sid|PHPSESSID)['"]\s*,(?![^)]*\bsecure\s*:\s*true)[^)]*\)/gi,
        // Cookie with sensitive name but no secure
        /res\.cookie\s*\([^)]*\{(?![^}]*\bsecure\s*:\s*true)[^}]*\}\s*\)/gi,
        // Set-Cookie header without Secure
        /Set-Cookie:\s*(?:session|auth|token|jwt|sid)=[^;]*(?!;[^;]*Secure)/gi,
        // PHP setcookie without secure parameter
        /setcookie\s*\(\s*['"](?:session|auth|token|PHPSESSID)['"][^)]*(?:,\s*[^,]+){0,4}\s*\)/gi,
        // document.cookie assignment without Secure
        /document\.cookie\s*=\s*['"][^'"]*(?:session|auth|token)=[^'"]*(?!Secure)['"]/gi,
        // cookie-parser/express-session without secure
        /session\s*\(\s*\{[^}]*cookie\s*:\s*\{(?![^}]*\bsecure\s*:\s*true)[^}]*\}/gi,
        // Java Cookie without setSecure: handled by the method-scoped check in
        // utils/java-cwe-checks.ts (the old unscoped 100-char lookahead here
        // false-positived on `if (...) { cookie.setSecure(true); }` fixes).
        // Python Flask session without secure
        /session\.permanent\s*=\s*True(?![\s\S]{0,100}SESSION_COOKIE_SECURE)/gi,
        // Django session cookie
        /SESSION_COOKIE_SECURE\s*=\s*False/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Sensitive cookie set without Secure flag - may be transmitted over unencrypted connection',
      recommendation:
        'Always set secure: true for cookies containing session tokens or sensitive data. Use HTTPS for all authenticated traffic.',
    })

    // CWE-1004: Sensitive Cookie Without HttpOnly Flag
    this.addRule({
      cweId: 'CWE-1004',
      name: 'Sensitive Cookie Without HttpOnly Flag',
      category: 'authentication',
      sources: [],
      sinks: ['res.cookie', 'setCookie', 'Set-Cookie', 'document.cookie'],
      sanitizers: ['httpOnly: true', 'HttpOnly'],
      patterns: [
        // Express res.cookie without httpOnly flag
        /res\.cookie\s*\(\s*['"](?:session|auth|token|jwt|access_token|refresh_token|sid)['"]\s*,(?![^)]*\bhttpOnly\s*:\s*true)[^)]*\)/gi,
        // Cookie options without httpOnly
        /res\.cookie\s*\([^)]*\{(?![^}]*\bhttpOnly\s*:\s*true)[^}]*\}\s*\)/gi,
        // Set-Cookie header without HttpOnly
        /Set-Cookie:\s*(?:session|auth|token|jwt|sid)=[^;]*(?!;[^;]*HttpOnly)/gi,
        // PHP setcookie without httponly (7th parameter)
        /setcookie\s*\(\s*['"](?:session|auth|token|PHPSESSID)['"][^)]*(?:,\s*[^,]+){0,5}\s*\)/gi,
        // express-session without httpOnly
        /session\s*\(\s*\{[^}]*cookie\s*:\s*\{(?![^}]*\bhttpOnly\s*:\s*true)[^}]*\}/gi,
        // Java Cookie without setHttpOnly: handled by the method-scoped check in
        // utils/java-cwe-checks.ts. The old unscoped 100-char lookahead here ran
        // per line, so it flagged `new Cookie(...)` even when setHttpOnly(true)
        // followed on the next line, and it ignored non-sensitive cookie names.
        // Django session cookie
        /SESSION_COOKIE_HTTPONLY\s*=\s*False/gi,
        // Flask session
        /SESSION_COOKIE_HTTPONLY\s*=\s*False/gi,
        // Client-side cookie with sensitive data (always vulnerable)
        /document\.cookie\s*=\s*['"][^'"]*(?:session|auth|token|jwt)=/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Sensitive cookie set without HttpOnly flag - accessible to JavaScript and vulnerable to XSS theft',
      recommendation:
        'Always set httpOnly: true for cookies containing session tokens. This prevents JavaScript access and mitigates XSS cookie theft.',
    })

    // CWE-90: Enhanced LDAP Injection Detection
    this.updateRule('CWE-90', {
      patterns: [
        // Python ldap3
        /search_filter\s*=\s*[f'"`].*?\{.*?\}/gi,
        /connection\.search\s*\([^)]*[f'"`].*?\{.*?\}[^)]*\)/gi,
        // Java LDAP
        /search\s*\([^)]*["']\([^)]*\)\s*\+/gi,
        /NamingEnumeration.*?search\s*\([^)]*\+[^)]*\)/gi,
        // PHP LDAP
        /ldap_search\s*\([^)]*\.\s*\$/gi,
        /ldap_search\s*\([^)]*\$_(?:GET|POST|REQUEST)/gi,
        /ldap_search\s*\([^,]+,\s*\$\w+/gi,
        // Node.js ldapjs
        /client\.search\s*\([^)]*\+[^)]*\)/gi,
        /filter:\s*[`'"].*?\$\{/gi,
        // Template literal LDAP filter
        /filter\s*=\s*`[^`]*\$\{/gi,
        // LDAP filter with uid= pattern
        /\(uid=.*?\$\{/gi,
        /['"]?\(uid=['"]?\s*\+/gi,
        // Enhanced patterns - LDAP filter construction
        /\(\s*(?:uid|cn|sn|mail|memberOf)\s*=\s*['"]\s*\+\s*(?:req\.|input|user)/gi,
        /ldap\.search\s*\(\s*\{[^}]*filter\s*:\s*[`'"][^`'"]*\$\{/gi,
        // String concatenation in LDAP filter
        /['"]?\(\s*&\s*\([^)]*\)\s*\([^)]*['"]?\s*\+/gi,
        /['"]?\(\s*\|\s*\([^)]*\)\s*\([^)]*['"]?\s*\+/gi,
        // ldapjs filter with user input
        /new\s+ldap\.(?:EqualityFilter|SubstringFilter|PresenceFilter)\s*\(\s*\{[^}]*value\s*:\s*(?:req\.|input|user)/gi,
        // Spring LDAP
        /LdapQueryBuilder\.query\s*\(\s*\)[\s\S]{0,100}filter\s*\([^)]*\+/gi,
        /ldapTemplate\.search\s*\([^)]*\+[^)]*request\./gi,
        // Python ldap module
        /ldap\.search_s\s*\([^)]*%s/gi,
        /ldap\.search_s\s*\([^)]*\.format\s*\(/gi,
        // LDAP special characters not escaped. Lookahead moved before the
        // \w+ consumption -- \w+ is greedy and was swallowing sanitizer-
        // named identifiers themselves (e.g. `+ escapeLdapFilter(param)`),
        // so by the time the old trailing lookahead checked, the sanitizer
        // text was already behind the match position, not ahead of it.
        /filter.*?['"]\s*\+\s*(?!\w*(?:escape|sanitize|filter))\w+/gi,
      ],
      sources: [
        'req.body',
        'req.query',
        'input',
        '$_GET',
        '$_POST',
        'request.getParameter',
        'ctx.query',
      ],
      sinks: [
        'ldap_search',
        'ldap.search',
        'search_s',
        'search_ext_s',
        'client.search',
        'ldapTemplate.search',
      ],
      sanitizers: [
        'ldap.filter.escape_filter_chars',
        'escape_ldap',
        'escapeLdapFilter',
        'Filter.escape',
        'ldap.dn.escape_dn_chars',
      ],
      severity: 'critical',
      description:
        'User input used in LDAP query without proper escaping - may allow authentication bypass or data exfiltration',
      recommendation:
        'Use parameterized LDAP queries or escape special LDAP characters: * ( ) \\ NUL. Use ldap.filter.escape_filter_chars() in Python or similar functions.',
    })

    // CWE-434: Enhanced Unrestricted File Upload Detection
    this.updateRule('CWE-434', {
      patterns: [
        // File operations with req.file/req.files without validation
        /(?:writeFile|createWriteStream|save|mv)\s*\([^)]*req\.files?\./gi,
        // .mv() method calls (express-fileupload)
        /\.mv\s*\([^)]*\)/gi,
        // Dangerous file extensions
        /\.save\s*\([^)]*\).*?(?:\.exe|\.sh|\.bat|\.php|\.jsp)/gi,
        // Weak validation using only endsWith
        /if\s*\([^)]*\.endsWith\s*\([^)]*\)\s*\)\s*\{[^}]*\.(?:mv|save|writeFile)/gi,
        // File name concatenation without validation
        /['"]\/[^'"]*['"]\s*\+\s*(?:file\.name|req\.files?\.[^.]+\.name)/gi,
        // Enhanced patterns - multer without file filter
        /multer\s*\(\s*\{[^}]*storage[^}]*\}\s*\)(?![\s\S]{0,100}fileFilter)/gi,
        /upload\.(?:single|array|fields)\s*\([^)]*\)(?![\s\S]{0,50}(?:mimetype|extension))/gi,
        // express-fileupload without limits
        /fileUpload\s*\(\s*\{(?![^}]*(?:limits|abortOnLimit|limitHandler))[^}]*\}\s*\)/gi,
        /fileUpload\s*\(\s*\)/gi,
        // MIME type from user (can be spoofed)
        /if\s*\(\s*(?:file|req\.file)\.mimetype\s*===?\s*['"][^'"]+['"]\s*\)/gi,
        /(?:file|req\.file)\.mimetype\.(?:startsWith|includes)\s*\(/gi,
        // Only checking extension (can be bypassed)
        /path\.extname\s*\([^)]+\)\s*===?\s*['"]\.(?:jpg|png|gif|pdf)['"]/gi,
        /\.split\s*\(\s*['"]\.['"]s*\)\.pop\s*\(\s*\)\s*===?/gi,
        // Formidable without validation
        /new\s+formidable\.IncomingForm\s*\(\s*\)(?![\s\S]{0,100}(?:filter|maxFileSize))/gi,
        /form\.parse\s*\([^)]+\)(?![\s\S]{0,100}(?:mimetype|extension))/gi,
        // busboy without file type check
        /busboy\.on\s*\(\s*['"]file['"][^)]*\)(?![\s\S]{0,100}(?:mimetype|reject))/gi,
        // PHP move_uploaded_file without validation
        /move_uploaded_file\s*\(\s*\$_FILES\[[^\]]+\]\s*\[\s*['"]tmp_name['"]\s*\]/gi,
        // Python file upload without validation
        /request\.files\[[^\]]+\]\.save\s*\(/gi,
        /file\.save\s*\(\s*os\.path\.join\s*\([^)]*,\s*file\.filename\s*\)\s*\)/gi,
        // Java file upload
        /part\.write\s*\(\s*[^)]+\)(?![\s\S]{0,100}(?:getContentType|validateMimeType))/gi,
        /FileUtils\.copyInputStreamToFile\s*\([^)]*getInputStream/gi,
        // Storing with original filename. \b on both keyword groups -
        // without them "name" matched inside getName()/assetName/
        // resolveAssetName, and "save" matched inside "saved" (e.g. Java's
        // auditLogWriter.write(... + saved.getName() ...) or
        // resolveAssetName(saved.getAssetId(), ...) - neither is a file
        // upload at all).
        /\b(?:originalname|filename|name)\b\s*(?:\.replace|\.split)?[^;]*\b(?:writeFile|createWriteStream|save)\b/gi,
      ],
      sources: [
        'req.file',
        'req.files',
        'request.FILES',
        'multipart',
        '$_FILES',
        'part',
        'formData',
      ],
      sinks: [
        'fs.writeFile',
        'fs.createWriteStream',
        'move',
        'mv',
        'save',
        'upload',
        'move_uploaded_file',
        'part.write',
      ],
      sanitizers: [
        'file_type_validation',
        'mime_type_check',
        'extension_whitelist',
        'fileFilter',
        'validateMimeType',
        'magic_bytes',
        'file-type',
      ],
      severity: 'high',
      description:
        'File upload without proper validation - may allow upload of malicious files (web shells, malware)',
      recommendation:
        'Validate file type using magic bytes (not just extension or MIME type). Use allowlist of permitted extensions. Rename files on upload. Store outside web root. Set size limits.',
    })

    // ========================================================================
    // OWASP Top 10 2021 - A01: Broken Access Control
    // ========================================================================

    // CWE-284: Improper Access Control
    this.addRule({
      cweId: 'CWE-284',
      name: 'Improper Access Control',
      category: 'authorization',
      sources: ['req.params', 'req.query', 'req.body', 'request.args'],
      sinks: ['findById', 'findOne', 'get', 'delete', 'update'],
      sanitizers: ['checkPermission', 'authorize', 'isOwner', 'canAccess'],
      patterns: [
        // Direct database access without auth check (route-only patterns removed —
        // bare app.get(() => …) FPs every Express handler, incl. ping demos)
        /\.findById\s*\(\s*req\.params\./gi,
        /\.findOne\s*\(\s*\{\s*(?:_id|id)\s*:\s*req\.(?:params|query|body)\./gi,
        // API endpoints accessing resources by ID
        /req\.params\.(?:id|userId|orderId|accountId)(?![\s\S]{0,50}(?:auth|permission|owner))/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Resource accessed without proper access control verification - OWASP A01:2021',
      recommendation:
        'Implement authentication middleware on all routes. Verify user ownership/permissions before accessing resources.',
    })

    // CWE-639: Authorization Bypass Through User-Controlled Key (IDOR)
    this.addRule({
      cweId: 'CWE-639',
      name: 'Insecure Direct Object Reference (IDOR)',
      category: 'authorization',
      sources: ['req.params', 'req.query', 'req.body', '$_GET', '$_POST'],
      sinks: ['findById', 'findByPk', 'get', 'load', 'retrieve'],
      sanitizers: ['verifyOwnership', 'checkAccess', 'authorize'],
      patterns: [
        // Direct object reference without ownership check
        /User\.findById\s*\(\s*req\.params\.id\s*\)(?![\s\S]{0,100}(?:\.id\s*===?\s*req\.user|checkOwner|verifyOwner))/gi,
        /(?:await\s+)?\w+\.findByPk\s*\(\s*req\.(?:params|body)\.\w+\s*\)/gi,
        // PHP IDOR patterns
        /\$_(?:GET|POST)\s*\[\s*['"]id['"]\s*\][\s\S]{0,30}(?:mysql_query|mysqli_query|\$\w+->query)/gi,
        // Java IDOR
        /getParameter\s*\(\s*["']id["']\s*\)[\s\S]{0,50}\.find\s*\(/gi,
        // Python/Flask IDOR
        /request\.args\.get\s*\(\s*['"]id['"]\s*\)[\s\S]{0,50}\.query\.get\s*\(/gi,
        // Generic object lookup by user-supplied ID
        /\.(?:find|get|load|retrieve)\s*\(\s*(?:parseInt|Number)?\s*\(?\s*req\.(?:params|query|body)\./gi,
        // Django IDOR
        /\.objects\.get\s*\(\s*pk\s*=\s*request\.(?:GET|POST)\[/gi,
        // Express param directly to DB
        /Model\.findOne\s*\(\s*\{[^}]*:\s*req\.params\.[^}]*\}\s*\)/gi,
        // ========== JAVA SPRING IDOR PATTERNS ==========
        // Spring @PathVariable id used in SQL without authorization check
        /@PathVariable\s+(?:String\s+)?id\s*\)[\s\S]{0,200}WHERE\s+\w+_?id\s*=\s*["']?\s*\+\s*id/gi,
        // SQL query with user_id = id (direct concatenation)
        /WHERE\s+user_id\s*=\s*["']?\s*\+\s*id/gi,
        // getUserProfile-style IDOR pattern: @GetMapping with PathVariable and SQL
        /@GetMapping\s*\(\s*["'][^"']*\{id\}[^"']*["']\s*\)[\s\S]{0,300}WHERE\s+\w+_?id\s*=/gi,
        // Direct object access without @PreAuthorize or authorization annotation
        /public\s+\w+\s+get\w*Profile\s*\(\s*@PathVariable\s+\w+\s+id\s*\)(?![\s\S]{0,300}@PreAuthorize)/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'User-supplied ID used directly to access objects without authorization check - may allow accessing other users data',
      recommendation:
        'Always verify that the current user has permission to access the requested resource. Compare resource.ownerId with req.user.id before returning data.',
    })

    // CWE-285: Improper Authorization
    this.addRule({
      cweId: 'CWE-285',
      name: 'Improper Authorization',
      category: 'authorization',
      sources: ['req.user', 'session', 'token'],
      sinks: ['admin', 'delete', 'update', 'create'],
      sanitizers: ['requireRole', 'isAdmin', 'hasPermission', 'authorize'],
      patterns: [
        // Admin actions without role check
        /\/admin\/[\s\S]{0,30}(?:req|request)\.(?:params|body)(?![\s\S]{0,50}(?:isAdmin|role|permission))/gi,
        // Delete operations without auth
        /\.delete\s*\(\s*\{(?![\s\S]{0,50}(?:owner|user|permission))/gi,
        // Privilege escalation - setting role/admin flag
        /req\.body\.(?:role|isAdmin|permissions)\s*(?:=|:)/gi,
        /user\.(?:role|isAdmin|permissions)\s*=\s*req\.body\./gi,
        // Missing role verification
        /if\s*\(\s*!?\s*req\.user\s*\)[\s\S]{0,100}(?:admin|delete|update)(?![\s\S]{0,50}(?:role|isAdmin))/gi,
        // Python - missing permission check
        /@app\.route\s*\(\s*['"]\/admin/gi,
        /def\s+admin_\w+\s*\([^)]*\)(?![\s\S]{0,100}(?:@login_required|@admin_required|permission))/gi,
        // Java Spring mapping annotation. NOTE: this engine's pattern matcher
        // runs per-line (see PatternAnalyzer.analyze), so a same-regex lookahead
        // can never see a guard annotation on the following line - that check is
        // done via `patternNotInside` below instead, which operates on the full
        // file text.
        /@(?:Delete|Put|Post)Mapping\s*\([^)]*\)/gi,
        // PHP admin without auth check
        /if\s*\(\s*\$_(?:GET|POST)\s*\[\s*['"]action['"]\s*\]\s*===?\s*['"]delete['"]\s*\)/gi,
      ],
      // Suppress the Java @Mapping pattern above when a recognized authorization
      // guard annotation (built-in Spring Security ones, or common custom-guard
      // naming conventions like @IsPlatformAdmin/@RequiresXxx/@HasXxx) appears on
      // the very next line - full-file, cross-line span check.
      // Allow up to 3 intervening single-line annotations (e.g. @ResponseStatus)
      // between the mapping annotation and the guard annotation.
      patternNotInside: [
        /@(?:Delete|Put|Post)Mapping\s*\([^)]*\)(?:\s*\r?\n\s*@\w+(?:\([^)]*\))?){0,3}\s*\r?\n\s*@(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed|Is\w*Admin\b|Requires\w+|Has\w+)/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Privileged operation performed without proper authorization check',
      recommendation:
        'Implement role-based access control (RBAC). Use middleware to enforce authorization on sensitive routes. Never trust user-supplied role/permission values.',
    })

    // CWE-269: Improper Privilege Management
    this.addRule({
      cweId: 'CWE-269',
      name: 'Improper Privilege Management',
      category: 'authorization',
      sources: ['req.body', 'request.data', 'input'],
      sinks: ['role', 'permission', 'admin', 'privilege'],
      sanitizers: ['validateRole', 'isAllowedRole'],
      patterns: [
        // User can set their own role
        /user\.role\s*=\s*req\.body\.role/gi,
        /user\.(?:isAdmin|isSuperuser)\s*=\s*(?:req\.body|true)/gi,
        // Horizontal privilege escalation
        /user\.id\s*=\s*req\.(?:params|body|query)\.(?:userId|id)/gi,
        // Mass assignment vulnerability
        /Object\.assign\s*\(\s*user\s*,\s*req\.body\s*\)/gi,
        /user\s*=\s*\{[\s\S]{0,20}\.\.\.req\.body/gi,
        /\.update\s*\(\s*req\.body\s*\)/gi,
        // Python/Django mass assignment
        /serializer\.save\s*\(\s*\*\*request\.data\s*\)/gi,
        /form\s*=\s*\w+Form\s*\(\s*request\.POST\s*\)/gi,
        // PHP privilege escalation
        /\$user\s*\[\s*['"](?:role|admin|level)['"]\s*\]\s*=\s*\$_(?:POST|GET)/gi,
        // Java - setting admin flag from request
        /user\.setAdmin\s*\(\s*request\.getParameter/gi,
        /user\.setRole\s*\(\s*request\.getParameter/gi,
        // TypeORM/Sequelize mass assignment
        /\.create\s*\(\s*req\.body\s*\)/gi,
        /\.save\s*\(\s*\{[\s\S]{0,20}\.\.\.req\.body/gi,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'User-controlled data used to set privileges or roles - vertical privilege escalation risk',
      recommendation:
        'Never allow users to set their own roles/permissions. Use allowlists for mass assignment. Validate all privilege changes against business rules.',
    })

    // ========================================================================
    // OWASP Top 10 2021 - A05: Security Misconfiguration
    // ========================================================================

    // CWE-16: Configuration
    this.addRule({
      cweId: 'CWE-16',
      name: 'Insecure Configuration',
      category: 'configuration',
      sources: [],
      sinks: ['config', 'settings', 'options'],
      sanitizers: [],
      patterns: [
        // Debug mode enabled in production
        /DEBUG\s*[=:]\s*(?:true|True|1|['"]true['"])/gi,
        /app\.debug\s*=\s*True/gi,
        /NODE_ENV\s*[=:]\s*['"]development['"]/gi,
        /FLASK_DEBUG\s*=\s*1/gi,
        /DJANGO_DEBUG\s*=\s*True/gi,
        // Verbose error pages
        /display_errors\s*=\s*(?:On|1|true)/gi,
        /error_reporting\s*\(\s*E_ALL\s*\)/gi,
        // Directory listing enabled
        /Options\s+\+?Indexes/gi,
        /autoindex\s+on/gi,
        /directory_browsing\s*:\s*true/gi,
        // Unnecessary HTTP methods
        /Access-Control-Allow-Methods[^;]*(?:\*|PUT|DELETE|TRACE|OPTIONS)/gi,
        // Stack traces in responses
        /res\.(?:send|json)\s*\(\s*(?:err|error)\.stack/gi,
        /print\s*\(\s*traceback\.format_exc\s*\(\s*\)\s*\)/gi,
        // Development server in production
        /app\.run\s*\(\s*debug\s*=\s*True/gi,
        /runserver\s+--insecure/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Insecure configuration detected that may expose sensitive information or attack surface - OWASP A05:2021',
      recommendation:
        'Disable debug mode in production. Hide error details from users. Disable directory listing. Remove unnecessary HTTP methods.',
    })

    // CWE-1188: Insecure Default Initialization
    this.addRule({
      cweId: 'CWE-1188',
      name: 'Insecure Default Configuration',
      category: 'configuration',
      sources: [],
      sinks: ['password', 'secret', 'key', 'credential'],
      sanitizers: [],
      patterns: [
        // Default credentials
        /password\s*[=:]\s*['"](?:admin|password|123456|root|default|test|guest)['"]/gi,
        /username\s*[=:]\s*['"]admin['"][\s\S]{0,20}password\s*[=:]\s*['"]admin['"]/gi,
        /secret[_-]?key\s*[=:]\s*['"](?:secret|changeme|default)['"]/gi,
        /api[_-]?key\s*[=:]\s*['"](?:test|demo|sample|example)['"]/gi,
        // Default database credentials
        /(?:mysql|postgres|mongodb).*?password\s*[=:]\s*['"](?:root|admin|password)['"]/gi,
        /DB_PASSWORD\s*=\s*['"](?:password|root|admin)['"]/gi,
        // Unchanged tokens
        /JWT_SECRET\s*=\s*['"](?:secret|change[-_]?me|your[-_]?secret)['"]/gi,
        /SESSION_SECRET\s*=\s*['"](?:keyboard cat|secret)['"]/gi,
        // Default admin accounts
        /createUser\s*\([^)]*['"]admin['"][^)]*['"]admin['"]/gi,
        /INSERT\s+INTO\s+users[\s\S]{0,50}['"]admin['"][\s\S]{0,30}['"]admin['"]/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Default or weak credentials/secrets detected - critical security risk',
      recommendation:
        'Use strong, unique passwords and secrets. Generate secrets using cryptographically secure random generators. Never use default credentials in production.',
    })

    // CWE-942: Overly Permissive Cross-domain Whitelist (CORS)
    this.addRule({
      cweId: 'CWE-942',
      name: 'Permissive CORS Configuration',
      category: 'configuration',
      sources: [],
      sinks: ['cors', 'Access-Control-Allow-Origin'],
      sanitizers: ['origin whitelist', 'validateOrigin'],
      patterns: [
        // Wildcard CORS with credentials
        /Access-Control-Allow-Origin\s*[=:]\s*['"]\*['"][\s\S]{0,100}Access-Control-Allow-Credentials\s*[=:]\s*['"]?true/gi,
        /cors\s*\(\s*\{[^}]*origin\s*:\s*(?:true|\*|['"]?\*['"]?)[^}]*credentials\s*:\s*true/gi,
        // Reflecting origin without validation
        /res\.(?:header|setHeader)\s*\(\s*['"]Access-Control-Allow-Origin['"]\s*,\s*req\.(?:headers\.origin|get\(['"]origin['"]\))\s*\)/gi,
        // Permissive CORS in Express
        /app\.use\s*\(\s*cors\s*\(\s*\)\s*\)/gi,
        /cors\s*\(\s*\{[^}]*origin\s*:\s*true[^}]*\}\s*\)/gi,
        // Python Flask-CORS
        /CORS\s*\(\s*app\s*,\s*(?:resources\s*=\s*\{[^}]*\*[^}]*\}|origins\s*=\s*['"]?\*['"]?)/gi,
        // Django CORS
        /CORS_ALLOW_ALL_ORIGINS\s*=\s*True/gi,
        /CORS_ORIGIN_ALLOW_ALL\s*=\s*True/gi,
        // Java Spring CORS
        /@CrossOrigin\s*\(\s*origins\s*=\s*['"]\*['"]\s*\)/gi,
        /allowedOrigins\s*\(\s*['"]\*['"]\s*\)/gi,
        // PHP CORS header
        /header\s*\(\s*['"]Access-Control-Allow-Origin:\s*\*['"]\s*\)/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Overly permissive CORS configuration may allow unauthorized cross-origin requests',
      recommendation:
        'Configure CORS with a specific allowlist of trusted origins. Never use wildcard (*) with credentials. Validate and sanitize the Origin header.',
    })

    // CWE-693: Protection Mechanism Failure (Missing Security Headers)
    this.addRule({
      cweId: 'CWE-693',
      name: 'Missing Security Headers',
      category: 'configuration',
      sources: [],
      sinks: ['header', 'response'],
      sanitizers: ['helmet', 'secure_headers'],
      patterns: [
        // Missing Helmet in Express
        /const\s+app\s*=\s*express\s*\(\s*\)(?![\s\S]{0,500}helmet)/gi,
        // Explicit missing headers
        /X-Frame-Options\s*:\s*['"]?(?:ALLOWALL|ALLOW-FROM\s*\*)/gi,
        /Content-Security-Policy\s*:\s*['"]?unsafe-inline/gi,
        // Disabled security headers
        /x-xss-protection\s*:\s*['"]?0/gi,
        /X-Content-Type-Options(?![\s\S]{0,10}nosniff)/gi,
        // Missing HSTS
        /Strict-Transport-Security(?![\s\S]{0,30}max-age)/gi,
        // Python Flask without security headers
        /Flask\s*\(\s*__name__\s*\)(?![\s\S]{0,300}(?:Talisman|secure_headers))/gi,
        // Django without security middleware
        /MIDDLEWARE\s*=\s*\[(?![\s\S]{0,500}SecurityMiddleware)/gi,
        // PHP without security headers
        /<\?php(?![\s\S]{0,1000}header\s*\(\s*['"]X-Frame-Options)/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Missing or misconfigured security headers - vulnerable to clickjacking, XSS, and other attacks',
      recommendation:
        'Use security header middleware (helmet for Express, Talisman for Flask). Set X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, and Content-Security-Policy headers.',
    })

    // ========================================================================
    // OWASP Top 10 2021 - A09: Security Logging and Monitoring Failures
    // ========================================================================

    // CWE-778: Insufficient Logging
    this.addRule({
      cweId: 'CWE-778',
      name: 'Insufficient Logging',
      category: 'data_exposure',
      sources: ['login', 'logout', 'auth', 'password'],
      sinks: ['log', 'audit', 'track'],
      sanitizers: ['auditLog', 'securityLog', 'trackEvent'],
      patterns: [
        // Authentication without logging
        /async\s+(?:login|authenticate|signIn)\s*\([^)]*\)\s*\{(?![\s\S]{0,200}(?:log|audit|track))/gi,
        /passport\.authenticate\s*\([^)]*\)(?![\s\S]{0,100}(?:log|audit))/gi,
        // Password change without audit
        /(?:changePassword|resetPassword|updatePassword)\s*[=:]\s*async(?![\s\S]{0,200}(?:log|audit))/gi,
        // Permission change without logging
        /\.(?:updateRole|setPermission|grantAccess)\s*\((?![\s\S]{0,100}(?:log|audit))/gi,
        // Failed login without logging
        /if\s*\(\s*!(?:valid|correct|match)(?:Password|Credentials)\s*\)\s*\{(?![\s\S]{0,100}log)/gi,
        // Admin actions without audit trail
        /\/admin\/[\s\S]{0,50}(?:delete|update|create)(?![\s\S]{0,100}audit)/gi,
        // Python auth without logging
        /def\s+login\s*\([^)]*\):(?![\s\S]{0,200}(?:logging|logger|audit))/gi,
        /def\s+logout\s*\([^)]*\):(?![\s\S]{0,100}(?:logging|logger))/gi,
        // Java authentication without logging
        /@PostMapping.*?login(?![\s\S]{0,200}(?:log|audit|LOGGER))/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Security-relevant events (login, logout, password changes) not logged - OWASP A09:2021',
      recommendation:
        'Log all authentication events, permission changes, and security-relevant actions. Include timestamp, user ID, IP address, and action type.',
    })

    // CWE-223: Omission of Security-relevant Information
    this.addRule({
      cweId: 'CWE-223',
      name: 'Insufficient Log Data',
      category: 'data_exposure',
      sources: [],
      sinks: ['log', 'logger', 'console'],
      sanitizers: [],
      patterns: [
        // Logging without context
        /(?:console\.log|logger\.info)\s*\(\s*['"](?:login|logout|auth|error|failed)['"]\s*\)/gi,
        /log\.(?:info|warn|error)\s*\(\s*['"][^'"]{1,30}['"]\s*\)(?![\s\S]{0,5},)/gi,
        // Missing user context in auth logs
        /logger\.\w+\s*\(\s*['"](?:authentication|authorization|access)[^'"]*['"]\s*\)(?![\s\S]{0,50}(?:user|id|ip))/gi,
        // Generic error logging without details
        /catch\s*\(\s*(?:e|err|error)\s*\)\s*\{[\s\S]{0,30}console\.log\s*\(\s*['"]error['"]\s*\)/gi,
        // Missing timestamp in manual logs
        /fs\.appendFileSync\s*\([^,]+,\s*['"][^'"]+['"]\s*\)(?![\s\S]{0,30}(?:Date|timestamp|time))/gi,
        // Python logging without extra
        /logging\.(?:info|warning|error)\s*\(\s*f?['"][^'"]+['"]\s*\)(?!,\s*extra)/gi,
        // Java logging without context
        /LOGGER\.(?:info|warn|error)\s*\(\s*['"][^'"]+['"]\s*\)(?!,)/gi,
      ],
      severity: 'low',
      enabled: true,
      description:
        'Logs missing critical context (user ID, IP, timestamp, action details)',
      recommendation:
        'Include user identifier, IP address, timestamp, action type, and resource accessed in all security-relevant logs.',
    })

    // CWE-779: Logging of Excessive Data
    this.addRule({
      cweId: 'CWE-779',
      name: 'Excessive Logging (Log Forging Risk)',
      category: 'data_exposure',
      sources: ['req', 'request', 'input'],
      sinks: ['log', 'logger', 'console'],
      sanitizers: ['sanitize', 'escape', 'encode'],
      patterns: [
        // Logging entire request body
        /(?:console\.log|logger\.\w+)\s*\(\s*(?:req\.body|request\.data|request\.POST)\s*\)/gi,
        /log\.\w+\s*\(\s*JSON\.stringify\s*\(\s*req\.body\s*\)\s*\)/gi,
        // Logging headers (may contain auth tokens)
        /(?:console\.log|logger\.\w+)\s*\(\s*req\.headers\s*\)/gi,
        // Log forging - unsanitized user input in logs
        /(?:console\.log|logger\.\w+)\s*\(\s*[`'"].*?\$\{.*?req\./gi,
        /logger\.\w+\s*\(\s*f?['"].*?\{.*?request\./gi,
        // Logging full error objects (may contain sensitive data)
        /catch\s*\([^)]+\)\s*\{[\s\S]{0,30}console\.log\s*\(\s*(?:e|err|error)\s*\)/gi,
        // Python logging user input directly
        /logging\.\w+\s*\(\s*f?['"].*?\{request\.(?:GET|POST|data)/gi,
        // Java logging request parameters
        /LOGGER\.\w+\s*\(\s*.*?request\.getParameter/gi,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'User input logged without sanitization - vulnerable to log injection/forging',
      recommendation:
        'Sanitize all user input before logging. Use structured logging with parameterized messages. Never log raw request bodies or headers.',
    })

    // ============================================
    // COMPREHENSIVE C/C++ VULNERABILITY DETECTION
    // ============================================

    // CWE-122: Heap-based Buffer Overflow
    this.addRule({
      cweId: 'CWE-122',
      name: 'Heap-based Buffer Overflow',
      category: 'memory',
      languages: ['c', 'cpp', 'c++'],
      sources: ['malloc', 'calloc', 'realloc', 'new', 'argv', 'stdin', 'recv'],
      sinks: ['strcpy', 'strcat', 'memcpy', 'memmove', 'sprintf'],
      sanitizers: ['strncpy', 'strncat', 'snprintf', 'memcpy_s'],
      patterns: [
        // malloc followed by strcpy without size check
        /(\w+)\s*=\s*malloc\s*\(\s*(\w+|\d+)\s*\)\s*;[\s\S]{0,100}strcpy\s*\(\s*\1\s*,/gim,
        // malloc followed by memcpy with different size
        /(\w+)\s*=\s*malloc\s*\(\s*(\w+|\d+)\s*\)\s*;[\s\S]{0,100}memcpy\s*\(\s*\1\s*,[^,]+,\s*(?!\2\s*\))/gim,
        // new[] followed by unsafe copy
        /(\w+)\s*=\s*new\s+\w+\s*\[\s*(\w+|\d+)\s*\]\s*;[\s\S]{0,100}(?:strcpy|strcat|memcpy)\s*\(\s*\1\s*,/gim,
        // strncpy with strlen instead of buffer size
        /strncpy\s*\(\s*\w+\s*,\s*\w+\s*,\s*strlen\s*\(/gi,
        // malloc with smaller size than copy
        /malloc\s*\(\s*(\d+)\s*\)\s*;[\s\S]{0,50}(?:strcpy|memcpy)\s*\([^,]+,\s*[^,]+,\s*(?![\d\s]*\1)/gim,
        // realloc to smaller size followed by use
        /realloc\s*\([^,]+,\s*\w+\s*-/gi,
        // Heap buffer without size tracking
        /(\w+)\s*=\s*malloc\s*\([^)]+\)\s*;(?![\s\S]{0,50}\1_size\s*=)/gim,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Heap buffer may overflow due to copy size exceeding allocation - can lead to code execution',
      recommendation:
        'Track allocated buffer sizes. Always validate copy size <= allocated size. Use safe alternatives like strlcpy or explicit bounds checking.',
    })

    // CWE-787: Out-of-bounds Write
    this.addRule({
      cweId: 'CWE-787',
      name: 'Out-of-bounds Write',
      category: 'memory',
      languages: ['c', 'cpp', 'c++'],
      sources: ['argv', 'stdin', 'recv', 'read', 'scanf'],
      sinks: ['array index', 'pointer arithmetic'],
      sanitizers: ['bounds check', 'assert', 'if'],
      patterns: [
        // Array write without bounds check in loop
        /for\s*\(\s*(?:int|size_t|unsigned)?\s*(\w+)\s*=\s*\d+\s*;[^;]*;[^)]*\)\s*\{[^}]*\w+\s*\[\s*\1\s*\]\s*=/gim,
        // Array write with variable index without check (assignment only — not ==/===)
        /\w+\s*\[\s*(\w+)\s*\]\s*=(?!=)(?![\s\S]{0,100}if\s*\(\s*\1\s*<)/gim,
        // Pointer arithmetic write without bounds
        /\*\s*\(\s*\w+\s*\+\s*\w+\s*\)\s*=(?!=)/gi,
        // Writing past array end
        /(\w+)\s*\[\s*sizeof\s*\(\s*\1\s*\)\s*(?:\+|\/)[\s\S]{0,20}\]\s*=(?!=)/gim,
        // Off-by-one in loop termination
        /for\s*\([^;]+;\s*\w+\s*<=\s*(?:sizeof|strlen|size)\s*\([^)]+\)\s*;[^)]*\)\s*\{[^}]*\[\s*\w+\s*\]/gim,
        // memset with size larger than buffer
        /memset\s*\(\s*(\w+)\s*,[^,]+,\s*sizeof\s*\(\s*(?!\1\s*\))[^)]+\)\s*\)/gim,
        // Buffer overflow via struct member
        /(\w+)\.(\w+)\s*\[\s*\w+\s*\]\s*=(?!=)(?![\s\S]{0,80}if\s*\(\s*\w+\s*<)/gim,
        // Incrementing pointer then writing without check
        /\+\+\s*(\w+)\s*;[\s\S]{0,30}\*\s*\1\s*=(?!=)/gim,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Writing data outside allocated buffer bounds - may cause memory corruption or code execution',
      recommendation:
        'Always validate array indices and pointer offsets before writing. Use bounds-checking containers in C++.',
    })

    // CWE-125: Out-of-bounds Read
    this.addRule({
      cweId: 'CWE-125',
      name: 'Out-of-bounds Read',
      category: 'memory',
      languages: ['c', 'cpp', 'c++'],
      sources: ['array', 'buffer', 'pointer'],
      sinks: ['memcmp', 'strcmp', 'strncmp', 'return', 'assignment'],
      sanitizers: ['bounds check', 'if', 'assert'],
      patterns: [
        // Array read without bounds check
        /\w+\s*=\s*\w+\s*\[\s*(\w+)\s*\](?![\s\S]{0,100}if\s*\(\s*\1\s*<)/gim,
        // Reading from pointer arithmetic
        /\w+\s*=\s*\*\s*\(\s*\w+\s*\+\s*\w+\s*\)(?!\s*;[\s\S]{0,50}if)/gim,
        // memcmp with unchecked length
        /memcmp\s*\(\s*\w+\s*,\s*\w+\s*,\s*(\w+)\s*\)(?![\s\S]{0,50}if\s*\(\s*\1\s*(?:<=?|<)\s*)/gim,
        // strncmp with length exceeding buffer
        /strncmp\s*\(\s*(\w+)\s*,\s*\w+\s*,\s*sizeof\s*\(\s*(?!\1)[^)]+\)\s*\)/gim,
        // Reading past end of string
        /(\w+)\s*\[\s*strlen\s*\(\s*\1\s*\)\s*\]/gi,
        /return\s+\w+\s*\[\s*\w+\s*\]/gi,
        // Buffer read in loop without termination check
        /while\s*\(\s*\w+\s*\[\s*\w+\s*\]\s*(?:!=|==)\s*[^)]+\)\s*\{[^}]*\+\+/gim,
        // Unchecked read from input buffer
        /(?:recv|read|fread)\s*\([^)]+\)\s*;[\s\S]{0,50}\w+\s*\[\s*\w+\s*\]/gim,
        // Reading uninitialized portion of buffer
        /char\s+(\w+)\s*\[\s*\d+\s*\]\s*;(?!\s*memset)[\s\S]{0,50}\w+\s*=\s*\1\s*\[/gim,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Reading data outside allocated buffer bounds - may leak sensitive information',
      recommendation:
        'Validate buffer indices before reading. Ensure read length does not exceed buffer size.',
    })

    // CWE-415: Double Free
    this.addRule({
      cweId: 'CWE-415',
      name: 'Double Free',
      category: 'memory',
      languages: ['c', 'cpp', 'c++'],
      sources: [],
      sinks: ['free', 'delete'],
      sanitizers: ['= NULL', '= nullptr'],
      patterns: [
        // free() followed by another free() on same pointer
        /\bfree\s*\(\s*(\w+)\s*\)\s*;[\s\S]{0,200}\bfree\s*\(\s*\1\s*\)/gim,
        // delete followed by delete on same pointer
        /\bdelete\s+(\w+)\s*;[\s\S]{0,200}\bdelete\s+\1\s*;/gim,
        // delete[] followed by delete[] on same pointer
        /\bdelete\s*\[\s*\]\s*(\w+)\s*;[\s\S]{0,200}\bdelete\s*\[\s*\]\s*\1\s*;/gim,
        // free in error path without NULL check
        /if\s*\([^)]*\)\s*\{[^}]*\bfree\s*\(\s*(\w+)\s*\)\s*;[^}]*\}[\s\S]{0,100}\bfree\s*\(\s*\1\s*\)/gim,
        // free without nullifying pointer
        /\bfree\s*\(\s*(\w+)\s*\)\s*;(?!\s*\1\s*=\s*(?:NULL|nullptr|0)\s*;)/gim,
        // Conditional free followed by unconditional free
        /if\s*\(\s*\w+\s*\)\s*\{?[\s\S]{0,30}\bfree\s*\(\s*(\w+)\s*\)[\s\S]{0,100}\}\s*\bfree\s*\(\s*\1\s*\)/gim,
        // free in loop without tracking
        /(?:for|while)\s*\([^)]*\)\s*\{[^}]*\bfree\s*\(\s*(\w+)\s*\)\s*;(?![^}]*\1\s*=\s*(?:NULL|nullptr))[^}]*\}/gim,
        // Mixed delete and delete[]
        /\bdelete\s+(\w+)\s*;[\s\S]{0,100}\bdelete\s*\[\s*\]\s*\1\s*;/gim,
      ],
      severity: 'critical',
      enabled: true,
      description:
        'Memory freed multiple times - can cause heap corruption and code execution',
      recommendation:
        'Set pointer to NULL/nullptr immediately after free/delete. Use smart pointers in C++. Check if pointer is NULL before freeing.',
    })

    // CWE-191: Integer Underflow
    this.addRule({
      cweId: 'CWE-191',
      name: 'Integer Underflow',
      category: 'memory',
      // C-family only: Java integer range is covered by the flow-sensitive
      // detector (java-null-flow); this text rule hit ordinary Java arithmetic.
      languages: ['c', 'cpp', 'c++'],
      sources: ['argv', 'scanf', 'atoi', 'strtol', 'recv'],
      sinks: ['malloc', 'array index', 'memcpy'],
      sanitizers: ['if', 'assert', 'unsigned check'],
      patterns: [
        // Unsigned subtraction without underflow check (C identifiers, not regex classes)
        /(?:unsigned(?:\s+\w+)?|size_t)\s+[A-Za-z_][\w]*\s*=\s*[A-Za-z_][\w]*\s*-\s*(?:[A-Za-z_][\w]*|\d+)\s*;(?!\s*if\s*\(\s*\w+\s*>\s*\w+)/gim,
        // Decrement of unsigned without lower bound check
        /--\s*([A-Za-z_][\w]*)\s*;(?![\s\S]{0,50}if\s*\(\s*\1\s*(?:==|>)\s*0)/gim,
        // Subtraction used in array index (require letter-starting idents — avoids [0-1] regex classes)
        /\[\s*[A-Za-z_][\w]*\s*-\s*[A-Za-z_][\w]*\s*\](?!\s*;[\s\S]{0,30}if\s*\(\s*\w+\s*>=)/gim,
        // Length calculation underflow
        /(?:len|length|size)\s*=\s*[A-Za-z_][\w]*\s*-\s*[A-Za-z_][\w]*\s*;[\s\S]{0,50}(?:malloc|memcpy|strncpy)\s*\(/gim,
        // Wraparound in size_t
        /size_t\s+[A-Za-z_][\w]*\s*=\s*-\s*\d+\s*;/gi,
        // Unsigned comparison after subtraction (always true/false)
        /(?:unsigned|size_t)\s+([A-Za-z_][\w]*)\s*=\s*\w+\s*-\s*\w+\s*;[\s\S]{0,30}if\s*\(\s*\1\s*<\s*0\s*\)/gim,
        // Off-by-one decrement
        /while\s*\(\s*([A-Za-z_][\w]*)\s*--\s*>\s*0\s*\)/gi,
        // Subtraction in loop condition with unsigned
        /for\s*\(\s*(?:unsigned|size_t)\b[^;]+;\s*\w+\s*>=\s*0\s*;[^)]*--[^)]*\)/gi,
      ],
      patternNot: [
        // Regex character classes / token parsers are not integer underflow
        /new\s+RegExp|\/\[[^\]]*\]\/|[^\w]RegExp\b/gi,
        /\[[0-9]-[0-9]\]/g,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Integer underflow can cause unexpected large values when using unsigned types',
      recommendation:
        'Check that subtraction operand is less than or equal to the value being subtracted from. Use signed types when negative values are possible.',
    })

    // CWE-457: Use of Uninitialized Variable
    this.addRule({
      cweId: 'CWE-457',
      name: 'Use of Uninitialized Variable',
      category: 'memory',
      // C/C++ primitive-type declaration syntax only - `int x;`/`long x;` etc.
      // are also valid field/local declarations in Java, where this rule's
      // patterns false-positive constantly (field decls initialized in a
      // constructor, enum constant args, the `while ((n = read()) != -1)`
      // assign-and-test idiom).
      languages: ['c', 'cpp', 'c++'],
      sources: [],
      sinks: [],
      sanitizers: ['=', 'memset', 'initialization'],
      patterns: [
        // Local variable used before initialization
        /(?:int|char|long|short|float|double)\s+(\w+)\s*;[\s\S]{0,50}(?:if|while|for|switch)\s*\([^)]*\1[^)]*\)/gim,
        // Pointer used before assignment
        /(?:int|char|void)\s*\*\s*(\w+)\s*;[\s\S]{0,50}\*\s*\1/gim,
        // Struct without initialization
        /struct\s+\w+\s+(\w+)\s*;[\s\S]{0,50}\1\./gim,
        // Array element used before setting
        /(?:int|char|float|double)\s+(\w+)\s*\[\s*\d+\s*\]\s*;[\s\S]{0,30}(?:if|while|printf|return)\s*\([^)]*\1\s*\[/gim,
        // Return of uninitialized variable
        /(?:int|char\s*\*|void\s*\*)\s+\w+\s*\([^)]*\)\s*\{\s*(?:int|char|void)\s*\*?\s*(\w+)\s*;[\s\S]{0,100}return\s+\1\s*;/gim,
        // Using variable in function call before init
        /(?:int|long|size_t)\s+(\w+)\s*;[\s\S]{0,30}\w+\s*\([^)]*\1[^)]*\)/gim,
        // Stack buffer without zeroing
        /char\s+(\w+)\s*\[\s*\d+\s*\]\s*;(?!\s*(?:memset|memcpy|strcpy|sprintf|\1\s*\[0\]\s*=))/gim,
        // Conditional initialization (might not be set)
        /(?:int|char|long)\s+(\w+)\s*;[\s\S]{0,50}if\s*\([^)]+\)\s*\{?[^}]*\1\s*=[^;]+;[^}]*\}(?![\s\S]{0,30}else[\s\S]{0,30}\1\s*=)/gim,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Variable used before being initialized - may contain garbage or sensitive data',
      recommendation:
        'Always initialize variables at declaration. Use memset() for structs and arrays. Consider -Wuninitialized compiler flag.',
    })

    // CWE-252: Unchecked Return Value
    this.addRule({
      cweId: 'CWE-252',
      name: 'Unchecked Return Value',
      category: 'resource_management',
      sources: [],
      sinks: [],
      sanitizers: ['if', 'assert', 'check'],
      patterns: [
        // malloc without check
        /(\w+)\s*=\s*malloc\s*\([^)]+\)\s*;(?!\s*if\s*\(\s*(?:\1\s*==\s*NULL|!\s*\1|\1\s*!=\s*NULL)\s*\))/gim,
        // calloc without check
        /(\w+)\s*=\s*calloc\s*\([^)]+\)\s*;(?!\s*if\s*\(\s*(?:\1\s*==\s*NULL|!\s*\1)\s*\))/gim,
        // realloc without check (especially dangerous)
        /(\w+)\s*=\s*realloc\s*\([^)]+\)\s*;(?!\s*if\s*\(\s*(?:\1\s*==\s*NULL|!\s*\1)\s*\))/gim,
        // fopen without check
        /(\w+)\s*=\s*fopen\s*\([^)]+\)\s*;(?!\s*if\s*\(\s*(?:\1\s*==\s*NULL|!\s*\1|\1\s*!=\s*NULL)\s*\))/gim,
        // fread return value ignored
        /\bfread\s*\([^)]+\)\s*;(?!\s*(?:if|assert))/gim,
        // fwrite return value ignored
        /\bfwrite\s*\([^)]+\)\s*;(?!\s*(?:if|assert))/gim,
        // fclose return value ignored (can fail on NFS)
        /\bfclose\s*\([^)]+\)\s*;(?!\s*(?:if|assert))/gi,
        // snprintf return value not checked (truncation)
        /\bsnprintf\s*\([^)]+\)\s*;(?!\s*(?:if|assert))/gim,
        // socket operations without check
        /(\w+)\s*=\s*(?:socket|connect|bind|listen|accept)\s*\([^)]+\)\s*;(?!\s*if\s*\(\s*\1\s*(?:<|==|!=))/gim,
        // read/write without check (C stdlib calls, not a `.write(...)`/`.read(...)`
        // method call like `response.getWriter().write(...)`)
        /(?<!\.)\b(?:read|write)\s*\([^)]+\)\s*;(?!\s*(?:if|assert))/gim,
        // strncpy doesn't guarantee null termination - check buffer
        /strncpy\s*\(\s*(\w+)\s*,[^)]+\)\s*;(?!\s*\1\s*\[)/gim,
        // chdir/chown without check
        /\b(?:chdir|chown|chmod)\s*\([^)]+\)\s*;(?!\s*(?:if|assert))/gim,
      ],
      severity: 'medium',
      enabled: true,
      description:
        'Return value from critical function not checked - may miss errors or NULL pointers',
      recommendation:
        'Always check return values from memory allocation, file operations, and system calls. Handle errors appropriately.',
    })

    // CWE-377: Insecure Temporary File
    this.addRule({
      cweId: 'CWE-377',
      name: 'Insecure Temporary File Creation',
      category: 'file',
      sources: [],
      sinks: ['tmpnam', 'tempnam', 'mktemp', 'tmpfile'],
      sanitizers: ['mkstemp', 'mkdtemp'],
      patterns: [
        // tmpnam - never use
        /\btmpnam\s*\(/gi,
        // tempnam - deprecated and insecure
        /\btempnam\s*\(/gi,
        // mktemp - creates predictable names
        /\bmktemp\s*\(/gi,
        // /tmp with predictable name
        /fopen\s*\(\s*["']\/tmp\/[^"']+["']\s*,/gi,
        /["']\/tmp\/[^"']+["']/gi,
        // tmpfile on some systems is insecure
        // Note: tmpfile() is actually secure on modern systems, but flagging for review
        /\btmpfile\s*\(\s*\)(?![\s\S]{0,30}\/\*\s*(?:safe|secure|ok)\s*\*\/)/gi,
        // CreateFile with temp directory
        /CreateFile\s*\([^,]*\\Temp\\[^,]*/gi,
        // Hardcoded temp path
        /(?:fopen|open)\s*\(\s*["'](?:\/tmp\/|C:\\\\Temp\\\\|\/var\/tmp\/)[^"']*["']/gi,
        // Creating temp file without O_EXCL
        /open\s*\([^,]+,\s*O_CREAT(?![^)]*O_EXCL)/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Insecure temporary file creation - vulnerable to symlink attacks and race conditions',
      recommendation:
        'Use mkstemp() for temporary files. Use mkdtemp() for temporary directories. Always use O_EXCL with O_CREAT.',
    })

    // CWE-362: TOCTOU Race Condition
    this.addRule({
      cweId: 'CWE-362',
      name: 'Time-of-check Time-of-use Race Condition',
      category: 'file',
      sources: ['access', 'stat', 'lstat'],
      sinks: ['fopen', 'open', 'chmod', 'chown', 'unlink', 'rename'],
      sanitizers: ['fstat', 'O_NOFOLLOW'],
      patterns: [
        // access() followed by fopen() - classic TOCTOU
        /access\s*\(\s*(\w+|["'][^"']+["'])\s*,[^)]+\)\s*;[\s\S]{0,100}(?:fopen|open)\s*\(\s*\1/gim,
        // stat() followed by operation
        /stat\s*\(\s*(\w+|["'][^"']+["'])\s*,[^)]+\)\s*;[\s\S]{0,100}(?:fopen|open|chmod|chown|unlink)\s*\(\s*\1/gim,
        // lstat followed by open (symlink TOCTOU)
        /lstat\s*\(\s*(\w+|["'][^"']+["'])\s*,[^)]+\)\s*;[\s\S]{0,100}open\s*\(\s*\1/gim,
        // Check file exists then create
        /if\s*\(\s*(?:access|stat)\s*\([^)]+\)\s*(?:==|!=)\s*(?:-1|0)\s*\)[\s\S]{0,100}(?:fopen|open|creat)\s*\(/gim,
        // Check permissions then use
        /if\s*\(\s*access\s*\([^,]+,\s*(?:R_OK|W_OK|X_OK)\s*\)\s*==\s*0\s*\)[\s\S]{0,50}(?:fopen|open)\s*\(/gim,
        // File size check followed by read
        /stat\s*\([^)]+\)\s*;[\s\S]{0,50}\.st_size[\s\S]{0,100}(?:fread|read)\s*\(/gim,
        // Check ownership then modify
        /stat\s*\([^)]+\)\s*;[\s\S]{0,50}\.st_uid[\s\S]{0,100}(?:chmod|chown|write)\s*\(/gim,
        // realpath followed by open (can change between calls)
        /realpath\s*\(\s*(\w+)[^)]*\)\s*;[\s\S]{0,100}(?:fopen|open)\s*\([^)]*\1/gim,
        // ========== JAVA RACE CONDITION PATTERNS ==========
        // Synchronized method with Thread.sleep (can cause race condition)
        /synchronized\s+(?:\w+\s+)?\w+\s*\([^)]*\)\s*\{[\s\S]{0,300}Thread\.sleep\s*\(/gi,
        // Check-then-act pattern without proper synchronization
        /if\s*\([^)]*balance[^)]*\)\s*\{[\s\S]{0,200}balance\s*[-+]=\s*/gi,
        // Non-atomic check and modify
        /if\s*\(\s*\w+\s*(?:>=|<=|==|>|<)\s*\w+\s*\)\s*\{[\s\S]{0,100}Thread\.sleep[\s\S]{0,100}\w+\s*[-+]=\s*/gi,
        // Shared mutable state in concurrent context
        /private\s+(?:double|int|long)\s+\w+\s*=[\s\S]{0,500}synchronized[\s\S]{0,200}Thread\.sleep/gi,
        // (Plain lazy initialization was removed, see the CWE-362 rule above.)
        // TOCTOU in file operations
        /\.exists\s*\(\s*\)[\s\S]{0,100}(?:new\s+File(?:Writer|OutputStream|InputStream)|Files\.(?:write|read|delete))/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Time-of-check time-of-use race condition - file state may change between check and use',
      recommendation:
        'Use fstat() on open file descriptor instead of stat() on path. Use O_NOFOLLOW to prevent symlink attacks. Operate on file descriptors, not paths.',
    })

    // CWE-676: Use of Potentially Dangerous Function (Enhanced)
    this.addRule({
      cweId: 'CWE-676',
      name: 'Use of Potentially Dangerous Function',
      category: 'memory',
      sources: [],
      sinks: [],
      sanitizers: [],
      patterns: [
        // === BANNED FUNCTIONS (Always dangerous) ===
        // gets() - no bounds checking, removed from C11
        /\bgets\s*\(/gi,
        // sprintf - no bounds checking
        /\bsprintf\s*\(/gi,
        // vsprintf - no bounds checking
        /\bvsprintf\s*\(/gi,
        // strcpy - no bounds checking
        /\bstrcpy\s*\(/gi,
        // strcat - no bounds checking
        /\bstrcat\s*\(/gi,
        // wcscpy/wcscat - wide char versions, same issue
        /\bwcscpy\s*\(/gi,
        /\bwcscat\s*\(/gi,
        // scanf with %s without field width
        /\bscanf\s*\([^)]*%(?:\d*)s[^)]*\)/gi,
        /\bsscanf\s*\([^)]*%(?!\d+)s[^)]*\)/gi,
        /\bfscanf\s*\([^)]*%(?!\d+)s[^)]*\)/gi,
        // === DEPRECATED/RISKY FUNCTIONS ===
        // strtok - not thread-safe
        /\bstrtok\s*\([^,]+,(?!\s*NULL\s*\))/gi,
        // getwd - buffer overflow risk
        /\bgetwd\s*\(/gi,
        // realpath with NULL buffer (implementation varies)
        /\brealpath\s*\(\s*\w+\s*,\s*NULL\s*\)/gi,
        // getpass - echoes password on some systems
        /\bgetpass\s*\(/gi,
        // getpw - deprecated, buffer overflow
        /\bgetpw\s*\(/gi,
        // cuserid - deprecated
        /\bcuserid\s*\(/gi,
        // gets_s in non-C11 (may not exist)
        /\bgets_s\s*\([^,]+\)(?!,)/gi,
        // atoi/atol - no error checking
        /\b(?:atoi|atol|atoll|atof)\s*\(/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Use of banned or dangerous function that is known to be unsafe',
      recommendation:
        'Replace gets() with fgets(). Use strncpy/strncat/snprintf instead of unbounded versions. Use strtol/strtod for number parsing with error checking. Use strtok_r for thread safety.',
    })

    // Enhanced CWE-78 for C/C++ Command Injection
    this.updateRule('CWE-78', {
      patterns: [
        // Existing patterns maintained, adding C/C++ specific ones
        ...(this.getRule('CWE-78')?.patterns || []),
        // system() with string concatenation
        /(?<!\.)\bsystem\s*\(\s*\w+\s*\)/gi,
        /(?<!\.)\bsystem\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        // system() with sprintf'd buffer
        /sprintf\s*\([^)]+\)\s*;[\s\S]{0,50}(?<!\.)\bsystem\s*\(/gim,
        // popen with variable
        /(?<!\.)\bpopen\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        // exec family without hardcoded path
        /\bexecl\s*\(\s*(?!["']\/)[^)]+\)/gi,
        /\bexecv\s*\(\s*(?!["']\/)[^)]+\)/gi,
        /\bexeclp\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        /\bexecvp\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        // ShellExecute Windows
        /\bShellExecute\w*\s*\([^)]*(?!["'])[a-zA-Z_]\w*[^)]*\)/gi,
        // WinExec Windows
        /\bWinExec\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        // CreateProcess with command line from variable
        /\bCreateProcess\w*\s*\([^,]*,\s*(?!NULL|["'])[a-zA-Z_]\w*\s*,/gi,
      ],
    })

    // Enhanced CWE-22 for C/C++ Path Traversal
    this.updateRule('CWE-22', {
      patterns: [
        ...(this.getRule('CWE-22')?.patterns || []),
        // fopen with user-controlled path
        /\bfopen\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        // open with user-controlled path
        /\bopen\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*,/gi,
        // Path concatenation followed by fopen
        /(?:strcat|sprintf|snprintf)\s*\([^)]*\)\s*;[\s\S]{0,100}(?:fopen|open)\s*\(/gim,
        // opendir with variable
        /\bopendir\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        // chdir with variable
        /\bchdir\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        // rename/unlink with variable paths (2-arg C calls; not a method call like obj.rename(x))
        /(?<!\.)\brename\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*(?:,|\))/gi,
        /(?<!\.)\bunlink\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*(?:,|\))/gi,
        // C stdlib remove(path) takes exactly one argument; a comma means this is
        // some other 2+-arg method (e.g. a Java/JS Collection.remove(key, ...) or a
        // private helper like remove(tenantId, emitter)), not the C stdlib call.
        /(?<!\.)\bremove\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        // C mkdir(path) / mkdir(path, mode). An options object is Node fs, not the C call.
        /(?<!\.)\b(?:mkdir|rmdir)\s*\(\s*(?!["'])[a-zA-Z_]\w*\s*(?:\)|,\s*(?=\S)(?!\{))/gi,
        // symlink with variable
        /\bsymlink\s*\([^,]+,\s*(?!["'])[a-zA-Z_]\w*\s*\)/gi,
        // Windows CreateFile
        /\bCreateFile\w*\s*\(\s*(?!L?["'])[a-zA-Z_]\w*\s*,/gi,
      ],
    })

    // Enhanced CWE-327 for C/C++ Weak Cryptography
    this.updateRule('CWE-327', {
      patterns: [
        ...(this.getRule('CWE-327')?.patterns || []),
        // MD5 usage (OpenSSL, mbedtls, etc.)
        /\bMD5(?:_Init|_Update|_Final|_CTX)?\s*\(/gi,
        /\bMD5\s*\(/gi,
        /\bmd5\s*\(/gi,
        // SHA1 for security purposes
        /\bSHA1(?:_Init|_Update|_Final)?\s*\(/gi,
        /\bsha1\s*\(/gi,
        // DES (obsolete)
        /\bDES_(?:set_key|ecb_encrypt|cbc_encrypt|cfb_encrypt)\s*\(/gi,
        /\bdes_\w+\s*\(/gi,
        // RC4 (broken)
        /\bRC4(?:_set_key|_encrypt)?\s*\(/gi,
        /\brc4\s*\(/gi,
        // Blowfish with small key
        /\bBF_set_key\s*\([^,]+,\s*(?:[0-7]|[1-9])\s*,/gi,
        // EVP with weak cipher
        /EVP_(?:des|rc4|rc2|idea|bf)\s*\(/gi,
        /EVP_\w+\s*\(\s*(?:EVP_)?(?:des|rc4|rc2|md5|sha1)\s*\(/gi,
        // rand() for crypto (use /dev/urandom or OpenSSL)
        /\brand\s*\(\s*\)[\s\S]{0,50}(?:key|password|token|secret|salt|iv|nonce)/gim,
        // srand with predictable seed
        /\bsrand\s*\(\s*(?:time\s*\(\s*(?:NULL|0)\s*\)|getpid\s*\(\s*\))\s*\)/gi,
      ],
    })

    // Enhanced CWE-798 for C/C++ Hardcoded Credentials
    this.updateRule('CWE-798', {
      patterns: [
        ...(this.getRule('CWE-798')?.patterns || []),
        // Hardcoded password strings
        /(?:const\s+)?char\s*\*?\s*(?:password|passwd|pwd|secret|key|token|api_?key|auth)\s*(?:\[\s*\])?\s*=\s*["'][^"']+["']/gi,
        // #define with credentials
        /#define\s+(?:PASSWORD|PASSWD|SECRET|API_?KEY|TOKEN|AUTH_?KEY)\s+["'][^"']+["']/gi,
        // Hardcoded in strcmp/strncmp
        /(?:strcmp|strncmp)\s*\(\s*\w+\s*,\s*["'][^"']{4,}["']\s*\)[\s\S]{0,30}(?:auth|login|pass|valid)/gim,
        // Embedded credentials in connection strings
        /(?:mysql_real_connect|PQconnectdb|sqlite3_open)\s*\([^)]*["'][^"']*(?:password|passwd)=[^"']+["']/gi,
        // Hardcoded private key material
        /char\s*\*?\s*\w*(?:private|priv|secret)(?:_key)?\s*(?:\[\s*\])?\s*=\s*["']-----BEGIN/gi,
        // Windows credential
        /(?:LPCWSTR|LPCSTR|char\s*\*)\s*\w*(?:password|credential)\s*=\s*L?["'][^"']+["']/gi,
        // Embedded in memcpy (obfuscation attempt)
        /memcpy\s*\(\s*\w*(?:key|pass|secret)\w*\s*,\s*["'][^"']+["']/gi,
      ],
    })

    // ============================================
    // SOPHISTICATED CORPUS — JWT / CRLF / IDOR / mass-assign / NoSQL body
    // Trains against fixtures/js/sophisticated/*
    // ============================================

    this.addRule({
      cweId: 'CWE-347',
      name: 'Improper Verification of Cryptographic Signature (JWT)',
      category: 'cryptography',
      sources: ['token', 'authorization', 'jwt'],
      sinks: ['jwt.verify', 'jwt.decode', 'jsonwebtoken'],
      sanitizers: ['algorithms allowlist', 'jwks'],
      patterns: [
        // alg=none or unrestricted algorithm lists
        /jwt\.verify\s*\([\s\S]{0,200}algorithms\s*:\s*\[[^\]]*none/gim,
        /algorithms\s*:\s*\[[^\]]*['"]none['"]/gi,
        // HS256 + RS256 together → classic key-confusion setup
        /algorithms\s*:\s*\[[^\]]*HS256[^\]]*RS256/gi,
        /algorithms\s*:\s*\[[^\]]*RS256[^\]]*HS256/gi,
        // decode without verify used for auth decisions
        /jwt\.decode\s*\(\s*\w+\s*\)[\s\S]{0,120}(?:role|admin|auth|permission)/gim,
        /(?:payload|decoded)\s*=\s*jwt\.decode\s*\(/gi,
        // verify with public key material as HMAC secret (confused deputy)
        /jwt\.verify\s*\(\s*\w+\s*,\s*(?:PUBLIC_KEY|publicKey|publicPem)/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'JWT signature verification is missing, accepts alg=none, or enables algorithm confusion',
      recommendation:
        "Pin algorithms to an allowlist (e.g. ['RS256'] only). Never pass a public key as an HMAC secret. Do not use jwt.decode for authentication.",
    })

    this.addRule({
      cweId: 'CWE-113',
      name: 'HTTP Response Splitting / Header Injection',
      category: 'injection',
      sources: ['req.query', 'req.body', 'filename', 'label'],
      sinks: ['setHeader', 'writeHead', 'Set-Cookie', 'Content-Disposition'],
      sanitizers: ['sanitizeHeader', 'encodeURIComponent'],
      patterns: [
        /setHeader\s*\(\s*['"]Set-Cookie['"]\s*,\s*[^)]*\+/gi,
        /setHeader\s*\(\s*['"]Content-Disposition['"]\s*,\s*[^)]*\+/gi,
        /setHeader\s*\(\s*['"][^'"]+['"]\s*,\s*[^)]*\+/gi,
        /Content-Disposition['"]\s*,\s*[^)]*filename[^)]*\+/gi,
        /writeHead\s*\(\s*\d+\s*,\s*\{[^}]*Location\s*:\s*\w+/gi,
        /['"]Set-Cookie['"]\s*,\s*['"][^'"]*['"]\s*\+/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Untrusted data written into HTTP headers can enable response splitting or cookie injection',
      recommendation:
        'Reject CR/LF in header values. Prefer cookie libraries that encode values. Never concatenate user input into Set-Cookie or Content-Disposition.',
    })

    this.addRule({
      cweId: 'CWE-915',
      name: 'Mass Assignment / Improper Object Modification',
      category: 'authorization',
      sources: ['input', 'body', 'payload', 'req.body'],
      sinks: [
        'update',
        'create',
        'insert',
        'upsert',
        'values',
        'save',
        'Object.assign',
      ],
      sanitizers: ['pick', 'omit', 'allowlist', 'zod.parse'],
      patterns: [
        // Spread untrusted input into persistence update
        /\.update\s*\(\s*\w+\s*,\s*\{[\s\S]{0,120}\.\.\.(?:input|body|data|payload|args|req\.body)/gim,
        /\.create\s*\(\s*\{[\s\S]{0,80}\.\.\.(?:input|body|data|payload|req\.body)/gim,
        // Prisma: prisma.model.create({ data: { ...req.body } })
        /prisma\.\w+\.create\s*\(\s*\{\s*data\s*:\s*\{\s*\.\.\.(?:req\.body|body|input|payload|data)/gim,
        /prisma\.\w+\.update\s*\(\s*\{[\s\S]{0,120}data\s*:\s*\{\s*\.\.\.(?:req\.body|body|input|payload|data)/gim,
        // Generic ORM create/update with nested data: { ...req.body }
        /\.create\s*\(\s*\{\s*data\s*:\s*\{\s*\.\.\.(?:req\.body|body|input|payload)/gim,
        /\.update\s*\(\s*\{[\s\S]{0,120}data\s*:\s*\{\s*\.\.\.(?:req\.body|body|input|payload)/gim,
        // Supabase-style insert/upsert with spread payload
        /\.(?:insert|upsert)\s*\(\s*\[?\s*\{[\s\S]{0,120}\.\.\.(?:input|body|data|payload|req\.body)/gim,
        // Drizzle-style .values({...payload})
        /\.values\s*\(\s*\{[\s\S]{0,120}\.\.\.(?:input|body|data|payload|req\.body)/gim,
        /Object\.assign\s*\(\s*\w+\s*,\s*(?:input|body|payload|req\.body)/gi,
        /\{\s*\.\.\.(?:input|body|payload)\s*,/gi,
        // Explicit privilege fields from client input
        /(?:role|isAdmin|admin|balance|permissions)\s*:\s*(?:input|body|payload|req\.body)/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'Client-controlled objects are merged into privileged fields (mass assignment)',
      recommendation:
        'Allowlist writable fields. Never spread req.body/input into user/role updates.',
    })

    this.updateRule('CWE-639', {
      patterns: [
        ...(this.getRule('CWE-639')?.patterns || []),
        // GraphQL/API: load resource by client-supplied id without ownership check in-function
        /order\s*\(\s*id\s*:\s*[`"']\$\{/gi,
        /(?:user|order|account|document)\s*\(\s*id\s*:\s*[`"']\$\{/gi,
        /getOrder\s*\([\s\S]{0,200}orderId[\s\S]{0,300}(?!owner|authorize|belongsTo|userId\s*===)/gim,
        /includePrivate\s*[:=]/gi,
        // Underscore-prefixed caller id unused while fetching by client id (IDOR smell)
        /_callerUserId[\s\S]{0,400}(?:orderId|userId|resourceId)/gim,
      ],
    })

    this.updateRule('CWE-943', {
      patterns: [
        ...(this.getRule('CWE-943')?.patterns || []),
        // Parameter-named body/input (not only req.body)
        /\.findOne\s*\(\s*\{[\s\S]{0,240}(?:username|password|email)\s*:\s*(?:body|input|payload|data)\./gim,
        /\.find\s*\(\s*\{[\s\S]{0,120}\.\.\.(?:filters|filter|query|body|input)/gim,
        /active\s*:\s*true\s*,\s*\.\.\.\w+/gi,
        /\$where\s*:\s*[`'"][\s\S]{0,120}\$\{/gim,
        /\$where\s*:\s*`[\s\S]*\$\{/gim,
        /password\s*:\s*body\.password/gi,
      ],
    })

    this.updateRule('CWE-918', {
      patternNot: [
        ...(this.getRule('CWE-918')?.patternNot || []),
        /client\.request/i,
        /graphql/i,
        /\bmutation\b/i,
        /\bquery\s*\{/i,
        // Env/static configured outbound — not actionable SSRF (generic)
        /process\.env\.\w+/i,
        /['"`]https?:\/\/(?:localhost|127\.0\.0\.1)/i,
        /new\s+URL\s*\([^,)]+,\s*(?:process\.env|\w*(?:URL|BASE|HOST))/i,
      ],
    })

    this.updateRule('CWE-90', {
      patternNot: [
        ...(this.getRule('CWE-90')?.patternNot || []),
        /graphql/i,
        /users\s*\(\s*filter/i,
        /client\.request/i,
      ],
    })

    this.updateRule('CWE-502', {
      patterns: [
        ...(this.getRule('CWE-502')?.patterns || []),
        /serialize\.unserialize\s*\(/gi,
        /node-serialize[\s\S]{0,80}unserialize\s*\(/gim,
        /vm\.runInNewContext\s*\(/gi,
        /yaml\.load\s*\(\s*\w+\s*\)/gi,
      ],
    })

    // Node vm.* is RCE-equivalent to eval/Function (assessment gap: sandbox escape)
    this.updateRule('CWE-95', {
      patterns: [
        ...(this.getRule('CWE-95')?.patterns || []),
        /vm\.(?:runInContext|runInNewContext|runInThisContext)\s*\(/gi,
        /new\s+vm\.Script\s*\(/gi,
        /\bvm\.Script\s*\(\s*[A-Za-z_$][\w$]*/gi,
        /(?:createContext|Script)\s*\([\s\S]{0,120}\brequire\b[\s\S]{0,80}(?:runIn|Script)/gim,
      ],
      sinks: [
        ...((this.getRule('CWE-95')?.sinks as string[]) || []),
        'vm.runInContext',
        'vm.runInNewContext',
        'vm.runInThisContext',
        'vm.Script',
      ],
    })

    this.updateRule('CWE-94', {
      patterns: [
        ...(this.getRule('CWE-94')?.patterns || []),
        /vm\.(?:runInContext|runInNewContext|runInThisContext)\s*\(\s*[A-Za-z_$][\w$]*/gi,
        /new\s+vm\.Script\s*\(\s*[A-Za-z_$][\w$]*/gi,
        /vm\.Script\s*\(\s*[A-Za-z_$][\w$]*/gi,
      ],
    })

    this.updateRule('CWE-347', {
      patterns: [
        ...(this.getRule('CWE-347')?.patterns || []),
        // jsonwebtoken / jose style
        /(?:jsonwebtoken|jwt)\.verify\s*\([\s\S]{0,260}algorithms\s*:\s*\[[^\]]*none/gim,
        /(?:jsonwebtoken|jwt)\.verify\s*\([\s\S]{0,260}algorithms\s*:\s*\[[^\]]*HS256[^\]]*RS256/gim,
        /(?:jsonwebtoken|jwt)\.verify\s*\([\s\S]{0,260}algorithms\s*:\s*\[[^\]]*RS256[^\]]*HS256/gim,
        // 2-arg verify (no algorithms pin) — common confusion vector
        /(?:jsonwebtoken|jwt)\.verify\s*\(\s*[A-Za-z_$][\w$]*\s*,\s*[A-Za-z_$][\w$]*\s*\)/gi,
        // algorithms array literal with none anywhere in options object
        /algorithms\s*:\s*\[[^\]]*(?:['"]none['"]|NONE)/gi,
        /algorithms\s*:\s*\[[^\]]*['"]HS256['"][^\]]*['"]RS256['"]/gi,
        /algorithms\s*:\s*\[[^\]]*['"]RS256['"][^\]]*['"]HS256['"]/gi,
        // decode as authentication
        /(?:jsonwebtoken|jwt)\.decode\s*\(/gi,
      ],
    })

    this.updateRule('CWE-639', {
      patterns: [
        ...(this.getRule('CWE-639')?.patterns || []),
        // Fetch by client id without ownership compare in nearby window
        /(?:get|find|load)(?:User|Order|Account|Profile|Document|Resource)\w*\s*\(\s*(?:id|userId|orderId|resourceId)\s*[,)]/gi,
        // req-prefix is required here - without it this matched ANY bare
        // .findById(id)/.findOne(userId) call (Java or JS), which defeated the
        // "user-controlled input" premise of the rule entirely.
        /\.(?:findById|findOne)\s*\(\s*req\.(?:params|query|body)\.(?:id|userId|orderId)\s*\)/gi,
        // Explicit unused/ignored session ownership parameter
        /(?:session|req\.user|auth)\.userId[\s\S]{0,400}\.(?:findById|findOne|get)\s*\(\s*(?:id|orderId|resourceId)/gim,
        /function\s+\w*\([^)]*\bid\b[^)]*\)\s*\{[\s\S]{0,400}(?:findById|findOne|SELECT)[\s\S]{0,200}(?!owner|userId\s*===|session\.userId\s*===)/gim,
        // Return resource by id only
        /return\s+(?:db|repo|store)\.\w+\.(?:findById|get)\s*\(\s*id\s*\)/gi,
      ],
    })

    // Do not treat JSON.parse as code execution (safe structural parse)
    this.updateRule('CWE-95', {
      patternNot: [
        ...((this.getRule('CWE-95')?.patternNot as RegExp[]) || []),
        /JSON\.parse/i,
      ],
    })
    this.updateRule('CWE-94', {
      patternNot: [
        ...((this.getRule('CWE-94')?.patternNot as RegExp[]) || []),
        /JSON\.parse/i,
      ],
    })

    // Browser / XHR .open is not a filesystem path-traversal sink (CWE-22).
    // Bare `open(` sink matching otherwise hits window.open / indexedDB.open.
    this.updateRule('CWE-22', {
      patternNot: [
        ...((this.getRule('CWE-22')?.patternNot as RegExp[]) || []),
        /\bwindow\.open\s*\(/i,
        /\bindexedDB\.open\s*\(/i,
        /\b(?:xhr|xmlhttprequest)\.open\s*\(/i,
      ],
    })

    // Stronger NoSQL: raw objects / operator injection without typeof string guard
    this.updateRule('CWE-943', {
      patterns: [
        ...(this.getRule('CWE-943')?.patterns || []),
        /\.(?:find|findOne|updateOne|deleteMany|deleteOne)\s*\(\s*req\.(?:body|query)\s*\)/gi,
        /\.(?:find|findOne)\s*\(\s*(?:body|filters|filter|query|payload)\s*\)/gi,
        /\$ne\s*:\s*(?:null|['"]|req\.|body\.)/gi,
        /\$gt\s*:\s*(?:['"]|req\.|body\.)/gi,
        /password\s*:\s*(?:body|input|payload|req\.body)\./gi,
        /collection\s*\(\s*['"][^'"]+['"]\s*\)\.(?:find|findOne)\s*\(\s*\{[\s\S]{0,200}\.\.\./gim,
      ],
    })

    // CRLF via cookie / writeHead concatenation
    this.updateRule('CWE-113', {
      patterns: [
        ...(this.getRule('CWE-113')?.patterns || []),
        /res\.cookie\s*\(\s*[^,]+,\s*[^)]*\+/gi,
        /(?:res\.)?writeHead\s*\(\s*\d+\s*,\s*\{[\s\S]{0,120}:\s*[^,}]*\+/gim,
        /setHeader\s*\(\s*['"][^'"]+['"]\s*,\s*(?:req\.|label|filename|target|value)/gi,
        /Location\s*:\s*(?:target|next|url|redirect)\b/gi,
      ],
    })

    // Timing: HMAC digest compared with === / manual loop
    this.updateRule('CWE-208', {
      patterns: [
        ...(this.getRule('CWE-208')?.patterns || []),
        /createHmac\s*\([\s\S]{0,500}?\.digest\s*\([^)]*\)\s*===?/gim,
        /createHmac\s*\([\s\S]{0,600}?(?:===|!==)\s*(?:expected|provided|signature|hmac)/gim,
        /\.digest\s*\(\s*['"]hex['"]\s*\)\s*===?\s*\w+/gi,
        /for\s*\(\s*(?:let|var|const)\s+\w+\s*=\s*0[\s\S]{0,200}?(?:provided|expected|signature|token|hmac)[\s\S]{0,120}?!==?/gim,
      ],
    })

    // GraphQL without depth/complexity validation (resource exhaustion)
    this.addRule({
      cweId: 'CWE-770',
      name: 'Unchecked GraphQL Query Depth / Complexity',
      category: 'availability',
      sources: ['query', 'req.body', 'source'],
      sinks: ['graphql', 'execute', 'ApolloServer'],
      sanitizers: [
        'depthLimit',
        'graphql-depth-limit',
        'createComplexityLimitRule',
        'costAnalysis',
      ],
      patterns: [
        /graphql\s*\(\s*\{[\s\S]{0,160}source\s*:\s*(?:query|req\.|body\.|userQuery|input|source)\b/gim,
        // Bare graphql()/execute(), not cursor.execute(query) or any other method call.
        /(?<![\w.])graphql\s*\(\s*(?:schema\s*,\s*)?(?:query|req\.body|userQuery|source)\b/gi,
        /(?<![\w.])execute\s*\(\s*schema\s*,\s*(?:query|req\.body|userQuery|source)\b/gi,
        /new\s+ApolloServer\s*\(\s*\{(?![^}]{0,800}(?:depthLimit|createComplexityLimitRule|validationRules\s*:\s*\[[^\]]+\w))[^}]{0,800}\}/gim,
        /ApolloServer\s*\(\s*\{[\s\S]{0,200}(?:typeDefs|resolvers)[\s\S]{0,200}\}(?![\s\S]{0,120}(?:depthLimit|complexity))/gim,
        /validationRules\s*:\s*\[\s*\]/gi,
      ],
      severity: 'high',
      enabled: true,
      description:
        'GraphQL execution accepts queries without depth or complexity limits — nested queries can exhaust CPU/memory',
      recommendation:
        'Add graphql-depth-limit and/or query complexity analysis to validationRules. Reject oversized queries before execute().',
    })

    // ============================================
    // PERFORMANCE ISSUE DETECTION RULES
    // ============================================

    // PERF-001: Missing Connection Pooling
    this.addRule({
      cweId: 'PERF-001',
      name: 'Missing Database Connection Pooling',
      description:
        'Database connections are created without connection pooling, leading to resource exhaustion and poor performance under load.',
      severity: 'high',
      category: 'performance',
      enabled: true,
      patterns: [
        // Node.js - MySQL without pool
        /mysql\.createConnection\s*\(/gi,
        // Node.js - PostgreSQL without pool
        /new\s+pg\.Client\s*\(/gi,
        /new\s+Client\s*\(\s*\{[^}]*(?:host|connectionString)[^}]*\}\s*\)/gi,
        // Python - Direct connection without pool
        /psycopg2\.connect\s*\(/gi,
        /pymysql\.connect\s*\(/gi,
        /sqlite3\.connect\s*\(/gi,
        // Java - Direct DriverManager connection
        /DriverManager\.getConnection\s*\(/gi,
        // PHP - Direct PDO without persistent
        /new\s+PDO\s*\([^)]*\)(?![\s\S]{0,50}PDO::ATTR_PERSISTENT)/gi,
        // MongoDB without connection pool options
        /MongoClient\s*\([^)]*\)(?![\s\S]{0,100}(?:maxPoolSize|poolSize))/gi,
      ],
      sources: [
        'mysql',
        'pg',
        'psycopg2',
        'pymysql',
        'DriverManager',
        'PDO',
        'MongoClient',
      ],
      sinks: ['createConnection', 'connect', 'getConnection'],
      sanitizers: ['createPool', 'Pool', 'ConnectionPool', 'pooling'],
      owaspCategory: 'Performance',
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
      recommendation: `Use connection pooling to efficiently manage database connections:

**Node.js (MySQL):**
\`\`\`javascript
// Instead of: mysql.createConnection()
const pool = mysql.createPool({
  host: 'localhost',
  user: 'user',
  password: 'password',
  database: 'db',
  connectionLimit: 10,
  waitForConnections: true,
  queueLimit: 0
});
\`\`\`

**Node.js (PostgreSQL):**
\`\`\`javascript
// Instead of: new pg.Client()
const { Pool } = require('pg');
const pool = new Pool({
  max: 20,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 2000,
});
\`\`\`

**Python (SQLAlchemy):**
\`\`\`python
from sqlalchemy import create_engine
engine = create_engine(
    'postgresql://user:pass@localhost/db',
    pool_size=10,
    max_overflow=20,
    pool_pre_ping=True
)
\`\`\`

**Java (HikariCP):**
\`\`\`java
HikariConfig config = new HikariConfig();
config.setJdbcUrl("jdbc:mysql://localhost:3306/db");
config.setMaximumPoolSize(10);
HikariDataSource ds = new HikariDataSource(config);
\`\`\``,
    })

    // PERF-002: Synchronous Operations in Async Context
    this.addRule({
      cweId: 'PERF-002',
      name: 'Synchronous Operations Blocking Event Loop',
      description:
        'Synchronous file system or crypto operations block the event loop, causing performance degradation in async environments.',
      severity: 'high',
      category: 'performance',
      enabled: true,
      patterns: [
        // Node.js sync file operations
        /fs\.readFileSync\s*\(/gi,
        /fs\.writeFileSync\s*\(/gi,
        /fs\.appendFileSync\s*\(/gi,
        /fs\.existsSync\s*\(/gi,
        /fs\.mkdirSync\s*\(/gi,
        /fs\.readdirSync\s*\(/gi,
        /fs\.statSync\s*\(/gi,
        /fs\.unlinkSync\s*\(/gi,
        /fs\.copyFileSync\s*\(/gi,
        /fs\.renameSync\s*\(/gi,
        // Sync crypto operations
        /crypto\.pbkdf2Sync\s*\(/gi,
        /crypto\.scryptSync\s*\(/gi,
        /crypto\.randomFillSync\s*\(/gi,
        // Child process sync
        /execSync\s*\(/gi,
        /spawnSync\s*\(/gi,
        /execFileSync\s*\(/gi,
        // Python sync in async context
        /time\.sleep\s*\([^)]*\)(?=[\s\S]{0,200}async\s+def)/gi,
        // Blocking I/O in async
        /open\s*\([^)]*\)\.read\s*\(\)(?=[\s\S]{0,200}async\s+def)/gi,
      ],
      sources: ['fs', 'crypto', 'child_process', 'time'],
      sinks: [
        'readFileSync',
        'writeFileSync',
        'pbkdf2Sync',
        'execSync',
        'sleep',
      ],
      sanitizers: ['promises', 'async', 'await', 'callback'],
      owaspCategory: 'Performance',
      cvssScore: 4.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
      recommendation: `Replace synchronous operations with async alternatives:

**Node.js File Operations:**
\`\`\`javascript
// Instead of: fs.readFileSync()
const { promises: fs } = require('fs');
const data = await fs.readFile('file.txt', 'utf8');

// Or use streams for large files
const stream = fs.createReadStream('large-file.txt');
\`\`\`

**Node.js Crypto:**
\`\`\`javascript
// Instead of: crypto.pbkdf2Sync()
const { promisify } = require('util');
const pbkdf2 = promisify(crypto.pbkdf2);
const key = await pbkdf2(password, salt, 100000, 64, 'sha512');
\`\`\`

**Python Async:**
\`\`\`python
# Instead of: time.sleep()
import asyncio
await asyncio.sleep(1)

# Instead of: open().read()
import aiofiles
async with aiofiles.open('file.txt') as f:
    content = await f.read()
\`\`\``,
    })

    // PERF-003: N+1 Query Problem
    this.addRule({
      cweId: 'PERF-003',
      name: 'N+1 Query Problem',
      description:
        'Database queries inside loops cause N+1 query problems, leading to severe performance degradation with large datasets.',
      severity: 'high',
      category: 'performance',
      enabled: true,
      patterns: [
        // JavaScript/TypeScript - Query in loop
        /for\s*\([^)]*\)\s*\{[\s\S]{0,200}(?:await\s+)?(?:\w+\.)?(?:findOne|findById|findByPk|query|execute)\s*\(/gi,
        /\.forEach\s*\([\s\S]{0,50}=>\s*\{[\s\S]{0,200}(?:await\s+)?(?:\w+\.)?(?:findOne|findById|query)\s*\(/gi,
        /\.map\s*\([\s\S]{0,50}=>\s*\{[\s\S]{0,200}(?:await\s+)?(?:\w+\.)?(?:findOne|findById|query)\s*\(/gi,
        // Python - Query in loop
        /for\s+\w+\s+in\s+\w+:[\s\S]{0,200}\.(?:get|filter|query|execute)\s*\(/gi,
        // Java - Query in loop
        /for\s*\([^)]*\)\s*\{[\s\S]{0,200}\.(?:find|query|createQuery|executeQuery)\s*\(/gi,
        // PHP - Query in loop
        /foreach\s*\([^)]*\)\s*\{[\s\S]{0,200}(?:\$\w+->query|\$\w+->prepare|mysql_query|mysqli_query)\s*\(/gi,
        // Ruby - Query in loop
        /\.each\s+do[\s\S]{0,200}\.(?:find|where|find_by)\s*\(/gi,
      ],
      sources: ['for', 'forEach', 'map', 'each', 'foreach'],
      sinks: ['findOne', 'findById', 'query', 'execute', 'find', 'get'],
      sanitizers: ['include', 'eager', 'preload', 'join', 'with', 'prefetch'],
      owaspCategory: 'Performance',
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
      recommendation: `Use eager loading or batch queries to avoid N+1 problems:

**Sequelize (Node.js):**
\`\`\`javascript
// Instead of: for (const user of users) { await user.getPosts(); }
const users = await User.findAll({
  include: [{ model: Post, as: 'posts' }]
});
\`\`\`

**Prisma (Node.js):**
\`\`\`javascript
// Use include for eager loading
const users = await prisma.user.findMany({
  include: { posts: true }
});
\`\`\`

**Django (Python):**
\`\`\`python
# Instead of: for user in users: user.posts.all()
users = User.objects.prefetch_related('posts').all()
\`\`\`

**SQLAlchemy (Python):**
\`\`\`python
from sqlalchemy.orm import joinedload
users = session.query(User).options(joinedload(User.posts)).all()
\`\`\`

**Rails (Ruby):**
\`\`\`ruby
# Instead of: users.each { |u| u.posts }
users = User.includes(:posts).all
\`\`\``,
    })

    // PERF-004: Missing Caching
    this.addRule({
      cweId: 'PERF-004',
      name: 'Missing Caching for Expensive Operations',
      description:
        'Expensive database queries or API calls are made without caching, causing unnecessary load and latency.',
      severity: 'medium',
      category: 'performance',
      enabled: true,
      patterns: [
        // Repeated expensive queries without cache
        /(?:findAll|findMany|aggregate|count)\s*\([^)]*\)(?![\s\S]{0,100}(?:cache|redis|memcache|memoize))/gi,
        // API calls without caching
        /(?:axios|fetch|request)\s*\.\s*(?:get|post)\s*\([^)]*\)(?![\s\S]{0,100}(?:cache|redis|memoize))/gi,
        // Heavy computation without memoization
        /function\s+\w*(?:calculate|compute|process|generate)\w*\s*\([^)]*\)\s*\{(?![\s\S]{0,200}(?:cache|memo|stored))/gi,
        // Database aggregations without cache
        /\.(?:sum|avg|count|max|min)\s*\([^)]*\)(?![\s\S]{0,100}cache)/gi,
      ],
      sources: ['findAll', 'findMany', 'axios', 'fetch', 'aggregate'],
      sinks: ['get', 'post', 'query', 'execute'],
      sanitizers: ['cache', 'redis', 'memcache', 'memoize', 'cached'],
      owaspCategory: 'Performance',
      cvssScore: 3.7,
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L',
      recommendation: `Implement caching for expensive operations:

**Node.js with Redis:**
\`\`\`javascript
const Redis = require('ioredis');
const redis = new Redis();

async function getCachedData(key, fetchFn, ttl = 3600) {
  const cached = await redis.get(key);
  if (cached) return JSON.parse(cached);

  const data = await fetchFn();
  await redis.setex(key, ttl, JSON.stringify(data));
  return data;
}

// Usage
const users = await getCachedData('users:all', () => User.findAll());
\`\`\`

**Python with functools:**
\`\`\`python
from functools import lru_cache

@lru_cache(maxsize=128)
def expensive_computation(param):
    return compute_result(param)
\`\`\`

**Django with cache:**
\`\`\`python
from django.core.cache import cache

def get_users():
    users = cache.get('all_users')
    if users is None:
        users = list(User.objects.all())
        cache.set('all_users', users, 3600)
    return users
\`\`\``,
    })

    // PERF-005: Unbounded Data Fetching
    this.addRule({
      cweId: 'PERF-005',
      name: 'Unbounded Data Fetching',
      description:
        'Database queries fetch all records without pagination or limits, causing memory issues and slow responses.',
      severity: 'high',
      category: 'performance',
      enabled: true,
      patterns: [
        // Sequelize without limit
        /\.findAll\s*\(\s*\)(?![\s\S]{0,50}(?:limit|take|first))/gi,
        /\.findAll\s*\(\s*\{[^}]*\}\s*\)(?![\s\S]{0,50}limit)/gi,
        // Prisma without take
        /\.findMany\s*\(\s*\)(?![\s\S]{0,50}take)/gi,
        // MongoDB without limit
        /\.find\s*\([^)]*\)(?![\s\S]{0,50}\.limit\s*\()/gi,
        // Django without slicing
        /\.objects\.all\s*\(\s*\)(?![\s\S]{0,50}\[:\d+\])/gi,
        /\.objects\.filter\s*\([^)]*\)(?![\s\S]{0,50}(?:\[:\d+\]|\.first\(\)|\.last\(\)))/gi,
        // SQLAlchemy without limit
        /\.query\s*\([^)]*\)\.all\s*\(\s*\)(?![\s\S]{0,50}\.limit\s*\()/gi,
        // PHP without LIMIT
        /SELECT\s+\*\s+FROM\s+\w+(?![\s\S]{0,100}LIMIT)/gi,
        // Java without setMaxResults
        /createQuery\s*\([^)]*\)(?![\s\S]{0,100}setMaxResults)/gi,
      ],
      sources: ['findAll', 'findMany', 'find', 'objects', 'query'],
      sinks: ['all', 'toArray', 'list'],
      sanitizers: [
        'limit',
        'take',
        'first',
        'paginate',
        'setMaxResults',
        'LIMIT',
      ],
      owaspCategory: 'Performance',
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
      recommendation: `Always use pagination or limits when fetching data:

**Sequelize:**
\`\`\`javascript
const users = await User.findAll({
  limit: 20,
  offset: (page - 1) * 20,
  order: [['createdAt', 'DESC']]
});
\`\`\`

**Prisma:**
\`\`\`javascript
const users = await prisma.user.findMany({
  take: 20,
  skip: (page - 1) * 20,
  orderBy: { createdAt: 'desc' }
});
\`\`\`

**MongoDB:**
\`\`\`javascript
const users = await User.find()
  .limit(20)
  .skip((page - 1) * 20)
  .sort({ createdAt: -1 });
\`\`\`

**Django:**
\`\`\`python
from django.core.paginator import Paginator
paginator = Paginator(User.objects.all(), 20)
users = paginator.page(page_number)
\`\`\``,
    })

    // PERF-006: Memory Leaks
    this.addRule({
      cweId: 'PERF-006',
      name: 'Potential Memory Leak',
      description:
        'Event listeners, intervals, or subscriptions are created without cleanup, causing memory leaks.',
      severity: 'high',
      category: 'performance',
      enabled: true,
      patterns: [
        // Event listeners without removal
        /\.addEventListener\s*\([^)]*\)(?![\s\S]{0,300}removeEventListener)/gi,
        /\.on\s*\(\s*['"][^'"]+['"]\s*,\s*(?:function|\([^)]*\)\s*=>)[\s\S]{0,300}(?!\.off\s*\(|\.removeListener\s*\()/gi,
        // Intervals without clear
        /setInterval\s*\([^)]*\)(?![\s\S]{0,200}clearInterval)/gi,
        // Timeouts in loops without clear
        /(?:for|while)\s*\([^)]*\)\s*\{[\s\S]{0,100}setTimeout\s*\(/gi,
        // React useEffect without cleanup
        /useEffect\s*\(\s*\(\s*\)\s*=>\s*\{[\s\S]{0,300}(?:addEventListener|setInterval|subscribe)[\s\S]{0,300}\}\s*,(?![\s\S]{0,100}return\s*\(\s*\)\s*=>)/gi,
        // Observable subscriptions without unsubscribe
        /\.subscribe\s*\([^)]*\)(?![\s\S]{0,200}\.unsubscribe\s*\()/gi,
        // Global variable accumulation
        /(?:window|global)\.\w+\s*=\s*\[\s*\][\s\S]{0,200}\.push\s*\(/gi,
      ],
      sources: ['addEventListener', 'on', 'setInterval', 'subscribe'],
      sinks: ['push', 'add', 'append'],
      sanitizers: [
        'removeEventListener',
        'off',
        'clearInterval',
        'unsubscribe',
        'cleanup',
      ],
      owaspCategory: 'Performance',
      cvssScore: 5.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
      recommendation: `Always clean up event listeners, intervals, and subscriptions:

**React useEffect:**
\`\`\`javascript
useEffect(() => {
  const handler = () => { /* ... */ };
  window.addEventListener('resize', handler);

  // Cleanup function
  return () => {
    window.removeEventListener('resize', handler);
  };
}, []);
\`\`\`

**Intervals:**
\`\`\`javascript
const intervalId = setInterval(() => { /* ... */ }, 1000);

// Cleanup when done
clearInterval(intervalId);
\`\`\`

**RxJS Subscriptions:**
\`\`\`javascript
const subscription = observable.subscribe(handler);

// Cleanup
subscription.unsubscribe();

// Or use takeUntil pattern
observable.pipe(
  takeUntil(destroy$)
).subscribe(handler);
\`\`\``,
    })

    // PERF-007: Inefficient String Concatenation
    this.addRule({
      cweId: 'PERF-007',
      name: 'Inefficient String Concatenation in Loop',
      description:
        'String concatenation inside loops creates many intermediate strings, causing poor performance.',
      severity: 'medium',
      category: 'performance',
      enabled: true,
      patterns: [
        // JavaScript string concat in loop
        /(?:for|while)\s*\([^)]*\)\s*\{[\s\S]{0,200}\w+\s*\+=\s*['"`][^'"`]*['"`]/gi,
        /(?:for|while)\s*\([^)]*\)\s*\{[\s\S]{0,200}\w+\s*=\s*\w+\s*\+\s*['"`]/gi,
        // Python string concat in loop
        /for\s+\w+\s+in\s+\w+:[\s\S]{0,200}\w+\s*\+=\s*['"][^'"]*['"]/gi,
        /for\s+\w+\s+in\s+\w+:[\s\S]{0,200}\w+\s*=\s*\w+\s*\+\s*['"][^'"]*['"]/gi,
        // Java string concat in loop
        /for\s*\([^)]*\)\s*\{[\s\S]{0,200}String\s+\w+\s*\+=\s*["'][^"']*["']/gi,
      ],
      sources: ['for', 'while', 'forEach'],
      sinks: ['+=', 'concat'],
      sanitizers: ['StringBuilder', 'StringBuffer', 'join', 'push', 'append'],
      owaspCategory: 'Performance',
      cvssScore: 3.7,
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L',
      recommendation: `Use efficient string building methods:

**JavaScript:**
\`\`\`javascript
// Instead of: for (...) { str += item; }
const parts = [];
for (const item of items) {
  parts.push(item);
}
const result = parts.join('');

// Or use template literals for simple cases
const result = items.map(item => \`\${item}\`).join('');
\`\`\`

**Python:**
\`\`\`python
# Instead of: for item in items: s += item
result = ''.join(items)

# Or use list comprehension
result = ''.join([str(item) for item in items])
\`\`\`

**Java:**
\`\`\`java
// Instead of: for (...) { str += item; }
StringBuilder sb = new StringBuilder();
for (String item : items) {
    sb.append(item);
}
String result = sb.toString();
\`\`\``,
    })

    // PERF-008: Blocking Main Thread
    this.addRule({
      cweId: 'PERF-008',
      name: 'Heavy Computation Blocking Main Thread',
      description:
        'CPU-intensive operations run on the main thread, blocking UI updates and causing poor user experience.',
      severity: 'medium',
      category: 'performance',
      enabled: true,
      patterns: [
        // Large array operations
        /\.sort\s*\([^)]*\)[\s\S]{0,50}\.filter\s*\([^)]*\)[\s\S]{0,50}\.map\s*\(/gi,
        // JSON parsing large data
        /JSON\.parse\s*\(\s*\w+\s*\)(?=[\s\S]{0,100}(?:\.length\s*>\s*\d{4,}|large|big|huge))/gi,
        // Recursive functions without optimization
        /function\s+\w+\s*\([^)]*\)\s*\{[\s\S]{0,200}return\s+\w+\s*\([^)]*\)\s*\+\s*\w+\s*\(/gi,
        // Nested loops with large iterations
        /for\s*\([^)]*\)\s*\{[\s\S]{0,100}for\s*\([^)]*\)\s*\{[\s\S]{0,100}for\s*\([^)]*\)\s*\{/gi,
        // Image processing on main thread
        /(?:canvas|ctx)\.(?:getImageData|putImageData|drawImage)\s*\([^)]*\)(?![\s\S]{0,100}(?:Worker|OffscreenCanvas))/gi,
      ],
      sources: ['sort', 'filter', 'map', 'JSON.parse', 'getImageData'],
      sinks: ['forEach', 'reduce', 'every', 'some'],
      sanitizers: [
        'Worker',
        'requestIdleCallback',
        'setTimeout',
        'async',
        'OffscreenCanvas',
      ],
      owaspCategory: 'Performance',
      cvssScore: 4.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
      recommendation: `Offload heavy computations to background threads:

**Web Workers (Browser):**
\`\`\`javascript
// main.js
const worker = new Worker('worker.js');
worker.postMessage({ data: largeArray });
worker.onmessage = (e) => {
  console.log('Result:', e.data);
};

// worker.js
self.onmessage = (e) => {
  const result = heavyComputation(e.data);
  self.postMessage(result);
};
\`\`\`

**Node.js Worker Threads:**
\`\`\`javascript
const { Worker, isMainThread, parentPort } = require('worker_threads');

if (isMainThread) {
  const worker = new Worker(__filename);
  worker.postMessage(data);
  worker.on('message', (result) => console.log(result));
} else {
  parentPort.on('message', (data) => {
    const result = heavyComputation(data);
    parentPort.postMessage(result);
  });
}
\`\`\`

**requestIdleCallback (Browser):**
\`\`\`javascript
function processInChunks(items, processFn) {
  let index = 0;

  function processChunk(deadline) {
    while (index < items.length && deadline.timeRemaining() > 0) {
      processFn(items[index++]);
    }
    if (index < items.length) {
      requestIdleCallback(processChunk);
    }
  }

  requestIdleCallback(processChunk);
}
\`\`\``,
    })

    // PERF-009: Unoptimized Images
    this.addRule({
      cweId: 'PERF-009',
      name: 'Unoptimized Image Loading',
      description:
        'Images are loaded without optimization, lazy loading, or proper sizing, causing slow page loads.',
      severity: 'medium',
      category: 'performance',
      enabled: true,
      patterns: [
        // HTML img without lazy loading
        /<img\s+[^>]*src\s*=\s*["'][^"']+["'][^>]*>(?![\s\S]{0,50}loading\s*=\s*["']lazy["'])/gi,
        // Large images without srcset
        /<img\s+[^>]*src\s*=\s*["'][^"']+\.(?:jpg|jpeg|png|webp)["'][^>]*>(?![\s\S]{0,50}srcset)/gi,
        // Background images without optimization
        /background(?:-image)?\s*:\s*url\s*\(\s*['"]?[^'")\s]+\.(?:jpg|jpeg|png)['"]?\s*\)/gi,
        // React/Next.js img without optimization
        /<img\s+src\s*=\s*\{[^}]+\}\s*\/?>(?![\s\S]{0,100}(?:next\/image|Image\s+from))/gi,
      ],
      sources: ['img', 'background-image', 'src'],
      sinks: ['render', 'display'],
      sanitizers: ['lazy', 'srcset', 'next/image', 'Image', 'loading'],
      owaspCategory: 'Performance',
      cvssScore: 3.7,
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L',
      recommendation: `Optimize image loading for better performance:

**HTML with Lazy Loading:**
\`\`\`html
<img
  src="image.jpg"
  loading="lazy"
  width="800"
  height="600"
  alt="Description"
/>
\`\`\`

**Responsive Images with srcset:**
\`\`\`html
<img
  src="image-800.jpg"
  srcset="image-400.jpg 400w,
          image-800.jpg 800w,
          image-1200.jpg 1200w"
  sizes="(max-width: 600px) 400px,
         (max-width: 1200px) 800px,
         1200px"
  loading="lazy"
  alt="Description"
/>
\`\`\`

**Next.js Image Component:**
\`\`\`jsx
import Image from 'next/image';

<Image
  src="/image.jpg"
  width={800}
  height={600}
  alt="Description"
  placeholder="blur"
  priority={false}
/>
\`\`\``,
    })

    // PERF-010: Inefficient Regular Expressions
    this.addRule({
      cweId: 'PERF-010',
      name: 'Inefficient Regular Expression',
      description:
        'Regular expressions with poor performance characteristics can cause slowdowns or ReDoS vulnerabilities.',
      severity: 'medium',
      category: 'performance',
      enabled: true,
      patterns: [
        // Greedy quantifiers that could be lazy
        /new\s+RegExp\s*\(\s*['"][^'"]*\.\*[^'"]*['"]\s*\)/gi,
        // Multiple alternations
        /\/[^\/]*\|[^\/]*\|[^\/]*\|[^\/]*\|[^\/]*\//gi,
        // Regex in hot path (loop)
        /(?:for|while)\s*\([^)]*\)\s*\{[\s\S]{0,100}(?:new\s+RegExp|\/[^\/]+\/)\s*\.(?:test|match|exec)\s*\(/gi,
        // Compiling regex inside function
        /function\s+\w+\s*\([^)]*\)\s*\{[\s\S]{0,100}(?:const|let|var)\s+\w+\s*=\s*(?:new\s+RegExp|\/[^\/]+\/)/gi,
      ],
      sources: ['RegExp', 'match', 'test', 'exec'],
      sinks: ['test', 'match', 'exec', 'replace'],
      sanitizers: ['compiled', 'cached', 'const'],
      owaspCategory: 'Performance',
      cvssScore: 4.3,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
      recommendation: `Optimize regular expressions for better performance:

**Compile Regex Once:**
\`\`\`javascript
// Instead of: function check(s) { return /pattern/.test(s); }
const PATTERN = /pattern/;
function check(s) {
  return PATTERN.test(s);
}
\`\`\`

**Use Non-Greedy Quantifiers:**
\`\`\`javascript
// Instead of: /.*text/
const regex = /.*?text/;
\`\`\`

**Use Specific Character Classes:**
\`\`\`javascript
// Instead of: /.*@.*/
const emailRegex = /[^@]+@[^@]+/;
\`\`\`

**Avoid Catastrophic Backtracking:**
\`\`\`javascript
// Instead of: /(a+)+$/
const safeRegex = /a+$/;

// Use atomic groups or possessive quantifiers if available
\`\`\``,
    })
  }

  /**
   * Loads CWE rules into the engine
   */
  loadRules(rules: CWERule[]): void {
    rules.forEach(rule => this.addRule(rule))
  }

  /**
   * Gets a rule by CWE ID
   */
  getRule(cweId: string): CWERule | null {
    return (
      this.rules.get(cweId) ||
      Array.from(this.rules.values()).find(
        r => r.cweId === cweId || r.ruleId === cweId
      ) ||
      null
    )
  }

  /**
   * Evaluates rules against code
   */
  async evaluate(
    code: string,
    context: AnalysisContext
  ): Promise<RuleViolation[]> {
    // Normalize line endings for consistent line number calculation
    const normalizedCode = code.replace(/\r\n/g, '\n').replace(/\r/g, '\n')
    // Blank comments so regex cannot match comment text (offsets preserved)
    const scanCode = blankOutComments(normalizedCode, context.language)
    const violations: RuleViolation[] = []
    const lines = normalizedCode.split('\n')
    const budget = new TimeBudget(DEFAULT_PATTERN_MATCH_BUDGET_MS)
    // High-impact security before hygiene so a budget cut keeps SQLi/XSS/etc.
    const orderedRules = orderByPriority(this.getActiveRules(), r => r)
    let skippedAfterBudget = 0

    for (let ri = 0; ri < orderedRules.length; ri++) {
      const rule = orderedRules[ri]!
      if (
        rule.cweId === 'CWE-770' &&
        String(context.language || '').toLowerCase() === 'python' &&
        !/\b(?:import\s+graphql\b|from\s+graphql\b|import\s+(?:graphene|ariadne|strawberry)\b|from\s+(?:graphene|ariadne|strawberry)\b)/.test(
          scanCode
        )
      ) {
        continue
      }
      if (budget.isExpired()) {
        skippedAfterBudget = orderedRules.length - ri
        break
      }
      // Pattern-based detection
      for (const pattern of rule.patterns) {
        let match: RegExpExecArray | null
        pattern.lastIndex = 0 // Reset regex state

        while ((match = pattern.exec(scanCode)) !== null) {
          const matchedText = match[0]
          const location = this.getLocationFromIndex(scanCode, match.index)
          const lineText = lines[location.line - 1] || ''

          // Skip ambient declarations / typed signatures
          if (!isCallSiteMatch(lineText, Math.max(0, location.column - 1))) {
            continue
          }

          // P5c: suppress when any pattern-not matches the hit or its line
          if (
            rule.patternNot?.length &&
            this.isMatchSuppressed(matchedText, lineText, rule.patternNot)
          ) {
            continue
          }

          // Constant SQL split across lines with `+` (literals only) has no
          // attacker-controlled part, so it is not injection.
          if (
            rule.cweId === 'CWE-89' &&
            isLiteralOnlyConcat(scanCode, match.index)
          ) {
            continue
          }

          // P5f: require hit span inside each pattern-inside region
          if (
            rule.patternInside?.length &&
            !isMatchInsideAll(
              normalizedCode,
              match.index,
              match.index + matchedText.length,
              rule.patternInside
            )
          ) {
            continue
          }

          // P5g: suppress when hit is inside any pattern-not-inside region
          if (
            rule.patternNotInside?.length &&
            isMatchInsideAny(
              normalizedCode,
              match.index,
              match.index + matchedText.length,
              rule.patternNotInside
            )
          ) {
            continue
          }

          // P5j: metavar capture must satisfy metavariable-pattern constraints
          if (!passesMetavariablePatterns(match, rule.metavariablePatterns)) {
            continue
          }

          // P5k: numeric metavariable-comparison constraints
          if (
            !passesMetavariableComparisons(match, rule.metavariableComparisons)
          ) {
            continue
          }

          const evidence = this.getEvidenceSnippet(lines, location.line)

          violations.push({
            rule,
            location,
            evidence,
            confidence: 0.8,
            suggestion: rule.recommendation,
          })
        }
      }

      // Opt-in Semgrep-lite AND groups (`type: "patterns"`)
      if (rule.patternAndGroups?.length) {
        for (const group of rule.patternAndGroups) {
          for (const hit of matchAndGroup(scanCode, group)) {
            const matchedText = hit.matchedText
            const location = this.getLocationFromIndex(scanCode, hit.start)
            const lineText = lines[location.line - 1] || ''

            if (
              rule.patternNot?.length &&
              this.isMatchSuppressed(matchedText, lineText, rule.patternNot)
            ) {
              continue
            }

            if (
              rule.patternInside?.length &&
              !isMatchInsideAll(
                normalizedCode,
                hit.start,
                hit.end,
                rule.patternInside
              )
            ) {
              continue
            }

            if (
              rule.patternNotInside?.length &&
              isMatchInsideAny(
                normalizedCode,
                hit.start,
                hit.end,
                rule.patternNotInside
              )
            ) {
              continue
            }

            // Re-exec primary conjunct at hit for metavar capture filters
            let captureMatch: RegExpExecArray | null = null
            const primary = group[0]?.[0]
            if (primary) {
              const flags = primary.flags.includes('g')
                ? primary.flags
                : `${primary.flags}g`
              const clone = new RegExp(primary.source, flags)
              clone.lastIndex = hit.start
              const m = clone.exec(normalizedCode)
              if (m && m.index === hit.start) captureMatch = m
            }
            if (
              captureMatch &&
              !passesMetavariablePatterns(
                captureMatch,
                rule.metavariablePatterns
              )
            ) {
              continue
            }
            if (
              captureMatch &&
              !passesMetavariableComparisons(
                captureMatch,
                rule.metavariableComparisons
              )
            ) {
              continue
            }

            const evidence = this.getEvidenceSnippet(lines, location.line)
            violations.push({
              rule,
              location,
              evidence,
              confidence: 0.85,
              suggestion: rule.recommendation,
            })
          }
        }
      }

      // Sink-based detection (if data flow context available)
      if (context.dataFlow) {
        const sinkViolations = this.detectSinkViolations(
          rule,
          normalizedCode,
          context
        )
        violations.push(...sinkViolations)
      }
    }

    if (skippedAfterBudget > 0) {
      const shown = orderedRules
        .slice(orderedRules.length - skippedAfterBudget)
        .map(r => r.cweId)
      const uniq = Array.from(new Set(shown)).slice(0, 6).join(', ')
      context.warnings?.push(
        `rule-engine skipped ${skippedAfterBudget} rule(s) after the ${DEFAULT_PATTERN_MATCH_BUDGET_MS} ms budget (${uniq}${skippedAfterBudget > 6 ? ', …' : ''})`
      )
    }

    return violations
  }

  /** P5c: pattern-not exclusions against matched text or source line. */
  private isMatchSuppressed(
    matchedText: string,
    lineText: string,
    patternNot: RegExp[]
  ): boolean {
    for (const n of patternNot) {
      n.lastIndex = 0
      if (n.test(matchedText)) return true
      n.lastIndex = 0
      if (n.test(lineText)) return true
    }
    return false
  }

  /**
   * Detects violations based on data flow to sinks
   * Note: code parameter is expected to be already normalized (line endings)
   */
  private detectSinkViolations(
    rule: CWERule,
    code: string,
    _context: AnalysisContext
  ): RuleViolation[] {
    const violations: RuleViolation[] = []
    const lines = code.split('\n')
    // Sink keywords here are bare identifiers (e.g. "admin", "delete", "update",
    // "create") that collide constantly with ordinary method/variable names in
    // real code (`.delete(id)`, `.createFoo(...)`). Without checking `sanitizers`
    // nearby, every such call is flagged regardless of any guard present -
    // require the sink word to look like an actual standalone function call
    // (not a `.method(` call on some object) AND that no sanitizer keyword
    // appears in the surrounding window before treating it as a violation.
    const SANITIZER_WINDOW = 300

    for (const sink of rule.sinks) {
      const sinkPattern = new RegExp(
        `(?<!\\.)\\b${this.escapeRegex(sink)}\\s*\\(`,
        'gi'
      )
      let match: RegExpExecArray | null

      while ((match = sinkPattern.exec(code)) !== null) {
        const location = this.getLocationFromIndex(code, match.index)
        const evidence = this.getEvidenceSnippet(lines, location.line)
        const lineText = lines[location.line - 1] || evidence
        const matchedText = match[0] || ''

        if (
          rule.patternNot?.length &&
          this.isMatchSuppressed(matchedText, lineText, rule.patternNot)
        ) {
          continue
        }

        if (rule.sanitizers?.length) {
          const windowStart = Math.max(0, match.index - SANITIZER_WINDOW)
          const windowEnd = Math.min(
            code.length,
            match.index + matchedText.length + SANITIZER_WINDOW
          )
          const window = code.slice(windowStart, windowEnd).toLowerCase()
          const hasSanitizer = rule.sanitizers.some(s =>
            window.includes(s.toLowerCase())
          )
          if (hasSanitizer) continue
        }

        violations.push({
          rule,
          location,
          evidence,
          confidence: 0.7,
          suggestion: rule.recommendation,
        })
      }
    }

    return violations
  }

  /**
   * Adds a custom rule
   */
  addRule(rule: CWERule): void {
    const key = rule.ruleId || rule.cweId
    this.rules.set(key, rule)
  }

  /**
   * Removes a rule
   */
  removeRule(cweId: string): void {
    this.rules.delete(cweId)
    // Also remove pack rules keyed by ruleId that report this CWE
    for (const [key, rule] of this.rules) {
      if (rule.cweId === cweId && rule.ruleId) {
        this.rules.delete(key)
      }
    }
  }

  /**
   * Removes all rules belonging to a versioned pack (P4b request isolation).
   */
  removeRulesByPackId(packId: string): void {
    const prefix = `pack:${packId}/`
    for (const [key, rule] of this.rules) {
      if (
        rule.packId === packId ||
        (rule.ruleId && rule.ruleId.startsWith(prefix)) ||
        key.startsWith(prefix)
      ) {
        this.rules.delete(key)
      }
    }
  }

  /**
   * Gets all active rules
   */
  getActiveRules(): CWERule[] {
    return Array.from(this.rules.values()).filter(rule => rule.enabled)
  }

  /**
   * Updates an existing rule
   */
  updateRule(cweId: string, updates: Partial<CWERule>): void {
    const rule = this.rules.get(cweId)
    if (rule) {
      this.rules.set(cweId, { ...rule, ...updates })
    }
  }

  /**
   * Disables a rule
   */
  disableRule(cweId: string): void {
    const rule = this.rules.get(cweId)
    if (rule) {
      rule.enabled = false
    }
  }

  /**
   * Enables a rule
   */
  enableRule(cweId: string): void {
    const rule = this.rules.get(cweId)
    if (rule) {
      rule.enabled = true
    }
  }

  /**
   * Enables multiple rules by CWE IDs
   */
  enableRules(cweIds: string[]): void {
    cweIds.forEach(cweId => this.enableRule(cweId))
  }

  /**
   * Disables multiple rules by CWE IDs
   */
  disableRules(cweIds: string[]): void {
    cweIds.forEach(cweId => this.disableRule(cweId))
  }

  /**
   * Enables all rules
   */
  enableAllRules(): void {
    this.rules.forEach(rule => {
      rule.enabled = true
    })
  }

  /**
   * Disables all rules
   */
  disableAllRules(): void {
    this.rules.forEach(rule => {
      rule.enabled = false
    })
  }

  /**
   * Enables rules by category
   */
  enableRulesByCategory(category: CWECategory): void {
    this.getRulesByCategory(category).forEach(rule => {
      rule.enabled = true
    })
  }

  /**
   * Disables rules by category
   */
  disableRulesByCategory(category: CWECategory): void {
    this.getRulesByCategory(category).forEach(rule => {
      rule.enabled = false
    })
  }

  /**
   * Enables rules by severity
   */
  enableRulesBySeverity(severity: Severity): void {
    this.getRulesBySeverity(severity).forEach(rule => {
      rule.enabled = true
    })
  }

  /**
   * Disables rules by severity
   */
  disableRulesBySeverity(severity: Severity): void {
    this.getRulesBySeverity(severity).forEach(rule => {
      rule.enabled = false
    })
  }

  /**
   * Gets all rules (enabled and disabled)
   */
  getAllRules(): CWERule[] {
    return Array.from(this.rules.values())
  }

  /**
   * Gets disabled rules
   */
  getDisabledRules(): CWERule[] {
    return Array.from(this.rules.values()).filter(rule => !rule.enabled)
  }

  /**
   * Checks if a rule exists
   */
  hasRule(cweId: string): boolean {
    return this.rules.has(cweId)
  }

  /**
   * Checks if a rule is enabled
   */
  isRuleEnabled(cweId: string): boolean {
    const rule = this.rules.get(cweId)
    return rule ? rule.enabled : false
  }

  /**
   * Gets the count of all rules
   */
  getRuleCount(): number {
    return this.rules.size
  }

  /**
   * Gets the count of enabled rules
   */
  getEnabledRuleCount(): number {
    return this.getActiveRules().length
  }

  /**
   * Gets the count of disabled rules
   */
  getDisabledRuleCount(): number {
    return this.getDisabledRules().length
  }

  /**
   * Updates multiple rules at once
   */
  updateRules(
    updates: Array<{ cweId: string; updates: Partial<CWERule> }>
  ): void {
    updates.forEach(({ cweId, updates: ruleUpdates }) => {
      this.updateRule(cweId, ruleUpdates)
    })
  }

  /**
   * Updates rule severity
   */
  updateRuleSeverity(cweId: string, severity: Severity): void {
    this.updateRule(cweId, { severity })
  }

  /**
   * Updates rule patterns
   */
  updateRulePatterns(cweId: string, patterns: RegExp[]): void {
    this.updateRule(cweId, { patterns })
  }

  /**
   * Adds patterns to an existing rule
   */
  addRulePatterns(cweId: string, patterns: RegExp[]): void {
    const rule = this.rules.get(cweId)
    if (rule) {
      rule.patterns.push(...patterns)
    }
  }

  /**
   * Adds sources to an existing rule
   */
  addRuleSources(cweId: string, sources: string[]): void {
    const rule = this.rules.get(cweId)
    if (rule) {
      rule.sources.push(...sources)
    }
  }

  /**
   * Adds sinks to an existing rule
   */
  addRuleSinks(cweId: string, sinks: string[]): void {
    const rule = this.rules.get(cweId)
    if (rule) {
      rule.sinks.push(...sinks)
    }
  }

  /**
   * Adds sanitizers to an existing rule
   */
  addRuleSanitizers(cweId: string, sanitizers: string[]): void {
    const rule = this.rules.get(cweId)
    if (rule) {
      rule.sanitizers.push(...sanitizers)
    }
  }

  /**
   * Removes patterns from an existing rule
   */
  removeRulePatterns(cweId: string, patterns: RegExp[]): void {
    const rule = this.rules.get(cweId)
    if (rule) {
      const patternSources = patterns.map(p => p.source)
      rule.patterns = rule.patterns.filter(
        p => !patternSources.includes(p.source)
      )
    }
  }

  /**
   * Clears all custom rules (keeps default rules)
   */
  clearCustomRules(): void {
    const defaultCWEs = [
      // Critical Severity
      'CWE-78', // OS Command Injection
      'CWE-89', // SQL Injection
      'CWE-502', // Deserialization
      'CWE-94', // Code Injection
      'CWE-120', // Buffer Overflow
      'CWE-134', // Format String
      'CWE-416', // Use After Free
      'CWE-90', // LDAP Injection
      'CWE-269', // Improper Privilege Management
      // High Severity
      'CWE-79', // XSS
      'CWE-22', // Path Traversal
      'CWE-611', // XXE
      'CWE-798', // Hardcoded Credentials
      'CWE-327', // Weak Crypto
      'CWE-918', // SSRF
      'CWE-1321', // Prototype Pollution
      'CWE-190', // Integer Overflow
      'CWE-732', // Incorrect File Permissions
      'CWE-776', // XML Bomb
      'CWE-409', // Compression Bomb
      'CWE-434', // Unrestricted File Upload
      'CWE-284', // Improper Access Control
      'CWE-285', // Improper Authorization
      'CWE-639', // IDOR
      'CWE-942', // Permissive CORS
      'CWE-1188', // Insecure Default Config
      // Medium/Low Severity
      'CWE-601', // Open Redirect
      'CWE-400', // ReDoS
      'CWE-476', // NULL Pointer Dereference
      'CWE-401', // Memory Leak
      'CWE-352', // CSRF
      'CWE-209', // Error Message Info Leak
      'CWE-532', // Sensitive Info in Logs
      'CWE-208', // Timing Attack
      'CWE-614', // Cookie Without Secure
      'CWE-1004', // Cookie Without HttpOnly
      'CWE-16', // Insecure Configuration
      'CWE-693', // Missing Security Headers
      'CWE-778', // Insufficient Logging
      'CWE-223', // Omission of Security-Relevant Info
      'CWE-779', // Excessive Logging
      // Additional
      'CWE-287', // Improper Authentication
      'CWE-200', // Information Exposure
      'CWE-840', // Business Logic Errors
      'CWE-117', // Log Injection
      // Performance Rules
      'PERF-001', // Missing Connection Pooling
      'PERF-002', // Synchronous Operations
      'PERF-003', // N+1 Query Problem
      'PERF-004', // Missing Caching
      'PERF-005', // Unbounded Data Fetching
      'PERF-006', // Memory Leaks
      'PERF-007', // Inefficient String Concatenation
      'PERF-008', // Blocking Main Thread
      'PERF-009', // Unoptimized Images
      'PERF-010', // Inefficient Regular Expressions
    ]

    const customRules = Array.from(this.rules.keys()).filter(
      cweId => !defaultCWEs.includes(cweId)
    )

    customRules.forEach(cweId => this.removeRule(cweId))
  }

  /**
   * Resets all rules to default state
   */
  resetToDefaults(): void {
    this.rules.clear()
    this.loadDefaultRules()
  }

  /**
   * Gets rules by category
   */
  getRulesByCategory(category: CWECategory): CWERule[] {
    return Array.from(this.rules.values()).filter(
      rule => rule.category === category
    )
  }

  /**
   * Gets rules by severity
   */
  getRulesBySeverity(severity: Severity): CWERule[] {
    return Array.from(this.rules.values()).filter(
      rule => rule.severity === severity
    )
  }

  /**
   * Gets rule statistics
   */
  getRuleStatistics(): {
    total: number
    enabled: number
    disabled: number
    byCategory: Record<CWECategory, number>
    bySeverity: Record<Severity, number>
  } {
    const rules = this.getAllRules()
    const byCategory: Record<string, number> = {}
    const bySeverity: Record<string, number> = {}

    rules.forEach(rule => {
      byCategory[rule.category] = (byCategory[rule.category] || 0) + 1
      bySeverity[rule.severity] = (bySeverity[rule.severity] || 0) + 1
    })

    return {
      total: this.getRuleCount(),
      enabled: this.getEnabledRuleCount(),
      disabled: this.getDisabledRuleCount(),
      byCategory: byCategory as Record<CWECategory, number>,
      bySeverity: bySeverity as Record<Severity, number>,
    }
  }

  /**
   * Converts code index to line/column location
   */
  private getLocationFromIndex(code: string, index: number): CodeLocation {
    const beforeMatch = code.substring(0, index)
    const lines = beforeMatch.split('\n')
    const line = lines.length
    const column = lines[lines.length - 1].length + 1

    return { line, column }
  }

  /**
   * Gets evidence snippet around a line
   */
  private getEvidenceSnippet(lines: string[], lineNumber: number): string {
    const startLine = Math.max(0, lineNumber - 2)
    const endLine = Math.min(lines.length, lineNumber + 1)
    return lines.slice(startLine, endLine).join('\n')
  }

  /**
   * Escapes special regex characters
   */
  private escapeRegex(str: string): string {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  }

  /**
   * Exports all rules as JSON
   */
  exportRules(): string {
    const rulesArray = Array.from(this.rules.values()).map(rule => ({
      ...rule,
      patterns: rule.patterns.map(p => p.source),
    }))
    return JSON.stringify(rulesArray, null, 2)
  }

  /**
   * Imports rules from JSON
   */
  importRules(json: string): void {
    try {
      const rulesArray = JSON.parse(json)
      rulesArray.forEach((ruleData: CWERule & { patterns: string[] }) => {
        const rule: CWERule = {
          ...ruleData,
          patterns: ruleData.patterns.map(p => new RegExp(p, 'gi')),
        }
        this.addRule(rule)
      })
    } catch (error) {
      throw new Error(`Failed to import rules: ${error}`)
    }
  }
}
