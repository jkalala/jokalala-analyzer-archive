/**
 * CWE-Specific Prompt Templates for LLM Analysis
 *
 * This module provides tailored prompts for each of the 25 supported CWE categories,
 * including category-specific detection patterns, true positive examples, false positive
 * patterns, and remediation guidance.
 *
 * Each prompt template is optimized for:
 * - Accurate vulnerability detection
 * - Reduced false positives
 * - Context-aware analysis
 * - Multi-language support
 * - CVE RAG integration
 */

export interface CWEPromptTemplate {
  cweId: string
  category: string
  description: string
  detectionGuidance: string
  truePositivePatterns: string[]
  falsePositivePatterns: string[]
  languageSpecific: Record<string, string>
  severityGuidelines: string
  confidenceGuidelines: string
  remediationGuidance: string
}

/**
 * Memory Corruption CWE Prompts (8 categories)
 */
const MEMORY_CORRUPTION_PROMPTS: Record<string, CWEPromptTemplate> = {
  'CWE-120': {
    cweId: 'CWE-120',
    category: 'Buffer Copy without Checking Size',
    description: 'Copying data to a buffer without verifying that the size of the data fits within the buffer',
    detectionGuidance: `
Look for unsafe buffer operations that don't validate input size:
- strcpy, strcat, sprintf, gets in C/C++
- Unbound array access without length checks
- Fixed-size buffer with variable-length input
- Missing bounds checking before copy operations
`,
    truePositivePatterns: [
      'strcpy(dest, user_input) without strlen check',
      'sprintf(buffer, "%s", untrusted_data) without size limit',
      'memcpy without checking source/dest sizes',
      'gets(buffer) - always unsafe',
    ],
    falsePositivePatterns: [
      'strncpy with explicit size limit',
      'snprintf with buffer size parameter',
      'Size validated before copy: if (strlen(src) < BUFSIZE) strcpy(...)',
      'Safe string classes (std::string, QString)',
    ],
    languageSpecific: {
      c: 'Check for strcpy, strcat, sprintf, gets. Recommend strncpy, strncat, snprintf, fgets',
      cpp: 'Check for C-style string functions. Recommend std::string, SafeInt',
      python: 'Rare - check for ctypes, struct.pack with fixed buffers',
      java: 'Check for JNI native code, ByteBuffer operations',
      rust: 'Check for unsafe blocks, raw pointers, std::ptr::copy',
    },
    severityGuidelines: `
CRITICAL: User-controlled input directly copied to fixed buffer
HIGH: Indirect user input without validation
MEDIUM: Internal data with potential size issues
LOW: Well-constrained scenarios with defense-in-depth
`,
    confidenceGuidelines: `
90-100: Clear unsafe function (gets, strcpy) with untrusted input
70-89: Unsafe function with input path unclear
50-69: Potentially unsafe but mitigations may exist
30-49: Safe alternatives used or size validation present
0-29: False positive - safe string handling detected
`,
    remediationGuidance: `
C: Use strncpy, strncat, snprintf instead of strcpy, strcat, sprintf
C++: Use std::string instead of char arrays
Python: Use bytearray with size limits
Java: Validate array bounds, use ArrayList
Rust: Use Vec<u8> or String instead of raw buffers
`,
  },

  'CWE-122': {
    cweId: 'CWE-122',
    category: 'Heap-based Buffer Overflow',
    description: 'Buffer overflow in dynamically allocated memory',
    detectionGuidance: `
Look for heap buffer overflows:
- malloc/new without size validation
- Writing beyond allocated heap buffer
- Integer overflow in allocation size
- Reallocation issues
`,
    truePositivePatterns: [
      'malloc(user_size) without size validation',
      'ptr[i] where i > allocated_size',
      'realloc without checking return value',
      'new char[size] with unchecked size',
    ],
    falsePositivePatterns: [
      'Size validated: if (size > MAX_SIZE) return',
      'Vector/ArrayList with automatic resizing',
      'Smart pointers with bounds checking',
      'Allocator wrappers with size limits',
    ],
    languageSpecific: {
      c: 'Check malloc, calloc, realloc. Validate sizes against MAX_SIZE',
      cpp: 'Check new, vector::reserve. Recommend smart pointers',
      java: 'Check ArrayList initial capacity, ByteBuffer.allocate',
      rust: 'Check Vec::with_capacity, unsafe heap operations',
    },
    severityGuidelines: `
CRITICAL: User-controlled allocation size without validation
HIGH: Large allocations with potential overflow
MEDIUM: Allocations with indirect size control
LOW: Fixed-size allocations with defense-in-depth
`,
    confidenceGuidelines: `
90-100: malloc(user_input) without any validation
70-89: Heap allocation with suspicious size calculation
50-69: Allocation size may overflow but unclear
30-49: Size validation exists but may be insufficient
0-29: Safe allocation patterns detected
`,
    remediationGuidance: `
Always validate allocation sizes:
1. Check size < MAX_SIZE before allocation
2. Check for integer overflow: if (size * count < size) fail
3. Use calloc instead of malloc for initialization
4. Check allocation return value for NULL
5. Use smart pointers (C++) or managed memory (Java, Rust)
`,
  },

  'CWE-787': {
    cweId: 'CWE-787',
    category: 'Out-of-bounds Write',
    description: 'Writing data past the end or before the beginning of a buffer',
    detectionGuidance: `
Look for writes beyond buffer boundaries:
- Array index out of bounds
- Pointer arithmetic errors
- Off-by-one errors in loops
- Negative indices
`,
    truePositivePatterns: [
      'arr[i] where i not validated against arr.length',
      'ptr++ in loop without end check',
      'for(i=0; i<=size; i++) arr[i] = x (off-by-one)',
      'arr[user_input] without bounds check',
    ],
    falsePositivePatterns: [
      'if (i < arr.length) arr[i] = x',
      'arr.at(i) with exception handling (C++)',
      'Python/Java automatic bounds checking',
      'Rust slice bounds checking',
    ],
    languageSpecific: {
      c: 'Check array indices, pointer arithmetic, loop bounds',
      cpp: 'Check std::vector[], recommend at() for bounds checking',
      python: 'Rare - check list[i] with large indices',
      java: 'Check array[i], recommend ArrayList with validation',
      rust: 'Check unsafe blocks, get_unchecked calls',
    },
    severityGuidelines: `
CRITICAL: User-controlled index without validation
HIGH: Loop with potential off-by-one error
MEDIUM: Indirect index with unclear bounds
LOW: Defensive checks present
`,
    confidenceGuidelines: `
90-100: arr[user_input] with no bounds check
70-89: Loop with suspicious bounds (<=size instead of <size)
50-69: Index validation unclear
30-49: Bounds checking exists
0-29: Language/library provides automatic bounds checking
`,
    remediationGuidance: `
1. Always validate indices: if (i >= 0 && i < size)
2. Use safe accessors: vector.at(i) in C++
3. Prefer bounds-checked containers
4. Add assertions: assert(i >= 0 && i < size)
5. Use iterators instead of manual indexing
`,
  },

  'CWE-125': {
    cweId: 'CWE-125',
    category: 'Out-of-bounds Read',
    description: 'Reading data past the end or before the beginning of a buffer',
    detectionGuidance: `
Similar to CWE-787 but for reads. Look for:
- Reading beyond array bounds
- Unvalidated array access for reading
- Pointer dereferences beyond allocated memory
- Off-by-one errors in read loops
`,
    truePositivePatterns: [
      'value = arr[i] where i >= arr.length',
      'while (*ptr) ptr++ without end pointer',
      'memcpy(dest, src, size) where size > src_size',
      'Unvalidated string length operations',
    ],
    falsePositivePatterns: [
      'Bounds check before read',
      'Safe string length functions (strnlen)',
      'Container size() checks',
      'Iterator-based access',
    ],
    languageSpecific: {
      c: 'Check array reads, strlen, memcpy source size',
      cpp: 'Check operator[], recommend at() with exceptions',
      python: 'Check list access with indices',
      java: 'ArrayIndexOutOfBoundsException prevents exploitation',
      rust: 'Check unsafe get_unchecked usage',
    },
    severityGuidelines: `
CRITICAL: Information disclosure from unvalidated read
HIGH: Memory read with user-controlled index
MEDIUM: Potential read overflow in loops
LOW: Reads with validation
`,
    confidenceGuidelines: `
90-100: Direct unvalidated read: value = arr[user_index]
70-89: Loop reading potentially beyond bounds
50-69: Read size calculation unclear
30-49: Size validation present
0-29: Safe read patterns or bounds-checked language
`,
    remediationGuidance: `
1. Validate read indices before access
2. Check string lengths before operations
3. Use safe functions: strnlen, strncmp
4. Validate memcpy/memcmp sizes
5. Use std::string or std::vector for automatic bounds
`,
  },

  'CWE-416': {
    cweId: 'CWE-416',
    category: 'Use After Free',
    description: 'Accessing memory after it has been freed',
    detectionGuidance: `
Look for use-after-free vulnerabilities:
- Pointer/reference used after free/delete
- Double free scenarios
- Dangling pointers
- Access to freed objects
`,
    truePositivePatterns: [
      'free(ptr); ... *ptr = x',
      'delete obj; ... obj->method()',
      'Container erase while iterating',
      'Return reference to local/freed object',
    ],
    falsePositivePatterns: [
      'ptr set to NULL after free',
      'Smart pointers (shared_ptr, unique_ptr)',
      'Scoped resources (RAII)',
      'Garbage collected languages (Java, Python, C#)',
    ],
    languageSpecific: {
      c: 'Check free() followed by pointer usage',
      cpp: 'Check delete/free, recommend smart pointers',
      python: 'N/A - garbage collected',
      java: 'N/A - garbage collected',
      rust: 'Borrow checker prevents this at compile time',
    },
    severityGuidelines: `
CRITICAL: Use-after-free with user-controlled data
HIGH: UAF in predictable scenarios
MEDIUM: UAF in complex control flow
LOW: UAF in error paths only
`,
    confidenceGuidelines: `
90-100: Clear free() then usage pattern
70-89: Potential UAF in complex flow
50-69: Unclear lifetime management
30-49: RAII or smart pointers used
0-29: Garbage collected or Rust borrow checker
`,
    remediationGuidance: `
1. Set pointers to NULL after free
2. Use smart pointers (C++ unique_ptr/shared_ptr)
3. Implement RAII for resource management
4. Avoid raw pointers for owned resources
5. Use std::vector, std::string for automatic cleanup
`,
  },

  'CWE-415': {
    cweId: 'CWE-415',
    category: 'Double Free',
    description: 'Calling free() twice on the same memory address',
    detectionGuidance: `
Look for double-free vulnerabilities:
- free/delete called twice on same pointer
- Multiple paths freeing same resource
- Freed pointer not set to NULL
- Cleanup functions called multiple times
`,
    truePositivePatterns: [
      'free(ptr); ... free(ptr)',
      'Destructor called multiple times',
      'Error path frees already-freed pointer',
      'Copy without deep copy, both copies freed',
    ],
    falsePositivePatterns: [
      'if (ptr) { free(ptr); ptr = NULL; }',
      'Smart pointers with proper ownership',
      'RAII with copy/move semantics',
      'Garbage collected languages',
    ],
    languageSpecific: {
      c: 'Check multiple free() calls, recommend ptr = NULL',
      cpp: 'Check delete, recommend smart pointers',
      python: 'N/A - garbage collected',
      java: 'N/A - garbage collected',
      rust: 'Prevented by ownership system',
    },
    severityGuidelines: `
CRITICAL: Exploitable double-free
HIGH: Double-free in normal execution path
MEDIUM: Double-free in error handling
LOW: Double-free in rare edge cases
`,
    confidenceGuidelines: `
90-100: Clear double free pattern
70-89: Multiple free paths to same pointer
50-69: Complex control flow, unclear
30-49: Null checks or smart pointers
0-29: Safe memory management (GC, RAII, Rust)
`,
    remediationGuidance: `
1. Set freed pointers to NULL immediately
2. Use if (ptr) { free(ptr); ptr = NULL; } pattern
3. Use smart pointers with clear ownership
4. Implement proper copy/move constructors
5. Avoid manual memory management when possible
`,
  },

  'CWE-401': {
    cweId: 'CWE-401',
    category: 'Memory Leak',
    description: 'Failure to release memory after use, leading to resource exhaustion',
    detectionGuidance: `
Look for memory leaks:
- malloc/new without corresponding free/delete
- Early returns skipping cleanup
- Exceptions bypassing cleanup
- Lost pointers to allocated memory
`,
    truePositivePatterns: [
      'malloc() without matching free()',
      'new without delete in all paths',
      'return before cleanup code',
      'Exception thrown before free()',
    ],
    falsePositivePatterns: [
      'Smart pointers (automatic cleanup)',
      'RAII pattern (cleanup in destructor)',
      'try-finally with cleanup',
      'Garbage collected languages',
    ],
    languageSpecific: {
      c: 'Track malloc/free pairs across all code paths',
      cpp: 'Check for new without delete, recommend RAII',
      java: 'Track resource objects (files, sockets), recommend try-with-resources',
      python: 'Check file handles, use "with" statement',
      rust: 'Rare - check unsafe blocks, recommend Drop trait',
    },
    severityGuidelines: `
CRITICAL: Leak in frequently called code
HIGH: Leak grows with user requests
MEDIUM: Leak in occasional code paths
LOW: Small one-time leak
`,
    confidenceGuidelines: `
90-100: Clear alloc without free in any path
70-89: Missing free in error paths
50-69: Complex flow, unclear ownership
30-49: RAII/smart pointers used
0-29: Automatic memory management (GC)
`,
    remediationGuidance: `
1. Use RAII: allocate in constructor, free in destructor
2. Use smart pointers (unique_ptr, shared_ptr)
3. Ensure cleanup in all code paths (success, error, exception)
4. Use try-finally for guaranteed cleanup
5. Use stack allocation when possible
`,
  },

  'CWE-476': {
    cweId: 'CWE-476',
    category: 'NULL Pointer Dereference',
    description: 'Dereferencing a null pointer causing a crash',
    detectionGuidance: `
Look for null pointer dereferences:
- Pointer used without null check
- Function returns NULL, not checked
- Optional values accessed without check
- Uninitialized pointers
`,
    truePositivePatterns: [
      'ptr = malloc(size); ptr->field = x (no null check)',
      'obj = find(); obj.method() (may return null)',
      'Dereferencing without checking return value',
      'Uninitialized pointer dereference',
    ],
    falsePositivePatterns: [
      'if (ptr == NULL) return; ... ptr->field',
      'assert(ptr != NULL)',
      'Languages with no null (Rust Option<T>)',
      'Non-nullable types (Kotlin, Swift)',
    ],
    languageSpecific: {
      c: 'Check malloc return, pointer parameters',
      cpp: 'Check new (nothrow), pointers, recommend references',
      java: 'Check null returns, recommend Optional<T>',
      python: 'Check None returns before attribute access',
      rust: 'Use Option<T>, prevent null at type system level',
    },
    severityGuidelines: `
CRITICAL: Attacker-controlled null dereference
HIGH: Null deref in normal execution
MEDIUM: Null deref in error paths
LOW: Null deref causes safe crash only
`,
    confidenceGuidelines: `
90-100: Direct dereference without null check
70-89: Function may return null, not checked
50-69: Unclear if null possible
30-49: Null check exists
0-29: Type system prevents null (Rust, non-nullable types)
`,
    remediationGuidance: `
1. Always check pointers: if (ptr == NULL) return ERROR
2. Check function return values before use
3. Use non-nullable types when possible
4. Use Option<T> in Rust, Optional<T> in Java
5. Initialize pointers to NULL, never use uninitialized
`,
  },
}

/**
 * Injection Vulnerability CWE Prompts (7 categories)
 */
const INJECTION_PROMPTS: Record<string, CWEPromptTemplate> = {
  'CWE-89': {
    cweId: 'CWE-89',
    category: 'SQL Injection',
    description: 'Improper neutralization of special elements in SQL commands',
    detectionGuidance: `
Look for SQL injection vulnerabilities:
- String concatenation in SQL queries
- Unsanitized user input in queries
- Dynamic SQL without parameterization
- ORM misuse allowing injection
`,
    truePositivePatterns: [
      'query = "SELECT * FROM users WHERE id=" + user_id',
      'execute("DELETE FROM " + table_name)',
      'String interpolation in SQL: f"SELECT * FROM {table}"',
      'ORM raw queries with user input',
    ],
    falsePositivePatterns: [
      'Parameterized queries: cursor.execute("SELECT * FROM users WHERE id=?", [id])',
      'ORM query builders: User.where(id: user_id)',
      'Prepared statements',
      'Input validated against whitelist',
    ],
    languageSpecific: {
      python: 'Check string formatting in SQL. Recommend parameterized queries',
      javascript: 'Check template literals in queries. Recommend prepared statements',
      java: 'Check Statement, recommend PreparedStatement',
      php: 'Check mysqli_query concatenation, recommend PDO prepared statements',
      ruby: 'Check ActiveRecord where with interpolation',
    },
    severityGuidelines: `
CRITICAL: Direct user input in admin/auth queries
HIGH: User input in data queries
MEDIUM: Indirect user input
LOW: Whitelisted input only
`,
    confidenceGuidelines: `
90-100: Clear string concatenation: "SELECT * FROM users WHERE name='" + input + "'"
70-89: String interpolation or formatting in SQL
50-69: ORM usage but may be vulnerable
30-49: Parameterized but implementation unclear
0-29: Proper parameterized queries or ORM with safe API
`,
    remediationGuidance: `
Python: Use parameterized queries: cursor.execute("SELECT * FROM users WHERE id=?", (user_id,))
JavaScript: Use prepared statements: conn.execute("SELECT * WHERE id=?", [id])
Java: Use PreparedStatement instead of Statement
PHP: Use PDO prepared statements with bindParam()
Ruby: Use ActiveRecord safe query methods: User.where(id: user_id)
`,
  },

  'CWE-78': {
    cweId: 'CWE-78',
    category: 'OS Command Injection',
    description: 'Improper neutralization of special elements in OS commands',
    detectionGuidance: `
Look for command injection vulnerabilities:
- User input in shell commands
- String concatenation in exec/system calls
- Unsafe shell invocation
- Command parameters not escaped
`,
    truePositivePatterns: [
      'os.system("ping " + user_input)',
      'exec("convert " + filename + " output.pdf")',
      'shell=True with user input in Python subprocess',
      'Runtime.exec with string concatenation',
    ],
    falsePositivePatterns: [
      'subprocess.run(["ping", validated_host], shell=False)',
      'Command whitelist validation',
      'exec with hardcoded commands only',
      'Input sanitized with shlex.quote()',
    ],
    languageSpecific: {
      python: 'Check os.system, subprocess with shell=True. Recommend subprocess.run with list',
      javascript: 'Check child_process.exec. Recommend execFile with array args',
      java: 'Check Runtime.exec with string. Recommend ProcessBuilder',
      php: 'Check exec, system, shell_exec. Use escapeshellarg()',
      ruby: 'Check backticks, system(). Recommend Open3.capture3',
    },
    severityGuidelines: `
CRITICAL: Direct user input in shell commands
HIGH: User input in command arguments
MEDIUM: Filtered but potentially bypassable
LOW: Hardcoded commands only
`,
    confidenceGuidelines: `
90-100: exec("command " + user_input) with no sanitization
70-89: String formatting/concatenation in shell commands
50-69: User input present but sanitization unclear
30-49: Input sanitized or validated
0-29: Safe API (array args, no shell) or hardcoded only
`,
    remediationGuidance: `
Python: Use subprocess.run(["cmd", arg], shell=False) with array
JavaScript: Use execFile(cmd, [args]) instead of exec()
Java: Use ProcessBuilder instead of Runtime.exec(String)
PHP: Use escapeshellarg() on all user inputs
Ruby: Use Open3 with array arguments
NEVER use shell=True or shell invocation with user input
`,
  },

  'CWE-79': {
    cweId: 'CWE-79',
    category: 'Cross-Site Scripting (XSS)',
    description: 'Improper neutralization of input during web page generation',
    detectionGuidance: `
Look for XSS vulnerabilities:
- Unescaped user input in HTML
- innerHTML with user data
- Unsafe URL parameters in DOM
- Missing Content-Security-Policy
`,
    truePositivePatterns: [
      'document.innerHTML = user_input',
      'echo $user_input without htmlspecialchars()',
      'v-html with user data in Vue.js',
      'dangerouslySetInnerHTML in React',
    ],
    falsePositivePatterns: [
      'Escaped output: htmlspecialchars($input)',
      'Framework auto-escaping: {{ user_input }} in templates',
      'textContent instead of innerHTML',
      'DOMPurify.sanitize(input)',
    ],
    languageSpecific: {
      javascript: 'Check innerHTML, insertAdjacentHTML. Use textContent or DOMPurify',
      php: 'Check echo without htmlspecialchars(). Use htmlspecialchars() with ENT_QUOTES',
      python: 'Check template rendering. Django/Flask auto-escape',
      ruby: 'Check ERB <%= %>. Rails auto-escapes unless raw/html_safe',
      java: 'Check JSP without escaping. Use JSTL <c:out> or OWASP encoder',
    },
    severityGuidelines: `
CRITICAL: Stored XSS in admin panel
HIGH: Reflected XSS with easy exploitation
MEDIUM: DOM-based XSS requiring specific conditions
LOW: XSS in low-impact contexts with CSP
`,
    confidenceGuidelines: `
90-100: Direct unescaped output: innerHTML = user_input
70-89: Template without escaping or dangerous APIs
50-69: Framework used but escaping unclear
30-49: Auto-escaping or sanitization present
0-29: Safe APIs (textContent) or proper escaping
`,
    remediationGuidance: `
JavaScript: Use textContent, never innerHTML. If HTML needed, use DOMPurify
PHP: Always use htmlspecialchars($data, ENT_QUOTES, 'UTF-8')
Python: Use auto-escaping templates (Jinja2, Django)
React: Avoid dangerouslySetInnerHTML, use text children
Implement Content-Security-Policy header
`,
  },

  'CWE-22': {
    cweId: 'CWE-22',
    category: 'Path Traversal',
    description: 'Improper limitation of pathname to restricted directory',
    detectionGuidance: `
Look for path traversal vulnerabilities:
- User input in file paths
- Missing path validation
- Insufficient path canonicalization
- Directory traversal sequences (../)
`,
    truePositivePatterns: [
      'open("/uploads/" + filename) without validation',
      'File access with unsanitized user input',
      'Path concatenation: dir + "/" + user_file',
      'res.sendFile(req.params.filename)',
    ],
    falsePositivePatterns: [
      'Path validated: if ".." in path: reject',
      'os.path.realpath() and check within directory',
      'Whitelist of allowed files',
      'path.join with validation against base directory',
    ],
    languageSpecific: {
      python: 'Check open(), os.path.join. Use os.path.realpath() and validate',
      javascript: 'Check fs.readFile, path.join. Validate with path.resolve()',
      java: 'Check File() constructor. Use Path.normalize() and validate',
      php: 'Check file_get_contents, include. Use realpath() and validate',
      ruby: 'Check File.open. Use File.expand_path and validate',
    },
    severityGuidelines: `
CRITICAL: Can read /etc/passwd or sensitive files
HIGH: Can read application files
MEDIUM: Can read user files only
LOW: Read access to non-sensitive files
`,
    confidenceGuidelines: `
90-100: Direct user input in path: open("/files/" + user_input)
70-89: Path concatenation without validation
50-69: Validation present but may be bypassable
30-49: Canonicalization and validation
0-29: Whitelist or filesystem jail
`,
    remediationGuidance: `
1. Validate: Reject paths containing .. or absolute paths
2. Canonicalize: Use realpath/resolve and verify within allowed directory
3. Whitelist: Map user input to predefined safe paths
4. Sandbox: Use chroot or containerization
5. Never trust user input for file paths
Python: resolved = os.path.realpath(user_path); if not resolved.startswith(base_dir): reject
`,
  },

  'CWE-94': {
    cweId: 'CWE-94',
    category: 'Code Injection',
    description: 'Improper control of generation of code (eval injection)',
    detectionGuidance: `
Look for code injection vulnerabilities:
- eval() with user input
- exec() with user-controlled code
- Function() constructor with user data
- Dynamic code generation
`,
    truePositivePatterns: [
      'eval(user_input)',
      'exec("result = " + user_formula)',
      'Function("return " + user_code)()',
      'compile() with user input',
    ],
    falsePositivePatterns: [
      'eval() with hardcoded/validated expressions',
      'Safe expression evaluators (ast.literal_eval)',
      'Sandboxed evaluation environments',
      'Input strictly validated against whitelist',
    ],
    languageSpecific: {
      python: 'Check eval, exec, compile. Use ast.literal_eval for data',
      javascript: 'Check eval, Function constructor. Avoid or use strict CSP',
      php: 'Check eval. Never use with user input',
      ruby: 'Check eval, instance_eval. Use safer alternatives',
      java: 'Check reflection, script engines. Validate carefully',
    },
    severityGuidelines: `
CRITICAL: Direct eval of user input
HIGH: User input in code generation
MEDIUM: Filtered input in eval
LOW: Hardcoded eval only
`,
    confidenceGuidelines: `
90-100: eval(user_input) directly
70-89: User input in dynamic code generation
50-69: Validation present but unclear
30-49: Sandboxed or strict whitelist
0-29: ast.literal_eval or no dynamic code
`,
    remediationGuidance: `
NEVER use eval() with user input
Python: Use ast.literal_eval() for literal data evaluation
JavaScript: Avoid eval, use JSON.parse for data, Function constructor for code with strict validation
PHP: Never use eval()
Use configuration files instead of code evaluation
Implement strict whitelisting if dynamic code unavoidable
`,
  },

  'CWE-611': {
    cweId: 'CWE-611',
    category: 'XML External Entity (XXE)',
    description: 'Improper restriction of XML external entity references',
    detectionGuidance: `
Look for XXE vulnerabilities:
- XML parsing with external entities enabled
- Unvalidated XML from users
- DTD processing enabled
- Missing security features in XML parser
`,
    truePositivePatterns: [
      'XMLParser with resolve_entities=True',
      'DocumentBuilder without disabling external entities',
      'lxml.etree without proper configuration',
      'XML parsing with default insecure settings',
    ],
    falsePositivePatterns: [
      'External entities disabled: parser.setFeature(FEATURE_EXTERNAL_ENTITIES, false)',
      'lxml with resolve_entities=False',
      'defusedxml library',
      'Parsing only trusted XML',
    ],
    languageSpecific: {
      python: 'Check lxml, xml.etree. Use defusedxml',
      java: 'Check DocumentBuilder. Disable external entities',
      php: 'Check simplexml, DOMDocument. Disable LIBXML_NOENT',
      javascript: 'Check libxmljs, xml2js. Disable external entities',
      csharp: 'Check XmlReader. Set DtdProcessing = DtdProcessing.Prohibit',
    },
    severityGuidelines: `
CRITICAL: XXE leading to SSRF or file disclosure
HIGH: XXE with file read access
MEDIUM: XXE with limited exploitation
LOW: XXE parsing trusted XML only
`,
    confidenceGuidelines: `
90-100: XML parser with default (insecure) settings
70-89: Parser configuration unclear
50-69: Some hardening but may be incomplete
30-49: External entities explicitly disabled
0-29: defusedxml or equivalent secure library
`,
    remediationGuidance: `
Python: Use defusedxml instead of xml.etree or lxml
Java: Disable external entities:
  factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
  factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
PHP: libxml_disable_entity_loader(true);
Always disable DTD processing and external entities
`,
  },

  'CWE-90': {
    cweId: 'CWE-90',
    category: 'LDAP Injection',
    description: 'Improper neutralization of special elements in LDAP queries',
    detectionGuidance: `
Look for LDAP injection vulnerabilities:
- User input in LDAP filters
- Unescaped special characters in queries
- String concatenation in LDAP searches
- Missing input validation
`,
    truePositivePatterns: [
      'filter = "(uid=" + username + ")"',
      'LDAP search with string concatenation',
      'Unescaped special chars: *, ), (, \\, /',
      'User input directly in DN',
    ],
    falsePositivePatterns: [
      'Escaped input: ldap.filter.escape_filter_chars()',
      'Parameterized LDAP queries',
      'Whitelist validation of input',
      'Framework with auto-escaping',
    ],
    languageSpecific: {
      python: 'Check ldap filter strings. Use ldap.filter.escape_filter_chars()',
      java: 'Check LdapContext.search. Escape special characters',
      php: 'Check ldap_search. Use ldap_escape()',
      javascript: 'Check ldapjs. Escape filter components',
    },
    severityGuidelines: `
CRITICAL: LDAP injection in authentication
HIGH: LDAP injection in authorization
MEDIUM: Information disclosure via LDAP
LOW: LDAP queries with trusted input
`,
    confidenceGuidelines: `
90-100: Direct concatenation: "(uid=" + input + ")"
70-89: String formatting in LDAP filter
50-69: Escaping unclear
30-49: Escaping function used
0-29: Parameterized queries or whitelist
`,
    remediationGuidance: `
1. Escape all user input for LDAP filters
2. Use LDAP escaping functions (ldap.filter.escape_filter_chars)
3. Validate input against expected format
4. Use parameterized queries when available
5. Implement least privilege for LDAP account
Python: from ldap.filter import escape_filter_chars; filter = f"(uid={escape_filter_chars(username)})"
`,
  },
}

/**
 * ===================================================================
 * CRYPTOGRAPHY VULNERABILITIES (2)
 * ===================================================================
 */
const CRYPTOGRAPHY_PROMPTS: Record<string, CWEPromptTemplate> = {
  'CWE-327': {
    cweId: 'CWE-327',
    category: 'Use of Broken or Risky Cryptographic Algorithm',
    description: 'Use of weak, deprecated, or broken cryptographic algorithms',
    detectionGuidance: `
Look for usage of cryptographically weak algorithms:
- MD5, SHA-1 for security purposes (not just checksums)
- DES, 3DES, RC4 encryption algorithms
- ECB mode for block ciphers
- Weak key sizes (RSA < 2048 bits, AES < 128 bits)
- Deprecated cryptographic libraries
- Custom/homebrew cryptography implementations
`,
    truePositivePatterns: [
      'MD5 for password hashing: md5(password)',
      'SHA-1 for signatures: hashlib.sha1(data)',
      'DES encryption: Cipher("DES", key)',
      'ECB mode: AES.new(key, AES.MODE_ECB)',
      'Weak RSA key: RSA.generate(1024)',
      'Homebrew encryption: custom_encrypt(data)',
    ],
    falsePositivePatterns: [
      'MD5/SHA-1 for non-security checksums (file integrity, ETags)',
      'SHA-256, SHA-384, SHA-512 for hashing',
      'AES-GCM, AES-CBC with proper IV',
      'RSA >= 2048 bits',
      'bcrypt, scrypt, Argon2 for passwords',
      'Established crypto libraries (NaCl, libsodium)',
    ],
    languageSpecific: {
      python: 'Check hashlib.md5/sha1 (recommend SHA-256+). Check PyCrypto/Crypto.Cipher for DES/3DES (recommend AES-GCM)',
      javascript: 'Check crypto.createHash("md5") (recommend SHA-256). Check crypto.createCipheriv with DES/ECB (recommend AES-GCM)',
      java: 'Check MessageDigest.getInstance("MD5") (recommend SHA-256). Check Cipher.getInstance("DES/ECB") (recommend AES/GCM)',
      csharp: 'Check MD5CryptoServiceProvider (recommend SHA256). Check DESCryptoServiceProvider (recommend AesCryptoServiceProvider)',
      php: 'Check md5() for passwords (recommend password_hash with bcrypt). Check mcrypt_encrypt with DES (recommend openssl_encrypt with AES-GCM)',
      ruby: 'Check Digest::MD5 for passwords (recommend BCrypt). Check OpenSSL::Cipher.new("DES") (recommend AES-256-GCM)',
      go: 'Check md5.New() for security (recommend SHA-256). Check des.NewCipher (recommend AES)',
    },
    severityGuidelines: `
CRITICAL: Weak algorithm for authentication/encryption (MD5 passwords, DES encryption)
HIGH: Weak algorithm for signatures/tokens (SHA-1 JWT)
MEDIUM: Deprecated algorithm with mitigations (3DES with key rotation)
LOW: Weak algorithm for non-security purposes (MD5 checksums)
`,
    confidenceGuidelines: `
90-100: Clear usage: md5(password), DES encryption, ECB mode
70-89: Weak key size or deprecated algorithm
50-69: Algorithm used but context unclear
30-49: May be used for non-security purposes
0-29: Strong algorithm (SHA-256+, AES-GCM, RSA 2048+)
`,
    remediationGuidance: `
Password Hashing:
- Python: from passlib.hash import bcrypt; bcrypt.hash(password)
- JavaScript: const bcrypt = require('bcrypt'); await bcrypt.hash(password, 10)
- PHP: password_hash($password, PASSWORD_BCRYPT)

Encryption:
- Python: from cryptography.fernet import Fernet; cipher = Fernet(key)
- JavaScript: crypto.createCipheriv('aes-256-gcm', key, iv)
- Java: Cipher.getInstance("AES/GCM/NoPadding")

Hashing/Signatures:
- Replace MD5/SHA-1 with SHA-256 or SHA-512
- For digital signatures, use RSA >= 2048 bits or ECDSA P-256+

Key Sizes:
- RSA: Minimum 2048 bits (4096 recommended)
- AES: Minimum 128 bits (256 recommended)
- Elliptic Curve: P-256 or higher
`,
  },

  'CWE-798': {
    cweId: 'CWE-798',
    category: 'Use of Hard-coded Credentials',
    description: 'Hard-coded passwords, API keys, or cryptographic keys in source code',
    detectionGuidance: `
Look for hard-coded credentials:
- String literals assigned to password/key variables
- Hard-coded API keys, tokens, secrets
- Embedded database credentials
- Hard-coded encryption keys
- AWS/GCP/Azure access keys in code
- JWT secrets, OAuth tokens
`,
    truePositivePatterns: [
      'password = "admin123"',
      'API_KEY = "sk-1234567890abcdef"',
      'const token = "ghp_xxxxxxxxxxxx"',
      'db_conn = "postgresql://user:pass123@localhost"',
      'encryption_key = "00112233445566778899aabbccddeeff"',
      'AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"',
    ],
    falsePositivePatterns: [
      'password = os.getenv("DB_PASSWORD")',
      'const apiKey = process.env.API_KEY',
      'password = "" // empty default',
      'public_key = "..." // Public keys are OK',
      'example_password = "changeme" // Example/placeholder',
      'DEFAULT_SALT = "..." // Non-secret salt for library',
    ],
    languageSpecific: {
      python: 'Check for "password", "secret", "key" variable assignments. Recommend os.getenv() or python-dotenv',
      javascript: 'Check for hardcoded secrets in const/let. Recommend process.env or dotenv package',
      java: 'Check for String password = "...". Recommend System.getenv() or properties files',
      csharp: 'Check for const string Password = "...". Recommend Environment.GetEnvironmentVariable()',
      php: 'Check for $password = "...". Recommend $_ENV or getenv()',
      ruby: 'Check for PASSWORD = "...". Recommend ENV["PASSWORD"]',
      go: 'Check for const password = "...". Recommend os.Getenv()',
    },
    severityGuidelines: `
CRITICAL: Production credentials (database passwords, AWS keys, private keys)
HIGH: API keys, OAuth tokens, JWT secrets
MEDIUM: Development/test credentials that may be reused
LOW: Example/placeholder credentials clearly marked as such
`,
    confidenceGuidelines: `
90-100: Clear hard-coded credential: password = "secret123"
70-89: Suspicious string assigned to credential variable
50-69: May be credential but could be example/default
30-49: Variable name suggests credential but value unclear
0-29: Credential loaded from environment/config file
`,
    remediationGuidance: `
Use Environment Variables:
- Python: import os; password = os.getenv("DB_PASSWORD")
- JavaScript: const apiKey = process.env.API_KEY
- Java: String password = System.getenv("DB_PASSWORD")
- C#: var password = Environment.GetEnvironmentVariable("DB_PASSWORD")
- PHP: $password = getenv("DB_PASSWORD")
- Ruby: password = ENV["DB_PASSWORD"]
- Go: password := os.Getenv("DB_PASSWORD")

Use Configuration Files (NOT checked into source control):
- .env files with .gitignore
- config.json excluded from version control
- Secret management services (AWS Secrets Manager, Azure Key Vault, HashiCorp Vault)

For Development:
- Use .env.example with placeholder values
- Document required environment variables
- Never commit .env files to git
`,
  },
}

/**
 * ===================================================================
 * OTHER CRITICAL VULNERABILITIES (8)
 * ===================================================================
 */
const OTHER_CRITICAL_PROMPTS: Record<string, CWEPromptTemplate> = {
  'CWE-134': {
    cweId: 'CWE-134',
    category: 'Format String Vulnerability',
    description: 'Uncontrolled format string allowing information disclosure or code execution',
    detectionGuidance: `
Look for format string vulnerabilities:
- User input used as format string in printf/sprintf
- User input in logging format strings
- String formatting with untrusted input
- Format string injection in error messages
`,
    truePositivePatterns: [
      'printf(user_input)',
      'sprintf(buffer, user_input)',
      'logger.log(user_message)',
      'String.format(user_input, args)',
      'fmt.Printf(user_input)',
    ],
    falsePositivePatterns: [
      'printf("%s", user_input)',
      'String.format("User: %s", username)',
      'logger.log("Message: %s", user_input)',
      'fmt.Printf("Value: %v", userValue)',
    ],
    languageSpecific: {
      c: 'Check printf/sprintf family. User input should NEVER be format string. Use printf("%s", input)',
      cpp: 'Check printf/std::format. Recommend fmt library or printf("%s", input)',
      python: 'Check % formatting and .format(). Recommend f-strings or explicit formatting',
      java: 'Check String.format(). User input should not be format string',
      go: 'Check fmt.Printf/Sprintf. User input should be argument, not format: fmt.Printf("%s", input)',
      csharp: 'Check String.Format(). User input should not be format string',
    },
    severityGuidelines: `
CRITICAL: User input as format string in C/C++ (memory corruption, code execution)
HIGH: User input as format string in other languages (information disclosure)
MEDIUM: Indirect user input in format string
LOW: User input only in arguments (not format string)
`,
    confidenceGuidelines: `
90-100: Direct usage: printf(user_input)
70-89: User input likely in format string
50-69: Format string usage but input unclear
30-49: Format string with validation
0-29: User input only in arguments: printf("%s", input)
`,
    remediationGuidance: `
C/C++:
- NEVER use user input as format string
- Use: printf("%s", user_input) instead of printf(user_input)
- Validate all format strings are compile-time constants

Python:
- Prefer f-strings: f"User: {username}"
- Or: "User: {}".format(username)
- Avoid: format_str % (user_input,)

Java:
- Use: String.format("User: %s", username)
- Avoid: String.format(userFormatString, args)

General:
- User input should only be format arguments, never the format string itself
- Use parameterized logging/formatting
`,
  },

  'CWE-190': {
    cweId: 'CWE-190',
    category: 'Integer Overflow or Wraparound',
    description: 'Integer overflow leading to unexpected behavior, buffer overflows, or incorrect calculations',
    detectionGuidance: `
Look for integer overflow risks:
- Arithmetic operations without overflow checks
- Integer multiplication before size allocation
- Loop counters that may overflow
- Type conversions losing precision
- Array index calculations that may overflow
`,
    truePositivePatterns: [
      'size_t size = width * height (no check)',
      'int result = a + b (no bounds check)',
      'malloc(count * sizeof(type)) without overflow check',
      'for (int i = 0; i < INT_MAX; i++) i++',
      'uint8_t sum = a + b (may wrap)',
    ],
    falsePositivePatterns: [
      'Checked arithmetic with overflow detection',
      'Using safe math libraries',
      'Operations on small constants (1 + 2)',
      'Size calculations with explicit bounds checks',
      'Languages with automatic overflow detection (Python, Java with exceptions)',
    ],
    languageSpecific: {
      c: 'Check arithmetic before malloc/array access. Recommend overflow checks or safe_math library',
      cpp: 'Check arithmetic operations. Recommend std::numeric_limits and checked operations',
      java: 'Check int/long arithmetic. Java throws ArithmeticException for division, but not overflow. Recommend Math.addExact()',
      csharp: 'Check int/long arithmetic. Recommend checked {} blocks',
      python: 'Python 3 has arbitrary precision integers (low risk). Check C extensions',
      javascript: 'Check Number operations (53-bit precision). Recommend BigInt for large numbers',
      rust: 'Rust panics on overflow in debug mode. Check wrapping_add/saturating_add usage',
    },
    severityGuidelines: `
CRITICAL: Overflow in size calculation for memory allocation
HIGH: Overflow in array index or bounds check
MEDIUM: Overflow in arithmetic affecting security logic
LOW: Overflow in non-security calculations with minimal impact
`,
    confidenceGuidelines: `
90-100: Unchecked arithmetic in size calculation: malloc(a * b)
70-89: Arithmetic operation on untrusted input without bounds
50-69: Arithmetic operation but bounds unclear
30-49: Arithmetic with some validation
0-29: Checked arithmetic or safe math library
`,
    remediationGuidance: `
C:
- Check for overflow before multiplication: if (a > SIZE_MAX / b) return error;
- Use safe functions: calloc() instead of malloc(a * b)
- Use compiler built-ins: __builtin_mul_overflow()

C++:
- Use SafeInt library or boost::safe_numerics
- Check: if (a > std::numeric_limits<size_t>::max() / b) throw;

Java:
- Use Math.addExact(), Math.multiplyExact() (throws on overflow)
- Or manual check: if (a > Integer.MAX_VALUE - b) throw;

C#:
- Use checked {} blocks: checked { int c = a + b; }
- Or Math.Clamp() for bounded operations

Rust:
- Use checked_add(), saturating_add(), or wrapping_add() explicitly
- Default behavior panics in debug mode
`,
  },

  'CWE-191': {
    cweId: 'CWE-191',
    category: 'Integer Underflow',
    description: 'Integer underflow leading to unexpected behavior or buffer overflows',
    detectionGuidance: `
Look for integer underflow risks:
- Subtraction operations without underflow checks
- Unsigned integer decrements that may wrap to large values
- Loop counters decrementing below zero
- Size calculations with subtraction
`,
    truePositivePatterns: [
      'size_t remaining = total - consumed (no check)',
      'unsigned int index = i - 1 (no bounds check)',
      'uint32_t result = a - b (may wrap)',
      'for (unsigned i = n; i >= 0; i--) // infinite loop',
    ],
    falsePositivePatterns: [
      'Checked subtraction with underflow detection',
      'Operations with explicit bounds checks',
      'Signed integers (different behavior)',
      'Subtraction with validation: if (a >= b) result = a - b',
    ],
    languageSpecific: {
      c: 'Check unsigned subtraction. Recommend: if (a < b) handle_error(); result = a - b;',
      cpp: 'Check unsigned arithmetic. Recommend SafeInt or manual checks',
      java: 'Signed integers wrap around. Check for negative results',
      csharp: 'Check uint subtraction. Recommend checked {} blocks',
      rust: 'Check wrapping_sub usage. Recommend checked_sub()',
    },
    severityGuidelines: `
CRITICAL: Underflow in size/bounds calculation leading to buffer overflow
HIGH: Underflow in array index or memory access
MEDIUM: Underflow in security-relevant calculations
LOW: Underflow in non-security calculations
`,
    confidenceGuidelines: `
90-100: Unchecked unsigned subtraction: size_t n = a - b
70-89: Unsigned arithmetic without bounds check
50-69: Subtraction but validation unclear
30-49: Subtraction with some validation
0-29: Checked subtraction or signed integers
`,
    remediationGuidance: `
C/C++:
- Check before subtraction: if (a < b) return error;
- Use signed integers if negative values are OK
- Use SafeInt or boost::safe_numerics

General Pattern:
if (minuend < subtrahend) {
  // Handle error
  return ERROR;
}
result = minuend - subtrahend;

Rust:
- Use checked_sub(): a.checked_sub(b).ok_or(Error)?
- Or saturating_sub(): a.saturating_sub(b) // returns 0 on underflow

Loop Safety:
- Avoid: for (unsigned i = n; i >= 0; i--) // infinite!
- Use: for (unsigned i = n; i > 0; i--) // stops at 1
- Or: for (int i = n; i >= 0; i--) // signed OK
`,
  },

  'CWE-377': {
    cweId: 'CWE-377',
    category: 'Insecure Temporary File',
    description: 'Insecure creation of temporary files leading to race conditions or information disclosure',
    detectionGuidance: `
Look for insecure temporary file creation:
- Predictable temporary file names
- World-readable temporary files
- Temporary files in shared directories without proper permissions
- Race conditions between file creation and usage (TOCTOU)
- Temporary files not cleaned up
`,
    truePositivePatterns: [
      'open("/tmp/tempfile.txt", "w")',
      'File.createTempFile("temp", ".txt") without security',
      'tmpfile = "/tmp/" + username + ".tmp"',
      'temp_path = os.path.join("/tmp", filename)',
    ],
    falsePositivePatterns: [
      'tempfile.NamedTemporaryFile(delete=True, mode=0o600)',
      'Files.createTempFile() with PosixFilePermissions',
      'mkstemp() with mode 0600',
      'Temporary files with random names and proper permissions',
    ],
    languageSpecific: {
      python: 'Check open("/tmp/..."). Recommend tempfile.NamedTemporaryFile(delete=True)',
      java: 'Check File.createTempFile(). Set permissions: Files.setPosixFilePermissions()',
      php: 'Check fopen("/tmp/..."). Recommend tempnam() + proper permissions',
      ruby: 'Check File.open("/tmp/..."). Recommend Tempfile.new with secure permissions',
      c: 'Check fopen("/tmp/..."). Recommend mkstemp() which creates file with mode 0600',
      go: 'Check os.Create("/tmp/..."). Recommend os.CreateTemp() or ioutil.TempFile()',
    },
    severityGuidelines: `
CRITICAL: Predictable temp file in multi-user system with sensitive data
HIGH: World-readable temp file with sensitive information
MEDIUM: Temp file with weak permissions or predictable name
LOW: Temp file properly secured or no sensitive data
`,
    confidenceGuidelines: `
90-100: Hard-coded temp path: open("/tmp/file.txt")
70-89: Temp file in /tmp without secure creation
50-69: Temp file creation but permissions unclear
30-49: Using temp file API but may need permission hardening
0-29: Secure temp file with random name and mode 0600
`,
    remediationGuidance: `
Python:
import tempfile
with tempfile.NamedTemporaryFile(mode='w', delete=True) as f:
    f.write(sensitive_data)
    # File auto-deleted on close, mode 0600

Java:
Path tempFile = Files.createTempFile("prefix", ".tmp");
Files.setPosixFilePermissions(tempFile,
    PosixFilePermissions.fromString("rw-------"));

C:
int fd = mkstemp("/tmp/fileXXXXXX"); // Creates with mode 0600
if (fd == -1) handle_error();

PHP:
$tempfile = tempnam(sys_get_temp_dir(), "prefix");
chmod($tempfile, 0600);

Best Practices:
1. Use OS-provided secure temp file creation APIs
2. Set restrictive permissions (0600 = owner-only read/write)
3. Use random/unpredictable file names
4. Delete temp files when done
5. Avoid shared temp directories for sensitive data
`,
  },

  'CWE-362': {
    cweId: 'CWE-362',
    category: 'Race Condition (TOCTOU)',
    description: 'Time-of-check to time-of-use race conditions',
    detectionGuidance: `
Look for TOCTOU race conditions:
- Check file existence, then open (gap allows attacker to modify)
- Check permissions, then perform operation
- Check-then-act patterns in multi-threaded code
- Non-atomic file operations
- Shared resource access without proper locking
`,
    truePositivePatterns: [
      'if os.path.exists(file): open(file)',
      'if (access(path, R_OK) == 0) fd = open(path)',
      'if (!file.exists()) file.create()',
      'Unsynchronized access to shared variable',
      'Double-checked locking without volatile',
    ],
    falsePositivePatterns: [
      'Atomic file operations: open(path, O_CREAT | O_EXCL)',
      'Proper locking: with lock: check_and_act()',
      'Synchronized methods in Java',
      'Mutex-protected operations',
      'Atomic operations (AtomicInteger, std::atomic)',
    ],
    languageSpecific: {
      python: 'Check os.path.exists() followed by open(). Recommend EAFP with try/except',
      c: 'Check access() followed by open(). Recommend open() with O_CREAT|O_EXCL',
      java: 'Check File.exists() then create(). Recommend Files.createFile() or AtomicFile',
      javascript: 'Check fs.existsSync() then fs.open(). Recommend fs.open() with "wx" flag',
      go: 'Check os.Stat() then os.Open(). Recommend os.OpenFile with O_CREATE|O_EXCL',
    },
    severityGuidelines: `
CRITICAL: TOCTOU in authentication/authorization checks
HIGH: TOCTOU in file access leading to privilege escalation
MEDIUM: TOCTOU in resource allocation
LOW: TOCTOU with minimal security impact
`,
    confidenceGuidelines: `
90-100: Classic TOCTOU: if exists() then open()
70-89: Check-then-act pattern without synchronization
50-69: Potential race but unclear
30-49: Check-then-act with some synchronization
0-29: Atomic operations or proper locking
`,
    remediationGuidance: `
File Operations - Use Atomic APIs:
Python (EAFP - Easier to Ask Forgiveness than Permission):
try:
    with open(path, 'x') as f:  # 'x' = exclusive creation
        f.write(data)
except FileExistsError:
    handle_error()

C - Atomic Open:
int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
if (fd == -1) handle_error();

Java - Atomic File Creation:
try {
    Files.createFile(path);
} catch (FileAlreadyExistsException e) {
    handle_error();
}

Multi-threaded - Use Proper Synchronization:
Python:
with lock:
    if condition:
        modify_state()

Java:
synchronized (object) {
    if (condition) {
        modifyState();
    }
}

Avoid:
- Separate check and action
- Relying on file system state across operations
- Unsynchronized shared state access
`,
  },

  'CWE-676': {
    cweId: 'CWE-676',
    category: 'Use of Potentially Dangerous Function',
    description: 'Use of functions known to be dangerous or deprecated',
    detectionGuidance: `
Look for dangerous function usage:
- Unsafe string functions: strcpy, sprintf, gets, strcat
- Deprecated/unsafe APIs: mktemp, tempnam, getpw
- Functions with known vulnerabilities
- Non-reentrant functions in multi-threaded code
`,
    truePositivePatterns: [
      'strcpy(dest, src)',
      'sprintf(buffer, format, ...)',
      'gets(input)',
      'strcat(dest, src)',
      'scanf("%s", buffer)',
      'mktemp(template)',
      'strtok() in multi-threaded code',
    ],
    falsePositivePatterns: [
      'strncpy(dest, src, sizeof(dest))',
      'snprintf(buffer, size, format, ...)',
      'fgets(buffer, size, stdin)',
      'strncat(dest, src, sizeof(dest) - strlen(dest) - 1)',
      'mkstemp(template)',
      'strtok_r() (reentrant version)',
    ],
    languageSpecific: {
      c: 'Check strcpy/sprintf/gets. Recommend strncpy/snprintf/fgets',
      cpp: 'Check C string functions. Recommend std::string',
      php: 'Check mysql_* functions. Recommend PDO or mysqli',
      python: 'Check eval/exec with user input. Check pickle.loads on untrusted data',
      javascript: 'Check eval() with user input. Check innerHTML with unsanitized content',
    },
    severityGuidelines: `
CRITICAL: Buffer overflow functions (gets, strcpy) with untrusted input
HIGH: Dangerous functions (eval, system) with user input
MEDIUM: Deprecated functions with safer alternatives
LOW: Dangerous function but input validated/trusted
`,
    confidenceGuidelines: `
90-100: Direct usage: strcpy(dest, user_input)
70-89: Dangerous function with potentially untrusted input
50-69: Dangerous function but input source unclear
30-49: Dangerous function with validated input
0-29: Safe alternative used
`,
    remediationGuidance: `
C String Functions:
- strcpy() → strncpy() or strlcpy()
- sprintf() → snprintf()
- strcat() → strncat() or strlcat()
- gets() → fgets()
- scanf("%s") → scanf("%Ns") with width limit

Example:
// Unsafe
strcpy(dest, src);

// Safe
strncpy(dest, src, sizeof(dest) - 1);
dest[sizeof(dest) - 1] = '\0';

Temp Files:
- mktemp() → mkstemp()

Multi-threading:
- strtok() → strtok_r()
- getpw*() → getpw*_r()

Eval/Dynamic Code:
- Avoid eval() with user input entirely
- If necessary, use sandboxing and strict validation
- Prefer safer alternatives (JSON.parse, specific parsers)
`,
  },

  'CWE-457': {
    cweId: 'CWE-457',
    category: 'Use of Uninitialized Variable',
    description: 'Using variables before they are initialized',
    detectionGuidance: `
Look for uninitialized variable usage:
- Variable declared but not initialized
- Conditional initialization that may skip
- Variables used before assignment in all code paths
- Uninitialized struct/array members
- Function return values not checked before use
`,
    truePositivePatterns: [
      'int x; ... if (condition) x = 5; ... use(x)',
      'char buffer[100]; write_to(buffer) // buffer contents undefined',
      'int *ptr; ... *ptr = 10 // ptr not initialized',
      'Local variable used without initialization',
    ],
    falsePositivePatterns: [
      'int x = 0;',
      'int x; x = getValue(); use(x)',
      'char buffer[100] = {0};',
      'Variables initialized in all code paths',
      'Compiler/language guarantees zero-initialization (Go, Rust)',
    ],
    languageSpecific: {
      c: 'Local variables not auto-initialized. Check for usage before assignment',
      cpp: 'Check POD types and arrays. Recommend initialization or constructors',
      java: 'Local variables must be initialized (compiler error), but fields default to 0/null',
      csharp: 'Local variables must be initialized. Check field defaults',
      go: 'Variables auto-initialized to zero value (safe)',
      rust: 'Compiler prevents use of uninitialized variables (safe)',
      javascript: 'var hoisted but undefined. Check let/const usage before assignment',
    },
    severityGuidelines: `
CRITICAL: Uninitialized pointer used for memory access
HIGH: Uninitialized variable in security check or crypto operation
MEDIUM: Uninitialized variable in general logic
LOW: Uninitialized variable caught by compiler or minimal impact
`,
    confidenceGuidelines: `
90-100: Clear uninitialized usage: int x; use(x);
70-89: Variable may be uninitialized in some code paths
50-69: Initialization unclear
30-49: Likely initialized but verification difficult
0-29: Explicitly initialized or language guarantees initialization
`,
    remediationGuidance: `
C/C++:
// Initialize at declaration
int x = 0;
char buffer[100] = {0};

// Or ensure all paths initialize
int x;
if (condition) {
    x = getValue1();
} else {
    x = getValue2();
}
use(x); // Safe - initialized in all paths

Pointers:
int *ptr = NULL;
// or allocate immediately
int *ptr = malloc(sizeof(int));

Structs:
struct Data data = {0}; // Zero-initialize all fields

Best Practices:
1. Initialize variables at declaration when possible
2. Use compiler warnings: -Wall -Wuninitialized
3. Use static analysis tools
4. In C++, prefer constructors and RAII
5. Enable sanitizers during testing (MemorySanitizer)
`,
  },

  'CWE-252': {
    cweId: 'CWE-252',
    category: 'Unchecked Return Value',
    description: 'Failing to check return values of functions that may fail',
    detectionGuidance: `
Look for unchecked return values:
- Memory allocation (malloc, new) without NULL check
- File operations (open, fopen, read, write) without error check
- System calls without checking return status
- String parsing/conversion without validation
- Cryptographic operations without checking success
`,
    truePositivePatterns: [
      'ptr = malloc(size); *ptr = 10 // no NULL check',
      'fd = open(path, O_RDONLY); read(fd, ...) // no -1 check',
      'scanf("%d", &n); use(n) // no check if input succeeded',
      'system(command) // return value ignored',
      'remove(file) // ignore failure',
    ],
    falsePositivePatterns: [
      'ptr = malloc(size); if (!ptr) handle_error();',
      'fd = open(...); if (fd == -1) return ERROR;',
      'if (scanf("%d", &n) != 1) handle_error();',
      'int ret = system(cmd); if (ret != 0) handle_error();',
      'Functions documented to never fail (strlen, memcpy with valid args)',
    ],
    languageSpecific: {
      c: 'Check malloc/open/read/write return values. Check -1 for errors, NULL for pointers',
      cpp: 'Check new (can throw or return nullptr). Check file operations',
      java: 'Most errors throw exceptions. Check methods returning boolean/int status',
      python: 'Most errors raise exceptions. Check functions returning None on error',
      go: 'Check error return value: val, err := fn(); if err != nil { handle }',
      rust: 'Result<T, E> forces error handling. Check unwrap() usage',
    },
    severityGuidelines: `
CRITICAL: Unchecked malloc/allocation leading to NULL dereference
HIGH: Unchecked file/network operation leading to security bypass
MEDIUM: Unchecked operation but error likely caught elsewhere
LOW: Unchecked operation with minimal security impact
`,
    confidenceGuidelines: `
90-100: Clear unchecked critical operation: ptr = malloc(n); *ptr = 0;
70-89: Return value not checked and likely important
50-69: Return value handling unclear
30-49: Return value checked indirectly
0-29: Proper error checking
`,
    remediationGuidance: `
Memory Allocation:
C:
ptr = malloc(size);
if (ptr == NULL) {
    handle_error();
    return ERROR;
}

C++ (exceptions enabled):
try {
    ptr = new Type[size];
} catch (std::bad_alloc& e) {
    handle_error();
}

File Operations:
C:
int fd = open(path, O_RDONLY);
if (fd == -1) {
    perror("open");
    return ERROR;
}

ssize_t n = read(fd, buffer, size);
if (n == -1) {
    perror("read");
    close(fd);
    return ERROR;
}

Go (idiomatic error handling):
file, err := os.Open(path)
if err != nil {
    return fmt.Errorf("failed to open: %w", err)
}
defer file.Close()

n, err := file.Read(buffer)
if err != nil && err != io.EOF {
    return fmt.Errorf("read failed: %w", err)
}

Best Practices:
1. Always check return values of functions that can fail
2. Use compiler warnings: -Wunused-result
3. In languages with exceptions, let critical errors propagate
4. Document when return values can be safely ignored
`,
  },
}

/**
 * Export all CWE prompts
 */
export const CWE_PROMPTS: Record<string, CWEPromptTemplate> = {
  ...MEMORY_CORRUPTION_PROMPTS,
  ...INJECTION_PROMPTS,
  ...CRYPTOGRAPHY_PROMPTS,
  ...OTHER_CRITICAL_PROMPTS,
}

/**
 * Get prompt template for a specific CWE
 */
export function getCWEPrompt(cweId: string): CWEPromptTemplate | null {
  return CWE_PROMPTS[cweId] || null
}

/**
 * Get all CWE IDs with prompt templates
 */
export function getSupportedCWEs(): string[] {
  return Object.keys(CWE_PROMPTS)
}
