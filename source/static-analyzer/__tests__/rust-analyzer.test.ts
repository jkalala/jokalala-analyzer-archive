/**
 * Rust Analyzer Tests
 *
 * Comprehensive test suite for Rust language security analysis.
 *
 * Test Categories:
 * - Language Detection
 * - Framework Detection (Actix, Rocket, Axum, Warp)
 * - SQL Injection Detection (SQLx, Diesel, Sea-ORM)
 * - Command Injection Detection
 * - Path Traversal Detection
 * - Unsafe Code Analysis
 * - Cryptographic Security
 * - Memory Safety (FFI)
 * - Error Handling (Panic Prevention)
 * - Race Conditions
 * - False Positive Tests
 * - Enhanced Error Messages
 */

import {
  isRustCode,
  detectRustFramework,
  analyzeRustSecurity,
  getRustRemediation,
  generateRustErrorMessage,
  RUST_SECURITY_PATTERNS,
  RUST_CWE_RULES,
} from '../languages/rust'

describe('Rust Language Analyzer', () => {
  // ===========================================================================
  // Language Detection Tests
  // ===========================================================================
  describe('Language Detection', () => {
    it('should detect Rust code by file extension', () => {
      expect(isRustCode('', 'main.rs')).toBe(true)
      expect(isRustCode('', 'lib.rs')).toBe(true)
      expect(isRustCode('', 'src/module.rs')).toBe(true)
    })

    it('should detect Rust code by syntax patterns', () => {
      const rustCode = `
        use std::collections::HashMap;

        fn main() {
            let mut map: HashMap<String, i32> = HashMap::new();
            map.insert("key".to_string(), 42);
        }
      `
      expect(isRustCode(rustCode)).toBe(true)
    })

    it('should detect Rust code with structs and impls', () => {
      const code = `
        pub struct User {
            name: String,
            age: u32,
        }

        impl User {
            pub fn new(name: &str, age: u32) -> Self {
                Self { name: name.to_string(), age }
            }
        }
      `
      expect(isRustCode(code)).toBe(true)
    })

    it('should detect async Rust code', () => {
      const code = `
        async fn fetch_data(url: &str) -> Result<String, Error> {
            let response = reqwest::get(url).await?;
            Ok(response.text().await?)
        }
      `
      expect(isRustCode(code)).toBe(true)
    })

    it('should NOT detect non-Rust code as Rust', () => {
      const jsCode = `
        const user = { name: 'test', age: 25 };
        function greet(user) {
          return 'Hello ' + user.name;
        }
      `
      expect(isRustCode(jsCode)).toBe(false)
    })
  })

  // ===========================================================================
  // Framework Detection Tests
  // ===========================================================================
  describe('Framework Detection', () => {
    it('should detect Actix Web framework', () => {
      const code = `
        use actix_web::{web, App, HttpResponse, HttpServer};

        #[actix_web::main]
        async fn main() -> std::io::Result<()> {
            HttpServer::new(|| {
                App::new()
                    .route("/", web::get().to(index))
            })
            .bind("127.0.0.1:8080")?
            .run()
            .await
        }

        async fn index() -> HttpResponse {
            HttpResponse::Ok().body("Hello!")
        }
      `
      expect(detectRustFramework(code)).toBe('Actix Web')
    })

    it('should detect Rocket framework', () => {
      const code = `
        #[macro_use] extern crate rocket;

        #[get("/")]
        fn index() -> &'static str {
            "Hello, world!"
        }

        #[launch]
        fn rocket() -> _ {
            rocket::build().mount("/", routes![index])
        }
      `
      expect(detectRustFramework(code)).toBe('Rocket')
    })

    it('should detect Axum framework', () => {
      const code = `
        use axum::{
            routing::get,
            Router,
            extract::Path,
        };

        async fn main() {
            let app = Router::new()
                .route("/users/:id", get(get_user));

            axum::Server::bind(&"0.0.0.0:3000".parse().unwrap())
                .serve(app.into_make_service())
                .await
                .unwrap();
        }
      `
      expect(detectRustFramework(code)).toBe('Axum')
    })

    it('should detect SQLx', () => {
      const code = `
        use sqlx::postgres::PgPool;

        async fn get_user(pool: &PgPool, id: i32) -> Result<User, sqlx::Error> {
            sqlx::query_as!(User, "SELECT * FROM users WHERE id = $1", id)
                .fetch_one(pool)
                .await
        }
      `
      expect(detectRustFramework(code)).toBe('SQLx')
    })

    it('should detect Diesel ORM', () => {
      const code = `
        use diesel::prelude::*;

        #[derive(Queryable)]
        pub struct User {
            pub id: i32,
            pub name: String,
        }

        fn find_user(conn: &PgConnection, user_id: i32) -> User {
            users.filter(id.eq(user_id)).first(conn).unwrap()
        }
      `
      expect(detectRustFramework(code)).toBe('Diesel (ORM)')
    })
  })

  // ===========================================================================
  // SQL Injection Detection Tests
  // ===========================================================================
  describe('SQL Injection Detection (CWE-89)', () => {
    it('should detect format! in SQL query', () => {
      const code = `
        async fn get_user(pool: &PgPool, name: &str) -> Result<User, Error> {
            let query = format!("SELECT * FROM users WHERE name = '{}'", name);
            sqlx::query(&query).fetch_one(pool).await
        }
      `
      const issues = analyzeRustSecurity(code)
      const sqlIssues = issues.filter(i => i.cweId === 'CWE-89')
      expect(sqlIssues.length).toBeGreaterThan(0)
    })

    it('should detect string concatenation in raw SQL', () => {
      const code = `
        fn get_user(conn: &Connection, id: &str) -> User {
            let query = "SELECT * FROM users WHERE id = '".to_string() + id + "'";
            conn.execute(&query, []).unwrap()
        }
      `
      const issues = analyzeRustSecurity(code)
      const sqlIssues = issues.filter(i => i.cweId === 'CWE-89')
      expect(sqlIssues.length).toBeGreaterThan(0)
    })

    it('should detect Diesel raw SQL with format!', () => {
      const code = `
        use diesel::sql_query;

        fn find_user(conn: &PgConnection, name: &str) -> Vec<User> {
            diesel::sql_query(format!("SELECT * FROM users WHERE name = '{}'", name))
                .load(conn)
                .unwrap()
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-89')).toBe(true)
    })

    it('should NOT flag parameterized SQLx queries', () => {
      const code = `
        async fn get_user(pool: &PgPool, id: i32) -> Result<User, Error> {
            sqlx::query_as!(User, "SELECT * FROM users WHERE id = $1", id)
                .fetch_one(pool)
                .await
        }
      `
      const issues = analyzeRustSecurity(code)
      const sqlIssues = issues.filter(i => i.cweId === 'CWE-89')
      expect(sqlIssues.length).toBe(0)
    })

    it('should NOT flag Diesel DSL queries', () => {
      const code = `
        fn find_user(conn: &PgConnection, user_name: &str) -> User {
            users.filter(name.eq(user_name)).first(conn).unwrap()
        }
      `
      const issues = analyzeRustSecurity(code)
      const sqlIssues = issues.filter(i => i.cweId === 'CWE-89')
      expect(sqlIssues.length).toBe(0)
    })
  })

  // ===========================================================================
  // Command Injection Detection Tests
  // ===========================================================================
  describe('Command Injection Detection (CWE-78)', () => {
    it('should detect Command::new with format!', () => {
      const code = `
        fn run_command(user_input: &str) {
            Command::new(format!("process_{}", user_input))
                .output()
                .expect("Failed to execute");
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-78')).toBe(true)
    })

    it('should detect shell command injection', () => {
      const code = `
        fn execute(input: &str) {
            Command::new("sh")
                .arg("-c")
                .arg(format!("echo {}", input))
                .output()
                .unwrap();
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-78')).toBe(true)
    })

    it('should detect .arg() with user input concatenation', () => {
      const code = `
        fn process(filename: &str) {
            Command::new("cat")
                .arg(String::from("/data/") + filename)
                .output();
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-78')).toBe(true)
    })

    it('should NOT flag Command with static arguments', () => {
      const code = `
        fn list_files() {
            Command::new("ls")
                .arg("-la")
                .arg("/tmp")
                .output()
                .unwrap();
        }
      `
      const issues = analyzeRustSecurity(code)
      const cmdIssues = issues.filter(i => i.cweId === 'CWE-78')
      expect(cmdIssues.length).toBe(0)
    })
  })

  // ===========================================================================
  // Path Traversal Detection Tests
  // ===========================================================================
  describe('Path Traversal Detection (CWE-22)', () => {
    it('should detect format! in file path', () => {
      const code = `
        fn read_file(filename: &str) -> String {
            std::fs::read_to_string(format!("/data/{}", filename)).unwrap()
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-22')).toBe(true)
    })

    it('should detect PathBuf::from with format!', () => {
      const code = `
        fn get_path(user_input: &str) -> PathBuf {
            PathBuf::from(format!("/uploads/{}", user_input))
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-22')).toBe(true)
    })

    it('should detect tokio::fs with user input', () => {
      const code = `
        async fn read_async(filename: &str) -> Result<String, Error> {
            tokio::fs::read_to_string(format!("/data/{}", filename)).await
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-22')).toBe(true)
    })

    it('should NOT flag canonicalized paths', () => {
      const code = `
        fn safe_read(base: &Path, filename: &str) -> Result<String, Error> {
            let base = base.canonicalize()?;
            let full_path = base.join(filename).canonicalize()?;
            if !full_path.starts_with(&base) {
                return Err(Error::PathTraversal);
            }
            std::fs::read_to_string(full_path)
        }
      `
      // This should have fewer issues due to sanitization
      const issues = analyzeRustSecurity(code)
      const pathIssues = issues.filter(i => i.cweId === 'CWE-22')
      // May still detect the format, but sanitization should reduce confidence
      expect(pathIssues.every(i => (i.confidence || 1) < 0.9)).toBe(true)
    })
  })

  // ===========================================================================
  // Unsafe Code Analysis Tests
  // ===========================================================================
  describe('Unsafe Code Analysis (CWE-119)', () => {
    it('should detect unsafe blocks', () => {
      const code = `
        fn dangerous() {
            unsafe {
                let ptr: *mut i32 = 0 as *mut i32;
                *ptr = 42;
            }
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-119')).toBe(true)
    })

    it('should detect unsafe functions', () => {
      const code = `
        unsafe fn read_raw(ptr: *const u8, len: usize) -> Vec<u8> {
            std::slice::from_raw_parts(ptr, len).to_vec()
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-119')).toBe(true)
    })

    it('should detect unsafe impl', () => {
      const code = `
        unsafe impl Send for MyType {}
        unsafe impl Sync for MyType {}
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-119')).toBe(true)
    })
  })

  // ===========================================================================
  // Weak Cryptography Detection Tests
  // ===========================================================================
  describe('Weak Cryptography Detection (CWE-327)', () => {
    it('should detect MD5 usage', () => {
      const code = `
        use md5;

        fn hash_password(password: &str) -> String {
            let digest = md5::compute(password);
            format!("{:x}", digest)
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-327')).toBe(true)
    })

    it('should detect SHA1 usage', () => {
      const code = `
        use sha1::{Sha1, Digest};

        fn hash_data(data: &[u8]) -> Vec<u8> {
            let mut hasher = Sha1::new();
            hasher.update(data);
            hasher.finalize().to_vec()
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-327')).toBe(true)
    })

    it('should detect weak random number generation', () => {
      const code = `
        use rand::thread_rng;

        fn generate_token() -> u64 {
            rand::thread_rng().gen()
        }
      `
      const issues = analyzeRustSecurity(code)
      // Should flag if not using OsRng for security-sensitive operations
      expect(issues.some(i => i.cweId === 'CWE-327')).toBe(true)
    })

    it('should NOT flag SHA-256', () => {
      const code = `
        use sha2::{Sha256, Digest};

        fn hash_secure(data: &[u8]) -> Vec<u8> {
            let mut hasher = Sha256::new();
            hasher.update(data);
            hasher.finalize().to_vec()
        }
      `
      const issues = analyzeRustSecurity(code)
      const cryptoIssues = issues.filter(i => i.cweId === 'CWE-327')
      expect(cryptoIssues.length).toBe(0)
    })
  })

  // ===========================================================================
  // Insecure TLS Detection Tests
  // ===========================================================================
  describe('Insecure TLS Detection (CWE-295)', () => {
    it('should detect danger_accept_invalid_certs', () => {
      const code = `
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()?;
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-295')).toBe(true)
    })

    it('should detect danger_accept_invalid_hostnames', () => {
      const code = `
        let client = reqwest::Client::builder()
            .danger_accept_invalid_hostnames(true)
            .build()?;
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-295')).toBe(true)
    })

    it('should NOT flag secure TLS configuration', () => {
      const code = `
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .build()?;
      `
      const issues = analyzeRustSecurity(code)
      const tlsIssues = issues.filter(i => i.cweId === 'CWE-295')
      expect(tlsIssues.length).toBe(0)
    })
  })

  // ===========================================================================
  // Hardcoded Credentials Detection Tests
  // ===========================================================================
  describe('Hardcoded Credentials Detection (CWE-798)', () => {
    it('should detect hardcoded passwords', () => {
      const code = `
        const DB_PASSWORD: &str = "super_secret_password_123";

        fn connect() -> Connection {
            Connection::new("localhost", "admin", DB_PASSWORD)
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-798')).toBe(true)
    })

    it('should detect hardcoded API keys', () => {
      const code = `
        let api_key = "sk-1234567890abcdef1234567890abcdef";
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-798')).toBe(true)
    })

    it('should detect connection strings with credentials', () => {
      const code = `
        let db_url = "postgres://admin:password123@localhost:5432/mydb";
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-798')).toBe(true)
    })

    it('should NOT flag environment variable usage', () => {
      const code = `
        let api_key = std::env::var("API_KEY")
            .expect("API_KEY must be set");
      `
      const issues = analyzeRustSecurity(code)
      const credIssues = issues.filter(i => i.cweId === 'CWE-798')
      expect(credIssues.length).toBe(0)
    })
  })

  // ===========================================================================
  // Panic Prevention Tests
  // ===========================================================================
  describe('Panic Prevention (CWE-248)', () => {
    it('should detect .unwrap() usage', () => {
      const code = `
        fn get_value(opt: Option<i32>) -> i32 {
            opt.unwrap()
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-248')).toBe(true)
    })

    it('should detect panic! macro', () => {
      const code = `
        fn validate(input: &str) {
            if input.is_empty() {
                panic!("Input cannot be empty!");
            }
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-248')).toBe(true)
    })

    it('should detect todo! macro', () => {
      const code = `
        fn not_implemented() {
            todo!("implement this later")
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-248')).toBe(true)
    })

    it('should NOT flag proper error handling with ?', () => {
      const code = `
        fn get_value(opt: Option<i32>) -> Result<i32, Error> {
            opt.ok_or(Error::NotFound)
        }
      `
      const issues = analyzeRustSecurity(code)
      const panicIssues = issues.filter(i => i.cweId === 'CWE-248')
      expect(panicIssues.length).toBe(0)
    })
  })

  // ===========================================================================
  // Race Condition Detection Tests
  // ===========================================================================
  describe('Race Condition Detection (CWE-362)', () => {
    it('should detect static mut', () => {
      const code = `
        static mut COUNTER: i32 = 0;

        fn increment() {
            unsafe {
                COUNTER += 1;
            }
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-362')).toBe(true)
    })

    it('should NOT flag atomic operations', () => {
      const code = `
        use std::sync::atomic::{AtomicUsize, Ordering};

        static COUNTER: AtomicUsize = AtomicUsize::new(0);

        fn increment() {
            COUNTER.fetch_add(1, Ordering::SeqCst);
        }
      `
      const issues = analyzeRustSecurity(code)
      const raceIssues = issues.filter(i => i.cweId === 'CWE-362')
      expect(raceIssues.length).toBe(0)
    })
  })

  // ===========================================================================
  // FFI Safety Detection Tests
  // ===========================================================================
  describe('FFI Safety Detection (CWE-416)', () => {
    it('should detect transmute usage', () => {
      const code = `
        unsafe fn dangerous_cast<T, U>(t: T) -> U {
            std::mem::transmute(t)
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-416')).toBe(true)
    })

    it('should detect mem::forget', () => {
      const code = `
        fn leak_memory(data: Vec<u8>) {
            std::mem::forget(data);
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-416')).toBe(true)
    })

    it('should detect CString::new().unwrap()', () => {
      const code = `
        use std::ffi::CString;

        fn to_c_string(s: &str) -> CString {
            CString::new(s).unwrap()
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-416')).toBe(true)
    })
  })

  // ===========================================================================
  // Sensitive Logging Detection Tests
  // ===========================================================================
  describe('Sensitive Logging Detection (CWE-532)', () => {
    it('should detect logging passwords', () => {
      const code = `
        fn authenticate(username: &str, password: &str) {
            log::info!("User {} logging in with password: {}", username, password);
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-532')).toBe(true)
    })

    it('should detect println! with sensitive data', () => {
      const code = `
        fn debug_auth(token: &str) {
            println!("Auth token: {}", token);
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-532')).toBe(true)
    })
  })

  // ===========================================================================
  // SSRF Detection Tests
  // ===========================================================================
  describe('SSRF Detection (CWE-918)', () => {
    it('should detect reqwest with user-controlled URL', () => {
      const code = `
        async fn fetch(url: &str) -> Result<String, Error> {
            reqwest::get(format!("{}/api", url)).await?.text().await
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-918')).toBe(true)
    })

    it('should detect Url::parse with user input', () => {
      const code = `
        fn parse_url(input: &str) -> Result<Url, Error> {
            Url::parse(&format!("https://{}", input))
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-918')).toBe(true)
    })
  })

  // ===========================================================================
  // XSS Detection Tests
  // ===========================================================================
  describe('XSS Detection (CWE-79)', () => {
    it('should detect format! in HTML response', () => {
      const code = `
        fn handler(name: &str) -> HttpResponse {
            HttpResponse::Ok().body(format!("<h1>Hello, {}!</h1>", name))
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-79')).toBe(true)
    })

    it('should detect Html with format!', () => {
      const code = `
        fn render(user_input: &str) -> Html<String> {
            Html(format!("<div>{}</div>", user_input))
        }
      `
      const issues = analyzeRustSecurity(code)
      expect(issues.some(i => i.cweId === 'CWE-79')).toBe(true)
    })
  })

  // ===========================================================================
  // Remediation Template Tests
  // ===========================================================================
  describe('Remediation Templates', () => {
    it('should return SQL injection remediation for SQLx', () => {
      const fix = getRustRemediation('CWE-89', 'sqlx')
      expect(fix).toContain('query_as!')
      expect(fix).toContain('$1')
    })

    it('should return SQL injection remediation for Diesel', () => {
      const fix = getRustRemediation('CWE-89', 'diesel')
      expect(fix).toContain('filter')
      expect(fix).toContain('.eq(')
    })

    it('should return command injection remediation', () => {
      const fix = getRustRemediation('CWE-78')
      expect(fix).toContain('Command::new')
      expect(fix).toContain('.arg')
    })

    it('should return path traversal remediation', () => {
      const fix = getRustRemediation('CWE-22')
      expect(fix).toContain('canonicalize')
      expect(fix).toContain('starts_with')
    })

    it('should return weak crypto remediation', () => {
      const fix = getRustRemediation('CWE-327')
      expect(fix).toContain('sha2')
      expect(fix).toContain('Sha256')
    })
  })

  // ===========================================================================
  // Enhanced Error Message Tests
  // ===========================================================================
  describe('Enhanced Error Messages', () => {
    it('should generate detailed error message with context', () => {
      const context = {
        cweId: 'CWE-89',
        pattern: "sqlx::query(&format!(\"SELECT * FROM users WHERE id = '{}'\", user_id))",
        line: 10,
        column: 5,
        codeSnippet: 'let result = sqlx::query(&format!("SELECT * FROM users WHERE id = \'{}\'", user_id)).fetch_one(&pool).await?;',
        framework: 'SQLx',
      }

      const error = generateRustErrorMessage(context)

      expect(error.cweId).toBe('CWE-89')
      expect(error.severity).toBe('critical')
      expect(error.line).toBe(10)
      expect(error.recommendation).toBeDefined()
      expect(error.fix).toContain('query_as!')
      expect(error.framework).toBe('SQLx')
    })

    it('should include OWASP mapping', () => {
      const context = {
        cweId: 'CWE-89',
        pattern: 'sql injection',
        line: 1,
        column: 1,
        codeSnippet: 'test',
      }

      const error = generateRustErrorMessage(context)
      expect(error.additionalInfo?.owaspMapping).toBe('A03:2021 - Injection')
    })

    it('should calculate confidence based on pattern', () => {
      const highConfidenceContext = {
        cweId: 'CWE-295',
        pattern: 'danger_accept_invalid_certs(true)',
        line: 1,
        column: 1,
        codeSnippet: 'test',
      }

      const error = generateRustErrorMessage(highConfidenceContext)
      expect(error.confidence).toBeGreaterThan(0.9)
    })

    it('should include reasoning', () => {
      const context = {
        cweId: 'CWE-248',
        pattern: '.unwrap()',
        line: 5,
        column: 10,
        codeSnippet: 'let value = result.unwrap();',
      }

      const error = generateRustErrorMessage(context)
      expect(error.reasoning).toBeDefined()
      expect(error.reasoning!.length).toBeGreaterThan(0)
    })
  })

  // ===========================================================================
  // CWE Rules Configuration Tests
  // ===========================================================================
  describe('CWE Rules Configuration', () => {
    it('should have all required CWE rules defined', () => {
      const requiredCWEs = [
        'CWE-89',   // SQL Injection
        'CWE-78',   // Command Injection
        'CWE-22',   // Path Traversal
        'CWE-79',   // XSS
        'CWE-502',  // Insecure Deserialization
        'CWE-798',  // Hardcoded Credentials
        'CWE-327',  // Weak Crypto
        'CWE-295',  // Insecure TLS
        'CWE-119',  // Unsafe Code
        'CWE-248',  // Panic
        'CWE-362',  // Race Condition
        'CWE-416',  // FFI Safety
        'CWE-532',  // Sensitive Logging
        'CWE-918',  // SSRF
      ]

      for (const cweId of requiredCWEs) {
        const rule = RUST_CWE_RULES.find(r => r.cweId === cweId)
        expect(rule).toBeDefined()
        expect(rule?.patterns.length).toBeGreaterThan(0)
      }
    })

    it('should have recommendations for all rules', () => {
      for (const rule of RUST_CWE_RULES) {
        expect(rule.recommendation).toBeDefined()
        expect(rule.recommendation!.length).toBeGreaterThan(50)
      }
    })

    it('should have appropriate severity levels', () => {
      const criticalCWEs = ['CWE-89', 'CWE-78', 'CWE-798', 'CWE-295']
      for (const cweId of criticalCWEs) {
        const rule = RUST_CWE_RULES.find(r => r.cweId === cweId)
        expect(rule?.severity).toBe('critical')
      }
    })
  })

  // ===========================================================================
  // Integration Test with Multiple Vulnerabilities
  // ===========================================================================
  describe('Integration Tests', () => {
    it('should detect multiple vulnerabilities in realistic code', () => {
      const vulnerableCode = `
        use actix_web::{web, HttpResponse};
        use sqlx::PgPool;

        const API_KEY: &str = "sk-abcdefghijklmnop123456";

        async fn get_user(
            pool: web::Data<PgPool>,
            path: web::Path<String>,
        ) -> HttpResponse {
            let user_id = path.into_inner();

            // SQL Injection
            let query = format!("SELECT * FROM users WHERE id = '{}'", user_id);
            let result = sqlx::query(&query).fetch_one(pool.get_ref()).await.unwrap();

            // XSS
            HttpResponse::Ok().body(format!("<h1>User: {}</h1>", user_id))
        }

        fn execute_command(input: &str) {
            // Command Injection
            Command::new("sh")
                .arg("-c")
                .arg(format!("process {}", input))
                .output()
                .unwrap();
        }
      `

      const issues = analyzeRustSecurity(vulnerableCode)

      // Should detect SQL injection
      expect(issues.some(i => i.cweId === 'CWE-89')).toBe(true)

      // Should detect XSS
      expect(issues.some(i => i.cweId === 'CWE-79')).toBe(true)

      // Should detect hardcoded credentials
      expect(issues.some(i => i.cweId === 'CWE-798')).toBe(true)

      // Should detect command injection
      expect(issues.some(i => i.cweId === 'CWE-78')).toBe(true)

      // Should detect unwrap usage
      expect(issues.some(i => i.cweId === 'CWE-248')).toBe(true)

      // Total issues should be at least 5
      expect(issues.length).toBeGreaterThanOrEqual(5)
    })

    it('should NOT flag secure code', () => {
      const secureCode = `
        use actix_web::{web, HttpResponse};
        use sqlx::PgPool;
        use askama::Template;

        #[derive(Template)]
        #[template(path = "user.html")]
        struct UserTemplate<'a> {
            name: &'a str,
        }

        async fn get_user(
            pool: web::Data<PgPool>,
            path: web::Path<i32>,
        ) -> Result<HttpResponse, Error> {
            let user_id = path.into_inner();

            // Safe parameterized query
            let user = sqlx::query_as!(User, "SELECT * FROM users WHERE id = $1", user_id)
                .fetch_one(pool.get_ref())
                .await?;

            // Safe templating (auto-escaped)
            let template = UserTemplate { name: &user.name };
            Ok(HttpResponse::Ok().body(template.render()?))
        }
      `

      const issues = analyzeRustSecurity(secureCode)

      // Should have zero or very few critical issues
      const criticalIssues = issues.filter(i => i.severity === 'critical')
      expect(criticalIssues.length).toBe(0)
    })
  })
})
