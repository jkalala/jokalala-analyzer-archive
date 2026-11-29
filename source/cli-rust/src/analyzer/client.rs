//! HTTP client for communicating with the TypeScript analyzer service
//!
//! This client handles all communication with the analyzer backend,
//! including health checks, analysis requests, and fix generation.

use super::types::*;
use anyhow::{Context, Result};
use reqwest::Client;
use std::time::Duration;

/// Default analyzer service URL
const DEFAULT_ANALYZER_URL: &str = "http://localhost:3847";
const ANALYZER_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const ANALYZER_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Analyzer service client
#[derive(Debug, Clone)]
pub struct AnalyzerClient {
    client: Client,
    base_url: String,
}

impl AnalyzerClient {
    /// Create a new analyzer client with default settings
    #[allow(dead_code)]
    pub fn new() -> Result<Self> {
        Self::with_url(DEFAULT_ANALYZER_URL)
    }

    /// Create a new analyzer client with a custom URL
    pub fn with_url(base_url: &str) -> Result<Self> {
        let client = build_http_client()?;

        Ok(Self {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
        })
    }

    /// Create a client from environment variables.
    ///
    /// By default only loopback analyzer URLs are allowed. Set
    /// `JOKALALA_ALLOW_REMOTE_ANALYZER=1` to opt into sending source to a
    /// remote host (source may contain secrets).
    pub fn from_env() -> Result<Self> {
        let url = std::env::var("JOKALALA_ANALYZER_URL")
            .unwrap_or_else(|_| DEFAULT_ANALYZER_URL.to_string());
        Self::with_url_validated(&url)
    }

    fn with_url_validated(base_url: &str) -> Result<Self> {
        if !is_loopback_analyzer_url(base_url)
            && std::env::var("JOKALALA_ALLOW_REMOTE_ANALYZER").as_deref() != Ok("1")
        {
            anyhow::bail!(
                "Refusing non-loopback analyzer URL `{}`. \
                 Local analyzer service should bind to 127.0.0.1. \
                 Set JOKALALA_ALLOW_REMOTE_ANALYZER=1 to override (source leaves this machine).",
                base_url
            );
        }
        Self::with_url(base_url)
    }

    /// Check if the analyzer service is healthy **and** has a real analyzer loaded.
    ///
    /// A 200 with `analyzerAvailable: false` (mock mode) is treated as unhealthy
    /// so the CLI falls through to offline patterns instead of trusting mock findings.
    pub async fn health_check(&self) -> Result<bool> {
        let url = format!("{}/health", self.base_url);

        match self.client.get(&url).send().await {
            Ok(response) if response.status().is_success() => {
                let text = match response.text().await {
                    Ok(text) => text,
                    Err(_) => return Ok(false),
                };
                Ok(health_from_body(&text))
            }
            _ => Ok(false),
        }
    }

    /// Wait for the analyzer service to become available
    pub async fn wait_for_service(&self, timeout: Duration) -> Result<()> {
        let start = std::time::Instant::now();
        let check_interval = Duration::from_millis(500);

        while start.elapsed() < timeout {
            if self.health_check().await? {
                return Ok(());
            }
            tokio::time::sleep(check_interval).await;
        }

        anyhow::bail!("Analyzer service did not become available within {:?}", timeout)
    }

    /// Analyze code for security vulnerabilities
    pub async fn analyze(&self, request: AnalyzeRequest) -> Result<AnalysisResult> {
        let url = format!("{}/api/analyze", self.base_url);

        let response = self
            .client
            .post(&url)
            .headers(analyzer_auth_headers())
            .json(&request)
            .send()
            .await
            .context("Failed to send analysis request")?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            anyhow::bail!("Analysis request failed ({}): {}", status, body);
        }

        let result = response
            .json::<AnalysisResult>()
            .await
            .context("Failed to parse analysis response")?;

        Ok(result)
    }

    /// Analyze a file by path
    pub async fn analyze_file(
        &self,
        file_path: &str,
        code: &str,
        language: Option<&str>,
        options: Option<AnalysisOptions>,
    ) -> Result<AnalysisResult> {
        let request = AnalyzeRequest {
            code: code.to_string(),
            language: language.map(|s| s.to_string()),
            file_path: Some(file_path.to_string()),
            options: options.unwrap_or_default(),
        };

        self.analyze(request).await
    }

    /// Generate a fix for a security issue
    pub async fn generate_fix(
        &self,
        issue: &SecurityIssue,
        code: &str,
        language: &str,
    ) -> Result<Option<FixRecommendation>> {
        let url = format!("{}/api/fix", self.base_url);

        let request = GenerateFixRequest {
            issue: issue.clone(),
            code: code.to_string(),
            language: language.to_string(),
        };

        let response = self
            .client
            .post(&url)
            .headers(analyzer_auth_headers())
            .json(&request)
            .send()
            .await
            .context("Failed to send fix request")?;

        if !response.status().is_success() {
            // Fix generation may fail for some issues, return None instead of error
            return Ok(None);
        }

        let result = response
            .json::<FixRecommendation>()
            .await
            .context("Failed to parse fix response")?;

        if crate::analyzer::remediations::is_comment_only_patch(
            &result.primary_fix.vulnerable_pattern,
            &result.primary_fix.fixed_code,
        ) || crate::analyzer::remediations::looks_like_advisory_prose(
            &result.primary_fix.fixed_code,
        ) {
            return Ok(None);
        }

        Ok(Some(result))
    }
}

impl Default for AnalyzerClient {
    fn default() -> Self {
        // Same timeouts as `with_url`. `Client::new()` has no request timeout,
        // so a builder failure must not fall through to it.
        let client = build_http_client().unwrap_or_else(|err| {
            panic!("AnalyzerClient requires an HTTP client with a request timeout: {err}")
        });
        Self {
            client,
            base_url: DEFAULT_ANALYZER_URL.to_string(),
        }
    }
}

fn build_http_client() -> Result<Client> {
    Client::builder()
        .timeout(ANALYZER_REQUEST_TIMEOUT)
        .connect_timeout(ANALYZER_CONNECT_TIMEOUT)
        .build()
        .context("Failed to create HTTP client")
}

/// `analyzerAvailable` absent means an older server: HTTP 200 is enough.
/// A body that is not JSON is not healthy.
fn health_from_body(text: &str) -> bool {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct HealthBody {
        #[serde(default)]
        analyzer_available: Option<bool>,
    }
    match serde_json::from_str::<HealthBody>(text) {
        Ok(body) => body.analyzer_available.unwrap_or(true),
        Err(_) => false,
    }
}

/// Bearer token shared with the loopback analyzer. The service writes it to
/// `<repo>/.jokalala/analyzer-token` and `~/.jokalala/analyzer-token`.
fn analyzer_auth_headers() -> reqwest::header::HeaderMap {
    let mut headers = reqwest::header::HeaderMap::new();
    let Some(token) = analyzer_token() else {
        return headers;
    };
    if let Ok(value) = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")) {
        headers.insert(reqwest::header::AUTHORIZATION, value);
    }
    headers
}

fn read_token_file(path: &std::path::Path) -> Option<String> {
    let token = std::fs::read_to_string(path).ok()?.trim().to_string();
    if token.is_empty() {
        return None;
    }
    if unix_mode_allows_others(token_file_mode(path)?) {
        eprintln!(
            "Warning: refusing analyzer token at {} because other users can access it (expected mode 0600)",
            path.display()
        );
        return None;
    }
    Some(token)
}

/// `true` when the Unix other-bits (`o+rwx`) are set. File-type bits in the
/// high part of `mode()` are ignored. Group access is allowed.
fn unix_mode_allows_others(mode: u32) -> bool {
    mode & 0o007 != 0
}

/// On Unix, return the file mode. On Windows the token is a local loopback
/// secret and NTFS ACLs are not inspected.
fn token_file_mode(path: &std::path::Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(std::fs::metadata(path).ok()?.permissions().mode())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Some(0o600)
    }
}

fn analyzer_token() -> Option<String> {
    if let Ok(token) = std::env::var("JOKALALA_ANALYZER_TOKEN") {
        let token = token.trim().to_string();
        if token.len() >= 16 {
            return Some(token);
        }
    }
    let mut starts = Vec::new();
    if let Ok(root) = std::env::var("JOKALALA_REPO_ROOT") {
        starts.push(std::path::PathBuf::from(root));
    }
    if let Ok(cwd) = std::env::current_dir() {
        starts.push(cwd);
    }
    for start in starts {
        let mut dir = start;
        for _ in 0..6 {
            if let Some(token) = read_token_file(&dir.join(".jokalala").join("analyzer-token")) {
                return Some(token);
            }
            if !dir.pop() {
                break;
            }
        }
    }
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .ok()?;
    read_token_file(&std::path::PathBuf::from(home).join(".jokalala").join("analyzer-token"))
}

fn is_loopback_analyzer_url(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    matches!(
        parsed.host_str().map(|h| h.to_ascii_lowercase()).as_deref(),
        Some("localhost") | Some("127.0.0.1") | Some("::1") | Some("[::1]")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_loopback_analyzer_urls() {
        assert!(is_loopback_analyzer_url("http://localhost:3847"));
        assert!(is_loopback_analyzer_url("http://127.0.0.1:3847/"));
        assert!(is_loopback_analyzer_url("http://[::1]:3847"));
    }

    #[test]
    fn rejects_remote_analyzer_urls() {
        assert!(!is_loopback_analyzer_url("https://analyzer.example.com"));
        assert!(!is_loopback_analyzer_url("http://10.0.0.5:3847"));
    }

    #[test]
    fn health_body_requires_json_and_honors_analyzer_available() {
        assert!(health_from_body("{}"));
        assert!(health_from_body(r#"{"analyzerAvailable":true}"#));
        assert!(!health_from_body(r#"{"analyzerAvailable":false}"#));
        assert!(!health_from_body("ok"));
        assert!(!health_from_body(""));
    }

    #[test]
    fn token_mode_refuses_world_access() {
        assert!(!unix_mode_allows_others(0o100600));
        assert!(!unix_mode_allows_others(0o100640));
        assert!(unix_mode_allows_others(0o100644));
        assert!(unix_mode_allows_others(0o100606));
    }
}

/// Offline analyzer that works without the service.
///
/// Substring patterns only. Findings are tagged `offline`, LLM status is
/// `DISABLED`, and coverage is narrower than the local or cloud analyzer.
pub struct OfflineAnalyzer;

/// (needle, issue_type, severity, message, cwe_id, confidence)
type OfflinePattern = (
    &'static str,
    &'static str,
    Severity,
    &'static str,
    &'static str,
    u8,
);

impl OfflineAnalyzer {
    /// Analyze code offline using pattern matching
    pub fn analyze(code: &str, language: Language) -> AnalysisResult {
        let mut issues = Vec::new();
        let patterns = Self::get_patterns(language);

        for (line_num, line) in code.lines().enumerate() {
            let line_num = (line_num + 1) as u32;
            let lower = line.to_lowercase();

            // Skip obvious comments to cut noise
            let trimmed = line.trim_start();
            if trimmed.starts_with("//")
                || trimmed.starts_with('#')
                || trimmed.starts_with('*')
                || trimmed.starts_with("<!--")
            {
                continue;
            }

            for (pattern, issue_type, severity, message, cwe, confidence) in &patterns {
                let needle = pattern.to_lowercase();
                if !lower.contains(&needle) {
                    continue;
                }

                // Heuristic FP guards (offline is substring-only)
                if needle == "exec(" && !looks_like_shell_exec(line) {
                    continue;
                }
                if needle == "../" && is_module_path_line(line) {
                    continue;
                }
                if *issue_type == "SQL Injection Risk"
                    && !looks_like_sql_concatenation(line)
                    && !line.contains('"')
                    && !line.contains('\'')
                    && !line.contains('`')
                {
                    continue;
                }
                if *issue_type == "XSS Risk" && is_xss_mention_only(line) {
                    continue;
                }

                issues.push(SecurityIssue {
                    issue_type: issue_type.to_string(),
                    severity: *severity,
                    line: line_num,
                    column: None,
                    end_line: None,
                    message: message.to_string(),
                    code_snippet: Some(line.trim().to_string()),
                    cvss_score: None,
                    cwe_id: Some((*cwe).to_string()),
                    cve_ids: vec![],
                    confidence: Some(*confidence),
                    ml_enhanced: None,
                    ml_confidence: None,
                    fix_suggestion: None,
                    references: vec![],
                    owasp_category: None,
                    rule_id: None,
                    tags: vec!["offline".to_string()],
                    detection_sources: vec![],
                    cost_impact: None,
            trace_lines: vec![],
            sanitizers: vec![],
                });
                // One finding per line for the first matching pattern
                break;
            }
        }

        AnalysisResult {
            security_issues: issues,
            quality_issues: vec![],
            metadata: AnalysisMetadata {
                language: Some(language.to_string()),
                duration_ms: 0,
                lines_of_code: code.lines().count() as u32,
                llm_enhanced: false,
                llm_status: Some("DISABLED".into()),
                llm_metrics: Some(LlmMetrics::default()),
                cve_rag_used: false,
                analyzer_version: Some("offline-3".to_string()),
                parse_failed: false,
                parse_error: None,
                // Offline engine does not evaluate suppression comments.
                suppressed_by_comments: 0,
                stage_ms: None,
                taint_depth_truncations: None,
            },
            success: true,
            error: None,
        }
    }

    fn get_patterns(language: Language) -> Vec<OfflinePattern> {
        let mut patterns: Vec<OfflinePattern> = vec![
            (
                "password = \"",
                "Hardcoded Credentials",
                Severity::High,
                "Possible hardcoded password detected",
                "CWE-798",
                75,
            ),
            (
                "password = '",
                "Hardcoded Credentials",
                Severity::High,
                "Possible hardcoded password detected",
                "CWE-798",
                75,
            ),
            (
                "api_key = \"",
                "Hardcoded Credentials",
                Severity::High,
                "Possible hardcoded API key detected",
                "CWE-798",
                78,
            ),
            (
                "api_key = '",
                "Hardcoded Credentials",
                Severity::High,
                "Possible hardcoded API key detected",
                "CWE-798",
                78,
            ),
            (
                "secret = \"",
                "Hardcoded Credentials",
                Severity::High,
                "Possible hardcoded secret detected",
                "CWE-798",
                75,
            ),
            (
                "md5(",
                "Weak Cryptography",
                Severity::Medium,
                "MD5 is cryptographically weak",
                "CWE-328",
                85,
            ),
            (
                "sha1(",
                "Weak Cryptography",
                Severity::Medium,
                "SHA1 is cryptographically weak for security purposes",
                "CWE-328",
                85,
            ),
            (
                "createhash('md5')",
                "Weak Cryptography",
                Severity::Medium,
                "MD5 is cryptographically weak",
                "CWE-328",
                88,
            ),
            (
                "createhash(\"md5\")",
                "Weak Cryptography",
                Severity::Medium,
                "MD5 is cryptographically weak",
                "CWE-328",
                88,
            ),
            (
                "eval(",
                "Code Injection",
                Severity::Critical,
                "eval() can lead to code injection",
                "CWE-95",
                80,
            ),
            (
                "exec(",
                "Command Injection",
                Severity::Critical,
                "exec() can lead to command injection",
                "CWE-78",
                70,
            ),
            (
                "../",
                "Path Traversal",
                Severity::Medium,
                "Potential path traversal pattern",
                "CWE-22",
                55,
            ),
            (
                "SELECT * FROM",
                "SQL Injection Risk",
                Severity::High,
                "Potential SQL query - ensure parameterized queries are used",
                "CWE-89",
                65,
            ),
            (
                "INSERT INTO",
                "SQL Injection Risk",
                Severity::High,
                "Potential SQL query - ensure parameterized queries are used",
                "CWE-89",
                65,
            ),
            (
                "DELETE FROM",
                "SQL Injection Risk",
                Severity::High,
                "Potential SQL query - ensure parameterized queries are used",
                "CWE-89",
                65,
            ),
        ];

        match language {
            Language::JavaScript | Language::TypeScript => {
                patterns.extend([
                    (
                        ".innerhtml",
                        "XSS Risk",
                        Severity::High,
                        "innerHTML can lead to XSS vulnerabilities",
                        "CWE-79",
                        80,
                    ),
                    (
                        "document.write",
                        "XSS Risk",
                        Severity::High,
                        "document.write can lead to XSS vulnerabilities",
                        "CWE-79",
                        78,
                    ),
                    (
                        "dangerouslysetinnerhtml",
                        "XSS Risk",
                        Severity::High,
                        "dangerouslySetInnerHTML can lead to XSS",
                        "CWE-79",
                        82,
                    ),
                    (
                        "new function(",
                        "Code Injection",
                        Severity::High,
                        "new Function() can lead to code injection",
                        "CWE-95",
                        85,
                    ),
                ]);
            }
            Language::Python => {
                patterns.extend([
                    (
                        "pickle.load",
                        "Deserialization",
                        Severity::High,
                        "pickle can execute arbitrary code",
                        "CWE-502",
                        88,
                    ),
                    (
                        "yaml.load(",
                        "Deserialization",
                        Severity::High,
                        "yaml.load without Loader is unsafe",
                        "CWE-502",
                        90,
                    ),
                    (
                        "os.system",
                        "Command Injection",
                        Severity::Critical,
                        "os.system can lead to command injection",
                        "CWE-78",
                        85,
                    ),
                    (
                        "shell=true",
                        "Command Injection",
                        Severity::High,
                        "subprocess with shell=True is dangerous",
                        "CWE-78",
                        80,
                    ),
                    (
                        "hashlib.md5",
                        "Weak Cryptography",
                        Severity::Medium,
                        "MD5 is cryptographically weak",
                        "CWE-328",
                        88,
                    ),
                ]);
            }
            Language::Java => {
                patterns.extend([
                    (
                        "runtime.exec",
                        "Command Injection",
                        Severity::Critical,
                        "Runtime.exec can lead to command injection",
                        "CWE-78",
                        85,
                    ),
                    (
                        "objectinputstream",
                        "Deserialization",
                        Severity::High,
                        "Deserialization of untrusted data is dangerous",
                        "CWE-502",
                        80,
                    ),
                    (
                        "createquery(",
                        "SQL Injection",
                        Severity::High,
                        "Use parameterized queries instead",
                        "CWE-89",
                        70,
                    ),
                ]);
            }
            Language::Php => {
                patterns.extend([
                    (
                        "shell_exec",
                        "Command Injection",
                        Severity::Critical,
                        "shell_exec can lead to command injection",
                        "CWE-78",
                        90,
                    ),
                    (
                        "mysql_query",
                        "SQL Injection",
                        Severity::Critical,
                        "mysql_query is deprecated and vulnerable",
                        "CWE-89",
                        90,
                    ),
                ]);
            }
            Language::Go => {
                patterns.extend([(
                    "http.listenandserve(\":",
                    "TLS",
                    Severity::Medium,
                    "Consider using HTTPS / ListenAndServeTLS",
                    "CWE-319",
                    50,
                )]);
            }
            Language::CSharp => {
                patterns.extend([(
                    "binaryformatter",
                    "Deserialization",
                    Severity::Critical,
                    "BinaryFormatter is insecure",
                    "CWE-502",
                    95,
                )]);
            }
            _ => {}
        }

        patterns
    }
}

fn looks_like_sql_concatenation(line: &str) -> bool {
    line.contains('+') || line.contains("${") || line.contains("%s") || line.contains("format(")
}

/// True for shell/process exec, false for RegExp.prototype.exec / String.match style.
fn looks_like_shell_exec(line: &str) -> bool {
    let lower = line.to_lowercase();
    if lower.contains("child_process.exec")
        || lower.contains("runtime.getruntime().exec")
        || lower.contains("runtime.exec")
    {
        return true;
    }

    for needle in ["execsync(", "exec("] {
        let mut start = 0;
        while let Some(rel) = lower[start..].find(needle) {
            let i = start + rel;
            let prev = if i == 0 {
                ' '
            } else {
                lower.as_bytes()[i - 1] as char
            };
            // Reject method calls (re.exec) and identifiers (myexec)
            if !prev.is_ascii_alphanumeric() && prev != '_' && prev != '.' && prev != '$' {
                return true;
            }
            start = i + needle.len();
        }
    }
    false
}

/// ES/CJS module paths routinely contain `../` — not path traversal.
fn is_module_path_line(line: &str) -> bool {
    let lower = line.to_lowercase();
    let trimmed = lower.trim_start();
    trimmed.starts_with("import ")
        || trimmed.starts_with("export ")
        || lower.contains("} from ")
        || lower.contains(" from '")
        || lower.contains(" from \"")
        || lower.contains(" from `")
        || lower.contains("require(")
        || lower.contains("require.resolve")
        || lower.contains("import(")
}

/// Sink-name lists / docs that mention XSS APIs without using them.
fn is_xss_mention_only(line: &str) -> bool {
    let lower = line.to_lowercase();
    let trimmed = lower.trim_start();
    // String/array entries naming the sink, not assigning to it
    if (trimmed.starts_with('\'') || trimmed.starts_with('"') || trimmed.starts_with('`'))
        && !lower.contains('=')
    {
        return true;
    }
    // Regex pattern definitions used by the analyzer itself
    if trimmed.starts_with('/') || trimmed.contains("pattern:") || trimmed.contains("pattern =")
    {
        return true;
    }
    false
}

#[cfg(test)]
mod offline_tests {
    use super::*;

    #[test]
    fn offline_flags_md5_with_cwe() {
        let result = OfflineAnalyzer::analyze("const x = md5(input);\n", Language::JavaScript);
        assert_eq!(result.security_issues.len(), 1);
        assert_eq!(
            result.security_issues[0].cwe_id.as_deref(),
            Some("CWE-328")
        );
    }

    #[test]
    fn offline_skips_comment_lines() {
        let result = OfflineAnalyzer::analyze("// eval(user)\n", Language::JavaScript);
        assert!(result.security_issues.is_empty());
    }

    #[test]
    fn offline_skips_regexp_exec() {
        let result = OfflineAnalyzer::analyze(
            "while ((match = pattern.exec(code)) !== null) {}\n",
            Language::TypeScript,
        );
        assert!(
            result
                .security_issues
                .iter()
                .all(|i| i.cwe_id.as_deref() != Some("CWE-78")),
            "RegExp.exec must not be command injection"
        );
    }

    #[test]
    fn offline_flags_bare_exec() {
        let result = OfflineAnalyzer::analyze(
            "exec(`ls ${userDir}`);\n",
            Language::JavaScript,
        );
        assert!(
            result
                .security_issues
                .iter()
                .any(|i| i.cwe_id.as_deref() == Some("CWE-78"))
        );
    }

    #[test]
    fn offline_skips_import_dotdot() {
        let result = OfflineAnalyzer::analyze(
            "import { db } from '../database/connection'\n",
            Language::TypeScript,
        );
        assert!(
            result
                .security_issues
                .iter()
                .all(|i| i.cwe_id.as_deref() != Some("CWE-22")),
            "import ../ must not be path traversal"
        );
    }
}
