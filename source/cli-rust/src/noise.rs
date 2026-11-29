//! Post-scan noise reduction: path cleanup and known false-positive filters.
//!
//! Pattern engines often flag benign APIs (`new URL()`, `RegExp.exec`, Drizzle
//! `eq()`, Next.js route handlers, CVE catalog examples). These heuristics drop
//! the noisiest cases without requiring analyzer-service changes.

use crate::analyzer::types::{AnalysisResult, ScanResults, SecurityIssue, Severity};
use crate::policy::normalize_cwe;
use std::env;
use std::path::Path;

/// Strip Windows extended-length prefix and prefer a cwd-relative path.
pub fn normalize_display_path(path: &str) -> String {
    let stripped = strip_unc_prefix(path);
    let normalized = stripped.replace('\\', "/");

    let cwd = env::current_dir().ok();
    if let Some(cwd) = cwd.as_ref() {
        if let Some(rel) = relative_to_cwd(Path::new(&stripped), cwd) {
            return rel.replace('\\', "/");
        }
        // Try again if the stored path already used forward slashes
        if let Some(rel) = relative_to_cwd(Path::new(&normalized), cwd) {
            return rel.replace('\\', "/");
        }
    }

    normalized
}

fn strip_unc_prefix(path: &str) -> String {
    let p = path.trim();
    // Windows: \\?\C:\... or //?/C:/...
    if let Some(rest) = p.strip_prefix(r"\\?\") {
        return rest.to_string();
    }
    if let Some(rest) = p.strip_prefix("//?/") {
        return rest.to_string();
    }
    p.to_string()
}

fn relative_to_cwd(path: &Path, cwd: &Path) -> Option<String> {
    if !path.is_absolute() {
        return Some(path.to_string_lossy().into_owned());
    }
    // Walk up from cwd so scans run from packages/cli still relativize to the repo root.
    let mut base = Some(cwd);
    while let Some(dir) = base {
        if let Ok(rel) = path.strip_prefix(dir) {
            let s = rel.to_string_lossy();
            if !s.is_empty() {
                return Some(s.into_owned());
            }
        }
        base = dir.parent();
    }
    None
}

/// Rewrite file keys to display-friendly paths and drop empty files.
pub fn normalize_result_paths(results: ScanResults) -> ScanResults {
    let files: Vec<(String, AnalysisResult)> = results
        .files
        .into_iter()
        .map(|(path, result)| (normalize_display_path(&path), result))
        .collect();

    let total_issues = files.iter().map(|(_, r)| r.security_issues.len()).sum();
    ScanResults {
        files,
        total_issues,
        scan_duration_ms: results.scan_duration_ms,
        summary: results.summary,
        provenance: results.provenance,
    }
}

/// Stats from noise filtering (for verbose / UI).
#[derive(Debug, Clone, Default)]
pub struct NoiseFilterStats {
    pub kept: usize,
    pub dropped: usize,
}

/// Drop known pattern false positives and sanitize mismatched remediation text.
pub fn filter_noise(results: &ScanResults) -> (ScanResults, NoiseFilterStats) {
    let mut kept_total = 0usize;
    let mut dropped = 0usize;

    let files: Vec<(String, AnalysisResult)> = results
        .files
        .iter()
        .map(|(file, result)| {
            let mut kept = Vec::with_capacity(result.security_issues.len());
            for issue in &result.security_issues {
                if is_likely_false_positive(file, issue) {
                    dropped += 1;
                    continue;
                }
                kept.push(sanitize_remediation(issue.clone()));
            }
            let before_merge = kept.len();
            kept = merge_duplicate_secrets(kept);
            dropped += before_merge.saturating_sub(kept.len());
            kept_total += kept.len();
            (
                file.clone(),
                AnalysisResult {
                    security_issues: kept,
                    ..result.clone()
                },
            )
        })
        .collect();

    (
        ScanResults {
            files,
            total_issues: kept_total,
            scan_duration_ms: results.scan_duration_ms,
            summary: results.summary.clone(),
            provenance: results.provenance.clone(),
        },
        NoiseFilterStats {
            kept: kept_total,
            dropped,
        },
    )
}

/// Merge same-line CWE-798 hits (pattern + entropy) using first4:last4 edges.
fn secret_fingerprint(snippet: &str) -> String {
    let candidate = extract_secret_literal(snippet).unwrap_or_else(|| snippet.to_string());
    let stripped: String = candidate
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '_' | '.' | '=' | '-'))
        .collect();
    if stripped.len() < 8 {
        return stripped;
    }
    let head: String = stripped.chars().take(4).collect();
    let tail: String = stripped.chars().rev().take(4).collect::<String>().chars().rev().collect();
    format!("{head}:{tail}")
}

fn extract_secret_literal(raw: &str) -> Option<String> {
    if let Some(caps) = capture_redacted(raw) {
        return Some(caps);
    }
    if let Some(i) = raw.find("eyJ") {
        let rest = &raw[i..];
        let tok: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            .collect();
        if tok.matches('.').count() >= 2 {
            return Some(tok);
        }
    }
    if let Some(i) = raw.find("AIza") {
        let rest = &raw[i..];
        let tok: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            .collect();
        if tok.len() >= 24 {
            return Some(tok);
        }
    }
    if let Some(idx) = raw.to_lowercase().find("apikey") {
        if let Some(q) = raw[idx..].find(['\'', '"', '`']) {
            let start = idx + q + 1;
            if let Some(end_rel) = raw[start..].find(['\'', '"', '`']) {
                let val = &raw[start..start + end_rel];
                if val.len() >= 8 {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn capture_redacted(raw: &str) -> Option<String> {
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    while i + 8 < chars.len() {
        // need 4 alnum, then 8+ stars, then 4 alnum
        if is_secret_char(chars[i]) {
            let head_end = i + 4;
            if head_end < chars.len()
                && chars[i..head_end].iter().all(|c| is_secret_char(*c))
                && chars.get(head_end) == Some(&'*')
            {
                let mut j = head_end;
                while j < chars.len() && chars[j] == '*' {
                    j += 1;
                }
                if j - head_end >= 8 && j + 4 <= chars.len() && chars[j..j + 4].iter().all(|c| is_secret_char(*c)) {
                    let head: String = chars[i..head_end].iter().collect();
                    let tail: String = chars[j..j + 4].iter().collect();
                    return Some(format!("{head}{}{tail}", "*".repeat(24)));
                }
            }
        }
        i += 1;
    }
    None
}

fn is_secret_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '_' | '.' | '=' | '-')
}

fn merge_duplicate_secrets(issues: Vec<SecurityIssue>) -> Vec<SecurityIssue> {
    let mut others = Vec::new();
    let mut groups: std::collections::HashMap<String, Vec<SecurityIssue>> =
        std::collections::HashMap::new();

    for issue in issues {
        let cwe = issue
            .cwe_id
            .as_deref()
            .map(normalize_cwe)
            .unwrap_or_default();
        if cwe != "cwe-798" {
            others.push(issue);
            continue;
        }
        let snip = issue.code_snippet.as_deref().unwrap_or("");
        let fp = secret_fingerprint(snip);
        if fp.is_empty() {
            others.push(issue);
            continue;
        }
        let key = format!("{}:{}", issue.line, fp);
        groups.entry(key).or_default().push(issue);
    }

    let mut merged = others;
    for group in groups.into_values() {
        if group.len() == 1 {
            merged.push(group.into_iter().next().unwrap());
            continue;
        }
        let mut best = group[0].clone();
        for other in group.iter().skip(1) {
            if other.confidence.unwrap_or(0) > best.confidence.unwrap_or(0) {
                best.confidence = other.confidence;
            }
            // Prefer longer (non-redacted) snippet for display
            let a = best.code_snippet.as_deref().unwrap_or("").len();
            let b = other.code_snippet.as_deref().unwrap_or("").len();
            if b > a && !other.code_snippet.as_deref().unwrap_or("").contains('*') {
                best.code_snippet = other.code_snippet.clone();
            }
            for src in other.detection_sources.iter() {
                if !best.detection_sources.contains(src) {
                    best.detection_sources.push(src.clone());
                }
            }
        }
        merged.push(best);
    }
    merged
}

/// Fill missing / regex-mistaken snippets from local source before filtering.
pub fn enrich_snippets(mut results: ScanResults) -> ScanResults {
    for (path, result) in &mut results.files {
        for issue in &mut result.security_issues {
            let needs = match issue.code_snippet.as_deref() {
                None => true,
                Some(s) => crate::analyzer::cloud::looks_like_regex_pattern(s),
            };
            if !needs {
                continue;
            }
            if let Some(snip) =
                crate::analyzer::cloud::snippet_from_file(Path::new(path), issue.line, 2)
            {
                issue.code_snippet = Some(snip);
            } else {
                issue.code_snippet = None;
            }
        }
    }
    results
}

/// Enrich snippets, normalize paths, filter FPs, and return stats.
pub fn clean_scan_results(results: ScanResults) -> (ScanResults, NoiseFilterStats) {
    let enriched = enrich_snippets(results);
    let normalized = normalize_result_paths(enriched);
    filter_noise(&normalized)
}

/// Filter false positives for a single-file analysis result (used by `jokalala fix`).
pub fn clean_analysis_result(file: &str, mut result: AnalysisResult) -> (AnalysisResult, NoiseFilterStats) {
    let display = normalize_display_path(file);
    let before = result.security_issues.len();
    // Prefer disk snippet before FP heuristics when the analyzer returned a regex/pattern.
    for issue in &mut result.security_issues {
        let needs = match issue.code_snippet.as_deref() {
            None => true,
            Some(s) => crate::analyzer::cloud::looks_like_regex_pattern(s),
        };
        if needs {
            if let Some(snip) =
                crate::analyzer::cloud::snippet_from_file(Path::new(file), issue.line, 2)
            {
                issue.code_snippet = Some(snip);
            }
        }
    }
    result.security_issues = result
        .security_issues
        .into_iter()
        .filter(|issue| !is_likely_false_positive(&display, issue))
        .map(sanitize_remediation)
        .collect();
    let kept = result.security_issues.len();
    (
        result,
        NoiseFilterStats {
            kept,
            dropped: before.saturating_sub(kept),
        },
    )
}

/// True for AI-code pack heuristic findings (hallucinated imports, style nits, …).
pub fn is_ai_heuristic_issue(issue: &SecurityIssue) -> bool {
    let ty = issue.issue_type.to_lowercase();
    if ty == "ai_heuristic" || ty.contains("ai-heuristic") || ty.contains("ai_heuristic") {
        return true;
    }
    issue
        .detection_sources
        .iter()
        .any(|s| {
            let s = s.to_lowercase();
            s.contains("ai-heuristic") || s.contains("ai_heuristic")
        })
        || issue.tags.iter().any(|t| {
            let t = t.to_lowercase();
            t.contains("ai-heuristic") || t.contains("ai_heuristic")
        })
}

fn is_likely_false_positive(file: &str, issue: &SecurityIssue) -> bool {
    let cwe = issue
        .cwe_id
        .as_deref()
        .map(normalize_cwe)
        .unwrap_or_default();
    let ty = issue.issue_type.to_lowercase();
    let snippet = issue.code_snippet.as_deref().unwrap_or("").to_lowercase();
    let message = issue.message.to_lowercase();

    // Educational / catalog example payloads
    if is_example_or_catalog(file, &snippet, &message) {
        return true;
    }

    // Next.js App Router: "infinite loop" on route handler exports
    if (cwe == "cwe-835" || ty.contains("infinite")) && looks_like_route_export(&snippet) {
        return true;
    }

    // Blanket CSRF on App Router handlers (pattern-only)
    if (cwe == "cwe-352" || ty.contains("csrf"))
        && looks_like_route_export(&snippet)
        && is_unconfirmed_pattern_only(issue)
    {
        return true;
    }

    // SQL injection on console.log / ORM-safe templates / non-SQL lines / JSX
    if cwe == "cwe-89" || ty.contains("sql") {
        if looks_like_console_log(&snippet) {
            return true;
        }
        if looks_like_jsx_or_dom_interpolation(&snippet, file) {
            return true;
        }
        // postgres.js / drizzle tagged templates are parameterized
        if looks_like_safe_sql_template(&snippet) {
            return true;
        }
        if snippet_has_drizzle_eq(&snippet) && !snippet_has_string_concat_sql(&snippet) {
            return true;
        }
        // Prose / email / recommendation text mislabeled via English "Update"
        if looks_like_nonsql_prose_sqli(&snippet, &message) {
            return true;
        }
        if !snippet.is_empty()
            && !snippet_has_raw_sql(&snippet)
            && !snippet.contains("query")
            && !snippet.contains("sql")
            && !snippet.contains("execute")
            && !snippet.contains("prepare")
            && is_unconfirmed_pattern_only(issue)
        {
            return true;
        }
    }

    // OS command injection on RegExp.exec / String.match / console.log / JSX
    if cwe == "cwe-78" || ty.contains("command injection") || ty.contains("os command") {
        // A Critical, high-confidence finding is not the "pattern engine flagged
        // something benign" case these heuristics exist for — never let a
        // heuristic string match override a confidently real command-injection
        // finding (this is what let ordinary arrow-function callbacks like
        // `exec(cmd, (err, out) => {...})` get misread as JSX and dropped).
        let confidently_real =
            issue.severity == Severity::Critical && issue.confidence.unwrap_or(0) >= 80;
        if !confidently_real {
            if looks_like_regex_exec(&snippet) {
                return true;
            }
            if looks_like_console_log(&snippet) {
                return true;
            }
            if looks_like_jsx_or_dom_interpolation(&snippet, file) {
                return true;
            }
        }
        if !snippet.is_empty()
            && !snippet_has_shell_api(&snippet)
            && !snippet.contains("exec(")
            && !snippet.contains("spawn")
            && !snippet.contains("system(")
            && is_unconfirmed_pattern_only(issue)
        {
            return true;
        }
    }

    // SSRF: safe same-origin / provider / env fetches, or no user-controlled URL
    if cwe == "cwe-918" || ty.contains("ssrf") {
        if looks_like_safe_outbound_fetch(&snippet) {
            return true;
        }
        if !snippet_has_network_io(&snippet)
            && (looks_like_url_parse_only(&snippet)
                || looks_like_session_or_request_only(&snippet)
                || is_unconfirmed_pattern_only(issue))
        {
            return true;
        }
        // Pattern engines often flag any fetch(url); keep only if URL looks user-controlled
        // (but relative /api assignments are already handled above).
        if is_unconfirmed_pattern_only(issue) && !snippet_has_user_controlled_url(&snippet) {
            return true;
        }
    }

    // Code injection: syntax validators / mentions of eval, not real sinks
    if cwe == "cwe-95" || ty.contains("code injection") {
        if looks_like_syntax_validator_function(&snippet) {
            return true;
        }
        if snippet.to_lowercase().contains("eval() usage")
            || snippet.to_lowercase().contains("eval() usage detected")
        {
            return true;
        }
    }

    // Deserialization: safe YAML schemas / rule corpus patterns
    if cwe == "cwe-502" || ty.contains("deserial") {
        let s = snippet.to_lowercase();
        if s.contains("json_schema")
            || s.contains("safeloader")
            || s.contains("safe_load")
            || s.contains("pattern: /")
            || (s.contains("binaryformatter")
                && (s.contains("pattern") || s.contains("label:")))
        {
            return true;
        }
    }

    // Path traversal returning example code strings
    if (cwe == "cwe-22" || ty.contains("path") || ty.contains("traversal"))
        && (snippet.to_lowercase().contains("return 'fs.")
            || snippet.to_lowercase().contains("return \"fs.")
            || snippet.to_lowercase().contains("return `fs."))
    {
        return true;
    }

    // Log injection / CWE-20 on diagnostic console.* (OAuth error params, catch blocks).
    // Use the console line only — enriched snippets often include nearby `request.` lines.
    let console_line = primary_console_statement(&snippet);
    if (cwe == "cwe-117"
        || cwe == "cwe-20"
        || ty.contains("log injection")
        || ty.contains("log_injection")
        || (ty.contains("injection") && looks_like_console_log(console_line)))
        && looks_like_console_log(console_line)
        && !log_snippet_has_user_input(console_line)
    {
        return true;
    }

    // DFG taint: URL/query `error` → console.error in OAuth/catch handlers (CWE-20 over-taint).
    if (cwe == "cwe-117" || cwe == "cwe-20" || ty.contains("log_injection"))
        && is_dfg_taint(issue)
        && looks_like_console_log(console_line)
        && looks_like_diagnostic_log_sink(console_line)
    {
        return true;
    }

    // Math.random / weak PRNG in UI components, array picks, tracing IDs
    if cwe == "cwe-330"
        || cwe == "cwe-338"
        || ty.contains("insufficiently random")
        || ty.contains("weak random")
        || ty.contains("insufficiently random values")
    {
        // Deliberately does NOT also check `looks_like_ui_array_pick_random`-style
        // "contains Math.floor" heuristics: `Math.floor(Math.random() * N)` is
        // also the universal shape of real insecure-token generation
        // (`Math.floor(Math.random()*36**8).toString(36)` truncated into a
        // session/reset token), and the server (fp-classifiers.ts
        // `classifyWeakRandomness`) already does the careful two-statement
        // compute-then-assign-to-token-var check needed to tell the two apart.
        // A cruder client-side "contains Math.floor" match unconditionally
        // dropped every real weak-random-token finding regardless of severity.
        let path = file.replace('\\', "/").to_lowercase();
        if path.contains("/components/")
            || path.contains("/ui/")
            || path.contains(".demo.")
            || looks_like_noncrypto_random_id(&snippet)
            || looks_like_simulation_randint(&snippet)
        {
            return true;
        }
    }

    // App storage key *names* (localStorage/IndexedDB) ≠ hardcoded credentials
    if (cwe == "cwe-798" || ty.contains("hardcoded") || ty.contains("credential"))
        && looks_like_benign_storage_key_name(&snippet, &message)
    {
        return true;
    }

    // SHA-1/MD5 used as cache / fingerprint keys (not password hashing)
    if (cwe == "cwe-328" || ty.contains("weak hash") || ty.contains("md5") || ty.contains("sha-1") || ty.contains("sha1"))
        && looks_like_noncrypto_hash(&snippet)
        && is_unconfirmed_pattern_only(issue)
    {
        return true;
    }

    // Admin CRUD "IDOR" on pattern-only hits (auth is route/middleware-level)
    if (cwe == "cwe-639" || ty.contains("idor") || ty.contains("direct object"))
        && is_unconfirmed_pattern_only(issue)
        && (file.replace('\\', "/").to_lowercase().contains("/admin/")
            || looks_like_jwt_scoped_id(&snippet))
    {
        return true;
    }

    // "password" in log message text (e.g. "Password reset requested") ≠ logging secrets
    if (cwe == "cwe-200" || cwe == "cwe-532" || ty.contains("information exposure") || ty.contains("sensitive information"))
        && looks_like_console_log(&snippet)
        && looks_like_password_word_in_message_only(&snippet)
    {
        return true;
    }

    // Info disclosure on benign console.log (no secrets in the log line)
    if (cwe == "cwe-200" || cwe == "cwe-532" || ty.contains("information exposure"))
        && looks_like_console_log(&snippet)
        && !snippet_has_secret_tokens(&snippet)
    {
        return true;
    }

    // Static HTML/parser regexes without user-built RegExp(
    if (cwe == "cwe-400" || ty.contains("redos") || ty.contains("regular expression"))
        && looks_like_static_parser_regex(&snippet)
        && is_unconfirmed_pattern_only(issue)
    {
        return true;
    }

    false
}

fn is_example_or_catalog(file: &str, snippet: &str, message: &str) -> bool {
    let path = file.replace('\\', "/").to_lowercase();
    let s = snippet.to_lowercase();
    let m = message.to_lowercase();

    // Files whose contents are sample payloads, not the program under test.
    // Do not add a whole service directory here. `static-analyzer/`,
    // `llm-code-analyzer`, and `action-executors` contain the analyzer and
    // the GitHub webhook handler; excluding them hides real findings.
    // Rule packs and the RAG corpus quote vulnerable snippets as data.
    if path.contains("cve-lookup")
        || path.contains("/examples/")
        || path.contains("/fixtures/")
        || path.contains("/static-analyzer/rules/")
        || path.contains("/static-analyzer/rag/corpus")
        || path.contains("test-generator")
        || path.contains("auto-fix-validation")
        || path.contains("dependency-analyzer")
        || path.contains("web-tree-sitter")
        || path.contains("documentation-service")
        || path.contains("intelligence-analysis")
    {
        return true;
    }

    if s.contains("vulnerablecode")
        || s.contains("securecode")
        || s.contains("element.innerhtml = userinput")
        || s.contains("// vulnerable")
        || s.contains("/* vulnerable")
        || s.contains("// before (vulnerable)")
        || s.contains("// after (secure")
        || m.contains("vulnerable code sample")
    {
        return true;
    }

    // Quoted example payloads / detector rule corpora
    if s.contains("\"code\":")
        && (s.contains("db.query") || s.contains("req.query") || s.contains("userinput"))
    {
        return true;
    }
    if s.contains("content:")
        && (s.contains("query(\"select") || s.contains("query('select") || s.contains("+ userid"))
    {
        return true;
    }
    if s.contains("return 'fs.readfile")
        || s.contains("return \"fs.readfile")
        || s.contains("return `fs.readfile")
    {
        return true;
    }
    if s.contains("eval() usage detected")
        || s.contains("pattern: /")
        || s.contains("pattern:/")
    {
        return true;
    }

    // Test fixtures that quote vulnerable patterns as strings
    if (path.contains(".test.") || path.contains(".spec.") || path.ends_with("_test.ts"))
        && (s.contains("example") || m.contains("example payload"))
    {
        return true;
    }

    false
}

fn looks_like_route_export(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    s.contains("export async function get")
        || s.contains("export async function post")
        || s.contains("export async function put")
        || s.contains("export async function delete")
        || s.contains("export async function patch")
        || s.contains("export function get")
        || s.contains("export function post")
        || s.contains("export const get")
        || s.contains("export const post")
}

fn primary_console_statement(snippet: &str) -> &str {
    for line in snippet.lines() {
        let l = line.trim().to_lowercase();
        if l.contains("console.log")
            || l.contains("console.info")
            || l.contains("console.debug")
            || l.contains("console.warn")
            || l.contains("console.error")
        {
            return line.trim();
        }
    }
    snippet.trim()
}

fn looks_like_console_log(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    s.contains("console.log")
        || s.contains("console.info")
        || s.contains("console.debug")
        || s.contains("console.warn")
        || s.contains("console.error")
}

fn is_dfg_taint(issue: &SecurityIssue) -> bool {
    issue.detection_sources.iter().any(|s| {
        let l = s.to_lowercase();
        l.contains("dfg") || l.contains("taint")
    })
}

/// Server-side diagnostic logging (OAuth errors, catch blocks, webhook metadata).
fn looks_like_diagnostic_log_sink(line: &str) -> bool {
    if log_snippet_has_user_input(line) {
        return false;
    }
    let l = line.to_lowercase();
    // Static-prefix or tagged operational logs; reject direct req/body/query interpolation.
    if l.contains("req.body")
        || l.contains("req.query")
        || l.contains("req.params")
        || l.contains("searchparams.get")
        || l.contains("${req")
        || l.contains("${body")
        || l.contains("${params")
        || l.contains("${query")
    {
        return false;
    }
    l.contains("oauth")
        || l.contains("webhook")
        || l.contains("[github")
        || l.contains("[google")
        || l.contains("[agent ")
        || l.contains("error stopping")
        || l.contains("error deleting")
        || l.contains("callback error")
        || l.contains("login failed")
        || l.contains(", error")
        || l.contains(", err")
        || l.ends_with(", error)")
        || l.ends_with(", err)")
}

/// React/JSX (or Vue-ish) string interpolations that pattern engines mislabel as SQLi.
fn looks_like_jsx_or_dom_interpolation(snippet: &str, file: &str) -> bool {
    if snippet_has_raw_sql(snippet) {
        return false;
    }
    let path = file.replace('\\', "/").to_lowercase();
    let is_jsx_file = path.ends_with(".jsx")
        || path.ends_with(".tsx")
        || path.contains("/screens/")
        || path.contains("/components/");
    let s = snippet.trim();
    let lower = s.to_lowercase();

    // Classic JSX expression: {selectedAsset.name || '…'}. Require an actual
    // JSX marker (tag syntax or `className`) — bare `||`/`??`/`?.`/`=>` are
    // ordinary JS/TS operators (optional chaining, arrow-function callbacks)
    // that appear constantly in non-JSX code and previously caused this to
    // misfire on plain callback code like `exec(cmd, (err, out) => {...})`.
    let looks_jsx_expr = (s.contains('{') && s.contains('}'))
        && (lower.contains("classname") || s.contains("</") || s.contains("/>"));

    // JSX / template UI without any SQL surface
    if looks_jsx_expr {
        return true;
    }
    if is_jsx_file
        && !lower.contains("select ")
        && !lower.contains("insert ")
        && !lower.contains("update ")
        && !lower.contains("delete ")
        && !lower.contains("from ")
        && (s.contains('{') || s.contains("`") || lower.contains("return ("))
    {
        return true;
    }
    false
}

fn looks_like_regex_exec(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    if snippet_has_shell_api(&s) {
        return false;
    }
    s.contains("regexp") || s.contains(".exec(")
}

fn looks_like_url_parse_only(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    (s.contains("new url(") || s.contains("url.parse") || s.contains("url.canparse"))
        && !snippet_has_network_io(&s)
}

fn looks_like_session_or_request_only(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    s.contains("getsession")
        || s.contains("getsessionfromrequest")
        || s.contains("auth(")
        || (s.contains("session") && s.contains("request") && !snippet_has_network_io(&s))
}

fn looks_like_safe_sql_template(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    if s.contains("sql.unsafe") || s.contains(".unsafe(") || s.contains("queryraw") {
        return false;
    }
    // String-concat into execute/query — not arithmetic like COALESCE(...) + 1
    if (s.contains(".execute(") || s.contains(".query("))
        && (s.contains(" + req.")
            || s.contains(" + user")
            || s.contains(" + id")
            || s.contains("'+")
            || s.contains("\"+")
            || s.contains("`+")
            || s.contains("+ '")
            || s.contains("+ \"")
            || s.contains("+ `"))
    {
        return false;
    }
    // postgres.js / drizzle / neon tagged templates:
    // sql`…`, sql<number>`…`, client`…`, db`…`, db.execute(sql`…`)
    if s.contains("sql`") || s.contains("client`") || s.contains("db`") {
        return true;
    }
    // `sql<...>` plus a backtick is a weak signal. String-concat SQL on the
    // same snippet is not a tagged template.
    if s.contains("sql<") && s.contains('`') && !snippet_has_string_concat_sql(&s) {
        return true;
    }
    // Generic: await <ident>` … SELECT/UPDATE … ${param}
    if s.contains("${")
        && (s.contains("select ")
            || s.contains("update ")
            || s.contains("insert ")
            || s.contains("delete "))
        && s.contains('`')
        && !snippet_has_string_concat_sql(&s)
    {
        // Likely a tagged template if we see ` before SELECT and ${ inside
        if s.contains('`') && (s.contains("await ") || s.contains('=')) {
            return true;
        }
    }
    false
}

fn snippet_has_string_concat_sql(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    (s.contains("select ") || s.contains("insert ") || s.contains("update ") || s.contains("delete "))
        && (s.contains(" + ") || s.contains("concat(") || s.contains(".format("))
}

fn log_snippet_has_user_input(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    // Check taint sources before static-string early exit (e.g. console.error('x', req.body)).
    if s.contains("req.")
        || s.contains("request.")
        || s.contains("req.body")
        || s.contains("req.params")
        || s.contains("req.query")
        || s.contains("userinput")
        || s.contains("searchparams")
        || s.contains("formdata")
        || s.contains("${req")
        || s.contains("${body")
        || s.contains("${params")
        || s.contains("${query")
        || s.contains("${user")
        || (s.contains(" + ")
            && (s.contains("req.") || s.contains("body") || s.contains("params") || s.contains("query")))
    {
        return true;
    }
    // Static message logs like console.log('Auth token removed') are not injection sinks.
    if looks_like_static_string_only_log(snippet) {
        return false;
    }
    false
}

fn looks_like_syntax_validator_function(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    // try { new Function(code) } catch — parse/validate only
    let has_fn = s.contains("new function(") || s.contains("new function (`");
    let has_try = s.contains("try") || s.contains("catch");
    let looks_validate = s.contains("return true")
        || s.contains("return []")
        || s.contains("syntax")
        || s.contains("parse as")
        || s.contains("validation");
    has_fn && (has_try || looks_validate)
}

fn looks_like_nonsql_prose_sqli(snippet: &str, message: &str) -> bool {
    let s = snippet.to_lowercase();
    let m = message.to_lowercase();
    // Real SQL sinks stay
    if s.contains(".query(")
        || s.contains(".execute(")
        || s.contains("sql`")
        || (s.contains("sql<") && s.contains('`'))
        || s.contains("preparestatement")
    {
        return false;
    }
    if snippet_has_raw_sql(&s) {
        return false;
    }
    // Email / marketing / preference copy
    if s.contains("preferences")
        || s.contains("unsubscribe")
        || s.contains("visit our")
        || s.contains("explore our")
        || s.contains("account request")
        || s.contains("hello ${")
        || s.contains("text:")
        || s.contains("html:")
        || s.contains("subject:")
        || s.contains("recommendation:")
        || m.contains("preferences")
    {
        return true;
    }
    // English "Update your …" without SQL SET clause
    if s.contains("update your") || s.contains("update to version") || s.contains("update to ${")
    {
        return true;
    }
    false
}

/// console.log('literal') / console.info("…") with no interpolation or concat.
fn looks_like_static_string_only_log(snippet: &str) -> bool {
    let line = primary_console_statement(snippet);
    if !looks_like_console_log(line) {
        return false;
    }
    let s = line;
    let lower = s.to_lowercase();
    if lower.contains("${") || s.contains(" + ") || s.contains("concat(") {
        return false;
    }
    // Must look like console.*( '...' ) or console.*( "..." ) optionally with extra string args.
    let Some(paren) = lower.find('(') else {
        return false;
    };
    let args = s[paren + 1..].trim_end_matches(|c| c == ';' || c == ')').trim();
    if args.is_empty() {
        return false;
    }
    // Reject identifier/variable args (not quoted).
    let first = args.chars().next().unwrap_or(' ');
    first == '\'' || first == '"' || first == '`'
}

fn looks_like_noncrypto_random_id(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    if !s.contains("math.random") {
        return false;
    }
    s.contains("tostring(36)")
        || s.contains("requestid")
        || s.contains("request_id")
        || s.contains("correlation")
        || (s.contains("date.now") && s.contains("math.random"))
}

fn looks_like_simulation_randint(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    s.contains("random.randint")
        && (s.contains("risk_score") || s.contains("risk-score") || s.contains("simulate"))
}

fn looks_like_benign_storage_key_name(snippet: &str, message: &str) -> bool {
    let s = snippet.to_lowercase();
    let m = message.to_lowercase();
    if s.contains("eyj") || s.contains("aiza") || s.contains("sk-") || s.contains("akia") {
        return false;
    }
    if m.contains("eyj") || m.contains("aiza") || m.contains("sk-") {
        return false;
    }
    if s.contains("storage_key")
        || s.contains("cache_key")
        || s.contains("sync_queue")
        || s.contains("last_sync")
        || s.contains("drivemaster_")
        || (s.contains("readonly") && s.contains("_key") && (s.contains('\'') || s.contains('"')))
    {
        return true;
    }
    // Entropy-only redaction of app namespace keys (e.g. driv****ache) with no vendor prefix
    let looks_redacted_app_key = s.chars().filter(|c| *c == '*').count() >= 8
        && !s.contains("aiza")
        && !s.contains("eyj")
        && (s.starts_with("driv") || s.contains("cache") || s.contains("sync") || s.contains("queue"));
    looks_redacted_app_key && (m.contains("hardcoded") || m.contains("credential") || m.contains("secret"))
}

fn looks_like_safe_outbound_fetch(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    if !snippet_has_network_io(&s) {
        return false;
    }
    if s.contains("nexturl.origin")
        || s.contains("request.nexturl")
        || s.contains("api.deepseek.com")
        || s.contains("api.openai.com")
        || s.contains("api.github.com")
        || s.contains("googleapis.com")
    {
        return true;
    }
    // BFF / env-configured backend proxy (fixed host — not actionable SSRF)
    if looks_like_env_backend_fetch(&s) {
        return true;
    }
    // Same-origin relative fetch(`/api/...`) — not SSRF (no host/scheme control).
    // Protocol-relative //host is NOT safe.
    if looks_like_relative_same_origin_fetch(&s) {
        return true;
    }
    // const url = `/api/...`; fetch(url)  (enriched multi-line snippets)
    if looks_like_relative_url_var_fetch(&s) {
        return true;
    }
    false
}

/// process.env / static localhost — operator-controlled destination (any codebase).
fn looks_like_env_backend_fetch(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    let has_sink = s.contains("fetch(")
        || s.contains("axios.get")
        || s.contains("axios.post")
        || s.contains("http.get")
        || s.contains("https.get");
    if !has_sink {
        return false;
    }
    let trusted_base = s.contains("process.env.")
        || s.contains("http://localhost")
        || s.contains("https://localhost")
        || s.contains("127.0.0.1");
    if !trusted_base {
        return false;
    }
    // User host/scheme — keep finding
    if s.contains("fetch(req")
        || s.contains("fetch(body")
        || s.contains("fetch(request.")
        || s.contains("axios.get(req")
        || s.contains("axios.post(req")
    {
        return false;
    }
    for marker in [
        "webhookurl",
        "callbackurl",
        "targeturl",
        "redirecturl",
        "remoteurl",
        "proxyurl",
    ] {
        if s.contains(marker) {
            return false;
        }
    }
    // User path/query on env base — medium SSRF, keep
    if (s.contains("req.query") || s.contains("req.params") || s.contains("req.body")
        || s.contains("request.query") || s.contains("searchparams"))
        && (s.contains("path") || s.contains("${req") || s.contains("+ req"))
    {
        return false;
    }
    true
}

/// fetch('/api/...'), fetch(`/api/${id}`), axios.get("/v1/...")
fn looks_like_relative_same_origin_fetch(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    if s.contains("://") || s.contains("`//") || s.contains("'//") || s.contains("\"//") {
        return false;
    }
    // fetch( '/...' ) or fetch( `/...` ) or axios.get('/...')
    s.contains("fetch(`/")
        || s.contains("fetch('/")
        || s.contains("fetch(\"/")
        || s.contains("axios.get(`/")
        || s.contains("axios.get('/")
        || s.contains("axios.get(\"/")
        || s.contains("axios.post(`/")
        || s.contains("axios.post('/")
        || s.contains("axios.post(\"/")
}

/// `const url = \`/api/...\`; await fetch(url)` — relative path assigned then fetched.
fn looks_like_relative_url_var_fetch(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    if s.contains("://") {
        return false;
    }
    let assigns_relative = s.contains("=`/")
        || s.contains("= `/")
        || s.contains("='/")
        || s.contains("= \"/")
        || s.contains("=`/api")
        || s.contains("= `/api")
        || s.contains("='/api")
        || s.contains("=\"/api");
    let fetches_ident = s.contains("fetch(url)")
        || s.contains("fetch( url )")
        || s.contains("fetch(path)")
        || s.contains("fetch(endpoint)")
        || s.contains("fetch(href)")
        || s.contains("axios.get(url)")
        || s.contains("axios.post(url)");
    assigns_relative && fetches_ident
}

fn snippet_has_user_controlled_url(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    s.contains("body.")
        || s.contains("params.")
        || s.contains("query.")
        || s.contains("searchparams")
        || s.contains("userurl")
        || s.contains("user_provided")
        || s.contains("userprovided")
        || ((s.contains("req.url") || s.contains("request.url")) && !s.contains("nexturl"))
        || s.contains("${req")
        || s.contains("formdata")
}

fn looks_like_noncrypto_hash(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    let is_weak_hash = s.contains("createhash('sha1'")
        || s.contains("createhash(\"sha1\"")
        || s.contains("createhash('md5'")
        || s.contains("createhash(\"md5\"")
        || s.contains("createhash(`sha1`")
        || s.contains("createhash(`md5`");
    if !is_weak_hash {
        return false;
    }
    // Cache / fingerprint / non-auth uses. The secret check applies to every
    // marker: `&&` binds tighter than `||`, so it must not sit only on digest(.
    let noncrypto_use = s.contains("cache")
        || s.contains("etag")
        || s.contains("fingerprint")
        || s.contains("checksum")
        || s.contains("digest(");
    if noncrypto_use
        && !s.contains("password")
        && !s.contains("passwd")
        && !s.contains("secret")
    {
        return true;
    }
    false
}

fn looks_like_jwt_scoped_id(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    (s.contains("payload.") || s.contains("session.") || s.contains("userid"))
        && (s.contains("userid") || s.contains("user_id") || s.contains("payload.sub"))
}

fn looks_like_password_word_in_message_only(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    // "Password reset requested for …" mentions the word but does not log a password value
    let mentions_password_word = s.contains("password reset")
        || s.contains("password-reset")
        || s.contains("reset password");
    let logs_password_value = s.contains("password:")
        || s.contains("password =")
        || s.contains("password=")
        || s.contains("${password")
        || s.contains("password)");
    mentions_password_word && !logs_password_value
}

fn looks_like_static_parser_regex(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    // Literal /…/ patterns for HTML/markdown parsing; not new RegExp(userInput).
    // The bare word "regex" is not enough: a comment or `userRegex` would hide
    // a pattern-only ReDoS finding.
    if s.contains("new regexp(") || s.contains("regexp(") {
        return false;
    }
    s.contains("/<")
        || s.contains("[\\s\\s]")
        || s.contains("[\\s\\S]")
        || (s.contains("const ") && s.contains(" = /") && s.contains("/"))
}

fn snippet_has_drizzle_eq(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    s.contains("eq(") || s.contains("and(") || s.contains("or(") || s.contains("drizzle")
}

fn snippet_has_raw_sql(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    // Tagged templates are handled separately as safe
    if looks_like_safe_sql_template(&s) {
        return false;
    }
    // Require SQL shape — English "Update your preferences" must not count.
    let has_select = s.contains("select ") && (s.contains(" from ") || s.contains(" from\n"));
    let has_insert = s.contains("insert ") && s.contains(" into ");
    let has_update = s.contains("update ") && s.contains(" set ");
    let has_delete = s.contains("delete from") || (s.contains("delete ") && s.contains(" from "));
    has_select
        || has_insert
        || has_update
        || has_delete
        || s.contains("raw(")
        || s.contains("execute(")
        || s.contains(".query(")
        || (s.contains("${")
            && (s.contains(" where ") || s.contains(" from "))
            && (has_select || has_insert || has_update || has_delete || s.contains("sql")))
}

fn snippet_has_shell_api(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    s.contains("child_process")
        || s.contains("execfile")
        || s.contains("execsync")
        || s.contains("spawn(")
        || s.contains("spawnsync")
        || s.contains("shell:")
        || s.contains("bash -c")
        || s.contains("cmd.exe")
}

fn snippet_has_network_io(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    s.contains("fetch(")
        || s.contains("axios")
        || s.contains("http.get")
        || s.contains("http.request")
        || s.contains("https.get")
        || s.contains("https.request")
        || s.contains("got(")
        || s.contains("undici")
        || s.contains("node-fetch")
        // `instance.request(url)` is a real SSRF sink (axios-style clients).
        // `.request(` also matches `this.request(cacheKey)`. That over-keeps
        // a finding; dropping it would hide the instance.request form.
        // These shapes do not match `getSessionFromRequest(`.
        || s.contains(".request(")
        || s.contains(" await request(")
        || s.contains("=request(")
        || s.contains("= request(")
}

fn snippet_has_secret_tokens(snippet: &str) -> bool {
    let s = snippet.to_lowercase();
    s.contains("password")
        || s.contains("passwd")
        || s.contains("secret")
        || s.contains("token")
        || s.contains("api_key")
        || s.contains("apikey")
        || s.contains("authorization")
        || s.contains("bearer")
        || s.contains("private_key")
}

fn is_pattern_only(issue: &SecurityIssue) -> bool {
    // An empty list means the analyzer did not record a source. That is not
    // evidence the hit was pattern-only, so it stays in the report.
    if issue.detection_sources.is_empty() {
        return false;
    }
    issue.detection_sources.iter().all(|s| {
        let l = s.to_lowercase();
        l.contains("pattern") || l.contains("regex") || l.contains("rule")
    })
}

/// Like `is_pattern_only`, but never true for Critical-severity findings.
///
/// Several branches below drop a finding partly because no analyzer beyond
/// the regex pattern matcher corroborated it (no `dfg-taint` or similar in
/// `detection_sources`). That's a reasonable bar for a medium/low finding,
/// but taint/dataflow corroboration isn't guaranteed to complete for every
/// file in a large batch (e.g. under load), so gating a Critical finding's
/// visibility on it means a real vulnerability can vanish from the report
/// with zero indication anything was dropped. An occasional Critical false
/// positive costs a human a few seconds to dismiss; a silently dropped
/// Critical true positive costs much more.
fn is_unconfirmed_pattern_only(issue: &SecurityIssue) -> bool {
    issue.severity != Severity::Critical && is_pattern_only(issue)
}

/// Drop remediation text that clearly belongs to a different vulnerability class.
fn sanitize_remediation(mut issue: SecurityIssue) -> SecurityIssue {
    let Some(ref fix) = issue.fix_suggestion else {
        return issue;
    };
    let fix_l = fix.to_lowercase();
    let cwe = issue
        .cwe_id
        .as_deref()
        .map(normalize_cwe)
        .unwrap_or_default();
    let ty = issue.issue_type.to_lowercase();

    let shellish = fix_l.contains("execfile")
        || fix_l.contains("child_process")
        || fix_l.contains("shell")
        || fix_l.contains("spawn(")
        || fix_l.contains("escapeshellarg");
    let sqlish = fix_l.contains("parameterized")
        || fix_l.contains("prepared statement")
        || fix_l.contains("sql injection")
        || fix_l.contains("sequelize");

    let mismatched = if cwe == "cwe-918" || ty.contains("ssrf") {
        shellish || sqlish
    } else if cwe == "cwe-117"
        || cwe == "cwe-20"
        || ty.contains("log injection")
        || ty.contains("log_injection")
    {
        shellish || sqlish
    } else if cwe == "cwe-89" || ty.contains("sql") {
        fix_l.contains("sanitize html") || fix_l.contains("dompurify") || shellish
    } else if cwe == "cwe-79" || ty.contains("xss") {
        sqlish || shellish
    } else if cwe == "cwe-200" || cwe == "cwe-532" {
        shellish || sqlish
    } else {
        false
    };

    if mismatched {
        issue.fix_suggestion = None;
    }
    issue
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::types::{AnalysisResult, ScanSummary, Severity};

    fn issue(ty: &str, cwe: &str, line: u32, snippet: &str) -> SecurityIssue {
        SecurityIssue {
            issue_type: ty.to_string(),
            severity: Severity::High,
            line,
            column: None,
            end_line: None,
            message: "test".into(),
            code_snippet: Some(snippet.into()),
            cvss_score: None,
            cwe_id: Some(cwe.into()),
            cve_ids: vec![],
            confidence: Some(80),
            ml_enhanced: None,
            ml_confidence: None,
            fix_suggestion: None,
            references: vec![],
            owasp_category: None,
            rule_id: None,
            tags: vec![],
            detection_sources: vec!["pattern".into()],
            cost_impact: None,
            trace_lines: vec![],
            sanitizers: vec![],
        }
    }

    fn dfg_issue(ty: &str, cwe: &str, line: u32, snippet: &str) -> SecurityIssue {
        let mut iss = issue(ty, cwe, line, snippet);
        iss.detection_sources = vec!["dfg-taint".into()];
        iss.confidence = Some(100);
        iss
    }

    #[test]
    fn strips_unc_and_slashes() {
        let p = normalize_display_path(r"\\?\C:\Users\me\proj\app\api\route.ts");
        assert!(!p.starts_with(r"\\?\"));
        assert!(!p.contains('\\') || p.contains('/'));
    }

    #[test]
    fn drops_regex_exec_as_command_injection() {
        let iss = issue(
            "OS Command Injection",
            "CWE-78",
            80,
            "const m = articleRegex.exec(html);",
        );
        assert!(is_likely_false_positive("app/api/data/import/route.ts", &iss));
    }

    #[test]
    fn drops_url_parse_as_ssrf() {
        let iss = issue(
            "SSRF",
            "CWE-918",
            47,
            "const u = new URL(raw); return u.hostname;",
        );
        assert!(is_likely_false_positive("lib/credentials.ts", &iss));
    }

    #[test]
    fn drops_console_log_as_sqli() {
        let iss = issue(
            "SQL Injection",
            "CWE-89",
            133,
            "console.log('Approved user', email);",
        );
        assert!(is_likely_false_positive(
            "app/api/admin/approve-user/route.ts",
            &iss
        ));
    }

    #[test]
    fn drops_route_export_infinite_loop() {
        let iss = issue(
            "Infinite Loop",
            "CWE-835",
            10,
            "export async function POST(req: Request) {",
        );
        assert!(is_likely_false_positive("app/api/foo/route.ts", &iss));
    }

    #[test]
    fn drops_cve_lookup_examples() {
        let iss = issue(
            "XSS",
            "CWE-79",
            20,
            "vulnerableCode: 'element.innerHTML = userInput'",
        );
        assert!(is_likely_false_positive(
            "lib/services/cve-lookup.ts",
            &iss
        ));
    }

    #[test]
    fn keeps_real_innerhtml_xss() {
        let iss = issue(
            "XSS",
            "CWE-79",
            110,
            "el.innerHTML = apiResponse.message;",
        );
        assert!(!is_likely_false_positive(
            "app/api/test-login/page.tsx",
            &iss
        ));
    }

    #[test]
    fn keeps_real_fetch_ssrf() {
        let iss = issue(
            "SSRF",
            "CWE-918",
            40,
            "const res = await fetch(userProvidedUrl);",
        );
        assert!(!is_likely_false_positive("app/api/proxy/route.ts", &iss));
    }

    #[test]
    fn drops_session_as_ssrf() {
        let iss = issue(
            "Server-Side Request Forgery (SSRF)",
            "CWE-918",
            30,
            "const session = getSessionFromRequest(request)",
        );
        assert!(is_likely_false_positive(
            "app/api/admin/about/core-values/[id]/route.ts",
            &iss
        ));
    }

    #[test]
    fn drops_client_tagged_template_sqli() {
        let iss = issue(
            "SQL Injection",
            "CWE-89",
            124,
            "const subscription = await client`\n      SELECT id, email FROM notification_subscriptions WHERE id = ${validatedData.subscriptionId}\n    `",
        );
        assert!(is_likely_false_positive(
            "app/api/notifications/preferences/route.ts",
            &iss
        ));
    }

    #[test]
    fn drops_same_origin_oauth_fetch() {
        let iss = issue(
            "SSRF",
            "CWE-918",
            126,
            "const signInResponse = await fetch(`${request.nextUrl.origin}/api/auth/oauth/callback`, {",
        );
        assert!(is_likely_false_positive(
            "app/api/auth/oauth/github/route.ts",
            &iss
        ));
    }

    #[test]
    fn drops_sha1_cache_key() {
        let iss = issue(
            "Weak hash algorithm (MD5/SHA-1)",
            "CWE-328",
            50,
            "`search-analytics:${createHash('sha1').update(JSON.stringify(payload)).digest('hex')}`",
        );
        assert!(is_likely_false_positive(
            "app/api/gsc/searchAnalytics/route.ts",
            &iss
        ));
    }

    #[test]
    fn keeps_sha1_of_password_when_snippet_also_mentions_cache() {
        let iss = issue(
            "Weak hash algorithm (MD5/SHA-1)",
            "CWE-328",
            12,
            "cache.set(key, createHash('sha1').update(password).digest('hex'))",
        );
        assert!(!is_likely_false_positive("app/api/session/route.ts", &iss));
    }

    #[test]
    fn empty_detection_sources_are_not_treated_as_pattern_only() {
        let mut iss = issue(
            "Weak hash algorithm (MD5/SHA-1)",
            "CWE-328",
            50,
            "`search-analytics:${createHash('sha1').update(JSON.stringify(payload)).digest('hex')}`",
        );
        iss.detection_sources.clear();
        assert!(!is_pattern_only(&iss));
        assert!(!is_likely_false_positive(
            "app/api/gsc/searchAnalytics/route.ts",
            &iss
        ));
    }

    #[test]
    fn nexturl_does_not_count_as_a_user_controlled_request_url() {
        assert!(!snippet_has_user_controlled_url(
            "const url = new URL(req.url); url.origin === request.nextUrl.origin"
        ));
        assert!(snippet_has_user_controlled_url("await fetch(req.url)"));
        assert!(snippet_has_user_controlled_url("await fetch(request.url)"));
    }

    #[test]
    fn axios_post_double_quote_is_same_origin() {
        assert!(looks_like_relative_same_origin_fetch(
            r#"await axios.post("/api/x", body)"#
        ));
    }

    #[test]
    fn sql_generic_with_concat_is_not_a_safe_template() {
        assert!(!looks_like_safe_sql_template(
            "const q = sql<string>`unused` + userInput + \" SELECT * FROM users\""
        ));
        assert!(looks_like_safe_sql_template(
            "await sql<number>`SELECT id FROM t WHERE id = ${id}`"
        ));
    }

    #[test]
    fn word_regex_alone_is_not_a_static_parser() {
        assert!(!looks_like_static_parser_regex(
            "// validate against regex\nconst userRegex = input"
        ));
        assert!(looks_like_static_parser_regex("const re = /<[^>]+>/"));
    }

    #[test]
    fn drops_admin_pattern_idor() {
        let iss = issue(
            "Insecure Direct Object Reference (IDOR)",
            "CWE-639",
            170,
            "export async function DELETE(\n  request: NextRequest,\n  { params }: { params: Promise<{ id: string }> }\n)",
        );
        assert!(is_likely_false_positive(
            "app/api/admin/categories/[id]/route.ts",
            &iss
        ));
    }

    #[test]
    fn drops_postgres_tagged_template_sqli() {
        let iss = issue(
            "SQL Injection",
            "CWE-89",
            115,
            "const [existingCategory] = await sql`\n        SELECT id FROM blog_categories WHERE id = ${categoryId}\n      `",
        );
        assert!(is_likely_false_positive(
            "app/api/admin/blog/categories/[id]/route.ts",
            &iss
        ));
    }

    #[test]
    fn drops_math_random_request_id() {
        let iss = issue(
            "Use of Insufficiently Random Values",
            "CWE-330",
            63,
            "const requestId = `audit_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`",
        );
        assert!(is_likely_false_positive(
            "app/api/admin/audit-logs/route.ts",
            &iss
        ));
    }

    #[test]
    fn drops_static_console_log_injection() {
        let iss = issue(
            "Log Injection",
            "CWE-117",
            53,
            "console.log(`[Analyzer WS] Client connected. Total clients: ${clients.size}`)",
        );
        assert!(is_likely_false_positive(
            "app/api/admin/analyzer/ws/route.ts",
            &iss
        ));
    }

    #[test]
    fn clears_mismatched_log_injection_shell_fix() {
        let mut iss = issue(
            "Log Injection",
            "CWE-117",
            1,
            "console.log(req.body);",
        );
        iss.fix_suggestion = Some("Use child_process.execFile instead".into());
        let cleaned = sanitize_remediation(iss);
        assert!(cleaned.fix_suggestion.is_none());
    }

    #[test]
    fn clears_mismatched_ssrf_shell_fix() {
        let mut iss = issue("SSRF", "CWE-918", 1, "await fetch(url);");
        iss.fix_suggestion = Some("Use execFile instead of exec".into());
        let cleaned = sanitize_remediation(iss);
        assert!(cleaned.fix_suggestion.is_none());
    }

    #[test]
    fn clears_xss_fix_that_talks_about_sql() {
        let mut iss = issue("XSS", "CWE-79", 1, "el.innerHTML = name;");
        iss.fix_suggestion = Some("Use a parameterized query or prepared statement".into());
        let cleaned = sanitize_remediation(iss);
        assert!(cleaned.fix_suggestion.is_none());
    }

    #[test]
    fn keeps_xss_fix_that_sanitizes_html() {
        let mut iss = issue("XSS", "CWE-79", 1, "el.innerHTML = name;");
        iss.fix_suggestion = Some("Sanitize HTML with DOMPurify before assigning".into());
        let cleaned = sanitize_remediation(iss);
        assert!(cleaned.fix_suggestion.is_some());
    }

    #[test]
    fn clears_sqli_fix_that_only_sanitizes_html() {
        let mut iss = issue("SQL Injection", "CWE-89", 1, "db.query(userInput)");
        iss.fix_suggestion = Some("Sanitize HTML with DOMPurify".into());
        let cleaned = sanitize_remediation(iss);
        assert!(cleaned.fix_suggestion.is_none());
    }

    #[test]
    fn keeps_sqli_fix_that_uses_a_prepared_statement() {
        let mut iss = issue("SQL Injection", "CWE-89", 1, "db.query(userInput)");
        iss.fix_suggestion = Some("Use a prepared statement".into());
        let cleaned = sanitize_remediation(iss);
        assert!(cleaned.fix_suggestion.is_some());
    }

    #[test]
    fn keeps_findings_in_analyzer_implementation() {
        let iss = issue("XSS", "CWE-79", 40, "el.innerHTML = apiResponse.message;");
        assert!(!is_likely_false_positive(
            "lib/services/static-analyzer/integrations/github-app-webhook-handler.ts",
            &iss
        ));
        assert!(!is_likely_false_positive(
            "lib/services/llm-code-analyzer.ts",
            &iss
        ));
        assert!(!is_likely_false_positive(
            "lib/services/autonomous-migration-agent/action-executors.ts",
            &iss
        ));
        assert!(is_likely_false_positive(
            "lib/services/static-analyzer/rules/packs/match-ast-patterns.ts",
            &iss
        ));
    }

    #[test]
    fn drops_drizzle_typed_sql_tag() {
        let iss = issue(
            "SQL Injection",
            "CWE-89",
            566,
            ".select({ totalViews: sql<number>`sum(${contentItems.viewCount})` })",
        );
        assert!(is_likely_false_positive(
            "lib/services/case-study-service.ts",
            &iss
        ));
    }

    #[test]
    fn drops_relative_api_fetch_ssrf() {
        let iss = issue(
            "SSRF",
            "CWE-918",
            793,
            "const response = await fetch(`/api/blog/analytics/likes?${searchParams}`)",
        );
        assert!(is_likely_false_positive(
            "lib/services/client-blog-service.ts",
            &iss
        ));
    }

    #[test]
    fn drops_email_update_preferences_as_sqli() {
        let iss = issue(
            "SQL Injection",
            "CWE-89",
            354,
            "- Update your preferences: ${preferencesUrl}",
        );
        assert!(is_likely_false_positive(
            "lib/services/email-service.ts",
            &iss
        ));
    }

    #[test]
    fn drops_drizzle_execute_sql_with_arithmetic_plus() {
        let iss = issue(
            "SQL Injection",
            "CWE-89",
            320,
            "await this.db.execute(\nsql`UPDATE blog_posts SET view_count = COALESCE(view_count, 0) + 1 WHERE id = ${postId}`\n)",
        );
        assert!(is_likely_false_positive(
            "lib/services/blog-database-service.ts",
            &iss
        ));
    }

    #[test]
    fn drops_env_backend_url_fetch_ssrf() {
        let iss = issue(
            "SSRF",
            "CWE-918",
            12,
            "const base = process.env.SERVICE_URL || 'http://localhost:8081';\nawait fetch(`${base}/v1/users`);",
        );
        assert!(is_likely_false_positive(
            "lib/services/user-service.ts",
            &iss
        ));
    }

    #[test]
    fn keeps_backend_url_with_user_path_ssrf() {
        let iss = issue(
            "SSRF",
            "CWE-918",
            12,
            "const base = process.env.API_URL;\nawait fetch(`${base}/${req.query.path}`);",
        );
        assert!(!is_likely_false_positive(
            "app/api/proxy/route.ts",
            &iss
        ));
    }

    #[test]
    fn drops_env_backend_url_fetch_ssrf_when_high_severity() {
        // Same shape as `drops_env_backend_url_fetch_ssrf`, but pinned to High to
        // document that severity — not just the snippet — governs the drop.
        let iss = SecurityIssue {
            severity: Severity::High,
            ..issue(
                "SSRF",
                "CWE-918",
                50,
                "const defsRes = await fetch(`${BACKEND_URL}/api/v1/custom-fields`, {",
            )
        };
        assert!(is_likely_false_positive(
            "app/api/assets/export/route.ts",
            &iss
        ));
    }

    #[test]
    fn keeps_pattern_only_ssrf_when_critical_severity() {
        // Regression test: a Critical finding whose only corroboration is the
        // regex pattern matcher (no dfg-taint in detection_sources) must never
        // be silently dropped as noise, even when the snippet alone doesn't
        // obviously show a user-controlled URL segment. Real case: taint/
        // dataflow analysis doesn't reliably corroborate every finding in a
        // large batch, and losing a Critical SSRF finding without any trace
        // in the report is worse than an occasional false positive.
        let iss = SecurityIssue {
            severity: Severity::Critical,
            ..issue(
                "SSRF",
                "CWE-918",
                50,
                "const defsRes = await fetch(`${BACKEND_URL}/api/v1/custom-fields`, {",
            )
        };
        assert!(!is_likely_false_positive(
            "app/api/assets/export/route.ts",
            &iss
        ));
    }

    #[test]
    fn is_unconfirmed_pattern_only_exempts_critical() {
        let pattern_only = issue("SQL Injection", "CWE-89", 10, "x");
        assert_eq!(pattern_only.severity, Severity::High);
        assert!(is_unconfirmed_pattern_only(&pattern_only));

        let critical_pattern_only = SecurityIssue {
            severity: Severity::Critical,
            ..issue("SQL Injection", "CWE-89", 10, "x")
        };
        assert!(!is_unconfirmed_pattern_only(&critical_pattern_only));

        let critical_taint_confirmed = SecurityIssue {
            severity: Severity::Critical,
            ..dfg_issue("SQL Injection", "CWE-89", 10, "x")
        };
        assert!(!is_unconfirmed_pattern_only(&critical_taint_confirmed));
    }

    #[test]
    fn drops_relative_url_var_then_fetch() {
        let iss = issue(
            "SSRF",
            "CWE-918",
            244,
            "const url = `/api/admin/about/team${params.toString() ? `?${params}` : ''}`\nconst response = await fetch(url)",
        );
        assert!(is_likely_false_positive(
            "lib/services/dynamic-about-service.ts",
            &iss
        ));
    }

    #[test]
    fn drops_docs_example_sqli_string() {
        let iss = issue(
            "sql_injection",
            "CWE-89",
            639,
            "\"code\": \"const userInput = req.query.id; db.query(userInput);\"",
        );
        assert!(is_likely_false_positive(
            "lib/services/documentation-service.ts",
            &iss
        ));
    }

    #[test]
    fn drops_yaml_json_schema_as_deser() {
        let iss = issue(
            "Deserialization of Untrusted Data",
            "CWE-502",
            606,
            "const parsed = yaml.load(code, { schema: yaml.JSON_SCHEMA })",
        );
        assert!(is_likely_false_positive(
            "lib/services/static-analyzer/languages/docker-compose.ts",
            &iss
        ));
    }

    #[test]
    fn filter_noise_updates_totals() {
        let results = ScanResults {
            files: vec![(
                "app/api/x.ts".into(),
                AnalysisResult {
                    security_issues: vec![
                        issue(
                            "OS Command Injection",
                            "CWE-78",
                            1,
                            "re.exec(s)",
                        ),
                        issue(
                            "XSS",
                            "CWE-79",
                            2,
                            "el.innerHTML = x;",
                        ),
                    ],
                    ..Default::default()
                },
            )],
            total_issues: 2,
            scan_duration_ms: 0,
            summary: Some(ScanSummary {
                total_findings: 2,
                llm_status: "SUCCESS".into(),
                ..ScanSummary::default()
            }),
            provenance: None,
        };
        let (out, stats) = filter_noise(&results);
        assert_eq!(stats.dropped, 1);
        assert_eq!(out.total_issues, 1);
        assert_eq!(out.summary.as_ref().map(|s| s.llm_status.as_str()), Some("SUCCESS"));
        let normalized = normalize_result_paths(results);
        assert_eq!(
            normalized.summary.as_ref().map(|s| s.total_findings),
            Some(2)
        );
    }

    #[test]
    fn drops_jsx_interpolation_as_sqli() {
        let iss = issue(
            "SQL Injection",
            "CWE-89",
            315,
            "{selectedAsset.name || 'Unknown asset'}",
        );
        assert!(is_likely_false_positive(
            r"src/screens/CheckoutScreen.js",
            &iss
        ));
    }

    #[test]
    fn drops_static_console_log_as_log_injection() {
        let iss = issue(
            "log_injection",
            "CWE-20",
            58,
            "console.log('Auth token removed from secure storage');",
        );
        assert!(is_likely_false_positive("src/api.js", &iss));
    }

    #[test]
    fn drops_oauth_console_error_dfg_log_injection() {
        let iss = dfg_issue(
            "log_injection",
            "CWE-20",
            28,
            "console.error('[Google Auth] OAuth error:', error)",
        );
        assert!(is_likely_false_positive("app/api/auth/google/callback/route.ts", &iss));
    }

    #[test]
    fn drops_catch_console_error_dfg_log_injection() {
        let iss = dfg_issue(
            "log_injection",
            "CWE-20",
            315,
            "console.error('Error stopping services:', error)",
        );
        assert!(is_likely_false_positive("app/api/analyzer/refresh/route.ts", &iss));
    }

    #[test]
    fn drops_webhook_console_log_with_request_context() {
        let snippet = "const payload = await request.json()\n\nconsole.log(`[GitHub Webhook] Received ${eventType} event (delivery: ${deliveryId})`)";
        let iss = dfg_issue("log_injection", "CWE-20", 80, snippet);
        assert!(is_likely_false_positive("app/api/github/webhook/route.ts", &iss));
    }

    #[test]
    fn drops_agent_project_console_error_dfg() {
        let iss = dfg_issue(
            "log_injection",
            "CWE-20",
            96,
            "console.error(`[Agent ${data.projectId}] Error:`, error, { recoverable })",
        );
        assert!(is_likely_false_positive(
            "app/api/legacy-migration/agent/route.ts",
            &iss
        ));
    }

    #[test]
    fn keeps_console_error_with_req_body_interpolation() {
        let iss = dfg_issue(
            "log_injection",
            "CWE-20",
            1,
            "console.error('payload:', req.body)",
        );
        assert!(!is_likely_false_positive("app/api/x/route.ts", &iss));
    }

    #[test]
    fn ai_heuristic_detection() {
        let mut iss = issue("ai_heuristic", "CWE-000", 2, "import x from '@/foo'");
        assert!(is_ai_heuristic_issue(&iss));
        iss.issue_type = "SomethingElse".into();
        iss.detection_sources = vec!["ai-heuristic".into()];
        assert!(is_ai_heuristic_issue(&iss));
    }
}
