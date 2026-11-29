//! Deterministic, auto-applicable remediations for offline (and fallback) fixes.
//!
//! Only structural (AST/syntax-changing) mechanical replacements are offered.
//! Comment-only "hints" are never returned as fixes — callers treat `None`
//! as "No automated fix available".

use super::types::{Fix, FixRecommendation, SecurityIssue};

/// Prefer a remote/hybrid fix when present; otherwise fall back to mechanical.
/// Used by cloud/local fix arms so remote wins when `/api/fix` returns a patch.
pub fn prefer_remote_or_mechanical(
    remote: Option<FixRecommendation>,
    mechanical: Option<FixRecommendation>,
) -> Option<FixRecommendation> {
    match remote {
        Some(r)
            if !is_comment_only_patch(
                &r.primary_fix.vulnerable_pattern,
                &r.primary_fix.fixed_code,
            ) && !looks_like_advisory_prose(&r.primary_fix.fixed_code)
                && patch_safety_reason(
                    &r.primary_fix.vulnerable_pattern,
                    &r.primary_fix.fixed_code,
                )
                .is_none() =>
        {
            Some(r)
        }
        _ => mechanical,
    }
}

/// Prose tutorials / remediation essays — not applyable patches.
pub fn looks_like_advisory_prose(fixed: &str) -> bool {
    let s = fixed.to_lowercase();
    if s.contains("recommended fix")
        || s.contains("recommended libraries")
        || s.contains("prevent directory traversal")
        || s.contains("sanitize error messages")
        || s.contains("implement role-based")
        || s.contains("never trust user-supplied")
        || s.contains("use middleware to enforce")
        || s.contains("validate file paths against")
        || s.contains("replace printstacktrace")
        || s.contains("use dtos to control")
    {
        return true;
    }
    // Multi-language tutorial blobs (often include `const` examples that fool code detectors)
    if s.contains("example:")
        && (s.contains("javascript") || s.contains("python") || s.contains("php") || s.contains("java"))
    {
        return true;
    }
    if s.lines().filter(|l| !l.trim().is_empty()).count() >= 4
        && (s.contains("dompurify") || s.contains("path.resolve") || s.contains("realpath"))
    {
        return true;
    }
    // Long imperative English with no assignment / call structure on the first line
    let first = s.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
    if first.len() > 60
        && !first.contains('=')
        && !first.contains('(')
        && (first.starts_with("use ")
            || first.starts_with("avoid ")
            || first.starts_with("prefer ")
            || first.starts_with("always ")
            || first.starts_with("never ")
            || first.starts_with("sanitize ")
            || first.starts_with("validate ")
            || first.starts_with("implement "))
    {
        return true;
    }
    false
}

/// Suggest a fix for an issue found in `code` (uses the reported line).
pub fn suggest_fix(
    issue: &SecurityIssue,
    code: &str,
    language: Option<&str>,
) -> Option<FixRecommendation> {
    let lines: Vec<&str> = code.lines().collect();
    let line_idx = (issue.line as usize).saturating_sub(1);
    if line_idx >= lines.len() {
        return None;
    }
    let vulnerable_line = lines[line_idx].to_string();
    let trimmed = vulnerable_line.trim();

    let fix = mechanical_fix(issue, trimmed, language)?;
    // Belt-and-suspenders: never surface comment-only patches.
    if is_comment_only_patch(&fix.vulnerable_pattern, &fix.fixed_code) {
        return None;
    }
    Some(FixRecommendation {
        primary_fix: fix,
        alternative_fixes: vec![],
        context: Some("Deterministic remediation".to_string()),
    })
}

/// Refuse patches that are too easy to apply in the wrong place, or large
/// enough to replace a local edit with an arbitrary blob.
///
/// A same-sized malicious replacement still looks like a real fix. This only
/// stops ambiguous targets and oversized writes.
pub fn patch_safety_reason(vulnerable: &str, fixed: &str) -> Option<&'static str> {
    if vulnerable.contains('\0') || fixed.contains('\0') {
        return Some("patch contains a NUL byte");
    }
    if pattern_too_weak(vulnerable) {
        return Some("vulnerable pattern is too short or ambiguous to apply safely");
    }
    if replacement_too_large(vulnerable, fixed) {
        return Some("replacement is too large to apply as a local patch");
    }
    None
}

fn pattern_too_weak(pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.chars().count() < 3 {
        return true;
    }
    // Bare identifiers ("user", "id", "eval") substring-match the wrong token.
    // A syntactic anchor (call, member, operator, quote) is specific enough.
    let bare_ident = trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_');
    bare_ident && trimmed.chars().count() < 12
}

fn replacement_too_large(pattern: &str, replacement: &str) -> bool {
    const ABS_CAP: usize = 8 * 1024;
    let byte_cap = pattern
        .len()
        .saturating_mul(8)
        .max(pattern.len().saturating_add(2048))
        .min(ABS_CAP);
    if replacement.len() > byte_cap {
        return true;
    }
    let line_cap = pattern.lines().count().max(1).saturating_mul(8).max(32);
    replacement.lines().count() > line_cap
}

/// True when `fixed_code` only adds comments / prose and does not change executable syntax.
pub fn is_comment_only_patch(vulnerable: &str, fixed: &str) -> bool {
    let vul = vulnerable.trim();
    let fix = fixed.trim();
    if fix.is_empty() {
        return true;
    }
    if fix == vul {
        return true;
    }

    let code_lines: Vec<&str> = fix
        .lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with("//")
                && !l.starts_with("/*")
                && !l.starts_with('*')
                && !l.starts_with("Recommended")
        })
        .collect();

    if code_lines.is_empty() {
        return true;
    }

    let remaining = code_lines.join("\n");
    if remaining == vul {
        return true;
    }

    // Vulnerable line preserved with only comment lines added around it.
    if fix.contains(vul) {
        let without = fix.replacen(vul, "", 1);
        let only_comments = without.lines().all(|l| {
            let t = l.trim();
            t.is_empty() || t.starts_with("//") || t.starts_with("/*") || t.starts_with('*')
        });
        if only_comments {
            return true;
        }
    }

    false
}

fn mechanical_fix(issue: &SecurityIssue, line: &str, language: Option<&str>) -> Option<Fix> {
    // Prefer concrete pack-declared fixes attached during analyze (tag pack-fix
    // or a code-like fix_suggestion that is not prose).
    if let Some(suggested) = issue.fix_suggestion.as_ref() {
        let trimmed = suggested.trim();
        let is_pack = issue.tags.iter().any(|t| t == "pack-fix");
        let looks_like_code = trimmed.contains('=')
            || trimmed.contains('(')
            || trimmed.contains(';')
            || trimmed.contains('{');
        let looks_like_prose = trimmed.starts_with("Use ")
            || trimmed.starts_with("Never ")
            || trimmed.starts_with("Prefer ")
            || trimmed.starts_with("Avoid ")
            || trimmed.starts_with("// Recommended");
        if (is_pack || looks_like_code) && !looks_like_prose && trimmed != line.trim() {
            return Some(auto_fix(
                line,
                trimmed,
                if is_pack { 90 } else { 80 },
                if is_pack {
                    "Applied pack-declared declarative fix"
                } else {
                    "Applied analyzer-provided fix"
                },
            ));
        }
    }

    let kind = issue.issue_type.to_lowercase();

    // Weak crypto: md5( → sha256( / createHash('md5') → createHash('sha256')
    if kind.contains("weak crypt") || kind.contains("md5") || kind.contains("sha1") {
        if let Some(fixed) = replace_ci(line, "md5(", "sha256(") {
            return Some(auto_fix(line, &fixed, 88, "Replace MD5 with SHA-256"));
        }
        if let Some(fixed) = replace_ci(line, "sha1(", "sha256(") {
            return Some(auto_fix(line, &fixed, 88, "Replace SHA-1 with SHA-256"));
        }
        if let Some(fixed) = replace_ci(line, "createHash('md5')", "createHash('sha256')") {
            return Some(auto_fix(line, &fixed, 90, "Use SHA-256 digest"));
        }
        if let Some(fixed) = replace_ci(line, "createHash(\"md5\")", "createHash(\"sha256\")") {
            return Some(auto_fix(line, &fixed, 90, "Use SHA-256 digest"));
        }
        if let Some(fixed) = replace_ci(line, "hashlib.md5", "hashlib.sha256") {
            return Some(auto_fix(line, &fixed, 88, "Use hashlib.sha256"));
        }
        if let Some(fixed) = replace_ci(line, "hashlib.sha1", "hashlib.sha256") {
            return Some(auto_fix(line, &fixed, 88, "Use hashlib.sha256"));
        }
    }

    // XSS: .innerHTML = → .textContent =
    if kind.contains("xss") {
        if let Some(fixed) = replace_ci(line, ".innerHTML", ".textContent") {
            return Some(auto_fix(
                line,
                &fixed,
                82,
                "Prefer textContent over innerHTML to avoid XSS",
            ));
        }
        if line.contains("document.write") {
            let fixed = line.replacen("document.write", "/* removed document.write */ void", 1);
            return Some(auto_fix(
                line,
                &fixed,
                75,
                "Avoid document.write; prefer DOM APIs",
            ));
        }
    }

    // Python unsafe yaml.load(
    if kind.contains("deserial") || line.contains("yaml.load(") {
        if line.contains("yaml.load(") && !line.contains("Loader=") && !line.contains("safe_load") {
            let fixed = line.replacen("yaml.load(", "yaml.safe_load(", 1);
            return Some(auto_fix(
                line,
                &fixed,
                92,
                "Use yaml.safe_load to avoid arbitrary object construction",
            ));
        }
    }

    // JS/TS: JSON.parse is safer than eval for data (only when clearly JSON-ish)
    if kind.contains("code injection") && line.contains("eval(") {
        // Only auto-fix trivial eval(JSON-looking) patterns — still high confidence
        // when argument is a string literal starting with { or [
        if looks_like_json_eval(line) {
            let fixed = line.replacen("eval(", "JSON.parse(", 1);
            return Some(auto_fix(
                line,
                &fixed,
                80,
                "Parse JSON with JSON.parse instead of eval",
            ));
        }
    }

    // Hardcoded credentials: only offer a structural env-var substitution when obvious.
    if kind.contains("hardcoded") {
        if let Some(fixed) = replace_quoted_literal_with_env(line, language) {
            return Some(Fix {
                vulnerable_pattern: line.to_string(),
                fixed_code: fixed,
                confidence: 70,
                explanation: Some(
                    "Replace hardcoded secret literal with process.env / environment lookup".into(),
                ),
                cve_reference: issue.cwe_id.clone(),
                auto_applicable: false,
            });
        }
        return None;
    }

    None
}

fn replace_quoted_literal_with_env(line: &str, language: Option<&str>) -> Option<String> {
    let expr = secret_env_expr(language)?;
    // First quoted span only. A closer of the other quote (`'secret"`) does
    // not match. An apostrophe inside a single-quoted literal (`'it's'`)
    // matches only through that apostrophe, so the suggestion can look
    // malformed. Escapes are not handled. The suggestion stays non-auto.
    let re = regex::Regex::new(r#"'[^']+'|"[^"]+""#).ok()?;
    if !re.is_match(line) {
        return None;
    }
    Some(re.replace(line, regex::NoExpand(expr)).into_owned())
}

fn secret_env_expr(language: Option<&str>) -> Option<&'static str> {
    match language.unwrap_or("").trim().to_ascii_lowercase().as_str() {
        "javascript" | "js" | "typescript" | "ts" | "jsx" | "tsx" => {
            Some("process.env.SECRET_VALUE")
        }
        "python" | "py" => Some("os.environ[\"SECRET_VALUE\"]"),
        "ruby" | "rb" => Some("ENV[\"SECRET_VALUE\"]"),
        "php" => Some("getenv('SECRET_VALUE')"),
        "java" | "kotlin" | "scala" => Some("System.getenv(\"SECRET_VALUE\")"),
        "go" | "golang" => Some("os.Getenv(\"SECRET_VALUE\")"),
        "csharp" | "c#" | "cs" => Some("Environment.GetEnvironmentVariable(\"SECRET_VALUE\")"),
        "rust" | "rs" => Some("std::env::var(\"SECRET_VALUE\").unwrap_or_default()"),
        "c" => Some("getenv(\"SECRET_VALUE\")"),
        "cpp" | "c++" => Some("std::getenv(\"SECRET_VALUE\")"),
        _ => None,
    }
}

fn auto_fix(vulnerable: &str, fixed: &str, confidence: u8, explanation: &str) -> Fix {
    Fix {
        vulnerable_pattern: vulnerable.to_string(),
        fixed_code: fixed.to_string(),
        confidence,
        explanation: Some(explanation.to_string()),
        cve_reference: None,
        auto_applicable: true,
    }
}

/// ASCII case-insensitive index into `haystack`. The returned offset and
/// `offset + needle.len()` are char boundaries, so the caller can slice
/// `haystack` without panicking when a preceding character expands under
/// Unicode lowercasing (for example Turkish `İ`).
fn find_ignore_ascii_case(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() || !needle.is_ascii() {
        return None;
    }
    let needle_len = needle.len();
    let bytes = haystack.as_bytes();
    if needle_len > bytes.len() {
        return None;
    }
    let mut i = 0;
    while i + needle_len <= bytes.len() {
        let end = i + needle_len;
        if haystack.is_char_boundary(i)
            && haystack.is_char_boundary(end)
            && haystack[i..end].eq_ignore_ascii_case(needle)
        {
            return Some(i);
        }
        i += haystack[i..].chars().next()?.len_utf8();
    }
    None
}

fn replace_ci(haystack: &str, from: &str, to: &str) -> Option<String> {
    let idx = find_ignore_ascii_case(haystack, from)?;
    let end = idx + from.len();
    let mut out = String::with_capacity(haystack.len() - from.len() + to.len());
    out.push_str(&haystack[..idx]);
    out.push_str(to);
    out.push_str(&haystack[end..]);
    Some(out)
}

fn looks_like_json_eval(line: &str) -> bool {
    let Some(start) = find_ignore_ascii_case(line, "eval(") else {
        return false;
    };
    let rest = &line[start + 5..];
    let trimmed = rest.trim_start();
    trimmed.starts_with("'{'")
        || trimmed.starts_with("\"{\"")
        || trimmed.starts_with("'[")
        || trimmed.starts_with("\"[")
        || trimmed.starts_with("`{")
        || trimmed.starts_with("`[")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::types::Severity;

    fn issue(kind: &str, line: u32) -> SecurityIssue {
        SecurityIssue {
            issue_type: kind.into(),
            severity: Severity::Medium,
            line,
            column: None,
            end_line: None,
            message: kind.into(),
            code_snippet: None,
            cvss_score: None,
            cwe_id: None,
            cve_ids: vec![],
            confidence: Some(70),
            ml_enhanced: None,
            ml_confidence: None,
            fix_suggestion: None,
            references: vec![],
            owasp_category: None,
            rule_id: None,
            tags: vec![],
                    detection_sources: vec![],
                    cost_impact: None,
            trace_lines: vec![],
            sanitizers: vec![],
        }
    }

    #[test]
    fn remediates_md5_to_sha256() {
        let code = "const h = crypto.createHash('md5');\n";
        let fix = suggest_fix(&issue("Weak Cryptography", 1), code, None).unwrap();
        assert!(fix.primary_fix.auto_applicable);
        assert!(fix.primary_fix.fixed_code.contains("sha256"));
    }

    #[test]
    fn remediates_inner_html() {
        let code = "  el.innerHTML = userInput;\n";
        let fix = suggest_fix(&issue("XSS Risk", 1), code, None).unwrap();
        assert!(fix.primary_fix.auto_applicable);
        assert!(fix.primary_fix.fixed_code.contains("textContent"));
    }

    #[test]
    fn remediates_yaml_load() {
        let code = "data = yaml.load(stream)\n";
        let fix = suggest_fix(&issue("Deserialization", 1), code, None).unwrap();
        assert!(fix.primary_fix.auto_applicable);
        assert!(fix.primary_fix.fixed_code.contains("safe_load"));
    }

    #[test]
    fn sql_without_structural_fix_is_none() {
        let code = "db.query(\"SELECT * FROM users WHERE id=\" + id)\n";
        assert!(suggest_fix(&issue("SQL Injection Risk", 1), code, None).is_none());
    }

    #[test]
    fn rejects_comment_only_patches() {
        let vul = "db.query(sql)";
        let comment_only = "db.query(sql)\n// Use parameterized queries / prepared statements";
        assert!(is_comment_only_patch(vul, comment_only));
        assert!(is_comment_only_patch(
            vul,
            "// Recommended fix:\n// sanitize inputs\ndb.query(sql)"
        ));
        assert!(!is_comment_only_patch(
            "el.innerHTML = x",
            "el.textContent = x"
        ));
        assert!(!is_comment_only_patch(
            "db.query(sql)",
            "db.query(sql)\ndb.query(sql, params)"
        ));
    }

    #[test]
    fn replace_ci_keeps_multibyte_prefix_intact() {
        assert_eq!(
            replace_ci("İMD5(data)", "md5(", "sha256(").as_deref(),
            Some("İsha256(data)")
        );
        assert!(replace_ci("İnope", "md5(", "sha256(").is_none());
        assert!(looks_like_json_eval("İeval('{')"));
        assert!(!looks_like_json_eval("İeval({a:1})"));
    }

    #[test]
    fn hardcoded_secret_follows_language() {
        let py = "password = \"hunter2\"\n";
        let python = suggest_fix(&issue("Hardcoded Secret", 1), py, Some("python")).unwrap();
        assert!(!python.primary_fix.auto_applicable);
        assert!(python.primary_fix.fixed_code.contains("os.environ[\"SECRET_VALUE\"]"));
        assert!(!python.primary_fix.fixed_code.contains("process.env"));

        let js = suggest_fix(
            &issue("Hardcoded Secret", 1),
            "const password = \"hunter2\";\n",
            Some("javascript"),
        )
        .unwrap();
        assert!(js.primary_fix.fixed_code.contains("process.env.SECRET_VALUE"));
        assert!(suggest_fix(&issue("Hardcoded Secret", 1), py, None).is_none());

        let c = suggest_fix(&issue("Hardcoded Secret", 1), py, Some("c")).unwrap();
        assert!(c.primary_fix.fixed_code.contains("getenv(\"SECRET_VALUE\")"));
        assert!(!c.primary_fix.fixed_code.contains("std::getenv"));
        let cpp = suggest_fix(&issue("Hardcoded Secret", 1), py, Some("cpp")).unwrap();
        assert!(cpp.primary_fix.fixed_code.contains("std::getenv(\"SECRET_VALUE\")"));
    }

    #[test]
    fn prefers_remote_fix_when_present() {
        let remote = FixRecommendation {
            primary_fix: Fix {
                vulnerable_pattern: "el.innerHTML = x".into(),
                fixed_code: "el.textContent = x".into(),
                confidence: 82,
                explanation: Some("cloud hybrid".into()),
                cve_reference: None,
                auto_applicable: true,
            },
            alternative_fixes: vec![],
            context: Some("cloud-hybrid".into()),
        };
        let mechanical = suggest_fix(&issue("XSS Risk", 1), "el.innerHTML = x\n", None);
        let chosen = prefer_remote_or_mechanical(Some(remote.clone()), mechanical);
        assert_eq!(
            chosen.as_ref().unwrap().context.as_deref(),
            Some("cloud-hybrid")
        );
        assert_eq!(chosen.unwrap().primary_fix.confidence, 82);

        let fallback = prefer_remote_or_mechanical(
            None,
            suggest_fix(&issue("XSS Risk", 1), "el.innerHTML = x\n", None),
        );
        assert!(fallback.is_some());
        assert!(fallback.unwrap().primary_fix.fixed_code.contains("textContent"));
    }

    #[test]
    fn rejects_path_traversal_tutorial_blob() {
        let blob = r#"Validate file paths against a whitelist and use path normalization. Prevent directory traversal by checking for ".." sequences. Use path.resolve() or realpath() to get absolute paths.

Recommended libraries: path.resolve (Node.js), os.path.realpath (Python), realpath (PHP), Paths.get().normalize() (Java)

Example:
// JavaScript
const path = require('path');
const safePath = path.resolve('/safe/directory', path.basename(userInput));"#;
        assert!(looks_like_advisory_prose(blob));
        assert!(looks_like_advisory_prose(
            "Sanitize error messages, avoid exposing stack traces or credentials. Use DTOs to control what data is exposed in API responses. Replace printStackTrace() with proper logging."
        ));
        assert!(looks_like_advisory_prose(
            "Implement role-based access control (RBAC). Use middleware to enforce authorization on sensitive routes. Never trust user-supplied role/permission values."
        ));
    }

    #[test]
    fn falls_back_when_remote_patch_is_oversized() {
        let remote = FixRecommendation {
            primary_fix: Fix {
                vulnerable_pattern: "el.innerHTML = raw".into(),
                fixed_code: "x".repeat(20_000),
                confidence: 90,
                explanation: None,
                cve_reference: None,
                auto_applicable: true,
            },
            alternative_fixes: vec![],
            context: Some("cloud-hybrid".into()),
        };
        let mechanical = suggest_fix(&issue("XSS Risk", 1), "el.innerHTML = raw\n", None);
        let chosen = prefer_remote_or_mechanical(Some(remote), mechanical).unwrap();
        assert!(chosen.primary_fix.fixed_code.contains("textContent"));
        assert!(patch_safety_reason("user", "admin").is_some());
        assert!(patch_safety_reason("eval(x)", &"y".repeat(20_000)).is_some());
        assert!(patch_safety_reason("el.innerHTML = x", "el.textContent = x").is_none());
    }

    #[test]
    fn falls_back_when_remote_is_advisory_prose() {
        let remote = FixRecommendation {
            primary_fix: Fix {
                vulnerable_pattern: "el.innerHTML = raw".into(),
                fixed_code: "// Recommended fix:\n// Use encoding\n// Recommended libraries: DOMPurify\n// Example:\n// JavaScript\nelement.textContent = userInput;\nel.innerHTML = raw".into(),
                confidence: 55,
                explanation: Some("advisory".into()),
                cve_reference: None,
                auto_applicable: true,
            },
            alternative_fixes: vec![],
            context: Some("local-llm".into()),
        };
        let mechanical = suggest_fix(&issue("XSS Risk", 1), "el.innerHTML = raw\n", None);
        let chosen = prefer_remote_or_mechanical(Some(remote), mechanical);
        assert!(chosen
            .unwrap()
            .primary_fix
            .fixed_code
            .contains("textContent"));
    }

    #[test]
    fn confidence_gate_uses_0_100_scale() {
        let fix = suggest_fix(&issue("XSS Risk", 1), "el.innerHTML = x\n", None).unwrap();
        assert!(fix.primary_fix.confidence > 1);
        assert!(fix.primary_fix.confidence <= 100);
        assert!(fix.primary_fix.confidence >= 70);
    }
}
