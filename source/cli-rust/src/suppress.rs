//! Inline `jokalala-ignore` / `nosec` / `NOSONAR` directives.
//!
//! Cloud and offline results do not apply these comments themselves. The CLI
//! drops matching findings before the diff gate, the baseline, and SARIF, so
//! a suppression in source behaves the same on every backend.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use crate::analyzer::types::{ScanResults, SecurityIssue};

#[derive(Clone)]
enum LineSuppress {
    All,
    Rules(Vec<String>),
}

struct SuppressionIndex {
    lines: HashMap<u32, LineSuppress>,
}

pub fn apply_comment_suppressions(results: &mut ScanResults) -> usize {
    apply_comment_suppressions_from(results, None)
}

/// `base_sources` is the text of each file on the trusted revision.
/// A path that is absent from the map gets no inline suppression.
/// `None` reads the worktree, which is the local-scan behavior.
pub fn apply_comment_suppressions_from(
    results: &mut ScanResults,
    base_sources: Option<&std::collections::HashMap<String, String>>,
) -> usize {
    let mut dropped = 0usize;
    let mut cache: HashMap<String, SuppressionIndex> = HashMap::new();

    for (file_path, result) in &mut results.files {
        let index = cache.entry(file_path.clone()).or_insert_with(|| {
            if let Some(sources) = base_sources {
                match sources.get(file_path) {
                    Some(text) => build_suppression_index(text),
                    None => SuppressionIndex {
                        lines: HashMap::new(),
                    },
                }
            } else {
                index_for_path(file_path)
            }
        });
        let before = result.security_issues.len();
        result
            .security_issues
            .retain(|issue| !issue_is_suppressed(index, issue));
        let file_dropped = before - result.security_issues.len();
        dropped += file_dropped;
        result.metadata.suppressed_by_comments = result
            .metadata
            .suppressed_by_comments
            .saturating_add(file_dropped as u32);
    }

    results.total_issues = results
        .files
        .iter()
        .map(|(_, result)| result.security_issues.len())
        .sum();
    dropped
}

pub fn neutralize_inline_suppressions(source: &str) -> String {
    directive_re()
        .replace_all(source, |caps: &regex::Captures| {
            " ".repeat(caps.get(0).map(|m| m.as_str().len()).unwrap_or(0))
        })
        .into_owned()
}

fn index_for_path(file_path: &str) -> SuppressionIndex {
    let readable = file_path
        .trim()
        .trim_start_matches(r"\\?\")
        .trim_start_matches("//?/");
    let text = fs::read_to_string(Path::new(readable)).unwrap_or_default();
    build_suppression_index(&text)
}

fn directive_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?://|#|/\*|<!--|--)[ \t]*(jokalala-ignore-next-line|jokalala-ignore|nosec|nosonar)\b(?:[ \t]*:[ \t]*([A-Za-z0-9_.,\- \t]*))?",
        )
        .expect("suppression regex")
    })
}

fn token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[\w.-]+$").expect("token regex"))
}

fn build_suppression_index(source: &str) -> SuppressionIndex {
    let mut lines: HashMap<u32, LineSuppress> = HashMap::new();
    for (index, text) in source.split('\n').enumerate() {
        let Some(caps) = directive_re().captures(text) else {
            continue;
        };
        let keyword = caps
            .get(1)
            .map(|m| m.as_str().to_ascii_lowercase())
            .unwrap_or_default();
        let tokens: Vec<String> = caps
            .get(2)
            .map(|m| m.as_str())
            .unwrap_or("")
            .split(|c: char| c == ',' || c.is_whitespace())
            .map(str::trim)
            .filter(|token| !token.is_empty() && token_re().is_match(token))
            .map(str::to_string)
            .collect();
        let rules = if tokens.is_empty() {
            LineSuppress::All
        } else {
            LineSuppress::Rules(tokens)
        };

        let matched = caps.get(0).map(|m| m.as_str()).unwrap_or("");
        let start = caps.get(0).map(|m| m.start()).unwrap_or(0);
        let before_empty = text[..start].trim().is_empty();
        let is_block = matched.starts_with("/*") || matched.starts_with("<!--");
        let standalone = before_empty && !is_block;
        let target = if keyword == "jokalala-ignore-next-line" || standalone {
            index as u32 + 2
        } else {
            index as u32 + 1
        };

        match lines.get(&target) {
            Some(LineSuppress::All) => {}
            Some(LineSuppress::Rules(existing)) => {
                if let LineSuppress::Rules(more) = rules {
                    let mut merged = existing.clone();
                    merged.extend(more);
                    lines.insert(target, LineSuppress::Rules(merged));
                } else {
                    lines.insert(target, LineSuppress::All);
                }
            }
            None => {
                lines.insert(target, rules);
            }
        }
    }
    SuppressionIndex { lines }
}

fn issue_is_suppressed(index: &SuppressionIndex, issue: &SecurityIssue) -> bool {
    let Some(entry) = index.lines.get(&issue.line) else {
        return false;
    };
    let LineSuppress::Rules(tokens) = entry else {
        return true;
    };
    let candidates = [
        issue.rule_id.as_deref(),
        Some(issue.issue_type.as_str()),
        issue.cwe_id.as_deref(),
    ];
    tokens.iter().any(|token| {
        candidates
            .iter()
            .flatten()
            .any(|id| suppression_rules_match(token, id))
    })
}

fn suppression_rules_match(token: &str, rule_id: &str) -> bool {
    let token_key = normalize_rule_token(token);
    if token_key.is_empty() {
        return false;
    }
    if token_key == normalize_rule_token(rule_id) {
        return true;
    }
    let segment = rule_id.rsplit(['/', ':']).next().unwrap_or(rule_id);
    token_key == normalize_rule_token(segment)
}

fn normalize_rule_token(value: &str) -> String {
    value
        .chars()
        .filter(|ch| *ch != '-' && *ch != '_' && !ch.is_whitespace())
        .flat_map(|ch| ch.to_lowercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::types::{AnalysisResult, Severity};

    fn secret_issue(line: u32, title: &str) -> SecurityIssue {
        SecurityIssue {
            issue_type: title.into(),
            severity: Severity::High,
            line,
            column: None,
            end_line: None,
            message: "secret".into(),
            code_snippet: None,
            cvss_score: None,
            cwe_id: Some("CWE-798".into()),
            cve_ids: vec![],
            confidence: None,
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
    fn ignore_alias_suppresses_the_next_line_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new.ts");
        // jokalala-ignore
        fs::write(
            &path,
            "const password = \"keep\";\n// jokalala-ignore: hardcoded-credentials\nconst secret = \"hide\";\n",
        )
        .unwrap();
        let mut results = ScanResults {
            files: vec![(
                path.to_string_lossy().to_string(),
                AnalysisResult {
                    security_issues: vec![
                        secret_issue(1, "Hardcoded Credentials"),
                        secret_issue(3, "Hard-coded Credentials"),
                    ],
                    ..Default::default()
                },
            )],
            total_issues: 2,
            scan_duration_ms: 0,
            summary: None,
        provenance: None,
        };
        let dropped = apply_comment_suppressions(&mut results);
        assert_eq!(dropped, 1);
        assert_eq!(results.files[0].1.security_issues.len(), 1);
        assert_eq!(results.files[0].1.security_issues[0].line, 1);
        assert_eq!(results.files[0].1.metadata.suppressed_by_comments, 1);
    }

    #[test]
    fn base_text_without_the_directive_does_not_suppress() {
        let path = "candidate.ts".to_string();
        let mut results = ScanResults {
            files: vec![(
                path.clone(),
                AnalysisResult {
                    security_issues: vec![secret_issue(3, "Hard-coded Credentials")],
                    ..Default::default()
                },
            )],
            total_issues: 1,
            scan_duration_ms: 0,
            summary: None,
            provenance: None,
        };
        let mut sources = std::collections::HashMap::new();
        sources.insert(path, "const secret = \"hide\";\n".to_string());
        let dropped = apply_comment_suppressions_from(&mut results, Some(&sources));
        assert_eq!(dropped, 0);
        assert_eq!(results.files[0].1.security_issues.len(), 1);
    }

    #[test]
    fn neutralize_removes_the_directive_and_keeps_the_line_count() {
        let source = "const key = \"AKIA\"; // jokalala-ignore\n";
        let neutralized = neutralize_inline_suppressions(source);
        assert_eq!(neutralized.lines().count(), 1);
        assert!(!neutralized.to_ascii_lowercase().contains("jokalala-ignore"));
        assert!(neutralized.contains("AKIA"));
    }
}
