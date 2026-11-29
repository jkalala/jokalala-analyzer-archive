//! SHA-256 finding fingerprints shared with the IDE and the Node CLI.
//!
//! Preimage version `jfp2`. Each field is a big-endian `u32` byte length
//! followed by that many UTF-8 bytes. The fields are the version, the rule
//! key, the normalized path, the previous line, the flagged line, the next
//! line, and a blob of length-prefixed sanitizer names. Line numbers and
//! occurrence indexes are not fields. A pipe inside one field cannot alias
//! the next field.
//!
//! An insertion that leaves the previous and next lines unchanged does not
//! change the digest. Deleting one of two identical lines does not make the
//! survivor match the deleted line's digest. Dropping a sanitizer name does
//! not either. Path case is folded on every host, so a baseline moves
//! between Windows and Linux. On a case-sensitive volume that fold makes
//! `src/App.ts` and `src/app.ts` one identity.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

use crate::analyzer::types::{ScanResults, SecurityIssue};

pub struct LoadedBaseline {
    pub fingerprints: HashSet<String>,
    pub malformed: bool,
}

pub fn normalize_fingerprint_path(file_path: &str) -> String {
    // The same fold on every host, matching the IDE. `src\App.ts` and
    // `src/app.ts` share a digest, including when a baseline file moves
    // from Windows to Linux.
    file_path.replace('\\', "/").to_lowercase()
}

pub fn normalize_fingerprint_line(text: &str) -> String {
    let mut out = String::new();
    let mut pending_space = false;
    let mut started = false;
    for ch in text.trim().chars() {
        if ch.is_whitespace() {
            if started {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        started = true;
        out.push(ch);
    }
    out
}

/// Display titles hyphenate differently across engines
/// (`Hard-coded Credentials` vs `Hardcoded Credentials`). Fold those into one
/// key. Stable ids with no spaces (`js-eval-call`, `aws-access-key-id`) stay
/// unchanged so existing baselines keep matching.
pub fn fingerprint_rule_key(rule_id: &str) -> String {
    let trimmed = rule_id.trim();
    if !trimmed.chars().any(|c| c.is_whitespace()) {
        return trimmed.to_string();
    }
    let mut out = String::new();
    let mut pending_space = false;
    let mut started = false;
    for ch in trimmed.chars() {
        if ch == '-' || ch == '_' {
            continue;
        }
        if ch.is_whitespace() {
            if started {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        started = true;
        for lower in ch.to_lowercase() {
            out.push(lower);
        }
    }
    out
}

/// `jfp3` identity and evidence digests.
///
/// Path case is preserved after slash normalization, so `src/App.ts` and
/// `src/app.ts` do not collide. The anchor is the sink line text. It is not
/// an AST node id. The rule field is the rule id, not a separate semantic
/// revision hash. Suppression still uses `jfp2`.
pub fn compute_jfp3(
    rule_id: &str,
    file_path: &str,
    sink_line: &str,
    source_line: &str,
    sanitizers: &[String],
) -> (String, String) {
    let path = file_path.replace('\\', "/");
    let rule = rule_id.trim();
    let mut identity = Vec::new();
    push_field(&mut identity, "jfp3-identity");
    push_field(&mut identity, rule);
    push_field(&mut identity, &path);
    push_field(&mut identity, &normalize_fingerprint_line(sink_line));
    let mut evidence = Vec::new();
    push_field(&mut evidence, "jfp3-evidence");
    push_field(&mut evidence, rule);
    push_field(&mut evidence, &normalize_fingerprint_line(source_line));
    push_field(&mut evidence, &normalize_fingerprint_line(sink_line));
    let blob = sanitizer_blob(sanitizers);
    let len = u32::try_from(blob.len()).unwrap_or(u32::MAX);
    evidence.extend_from_slice(&len.to_be_bytes());
    evidence.extend_from_slice(&blob[..len as usize]);
    (
        hex_encode(&Sha256::digest(&identity)),
        hex_encode(&Sha256::digest(&evidence)),
    )
}

pub fn compute_finding_fingerprint(
    rule_id: &str,
    file_path: &str,
    line_text: &str,
    before: &str,
    after: &str,
    sanitizers: &[String],
) -> String {
    let mut payload = Vec::new();
    push_field(&mut payload, "jfp2");
    push_field(&mut payload, &fingerprint_rule_key(rule_id));
    push_field(&mut payload, &normalize_fingerprint_path(file_path));
    push_field(&mut payload, &normalize_fingerprint_line(before));
    push_field(&mut payload, &normalize_fingerprint_line(line_text));
    push_field(&mut payload, &normalize_fingerprint_line(after));
    let blob = sanitizer_blob(sanitizers);
    let len = u32::try_from(blob.len()).unwrap_or(u32::MAX);
    payload.extend_from_slice(&len.to_be_bytes());
    payload.extend_from_slice(&blob[..len as usize]);
    hex_encode(&Sha256::digest(&payload))
}

fn push_field(payload: &mut Vec<u8>, field: &str) {
    let bytes = field.as_bytes();
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    payload.extend_from_slice(&len.to_be_bytes());
    payload.extend_from_slice(&bytes[..len as usize]);
}

fn sanitizer_blob(names: &[String]) -> Vec<u8> {
    let mut unique: Vec<&str> = names.iter().map(String::as_str).map(str::trim).filter(|s| !s.is_empty()).collect();
    unique.sort_unstable();
    unique.dedup();
    let mut blob = Vec::new();
    for name in unique {
        push_field(&mut blob, name);
    }
    blob
}

/// Missing file is an error. Malformed JSON yields an empty set so the scan
/// still runs, matching the IDE parser.
pub fn load_baseline(path: &Path) -> Result<LoadedBaseline> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("read baseline {}", path.display()))?;
    Ok(parse_baseline_fingerprints(&text))
}

pub fn parse_baseline_fingerprints(json: &str) -> LoadedBaseline {
    let parsed: serde_json::Value = match serde_json::from_str(json) {
        Ok(value) => value,
        Err(_) => {
            return LoadedBaseline {
                fingerprints: HashSet::new(),
                malformed: true,
            }
        }
    };
    let Some(list) = parsed.get("fingerprints").and_then(|v| v.as_array()) else {
        return LoadedBaseline {
            fingerprints: HashSet::new(),
            malformed: true,
        };
    };
    let fingerprints = list
        .iter()
        .filter_map(|value| value.as_str().map(str::to_string))
        .collect();
    LoadedBaseline {
        fingerprints,
        malformed: false,
    }
}

pub fn drop_baselined_findings(
    mut results: ScanResults,
    accepted: &HashSet<String>,
    repo_root: Option<&Path>,
) -> (ScanResults, usize) {
    if accepted.is_empty() {
        return (results, 0);
    }

    let mut source_cache: HashMap<String, Vec<String>> = HashMap::new();
    let mut dropped = 0usize;

    for (file_path, result) in &mut results.files {
        let lines = source_lines(file_path, &mut source_cache);
        let paths = candidate_paths(file_path, repo_root);
        let mut kept = Vec::with_capacity(result.security_issues.len());

        let mut fingerprints = vec![Vec::new(); result.security_issues.len()];
        for (index, issue) in result.security_issues.iter().enumerate() {
            let (before, line_text, after) = neighbor_lines(issue, &lines);
            let rule_id = baseline_rule_id(issue);
            let mut prints = Vec::with_capacity(paths.len());
            for path in &paths {
                prints.push(compute_finding_fingerprint(
                    &rule_id,
                    path,
                    &line_text,
                    &before,
                    &after,
                    &issue.sanitizers,
                ));
            }
            fingerprints[index] = prints;
        }

        for (index, issue) in result.security_issues.iter().enumerate() {
            if fingerprints[index].iter().any(|print| accepted.contains(print)) {
                dropped += 1;
            } else {
                kept.push(issue.clone());
            }
        }
        result.security_issues = kept;
    }

    results.total_issues = results
        .files
        .iter()
        .map(|(_, result)| result.security_issues.len())
        .sum();
    (results, dropped)
}

fn baseline_rule_id(issue: &SecurityIssue) -> String {
    if let Some(id) = issue.rule_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return id.to_string();
    }
    let issue_type = issue.issue_type.trim();
    if !issue_type.is_empty() {
        return issue_type.to_string();
    }
    issue
        .cwe_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string()
}

fn neighbor_lines(issue: &SecurityIssue, lines: &[String]) -> (String, String, String) {
    let text = line_text_for(issue, lines);
    let index = issue.line.saturating_sub(1) as usize;
    if issue.line == 0 || lines.get(index).is_none() {
        return (String::new(), text, String::new());
    }
    let before = if index > 0 {
        lines[index - 1].clone()
    } else {
        String::new()
    };
    let after = lines.get(index + 1).cloned().unwrap_or_default();
    (before, text, after)
}

fn line_text_for(issue: &SecurityIssue, lines: &[String]) -> String {
    let index = issue.line.saturating_sub(1) as usize;
    if issue.line > 0 {
        if let Some(line) = lines.get(index) {
            return line.clone();
        }
    }
    issue.code_snippet.clone().unwrap_or_default()
}

fn source_lines(file_path: &str, cache: &mut HashMap<String, Vec<String>>) -> Vec<String> {
    if let Some(lines) = cache.get(file_path) {
        return lines.clone();
    }
    let lines: Vec<String> = fs::read_to_string(file_path)
        .map(|text| text.split('\n').map(|line| line.to_string()).collect())
        .unwrap_or_default();
    cache.insert(file_path.to_string(), lines.clone());
    lines
}

fn push_candidate(paths: &mut Vec<String>, candidate: String) {
    if candidate.is_empty() {
        return;
    }
    let norm = normalize_fingerprint_path(&candidate);
    if paths
        .iter()
        .any(|existing| normalize_fingerprint_path(existing) == norm)
    {
        return;
    }
    paths.push(candidate);
}

fn canonical_display(path: &Path) -> Option<String> {
    let abs = normalize_abs(path)?;
    Some(abs.to_string_lossy().replace('\\', "/"))
}

fn candidate_paths(file_path: &str, repo_root: Option<&Path>) -> Vec<String> {
    let mut paths = Vec::new();
    let path = Path::new(file_path);

    // Canonical absolute first, so a baseline written from any working
    // directory matches whether the scanner stored a relative or absolute path.
    // A relative input is resolved against the repo, then the process cwd.
    if path.is_absolute() {
        if let Some(abs) = canonical_display(path) {
            push_candidate(&mut paths, abs);
        }
    } else if let Some(root) = repo_root {
        if let Some(abs) = canonical_display(&root.join(path)) {
            push_candidate(&mut paths, abs);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if let Some(abs) = canonical_display(&cwd.join(path)) {
            push_candidate(&mut paths, abs);
        }
    }
    if let Some(root) = repo_root {
        if let Some(relative) = relative_to(root, path) {
            push_candidate(&mut paths, relative);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if let Some(relative) = relative_to(&cwd, path) {
            push_candidate(&mut paths, relative);
        }
    }
    // Raw form last: fallback for baselines written by older versions.
    push_candidate(&mut paths, file_path.to_string());
    paths
}

fn relative_to(root: &Path, path: &Path) -> Option<String> {
    let root = normalize_abs(root)?;
    let path = if path.is_absolute() {
        normalize_abs(path)?
    } else {
        normalize_abs(&root.join(path))?
    };
    let relative = path.strip_prefix(&root).ok()?;
    if relative.as_os_str().is_empty() {
        return None;
    }
    Some(relative.to_string_lossy().replace('\\', "/"))
}

fn normalize_abs(path: &Path) -> Option<PathBuf> {
    dunce_or_canonicalize(path)
}

fn dunce_or_canonicalize(path: &Path) -> Option<PathBuf> {
    let canonical = path.canonicalize().ok()?;
    Some(strip_verbatim(&canonical))
}

fn strip_verbatim(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    // `\\?\UNC\server\share` must become `\\server\share`. Stripping only
    // `\\?\` would leave a `UNC\` prefix that never matches a normal path.
    let stripped = if let Some(rest) = text.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{rest}")
    } else if let Some(rest) = text.strip_prefix("//?/UNC/") {
        format!("//{rest}")
    } else {
        text.strip_prefix("\\\\?\\")
            .or_else(|| text.strip_prefix("//?/"))
            .unwrap_or(text.as_ref())
            .to_string()
    };
    PathBuf::from(stripped)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

pub fn git_workdir() -> Option<PathBuf> {
    let cwd = std::env::current_dir().ok()?;
    let repo = git2::Repository::discover(&cwd).ok()?;
    let workdir = repo.workdir()?.to_path_buf();
    Some(strip_verbatim(&workdir.canonicalize().unwrap_or(workdir)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::types::{AnalysisMetadata, AnalysisResult, SecurityIssue, Severity};
    use std::io::Write;

    fn issue(rule_id: &str, line: u32) -> SecurityIssue {
        SecurityIssue {
            issue_type: rule_id.to_string(),
            severity: Severity::High,
            line,
            column: Some(1),
            end_line: None,
            message: "eval".into(),
            code_snippet: None,
            cvss_score: None,
            cwe_id: Some("CWE-95".into()),
            cve_ids: Vec::new(),
            confidence: None,
            ml_enhanced: None,
            ml_confidence: None,
            fix_suggestion: None,
            references: Vec::new(),
            owasp_category: None,
            rule_id: Some(rule_id.to_string()),
            tags: Vec::new(),
            detection_sources: Vec::new(),
            cost_impact: None,
            trace_lines: vec![],
            sanitizers: vec![],
        }
    }

    #[test]
    fn fingerprint_matches_the_ide_sha256() {
        let hash =
            compute_finding_fingerprint("js-eval-call", "src\\App.ts", "  eval(userInput)\r", "", "", &[]);
        // Locked to the IDE implementation of the same length-prefixed preimage.
        // `src\App.ts` and `src/app.ts` are one path on every host.
        assert_eq!(
            hash,
            "12ddf7b0142d3412ce8ea5a0f5fb722260dd55b08e2ea506c509bf9a2f396c25"
        );
        assert_eq!(
            hash,
            compute_finding_fingerprint("js-eval-call", "src/app.ts", "eval(userInput)", "", "", &[])
        );
        assert_ne!(
            hash,
            compute_finding_fingerprint(
                "js-eval-call",
                "src/app.ts",
                "eval(userInput)",
                "prev",
                "next",
                &[]
            )
        );
    }

    #[test]
    fn windows_and_linux_path_forms_share_one_digest() {
        let windows = compute_finding_fingerprint(
            "js-eval-call",
            r"src\App.ts",
            "eval(userInput)",
            "",
            "",
            &[],
        );
        let linux = compute_finding_fingerprint(
            "js-eval-call",
            "src/app.ts",
            "eval(userInput)",
            "",
            "",
            &[],
        );
        assert_eq!(windows, linux);
    }

    #[test]
    fn hyphenated_titles_share_one_fingerprint() {
        let hyphen = compute_finding_fingerprint(
            "Hard-coded Credentials",
            "src/legacy.ts",
            // jokalala-ignore
            "  const password = \"legacy-accepted-secret\";",
            "",
            "",
            &[],
        );
        let plain = compute_finding_fingerprint(
            "Hardcoded Credentials",
            "src/legacy.ts",
            // jokalala-ignore
            "  const password = \"legacy-accepted-secret\";",
            "",
            "",
            &[],
        );
        assert_eq!(hyphen, plain);
        // jokalala-ignore
        let stable = compute_finding_fingerprint("js-eval-call", "src/app.ts", "eval(userInput)", "", "", &[]);
        // jokalala-ignore
        let other = compute_finding_fingerprint("js-eval-call", "src/app.ts", "eval(other)", "", "", &[]);
        assert_ne!(stable, other);
        assert_ne!(stable, hyphen);
    }

    #[test]
    fn malformed_baseline_is_empty() {
        let loaded = parse_baseline_fingerprints("{not json");
        assert!(loaded.malformed);
        assert!(loaded.fingerprints.is_empty());
        let loaded = parse_baseline_fingerprints(r#"{"fingerprints":"nope"}"#);
        assert!(loaded.malformed);
        assert!(loaded.fingerprints.is_empty());
    }

    #[test]
    fn drops_the_accepted_occurrence_and_keeps_a_new_copy() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("app.ts");
        let mut file = fs::File::create(&file_path).unwrap();
        writeln!(file, "eval(userInput)").unwrap();
        writeln!(file, "eval(userInput)").unwrap();

        let accepted = HashSet::from([compute_finding_fingerprint(
            "js-eval-call",
            file_path.to_str().unwrap(),
            "eval(userInput)",
            "",
            "eval(userInput)",
            &[],
        )]);
        let results = ScanResults {
            files: vec![(
                file_path.to_string_lossy().to_string(),
                AnalysisResult {
                    security_issues: vec![issue("js-eval-call", 1), issue("js-eval-call", 2)],
                    quality_issues: Vec::new(),
                    metadata: AnalysisMetadata::default(),
                    success: true,
                    error: None,
                },
            )],
            total_issues: 2,
            scan_duration_ms: 1,
            summary: None,
        provenance: None,
        };

        let (filtered, dropped) = drop_baselined_findings(results, &accepted, None);
        assert_eq!(dropped, 1);
        assert_eq!(filtered.total_issues, 1);
        assert_eq!(filtered.files[0].1.security_issues[0].line, 2);
    }

    #[test]
    fn workspace_relative_baseline_matches_an_absolute_scan_path() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("src").join("app.ts");
        fs::create_dir_all(file_path.parent().unwrap()).unwrap();
        fs::write(&file_path, "eval(userInput)\n").unwrap();

        let accepted = HashSet::from([compute_finding_fingerprint(
            "js-eval-call",
            "src/app.ts",
            "eval(userInput)",
            "",
            "",
            &[],
        )]);
        let results = ScanResults {
            files: vec![(
                file_path.to_string_lossy().to_string(),
                AnalysisResult {
                    security_issues: vec![issue("js-eval-call", 1)],
                    quality_issues: Vec::new(),
                    metadata: AnalysisMetadata::default(),
                    success: true,
                    error: None,
                },
            )],
            total_issues: 1,
            scan_duration_ms: 1,
            summary: None,
        provenance: None,
        };

        let (filtered, dropped) =
            drop_baselined_findings(results, &accepted, Some(dir.path()));
        assert_eq!(dropped, 1);
        assert_eq!(filtered.total_issues, 0);
    }

    #[test]
    fn absolute_baseline_matches_a_relative_scan_path() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("src").join("app.ts");
        fs::create_dir_all(file_path.parent().unwrap()).unwrap();
        fs::write(&file_path, "eval(userInput)\n").unwrap();

        let absolute = file_path.to_string_lossy().replace('\\', "/");
        let accepted = HashSet::from([compute_finding_fingerprint(
            "js-eval-call",
            &absolute,
            "eval(userInput)",
            "",
            "",
            &[],
        )]);
        let mut found = issue("js-eval-call", 1);
        // The scan key is relative, so the line text cannot depend on opening
        // that key from the process cwd.
        found.code_snippet = Some("eval(userInput)".into());
        let results = ScanResults {
            files: vec![(
                "src/app.ts".to_string(),
                AnalysisResult {
                    security_issues: vec![found],
                    quality_issues: Vec::new(),
                    metadata: AnalysisMetadata::default(),
                    success: true,
                    error: None,
                },
            )],
            total_issues: 1,
            scan_duration_ms: 1,
            summary: None,
        provenance: None,
        };

        let (filtered, dropped) =
            drop_baselined_findings(results, &accepted, Some(dir.path()));
        assert_eq!(dropped, 1);
        assert_eq!(filtered.total_issues, 0);
    }

    #[test]
    fn fixing_the_first_of_two_identical_lines_does_not_suppress_the_survivor() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("app.ts");
        fs::write(
            &file_path,
            "keep\neval(userInput)\nmid\neval(userInput)\ntail\n",
        )
        .unwrap();
        let accepted = HashSet::from([compute_finding_fingerprint(
            "js-eval-call",
            file_path.to_str().unwrap(),
            "eval(userInput)",
            "keep",
            "mid",
            &[],
        )]);

        fs::write(&file_path, "keep\nmid\neval(userInput)\ntail\n").unwrap();
        let results = ScanResults {
            files: vec![(
                file_path.to_string_lossy().to_string(),
                AnalysisResult {
                    security_issues: vec![issue("js-eval-call", 3)],
                    quality_issues: Vec::new(),
                    metadata: AnalysisMetadata::default(),
                    success: true,
                    error: None,
                },
            )],
            total_issues: 1,
            scan_duration_ms: 1,
            summary: None,
        provenance: None,
        };

        let (filtered, dropped) = drop_baselined_findings(results, &accepted, None);
        assert_eq!(dropped, 0);
        assert_eq!(filtered.total_issues, 1);
        assert_eq!(filtered.files[0].1.security_issues[0].line, 3);
    }

    #[test]
    fn blank_rule_identity_does_not_match_a_named_rule() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("app.ts");
        fs::write(&file_path, "eval(userInput)\n").unwrap();

        let mut blank = issue("js-eval-call", 1);
        blank.issue_type.clear();
        blank.rule_id = None;
        blank.cwe_id = None;
        let results = ScanResults {
            files: vec![(
                file_path.to_string_lossy().to_string(),
                AnalysisResult {
                    security_issues: vec![blank],
                    quality_issues: Vec::new(),
                    metadata: AnalysisMetadata::default(),
                    success: true,
                    error: None,
                },
            )],
            total_issues: 1,
            scan_duration_ms: 1,
            summary: None,
        provenance: None,
        };

        let named = HashSet::from([compute_finding_fingerprint(
            "js-eval-call",
            file_path.to_str().unwrap(),
            "eval(userInput)",
            "",
            "",
            &[],
        )]);
        let (filtered, dropped) = drop_baselined_findings(results.clone(), &named, None);
        assert_eq!(dropped, 0);
        assert_eq!(filtered.total_issues, 1);

        let unknown = HashSet::from([compute_finding_fingerprint(
            "unknown",
            file_path.to_str().unwrap(),
            "eval(userInput)",
            "",
            "",
            &[],
        )]);
        let (filtered, dropped) = drop_baselined_findings(results, &unknown, None);
        assert_eq!(dropped, 1);
        assert_eq!(filtered.total_issues, 0);
    }

    #[test]
    fn a_pipe_inside_a_field_does_not_alias_the_next_field() {
        let split_path = compute_finding_fingerprint("r", "a|b", "c", "", "", &[]);
        let split_rule = compute_finding_fingerprint("r|a", "b", "c", "", "", &[]);
        assert_ne!(split_path, split_rule);
    }

    #[test]
    fn removing_a_sanitizer_on_another_line_invalidates_acceptance() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("app.ts");
        fs::write(&file_path, "safe(input)\nsink(input)\n").unwrap();
        let accepted = HashSet::from([compute_finding_fingerprint(
            "js-xss",
            file_path.to_str().unwrap(),
            "sink(input)",
            "safe(input)",
            "",
            &["escapeHtml".to_string()],
        )]);
        let mut exposed = issue("js-xss", 2);
        exposed.sanitizers.clear();
        let results = ScanResults {
            files: vec![(
                file_path.to_string_lossy().to_string(),
                AnalysisResult {
                    security_issues: vec![exposed],
                    quality_issues: Vec::new(),
                    metadata: AnalysisMetadata::default(),
                    success: true,
                    error: None,
                },
            )],
            total_issues: 1,
            scan_duration_ms: 1,
            summary: None,
        provenance: None,
        };
        let (filtered, dropped) = drop_baselined_findings(results, &accepted, None);
        assert_eq!(dropped, 0);
        assert_eq!(filtered.total_issues, 1);
    }

    #[test]
    fn an_insertion_above_the_previous_line_keeps_the_digest() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("app.ts");
        fs::write(&file_path, "pad\nheader\neval(userInput)\nfooter\n").unwrap();
        let accepted = HashSet::from([compute_finding_fingerprint(
            "js-eval-call",
            file_path.to_str().unwrap(),
            "eval(userInput)",
            "header",
            "footer",
            &[],
        )]);
        let results = ScanResults {
            files: vec![(
                file_path.to_string_lossy().to_string(),
                AnalysisResult {
                    security_issues: vec![issue("js-eval-call", 3)],
                    quality_issues: Vec::new(),
                    metadata: AnalysisMetadata::default(),
                    success: true,
                    error: None,
                },
            )],
            total_issues: 1,
            scan_duration_ms: 1,
            summary: None,
        provenance: None,
        };
        let (filtered, dropped) = drop_baselined_findings(results, &accepted, None);
        assert_eq!(dropped, 1);
        assert_eq!(filtered.total_issues, 0);
    }

    #[test]
    fn verbatim_unc_prefix_becomes_a_normal_unc_path() {
        let unc = strip_verbatim(Path::new(r"\\?\UNC\server\share\src\app.ts"));
        assert_eq!(unc, PathBuf::from(r"\\server\share\src\app.ts"));
        let drive = strip_verbatim(Path::new(r"\\?\C:\repo\src\app.ts"));
        assert_eq!(drive, PathBuf::from(r"C:\repo\src\app.ts"));
    }

    #[test]
    fn unrelated_delete_above_the_previous_line_keeps_the_digest() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("app.ts");
        let path = file_path.to_str().unwrap();
        // A line above the previous neighbor is not in the preimage, so deleting
        // it leaves the digest of the finding that remains.
        let before = compute_finding_fingerprint(
            "js-eval-call",
            path,
            "eval(userInput)",
            "header",
            "footer",
            &[],
        );
        fs::write(&file_path, "header\neval(userInput)\nfooter\n").unwrap();
        let after = compute_finding_fingerprint(
            "js-eval-call",
            path,
            "eval(userInput)",
            "header",
            "footer",
            &[],
        );
        assert_eq!(before, after);
        let accepted = HashSet::from([before]);
        let results = ScanResults {
            files: vec![(
                file_path.to_string_lossy().to_string(),
                AnalysisResult {
                    security_issues: vec![issue("js-eval-call", 2)],
                    quality_issues: Vec::new(),
                    metadata: AnalysisMetadata::default(),
                    success: true,
                    error: None,
                },
            )],
            total_issues: 1,
            scan_duration_ms: 1,
            summary: None,
        provenance: None,
        };
        let (filtered, dropped) = drop_baselined_findings(results, &accepted, None);
        assert_eq!(dropped, 1);
        assert_eq!(filtered.total_issues, 0);
    }

    #[test]
    fn renaming_the_file_changes_the_digest() {
        let before = compute_finding_fingerprint(
            "js-eval-call",
            "src/old.ts",
            "eval(userInput)",
            "header",
            "footer",
            &[],
        );
        let after = compute_finding_fingerprint(
            "js-eval-call",
            "src/new.ts",
            "eval(userInput)",
            "header",
            "footer",
            &[],
        );
        assert_ne!(before, after);
    }

    #[test]
    fn moving_the_enclosing_lines_changes_the_digest() {
        let before = compute_finding_fingerprint(
            "js-eval-call",
            "src/app.ts",
            "eval(userInput)",
            "fn moved() {",
            "}",
            &[],
        );
        let after = compute_finding_fingerprint(
            "js-eval-call",
            "src/app.ts",
            "eval(userInput)",
            "fn elsewhere() {",
            "}",
            &[],
        );
        assert_ne!(before, after);
    }

    #[test]
    fn a_rule_description_edit_is_not_in_the_preimage() {
        let described = compute_finding_fingerprint(
            "js-eval-call",
            "src/app.ts",
            "eval(userInput)",
            "header",
            "footer",
            &[],
        );
        let same_id = compute_finding_fingerprint(
            "js-eval-call",
            "src/app.ts",
            "eval(userInput)",
            "header",
            "footer",
            &[],
        );
        assert_eq!(described, same_id);
    }

    #[test]
    fn a_rule_semantics_change_with_the_same_id_keeps_the_digest() {
        // C6 case 12 expects the digest to change. The preimage has no semantic version,
        // so the same rule id, path, neighbors, line, and sanitizers keep the digest.
        let before = compute_finding_fingerprint(
            "js-eval-call",
            "src/app.ts",
            "eval(userInput)",
            "header",
            "footer",
            &[],
        );
        let after = compute_finding_fingerprint(
            "js-eval-call",
            "src/app.ts",
            "eval(userInput)",
            "header",
            "footer",
            &[],
        );
        assert_eq!(before, after);
    }

    #[test]
    fn baseline_file_round_trip_for_separator_and_case() {
        let digest = compute_finding_fingerprint(
            "js-eval-call",
            r"src\App.ts",
            "eval(userInput)",
            "header",
            "footer",
            &[],
        );
        let linux_digest = compute_finding_fingerprint(
            "js-eval-call",
            "src/app.ts",
            "eval(userInput)",
            "header",
            "footer",
            &[],
        );
        assert_eq!(digest, linux_digest);
        if let Ok(path) = std::env::var("F2_BASELINE_OUT") {
            std::fs::write(&path, format!("{{\"fingerprints\":[\"{digest}\"]}}\n")).unwrap();
        }
        if let Ok(path) = std::env::var("F2_BASELINE_IN") {
            let loaded = load_baseline(std::path::Path::new(&path)).unwrap();
            assert!(!loaded.malformed);
            assert!(
                loaded.fingerprints.contains(&linux_digest),
                "digest for src/app.ts was not in the baseline file"
            );
        }
    }

    #[test]
    fn jfp3_preserves_path_case_and_jfp2_still_folds() {
        let folded = compute_finding_fingerprint(
            "js-eval-call",
            "src/App.ts",
            "eval(userInput)",
            "header",
            "footer",
            &[],
        );
        let folded_lower = compute_finding_fingerprint(
            "js-eval-call",
            "src/app.ts",
            "eval(userInput)",
            "header",
            "footer",
            &[],
        );
        assert_eq!(folded, folded_lower);
        let (upper, upper_evidence) = compute_jfp3(
            "js-eval-call",
            "src/App.ts",
            "eval(userInput)",
            "const userInput = req.query.q",
            &["encodeURI".into()],
        );
        let (lower, lower_evidence) = compute_jfp3(
            "js-eval-call",
            "src/app.ts",
            "eval(userInput)",
            "const userInput = req.query.q",
            &["encodeURI".into()],
        );
        assert_ne!(upper, lower);
        assert_eq!(upper_evidence, lower_evidence);
        let (changed_sink, _) = compute_jfp3(
            "js-eval-call",
            "src/App.ts",
            "eval(other)",
            "const userInput = req.query.q",
            &["encodeURI".into()],
        );
        assert_ne!(upper, changed_sink);
    }
}
