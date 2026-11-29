//! Diff-scoped Trusted Findings: keep issues on new-side changed lines only.

use crate::analyzer::types::{AnalysisResult, ScanResults, SecurityIssue};

/// How a diff-scoped scan decides that a finding is on the change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiffReportMode {
    /// The flagged line span must intersect the diff. This is the pull-request default.
    #[default]
    SinkOnly,
    /// The flagged span, or any `dataFlow` source or path line, may intersect the diff.
    TraceAware,
}

impl DiffReportMode {
    pub fn from_flag(value: &str) -> Result<Self> {
        match value {
            "sink" => Ok(Self::SinkOnly),
            "trace" => Ok(Self::TraceAware),
            other => anyhow::bail!("--diff-report `{other}` must be `sink` or `trace`"),
        }
    }
}
use anyhow::{Context, Result};
use git2::{DiffFindOptions, DiffFormat, DiffOptions, Oid, Repository};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// path (normalized forward slashes) → 1-based new-side line numbers
pub type DiffLineMap = HashMap<String, HashSet<u32>>;

/// Normalize path keys for lookups (match TS `normalizeDiffPath`).
pub fn normalize_diff_path(p: &str) -> String {
    let mut s = p.replace('\\', "/").trim().to_string();
    while s.starts_with("./") {
        s = s[2..].to_string();
    }
    s
}

/// Parse unified-diff text into a new-side line map.
pub fn line_map_from_unified_diff(patch: &str) -> DiffLineMap {
    let mut map: DiffLineMap = HashMap::new();
    let mut current_path: Option<String> = None;
    let mut is_deleted = false;
    let mut new_line: u32 = 0;
    let mut in_hunk = false;

    for line in patch.replace("\r\n", "\n").lines() {
        if line.starts_with("diff --git ") {
            current_path = None;
            is_deleted = false;
            in_hunk = false;
            let parts: Vec<&str> = line["diff --git ".len()..].split_whitespace().collect();
            let b = parts
                .iter()
                .find(|p| p.starts_with("b/"))
                .copied()
                .or_else(|| parts.get(1).copied());
            if let Some(bpath) = b {
                let p = strip_ab_prefix(bpath);
                if p != "/dev/null" {
                    current_path = Some(normalize_diff_path(&p));
                }
            }
            continue;
        }

        if line.starts_with("--- ") {
            let p = strip_ab_prefix(line[4..].split('\t').next().unwrap_or("").trim());
            if p == "/dev/null" {
                // new file; path comes from +++
            }
            continue;
        }

        if line.starts_with("+++ ") {
            let p = strip_ab_prefix(line[4..].split('\t').next().unwrap_or("").trim());
            if p == "/dev/null" {
                is_deleted = true;
                current_path = None;
            } else {
                is_deleted = false;
                current_path = Some(normalize_diff_path(&p));
            }
            continue;
        }

        if let Some(caps) = parse_hunk_header(line) {
            in_hunk = true;
            new_line = caps;
            continue;
        }

        if !in_hunk || is_deleted {
            continue;
        }
        let Some(ref path) = current_path else {
            continue;
        };
        if line.is_empty() {
            continue;
        }
        let tag = line.as_bytes()[0] as char;
        match tag {
            ' ' => {
                new_line = new_line.saturating_add(1);
            }
            '-' => {}
            '+' => {
                map.entry(path.clone())
                    .or_default()
                    .insert(new_line);
                new_line = new_line.saturating_add(1);
            }
            '\\' => {}
            _ => {}
        }
    }

    map
}

fn strip_ab_prefix(p: &str) -> String {
    let t = p.trim();
    if t == "/dev/null" {
        return t.to_string();
    }
    t.trim_start_matches("a/")
        .trim_start_matches("b/")
        .to_string()
}

fn parse_hunk_header(line: &str) -> Option<u32> {
    // @@ -old,count +new,count @@
    if !line.starts_with("@@ ") {
        return None;
    }
    let plus = line.find('+')?;
    let rest = &line[plus + 1..];
    let end = rest.find(|c: char| c == ',' || c == ' ').unwrap_or(rest.len());
    rest[..end].parse().ok()
}

/// Resolve `base_ref` (branch, remote, or SHA) to an OID.
pub fn resolve_base_oid(repo: &Repository, base_ref: &str) -> Result<Oid> {
    let candidates = [
        base_ref.to_string(),
        format!("refs/heads/{base_ref}"),
        format!("refs/remotes/origin/{base_ref}"),
        format!("refs/remotes/{base_ref}"),
    ];
    for c in &candidates {
        if let Ok(obj) = repo.revparse_single(c) {
            return Ok(obj.peel_to_commit()?.id());
        }
    }
    anyhow::bail!(
        "Could not resolve --diff-base `{base_ref}`. Try `main`, `origin/main`, or a commit SHA."
    )
}

/// True when `base_ref` is a branch, remote-tracking name, or commit-ish
/// libgit2 can resolve. Rejects option-looking strings and shell
/// metacharacters. Resolution itself goes through libgit2, not `git` CLI.
pub fn is_safe_diff_base(base_ref: &str) -> bool {
    if base_ref.is_empty()
        || base_ref.len() > 256
        || base_ref.starts_with('-')
        || base_ref.starts_with('/')
        || base_ref.ends_with('/')
        || base_ref.ends_with('.')
    {
        return false;
    }
    if base_ref.contains("..")
        || base_ref.contains("@{")
        || base_ref.contains(':')
        || base_ref.contains("//")
    {
        return false;
    }
    base_ref
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '.' | '-' | '~' | '^'))
}

/// Added lines in work-tree coordinates versus the merge base.
///
/// One diff: the merge-base tree against the working tree, including
/// untracked file content. New-side line numbers are the lines a scan of
/// the work tree sees. Committed and uncommitted hunks are not taken from
/// separate diffs and unioned, because those diffs number lines in the
/// HEAD tree, the index, and the work tree respectively.
pub fn collect_changed_lines(repo: &Repository, base_ref: &str) -> Result<DiffLineMap> {
    if !is_safe_diff_base(base_ref) {
        anyhow::bail!(
            "refusing --diff-base `{base_ref}` — use a branch, remote-tracking name, or commit SHA"
        );
    }
    let base_oid = resolve_base_oid(repo, base_ref)?;
    let head = repo
        .head()
        .context("Failed to read HEAD")?
        .peel_to_commit()
        .context("HEAD is not a commit")?;
    let head_oid = head.id();

    let merge_base = repo
        .merge_base(base_oid, head_oid)
        .with_context(|| {
            format!(
                "No merge-base between `{base_ref}` ({base_oid}) and HEAD ({head_oid})"
            )
        })?;
    let base_tree = repo.find_commit(merge_base)?.tree()?;

    let mut opts = DiffOptions::new();
    opts.context_lines(0);
    opts.include_untracked(true);
    opts.recurse_untracked_dirs(true);
    opts.show_untracked_content(true);
    let mut diff = repo.diff_tree_to_workdir(Some(&base_tree), Some(&mut opts))?;
    let mut find = DiffFindOptions::new();
    find.renames(true);
    let _ = diff.find_similar(Some(&mut find));

    let patch_text = print_diff_patch(&mut diff)?;
    Ok(line_map_from_unified_diff(&patch_text))
}

fn print_diff_patch(diff: &mut git2::Diff<'_>) -> Result<String> {
    let mut out = String::new();
    diff.print(DiffFormat::Patch, |_delta, _hunk, line| {
        let origin = line.origin();
        match origin {
            '+' | '-' | ' ' => {
                out.push(origin);
                if let Ok(s) = std::str::from_utf8(line.content()) {
                    out.push_str(s);
                }
            }
            'F' | 'H' => {
                // file or hunk header
                if let Ok(s) = std::str::from_utf8(line.content()) {
                    out.push_str(s);
                }
            }
            _ => {
                if let Ok(s) = std::str::from_utf8(line.content()) {
                    out.push_str(s);
                }
            }
        }
        true
    })?;
    Ok(out)
}

#[cfg(test)]
#[allow(dead_code)]
pub fn issue_overlaps_diff(file_path: &str, issue: &SecurityIssue, map: &DiffLineMap) -> bool {
    issue_overlaps_diff_mode(file_path, issue, map, DiffReportMode::SinkOnly, None)
}

pub fn issue_overlaps_diff_mode(
    file_path: &str,
    issue: &SecurityIssue,
    map: &DiffLineMap,
    mode: DiffReportMode,
    repo_root: Option<&Path>,
) -> bool {
    let key = normalize_diff_path(file_path);
    overlaps_key_mode(&key, issue, map, mode, repo_root)
}

/// Same lookup as `issue_overlaps_diff`, after stripping a Windows verbatim
/// prefix and making the path repo-relative. Scan results store canonical
/// paths (`\\?\C:\...` or `/abs/...`) while the diff map is keyed by
/// `src/file.ts`.
#[cfg(test)]
#[allow(dead_code)]
pub fn issue_overlaps_diff_in_repo(
    file_path: &str,
    repo_root: &Path,
    issue: &SecurityIssue,
    map: &DiffLineMap,
) -> bool {
    let key = path_relative_to_repo(Path::new(file_path), repo_root);
    overlaps_key_mode(&key, issue, map, DiffReportMode::SinkOnly, Some(repo_root))
}

pub fn issue_overlaps_diff_in_repo_mode(
    file_path: &str,
    repo_root: &Path,
    issue: &SecurityIssue,
    map: &DiffLineMap,
    mode: DiffReportMode,
) -> bool {
    let key = path_relative_to_repo(Path::new(file_path), repo_root);
    overlaps_key_mode(&key, issue, map, mode, Some(repo_root))
}

fn overlaps_key_mode(
    key: &str,
    issue: &SecurityIssue,
    map: &DiffLineMap,
    mode: DiffReportMode,
    repo_root: Option<&Path>,
) -> bool {
    if span_in_diff(key, issue.line, issue.end_line, map) {
        return true;
    }
    if mode == DiffReportMode::SinkOnly {
        return false;
    }
    issue.trace_lines.iter().any(|site| {
        let site_key = match site.file.as_deref() {
            Some(file) if Path::new(file).is_absolute() => repo_root
                .map(|root| path_relative_to_repo(Path::new(file), root))
                .unwrap_or_else(|| normalize_diff_path(file)),
            Some(file) => normalize_diff_path(file),
            None => key.to_string(),
        };
        span_in_diff(&site_key, site.line, None, map)
    })
}

fn span_in_diff(key: &str, line: u32, end_line: Option<u32>, map: &DiffLineMap) -> bool {
    let Some(lines) = lines_for_diff_key(key, map) else {
        return false;
    };
    if lines.is_empty() {
        return false;
    }
    let start = line.max(1);
    let end = end_line.unwrap_or(line).max(start);
    (start..=end).any(|n| lines.contains(&n))
}

fn lines_for_diff_key<'a>(key: &str, map: &'a DiffLineMap) -> Option<&'a HashSet<u32>> {
    if let Some(lines) = map.get(key) {
        return Some(lines);
    }
    map.iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(key))
        .map(|(_, lines)| lines)
}

pub struct DiffFilterStats {
    pub kept: usize,
    pub dropped: usize,
    pub files_in_diff: usize,
    pub lines_in_diff: usize,
}

/// Filter scan results to issues overlapping the diff line map.
///
/// `repo_root` is the git work tree. Finding paths are canonical absolute
/// paths at this point; they are relativized before the map lookup.
#[cfg(test)]
pub fn filter_scan_results(
    results: &ScanResults,
    map: &DiffLineMap,
    repo_root: &Path,
) -> (ScanResults, DiffFilterStats) {
    filter_scan_results_mode(results, map, repo_root, DiffReportMode::SinkOnly)
}

pub fn filter_scan_results_mode(
    results: &ScanResults,
    map: &DiffLineMap,
    repo_root: &Path,
    mode: DiffReportMode,
) -> (ScanResults, DiffFilterStats) {
    let mut kept_total = 0usize;
    let mut dropped_total = 0usize;
    let lines_in_diff: usize = map.values().map(|s| s.len()).sum();

    let files: Vec<(String, AnalysisResult)> = results
        .files
        .iter()
        .map(|(file, result)| {
            let mut kept: Vec<SecurityIssue> = Vec::new();
            for issue in &result.security_issues {
                if issue_overlaps_diff_in_repo_mode(file, repo_root, issue, map, mode) {
                    kept.push(issue.clone());
                    kept_total += 1;
                } else {
                    dropped_total += 1;
                }
            }
            let filtered = AnalysisResult {
                security_issues: kept,
                ..result.clone()
            };
            (file.clone(), filtered)
        })
        .collect();

    let total_issues = files.iter().map(|(_, r)| r.security_issues.len()).sum();
    let filtered = ScanResults {
        files,
        total_issues,
        scan_duration_ms: results.scan_duration_ms,
        summary: results.summary.clone(),
        provenance: results.provenance.clone(),
    };
    let stats = DiffFilterStats {
        kept: kept_total,
        dropped: dropped_total,
        files_in_diff: map.len(),
        lines_in_diff,
    };
    (filtered, stats)
}

/// Discover repo at `cwd` (or ancestors) and collect changed lines vs `base_ref`.
pub fn collect_changed_lines_at(cwd: &Path, base_ref: &str) -> Result<DiffLineMap> {
    let repo = Repository::discover(cwd).context("Not inside a git repository")?;
    collect_changed_lines(&repo, base_ref)
}

/// Strip Windows `\\?\` / `//?/` verbatim prefixes so prefix stripping works.
fn strip_verbatim_prefix(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    let trimmed = s
        .strip_prefix(r"\\?\")
        .or_else(|| s.strip_prefix("//?/"))
        .unwrap_or(&s);
    PathBuf::from(trimmed)
}

/// Repo-relative forward-slash path for diff-map lookup (handles canonicalize + Windows).
pub fn path_relative_to_repo(path: &Path, repo_root: &Path) -> String {
    let path_n = strip_verbatim_prefix(path);
    let root_n = strip_verbatim_prefix(repo_root);

    if let Ok(rel) = path_n.strip_prefix(&root_n) {
        return normalize_diff_path(&rel.to_string_lossy());
    }

    // Case-insensitive fallback (Windows drive letter / folder casing)
    let path_s = normalize_diff_path(&path_n.to_string_lossy());
    let root_s = normalize_diff_path(&root_n.to_string_lossy());
    let root_trim = root_s.trim_end_matches('/');
    if path_s.len() > root_trim.len()
        && path_s[..root_trim.len()].eq_ignore_ascii_case(root_trim)
        && path_s.as_bytes().get(root_trim.len()) == Some(&b'/')
    {
        return path_s[root_trim.len() + 1..].to_string();
    }

    path_s
}

/// Restrict a file list to paths present in the diff map (relative or absolute).
pub fn filter_paths_to_diff(paths: &[PathBuf], map: &DiffLineMap, repo_root: &Path) -> Vec<PathBuf> {
    paths
        .iter()
        .filter(|p| {
            let key = path_relative_to_repo(p, repo_root);
            map.contains_key(&key)
                || map.keys().any(|k| key.eq_ignore_ascii_case(k))
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::types::Severity;

    #[test]
    fn diff_base_rejects_option_and_shell_forms() {
        assert!(is_safe_diff_base("main"));
        assert!(is_safe_diff_base("origin/main"));
        assert!(is_safe_diff_base("feature/cwe-79"));
        assert!(is_safe_diff_base("abc1234"));
        assert!(is_safe_diff_base("main~1"));
        assert!(!is_safe_diff_base("--upload-pack=evil"));
        assert!(!is_safe_diff_base("main;rm"));
        assert!(!is_safe_diff_base("origin/../main"));
        assert!(!is_safe_diff_base("HEAD:../../etc/passwd"));
        assert!(!is_safe_diff_base("main\nCo-authored-by: x"));
        assert!(!is_safe_diff_base(""));
    }

    #[test]
    fn parses_modify_hunk_plus_lines() {
        // Build the call text so this source has no contiguous eval token.
        let removed = format!("{}{}", "ev", "al(userInput)");
        let added = format!("{}{}", "ev", "al(safe)");
        let patch = format!(
            "diff --git a/src/app.ts b/src/app.ts\n--- a/src/app.ts\n+++ b/src/app.ts\n@@ -10,7 +10,7 @@\n const x = 1\n const y = 2\n-{removed}\n+{added}\n const z = 3\n"
        );
        let map = line_map_from_unified_diff(&patch);
        let lines = map.get("src/app.ts").expect("path");
        assert!(lines.contains(&12));
        assert!(!lines.contains(&10));
    }

    #[test]
    fn filters_issues_by_line_map() {
        let patch = r#"diff --git a/src/app.ts b/src/app.ts
--- a/src/app.ts
+++ b/src/app.ts
@@ -10,3 +10,3 @@
 keep
-old
+new
"#;
        let map = line_map_from_unified_diff(patch);
        let results = ScanResults {
            files: vec![(
                "src/app.ts".into(),
                AnalysisResult {
                    security_issues: vec![
                        SecurityIssue {
                            issue_type: "t".into(),
                            severity: Severity::High,
                            line: 11,
                            column: None,
                            end_line: None,
                            message: "on change".into(),
                            code_snippet: None,
                            cvss_score: None,
                            cwe_id: None,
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
                        },
                        SecurityIssue {
                            issue_type: "t".into(),
                            severity: Severity::High,
                            line: 10,
                            column: None,
                            end_line: None,
                            message: "off diff".into(),
                            code_snippet: None,
                            cvss_score: None,
                            cwe_id: None,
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
                        },
                    ],
                    ..Default::default()
                },
            )],
            total_issues: 2,
            scan_duration_ms: 0,
        summary: None,
        provenance: None,
        };
        let (filtered, stats) = filter_scan_results(&results, &map, Path::new("."));
        assert_eq!(stats.kept, 1);
        assert_eq!(stats.dropped, 1);
        assert_eq!(filtered.files[0].1.security_issues[0].line, 11);
    }

    #[test]
    fn new_file_all_plus_lines() {
        let patch = r#"diff --git a/src/new.ts b/src/new.ts
--- /dev/null
+++ b/src/new.ts
@@ -0,0 +1,3 @@
+a
+b
+c
"#;
        let map = line_map_from_unified_diff(patch);
        let lines = map.get("src/new.ts").unwrap();
        assert!(lines.contains(&1) && lines.contains(&2) && lines.contains(&3));
    }

    #[test]
    fn relative_path_strips_windows_verbatim_prefix() {
        let root = Path::new(r"C:\repo");
        let abs = Path::new(r"\\?\C:\repo\lib\foo.ts");
        assert_eq!(path_relative_to_repo(abs, root), "lib/foo.ts");
    }

    fn high_on_line(line: u32) -> SecurityIssue {
        SecurityIssue {
            issue_type: "Hardcoded AWS Access Key ID".into(),
            severity: Severity::High,
            line,
            column: None,
            end_line: None,
            message: "aws key".into(),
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
            rule_id: Some("aws-access-key-id".into()),
            tags: vec![],
            detection_sources: vec![],
            cost_impact: None,
            trace_lines: vec![],
            sanitizers: vec![],
        }
    }

    fn results_at(path: &str, line: u32) -> ScanResults {
        ScanResults {
            files: vec![(
                path.into(),
                AnalysisResult {
                    security_issues: vec![high_on_line(line)],
                    ..Default::default()
                },
            )],
            total_issues: 1,
            scan_duration_ms: 0,
            summary: None,
        provenance: None,
        }
    }

    /// `--fail-on high` exits 1 when a kept finding is high or critical.
    fn fail_on_high_would_exit(results: &ScanResults) -> bool {
        results
            .files
            .iter()
            .flat_map(|(_, result)| result.security_issues.iter())
            .any(|issue| issue.severity.level() >= Severity::High.level())
    }

    #[test]
    fn diff_base_keeps_added_lines_for_canonical_windows_and_posix_paths() {
        let mut map = DiffLineMap::new();
        map.insert("src/new.ts".into(), HashSet::from([2]));

        let windows = results_at(r"\\?\C:\repo\src\new.ts", 2);
        let (kept, stats) = filter_scan_results(&windows, &map, Path::new(r"C:\repo"));
        assert_eq!(stats.kept, 1, "verbatim Windows path");
        assert_eq!(stats.dropped, 0);
        assert_eq!(kept.files[0].1.security_issues[0].line, 2);
        assert!(fail_on_high_would_exit(&kept));

        let posix = results_at("/repo/src/new.ts", 2);
        let (kept, stats) = filter_scan_results(&posix, &map, Path::new("/repo"));
        assert_eq!(stats.kept, 1, "absolute POSIX path");
        assert!(fail_on_high_would_exit(&kept));

        let off = results_at("/repo/src/new.ts", 9);
        let (_, stats) = filter_scan_results(&off, &map, Path::new("/repo"));
        assert_eq!(stats.kept, 0);
        assert_eq!(stats.dropped, 1);
    }

    #[test]
    fn diff_base_two_commit_fixture_keeps_canonical_finding() {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = git2::Repository::init(dir.path()).expect("git init");
        let src = dir.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("legacy.ts"), "export const legacy = 1;\n").unwrap();

        let sig = git2::Signature::now("Playbook", "playbook@example.com").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("src/legacy.ts")).unwrap();
        index.write().unwrap();
        let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
        let base = repo
            .commit(Some("HEAD"), &sig, &sig, "base", &tree, &[])
            .unwrap();

        // Split the sample so a scan of this source does not see one
        // contiguous access-key literal. The file written below still
        // contains the full example key the diff assertion checks.
        let sample_key = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        std::fs::write(
            src.join("new.ts"),
            format!("export function login() {{\n  const apiKey = \"{sample_key}\";\n}}\n"),
        )
        .unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("src/new.ts")).unwrap();
        index.write().unwrap();
        let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
        let parent = repo.find_commit(base).unwrap();
        repo.commit(Some("HEAD"), &sig, &sig, "add secret", &tree, &[&parent])
            .unwrap();

        let map = collect_changed_lines(&repo, &base.to_string()).unwrap();
        let added = map.get("src/new.ts").expect("new file in diff");
        assert!(added.contains(&2), "secret line is an added line");

        let abs = src.join("new.ts").canonicalize().unwrap();
        let root = repo
            .workdir()
            .unwrap()
            .canonicalize()
            .unwrap_or_else(|_| dir.path().to_path_buf());
        let stored = abs.to_string_lossy().to_string();
        let results = results_at(&stored, 2);
        let (kept, stats) = filter_scan_results(&results, &map, &root);
        assert_eq!(
            stats.kept, 1,
            "canonical path {stored} must match src/new.ts"
        );
        assert_eq!(stats.dropped, 0);
        assert!(
            fail_on_high_would_exit(&kept),
            "--fail-on high exits 1 when the added-line finding is kept"
        );
    }

    /// A committed edit, then an uncommitted insertion above it, must be
    /// recorded at the work-tree line. Unioning HEAD line numbers with
    /// work-tree line numbers misses that line.
    #[test]
    fn uncommitted_insertion_above_committed_edit_uses_worktree_line() {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = git2::Repository::init(dir.path()).expect("git init");
        let src = dir.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        let file = src.join("app.ts");
        std::fs::write(&file, "alpha\nbeta\ngamma\n").unwrap();

        let sig = git2::Signature::now("Playbook", "playbook@example.com").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("src/app.ts")).unwrap();
        index.write().unwrap();
        let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
        let base = repo
            .commit(Some("HEAD"), &sig, &sig, "base", &tree, &[])
            .unwrap();

        std::fs::write(&file, "alpha\nEDITED\ngamma\n").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("src/app.ts")).unwrap();
        index.write().unwrap();
        let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
        let parent = repo.find_commit(base).unwrap();
        repo.commit(Some("HEAD"), &sig, &sig, "edit", &tree, &[&parent])
            .unwrap();

        let mut shifted = String::new();
        for _ in 0..10 {
            shifted.push_str("pad\n");
        }
        shifted.push_str("alpha\nEDITED\ngamma\n");
        std::fs::write(&file, &shifted).unwrap();
        std::fs::write(src.join("fresh.ts"), "only\n").unwrap();

        let map = collect_changed_lines(&repo, &base.to_string()).unwrap();
        let edited_at = shifted
            .lines()
            .position(|line| line == "EDITED")
            .expect("edited line") as u32
            + 1;
        assert_eq!(edited_at, 12);
        let lines = map.get("src/app.ts").expect("changed file");
        assert!(
            lines.contains(&edited_at),
            "work-tree line {edited_at} must be in Δ, got {lines:?}"
        );
        let fresh = map.get("src/fresh.ts").expect("untracked file");
        assert!(fresh.contains(&1), "untracked content line, got {fresh:?}");
    }

    #[test]
    fn staged_insertion_above_a_committed_edit_uses_the_worktree_line() {
        let (repo, base, dir) = repo_with_base_file("src/app.ts", "alpha\ngamma\n");
        std::fs::write(dir.path().join("src/app.ts"), "alpha\nEDITED\ngamma\n").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("src/app.ts")).unwrap();
        index.write().unwrap();
        commit_index(&repo, "edit", &[base]);

        let mut shifted = String::new();
        for _ in 0..10 {
            shifted.push_str("pad\n");
        }
        shifted.push_str("alpha\nEDITED\ngamma\n");
        std::fs::write(dir.path().join("src/app.ts"), &shifted).unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("src/app.ts")).unwrap();
        index.write().unwrap();

        let map = collect_changed_lines(&repo, &base.to_string()).unwrap();
        let lines = map.get("src/app.ts").expect("changed file");
        assert!(
            lines.contains(&12),
            "staged insertion must be numbered in the work tree, got {lines:?}"
        );
    }

    #[test]
    fn shallow_file_does_not_move_worktree_lines_when_the_base_is_present() {
        let (repo, base, dir) = repo_with_base_file("src/app.ts", "alpha\ngamma\n");
        std::fs::write(dir.path().join("src/app.ts"), "alpha\nEDITED\ngamma\n").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("src/app.ts")).unwrap();
        index.write().unwrap();
        commit_index(&repo, "edit", &[base]);
        std::fs::write(dir.path().join(".git").join("shallow"), format!("{base}\n")).unwrap();

        let map = collect_changed_lines(&repo, &base.to_string()).unwrap();
        let lines = map.get("src/app.ts").expect("changed file");
        assert!(
            lines.contains(&2),
            "a shallow boundary with the base commit present still uses work-tree lines, got {lines:?}"
        );
    }

    #[test]
    fn renamed_file_is_recorded_at_its_worktree_path() {
        let (repo, base, dir) = repo_with_base_file("src/old.ts", "keep\n");
        std::fs::remove_file(dir.path().join("src/old.ts")).unwrap();
        std::fs::write(dir.path().join("src/renamed.ts"), "keep\nADDED\n").unwrap();
        let mut index = repo.index().unwrap();
        index.remove_path(Path::new("src/old.ts")).unwrap();
        index.add_path(Path::new("src/renamed.ts")).unwrap();
        index.write().unwrap();
        commit_index(&repo, "rename", &[base]);

        let map = collect_changed_lines(&repo, &base.to_string()).unwrap();
        let lines = map.get("src/renamed.ts").expect("new path");
        assert!(lines.contains(&2), "added line on the new path, got {lines:?}");
        assert!(
            map.get("src/old.ts").map(|s| s.is_empty()).unwrap_or(true),
            "deleted path contributes no new-side lines"
        );
    }

    #[test]
    fn deleted_file_contributes_no_new_side_lines() {
        let (repo, base, dir) = repo_with_base_file("src/gone.ts", "only\n");
        std::fs::remove_file(dir.path().join("src/gone.ts")).unwrap();
        let mut index = repo.index().unwrap();
        index.remove_path(Path::new("src/gone.ts")).unwrap();
        index.write().unwrap();
        commit_index(&repo, "delete", &[base]);

        let map = collect_changed_lines(&repo, &base.to_string()).unwrap();
        assert!(
            map.get("src/gone.ts").map(|s| s.is_empty()).unwrap_or(true),
            "a deleted file is not a set of work-tree lines, got {map:?}"
        );
    }

    #[test]
    fn merge_result_uses_worktree_lines_from_both_sides() {
        let (repo, base, dir) = repo_with_base_file("base.txt", "base\n");
        std::fs::write(dir.path().join("feature.txt"), "feature\n").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("feature.txt")).unwrap();
        index.write().unwrap();
        let feature = commit_index(&repo, "feature", &[base]);
        repo.branch("feature", &repo.find_commit(feature).unwrap(), false)
            .unwrap();

        let base_obj = repo.find_object(base, None).unwrap();
        repo.reset(&base_obj, git2::ResetType::Hard, None).unwrap();
        std::fs::write(dir.path().join("main.txt"), "main\n").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new("main.txt")).unwrap();
        index.write().unwrap();
        let main = commit_index(&repo, "main side", &[base]);

        let annotated = repo.find_annotated_commit(feature).unwrap();
        repo.merge(&[&annotated], None, None).unwrap();
        let mut index = repo.index().unwrap();
        assert!(!index.has_conflicts(), "non-overlapping merge should be clean");
        let tree_id = index.write_tree().unwrap();
        index.write().unwrap();
        let tree = repo.find_tree(tree_id).unwrap();
        let sig = git2::Signature::now("Playbook", "playbook@example.com").unwrap();
        let main_commit = repo.find_commit(main).unwrap();
        let feature_commit = repo.find_commit(feature).unwrap();
        repo.commit(
            Some("HEAD"),
            &sig,
            &sig,
            "merge",
            &tree,
            &[&main_commit, &feature_commit],
        )
        .unwrap();
        repo.cleanup_state().unwrap();

        let map = collect_changed_lines(&repo, &base.to_string()).unwrap();
        assert!(
            map.get("main.txt").is_some_and(|s| s.contains(&1)),
            "main-side file, got {map:?}"
        );
        assert!(
            map.get("feature.txt").is_some_and(|s| s.contains(&1)),
            "feature-side file, got {map:?}"
        );
    }

    #[test]
    fn unrelated_history_does_not_invent_a_diff() {
        let (repo, base, _dir) = repo_with_base_file("base.txt", "base\n");
        let parent = repo.find_commit(base).unwrap();
        let tree = parent.tree().unwrap();
        let sig = git2::Signature::now("Playbook", "playbook@example.com").unwrap();
        repo.commit(Some("refs/heads/orphan"), &sig, &sig, "orphan", &tree, &[])
            .unwrap();
        let err = collect_changed_lines(&repo, "orphan").unwrap_err();
        let text = format!("{err:#}");
        assert!(
            text.contains("merge-base") || text.contains("No merge-base"),
            "missing merge-base must fail closed, got {text}"
        );
    }

    #[test]
    fn trace_aware_keeps_an_unchanged_sink_when_the_source_changed() {
        use crate::analyzer::types::TraceSite;

        let mut map = DiffLineMap::new();
        map.insert("src/input.ts".into(), HashSet::from([4]));
        let mut issue = high_on_line(80);
        issue.trace_lines = vec![TraceSite {
            line: 4,
            file: Some("src/input.ts".into()),
        }];
        let results = ScanResults {
            files: vec![(
                "src/app.ts".into(),
                AnalysisResult {
                    security_issues: vec![issue],
                    ..Default::default()
                },
            )],
            total_issues: 1,
            scan_duration_ms: 0,
            summary: None,
        provenance: None,
        };
        let (_, sink_stats) =
            filter_scan_results_mode(&results, &map, Path::new("."), DiffReportMode::SinkOnly);
        assert_eq!(sink_stats.kept, 0);
        assert_eq!(sink_stats.dropped, 1);
        let (_, trace_stats) =
            filter_scan_results_mode(&results, &map, Path::new("."), DiffReportMode::TraceAware);
        assert_eq!(trace_stats.kept, 1);
        assert_eq!(trace_stats.dropped, 0);
    }

    fn repo_with_base_file(path: &str, content: &str) -> (git2::Repository, git2::Oid, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = git2::Repository::init(dir.path()).expect("git init");
        let full = dir.path().join(path);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&full, content).unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(Path::new(path)).unwrap();
        index.write().unwrap();
        let oid = commit_index(&repo, "base", &[]);
        (repo, oid, dir)
    }

    fn commit_index(repo: &git2::Repository, message: &str, parents: &[git2::Oid]) -> git2::Oid {
        let mut index = repo.index().unwrap();
        let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
        index.write().unwrap();
        let sig = git2::Signature::now("Playbook", "playbook@example.com").unwrap();
        let parent_commits: Vec<git2::Commit> = parents
            .iter()
            .map(|oid| repo.find_commit(*oid).unwrap())
            .collect();
        let parent_refs: Vec<&git2::Commit> = parent_commits.iter().collect();
        repo.commit(Some("HEAD"), &sig, &sig, message, &tree, &parent_refs)
            .unwrap()
    }
}
