//! `jokalala pr` — open a PR / print GitHub Check annotations from a SARIF or scan.

use crate::analyzer::backend::AnalysisBackend;
use crate::analyzer::types::{Language, Severity};
use crate::config::Config;
use crate::diff_scope::{
    collect_changed_lines_at, is_safe_diff_base, issue_overlaps_diff_mode, normalize_diff_path,
    DiffLineMap,
};
use crate::theme;
use crate::ui;
use anyhow::{Context, Result};
use clap::Args;
use colored::Colorize;
use std::path::PathBuf;

#[derive(Args, Debug)]
pub struct PrArgs {
    /// SARIF file from a prior `jokalala scan --output sarif`
    #[arg(long)]
    pub from_sarif: Option<PathBuf>,

    /// Emit GitHub Actions workflow commands (annotations)
    #[arg(long, default_value_t = true)]
    pub annotations: bool,

    /// Also print a markdown summary for PR body
    #[arg(long)]
    pub markdown: bool,

    /// Configuration file
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Offline scan if no SARIF provided
    #[arg(long)]
    pub offline: bool,

    /// Only emit findings on lines changed vs this git ref (work tree vs merge base)
    #[arg(long = "diff-base", value_name = "REF")]
    pub diff_base: Option<String>,

    /// `sink` (default) or `trace`. See `scan --diff-report`.
    #[arg(long = "diff-report", value_name = "MODE", default_value = "sink")]
    pub diff_report: String,
}

#[derive(Clone)]
struct PrFinding {
    file: String,
    line: u32,
    severity: Severity,
    message: String,
    cwe: Option<String>,
    issue_type: String,
}

pub async fn execute(args: PrArgs, verbose: bool) -> Result<()> {
    // Chrome on stderr so GHA annotation stdout stays parseable.
    ui::print_header_panel_err(
        "GitHub PR Integration",
        &format!("v{} · annotations + markdown", env!("CARGO_PKG_VERSION")),
    );

    let diff_map = if let Some(ref base) = args.diff_base {
        if !is_safe_diff_base(base) {
            anyhow::bail!(
                "refusing --diff-base — use a branch, remote-tracking name, or commit SHA"
            );
        }
        let cwd = std::env::current_dir().context("current directory")?;
        let map = collect_changed_lines_at(&cwd, base)
            .with_context(|| format!("diff-scope vs `{base}`"))?;
        eprintln!(
            "  {}",
            theme::dim(&format!(
                "Diff scope: {base} · {} files / {} lines",
                map.len(),
                map.values().map(|s| s.len()).sum::<usize>()
            ))
        );
        Some(map)
    } else {
        None
    };
    let diff_report = crate::diff_scope::DiffReportMode::from_flag(&args.diff_report)?;

    let findings = if let Some(ref sarif) = args.from_sarif {
        eprintln!(
            "  {}",
            theme::dim(&format!("Loading SARIF: {}", sarif.display()))
        );
        let text = tokio::fs::read_to_string(sarif)
            .await
            .context("read SARIF")?;
        collect_from_sarif(&text, diff_map.as_ref(), diff_report)?
    } else {
        collect_from_scan(&args, verbose, diff_map.as_ref(), diff_report).await?
    };

    let (critical, high, medium, low) = count_findings(&findings);
    print_findings_summary_stderr(critical, high, medium, low, diff_map.is_some());

    if args.annotations {
        for f in &findings {
            println!(
                "{}",
                format_annotation(&f.file, f.line, &f.severity, &f.message, f.cwe.as_deref())
            );
        }
    }

    if args.markdown {
        let md = build_markdown_summary(&findings, critical, high, medium, low);
        // Preview on stderr, body on stdout for piping into gh pr comment
        eprintln!();
        eprintln!("  {}", "PR Comment Preview".bold());
        for line in md.lines().take(16) {
            let shown = preview_line(line, 160);
            eprintln!("  {} {}", theme::dim("│"), theme::dim(&shown));
        }
        if md.lines().count() > 16 {
            eprintln!("  {} {}", theme::dim("│"), theme::dim("…"));
        }
        println!("{md}");
    } else if !args.annotations {
        eprintln!(
            "{}",
            format!("PR check: {} finding(s) in scope", findings.len()).green()
        );
    }

    if critical > 0 {
        eprintln!();
        theme::warning(&format!(
            "PR merge blocked by {critical} critical issue(s)"
        ));
        theme::hint("fix with: jokalala fix --auto --min-confidence 80");
    } else if high > 0 {
        eprintln!();
        theme::warning(&format!("{high} high-severity finding(s) — review recommended"));
    } else if findings.is_empty() {
        eprintln!();
        theme::success("no findings in PR scope");
    }

    Ok(())
}

fn print_findings_summary_stderr(
    critical: usize,
    high: usize,
    medium: usize,
    low: usize,
    diff_scoped: bool,
) {
    let title = if diff_scoped {
        "Findings in PR Scope"
    } else {
        "Findings"
    };
    eprintln!();
    eprintln!(
        "  {}",
        theme::dim(&ui::section_header(title, ui::terminal_width()))
    );
    eprintln!(
        "  {} {} Critical ({critical})  →  {}",
        theme::dim("│"),
        theme::severity(Severity::Critical, "●"),
        if critical > 0 {
            "Blocks merge"
        } else {
            "Clear"
        }
    );
    eprintln!(
        "  {} {} High     ({high})  →  {}",
        theme::dim("│"),
        theme::severity(Severity::High, "●"),
        if high > 0 {
            "Review required"
        } else {
            "Clear"
        }
    );
    eprintln!(
        "  {} {} Medium   ({medium})",
        theme::dim("│"),
        theme::severity(Severity::Medium, "●")
    );
    eprintln!(
        "  {} {} Low      ({low})",
        theme::dim("│"),
        theme::severity(Severity::Low, "●")
    );
    eprintln!("  {}", theme::dim("└─────────────────────────────────────────"));
}

fn count_findings(findings: &[PrFinding]) -> (usize, usize, usize, usize) {
    let mut c = 0;
    let mut h = 0;
    let mut m = 0;
    let mut l = 0;
    for f in findings {
        match f.severity {
            Severity::Critical => c += 1,
            Severity::High => h += 1,
            Severity::Medium => m += 1,
            Severity::Low => l += 1,
        }
    }
    (c, h, m, l)
}

fn build_markdown_summary(
    findings: &[PrFinding],
    critical: usize,
    high: usize,
    medium: usize,
    low: usize,
) -> String {
    let status = if critical > 0 {
        "❌ Blocked (critical issues)"
    } else if high > 0 {
        "⚠️ Review required"
    } else if findings.is_empty() {
        "✅ Clear"
    } else {
        "ℹ️ Findings present"
    };

    let mut md = String::new();
    md.push_str("## 🔍 Jokalala Security Scan\n\n");
    md.push_str(&format!("**Status:** {status}\n\n"));
    md.push_str("### Findings\n");
    md.push_str(&format!("- 🔴 **{critical} Critical**\n"));
    md.push_str(&format!("- 🟠 **{high} High**\n"));
    md.push_str(&format!("- 🟡 **{medium} Medium**\n"));
    md.push_str(&format!("- 🔵 **{low} Low**\n\n"));

    let mut sorted: Vec<_> = findings.iter().collect();
    sorted.sort_by(|a, b| b.severity.level().cmp(&a.severity.level()));

    if let Some(top) = sorted.first() {
        md.push_str("### Top Issue\n");
        let raw_label = if top.issue_type.is_empty() {
            top.message.as_str()
        } else {
            top.issue_type.as_str()
        };
        let label = markdown_inline(raw_label, 80);
        let loc = markdown_code_span(&format!("{}:{}", top.file, top.line), 200);
        md.push_str(&format!("**{label}** in {loc}\n"));
        if let Some(ref cwe) = top.cwe {
            let cwe = markdown_inline(cwe, 40);
            md.push_str(&format!("CWE: {cwe}\n"));
        }
        md.push('\n');
    }

    md.push_str("---\n");
    md.push_str("🔧 Fix automatically: `jokalala fix --auto`\n");
    md.push_str("📊 Full report: `jokalala report --format html`\n");
    md
}

async fn collect_from_scan(
    args: &PrArgs,
    verbose: bool,
    diff_map: Option<&DiffLineMap>,
    diff_report: crate::diff_scope::DiffReportMode,
) -> Result<Vec<PrFinding>> {
    let config = Config::load(args.config.as_deref())?;
    let (backend, label) =
        AnalysisBackend::resolve_with_config_key(args.offline, config.api_key.as_deref(), None)
            .await?;
    if verbose {
        eprintln!("{}", theme::dim(&format!("Backend: {label}")));
    } else {
        eprintln!("  {}", theme::dim(&format!("Scanning with {label}…")));
    }

    let patterns = &config.files;
    let mut findings = Vec::new();
    let mut dropped = 0u32;

    for pattern in patterns.iter().take(20) {
        for entry in glob::glob(pattern).unwrap_or_else(|_| glob::glob("").unwrap()) {
            let Ok(path) = entry else { continue };
            if !path.is_file() {
                continue;
            }
            let file_str = path.display().to_string();
            let rel_key = normalize_diff_path(&file_str);

            if let Some(map) = diff_map {
                let in_map = map.contains_key(&rel_key)
                    || map
                        .keys()
                        .any(|k| rel_key.ends_with(k) || k.ends_with(&rel_key));
                if !in_map {
                    continue;
                }
            }

            let code = match tokio::fs::read_to_string(&path).await {
                Ok(c) => c,
                Err(_) => continue,
            };
            let lang = Language::from_path(&file_str);
            let analysis = match &backend {
                AnalysisBackend::Local(c) => c
                    .analyze_file(
                        &file_str,
                        &code,
                        Some(lang.as_str()),
                        Some(Default::default()),
                    )
                    .await
                    .unwrap_or_default(),
                AnalysisBackend::Cloud(c) => c
                    .analyze_file(
                        &file_str,
                        &code,
                        Some(lang.as_str()),
                        Some(Default::default()),
                    )
                    .await
                    .unwrap_or_default(),
                AnalysisBackend::Offline => {
                    crate::analyzer::client::OfflineAnalyzer::analyze(&code, lang)
                }
            };
            for issue in &analysis.security_issues {
                if let Some(map) = diff_map {
                    if !issue_overlaps_path(&file_str, issue, map, diff_report) {
                        dropped += 1;
                        continue;
                    }
                }
                findings.push(PrFinding {
                    file: file_str.clone(),
                    line: issue.line,
                    severity: issue.severity,
                    message: issue.message.clone(),
                    cwe: issue.cwe_id.clone(),
                    issue_type: issue.issue_type.clone(),
                });
            }
        }
    }

    if diff_map.is_some() {
        eprintln!(
            "  {}",
            theme::dim(&format!(
                "Diff-scope: {} finding(s), dropped {dropped} off-diff",
                findings.len()
            ))
        );
    }

    Ok(findings)
}

fn collect_from_sarif(
    text: &str,
    diff_map: Option<&DiffLineMap>,
    diff_report: crate::diff_scope::DiffReportMode,
) -> Result<Vec<PrFinding>> {
    let v: serde_json::Value = serde_json::from_str(text).context("parse SARIF")?;
    let mut findings = Vec::new();
    let mut dropped = 0u32;

    if let Some(runs) = v.get("runs").and_then(|r| r.as_array()) {
        for run in runs {
            if let Some(results) = run.get("results").and_then(|r| r.as_array()) {
                for r in results {
                    let file = r
                        .pointer("/locations/0/physicalLocation/artifactLocation/uri")
                        .and_then(|m| m.as_str())
                        .unwrap_or("unknown")
                        .to_string();
                    let line = r
                        .pointer("/locations/0/physicalLocation/region/startLine")
                        .and_then(|m| m.as_u64())
                        .unwrap_or(1) as u32;
                    let end_line = r
                        .pointer("/locations/0/physicalLocation/region/endLine")
                        .and_then(|m| m.as_u64())
                        .map(|n| n as u32);

                    let level = r.get("level").and_then(|l| l.as_str()).unwrap_or("warning");
                    let severity = match level {
                        "error" => Severity::High,
                        "note" => Severity::Low,
                        _ => Severity::Medium,
                    };

                    if let Some(map) = diff_map {
                        // Match the diff map with the SARIF uri. The displayed
                        // path is sanitized later; this lookup does not open a file.
                        let issue = crate::analyzer::types::SecurityIssue {
                            issue_type: String::new(),
                            severity,
                            line,
                            column: None,
                            end_line,
                            message: String::new(),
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
                            trace_lines: sarif_trace_lines(r),
                            sanitizers: vec![],
                        };
                        if !issue_overlaps_path(&file, &issue, map, diff_report) {
                            dropped += 1;
                            continue;
                        }
                    }

                    let msg = r
                        .pointer("/message/text")
                        .and_then(|m| m.as_str())
                        .unwrap_or("security finding")
                        .to_string();
                    let rule = r
                        .get("ruleId")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();

                    findings.push(PrFinding {
                        file: safe_display_path(&file),
                        line,
                        severity,
                        message: msg,
                        cwe: sarif_cwe(r, run),
                        issue_type: rule,
                    });
                }
            }
        }
    }

    if diff_map.is_some() {
        eprintln!(
            "  {}",
            theme::dim(&format!(
                "Diff-scope SARIF: {} finding(s), dropped {dropped} off-diff",
                findings.len()
            ))
        );
    }

    Ok(findings)
}

fn sarif_cwe(result: &serde_json::Value, run: &serde_json::Value) -> Option<String> {
    if let Some(id) = result
        .get("ruleId")
        .and_then(|v| v.as_str())
        .and_then(cwe_id_from_text)
    {
        return Some(id);
    }
    if let Some(id) = result.get("properties").and_then(cwe_from_properties) {
        return Some(id);
    }
    if let Some(taxa) = result.get("taxa").and_then(|t| t.as_array()) {
        for taxon in taxa {
            let raw_id = taxon.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let tool = taxon
                .pointer("/toolComponent/name")
                .and_then(|n| n.as_str())
                .unwrap_or("");
            if tool.eq_ignore_ascii_case("cwe") {
                if let Some(id) = cwe_digits(raw_id) {
                    return Some(id);
                }
            }
            if let Some(id) = cwe_id_from_text(raw_id) {
                return Some(id);
            }
        }
    }
    let rule_id = result.get("ruleId").and_then(|v| v.as_str())?;
    let rules = run.pointer("/tool/driver/rules")?.as_array()?;
    let rule = rules
        .iter()
        .find(|rule| rule.get("id").and_then(|v| v.as_str()) == Some(rule_id))?;
    rule.get("helpUri")
        .and_then(|v| v.as_str())
        .and_then(cwe_id_from_text)
        .or_else(|| rule.get("properties").and_then(cwe_from_properties))
}

fn cwe_from_properties(props: &serde_json::Value) -> Option<String> {
    for key in ["cwe", "cweId", "cwe_id"] {
        if let Some(id) = props.get(key).and_then(|v| v.as_str()).and_then(cwe_id_from_text) {
            return Some(id);
        }
    }
    let tags = props.get("tags")?.as_array()?;
    tags.iter()
        .filter_map(|tag| tag.as_str().and_then(cwe_id_from_text))
        .next()
}

fn cwe_id_from_text(s: &str) -> Option<String> {
    let lower = s.to_ascii_lowercase();
    for marker in ["cwe-", "cwe_", "/definitions/"] {
        if let Some(id) = cwe_after_marker(&lower, marker) {
            return Some(id);
        }
    }
    None
}

fn cwe_after_marker(lower: &str, marker: &str) -> Option<String> {
    let idx = lower.find(marker)?;
    cwe_digits(&lower[idx + marker.len()..])
}

fn cwe_digits(s: &str) -> Option<String> {
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() || digits.len() > 5 {
        return None;
    }
    let after = s[digits.len()..].chars().next();
    if matches!(after, Some(c) if c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(format!("CWE-{digits}"))
}

fn sarif_trace_lines(result: &serde_json::Value) -> Vec<crate::analyzer::types::TraceSite> {
    let mut out = Vec::new();
    let Some(flows) = result.get("codeFlows").and_then(|v| v.as_array()) else {
        return out;
    };
    for flow in flows {
        let Some(threads) = flow.get("threadFlows").and_then(|v| v.as_array()) else {
            continue;
        };
        for thread in threads {
            let Some(locations) = thread.get("locations").and_then(|v| v.as_array()) else {
                continue;
            };
            for step in locations {
                let line = step
                    .pointer("/location/physicalLocation/region/startLine")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                if line == 0 || line > u32::MAX as u64 {
                    continue;
                }
                let file = step
                    .pointer("/location/physicalLocation/artifactLocation/uri")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                out.push(crate::analyzer::types::TraceSite {
                    line: line as u32,
                    file,
                });
            }
        }
    }
    out
}

fn issue_overlaps_path(
    file: &str,
    issue: &crate::analyzer::types::SecurityIssue,
    map: &DiffLineMap,
    mode: crate::diff_scope::DiffReportMode,
) -> bool {
    if let Some(root) = discover_repo_root() {
        return crate::diff_scope::issue_overlaps_diff_in_repo_mode(file, &root, issue, map, mode);
    }
    issue_overlaps_diff_mode(file, issue, map, mode, None)
}

fn discover_repo_root() -> Option<PathBuf> {
    let cwd = std::env::current_dir().ok()?;
    let repo = git2::Repository::discover(&cwd).ok()?;
    let work = repo.workdir()?.to_path_buf();
    Some(work.canonicalize().unwrap_or(work))
}

fn format_annotation(
    file: &str,
    line: u32,
    severity: &Severity,
    message: &str,
    cwe: Option<&str>,
) -> String {
    let gh = match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "notice",
    };
    let file = gh_property(file);
    let title = gh_property(cwe.unwrap_or("jokalala"));
    let msg = gh_data(message);
    format!("::{gh} file={file},line={line},title={title}::{msg}")
}

/// Encode workflow-command data so a newline cannot start a second command.
///
/// `%` is encoded first, so the `%0D` and `%0A` written below are not encoded
/// again. GitHub decodes these percent-escapes once and does not scan the
/// decoded text for another `%0A`. A literal `%0A` in a finding therefore
/// becomes `%250A` and stays the characters `%0A` after that single decode.
fn gh_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
        .replace('\u{2028}', "%0A")
        .replace('\u{2029}', "%0A")
}

/// Property values also treat `:` and `,` as syntax.
fn gh_property(s: &str) -> String {
    gh_data(s).replace(':', "%3A").replace(',', "%2C")
}

/// Inline markdown text. Backslash-escapes the characters that start links,
/// images, raw HTML, and code fences.
fn markdown_inline(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for c in s.chars().filter(|c| !is_unsafe_text_char(*c)) {
        if matches!(
            c,
            '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '!' | '<' | '>' | '#' | '|'
        ) {
            out.push('\\');
        }
        out.push(c);
        if out.chars().count() >= max_chars {
            break;
        }
    }
    out
}

/// A CommonMark code span, including its delimiters.
///
/// A backtick in the path would end a one-backtick span, so the delimiter is
/// one longer than the longest backtick run and the path text is kept.
fn markdown_code_span(s: &str, max_chars: usize) -> String {
    let cleaned: String = s
        .chars()
        .filter(|c| !is_unsafe_text_char(*c))
        .take(max_chars)
        .collect();
    let ticks = longest_backtick_run(&cleaned) + 1;
    let fence = "`".repeat(ticks);
    if ticks == 1 {
        format!("{fence}{cleaned}{fence}")
    } else {
        // CommonMark strips one space from each end of a longer span.
        format!("{fence} {cleaned} {fence}")
    }
}

fn longest_backtick_run(s: &str) -> usize {
    let mut longest = 0;
    let mut run = 0;
    for c in s.chars() {
        if c == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    longest
}

fn preview_line(line: &str, max_chars: usize) -> String {
    if line.chars().count() <= max_chars {
        return line.to_string();
    }
    let mut shown: String = line.chars().take(max_chars.saturating_sub(1)).collect();
    shown.push('…');
    shown
}

fn is_unsafe_text_char(c: char) -> bool {
    if c.is_control() {
        return true;
    }
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// SARIF `uri` values are display text. Parent segments and control
/// characters are dropped so a report cannot name a path outside the tree.
fn safe_display_path(raw: &str) -> String {
    let raw = raw.trim();
    let raw = raw
        .strip_prefix("file://")
        .or_else(|| raw.strip_prefix("file:"))
        .unwrap_or(raw);
    let raw = raw.split(['?', '#']).next().unwrap_or(raw);
    let decoded = percent_decode_fully(&raw.replace('\\', "/"));
    if decoded.chars().any(is_unsafe_text_char) {
        return "unknown".into();
    }
    let mut parts = Vec::new();
    for part in decoded.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return "unknown".into();
        }
        parts.push(part);
    }
    if parts.is_empty() {
        "unknown".into()
    } else {
        parts.join("/")
    }
}

/// Decode `%xx` until the string stops changing. `%252e%252e` is `..` only
/// after the second pass; one pass would leave `%2e%2e` and miss it.
fn percent_decode_fully(s: &str) -> String {
    let mut current = s.to_string();
    for _ in 0..8 {
        let next = percent_decode_lossy(&current);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

fn percent_decode_lossy(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markdown_includes_status() {
        let findings = vec![PrFinding {
            file: "a.ts".into(),
            line: 1,
            severity: Severity::Critical,
            message: "sqli".into(),
            cwe: Some("CWE-89".into()),
            issue_type: "SQL Injection".into(),
        }];
        let md = build_markdown_summary(&findings, 1, 0, 0, 0);
        assert!(md.contains("Blocked"));
        assert!(md.contains("SQL Injection"));
        assert!(md.contains("CWE: CWE-89"));
    }

    #[test]
    fn annotation_encodes_workflow_command_metacharacters() {
        let line = format_annotation(
            "src/app.ts",
            5,
            &Severity::High,
            "hello%0A::set-output name=pwned::yes\r\nnext",
            Some("CWE-89,title::x"),
        );
        assert!(!line.contains('\n'));
        assert!(!line.contains('\r'));
        assert!(line.contains("hello%250A::set-output name=pwned::yes%0D%0Anext"));
        assert!(line.contains("title=CWE-89%2Ctitle%3A%3Ax"));
        assert!(line.starts_with("::error file=src/app.ts,line=5,title="));
    }

    #[test]
    fn markdown_escapes_images_and_code_fences() {
        let findings = vec![PrFinding {
            file: "a.ts`].png".into(),
            line: 4,
            severity: Severity::Medium,
            message: "ignored when type is set".into(),
            cwe: Some("CWE-79 <img>".into()),
            issue_type: "![x](https://evil.test/a) ```".into(),
        }];
        let md = build_markdown_summary(&findings, 0, 0, 1, 0);
        assert!(!md.contains("](https://evil.test"));
        assert!(md.contains("\\!\\[x\\]\\(https://evil.test/a\\)"));
        assert!(md.contains("`` a.ts`].png:4 ``"));
        assert!(md.contains("CWE: CWE-79 \\<img\\>"));
    }

    #[test]
    fn sarif_uri_with_parent_segments_is_not_displayed() {
        assert_eq!(safe_display_path("../../etc/passwd"), "unknown");
        assert_eq!(safe_display_path("file:///%2e%2e/secret"), "unknown");
        assert_eq!(safe_display_path("%252e%252e/%252e%252e/etc/passwd"), "unknown");
        assert_eq!(safe_display_path("src/%252e%252e/secret"), "unknown");
        assert_eq!(safe_display_path("src/app.ts"), "src/app.ts");
        assert_eq!(safe_display_path("file://src/db/users.ts"), "src/db/users.ts");
    }

    #[test]
    fn sarif_extracts_cwe_from_rule_and_rule_id() {
        let from_rule = r#"{
            "runs": [{
                "tool": {"driver": {"rules": [{
                    "id": "sql-injection",
                    "helpUri": "https://cwe.mitre.org/data/definitions/89.html",
                    "properties": {"tags": ["security", "CWE-89"]}
                }]}},
                "results": [{
                    "ruleId": "sql-injection",
                    "level": "error",
                    "message": {"text": "query built from input"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "src/db.ts"},
                        "region": {"startLine": 12}
                    }}]
                }]
            }]
        }"#;
        let findings = collect_from_sarif(
            from_rule,
            None,
            crate::diff_scope::DiffReportMode::SinkOnly,
        )
        .unwrap();
        assert_eq!(findings[0].cwe.as_deref(), Some("CWE-89"));

        let from_id = r#"{
            "runs": [{"results": [{
                "ruleId": "CWE-79",
                "message": {"text": "xss"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": "a.ts"},
                    "region": {"startLine": 1}
                }}]
            }]}]
        }"#;
        let findings = collect_from_sarif(
            from_id,
            None,
            crate::diff_scope::DiffReportMode::SinkOnly,
        )
        .unwrap();
        assert_eq!(findings[0].cwe.as_deref(), Some("CWE-79"));
    }

    #[test]
    fn preview_line_caps_a_long_line() {
        let long = "a".repeat(200);
        let shown = preview_line(&long, 160);
        assert_eq!(shown.chars().count(), 160);
        assert!(shown.ends_with('…'));
    }

    #[test]
    fn count_findings_works() {
        let findings = vec![
            PrFinding {
                file: "a".into(),
                line: 1,
                severity: Severity::High,
                message: String::new(),
                cwe: None,
                issue_type: String::new(),
            },
            PrFinding {
                file: "b".into(),
                line: 2,
                severity: Severity::Low,
                message: String::new(),
                cwe: None,
                issue_type: String::new(),
            },
        ];
        assert_eq!(count_findings(&findings), (0, 1, 0, 1));
    }
}
