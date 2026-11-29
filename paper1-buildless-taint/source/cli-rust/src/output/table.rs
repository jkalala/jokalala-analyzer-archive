//! Table report formatter — aggregated breakdown + findings table.

use crate::analyzer::types::{ScanResults, SecurityIssue, Severity};
use anyhow::Result;
use colored::Colorize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

/// Render a full table breakdown to stdout and optionally a `.txt` / `.md` file.
/// The terminal gets a colorized version; files always receive plain text.
pub async fn output(results: &ScanResults, output_file: Option<&Path>) -> Result<()> {
    let text = render(results);
    print!("{}", stylize(&text));
    if let Some(path) = output_file {
        crate::output::ensure_parent_dir(path).await?;
        crate::output::write_report_file(path, text.as_bytes())?;
    }
    Ok(())
}

/// Synchronous render (also used by tests).
pub fn render(results: &ScanResults) -> String {
    let mut out = String::new();
    let (critical, high, medium, low) = results.count_by_severity();
    let files_scanned = results.files.len();
    let files_with = results.files_with_issues().len();

    writeln_str(
        &mut out,
        &format!(
            "Jokalala Security Report (table)\nScan: {} files · {} with issues · {} total findings · {:.2}s\n",
            files_scanned,
            files_with,
            results.total_issues,
            results.scan_duration_ms as f64 / 1000.0
        ),
    );

    // ── Severity ──────────────────────────────────────────────
    section(&mut out, "By severity");
    let sev_rows: Vec<(String, String)> = vec![
        ("CRITICAL".into(), critical.to_string()),
        ("HIGH".into(), high.to_string()),
        ("MEDIUM".into(), medium.to_string()),
        ("LOW".into(), low.to_string()),
        ("TOTAL".into(), results.total_issues.to_string()),
    ];
    two_col_table(&mut out, "Severity", "Count", &sev_rows);

    // ── CWE ───────────────────────────────────────────────────
    section(&mut out, "By CWE");
    let mut by_cwe: BTreeMap<String, usize> = BTreeMap::new();
    for_each_issue(results, |issue| {
        let key = issue
            .cwe_id
            .clone()
            .unwrap_or_else(|| "(none)".to_string());
        *by_cwe.entry(key).or_default() += 1;
    });
    let mut cwe_rows: Vec<(String, String)> = by_cwe
        .into_iter()
        .map(|(k, v)| (k, v.to_string()))
        .collect();
    cwe_rows.sort_by(|a, b| {
        b.1.parse::<usize>()
            .unwrap_or(0)
            .cmp(&a.1.parse::<usize>().unwrap_or(0))
    });
    two_col_table(&mut out, "CWE", "Count", &cwe_rows);

    // ── Issue type ────────────────────────────────────────────
    section(&mut out, "By issue type");
    let mut by_type: BTreeMap<String, (Severity, usize)> = BTreeMap::new();
    for_each_issue(results, |issue| {
        let e = by_type
            .entry(issue.issue_type.clone())
            .or_insert((issue.severity, 0));
        e.1 += 1;
        if issue.severity.level() > e.0.level() {
            e.0 = issue.severity;
        }
    });
    let mut type_rows: Vec<[String; 3]> = by_type
        .into_iter()
        .map(|(ty, (sev, n))| [ty, format!("{:?}", sev).to_uppercase(), n.to_string()])
        .collect();
    type_rows.sort_by(|a, b| {
        b[2]
            .parse::<usize>()
            .unwrap_or(0)
            .cmp(&a[2].parse::<usize>().unwrap_or(0))
    });
    multi_col_table(
        &mut out,
        &["Issue type", "Max sev", "Count"],
        &type_rows,
    );

    // ── Top files ─────────────────────────────────────────────
    section(&mut out, "Top files by issue count");
    let mut file_counts: Vec<(String, usize, usize, usize, usize, usize)> = results
        .files
        .iter()
        .filter(|(_, r)| !r.security_issues.is_empty())
        .map(|(path, r)| {
            let mut c = 0usize;
            let mut h = 0usize;
            let mut m = 0usize;
            let mut l = 0usize;
            for i in &r.security_issues {
                match i.severity {
                    Severity::Critical => c += 1,
                    Severity::High => h += 1,
                    Severity::Medium => m += 1,
                    Severity::Low => l += 1,
                }
            }
            let total = r.security_issues.len();
            (shorten_path(path, 64), c, h, m, l, total)
        })
        .collect();
    file_counts.sort_by(|a, b| b.5.cmp(&a.5));
    file_counts.truncate(40);
    let file_rows: Vec<[String; 6]> = file_counts
        .into_iter()
        .map(|(p, c, h, m, l, t)| {
            [
                p,
                c.to_string(),
                h.to_string(),
                m.to_string(),
                l.to_string(),
                t.to_string(),
            ]
        })
        .collect();
    multi_col_table(
        &mut out,
        &["File", "Crit", "High", "Med", "Low", "Total"],
        &file_rows,
    );

    // ── All findings ──────────────────────────────────────────
    section(&mut out, "Findings");
    let mut finding_rows: Vec<[String; 6]> = Vec::new();
    for (file, result) in &results.files {
        for issue in &result.security_issues {
            finding_rows.push([
                shorten_path(file, 48),
                format!("L{}", issue.line),
                format!("{:?}", issue.severity).to_uppercase(),
                truncate(&issue.issue_type, 28),
                issue
                    .cwe_id
                    .clone()
                    .unwrap_or_else(|| "-".into()),
                truncate(first_line(&issue.message), 56),
            ]);
        }
    }
    // Critical/High first
    finding_rows.sort_by(|a, b| {
        severity_rank(&a[2])
            .cmp(&severity_rank(&b[2]))
            .then_with(|| a[0].cmp(&b[0]))
            .then_with(|| a[1].cmp(&b[1]))
    });
    multi_col_table(
        &mut out,
        &["File", "Line", "Sev", "Type", "CWE", "Message"],
        &finding_rows,
    );

    out
}

/// Colorize the plain rendering for terminal display. Every substitution
/// replaces a token with the same token wrapped in ANSI codes, so visible
/// column alignment is preserved. Colors are stripped automatically by the
/// `colored` crate when stdout is not a terminal.
fn stylize(text: &str) -> String {
    use crate::theme;
    let dim_pipe = theme::dim("│").to_string();

    let mut out = String::with_capacity(text.len() * 2);
    for line in text.lines() {
        let first = line.chars().next();

        if line.starts_with("Jokalala Security Report") {
            out.push_str(&line.bold().to_string());
        } else if line.starts_with("Scan: ") {
            out.push_str(&theme::dim(line));
        } else if let Some(rest) = line.strip_prefix("── ") {
            // `── Title ────`: bold title, dim rules.
            let title = rest.trim_end_matches('─').trim_end();
            let tail = &rest[title.len()..];
            out.push_str(&format!("{} {}{}", theme::dim("──"), title.bold(), theme::dim(tail)));
        } else if matches!(first, Some('┌' | '├' | '└')) {
            out.push_str(&theme::dim(line));
        } else if first == Some('│') {
            let mut styled = line.replace('│', &dim_pipe);
            for (word, sev) in [
                ("CRITICAL", Severity::Critical),
                ("HIGH", Severity::High),
                ("MEDIUM", Severity::Medium),
                ("LOW", Severity::Low),
            ] {
                if styled.contains(word) {
                    styled = styled.replace(word, &theme::severity(sev, word).to_string());
                }
            }
            out.push_str(&styled);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

fn for_each_issue(results: &ScanResults, mut f: impl FnMut(&SecurityIssue)) {
    for (_, result) in &results.files {
        for issue in &result.security_issues {
            f(issue);
        }
    }
}

fn section(out: &mut String, title: &str) {
    writeln_str(out, "");
    writeln_str(out, &format!("── {} {}", title, "─".repeat(60.min(50))));
}

fn two_col_table(out: &mut String, h1: &str, h2: &str, rows: &[(String, String)]) {
    // Widths in chars, not bytes — `format!` pads by char count, so byte
    // lengths misalign any cell containing non-ASCII (e.g. the `…` from
    // truncation).
    let w1 = rows
        .iter()
        .map(|(a, _)| a.chars().count())
        .chain(std::iter::once(h1.chars().count()))
        .max()
        .unwrap_or_default()
        .max(4);
    let w2 = rows
        .iter()
        .map(|(_, b)| b.chars().count())
        .chain(std::iter::once(h2.chars().count()))
        .max()
        .unwrap_or_default()
        .max(4);

    write_border(out, &[w1, w2], '┌', '┬', '┐');
    writeln_str(
        out,
        &format!("│ {:<w1$} │ {:>w2$} │", h1, h2, w1 = w1, w2 = w2),
    );
    write_border(out, &[w1, w2], '├', '┼', '┤');
    for (a, b) in rows {
        writeln_str(
            out,
            &format!("│ {:<w1$} │ {:>w2$} │", a, b, w1 = w1, w2 = w2),
        );
    }
    write_border(out, &[w1, w2], '└', '┴', '┘');
}

fn multi_col_table(out: &mut String, headers: &[&str], rows: &[impl AsRef<[String]>]) {
    if headers.is_empty() {
        return;
    }
    let cols = headers.len();
    // Char-count widths for the same reason as two_col_table.
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        let cells = row.as_ref();
        for (i, w) in widths.iter_mut().enumerate() {
            if let Some(cell) = cells.get(i) {
                *w = (*w).max(cell.chars().count());
            }
        }
    }
    for w in &mut widths {
        *w = (*w).max(3);
    }

    // Top border
    write_border(out, &widths, '┌', '┬', '┐');
    // Header
    write!(out, "│").ok();
    for (i, h) in headers.iter().enumerate() {
        let _ = write!(out, " {:<w$} │", h, w = widths[i]);
    }
    out.push('\n');
    write_border(out, &widths, '├', '┼', '┤');
    // Rows
    for row in rows {
        let cells = row.as_ref();
        write!(out, "│").ok();
        for i in 0..cols {
            let cell = cells.get(i).map(|s| s.as_str()).unwrap_or("");
            // Right-align numeric-ish last columns when header looks like Count
            let right = headers[i].eq_ignore_ascii_case("count")
                || headers[i].eq_ignore_ascii_case("crit")
                || headers[i].eq_ignore_ascii_case("high")
                || headers[i].eq_ignore_ascii_case("med")
                || headers[i].eq_ignore_ascii_case("low")
                || headers[i].eq_ignore_ascii_case("total")
                || headers[i].eq_ignore_ascii_case("line");
            if right {
                let _ = write!(out, " {:>w$} │", cell, w = widths[i]);
            } else {
                let _ = write!(out, " {:<w$} │", cell, w = widths[i]);
            }
        }
        out.push('\n');
    }
    write_border(out, &widths, '└', '┴', '┘');
}

fn write_border(out: &mut String, widths: &[usize], left: char, mid: char, right: char) {
    out.push(left);
    for (i, w) in widths.iter().enumerate() {
        out.push('─');
        out.push_str(&"─".repeat(*w));
        out.push('─');
        out.push(if i + 1 == widths.len() { right } else { mid });
    }
    out.push('\n');
}

fn writeln_str(out: &mut String, s: &str) {
    out.push_str(s);
    out.push('\n');
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or(s)
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
    t.push('…');
    t
}

fn shorten_path(path: &str, max: usize) -> String {
    let normalized = path.replace('\\', "/");
    // Drop Windows verbatim prefix
    let normalized = normalized
        .strip_prefix("//?/")
        .or_else(|| normalized.strip_prefix("\\\\?/"))
        .unwrap_or(&normalized);
    truncate(normalized, max)
}

fn severity_rank(s: &str) -> u8 {
    match s.to_uppercase().as_str() {
        "CRITICAL" => 0,
        "HIGH" => 1,
        "MEDIUM" => 2,
        "LOW" => 3,
        _ => 9,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::types::{AnalysisMetadata, AnalysisResult};

    #[test]
    fn table_render_includes_sections() {
        let results = ScanResults {
            files: vec![(
                "src/a.ts".into(),
                AnalysisResult {
                    security_issues: vec![SecurityIssue {
                        issue_type: "Command Injection".into(),
                        severity: Severity::Critical,
                        line: 10,
                        column: None,
                        end_line: None,
                        message: "exec with user input".into(),
                        code_snippet: None,
                        cvss_score: None,
                        cwe_id: Some("CWE-78".into()),
                        cve_ids: vec![],
                        confidence: Some(90),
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
                    }],
                    quality_issues: vec![],
                    metadata: AnalysisMetadata::default(),
                    success: true,
                    error: None,
                },
            )],
            total_issues: 1,
            scan_duration_ms: 100,
        summary: None,
        provenance: None,
        };
        let text = render(&results);
        assert!(text.contains("By severity"));
        assert!(text.contains("By CWE"));
        assert!(text.contains("CWE-78"));
        assert!(text.contains("Findings"));
    }
}
