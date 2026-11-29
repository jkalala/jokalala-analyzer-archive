//! Rich terminal security report (executive summary style).

use crate::analyzer::types::{ScanResults, SecurityIssue, Severity};
use crate::theme;
use crate::ui;
use colored::Colorize;
use std::collections::BTreeMap;

pub struct RichReportOpts {
    pub title: String,
    pub include_fixes: bool,
    pub generated_at: String,
}

/// Print a Claude/Gemini-style executive security report to stdout.
pub fn print_rich_report(results: &ScanResults, opts: &RichReportOpts) {
    let subtitle = format!(
        "Generated: {} · {} files · {:.1}s",
        opts.generated_at,
        results.files.len(),
        results.scan_duration_ms as f64 / 1000.0
    );
    ui::print_header_panel(&opts.title, &subtitle);

    let (critical, high, medium, low) = results.count_by_severity();
    let score = security_score(critical, high, medium, low, results.total_issues);
    let risk = risk_label(critical, high);

    ui::print_section_header("Executive Summary");
    println!(
        "  {} Security Score:  {}/100 ({})",
        theme::dim("│"),
        score,
        score_label(score)
    );
    println!("  {} Risk Level:     {}", theme::dim("│"), risk);
    if critical > 0 {
        println!(
            "  {} {}",
            theme::dim("│"),
            theme::dim("Critical issues may block production deployment")
        );
    }
    println!("  {}", theme::dim("│"));
    print_severity_table(critical, high, medium, low, results);

    print_top_vulnerabilities(results);
    print_affected_components(results);
    print_compliance(results);
    print_remediation_plan(critical, high, medium, results, opts.include_fixes);
    print_quick_actions(results);
}

fn security_score(critical: usize, high: usize, medium: usize, low: usize, total: usize) -> u32 {
    if total == 0 {
        return 100;
    }
    let penalty = critical * 25 + high * 12 + medium * 4 + low;
    100u32.saturating_sub(penalty.min(100) as u32)
}

fn score_label(score: u32) -> colored::ColoredString {
    if score >= 85 {
        "Good".green().bold()
    } else if score >= 65 {
        "Needs Improvement".yellow()
    } else {
        "Poor".red().bold()
    }
}

fn risk_label(critical: usize, high: usize) -> colored::ColoredString {
    if critical > 0 {
        "High".red().bold()
    } else if high > 0 {
        "Elevated".yellow()
    } else {
        "Low".green()
    }
}

fn print_severity_table(
    critical: usize,
    high: usize,
    medium: usize,
    low: usize,
    results: &ScanResults,
) {
    let fixable = count_fixable(results);
    println!(
        "  {} {:<12} {:>5}   {:>8}",
        theme::dim("│"),
        "Severity",
        "Count",
        "Fixable"
    );
    println!(
        "  {} {}",
        theme::dim("│"),
        theme::dim("────────────────────────────────")
    );
    for (sev, count) in [
        (Severity::Critical, critical),
        (Severity::High, high),
        (Severity::Medium, medium),
        (Severity::Low, low),
    ] {
        let fix_n = count_fixable_sev(results, sev);
        let label = format!("{:<12}", format!("{sev:?}").to_uppercase());
        println!(
            "  {} {} {:>5}   {:>8}",
            theme::dim("│"),
            theme::severity(sev, &label),
            count,
            fix_n
        );
    }
    println!(
        "  {} {:<12} {:>5}   {:>8}",
        theme::dim("│"),
        "Total",
        results.total_issues,
        fixable
    );
    println!("  {}", theme::dim("└─────────────────────────────────────────"));
}

fn count_fixable(results: &ScanResults) -> usize {
    results
        .files
        .iter()
        .flat_map(|(_, r)| r.security_issues.iter())
        .filter(|i| i.fix_suggestion.as_ref().is_some_and(|s| !s.is_empty()))
        .count()
}

fn count_fixable_sev(results: &ScanResults, sev: Severity) -> usize {
    results
        .files
        .iter()
        .flat_map(|(_, r)| r.security_issues.iter())
        .filter(|i| {
            i.severity == sev && i.fix_suggestion.as_ref().is_some_and(|s| !s.is_empty())
        })
        .count()
}

fn for_each_issue<'a>(results: &'a ScanResults, mut f: impl FnMut(&'a SecurityIssue)) {
    for (_, r) in &results.files {
        for issue in &r.security_issues {
            f(issue);
        }
    }
}

fn print_top_vulnerabilities(results: &ScanResults) {
    let mut by_type: BTreeMap<String, (Severity, usize, Option<String>)> = BTreeMap::new();
    for_each_issue(results, |issue| {
        let e = by_type
            .entry(issue.issue_type.clone())
            .or_insert((issue.severity, 0, issue.cwe_id.clone()));
        e.1 += 1;
        if issue.severity.level() > e.0.level() {
            e.0 = issue.severity;
        }
        if e.2.is_none() {
            e.2 = issue.cwe_id.clone();
        }
    });

    let mut rows: Vec<_> = by_type.into_iter().collect();
    rows.sort_by(|a, b| {
        b.1 .0
            .level()
            .cmp(&a.1 .0.level())
            .then(b.1 .1.cmp(&a.1 .1))
    });

    if rows.is_empty() {
        return;
    }

    ui::print_section_header("Top Vulnerabilities");
    for (i, (ty, (sev, count, cwe))) in rows.into_iter().take(5).enumerate() {
        let cwe_s = cwe.unwrap_or_else(|| "—".into());
        println!(
            "  {} {}. {} {} ({})",
            theme::dim("│"),
            i + 1,
            theme::severity(sev, "●"),
            theme::accent_bold(&ty),
            theme::dim(&format!("{cwe_s} · {count} instance(s)"))
        );
    }
    println!("  {}", theme::dim("└─────────────────────────────────────────"));
}

fn print_affected_components(results: &ScanResults) {
    let mut by_dir: BTreeMap<String, usize> = BTreeMap::new();
    for (path, r) in &results.files {
        if r.security_issues.is_empty() {
            continue;
        }
        let key = component_key(path);
        *by_dir.entry(key).or_default() += r.security_issues.len();
    }

    let mut rows: Vec<_> = by_dir.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1));
    if rows.is_empty() {
        return;
    }

    let total = results.total_issues.max(1);
    ui::print_section_header("Affected Components");
    for (dir, count) in rows.into_iter().take(8) {
        let pct = (count * 100) / total;
        let bar_len = ((count * 20) / total).clamp(1, 20);
        let bar = format!("{:─<20}", "█".repeat(bar_len));
        println!(
            "  {} {:<18} {}  {:>3} ({:>2}%)",
            theme::dim("│"),
            truncate(&dir, 18),
            theme::dim(&bar),
            count,
            pct
        );
    }
    println!("  {}", theme::dim("└─────────────────────────────────────────"));
}

fn component_key(path: &str) -> String {
    let n = crate::noise::normalize_display_path(path);
    let parts: Vec<&str> = n.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 2 {
        format!("{}/", parts[parts.len().saturating_sub(2)])
    } else if let Some(p) = parts.last() {
        (*p).to_string()
    } else {
        "other".into()
    }
}

fn print_compliance(results: &ScanResults) {
    let mut owasp: BTreeMap<String, usize> = BTreeMap::new();
    let mut cwe: BTreeMap<String, usize> = BTreeMap::new();
    for_each_issue(results, |issue| {
        if let Some(ref o) = issue.owasp_category {
            *owasp.entry(o.clone()).or_default() += 1;
        }
        if let Some(ref c) = issue.cwe_id {
            *cwe.entry(c.clone()).or_default() += 1;
        }
    });

    if owasp.is_empty() && cwe.is_empty() {
        return;
    }

    ui::print_section_header("Compliance & Standards");
    if !owasp.is_empty() {
        println!("  {} {}", theme::dim("│"), "OWASP categories".bold());
        let mut rows: Vec<_> = owasp.into_iter().collect();
        rows.sort_by(|a, b| b.1.cmp(&a.1));
        for (cat, n) in rows.into_iter().take(6) {
            println!(
                "  {}   {} {} — {} violation(s)",
                theme::dim("│"),
                "✗".red(),
                cat,
                n
            );
        }
    }
    if !cwe.is_empty() {
        println!("  {} {}", theme::dim("│"), "CWE findings".bold());
        let mut rows: Vec<_> = cwe.into_iter().collect();
        rows.sort_by(|a, b| b.1.cmp(&a.1));
        for (id, n) in rows.into_iter().take(6) {
            println!(
                "  {}   {} {} — {} instance(s)",
                theme::dim("│"),
                "✗".red(),
                id,
                n
            );
        }
    }
    println!("  {}", theme::dim("└─────────────────────────────────────────"));
}

fn print_remediation_plan(
    critical: usize,
    high: usize,
    medium: usize,
    results: &ScanResults,
    include_fixes: bool,
) {
    ui::print_section_header("Remediation Plan");
    if critical > 0 {
        println!(
            "  {} {}",
            theme::dim("│"),
            "Immediate (Critical)".bold()
        );
        println!(
            "  {}   1. Address {} critical finding(s) before deploy",
            theme::dim("│"),
            critical
        );
        println!(
            "  {}   2. Run: jokalala fix --auto --min-confidence 90",
            theme::dim("│")
        );
    }
    if high > 0 {
        println!(
            "  {} {}",
            theme::dim("│"),
            "Sprint priorities (High)".bold()
        );
        println!(
            "  {}   1. Remediate {} high-severity issue(s)",
            theme::dim("│"),
            high
        );
        println!(
            "  {}   2. Add regression tests for fixed paths",
            theme::dim("│")
        );
    }
    if medium > 0 || results.total_issues == 0 {
        println!(
            "  {} {}",
            theme::dim("│"),
            "Longer-term".bold()
        );
        if results.total_issues == 0 {
            println!(
                "  {}   Keep scanning in CI with jokalala pr --annotations",
                theme::dim("│")
            );
        } else {
            println!(
                "  {}   Schedule review of {} medium/low findings",
                theme::dim("│"),
                medium
            );
        }
    }
    if include_fixes {
        let with_fix = count_fixable(results);
        if with_fix > 0 {
            println!(
                "  {} {} {} finding(s) include fix suggestions",
                theme::dim("│"),
                theme::dim("Fixes:"),
                with_fix
            );
        }
    }
    println!("  {}", theme::dim("└─────────────────────────────────────────"));
}

fn print_quick_actions(results: &ScanResults) {
    let lines = if results.total_issues == 0 {
        vec![
            "jokalala scan . --diff-base main".into(),
            "jokalala pr --annotations --markdown".into(),
        ]
    } else {
        vec![
            "jokalala fix --auto --min-confidence 90".into(),
            "jokalala report --format html --include-fixes".into(),
            "jokalala pr --annotations --markdown".into(),
        ]
    };
    ui::print_summary_panel("Quick Actions", &lines);
    println!();
    println!(
        "  {} Full HTML: jokalala report --format html",
        theme::dim("💡")
    );
    println!(
        "  {} SARIF export: jokalala scan -o sarif -f results.sarif",
        theme::dim("📊")
    );
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{t}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::types::{AnalysisResult, SecurityIssue};

    fn sample_results() -> ScanResults {
        let issue = SecurityIssue {
            issue_type: "SQL Injection".into(),
            severity: Severity::Critical,
            line: 10,
            column: None,
            end_line: None,
            message: "sqli".into(),
            code_snippet: None,
            cvss_score: Some(9.0),
            cwe_id: Some("CWE-89".into()),
            cve_ids: vec![],
            confidence: Some(95),
            ml_enhanced: None,
            ml_confidence: None,
            fix_suggestion: Some("use params".into()),
            references: vec![],
            owasp_category: Some("A03:2021".into()),
            rule_id: None,
            tags: vec![],
            detection_sources: vec![],
            cost_impact: None,
            trace_lines: vec![],
            sanitizers: vec![],
        };
        ScanResults {
            files: vec![(
                "src/db/users.ts".into(),
                AnalysisResult {
                    security_issues: vec![issue],
                    ..Default::default()
                },
            )],
            total_issues: 1,
            scan_duration_ms: 500,
        summary: None,
        provenance: None,
        }
    }

    #[test]
    fn score_penalizes_critical() {
        assert_eq!(security_score(0, 0, 0, 0, 0), 100);
        assert!(security_score(2, 0, 0, 0, 2) < 60);
    }

    #[test]
    fn rich_report_does_not_panic() {
        colored::control::set_override(false);
        print_rich_report(
            &sample_results(),
            &RichReportOpts {
                title: "Test Report".into(),
                include_fixes: true,
                generated_at: "2026-01-01".into(),
            },
        );
        colored::control::unset_override();
    }

    #[test]
    fn component_key_uses_parent() {
        assert!(component_key("src/db/users.ts").contains("db"));
    }
}
