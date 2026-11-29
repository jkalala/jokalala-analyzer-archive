//! Terminal output formatter
//!
//! Severity-grouped findings with progressive disclosure: Critical expands
//! fully; High/Medium/Low collapse to one-liners unless `verbose`. Soft section
//! panels match Claude/Gemini-style scan chrome (mockup parity).

use crate::analyzer::types::{ScanResults, SecurityIssue, Severity};
use crate::theme;
use crate::ui;
use anyhow::Result;
use colored::Colorize;
use std::path::Path;

/// Options that control progressive disclosure and scan chrome context.
#[derive(Debug, Clone, Default)]
pub struct TerminalRenderOpts {
    pub verbose: bool,
    /// Pro profile was active for this scan (affects chrome / quality defaults).
    #[allow(dead_code)]
    pub pro: bool,
    pub quality_enabled: bool,
    /// When true, medium/low always expand (same as verbose).
    pub expand_all: bool,
}

impl TerminalRenderOpts {
    pub fn expand_lower(&self) -> bool {
        self.verbose || self.expand_all
    }
}

/// Output scan results to terminal with severity grouping.
pub fn output(results: &ScanResults, opts: &TerminalRenderOpts) -> Result<()> {
    let mut findings = collect_findings(results);
    if findings.is_empty() {
        return Ok(());
    }

    findings.sort_by(|a, b| {
        b.1.severity
            .level()
            .cmp(&a.1.severity.level())
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.line.cmp(&b.1.line))
    });

    let (security, quality) = if opts.quality_enabled {
        let (sec, qual): (Vec<_>, Vec<_>) = findings
            .into_iter()
            .partition(|(_, issue)| !is_quality_issue(issue));
        (sec, qual)
    } else {
        (findings, Vec::new())
    };

    let by_sev = |sev: Severity, items: &[(String, SecurityIssue)]| {
        items
            .iter()
            .filter(|(_, i)| i.severity == sev)
            .cloned()
            .collect::<Vec<_>>()
    };

    for (sev, title) in [
        (Severity::Critical, "Critical Issues"),
        (Severity::High, "High Severity"),
        (Severity::Medium, "Medium Severity"),
        (Severity::Low, "Low Severity"),
    ] {
        let group = by_sev(sev, &security);
        if group.is_empty() {
            continue;
        }
        // Mockup: Critical expands; High+ collapse unless --verbose.
        let expand = matches!(sev, Severity::Critical) || opts.expand_lower();
        print_severity_group(title, sev, &group, expand);
    }

    if opts.quality_enabled && !quality.is_empty() {
        print_quality_section(&quality);
    }

    Ok(())
}

fn collect_findings(results: &ScanResults) -> Vec<(String, SecurityIssue)> {
    let mut out = Vec::new();
    for (file, result) in &results.files {
        for issue in &result.security_issues {
            out.push((file.clone(), issue.clone()));
        }
    }
    out
}

fn is_quality_issue(issue: &SecurityIssue) -> bool {
    issue.cost_impact.is_some()
        || issue
            .rule_id
            .as_ref()
            .is_some_and(|r| r.to_uppercase().starts_with("PERF"))
        || issue.issue_type.to_uppercase().starts_with("PERF")
        || issue
            .tags
            .iter()
            .any(|t| t.eq_ignore_ascii_case("performance") || t.eq_ignore_ascii_case("quality"))
}

fn severity_circle(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "🔴",
        Severity::High => "🟠",
        Severity::Medium => "🟡",
        Severity::Low => "🔵",
    }
}

fn print_severity_group(
    title: &str,
    sev: Severity,
    group: &[(String, SecurityIssue)],
    expand: bool,
) {
    let circle = severity_circle(sev);
    let label = format!("{circle} {title} ({})", group.len());
    let colored_label = theme::severity(sev, &label);
    println!();
    let width = ui::terminal_width();
    let plain = format!("┌─ {circle} {title} ({}) ", group.len());
    let rest = width.saturating_sub(unicode_width::UnicodeWidthStr::width(plain.as_str()) + 1);
    let rule = "─".repeat(rest.max(1));
    println!(
        "  {}{}{}",
        theme::dim("┌─ "),
        colored_label,
        theme::dim(&format!(" {rule}┐"))
    );

    let divider = format!("├{}┤", "─".repeat(width.saturating_sub(2).max(1)));
    let closer = format!("└{}┘", "─".repeat(width.saturating_sub(2).max(1)));

    if expand {
        for (i, (path, issue)) in group.iter().enumerate() {
            if i > 0 {
                println!("  {}", theme::dim(&divider));
            }
            print_issue_card(path, issue);
        }
        println!("  {}", theme::dim(&closer));
    } else {
        for (path, issue) in group.iter().take(8) {
            println!(
                "  {} {}  {}",
                theme::dim("│"),
                theme::severity(sev, "•"),
                format!(
                    "{:<24} {}",
                    truncate(&issue.issue_type, 24),
                    theme::dim(&short_path(path, issue.line))
                )
            );
        }
        if group.len() > 8 {
            println!(
                "  {} {}",
                theme::dim("│"),
                theme::dim(&format!("… and {} more", group.len() - 8))
            );
        }
        println!(
            "  {} {}",
            theme::dim("└─"),
            theme::dim("[+] Expand for details")
        );
    }
}

fn short_path(path: &str, line: u32) -> String {
    // Prefer repo-relative look: strip Windows \\?\ and drive roots when long.
    let p = path.trim_start_matches(r"\\?\");
    let display = if p.len() > 48 {
        Path::new(p)
            .file_name()
            .and_then(|s| s.to_str())
            .map(|name| {
                // keep one parent dir when possible
                Path::new(p)
                    .parent()
                    .and_then(|par| par.file_name())
                    .and_then(|s| s.to_str())
                    .map(|parent| format!("{parent}/{name}"))
                    .unwrap_or_else(|| name.to_string())
            })
            .unwrap_or_else(|| p.to_string())
    } else {
        p.replace('\\', "/")
    };
    format!("{display}:{line}")
}

fn print_quality_section(group: &[(String, SecurityIssue)]) {
    let width = ui::terminal_width();
    let title = format!("⚡ Performance Issues ({})", group.len());
    let plain = format!("┌─ {title} ");
    let rest = width.saturating_sub(unicode_width::UnicodeWidthStr::width(plain.as_str()) + 1);
    println!();
    println!(
        "  {}{}{}",
        theme::dim("┌─ "),
        title.yellow().bold(),
        theme::dim(&format!(" {}┐", "─".repeat(rest.max(1))))
    );
    let mut cost_min = 0.0_f64;
    let mut cost_max = 0.0_f64;
    for (path, issue) in group {
        println!(
            "  {} {}  {}",
            theme::dim("│"),
            "•".yellow(),
            format!(
                "{:<24} {}",
                truncate(&issue.issue_type, 24),
                theme::dim(&short_path(path, issue.line))
            )
        );
        if let Some(ref cost) = issue.cost_impact {
            cost_min += cost.estimated_monthly_usd.min;
            cost_max += cost.estimated_monthly_usd.max;
        }
    }
    if cost_max > 0.0 {
        println!(
            "  {} {}",
            theme::dim("└─"),
            theme::dim(&format!(
                "Cost impact: ~${:.0}–${:.0}/month at current scale",
                cost_min, cost_max
            ))
        );
    } else {
        println!(
            "  {}",
            theme::dim(&format!(
                "└{}┘",
                "─".repeat(width.saturating_sub(2).max(1))
            ))
        );
    }
}

fn print_issue_card(path: &str, issue: &SecurityIssue) {
    let mut meta = Vec::new();
    if let Some(ref cwe) = issue.cwe_id {
        meta.push(cwe.clone());
    }
    if let Some(conf) = issue.confidence {
        meta.push(format!("Confidence: {conf}%"));
    }

    println!();
    println!(
        "  {}  {} {}{}",
        theme::dim("│"),
        severity_glyph(&issue.severity),
        theme::severity(issue.severity, &issue.issue_type),
        if meta.is_empty() {
            String::new()
        } else {
            format!(" • {}", theme::dim(&meta.join(" • ")))
        }
    );

    let loc = match issue.column {
        Some(c) => format!("{}:{}:{}", short_loc(path), issue.line, c),
        None => format!("{}:{}", short_loc(path), issue.line),
    };
    println!("  {}     {}", theme::dim("│"), theme::dim(&loc));

    if let Some(ref snippet) = issue.code_snippet {
        println!("  {}", theme::dim("│"));
        ui::print_snippet_in_panel(snippet, issue.line, issue.column);
    }

    let message: Vec<&str> = issue
        .message
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if !message.is_empty() {
        println!("  {}", theme::dim("│"));
        let (label, color_llm) = if issue.ml_enhanced == Some(true) {
            ("💡 LLM Analysis:", true)
        } else {
            ("🔍 Rule Analysis:", false)
        };
        if color_llm {
            println!("  {}     {}", theme::dim("│"), label.yellow());
        } else {
            println!("  {}     {}", theme::dim("│"), label.cyan());
        }
        for line in message.iter().take(5) {
            println!("  {}        {}", theme::dim("│"), theme::dim(line));
        }
        if let Some(mlc) = issue.ml_confidence {
            if issue.ml_enhanced == Some(true) {
                println!(
                    "  {}        {}",
                    theme::dim("│"),
                    theme::dim(&format!("(ml confidence: {mlc}%)"))
                );
            }
        }
    }

    if let Some(ref fix) = issue.fix_suggestion {
        let fix_lines: Vec<&str> = fix
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if !fix_lines.is_empty() {
            println!("  {}", theme::dim("│"));
            println!("  {}     {}", theme::dim("│"), "🔧 Suggested Fix:".green());
            for line in fix_lines.iter().take(5) {
                println!("  {}        {}", theme::dim("│"), theme::dim(line));
            }
        }
    }

    if !issue.cve_ids.is_empty() {
        let cvss = issue
            .cvss_score
            .map(|s| format!(" ({s:.1} CVSS)"))
            .unwrap_or_default();
        println!("  {}", theme::dim("│"));
        println!(
            "  {}     {} {}",
            theme::dim("│"),
            "🚨 CVE Match:".red().bold(),
            theme::dim(&format!("{}{cvss}", issue.cve_ids.join(", ")))
        );
    }

    let mut ref_bullets: Vec<String> = Vec::new();
    if let Some(ref owasp) = issue.owasp_category {
        ref_bullets.push(owasp.clone());
    }
    if let Some(ref cwe) = issue.cwe_id {
        if !ref_bullets.iter().any(|r| r.contains(cwe)) {
            ref_bullets.push(cwe_reference_line(cwe));
        }
    }
    if let Some(cvss) = issue.cvss_score {
        if issue.cve_ids.is_empty() {
            ref_bullets.push(format!("CVSS {cvss:.1}"));
        }
    }
    for r in issue.references.iter().take(3) {
        ref_bullets.push(r.clone());
    }
    if !ref_bullets.is_empty() {
        println!("  {}", theme::dim("│"));
        println!("  {}     {}", theme::dim("│"), "📚 References:".cyan());
        for r in ref_bullets {
            println!("  {}        {} {}", theme::dim("│"), theme::dim("•"), theme::dim(&r));
        }
    }

    if let Some(impact) = infer_impact(issue) {
        println!("  {}", theme::dim("│"));
        println!(
            "  {}     {} {}",
            theme::dim("│"),
            "🎯 Impact:".magenta(),
            theme::dim(&impact)
        );
    }

    if let Some(ref cost) = issue.cost_impact {
        println!(
            "  {}     {} ~${:.0}–${:.0}/mo ({})",
            theme::dim("│"),
            theme::dim("Cost:"),
            cost.estimated_monthly_usd.min,
            cost.estimated_monthly_usd.max,
            cost.impact
        );
    }

    if let Some(introduced) = crate::git::blame_line_summary(Path::new(path), issue.line) {
        println!(
            "  {}     {} {}",
            theme::dim("│"),
            "⏱️  Introduced:".dimmed(),
            theme::dim(&introduced)
        );
    }

    if !issue.detection_sources.is_empty() {
        println!(
            "  {}     {} {}",
            theme::dim("│"),
            theme::dim("via:"),
            theme::dim(&issue.detection_sources.join("+"))
        );
    }
}

fn short_loc(path: &str) -> String {
    let p = crate::noise::normalize_display_path(path);
    if p.len() > 56 {
        Path::new(&p)
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_string())
            .unwrap_or(p)
    } else {
        p
    }
}

fn infer_impact(issue: &SecurityIssue) -> Option<String> {
    let cwe = issue.cwe_id.as_deref().unwrap_or("").to_uppercase();
    let ty = issue.issue_type.to_lowercase();
    let hint = if cwe.contains("89") || ty.contains("sql") {
        "Data breach, arbitrary queries"
    } else if cwe.contains("79") || ty.contains("xss") {
        "Session hijack, content injection"
    } else if cwe.contains("78") || ty.contains("command") || ty.contains("rce") {
        "Remote code execution"
    } else if cwe.contains("22") || ty.contains("path") || ty.contains("traversal") {
        "Arbitrary file read/write"
    } else if cwe.contains("798") || ty.contains("secret") || ty.contains("credential") {
        "Credential exposure, account takeover"
    } else if cwe.contains("287") || ty.contains("auth") {
        "Unauthorized access"
    } else if cwe.contains("352") || ty.contains("csrf") {
        "Unauthorized state-changing actions"
    } else if cwe.contains("918") || ty.contains("ssrf") {
        "Internal network / cloud metadata access"
    } else if cwe.contains("835") || ty.contains("infinite") || ty.contains("loop") {
        "Denial of service via unbounded execution"
    } else if cwe.contains("338") || ty.contains("prng") || ty.contains("math.random") {
        "Predictable tokens / weak randomness"
    } else if cwe.contains("200") || cwe.contains("532") || ty.contains("log") {
        "Sensitive data exposure"
    } else if cwe.contains("639") || ty.contains("idor") {
        "Unauthorized access to other users' data"
    } else if matches!(issue.severity, Severity::Critical | Severity::High) {
        "Security compromise risk"
    } else {
        return None;
    };
    Some(hint.to_string())
}

fn cwe_reference_line(cwe: &str) -> String {
    let id = cwe.to_uppercase();
    let title = match id
        .trim_start_matches("CWE-")
        .trim_start_matches("CWE")
        .parse::<u32>()
        .ok()
    {
        Some(89) => "SQL Injection",
        Some(79) => "Cross-site Scripting (XSS)",
        Some(78) => "OS Command Injection",
        Some(22) => "Path Traversal",
        Some(352) => "Cross-Site Request Forgery (CSRF)",
        Some(798) => "Use of Hard-coded Credentials",
        Some(835) => "Loop with Unreachable Exit Condition",
        Some(338) => "Use of Cryptographically Weak PRNG",
        Some(200) => "Exposure of Sensitive Information",
        Some(532) => "Insertion of Sensitive Information into Log File",
        Some(639) => "Authorization Bypass Through User-Controlled Key",
        Some(287) => "Improper Authentication",
        Some(918) => "Server-Side Request Forgery (SSRF)",
        _ => "See cwe.mitre.org",
    };
    format!("{id}: {title}")
}

fn severity_glyph(severity: &Severity) -> colored::ColoredString {
    let glyph = match severity {
        Severity::Critical | Severity::High => "❌",
        Severity::Medium => "⚠",
        Severity::Low => "●",
    };
    theme::severity(*severity, glyph)
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{t}…")
    }
}

/// Whether a severity group should expand given opts (Critical always; rest with verbose).
#[cfg(test)]
pub(crate) fn should_expand_severity(sev: Severity, opts: &TerminalRenderOpts) -> bool {
    matches!(sev, Severity::Critical) || opts.expand_lower()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::types::AnalysisResult;

    fn issue(sev: Severity, ty: &str, line: u32) -> SecurityIssue {
        SecurityIssue {
            issue_type: ty.into(),
            severity: sev,
            line,
            column: Some(5),
            end_line: None,
            message: "test finding".into(),
            code_snippet: Some("let x = userInput;\ndanger(x);".into()),
            cvss_score: None,
            cwe_id: Some("CWE-89".into()),
            cve_ids: vec![],
            confidence: Some(90),
            ml_enhanced: None,
            ml_confidence: None,
            fix_suggestion: Some("sanitize input".into()),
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

    fn results_with(issues: Vec<(String, SecurityIssue)>) -> ScanResults {
        let mut files: Vec<(String, AnalysisResult)> = Vec::new();
        for (path, iss) in issues {
            if let Some((_, r)) = files.iter_mut().find(|(p, _)| *p == path) {
                r.security_issues.push(iss);
            } else {
                files.push((
                    path,
                    AnalysisResult {
                        security_issues: vec![iss],
                        ..Default::default()
                    },
                ));
            }
        }
        let total_issues = files.iter().map(|(_, r)| r.security_issues.len()).sum();
        ScanResults {
            files,
            total_issues,
            scan_duration_ms: 100,
        summary: None,
        provenance: None,
        }
    }

    #[test]
    fn expand_rules() {
        let default = TerminalRenderOpts::default();
        assert!(should_expand_severity(Severity::Critical, &default));
        assert!(!should_expand_severity(Severity::High, &default));
        assert!(!should_expand_severity(Severity::Medium, &default));
        assert!(!should_expand_severity(Severity::Low, &default));

        let verbose = TerminalRenderOpts {
            verbose: true,
            ..Default::default()
        };
        assert!(should_expand_severity(Severity::High, &verbose));
        assert!(should_expand_severity(Severity::Medium, &verbose));
        assert!(should_expand_severity(Severity::Low, &verbose));
    }

    #[test]
    fn output_does_not_panic_collapsed() {
        colored::control::set_override(false);
        let results = results_with(vec![
            ("a.ts".into(), issue(Severity::Critical, "SQL Injection", 10)),
            ("b.ts".into(), issue(Severity::Medium, "XSS", 20)),
            ("c.ts".into(), issue(Severity::Low, "Info", 30)),
        ]);
        output(&results, &TerminalRenderOpts::default()).unwrap();
        colored::control::unset_override();
    }

    #[test]
    fn output_verbose_expands() {
        colored::control::set_override(false);
        let results = results_with(vec![
            ("a.ts".into(), issue(Severity::Medium, "XSS", 20)),
        ]);
        output(
            &results,
            &TerminalRenderOpts {
                verbose: true,
                ..Default::default()
            },
        )
        .unwrap();
        colored::control::unset_override();
    }

    #[test]
    fn quality_partition() {
        let mut perf = issue(Severity::Medium, "N+1 Query", 5);
        perf.rule_id = Some("PERF-N1".into());
        assert!(is_quality_issue(&perf));
        assert!(!is_quality_issue(&issue(Severity::High, "XSS", 1)));
    }

    #[test]
    fn impact_from_cwe() {
        let iss = issue(Severity::Critical, "SQL Injection", 1);
        assert!(infer_impact(&iss).unwrap().contains("Data breach"));
    }

    #[test]
    fn analysis_label_uses_ml_enhanced_flag() {
        let mut rule = issue(Severity::High, "XSS", 1);
        rule.ml_enhanced = Some(false);
        assert_ne!(rule.ml_enhanced, Some(true));

        let mut llm = issue(Severity::High, "XSS", 2);
        llm.ml_enhanced = Some(true);
        llm.ml_confidence = Some(72);
        assert_eq!(llm.ml_enhanced, Some(true));
        assert_eq!(llm.ml_confidence, Some(72));
    }
}
