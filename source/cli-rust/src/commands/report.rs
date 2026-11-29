//! Report command - Generate security reports
//!
//! This command generates comprehensive security reports in various formats
//! from previous scan results or by running a new scan.

use crate::analyzer::{
    backend::AnalysisBackend,
    types::{AnalysisOptions, Language, ScanResults},
};
use crate::config::Config;
use crate::output::{self, OutputFormat, TerminalRenderOpts};
use crate::theme;
use crate::ui::{self, RichReportOpts};
use anyhow::{Context, Result};
use chrono::Local;
use clap::Args;
use colored::Colorize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Arguments for the report command
#[derive(Args, Debug)]
pub struct ReportArgs {
    /// Report format: html, json, sarif, table, terminal, summary
    #[arg(short, long, default_value = "html")]
    pub format: String,

    /// Output file path
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Configuration file path
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Include scan results from this JSON file instead of scanning
    #[arg(long)]
    pub from_json: Option<PathBuf>,

    /// Report title
    #[arg(long, default_value = "Jokalala Security Report")]
    pub title: String,

    /// Include code snippets in the report
    #[arg(long)]
    pub include_code: bool,

    /// Include fix suggestions in the report
    #[arg(long)]
    pub include_fixes: bool,

    /// Offline mode (no analyzer service required)
    #[arg(long)]
    pub offline: bool,

    /// Disable LLM enhancement during the scan phase
    #[arg(long)]
    pub no_llm: bool,

    /// Disable CVE RAG during the scan phase
    #[arg(long)]
    pub no_cve: bool,

    /// Max concurrent file analyses (local/cloud)
    #[arg(long)]
    pub concurrency: Option<usize>,

    /// Keep known pattern false positives when generating from JSON / live scan
    #[arg(long = "include-noise")]
    pub include_noise: bool,
}

/// Execute the report command
pub async fn execute(args: ReportArgs, verbose: bool) -> Result<()> {
    let format: OutputFormat = args
        .format
        .parse()
        .map_err(|e: String| anyhow::anyhow!(e))?;

    let output_file = args.output.clone().unwrap_or_else(|| {
        let timestamp = Local::now().format("%Y%m%d_%H%M%S");
        let ext = match format {
            OutputFormat::Html => "html",
            OutputFormat::Json => "json",
            OutputFormat::Sarif => "sarif",
            OutputFormat::Terminal | OutputFormat::Table | OutputFormat::Summary => "txt",
        };
        PathBuf::from(format!("security-report-{}.{}", timestamp, ext))
    });

    let from_json = args.from_json.is_some();
    ui::print_header_panel(
        &args.title,
        &format!(
            "v{} · {} · format: {format}",
            env!("CARGO_PKG_VERSION"),
            if from_json {
                "from JSON"
            } else {
                "live scan"
            }
        ),
    );

    let raw = if let Some(ref json_path) = args.from_json {
        eprintln!("{}", theme::dim(&format!("Loading {}…", json_path.display())));
        load_results_from_json(json_path).await?
    } else {
        run_scan(&args, verbose).await?
    };

    let results = if args.include_noise {
        crate::noise::normalize_result_paths(raw)
    } else {
        let (cleaned, stats) = crate::noise::clean_scan_results(raw);
        if stats.dropped > 0 {
            eprintln!(
                "{}",
                theme::dim(&format!(
                    "Noise filter: kept {} · dropped {} likely false positive(s) (use --include-noise to keep)",
                    stats.kept, stats.dropped
                ))
            );
        }
        cleaned
    };

    match format {
        OutputFormat::Html => {
            generate_html_report(&results, &output_file, &args).await?;
        }
        OutputFormat::Json => {
            output::output_results(&results, OutputFormat::Json, Some(&output_file), None).await?;
        }
        OutputFormat::Sarif => {
            output::output_results(&results, OutputFormat::Sarif, Some(&output_file), None).await?;
        }
        OutputFormat::Table => {
            output::output_results(&results, OutputFormat::Table, Some(&output_file), None).await?;
            theme::success(&format!("report generated: {}", output_file.display()));
            return Ok(());
        }
        OutputFormat::Summary => {
            ui::print_rich_report(
                &results,
                &RichReportOpts {
                    title: args.title.clone(),
                    include_fixes: args.include_fixes,
                    generated_at: Local::now().format("%Y-%m-%d %H:%M").to_string(),
                },
            );
            return Ok(());
        }
        OutputFormat::Terminal => {
            ui::print_rich_report(
                &results,
                &RichReportOpts {
                    title: args.title.clone(),
                    include_fixes: args.include_fixes,
                    generated_at: Local::now().format("%Y-%m-%d %H:%M").to_string(),
                },
            );
            // Also show findings when verbose or include_code
            if verbose || args.include_code {
                let opts = TerminalRenderOpts {
                    verbose: true,
                    pro: false,
                    quality_enabled: false,
                    expand_all: true,
                };
                output::terminal::output(&results, &opts)?;
            }
            return Ok(());
        }
    }

    theme::success(&format!("report generated: {}", output_file.display()));
    println!(
        "  {} Next: open {} or run jokalala report --format terminal",
        theme::accent("→"),
        output_file.display()
    );

    Ok(())
}

/// Load scan results from a JSON file
async fn load_results_from_json(path: &Path) -> Result<ScanResults> {
    let content = tokio::fs::read_to_string(path)
        .await
        .context("Failed to read JSON file")?;

    let results: ScanResults =
        serde_json::from_str(&content).context("Failed to parse JSON file")?;

    Ok(results)
}

/// Run a scan and return results (cloud / local / offline via AnalysisBackend)
async fn run_scan(args: &ReportArgs, verbose: bool) -> Result<ScanResults> {
    let start_time = Instant::now();
    let config = Config::load(args.config.as_deref())?;

    let files = resolve_files(&config.files, &config.exclude)?;

    if files.is_empty() {
        return Ok(ScanResults {
            files: vec![],
            total_issues: 0,
            scan_duration_ms: 0,
            summary: None,
            provenance: None,
        });
    }

    let progress = ui::ScanProgress::new(files.len() as u64);
    let progress_bar = progress.inner();

    let (backend, backend_label) =
        AnalysisBackend::resolve_with_config_key(args.offline, config.api_key.as_deref(), None)
            .await?;
    if verbose {
        eprintln!("{}", theme::dim(&format!("Backend: {}", backend_label)));
    } else if !matches!(backend, AnalysisBackend::Offline) {
        eprintln!("{}", theme::dim(&format!("Using {}", backend_label)));
    }

    let enable_llm = !args.no_llm && config.llm.enabled;
    let enable_cve = !args.no_cve && config.cve.enabled;
    let concurrency = args
        .concurrency
        .unwrap_or(config.analyzer.performance.max_concurrent_analyses.max(1) as usize)
        .max(1);
    let timeout_ms = config.analyzer.performance.timeout_ms;

    let mut results = Vec::new();
    let mut total_issues = 0;

    if matches!(backend, AnalysisBackend::Offline) {
        for file_path in &files {
            let file_str = file_path.display().to_string();
            let code = match tokio::fs::read_to_string(file_path).await {
                Ok(c) => c,
                Err(_) => {
                    progress_bar.inc(1);
                    continue;
                }
            };
            let language = language_for_path(file_path, &file_str);
            let analysis = crate::analyzer::client::OfflineAnalyzer::analyze(&code, language);
            total_issues += analysis.security_issues.len();
            results.push((file_str, analysis));
            progress_bar.inc(1);
        }
    } else if let AnalysisBackend::Local(client) = &backend {
        for chunk in files.chunks(concurrency) {
            let mut handles = Vec::with_capacity(chunk.len());
            for file_path in chunk {
                let file_path = file_path.clone();
                let client = client.clone();
                let config = config.clone();
                let handle = tokio::spawn(async move {
                    let file_str = file_path.display().to_string();
                    let code = match tokio::fs::read_to_string(&file_path).await {
                        Ok(c) => c,
                        Err(e) => {
                            return (
                                file_str,
                                Err(anyhow::anyhow!("read failed: {e}")),
                            );
                        }
                    };
                    let language = language_for_path(&file_path, &file_str);
                    let lang_str = language.as_str().to_string();
                    let packs = config.resolve_rule_packs(Some(&lang_str));
                    let mut options = AnalysisOptions {
                        enable_llm,
                        enable_cve,
                        enable_taint_analysis: config.analyzer.security.enable_taint_analysis,
                        enable_data_flow_analysis: config
                            .analyzer
                            .security
                            .enable_data_flow_analysis,
                        timeout_ms: Some(timeout_ms),
                        rule_packs: if packs.is_empty() { None } else { Some(packs) },
                        ..Default::default()
                    };
                    if let Some(file_map) = crate::analyzer::file_map::build_cross_file_map(
                        &file_path,
                        &code,
                        Some(&lang_str),
                    ) {
                        options.file_map.replace(file_map);
                        options.entry_path = Some(file_str.replace('\\', "/"));
                    }
                    let analysis = client
                        .analyze_file(&file_str, &code, Some(&lang_str), Some(options))
                        .await;
                    (file_str, analysis.map_err(|e| anyhow::anyhow!("{e}")))
                });
                handles.push(handle);
            }
            for handle in handles {
                match handle.await {
                    Ok((file_str, Ok(analysis))) => {
                        total_issues += analysis.security_issues.len();
                        results.push((file_str, analysis));
                    }
                    Ok((file_str, Err(e))) => {
                        eprintln!("{} {}", "Warning:".yellow(), e);
                        results.push((
                            file_str,
                            crate::analyzer::types::AnalysisResult {
                                success: false,
                                error: Some(e.to_string()),
                                ..Default::default()
                            },
                        ));
                    }
                    Err(e) => eprintln!("{} worker panicked: {e}", "Warning:".yellow()),
                }
                progress_bar.inc(1);
            }
        }
    } else if let AnalysisBackend::Cloud(cloud) = &backend {
        for chunk in files.chunks(concurrency) {
            let mut handles = Vec::with_capacity(chunk.len());
            for file_path in chunk {
                let file_path = file_path.clone();
                let cloud = cloud.clone();
                let config = config.clone();
                let handle = tokio::spawn(async move {
                    let file_str = file_path.display().to_string();
                    let code = match tokio::fs::read_to_string(&file_path).await {
                        Ok(c) => c,
                        Err(e) => {
                            return (
                                file_str,
                                Err(anyhow::anyhow!("read failed: {e}")),
                            );
                        }
                    };
                    let language = language_for_path(&file_path, &file_str);
                    let lang_str = language.as_str().to_string();
                    let packs = config.resolve_rule_packs(Some(&lang_str));
                    let mut options = AnalysisOptions {
                        enable_llm,
                        enable_cve,
                        enable_taint_analysis: config.analyzer.security.enable_taint_analysis,
                        enable_data_flow_analysis: config
                            .analyzer
                            .security
                            .enable_data_flow_analysis,
                        timeout_ms: Some(timeout_ms),
                        rule_packs: if packs.is_empty() { None } else { Some(packs) },
                        ..Default::default()
                    };
                    if let Some(file_map) = crate::analyzer::file_map::build_cross_file_map(
                        &file_path,
                        &code,
                        Some(&lang_str),
                    ) {
                        options.file_map.replace(file_map);
                        options.entry_path = Some(file_str.replace('\\', "/"));
                    }
                    let analysis = cloud
                        .analyze_file(&file_str, &code, Some(&lang_str), Some(options))
                        .await;
                    (file_str, analysis.map_err(|e| anyhow::anyhow!("{e}")))
                });
                handles.push(handle);
            }
            for handle in handles {
                match handle.await {
                    Ok((file_str, Ok(analysis))) => {
                        total_issues += analysis.security_issues.len();
                        results.push((file_str, analysis));
                    }
                    Ok((file_str, Err(e))) => {
                        eprintln!("{} {}", "Warning:".yellow(), e);
                        results.push((
                            file_str,
                            crate::analyzer::types::AnalysisResult {
                                success: false,
                                error: Some(e.to_string()),
                                ..Default::default()
                            },
                        ));
                    }
                    Err(e) => eprintln!("{} worker panicked: {e}", "Warning:".yellow()),
                }
                progress_bar.inc(1);
            }
        }
    }

    progress.finish_and_clear();

    Ok(ScanResults {
        files: results,
        total_issues,
        scan_duration_ms: start_time.elapsed().as_millis() as u64,
        summary: None,
        provenance: None,
    })
}

fn language_for_path(file_path: &Path, file_str: &str) -> Language {
    let from_path = Language::from_path(file_str);
    if from_path != Language::Unknown {
        from_path
    } else {
        Language::from_extension(
            file_path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or(""),
        )
    }
}

/// Generate an enhanced HTML report
async fn generate_html_report(
    results: &ScanResults,
    output_path: &Path,
    args: &ReportArgs,
) -> Result<()> {
    let (critical, high, medium, low) = results.count_by_severity();
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S");

    let mut issues_html = String::new();

    for (file, analysis) in &results.files {
        if analysis.security_issues.is_empty() {
            continue;
        }

        issues_html.push_str(&format!(
            r#"
        <div class="file-section">
            <h3 class="file-name">{}</h3>
            <div class="issues">
        "#,
            html_escape(&crate::noise::normalize_display_path(file))
        ));

        for issue in &analysis.security_issues {
            let severity_class = match issue.severity {
                crate::analyzer::types::Severity::Critical => "critical",
                crate::analyzer::types::Severity::High => "high",
                crate::analyzer::types::Severity::Medium => "medium",
                crate::analyzer::types::Severity::Low => "low",
            };

            let severity_label = issue.severity.as_str().to_uppercase();
            issues_html.push_str(&format!(
                r#"
                <div class="issue {severity_class}">
                    <div class="issue-header">
                        <span class="issue-type">{type_}</span>
                        <span class="severity-badge {severity_class}">{severity_label}</span>
                        <span class="line-number">Line {line}</span>
                    </div>
                    <p class="issue-message">{message}</p>
                "#,
                severity_class = severity_class,
                type_ = html_escape(&issue.issue_type),
                severity_label = severity_label,
                line = issue.line,
                message = html_escape(&issue.message),
            ));

            if let Some(ref cvss) = issue.cvss_score {
                issues_html.push_str(&format!(
                    r#"<p class="cvss">CVSS Score: <strong>{:.1}</strong></p>"#,
                    cvss
                ));
            }

            if let Some(ref cwe) = issue.cwe_id {
                issues_html.push_str(&cwe_paragraph(cwe));
            }

            if args.include_code {
                if let Some(ref snippet) = issue.code_snippet {
                    issues_html.push_str(&format!(
                        r#"<pre class="code-snippet"><code>{}</code></pre>"#,
                        html_escape(snippet)
                    ));
                }
            }

            if args.include_fixes {
                if let Some(ref fix) = issue.fix_suggestion {
                    issues_html.push_str(&format!(
                        r#"<div class="fix-suggestion"><strong>Fix:</strong> {}</div>"#,
                        html_escape(fix)
                    ));
                }
            }

            issues_html.push_str("</div>");
        }

        issues_html.push_str("</div></div>");
    }

    let html = format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{title}</title>
    <style>
        :root {{
            --critical: #dc2626;
            --high: #f59e0b;
            --medium: #fbbf24;
            --low: #6b7280;
            --bg: #f9fafb;
            --card-bg: #ffffff;
            --text: #1f2937;
            --border: #e5e7eb;
        }}

        * {{
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }}

        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            background: var(--bg);
            color: var(--text);
            line-height: 1.6;
            padding: 2rem;
        }}

        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}

        .header {{
            background: linear-gradient(135deg, #1e40af 0%, #3b82f6 100%);
            color: white;
            padding: 2rem;
            border-radius: 12px;
            margin-bottom: 2rem;
        }}

        .header h1 {{
            font-size: 2rem;
            margin-bottom: 0.5rem;
        }}

        .header .timestamp {{
            opacity: 0.8;
            font-size: 0.9rem;
        }}

        .summary {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }}

        .summary-card {{
            background: var(--card-bg);
            padding: 1.5rem;
            border-radius: 8px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.1);
            text-align: center;
        }}

        .summary-card.critical {{ border-left: 4px solid var(--critical); }}
        .summary-card.high {{ border-left: 4px solid var(--high); }}
        .summary-card.medium {{ border-left: 4px solid var(--medium); }}
        .summary-card.low {{ border-left: 4px solid var(--low); }}

        .summary-card .count {{
            font-size: 2.5rem;
            font-weight: bold;
        }}

        .summary-card.critical .count {{ color: var(--critical); }}
        .summary-card.high .count {{ color: var(--high); }}
        .summary-card.medium .count {{ color: var(--medium); }}
        .summary-card.low .count {{ color: var(--low); }}

        .file-section {{
            background: var(--card-bg);
            border-radius: 8px;
            margin-bottom: 1.5rem;
            box-shadow: 0 1px 3px rgba(0,0,0,0.1);
            overflow: hidden;
        }}

        .file-name {{
            background: #f3f4f6;
            padding: 1rem 1.5rem;
            font-family: monospace;
            font-size: 0.9rem;
            border-bottom: 1px solid var(--border);
        }}

        .issues {{
            padding: 1rem;
        }}

        .issue {{
            padding: 1rem;
            margin-bottom: 1rem;
            border-radius: 6px;
            border-left: 4px solid;
        }}

        .issue.critical {{ border-color: var(--critical); background: #fef2f2; }}
        .issue.high {{ border-color: var(--high); background: #fffbeb; }}
        .issue.medium {{ border-color: var(--medium); background: #fefce8; }}
        .issue.low {{ border-color: var(--low); background: #f9fafb; }}

        .issue-header {{
            display: flex;
            align-items: center;
            gap: 1rem;
            margin-bottom: 0.5rem;
            flex-wrap: wrap;
        }}

        .issue-type {{
            font-weight: 600;
            font-size: 1.1rem;
        }}

        .severity-badge {{
            padding: 0.25rem 0.75rem;
            border-radius: 9999px;
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
            color: white;
        }}

        .severity-badge.critical {{ background: var(--critical); }}
        .severity-badge.high {{ background: var(--high); }}
        .severity-badge.medium {{ background: var(--medium); color: var(--text); }}
        .severity-badge.low {{ background: var(--low); }}

        .line-number {{
            font-family: monospace;
            color: #6b7280;
            font-size: 0.9rem;
        }}

        .issue-message {{
            color: #4b5563;
        }}

        .cvss, .cwe {{
            font-size: 0.9rem;
            color: #6b7280;
            margin-top: 0.5rem;
        }}

        .cwe a {{
            color: #3b82f6;
            text-decoration: none;
        }}

        .cwe a:hover {{
            text-decoration: underline;
        }}

        .code-snippet {{
            background: #1f2937;
            color: #f9fafb;
            padding: 1rem;
            border-radius: 6px;
            margin-top: 0.5rem;
            overflow-x: auto;
            font-size: 0.85rem;
        }}

        .fix-suggestion {{
            background: #ecfdf5;
            border: 1px solid #10b981;
            padding: 0.75rem;
            border-radius: 6px;
            margin-top: 0.5rem;
            font-size: 0.9rem;
        }}

        .footer {{
            text-align: center;
            padding: 2rem;
            color: #6b7280;
            font-size: 0.9rem;
        }}

        .footer a {{
            color: #3b82f6;
            text-decoration: none;
        }}

        @media (max-width: 768px) {{
            body {{ padding: 1rem; }}
            .header {{ padding: 1.5rem; }}
            .header h1 {{ font-size: 1.5rem; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 {title}</h1>
            <p class="timestamp">Generated: {timestamp}</p>
        </div>

        <div class="summary">
            <div class="summary-card critical">
                <div class="count">{critical}</div>
                <div class="label">Critical</div>
            </div>
            <div class="summary-card high">
                <div class="count">{high}</div>
                <div class="label">High</div>
            </div>
            <div class="summary-card medium">
                <div class="count">{medium}</div>
                <div class="label">Medium</div>
            </div>
            <div class="summary-card low">
                <div class="count">{low}</div>
                <div class="label">Low</div>
            </div>
        </div>

        <div class="summary-card" style="margin-bottom: 2rem;">
            <p><strong>Files Scanned:</strong> {files_count} | <strong>Total Issues:</strong> {total_issues} | <strong>Scan Duration:</strong> {duration}ms</p>
        </div>

        {issues_html}

        <div class="footer">
            <p>Generated by <a href="https://jokalala.com">Jokalala Security CLI</a></p>
        </div>
    </div>
</body>
</html>"##,
        title = html_escape(&args.title),
        timestamp = timestamp,
        critical = critical,
        high = high,
        medium = medium,
        low = low,
        files_count = results.files.len(),
        total_issues = results.total_issues,
        duration = results.scan_duration_ms,
        issues_html = issues_html,
    );

    tokio::fs::write(output_path, html)
        .await
        .context("Failed to write HTML report")?;

    Ok(())
}

/// Escape HTML special characters
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// CWE link text is always escaped. The href is emitted only when the id is
/// `CWE-` plus digits, so a crafted id cannot break out of the attribute.
fn cwe_paragraph(cwe: &str) -> String {
    let display = html_escape(cwe);
    match cwe_number(cwe) {
        Some(number) => format!(
            r#"<p class="cwe">CWE: <a href="https://cwe.mitre.org/data/definitions/{number}.html" target="_blank" rel="noopener noreferrer">{display}</a></p>"#
        ),
        None => format!(r#"<p class="cwe">CWE: {display}</p>"#),
    }
}

fn cwe_number(cwe: &str) -> Option<&str> {
    let rest = cwe.trim();
    let rest = rest
        .strip_prefix("CWE-")
        .or_else(|| rest.strip_prefix("cwe-"))
        .unwrap_or(rest);
    if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
        Some(rest)
    } else {
        None
    }
}

/// Resolve file patterns to actual file paths
fn resolve_files(patterns: &[String], exclude: &[String]) -> Result<Vec<PathBuf>> {
    let mut files = HashSet::new();
    let mut glob_patterns = Vec::new();

    let exclude_patterns: Vec<glob::Pattern> = exclude
        .iter()
        .filter_map(|p| glob::Pattern::new(p).ok())
        .collect();
    let is_excluded = |path: &Path| exclude_patterns.iter().any(|pat| pat.matches_path(path));

    for pattern in patterns {
        let path = Path::new(pattern);
        if path.is_file() {
            if !is_excluded(path) {
                files.insert(path.canonicalize().unwrap_or_else(|_| path.to_path_buf()));
            }
            continue;
        }
        glob_patterns.push(pattern.clone());
    }

    // Single pruned tree walk for all remaining glob patterns at once —
    // excluded directories are skipped during traversal instead of being
    // walked and filtered after the fact.
    files.extend(crate::file_walk::expand_include_patterns(
        &glob_patterns,
        exclude,
    )?);

    let mut result: Vec<_> = files.into_iter().collect();
    result.sort();
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cwe_link_is_only_a_numeric_id() {
        let html = cwe_paragraph("CWE-79");
        assert!(html.contains("https://cwe.mitre.org/data/definitions/79.html"));
        assert!(html.contains(">CWE-79</a>"));
    }

    #[test]
    fn cwe_markup_cannot_break_out_of_the_href() {
        let html = cwe_paragraph(r#"CWE-79"><script>alert(document.cookie)</script>"#);
        assert!(!html.contains("href="));
        assert!(!html.contains("<script"));
        assert!(html.contains("&quot;"));
        assert!(html.contains("&lt;script&gt;"));
    }
}
