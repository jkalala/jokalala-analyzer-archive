//! HTML output formatter
//!
//! Provides beautiful HTML reports for sharing and documentation.

use crate::analyzer::types::{ScanResults, Severity};
use anyhow::Result;
use chrono::Local;
use std::path::Path;

/// Output scan results as HTML
pub async fn output(results: &ScanResults, output_file: Option<&Path>) -> Result<()> {
    let html = generate_html(results);

    let path = output_file.unwrap_or(Path::new("security-report.html"));

    super::ensure_parent_dir(path).await?;
    super::write_report_file(path, html.as_bytes())?;

    crate::theme::success(&format!("HTML report saved to {}", path.display()));

    Ok(())
}

/// Generate HTML report
fn generate_html(results: &ScanResults) -> String {
    let (critical, high, medium, low) = results.count_by_severity();
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S");
    let version = env!("CARGO_PKG_VERSION");

    let mut issues_html = String::new();

    for (file, result) in &results.files {
        if result.security_issues.is_empty() {
            continue;
        }

        issues_html.push_str(&format!(
            r#"
            <div class="file-card">
                <div class="file-header">
                    <span class="file-icon">📄</span>
                    <span class="file-name">{}</span>
                    <span class="issue-count">{} issues</span>
                </div>
                <div class="issues-list">
            "#,
            html_escape(&crate::noise::normalize_display_path(file)),
            result.security_issues.len()
        ));

        for issue in &result.security_issues {
            let severity_class = match issue.severity {
                Severity::Critical => "critical",
                Severity::High => "high",
                Severity::Medium => "medium",
                Severity::Low => "low",
            };

            issues_html.push_str(&format!(
                r#"
                <div class="issue {severity_class}">
                    <div class="issue-header">
                        <span class="severity-badge {severity_class}">{severity}</span>
                        <span class="issue-type">{type_}</span>
                        <span class="line-info">Line {line}</span>
                    </div>
                    <p class="issue-message">{message}</p>
                "#,
                severity_class = severity_class,
                severity = format!("{:?}", issue.severity).to_uppercase(),
                type_ = html_escape(&issue.issue_type),
                line = issue.line,
                message = html_escape(&issue.message),
            ));

            // Additional info
            if issue.cvss_score.is_some() || issue.cwe_id.is_some() || !issue.cve_ids.is_empty() {
                issues_html.push_str(r#"<div class="issue-meta">"#);

                if let Some(cvss) = issue.cvss_score {
                    let cvss_class = if cvss >= 9.0 {
                        "critical"
                    } else if cvss >= 7.0 {
                        "high"
                    } else if cvss >= 4.0 {
                        "medium"
                    } else {
                        "low"
                    };
                    issues_html.push_str(&format!(
                        r#"<span class="cvss {}">CVSS: {:.1}</span>"#,
                        cvss_class, cvss
                    ));
                }

                if let Some(ref cwe) = issue.cwe_id {
                    issues_html.push_str(&cwe_anchor(cwe));
                }

                for cve in &issue.cve_ids {
                    issues_html.push_str(&format!(
                        r#"<a class="cve" href="https://nvd.nist.gov/vuln/detail/{}" target="_blank">{}</a>"#,
                        html_escape(cve),
                        html_escape(cve)
                    ));
                }

                issues_html.push_str("</div>");
            }

            // Code snippet
            if let Some(ref snippet) = issue.code_snippet {
                issues_html.push_str(&format!(
                    r#"<pre class="code-snippet"><code>{}</code></pre>"#,
                    html_escape(snippet)
                ));
            }

            // Fix suggestion
            if let Some(ref fix) = issue.fix_suggestion {
                issues_html.push_str(&format!(
                    r#"<div class="fix-suggestion"><strong>💡 Suggested Fix:</strong> {}</div>"#,
                    html_escape(fix)
                ));
            }

            issues_html.push_str("</div>");
        }

        issues_html.push_str("</div></div>");
    }

    // If no issues found
    if issues_html.is_empty() {
        issues_html = r#"
            <div class="no-issues">
                <span class="success-icon">✓</span>
                <h2>No Security Issues Found</h2>
                <p>Your code passed all security checks.</p>
            </div>
        "#
        .to_string();
    }

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Jokalala Security Report</title>
    <style>
        :root {{
            --bg-primary: #0f172a;
            --bg-secondary: #1e293b;
            --bg-card: #334155;
            --text-primary: #f1f5f9;
            --text-secondary: #94a3b8;
            --critical: #ef4444;
            --high: #f97316;
            --medium: #eab308;
            --low: #64748b;
            --success: #22c55e;
            --accent: #3b82f6;
            --border: #475569;
        }}

        * {{
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }}

        body {{
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            line-height: 1.6;
            min-height: 100vh;
        }}

        .container {{
            max-width: 1200px;
            margin: 0 auto;
            padding: 2rem;
        }}

        /* Header */
        .header {{
            background: linear-gradient(135deg, #1e40af 0%, #7c3aed 100%);
            padding: 3rem 2rem;
            border-radius: 16px;
            margin-bottom: 2rem;
            position: relative;
            overflow: hidden;
        }}

        .header::before {{
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            bottom: 0;
            background: url("data:image/svg+xml,%3Csvg width='60' height='60' viewBox='0 0 60 60' xmlns='http://www.w3.org/2000/svg'%3E%3Cg fill='none' fill-rule='evenodd'%3E%3Cg fill='%23ffffff' fill-opacity='0.05'%3E%3Cpath d='M36 34v-4h-2v4h-4v2h4v4h2v-4h4v-2h-4zm0-30V0h-2v4h-4v2h4v4h2V6h4V4h-4zM6 34v-4H4v4H0v2h4v4h2v-4h4v-2H6zM6 4V0H4v4H0v2h4v4h2V6h4V4H6z'/%3E%3C/g%3E%3C/g%3E%3C/svg%3E");
            opacity: 0.5;
        }}

        .header h1 {{
            font-size: 2.5rem;
            font-weight: 700;
            margin-bottom: 0.5rem;
            position: relative;
        }}

        .header .subtitle {{
            color: rgba(255,255,255,0.8);
            font-size: 1.1rem;
            position: relative;
        }}

        .header .timestamp {{
            color: rgba(255,255,255,0.6);
            font-size: 0.9rem;
            margin-top: 1rem;
            position: relative;
        }}

        /* Stats Grid */
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 1rem;
            margin-bottom: 2rem;
        }}

        .stat-card {{
            background: var(--bg-secondary);
            border-radius: 12px;
            padding: 1.5rem;
            text-align: center;
            border: 1px solid var(--border);
            transition: transform 0.2s, box-shadow 0.2s;
        }}

        .stat-card:hover {{
            transform: translateY(-2px);
            box-shadow: 0 10px 20px rgba(0,0,0,0.3);
        }}

        .stat-card.critical {{ border-left: 4px solid var(--critical); }}
        .stat-card.high {{ border-left: 4px solid var(--high); }}
        .stat-card.medium {{ border-left: 4px solid var(--medium); }}
        .stat-card.low {{ border-left: 4px solid var(--low); }}
        .stat-card.total {{ border-left: 4px solid var(--accent); }}

        .stat-value {{
            font-size: 3rem;
            font-weight: 700;
            line-height: 1;
        }}

        .stat-card.critical .stat-value {{ color: var(--critical); }}
        .stat-card.high .stat-value {{ color: var(--high); }}
        .stat-card.medium .stat-value {{ color: var(--medium); }}
        .stat-card.low .stat-value {{ color: var(--low); }}
        .stat-card.total .stat-value {{ color: var(--accent); }}

        .stat-label {{
            color: var(--text-secondary);
            font-size: 0.9rem;
            margin-top: 0.5rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}

        /* File Cards */
        .file-card {{
            background: var(--bg-secondary);
            border-radius: 12px;
            margin-bottom: 1.5rem;
            overflow: hidden;
            border: 1px solid var(--border);
        }}

        .file-header {{
            background: var(--bg-card);
            padding: 1rem 1.5rem;
            display: flex;
            align-items: center;
            gap: 0.75rem;
            border-bottom: 1px solid var(--border);
        }}

        .file-icon {{
            font-size: 1.2rem;
        }}

        .file-name {{
            font-family: 'Fira Code', 'Consolas', monospace;
            font-size: 0.95rem;
            flex: 1;
        }}

        .issue-count {{
            background: var(--accent);
            color: white;
            padding: 0.25rem 0.75rem;
            border-radius: 9999px;
            font-size: 0.8rem;
            font-weight: 600;
        }}

        .issues-list {{
            padding: 1rem;
        }}

        .issue {{
            background: var(--bg-card);
            border-radius: 8px;
            padding: 1rem;
            margin-bottom: 1rem;
            border-left: 4px solid;
        }}

        .issue:last-child {{
            margin-bottom: 0;
        }}

        .issue.critical {{ border-color: var(--critical); }}
        .issue.high {{ border-color: var(--high); }}
        .issue.medium {{ border-color: var(--medium); }}
        .issue.low {{ border-color: var(--low); }}

        .issue-header {{
            display: flex;
            align-items: center;
            gap: 0.75rem;
            margin-bottom: 0.75rem;
            flex-wrap: wrap;
        }}

        .severity-badge {{
            padding: 0.25rem 0.6rem;
            border-radius: 4px;
            font-size: 0.7rem;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}

        .severity-badge.critical {{ background: var(--critical); color: white; }}
        .severity-badge.high {{ background: var(--high); color: white; }}
        .severity-badge.medium {{ background: var(--medium); color: #1a1a1a; }}
        .severity-badge.low {{ background: var(--low); color: white; }}

        .issue-type {{
            font-weight: 600;
            font-size: 1rem;
        }}

        .line-info {{
            color: var(--text-secondary);
            font-size: 0.85rem;
            font-family: monospace;
        }}

        .issue-message {{
            color: var(--text-secondary);
            font-size: 0.95rem;
            margin-bottom: 0.75rem;
        }}

        .issue-meta {{
            display: flex;
            gap: 0.5rem;
            flex-wrap: wrap;
            margin-bottom: 0.75rem;
        }}

        .cvss, .cwe, .cve {{
            padding: 0.2rem 0.5rem;
            border-radius: 4px;
            font-size: 0.75rem;
            font-weight: 600;
            text-decoration: none;
        }}

        .cvss {{
            background: var(--bg-secondary);
        }}

        .cvss.critical {{ color: var(--critical); }}
        .cvss.high {{ color: var(--high); }}
        .cvss.medium {{ color: var(--medium); }}
        .cvss.low {{ color: var(--low); }}

        .cwe {{
            background: #1e40af;
            color: white;
        }}

        .cve {{
            background: var(--critical);
            color: white;
        }}

        .cwe:hover, .cve:hover {{
            opacity: 0.9;
        }}

        .code-snippet {{
            background: #0f172a;
            border-radius: 6px;
            padding: 1rem;
            overflow-x: auto;
            font-family: 'Fira Code', 'Consolas', monospace;
            font-size: 0.85rem;
            margin-bottom: 0.75rem;
            border: 1px solid var(--border);
        }}

        .code-snippet code {{
            color: #e2e8f0;
        }}

        .fix-suggestion {{
            background: rgba(34, 197, 94, 0.1);
            border: 1px solid rgba(34, 197, 94, 0.3);
            border-radius: 6px;
            padding: 0.75rem;
            font-size: 0.9rem;
            color: var(--success);
        }}

        /* No Issues */
        .no-issues {{
            text-align: center;
            padding: 4rem 2rem;
            background: var(--bg-secondary);
            border-radius: 12px;
            border: 1px solid var(--border);
        }}

        .success-icon {{
            font-size: 4rem;
            color: var(--success);
            display: block;
            margin-bottom: 1rem;
        }}

        .no-issues h2 {{
            color: var(--success);
            margin-bottom: 0.5rem;
        }}

        .no-issues p {{
            color: var(--text-secondary);
        }}

        /* Footer */
        .footer {{
            text-align: center;
            padding: 2rem;
            color: var(--text-secondary);
            font-size: 0.9rem;
        }}

        .footer a {{
            color: var(--accent);
            text-decoration: none;
        }}

        .footer a:hover {{
            text-decoration: underline;
        }}

        /* Responsive */
        @media (max-width: 768px) {{
            .container {{
                padding: 1rem;
            }}

            .header {{
                padding: 2rem 1.5rem;
            }}

            .header h1 {{
                font-size: 1.75rem;
            }}

            .stats-grid {{
                grid-template-columns: repeat(2, 1fr);
            }}

            .stat-value {{
                font-size: 2rem;
            }}

            .issue-header {{
                flex-direction: column;
                align-items: flex-start;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 Security Scan Report</h1>
            <p class="subtitle">Jokalala Static Code Analyzer v{version}</p>
            <p class="timestamp">Generated: {timestamp}</p>
        </div>

        <div class="stats-grid">
            <div class="stat-card critical">
                <div class="stat-value">{critical}</div>
                <div class="stat-label">Critical</div>
            </div>
            <div class="stat-card high">
                <div class="stat-value">{high}</div>
                <div class="stat-label">High</div>
            </div>
            <div class="stat-card medium">
                <div class="stat-value">{medium}</div>
                <div class="stat-label">Medium</div>
            </div>
            <div class="stat-card low">
                <div class="stat-value">{low}</div>
                <div class="stat-label">Low</div>
            </div>
            <div class="stat-card total">
                <div class="stat-value">{total}</div>
                <div class="stat-label">Total</div>
            </div>
        </div>

        {issues_html}

        <div class="footer">
            <p>Generated by <a href="https://jokalala.com">Jokalala Security CLI</a></p>
            <p>Scan duration: {duration}ms | Files scanned: {files}</p>
        </div>
    </div>
</body>
</html>"##,
        version = version,
        timestamp = timestamp,
        critical = critical,
        high = high,
        medium = medium,
        low = low,
        total = results.total_issues,
        issues_html = issues_html,
        duration = results.scan_duration_ms,
        files = results.files.len(),
    )
}

/// Escape HTML special characters
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Href only for `CWE-` plus digits. Anything else is escaped text with no link.
fn cwe_anchor(cwe: &str) -> String {
    let display = html_escape(cwe);
    let rest = cwe.trim();
    let rest = rest
        .strip_prefix("CWE-")
        .or_else(|| rest.strip_prefix("cwe-"))
        .unwrap_or(rest);
    if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
        format!(
            r#"<a class="cwe" href="https://cwe.mitre.org/data/definitions/{rest}.html" target="_blank" rel="noopener noreferrer">{display}</a>"#
        )
    } else {
        format!(r#"<span class="cwe">{display}</span>"#)
    }
}
