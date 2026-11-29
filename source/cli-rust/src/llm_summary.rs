//! Aggregate truthful LLM enhancement telemetry across a scan.

use crate::analyzer::types::{LlmMetrics, ScanResults, ScanSummary};

/// Build scan-level LLM summary from per-file metadata (+ finding tags fallback).
pub fn build_scan_summary(results: &ScanResults, llm_requested: bool) -> ScanSummary {
    let mut metrics = LlmMetrics::default();
    let mut statuses: Vec<String> = Vec::new();

    for (_, result) in &results.files {
        let file_had_metrics = result.metadata.llm_metrics.is_some();
        if let Some(ref m) = result.metadata.llm_metrics {
            metrics.merge(m);
        }
        if let Some(ref s) = result.metadata.llm_status {
            statuses.push(s.clone());
        }

        // Finding-level fallback when this file omitted metrics
        for issue in &result.security_issues {
            let msg = issue.message.to_lowercase();
            let fallback = issue.tags.iter().any(|t| t == "llm-fallback")
                || msg.contains("llm enhancement unavailable");
            let success = issue.ml_enhanced == Some(true)
                || issue.tags.iter().any(|t| t == "llm-confirmed");
            if !file_had_metrics {
                if fallback {
                    // Finding tags do not say why Stage-2 fell back. Counting
                    // this as a server error makes --require-llm blame the
                    // provider. Leave the category unset so a real counter
                    // from another file stays dominant.
                    metrics.fallback_to_rules += 1;
                } else if success {
                    metrics.succeeded += 1;
                }
            }
        }
    }

    // Heal invariant if older payloads only set fallback_to_rules
    heal_metrics_invariant(&mut metrics);

    let llm_status = if !llm_requested {
        "DISABLED".into()
    } else if statuses.iter().any(|s| s == "FAILED")
        || (metrics.succeeded == 0 && metrics.fallback_to_rules > 0)
    {
        // DEGRADED only when a file was marked FAILED and some calls still
        // succeeded. The fallback clause above already requires succeeded == 0,
        // so that path is FAILED.
        if metrics.succeeded > 0 {
            "DEGRADED".into()
        } else {
            "FAILED".into()
        }
    } else if statuses.iter().any(|s| s == "DEGRADED") || metrics.fallback_to_rules > 0 {
        "DEGRADED".into()
    } else if metrics.succeeded > 0 || metrics.attempted == 0 {
        "SUCCESS".into()
    } else {
        "FAILED".into()
    };

    ScanSummary {
        total_findings: results.total_issues,
        llm_status,
        llm_metrics: metrics,
        unparsed_files: files_with_parse_failure(results),
    }
}

/// Paths whose data-flow graph is empty because a grammar parser failed.
/// `Unsupported language` is not coverage loss: the file was never a parse target.
pub fn files_with_parse_failure(results: &crate::analyzer::types::ScanResults) -> Vec<String> {
    results
        .files
        .iter()
        .filter(|(_, result)| {
            result.metadata.parse_failed
                && !unsupported_language_gap(result.metadata.parse_error.as_deref())
        })
        .map(|(path, _)| path.clone())
        .collect()
}

pub(crate) fn unsupported_language_gap(error: Option<&str>) -> bool {
    error.is_some_and(|msg| {
        msg.trim_start()
            .to_ascii_lowercase()
            .starts_with("unsupported language")
    })
}

/// `--fail-on-parse` turns recorded coverage loss into a non-zero exit.
/// Without the flag the paths are still recorded; exit 0 is not the only signal.
#[cfg(test)]
pub fn parse_coverage_should_fail(fail_on_parse: bool, unparsed: &[String]) -> bool {
    fail_on_parse && !unparsed.is_empty()
}

/// `attempted == succeeded + failure_sum()`.
///
/// `failure_sum` counts categorized outcomes. `fallback_to_rules` counts
/// findings. One failed call can fall back many findings, so a gap between
/// those two numbers is normal and is not a missing server error.
/// Only attempts that are neither successes nor categorized failures are
/// unclassified, and those are what get the server bucket.
fn heal_metrics_invariant(metrics: &mut LlmMetrics) {
    let categorized = metrics.failure_sum();
    let accounted = metrics.succeeded.saturating_add(categorized);
    if metrics.attempted > accounted {
        let gap = metrics.attempted - accounted;
        metrics.server_failures += gap;
        if metrics.primary_failure_category.is_none() {
            metrics.primary_failure_category = Some("SERVER_ERROR".into());
            metrics.primary_failure_message =
                Some("Fallback not categorized by analyzer; attributed to SERVER_ERROR".into());
        }
    }
    let accounted = metrics.succeeded + metrics.failure_sum();
    if metrics.attempted < accounted {
        metrics.attempted = accounted;
    }
}

/// Human-readable LLM status line for the terminal summary panel.
pub fn format_llm_status_line(summary: &ScanSummary) -> String {
    let m = &summary.llm_metrics;
    let attempted = m.attempted.max(m.succeeded + m.fallback_to_rules);
    match summary.llm_status.as_str() {
        "SUCCESS" => {
            // Show the recorded attempt count. Do not raise it to `succeeded`,
            // which would hide attempted < succeeded.
            let denom = if m.attempted == 0 {
                m.succeeded.max(1)
            } else {
                m.attempted
            };
            format!(
                "LLM ✓ · LLM enhancement done ({}/{} findings analyzed by LLM)",
                m.succeeded, denom
            )
        }
        "DISABLED" => "LLM · disabled".into(),
        "FAILED" => format!(
            "LLM ⚠ · Degraded to rule-based fallback (0/{} findings analyzed by LLM)",
            attempted.max(m.fallback_to_rules)
        ),
        _ => {
            format!(
                "LLM ⚠ · Partial fallback ({}/{} findings analyzed, {} failed)",
                m.succeeded,
                attempted.max(m.succeeded + m.fallback_to_rules),
                m.fallback_to_rules
            )
        }
    }
}

/// True when --require-llm should fail the scan.
pub fn require_llm_violation(summary: &ScanSummary) -> bool {
    // Status is the only gate. `build_scan_summary` already turns any
    // fallback into DEGRADED or FAILED, so a second fallback check would
    // disagree with a hand-built SUCCESS.
    matches!(summary.llm_status.as_str(), "DEGRADED" | "FAILED" | "DISABLED")
}

/// Multi-line --require-llm diagnostic (cause + remediation + metrics).
pub fn format_require_llm_diagnostics(summary: &ScanSummary) -> Vec<String> {
    let m = &summary.llm_metrics;
    let category = m
        .primary_failure_category
        .clone()
        .unwrap_or_else(|| dominant_failure_category(m).unwrap_or_else(|| "SERVER_ERROR".into()));
    let detail = m
        .primary_failure_message
        .clone()
        .unwrap_or_else(|| default_cause_detail(&category));
    let remediation = remediation_for_category(&category);

    vec![
        format!("  ├─ Cause: {category} ({detail})"),
        format!("  ├─ Hint:  {remediation}"),
        format!(
            "  └─ metrics: attempted={} succeeded={} fallback={} (auth_quota={}, parse={}, network={}, timeout={}, server={}, malformed={})",
            m.attempted,
            m.succeeded,
            m.fallback_to_rules,
            m.auth_or_quota_failures,
            m.parse_failures,
            m.network_failures,
            m.timeout_failures,
            m.server_failures,
            m.malformed_request_failures,
        ),
    ]
}

fn dominant_failure_category(m: &LlmMetrics) -> Option<String> {
    let cats = [
        ("AUTH_OR_QUOTA_ERROR", m.auth_or_quota_failures),
        ("TIMEOUT_ERROR", m.timeout_failures),
        ("NETWORK_FAILURE", m.network_failures),
        ("SERVER_ERROR", m.server_failures),
        ("PARSE_FAILURE", m.parse_failures),
        ("MALFORMED_REQUEST", m.malformed_request_failures),
    ];
    // `max_by_key` keeps the last tie. Reverse so the earlier category wins:
    // auth, then timeout, then network, then server — not malformed-request.
    cats.iter()
        .rev()
        .max_by_key(|(_, n)| *n)
        .filter(|(_, n)| *n > 0)
        .map(|(name, _)| (*name).to_string())
}

fn default_cause_detail(category: &str) -> String {
    match category {
        "AUTH_OR_QUOTA_ERROR" => "API key rejected, rate-limited, or out of credits".into(),
        "TIMEOUT_ERROR" => "LLM API call timed out before a response".into(),
        "NETWORK_FAILURE" => "Could not reach the LLM API (DNS/connection)".into(),
        "SERVER_ERROR" => "LLM provider returned HTTP 5xx or an unclassified error".into(),
        "PARSE_FAILURE" => "LLM response was not valid JSON / schema".into(),
        "MALFORMED_REQUEST" => "Request payload rejected (HTTP 400)".into(),
        _ => "Stage-2 LLM call failed".into(),
    }
}

fn remediation_for_category(category: &str) -> String {
    match category {
        "AUTH_OR_QUOTA_ERROR" => {
            "Check JOKALALA_API_KEY / provider keys, wait out rate limits, or top up credits".into()
        }
        "TIMEOUT_ERROR" => {
            "Retry with a smaller file set, raise LLM timeout, or use --no-llm for Stage-1 only".into()
        }
        "NETWORK_FAILURE" => {
            "Check network/DNS/firewall access to the analyzer and LLM provider endpoints".into()
        }
        "SERVER_ERROR" => {
            "Retry later; if persistent, check provider status or Jokalala cloud health".into()
        }
        "PARSE_FAILURE" => {
            "Update CLI/engine; check LLM JSON escaping for newlines/quotes in explanation fields".into()
        }
        "MALFORMED_REQUEST" => {
            "Verify request payload / model config; reduce oversized prompts if needed".into()
        }
        _ => "Inspect verbose logs and llmMetrics for details".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::types::{AnalysisMetadata, AnalysisResult, SecurityIssue, Severity};

    fn issue(msg: &str, tags: &[&str], ml: Option<bool>) -> SecurityIssue {
        SecurityIssue {
            issue_type: "t".into(),
            severity: Severity::High,
            line: 1,
            column: None,
            end_line: None,
            message: msg.into(),
            code_snippet: None,
            cvss_score: None,
            cwe_id: Some("CWE-89".into()),
            cve_ids: vec![],
            confidence: Some(70),
            ml_enhanced: ml,
            ml_confidence: None,
            fix_suggestion: None,
            references: vec![],
            owasp_category: None,
            rule_id: None,
            tags: tags.iter().map(|s| (*s).into()).collect(),
            detection_sources: vec![],
            cost_impact: None,
            trace_lines: vec![],
            sanitizers: vec![],
        }
    }

    #[test]
    fn full_fallback_is_failed_not_success() {
        let results = ScanResults {
            files: vec![(
                "a.ts".into(),
                AnalysisResult {
                    security_issues: vec![issue(
                        "LLM enhancement unavailable, using rule-based detection",
                        &["llm-fallback"],
                        Some(false),
                    )],
                    quality_issues: vec![],
                    metadata: AnalysisMetadata {
                        llm_enhanced: false,
                        llm_status: Some("FAILED".into()),
                        llm_metrics: Some(LlmMetrics {
                            attempted: 1,
                            succeeded: 0,
                            fallback_to_rules: 1,
                            parse_failures: 0,
                            network_failures: 0,
                            auth_or_quota_failures: 1,
                            timeout_failures: 0,
                            server_failures: 0,
                            malformed_request_failures: 0,
                            skipped: 0,
                            primary_failure_category: Some("AUTH_OR_QUOTA_ERROR".into()),
                            primary_failure_message: Some("HTTP 429 rate limit".into()),
                        }),
                        ..Default::default()
                    },
                    success: true,
                    error: None,
                },
            )],
            total_issues: 1,
            scan_duration_ms: 1,
            summary: None,
        provenance: None,
        };
        let summary = build_scan_summary(&results, true);
        assert_eq!(summary.llm_status, "FAILED");
        assert!(require_llm_violation(&summary));
        assert!(summary.llm_metrics.invariant_holds());
        let line = format_llm_status_line(&summary);
        assert!(line.contains('⚠'));
        assert!(!line.contains("LLM enhancement done"));
        let diag = format_require_llm_diagnostics(&summary);
        assert!(diag.iter().any(|l| l.contains("AUTH_OR_QUOTA_ERROR")));
        assert!(diag.iter().any(|l| l.contains("auth_quota=1")));
    }

    #[test]
    fn timeout_diagnostics_cite_timeout_category() {
        let metrics = LlmMetrics {
            attempted: 1,
            succeeded: 0,
            fallback_to_rules: 1,
            timeout_failures: 1,
            primary_failure_category: Some("TIMEOUT_ERROR".into()),
            primary_failure_message: Some("timed out after 30000ms".into()),
            ..Default::default()
        };
        assert!(metrics.invariant_holds());
        let summary = ScanSummary {
            total_findings: 1,
            llm_status: "FAILED".into(),
            llm_metrics: metrics,
            unparsed_files: vec![],
        };
        let diag = format_require_llm_diagnostics(&summary);
        assert!(diag.iter().any(|l| l.contains("TIMEOUT_ERROR")));
        assert!(diag.iter().any(|l| l.contains("timeout=1")));
    }

    #[test]
    fn heals_unclassified_fallback_into_server_bucket() {
        let results = ScanResults {
            files: vec![(
                "a.ts".into(),
                AnalysisResult {
                    security_issues: vec![issue(
                        "LLM enhancement unavailable, using rule-based detection",
                        &["llm-fallback"],
                        Some(false),
                    )],
                    quality_issues: vec![],
                    metadata: AnalysisMetadata {
                        llm_enhanced: false,
                        llm_status: Some("FAILED".into()),
                        llm_metrics: Some(LlmMetrics {
                            attempted: 1,
                            succeeded: 0,
                            fallback_to_rules: 1,
                            // Bug from 0.2.13: all category counters zero
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    success: true,
                    error: None,
                },
            )],
            total_issues: 1,
            scan_duration_ms: 1,
            summary: None,
        provenance: None,
        };
        let summary = build_scan_summary(&results, true);
        assert!(summary.llm_metrics.invariant_holds());
        assert_eq!(summary.llm_metrics.server_failures, 1);
        assert_eq!(
            summary.llm_metrics.primary_failure_category.as_deref(),
            Some("SERVER_ERROR")
        );
    }

    #[test]
    fn partial_fallback_is_degraded() {
        let results = ScanResults {
            files: vec![(
                "a.ts".into(),
                AnalysisResult {
                    security_issues: vec![
                        issue("ok", &["llm-confirmed"], Some(true)),
                        issue(
                            "LLM enhancement unavailable, using rule-based detection",
                            &["llm-fallback"],
                            Some(false),
                        ),
                    ],
                    quality_issues: vec![],
                    metadata: AnalysisMetadata {
                        llm_enhanced: false,
                        llm_status: Some("DEGRADED".into()),
                        llm_metrics: Some(LlmMetrics {
                            attempted: 2,
                            succeeded: 1,
                            fallback_to_rules: 1,
                            network_failures: 1,
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    success: true,
                    error: None,
                },
            )],
            total_issues: 2,
            scan_duration_ms: 1,
            summary: None,
        provenance: None,
        };
        let summary = build_scan_summary(&results, true);
        assert_eq!(summary.llm_status, "DEGRADED");
        assert!(summary.llm_metrics.invariant_holds());
        let line = format_llm_status_line(&summary);
        assert!(line.contains("Partial") || line.contains("1/"));
    }

    #[test]
    fn success_status_always_includes_counts() {
        let summary = ScanSummary {
            total_findings: 3,
            llm_status: "SUCCESS".into(),
            llm_metrics: LlmMetrics {
                attempted: 3,
                succeeded: 3,
                ..Default::default()
            },
            unparsed_files: vec![],
        };
        let line = format_llm_status_line(&summary);
        assert!(line.contains("3/3"));
        assert!(line.contains("LLM ✓"));

        let empty = ScanSummary {
            total_findings: 0,
            llm_status: "SUCCESS".into(),
            llm_metrics: LlmMetrics::default(),
            unparsed_files: vec![],
        };
        let empty_line = format_llm_status_line(&empty);
        assert!(empty_line.contains("0/"));
        assert!(!empty_line.eq("LLM ✓ · LLM enhancement done"));
    }

    #[test]
    fn one_call_failure_does_not_fabricate_server_errors_per_finding() {
        let results = ScanResults {
            files: vec![(
                "a.ts".into(),
                AnalysisResult {
                    security_issues: vec![],
                    quality_issues: vec![],
                    metadata: AnalysisMetadata {
                        llm_enhanced: false,
                        llm_status: Some("FAILED".into()),
                        llm_metrics: Some(LlmMetrics {
                            attempted: 1,
                            succeeded: 0,
                            fallback_to_rules: 5,
                            timeout_failures: 1,
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    success: true,
                    error: None,
                },
            )],
            total_issues: 5,
            scan_duration_ms: 1,
            summary: None,
        provenance: None,
        };
        let summary = build_scan_summary(&results, true);
        assert_eq!(summary.llm_metrics.server_failures, 0);
        assert_eq!(summary.llm_metrics.timeout_failures, 1);
        assert_eq!(summary.llm_metrics.attempted, 1);
        assert!(summary.llm_metrics.invariant_holds());
        assert_eq!(summary.llm_status, "FAILED");
    }

    #[test]
    fn tag_only_fallback_does_not_claim_a_server_error() {
        let results = ScanResults {
            files: vec![(
                "a.ts".into(),
                AnalysisResult {
                    security_issues: vec![issue(
                        "LLM enhancement unavailable, using rule-based detection",
                        &["llm-fallback"],
                        Some(false),
                    )],
                    quality_issues: vec![],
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
        let summary = build_scan_summary(&results, true);
        assert_eq!(summary.llm_metrics.server_failures, 0);
        assert!(summary.llm_metrics.primary_failure_category.is_none());
        assert_eq!(summary.llm_status, "FAILED");
        assert!(require_llm_violation(&summary));
    }

    #[test]
    fn require_llm_uses_status_alone() {
        let success_with_stale_fallback = ScanSummary {
            total_findings: 2,
            llm_status: "SUCCESS".into(),
            llm_metrics: LlmMetrics {
                fallback_to_rules: 2,
                ..Default::default()
            },
            unparsed_files: vec![],
        };
        assert!(!require_llm_violation(&success_with_stale_fallback));

        let results = ScanResults {
            files: vec![(
                "a.ts".into(),
                AnalysisResult {
                    security_issues: vec![],
                    quality_issues: vec![],
                    metadata: AnalysisMetadata {
                        llm_metrics: Some(LlmMetrics {
                            attempted: 1,
                            succeeded: 0,
                            fallback_to_rules: 1,
                            timeout_failures: 1,
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    success: true,
                    error: None,
                },
            )],
            total_issues: 1,
            scan_duration_ms: 1,
            summary: None,
        provenance: None,
        };
        let summary = build_scan_summary(&results, true);
        assert_ne!(summary.llm_status, "SUCCESS");
        assert!(require_llm_violation(&summary));
    }

    #[test]
    fn tied_failure_categories_keep_the_earlier_one() {
        let metrics = LlmMetrics {
            auth_or_quota_failures: 2,
            malformed_request_failures: 2,
            ..Default::default()
        };
        assert_eq!(
            dominant_failure_category(&metrics).as_deref(),
            Some("AUTH_OR_QUOTA_ERROR")
        );
    }

    #[test]
    fn success_line_does_not_hide_an_attempt_mismatch() {
        let summary = ScanSummary {
            total_findings: 3,
            llm_status: "SUCCESS".into(),
            llm_metrics: LlmMetrics {
                attempted: 2,
                succeeded: 3,
                ..Default::default()
            },
            unparsed_files: vec![],
        };
        let line = format_llm_status_line(&summary);
        assert!(line.contains("3/2"));
    }

    #[test]
    fn parse_failure_is_recorded_and_can_fail_the_gate() {
        use crate::analyzer::types::{AnalysisMetadata, AnalysisResult};

        let clean = ScanResults {
            files: vec![("ok.ts".into(), AnalysisResult::default())],
            total_issues: 0,
            scan_duration_ms: 0,
            summary: None,
        provenance: None,
        };
        assert!(files_with_parse_failure(&clean).is_empty());
        assert!(!parse_coverage_should_fail(true, &[]));

        let failed = AnalysisResult {
            metadata: AnalysisMetadata {
                parse_failed: true,
                parse_error: Some("JavaScript parse error".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let results = ScanResults {
            files: vec![("broken.ts".into(), failed)],
            total_issues: 0,
            scan_duration_ms: 0,
            summary: None,
        provenance: None,
        };
        let unparsed = files_with_parse_failure(&results);
        assert_eq!(unparsed, vec!["broken.ts".to_string()]);
        assert!(!parse_coverage_should_fail(false, &unparsed));
        assert!(parse_coverage_should_fail(true, &unparsed));
        let summary = build_scan_summary(&results, false);
        assert_eq!(summary.unparsed_files, unparsed);

        let config = AnalysisResult {
            metadata: AnalysisMetadata {
                parse_failed: true,
                parse_error: Some("Unsupported language: yaml".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let configs = ScanResults {
            files: vec![(".github/workflows/jokalala-sast.yml".into(), config)],
            total_issues: 0,
            scan_duration_ms: 0,
            summary: None,
            provenance: None,
        };
        assert!(files_with_parse_failure(&configs).is_empty());
    }
}
