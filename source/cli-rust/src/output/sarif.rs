//! SARIF output formatter (GitHub Code Scanning friendly)

use crate::analyzer::types::{ScanResults, Severity};
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::json;
use std::path::Path;

#[derive(Serialize)]
struct SarifReport {
    #[serde(rename = "$schema")]
    schema: String,
    version: String,
    runs: Vec<SarifRun>,
}

#[derive(Serialize)]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
    invocations: Vec<SarifInvocation>,
    #[serde(rename = "originalUriBaseIds")]
    original_uri_base_ids: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    properties: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Serialize)]
struct SarifDriver {
    name: String,
    version: String,
    #[serde(rename = "informationUri")]
    information_uri: String,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
struct SarifRule {
    id: String,
    name: String,
    #[serde(rename = "shortDescription")]
    short_description: SarifMessage,
    #[serde(rename = "fullDescription")]
    full_description: SarifMessage,
    #[serde(rename = "defaultConfiguration")]
    default_configuration: SarifConfiguration,
    #[serde(rename = "helpUri", skip_serializing_if = "Option::is_none")]
    help_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    help: Option<SarifHelp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    properties: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct SarifHelp {
    text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    markdown: Option<String>,
}

#[derive(Serialize)]
struct SarifConfiguration {
    level: String,
}

#[derive(Serialize)]
struct SarifCodeFlow {
    #[serde(rename = "threadFlows")]
    thread_flows: Vec<SarifThreadFlow>,
}

#[derive(Serialize)]
struct SarifThreadFlow {
    locations: Vec<SarifThreadFlowLocation>,
}

#[derive(Serialize)]
struct SarifThreadFlowLocation {
    location: SarifLocation,
}

#[derive(Serialize)]
struct SarifResult {
    #[serde(rename = "ruleId")]
    rule_id: String,
    level: String,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
    #[serde(rename = "partialFingerprints", skip_serializing_if = "Option::is_none")]
    partial_fingerprints: Option<SarifFingerprints>,
    #[serde(rename = "codeFlows", skip_serializing_if = "Option::is_none")]
    code_flows: Option<Vec<SarifCodeFlow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    properties: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct SarifMessage {
    text: String,
}

#[derive(Serialize)]
struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    artifact_location: SarifArtifactLocation,
    region: SarifRegion,
}

#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
    #[serde(rename = "uriBaseId")]
    uri_base_id: String,
}

#[derive(Serialize)]
struct SarifRegion {
    #[serde(rename = "startLine")]
    start_line: u32,
    #[serde(rename = "startColumn", skip_serializing_if = "Option::is_none")]
    start_column: Option<u32>,
    #[serde(rename = "endLine", skip_serializing_if = "Option::is_none")]
    end_line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snippet: Option<SarifSnippet>,
}

#[derive(Serialize)]
struct SarifSnippet {
    text: String,
}

#[derive(Serialize)]
struct SarifFingerprints {
    #[serde(rename = "primaryLocationLineHash", skip_serializing_if = "Option::is_none")]
    primary_location_line_hash: Option<String>,
    /// Names the function that produced `primaryLocationLineHash`.
    /// Current value is `jfp2`, the acceptance digest.
    #[serde(rename = "jokalalaFingerprintVersion")]
    jokalala_fingerprint_version: String,
}

#[derive(Serialize)]
struct SarifInvocation {
    #[serde(rename = "executionSuccessful")]
    execution_successful: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    properties: Option<serde_json::Value>,
    #[serde(rename = "commandLine", skip_serializing_if = "Option::is_none")]
    command_line: Option<String>,
    #[serde(rename = "arguments", skip_serializing_if = "Option::is_none")]
    arguments: Option<Vec<String>>,
}

fn code_flows_from_trace(result_uri: &str, sites: &[crate::analyzer::types::TraceSite]) -> Option<Vec<SarifCodeFlow>> {
    if sites.is_empty() {
        return None;
    }
    let locations = sites
        .iter()
        .map(|site| {
            let uri = site
                .file
                .as_deref()
                .map(|path| path.replace('\\', "/"))
                .filter(|path| !path.is_empty())
                .unwrap_or_else(|| result_uri.to_string());
            SarifThreadFlowLocation {
                location: SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri,
                            uri_base_id: "%SRCROOT%".to_string(),
                        },
                        region: SarifRegion {
                            start_line: site.line,
                            start_column: None,
                            end_line: None,
                            snippet: None,
                        },
                    },
                },
            }
        })
        .collect();
    Some(vec![SarifCodeFlow {
        thread_flows: vec![SarifThreadFlow { locations }],
    }])
}

pub async fn output(results: &ScanResults, output_file: Option<&Path>) -> Result<()> {
    let sarif = create_sarif_report(results);
    let json = serde_json::to_string_pretty(&sarif).context("Failed to serialize SARIF")?;

    if let Some(path) = output_file {
        super::ensure_parent_dir(path).await?;
        super::write_report_file(path, json.as_bytes())?;
        crate::theme::success(&format!("SARIF report saved to {}", path.display()));
    } else {
        println!("{}", json);
    }
    Ok(())
}

fn create_sarif_report(results: &ScanResults) -> SarifReport {
    let mut rules_map = std::collections::HashMap::new();
    let mut sarif_results = Vec::new();
    let cwd = std::env::current_dir()
        .map(|p| p.display().to_string().replace('\\', "/"))
        .unwrap_or_else(|_| ".".into());

    for (file, result) in &results.files {
        let rel = to_srcroot_uri(file, &cwd);
        for issue in &result.security_issues {
            let rule_id = issue
                .rule_id
                .clone()
                .or_else(|| {
                    issue
                        .cwe_id
                        .as_ref()
                        .map(|cwe| cwe.to_uppercase().replace('_', "-"))
                        .filter(|cwe| cwe.starts_with("CWE-"))
                })
                .unwrap_or_else(|| normalize_rule_id(&issue.issue_type));

            if !rules_map.contains_key(&rule_id) {
                let mut tags = vec!["security".to_string()];
                if let Some(ref cwe) = issue.cwe_id {
                    tags.push(cwe.clone());
                }
                if let Some(ref owasp) = issue.owasp_category {
                    tags.push(owasp.clone());
                }
                if issue.cost_impact.is_some()
                    || issue.tags.iter().any(|t| t == "performance" || t == "cost-impact")
                {
                    tags.push("performance".into());
                    tags.push("cost-impact".into());
                }
                let help_text = issue
                    .fix_suggestion
                    .clone()
                    .unwrap_or_else(|| issue.message.clone());
                let security_severity = issue
                    .cvss_score
                    .map(|s| format!("{:.1}", s))
                    .unwrap_or_else(|| match issue.severity {
                        Severity::Critical => "9.0".into(),
                        Severity::High => "7.0".into(),
                        Severity::Medium => "5.0".into(),
                        Severity::Low => "2.0".into(),
                    });

                rules_map.insert(
                    rule_id.clone(),
                    SarifRule {
                        id: rule_id.clone(),
                        name: issue.issue_type.clone(),
                        short_description: SarifMessage {
                            text: issue.issue_type.clone(),
                        },
                        full_description: SarifMessage {
                            text: issue.message.clone(),
                        },
                        default_configuration: SarifConfiguration {
                            level: severity_to_sarif_level(&issue.severity),
                        },
                        help_uri: issue.cwe_id.as_ref().map(|cwe| {
                            format!(
                                "https://cwe.mitre.org/data/definitions/{}.html",
                                cwe.trim_start_matches("CWE-")
                            )
                        }),
                        help: Some(SarifHelp {
                            text: help_text.clone(),
                            markdown: Some(format!(
                                "**{}**\n\n{}\n\n{}",
                                issue.issue_type, issue.message, help_text
                            )),
                        }),
                        properties: Some(json!({
                            "tags": tags,
                            "security-severity": security_severity,
                        })),
                    },
                );
            }

            let mut props = json!({});
            if let Some(c) = issue.confidence {
                props["confidence"] = json!(c);
            }
            if !issue.cve_ids.is_empty() {
                props["cveIds"] = json!(issue.cve_ids);
            }
            if let Some(ref owasp) = issue.owasp_category {
                props["owasp"] = json!(owasp);
            }
            if let Some(ref cost) = issue.cost_impact {
                props["costImpact"] = json!({
                    "ruleId": cost.rule_id,
                    "impact": cost.impact,
                    "estimatedMonthlyUsd": {
                        "min": cost.estimated_monthly_usd.min,
                        "max": cost.estimated_monthly_usd.max,
                        "currency": cost.estimated_monthly_usd.currency,
                        "period": cost.estimated_monthly_usd.period,
                    },
                    "drivers": cost.drivers,
                    "assumptions": cost.assumptions,
                    "latencyNote": cost.latency_note,
                });
            }
            if !issue.detection_sources.is_empty() {
                props["detectionSources"] = json!(issue.detection_sources);
            }
            if !issue.sanitizers.is_empty() {
                props["sanitizers"] = json!(issue.sanitizers);
            }

            let (before, line_text, after) =
                line_context(file, issue.line, issue.code_snippet.as_deref());
            let (jfp3_identity, jfp3_evidence) = crate::baseline::compute_jfp3(
                &rule_id,
                &rel,
                &line_text,
                &before,
                &issue.sanitizers,
            );
            props["jfp3"] = json!({
                "identity": jfp3_identity,
                "evidence": jfp3_evidence,
                "anchor": "sink-line-text",
                "ruleRevision": "rule-id",
            });
            let code_flows = code_flows_from_trace(&rel, &issue.trace_lines);
            sarif_results.push(SarifResult {
                rule_id: rule_id.clone(),
                level: severity_to_sarif_level(&issue.severity),
                message: SarifMessage {
                    text: issue.message.clone(),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: rel.clone(),
                            uri_base_id: "%SRCROOT%".to_string(),
                        },
                        region: SarifRegion {
                            start_line: issue.line,
                            start_column: issue.column,
                            end_line: issue.end_line,
                            snippet: issue.code_snippet.as_ref().map(|t| SarifSnippet {
                                text: t.clone(),
                            }),
                        },
                    },
                }],
                partial_fingerprints: Some(SarifFingerprints {
                    primary_location_line_hash: Some(crate::baseline::compute_finding_fingerprint(
                        &rule_id,
                        &rel,
                        &line_text,
                        &before,
                        &after,
                        &issue.sanitizers,
                    )),
                    jokalala_fingerprint_version: "jfp2".to_string(),
                }),
                code_flows,
                properties: if props.as_object().map(|o| !o.is_empty()).unwrap_or(false) {
                    Some(props)
                } else {
                    None
                },
            });
        }
    }

    let rules: Vec<SarifRule> = rules_map.into_values().collect();

    let provenance = results.provenance.clone();
    let argv = provenance
        .as_ref()
        .and_then(|p| p.get("argv"))
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect::<Vec<_>>()
        });
    let command_line = argv.as_ref().map(|a| a.join(" "));

    SarifReport {
        schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json".to_string(),
        version: "2.1.0".to_string(),
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "Jokalala Security Analyzer".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    information_uri: "https://jokalala.com".to_string(),
                    rules,
                },
            },
            results: sarif_results,
            invocations: vec![SarifInvocation {
                execution_successful: true,
                properties: provenance.clone().map(|p| json!({ "jokalalaProvenance": p })),
                command_line,
                arguments: argv,
            }],
            original_uri_base_ids: json!({
                "%SRCROOT%": {
                    "uri": format!("file:///{}/", cwd.trim_start_matches('/').trim_end_matches('/')),
                    "description": { "text": "Repository root" }
                }
            }),
            properties: provenance.map(|p| json!({ "jokalalaProvenance": p })),
        }],
    }
}

fn to_srcroot_uri(file: &str, cwd: &str) -> String {
    let norm = file.replace('\\', "/");
    let cwd_norm = cwd.replace('\\', "/");
    if let Some(stripped) = norm.strip_prefix(&cwd_norm) {
        return stripped.trim_start_matches('/').to_string();
    }
    // Already relative?
    if !norm.contains(':') && !norm.starts_with('/') {
        return norm;
    }
    Path::new(&norm)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&norm)
        .to_string()
}

fn severity_to_sarif_level(severity: &Severity) -> String {
    match severity {
        Severity::Critical | Severity::High => "error".to_string(),
        Severity::Medium => "warning".to_string(),
        Severity::Low => "note".to_string(),
    }
}

fn normalize_rule_id(issue_type: &str) -> String {
    issue_type
        .to_lowercase()
        .replace(' ', "-")
        .replace('/', "-")
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '-')
        .collect()
}

fn line_context(file: &str, line: u32, snippet: Option<&str>) -> (String, String, String) {
    let lines: Vec<String> = std::fs::read_to_string(file)
        .map(|text| text.split('\n').map(|line| line.to_string()).collect())
        .unwrap_or_default();
    let index = line.saturating_sub(1) as usize;
    if line == 0 || lines.get(index).is_none() {
        return (String::new(), snippet.unwrap_or("").to_string(), String::new());
    }
    let before = if index > 0 {
        lines[index - 1].clone()
    } else {
        String::new()
    };
    let after = lines.get(index + 1).cloned().unwrap_or_default();
    (before, lines[index].clone(), after)
}

/// Tell the current acceptance digest apart from the three historical hashes.
/// `jfp2` is named by the version property. Without it, 64 hex characters are
/// the retired pipe-encoded digest, at most 16 hex characters are the Rust
/// CLI line-bucket hash, and every other string is the Node helper's
/// truncated base64.
#[cfg(test)]
pub fn sarif_fingerprint_kind(hash: &str, version: Option<&str>) -> &'static str {
    if version == Some("jfp2") {
        return "jfp2";
    }
    let hex = hash.chars().all(|c| c.is_ascii_hexdigit());
    if hex && hash.len() == 64 {
        return "legacy-pipe-phi";
    }
    if hex && !hash.is_empty() && hash.len() <= 16 {
        return "cli-line-bucket";
    }
    "node-base64-v0"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::types::{AnalysisResult, SecurityIssue};

    #[test]
    fn historical_hashes_stay_distinguishable_from_jfp2() {
        assert_eq!(sarif_fingerprint_kind("ab", Some("jfp2")), "jfp2");
        assert_eq!(
            sarif_fingerprint_kind(&"a".repeat(64), None),
            "legacy-pipe-phi"
        );
        assert_eq!(sarif_fingerprint_kind("abcdef", None), "cli-line-bucket");
        assert_eq!(
            sarif_fingerprint_kind("abc+def0123456789ABCDEF012345", None),
            "node-base64-v0"
        );
    }

    #[test]
    fn cli_sarif_writes_the_acceptance_digest() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("app.ts");
        std::fs::write(&file, "header\neval(userInput)\nfooter\n").unwrap();
        let path = file.to_string_lossy().to_string();
        let issue = SecurityIssue {
            issue_type: "eval".into(),
            severity: Severity::High,
            line: 2,
            column: None,
            end_line: None,
            message: "eval".into(),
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
            rule_id: Some("js-eval-call".into()),
            tags: vec![],
            detection_sources: vec![],
            cost_impact: None,
            trace_lines: vec![],
            sanitizers: vec![],
        };
        let results = ScanResults {
            files: vec![(
                path,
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
        let report = create_sarif_report(&results);
        let fingerprints = report.runs[0].results[0]
            .partial_fingerprints
            .as_ref()
            .unwrap();
        assert_eq!(fingerprints.jokalala_fingerprint_version, "jfp2");
        let expected = crate::baseline::compute_finding_fingerprint(
            "js-eval-call",
            "app.ts",
            "eval(userInput)",
            "header",
            "footer",
            &[],
        );
        assert_eq!(
            fingerprints.primary_location_line_hash.as_deref(),
            Some(expected.as_str())
        );
    }
}
