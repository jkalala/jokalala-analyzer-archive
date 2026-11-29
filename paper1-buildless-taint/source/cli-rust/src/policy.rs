//! Org policy packs (Pro) — severity floors and CWE allow/deny.

use crate::analyzer::types::{ScanResults, SecurityIssue, Severity};
use crate::config::PolicyPackConfig;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

/// Effective policy after merging all configured packs (later packs win on
/// min-severity; disabled CWEs are unioned).
#[derive(Debug, Clone, Default)]
pub struct EffectivePolicy {
    pub disabled_cwes: HashSet<String>,
    pub min_severity: Option<Severity>,
    pub pack_ids: Vec<String>,
}

/// On-disk / remote policy JSON shape (camelCase).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PolicyPackFile {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub disabled_cwes: Vec<String>,
    #[serde(default)]
    pub min_severity: Option<String>,
}

/// Normalize `CWE-89`, `cwe89`, `89` → `cwe-89`.
pub fn normalize_cwe(raw: &str) -> String {
    let s = raw.trim().to_lowercase().replace('_', "-");
    let digits = s
        .trim_start_matches("cwe-")
        .trim_start_matches("cwe")
        .trim_matches(|c: char| !c.is_ascii_digit());
    if digits.is_empty() {
        s
    } else {
        format!("cwe-{digits}")
    }
}

fn parse_severity(raw: &str) -> Option<Severity> {
    raw.trim().to_lowercase().parse().ok()
}

/// Resolve inline + file/`url` packs into one effective policy.
pub async fn resolve_policy_packs(
    packs: &[PolicyPackConfig],
    config_dir: Option<&Path>,
) -> Result<EffectivePolicy> {
    let mut effective = EffectivePolicy::default();

    for pack in packs {
        effective.pack_ids.push(pack.id.clone());

        for cwe in &pack.disabled_cwes {
            effective.disabled_cwes.insert(normalize_cwe(cwe));
        }
        if let Some(ref min) = pack.min_severity {
            if let Some(sev) = parse_severity(min) {
                effective.min_severity = Some(match effective.min_severity {
                    Some(prev) if prev.level() >= sev.level() => prev,
                    _ => sev,
                });
            }
        }

        if let Some(ref path) = pack.path {
            let resolved = resolve_policy_path(path, config_dir)?;
            let file = load_policy_file(&resolved)?;
            merge_file_into(&mut effective, &file, &pack.id);
        }

        if let Some(ref url) = pack.url {
            match fetch_policy_url(url).await {
                Ok(file) => merge_file_into(&mut effective, &file, &pack.id),
                Err(e) => eprintln!(
                    "Warning: failed to fetch policy pack '{}' from {}: {e}",
                    pack.id, url
                ),
            }
        }
    }

    Ok(effective)
}

async fn fetch_policy_url(url: &str) -> Result<PolicyPackFile> {
    if !(url.starts_with("https://")
        || url.starts_with("http://127.")
        || url.starts_with("http://localhost"))
    {
        anyhow::bail!("policy pack url must be https:// (or localhost for tests)");
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()?;
    let resp = client
        .get(url)
        .header("accept", "application/json")
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    if !resp.status().is_success() {
        anyhow::bail!("HTTP {} fetching policy", resp.status());
    }
    let file: PolicyPackFile = resp.json().await.context("parse policy JSON")?;
    Ok(file)
}

fn resolve_policy_path(path: &str, config_dir: Option<&Path>) -> Result<std::path::PathBuf> {
    let p = Path::new(path);
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    if let Some(dir) = config_dir {
        let joined = dir.join(p);
        if joined.exists() {
            return Ok(joined);
        }
    }
    let cwd = std::env::current_dir().context("cwd for policy path")?;
    Ok(cwd.join(p))
}

fn load_policy_file(path: &Path) -> Result<PolicyPackFile> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read policy pack {}", path.display()))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("Invalid policy pack JSON {}", path.display()))
}

fn merge_file_into(effective: &mut EffectivePolicy, file: &PolicyPackFile, fallback_id: &str) {
    if let Some(ref id) = file.id {
        if !effective.pack_ids.iter().any(|x| x == id) {
            effective.pack_ids.push(id.clone());
        }
    } else if !effective.pack_ids.iter().any(|x| x == fallback_id) {
        effective.pack_ids.push(fallback_id.to_string());
    }
    for cwe in &file.disabled_cwes {
        effective.disabled_cwes.insert(normalize_cwe(cwe));
    }
    if let Some(ref min) = file.min_severity {
        if let Some(sev) = parse_severity(min) {
            effective.min_severity = Some(match effective.min_severity {
                Some(prev) if prev.level() >= sev.level() => prev,
                _ => sev,
            });
        }
    }
}

fn issue_cwe_normalized(issue: &SecurityIssue) -> Option<String> {
    issue.cwe_id.as_ref().map(|c| normalize_cwe(c))
}

/// Drop issues banned by policy; raise the severity floor when set.
pub fn apply_policy(results: &ScanResults, policy: &EffectivePolicy) -> ScanResults {
    if policy.disabled_cwes.is_empty() && policy.min_severity.is_none() {
        return results.clone();
    }

    let min_level = policy.min_severity.map(|s| s.level());

    let files = results
        .files
        .iter()
        .map(|(file, result)| {
            let filtered: Vec<SecurityIssue> = result
                .security_issues
                .iter()
                .filter(|issue| {
                    if let Some(cwe) = issue_cwe_normalized(issue) {
                        if policy.disabled_cwes.contains(&cwe) {
                            return false;
                        }
                    }
                    if let Some(min) = min_level {
                        if issue.severity.level() < min {
                            return false;
                        }
                    }
                    true
                })
                .cloned()
                .collect();

            (
                file.clone(),
                crate::analyzer::types::AnalysisResult {
                    security_issues: filtered,
                    ..result.clone()
                },
            )
        })
        .collect::<Vec<_>>();

    let total_issues = files
        .iter()
        .map(|(_, r)| r.security_issues.len())
        .sum();

    ScanResults {
        files,
        total_issues,
        scan_duration_ms: results.scan_duration_ms,
        summary: results.summary.clone(),
        provenance: results.provenance.clone(),
    }
}

/// Built-in Pro baseline when `--pro` is set and no packs are configured.
pub fn pro_baseline_policy() -> EffectivePolicy {
    EffectivePolicy {
        disabled_cwes: HashSet::new(),
        min_severity: Some(Severity::Medium),
        pack_ids: vec!["jokalala.pro.baseline".to_string()],
    }
}

/// Prefer DFG-backed findings when a pattern hit shares CWE+line (Pro noise cut).
pub fn prefer_dfg_findings(results: &ScanResults) -> ScanResults {
    let files = results
        .files
        .iter()
        .map(|(file, result)| {
            let mut keep = Vec::new();
            let mut dfg_keys: HashSet<String> = HashSet::new();

            for issue in &result.security_issues {
                let has_dfg = issue
                    .detection_sources
                    .iter()
                    .any(|s| s.contains("dfg") || s.contains("taint"));
                if has_dfg {
                    let key = format!(
                        "{}:{}:{}",
                        issue.cwe_id.as_deref().unwrap_or(""),
                        issue.line,
                        issue.issue_type
                    );
                    dfg_keys.insert(key);
                }
            }

            for issue in &result.security_issues {
                let has_dfg = issue
                    .detection_sources
                    .iter()
                    .any(|s| s.contains("dfg") || s.contains("taint"));
                let key = format!(
                    "{}:{}:{}",
                    issue.cwe_id.as_deref().unwrap_or(""),
                    issue.line,
                    issue.issue_type
                );
                let is_pattern_only = !has_dfg
                    && issue
                        .detection_sources
                        .iter()
                        .any(|s| s.contains("pattern"));
                if is_pattern_only && dfg_keys.contains(&key) {
                    continue;
                }
                keep.push(issue.clone());
            }

            // If detection_sources empty (offline), keep all
            if result
                .security_issues
                .iter()
                .all(|i| i.detection_sources.is_empty())
            {
                keep = result.security_issues.clone();
            }

            (
                file.clone(),
                crate::analyzer::types::AnalysisResult {
                    security_issues: keep,
                    ..result.clone()
                },
            )
        })
        .collect::<Vec<_>>();

    let total_issues = files
        .iter()
        .map(|(_, r)| r.security_issues.len())
        .sum();

    ScanResults {
        files,
        total_issues,
        scan_duration_ms: results.scan_duration_ms,
        summary: results.summary.clone(),
        provenance: results.provenance.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::types::{AnalysisResult, SecurityIssue, Severity};

    fn issue(cwe: &str, sev: Severity, line: u32, sources: &[&str]) -> SecurityIssue {
        SecurityIssue {
            issue_type: "sql_injection".into(),
            severity: sev,
            line,
            column: None,
            end_line: None,
            message: "t".into(),
            code_snippet: None,
            cvss_score: None,
            cwe_id: Some(cwe.into()),
            cve_ids: vec![],
            confidence: None,
            ml_enhanced: None,
            ml_confidence: None,
            fix_suggestion: None,
            references: vec![],
            owasp_category: None,
            rule_id: None,
            tags: vec![],
            detection_sources: sources.iter().map(|s| s.to_string()).collect(),
            cost_impact: None,
            trace_lines: vec![],
            sanitizers: vec![],
        }
    }

    #[test]
    fn normalize_cwe_variants() {
        assert_eq!(normalize_cwe("CWE-89"), "cwe-89");
        assert_eq!(normalize_cwe("cwe89"), "cwe-89");
        assert_eq!(normalize_cwe("89"), "cwe-89");
    }

    #[test]
    fn disables_cwes_and_raises_floor() {
        let results = ScanResults {
            files: vec![(
                "a.js".into(),
                AnalysisResult {
                    security_issues: vec![
                        issue("CWE-89", Severity::High, 1, &[]),
                        issue("CWE-79", Severity::Low, 2, &[]),
                        issue("CWE-22", Severity::Medium, 3, &[]),
                    ],
                    ..Default::default()
                },
            )],
            total_issues: 3,
            scan_duration_ms: 0,
        summary: None,
        provenance: None,
        };
        let policy = EffectivePolicy {
            disabled_cwes: HashSet::from([normalize_cwe("CWE-89")]),
            min_severity: Some(Severity::Medium),
            pack_ids: vec!["t".into()],
        };
        let out = apply_policy(&results, &policy);
        assert_eq!(out.total_issues, 1);
        assert_eq!(out.files[0].1.security_issues[0].cwe_id.as_deref(), Some("CWE-22"));
    }

    #[test]
    fn prefer_dfg_drops_pattern_duplicate() {
        let results = ScanResults {
            files: vec![(
                "a.js".into(),
                AnalysisResult {
                    security_issues: vec![
                        issue("CWE-79", Severity::High, 10, &["dfg-taint"]),
                        issue("CWE-79", Severity::High, 10, &["pattern"]),
                    ],
                    ..Default::default()
                },
            )],
            total_issues: 2,
            scan_duration_ms: 0,
        summary: None,
        provenance: None,
        };
        let out = prefer_dfg_findings(&results);
        assert_eq!(out.total_issues, 1);
        assert_eq!(out.files[0].1.security_issues[0].detection_sources, vec!["dfg-taint"]);
    }
}
