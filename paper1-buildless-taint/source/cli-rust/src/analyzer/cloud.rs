//! Cloud API client for authenticated remote analysis via `/api/analyze`.
//!
//! Activated when `JOKALALA_API_KEY` is set. Sends Bearer auth and maps the
//! production analyzer response shape into CLI `AnalysisResult` types.

use super::types::*;
use anyhow::{Context, Result};
use reqwest::Client;
use serde::Deserialize;
use std::path::Path;
use std::time::Duration;

const DEFAULT_CLOUD_API_URL: &str = "https://www.jokalala.com";

/// Cap per-request wait so a dead endpoint cannot stall a whole scan (~35min).
/// Used as the client-wide default and as the floor when no per-scan
/// `timeout_ms` is configured. Stage-2 (LLM/CVE/DFG) requests routinely take
/// longer than this on the hosted backend, so callers with an
/// `AnalysisOptions.timeout_ms` (default 120s, see `config.rs`) override it
/// per-request via `request_timeout()` below.
const CLOUD_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const CLOUD_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Transient network retries (not applied to 4xx except 429).
const CLOUD_MAX_RETRIES: u32 = 3;
const CLOUD_MAX_BACKOFF: Duration = Duration::from_secs(5);
const CLOUD_INITIAL_BACKOFF: Duration = Duration::from_millis(400);
/// Refuse response bodies larger than this so a hostile endpoint cannot
/// exhaust memory. 8 MiB covers analysis JSON without accepting multi-GB payloads.
const CLOUD_MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Cloud analyzer client (Bearer `jkl_…` against hosted `/api/analyze`).
#[derive(Debug, Clone)]
pub struct CloudApiClient {
    client: Client,
    base_url: String,
    api_key: String,
}

/// Per-request timeout: honors `AnalysisOptions.timeout_ms` when set
/// (0 is treated as "not configured"), else falls back to the client default.
fn request_timeout(options: Option<&AnalysisOptions>) -> Duration {
    options
        .and_then(|o| o.timeout_ms)
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
        .unwrap_or(CLOUD_REQUEST_TIMEOUT)
}

impl CloudApiClient {
    /// Build from environment: `JOKALALA_API_KEY` (required) and optional
    /// `JOKALALA_API_URL` (defaults to https://www.jokalala.com).
    #[allow(dead_code)]
    pub fn from_env() -> Result<Self> {
        let api_key = std::env::var("JOKALALA_API_KEY")
            .context("JOKALALA_API_KEY is not set")?;
        let base_url = std::env::var("JOKALALA_API_URL")
            .unwrap_or_else(|_| DEFAULT_CLOUD_API_URL.to_string());
        Self::new(&base_url, &api_key)
    }

    pub fn new(base_url: &str, api_key: &str) -> Result<Self> {
        let api_key = super::backend::normalize_api_key(api_key);
        if api_key.is_empty() {
            anyhow::bail!(
                "JOKALALA_API_KEY is empty — set a key starting with jkl_ (from https://jokalala.com)"
            );
        }
        if !api_key.starts_with("jkl_") {
            anyhow::bail!("JOKALALA_API_KEY must start with jkl_");
        }

        // Apex jokalala.com 307-redirects to www and strips Authorization on
        // cross-host redirect — always prefer www (or an explicit API URL).
        let base_url = normalize_cloud_base_url(base_url)?;

        let client = Client::builder()
            .timeout(CLOUD_REQUEST_TIMEOUT)
            .connect_timeout(CLOUD_CONNECT_TIMEOUT)
            // Do not follow cross-host redirects with auth (reqwest strips Bearer).
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("Failed to create cloud HTTP client")?;

        Ok(Self {
            client,
            base_url,
            api_key: api_key.to_string(),
        })
    }

    pub async fn analyze_file(
        &self,
        file_path: &str,
        code: &str,
        language: Option<&str>,
        options: Option<AnalysisOptions>,
    ) -> Result<AnalysisResult> {
        // P4a: never silently default IaC/unknown files to javascript
        let lang = resolve_cloud_language(language, file_path);
        let mode = if options.as_ref().map(|o| o.enable_llm).unwrap_or(false) {
            "full"
        } else {
            "quick"
        };

        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct CloudRequest<'a> {
            code: &'a str,
            language: String,
            mode: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            enable_llm: Option<bool>,
            #[serde(skip_serializing_if = "Option::is_none")]
            precision_mode: Option<String>,
            file_name: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            file_map: Option<&'a std::collections::BTreeMap<String, String>>,
            #[serde(skip_serializing_if = "Option::is_none")]
            entry_path: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            rule_packs: Option<Vec<super::types::RulePackRef>>,
            skip_cache: bool,
        }

        // Cloud API accepts pack ids only — strip local filesystem paths.
        let cloud_packs: Option<Vec<super::types::RulePackRef>> = options
            .as_ref()
            .and_then(|o| o.rule_packs.as_ref())
            .map(|packs| packs.iter().map(|p| p.without_path()).collect());

        let enable_llm = options.as_ref().map(|o| o.enable_llm);
        let precision_mode = options.as_ref().and_then(|o| {
            o.precision_mode.clone().or_else(|| {
                if o.enable_llm {
                    Some("high".to_string())
                } else {
                    None
                }
            })
        });
        let body = CloudRequest {
            code,
            language: lang.clone(),
            mode,
            enable_llm,
            precision_mode: precision_mode.clone(),
            file_name: Some(file_path),
            file_map: options.as_ref().and_then(|o| o.file_map.as_ref()),
            entry_path: options
                .as_ref()
                .and_then(|o| o.entry_path.as_deref()),
            rule_packs: cloud_packs.clone(),
            skip_cache: options.as_ref().map(|o| o.skip_cache).unwrap_or(false),
        };

        let req_timeout = request_timeout(options.as_ref());
        let url = format!("{}/api/analyze", self.base_url);
        let (status, text) = match self
            .post_json_with_retry(
                &url,
                &body,
                "Failed to reach Jokalala cloud analyze API",
                req_timeout,
            )
            .await
        {
            Ok(pair) => pair,
            Err(e) => {
                // Client-side timeout / network exhaust while LLM requested → Stage-1 once
                let wanted_llm = enable_llm == Some(true) || mode == "full";
                if wanted_llm && is_timeout_error(&e) {
                    return self
                        .analyze_stage1_fallback(
                            &url,
                            code,
                            &lang,
                            file_path,
                            options.as_ref(),
                            &precision_mode,
                            cloud_packs.as_ref(),
                            "Cloud Stage-2 timed out (client); fell back to Stage-1",
                            req_timeout,
                        )
                        .await;
                }
                return Err(e);
            }
        };

        if status.is_redirection() {
            let loc = text
                .strip_prefix("redirect:")
                .unwrap_or("(no Location)");
            anyhow::bail!(
                "Cloud API redirected ({status}) to {loc}. \
                 Set JOKALALA_API_URL=https://www.jokalala.com (apex host strips Authorization on redirect)."
            );
        }

        if !status.is_success() {
            let wanted_llm = enable_llm == Some(true) || mode == "full";
            let timed_out = status.as_u16() == 504
                || text.to_lowercase().contains("timeout")
                || text.to_lowercase().contains("timed out");
            // Stage-2 LLM often blows the platform budget; fall back to Stage-1
            // so the scan keeps findings instead of failing the file.
            if wanted_llm && timed_out {
                return self
                    .analyze_stage1_fallback(
                        &url,
                        code,
                        &lang,
                        file_path,
                        options.as_ref(),
                        &precision_mode,
                        cloud_packs.as_ref(),
                        "Cloud Stage-2 timed out; fell back to Stage-1",
                        req_timeout,
                    )
                    .await;
            }
            anyhow::bail!("Cloud analyze failed ({}): {}", status, text);
        }

        let envelope: CloudEnvelope = serde_json::from_str(&text)
            .with_context(|| format!("Failed to parse cloud response: {}", truncate(&text, 200)))?;

        if !envelope.success {
            anyhow::bail!(
                "Cloud analyze reported failure: {}",
                envelope.error.unwrap_or_else(|| "unknown".into())
            );
        }

        let data = envelope
            .data
            .ok_or_else(|| anyhow::anyhow!("Cloud response missing data field"))?;

        Ok(map_cloud_result(data, envelope.meta, &lang))
    }

    /// POST JSON with capped retries / backoff (prevents multi-minute hangs per file).
    async fn post_json_with_retry<T: serde::Serialize>(
        &self,
        url: &str,
        body: &T,
        reach_err: &str,
        timeout: Duration,
    ) -> Result<(reqwest::StatusCode, String)> {
        let mut last_err: Option<anyhow::Error> = None;
        for attempt in 0..=CLOUD_MAX_RETRIES {
            match self
                .client
                .post(url)
                .header(
                    reqwest::header::AUTHORIZATION,
                    format!("Bearer {}", self.api_key),
                )
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .timeout(timeout)
                .json(body)
                .send()
                .await
            {
                Ok(response) => {
                    let status = response.status();
                    // Preserve Location detail for redirect handling upstream
                    if status.is_redirection() {
                        let loc = response
                            .headers()
                            .get(reqwest::header::LOCATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("(no Location)")
                            .to_string();
                        return Ok((status, format!("redirect:{loc}")));
                    }
                    let text = match read_capped_body(response).await {
                        Ok(text) => text,
                        Err(err) => {
                            last_err = Some(err);
                            if attempt < CLOUD_MAX_RETRIES {
                                tokio::time::sleep(cloud_backoff_delay(attempt)).await;
                                continue;
                            }
                            return Err(last_err
                                .unwrap_or_else(|| anyhow::anyhow!("cloud request failed"))
                                .context(reach_err.to_string()));
                        }
                    };
                    // Retry transient gateway / rate-limit. Do NOT retry 504 here —
                    // analyze_file maps that to a single Stage-1 fallback instead.
                    let retryable = matches!(status.as_u16(), 429 | 502 | 503);
                    if retryable && attempt < CLOUD_MAX_RETRIES {
                        tokio::time::sleep(cloud_backoff_delay(attempt)).await;
                        continue;
                    }
                    return Ok((status, text));
                }
                Err(e) => {
                    last_err = Some(e.into());
                    if attempt < CLOUD_MAX_RETRIES {
                        tokio::time::sleep(cloud_backoff_delay(attempt)).await;
                        continue;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("cloud request failed")))
            .context(reach_err.to_string())
    }

    async fn analyze_stage1_fallback(
        &self,
        url: &str,
        code: &str,
        lang: &str,
        file_path: &str,
        options: Option<&AnalysisOptions>,
        precision_mode: &Option<String>,
        cloud_packs: Option<&Vec<super::types::RulePackRef>>,
        timeout_message: &str,
        timeout: Duration,
    ) -> Result<AnalysisResult> {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct CloudRequest<'a> {
            code: &'a str,
            language: String,
            mode: &'a str,
            enable_llm: Option<bool>,
            #[serde(skip_serializing_if = "Option::is_none")]
            precision_mode: Option<String>,
            file_name: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            file_map: Option<&'a std::collections::BTreeMap<String, String>>,
            #[serde(skip_serializing_if = "Option::is_none")]
            entry_path: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            rule_packs: Option<Vec<super::types::RulePackRef>>,
            skip_cache: bool,
        }

        let stage1_body = CloudRequest {
            code,
            language: lang.to_string(),
            mode: "quick",
            enable_llm: Some(false),
            precision_mode: precision_mode.clone(),
            file_name: Some(file_path),
            file_map: options.and_then(|o| o.file_map.as_ref()),
            entry_path: options.and_then(|o| o.entry_path.as_deref()),
            rule_packs: cloud_packs.cloned(),
            skip_cache: options.map(|o| o.skip_cache).unwrap_or(false),
        };
        // Single attempt for Stage-1 — do not multiply the stall
        let response = self
            .client
            .post(url)
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {}", self.api_key),
            )
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .timeout(timeout)
            .json(&stage1_body)
            .send()
            .await
            .context("Failed to reach Jokalala cloud analyze API (Stage-1 fallback)")?;
        let retry_status = response.status();
        let retry_text = read_capped_body(response)
            .await
            .context("Failed to read Jokalala cloud analyze response (Stage-1 fallback)")?;
        if !retry_status.is_success() {
            anyhow::bail!(
                "Cloud analyze failed after Stage-1 fallback ({}): {}",
                retry_status,
                truncate(&retry_text, 200)
            );
        }
        let envelope: CloudEnvelope = serde_json::from_str(&retry_text).with_context(|| {
            format!(
                "Failed to parse cloud fallback response: {}",
                truncate(&retry_text, 200)
            )
        })?;
        if !envelope.success {
            anyhow::bail!(
                "Cloud analyze reported failure (Stage-1 fallback): {}",
                envelope.error.unwrap_or_else(|| "unknown".into())
            );
        }
        let data = envelope
            .data
            .ok_or_else(|| anyhow::anyhow!("Cloud fallback response missing data field"))?;
        let mut result = map_cloud_result(data, envelope.meta, lang);
        if result.metadata.llm_status.is_none() {
            result.metadata.llm_enhanced = false;
            result.metadata.llm_status = Some("FAILED".into());
            result.metadata.llm_metrics = Some(LlmMetrics {
                attempted: 1,
                succeeded: 0,
                fallback_to_rules: 1,
                parse_failures: 0,
                network_failures: 0,
                auth_or_quota_failures: 0,
                timeout_failures: 1,
                server_failures: 0,
                malformed_request_failures: 0,
                skipped: 0,
                primary_failure_category: Some("TIMEOUT_ERROR".into()),
                primary_failure_message: Some(timeout_message.into()),
            });
        }
        Ok(result)
    }

    /// Generate a structural autofix via hosted `POST /api/fix` (Hybrid / pack / mechanical).
    pub async fn generate_fix(
        &self,
        issue: &SecurityIssue,
        code: &str,
        language: &str,
        file_path: Option<&str>,
    ) -> Result<Option<FixRecommendation>> {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct CloudFixBody<'a> {
            issue: &'a SecurityIssue,
            code: &'a str,
            language: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            file_path: Option<&'a str>,
            prefer_llm: bool,
        }

        let body = CloudFixBody {
            issue,
            code,
            language,
            file_path,
            prefer_llm: true,
        };

        let url = format!("{}/api/fix", self.base_url);
        let response = self
            .client
            .post(&url)
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {}", self.api_key),
            )
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&body)
            .send()
            .await
            .context("Failed to reach Jokalala cloud fix API")?;

        let status = response.status();
        if status.is_redirection() {
            let loc = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("(no Location)")
                .to_string();
            anyhow::bail!(
                "Cloud fix API redirected ({status}) to {loc}. \
                 Set JOKALALA_API_URL=https://www.jokalala.com"
            );
        }

        if status.as_u16() == 404 {
            return Ok(None);
        }

        let text = read_capped_body(response)
            .await
            .context("Failed to read Jokalala cloud fix response")?;
        if !status.is_success() {
            // Soft-fail: let CLI fall back to mechanical remediations
            eprintln!(
                "Warning: cloud fix API failed ({}): {}",
                status,
                truncate(&text, 160)
            );
            return Ok(None);
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct CloudFixEnvelope {
            #[serde(default)]
            success: bool,
            #[serde(default)]
            primary_fix: Option<Fix>,
            #[serde(default)]
            alternative_fixes: Vec<Fix>,
            #[serde(default)]
            context: Option<String>,
            #[serde(default)]
            #[allow(dead_code)]
            error: Option<String>,
        }

        let envelope: CloudFixEnvelope = serde_json::from_str(&text)
            .with_context(|| format!("Failed to parse cloud fix response: {}", truncate(&text, 200)))?;

        if !envelope.success {
            return Ok(None);
        }

        let Some(primary) = envelope.primary_fix else {
            return Ok(None);
        };

        // Normalize confidence if a 0–1 float leaked through JSON as 0/1 u8 already ok;
        // API is documented as 0–100.
        let mut primary = primary;
        if primary.confidence <= 1 {
            primary.confidence = primary.confidence.saturating_mul(100);
        }

        if super::remediations::is_comment_only_patch(
            &primary.vulnerable_pattern,
            &primary.fixed_code,
        ) || super::remediations::looks_like_advisory_prose(&primary.fixed_code)
        {
            return Ok(None);
        }

        Ok(Some(FixRecommendation {
            primary_fix: primary,
            alternative_fixes: envelope.alternative_fixes,
            context: envelope.context.or_else(|| Some("cloud-hybrid".into())),
        }))
    }
}

#[derive(Debug, Deserialize)]
struct CloudEnvelope {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    data: Option<CloudAnalysisData>,
    #[serde(default)]
    meta: Option<CloudMeta>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CloudMeta {
    #[serde(default)]
    llm_enhanced: Option<bool>,
    #[serde(default)]
    llm_status: Option<String>,
    #[serde(default)]
    llm_metrics: Option<LlmMetrics>,
    #[serde(default)]
    cve_rag_used: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CloudAnalysisData {
    #[serde(default)]
    security_issues: Vec<CloudIssue>,
    #[serde(default)]
    issues: Vec<CloudIssue>,
    #[serde(default)]
    metadata: Option<CloudMetadata>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CloudMetadata {
    #[serde(default)]
    analysis_time: Option<u64>,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    llm_enhanced: Option<bool>,
    #[serde(default)]
    llm_status: Option<String>,
    #[serde(default)]
    llm_metrics: Option<LlmMetrics>,
    #[serde(default)]
    cve_rag_used: Option<bool>,
    #[serde(default)]
    parse_failed: Option<bool>,
    #[serde(default)]
    parse_error: Option<String>,
    #[serde(default)]
    taint_depth_truncations: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CloudIssue {
    #[serde(default, rename = "type")]
    issue_type: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    line: Option<u32>,
    #[serde(default)]
    column: Option<u32>,
    #[serde(default)]
    end_line: Option<u32>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    code_snippet: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pattern: Option<String>,
    #[serde(default)]
    cwe_id: Option<String>,
    #[serde(default)]
    cwe: Option<String>,
    #[serde(default)]
    confidence: Option<f64>,
    #[serde(default)]
    ml_enhanced: Option<bool>,
    #[serde(default)]
    ml_confidence: Option<f64>,
    #[serde(default)]
    cvss_score: Option<f32>,
    #[serde(default)]
    recommendation: Option<String>,
    #[serde(default)]
    fix: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    owasp_category: Option<String>,
    #[serde(default)]
    cve_references: Option<Vec<String>>,
    #[serde(default)]
    cve_ids: Option<Vec<String>>,
    #[serde(default)]
    rule_id: Option<String>,
    #[serde(default)]
    rule: Option<CloudRule>,
    #[serde(default)]
    detection_sources: Option<Vec<String>>,
    #[serde(default)]
    data_flow: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CloudRule {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    cwe_id: Option<String>,
}

/// Resolve language for cloud requests: explicit CLI flag → path heuristics → js.
pub fn resolve_cloud_language(language: Option<&str>, file_path: &str) -> String {
    if let Some(lang) = language {
        let parsed = Language::parse(lang);
        if parsed != Language::Unknown {
            return parsed.as_str().to_string();
        }
    }
    let from_path = Language::from_path(file_path);
    if from_path != Language::Unknown {
        return from_path.as_str().to_string();
    }
    // Last resort for extensionless / unknown — still better than lying as JS for IaC
    "javascript".to_string()
}

fn map_cloud_result(
    data: CloudAnalysisData,
    envelope_meta: Option<CloudMeta>,
    language: &str,
) -> AnalysisResult {
    let mut issues = data.security_issues;
    if issues.is_empty() {
        issues = data.issues;
    }

    let security_issues: Vec<SecurityIssue> = issues.into_iter().map(map_cloud_issue).collect();

    let file_meta = data.metadata;
    let duration_ms = file_meta
        .as_ref()
        .and_then(|m| m.analysis_time)
        .unwrap_or(0);

    let lang = file_meta
        .as_ref()
        .and_then(|m| m.language.clone())
        .unwrap_or_else(|| language.to_string());

    // Prefer file metadata, then envelope meta; derive from findings as last resort
    let llm_metrics = file_meta
        .as_ref()
        .and_then(|m| m.llm_metrics.clone())
        .or_else(|| envelope_meta.as_ref().and_then(|m| m.llm_metrics.clone()))
        .or_else(|| derive_llm_metrics_from_issues(&security_issues));

    let llm_status = file_meta
        .as_ref()
        .and_then(|m| m.llm_status.clone())
        .or_else(|| envelope_meta.as_ref().and_then(|m| m.llm_status.clone()))
        .or_else(|| llm_metrics.as_ref().map(derive_llm_status));

    let llm_enhanced = file_meta
        .as_ref()
        .and_then(|m| m.llm_enhanced)
        .or_else(|| envelope_meta.as_ref().and_then(|m| m.llm_enhanced))
        .unwrap_or_else(|| {
            matches!(llm_status.as_deref(), Some("SUCCESS"))
                && llm_metrics
                    .as_ref()
                    .map(|m| m.succeeded > 0 && m.fallback_to_rules == 0)
                    .unwrap_or(false)
        });

    let cve_rag_used = file_meta
        .as_ref()
        .and_then(|m| m.cve_rag_used)
        .or_else(|| envelope_meta.as_ref().and_then(|m| m.cve_rag_used))
        .unwrap_or(false);

    AnalysisResult {
        security_issues,
        quality_issues: vec![],
        metadata: AnalysisMetadata {
            language: Some(lang),
            duration_ms,
            lines_of_code: 0,
            llm_enhanced,
            llm_status,
            llm_metrics,
            cve_rag_used,
            analyzer_version: Some("cloud".to_string()),
            suppressed_by_comments: 0,
            parse_failed: file_meta
                .as_ref()
                .and_then(|m| m.parse_failed)
                .unwrap_or(false),
            parse_error: file_meta.as_ref().and_then(|m| m.parse_error.clone()),
            stage_ms: None,
            taint_depth_truncations: file_meta
                .as_ref()
                .and_then(|m| m.taint_depth_truncations),
        },
        success: true,
        error: None,
    }
}

fn derive_llm_metrics_from_issues(issues: &[SecurityIssue]) -> Option<LlmMetrics> {
    if issues.is_empty() {
        return None;
    }
    let mut metrics = LlmMetrics::default();
    let mut saw = false;
    for issue in issues {
        let msg = issue.message.to_lowercase();
        let fallback = issue.tags.iter().any(|t| t == "llm-fallback")
            || msg.contains("llm enhancement unavailable");
        let success = issue.ml_enhanced == Some(true)
            || issue.tags.iter().any(|t| t == "llm-confirmed");
        if fallback {
            saw = true;
            metrics.attempted += 1;
            metrics.fallback_to_rules += 1;
            metrics.server_failures += 1;
            if metrics.primary_failure_category.is_none() {
                metrics.primary_failure_category = Some("SERVER_ERROR".into());
            }
        } else if success {
            saw = true;
            metrics.attempted += 1;
            metrics.succeeded += 1;
        }
    }
    if saw {
        Some(metrics)
    } else {
        None
    }
}

fn derive_llm_status(metrics: &LlmMetrics) -> String {
    if metrics.attempted == 0 {
        "SUCCESS".into()
    } else if metrics.succeeded == 0 && metrics.fallback_to_rules > 0 {
        "FAILED".into()
    } else if metrics.fallback_to_rules > 0 {
        "DEGRADED".into()
    } else {
        "SUCCESS".into()
    }
}

fn map_cloud_issue(issue: CloudIssue) -> SecurityIssue {
    let rule_id = issue
        .rule_id
        .clone()
        .or_else(|| issue.rule.as_ref().and_then(|r| r.id.clone()));

    let issue_type = issue
        .issue_type
        .or(issue.title)
        .or_else(|| issue.rule.as_ref().and_then(|r| r.name.clone()))
        .or_else(|| rule_id.clone())
        .unwrap_or_else(|| "Security Issue".to_string());

    let message = issue
        .message
        .or(issue.description)
        .unwrap_or_else(|| issue_type.clone());

    let severity = preserve_critical_secret_severity(
        parse_severity(issue.severity.as_deref()),
        rule_id.as_deref(),
    );

    let cwe_id = issue
        .cwe_id
        .or(issue.cwe)
        .or_else(|| issue.rule.as_ref().and_then(|r| r.cwe_id.clone()));

    let confidence = issue.confidence.map(confidence_percent);
    let ml_confidence = issue.ml_confidence.map(confidence_percent);

    let fix_suggestion = match (issue.fix.as_ref(), issue.recommendation.as_ref()) {
        // Prefer concrete pack / structural fix over prose recommendation.
        (Some(fix), _) if !fix.trim().is_empty() && !looks_like_prose_recommendation(fix) => {
            Some(fix.clone())
        }
        (Some(fix), Some(rec)) if fix.trim() == rec.trim() => Some(fix.clone()),
        (Some(_), Some(rec)) => Some(rec.clone()),
        (None, Some(rec)) => Some(rec.clone()),
        (Some(fix), None) => Some(fix.clone()),
        (None, None) => None,
    };

    let mut cve_ids = issue.cve_ids.unwrap_or_default();
    if cve_ids.is_empty() {
        cve_ids = issue.cve_references.unwrap_or_default();
    }

    let mut tags = vec!["cloud".to_string()];
    if let Some(api_tags) = issue.tags {
        for t in api_tags {
            let t = t.trim();
            if t.is_empty() {
                continue;
            }
            if !tags.iter().any(|x| x == t) {
                tags.push(t.to_string());
            }
        }
    }
    if let Some(ref rid) = rule_id {
        let rule_tag = format!("rule:{}", rid);
        if !tags.iter().any(|x| x == &rule_tag) {
            tags.push(rule_tag);
        }
    }
    if issue
        .fix
        .as_ref()
        .is_some_and(|f| !f.trim().is_empty() && !looks_like_prose_recommendation(f))
        && !tags.iter().any(|t| t == "pack-fix")
    {
        tags.push("pack-fix".to_string());
    }

    let ml_enhanced = issue.ml_enhanced;
    let message_l = message.to_lowercase();
    if (ml_enhanced == Some(false)
        || message_l.contains("llm enhancement unavailable")
        || message_l.contains("using rule-based detection"))
        && !tags.iter().any(|t| t == "llm-fallback")
    {
        tags.push("llm-fallback".to_string());
    }
    if ml_enhanced == Some(true) && !tags.iter().any(|t| t == "llm-confirmed") {
        tags.push("llm-confirmed".to_string());
    }

    SecurityIssue {
        issue_type,
        severity,
        line: issue.line.unwrap_or(1),
        column: issue.column,
        end_line: issue.end_line,
        message,
        // Never fall back to `pattern` — that is the rule regex, not source code.
        code_snippet: sanitize_code_snippet(issue.code_snippet),
        cvss_score: issue.cvss_score,
        cwe_id,
        cve_ids,
        confidence,
        ml_enhanced,
        ml_confidence,
        fix_suggestion,
        references: vec![],
        owasp_category: issue.owasp_category,
        rule_id,
        tags,
        detection_sources: issue.detection_sources.unwrap_or_default(),
        cost_impact: None,
        trace_lines: issue
            .data_flow
            .as_ref()
            .map(trace_sites_from_data_flow)
            .unwrap_or_default(),
        sanitizers: issue
            .data_flow
            .as_ref()
            .map(sanitizer_names_from_data_flow)
            .unwrap_or_default(),
    }
}

fn sanitizer_names_from_data_flow(flow: &serde_json::Value) -> Vec<String> {
    let Some(list) = flow.get("sanitizers").and_then(|value| value.as_array()) else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|item| {
            item.as_str()
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    item.get("name")
                        .and_then(|name| name.as_str())
                        .map(str::trim)
                        .filter(|name| !name.is_empty())
                        .map(str::to_string)
                })
        })
        .collect()
}

/// Lines from a taint flow that can make a finding eligible under
/// `--diff-report trace`. Sanitizer names on the flow have no location;
/// a sanitizer counts only when it is also a path node.
pub(crate) fn trace_sites_from_data_flow(flow: &serde_json::Value) -> Vec<crate::analyzer::types::TraceSite> {
    let mut out = Vec::new();
    push_flow_location(&mut out, flow.get("source").and_then(|s| s.get("location")));
    push_flow_location(&mut out, flow.get("sink").and_then(|s| s.get("location")));
    if let Some(path) = flow.get("path").and_then(|p| p.as_array()) {
        for node in path {
            push_flow_location(&mut out, node.get("location"));
        }
    }
    out
}

fn push_flow_location(out: &mut Vec<crate::analyzer::types::TraceSite>, location: Option<&serde_json::Value>) {
    let Some(location) = location else {
        return;
    };
    let Some(line) = location.get("line").and_then(|v| v.as_u64()) else {
        return;
    };
    if line == 0 || line > u32::MAX as u64 {
        return;
    }
    let file = location
        .get("file")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    out.push(crate::analyzer::types::TraceSite {
        line: line as u32,
        file,
    });
}

/// Drop snippets that are clearly rule regexes (common cloud pattern-engine gap).
pub(crate) fn sanitize_code_snippet(snippet: Option<String>) -> Option<String> {
    let s = snippet?.trim().to_string();
    if looks_like_regex_pattern(&s) {
        return None;
    }
    Some(s)
}

fn looks_like_prose_recommendation(text: &str) -> bool {
    let t = text.trim();
    if t.is_empty() {
        return true;
    }
    if t.starts_with("// Recommended")
        || t.starts_with("Use ")
        || t.starts_with("Never ")
        || t.starts_with("Prefer ")
        || t.starts_with("Avoid ")
        || t.starts_with("Always ")
    {
        return true;
    }
    if t.contains('=') || t.contains('(') || t.contains(';') || t.contains('{') {
        return false;
    }
    t.len() > 80
}

pub(crate) fn looks_like_regex_pattern(s: &str) -> bool {
    // Heuristics for Semgrep-style / JS regex rule bodies mistakenly returned as snippets.
    let escapes = s.matches('\\').count();
    (s.contains("(?:") || s.contains("(?="))
        || s.contains(r"\s+")
        || s.contains(r"\w+")
        || s.contains(r"\d+")
        || s.contains(r"[^")
        || (escapes >= 2 && (s.contains('+') || s.contains('*') || s.contains('?')))
        || (s.contains(r"\(") && s.contains(r"\)"))
}

/// Read ±`context` source lines around `line` (1-based) for terminal display.
pub fn snippet_from_file(path: &Path, line: u32, context: usize) -> Option<String> {
    let raw = path.to_string_lossy();
    let cleaned = raw.trim_start_matches(r"\\?\");
    let path = Path::new(cleaned);
    let content = std::fs::read_to_string(path).ok()?;
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return None;
    }
    let idx = (line.max(1) as usize).saturating_sub(1);
    if idx >= lines.len() {
        return None;
    }
    let start = idx.saturating_sub(context);
    let end = (idx + 1 + context).min(lines.len());
    let mut out = String::new();
    for (i, code) in lines[start..end].iter().enumerate() {
        let n = start + i + 1;
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&format!("{n} │ {code}"));
    }
    Some(out)
}

fn parse_severity(raw: Option<&str>) -> Severity {
    match raw.map(|s| s.to_lowercase()).as_deref() {
        Some("critical") => Severity::Critical,
        Some("high") | Some("error") => Severity::High,
        Some("medium") | Some("warning") => Severity::Medium,
        Some("low") | Some("info") | Some("note") => Severity::Low,
        _ => Severity::Medium,
    }
}

/// Secrets-pack rules whose pack severity is critical. Stage-1 used to emit
/// these as high (`aws-access-key-id` in particular), so `--fail-on critical`
/// let them through. The pack severity wins over that cap.
const CRITICAL_SECRET_RULES: &[&str] = &[
    "aws-access-key-id",
    "github-token",
    "slack-token",
    "stripe-secret-key",
    "private-key-block",
    "aws-secret-access-key",
    "connection-string-credentials",
];

fn preserve_critical_secret_severity(severity: Severity, rule_id: Option<&str>) -> Severity {
    let Some(id) = rule_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return severity;
    };
    let key = id.rsplit(['/', ':']).next().unwrap_or(id);
    if CRITICAL_SECRET_RULES
        .iter()
        .any(|rule| key.eq_ignore_ascii_case(rule))
    {
        return Severity::Critical;
    }
    severity
}

/// Map a cloud confidence to 0–100. Values in `0.0..=1.0` are fractions;
/// anything above `1.0` is already a percent. Both forms round, and percents
/// above 100 clamp before rounding so `99.9` becomes `100`.
fn confidence_percent(c: f64) -> u8 {
    let scaled = if c <= 1.0 { c * 100.0 } else { c.min(100.0) };
    scaled.round() as u8
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Read a response body up to `CLOUD_MAX_BODY_BYTES`. A declared Content-Length
/// over the cap fails before the body is buffered; a chunked body is stopped
/// as soon as the cap is crossed.
async fn read_capped_body(mut response: reqwest::Response) -> Result<String> {
    if let Some(len) = response.content_length() {
        if len > CLOUD_MAX_BODY_BYTES as u64 {
            anyhow::bail!(
                "cloud response Content-Length {len} exceeds the {CLOUD_MAX_BODY_BYTES} byte cap"
            );
        }
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("failed to read cloud response body")?
    {
        if buf.len().saturating_add(chunk.len()) > CLOUD_MAX_BODY_BYTES {
            anyhow::bail!(
                "cloud response body exceeds the {CLOUD_MAX_BODY_BYTES} byte cap"
            );
        }
        buf.extend_from_slice(&chunk);
    }
    decode_cloud_body(buf)
}

/// Reject invalid UTF-8. Lossy replacement would turn a corrupt payload into
/// JSON that can still parse, and a finding or `fixed_code` could then be
/// written into the user's source.
fn decode_cloud_body(buf: Vec<u8>) -> Result<String> {
    String::from_utf8(buf).context("cloud response was not valid UTF-8")
}

fn is_timeout_error(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause
            .downcast_ref::<reqwest::Error>()
            .map(|re| re.is_timeout())
            .unwrap_or(false)
    })
}

/// Prefer www so Authorization is not dropped on apex→www 307 redirects.

fn cloud_backoff_delay(attempt: u32) -> Duration {
    let exp = CLOUD_INITIAL_BACKOFF.as_millis() as u64 * 2u64.saturating_pow(attempt);
    Duration::from_millis(exp.min(CLOUD_MAX_BACKOFF.as_millis() as u64))
}


fn normalize_cloud_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let normalized = match trimmed {
        "https://jokalala.com" | "http://jokalala.com" | "jokalala.com" => {
            DEFAULT_CLOUD_API_URL.to_string()
        }
        other => other.to_string(),
    };
    let parsed = url::Url::parse(&normalized)
        .with_context(|| format!("JOKALALA_API_URL is not a valid URL: {normalized}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        anyhow::bail!("JOKALALA_API_URL must use http:// or https://");
    }
    if plaintext_http_to_remote_host(&normalized) {
        anyhow::bail!(
            "JOKALALA_API_URL must use https:// (http:// is allowed only for localhost)"
        );
    }
    Ok(normalized)
}

fn plaintext_http_to_remote_host(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    if !parsed.scheme().eq_ignore_ascii_case("http") {
        return false;
    }
    !matches!(
        parsed.host_str().map(|h| h.to_ascii_lowercase()).as_deref(),
        Some("localhost") | Some("127.0.0.1") | Some("::1")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_cloud_issue_fields() {
        let raw = r#"{
            "success": true,
            "data": {
                "securityIssues": [{
                    "type": "XSS",
                    "severity": "high",
                    "line": 12,
                    "description": "Unsanitized HTML",
                    "cweId": "CWE-79",
                    "confidence": 0.85
                }]
            }
        }"#;
        let envelope: CloudEnvelope = serde_json::from_str(raw).unwrap();
        let result = map_cloud_result(envelope.data.unwrap(), None, "typescript");
        assert_eq!(result.security_issues.len(), 1);
        let issue = &result.security_issues[0];
        assert_eq!(issue.issue_type, "XSS");
        assert_eq!(issue.severity, Severity::High);
        assert_eq!(issue.cwe_id.as_deref(), Some("CWE-79"));
        assert_eq!(issue.confidence, Some(85));
        assert_eq!(result.metadata.analyzer_version.as_deref(), Some("cloud"));
    }

    #[test]
    fn resolve_cloud_language_prefers_path_for_iac() {
        assert_eq!(
            resolve_cloud_language(None, "Dockerfile"),
            "dockerfile"
        );
        assert_eq!(
            resolve_cloud_language(None, "infra/main.tf"),
            "terraform"
        );
        assert_eq!(
            resolve_cloud_language(Some("javascript"), "Dockerfile"),
            "javascript"
        );
        assert_eq!(
            resolve_cloud_language(Some("unknown"), "docker-compose.yml"),
            "docker-compose"
        );
    }

    #[test]
    fn preserves_cvss_cve_owasp_rule_id() {
        let raw = r#"{
            "success": true,
            "data": {
                "securityIssues": [{
                    "type": "Hardcoded Secret",
                    "severity": "critical",
                    "line": 4,
                    "description": "secret in env",
                    "cweId": "CWE-798",
                    "cvssScore": 9.1,
                    "owaspCategory": "A07:2021",
                    "cveReferences": ["CVE-2021-0001"],
                    "ruleId": "pack:jokalala.secrets/aws-access-key-id",
                    "confidence": 0.9
                }]
            }
        }"#;
        let envelope: CloudEnvelope = serde_json::from_str(raw).unwrap();
        let result = map_cloud_result(envelope.data.unwrap(), None, "dockerfile");
        let issue = &result.security_issues[0];
        assert_eq!(issue.cvss_score, Some(9.1));
        assert_eq!(issue.cve_ids, vec!["CVE-2021-0001".to_string()]);
        assert_eq!(issue.owasp_category.as_deref(), Some("A07:2021"));
        assert_eq!(
            issue.rule_id.as_deref(),
            Some("pack:jokalala.secrets/aws-access-key-id")
        );
        assert_eq!(issue.severity, Severity::Critical);
    }

    #[test]
    fn stage1_keeps_critical_secret_rules_critical() {
        let raw = r#"{
            "success": true,
            "data": {
                "securityIssues": [
                    {
                        "type": "Hardcoded AWS Access Key ID",
                        "severity": "high",
                        "line": 5,
                        "description": "Possible hardcoded AWS Access Key ID",
                        "cweId": "CWE-798",
                        "ruleId": "pack:jokalala.secrets/aws-access-key-id"
                    },
                    {
                        "type": "Hardcoded API key assignment",
                        "severity": "high",
                        "line": 8,
                        "description": "generic key",
                        "ruleId": "generic-api-key-assignment"
                    }
                ]
            }
        }"#;
        let envelope: CloudEnvelope = serde_json::from_str(raw).unwrap();
        let result = map_cloud_result(envelope.data.unwrap(), None, "typescript");
        assert_eq!(result.security_issues[0].severity, Severity::Critical);
        assert_eq!(result.security_issues[1].severity, Severity::High);
    }

    #[test]
    fn falls_back_to_issues_alias() {
        let raw = r#"{
            "success": true,
            "data": {
                "issues": [{
                    "title": "SQL Injection",
                    "severity": "critical",
                    "line": 3,
                    "message": "concatenated query"
                }]
            }
        }"#;
        let envelope: CloudEnvelope = serde_json::from_str(raw).unwrap();
        let result = map_cloud_result(envelope.data.unwrap(), None, "python");
        assert_eq!(result.security_issues[0].issue_type, "SQL Injection");
        assert_eq!(result.security_issues[0].severity, Severity::Critical);
    }

    #[test]
    fn rejects_empty_or_non_jkl_api_key() {
        assert!(CloudApiClient::new("https://example.com", "").is_err());
        assert!(CloudApiClient::new("https://example.com", "   ").is_err());
        assert!(CloudApiClient::new("https://example.com", "sk-not-jokalala").is_err());
        assert!(CloudApiClient::new("https://example.com", "jkl_test_key_ok").is_ok());
    }

    #[test]
    fn normalizes_apex_to_www() {
        assert_eq!(
            normalize_cloud_base_url("https://jokalala.com").unwrap(),
            "https://www.jokalala.com"
        );
        assert_eq!(
            normalize_cloud_base_url("https://www.jokalala.com").unwrap(),
            "https://www.jokalala.com"
        );
        assert_eq!(
            normalize_cloud_base_url("http://localhost:3000").unwrap(),
            "http://localhost:3000"
        );
        assert_eq!(
            normalize_cloud_base_url("http://127.0.0.1:3000").unwrap(),
            "http://127.0.0.1:3000"
        );
        assert!(normalize_cloud_base_url("http://example.com").is_err());
        assert!(normalize_cloud_base_url("http://10.1.2.3:8443").is_err());
        let garbage = normalize_cloud_base_url("not a url").unwrap_err().to_string();
        assert!(garbage.contains("not a valid URL"));
        let file_url = normalize_cloud_base_url("file:///etc/passwd")
            .unwrap_err()
            .to_string();
        assert!(file_url.contains("http:// or https://"));
        assert!(!file_url.contains("passwd"));
    }

    #[test]
    fn rejects_invalid_utf8_instead_of_replacing_it() {
        let err = decode_cloud_body(vec![0xff, 0xfe]).unwrap_err().to_string();
        assert!(err.contains("UTF-8"));
        assert!(!err.contains('\u{FFFD}'));
        assert_eq!(decode_cloud_body("é".as_bytes().to_vec()).unwrap(), "é");
    }

    #[test]
    fn timeout_detection_ignores_the_word_in_a_plain_error() {
        let err = anyhow::anyhow!("operation timed out while reading the body");
        assert!(!is_timeout_error(&err));
        let wrapped = err.context("Failed to reach Jokalala cloud analyze API");
        assert!(!is_timeout_error(&wrapped));
    }

    #[test]
    fn confidence_percent_rounds_both_scales() {
        assert_eq!(confidence_percent(0.855), 86);
        assert_eq!(confidence_percent(0.999), 100);
        assert_eq!(confidence_percent(99.9), 100);
        assert_eq!(confidence_percent(99.4), 99);
        assert_eq!(confidence_percent(150.0), 100);
    }

    #[test]
    fn truncate_does_not_split_a_multibyte_character() {
        let s = "ééé";
        assert_eq!(truncate(s, 1), "…");
        assert_eq!(truncate(s, 2), "é…");
        assert_eq!(truncate("hi", 10), "hi");
        assert_eq!(truncate("🙂", 1), "…");
    }

    #[test]
    fn api_key_error_does_not_echo_the_key() {
        let err = CloudApiClient::new("https://example.com", "sk-secret-key-value")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("sk-secret"));
        assert!(err.contains("jkl_"));
    }

    #[test]
    fn rejects_regex_as_code_snippet() {
        let pat = r#"export\s+(?:async\s+)?function\s+(?:POST|PUT|DELETE|PATCH)\s*\("#;
        assert!(looks_like_regex_pattern(pat));
        assert!(sanitize_code_snippet(Some(pat.into())).is_none());
        assert!(sanitize_code_snippet(Some("const x = process.env.SECRET;".into())).is_some());
    }

    #[test]
    fn prefers_structural_fix_over_prose_recommendation() {
        let raw = r#"{
            "success": true,
            "data": {
                "securityIssues": [{
                    "type": "XSS Risk",
                    "severity": "high",
                    "line": 1,
                    "message": "innerHTML",
                    "fix": "el.textContent = raw",
                    "recommendation": "Use a safer DOM API",
                    "tags": ["pack-fix"],
                    "confidence": 0.9
                }]
            }
        }"#;
        let envelope: CloudEnvelope = serde_json::from_str(raw).unwrap();
        let result = map_cloud_result(envelope.data.unwrap(), None, "javascript");
        let issue = &result.security_issues[0];
        assert_eq!(issue.fix_suggestion.as_deref(), Some("el.textContent = raw"));
        assert!(issue.tags.iter().any(|t| t == "pack-fix"));
        assert_eq!(issue.confidence, Some(90));
    }

    #[test]
    fn tags_concrete_fix_as_pack_fix_when_missing() {
        let issue = CloudIssue {
            issue_type: Some("Weak Cryptography".into()),
            title: None,
            severity: Some("medium".into()),
            line: Some(1),
            column: None,
            end_line: None,
            message: Some("md5".into()),
            description: None,
            code_snippet: None,
            pattern: None,
            cwe_id: None,
            cwe: None,
            confidence: Some(88.0),
            ml_enhanced: None,
            ml_confidence: None,
            recommendation: Some("Use a stronger hash algorithm".into()),
            fix: Some("crypto.createHash('sha256')".into()),
            tags: None,
            cve_ids: None,
            cve_references: None,
            cvss_score: None,
            owasp_category: None,
            rule_id: None,
            rule: None,
            detection_sources: None,
            data_flow: None,
        };
        let mapped = map_cloud_issue(issue);
        assert_eq!(
            mapped.fix_suggestion.as_deref(),
            Some("crypto.createHash('sha256')")
        );
        assert!(mapped.tags.iter().any(|t| t == "pack-fix"));
        assert!(looks_like_prose_recommendation("Use parameterized queries"));
        assert!(!looks_like_prose_recommendation("el.textContent = x"));
    }
}
