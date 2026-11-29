//! Opt-in anonymous telemetry (no source code).
//!
//! Enable with `JOKALALA_TELEMETRY=1`. Posts a tiny JSON event to
//! `JOKALALA_TELEMETRY_URL` (default https://jokalala.com/api/cli/telemetry).

use crate::analyzer::verify_fix::VerifyCounters;
use serde::Serialize;
use std::time::Duration;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TelemetryEvent {
    event: String,
    version: String,
    os: String,
    arch: String,
    command: String,
    exit_ok: bool,
    backend: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FixVerifyTelemetry {
    event: String,
    version: String,
    os: String,
    arch: String,
    applied: u32,
    cleared: u32,
    partial: u32,
    regressed: u32,
    verify_error: u32,
    pack_cleared: u32,
    heuristic_cleared: u32,
    llm_cleared: u32,
}

/// Fire-and-forget telemetry. Never fails the CLI.
pub async fn maybe_send(command: &str, exit_ok: bool, backend: Option<&str>) {
    if std::env::var("JOKALALA_TELEMETRY").as_deref() != Ok("1") {
        return;
    }

    let url = std::env::var("JOKALALA_TELEMETRY_URL").unwrap_or_else(|_| {
        "https://jokalala.com/api/cli/telemetry".to_string()
    });

    let event = TelemetryEvent {
        event: "cli_command".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        command: command.into(),
        exit_ok,
        backend: backend.map(|s| s.to_string()),
    };

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
    {
        Ok(c) => c,
        Err(_) => return,
    };

    let _ = client.post(&url).json(&event).send().await;
}

/// Opt-in fix verify KPI summary (counts only — no paths or snippets).
pub async fn maybe_send_fix_verify(counters: &VerifyCounters) {
    if std::env::var("JOKALALA_TELEMETRY").as_deref() != Ok("1") {
        return;
    }
    if counters.applied == 0 {
        return;
    }

    let url = std::env::var("JOKALALA_TELEMETRY_URL").unwrap_or_else(|_| {
        "https://jokalala.com/api/cli/telemetry".to_string()
    });

    let event = FixVerifyTelemetry {
        event: "fix_verify_summary".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        applied: counters.applied,
        cleared: counters.cleared,
        partial: counters.partial,
        regressed: counters.regressed,
        verify_error: counters.verify_error,
        pack_cleared: counters.pack_cleared,
        heuristic_cleared: counters.heuristic_cleared,
        llm_cleared: counters.llm_cleared,
    };

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
    {
        Ok(c) => c,
        Err(_) => return,
    };

    let _ = client.post(&url).json(&event).send().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fix_verify_telemetry_is_counts_only() {
        let event = FixVerifyTelemetry {
            event: "fix_verify_summary".into(),
            version: "0.0.0-test".into(),
            os: "test".into(),
            arch: "test".into(),
            applied: 1,
            cleared: 1,
            partial: 0,
            regressed: 0,
            verify_error: 0,
            pack_cleared: 0,
            heuristic_cleared: 1,
            llm_cleared: 0,
        };
        let json = serde_json::to_value(&event).unwrap();
        let keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let allowed = [
            "event",
            "version",
            "os",
            "arch",
            "applied",
            "cleared",
            "partial",
            "regressed",
            "verifyError",
            "packCleared",
            "heuristicCleared",
            "llmCleared",
        ];
        for key in &keys {
            assert!(
                allowed.contains(key),
                "telemetry gained an unexpected field `{key}`"
            );
        }
        let text = serde_json::to_string(&event).unwrap();
        assert!(!text.contains("snippet"));
        assert!(!text.contains("file"));
        assert!(!text.contains("path"));
    }
}
