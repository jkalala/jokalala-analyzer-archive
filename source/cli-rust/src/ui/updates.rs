//! Optional update notification (opt-in, never blocks the CLI).
//!
//! Enable with `JOKALALA_CHECK_UPDATES=1`. Compares the running version to the
//! latest GitHub release tag for `jkalala/jokalala` (best-effort).

use crate::theme;
use std::time::Duration;

/// Fire-and-forget update check. Never fails the CLI.
pub async fn maybe_check() {
    if std::env::var("JOKALALA_CHECK_UPDATES").as_deref() != Ok("1") {
        return;
    }
    if let Some(latest) = fetch_latest_version().await {
        if is_newer(&latest, env!("CARGO_PKG_VERSION")) {
            eprintln!();
            theme::info(&format!(
                "update available: v{latest} (you have v{})",
                env!("CARGO_PKG_VERSION")
            ));
            theme::hint("npm: npm i -g jokalala-cli@latest");
            theme::hint("or see https://github.com/jkalala/jokalala/releases");
        }
    }
}

async fn fetch_latest_version() -> Option<String> {
    let url = std::env::var("JOKALALA_RELEASES_URL").unwrap_or_else(|_| {
        "https://api.github.com/repos/jkalala/jokalala/releases/latest".into()
    });

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .user_agent(format!("jokalala-cli/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .ok()?;

    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: serde_json::Value = resp.json().await.ok()?;
    let tag = body.get("tag_name")?.as_str()?;
    Some(tag.trim_start_matches('v').to_string())
}

/// Semver-ish compare: returns true if `latest` is greater than `current`.
pub fn is_newer(latest: &str, current: &str) -> bool {
    let parse = |s: &str| -> Vec<u64> {
        s.trim_start_matches('v')
            .split('.')
            .filter_map(|p| p.chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().ok())
            .collect()
    };
    let a = parse(latest);
    let b = parse(current);
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_newer_patch() {
        assert!(is_newer("0.1.1", "0.1.0"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.0.9", "0.1.0"));
        assert!(is_newer("v1.0.0", "0.9.9"));
    }
}
