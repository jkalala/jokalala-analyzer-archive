//! Execution provenance for research reproducibility (R41 P0-02).

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

/// Fixed provenance block attached to SARIF / run-meta.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProvenance {
    pub schema_version: &'static str,
    pub git_commit: Option<String>,
    pub git_dirty: bool,
    /// `git rev-parse HEAD` at compile time. Empty when git was unavailable.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub compiled_git_commit: String,
    /// `true`, `false`, or `unknown` from `git status --porcelain` at compile time.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub compiled_git_dirty: String,
    pub cli_version: String,
    pub cli_binary_sha256: Option<String>,
    pub analyzer_package: String,
    pub policy_packs: Vec<String>,
    pub backend: String,
    pub backend_label: String,
    pub backend_fallback: bool,
    pub argv: Vec<String>,
    pub profile: Option<String>,
    pub host: HostSummary,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostSummary {
    pub os: String,
    pub arch: String,
}

impl ScanProvenance {
    pub fn collect(
        backend: &str,
        backend_label: &str,
        backend_fallback: bool,
        profile: Option<&str>,
        policy_packs: &[String],
    ) -> Self {
        let (git_commit, git_dirty) = git_state();
        let version = env!("CARGO_PKG_VERSION").to_string();
        Self {
            schema_version: "jokalala-provenance-1",
            git_commit,
            git_dirty,
            compiled_git_commit: option_env!("GIT_COMMIT").unwrap_or("").to_string(),
            compiled_git_dirty: option_env!("GIT_DIRTY").unwrap_or("").to_string(),
            cli_version: version.clone(),
            cli_binary_sha256: current_exe_sha256(),
            analyzer_package: format!("jokalala-cli@{version}"),
            policy_packs: policy_packs.to_vec(),
            backend: backend.to_string(),
            backend_label: backend_label.to_string(),
            backend_fallback,
            argv: std::env::args().collect(),
            profile: profile.map(|s| s.to_string()),
            host: HostSummary {
                os: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
            },
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or_else(|_| serde_json::json!({}))
    }
}

fn git_state() -> (Option<String>, bool) {
    let commit = run_git(&["rev-parse", "HEAD"]);
    let dirty = run_git(&["status", "--porcelain"])
        .map(|out| !out.trim().is_empty())
        .unwrap_or(false);
    (commit, dirty)
}

fn run_git(args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("git")
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn current_exe_sha256() -> Option<String> {
    let path = std::env::current_exe().ok()?;
    hash_file(&path)
}

fn hash_file(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let digest = Sha256::digest(&bytes);
    Some(format!("{digest:x}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provenance_json_has_schema() {
        let p = ScanProvenance::collect(
            "offline",
            "offline (forced)",
            false,
            Some("pr"),
            &["jokalala.pro.baseline".into()],
        );
        let v = p.to_json();
        assert_eq!(v["schemaVersion"], "jokalala-provenance-1");
        assert_eq!(v["backend"], "offline");
        assert_eq!(v["cliVersion"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["policyPacks"][0], "jokalala.pro.baseline");
        assert_eq!(v["backendFallback"], false);
        let compiled = v["compiledGitCommit"].as_str().unwrap_or("");
        assert!(
            compiled.len() == 40 || compiled == "unknown",
            "compiled commit stamp was {compiled}"
        );
    }
}
