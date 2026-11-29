//! Policy files read from the diff base, not from the candidate worktree.
//!
//! A pull-request author can edit `.jokalalarc`, the baseline, and
//! `jokalala-ignore` comments. When `--diff-base` is set, those inputs come
//! from that revision. A path the revision does not contain contributes no
//! suppression.

use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

use crate::baseline::{parse_baseline_fingerprints, LoadedBaseline};
use crate::diff_scope::is_safe_diff_base;

pub fn blob_text(rev: &str, repo_path: &str) -> Result<Option<String>> {
    if !is_safe_diff_base(rev) {
        bail!("refusing diff base `{rev}`");
    }
    if repo_path.is_empty()
        || repo_path.starts_with('-')
        || repo_path.starts_with('/')
        || repo_path.contains("..")
        || repo_path.contains(':')
    {
        bail!("refusing policy path `{repo_path}`");
    }
    let spec = format!("{rev}:{repo_path}");
    let out = Command::new("git")
        .args(["show", &spec])
        .output()
        .context("could not run git show")?;
    if out.status.success() {
        return Ok(Some(String::from_utf8_lossy(&out.stdout).into_owned()));
    }
    let err = String::from_utf8_lossy(&out.stderr);
    if err.contains("does not exist") || err.contains("but not in") || err.contains("exists on disk")
    {
        return Ok(None);
    }
    bail!("git show {spec} failed: {}", err.trim());
}

pub fn load_baseline_from_base(rev: &str, path: &Path) -> Result<LoadedBaseline> {
    let rel = repo_path(path)?;
    match blob_text(rev, &rel)? {
        Some(text) => Ok(parse_baseline_fingerprints(&text)),
        None => Ok(LoadedBaseline {
            fingerprints: Default::default(),
            malformed: false,
        }),
    }
}

pub fn base_sources_for<'a>(
    rev: &str,
    paths: impl Iterator<Item = &'a str>,
) -> Result<HashMap<String, String>> {
    let mut sources = HashMap::new();
    for path in paths {
        let Ok(rel) = repo_path(Path::new(path)) else {
            continue;
        };
        if let Some(text) = blob_text(rev, &rel)? {
            sources.insert(path.to_string(), text);
        }
    }
    Ok(sources)
}

pub fn repo_path(path: &Path) -> Result<String> {
    let raw = path.to_string_lossy().replace('\\', "/");
    let trimmed = raw.trim_start_matches("./");
    if trimmed.is_empty() {
        bail!("empty path");
    }
    if !trimmed.contains(':') && !trimmed.starts_with('/') {
        return Ok(trimmed.to_string());
    }
    let top = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .context("could not locate the git worktree")?;
    if !top.status.success() {
        bail!("path `{trimmed}` is outside a git worktree");
    }
    let root = String::from_utf8_lossy(&top.stdout)
        .trim()
        .replace('\\', "/");
    let root = root.trim_end_matches('/');
    let file = trimmed.trim_end_matches('/');
    let prefix_ok = file.len() > root.len()
        && file.as_bytes()[..root.len()].eq_ignore_ascii_case(root.as_bytes());
    if !prefix_ok || file.as_bytes().get(root.len()) != Some(&b'/') {
        bail!("path `{trimmed}` is outside the git worktree");
    }
    Ok(file[root.len() + 1..].to_string())
}
