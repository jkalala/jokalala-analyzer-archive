//! Resolves which analysis backend to use for a scan/fix run.

use super::client::AnalyzerClient;
use super::cloud::CloudApiClient;
use super::engine_spawn;
use anyhow::{bail, Result};
use std::path::Path;
use std::str::FromStr;

/// Explicit backend pin (R41 P0-01). When set, never silently substitute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    Local,
    Cloud,
    Offline,
}

impl FromStr for BackendKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(Self::Local),
            "cloud" => Ok(Self::Cloud),
            "offline" => Ok(Self::Offline),
            other => Err(format!(
                "unknown backend `{other}` (expected local|cloud|offline)"
            )),
        }
    }
}

impl BackendKind {
    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Cloud => "cloud",
            Self::Offline => "offline",
        }
    }
}

/// Preferred analysis backend for this invocation.
#[derive(Debug)]
pub enum AnalysisBackend {
    Cloud(CloudApiClient),
    Local(AnalyzerClient),
    Offline,
}

impl AnalysisBackend {
    /// Resolution order when no explicit `--backend` is set:
    /// 1. Forced offline (`--offline`)
    /// 2. Cloud API key → cloud only (never fall through while a key is present)
    /// 3. Healthy local analyzer (auto-spawn if needed)
    /// 4. Fail closed — refuse silent offline fallback (R41 P0-01)
    #[allow(dead_code)]
    pub async fn resolve(force_offline: bool) -> Result<(Self, &'static str)> {
        Self::resolve_with_config_key(force_offline, None, None).await
    }

    /// Same as [`resolve`], with config API key and optional explicit backend.
    pub async fn resolve_with_config_key(
        force_offline: bool,
        config_api_key: Option<&str>,
        explicit: Option<BackendKind>,
    ) -> Result<(Self, &'static str)> {
        if let Some(kind) = explicit {
            return Self::resolve_explicit(kind, config_api_key).await;
        }

        if force_offline {
            return Ok((Self::Offline, "offline (forced)"));
        }

        match resolve_cloud_api_key(config_api_key) {
            CloudKeySource::Present(key) => {
                return Self::cloud_from_key(&key);
            }
            CloudKeySource::Empty => {
                eprintln!(
                    "Warning: JOKALALA_API_KEY / apiKey is set but empty — ignoring cloud backend"
                );
            }
            CloudKeySource::Absent => {}
        }

        if let Some(local) = Self::try_local().await? {
            return Ok(local);
        }

        bail!(
            "no analysis backend available.\n\
             Start the local analyzer service, set JOKALALA_API_KEY for cloud, \
             or pass `--offline` / `--backend offline` for heuristics.\n\
             Silent offline fallback is disabled (R41 P0-01)."
        );
    }

    async fn resolve_explicit(
        kind: BackendKind,
        config_api_key: Option<&str>,
    ) -> Result<(Self, &'static str)> {
        match kind {
            BackendKind::Offline => Ok((Self::Offline, "offline (forced)")),
            BackendKind::Cloud => match resolve_cloud_api_key(config_api_key) {
                CloudKeySource::Present(key) => Self::cloud_from_key(&key),
                CloudKeySource::Empty | CloudKeySource::Absent => bail!(
                    "--backend cloud requires JOKALALA_API_KEY (or apiKey in config). \
                     Refusing to substitute local/offline."
                ),
            },
            BackendKind::Local => {
                if let Some(local) = Self::try_local().await? {
                    return Ok(local);
                }
                bail!(
                    "--backend local requires a healthy analyzer service. \
                     Refusing to substitute cloud/offline."
                );
            }
        }
    }

    fn cloud_from_key(key: &str) -> Result<(Self, &'static str)> {
        let base_url = std::env::var("JOKALALA_API_URL")
            .unwrap_or_else(|_| "https://www.jokalala.com".to_string());
        match CloudApiClient::new(&base_url, key) {
            Ok(cloud) => Ok((Self::Cloud(cloud), "cloud API")),
            Err(e) => bail!(
                "JOKALALA_API_KEY is set but cloud client init failed: {e}\n\
                 Fix the key (must start with jkl_) or unset it to use local/offline.\n\
                 Refusing to fall back to offline heuristics while a cloud key is configured."
            ),
        }
    }

    async fn try_local() -> Result<Option<(Self, &'static str)>> {
        match AnalyzerClient::from_env() {
            Ok(client) => {
                match client.health_check().await {
                    Ok(true) => return Ok(Some((Self::Local(client), "local analyzer service"))),
                    Ok(false) => {}
                    Err(e) => {
                        eprintln!("Warning: local analyzer health check failed ({e})");
                    }
                }
                match engine_spawn::ensure_local_engine(&client).await {
                    Ok(true) => {
                        return Ok(Some((
                            Self::Local(client),
                            "local analyzer (auto-started)",
                        )));
                    }
                    Ok(false) => {
                        eprintln!("Warning: local analyzer did not start");
                    }
                    Err(e) => {
                        eprintln!("Warning: failed to start local analyzer ({e})");
                    }
                }
                Ok(None)
            }
            Err(e) => {
                eprintln!("Warning: local analyzer client unavailable ({e})");
                Ok(None)
            }
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Cloud(_) => "cloud",
            Self::Local(_) => "local",
            Self::Offline => "offline",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CloudKeySource {
    Present(String),
    Empty,
    Absent,
}

/// Resolve cloud API key from env, config, then dotenv files (in that order).
fn resolve_cloud_api_key(config_api_key: Option<&str>) -> CloudKeySource {
    if let Ok(key) = std::env::var("JOKALALA_API_KEY") {
        return classify_key(&key);
    }
    if let Some(key) = config_api_key {
        let classified = classify_key(key);
        if !matches!(classified, CloudKeySource::Absent) {
            return classified;
        }
    }
    if let Some(key) = load_api_key_from_dotenv() {
        return classify_key(&key);
    }
    CloudKeySource::Absent
}

fn classify_key(raw: &str) -> CloudKeySource {
    let key = normalize_api_key(raw);
    if key.is_empty() {
        CloudKeySource::Empty
    } else {
        CloudKeySource::Present(key)
    }
}

/// Trim whitespace, BOM, and surrounding quotes (common when pasting into shells / .env).
pub fn normalize_api_key(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some(stripped) = s.strip_prefix('\u{feff}') {
        s = stripped.trim();
    }
    let s = s.trim_matches(|c| c == '"' || c == '\'');
    s.trim().to_string()
}

/// Read `JOKALALA_API_KEY` from `.env.local` / `.env`.
///
/// Inside a git work tree, walk from the working directory up to the work
/// tree root (at most 4 levels) so a package subdirectory still sees the
/// repo key. Stop at that root so a parent project's `.env` cannot force
/// cloud mode. Outside a work tree, read only the working directory.
/// The nearest file wins, so a cwd `.env` overrides a repo-root `.env.local`;
/// within one directory, `.env.local` wins over `.env`.
fn load_api_key_from_dotenv() -> Option<String> {
    let cwd = std::env::current_dir().ok()?;
    load_api_key_from_dotenv_in(&cwd)
}

fn load_api_key_from_dotenv_in(start: &Path) -> Option<String> {
    let mut dir = start.to_path_buf();
    let git_root = git_root_within(&dir, 4);
    for _ in 0..4 {
        if let Some((path, key)) = dotenv_key_in_dir(&dir) {
            eprintln!(
                "Using JOKALALA_API_KEY from {} (dotenv; selects cloud analysis)",
                path.display()
            );
            return Some(key);
        }
        let at_boundary = match &git_root {
            Some(root) => &dir == root,
            None => true,
        };
        if at_boundary || !dir.pop() {
            break;
        }
    }
    None
}

fn git_root_within(start: &Path, levels: usize) -> Option<std::path::PathBuf> {
    let mut probe = start.to_path_buf();
    for _ in 0..levels {
        if probe.join(".git").exists() {
            return Some(probe);
        }
        if !probe.pop() {
            break;
        }
    }
    None
}

fn dotenv_key_in_dir(dir: &Path) -> Option<(std::path::PathBuf, String)> {
    for name in [".env.local", ".env"] {
        let path = dir.join(name);
        if let Some(key) = read_dotenv_key(&path, "JOKALALA_API_KEY") {
            return Some((path, key));
        }
    }
    None
}

/// `export KEY=...` with spaces or tabs. A key named `exported...` is left intact.
fn strip_shell_export(line: &str) -> &str {
    let Some(rest) = line.strip_prefix("export") else {
        return line;
    };
    if rest.starts_with([' ', '\t']) {
        rest.trim_start_matches([' ', '\t'])
    } else {
        line
    }
}

fn read_dotenv_key(path: &Path, name: &str) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    let prefix = format!("{name}=");
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = strip_shell_export(line);
        if let Some(rest) = line.strip_prefix(&prefix) {
            let v = normalize_api_key(rest);
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_kind_parses() {
        assert_eq!("local".parse::<BackendKind>().unwrap(), BackendKind::Local);
        assert_eq!("CLOUD".parse::<BackendKind>().unwrap(), BackendKind::Cloud);
        assert_eq!(
            "offline".parse::<BackendKind>().unwrap(),
            BackendKind::Offline
        );
        assert!("auto".parse::<BackendKind>().is_err());
    }

    #[test]
    fn normalize_strips_quotes_and_bom() {
        assert_eq!(normalize_api_key("  jkl_abc  "), "jkl_abc");
        assert_eq!(normalize_api_key("\"jkl_abc\""), "jkl_abc");
        assert_eq!(normalize_api_key("'jkl_abc'"), "jkl_abc");
        assert_eq!(normalize_api_key("\u{feff}jkl_abc"), "jkl_abc");
    }

    #[test]
    fn classify_empty_vs_present() {
        assert_eq!(classify_key(""), CloudKeySource::Empty);
        assert_eq!(classify_key("   "), CloudKeySource::Empty);
        assert_eq!(
            classify_key("jkl_x"),
            CloudKeySource::Present("jkl_x".into())
        );
    }

    #[test]
    fn dotenv_reader_finds_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env.local");
        std::fs::write(&path, "JOKALALA_API_KEY=\"jkl_from_dotenv\"\n").unwrap();
        assert_eq!(
            read_dotenv_key(&path, "JOKALALA_API_KEY").as_deref(),
            Some("jkl_from_dotenv")
        );
    }

    #[test]
    fn dotenv_reader_accepts_export_with_flexible_whitespace() {
        let dir = tempfile::tempdir().unwrap();
        let tabbed = dir.path().join(".env");
        std::fs::write(&tabbed, "export\tJOKALALA_API_KEY=jkl_tab\n").unwrap();
        assert_eq!(
            read_dotenv_key(&tabbed, "JOKALALA_API_KEY").as_deref(),
            Some("jkl_tab")
        );
        let spaced = dir.path().join(".env.local");
        std::fs::write(&spaced, "export  JOKALALA_API_KEY=jkl_spaces\n").unwrap();
        assert_eq!(
            read_dotenv_key(&spaced, "JOKALALA_API_KEY").as_deref(),
            Some("jkl_spaces")
        );
        let not_export = dir.path().join("other.env");
        std::fs::write(
            &not_export,
            "exported_flag=1\nJOKALALA_API_KEY=jkl_real\n",
        )
        .unwrap();
        assert_eq!(
            read_dotenv_key(&not_export, "JOKALALA_API_KEY").as_deref(),
            Some("jkl_real")
        );
    }

    #[test]
    fn dotenv_walk_stops_at_git_root_and_cwd_outside_a_repo() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join(".env"), "JOKALALA_API_KEY=jkl_outside\n").unwrap();
        let repo = tmp.path().join("repo");
        let sub = repo.join("packages").join("app");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir(repo.join(".git")).unwrap();

        assert!(load_api_key_from_dotenv_in(&sub).is_none());

        std::fs::write(repo.join(".env.local"), "JOKALALA_API_KEY=jkl_repo\n").unwrap();
        assert_eq!(
            load_api_key_from_dotenv_in(&sub).as_deref(),
            Some("jkl_repo")
        );

        let loose = tempfile::tempdir().unwrap();
        std::fs::write(loose.path().join(".env"), "JOKALALA_API_KEY=jkl_parent\n").unwrap();
        let child = loose.path().join("child");
        std::fs::create_dir(&child).unwrap();
        assert!(load_api_key_from_dotenv_in(&child).is_none());
        std::fs::write(child.join(".env"), "JOKALALA_API_KEY=jkl_here\n").unwrap();
        assert_eq!(
            load_api_key_from_dotenv_in(&child).as_deref(),
            Some("jkl_here")
        );
    }

    #[test]
    fn dotenv_walk_stops_at_git_file_root() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join(".env.local"),
            "JOKALALA_API_KEY=jkl_outside\n",
        )
        .unwrap();
        let repo = tmp.path().join("worktree");
        let sub = repo.join("pkg");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(repo.join(".git"), "gitdir: /main/repo/.git/worktrees/wt\n").unwrap();

        assert!(load_api_key_from_dotenv_in(&sub).is_none());
    }

    #[test]
    fn dotenv_walk_nearest_file_wins() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let sub = repo.join("pkg");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir(repo.join(".git")).unwrap();
        std::fs::write(repo.join(".env.local"), "JOKALALA_API_KEY=jkl_repo\n").unwrap();
        std::fs::write(sub.join(".env"), "JOKALALA_API_KEY=jkl_nearest\n").unwrap();

        assert_eq!(
            load_api_key_from_dotenv_in(&sub).as_deref(),
            Some("jkl_nearest")
        );
    }
}
