//! Lightweight plugin / rule-pack listing and discovery.

use crate::config::{resolve_local_pack_path, Config, RulePackConfig};
use crate::theme;
use crate::ui;
use anyhow::Result;
use clap::{Args, Subcommand};
use colored::Colorize;
use std::path::{Path, PathBuf};

#[derive(Args, Debug)]
pub struct PluginsArgs {
    #[command(subcommand)]
    pub command: Option<PluginsCommand>,
}

#[derive(Subcommand, Debug)]
pub enum PluginsCommand {
    /// List configured and discovered rule packs
    List {
        /// Configuration file path
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

/// Execute plugins command (defaults to list).
pub async fn execute(args: PluginsArgs, _verbose: bool) -> Result<()> {
    match args.command.unwrap_or(PluginsCommand::List { config: None }) {
        PluginsCommand::List { config } => list_plugins(config.as_deref()).await,
    }
}

async fn list_plugins(config_path: Option<&Path>) -> Result<()> {
    ui::print_header_panel(
        "Jokalala Plugins",
        &format!("v{} · rule packs", env!("CARGO_PKG_VERSION")),
    );

    let mut config = Config::load(config_path)?;
    let discovered = discover_local_packs(config.config_dir.as_deref());
    if !discovered.is_empty() {
        println!(
            "  {} Discovered {} pack(s) under .jokalala/packs/",
            "✓".green(),
            discovered.len()
        );
    }
    merge_discovered_packs(&mut config);

    let packs = config.resolve_rule_packs(None);
    if packs.is_empty() {
        theme::warning("No rule packs configured");
        theme::hint("add rulePacks to .jokalalarc.json or drop JSON into .jokalala/packs/");
        return Ok(());
    }

    ui::print_section_header(&format!("Rule packs ({})", packs.len()));
    for pack in &packs {
        let loc = pack
            .path
            .as_deref()
            .map(|p| format!("local: {p}"))
            .unwrap_or_else(|| "builtin / cloud".into());
        println!(
            "  {} {}  {}",
            theme::dim("│"),
            theme::accent_bold(&pack.id),
            theme::dim(&loc)
        );
        if let Some(ref ver) = pack.version {
            println!("  {}    {}", theme::dim("│"), theme::dim(&format!("version: {ver}")));
        }
    }
    println!("  {}", theme::dim("└─────────────────────────────────────────"));

    let lines = vec![
        "Add a local pack:".into(),
        "  { \"id\": \"acme.rules\", \"path\": \".jokalala/packs/acme.json\" }".into(),
        "Or drop JSON files into .jokalala/packs/".into(),
    ];
    ui::print_summary_panel("How to add plugins", &lines);
    Ok(())
}

/// Discover `*.json` rule packs under `.jokalala/packs/` (cwd or config dir).
pub fn discover_local_packs(config_dir: Option<&Path>) -> Vec<RulePackConfig> {
    let mut roots = Vec::new();
    if let Some(dir) = config_dir {
        roots.push(dir.join(".jokalala").join("packs"));
        roots.push(dir.join("packs"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd.join(".jokalala").join("packs"));
    }

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for root in roots {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let id = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("custom")
                .to_string();
            let id = format!("local.{id}");
            if !seen.insert(id.clone()) {
                continue;
            }
            let Some(stored) = stored_pack_path(&path, config_dir) else {
                continue;
            };
            out.push(RulePackConfig {
                id,
                version: None,
                path: Some(stored),
            });
        }
    }
    out
}

/// Path stored on a discovered pack. Prefer a forward-slash path relative to
/// the config directory, and only keep it when it resolves to this file.
/// `config_dir/packs/` and `config_dir/.jokalala/packs/` are both discovery
/// roots, so both relatives are tried.
fn stored_pack_path(path: &Path, config_dir: Option<&Path>) -> Option<String> {
    let found = path.canonicalize().ok()?;
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        for candidate in [
            format!(".jokalala/packs/{name}"),
            format!("packs/{name}"),
        ] {
            if let Ok(resolved) = resolve_local_pack_path(&candidate, config_dir) {
                if PathBuf::from(&resolved).canonicalize().ok().as_ref() == Some(&found) {
                    return Some(candidate);
                }
            }
        }
    }
    let absolute = path.to_string_lossy().replace('\\', "/");
    resolve_local_pack_path(&absolute, config_dir)
        .ok()
        .map(|_| absolute)
}

/// Merge discovered local packs into a config (used by scan/init).
pub fn merge_discovered_packs(config: &mut Config) {
    for pack in discover_local_packs(config.config_dir.as_deref()) {
        if !config.rule_packs.iter().any(|p| {
            p.id == pack.id || (p.path.is_some() && p.path == pack.path)
        }) {
            config.rule_packs.push(pack);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};
    use tempfile::tempdir;

    #[test]
    fn discovers_json_packs() {
        let dir = tempdir().unwrap();
        let packs = dir.path().join(".jokalala").join("packs");
        fs::create_dir_all(&packs).unwrap();
        fs::write(packs.join("acme.json"), "{\"id\":\"acme\"}").unwrap();

        let _guard = CwdGuard::new(dir.path());
        let found = discover_local_packs(Some(dir.path()));

        let pack = found.iter().find(|p| p.id == "local.acme");
        assert!(
            pack.is_some(),
            "expected acme pack, got {found:?}"
        );
        assert_eq!(
            pack.unwrap().path.as_deref(),
            Some(".jokalala/packs/acme.json")
        );
    }

    #[test]
    fn discovers_a_pack_beside_the_config_dir() {
        let dir = tempdir().unwrap();
        let packs = dir.path().join("packs");
        fs::create_dir_all(&packs).unwrap();
        fs::write(packs.join("acme.json"), "{\"id\":\"acme\"}").unwrap();

        let _guard = CwdGuard::new(dir.path());
        let found = discover_local_packs(Some(dir.path()));

        let pack = found.iter().find(|p| p.id == "local.acme");
        assert!(pack.is_some(), "expected acme pack, got {found:?}");
        assert_eq!(pack.unwrap().path.as_deref(), Some("packs/acme.json"));
    }

    struct CwdGuard {
        prev: Option<PathBuf>,
    }

    impl CwdGuard {
        fn new(dir: &Path) -> Self {
            let prev = std::env::current_dir().ok();
            std::env::set_current_dir(dir).unwrap();
            Self { prev }
        }
    }

    impl Drop for CwdGuard {
        fn drop(&mut self) {
            if let Some(ref prev) = self.prev {
                let _ = std::env::set_current_dir(prev);
            }
        }
    }
}
