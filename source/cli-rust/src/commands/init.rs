//! Init command - Initialize Jokalala configuration file
//!
//! Creates a configuration file with defaults or an interactive wizard.

use crate::config::{
    AnalyzerConfig, CveConfig, Config, GithubConfig, LlmConfig, PerformanceConfig, RagConfig,
    RulePackConfig, SecurityConfig,
};
use crate::theme;
use crate::ui;
use anyhow::{Context, Result};
use clap::Args;
use colored::Colorize;
use dialoguer::{theme::ColorfulTheme, Confirm, Input, MultiSelect, Select};
use std::path::{Path, PathBuf};

/// Arguments for the init command
#[derive(Args, Debug)]
pub struct InitArgs {
    /// Configuration file format: json, toml
    #[arg(short, long, default_value = "json")]
    pub format: String,

    /// Output file path
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Use interactive mode to configure options
    #[arg(short, long)]
    pub interactive: bool,

    /// Overwrite existing configuration file
    #[arg(long)]
    pub force: bool,
}

/// Execute the init command
pub async fn execute(args: InitArgs, verbose: bool) -> Result<()> {
    ui::print_header_panel(
        "Jokalala Configuration Wizard",
        &format!("v{} · project setup", env!("CARGO_PKG_VERSION")),
    );

    let detected = detect_project_signals();
    if !detected.is_empty() {
        println!(
            "  {} Detected: {}",
            "✓".green(),
            theme::dim(&detected.join(", "))
        );
        println!();
    }

    let config_file = args.output.clone().unwrap_or_else(|| match args.format.as_str() {
        "toml" => PathBuf::from("jokalala.config.toml"),
        _ => PathBuf::from(".jokalalarc.json"),
    });

    if config_file.exists() && !args.force {
        let overwrite = Confirm::with_theme(&ColorfulTheme::default())
            .with_prompt(format!(
                "Configuration file {} already exists. Overwrite?",
                config_file.display()
            ))
            .default(false)
            .interact()?;

        if !overwrite {
            theme::warning("Configuration unchanged.");
            return Ok(());
        }
    }

    let config = if args.interactive {
        create_interactive_config(&detected).await?
    } else {
        create_default_config(&detected)
    };

    let content = match args.format.as_str() {
        "toml" => toml::to_string_pretty(&config).context("Failed to serialize config to TOML")?,
        _ => serde_json::to_string_pretty(&config).context("Failed to serialize config to JSON")?,
    };

    // Preview before write in interactive mode
    if args.interactive {
        println!();
        ui::print_section_header("Configuration Preview");
        for line in content.lines().take(24) {
            println!("  {} {}", theme::dim("│"), theme::dim(line));
        }
        if content.lines().count() > 24 {
            println!("  {} {}", theme::dim("│"), theme::dim("…"));
        }
        println!("  {}", theme::dim("└─────────────────────────────────────────"));

        let confirm = Confirm::with_theme(&ColorfulTheme::default())
            .with_prompt(format!("Save to {}?", config_file.display()))
            .default(true)
            .interact()?;
        if !confirm {
            theme::warning("Configuration not saved.");
            return Ok(());
        }
    }

    tokio::fs::write(&config_file, &content)
        .await
        .context("Failed to write configuration file")?;

    if args.interactive {
        maybe_gitignore_jokalala().await;
    }

    println!();
    theme::success(&format!("Created {}", config_file.display()));

    if verbose && !args.interactive {
        println!();
        println!("{}", "Configuration:".bold());
        println!("{}", content.dimmed());
    }

    let has_key = std::env::var("JOKALALA_API_KEY").is_ok();
    let mut next = vec![
        format!("1. Run your first scan:  jokalala scan"),
        format!("2. Interactive fixes:    jokalala fix"),
        format!("3. CI annotations:       jokalala pr --annotations --markdown"),
    ];
    if !has_key {
        next.push("4. Set API key:          export JOKALALA_API_KEY=jkl_…".into());
    }
    ui::print_summary_panel("Next Steps", &next);
    println!();
    println!("  {} Jokalala is ready — run `jokalala scan` to begin.", "🎉");

    Ok(())
}

/// Detect common project markers for smarter defaults.
pub fn detect_project_signals() -> Vec<String> {
    let mut found = Vec::new();
    let checks = [
        ("package.json", "Node.js"),
        ("tsconfig.json", "TypeScript"),
        ("Cargo.toml", "Rust"),
        ("go.mod", "Go"),
        ("pyproject.toml", "Python"),
        ("requirements.txt", "Python"),
        ("pom.xml", "Java"),
        ("build.gradle", "Java/Kotlin"),
        (".gitignore", ".gitignore"),
    ];
    for (file, label) in checks {
        if Path::new(file).exists() {
            found.push(format!("{file} ({label})"));
        }
    }
    found
}

fn default_files_for_signals(signals: &[String]) -> Vec<String> {
    let joined = signals.join(" ").to_lowercase();
    let mut files = Vec::new();
    if joined.contains("typescript") || joined.contains("node") {
        files.extend([
            "src/**/*.ts".into(),
            "src/**/*.tsx".into(),
            "src/**/*.js".into(),
            "lib/**/*.ts".into(),
            "app/**/*.ts".into(),
        ]);
    }
    if joined.contains("python") {
        files.push("**/*.py".into());
    }
    if joined.contains("rust") {
        files.push("src/**/*.rs".into());
    }
    if joined.contains("go") {
        files.push("**/*.go".into());
    }
    if joined.contains("java") {
        files.push("src/**/*.java".into());
    }
    if files.is_empty() {
        files = vec![
            "src/**/*.ts".into(),
            "src/**/*.js".into(),
            "src/**/*.py".into(),
            "src/**/*.java".into(),
            "src/**/*.go".into(),
            "src/**/*.rs".into(),
            "lib/**/*.ts".into(),
            "lib/**/*.js".into(),
        ];
    }
    files
}

fn create_default_config(signals: &[String]) -> Config {
    Config {
        files: default_files_for_signals(signals),
        exclude: Config::default().exclude,
        analyzer: AnalyzerConfig {
            performance: PerformanceConfig {
                parallel_analysis: true,
                max_concurrent_analyses: 4,
                timeout_ms: 30000,
            },
            security: SecurityConfig {
                enable_taint_analysis: true,
                enable_data_flow_analysis: true,
                max_taint_depth: 10,
            },
        },
        rule_packs: default_rule_packs(),
        policy_packs: vec![],
        llm: LlmConfig {
            enabled: true,
            provider: "openai".to_string(),
            model: "gpt-4".to_string(),
            endpoint: None,
            temperature: 0.1,
            max_tokens: 2000,
        },
        cve: CveConfig {
            enabled: true,
            top_k: 5,
            similarity_threshold: 0.7,
        },
        rag: RagConfig::default(),
        github: GithubConfig {
            enabled: false,
            auto_create_pr: false,
            token: None,
        },
        api_key: None,
        config_dir: None,
    }
}

fn default_rule_packs() -> Vec<RulePackConfig> {
    vec![
        RulePackConfig {
            id: "jokalala.javascript".into(),
            version: None,
            path: None,
        },
        RulePackConfig {
            id: "jokalala.ai-code".into(),
            version: None,
            path: None,
        },
        RulePackConfig {
            id: "jokalala.python".into(),
            version: None,
            path: None,
        },
        RulePackConfig {
            id: "jokalala.java".into(),
            version: None,
            path: None,
        },
        RulePackConfig {
            id: "jokalala.secrets".into(),
            version: None,
            path: None,
        },
    ]
}

async fn create_interactive_config(signals: &[String]) -> Result<Config> {
    println!("  {}", theme::dim("Let's configure Jokalala for your project"));
    println!();

    let profiles = vec![
        "Strict      (All issues — may include false positives)",
        "Balanced    (Recommended: high-confidence findings)",
        "Relaxed     (Critical/High only — minimal noise)",
    ];
    let profile = Select::with_theme(&ColorfulTheme::default())
        .with_prompt("Security scanning level")
        .items(&profiles)
        .default(1)
        .interact()?;

    let defaults = default_files_for_signals(signals);
    let mut pattern_items = defaults;
    for extra in [
        "src/**/*.ts",
        "src/**/*.tsx",
        "src/**/*.js",
        "lib/**/*.ts",
        "app/**/*.ts",
        "**/*.py",
        "**/*.go",
        "src/**/*.rs",
        "src/**/*.java",
    ] {
        if !pattern_items.iter().any(|x| x == extra) {
            pattern_items.push(extra.into());
        }
    }

    let defaults_idx: Vec<bool> = pattern_items
        .iter()
        .enumerate()
        .map(|(i, _)| i < 4.min(pattern_items.len()))
        .collect();

    let selected_patterns = MultiSelect::with_theme(&ColorfulTheme::default())
        .with_prompt("Select file patterns to scan")
        .items(&pattern_items)
        .defaults(&defaults_idx)
        .interact()?;

    let mut files: Vec<String> = selected_patterns
        .iter()
        .map(|&i| pattern_items[i].clone())
        .collect();

    let custom_pattern: String = Input::with_theme(&ColorfulTheme::default())
        .with_prompt("Add custom file pattern (or press Enter to skip)")
        .allow_empty(true)
        .interact_text()?;
    if !custom_pattern.is_empty() {
        files.push(custom_pattern);
    }

    println!();

    let default_excludes = [
        "**/node_modules/**",
        "**/vendor/**",
        "**/dist/**",
        "**/build/**",
        "**/out/**",
        "**/target/**",
        "**/coverage/**",
        "**/.next/**",
        "**/.git/**",
        "**/*.min.js",
        "**/*.bundle.js",
        "**/*.generated.*",
        "**/*.test.*",
        "**/*.spec.*",
        "**/__tests__/**",
    ];

    let selected_excludes = MultiSelect::with_theme(&ColorfulTheme::default())
        .with_prompt("Select patterns to exclude")
        .items(&default_excludes)
        .defaults(&[
            true, true, true, true, true, true, true, true, true, true, true, true, true, true,
            false,
        ])
        .interact()?;

    let mut exclude: Vec<String> = selected_excludes
        .iter()
        .map(|&i| default_excludes[i].to_string())
        .collect();

    if Path::new(".gitignore").exists() {
        let import_gi = Confirm::with_theme(&ColorfulTheme::default())
            .with_prompt("Import additional patterns from .gitignore?")
            .default(true)
            .interact()?;
        if import_gi {
            if let Ok(gi) = tokio::fs::read_to_string(".gitignore").await {
                let extra = parse_gitignore_patterns(&gi);
                let n = extra.len();
                for p in extra {
                    if !exclude.contains(&p) {
                        exclude.push(p);
                    }
                }
                if n > 0 {
                    println!(
                        "  {} Imported {} pattern(s) from .gitignore",
                        "✓".green(),
                        n
                    );
                }
            }
        }
    }

    println!();

    let feature_items = [
        "LLM-enhanced analysis (requires API key)",
        "CVE database lookup",
        "Taint / data-flow analysis",
        "GitHub PR integration",
    ];
    let feature_sel = MultiSelect::with_theme(&ColorfulTheme::default())
        .with_prompt("Analysis features to enable")
        .items(&feature_items)
        .defaults(&[true, true, true, false])
        .interact()?;

    let enable_llm = feature_sel.contains(&0);
    let enable_cve = feature_sel.contains(&1);
    let enable_taint = feature_sel.contains(&2);
    let enable_github = feature_sel.contains(&3);

    let llm_provider;
    let llm_model;
    if enable_llm {
        let providers = vec!["openai", "deepseek", "anthropic"];
        let selection = Select::with_theme(&ColorfulTheme::default())
            .with_prompt("Select LLM provider")
            .items(&providers)
            .default(0)
            .interact()?;
        llm_provider = providers[selection].to_string();
        let default_model = match llm_provider.as_str() {
            "openai" => "gpt-4",
            "deepseek" => "deepseek-chat",
            "anthropic" => "claude-3-opus",
            _ => "gpt-4",
        };
        llm_model = Input::with_theme(&ColorfulTheme::default())
            .with_prompt("LLM model")
            .default(default_model.to_string())
            .interact_text()?;

        if std::env::var("JOKALALA_API_KEY").is_err() {
            println!();
            theme::warning("No JOKALALA_API_KEY found in environment");
            theme::hint("export JOKALALA_API_KEY=jkl_your_key");
            theme::hint("or visit https://jokalala.com/signup");
        }
    } else {
        llm_provider = "openai".into();
        llm_model = "gpt-4".into();
    }

    let auto_create_pr = if enable_github {
        Confirm::with_theme(&ColorfulTheme::default())
            .with_prompt("Automatically create PRs for fixes?")
            .default(false)
            .interact()?
    } else {
        false
    };

    let concurrency: u32 = match profile {
        0 => 4,
        1 => 4,
        _ => 2,
    };

    // Profile currently influences concurrency / messaging; severity floor is CLI-side.
    let _ = profile;

    Ok(Config {
        files,
        exclude,
        analyzer: AnalyzerConfig {
            performance: PerformanceConfig {
                parallel_analysis: true,
                max_concurrent_analyses: concurrency,
                timeout_ms: 30000,
            },
            security: SecurityConfig {
                enable_taint_analysis: enable_taint,
                enable_data_flow_analysis: enable_taint,
                max_taint_depth: 10,
            },
        },
        rule_packs: default_rule_packs(),
        policy_packs: vec![],
        llm: LlmConfig {
            enabled: enable_llm,
            provider: llm_provider,
            model: llm_model,
            endpoint: None,
            temperature: 0.1,
            max_tokens: 2000,
        },
        cve: CveConfig {
            enabled: enable_cve,
            top_k: 5,
            similarity_threshold: 0.7,
        },
        rag: RagConfig::default(),
        github: GithubConfig {
            enabled: enable_github,
            auto_create_pr,
            token: None,
        },
        api_key: None,
        config_dir: None,
    })
}

/// Parse simple .gitignore lines into glob-ish exclude patterns.
pub fn parse_gitignore_patterns(content: &str) -> Vec<String> {
    content
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| !l.starts_with('!')) // skip negations
        .map(|l| {
            let t = l.trim_start_matches('/');
            if t.contains('*') || t.contains('?') {
                if t.starts_with("**/") {
                    t.to_string()
                } else {
                    format!("**/{t}")
                }
            } else if t.ends_with('/') {
                format!("**/{t}**")
            } else {
                format!("**/{t}")
            }
        })
        .take(40)
        .collect()
}

async fn maybe_gitignore_jokalala() {
    let gi = Path::new(".gitignore");
    if !gi.exists() {
        return;
    }
    let Ok(content) = tokio::fs::read_to_string(gi).await else {
        return;
    };
    if content.lines().any(|l| l.trim() == ".jokalala/" || l.trim() == ".jokalala") {
        return;
    }
    let add = Confirm::with_theme(&ColorfulTheme::default())
        .with_prompt("Add .jokalala/ to .gitignore?")
        .default(true)
        .interact()
        .unwrap_or(false);
    if add {
        let mut new_content = content;
        if !new_content.ends_with('\n') {
            new_content.push('\n');
        }
        new_content.push_str("\n# Jokalala local cache\n.jokalala/\n");
        let _ = tokio::fs::write(gi, new_content).await;
        theme::success("Added .jokalala/ to .gitignore");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gitignore_parser_skips_comments() {
        let gi = "# comment\nnode_modules/\n*.log\n!keep.log\n";
        let pats = parse_gitignore_patterns(gi);
        assert!(pats.iter().any(|p| p.contains("node_modules")));
        assert!(pats.iter().any(|p| p.contains("*.log")));
        assert!(!pats.iter().any(|p| p.contains("keep.log")));
    }

    #[test]
    fn default_files_prefer_typescript() {
        let files = default_files_for_signals(&["tsconfig.json (TypeScript)".into()]);
        assert!(files.iter().any(|f| f.contains("*.ts")));
    }
}
