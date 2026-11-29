//! Jokalala Security CLI
//!
//! Command-line interface for the Jokalala Static Code Analyzer.
//! Provides terminal-based security scanning with interactive fix application.
//!
//! # Commands
//! - `jokalala scan [files...]` - Scan files for security vulnerabilities
//! - `jokalala fix [files...]` - Interactively apply security fixes
//! - `jokalala report` - Generate security reports
//! - `jokalala init` - Initialize configuration file
//!
//! # Features
//! - Interactive fix application with diff preview
//! - Git integration (auto-commit, create branches)
//! - Multiple output formats (JSON, SARIF, HTML, terminal)
//! - Configuration file support (.jokalalarc, jokalala.config.json)
//! - CI/CD integration support

mod analyzer;
mod baseline;
mod suppress;
mod commands;
mod config;
mod diff_scope;
mod file_walk;
mod git;
mod llm_summary;
mod noise;
mod output;
mod policy;
mod provenance;
mod telemetry;
mod theme;
mod trusted_base;
mod ui;

use anyhow::Result;
use clap::builder::styling::{AnsiColor, Styles};
use clap::{Parser, Subcommand};
use colored::Colorize;

use commands::{fix, init, plugins, pr, report, scan};

const HELP_STYLES: Styles = Styles::styled()
    .header(AnsiColor::Yellow.on_default().bold())
    .usage(AnsiColor::Yellow.on_default().bold())
    .literal(AnsiColor::Cyan.on_default().bold())
    .placeholder(AnsiColor::Cyan.on_default())
    .error(AnsiColor::Red.on_default().bold())
    .valid(AnsiColor::Green.on_default())
    .invalid(AnsiColor::Red.on_default());

const AFTER_HELP: &str = "\
Examples:
  jokalala init --interactive                  guided project setup
  jokalala scan src/**/*.ts                    scan files for vulnerabilities
  jokalala scan . --diff-base main             only findings on changed lines
  jokalala scan . --baseline .jokalala-baseline.json   hide findings accepted in the IDE
  jokalala scan . --pro --require-llm          fail if Stage-2 LLM degrades to rules
  jokalala scan . --pro --quality              Pro profile + cost findings
  jokalala scan . --precision high             strict Stage-2 FP gate (≥90% precision target)
  jokalala scan . -o sarif -f results.sarif    SARIF for GitHub Code Scanning
  jokalala fix src/app.ts                      interactively apply fixes
  jokalala fix . --auto --min-confidence 80    batch high-confidence fixes
  jokalala plugins list                        list rule packs / local plugins
  jokalala report --format terminal            executive security report
  jokalala pr --annotations --markdown         GitHub PR check + comment body

Tips:
  Set JOKALALA_API_KEY for cloud analysis (or use --offline)
  Themes: JOKALALA_THEME=default|cyan|blue|colorblind|mono
  Stream findings: jokalala scan --stream
  Enable update notices with JOKALALA_CHECK_UPDATES=1
  Docs: https://jokalala.com/docs";

/// Jokalala Static Code Analyzer - Enterprise-grade security scanning
#[derive(Parser)]
#[command(name = "jokalala")]
#[command(author = "Jokalala Tecnologias")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "◆ Jokalala — enterprise-grade static code security analyzer", long_about = None)]
#[command(propagate_version = true)]
#[command(styles = HELP_STYLES, after_help = AFTER_HELP)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Enable verbose output
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Suppress all output except errors
    #[arg(short, long, global = true)]
    quiet: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan files for security vulnerabilities
    Scan(scan::ScanArgs),

    /// Interactively apply security fixes
    Fix(fix::FixArgs),

    /// Generate security report
    Report(report::ReportArgs),

    /// Initialize Jokalala configuration file
    Init(init::InitArgs),

    /// Emit PR / GitHub Check annotations from a scan or SARIF
    Pr(pr::PrArgs),

    /// List rule packs and local plugins
    Plugins(plugins::PluginsArgs),

    /// Start the analyzer service (for development)
    #[command(hide = true)]
    Serve {
        /// Port to listen on
        #[arg(short, long, default_value = "3847")]
        port: u16,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    theme::init();
    let cli = Cli::parse();

    if cli.quiet {
        colored::control::set_override(false);
    }

    let cmd_name = match &cli.command {
        Commands::Scan(_) => "scan",
        Commands::Fix(_) => "fix",
        Commands::Report(_) => "report",
        Commands::Init(_) => "init",
        Commands::Pr(_) => "pr",
        Commands::Plugins(_) => "plugins",
        Commands::Serve { .. } => "serve",
    };

    let result = match cli.command {
        Commands::Scan(args) => scan::execute(args, cli.verbose).await,
        Commands::Fix(args) => fix::execute(args, cli.verbose).await,
        Commands::Report(args) => report::execute(args, cli.verbose).await,
        Commands::Init(args) => init::execute(args, cli.verbose).await,
        Commands::Pr(args) => pr::execute(args, cli.verbose).await,
        Commands::Plugins(args) => plugins::execute(args, cli.verbose).await,
        Commands::Serve { port } => {
            println!(
                "{}",
                format!("Starting analyzer service on port {}...", port).cyan()
            );
            start_analyzer_service(port).await
        }
    };

    let ok = result.is_ok();
    telemetry::maybe_send(cmd_name, ok, None).await;
    ui::updates::maybe_check().await;

    match result {
        Ok(_) => std::process::exit(0),
        Err(e) => {
            if !cli.quiet {
                theme::error(&e.to_string());
                for cause in e.chain().skip(1) {
                    theme::hint(&cause.to_string());
                }
                ui::print_error_hints(&e.to_string());
            }
            std::process::exit(1)
        }
    }
}

/// Start the TypeScript analyzer service
async fn start_analyzer_service(port: u16) -> Result<()> {
    use std::process::Command;

    let cwd = std::env::current_dir()?;
    // Resolve analyzer-service whether invoked from repo root or cli-rust/
    let candidates = [
        cwd.join("cli-rust").join("analyzer-service"),
        cwd.join("analyzer-service"),
        cwd.join("..").join("analyzer-service"),
    ];

    let analyzer_path = candidates
        .into_iter()
        .find(|p| {
            p.join("src").join("server.ts").exists() || p.join("dist").join("server.js").exists()
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Analyzer service not found. Run from the monorepo root or cli-rust/, \
                 and ensure cli-rust/analyzer-service exists."
            )
        })?;

    // Monorepo root so shared rule packs + EnhancedStatic imports resolve
    let repo_root = {
        let candidates = [
            cwd.clone(),
            cwd.join(".."),
            analyzer_path.join("../.."),
            analyzer_path.join("../../.."),
        ];
        candidates
            .into_iter()
            .map(|p| p.canonicalize().unwrap_or(p))
            .find(|p| p.join("lib").join("services").join("static-analyzer").exists())
            .unwrap_or_else(|| cwd.clone())
    };

    let dist_js = analyzer_path.join("dist").join("server.js");
    let src_ts = analyzer_path.join("src").join("server.ts");

    // Prefer tsx + TypeScript source so the monorepo analyzer loads correctly.
    // Compiled dist/server.js cannot require .ts analyzer modules.
    let mut cmd = if src_ts.exists() {
        let mut c = Command::new("npx");
        c.args(["tsx", "src/server.ts"]);
        c
    } else if dist_js.exists() {
        let mut c = Command::new("node");
        c.arg(&dist_js);
        c
    } else {
        anyhow::bail!(
            "No server entrypoint found under {}",
            analyzer_path.display()
        );
    };

    let status = cmd
        .env("PORT", port.to_string())
        .env("HOST", "127.0.0.1")
        .env("JOKALALA_REPO_ROOT", repo_root.as_os_str())
        .current_dir(&analyzer_path)
        .status()?;

    if !status.success() {
        anyhow::bail!("Analyzer service exited with error");
    }

    Ok(())
}
