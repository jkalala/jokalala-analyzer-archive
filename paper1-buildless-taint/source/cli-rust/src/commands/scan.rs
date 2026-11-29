//! Scan command - Scan files for security vulnerabilities
//!
//! This command provides the core security scanning functionality,
//! supporting multiple output formats and filtering options.

use crate::analyzer::{
    backend::{AnalysisBackend, BackendKind},
    client::{AnalyzerClient, OfflineAnalyzer},
    cloud::CloudApiClient,
    file_map::build_cross_file_map,
    types::{AnalysisOptions, AnalysisResult, Language, ScanResults, Severity},
};
use crate::provenance::ScanProvenance;
use crate::config::Config;
use crate::output::{self, OutputFormat, TerminalRenderOpts};
use crate::policy::{
    apply_policy, prefer_dfg_findings, pro_baseline_policy, resolve_policy_packs, EffectivePolicy,
};
use crate::theme;
use crate::ui;
use anyhow::{Context, Result};
use clap::Args;
use colored::Colorize;
use indicatif::ProgressBar;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// Arguments for the scan command
#[derive(Args, Debug)]
pub struct ScanArgs {
    /// Files or glob patterns to scan (e.g., src/**/*.ts)
    #[arg(value_name = "FILES")]
    pub files: Vec<String>,

    /// Programming language (auto-detected if not specified)
    #[arg(short, long)]
    pub language: Option<String>,

    /// Output format: terminal, json, sarif, html
    #[arg(short, long, default_value = "terminal")]
    pub output: String,

    /// Output file path (required for json, sarif, html formats)
    #[arg(short = 'f', long = "output-file")]
    pub output_file: Option<PathBuf>,

    /// Minimum severity level: low, medium, high, critical
    #[arg(long, default_value = "low")]
    pub severity: String,

    /// Disable LLM enhancement (faster but less accurate)
    #[arg(long = "no-llm")]
    pub no_llm: bool,

    /// Fail the scan (exit 2) if any Stage-2 LLM call falls back to rule-based detection.
    /// Also implied when CI=true/1 and LLM is enabled (so CI cannot silently degrade).
    #[arg(long = "require-llm")]
    pub require_llm: bool,

    /// Disable CVE RAG retrieval
    #[arg(long = "no-cve")]
    pub no_cve: bool,

    /// Bypass the cloud result cache and force a fresh analysis. Cache keys
    /// are content hashes only, so a rescan of unchanged files normally
    /// returns whatever was cached before an analyzer-engine fix shipped.
    #[arg(long = "skip-cache")]
    pub skip_cache: bool,

    /// Configuration file path
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Run in offline mode (no analyzer service required)
    #[arg(long)]
    pub offline: bool,

    /// Pin the analysis backend: `local`, `cloud`, or `offline`.
    /// When set, the CLI never silently substitutes another backend (R41 P0-01).
    /// `--offline` is equivalent to `--backend offline`.
    #[arg(long = "backend", value_name = "KIND")]
    pub backend: Option<String>,

    /// Maximum number of concurrent file analyses
    #[arg(long, default_value = "2")]
    pub concurrency: usize,

    /// Fail if any issues are found (useful for CI). Same as `--fail-on low`.
    #[arg(long)]
    pub fail_on_issues: bool,

    /// Fail when issues at or above this severity are found (low|medium|high|critical).
    /// The default, when this flag and `--fail-on-issues` are both absent, is `high`,
    /// matching the "blocking" summary for high and critical findings.
    #[arg(long = "fail-on", value_name = "SEVERITY")]
    pub fail_on: Option<String>,

    /// Exit non-zero when a file's parse produced no data-flow graph.
    /// Without this flag the scan still lists those paths and records them
    /// on the summary. The default is to warn.
    #[arg(long = "fail-on-parse")]
    pub fail_on_parse: bool,

    /// Keep exit 0 when `--diff-base` or CI still has files that did not
    /// parse, exceeded 512KB, or failed in a worker. Local scans without a
    /// diff base keep that behavior unless `--fail-on-parse` is set.
    #[arg(long = "allow-incomplete-coverage")]
    pub allow_incomplete_coverage: bool,

    /// Disable cross-file sibling upload for cloud analyze (P4c)
    #[arg(long = "no-cross-file")]
    pub no_cross_file: bool,

    /// Only keep findings on lines changed vs this git ref.
    /// The line numbers are work-tree lines against the merge base.
    /// Example: `--diff-base main` or `--diff-base origin/main`
    #[arg(long = "diff-base", value_name = "REF")]
    pub diff_base: Option<String>,

    /// `sink` keeps a finding only when its flagged line is in the diff.
    /// `trace` also keeps it when a dataFlow source or path line is in the diff.
    /// The pull-request default is `sink`.
    #[arg(long = "diff-report", value_name = "MODE", default_value = "sink")]
    pub diff_report: String,

    /// Drop findings whose SHA-256 fingerprint is in this .jokalala-baseline.json.
    /// Version jfp2: rule key, folded path, previous line, flagged line, next line, and sanitizer names. Line numbers and occurrence indexes are not inputs.
    #[arg(long = "baseline", value_name = "FILE")]
    pub baseline: Option<PathBuf>,

    /// Include PERF-* quality/performance findings with cost-impact estimates
    #[arg(long = "quality")]
    pub quality: bool,

    /// Pro profile: apply org policy packs, prefer DFG findings, enable
    /// cross-file + quality, and use medium severity floor when no policy set
    #[arg(long = "pro")]
    pub pro: bool,

    /// Stream compact findings as each file completes (in addition to the final report)
    #[arg(long)]
    pub stream: bool,

    /// Disable streaming findings
    #[arg(long = "no-stream")]
    pub no_stream: bool,

    /// Keep known pattern false positives (URL parse, RegExp.exec, examples, …)
    #[arg(long = "include-noise")]
    pub include_noise: bool,

    /// Precision profile: `high` enables strict Stage-2 FP gate (min confidence 0.70,
    /// medium severity floor, unresolved-import heuristic off when a lockfile is present, offline Critical cap)
    #[arg(long = "precision", value_name = "MODE")]
    pub precision: Option<String>,

    /// Ablation stage. `a` patterns only, `b` adds the intraprocedural DFG,
    /// `c` adds cross-file, `d` adds classifiers, `e` adds `--precision high`,
    /// `f` is `e` and requires `--diff-base`, `g` is `d` plus the model stage.
    #[arg(long = "ablation", value_name = "A-G")]
    pub ablation: Option<String>,

    /// Override `security.max_taint_depth` for this scan. Sent as
    /// `options.maxTaintDepth` on AnalyzeRequest. Omitted requests keep the
    /// service default of 12.
    #[arg(long = "max-taint-depth", value_name = "N")]
    pub max_taint_depth: Option<u32>,
}

/// Execute the scan command
pub async fn execute(mut args: ScanArgs, verbose: bool) -> Result<()> {
    let start_time = Instant::now();

    // GitHub Actions pull requests: scan changed lines and fail on high/critical.
    if let Ok(base) = std::env::var("GITHUB_BASE_REF") {
        if !base.is_empty() {
            if args.diff_base.is_none() {
                let candidate = format!("origin/{base}");
                if !crate::diff_scope::is_safe_diff_base(&candidate) {
                    anyhow::bail!(
                        "refusing GITHUB_BASE_REF `{base}` — expected a branch name"
                    );
                }
                args.diff_base = Some(candidate);
            }
            if args.fail_on.is_none() {
                args.fail_on = Some("high".to_string());
            }
        }
    }
    if refuse_ci_without_base(ci_environment_detected(), args.diff_base.is_some()) {
        anyhow::bail!(
            "CI environment detected and no --diff-base was set; refusing the worktree policy"
        );
    }

    let ablation = match args.ablation.as_deref() {
        Some(letter) => Some(ablation_plan(letter)?),
        None => None,
    };
    if let Some(plan) = &ablation {
        if !plan.cross_file {
            args.no_cross_file = true;
        }
        if !plan.llm {
            args.no_llm = true;
        }
        args.precision = Some(
            if plan.precision_high {
                "high"
            } else {
                "default"
            }
            .to_string(),
        );
        if plan.require_diff && args.diff_base.is_none() {
            anyhow::bail!("--ablation f requires --diff-base");
        }
    }

    // Load configuration. With a diff base, the candidate worktree copy is
    // not trusted: the base revision's file is used, or the built-in defaults
    // when that revision has no config.
    let mut config = if let Some(rev) = args.diff_base.as_deref() {
        Config::load_from_base(rev, args.config.as_deref())?
    } else {
        Config::load(args.config.as_deref())?
    };
    crate::commands::plugins::merge_discovered_packs(&mut config);
    if let Some(depth) = args.max_taint_depth {
        config.analyzer.security.max_taint_depth = depth;
    }

    // Pro profile: deepen defaults before the rest of option parsing
    let pro = args.pro;
    let precision_high = args
        .precision
        .as_deref()
        .map(|p| p.eq_ignore_ascii_case("high"))
        .unwrap_or(false);
    let include_quality = args.quality || pro;
    let cross_file = cross_file_enabled(&args);

    // Resolve org policy packs (Pro)
    let mut policy: EffectivePolicy = if config.policy_packs.is_empty() && pro {
        pro_baseline_policy()
    } else {
        resolve_policy_packs(&config.policy_packs, config.config_dir.as_deref()).await?
    };
    if pro && policy.min_severity.is_none() {
        policy.min_severity = Some(Severity::Medium);
    }
    if precision_high && policy.min_severity.is_none() {
        policy.min_severity = Some(Severity::Medium);
    }

    // Parse output format
    let output_format: OutputFormat = args
        .output
        .parse()
        .map_err(|e: String| anyhow::anyhow!(e))?;

    // Parse minimum severity (policy floor raises CLI when stricter)
    let mut min_severity: Severity = args
        .severity
        .parse()
        .map_err(|e: String| anyhow::anyhow!(e))?;
    if let Some(floor) = policy.min_severity {
        if floor.level() > min_severity.level() {
            min_severity = floor;
        }
    }
    if precision_high && min_severity.level() < Severity::Medium.level() {
        min_severity = Severity::Medium;
    }

    // Validate the output destination BEFORE scanning: a bad path discovered
    // after a long scan throws away all of the work.
    if let Some(ref out) = args.output_file {
        prepare_output_path(out)?;
    }

    let startup_ms = start_time.elapsed().as_millis() as u64;
    let discover_started = Instant::now();

    // A diff-scoped scan with no paths is the changed grammar-backed sources,
    // not config.files. The allowlist on the trusted base can omit a
    // production tree (lib/services/static-analyzer was excluded wholesale).
    let diff_sources_only = args.files.is_empty() && args.diff_base.is_some();
    let file_patterns = if diff_sources_only {
        Vec::new()
    } else if args.files.is_empty() {
        config.files.clone()
    } else {
        args.files.clone()
    };

    if verbose {
        println!("{}", "Resolving file patterns...".dimmed());
    }

    let mut files = if diff_sources_only {
        Vec::new()
    } else {
        resolve_files(&file_patterns, &config.exclude)?
    };
    let prose = files.iter().filter(|p| is_prose_document(p)).count();
    if prose > 0 {
        eprintln!(
            "{}",
            theme::dim(&format!(
                "Skipped {prose} prose file(s); taint analysis does not run on Markdown"
            ))
        );
        files.retain(|p| !is_prose_document(p));
    }

    if files.is_empty() && !diff_sources_only {
        println!("{}", "No files found to scan".yellow());
        return Ok(());
    }

    // Optional: restrict file list + post-filter findings to changed lines
    let mut diff_files_in_scope: Option<usize> = None;
    let mut diff_repo_root: Option<PathBuf> = None;
    let diff_report = crate::diff_scope::DiffReportMode::from_flag(&args.diff_report)?;
    let diff_line_map = if let Some(ref base) = args.diff_base {
        let cwd = std::env::current_dir().context("current directory")?;
        let map = crate::diff_scope::collect_changed_lines_at(&cwd, base)
            .with_context(|| format!("diff-scope vs `{base}`"))?;
        if map.is_empty() {
            println!(
                "{}",
                format!("No changed lines vs `{base}` (merge-base…HEAD + worktree).").yellow()
            );
            return Ok(());
        }
        let repo = git2::Repository::discover(&cwd).context("git repository")?;
        let root = repo
            .workdir()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| cwd.clone());
        // Match canonicalize() used by resolve_files (Windows \\?\ prefixes)
        let root = root.canonicalize().unwrap_or(root);
        diff_repo_root = Some(root.clone());
        let before = files.len();
        if diff_sources_only {
            files = diff_grammar_sources(&map, &config.exclude, &root);
        } else if diff_report == crate::diff_scope::DiffReportMode::SinkOnly {
            // Trace-aware reporting can keep a finding whose sink file did not
            // change, so the unchanged sink file still has to be parsed.
            files = crate::diff_scope::filter_paths_to_diff(&files, &map, &root);
        }
        if files.is_empty() {
            let why = if diff_sources_only {
                "no grammar-backed source files in the diff"
            } else {
                "no scanned paths intersect the diff"
            };
            println!(
                "{}",
                format!("{why} vs `{base}` ({} files changed in git).", map.len()).yellow()
            );
            return Ok(());
        }
        diff_files_in_scope = Some(map.len());
        if verbose {
            println!(
                "{}",
                format!(
                    "Diff-scope `{base}`: {} files / {} lines; scanning {} of {} resolved paths",
                    map.len(),
                    map.values().map(|s| s.len()).sum::<usize>(),
                    files.len(),
                    before
                )
                .dimmed()
            );
        }
        Some(map)
    } else {
        None
    };
    let discovery_ms = discover_started.elapsed().as_millis() as u64;

    // Determine analysis mode — CLI flags override config, config fills defaults.
    let enable_cve = !args.no_cve && config.cve.enabled;
    let concurrency = if args.concurrency != 2 {
        args.concurrency
    } else {
        config
            .analyzer
            .performance
            .max_concurrent_analyses
            .max(1) as usize
    };
    let timeout_ms = config.analyzer.performance.timeout_ms;

    let explicit_backend = match args.backend.as_deref() {
        Some(raw) => Some(raw.parse::<BackendKind>().map_err(anyhow::Error::msg)?),
        None if args.offline => Some(BackendKind::Offline),
        None => None,
    };
    if args.offline && matches!(explicit_backend, Some(BackendKind::Local | BackendKind::Cloud)) {
        anyhow::bail!("--offline conflicts with --backend {}", args.backend.as_deref().unwrap_or(""));
    }
    let (backend, backend_label) = AnalysisBackend::resolve_with_config_key(
        args.offline && explicit_backend.is_none(),
        config.api_key.as_deref(),
        explicit_backend,
    )
    .await?;
    let backend_kind = backend.kind_name();
    let backend_fallback = false; // silent offline fallback removed (R41 P0-01)

    let terminal_mode = output_format == OutputFormat::Terminal;
    let offline_backend = matches!(backend, AnalysisBackend::Offline);
    let cloud_backend = matches!(backend, AnalysisBackend::Cloud(_));
    // Only the local analyzer service selects stages. The cloud API never
    // receives the controls and the offline scanner has no stages, so either
    // would report a normal scan under an ablation label.
    if ablation.is_some() && !matches!(backend, AnalysisBackend::Local(_)) {
        anyhow::bail!(
            "--ablation requires the local analyzer service; the {backend_label} backend cannot run a stage subset. Remove the cloud key, start the service, and drop --offline"
        );
    }
    let profile_label = if pro {
        Some("pro")
    } else if args.precision.as_deref() == Some("high") {
        Some("pr")
    } else {
        ablation.as_ref().map(|_| "ablation")
    };
    let provenance = ScanProvenance::collect(
        backend_kind,
        backend_label,
        backend_fallback,
        profile_label,
        &policy.pack_ids,
    );
    // Directory scans drop these paths while walking. An explicit pre-commit
    // list must use that same exclude list, including canonical Windows paths.
    let skipped = files
        .iter()
        .filter(|p| path_matches_exclude(p, &config.exclude))
        .count();
    if skipped > 0 {
        files.retain(|p| !path_matches_exclude(p, &config.exclude));
        theme::warning(&format!(
            "{skipped} path(s) match the exclude list and were skipped"
        ));
    }
    if files.is_empty() {
        println!("{}", "No files found to scan".yellow());
        return Ok(());
    }
    // Cloud Stage-2 uses server LLM keys. `--pro` requests mode=full + enableLlm
    // unless `--no-llm`. Do NOT gate on local `llm.enabled` (that is for the
    // local analyzer / local API keys only — see docs/sast/PRO.md).
    // Local: still respect config.llm.enabled.
    let mut enable_llm = resolve_enable_llm(
        args.no_llm,
        config.llm.enabled,
        cloud_backend,
        offline_backend,
        pro,
    );
    if ablation.as_ref().is_some_and(|plan| plan.llm) && !args.no_llm && !offline_backend {
        enable_llm = true;
    }
    // CI gating: when LLM is requested under CI=true|1, imply --require-llm so
    // silent Stage-2 degradation cannot greenwash a pipeline.
    let require_llm = args.require_llm
        || (enable_llm
            && !args.no_llm
            && std::env::var("CI")
                .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes"))
                .unwrap_or(false));
    // Advertise LLM only when this scan will actually request it.
    let show_llm = enable_llm;
    let stream = resolve_stream(&args, terminal_mode);
    if terminal_mode {
        print_scan_chrome(
            pro,
            backend_label,
            &args,
            &files,
            show_llm,
            enable_cve && !offline_backend,
            cross_file && !offline_backend,
            include_quality && !offline_backend,
            concurrency,
            diff_files_in_scope,
        );
        if stream {
            println!(
                "  {}",
                theme::dim("Streaming findings as files complete (--no-stream to disable)")
            );
            println!();
        }
    } else {
        eprintln!("{}", theme::dim(&format!("Scanning {} files…", files.len())));
        if verbose {
            eprintln!("{}", theme::dim(&format!("Backend: {}", backend_label)));
        }
    }

    if offline_backend {
        let offline_explicit =
            args.offline || matches!(explicit_backend, Some(BackendKind::Offline));
        print_offline_guidance(offline_explicit, terminal_mode);
    }

    let progress = if terminal_mode {
        ui::ScanProgress::new_staged(
            files.len() as u64,
            enable_cve && !offline_backend,
            show_llm,
            cross_file && !offline_backend,
        )
    } else {
        ui::ScanProgress::new_simple(files.len() as u64)
    };
    let progress_bar = progress.inner();
    let stream_flag = Arc::new(AtomicBool::new(stream));
    let service_ms = start_time
        .elapsed()
        .as_millis() as u64;
    let service_ms = service_ms
        .saturating_sub(startup_ms)
        .saturating_sub(discovery_ms);
    let analyze_started = Instant::now();

    let results = match backend {
        AnalysisBackend::Offline => {
            scan_offline(&files, &args, progress_bar, stream_flag.as_ref()).await?
        }
        AnalysisBackend::Local(client) => {
            scan_with_local(
                &files,
                &args,
                &config,
                &client,
                progress_bar,
                enable_llm,
                enable_cve,
                concurrency,
                timeout_ms,
                stream_flag.clone(),
            )
            .await?
        }
        AnalysisBackend::Cloud(cloud) => {
            scan_with_cloud(
                &files,
                &args,
                &config,
                &cloud,
                progress_bar,
                enable_llm,
                enable_cve,
                concurrency,
                timeout_ms,
                stream_flag.clone(),
            )
            .await?
        }
    };

    progress.finish_and_clear();
    let analyze_wall_ms = analyze_started.elapsed().as_millis() as u64;
    let gate_started = Instant::now();

    let mut results = results;
    let suppressed = if let Some(rev) = args.diff_base.as_deref() {
        let sources = crate::trusted_base::base_sources_for(
            rev,
            results.files.iter().map(|(path, _)| path.as_str()),
        )?;
        crate::suppress::apply_comment_suppressions_from(&mut results, Some(&sources))
    } else {
        crate::suppress::apply_comment_suppressions(&mut results)
    };
    // The cloud pack still ships the old `\bexec` pattern, which also matches
    // RegExp.prototype.exec. Re-check that rule with the tightened pattern.
    let _ = drop_regexp_exec_false_positives(&mut results);
    if suppressed > 0 {
        let msg = format!(
            "{suppressed} finding(s) suppressed by jokalala-ignore comments"
        );
        if terminal_mode {
            println!("  {}", crate::theme::dim(&msg));
        } else {
            println!("{}", msg.cyan());
        }
    }

    // Diff-scope: keep only findings on changed new-side lines
    let diff_started = Instant::now();
    let results = if let Some(ref map) = diff_line_map {
        let root = diff_repo_root
            .as_deref()
            .context("diff-scope repo root")?;
        let (scoped, stats) =
            crate::diff_scope::filter_scan_results_mode(&results, map, root, diff_report);
        let msg = format!(
            "Diff-scope: {} finding(s) on changed lines (dropped {} off-diff; {} files / {} lines in diff)",
            stats.kept, stats.dropped, stats.files_in_diff, stats.lines_in_diff
        );
        if terminal_mode {
            println!("  {}", theme::dim(&msg));
        } else {
            println!("{}", msg.cyan());
        }
        scoped
    } else {
        results
    };
    let diff_ms = diff_started.elapsed().as_millis() as u64;

    // Filter by severity
    let mut filtered_results = results.filter_by_severity(min_severity);

    // Pro: prefer DFG-backed findings over duplicate pattern hits
    if pro || precision_high {
        filtered_results = prefer_dfg_findings(&filtered_results);
    }

    // Apply org policy packs (disabled CWEs + optional extra floor)
    if !policy.disabled_cwes.is_empty() || policy.min_severity.is_some() {
        if verbose || pro {
            let msg = format!(
                "Policy: {} pack(s) · {} disabled CWE(s){}",
                policy.pack_ids.len().max(1),
                policy.disabled_cwes.len(),
                policy
                    .min_severity
                    .map(|s| format!(" · floor {s}"))
                    .unwrap_or_default()
            );
            if terminal_mode {
                println!("  {}", theme::dim(&msg));
            } else {
                println!("{}", msg.cyan());
            }
        }
        filtered_results = apply_policy(&filtered_results, &policy);
    }

    // Calculate duration
    let duration = start_time.elapsed();
    // Path cleanup + known FP suppression (opt out with --include-noise)
    let with_duration = ScanResults {
        scan_duration_ms: duration.as_millis() as u64,
        ..filtered_results
    };
    let (mut results_with_duration, noise_stats) = if args.include_noise {
        (
            crate::noise::normalize_result_paths(crate::noise::enrich_snippets(with_duration)),
            crate::noise::NoiseFilterStats::default(),
        )
    } else {
        crate::noise::clean_scan_results(with_duration)
    };
    if noise_stats.dropped > 0 && (verbose || terminal_mode) {
        let msg = format!(
            "Noise filter: kept {} · dropped {} likely false positive(s) (use --include-noise to keep)",
            noise_stats.kept, noise_stats.dropped
        );
        if terminal_mode {
            println!("  {}", theme::dim(&msg));
        } else {
            println!("{}", msg.cyan());
        }
    }

    if let Some(ref baseline_path) = args.baseline {
        let loaded = if let Some(rev) = args.diff_base.as_deref() {
            crate::trusted_base::load_baseline_from_base(rev, baseline_path)?
        } else {
            crate::baseline::load_baseline(baseline_path)?
        };
        if loaded.malformed {
            let msg = format!(
                "Baseline {} has no fingerprint list; no findings were suppressed",
                baseline_path.display()
            );
            if terminal_mode {
                println!("  {}", theme::dim(&msg));
            } else {
                println!("{}", msg.yellow());
            }
        }
        let (filtered, dropped) = crate::baseline::drop_baselined_findings(
            results_with_duration,
            &loaded.fingerprints,
            crate::baseline::git_workdir().as_deref(),
        );
        results_with_duration = filtered;
        if dropped > 0 {
            let msg = format!(
                "Baseline: dropped {dropped} accepted finding(s) from {}",
                baseline_path.display()
            );
            if terminal_mode {
                println!("  {}", theme::dim(&msg));
            } else {
                println!("{}", msg.cyan());
            }
        }
    }

    let llm_summary = crate::llm_summary::build_scan_summary(&results_with_duration, enable_llm);
    results_with_duration.summary = Some(llm_summary.clone());
    let gate_ms = gate_started.elapsed().as_millis().saturating_sub(diff_ms as u128) as u64;
    let stages = summed_stage_ms(&results_with_duration);
    let mut provenance_json = provenance.to_json();
    if let Some(obj) = provenance_json.as_object_mut() {
        obj.insert(
            "stageMs".to_string(),
            serde_json::json!({
                "startup": startup_ms.saturating_add(service_ms),
                "discovery": discovery_ms,
                "analyzeWall": analyze_wall_ms,
                "parse": stages.map(|s| s.0),
                "dfg": stages.map(|s| s.1),
                "taint": stages.map(|s| s.2),
                "pattern": stages.map(|s| s.3),
                "gate": gate_ms,
                "diffFilter": diff_ms,
            }),
        );
    }
    results_with_duration.provenance = Some(provenance_json);

    let terminal_opts = TerminalRenderOpts {
        verbose,
        pro,
        quality_enabled: include_quality,
        expand_all: false,
    };

    // Streaming shows live one-liners during the scan; always still render the
    // rich grouped findings afterward so Pro/terminal UX matches the design.
    output::output_results(
        &results_with_duration,
        output_format,
        args.output_file.as_deref(),
        Some(&terminal_opts),
    )
    .await?;
    let accounted = startup_ms
        .saturating_add(discovery_ms)
        .saturating_add(service_ms)
        .saturating_add(analyze_wall_ms)
        .saturating_add(gate_ms)
        .saturating_add(diff_ms);
    let sarif_ms = (start_time.elapsed().as_millis() as u64).saturating_sub(accounted);
    let (parse_s, dfg_s, taint_s, pattern_s) = match stages {
        Some((parse, dfg, taint, pattern)) => (
            parse.to_string(),
            dfg.to_string(),
            taint.to_string(),
            pattern.to_string(),
        ),
        None => ("NA".into(), "NA".into(), "NA".into(), "NA".into()),
    };
    eprintln!(
        "STAGE_MS startup={} discovery={} analyze_wall={} parse={} dfg={} taint={} pattern={} gate={} diff={} sarif={}",
        startup_ms.saturating_add(service_ms),
        discovery_ms,
        analyze_wall_ms,
        parse_s,
        dfg_s,
        taint_s,
        pattern_s,
        gate_ms,
        diff_ms,
        sarif_ms
    );

    // Print summary — skipped when machine-readable output goes to stdout,
    // so `jokalala scan -o json | jq` stays parseable.
    if output_format == OutputFormat::Terminal || args.output_file.is_some() {
        if terminal_mode {
            print_summary_enhanced(
                &results_with_duration,
                duration,
                backend_label,
                &terminal_opts,
            );
        } else {
            print_summary(&results_with_duration, duration);
        }
    }

    // --require-llm (or CI-implied): fail-fast when Stage-2 degraded or disabled
    if require_llm {
        if args.no_llm {
            anyhow::bail!("--require-llm conflicts with --no-llm");
        }
        if crate::llm_summary::require_llm_violation(&llm_summary) {
            let line = crate::llm_summary::format_llm_status_line(&llm_summary);
            theme::error(&format!(
                "LLM analysis degraded while --require-llm was set: {line}"
            ));
            for diag in crate::llm_summary::format_require_llm_diagnostics(&llm_summary) {
                eprintln!("{diag}");
            }
            std::process::exit(2);
        }
    }

    // `--fail-on` supersedes `--fail-on-issues`. With neither flag the
    // threshold is high, so a high or critical finding is a non-zero exit.
    // The count is the findings still present after suppress/diff/precision.
    let fail_threshold = exit_severity(args.fail_on.as_deref(), args.fail_on_issues)?;
    let blocking = count_blocking_findings(&results_with_duration, fail_threshold);
    if blocking > 0 {
        anyhow::bail!(
            "Found {} security issue(s) at or above severity `{}`",
            blocking,
            fail_threshold
        );
    }

    let losses = coverage_losses(&results_with_duration);
    if strict_coverage_required(
        args.diff_base.is_some(),
        ci_mode_active(),
        args.allow_incomplete_coverage,
    ) && !losses.is_empty()
    {
        theme::error(&format!(
            "Incomplete coverage: {} file(s) were not fully analyzed",
            losses.len()
        ));
        for loss in &losses {
            eprintln!("  {}: {}", loss.path, loss.reason);
        }
        anyhow::bail!(
            "failing closed on incomplete coverage ({} file(s)). Pass --allow-incomplete-coverage to keep exit 0.",
            losses.len()
        );
    }

    let unparsed = crate::llm_summary::files_with_parse_failure(&results_with_duration);
    if !unparsed.is_empty() {
        let listed = unparsed.join(", ");
        let msg = format!(
            "Parse coverage: {} file(s) produced no data-flow graph: {listed}",
            unparsed.len()
        );
        theme::error(&msg);
        if args.fail_on_parse {
            anyhow::bail!(
                "failing because --fail-on-parse is set and {} file(s) did not parse",
                unparsed.len()
            );
        }
    }

    Ok(())
}

/// Count findings still present after suppress/diff/precision that meet `--fail-on`.
/// Must stay aligned with the exit gate above (R41 P0-03).
pub(crate) fn count_blocking_findings(results: &ScanResults, threshold: Severity) -> usize {
    results
        .files
        .iter()
        .flat_map(|(_, r)| r.security_issues.iter())
        .filter(|issue| issue.severity.level() >= threshold.level())
        .count()
}

/// Severity that produces a non-zero exit. The default is high.
fn summed_stage_ms(results: &ScanResults) -> Option<(u64, u64, u64, u64)> {
    let mut any = false;
    let mut parse = 0u64;
    let mut dfg = 0u64;
    let mut taint = 0u64;
    let mut pattern = 0u64;
    for (_, file) in &results.files {
        if let Some(stage) = &file.metadata.stage_ms {
            any = true;
            parse = parse.saturating_add(stage.parse);
            dfg = dfg.saturating_add(stage.dfg);
            taint = taint.saturating_add(stage.taint);
            pattern = pattern.saturating_add(stage.pattern);
        }
    }
    if any {
        Some((parse, dfg, taint, pattern))
    } else {
        None
    }
}

pub(crate) fn ci_environment_detected() -> bool {
    const NAMES: [&str; 6] = [
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "CIRCLECI",
        "JENKINS_URL",
        "BUILDKITE",
        "TF_BUILD",
    ];
    NAMES.iter().any(|name| {
        std::env::var(name)
            .ok()
            .is_some_and(|value| !value.trim().is_empty())
    })
}

pub(crate) fn refuse_ci_without_base(ci: bool, diff_base_set: bool) -> bool {
    ci && !diff_base_set
}

/// `CI=true` as well as the named CI environments in `ci_environment_detected`.
pub(crate) fn ci_mode_active() -> bool {
    if ci_environment_detected() {
        return true;
    }
    std::env::var("CI").ok().is_some_and(|value| {
        matches!(
            value.trim(),
            "1" | "true" | "TRUE" | "True" | "yes" | "YES"
        )
    })
}

/// Diff-base and CI scans fail when a target was not fully analyzed.
/// `--allow-incomplete-coverage` turns that gate off. A local scan with
/// neither signal stays open unless the caller also passes `--fail-on-parse`.
pub(crate) fn strict_coverage_required(
    diff_base: bool,
    ci: bool,
    allow_incomplete: bool,
) -> bool {
    (diff_base || ci) && !allow_incomplete
}

pub(crate) struct CoverageLoss {
    pub path: String,
    pub reason: String,
}

/// Parse gaps, oversized uploads, worker panics, and other `success: false` files.
pub(crate) fn coverage_losses(results: &ScanResults) -> Vec<CoverageLoss> {
    let mut losses = Vec::new();
    for (path, result) in &results.files {
        if !result.success {
            losses.push(CoverageLoss {
                path: path.clone(),
                reason: result
                    .error
                    .clone()
                    .filter(|message| !message.is_empty())
                    .unwrap_or_else(|| "analysis failed".to_string()),
            });
            continue;
        }
        if result.metadata.parse_failed
            && !crate::llm_summary::unsupported_language_gap(result.metadata.parse_error.as_deref())
        {
            losses.push(CoverageLoss {
                path: path.clone(),
                reason: result
                    .metadata
                    .parse_error
                    .clone()
                    .filter(|message| !message.is_empty())
                    .unwrap_or_else(|| "parse produced no data-flow graph".to_string()),
            });
        }
    }
    losses
}

pub(crate) fn exit_severity(fail_on: Option<&str>, fail_on_issues: bool) -> Result<Severity> {
    if let Some(level) = fail_on {
        return level
            .parse::<Severity>()
            .map_err(|e: String| anyhow::anyhow!(e));
    }
    if fail_on_issues {
        return Ok(Severity::Low);
    }
    Ok(Severity::High)
}

/// Markdown and other prose are not taint-analysis inputs.
/// The Juice Shop documentation edit `.ai/skills/write-tests/patterns/cypress.md`
/// is the regression case.
pub(crate) fn is_prose_document(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    name.ends_with(".md")
        || name.ends_with(".markdown")
        || name.ends_with(".rst")
        || name.ends_with(".adoc")
        || name.ends_with(".asciidoc")
}

fn print_scan_chrome(
    pro: bool,
    backend_label: &str,
    args: &ScanArgs,
    files: &[PathBuf],
    enable_llm: bool,
    enable_cve: bool,
    cross_file: bool,
    include_quality: bool,
    concurrency: usize,
    diff_files: Option<usize>,
) {
    let edition = theme::scan_edition(pro);
    let title = format!("🔍 Jokalala Security Scan • {edition}");
    let backend_display = format_backend_display(backend_label);
    let analysis_kind = if pro {
        if backend_label.starts_with("cloud") {
            if enable_llm {
                "Cloud Pro (Stage-1 + Stage-2 FP when entitled)"
            } else {
                "Cloud Stage-1 Analysis"
            }
        } else if backend_label.starts_with("local") {
            "Local-Enhanced Analysis"
        } else {
            "Pro Analysis"
        }
    } else if backend_label.starts_with("cloud") {
        if enable_llm {
            "Cloud Analysis (Stage-2 requires Pro)"
        } else {
            "Cloud Stage-1 Analysis"
        }
    } else if backend_label.starts_with("local") {
        "Local Analysis"
    } else {
        "Offline Analysis"
    };
    let subtitle = format!("v{} • {analysis_kind}", env!("CARGO_PKG_VERSION"));
    ui::print_header_panel(&title, &subtitle);

    let language = match args.language.as_deref() {
        Some(l) => format!("Forced ({})", Language::parse(l).display_name()),
        None => match detect_primary_language(files) {
            Some(lang) => format!("Auto-detected ({})", lang.display_name()),
            None => "Auto-detected".to_string(),
        },
    };

    let mut entries = vec![
        ("Backend".into(), backend_display),
        ("Language".into(), language),
        ("Concurrency".into(), format!("{concurrency} workers")),
        (
            "Features".into(),
            ui::format_features(enable_llm, enable_cve, cross_file, include_quality),
        ),
    ];
    if let Some(ref base) = args.diff_base {
        let scope = match diff_files {
            Some(n) => format!("{base} ({n} files changed)"),
            None => base.clone(),
        };
        entries.push(("Diff Scope".into(), scope));
    } else {
        entries.push(("Files".into(), files.len().to_string()));
    }
    entries.push(("Min severity".into(), args.severity.clone()));

    ui::print_config_tree("⚙️  Configuration", &entries);
    println!();
}

/// Majority language among scan targets (Unknown ignored).
fn detect_primary_language(files: &[PathBuf]) -> Option<Language> {
    let mut counts: std::collections::HashMap<Language, usize> = std::collections::HashMap::new();
    for path in files {
        let lang = Language::from_path(&path.display().to_string());
        if lang != Language::Unknown {
            *counts.entry(lang).or_default() += 1;
        }
    }
    counts
        .into_iter()
        .max_by_key(|(_, n)| *n)
        .map(|(lang, _)| lang)
}

fn format_backend_display(backend_label: &str) -> String {
    if backend_label.starts_with("cloud") {
        if let Ok(key) = std::env::var("JOKALALA_API_KEY") {
            return format!(
                "Cloud (API key: {})",
                theme::mask_api_key(&key)
            );
        }
        return "Cloud".to_string();
    }
    if backend_label.starts_with("local") {
        return format!("Local ({backend_label})");
    }
    if backend_label.contains("offline") {
        return "Offline".to_string();
    }
    backend_label.to_string()
}

fn print_offline_guidance(forced: bool, terminal_mode: bool) {
    if forced {
        theme::warning("offline mode uses substring heuristics only; results are not a full security audit");
        return;
    }
    theme::warning("analyzer unavailable — using OFFLINE pattern engine (not full SAST)");
    if terminal_mode {
        eprintln!();
        eprintln!("  {}", theme::dim("To use cloud analysis, set your API key:"));
        eprintln!();
        eprintln!("    {}", "export JOKALALA_API_KEY=jkl_your_key".cyan());
        eprintln!();
        eprintln!(
            "  {}",
            theme::dim("Or start the local analyzer: jokalala serve")
        );
        eprintln!(
            "  {}",
            theme::dim("Or run offline explicitly: jokalala scan --offline")
        );
        eprintln!();
        eprintln!("  {}", theme::dim("Offline mode has limited features:"));
        eprintln!("    {} Basic security rules", "✓".green());
        eprintln!("    {} LLM analysis", theme::dim("✗"));
        eprintln!("    {} CVE lookup", theme::dim("✗"));
        eprintln!("    {} Cross-file analysis", theme::dim("✗"));
    } else {
        eprintln!(
            "  {}",
            theme::dim(
                "└─ set JOKALALA_API_KEY for cloud analysis, or start the local analyzer service"
            )
        );
    }
}

/// Changed files a grammar parser can cover. YAML, JSON, and policy files
/// are not included. Trusted excludes still drop corpora and rule templates.
fn diff_grammar_sources(
    map: &crate::diff_scope::DiffLineMap,
    exclude: &[String],
    root: &Path,
) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for rel in map.keys() {
        let path = root.join(rel);
        if !path.is_file() || !grammar_backed(Path::new(rel)) {
            continue;
        }
        if path_matches_exclude_under(root, &path, exclude) {
            continue;
        }
        files.push(path);
    }
    files.sort();
    files
}

/// Languages the analyzer parses. IaC and config formats are not in this set,
/// so `--fail-on-parse` does not treat them as coverage loss.
fn grammar_backed(path: &Path) -> bool {
    use crate::analyzer::types::Language;
    matches!(
        Language::from_path(&path.to_string_lossy()),
        Language::JavaScript
            | Language::TypeScript
            | Language::Python
            | Language::Java
            | Language::CSharp
            | Language::Go
            | Language::Rust
            | Language::Ruby
            | Language::Php
            | Language::C
            | Language::Cpp
    )
}

/// Resolve file patterns to actual file paths
fn resolve_files(patterns: &[String], exclude: &[String]) -> Result<Vec<PathBuf>> {
    let mut files = HashSet::new();
    let mut glob_patterns = Vec::new();

    for pattern in patterns {
        // Check if it's a direct file path
        let path = Path::new(pattern);
        if path.is_file() {
            // Explicit paths on the CLI always win over exclude/ignore —
            // otherwise `scan fixtures/demo.ts` is a silent no-op when
            // .jokalalarc excludes **/fixtures/**.
            files.insert(path.canonicalize().unwrap_or_else(|_| path.to_path_buf()));
            continue;
        }
        if path.is_dir() {
            // A bare directory arg (e.g. `.` or `src`) means "everything
            // under here". Without expanding it, `.` is compiled as a
            // literal glob::Pattern that only matches a path component
            // equal to ".", so `scan .` silently finds nothing.
            let trimmed = pattern.trim_end_matches(['/', '\\']);
            glob_patterns.push(if trimmed.is_empty() || trimmed == "." {
                "**/*".to_string()
            } else {
                format!("{trimmed}/**/*")
            });
            continue;
        }
        glob_patterns.push(pattern.clone());
    }

    // Single pruned tree walk for all remaining glob patterns at once —
    // excluded directories (node_modules, target, dist, .git, ...) are
    // skipped during traversal instead of being walked and filtered after
    // the fact, which is what made scanning a real monorepo appear to hang.
    files.extend(crate::file_walk::expand_include_patterns(
        &glob_patterns,
        exclude,
    )?);

    let mut result: Vec<_> = files.into_iter().collect();
    result.sort();
    Ok(result)
}

fn repo_has_lockfile() -> bool {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    for name in [
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "poetry.lock",
        "Pipfile.lock",
    ] {
        if cwd.join(name).is_file() {
            return true;
        }
    }
    false
}

#[allow(dead_code)]
struct AblationPlan {
    data_flow: bool,
    taint: bool,
    cross_file: bool,
    classifiers: bool,
    precision_high: bool,
    llm: bool,
    require_diff: bool,
}

fn ablation_plan(letter: &str) -> Result<AblationPlan> {
    let plan = match letter.trim().to_ascii_lowercase().as_str() {
        "a" => AblationPlan {
            data_flow: false,
            taint: false,
            cross_file: false,
            classifiers: false,
            precision_high: false,
            llm: false,
            require_diff: false,
        },
        "b" => AblationPlan {
            data_flow: true,
            taint: true,
            cross_file: false,
            classifiers: false,
            precision_high: false,
            llm: false,
            require_diff: false,
        },
        "c" => AblationPlan {
            data_flow: true,
            taint: true,
            cross_file: true,
            classifiers: false,
            precision_high: false,
            llm: false,
            require_diff: false,
        },
        "d" => AblationPlan {
            data_flow: true,
            taint: true,
            cross_file: true,
            classifiers: true,
            precision_high: false,
            llm: false,
            require_diff: false,
        },
        "e" => AblationPlan {
            data_flow: true,
            taint: true,
            cross_file: true,
            classifiers: true,
            precision_high: true,
            llm: false,
            require_diff: false,
        },
        "f" => AblationPlan {
            data_flow: true,
            taint: true,
            cross_file: true,
            classifiers: true,
            precision_high: true,
            llm: false,
            require_diff: true,
        },
        "g" => AblationPlan {
            data_flow: true,
            taint: true,
            cross_file: true,
            classifiers: true,
            precision_high: false,
            llm: true,
            require_diff: false,
        },
        _ => anyhow::bail!("--ablation must be a, b, c, d, e, f, or g"),
    };
    Ok(plan)
}

fn cross_file_enabled(args: &ScanArgs) -> bool {
    if let Some(letter) = args.ablation.as_deref() {
        if let Ok(plan) = ablation_plan(letter) {
            if !plan.cross_file {
                return false;
            }
        }
    }
    !args.no_cross_file || args.pro
}

fn stamp_ablation(options: &mut crate::analyzer::types::AnalysisOptions, args: &ScanArgs) {
    let Some(letter) = args.ablation.as_deref() else {
        return;
    };
    let Ok(plan) = ablation_plan(letter) else {
        return;
    };
    options.ablation = Some(letter.trim().to_ascii_lowercase());
    options.enable_data_flow_analysis = plan.data_flow;
    options.enable_taint_analysis = plan.taint;
    options.precision_mode = Some(
        if plan.precision_high {
            "high"
        } else {
            "default"
        }
        .to_string(),
    );
}

fn resolve_precision_mode(args: &ScanArgs, pro: bool) -> Option<String> {
    if args
        .precision
        .as_deref()
        .map(|p| p.eq_ignore_ascii_case("high"))
        .unwrap_or(false)
    {
        return Some("high".to_string());
    }
    if args.precision.is_some() {
        return args.precision.clone();
    }
    if pro {
        return Some("high".to_string());
    }
    None
}

fn analysis_options(
    config: &Config,
    enable_llm: bool,
    enable_cve: bool,
    timeout_ms: u64,
    language: Option<&str>,
    include_quality: bool,
    precision_mode: Option<&str>,
    offline_mode: bool,
    skip_cache: bool,
) -> AnalysisOptions {
    let rule_packs = config.resolve_rule_packs(language);
    AnalysisOptions {
        enable_llm,
        enable_cve,
        min_severity: None,
        enable_taint_analysis: config.analyzer.security.enable_taint_analysis,
        enable_data_flow_analysis: config.analyzer.security.enable_data_flow_analysis,
        timeout_ms: Some(timeout_ms),
        rule_packs: if rule_packs.is_empty() {
            None
        } else {
            Some(rule_packs)
        },
        include_quality_checks: include_quality,
        include_cost_impact: if include_quality { Some(true) } else { None },
        precision_mode: precision_mode.map(|s| s.to_string()),
        offline_mode,
        has_lockfile: repo_has_lockfile(),
        skip_cache,
        max_taint_depth: Some(config.analyzer.security.max_taint_depth),
        ..Default::default()
    }
}

/// Scan files using the local analyzer service
fn resolve_scan_language(args: &ScanArgs, file_path: &Path) -> Option<String> {
    if let Some(ref lang) = args.language {
        let parsed = Language::parse(lang);
        if parsed != Language::Unknown {
            return Some(parsed.as_str().to_string());
        }
    }
    let from_path = Language::from_path(&file_path.display().to_string());
    if from_path != Language::Unknown {
        return Some(from_path.as_str().to_string());
    }
    let ext = file_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    let from_ext = Language::from_extension(ext);
    if from_ext != Language::Unknown {
        return Some(from_ext.as_str().to_string());
    }
    None
}

async fn scan_with_local(
    files: &[PathBuf],
    args: &ScanArgs,
    config: &Config,
    client: &AnalyzerClient,
    progress: &ProgressBar,
    enable_llm: bool,
    enable_cve: bool,
    concurrency: usize,
    timeout_ms: u64,
    stream: Arc<AtomicBool>,
) -> Result<ScanResults> {
    let cross_file = cross_file_enabled(args);
    let include_quality = args.quality || args.pro;
    let precision_mode = resolve_precision_mode(args, args.pro);
    let concurrency = concurrency.max(1);
    let mut results = Vec::new();
    let mut total_issues = 0;
    let mut failed_files = 0usize;

    // Process in small chunks so we never queue hundreds of in-flight HTTP
    // requests against a single Node analyzer process.
    for chunk in files.chunks(concurrency) {
        let mut handles: Vec<(
            PathBuf,
            tokio::task::JoinHandle<(PathBuf, Result<AnalysisResult>)>,
        )> = Vec::with_capacity(chunk.len());
        for file_path in chunk {
            let file_path = file_path.clone();
            let client = client.clone();
            let language = resolve_scan_language(args, &file_path);
            let mut options = analysis_options(
                config,
                enable_llm,
                enable_cve,
                timeout_ms,
                language.as_deref(),
                include_quality,
                precision_mode.as_deref(),
                false,
                args.skip_cache,
            );
            stamp_ablation(&mut options, args);

            let trust_base = args.diff_base.is_some();
            let task_path = file_path.clone();
            let handle = tokio::spawn(async move {
                let code = match tokio::fs::read_to_string(&file_path).await {
                    Ok(c) => c,
                    Err(e) => {
                        return (
                            file_path,
                            Err(anyhow::anyhow!("Failed to read file: {}", e)),
                        );
                    }
                };
                let code = if trust_base {
                    crate::suppress::neutralize_inline_suppressions(&code)
                } else {
                    code
                };

                // Empty sources are valid; avoid a pointless 400 round-trip.
                if code.is_empty() {
                    return (
                        file_path,
                        Ok(AnalysisResult {
                            success: true,
                            ..Default::default()
                        }),
                    );
                }
                if let Some(reason) = upload_too_large(&code) {
                    return (file_path, Err(anyhow::anyhow!(reason)));
                }

                if cross_file {
                    if let Some(file_map) =
                        build_cross_file_map(&file_path, &code, language.as_deref())
                    {
                        let entry_path =
                            file_path.display().to_string().replace('\\', "/");
                        options.file_map = Some(file_map);
                        options.entry_path = Some(entry_path);
                    }
                }

                let result = analyze_local_with_retry(
                    &client,
                    &file_path,
                    &code,
                    language.as_deref(),
                    options,
                    3,
                )
                .await;
                (file_path, result)
            });
            handles.push((task_path, handle));
        }

        for (task_path, handle) in handles {
            let joined = handle.await;
            let (file_path, result) = match joined {
                Ok(pair) => pair,
                Err(e) => {
                    failed_files += 1;
                    progress.inc(1);
                    progress.println(format!(
                        "{} Scan worker panicked: {e}",
                        "Warning:".yellow()
                    ));
                    results.push((
                        task_path.display().to_string(),
                        AnalysisResult {
                            success: false,
                            error: Some(format!("scan worker panicked: {e}")),
                            ..Default::default()
                        },
                    ));
                    continue;
                }
            };
            let file_str = file_path.display().to_string();
            progress.inc(1);

            match result {
                Ok(analysis) => {
                    total_issues += analysis.security_issues.len();
                    if stream.load(Ordering::Relaxed) {
                        stream_findings(progress, &file_str, &analysis);
                    }
                    results.push((file_str, analysis));
                }
                Err(e) => {
                    failed_files += 1;
                    progress.println(format!(
                        "{} Failed to analyze {}: {}",
                        "Warning:".yellow(),
                        terminal_text(&short_display_path(&file_str), 160),
                        truncate_err(&e.to_string(), 120)
                    ));
                    results.push((
                        file_str,
                        AnalysisResult {
                            success: false,
                            error: Some(e.to_string()),
                            ..Default::default()
                        },
                    ));
                }
            }
        }
    }

    if failed_files > 0 {
        progress.println(format!(
            "{} {failed_files} file(s) were not analyzed",
            "Warning:".yellow()
        ));
    }

    Ok(ScanResults {
        files: results,
        total_issues,
        scan_duration_ms: 0,
        summary: None,
        provenance: None,
    })
}

async fn analyze_local_with_retry(
    client: &AnalyzerClient,
    file_path: &Path,
    code: &str,
    language: Option<&str>,
    options: AnalysisOptions,
    retries: u32,
) -> Result<AnalysisResult> {
    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 0..=retries {
        match client
            .analyze_file(
                &file_path.display().to_string(),
                code,
                language,
                Some(options.clone()),
            )
            .await
        {
            Ok(r) => return Ok(r),
            Err(e) => {
                last_err = Some(e);
                if attempt < retries {
                    let _ = crate::analyzer::engine_spawn::ensure_local_engine(client).await;
                    let delay_ms = (400u64 * 2u64.saturating_pow(attempt)).min(5_000);
                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("analysis failed")))
}

/// Scan files using the cloud API
async fn scan_with_cloud(
    files: &[PathBuf],
    args: &ScanArgs,
    config: &Config,
    cloud: &CloudApiClient,
    progress: &ProgressBar,
    enable_llm: bool,
    enable_cve: bool,
    concurrency: usize,
    timeout_ms: u64,
    stream: Arc<AtomicBool>,
) -> Result<ScanResults> {
    let cross_file = cross_file_enabled(args);
    let include_quality = args.quality || args.pro;
    let precision_mode = resolve_precision_mode(args, args.pro);
    use std::sync::Arc as StdArc;
    let semaphore = StdArc::new(tokio::sync::Semaphore::new(concurrency.max(1)));
    let mut handles: Vec<(
        PathBuf,
        tokio::task::JoinHandle<(PathBuf, Result<AnalysisResult>)>,
    )> = Vec::new();

    for file_path in files {
        let file_path = file_path.clone();
        let cloud = cloud.clone();
        let language = resolve_scan_language(args, &file_path);
        let mut options = analysis_options(
            config,
            enable_llm,
            enable_cve,
            timeout_ms,
            language.as_deref(),
            include_quality,
            precision_mode.as_deref(),
            false,
            args.skip_cache,
        );
        stamp_ablation(&mut options, args);
        let sem = StdArc::clone(&semaphore);

        let trust_base = args.diff_base.is_some();
        let task_path = file_path.clone();
        let handle = tokio::spawn(async move {
            let _permit = sem.acquire().await;
            let code = match tokio::fs::read_to_string(&file_path).await {
                Ok(c) => c,
                Err(e) => {
                    return (file_path, Err(anyhow::anyhow!("Failed to read file: {}", e)));
                }
            };
            let code = if trust_base {
                crate::suppress::neutralize_inline_suppressions(&code)
            } else {
                code
            };
            if let Some(reason) = upload_too_large(&code) {
                return (file_path, Err(anyhow::anyhow!(reason)));
            }

            // P4c: attach relative-import siblings so cloud can run cross-file taint
            if cross_file {
                if let Some(file_map) =
                    build_cross_file_map(&file_path, &code, language.as_deref())
                {
                    let entry_path = file_path.display().to_string().replace('\\', "/");
                    options.file_map = Some(file_map);
                    options.entry_path = Some(entry_path);
                }
            }

            let result = cloud
                .analyze_file(
                    &file_path.display().to_string(),
                    &code,
                    language.as_deref(),
                    Some(options),
                )
                .await;
            (file_path, result)
        });
        handles.push((task_path, handle));
    }

    collect_scan_handles(handles, progress, stream).await
}

async fn collect_scan_handles(
    handles: Vec<(
        PathBuf,
        tokio::task::JoinHandle<(PathBuf, Result<AnalysisResult>)>,
    )>,
    progress: &ProgressBar,
    stream: Arc<AtomicBool>,
) -> Result<ScanResults> {
    let mut results = Vec::new();
    let mut total_issues = 0;
    let mut auth_failures = 0usize;
    let mut other_failures = 0usize;

    for (task_path, handle) in handles {
        let joined = handle.await;
        let (file_path, result) = match joined {
            Ok(pair) => pair,
            Err(e) => {
                other_failures += 1;
                progress.inc(1);
                progress.println(format!(
                    "{} Scan worker panicked: {}",
                    "Warning:".yellow(),
                    truncate_err(&e.to_string(), 120)
                ));
                results.push((
                    task_path.display().to_string(),
                    AnalysisResult {
                        success: false,
                        error: Some(format!("scan worker panicked: {e}")),
                        ..Default::default()
                    },
                ));
                continue;
            }
        };
        let file_str = file_path.display().to_string();

        progress.inc(1);

        match result {
            Ok(analysis) => {
                total_issues += analysis.security_issues.len();
                if stream.load(Ordering::Relaxed) {
                    stream_findings(progress, &file_str, &analysis);
                }
                results.push((file_str, analysis));
            }
            Err(e) => {
                let err = e.to_string();
                if is_cloud_auth_error(&err) {
                    auth_failures += 1;
                    if auth_failures == 1 {
                        progress.println(format!(
                            "{} Cloud authentication failed — stopping per-file spam",
                            "Warning:".yellow()
                        ));
                        progress.println(format!("  {}", theme::dim(&truncate_err(&err, 180))));
                        progress.println(format!(
                            "  {}",
                            theme::dim(
                                "Set a valid key:  $env:JOKALALA_API_KEY=\"jkl_…\"  (https://jokalala.com)"
                            )
                        ));
                    }
                } else {
                    other_failures += 1;
                    if other_failures <= 8 {
                        progress.println(format!(
                            "{} Failed to analyze {}: {}",
                            "Warning:".yellow(),
                            terminal_text(&short_display_path(&file_str), 160),
                            truncate_err(&err, 120)
                        ));
                    } else if other_failures == 9 {
                        progress.println(format!(
                            "{}",
                            theme::dim("  … further analysis errors suppressed")
                        ));
                    }
                }
                results.push((
                    file_str,
                    AnalysisResult {
                        success: false,
                        error: Some(err),
                        ..Default::default()
                    },
                ));
            }
        }
    }

    if auth_failures > 0 && total_issues == 0 {
        anyhow::bail!(
            "Cloud auth failed for {auth_failures}/{} file(s). Set JOKALALA_API_KEY to a valid jkl_… key from https://jokalala.com (empty or missing Bearer causes 401).",
            results.len()
        );
    }

    Ok(ScanResults {
        files: results,
        total_issues,
        scan_duration_ms: 0,
        summary: None,
        provenance: None,
    })
}

fn is_cloud_auth_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("401")
        || lower.contains("unauthorized")
        || lower.contains("sign in required")
        || lower.contains("invalid api key")
        || lower.contains("jokalala_api_key")
}

fn upload_too_large(code: &str) -> Option<&'static str> {
    if code.len() > crate::analyzer::file_map::MAX_FILE_MAP_FILE_BYTES {
        Some("file exceeds the 512KB upload limit and was not sent")
    } else {
        None
    }
}

/// `js-exec-variable-command` from an older cloud pack matches every `.exec(`.
/// Keep bare `exec` / `execSync` calls, `child_process.exec`, and any
/// `execSync` call. Drop `RegExp.prototype.exec` and other `.exec` methods.
fn drop_regexp_exec_false_positives(results: &mut crate::analyzer::types::ScanResults) -> usize {
    let mut dropped = 0usize;
    let mut cache: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for (file_path, result) in &mut results.files {
        let lines = source_lines_cached(file_path, &mut cache);
        let before = result.security_issues.len();
        result.security_issues.retain(|issue| {
            if !is_exec_variable_rule(issue.rule_id.as_deref()) {
                return true;
            }
            let line = lines
                .get(issue.line.saturating_sub(1) as usize)
                .map(String::as_str)
                .unwrap_or("");
            line_is_shell_exec(line)
        });
        dropped += before - result.security_issues.len();
    }
    results.total_issues = results
        .files
        .iter()
        .map(|(_, result)| result.security_issues.len())
        .sum();
    dropped
}

fn is_exec_variable_rule(rule_id: Option<&str>) -> bool {
    let Some(id) = rule_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let key = id.rsplit(['/', ':']).next().unwrap_or(id);
    key.eq_ignore_ascii_case("js-exec-variable-command")
}

fn line_is_shell_exec(line: &str) -> bool {
    use regex::Regex;
    use std::sync::OnceLock;
    static CHILD: OnceLock<Regex> = OnceLock::new();
    static CALL: OnceLock<Regex> = OnceLock::new();
    let child = CHILD.get_or_init(|| {
        Regex::new(r"child_process\s*\.\s*(?:exec|execSync)\s*\(\s*[A-Za-z_$][\w$]*\s*[,)]")
            .expect("child_process exec pattern")
    });
    let call = CALL.get_or_init(|| {
        Regex::new(r"(?:exec|execSync)\s*\(\s*[A-Za-z_$][\w$]*\s*[,)]").expect("exec call pattern")
    });
    if child.is_match(line) {
        return true;
    }
    for found in call.find_iter(line) {
        let prev = line[..found.start()].chars().next_back();
        let method = prev.is_some_and(|c| c == '.' || c.is_ascii_alphanumeric() || c == '_');
        if !method || found.as_str().starts_with("execSync") {
            return true;
        }
    }
    false
}

fn source_lines_cached(file_path: &str, cache: &mut std::collections::HashMap<String, Vec<String>>) -> Vec<String> {
    if let Some(lines) = cache.get(file_path) {
        return lines.clone();
    }
    let readable = file_path
        .trim()
        .trim_start_matches(r"\\?\")
        .trim_start_matches("//?/");
    let lines: Vec<String> = std::fs::read_to_string(readable)
        .map(|text| text.split('\n').map(|line| line.to_string()).collect())
        .unwrap_or_default();
    cache.insert(file_path.to_string(), lines.clone());
    lines
}

fn path_matches_exclude(path: &Path, exclude: &[String]) -> bool {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    path_matches_exclude_under(&cwd, path, exclude)
}

/// Same exclude globs as a directory walk. `root` is the working tree.
/// Canonical `\\?\` paths and a case-different Windows prefix still match
/// patterns written as repo-relative globs (`lib/services/static-analyzer/**`).
fn path_matches_exclude_under(root: &Path, path: &Path, exclude: &[String]) -> bool {
    if exclude.is_empty() {
        return false;
    }
    let rel = crate::file_walk::relative_under_root(root, path);
    let rel_str = rel
        .as_ref()
        .map(|p| p.to_string_lossy().replace('\\', "/"));
    let full = {
        let raw = path.to_string_lossy();
        let raw = raw
            .strip_prefix(r"\\?\")
            .or_else(|| raw.strip_prefix("//?/"))
            .unwrap_or(raw.as_ref());
        raw.replace('\\', "/")
    };
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    exclude.iter().any(|pat| {
        glob::Pattern::new(pat).is_ok_and(|p| {
            rel.as_ref().is_some_and(|r| p.matches_path(r))
                || rel_str
                    .as_ref()
                    .is_some_and(|r| p.matches(r) || p.matches_path(Path::new(r)))
                || p.matches(&full)
                || p.matches(name)
                || p.matches_path(Path::new(&full))
        })
    })
}

fn truncate_err(s: &str, max: usize) -> String {
    terminal_text(s, max)
}

/// Drop control and bidi/format characters before anything from a backend
/// or a path is written to the terminal.
fn terminal_text(s: &str, max: usize) -> String {
    let cleaned: String = s.chars().filter(|c| !is_unsafe_terminal_char(*c)).collect();
    if cleaned.chars().count() <= max {
        cleaned
    } else {
        let t: String = cleaned.chars().take(max.saturating_sub(1)).collect();
        format!("{t}…")
    }
}

fn is_unsafe_terminal_char(c: char) -> bool {
    if c.is_control() {
        return true;
    }
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn short_display_path(path: &str) -> String {
    let p = Path::new(path.trim_start_matches(r"\\?\"));
    // Prefer repo-relative path so `route.ts` is actionable in monorepos
    if let Ok(cwd) = std::env::current_dir() {
        if let Ok(rel) = p.strip_prefix(&cwd) {
            return rel.display().to_string().replace('\\', "/");
        }
        // Also try canonicalized forms when cwd/path differ by prefix style
        if let (Ok(abs_cwd), Ok(abs_p)) = (cwd.canonicalize(), p.canonicalize()) {
            if let Ok(rel) = abs_p.strip_prefix(&abs_cwd) {
                return rel.display().to_string().replace('\\', "/");
            }
        }
    }
    // Fallback: keep the path as given (normalized slashes), not basename-only
    p.display().to_string().replace('\\', "/")
}

/// Scan files in offline mode using pattern matching
async fn scan_offline(
    files: &[PathBuf],
    args: &ScanArgs,
    progress: &ProgressBar,
    stream: &AtomicBool,
) -> Result<ScanResults> {
    let mut results = Vec::new();
    let mut total_issues = 0;

    for file_path in files {
        let file_str = file_path.display().to_string();

        let code = match tokio::fs::read_to_string(file_path).await {
            Ok(c) => c,
            Err(e) => {
                eprintln!(
                    "{} Failed to read {}: {}",
                    "Warning:".yellow(),
                    file_str,
                    e
                );
                progress.inc(1);
                continue;
            }
        };

        // Detect language — accept names (`typescript`) or path / extension
        let language = if let Some(ref lang) = args.language {
            Language::parse(lang)
        } else {
            let from_path = Language::from_path(&file_str);
            if from_path != Language::Unknown {
                from_path
            } else {
                let ext = file_path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("");
                Language::from_extension(ext)
            }
        };

        let analysis = OfflineAnalyzer::analyze(&code, language);
        total_issues += analysis.security_issues.len();
        if stream.load(Ordering::Relaxed) {
            stream_findings(progress, &file_str, &analysis);
        }
        results.push((file_str, analysis));

        progress.inc(1);
    }

    Ok(ScanResults {
        files: results,
        total_issues,
        scan_duration_ms: 0,
        summary: None,
        provenance: None,
    })
}

fn resolve_stream(args: &ScanArgs, terminal_mode: bool) -> bool {
    if args.no_stream {
        return false;
    }
    // Opt-in only — default UX is the rich grouped report (Claude/Gemini style).
    args.stream && terminal_mode
}

/// Print compact finding lines above the progress bar (indicatif-safe).
fn stream_findings(progress: &ProgressBar, file: &str, analysis: &AnalysisResult) {
    for issue in &analysis.security_issues {
        let sev = format!("{:?}", issue.severity).to_uppercase();
        let line = format!(
            "  {} {sev:<8} {} {}:{}",
            theme::severity(issue.severity, "●"),
            theme::accent(&terminal_text(&issue.issue_type, 80)),
            theme::dim(&terminal_text(&short_display_path(file), 160)),
            issue.line
        );
        progress.println(line);
    }
}

/// Whether this scan should request LLM enhancement.
///
/// - Offline: never
/// - Cloud: `--pro` requests Stage-2 (server keys); ignore local `llm.enabled`
/// - Local: `--pro` OR `config.llm.enabled` (needs local provider keys)
/// - `--no-llm` always wins
fn resolve_enable_llm(
    no_llm: bool,
    config_llm_enabled: bool,
    cloud_backend: bool,
    offline_backend: bool,
    pro: bool,
) -> bool {
    if no_llm || offline_backend {
        return false;
    }
    if cloud_backend {
        return pro;
    }
    // Local Pro should exercise Stage-2 FP reduction when the service has keys.
    pro || config_llm_enabled
}

/// Create the output file's parent directory and confirm the file is
/// writable, so path mistakes surface immediately instead of after the scan.
fn prepare_output_path(path: &Path) -> Result<()> {
    crate::output::prepare_report_path(path)
}

/// Print scan summary (non-terminal / legacy path)
fn print_summary(results: &ScanResults, duration: std::time::Duration) {
    theme::section("Summary");

    let (critical, high, medium, low) = results.count_by_severity();
    let files_with_issues = results.files_with_issues().len();

    println!(
        "\n  {}   {}   {}   {}",
        theme::severity(Severity::Critical, &format!("✗ {critical} critical")),
        theme::severity(Severity::High, &format!("✗ {high} high")),
        theme::severity(Severity::Medium, &format!("⚠ {medium} medium")),
        theme::severity(Severity::Low, &format!("● {low} low")),
    );
    println!(
        "  {}",
        theme::dim(&format!(
            "{} files scanned, {} with issues, in {:.2}s",
            results.files.len(),
            files_with_issues,
            duration.as_secs_f64()
        ))
    );

    let suppressed: u32 = results
        .files
        .iter()
        .map(|(_, r)| r.metadata.suppressed_by_comments)
        .sum();
    if suppressed > 0 {
        println!(
            "  {}",
            theme::dim(&format!(
                "{suppressed} finding(s) suppressed by jokalala-ignore comments"
            ))
        );
    }

    println!();
    if critical > 0 || high > 0 {
        theme::error(&format!(
            "{} blocking issue(s) — {} critical, {} high",
            critical + high,
            critical,
            high
        ));
        theme::hint("run `jokalala fix` to apply fixes interactively");
    } else if results.total_issues > 0 {
        theme::warning(&format!(
            "{} non-blocking issue(s) found",
            results.total_issues
        ));
    } else {
        theme::success(&"no security issues found — clean scan".green().to_string());
    }
}

/// Rich summary panel + next steps for terminal scan output.
fn print_summary_enhanced(
    results: &ScanResults,
    duration: std::time::Duration,
    backend_label: &str,
    opts: &TerminalRenderOpts,
) {
    let (critical, high, medium, low) = results.count_by_severity();
    let files_with_issues = results.files_with_issues().len();
    let fixable = results
        .files
        .iter()
        .flat_map(|(_, r)| r.security_issues.iter())
        .filter(|i| i.fix_suggestion.as_ref().is_some_and(|s| !s.is_empty()))
        .count();
    let total = results.total_issues;
    let fix_pct = if total == 0 {
        0
    } else {
        (fixable * 100) / total
    };

    let hidden = |n: usize, collapsed: bool| -> String {
        if collapsed && n > 0 {
            " (hidden)".into()
        } else {
            String::new()
        }
    };
    let collapse_lower = !opts.expand_lower();

    let failed = results
        .files
        .iter()
        .filter(|(_, r)| !r.success)
        .count();

    let mut lines = vec![
        format!(
            "Files scanned:     {} ({} with issues)",
            results.files.len(),
            files_with_issues
        ),
        format!("Findings:          {total} total"),
        format!("  ├─ Critical:     {critical}  🔴"),
        format!("  ├─ High:         {high}  🟠"),
        format!(
            "  ├─ Medium:       {medium}  🟡{}",
            hidden(medium, collapse_lower)
        ),
        format!(
            "  └─ Low:          {low}  🔵{}",
            hidden(low, collapse_lower)
        ),
        format!("Analysis time:     {:.2}s", duration.as_secs_f64()),
        format!("Backend:           {backend_label}"),
    ];
    if let Some(ref summary) = results.summary {
        lines.push(format!(
            "Status:            {}",
            crate::llm_summary::format_llm_status_line(summary)
        ));
        if matches!(summary.llm_status.as_str(), "DEGRADED" | "FAILED") {
            lines.push(
                "Note:              Results reflect static rule-based detection for failed LLM calls."
                    .into(),
            );
            lines.push(
                "                   To enforce genuine LLM analysis in CI, pass --require-llm."
                    .into(),
            );
        }
    }
    if failed > 0 {
        lines.push(format!(
            "Failed analyses:   {failed}/{}",
            results.files.len()
        ));
    }
    if total > 0 {
        lines.push(format!(
            "Fix coverage:      {fixable}/{total} auto-fixable ({fix_pct}%)"
        ));
    }

    let suppressed: u32 = results
        .files
        .iter()
        .map(|(_, r)| r.metadata.suppressed_by_comments)
        .sum();
    if suppressed > 0 {
        lines.push(format!(
            "Suppressed:        {suppressed} via jokalala-ignore"
        ));
    }

    ui::print_summary_panel("📊 Summary", &lines);

    println!();
    if failed > 0 && total == 0 {
        theme::warning(&format!(
            "{failed} file(s) failed analysis — this is not a clean scan"
        ));
    } else if critical > 0 {
        println!(
            "  {}  {} critical vulnerabilities block deployment",
            "⚠️".yellow(),
            critical
        );
    } else if high > 0 {
        theme::warning(&format!(
            "{high} high-severity vulnerabilities need attention"
        ));
    } else if results.total_issues > 0 {
        theme::warning(&format!(
            "{} non-blocking issue(s) found",
            results.total_issues
        ));
    } else {
        theme::success("no security issues found — clean scan");
    }

    let next = ui::NextStepsContext::from_results(results, opts.quality_enabled);
    ui::print_next_steps(&next);
}

#[cfg(test)]
mod tests {
    use super::{ablation_plan, count_blocking_findings, resolve_enable_llm};
    use crate::analyzer::types::{
        AnalysisResult, ScanResults, SecurityIssue, Severity,
    };
    use std::path::Path;

    fn issue_at(sev: Severity) -> SecurityIssue {
        SecurityIssue {
            issue_type: "test".into(),
            severity: sev,
            line: 1,
            column: None,
            end_line: None,
            message: "test".into(),
            code_snippet: None,
            cvss_score: None,
            cwe_id: None,
            cve_ids: vec![],
            confidence: None,
            ml_enhanced: None,
            ml_confidence: None,
            fix_suggestion: None,
            references: vec![],
            owasp_category: None,
            rule_id: Some("test-rule".into()),
            tags: vec![],
            detection_sources: vec![],
            cost_impact: None,
            trace_lines: vec![],
            sanitizers: vec![],
        }
    }

    fn results_with(issues: Vec<SecurityIssue>) -> ScanResults {
        let n = issues.len();
        ScanResults {
            files: vec![(
                "a.ts".into(),
                AnalysisResult {
                    security_issues: issues,
                    ..Default::default()
                },
            )],
            total_issues: n,
            scan_duration_ms: 0,
            summary: None,
            provenance: None,
        }
    }

    #[test]
    fn fail_on_critical_ignores_high_after_filters() {
        // Root cause (R41 P0-03): SARIF maps both Critical and High → level "error",
        // but `--fail-on critical` counts only Severity::Critical. Remapped or native
        // High findings therefore appear in SARIF as errors while exit stays 0.
        let high_only = results_with(vec![issue_at(Severity::High)]);
        assert_eq!(count_blocking_findings(&high_only, Severity::Critical), 0);
        assert_eq!(count_blocking_findings(&high_only, Severity::High), 1);
    }

    #[test]
    fn fail_on_threshold_matches_remaining_finding_count() {
        let mixed = results_with(vec![
            issue_at(Severity::Critical),
            issue_at(Severity::High),
            issue_at(Severity::Medium),
            issue_at(Severity::Low),
        ]);
        assert_eq!(count_blocking_findings(&mixed, Severity::Critical), 1);
        assert_eq!(count_blocking_findings(&mixed, Severity::High), 2);
        assert_eq!(count_blocking_findings(&mixed, Severity::Medium), 3);
        assert_eq!(count_blocking_findings(&mixed, Severity::Low), 4);
        assert_eq!(
            count_blocking_findings(&mixed, Severity::High),
            mixed
                .files
                .iter()
                .flat_map(|(_, r)| r.security_issues.iter())
                .filter(|i| i.severity.level() >= Severity::High.level())
                .count(),
            "exit gate count must equal post-filter findings ≥ threshold"
        );
    }

    #[test]
    fn ablation_letters_match_the_frozen_stages() {
        let a = ablation_plan("A").unwrap();
        assert!(!a.data_flow && !a.cross_file && !a.classifiers && !a.llm);
        let b = ablation_plan("b").unwrap();
        assert!(b.data_flow && !b.cross_file && !b.classifiers);
        let c = ablation_plan("c").unwrap();
        assert!(c.cross_file && !c.classifiers);
        let d = ablation_plan("d").unwrap();
        assert!(d.classifiers && !d.precision_high && !d.llm);
        let f = ablation_plan("f").unwrap();
        assert!(f.precision_high && f.require_diff && !f.llm);
        let g = ablation_plan("g").unwrap();
        assert!(g.llm && g.classifiers && !g.precision_high && !g.require_diff);
        assert!(ablation_plan("h").is_err());
    }

    #[test]
    fn cloud_pro_enables_llm_even_when_config_disabled() {
        assert!(resolve_enable_llm(
            false, /* no_llm */
            false, /* config_llm_enabled */
            true,  /* cloud */
            false, /* offline */
            true,  /* pro */
        ));
    }

    #[test]
    fn cloud_without_pro_skips_llm() {
        assert!(!resolve_enable_llm(false, false, true, false, false));
        // Even if local config wants LLM, free cloud stays Stage-1 (server also gates).
        assert!(!resolve_enable_llm(false, true, true, false, false));
    }

    #[test]
    fn no_llm_flag_wins_over_pro_cloud() {
        assert!(!resolve_enable_llm(true, true, true, false, true));
    }

    #[test]
    fn local_pro_enables_llm_even_when_config_disabled() {
        assert!(resolve_enable_llm(false, false, false, false, true));
        assert!(resolve_enable_llm(false, true, false, false, false));
        assert!(!resolve_enable_llm(false, false, false, false, false));
    }

    #[test]
    fn local_respects_config_llm_enabled() {
        assert!(!resolve_enable_llm(false, false, false, false, false));
        assert!(resolve_enable_llm(false, true, false, false, false));
    }

    #[test]
    fn offline_never_enables_llm() {
        assert!(!resolve_enable_llm(false, true, false, true, true));
    }

    #[test]
    fn truncate_err_strips_terminal_controls() {
        let raw = "fail \u{1b}[2J\u{1b}[H before\u{202E}after";
        let shown = super::truncate_err(raw, 180);
        assert!(!shown.contains('\u{1b}'));
        assert!(!shown.contains('\u{202E}'));
        assert!(shown.contains("fail"));
        assert!(shown.contains("beforeafter"));
    }

    #[test]
    fn shell_exec_keeps_commands_and_drops_regexp_exec() {
        // jokalala-ignore
        assert!(super::line_is_shell_exec("exec(cmd)"));
        // jokalala-ignore
        assert!(super::line_is_shell_exec("execSync(cmd)"));
        // jokalala-ignore
        assert!(super::line_is_shell_exec("child_process.exec(cmd)"));
        // jokalala-ignore
        assert!(super::line_is_shell_exec("wrapper.execSync(cmd)"));
        assert!(!super::line_is_shell_exec(").exec(window)"));
        assert!(!super::line_is_shell_exec("const m = re.exec(code)"));
        assert!(!super::line_is_shell_exec("RegExp.prototype.exec(input)"));
        assert!(super::is_exec_variable_rule(Some(
            "pack:jokalala.javascript/js-exec-variable-command"
        )));
    }

    #[test]
    fn exclude_matches_explicit_secret_path() {
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join(".env");
        std::fs::write(&env, "TOKEN=1\n").unwrap();
        assert!(super::path_matches_exclude(&env, &["**/.env".into(), "*.env".into()]));
        assert!(!super::path_matches_exclude(
            &dir.path().join("app.ts"),
            &["**/.env".into()]
        ));
    }

    #[test]
    fn exclude_matches_canonical_analyzer_path_the_same_as_a_directory_scan() {
        let root = Path::new(r"C:\repo");
        let analyzer = Path::new(
            r"\\?\C:\repo\lib\services\static-analyzer\core\precision-gate.ts",
        );
        let test_file = Path::new(r"\\?\C:\repo\tests\static-analyzer\sarif-report.test.ts");
        let source = Path::new(r"\\?\C:\repo\cli-rust\src\diff_scope.rs");
        let exclude = [
            "lib/services/static-analyzer/**".to_string(),
            "**/*.test.*".to_string(),
        ];
        assert!(super::path_matches_exclude_under(root, analyzer, &exclude));
        assert!(super::path_matches_exclude_under(
            root, test_file, &exclude
        ));
        assert!(!super::path_matches_exclude_under(root, source, &exclude));
    }

    #[test]
    fn upload_limit_rejects_oversized_sources() {
        let big = "x".repeat(crate::analyzer::file_map::MAX_FILE_MAP_FILE_BYTES + 1);
        assert!(super::upload_too_large(&big).is_some());
        assert!(super::upload_too_large("let x = 1;\n").is_none());
    }

    #[test]
    fn ci_without_a_base_is_refused() {
        assert!(super::refuse_ci_without_base(true, false));
        assert!(!super::refuse_ci_without_base(true, true));
        assert!(!super::refuse_ci_without_base(false, false));
    }

    #[test]
    fn diff_base_and_ci_fail_closed_unless_coverage_is_allowed() {
        assert!(!super::strict_coverage_required(false, false, false));
        assert!(super::strict_coverage_required(true, false, false));
        assert!(super::strict_coverage_required(false, true, false));
        assert!(!super::strict_coverage_required(true, true, true));
    }

    #[test]
    fn coverage_losses_name_parse_size_and_worker_failures() {
        let mut parse_gap = AnalysisResult {
            success: true,
            ..Default::default()
        };
        parse_gap.metadata.parse_failed = true;
        parse_gap.metadata.parse_error =
            Some("tree-sitter reported 1 ERROR or MISSING node(s)".into());
        let mut unsupported = AnalysisResult {
            success: true,
            ..Default::default()
        };
        unsupported.metadata.parse_failed = true;
        unsupported.metadata.parse_error = Some("Unsupported language: markdown".into());
        let results = ScanResults {
            files: vec![
                ("Broken.java".into(), parse_gap),
                ("notes.md".into(), unsupported),
                (
                    "huge.java".into(),
                    AnalysisResult {
                        success: false,
                        error: Some(
                            "file exceeds the 512KB upload limit and was not sent".into(),
                        ),
                        ..Default::default()
                    },
                ),
                (
                    "panic.java".into(),
                    AnalysisResult {
                        success: false,
                        error: Some("scan worker panicked: boom".into()),
                        ..Default::default()
                    },
                ),
            ],
            total_issues: 0,
            scan_duration_ms: 0,
            summary: None,
            provenance: None,
        };
        let losses = super::coverage_losses(&results);
        let paths: Vec<&str> = losses.iter().map(|loss| loss.path.as_str()).collect();
        assert_eq!(paths, ["Broken.java", "huge.java", "panic.java"]);
        assert!(losses[0].reason.contains("ERROR"));
        assert!(losses[1].reason.contains("512KB"));
        assert!(losses[2].reason.contains("panicked"));
    }

    #[test]
    fn default_exit_threshold_is_high() {
        let threshold = super::exit_severity(None, false).unwrap();
        assert_eq!(threshold, Severity::High);
        let high_only = results_with(vec![issue_at(Severity::High)]);
        assert_eq!(super::count_blocking_findings(&high_only, threshold), 1);
        let medium_only = results_with(vec![issue_at(Severity::Medium)]);
        assert_eq!(
            super::count_blocking_findings(&medium_only, threshold),
            0
        );
    }

    #[test]
    fn prose_markdown_is_not_a_taint_target() {
        let juice = Path::new(".ai/skills/write-tests/patterns/cypress.md");
        assert!(super::is_prose_document(juice));
        assert!(super::is_prose_document(Path::new("README.markdown")));
        assert!(!super::is_prose_document(Path::new("src/app.ts")));
        assert!(!super::is_prose_document(Path::new("OwnerController.java")));
    }

    #[test]
    fn diff_sources_keep_analyzer_code_and_drop_workflow_yaml() {
        let root = Path::new("repo");
        let exclude = vec!["lib/services/static-analyzer/rules/**".to_string()];
        let keep = |rel: &str| {
            super::grammar_backed(Path::new(rel))
                && !super::path_matches_exclude_under(root, &root.join(rel), &exclude)
        };
        assert!(keep("lib/services/static-analyzer/core/data-flow-analyzer.ts"));
        assert!(keep("cli-rust/src/llm_summary.rs"));
        assert!(keep("tests/static-analyzer/data-flow-analyzer.test.ts"));
        assert!(!keep(".github/workflows/jokalala-sast.yml"));
        assert!(!keep(".jokalalarc.json"));
        assert!(!keep("lib/services/static-analyzer/rules/demo.ts"));
    }
}

