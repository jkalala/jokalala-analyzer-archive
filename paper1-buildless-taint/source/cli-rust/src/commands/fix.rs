//! Fix command - Interactively apply security fixes
//!
//! This command scans files for vulnerabilities and offers interactive
//! fix application with diff preview, post-apply verify, and git integration.

use crate::analyzer::{
    backend::AnalysisBackend,
    client::OfflineAnalyzer,
    remediations::{self, is_comment_only_patch, looks_like_advisory_prose, patch_safety_reason},
    types::{AnalysisOptions, FixRecommendation, Language, SecurityIssue},
    verify_fix::{
        classify_verify, FindingFingerprint, FixKind, VerifyCounters, VerifyStatus,
    },
};
use crate::config::Config;
use crate::git::GitOperations;
use crate::noise::{self, is_ai_heuristic_issue};
use crate::telemetry;
use crate::theme;
use crate::ui::{self, FixAction};
use anyhow::{Context, Result};
use clap::Args;
use colored::Colorize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Arguments for the fix command
#[derive(Args, Debug)]
pub struct FixArgs {
    /// Files or glob patterns to fix
    #[arg(value_name = "FILES")]
    pub files: Vec<String>,

    /// Programming language
    #[arg(short, long)]
    pub language: Option<String>,

    /// Automatically apply all fixes without confirmation
    #[arg(long)]
    pub auto: bool,

    /// Create git commit for each fix
    #[arg(long = "git-commit")]
    pub git_commit: bool,

    /// Create git branch for fixes
    #[arg(long = "git-branch")]
    pub git_branch: Option<String>,

    /// Configuration file path
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Run in offline mode (limited fix suggestions)
    #[arg(long)]
    pub offline: bool,

    /// Open the Jokalala Chat deep-link for the first finding in your browser
    #[arg(long = "open-chat")]
    pub open_chat: bool,

    /// Only show fixes without applying them (dry run)
    #[arg(long)]
    pub dry_run: bool,

    /// Skip issues of these types (comma-separated)
    #[arg(long, value_delimiter = ',')]
    pub skip_types: Vec<String>,

    /// Minimum confidence (0-100) required to enter the fix queue / apply under `--auto`
    #[arg(long = "min-confidence", default_value = "70")]
    pub min_confidence: u8,

    /// Include `ai_heuristic` findings in the interactive fix queue (excluded by default)
    #[arg(long = "include-heuristics")]
    pub include_heuristics: bool,

    /// Skip post-apply re-scan (default: verify after each apply)
    #[arg(long = "no-verify")]
    pub no_verify: bool,

    /// Enable post-apply verify (default; accepted for CLI clarity alongside --no-verify)
    #[arg(long = "verify", action = clap::ArgAction::SetTrue)]
    pub verify: bool,

    /// Revert the apply when verify reports regressed or verify_error
    #[arg(long = "verify-strict")]
    pub verify_strict: bool,
}

#[derive(Default)]
struct FixSession {
    /// User chose "apply all remaining" — subsequent prompts use auto rules.
    apply_all: bool,
    /// User chose quit — stop prompting; keep writes already done.
    quit: bool,
    /// Index of the current fixable item (1-based for display).
    index: usize,
    /// Approximate total fixable issues discovered so far (updated as we go).
    total_known: usize,
}

#[derive(Default)]
struct FixStats {
    total_issues: usize,
    total_fixed: usize,
    total_skipped: usize,
    verify_failed_skip: usize,
    commits: usize,
}

/// Execute the fix command
pub async fn execute(args: FixArgs, verbose: bool) -> Result<()> {
    let _ = verbose;
    let start = Instant::now();
    let config = Config::load(args.config.as_deref())?;

    let file_patterns = if args.files.is_empty() {
        config.files.clone()
    } else {
        args.files.clone()
    };

    let files = resolve_files(&file_patterns, &config.exclude)?;

    if files.is_empty() {
        println!("{}", "No files found to fix".yellow());
        return Ok(());
    }

    let git = GitOperations::new()?;
    if let Some(ref branch_name) = args.git_branch {
        if !crate::git::is_safe_branch_name(branch_name) {
            anyhow::bail!(
                "refusing branch name `{branch_name}` — use ASCII letters, digits, and . _ - / only"
            );
        }
        if git.is_git_repo() {
            git.create_branch(branch_name)?;
        }
    }

    let (backend, backend_label) =
        AnalysisBackend::resolve_with_config_key(args.offline, config.api_key.as_deref(), None)
            .await?;

    print_fix_header(&args, &git, files.len(), backend_label);

    if matches!(backend, AnalysisBackend::Offline) && !args.offline {
        theme::warning("analyzer unavailable — offline was selected or forced");
        theme::hint("set JOKALALA_API_KEY for cloud, start local analyzer, or pass --backend offline explicitly");
    }
    if matches!(backend, AnalysisBackend::Offline) {
        theme::warning("offline fixes are pattern-based heuristics; review every change");
    }

    let mut stats = FixStats::default();
    let mut verify_counters = VerifyCounters::default();
    let do_verify = !args.no_verify;
    let mut session = FixSession::default();

    'files: for file_path in &files {
        if session.quit {
            break;
        }

        let file_str_raw = file_path.display().to_string();
        let file_str = noise::normalize_display_path(&file_str_raw);
        println!();
        println!("  {} {}", theme::dim("📁"), file_str.bold());

        let code = match tokio::fs::read_to_string(file_path).await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("  {} Failed to read: {}", "✗".red(), e);
                continue;
            }
        };

        let language = resolve_language(&args, file_path, &file_str);

        let packs = config.resolve_rule_packs(Some(&language));
        let mut options = AnalysisOptions {
            enable_llm: config.llm.enabled,
            enable_cve: config.cve.enabled,
            enable_taint_analysis: config.analyzer.security.enable_taint_analysis,
            enable_data_flow_analysis: config.analyzer.security.enable_data_flow_analysis,
            timeout_ms: Some(config.analyzer.performance.timeout_ms),
            rule_packs: if packs.is_empty() {
                None
            } else {
                Some(packs)
            },
            ..Default::default()
        };

        if matches!(
            &backend,
            AnalysisBackend::Cloud(_) | AnalysisBackend::Local(_)
        ) {
            if let Some(file_map) =
                crate::analyzer::file_map::build_cross_file_map(file_path, &code, Some(&language))
            {
                let entry_path = file_str.replace('\\', "/");
                options.file_map = Some(file_map);
                options.entry_path = Some(entry_path);
            }
        }

        let analysis = match &backend {
            AnalysisBackend::Local(client) => {
                match client
                    .analyze_file(&file_str_raw, &code, Some(&language), Some(options.clone()))
                    .await
                {
                    Ok(result) => result,
                    Err(e) => {
                        eprintln!("  {} Analysis failed: {}", "✗".red(), e);
                        continue;
                    }
                }
            }
            AnalysisBackend::Cloud(cloud) => {
                match cloud
                    .analyze_file(&file_str_raw, &code, Some(&language), Some(options.clone()))
                    .await
                {
                    Ok(result) => result,
                    Err(e) => {
                        eprintln!("  {} Cloud analysis failed: {}", "✗".red(), e);
                        continue;
                    }
                }
            }
            AnalysisBackend::Offline => {
                let lang = if let Some(ref lang) = args.language {
                    Language::parse(lang)
                } else {
                    Language::from_extension(
                        file_path
                            .extension()
                            .and_then(|e| e.to_str())
                            .unwrap_or(""),
                    )
                };
                OfflineAnalyzer::analyze(&code, lang)
            }
        };

        let (analysis, noise_stats) = noise::clean_analysis_result(&file_str_raw, analysis);
        if noise_stats.dropped > 0 {
            println!(
                "  {}",
                theme::dim(&format!(
                    "Noise filter: dropped {} likely false positive(s)",
                    noise_stats.dropped
                ))
            );
        }

        if analysis.security_issues.is_empty() {
            println!("  {} No security issues found", "✓".green());
            continue;
        }

        println!(
            "  {} Found {} security issue(s)",
            theme::dim("⚠"),
            analysis.security_issues.len()
        );

        if args.open_chat {
            if let Some(first) = analysis.security_issues.first() {
                open_chat_deep_link(&file_str, first);
            }
        }

        stats.total_issues += analysis.security_issues.len();

        let mut current_code = code.clone();
        let issue_count = analysis.security_issues.len();

        for (issue_idx, issue) in analysis.security_issues.iter().enumerate() {
            if session.quit {
                break 'files;
            }

            if args
                .skip_types
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&issue.issue_type))
            {
                println!(
                    "  {} {} (skipped by --skip-types)",
                    theme::dim("⏭"),
                    issue.issue_type.dimmed()
                );
                stats.total_skipped += 1;
                continue;
            }

            if !args.include_heuristics && is_ai_heuristic_issue(issue) {
                println!(
                    "  {} {} at line {} (ai_heuristic — use --include-heuristics)",
                    theme::dim("⏭"),
                    issue.issue_type.dimmed(),
                    issue.line
                );
                stats.total_skipped += 1;
                continue;
            }

            if let Some(conf) = issue.confidence {
                if conf < args.min_confidence {
                    println!(
                        "  {} {} at line {} ({}% < --min-confidence {})",
                        theme::dim("⏭"),
                        issue.issue_type.dimmed(),
                        issue.line,
                        conf,
                        args.min_confidence
                    );
                    stats.total_skipped += 1;
                    continue;
                }
            }

            let (fix, from_llm) = match &backend {
                AnalysisBackend::Local(client) => {
                    let remote = client
                        .generate_fix(issue, &current_code, &language)
                        .await?;
                    let from_remote = remote.is_some();
                    (
                        remediations::prefer_remote_or_mechanical(
                            remote,
                            remediations::suggest_fix(issue, &current_code, Some(&language)),
                        ),
                        from_remote,
                    )
                }
                AnalysisBackend::Cloud(cloud) => {
                    let remote = cloud
                        .generate_fix(issue, &current_code, &language, Some(&file_str))
                        .await?;
                    let from_remote = remote.is_some();
                    (
                        remediations::prefer_remote_or_mechanical(
                            remote,
                            remediations::suggest_fix(issue, &current_code, Some(&language)),
                        ),
                        from_remote,
                    )
                }
                AnalysisBackend::Offline => {
                    (
                        remediations::suggest_fix(issue, &current_code, Some(&language)),
                        false,
                    )
                }
            };
            let kind = FixKind::from_issue_and_source(issue, from_llm);

            match fix {
                Some(fix_rec)
                    if is_comment_only_patch(
                        &fix_rec.primary_fix.vulnerable_pattern,
                        &fix_rec.primary_fix.fixed_code,
                    ) || remediations::looks_like_advisory_prose(
                        &fix_rec.primary_fix.fixed_code,
                    ) =>
                {
                    println!(
                        "  {} No automated fix available for {} at line {} (advisory/prose patch rejected)",
                        theme::dim("⏭"),
                        issue.issue_type,
                        issue.line
                    );
                    stats.total_skipped += 1;
                }
                Some(fix_rec) => {
                    if let Some(reason) = patch_safety_reason(
                        &fix_rec.primary_fix.vulnerable_pattern,
                        &fix_rec.primary_fix.fixed_code,
                    ) {
                        println!(
                            "  {} {} at line {} ({reason})",
                            theme::dim("⏭"),
                            issue.issue_type,
                            issue.line
                        );
                        stats.total_skipped += 1;
                        continue;
                    }
                    if fix_rec.primary_fix.confidence < args.min_confidence {
                        println!(
                            "  {} {} at line {} (fix {}% < --min-confidence {})",
                            theme::dim("⏭"),
                            issue.issue_type.dimmed(),
                            issue.line,
                            fix_rec.primary_fix.confidence,
                            args.min_confidence
                        );
                        stats.total_skipped += 1;
                        continue;
                    }
                    session.index += 1;
                    let remaining_after = issue_count.saturating_sub(issue_idx + 1);
                    session.total_known = session.index + remaining_after;

                    let outcome = process_fix(
                        &args,
                        file_path,
                        &file_str,
                        issue,
                        &fix_rec,
                        &mut current_code,
                        &git,
                        kind,
                        do_verify,
                        &backend,
                        &language,
                        &options,
                        &mut session,
                        remaining_after,
                    )
                    .await?;

                    if outcome.quit {
                        session.quit = true;
                    }
                    if outcome.apply_all {
                        session.apply_all = true;
                    }

                    if outcome.applied {
                        stats.total_fixed += 1;
                        if outcome.committed {
                            stats.commits += 1;
                        }
                        if let Some(status) = outcome.verify {
                            verify_counters.record(kind, status);
                        }
                    } else {
                        stats.total_skipped += 1;
                        if outcome.verify_failed {
                            stats.verify_failed_skip += 1;
                        }
                        if outcome.applied_then_reverted {
                            if let Some(status) = outcome.verify {
                                verify_counters.record(kind, status);
                            }
                        }
                    }
                }
                None => {
                    println!(
                        "  {} No automated fix available for {} at line {}",
                        theme::dim("⏭"),
                        issue.issue_type,
                        issue.line
                    );
                    stats.total_skipped += 1;
                }
            }
        }

        if current_code != code && !args.dry_run {
            write_regular_file(file_path, &current_code).await?;
        }
    }

    print_fix_summary(
        &args,
        &stats,
        &verify_counters,
        do_verify,
        start.elapsed(),
        &git,
    );

    telemetry::maybe_send_fix_verify(&verify_counters).await;

    Ok(())
}

fn print_fix_header(args: &FixArgs, git: &GitOperations, file_count: usize, backend_label: &str) {
    let title = if args.auto {
        format!("Auto-Fix Mode (Confidence ≥{}%)", args.min_confidence)
    } else if args.dry_run {
        "Fix Preview (Dry Run)".to_string()
    } else {
        "Interactive Fix Mode".to_string()
    };

    let backend_note = if backend_label.starts_with("cloud") {
        "cloud hybrid (/api/fix)"
    } else if backend_label.starts_with("local") {
        "local analyzer"
    } else {
        "mechanical only"
    };
    let mut subtitle = format!(
        "v{} · {backend_label} · {backend_note}",
        env!("CARGO_PKG_VERSION")
    );
    if let Some(ref branch) = args.git_branch {
        subtitle = format!("{subtitle} · branch: {branch}");
    } else if git.is_git_repo() {
        if let Ok(b) = git.current_branch() {
            subtitle = format!("{subtitle} · branch: {b}");
        }
    }

    ui::print_header_panel(&title, &subtitle);

    let mut entries = vec![
        ("Files".into(), file_count.to_string()),
        (
            "Mode".into(),
            if args.auto {
                "auto".into()
            } else {
                "interactive".into()
            },
        ),
        ("Min confidence".into(), format!("{}%", args.min_confidence)),
        (
            "Verify".into(),
            if args.no_verify {
                "off".into()
            } else if args.verify_strict {
                "strict".into()
            } else {
                "on".into()
            },
        ),
    ];
    if args.git_commit {
        entries.push(("Git commit".into(), "per fix".into()));
    }
    ui::print_config_tree("Configuration", &entries);
}

fn print_fix_summary(
    args: &FixArgs,
    stats: &FixStats,
    verify_counters: &VerifyCounters,
    do_verify: bool,
    duration: std::time::Duration,
    git: &GitOperations,
) {
    let mut lines = vec![
        format!(
            "Applied:     {}/{} fixes",
            stats.total_fixed,
            stats.total_fixed + stats.total_skipped
        ),
        format!("Skipped:     {}", stats.total_skipped),
        format!("Issues seen: {}", stats.total_issues),
        format!("Time:        {:.1}s", duration.as_secs_f64()),
    ];

    if args.git_commit || stats.commits > 0 {
        let branch = git.current_branch().unwrap_or_else(|_| {
            args.git_branch
                .clone()
                .unwrap_or_else(|| "(unknown)".into())
        });
        lines.push(format!(
            "Commits:     {} (on branch: {branch})",
            stats.commits
        ));
    }

    if do_verify && verify_counters.applied > 0 {
        let rate_pct = (verify_counters.accept_rate() * 100.0).round() as u32;
        lines.push(format!(
            "Verified:    {} cleared · {} partial/regressed · {}% accept",
            verify_counters.cleared,
            verify_counters.partial + verify_counters.regressed,
            rate_pct
        ));
    } else if !do_verify {
        lines.push("Verify:      skipped (--no-verify)".into());
    }

    if stats.verify_failed_skip > 0 {
        lines.push(format!(
            "Verify skip: {} (omit --verify-strict to force)",
            stats.verify_failed_skip
        ));
    }

    ui::print_summary_panel("Results", &lines);

    if args.dry_run {
        println!();
        theme::warning("Dry run mode — no changes were made");
    }

    if let Some(ref branch) = args.git_branch {
        if stats.total_fixed > 0 && !args.dry_run {
            println!();
            println!(
                "  {} Next: git push origin {} && create PR",
                theme::accent("→"),
                branch.cyan()
            );
        }
    }
}

fn resolve_language(args: &FixArgs, file_path: &Path, file_str: &str) -> String {
    if let Some(ref lang) = args.language {
        Language::parse(lang).to_string()
    } else {
        let from_path = Language::from_path(file_str);
        if from_path != Language::Unknown {
            from_path.to_string()
        } else {
            let ext = file_path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("");
            Language::from_extension(ext).to_string()
        }
    }
}

struct ProcessFixOutcome {
    applied: bool,
    applied_then_reverted: bool,
    verify: Option<VerifyStatus>,
    quit: bool,
    apply_all: bool,
    committed: bool,
    verify_failed: bool,
}

async fn process_fix(
    args: &FixArgs,
    file_path: &Path,
    file_str: &str,
    issue: &SecurityIssue,
    fix: &FixRecommendation,
    code: &mut String,
    git: &GitOperations,
    kind: FixKind,
    do_verify: bool,
    backend: &AnalysisBackend,
    language: &str,
    options: &AnalysisOptions,
    session: &mut FixSession,
    remaining_in_file: usize,
) -> Result<ProcessFixOutcome> {
    let primary_fix = &fix.primary_fix;
    let fingerprint = FindingFingerprint::from_issue(issue);

    let index_label = if session.total_known > 0 {
        format!(
            "{}/{}",
            session.index,
            session.total_known.max(session.index)
        )
    } else {
        session.index.to_string()
    };

    if args.auto || session.apply_all {
        print_auto_issue_line(issue, file_str, primary_fix.confidence, &index_label);
    } else {
        print_interactive_issue_card(issue, file_str, primary_fix, kind, &index_label);
    }

    if args.dry_run {
        if !args.auto && !session.apply_all {
            ui::print_fix_diff(
                &primary_fix.vulnerable_pattern,
                &primary_fix.fixed_code,
            );
        }
        match apply_fix_near_line(
            code,
            issue.line,
            &primary_fix.vulnerable_pattern,
            &primary_fix.fixed_code,
        ) {
            Ok(simulated) => {
                println!("     {} Dry run — would apply this fix", "ℹ".blue());
                if do_verify {
                    let status = reanalyze_and_classify(
                        backend,
                        file_str,
                        &simulated,
                        language,
                        options,
                        &fingerprint,
                        issue.line,
                    )
                    .await;
                    print_verify_status(status);
                }
            }
            Err(reason) => {
                println!("     {} {reason}", "⚠".yellow());
            }
        }
        return Ok(ProcessFixOutcome {
            applied: false,
            applied_then_reverted: false,
            verify: None,
            quit: false,
            apply_all: false,
            committed: false,
            verify_failed: false,
        });
    }

    let mut want_commit = args.git_commit;
    let mut apply_all = false;
    let mut quit = false;

    let should_apply = if args.auto || session.apply_all {
        match auto_fix_block_reason(primary_fix, args.min_confidence) {
            Some(reason) => {
                println!("        {} Skipped: {}", "⏭".yellow(), reason);
                false
            }
            None => true,
        }
    } else {
        let remaining_high = remaining_in_file.max(1);
        match ui::prompt_fix_action(remaining_high)? {
            FixAction::ApplyAndCommit => {
                want_commit = true;
                true
            }
            FixAction::ApplyOnly => {
                want_commit = false;
                true
            }
            FixAction::Skip => {
                println!("     {}", theme::dim("Skipped"));
                false
            }
            FixAction::ApplyAllRemaining => {
                apply_all = true;
                match auto_fix_block_reason(primary_fix, args.min_confidence) {
                    Some(reason) => {
                        println!(
                            "     {} Current fix not auto-eligible ({}) — continuing with remaining",
                            "⏭".yellow(),
                            reason
                        );
                        false
                    }
                    None => {
                        want_commit = args.git_commit;
                        true
                    }
                }
            }
            FixAction::OpenChat => {
                open_chat_deep_link(file_str, issue);
                println!("     {}", theme::dim("Skipped (opened chat)"));
                false
            }
            FixAction::Quit => {
                quit = true;
                println!("     {}", theme::dim("Quit — progress saved"));
                false
            }
        }
    };

    if !should_apply {
        return Ok(ProcessFixOutcome {
            applied: false,
            applied_then_reverted: false,
            verify: None,
            quit,
            apply_all,
            committed: false,
            verify_failed: false,
        });
    }

    let before_apply = code.clone();
    match apply_fix_near_line(
        code,
        issue.line,
        &primary_fix.vulnerable_pattern,
        &primary_fix.fixed_code,
    ) {
        Ok(new_code) => {
            *code = new_code;
            if args.auto || session.apply_all {
                println!(
                    "  {} [{index_label}] {:<22} {}:{}  ({}%)",
                    "✓".green(),
                    truncate(&issue.issue_type, 22),
                    short_path(file_str),
                    issue.line,
                    primary_fix.confidence
                );
            } else {
                println!("     {} Fix applied", "✓".green());
            }
        }
        Err(reason) => {
            println!("     {} {reason}", "⚠".yellow());
            return Ok(ProcessFixOutcome {
                applied: false,
                applied_then_reverted: false,
                verify: None,
                quit: false,
                apply_all,
                committed: false,
                verify_failed: false,
            });
        }
    }

    let mut verify_status = None;
    let mut reverted = false;
    let mut verify_failed = false;

    if do_verify {
        let status = reanalyze_and_classify(
            backend,
            file_str,
            code,
            language,
            options,
            &fingerprint,
            issue.line,
        )
        .await;
        if !(args.auto || session.apply_all) {
            print_verify_status(status);
        } else if !matches!(status, VerifyStatus::Cleared) {
            print_verify_status(status);
        }
        verify_status = Some(status);

        if args.verify_strict
            && matches!(
                status,
                VerifyStatus::Regressed | VerifyStatus::VerifyError
            )
        {
            *code = before_apply;
            reverted = true;
            verify_failed = true;
            println!(
                "        {} Verification failed — skipped (omit --verify-strict to force)",
                "⚠".yellow()
            );
        }
    }

    let mut committed = false;
    if !reverted && want_commit && git.is_git_repo() {
        let file_display = file_path.display().to_string();
        write_regular_file(file_path, code).await?;

        // Subject fields are one line so a finding title cannot add trailers.
        let commit_message = format!(
            "fix(security): {} at {}:{}\n\nCVE: {}\nConfidence: {}%",
            single_line_field(&issue.issue_type),
            single_line_field(&file_display),
            issue.line,
            single_line_field(primary_fix.cve_reference.as_deref().unwrap_or("N/A")),
            primary_fix.confidence
        );

        match git.commit_file(&file_display, &commit_message) {
            Ok(_) => {
                committed = true;
                if !(args.auto || session.apply_all) {
                    println!(
                        "     {} Committed: \"fix(security): {}…\"",
                        "✓".green(),
                        issue.issue_type
                    );
                }
            }
            Err(e) => println!("     {} Git commit failed: {}", "⚠".yellow(), e),
        }
    }

    Ok(ProcessFixOutcome {
        applied: !reverted,
        applied_then_reverted: reverted,
        verify: verify_status,
        quit: false,
        apply_all,
        committed,
        verify_failed,
    })
}

fn print_interactive_issue_card(
    issue: &SecurityIssue,
    file_str: &str,
    primary_fix: &crate::analyzer::types::Fix,
    kind: FixKind,
    index_label: &str,
) {
    let sev = format_severity(&issue.severity);
    ui::print_section_header(&format!(
        "Issue {index_label} · {}",
        issue.issue_type
    ));
    println!(
        "  {} {} · {} · CWE {} · Confidence: {}% · {}",
        theme::dim("│"),
        format!("{}:{}", short_path(file_str), issue.line),
        sev,
        issue.cwe_id.as_deref().unwrap_or("n/a"),
        primary_fix.confidence,
        kind.as_str()
    );

    ui::print_fix_diff(
        &primary_fix.vulnerable_pattern,
        &primary_fix.fixed_code,
    );

    if let Some(ref explanation) = primary_fix.explanation {
        println!("  {} {}", theme::dim("│"), theme::dim("Explanation:"));
        for line in explanation.lines().take(4) {
            println!("  {}   {}", theme::dim("│"), theme::dim(line));
        }
    }
    println!();
}

fn print_auto_issue_line(
    issue: &SecurityIssue,
    file_str: &str,
    confidence: u8,
    index_label: &str,
) {
    println!(
        "  {} [{index_label}] {:<22} {}:{}  ({}%) …",
        theme::dim("·"),
        truncate(&issue.issue_type, 22),
        short_path(file_str),
        issue.line,
        confidence
    );
}

fn short_path(path: &str) -> String {
    let trimmed = noise::normalize_display_path(path);
    let parts: Vec<&str> = trimmed.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 3 {
        trimmed
    } else {
        format!("…/{}/{}", parts[parts.len() - 2], parts[parts.len() - 1])
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{t}…")
    }
}

fn print_verify_status(status: VerifyStatus) {
    match status {
        VerifyStatus::Cleared => println!("     {} Verify: cleared", "✓".green()),
        VerifyStatus::Partial => println!(
            "     {} Verify: partial (same finding elsewhere in file)",
            "⚠".yellow()
        ),
        VerifyStatus::Regressed => println!(
            "     {} Verify: regressed (finding still near apply site)",
            "✗".red()
        ),
        VerifyStatus::VerifyError => {
            println!("     {} Verify: error (re-scan failed)", "✗".red())
        }
    }
}

async fn reanalyze_and_classify(
    backend: &AnalysisBackend,
    file_str: &str,
    code: &str,
    language: &str,
    options: &AnalysisOptions,
    fingerprint: &FindingFingerprint,
    apply_line: u32,
) -> VerifyStatus {
    let analysis = match backend {
        AnalysisBackend::Local(client) => {
            match client
                .analyze_file(file_str, code, Some(language), Some(options.clone()))
                .await
            {
                Ok(r) => r,
                Err(_) => return VerifyStatus::VerifyError,
            }
        }
        AnalysisBackend::Cloud(cloud) => {
            match cloud
                .analyze_file(file_str, code, Some(language), Some(options.clone()))
                .await
            {
                Ok(r) => r,
                Err(_) => return VerifyStatus::VerifyError,
            }
        }
        AnalysisBackend::Offline => {
            let lang = Language::parse(language);
            OfflineAnalyzer::analyze(code, lang)
        }
    };

    classify_verify(fingerprint, &analysis.security_issues, apply_line)
}

fn format_severity(severity: &crate::analyzer::types::Severity) -> colored::ColoredString {
    let label = format!("{severity}").to_uppercase();
    theme::severity(*severity, &label)
}

/// Replace `pattern` with `replacement` only when exactly one token-bounded
/// literal match sits on the reported line. A multi-line pattern may start
/// one line earlier than the line the analyzer cited.
///
/// The nearest-substring search is intentionally gone: a short pattern such
/// as `user` or `eval(a)` must not retarget a different occurrence.
fn apply_fix_near_line(
    code: &str,
    issue_line: u32,
    pattern: &str,
    replacement: &str,
) -> Result<String, &'static str> {
    if let Some(reason) = patch_safety_reason(pattern, replacement) {
        return Err(reason);
    }

    let target_line = issue_line as usize;
    let pattern_lines = pattern.lines().count().max(1);
    let max_distance = if pattern_lines == 1 { 0 } else { 1 };

    let mut matches = Vec::new();
    for (offset, _) in code.match_indices(pattern) {
        if !match_is_token_bounded(code, offset, pattern) {
            continue;
        }
        let line_no = code[..offset].matches('\n').count() + 1;
        let distance = (line_no as isize - target_line as isize).unsigned_abs();
        if distance <= max_distance {
            matches.push(offset);
        }
    }

    if matches.len() != 1 {
        return Err(
            "could not locate a unique occurrence of the vulnerable pattern on the reported line",
        );
    }
    let offset = matches[0];

    let mut result = String::with_capacity(code.len());
    result.push_str(&code[..offset]);
    result.push_str(replacement);
    result.push_str(&code[offset + pattern.len()..]);
    Ok(result)
}

/// If the pattern starts or ends on an identifier character, that edge must
/// not sit inside a larger identifier (`eval(a)` inside `safe_eval(a)`).
fn match_is_token_bounded(code: &str, offset: usize, pattern: &str) -> bool {
    let starts_ident = pattern.chars().next().is_some_and(is_ascii_ident);
    let ends_ident = pattern.chars().next_back().is_some_and(is_ascii_ident);
    if starts_ident {
        let before = if offset == 0 {
            None
        } else {
            code[..offset].chars().next_back()
        };
        if before.is_some_and(is_ascii_ident) {
            return false;
        }
    }
    if ends_ident {
        let after = code
            .get(offset + pattern.len()..)
            .and_then(|rest| rest.chars().next());
        if after.is_some_and(is_ascii_ident) {
            return false;
        }
    }
    true
}

fn is_ascii_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn auto_fix_block_reason(
    fix: &crate::analyzer::types::Fix,
    min_confidence: u8,
) -> Option<&'static str> {
    if !fix.auto_applicable {
        return Some("fix is not marked auto-applicable");
    }
    if fix.confidence < min_confidence {
        return Some("confidence below --min-confidence threshold");
    }
    let lowered = fix.fixed_code.to_lowercase();
    if lowered.contains("todo:")
        || lowered.contains("todo ")
        || lowered.contains("fixme:")
        || lowered.contains("manual review")
    {
        return Some("fix is a TODO/placeholder, not a real remediation");
    }
    if looks_like_advisory_prose(&fix.fixed_code)
        || is_comment_only_patch(&fix.vulnerable_pattern, &fix.fixed_code)
    {
        return Some("fix is advisory prose, not a structural patch");
    }
    if let Some(reason) = patch_safety_reason(&fix.vulnerable_pattern, &fix.fixed_code) {
        return Some(reason);
    }
    None
}

fn single_line_field(value: &str) -> String {
    value
        .chars()
        .filter(|c| !is_unsafe_commit_char(*c))
        .take(160)
        .collect()
}

/// Control characters break the subject into extra trailers. Format
/// characters (bidi overrides, zero-width) do not, but they can spoof how
/// the subject is displayed.
fn is_unsafe_commit_char(c: char) -> bool {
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

fn open_chat_deep_link(file: &str, issue: &SecurityIssue) {
    let cwe = issue.cwe_id.clone().unwrap_or_default();
    let q = format!(
        "Remediate {} in {} line {}: {}",
        cwe, file, issue.line, issue.message
    );
    let q: String = q.chars().filter(|c| !c.is_control()).take(500).collect();
    let base = std::env::var("JOKALALA_CHAT_URL")
        .unwrap_or_else(|_| "https://jokalala.com/ai/chat".into());
    match build_chat_url(&base, &q) {
        Some(url) => {
            println!("  {} Chat: {}", theme::accent("→"), url);
            spawn_browser(&url);
        }
        None => {
            println!(
                "  {} Not opening chat: JOKALALA_CHAT_URL must be an http(s) URL without credentials",
                "⚠".yellow()
            );
        }
    }
}

/// Build an http(s) chat URL. Rejects other schemes and userinfo so a
/// `JOKALALA_CHAT_URL` value cannot be a `file:` or `cmd` payload.
fn build_chat_url(base_raw: &str, query: &str) -> Option<String> {
    let mut base = url::Url::parse(base_raw.trim()).ok()?;
    if base.scheme() != "https" && base.scheme() != "http" {
        return None;
    }
    if base.host_str().unwrap_or("").is_empty() {
        return None;
    }
    if !base.username().is_empty() || base.password().is_some() {
        return None;
    }
    base.set_fragment(None);
    base.set_query(None);
    base.query_pairs_mut()
        .append_pair("utm_source", "cli")
        .append_pair("intent", "remediate")
        .append_pair("q", query);
    let url = base.to_string();
    if url.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(url)
}

fn spawn_browser(url: &str) {
    use std::process::Command;
    // Windows must not go through `cmd /C`: cmd re-parses `&`, `|`, and `>`
    // even when Rust passes the URL as one argument.
    let _ = if cfg!(target_os = "windows") {
        Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()
    } else if cfg!(target_os = "macos") {
        Command::new("open").arg(url).spawn()
    } else {
        Command::new("xdg-open").arg(url).spawn()
    };
}

fn resolve_files(patterns: &[String], exclude: &[String]) -> Result<Vec<PathBuf>> {
    let mut files = HashSet::new();
    let mut glob_patterns = Vec::new();

    for pattern in patterns {
        match classify_explicit_path(Path::new(pattern))? {
            ExplicitPath::File(path) => {
                // Explicit CLI paths bypass exclude (same as scan).
                files.insert(path);
            }
            ExplicitPath::Glob => glob_patterns.push(pattern.clone()),
        }
    }

    // Single pruned tree walk for all remaining glob patterns at once —
    // excluded directories are skipped during traversal instead of being
    // walked and filtered after the fact.
    files.extend(crate::file_walk::expand_include_patterns(
        &glob_patterns,
        exclude,
    )?);

    let mut result: Vec<_> = files.into_iter().collect();
    result.sort();
    Ok(result)
}

#[derive(Debug)]
enum ExplicitPath {
    File(PathBuf),
    Glob,
}

/// Explicit file arguments are regular files only. A symlink to a file is
/// refused so a later write cannot follow it. Directory symlinks are left
/// to the glob walker, which does not follow links.
fn classify_explicit_path(path: &Path) -> Result<ExplicitPath> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(ExplicitPath::Glob);
    };
    if meta.file_type().is_symlink() && path.is_file() {
        anyhow::bail!(
            "refusing to fix through symlink {} — pass the real file path",
            path.display()
        );
    }
    if meta.is_file() {
        let canonical = path
            .canonicalize()
            .unwrap_or_else(|_| path.to_path_buf());
        return Ok(ExplicitPath::File(canonical));
    }
    Ok(ExplicitPath::Glob)
}

/// Write `contents` only to an existing regular file.
///
/// The path is opened without following a symlink, so a link swapped in
/// after the metadata check is not written through.
async fn write_regular_file(path: &Path, contents: &str) -> Result<()> {
    let meta = tokio::fs::symlink_metadata(path)
        .await
        .with_context(|| format!("failed to stat {}", path.display()))?;
    if meta.file_type().is_symlink() {
        anyhow::bail!("refusing to write through symlink {}", path.display());
    }
    if !meta.is_file() {
        anyhow::bail!("refusing to write non-regular file {}", path.display());
    }

    write_nofollow(path, contents)
        .with_context(|| format!("failed to write {}", path.display()))
}

#[cfg(unix)]
fn write_nofollow(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).truncate(true).create(false);
    opts.custom_flags(unix_nofollow_flag()?);
    let mut file = opts.open(path)?;
    file.write_all(contents.as_bytes())
}

#[cfg(unix)]
fn unix_nofollow_flag() -> std::io::Result<i32> {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "solaris", target_os = "illumos"))]
    {
        Ok(0x20000)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        Ok(0x0100)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "refusing to write: O_NOFOLLOW is unavailable on this platform",
        ))
    }
}

#[cfg(windows)]
fn write_nofollow(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    // Open the reparse point itself. A symlink swapped in after the stat
    // is then visible as FILE_ATTRIBUTE_REPARSE_POINT on this handle,
    // instead of being followed by a later path-based write.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(false);
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let mut file = opts.open(path)?;
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to write through symlink",
        ));
    }
    file.set_len(0)?;
    file.write_all(contents.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_only_the_occurrence_near_the_reported_line() {
        let code = "let x = eval(a);\nfn other() {\n    let y = eval(a);\n}\n";
        let result = apply_fix_near_line(code, 3, "eval(a)", "safeEval(a)").unwrap();
        assert_eq!(
            result,
            "let x = eval(a);\nfn other() {\n    let y = safeEval(a);\n}\n"
        );
    }

    #[test]
    fn returns_none_when_pattern_is_not_present() {
        let code = "let x = 1;\n";
        assert!(apply_fix_near_line(code, 1, "eval(a)", "safeEval(a)").is_err());
    }

    #[test]
    fn returns_none_when_only_match_is_far_from_reported_line() {
        let code = "eval(a);\n\n\n\n\n\n\n\n\n\n";
        assert!(apply_fix_near_line(code, 10, "eval(a)", "safeEval(a)").is_err());
    }

    #[test]
    fn refuses_a_match_even_one_line_away() {
        let code = "let x = 1;\neval(a);\n";
        assert!(apply_fix_near_line(code, 1, "eval(a)", "safe(a)").is_err());
    }

    #[test]
    fn refuses_ambiguous_matches_on_the_reported_line() {
        let code = "eval(a); eval(a);\n";
        assert!(apply_fix_near_line(code, 1, "eval(a)", "safe(a)").is_err());
    }

    #[test]
    fn refuses_match_inside_a_larger_identifier() {
        let code = "safe_eval(a);\n";
        assert!(apply_fix_near_line(code, 1, "eval(a)", "safe(a)").is_err());
    }

    #[test]
    fn refuses_short_bare_identifiers() {
        assert!(apply_fix_near_line("let user = 1;\n", 1, "user", "admin").is_err());
        assert!(apply_fix_near_line("let id = 1;\n", 1, "id", "uid").is_err());
        assert!(apply_fix_near_line("x\n", 1, "(", ")").is_err());
    }

    #[test]
    fn allows_a_multiline_pattern_one_line_before_the_report() {
        let code = "{\nfoo();\nbar();\n}\n";
        let result = apply_fix_near_line(code, 3, "foo();\nbar();", "baz();").unwrap();
        assert_eq!(result, "{\nbaz();\n}\n");
    }

    #[test]
    fn chat_url_allows_only_http_urls() {
        let url = build_chat_url("https://jokalala.com/ai/chat", "Remediate CWE-79").unwrap();
        assert!(url.starts_with("https://jokalala.com/ai/chat?"));
        assert!(url.contains("utm_source=cli"));
        assert!(url.contains("intent=remediate"));
        assert!(!url.contains(' '));
        assert!(!url.contains('\n'));
        assert!(build_chat_url("file:///etc/passwd", "q").is_none());
        assert!(build_chat_url("javascript:alert(1)", "q").is_none());
        assert!(build_chat_url("https://user:pass@evil.example/chat", "q").is_none());
        let encoded = build_chat_url("https://example.com/chat", "a&b|calc").unwrap();
        assert!(!encoded.contains("a&b"));
    }

    #[test]
    fn commit_fields_stay_on_one_line() {
        assert_eq!(
            single_line_field("xss\n\nCo-authored-by: a"),
            "xssCo-authored-by: a"
        );
        assert_eq!(single_line_field("fix\u{202E}txt.exe"), "fixtxt.exe");
        assert_eq!(single_line_field("a\u{200B}b"), "ab");
        assert_eq!(single_line_field("café"), "café");
    }

    #[test]
    fn write_regular_file_replaces_contents() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.js");
        std::fs::write(&file, "old").unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(write_regular_file(&file, "new")).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "new");
    }

    #[test]
    fn explicit_regular_file_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.js");
        std::fs::write(&file, "let x = 1;\n").unwrap();
        match classify_explicit_path(&file).unwrap() {
            ExplicitPath::File(path) => {
                assert_eq!(path, file.canonicalize().unwrap());
            }
            ExplicitPath::Glob => panic!("expected a regular file"),
        }
    }

    #[test]
    fn explicit_symlink_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.js");
        std::fs::write(&target, "x").unwrap();
        let link = dir.path().join("link.js");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).unwrap();
        #[cfg(windows)]
        if std::os::windows::fs::symlink_file(&target, &link).is_err() {
            return;
        }
        let err = classify_explicit_path(&link).unwrap_err();
        assert!(err.to_string().contains("symlink"));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let write_err = rt
            .block_on(write_regular_file(&link, "pwned"))
            .unwrap_err();
        assert!(write_err.to_string().contains("symlink"));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "x");
    }

    #[test]
    fn auto_blocks_todo_placeholder_fixes() {
        let fix = crate::analyzer::types::Fix {
            vulnerable_pattern: "eval(x)".into(),
            fixed_code: "// TODO: Avoid eval\n// eval(x)".into(),
            confidence: 90,
            explanation: None,
            cve_reference: None,
            auto_applicable: true,
        };
        assert!(auto_fix_block_reason(&fix, 70).is_some());
    }

    #[test]
    fn auto_allows_high_confidence_real_fixes() {
        let fix = crate::analyzer::types::Fix {
            vulnerable_pattern: "eval(x)".into(),
            fixed_code: "JSON.parse(x)".into(),
            confidence: 85,
            explanation: None,
            cve_reference: None,
            auto_applicable: true,
        };
        assert!(auto_fix_block_reason(&fix, 70).is_none());
    }

    #[test]
    fn short_path_keeps_tail() {
        let p = short_path("C:/Users/me/proj/src/db/users.ts");
        assert!(p.contains("users.ts"));
    }
}
