//! Contextual next-step suggestions after a scan.

use crate::analyzer::types::ScanResults;
use crate::theme;
use colored::Colorize;

pub struct NextStepsContext {
    pub has_blocking: bool,
    pub has_fixable: bool,
    pub quality_enabled: bool,
}

impl NextStepsContext {
    pub fn from_results(results: &ScanResults, quality_enabled: bool) -> Self {
        let (critical, high, _, _) = results.count_by_severity();
        let has_fixable = results.files.iter().any(|(_, r)| {
            r.security_issues
                .iter()
                .any(|i| i.fix_suggestion.as_ref().is_some_and(|s| !s.is_empty()))
        });
        Self {
            has_blocking: critical + high > 0,
            has_fixable,
            quality_enabled,
        }
    }
}

/// Print actionable follow-up commands (terminal only).
pub fn print_next_steps(ctx: &NextStepsContext) {
    if !ctx.has_blocking && !ctx.has_fixable {
        return;
    }

    println!();
    println!("  {}", "Next steps:".bold());

    if ctx.has_fixable {
        println!(
            "  {} {}",
            theme::accent("🔧"),
            "jokalala fix . --auto --min-confidence 80".cyan()
        );
        println!(
            "     {}",
            theme::dim("Apply high-confidence fixes automatically")
        );
    }

    println!(
        "  {} {}",
        theme::accent("📊"),
        "jokalala report --format html --include-fixes".cyan()
    );
    println!(
        "     {}",
        theme::dim("Generate a shareable report for your team")
    );

    if ctx.has_blocking {
        println!(
            "  {} {}",
            theme::accent("🚀"),
            "jokalala pr --annotations --markdown".cyan()
        );
        println!(
            "     {}",
            theme::dim("Post findings to a GitHub pull request")
        );

        println!(
            "  {} {}",
            theme::accent("💬"),
            "jokalala fix --open-chat".cyan()
        );
        println!(
            "     {}",
            theme::dim("Discuss first finding with AI assistant")
        );
    }

    let _ = ctx.quality_enabled;
    println!();
}
