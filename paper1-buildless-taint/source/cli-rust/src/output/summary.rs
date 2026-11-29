//! Summary output — colored severity-breakdown bars for the terminal.
//!
//! Ported from the CLI design prototype: one row per severity with a
//! proportional colored bar, followed by a pass/fail verdict. Terminal-only
//! by design; use `table` for a plain-text file-friendly breakdown.

use crate::analyzer::types::{ScanResults, Severity};
use crate::theme;
use anyhow::Result;
use colored::Colorize;

const BAR_WIDTH: usize = 28;

pub fn output(results: &ScanResults) -> Result<()> {
    let (critical, high, medium, low) = results.count_by_severity();

    theme::kv("Files", &results.files.len().to_string());
    theme::kv(
        "With issues",
        &results.files_with_issues().len().to_string(),
    );
    theme::kv(
        "Duration",
        &format!("{:.2}s", results.scan_duration_ms as f64 / 1000.0),
    );

    theme::section("Severity breakdown");
    println!();

    let total = results.total_issues.max(1);
    for (severity, count) in [
        (Severity::Critical, critical),
        (Severity::High, high),
        (Severity::Medium, medium),
        (Severity::Low, low),
    ] {
        // Pad label and bar to fixed width BEFORE colorizing (ANSI escapes
        // count toward format! widths and would break the columns).
        let label = format!("{:<8}", format!("{severity:?}").to_lowercase());
        let bar = format!("{:<BAR_WIDTH$}", "█".repeat(scaled(count, total)));
        println!(
            "  {} {} {}",
            theme::severity(severity, &label),
            theme::severity(severity, &bar),
            count.to_string().bold()
        );
    }

    println!();
    if critical > 0 || high > 0 {
        theme::error(&format!(
            "{} blocking finding(s) require attention",
            critical + high
        ));
    } else if results.total_issues > 0 {
        theme::warning(&format!(
            "{} non-blocking finding(s)",
            results.total_issues
        ));
    } else {
        theme::success(&"no security issues found".green().to_string());
    }

    Ok(())
}

/// Bar length proportional to share of total; non-zero counts always show
/// at least one block.
fn scaled(count: usize, total: usize) -> usize {
    if count == 0 {
        0
    } else {
        (count * BAR_WIDTH).div_ceil(total).clamp(1, BAR_WIDTH)
    }
}
