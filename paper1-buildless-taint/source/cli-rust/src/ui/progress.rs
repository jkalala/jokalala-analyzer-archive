//! Scan progress — honest single-bar UX.
//!
//! Only **Analyzing** (files completed) is a live counter the CLI owns. Feature
//! toggles are printed once as a static line. Warnings must go through
//! [`ScanProgress::warn`] / [`ProgressBar::println`] so they do not corrupt
//! the bar (plain `eprintln!` caused MultiProgress duplicates on Windows).

use colored::Colorize;
use indicatif::{ProgressBar, ProgressStyle};
use std::time::Duration;

/// File-scanning progress.
pub struct ScanProgress {
    bar: ProgressBar,
    total: u64,
    features: Option<FeatureFlags>,
    started: std::time::Instant,
}

#[derive(Clone, Copy)]
struct FeatureFlags {
    cve: bool,
    llm: bool,
    cross: bool,
}

impl ScanProgress {
    pub fn new(total_files: u64) -> Self {
        Self::new_simple(total_files)
    }

    pub fn new_simple(total_files: u64) -> Self {
        let bar = ProgressBar::new(total_files);
        bar.set_style(analyze_bar_style());
        bar.set_message("Analyzing");
        bar.enable_steady_tick(Duration::from_millis(120));
        Self {
            bar,
            total: total_files,
            features: None,
            started: std::time::Instant::now(),
        }
    }

    /// Terminal scan progress: one analyze bar + static feature line.
    pub fn new_staged(
        total_files: u64,
        enable_cve: bool,
        enable_llm: bool,
        enable_cross: bool,
    ) -> Self {
        println!(
            "  {} Scanning {} files...",
            "⚡".yellow(),
            total_files
        );
        println!(
            "  {} {}",
            "⚙".dimmed(),
            format_feature_line(enable_cve, enable_llm, enable_cross)
        );

        let bar = ProgressBar::new(total_files);
        bar.set_style(analyze_bar_style());
        bar.set_message("Analyzing");
        bar.enable_steady_tick(Duration::from_millis(120));

        Self {
            bar,
            total: total_files,
            features: Some(FeatureFlags {
                cve: enable_cve,
                llm: enable_llm,
                cross: enable_cross,
            }),
            started: std::time::Instant::now(),
        }
    }

    /// Print a warning above the bar without corrupting redraws.
    #[allow(dead_code)]
    pub fn warn(&self, msg: impl AsRef<str>) {
        self.bar.println(format!("{} {}", "Warning:".yellow(), msg.as_ref()));
    }

    pub fn finish_and_clear(&self) {
        self.bar.disable_steady_tick();
        let secs = self.started.elapsed().as_secs_f64();
        let n = self.total;
        let pos = self.bar.position();

        if self.features.is_some() {
            self.bar.finish_and_clear();
            let full = "████████████████".yellow();
            println!("  ├─ Analyzing           {full} {pos}/{n} ({secs:.1}s)");
            if let Some(f) = self.features {
                let mark = |on: bool| if on { "requested".yellow() } else { "skipped".dimmed() };
                println!("  ├─ CVE lookup          {}", mark(f.cve));
                println!("  ├─ LLM enhancement     {}", mark(f.llm));
                println!(
                    "  └─ Cross-file          {}",
                    mark(f.cross)
                );
            }
        } else {
            self.bar.finish_and_clear();
        }
    }

    pub fn inner(&self) -> &ProgressBar {
        &self.bar
    }
}

impl AsRef<ProgressBar> for ScanProgress {
    fn as_ref(&self) -> &ProgressBar {
        &self.bar
    }
}

fn format_feature_line(cve: bool, llm: bool, cross: bool) -> String {
    let mark = |on: bool| if on { "✓" } else { "✗" };
    format!(
        "CVE {} · LLM {} · Cross-file {}",
        mark(cve),
        mark(llm),
        mark(cross)
    )
}

fn analyze_bar_style() -> ProgressStyle {
    ProgressStyle::default_bar()
        .template(
            "  ├─ {msg:<18} {bar:16.yellow/black} {pos:>4}/{len:<4} ({elapsed_precise})",
        )
        .expect("progress template")
        .progress_chars("█░ ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_and_staged_build() {
        let s = ScanProgress::new_simple(2);
        s.inner().inc(2);
        s.finish_and_clear();

        let p = ScanProgress::new_staged(3, true, false, true);
        p.warn("test warning");
        p.inner().inc(3);
        p.finish_and_clear();
    }
}
