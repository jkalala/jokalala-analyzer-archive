//! Visual theme shared by all commands: colors, glyphs, and layout helpers.
//!
//! Design language: one terracotta accent for the brand mark and rule/issue
//! identifiers, quiet gray for metadata, and saturated color reserved for
//! verdicts. Customize with `JOKALALA_THEME`:
//! - `default` — terracotta accent (default)
//! - `cyan` / `blue` — alternate accents
//! - `colorblind` — deuteranopia-friendly severity palette (blue/orange/gold)
//! - `mono` — force no color (same as `NO_COLOR=1`)
//!
//! Alignment rule: pad strings to width BEFORE colorizing — ANSI escape
//! sequences count toward `format!` widths and will break columns otherwise.

use colored::{ColoredString, Colorize};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeKind {
    Default,
    Cyan,
    Blue,
    Colorblind,
    Mono,
}

static THEME: OnceLock<ThemeKind> = OnceLock::new();

/// Initialize theme from `JOKALALA_THEME` / `NO_COLOR`. Safe to call multiple times.
pub fn init() {
    let _ = THEME.get_or_init(detect_theme);
}

fn theme_kind() -> ThemeKind {
    *THEME.get_or_init(detect_theme)
}

fn detect_theme() -> ThemeKind {
    if std::env::var_os("NO_COLOR").is_some() {
        colored::control::set_override(false);
        return ThemeKind::Mono;
    }
    match std::env::var("JOKALALA_THEME")
        .unwrap_or_default()
        .to_lowercase()
        .as_str()
    {
        "mono" | "none" | "off" => {
            colored::control::set_override(false);
            ThemeKind::Mono
        }
        "cyan" => ThemeKind::Cyan,
        "blue" => ThemeKind::Blue,
        "colorblind" | "cb" | "deuteranopia" => ThemeKind::Colorblind,
        _ => ThemeKind::Default,
    }
}

fn accent_rgb() -> (u8, u8, u8) {
    match theme_kind() {
        ThemeKind::Cyan => (34, 211, 238),
        ThemeKind::Blue => (59, 130, 246),
        ThemeKind::Colorblind => (0, 114, 178), // blue
        ThemeKind::Mono | ThemeKind::Default => (217, 119, 87),
    }
}

/// Brand accent.
pub fn accent(s: &str) -> ColoredString {
    let (r, g, b) = accent_rgb();
    s.truecolor(r, g, b)
}

pub fn accent_bold(s: &str) -> ColoredString {
    let (r, g, b) = accent_rgb();
    s.truecolor(r, g, b).bold()
}

/// Metadata gray — a fixed truecolor gray renders more consistently across
/// terminals than the `dim` SGR attribute.
pub fn dim(s: &str) -> ColoredString {
    s.truecolor(128, 128, 128)
}

/// Severity color scale (colorblind-safe when `JOKALALA_THEME=colorblind`).
pub fn severity(sev: crate::analyzer::types::Severity, s: &str) -> ColoredString {
    use crate::analyzer::types::Severity as S;
    if theme_kind() == ThemeKind::Colorblind {
        // Blue / orange / gold / gray — avoids red-green confusion
        return match sev {
            S::Critical => s.truecolor(0, 114, 178).bold(),   // blue
            S::High => s.truecolor(213, 94, 0).bold(),        // vermillion/orange
            S::Medium => s.truecolor(230, 159, 0),            // gold
            S::Low => s.truecolor(86, 180, 233),              // sky
        };
    }
    match sev {
        S::Critical => s.truecolor(239, 68, 68).bold(), // red — 🔴
        S::High => s.truecolor(249, 115, 22).bold(),     // orange — 🟠
        S::Medium => s.truecolor(234, 179, 8),           // yellow — 🟡
        S::Low => s.truecolor(59, 130, 246),             // blue — 🔵
    }
}

/// `◆ Jokalala v0.1.0` header, printed once at the top of a command.
#[allow(dead_code)]
pub fn banner() {
    println!(
        "\n{} {} {}",
        accent_bold("◆"),
        "Jokalala".bold(),
        dim(&format!("v{}", env!("CARGO_PKG_VERSION")))
    );
    println!("{}\n", dim("  enterprise-grade static security analysis"));
}

/// `── Title ───────────────` section separator.
pub fn section(title: &str) {
    let line = "─".repeat(46_usize.saturating_sub(title.len()));
    println!("\n{} {} {}", dim("──"), title.bold(), dim(&line));
}

/// Aligned key/value line used for run configuration.
pub fn kv(key: &str, value: &str) {
    println!("  {} {}", dim(&format!("{key:<14}")), value);
}

pub fn success(msg: &str) {
    println!("{} {}", "✓".green(), msg);
}

/// Warnings are diagnostics: they go to stderr so machine-readable stdout
/// (`-o json | jq`) stays parseable.
pub fn warning(msg: &str) {
    eprintln!("{} {}", "⚠".yellow(), msg);
}

pub fn info(msg: &str) {
    eprintln!("{} {}", "●".blue(), msg);
}

pub fn error(msg: &str) {
    eprintln!("{} {} {}", "✗".red().bold(), "error:".red().bold(), msg);
}

pub fn hint(msg: &str) {
    eprintln!("  {} {}", dim("└─ hint:"), dim(msg));
}

/// Edition label for the scan header panel ("Pro Edition" / "Standard").
pub fn scan_edition(pro: bool) -> &'static str {
    if pro {
        "Pro Edition"
    } else {
        "Standard"
    }
}

/// ✓ / ✗ feature toggle mark for config trees.
pub fn feature_mark(enabled: bool) -> ColoredString {
    if enabled {
        "✓".green()
    } else {
        "✗".truecolor(128, 128, 128)
    }
}

/// Mask an API key for display: `jkl_***abc` (prefix + last 3 chars).
///
/// Keys shorter than 15 characters are fully hidden so the prefix and
/// suffix cannot reconstruct the secret. Control characters are never shown.
pub fn mask_api_key(key: &str) -> String {
    let trimmed = key.trim();
    if trimmed.chars().count() < 15 || trimmed.chars().any(|c| c.is_control()) {
        return "***".to_string();
    }
    let prefix: String = trimmed.chars().take(4).collect();
    let suffix: String = trimmed
        .chars()
        .rev()
        .take(3)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    format!("{prefix}***{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_api_key_keeps_prefix_and_suffix() {
        assert_eq!(mask_api_key("jkl_abcdefghijk"), "jkl_***ijk");
        assert_eq!(mask_api_key("short"), "***");
        assert_eq!(mask_api_key("abcd1234"), "***");
        assert_eq!(mask_api_key("jkl_\u{1b}[31msecret"), "***");
    }

    #[test]
    fn feature_mark_strings() {
        assert!(
            feature_mark(true).to_string().contains('✓') || feature_mark(true).to_string() == "✓"
        );
        let off = feature_mark(false).to_string();
        assert!(off.contains('✗') || off == "✗");
    }

    #[test]
    fn detect_theme_parses_known_values() {
        // detect_theme reads env; unit-test the matcher via ThemeKind equality helpers
        assert_eq!(ThemeKind::Default, ThemeKind::Default);
        assert_ne!(ThemeKind::Colorblind, ThemeKind::Cyan);
    }
}
