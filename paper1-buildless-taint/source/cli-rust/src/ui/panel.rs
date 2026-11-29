//! Soft Unicode panels for Claude/Gemini-style terminal chrome.

use crate::theme;
use colored::Colorize;
use unicode_width::UnicodeWidthStr;

const DEFAULT_WIDTH: usize = 58;
const MIN_WIDTH: usize = 40;
const MAX_WIDTH: usize = 72;

/// Best-effort terminal width, clamped for readable panels.
pub fn terminal_width() -> usize {
    let cols = console::Term::stdout()
        .size_checked()
        .map(|(_, cols)| cols as usize)
        .unwrap_or(DEFAULT_WIDTH);
    cols.clamp(MIN_WIDTH, MAX_WIDTH)
}

fn pad_plain(s: &str, width: usize) -> String {
    let w = UnicodeWidthStr::width(s);
    if w >= width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(width - w))
    }
}

fn rule(width: usize) -> String {
    "─".repeat(width.saturating_sub(2).max(1))
}

/// Two-line header panel: title + subtitle (version / backend).
pub fn header_panel(title: &str, subtitle: &str, width: usize) -> Vec<String> {
    let inner = width.saturating_sub(4).max(8);
    let top = format!("╭{}╮", rule(width));
    let mid1 = format!("│ {} │", pad_plain(title, inner));
    let mid2 = format!("│ {} │", pad_plain(subtitle, inner));
    let bot = format!("╰{}╯", rule(width));
    vec![top, mid1, mid2, bot]
}

pub fn print_header_panel(title: &str, subtitle: &str) {
    print_header_panel_to(title, subtitle, false);
}

/// Same as [`print_header_panel`] but writes to stderr (CI-safe chrome).
pub fn print_header_panel_err(title: &str, subtitle: &str) {
    print_header_panel_to(title, subtitle, true);
}

fn print_header_panel_to(title: &str, subtitle: &str, to_stderr: bool) {
    let width = terminal_width();
    let emit = |s: String| {
        if to_stderr {
            eprintln!("{s}");
        } else {
            println!("{s}");
        }
    };
    emit(String::new());
    for (i, line) in header_panel(title, subtitle, width).into_iter().enumerate() {
        if i == 1 {
            let inner = width.saturating_sub(4).max(8);
            emit(format!(
                "{} {} {}",
                theme::dim("│"),
                theme::accent_bold(&pad_plain(title, inner)),
                theme::dim("│")
            ));
        } else if i == 2 {
            let inner = width.saturating_sub(4).max(8);
            emit(format!(
                "{} {} {}",
                theme::dim("│"),
                theme::dim(&pad_plain(subtitle, inner)),
                theme::dim("│")
            ));
        } else {
            emit(theme::dim(&line).to_string());
        }
    }
}

/// Section opener: `┌─ Title ──…`
pub fn section_header(title: &str, width: usize) -> String {
    let prefix = format!("┌─ {title} ");
    let rest = width.saturating_sub(UnicodeWidthStr::width(prefix.as_str()) + 1);
    format!("{prefix}{}┐", "─".repeat(rest.max(1)))
}

pub fn print_section_header(title: &str) {
    let width = terminal_width();
    println!();
    println!("{}", theme::dim(&section_header(title, width)));
}

/// Summary / closed panel with body lines.
pub fn summary_panel(title: &str, lines: &[String], width: usize) -> Vec<String> {
    let mut out = Vec::new();
    let prefix = format!("╭─ {title} ");
    let rest = width.saturating_sub(UnicodeWidthStr::width(prefix.as_str()) + 1);
    out.push(format!("{prefix}{}╮", "─".repeat(rest.max(1))));
    let inner = width.saturating_sub(4).max(8);
    for line in lines {
        out.push(format!("│ {} │", pad_plain(line, inner)));
    }
    out.push(format!("╰{}╯", rule(width)));
    out
}

pub fn print_summary_panel(title: &str, lines: &[String]) {
    let width = terminal_width();
    println!();
    for (i, line) in summary_panel(title, lines, width).into_iter().enumerate() {
        if i == 0 || i == lines.len() + 1 {
            println!("{}", theme::dim(&line));
        } else {
            let inner = width.saturating_sub(4).max(8);
            let body = &lines[i - 1];
            println!(
                "{} {} {}",
                theme::dim("│"),
                pad_plain(body, inner),
                theme::dim("│")
            );
        }
    }
}

/// Configuration tree row: `├─ Key: value` or `└─ Key: value`.
pub fn config_tree(entries: &[(String, String)]) -> Vec<String> {
    let n = entries.len();
    entries
        .iter()
        .enumerate()
        .map(|(i, (k, v))| {
            let branch = if i + 1 == n { "└─" } else { "├─" };
            format!("{branch} {k:<14} {v}")
        })
        .collect()
}

pub fn print_config_tree(title: &str, entries: &[(String, String)]) {
    println!();
    println!("  {}", title.bold());
    for line in config_tree(entries) {
        println!("  {}", theme::dim(&line));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_panel_stable_width() {
        let lines = header_panel("Title", "Subtitle", 50);
        assert_eq!(lines.len(), 4);
        for line in &lines {
            assert!(UnicodeWidthStr::width(line.as_str()) >= 48);
        }
    }

    #[test]
    fn narrow_width_does_not_panic() {
        let _ = header_panel("T", "S", MIN_WIDTH);
        let _ = section_header("Findings", MIN_WIDTH);
        let _ = summary_panel("Summary", &["a".into()], MIN_WIDTH);
    }

    #[test]
    fn config_tree_last_branch() {
        let entries = vec![
            ("Backend".into(), "cloud".into()),
            ("Files".into(), "10".into()),
        ];
        let lines = config_tree(&entries);
        assert!(lines[0].starts_with("├─"));
        assert!(lines[1].starts_with("└─"));
    }
}
