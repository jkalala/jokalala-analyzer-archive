//! Unified / side-by-side style diff rendering for fix previews.

use crate::theme;
use colored::Colorize;
use similar::{ChangeTag, TextDiff};

/// Render a simple before→after block with `-` / `+` lines (and context).
pub fn render_fix_diff(before: &str, after: &str) -> Vec<String> {
    let diff = TextDiff::from_lines(before, after);
    let mut out = Vec::new();
    for change in diff.iter_all_changes() {
        let sign = match change.tag() {
            ChangeTag::Delete => "-",
            ChangeTag::Insert => "+",
            ChangeTag::Equal => " ",
        };
        let text = change.to_string();
        // similar keeps the trailing newline in the change text
        let text = text.trim_end_matches(['\r', '\n']);
        out.push(format!("{sign} {text}"));
    }
    if out.is_empty() {
        out.push("  (no textual difference)".into());
    }
    out
}

/// Print a framed current / proposed pair for a fix recommendation.
pub fn print_fix_diff(vulnerable: &str, fixed: &str) {
    println!();
    println!("  {} {}", theme::dim("│"), "Current code:".bold());
    println!("  {} {}", theme::dim("│"), theme::dim("╭───────────────────────────────────────"));
    for line in vulnerable.lines() {
        println!(
            "  {} {} {} {}",
            theme::dim("│"),
            theme::dim("│"),
            "-".red(),
            line.red()
        );
    }
    println!("  {} {}", theme::dim("│"), theme::dim("╰───────────────────────────────────────"));

    println!("  {} {}", theme::dim("│"), "Proposed fix:".bold());
    println!("  {} {}", theme::dim("│"), theme::dim("╭───────────────────────────────────────"));
    for line in fixed.lines() {
        println!(
            "  {} {} {} {}",
            theme::dim("│"),
            theme::dim("│"),
            "+".green(),
            line.green()
        );
    }
    println!("  {} {}", theme::dim("│"), theme::dim("╰───────────────────────────────────────"));

    // Compact unified diff when patterns differ in structure
    let unified = render_fix_diff(vulnerable, fixed);
    if unified.len() > 2
        && (vulnerable.lines().count() > 1 || fixed.lines().count() > 1)
    {
        println!("  {} {}", theme::dim("│"), theme::dim("Unified:"));
        for line in unified.iter().take(24) {
            let colored = if line.starts_with('-') {
                line.red().to_string()
            } else if line.starts_with('+') {
                line.green().to_string()
            } else {
                theme::dim(line).to_string()
            };
            println!("  {}   {}", theme::dim("│"), colored);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_marks_delete_and_insert() {
        let lines = render_fix_diff("eval(x)", "JSON.parse(x)");
        assert!(lines.iter().any(|l| l.starts_with('-')));
        assert!(lines.iter().any(|l| l.starts_with('+')));
    }

    #[test]
    fn identical_is_equal_or_empty_msg() {
        let lines = render_fix_diff("same", "same");
        assert!(
            lines.iter().all(|l| l.starts_with(' ') || l.contains("no textual"))
                || lines.len() == 1
        );
    }
}
