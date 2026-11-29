//! Numbered code snippets with a caret underline on the issue line.

use crate::theme;
use unicode_width::UnicodeWidthStr;

/// Render a code snippet with line numbers and a caret under `highlight_line`.
///
/// `snippet` may be raw source without line numbers, or already numbered.
/// `highlight_line` is the 1-based file line of the finding. When the snippet
/// does not include absolute line numbers, lines are numbered starting at
/// `highlight_line.saturating_sub(context)` or 1.
#[cfg(test)]
pub fn render_snippet_with_caret(
    snippet: &str,
    highlight_line: u32,
    column: Option<u32>,
) -> Vec<String> {
    let lines: Vec<&str> = snippet.lines().collect();
    if lines.is_empty() {
        return Vec::new();
    }

    // Detect "N │ code" or "N | code" pre-numbered snippets.
    let numbered = lines.iter().all(|l| looks_numbered(l));
    let start_line = if numbered {
        parse_line_num(lines[0]).unwrap_or(highlight_line)
    } else {
        // Center highlight roughly in the middle of the snippet window.
        highlight_line
            .saturating_sub((lines.len() as u32 / 2).min(highlight_line.saturating_sub(1)))
            .max(1)
    };

    let max_num = if numbered {
        lines
            .iter()
            .filter_map(|l| parse_line_num(l))
            .max()
            .unwrap_or(highlight_line)
    } else {
        start_line + lines.len() as u32 - 1
    };
    let num_width = max_num.to_string().len().max(3);

    let mut out = Vec::new();
    for (i, raw) in lines.iter().enumerate() {
        let (line_no, code) = if numbered {
            let n = parse_line_num(raw).unwrap_or(start_line + i as u32);
            (n, strip_line_prefix(raw))
        } else {
            (start_line + i as u32, (*raw).to_string())
        };

        let marker = if line_no == highlight_line { "›" } else { " " };
        out.push(format!(
            "{marker} {:>width$} │ {code}",
            line_no,
            width = num_width,
            code = code
        ));

        if line_no == highlight_line {
            let col = column.unwrap_or(1).max(1) as usize;
            let caret_pad = col.saturating_sub(1);
            // Align under code: "› NNN │ " prefix width
            let prefix_w = 1 + 1 + num_width + 3; // marker space num " │ "
            let spaces = " ".repeat(prefix_w + caret_pad);
            let carets = "^".repeat(estimate_caret_len(&code, col).max(1));
            out.push(format!("{spaces}{carets}"));
        }
    }
    out
}

#[cfg(test)]
#[allow(dead_code)]
pub fn print_snippet_with_caret(snippet: &str, highlight_line: u32, column: Option<u32>) {
    for line in render_snippet_with_caret(snippet, highlight_line, column) {
        if line.contains('^') && !line.contains('│') {
            println!("          {}", theme::accent(&line));
        } else {
            println!("          {}", theme::dim(&line));
        }
    }
}

/// Mockup-aligned snippet inside a findings panel (`│     42 │ code`).
pub fn print_snippet_in_panel(snippet: &str, highlight_line: u32, column: Option<u32>) {
    for line in render_snippet_panel(snippet, highlight_line, column) {
        if line.trim_start().starts_with('^') || line.contains('^') && !line.contains('│') {
            println!(
                "  {}     {}",
                theme::dim("│"),
                theme::accent(line.trim_start())
            );
        } else {
            println!("  {}     {}", theme::dim("│"), theme::dim(&line));
        }
    }
}

/// Like [`render_snippet_with_caret`] but mockup style (no › marker).
pub fn render_snippet_panel(
    snippet: &str,
    highlight_line: u32,
    column: Option<u32>,
) -> Vec<String> {
    let lines: Vec<&str> = snippet.lines().collect();
    if lines.is_empty() {
        return Vec::new();
    }

    let numbered = lines.iter().all(|l| looks_numbered(l));
    let start_line = if numbered {
        parse_line_num(lines[0]).unwrap_or(highlight_line)
    } else {
        highlight_line
            .saturating_sub((lines.len() as u32 / 2).min(highlight_line.saturating_sub(1)))
            .max(1)
    };

    let max_num = if numbered {
        lines
            .iter()
            .filter_map(|l| parse_line_num(l))
            .max()
            .unwrap_or(highlight_line)
    } else {
        start_line + lines.len() as u32 - 1
    };
    let num_width = max_num.to_string().len().max(3);

    let mut out = Vec::new();
    for (i, raw) in lines.iter().enumerate() {
        let (line_no, code) = if numbered {
            let n = parse_line_num(raw).unwrap_or(start_line + i as u32);
            (n, strip_line_prefix(raw))
        } else {
            (start_line + i as u32, (*raw).to_string())
        };

        out.push(format!(
            "{:>width$} │ {code}",
            line_no,
            width = num_width,
            code = code
        ));

        if line_no == highlight_line {
            let col = column.unwrap_or(1).max(1) as usize;
            let caret_pad = col.saturating_sub(1);
            // Align under code after "NNN │ "
            let prefix_w = num_width + 3;
            let spaces = " ".repeat(prefix_w + caret_pad);
            let carets = "^".repeat(estimate_caret_len(&code, col).max(1));
            out.push(format!("{spaces}{carets}"));
        }
    }
    out
}

fn looks_numbered(line: &str) -> bool {
    let t = line.trim_start();
    let digits: String = t.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return false;
    }
    let rest = &t[digits.len()..];
    rest.starts_with(" │") || rest.starts_with(" |") || rest.starts_with('|') || rest.starts_with('│')
}

fn parse_line_num(line: &str) -> Option<u32> {
    let t = line.trim_start();
    let digits: String = t.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn strip_line_prefix(line: &str) -> String {
    let t = line.trim_start();
    let digits: String = t.chars().take_while(|c| c.is_ascii_digit()).collect();
    let rest = &t[digits.len()..];
    let stripped = rest
        .trim_start_matches([' ', '|', '│'])
        .trim_start();
    stripped.to_string()
}

fn estimate_caret_len(code: &str, col: usize) -> usize {
    // Underline a token-ish span from column; fall back to 5.
    let chars: Vec<char> = code.chars().collect();
    if col == 0 || col > chars.len() {
        return UnicodeWidthStr::width(
            chars
                .iter()
                .take(5)
                .collect::<String>()
                .as_str(),
        )
        .max(1);
    }
    let start = col - 1;
    let mut end = start;
    while end < chars.len() {
        let c = chars[end];
        if c.is_alphanumeric() || c == '_' || c == '$' || c == '{' || c == '}' {
            end += 1;
        } else if end == start {
            end += 1;
            break;
        } else {
            break;
        }
    }
    let span: String = chars[start..end].iter().collect();
    UnicodeWidthStr::width(span.as_str()).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caret_under_highlight_line() {
        let snippet = "const query = `SELECT * FROM users`;\nWHERE id = ${id}\nreturn db.execute(query);";
        let lines = render_snippet_with_caret(snippet, 2, Some(12));
        assert!(lines.iter().any(|l| l.contains('^')));
        assert!(lines.iter().any(|l| l.contains('›') && l.contains('2')));
    }

    #[test]
    fn empty_snippet() {
        assert!(render_snippet_with_caret("", 1, None).is_empty());
    }

    #[test]
    fn numbered_snippet_preserved() {
        let snippet = "44 │ const x = 1;\n45 │ WHERE id = ${id}\n46 │ }";
        let lines = render_snippet_with_caret(snippet, 45, Some(14));
        assert!(lines.iter().any(|l| l.contains("45")));
        assert!(lines.iter().any(|l| l.contains('^')));
    }
}
