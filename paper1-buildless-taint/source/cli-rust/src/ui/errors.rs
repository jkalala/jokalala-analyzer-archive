//! Contextual error hints — map common failures to actionable guidance.

use crate::theme;

/// Print follow-up hints for a top-level error message (and optional causes).
pub fn print_error_hints(message: &str) {
    let lower = message.to_lowercase();

    if lower.contains("api key")
        || lower.contains("jokalala_api_key")
        || lower.contains("unauthorized")
        || lower.contains("401")
    {
        theme::hint("set JOKALALA_API_KEY in your environment");
        theme::hint("or add \"apiKey\" to .jokalalarc.json");
        theme::hint("get a key: https://jokalala.com/signup");
        theme::hint("or run offline: jokalala scan --offline");
        return;
    }

    if lower.contains("connection")
        || lower.contains("connect")
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("dns")
    {
        theme::hint("check network connectivity to the analyzer / API");
        theme::hint("try local mode: jokalala serve  (then re-run)");
        theme::hint("or offline heuristics: jokalala scan --offline");
        return;
    }

    if lower.contains("no such file")
        || lower.contains("not found")
        || lower.contains("cannot find")
    {
        theme::hint("check the path exists and globs match your layout");
        theme::hint("run jokalala init --interactive to set include/exclude patterns");
        return;
    }

    if lower.contains("permission") || lower.contains("access is denied") {
        theme::hint("ensure the process can read the target files");
        return;
    }

    if lower.contains("git") || lower.contains("diff-scope") || lower.contains("diff base") {
        theme::hint("run from inside a git repository");
        theme::hint("example: jokalala scan . --diff-base origin/main");
        return;
    }

    if lower.contains("sarif") || lower.contains("parse") && lower.contains("json") {
        theme::hint("regenerate with: jokalala scan -o sarif -f results.sarif");
        return;
    }

    if lower.contains("fail-on") || lower.contains("security issue(s) at or above") {
        theme::hint("fix blockers: jokalala fix --auto --min-confidence 80");
        theme::hint("or lower the gate: --fail-on high");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_key_hint_does_not_panic() {
        colored::control::set_override(false);
        print_error_hints("JOKALALA_API_KEY is not set");
        print_error_hints("connection timed out");
        print_error_hints("diff-scope vs `main` failed");
        colored::control::unset_override();
    }
}
