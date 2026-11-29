//! Feature checklist formatting for scan config trees.

use crate::theme;

/// Build `LLM ✓ • CVE ✓ • DFG ✗ • Quality ✓` for config tree values.
pub fn format_features(llm: bool, cve: bool, dfg: bool, quality: bool) -> String {
    format!(
        "LLM {} • CVE {} • DFG {} • Quality {}",
        theme::feature_mark(llm),
        theme::feature_mark(cve),
        theme::feature_mark(dfg),
        theme::feature_mark(quality),
    )
}

#[cfg(test)]
mod tests {
    fn format_features_plain(llm: bool, cve: bool, dfg: bool, quality: bool) -> String {
        let mark = |on: bool| if on { "✓" } else { "✗" };
        format!(
            "LLM {} • CVE {} • DFG {} • Quality {}",
            mark(llm),
            mark(cve),
            mark(dfg),
            mark(quality),
        )
    }

    #[test]
    fn plain_marks() {
        let s = format_features_plain(true, false, true, false);
        assert!(s.contains("LLM ✓"));
        assert!(s.contains("CVE ✗"));
        assert!(s.contains("DFG ✓"));
        assert!(s.contains("Quality ✗"));
    }
}
