//! Post-apply finding fingerprint + verify classification for autofix KPI.

use super::types::SecurityIssue;

/// How the suggested fix was produced (for accept-rate breakdown).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixKind {
    Pack,
    Heuristic,
    Llm,
}

impl FixKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FixKind::Pack => "pack",
            FixKind::Heuristic => "heuristic",
            FixKind::Llm => "llm",
        }
    }

    /// Infer from issue tags (pack-fix) or whether the local LLM/service path was used.
    pub fn from_issue_and_source(issue: &SecurityIssue, from_llm_service: bool) -> Self {
        if issue.tags.iter().any(|t| t == "pack-fix") {
            return FixKind::Pack;
        }
        if from_llm_service {
            return FixKind::Llm;
        }
        FixKind::Heuristic
    }
}

/// Outcome of re-scanning after an applied fix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyStatus {
    /// Target fingerprint gone from the file.
    Cleared,
    /// Same CWE/rule/type still present but outside the apply window.
    Partial,
    /// Same fingerprint still near the apply site.
    Regressed,
    /// Re-scan failed or could not classify.
    VerifyError,
}

impl VerifyStatus {
    /// Stable token. The fix command prints a longer phrase, and telemetry
    /// sends the numeric counters rather than this string.
    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            VerifyStatus::Cleared => "cleared",
            VerifyStatus::Partial => "partial",
            VerifyStatus::Regressed => "regressed",
            VerifyStatus::VerifyError => "verify_error",
        }
    }
}

/// Stable-enough identity for matching a finding before/after a patch.
#[derive(Debug, Clone)]
pub struct FindingFingerprint {
    pub cwe_id: Option<String>,
    pub rule_id: Option<String>,
    pub issue_type: String,
    pub message_prefix: String,
    #[allow(dead_code)]
    pub line: u32,
}

impl FindingFingerprint {
    pub fn from_issue(issue: &SecurityIssue) -> Self {
        Self {
            cwe_id: issue.cwe_id.as_ref().map(|c| normalize_cwe(c)),
            rule_id: issue.rule_id.clone(),
            issue_type: issue.issue_type.clone(),
            message_prefix: message_prefix(&issue.message),
            line: issue.line,
        }
    }

    /// True when `other` is the same vulnerability identity.
    ///
    /// Both sides having a CWE decides the match: equal CWEs match, different
    /// CWEs do not, even when the issue type and message prefix agree. The
    /// type-and-message fallback runs only when neither side has a CWE or rule.
    pub fn identity_matches(&self, other: &SecurityIssue) -> bool {
        let self_cwe = present_cwe(self.cwe_id.as_deref());
        let other_cwe = present_cwe(other.cwe_id.as_deref());
        match (&self_cwe, &other_cwe) {
            (Some(a), Some(b)) => return a == b,
            _ => {}
        }

        let self_rule = present_id(self.rule_id.as_deref());
        let other_rule = present_id(other.rule_id.as_deref());
        match (self_rule, other_rule) {
            (Some(a), Some(b)) => return a == b,
            (Some(_), None) | (None, Some(_)) => return false,
            (None, None) => {}
        }

        if self_cwe.is_some() || other_cwe.is_some() {
            return false;
        }

        // An empty message is not an identity. Two blank messages of the same
        // type stay unmatched, so a missing message cannot mark a fix Regressed.
        !self.message_prefix.is_empty()
            && self.issue_type.eq_ignore_ascii_case(&other.issue_type)
            && message_prefix(&other.message) == self.message_prefix
    }
}

const DEFAULT_WINDOW: u32 = 5;

/// Classify post-fix re-scan results against the original finding.
///
/// - **Regressed**: identity match within ±`window` of `apply_line`
/// - **Partial**: identity match elsewhere in the file
/// - **Cleared**: no identity match in the file
pub fn classify_verify(
    before: &FindingFingerprint,
    after_issues: &[SecurityIssue],
    apply_line: u32,
) -> VerifyStatus {
    classify_verify_with_window(before, after_issues, apply_line, DEFAULT_WINDOW)
}

pub fn classify_verify_with_window(
    before: &FindingFingerprint,
    after_issues: &[SecurityIssue],
    apply_line: u32,
    window: u32,
) -> VerifyStatus {
    let mut near = false;
    let mut anywhere = false;

    for issue in after_issues {
        if !before.identity_matches(issue) {
            continue;
        }
        anywhere = true;
        if line_near(issue.line, apply_line, window) {
            near = true;
            break;
        }
    }

    if near {
        VerifyStatus::Regressed
    } else if anywhere {
        VerifyStatus::Partial
    } else {
        VerifyStatus::Cleared
    }
}

fn line_near(line: u32, center: u32, window: u32) -> bool {
    let lo = center.saturating_sub(window);
    let hi = center.saturating_add(window);
    line >= lo && line <= hi
}

fn normalize_cwe(cwe: &str) -> String {
    let t = cwe.trim();
    let bare = t
        .strip_prefix("CWE-")
        .or_else(|| t.strip_prefix("cwe-"))
        .unwrap_or(t);
    format!("CWE-{bare}")
}

fn present_cwe(raw: Option<&str>) -> Option<String> {
    let normalized = normalize_cwe(present_id(raw)?);
    // "CWE-" and "cwe-" survive present_id (they are not blank) and normalize
    // to a prefix with no number. That is not an identity.
    if normalized == "CWE-" {
        None
    } else {
        Some(normalized)
    }
}

fn present_id(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
}

/// First line, capped at 80 Unicode scalars. Distinct messages that share
/// that prefix compare equal. Callers use this only when CWE and rule are
/// both absent.
fn message_prefix(message: &str) -> String {
    let first = message.lines().next().unwrap_or(message).trim();
    first.chars().take(80).collect()
}

/// Aggregated verify counters for summary + telemetry.
#[derive(Debug, Default, Clone)]
pub struct VerifyCounters {
    pub applied: u32,
    pub cleared: u32,
    pub partial: u32,
    pub regressed: u32,
    pub verify_error: u32,
    pub pack_cleared: u32,
    pub heuristic_cleared: u32,
    pub llm_cleared: u32,
    pub pack_applied: u32,
    pub heuristic_applied: u32,
    pub llm_applied: u32,
}

impl VerifyCounters {
    pub fn record(&mut self, kind: FixKind, status: VerifyStatus) {
        self.applied += 1;
        match kind {
            FixKind::Pack => self.pack_applied += 1,
            FixKind::Heuristic => self.heuristic_applied += 1,
            FixKind::Llm => self.llm_applied += 1,
        }
        match status {
            VerifyStatus::Cleared => {
                self.cleared += 1;
                match kind {
                    FixKind::Pack => self.pack_cleared += 1,
                    FixKind::Heuristic => self.heuristic_cleared += 1,
                    FixKind::Llm => self.llm_cleared += 1,
                }
            }
            VerifyStatus::Partial => self.partial += 1,
            VerifyStatus::Regressed => self.regressed += 1,
            VerifyStatus::VerifyError => self.verify_error += 1,
        }
    }

    /// Accept rate = cleared / applied (0 if none applied).
    pub fn accept_rate(&self) -> f64 {
        if self.applied == 0 {
            0.0
        } else {
            self.cleared as f64 / self.applied as f64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::types::Severity;

    fn issue(cwe: &str, line: u32, ty: &str, msg: &str) -> SecurityIssue {
        SecurityIssue {
            issue_type: ty.into(),
            severity: Severity::High,
            line,
            column: None,
            end_line: None,
            message: msg.into(),
            code_snippet: None,
            cvss_score: None,
            cwe_id: Some(cwe.into()),
            cve_ids: vec![],
            confidence: Some(90),
            ml_enhanced: None,
            ml_confidence: None,
            fix_suggestion: None,
            references: vec![],
            owasp_category: None,
            rule_id: None,
            tags: vec![],
            detection_sources: vec![],
            cost_impact: None,
            trace_lines: vec![],
            sanitizers: vec![],
        }
    }

    #[test]
    fn cleared_when_issue_removed() {
        let before = FindingFingerprint::from_issue(&issue("CWE-79", 10, "XSS Risk", "innerHTML"));
        let status = classify_verify(&before, &[], 10);
        assert_eq!(status, VerifyStatus::Cleared);
    }

    #[test]
    fn regressed_when_still_near_line() {
        let before = FindingFingerprint::from_issue(&issue("CWE-79", 10, "XSS Risk", "innerHTML"));
        let after = vec![issue("CWE-79", 12, "XSS Risk", "innerHTML still")];
        let status = classify_verify(&before, &after, 10);
        assert_eq!(status, VerifyStatus::Regressed);
    }

    #[test]
    fn partial_when_same_cwe_elsewhere() {
        let before = FindingFingerprint::from_issue(&issue("CWE-79", 10, "XSS Risk", "innerHTML"));
        let after = vec![issue("CWE-79", 80, "XSS Risk", "other innerHTML")];
        let status = classify_verify(&before, &after, 10);
        assert_eq!(status, VerifyStatus::Partial);
    }

    #[test]
    fn other_cwe_does_not_block_cleared() {
        let before = FindingFingerprint::from_issue(&issue("CWE-79", 10, "XSS Risk", "innerHTML"));
        let after = vec![issue("CWE-89", 10, "SQL Injection Risk", "SELECT")];
        let status = classify_verify(&before, &after, 10);
        assert_eq!(status, VerifyStatus::Cleared);
    }

    #[test]
    fn different_cwe_with_same_type_and_message_is_not_the_same_finding() {
        let msg = "innerHTML assignment from user input that shares a long prefix";
        let before = FindingFingerprint::from_issue(&issue("CWE-79", 10, "XSS Risk", msg));
        let after = vec![issue("CWE-89", 10, "XSS Risk", msg)];
        assert_eq!(classify_verify(&before, &after, 10), VerifyStatus::Cleared);
    }

    #[test]
    fn placeholder_cwe_is_not_an_identity() {
        let before = FindingFingerprint::from_issue(&issue("CWE-", 10, "XSS Risk", "innerHTML"));
        let after = vec![issue("cwe-", 10, "XSS Risk", "a different message")];
        assert_eq!(classify_verify(&before, &after, 10), VerifyStatus::Cleared);
    }

    #[test]
    fn empty_messages_do_not_match_on_type_alone() {
        let mut before_issue = issue("", 10, "XSS Risk", "");
        before_issue.cwe_id = None;
        let before = FindingFingerprint::from_issue(&before_issue);
        let mut after_issue = issue("", 12, "XSS Risk", "   ");
        after_issue.cwe_id = None;
        assert_eq!(
            classify_verify(&before, &[after_issue], 10),
            VerifyStatus::Cleared
        );
    }

    #[test]
    fn type_and_message_match_only_without_cwe_or_rule() {
        let mut before_issue = issue("", 10, "XSS Risk", "innerHTML assignment");
        before_issue.cwe_id = None;
        let before = FindingFingerprint::from_issue(&before_issue);
        let mut after_issue = issue("", 10, "xss risk", "innerHTML assignment");
        after_issue.cwe_id = None;
        assert_eq!(
            classify_verify(&before, &[after_issue], 10),
            VerifyStatus::Regressed
        );
    }

    #[test]
    fn counters_accept_rate() {
        let mut c = VerifyCounters::default();
        c.record(FixKind::Pack, VerifyStatus::Cleared);
        c.record(FixKind::Heuristic, VerifyStatus::Regressed);
        assert_eq!(c.applied, 2);
        assert_eq!(c.cleared, 1);
        assert!((c.accept_rate() - 0.5).abs() < f64::EPSILON);
        assert_eq!(c.pack_cleared, 1);
    }

    #[test]
    fn fix_kind_from_pack_tag() {
        let mut iss = issue("CWE-78", 1, "Command Injection", "exec");
        iss.tags.push("pack-fix".into());
        assert_eq!(
            FixKind::from_issue_and_source(&iss, true),
            FixKind::Pack
        );
    }
}
