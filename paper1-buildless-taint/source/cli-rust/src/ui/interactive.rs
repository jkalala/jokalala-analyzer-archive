//! Interactive prompts for fix mode (Select menus).

use anyhow::Result;
use dialoguer::{theme::ColorfulTheme, Select};

/// User choice for a single interactive fix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixAction {
    ApplyAndCommit,
    ApplyOnly,
    Skip,
    ApplyAllRemaining,
    OpenChat,
    Quit,
}

impl FixAction {
    pub fn label(self, remaining_high_conf: usize) -> String {
        match self {
            FixAction::ApplyAndCommit => "Yes, apply and commit".into(),
            FixAction::ApplyOnly => "Apply without commit".into(),
            FixAction::Skip => "Skip this one".into(),
            FixAction::ApplyAllRemaining => {
                format!("Apply all remaining ({remaining_high_conf} high-confidence)")
            }
            FixAction::OpenChat => "Open in browser (Jokalala Chat)".into(),
            FixAction::Quit => "Quit (save progress)".into(),
        }
    }
}

/// Prompt for how to handle the current fix.
///
/// When `in_git_repo` is false, "apply and commit" is still offered but the
/// caller should fall back to apply-only if commit is unavailable.
pub fn prompt_fix_action(remaining_high_conf: usize) -> Result<FixAction> {
    let actions = [
        FixAction::ApplyAndCommit,
        FixAction::ApplyOnly,
        FixAction::Skip,
        FixAction::ApplyAllRemaining,
        FixAction::OpenChat,
        FixAction::Quit,
    ];
    let items: Vec<String> = actions
        .iter()
        .map(|a| a.label(remaining_high_conf))
        .collect();

    let selection = Select::with_theme(&ColorfulTheme::default())
        .with_prompt("Apply this fix?")
        .items(&items)
        .default(0)
        .interact()?;

    Ok(actions[selection])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_include_remaining_count() {
        let s = FixAction::ApplyAllRemaining.label(8);
        assert!(s.contains('8'));
        assert!(s.contains("high-confidence"));
    }
}
