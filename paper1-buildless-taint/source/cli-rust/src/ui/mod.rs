//! Terminal UI helpers: soft panels, progress, code snippets, next steps.
//!
//! Layout builds on [`crate::theme`] for colors/glyphs. Commands compose
//! these helpers; they do not replace the theme module.

pub mod code;
pub mod diff;
pub mod errors;
pub mod features;
pub mod interactive;
pub mod next_steps;
pub mod panel;
pub mod progress;
pub mod report;
pub mod updates;

pub use code::print_snippet_in_panel;
pub use diff::print_fix_diff;
pub use errors::print_error_hints;
pub use features::format_features;
pub use interactive::{prompt_fix_action, FixAction};
pub use next_steps::{print_next_steps, NextStepsContext};
pub use panel::{
    print_config_tree, print_header_panel, print_header_panel_err, print_section_header,
    print_summary_panel, section_header, terminal_width,
};
pub use progress::ScanProgress;
pub use report::{print_rich_report, RichReportOpts};
