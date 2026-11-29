//! JSON output formatter
//!
//! Provides machine-readable JSON output for programmatic processing.

use super::ensure_parent_dir;
use crate::analyzer::types::ScanResults;
use crate::theme;
use anyhow::{Context, Result};
use std::path::Path;

/// Output scan results as JSON
pub async fn output(results: &ScanResults, output_file: Option<&Path>) -> Result<()> {
    let json = serde_json::to_string_pretty(results).context("Failed to serialize results")?;

    if let Some(path) = output_file {
        ensure_parent_dir(path).await?;
        super::write_report_file(path, json.as_bytes())?;

        theme::success(&format!("JSON report saved to {}", path.display()));
    } else {
        println!("{}", json);
    }

    Ok(())
}
