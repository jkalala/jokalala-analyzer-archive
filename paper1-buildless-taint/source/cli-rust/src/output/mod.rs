//! Output formatters for different output formats
//!
//! Supports multiple output formats:
//! - Terminal: Human-readable colored output
//! - JSON: Machine-readable JSON
//! - SARIF: GitHub Code Scanning format
//! - HTML: Web-based reports

pub mod html;
pub mod json;
pub mod sarif;
pub mod summary;
pub mod table;
pub mod terminal;

pub use terminal::TerminalRenderOpts;

use crate::analyzer::types::ScanResults;
use anyhow::{Context, Result};
use std::path::Path;

/// Create an output file's parent directory if it is missing, so a report
/// never fails to save just because the folder does not exist yet.
pub async fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("could not create directory {}", parent.display()))?;
        }
    }
    Ok(())
}

/// Confirm `path` can be written without following a symlink.
pub fn prepare_report_path(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("could not create output directory {}", parent.display())
            })?;
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!(
                "refusing to write report through symlink {}",
                path.display()
            );
        }
        Ok(meta) if !meta.is_file() => {
            anyhow::bail!("output path is not a regular file: {}", path.display());
        }
        Ok(_) => {
            open_report_nofollow(path, false)
                .with_context(|| format!("output file is not writable: {}", path.display()))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let file = open_report_nofollow(path, true)
                .with_context(|| format!("output file is not writable: {}", path.display()))?;
            drop(file);
            let _ = std::fs::remove_file(path);
        }
        Err(e) => {
            return Err(e).with_context(|| format!("output file is not writable: {}", path.display()));
        }
    }
    Ok(())
}

/// Replace `path` with `contents`, refusing to follow a symlink.
pub fn write_report_file(path: &Path, contents: &[u8]) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            anyhow::bail!(
                "refusing to write report through symlink {}",
                path.display()
            );
        }
        if !meta.is_file() {
            anyhow::bail!("refusing to write report to non-regular file {}", path.display());
        }
    }
    let mut file = open_report_nofollow(path, true)
        .with_context(|| format!("failed to write {}", path.display()))?;
    if report_handle_is_reparse(&file) {
        anyhow::bail!(
            "refusing to write report through symlink {}",
            path.display()
        );
    }
    file.set_len(0)
        .with_context(|| format!("failed to write {}", path.display()))?;
    use std::io::Write;
    file.write_all(contents)
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

fn open_report_nofollow(path: &Path, create: bool) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true);
    if create {
        opts.create(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_nofollow_flag()?);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    opts.open(path)
}

fn report_handle_is_reparse(file: &std::fs::File) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        return file
            .metadata()
            .map(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
            .unwrap_or(true);
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        false
    }
}

#[cfg(unix)]
fn unix_nofollow_flag() -> std::io::Result<i32> {
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos"
    ))]
    {
        Ok(0x20000)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        Ok(0x0100)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "refusing to write: O_NOFOLLOW is unavailable on this platform",
        ))
    }
}

/// Output format enumeration
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    #[default]
    Terminal,
    Json,
    Sarif,
    Html,
    /// Aggregated severity/CWE/file tables + findings grid
    Table,
    /// Colored severity-breakdown bars (terminal only)
    Summary,
}

impl std::str::FromStr for OutputFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "terminal" | "term" | "console" => Ok(OutputFormat::Terminal),
            "json" => Ok(OutputFormat::Json),
            "sarif" => Ok(OutputFormat::Sarif),
            "html" => Ok(OutputFormat::Html),
            "table" | "tables" | "breakdown" => Ok(OutputFormat::Table),
            "summary" => Ok(OutputFormat::Summary),
            _ => Err(format!("Unknown output format: {}", s)),
        }
    }
}

impl std::fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OutputFormat::Terminal => write!(f, "terminal"),
            OutputFormat::Json => write!(f, "json"),
            OutputFormat::Sarif => write!(f, "sarif"),
            OutputFormat::Html => write!(f, "html"),
            OutputFormat::Table => write!(f, "table"),
            OutputFormat::Summary => write!(f, "summary"),
        }
    }
}

/// Output results in the specified format.
///
/// `terminal_opts` is used only for [`OutputFormat::Terminal`]; pass `None`
/// for other formats (a default is applied if somehow needed).
pub async fn output_results(
    results: &ScanResults,
    format: OutputFormat,
    output_file: Option<&Path>,
    terminal_opts: Option<&TerminalRenderOpts>,
) -> Result<()> {
    match format {
        OutputFormat::Terminal => {
            let default = TerminalRenderOpts::default();
            terminal::output(results, terminal_opts.unwrap_or(&default))
        }
        OutputFormat::Json => json::output(results, output_file).await,
        OutputFormat::Sarif => sarif::output(results, output_file).await,
        OutputFormat::Html => html::output(results, output_file).await,
        OutputFormat::Table => table::output(results, output_file).await,
        OutputFormat::Summary => summary::output(results),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_write_replaces_regular_file_and_refuses_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("report.json");
        std::fs::write(&file, "old").unwrap();
        write_report_file(&file, b"new").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"new");

        let target = dir.path().join("secret.txt");
        std::fs::write(&target, b"keep").unwrap();
        let link = dir.path().join("link.json");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).unwrap();
        #[cfg(windows)]
        if std::os::windows::fs::symlink_file(&target, &link).is_err() {
            return;
        }
        let err = write_report_file(&link, b"pwned").unwrap_err();
        assert!(err.to_string().contains("symlink"));
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    }
}
