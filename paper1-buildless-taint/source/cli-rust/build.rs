//! Build script for Jokalala CLI
//!
//! This script runs during compilation and can be used to:
//! - Set compile-time environment variables
//! - Generate code
//! - Link external libraries

fn main() {
    // Re-run if build.rs changes
    println!("cargo:rerun-if-changed=build.rs");

    // Set build timestamp
    let timestamp = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
    println!("cargo:rustc-env=BUILD_TIMESTAMP={}", timestamp);

    // Full commit compiled into this executable. A scan-time `git rev-parse`
    // names the work tree, which can differ from this commit.
    if let Some(head) = git_stdout(&["rev-parse", "HEAD"]) {
        println!("cargo:rustc-env=GIT_COMMIT={head}");
        println!("cargo:rustc-env=GIT_HASH={head}");
    } else {
        println!("cargo:rustc-env=GIT_COMMIT=unknown");
        println!("cargo:rustc-env=GIT_HASH=unknown");
    }
    let dirty = match git_stdout(&["status", "--porcelain"]) {
        Some(out) if out.is_empty() => "false",
        Some(_) => "true",
        None => "unknown",
    };
    println!("cargo:rustc-env=GIT_DIRTY={dirty}");
    if let Some(path) = git_stdout(&["rev-parse", "--git-path", "HEAD"]) {
        println!("cargo:rerun-if-changed={path}");
    }

    // Windows-specific configurations
    #[cfg(target_os = "windows")]
    {
        // Embed Windows manifest for proper UTF-8 support
        println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
    }
}

fn git_stdout(args: &[&str]) -> Option<String> {
    let output = std::process::Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
}
