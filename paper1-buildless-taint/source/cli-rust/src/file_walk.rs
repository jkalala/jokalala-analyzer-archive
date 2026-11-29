//! Shared, exclude-aware file-pattern resolution for scan/report/fix.
//!
//! The naive approach (one `glob::glob()` call per include pattern) walks
//! the *entire* directory tree once per pattern before exclude patterns are
//! ever consulted — on a real monorepo that means `node_modules`,
//! `cli-rust/target`, `dist`, `.git`, etc. all get fully traversed and
//! stat'd, once per include pattern, before a single exclude rule applies.
//! On a large tree that can take many minutes and look like a hang.
//!
//! This does a single filesystem walk (via the `ignore` crate's
//! `WalkBuilder`, used purely as a fast walker — its own gitignore/hidden
//! heuristics are all disabled so behavior matches the old glob-based walk
//! exactly) and prunes any directory matching an exclude pattern *before*
//! descending into it, so excluded subtrees are never visited at all.

use anyhow::{Context, Result};
use colored::Colorize;
use ignore::WalkBuilder;
use std::path::{Path, PathBuf};

/// Expand glob-style include patterns (e.g. `"**/*.ts"`, `"src/**/*.java"`)
/// against the current directory tree, honoring `exclude` glob patterns by
/// pruning matching directories during the walk rather than filtering
/// after a full traversal.
///
/// Callers are expected to handle direct/explicit file-path patterns (a
/// pattern that is itself an existing file) themselves before delegating
/// the remaining glob patterns here — see scan.rs/report.rs/fix.rs, which
/// differ slightly on whether explicit paths bypass `exclude`.
pub fn expand_include_patterns(include: &[String], exclude: &[String]) -> Result<Vec<PathBuf>> {
    let cwd = std::env::current_dir()?;
    expand_include_patterns_in(&cwd, include, exclude)
}

fn expand_include_patterns_in(
    root: &Path,
    include: &[String],
    exclude: &[String],
) -> Result<Vec<PathBuf>> {
    let include_patterns = compile_globs(include, "include");
    let exclude_patterns = compile_globs(exclude, "exclude");

    if include_patterns.is_empty() {
        return Ok(Vec::new());
    }

    // Containment checks compare canonical paths. A non-canonical fallback
    // would disagree with those paths and skip every file.
    let canon_root = root.canonicalize().with_context(|| {
        format!(
            "walk root {} does not exist or cannot be resolved",
            root.display()
        )
    })?;

    // One owned copy for directory pruning, one for the file loop. The walk
    // closure must own its patterns because it outlives this stack frame's
    // borrows while iterating.
    let exclude_for_prune = exclude_patterns.clone();
    let is_excluded = move |path: &Path| exclude_patterns.iter().any(|pat| pat.matches_path(path));

    // Canonical target → path we will report. The report path stays inside
    // `root` (the symlink the user has, not `/etc/passwd`). Two links to the
    // same in-tree file collapse to one entry; a real file wins over a symlink.
    let mut chosen: std::collections::HashMap<PathBuf, (PathBuf, bool)> =
        std::collections::HashMap::new();

    // Same path handed to WalkBuilder, not `canon_root`. Entries relativize
    // against this prefix. If `root` itself contains a symlink (`/work/link`
    // → `/actual/repo`) and the walker emits the physical path, both this
    // prune and the file loop below fail to relativize and the scan returns
    // nothing. Canonicalizing this prefix would disagree with logical entries.
    let prune_root = root.to_path_buf();
    let walker = WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .ignore(false)
        .parents(false)
        .follow_links(false)
        .filter_entry(move |entry| {
            // Only directories get pruned; always let files through here
            // (the outer loop below applies include/exclude to files).
            if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                // depth 0 is the walk root. Filtering it out yields nothing.
                if entry.depth() == 0 {
                    return true;
                }
                let Some(rel) = relative_under_root(&prune_root, entry.path()) else {
                    return false;
                };
                !exclude_for_prune.iter().any(|pat| pat.matches_path(&rel))
            } else {
                true
            }
        })
        .build();

    for entry in walker {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                eprintln!("{} {}", "Warning:".yellow(), e);
                continue;
            }
        };
        let file_type = entry.file_type();
        let is_file = file_type.map(|ft| ft.is_file()).unwrap_or(false);
        let is_symlink = file_type.map(|ft| ft.is_symlink()).unwrap_or(false);
        if !is_file && !is_symlink {
            continue;
        }
        let abs_path = entry.path();
        // Same non-canonical root as pruning. A physical path from a
        // symlinked walk root fails here and the file is skipped.
        // Falling back to the absolute path would let `**/*` match a symlink
        // target outside the tree.
        let Some(rel_path) = relative_under_root(root, abs_path) else {
            continue;
        };
        let matches_include = include_patterns
            .iter()
            .any(|pat| pat.matches_path(&rel_path));
        if !matches_include || is_excluded(&rel_path) {
            continue;
        }
        // `follow_links(false)` does not descend into linked directories, but
        // a symlink to a file is still an entry. Read it only when the target
        // stays inside the walk root.
        let Some(canon) = canonical_file_inside(&canon_root, abs_path) else {
            continue;
        };
        match chosen.get(&canon) {
            Some((_, existing_is_symlink)) if *existing_is_symlink && !is_symlink => {
                chosen.insert(canon, (abs_path.to_path_buf(), false));
            }
            Some(_) => {}
            None => {
                chosen.insert(canon, (abs_path.to_path_buf(), is_symlink));
            }
        }
    }

    let mut result: Vec<_> = chosen.into_values().map(|(path, _)| path).collect();
    result.sort();
    Ok(result)
}

/// Path relative to `root` for glob matching. Accepts a Windows `\\?\` prefix
/// mismatch. Returns nothing when `path` is not under `root`.
pub(crate) fn relative_under_root(root: &Path, path: &Path) -> Option<PathBuf> {
    if let Ok(rel) = path.strip_prefix(root) {
        if rel.as_os_str().is_empty() {
            return None;
        }
        return Some(rel.to_path_buf());
    }
    strip_normalized_prefix(&normalize_path(root), &normalize_path(path))
}

/// `Path::strip_prefix` stays case-sensitive after `\\?\` is removed. On
/// Windows the fallback compares the root prefix without regard to case, and
/// keeps the file's own casing in the relative path.
fn strip_normalized_prefix(root: &Path, path: &Path) -> Option<PathBuf> {
    let root_s = root.to_string_lossy();
    let path_s = path.to_string_lossy();
    let root_cmp = root_s.trim_end_matches('/');
    if root_cmp.is_empty() || path_s.len() <= root_cmp.len() {
        return None;
    }
    let prefix = path_s.as_bytes().get(..root_cmp.len())?;
    let boundary = path_s.as_bytes().get(root_cmp.len())?;
    let prefix_matches = if cfg!(windows) {
        prefix.eq_ignore_ascii_case(root_cmp.as_bytes())
    } else {
        prefix == root_cmp.as_bytes()
    };
    if !prefix_matches || *boundary != b'/' {
        return None;
    }
    let rest = &path_s[root_cmp.len() + 1..];
    if rest.is_empty() {
        return None;
    }
    Some(PathBuf::from(rest))
}

fn compile_globs(patterns: &[String], kind: &str) -> Vec<glob::Pattern> {
    let mut compiled = Vec::with_capacity(patterns.len());
    for pattern in patterns {
        match glob::Pattern::new(pattern) {
            Ok(compiled_pattern) => compiled.push(compiled_pattern),
            Err(err) => {
                eprintln!(
                    "{} ignoring invalid {kind} pattern `{pattern}`: {err}",
                    "Warning:".yellow()
                );
            }
        }
    }
    compiled
}

fn normalize_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let raw = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"//?/"))
        .unwrap_or(raw.as_ref());
    PathBuf::from(raw.replace('\\', "/"))
}

fn canonical_file_inside(canon_root: &Path, path: &Path) -> Option<PathBuf> {
    let canon = path.canonicalize().ok()?;
    if !canon.is_file() || !canon.starts_with(canon_root) {
        return None;
    }
    Some(canon)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn symlink_file(src: &Path, dst: &Path) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(src, dst)
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(src, dst)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (src, dst);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "symlink",
            ))
        }
    }

    #[test]
    fn walks_files_under_the_root_and_skips_symlink_targets_outside_it() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let inside = root.path().join("keep.ts");
        std::fs::write(&inside, "export const n = 1;\n").unwrap();
        let secret = outside.path().join("credentials.ts");
        std::fs::write(&secret, "export const key = 'secret';\n").unwrap();
        let link = root.path().join("link.ts");
        if symlink_file(&secret, &link).is_err() {
            let files = expand_include_patterns_in(root.path(), &["**/*.ts".into()], &[]).unwrap();
            assert!(files.iter().any(|p| p.ends_with("keep.ts")));
            return;
        }

        let files = expand_include_patterns_in(root.path(), &["**/*.ts".into()], &[]).unwrap();
        assert!(files.iter().any(|p| p.ends_with("keep.ts")));
        assert!(
            files.iter().all(|p| p.starts_with(root.path())),
            "walk reported a path outside the root: {files:?}"
        );
        assert!(files.iter().all(|p| !p.ends_with("credentials.ts")));
    }

    #[test]
    fn in_tree_symlink_reports_an_in_tree_path() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real.ts");
        std::fs::write(&real, "export const n = 1;\n").unwrap();
        let link = root.path().join("link.ts");
        if symlink_file(&real, &link).is_err() {
            return;
        }

        let files = expand_include_patterns_in(root.path(), &["**/*.ts".into()], &[]).unwrap();
        assert_eq!(files.len(), 1);
        assert!(files[0].starts_with(root.path()));
        assert!(files[0].ends_with("real.ts"));
    }

    #[test]
    fn relative_prefix_rejects_a_path_outside_the_root() {
        let root = Path::new("/work/repo");
        assert!(relative_under_root(root, Path::new("/work/repo/src/a.ts")).is_some());
        assert!(relative_under_root(root, Path::new("/etc/passwd")).is_none());
        assert!(relative_under_root(root, root).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn relative_prefix_ignores_windows_prefix_case() {
        let rel = relative_under_root(
            Path::new(r"C:\Work\Repo"),
            Path::new(r"\\?\C:\work\repo\src\a.ts"),
        )
        .expect("case-different root still matches");
        assert_eq!(rel, PathBuf::from("src/a.ts"));
    }

    #[test]
    fn missing_root_is_an_error() {
        let missing = std::env::temp_dir().join("jokalala-missing-walk-root");
        let err = expand_include_patterns_in(&missing, &["**/*.ts".into()], &[])
            .expect_err("a missing root cannot be contained");
        let text = err.to_string();
        assert!(
            text.contains("does not exist") || text.contains("cannot be resolved"),
            "{text}"
        );
    }

    #[test]
    fn invalid_glob_is_not_applied_silently() {
        let compiled = compile_globs(
            &["**/*.ts".into(), "node_modules/[".into()],
            "exclude",
        );
        assert_eq!(compiled.len(), 1);

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("a.ts"), "x").unwrap();
        let files = expand_include_patterns_in(root.path(), &["node_modules/[".into()], &[])
            .unwrap();
        assert!(files.is_empty());
    }
}
