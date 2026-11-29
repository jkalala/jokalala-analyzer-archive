//! Git integration module
//!
//! Provides git operations for committing fixes and creating branches
//! during fix application.

use anyhow::{Context, Result};
use git2::{Repository, Signature, StatusOptions};
use std::path::Path;

/// Git operations helper
pub struct GitOperations {
    repo: Option<Repository>,
}

impl GitOperations {
    /// Create a new GitOperations instance (discovers repo from cwd)
    pub fn new() -> Result<Self> {
        let repo = Repository::discover(".").ok();
        Ok(Self { repo })
    }

    /// Check if we're in a git repository
    pub fn is_git_repo(&self) -> bool {
        self.repo.is_some()
    }

    /// Get the repository reference
    fn repo(&self) -> Result<&Repository> {
        self.repo
            .as_ref()
            .context("Not in a git repository")
    }

    /// Get the current branch name
    #[allow(dead_code)] // used by unit tests
    pub fn current_branch(&self) -> Result<String> {
        let repo = self.repo()?;
        let head = repo.head().context("Failed to get HEAD")?;
        let branch_name = head.shorthand().unwrap_or("HEAD").to_string();
        Ok(branch_name)
    }

    /// Check if the working directory is clean
    pub fn is_clean(&self) -> Result<bool> {
        let repo = self.repo()?;
        let mut opts = StatusOptions::new();
        opts.include_untracked(true);

        let statuses = repo
            .statuses(Some(&mut opts))
            .context("Failed to get repository status")?;

        Ok(statuses.is_empty())
    }

    /// Create a new branch and switch to it (refuses if the worktree is dirty).
    ///
    /// Names are checked here before libgit2 sees them. `create_branch` does
    /// not shell out; this rejects ref tricks (`..`, `@{`, `.lock`) and
    /// shell metacharacters so a `--git-branch` value cannot escape the ref.
    pub fn create_branch(&self, branch_name: &str) -> Result<()> {
        if !is_safe_branch_name(branch_name) {
            anyhow::bail!(
                "refusing branch name `{branch_name}` — use ASCII letters, digits, and . _ - / only"
            );
        }

        let repo = self.repo()?;

        if !self.is_clean()? {
            anyhow::bail!(
                "Working tree has uncommitted changes; commit or stash before creating branch `{}`",
                branch_name
            );
        }

        let head = repo.head().context("Failed to get HEAD")?;
        let commit = head.peel_to_commit().context("Failed to get HEAD commit")?;

        repo.branch(branch_name, &commit, false)
            .context("Failed to create branch")?;

        let refname = format!("refs/heads/{}", branch_name);
        repo.set_head(&refname)
            .context("Failed to switch to new branch")?;

        let mut checkout = git2::build::CheckoutBuilder::default();
        repo.checkout_head(Some(&mut checkout))
            .context("Failed to checkout branch")?;

        Ok(())
    }

    /// Stage a file for commit
    pub fn stage_file(&self, file_path: &str) -> Result<()> {
        let repo = self.repo()?;
        let mut index = repo.index().context("Failed to get repository index")?;

        index
            .add_path(Path::new(file_path))
            .context("Failed to stage file")?;

        index.write().context("Failed to write index")?;

        Ok(())
    }

    /// Commit staged changes.
    ///
    /// The message is the commit body passed to libgit2, not a shell command.
    /// NUL is rejected because it cannot appear in a git object.
    pub fn commit(&self, message: &str) -> Result<String> {
        if message.contains('\0') {
            anyhow::bail!("commit message contains a NUL byte");
        }

        let repo = self.repo()?;

        let mut index = repo.index().context("Failed to get repository index")?;
        let tree_id = index.write_tree().context("Failed to write tree")?;
        let tree = repo.find_tree(tree_id).context("Failed to find tree")?;

        let signature = self.get_signature()?;

        let head = repo.head().context("Failed to get HEAD")?;
        let parent_commit = head.peel_to_commit().context("Failed to get HEAD commit")?;

        let commit_id = repo
            .commit(
                Some("HEAD"),
                &signature,
                &signature,
                message,
                &tree,
                &[&parent_commit],
            )
            .context("Failed to create commit")?;

        Ok(commit_id.to_string())
    }

    /// Stage and commit a single file
    pub fn commit_file(&self, file_path: &str, message: &str) -> Result<String> {
        self.stage_file(file_path)?;
        self.commit(message)
    }

    /// Blame a 1-based line; returns e.g. `3 days ago (commit a3f7b2c)` when possible.
    pub fn blame_line_summary(&self, file_path: &Path, line: u32) -> Option<String> {
        let repo = self.repo.as_ref()?;
        let workdir = repo.workdir()?;
        let abs = if file_path.is_absolute() {
            file_path.to_path_buf()
        } else {
            workdir.join(file_path)
        };
        let rel = abs.strip_prefix(workdir).ok().unwrap_or(file_path);
        let rel = rel.to_string_lossy().replace('\\', "/");
        // Strip Windows verbatim prefix leftovers
        let rel = rel.trim_start_matches("//?/").to_string();

        let blame = repo
            .blame_file(Path::new(&rel), None)
            .ok()?;
        let line = line.max(1) as usize;
        let hunk = blame.get_line(line)?;
        let oid = hunk.final_commit_id();
        let short = format!("{:.7}", oid);
        let commit = repo.find_commit(oid).ok()?;
        let time = commit.time().seconds();
        let ago = human_time_ago(time);
        Some(format!("{ago} (commit {short})"))
    }

    /// Get the git signature (author/committer)
    fn get_signature(&self) -> Result<Signature<'static>> {
        let repo = self.repo()?;

        if let Ok(signature) = repo.signature() {
            return Ok(signature);
        }

        let name = std::env::var("GIT_AUTHOR_NAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "Jokalala CLI".to_string());

        let email = std::env::var("GIT_AUTHOR_EMAIL")
            .unwrap_or_else(|_| "cli@jokalala.com".to_string());

        Signature::now(&name, &email).context("Failed to create git signature")
    }
}

impl Default for GitOperations {
    fn default() -> Self {
        Self { repo: None }
    }
}

/// Single git ref under `refs/heads/`. Mirrors the checks that matter for a
/// CLI flag: no traversal, no reflog selector, no shell or whitespace.
pub(crate) fn is_safe_branch_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 250 || name == "@" {
        return false;
    }
    if name.starts_with('/')
        || name.ends_with('/')
        || name.starts_with('.')
        || name.ends_with('.')
    {
        return false;
    }
    if name.contains("//") || name.contains("..") || name.contains("@{") {
        return false;
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
    {
        return false;
    }
    name.split('/').all(|part| {
        !part.is_empty() && part != "." && part != ".." && !part.ends_with(".lock")
    })
}

fn human_time_ago(unix_secs: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(unix_secs);
    let diff = (now - unix_secs).max(0);
    if diff < 3600 {
        let m = (diff / 60).max(1);
        format!("{m} minute{} ago", if m == 1 { "" } else { "s" })
    } else if diff < 86400 {
        let h = diff / 3600;
        format!("{h} hour{} ago", if h == 1 { "" } else { "s" })
    } else if diff < 86400 * 45 {
        let d = diff / 86400;
        format!("{d} day{} ago", if d == 1 { "" } else { "s" })
    } else {
        let mo = diff / (86400 * 30);
        format!("{mo} month{} ago", if mo == 1 { "" } else { "s" })
    }
}

/// Convenience: blame from cwd-discovered repo.
pub fn blame_line_summary(file_path: &Path, line: u32) -> Option<String> {
    GitOperations::new()
        .ok()?
        .blame_line_summary(file_path, line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_git_operations_creation() {
        let git = GitOperations::new();
        assert!(git.is_ok());
    }

    #[test]
    fn test_not_in_repo() {
        let git = GitOperations { repo: None };
        assert!(!git.is_git_repo());
        assert!(git.current_branch().is_err());
    }

    #[test]
    fn branch_names_reject_injection_and_ref_tricks() {
        assert!(is_safe_branch_name("fix/security-eval"));
        assert!(is_safe_branch_name("jokalala-fixes"));
        assert!(!is_safe_branch_name("foo; rm -rf /"));
        assert!(!is_safe_branch_name("ok\nCo-authored-by: x"));
        assert!(!is_safe_branch_name("../main"));
        assert!(!is_safe_branch_name("feature//x"));
        assert!(!is_safe_branch_name("feature.lock/foo"));
        assert!(!is_safe_branch_name("@{u}"));
        assert!(!is_safe_branch_name(""));

        let git = GitOperations { repo: None };
        let err = git.create_branch("foo;rm").unwrap_err();
        assert!(err.to_string().contains("refusing branch name"));
    }

    #[test]
    fn human_time_ago_days() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let s = human_time_ago(now - 3 * 86400);
        assert!(s.contains("day"));
    }
}
