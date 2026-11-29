//! Configuration loading and management
//!
//! Handles loading configuration from various file formats and locations,
//! with support for environment variable overrides.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Default configuration file names to search for
const CONFIG_FILES: &[&str] = &[
    ".jokalalarc.json",
    ".jokalalarc",
    "jokalala.config.json",
    "jokalala.config.toml",
    ".jokalala.json",
    ".jokalala.toml",
];

/// Main configuration structure
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    /// File patterns to scan
    #[serde(default = "default_files")]
    pub files: Vec<String>,

    /// Patterns to exclude from scanning
    #[serde(default = "default_exclude")]
    pub exclude: Vec<String>,

    /// Analyzer configuration
    #[serde(default)]
    pub analyzer: AnalyzerConfig,

    /// Optional versioned rule packs (e.g. jokalala.javascript)
    #[serde(default)]
    pub rule_packs: Vec<RulePackConfig>,

    /// Remote / org policy packs (Pro): severity floors, disabled CWEs
    #[serde(default)]
    pub policy_packs: Vec<PolicyPackConfig>,

    /// LLM configuration
    #[serde(default)]
    pub llm: LlmConfig,

    /// CVE database configuration
    #[serde(default)]
    pub cve: CveConfig,

    /// FP / sanitizer RAG (fail-open Stage-2 enrichment)
    #[serde(default)]
    pub rag: RagConfig,

    /// GitHub integration configuration
    #[serde(default)]
    pub github: GithubConfig,

    /// Cloud API key (`jkl_…`). Prefer `JOKALALA_API_KEY` env; this is a project-local fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,

    /// Directory containing the loaded config file (for resolving relative pack paths).
    /// Not serialized — set only by `load_from_file`.
    #[serde(skip)]
    pub config_dir: Option<PathBuf>,
}

fn default_files() -> Vec<String> {
    vec![
        "src/**/*.ts".to_string(),
        "src/**/*.js".to_string(),
        "src/**/*.py".to_string(),
        "src/**/*.java".to_string(),
        "lib/**/*.ts".to_string(),
        "lib/**/*.js".to_string(),
    ]
}

fn default_exclude() -> Vec<String> {
    // Keep in sync with packages/vscode-code-analysis/src/core/scan-file-filters.ts
    // and docs/sast/FILE_EXCLUSIONS.md
    vec![
        "**/node_modules/**".to_string(),
        "**/bower_components/**".to_string(),
        "**/vendor/**".to_string(),
        "**/.git/**".to_string(),
        "**/dist/**".to_string(),
        "**/build/**".to_string(),
        "**/out/**".to_string(),
        "**/target/**".to_string(),
        "**/coverage/**".to_string(),
        "**/.next/**".to_string(),
        "**/.nuxt/**".to_string(),
        "**/.turbo/**".to_string(),
        "**/.cache/**".to_string(),
        "**/__pycache__/**".to_string(),
        "**/.venv/**".to_string(),
        "**/venv/**".to_string(),
        "**/.tox/**".to_string(),
        "**/Pods/**".to_string(),
        "**/.idea/**".to_string(),
        "**/.vscode-test/**".to_string(),
        "**/*.min.js".to_string(),
        "**/*.min.jsx".to_string(),
        "**/*.min.ts".to_string(),
        "**/*.bundle.js".to_string(),
        "**/*.bundle.min.js".to_string(),
        "**/*.generated.*".to_string(),
        "**/*_pb2.py".to_string(),
        "**/*_pb2_grpc.py".to_string(),
        "**/*.pb.go".to_string(),
        // Self-scan noise: rule templates, test fixtures, CLI rule stubs
        "lib/services/static-analyzer/rules/**".to_string(),
        "**/fixtures/**".to_string(),
        "cli-rust/src/rules/templates/**".to_string(),
    ]
}

fn default_rule_packs() -> Vec<RulePackConfig> {
    vec![
        RulePackConfig {
            id: "jokalala.javascript".to_string(),
            version: None,
            path: None,
        },
        RulePackConfig {
            id: "jokalala.ai-code".to_string(),
            version: None,
            path: None,
        },
        RulePackConfig {
            id: "jokalala.python".to_string(),
            version: None,
            path: None,
        },
        RulePackConfig {
            id: "jokalala.java".to_string(),
            version: None,
            path: None,
        },
        RulePackConfig {
            id: "jokalala.secrets".to_string(),
            version: None,
            path: None,
        },
        RulePackConfig {
            id: "jokalala.pro".to_string(),
            version: None,
            path: None,
        },
    ]
}

/// Rule-pack reference in `.jokalalarc`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulePackConfig {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Local filesystem path to a pack JSON (relative to config dir or cwd).
    /// Local analyzer only — never sent to the cloud API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Org policy pack (Pro) — fetched or inlined
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyPackConfig {
    /// Stable id (e.g. org.acme.baseline)
    pub id: String,
    /// HTTPS URL to JSON policy, or omit when inlined
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Local filesystem path to a policy JSON (relative to config dir or cwd)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// CWEs to disable for this org
    #[serde(default)]
    pub disabled_cwes: Vec<String>,
    /// Minimum severity to report (low|medium|high|critical)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_severity: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            files: default_files(),
            exclude: default_exclude(),
            analyzer: AnalyzerConfig::default(),
            rule_packs: default_rule_packs(),
            policy_packs: vec![],
            llm: LlmConfig::default(),
            cve: CveConfig::default(),
            rag: RagConfig::default(),
            github: GithubConfig::default(),
            api_key: None,
            config_dir: None,
        }
    }
}

impl Config {
    /// Resolve rule packs for an analysis request.
    /// Uses configured packs when set; otherwise language-aware defaults.
    /// Local `path` entries are resolved to absolute paths under the config/workspace root.
    pub fn resolve_rule_packs(
        &self,
        language: Option<&str>,
    ) -> Vec<crate::analyzer::types::RulePackRef> {
        if !self.rule_packs.is_empty() {
            return self
                .rule_packs
                .iter()
                .filter_map(|p| match self.to_rule_pack_ref(p) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        eprintln!("Warning: skipping rule pack '{}': {e}", p.id);
                        None
                    }
                })
                .collect();
        }

        let mut packs = Vec::new();
        let lang = language.unwrap_or("").to_lowercase();
        let primary = match lang.as_str() {
            "python" | "py" => "jokalala.python",
            "java" => "jokalala.java",
            "javascript" | "typescript" | "jsx" | "tsx" | "js" | "ts" => {
                "jokalala.javascript"
            }
            _ => "jokalala.javascript",
        };
        packs.push(crate::analyzer::types::RulePackRef {
            id: primary.to_string(),
            version: None,
            path: None,
        });
        if matches!(
            lang.as_str(),
            "javascript" | "typescript" | "jsx" | "tsx" | "js" | "ts" | "python"
                | "py" | ""
        ) || primary == "jokalala.javascript"
            || primary == "jokalala.python"
        {
            packs.push(crate::analyzer::types::RulePackRef {
                id: "jokalala.ai-code".to_string(),
                version: None,
                path: None,
            });
        }
        packs.push(crate::analyzer::types::RulePackRef {
            id: "jokalala.secrets".to_string(),
            version: None,
            path: None,
        });
        packs.push(crate::analyzer::types::RulePackRef {
            id: "jokalala.pro".to_string(),
            version: None,
            path: None,
        });
        packs
    }

    fn to_rule_pack_ref(
        &self,
        pack: &RulePackConfig,
    ) -> Result<crate::analyzer::types::RulePackRef> {
        let path = match &pack.path {
            Some(raw) => Some(resolve_local_pack_path(
                raw,
                self.config_dir.as_deref(),
            )?),
            None => None,
        };
        Ok(crate::analyzer::types::RulePackRef {
            id: pack.id.clone(),
            version: pack.version.clone(),
            path,
        })
    }

    /// Load configuration from file or default locations
    pub fn load(config_path: Option<&Path>) -> Result<Self> {
        // If explicit path provided, load from there
        if let Some(path) = config_path {
            return Self::load_from_file(path);
        }

        // Search for config file in current directory
        let current_dir = std::env::current_dir().context("Failed to get current directory")?;

        for config_file in CONFIG_FILES {
            let path = current_dir.join(config_file);
            if path.exists() {
                return Self::load_from_file(&path);
            }
        }

        // No config file found, return defaults
        Ok(Self::default())
    }

    /// Load the config blob at `rev`, never the candidate worktree copy.
    /// A missing blob is the built-in default.
    pub fn load_from_base(rev: &str, explicit: Option<&Path>) -> Result<Self> {
        let names: Vec<String> = if let Some(path) = explicit {
            vec![crate::trusted_base::repo_path(path)?]
        } else {
            CONFIG_FILES.iter().map(|name| (*name).to_string()).collect()
        };
        for name in names {
            if let Some(text) = crate::trusted_base::blob_text(rev, &name)? {
                return Self::parse_text(Path::new(&name), &text);
            }
        }
        Ok(Self::default())
    }

    fn parse_text(path: &Path, content: &str) -> Result<Self> {
        let mut config: Config = if path
            .extension()
            .map(|e| e == "toml")
            .unwrap_or(false)
        {
            toml::from_str(content).context("Failed to parse TOML configuration")?
        } else {
            serde_json::from_str(content).context("Failed to parse JSON configuration")?
        };

        config.config_dir = path
            .parent()
            .map(|p| p.to_path_buf())
            .or_else(|| std::env::current_dir().ok());

        Ok(config.with_env_overrides())
    }

    /// Load configuration from a specific file
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let content =
            std::fs::read_to_string(path).context("Failed to read configuration file")?;
        Self::parse_text(path, &content)
    }

    /// Apply environment variable overrides
    fn with_env_overrides(mut self) -> Self {
        // LLM overrides
        if let Ok(provider) = std::env::var("JOKALALA_LLM_PROVIDER") {
            self.llm.provider = provider;
        }
        if let Ok(model) = std::env::var("JOKALALA_LLM_MODEL") {
            self.llm.model = model;
        }
        if let Ok(endpoint) = std::env::var("JOKALALA_LLM_ENDPOINT") {
            self.llm.endpoint = Some(endpoint);
        }
        if std::env::var("JOKALALA_DISABLE_LLM").is_ok() {
            self.llm.enabled = false;
        }

        // Cloud API (consumed by AnalysisBackend; documented here for discoverability)
        // JOKALALA_API_KEY / JOKALALA_API_URL — see analyzer::cloud

        // CVE overrides
        if std::env::var("JOKALALA_DISABLE_CVE").is_ok() {
            self.cve.enabled = false;
        }

        // GitHub overrides
        if let Ok(token) = std::env::var("GITHUB_TOKEN") {
            self.github.token = Some(token);
            self.github.enabled = true;
        }
        if let Ok(token) = std::env::var("JOKALALA_GITHUB_TOKEN") {
            self.github.token = Some(token);
            self.github.enabled = true;
        }

        // Performance overrides
        if let Ok(concurrency) = std::env::var("JOKALALA_CONCURRENCY") {
            if let Ok(n) = concurrency.parse() {
                self.analyzer.performance.max_concurrent_analyses = n;
            }
        }

        self
    }
}

/// Resolve a local pack path relative to the config directory (or cwd).
/// Rejects non-`.json` files and paths that escape the workspace root.
pub fn resolve_local_pack_path(
    raw: &str,
    config_dir: Option<&Path>,
) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("rule pack path is empty");
    }

    let candidate = PathBuf::from(trimmed);
    let base = config_dir
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));

    let absolute = if candidate.is_absolute() {
        candidate
    } else {
        base.join(candidate)
    };

    let ext = absolute
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext != "json" {
        bail!(
            "rule pack path must be a .json file (got {})",
            absolute.display()
        );
    }

    let canonical = absolute
        .canonicalize()
        .with_context(|| format!("rule pack path not found: {}", absolute.display()))?;

    let workspace = workspace_root_for_packs(config_dir)?;
    if !canonical.starts_with(&workspace) {
        bail!(
            "rule pack path escapes workspace root ({} is outside {})",
            canonical.display(),
            workspace.display()
        );
    }

    Ok(canonical.to_string_lossy().into_owned())
}

fn workspace_root_for_packs(config_dir: Option<&Path>) -> Result<PathBuf> {
    if let Ok(root) = std::env::var("JOKALALA_REPO_ROOT") {
        let p = PathBuf::from(root);
        if let Ok(c) = p.canonicalize() {
            return Ok(c);
        }
    }
    if let Some(dir) = config_dir {
        // Walk up a few levels looking for a monorepo marker; else use config dir.
        let mut cur = dir.to_path_buf();
        for _ in 0..6 {
            if cur.join("lib").join("services").join("static-analyzer").exists()
                || cur.join("packages").join("analyzer-rule-packs").exists()
                || cur.join(".git").exists()
            {
                return cur
                    .canonicalize()
                    .or_else(|_| Ok(cur));
            }
            if !cur.pop() {
                break;
            }
        }
        return dir
            .canonicalize()
            .or_else(|_| Ok(dir.to_path_buf()));
    }
    std::env::current_dir().context("Failed to resolve workspace root for pack paths")
}

/// Analyzer configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AnalyzerConfig {
    /// Performance settings
    #[serde(default)]
    pub performance: PerformanceConfig,

    /// Security analysis settings
    #[serde(default)]
    pub security: SecurityConfig,
}

/// Performance configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PerformanceConfig {
    /// Enable parallel analysis
    #[serde(default = "default_true")]
    pub parallel_analysis: bool,

    /// Maximum number of concurrent analyses
    #[serde(default = "default_concurrency")]
    pub max_concurrent_analyses: u32,

    /// Analysis timeout in milliseconds
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
}

fn default_true() -> bool {
    true
}

fn default_concurrency() -> u32 {
    // Keep local analyzer-service load modest; override with --concurrency / env.
    2
}

fn default_timeout() -> u64 {
    120_000
}

impl Default for PerformanceConfig {
    fn default() -> Self {
        Self {
            parallel_analysis: true,
            max_concurrent_analyses: 2,
            timeout_ms: 120_000,
        }
    }
}

/// Security analysis configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityConfig {
    /// Enable taint analysis
    #[serde(default = "default_true")]
    pub enable_taint_analysis: bool,

    /// Enable data flow analysis
    #[serde(default = "default_true")]
    pub enable_data_flow_analysis: bool,

    /// Maximum taint propagation depth
    #[serde(default = "default_taint_depth")]
    pub max_taint_depth: u32,
}

fn default_taint_depth() -> u32 {
    10
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            enable_taint_analysis: true,
            enable_data_flow_analysis: true,
            max_taint_depth: 10,
        }
    }
}

/// LLM configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LlmConfig {
    /// Enable LLM-enhanced analysis
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// LLM provider (openai, deepseek, anthropic)
    #[serde(default = "default_provider")]
    pub provider: String,

    /// Model name
    #[serde(default = "default_model")]
    pub model: String,

    /// Custom API endpoint
    #[serde(default)]
    pub endpoint: Option<String>,

    /// Temperature for generation
    #[serde(default = "default_temperature")]
    pub temperature: f32,

    /// Maximum tokens for response
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u32,
}

fn default_provider() -> String {
    "openai".to_string()
}

fn default_model() -> String {
    "gpt-4".to_string()
}

fn default_temperature() -> f32 {
    0.1
}

fn default_max_tokens() -> u32 {
    2000
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            provider: "openai".to_string(),
            model: "gpt-4".to_string(),
            endpoint: None,
            temperature: 0.1,
            max_tokens: 2000,
        }
    }
}

/// CVE database configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CveConfig {
    /// Enable CVE lookup
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Number of top matches to return
    #[serde(default = "default_top_k")]
    pub top_k: u32,

    /// Similarity threshold for matches
    #[serde(default = "default_similarity")]
    pub similarity_threshold: f32,
}

fn default_top_k() -> u32 {
    5
}

fn default_similarity() -> f32 {
    0.7
}

impl Default for CveConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            top_k: 5,
            similarity_threshold: 0.7,
        }
    }
}

/// FP / sanitizer RAG configuration (additive; fail-open)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RagConfig {
    /// Enable FP / sanitizer retrieval for Stage-2 prompts
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Optional HTTP vector DB URL (e.g. Qdrant). Empty → in-memory corpus.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector_db_url: Option<String>,

    /// Strict timeout for remote RAG (ms)
    #[serde(default = "default_rag_timeout")]
    pub timeout_ms: u64,
}

fn default_rag_timeout() -> u64 {
    300
}

impl Default for RagConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            vector_db_url: None,
            timeout_ms: 300,
        }
    }
}

/// GitHub integration configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GithubConfig {
    /// Enable GitHub integration
    #[serde(default)]
    pub enabled: bool,

    /// Automatically create PRs for fixes
    #[serde(default)]
    pub auto_create_pr: bool,

    /// GitHub token (prefer environment variable)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl Default for GithubConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_create_pr: false,
            token: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = Config::default();
        assert!(!config.files.is_empty());
        assert!(!config.exclude.is_empty());
        assert!(config.llm.enabled);
        assert!(config.cve.enabled);
        assert!(config.rag.enabled);
        assert_eq!(config.rag.timeout_ms, 300);
    }

    #[test]
    fn test_json_parsing() {
        let json = r#"{
            "files": ["src/**/*.ts"],
            "exclude": ["node_modules/**"],
            "llm": {
                "enabled": true,
                "provider": "openai",
                "model": "gpt-4"
            }
        }"#;

        let config: Config = serde_json::from_str(json).unwrap();
        assert_eq!(config.files, vec!["src/**/*.ts"]);
        assert_eq!(config.llm.provider, "openai");
    }

    #[test]
    fn test_toml_parsing() {
        let toml_str = r#"
            files = ["src/**/*.ts"]
            exclude = ["node_modules/**"]

            [llm]
            enabled = true
            provider = "openai"
            model = "gpt-4"
        "#;

        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.files, vec!["src/**/*.ts"]);
        assert_eq!(config.llm.provider, "openai");
    }

    #[test]
    fn test_rule_pack_path_roundtrip() {
        let json = r#"{
            "rulePacks": [
              { "id": "acme.internal", "path": "./security/packs/acme.json" }
            ]
        }"#;
        let config: Config = serde_json::from_str(json).unwrap();
        assert_eq!(config.rule_packs.len(), 1);
        assert_eq!(config.rule_packs[0].id, "acme.internal");
        assert_eq!(
            config.rule_packs[0].path.as_deref(),
            Some("./security/packs/acme.json")
        );
    }

    #[test]
    fn test_resolve_local_pack_path_rejects_non_json() {
        let dir = std::env::temp_dir();
        let err = resolve_local_pack_path("notes.txt", Some(&dir)).unwrap_err();
        assert!(err.to_string().contains(".json"));
    }

    #[test]
    fn test_rule_pack_ref_without_path_strips() {
        let r = crate::analyzer::types::RulePackRef {
            id: "x".into(),
            version: None,
            path: Some("/tmp/x.json".into()),
        };
        let cloud = r.without_path();
        assert!(cloud.path.is_none());
        assert_eq!(cloud.id, "x");
    }
}
