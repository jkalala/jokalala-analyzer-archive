//! Type definitions for the analyzer
//!
//! These types mirror the TypeScript analyzer's response format
//! for seamless integration.

use serde::{Deserialize, Serialize};

/// Severity levels for security issues
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn level(&self) -> u8 {
        match self {
            Severity::Low => 0,
            Severity::Medium => 1,
            Severity::High => 2,
            Severity::Critical => 3,
        }
    }
}

impl std::str::FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "low" => Ok(Severity::Low),
            "medium" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" => Ok(Severity::Critical),
            _ => Err(format!("Unknown severity: {}", s)),
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl Default for Severity {
    fn default() -> Self {
        Severity::Low
    }
}

/// A security issue found during analysis
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityIssue {
    /// Type of vulnerability (e.g., "SQL Injection", "XSS")
    #[serde(rename = "type")]
    pub issue_type: String,

    /// Severity level
    pub severity: Severity,

    /// Line number where the issue was found
    pub line: u32,

    /// Column number (optional)
    #[serde(default)]
    pub column: Option<u32>,

    /// End line for multi-line issues
    #[serde(default)]
    pub end_line: Option<u32>,

    /// Human-readable description of the issue
    #[serde(default)]
    pub message: String,

    /// Code snippet showing the vulnerable code
    #[serde(default)]
    pub code_snippet: Option<String>,

    /// CVSS score (0.0 - 10.0)
    #[serde(default)]
    pub cvss_score: Option<f32>,

    /// CWE identifier (e.g., "CWE-89")
    #[serde(default)]
    pub cwe_id: Option<String>,

    /// Related CVE identifiers
    #[serde(default)]
    pub cve_ids: Vec<String>,

    /// Confidence score (0-100)
    #[serde(default)]
    pub confidence: Option<u8>,

    /// True when Stage-2 LLM actually enhanced this finding
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_enhanced: Option<bool>,

    /// Stage-2 LLM confidence (0-100), when ml_enhanced
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_confidence: Option<u8>,

    /// Suggested fix description
    #[serde(default)]
    pub fix_suggestion: Option<String>,

    /// References and documentation links
    #[serde(default)]
    pub references: Vec<String>,

    /// OWASP category
    #[serde(default)]
    pub owasp_category: Option<String>,

    /// Stable rule / pack rule id when provided by cloud
    #[serde(default)]
    pub rule_id: Option<String>,

    /// Tags for categorization
    #[serde(default)]
    pub tags: Vec<String>,

    /// Detection provenance (e.g. dfg-taint, pattern) from Stage-1
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detection_sources: Vec<String>,

    /// Optional static cost/impact estimate (PERF / Pro enrichment)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_impact: Option<CostImpactEstimate>,

    /// Source, path-node, and sink sites from `dataFlow`.
    /// Trace-aware diff reporting keeps the finding when any of these
    /// lines is in the diff. Empty means only the flagged line is known.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trace_lines: Vec<TraceSite>,

    /// Sanitizer names attached to the taint flow. The acceptance
    /// fingerprint includes this set, so dropping a sanitizer changes
    /// the digest even when the sink line is unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sanitizers: Vec<String>,
}

/// A line that participates in a finding's taint trace.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TraceSite {
    pub line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

/// Static cost/impact estimate attached to PERF findings
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CostImpactEstimate {
    pub rule_id: String,
    pub impact: String,
    pub estimated_monthly_usd: CostImpactUsdRange,
    #[serde(default)]
    pub drivers: Vec<String>,
    pub assumptions: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CostImpactUsdRange {
    pub min: f64,
    pub max: f64,
    #[serde(default = "default_usd_currency")]
    pub currency: String,
    #[serde(default = "default_usd_period")]
    pub period: String,
}

fn default_usd_currency() -> String {
    "USD".into()
}

fn default_usd_period() -> String {
    "month".into()
}

/// Fix recommendation for a security issue
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FixRecommendation {
    /// The primary fix
    pub primary_fix: Fix,

    /// Alternative fixes
    #[serde(default)]
    pub alternative_fixes: Vec<Fix>,

    /// Additional context or explanation
    #[serde(default)]
    pub context: Option<String>,
}

/// A specific fix for a security issue
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Fix {
    /// The vulnerable code pattern to replace
    pub vulnerable_pattern: String,

    /// The fixed code
    pub fixed_code: String,

    /// Confidence score (0-100)
    pub confidence: u8,

    /// Explanation of the fix
    #[serde(default)]
    pub explanation: Option<String>,

    /// CVE reference if applicable
    #[serde(default)]
    pub cve_reference: Option<String>,

    /// Whether this fix is automatically applicable
    #[serde(default)]
    pub auto_applicable: bool,
}

/// Result of analyzing a single file
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisResult {
    /// List of security issues found
    #[serde(default)]
    pub security_issues: Vec<SecurityIssue>,

    /// Code quality issues (non-security)
    #[serde(default)]
    pub quality_issues: Vec<QualityIssue>,

    /// Analysis metadata
    #[serde(default)]
    pub metadata: AnalysisMetadata,

    /// Whether the analysis was successful
    #[serde(default = "default_true")]
    pub success: bool,

    /// Error message if analysis failed
    #[serde(default)]
    pub error: Option<String>,
}

fn default_true() -> bool {
    true
}

/// Code quality issue (non-security)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QualityIssue {
    #[serde(rename = "type")]
    pub issue_type: String,
    pub severity: String,
    pub line: u32,
    pub message: String,
    #[serde(default)]
    pub suggestion: Option<String>,
}

/// Task time reported by the local analyzer for one file.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct StageMs {
    #[serde(default)]
    pub parse: u64,
    #[serde(default)]
    pub dfg: u64,
    #[serde(default)]
    pub taint: u64,
    #[serde(default)]
    pub pattern: u64,
}

/// Metadata about the analysis
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisMetadata {
    /// Detected programming language
    #[serde(default)]
    pub language: Option<String>,

    /// Analysis duration in milliseconds
    #[serde(default)]
    pub duration_ms: u64,

    /// Lines of code analyzed
    #[serde(default)]
    pub lines_of_code: u32,

    /// Whether LLM enhancement genuinely succeeded for this file
    /// (false when any Stage-2 call fell back to rules)
    #[serde(default)]
    pub llm_enhanced: bool,

    /// Aggregate LLM status: SUCCESS | DEGRADED | FAILED | DISABLED
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_status: Option<String>,

    /// Granular Stage-2 call counts
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_metrics: Option<LlmMetrics>,

    /// Whether CVE RAG was used
    #[serde(default)]
    pub cve_rag_used: bool,

    /// Analyzer version
    #[serde(default)]
    pub analyzer_version: Option<String>,

    /// Findings silenced by `// jokalala-ignore*` comments in this file.
    /// Surfaced in the scan summary so suppression is never invisible.
    #[serde(default)]
    pub suppressed_by_comments: u32,

    /// The data-flow graph for this file is empty because parsing failed.
    /// Distinct from a file that parsed and contained no flow.
    #[serde(default)]
    pub parse_failed: bool,

    /// Parser message when `parse_failed` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,

    /// Per-file task times from the local analyzer, in milliseconds.
    /// Sums across files are not a wall-clock split when files overlap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_ms: Option<StageMs>,

    /// Taint steps dropped because they passed `maxTaintDepth`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taint_depth_truncations: Option<u32>,
}

/// Per-file / scan Stage-2 LLM call metrics
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LlmMetrics {
    /// Terminal calls only (success or a categorized failure). Skipped or in-flight work belongs in `skipped`; an unclassified gap is attributed to `server_failures`.
    #[serde(default)]
    pub attempted: u32,
    #[serde(default)]
    pub succeeded: u32,
    #[serde(default)]
    pub fallback_to_rules: u32,
    #[serde(default)]
    pub parse_failures: u32,
    #[serde(default)]
    pub network_failures: u32,
    #[serde(default)]
    pub auth_or_quota_failures: u32,
    #[serde(default)]
    pub timeout_failures: u32,
    #[serde(default)]
    pub server_failures: u32,
    #[serde(default)]
    pub malformed_request_failures: u32,
    #[serde(default)]
    pub skipped: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_failure_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_failure_message: Option<String>,
}

impl LlmMetrics {
    pub fn merge(&mut self, other: &LlmMetrics) {
        self.attempted += other.attempted;
        self.succeeded += other.succeeded;
        self.fallback_to_rules += other.fallback_to_rules;
        self.parse_failures += other.parse_failures;
        self.network_failures += other.network_failures;
        self.auth_or_quota_failures += other.auth_or_quota_failures;
        self.timeout_failures += other.timeout_failures;
        self.server_failures += other.server_failures;
        self.malformed_request_failures += other.malformed_request_failures;
        self.skipped += other.skipped;
        if self.primary_failure_category.is_none() {
            self.primary_failure_category = other.primary_failure_category.clone();
            self.primary_failure_message = other.primary_failure_message.clone();
        }
    }

    /// Sum of categorized failure counters (excludes succeeded / skipped).
    pub fn failure_sum(&self) -> u32 {
        self.parse_failures
            + self.network_failures
            + self.auth_or_quota_failures
            + self.timeout_failures
            + self.server_failures
            + self.malformed_request_failures
    }

    #[cfg(test)]
    pub fn invariant_holds(&self) -> bool {
        self.attempted == self.succeeded + self.failure_sum()
    }
}

/// Scan-level summary (truthful LLM telemetry for CI / JSON reports)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ScanSummary {
    pub total_findings: usize,
    /// SUCCESS | DEGRADED | FAILED | DISABLED
    pub llm_status: String,
    pub llm_metrics: LlmMetrics,
    /// Paths whose parse produced no data-flow graph.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unparsed_files: Vec<String>,
}

/// Request to analyze code
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalyzeRequest {
    /// The source code to analyze
    pub code: String,

    /// Programming language (optional, auto-detected if not specified)
    #[serde(default)]
    pub language: Option<String>,

    /// File path (for context)
    #[serde(default)]
    pub file_path: Option<String>,

    /// Analysis options
    #[serde(default)]
    pub options: AnalysisOptions,
}

/// Options for analysis
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisOptions {
    /// Enable LLM enhancement
    #[serde(default = "default_true")]
    pub enable_llm: bool,

    /// Enable CVE RAG retrieval
    #[serde(default = "default_true")]
    pub enable_cve: bool,

    /// Minimum severity to report
    #[serde(default)]
    pub min_severity: Option<Severity>,

    /// Enable taint analysis
    #[serde(default = "default_true")]
    pub enable_taint_analysis: bool,

    /// Enable data flow analysis
    #[serde(default = "default_true")]
    pub enable_data_flow_analysis: bool,

    /// Maximum analysis timeout in milliseconds
    #[serde(default)]
    pub timeout_ms: Option<u64>,

    /// P4b: optional builtin rule packs for cloud `/api/analyze`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_packs: Option<Vec<RulePackRef>>,

    /// P4b: optional multi-file map (path → source) for cross-file taint
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_map: Option<std::collections::BTreeMap<String, String>>,

    /// P4b: entry key inside `file_map`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_path: Option<String>,

    /// Include PERF-* / quality findings (opt-in quality profile)
    #[serde(default)]
    pub include_quality_checks: bool,

    /// Attach costImpact metadata to PERF findings (default: follows quality when unset via service)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_cost_impact: Option<bool>,

    /// Precision mode: `high` enables strict Stage-2 FP gate (min confidence 0.70, medium floor)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precision_mode: Option<String>,

    /// Offline/heuristic backend — suppress offline Critical escalation in high precision mode
    #[serde(default)]
    pub offline_mode: bool,

    /// Repo has a dependency lockfile. The precision gate uses this only to
    /// suppress the unresolved-import heuristic, not a CWE-1104 finding.
    #[serde(default = "default_true")]
    pub has_lockfile: bool,

    /// Bypass the cloud result cache (Redis-backed, up to 30-day TTL) and
    /// force a fresh analysis. Cache keys are pure content hashes with no
    /// analyzer-version component, so a fix to the engine doesn't change the
    /// key — without this, a rescan of unchanged source keeps returning
    /// whatever was cached before the fix shipped.
    #[serde(default)]
    pub skip_cache: bool,

    /// Ablation letter `a`–`g`. The service uses it to select stages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ablation: Option<String>,

    /// Maximum taint steps. The service used to ignore the CLI value and
    /// keep its own default of 12.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_taint_depth: Option<u32>,
}

/// Builtin or local rule-pack reference.
/// `path` is for local analyzer-service only — cloud API rejects filesystem paths.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RulePackRef {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Absolute path to a local pack JSON (local engine only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

impl RulePackRef {
    /// Cloud-safe copy with filesystem `path` stripped.
    pub fn without_path(&self) -> Self {
        Self {
            id: self.id.clone(),
            version: self.version.clone(),
            path: None,
        }
    }
}

/// Request to generate a fix for an issue
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateFixRequest {
    /// The security issue to fix
    pub issue: SecurityIssue,

    /// The source code
    pub code: String,

    /// Programming language
    pub language: String,
}

/// Results from scanning multiple files
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResults {
    /// Results per file
    pub files: Vec<(String, AnalysisResult)>,

    /// Total number of issues found
    pub total_issues: usize,

    /// Total scan duration in milliseconds
    pub scan_duration_ms: u64,

    /// Truthful scan-level LLM / finding summary (CI / JSON)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<ScanSummary>,

    /// R41 P0-02 execution provenance (backend, commit, binary hash, argv)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<serde_json::Value>,
}

impl Default for ScanResults {
    fn default() -> Self {
        Self {
            files: Vec::new(),
            total_issues: 0,
            scan_duration_ms: 0,
            summary: None,
            provenance: None,
        }
    }
}

impl ScanResults {
    /// Count issues by severity
    pub fn count_by_severity(&self) -> (usize, usize, usize, usize) {
        let mut critical = 0;
        let mut high = 0;
        let mut medium = 0;
        let mut low = 0;

        for (_, result) in &self.files {
            for issue in &result.security_issues {
                match issue.severity {
                    Severity::Critical => critical += 1,
                    Severity::High => high += 1,
                    Severity::Medium => medium += 1,
                    Severity::Low => low += 1,
                }
            }
        }

        (critical, high, medium, low)
    }

    /// Get files with issues
    pub fn files_with_issues(&self) -> Vec<&(String, AnalysisResult)> {
        self.files
            .iter()
            .filter(|(_, r)| !r.security_issues.is_empty())
            .collect()
    }

    /// Filter results by minimum severity
    pub fn filter_by_severity(&self, min_severity: Severity) -> ScanResults {
        let min_level = min_severity.level();

        let files = self
            .files
            .iter()
            .map(|(file, result)| {
                let filtered_issues: Vec<SecurityIssue> = result
                    .security_issues
                    .iter()
                    .filter(|issue| issue.severity.level() >= min_level)
                    .cloned()
                    .collect();

                let filtered_result = AnalysisResult {
                    security_issues: filtered_issues,
                    ..result.clone()
                };

                (file.clone(), filtered_result)
            })
            .collect::<Vec<_>>();

        let total_issues = files
            .iter()
            .map(|(_, r)| r.security_issues.len())
            .sum();

        ScanResults {
            files,
            total_issues,
            scan_duration_ms: self.scan_duration_ms,
            summary: None,
            provenance: self.provenance.clone(),
        }
    }
}

/// Programming language enumeration
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    JavaScript,
    TypeScript,
    Python,
    Java,
    CSharp,
    Go,
    Rust,
    Ruby,
    Php,
    C,
    Cpp,
    Swift,
    Kotlin,
    Scala,
    Dockerfile,
    Terraform,
    Kubernetes,
    Helm,
    DockerCompose,
    CloudFormation,
    Unknown,
}

impl Language {
    pub fn from_extension(ext: &str) -> Self {
        match ext.to_lowercase().trim_start_matches('.') {
            "js" | "jsx" | "mjs" | "cjs" => Language::JavaScript,
            "ts" | "tsx" | "mts" | "cts" => Language::TypeScript,
            "py" | "pyw" | "pyi" => Language::Python,
            "java" => Language::Java,
            "cs" => Language::CSharp,
            "go" => Language::Go,
            "rs" => Language::Rust,
            "rb" | "rake" => Language::Ruby,
            "php" => Language::Php,
            "c" | "h" => Language::C,
            "cpp" | "cc" | "cxx" | "hpp" | "hxx" => Language::Cpp,
            "swift" => Language::Swift,
            "kt" | "kts" => Language::Kotlin,
            "scala" | "sc" => Language::Scala,
            "tf" | "tfvars" => Language::Terraform,
            "dockerfile" => Language::Dockerfile,
            _ => Language::Unknown,
        }
    }

    /// Detect language from a file path (name + extension). Prefer this over
    /// extension-only for IaC (Dockerfile has no extension).
    pub fn from_path(path: &str) -> Self {
        let normalized = path.replace('\\', "/");
        let name = normalized
            .rsplit('/')
            .next()
            .unwrap_or(path)
            .to_lowercase();

        if name == "dockerfile"
            || name == "containerfile"
            || name.ends_with(".dockerfile")
        {
            return Language::Dockerfile;
        }
        if name == "docker-compose.yml"
            || name == "docker-compose.yaml"
            || name == "compose.yml"
            || name == "compose.yaml"
        {
            return Language::DockerCompose;
        }
        if name == "chart.yaml" || name == "chart.yml" || name == "values.yaml" || name == "values.yml"
        {
            return Language::Helm;
        }
        if name.ends_with(".tf") || name.ends_with(".tfvars") {
            return Language::Terraform;
        }
        // Path hints for CloudFormation / K8s without sniffing content
        if (name.ends_with(".yaml") || name.ends_with(".yml") || name.ends_with(".json"))
            && (normalized.to_lowercase().contains("cloudformation")
                || normalized.to_lowercase().contains("/cfn/")
                || name.contains("template"))
            && !name.contains("deployment")
            && !name.contains("service")
        {
            // Prefer explicit template naming as CFN; otherwise leave yaml to Unknown
            if name.contains("template")
                || normalized.to_lowercase().contains("cloudformation")
                || normalized.to_lowercase().contains("/cfn/")
            {
                return Language::CloudFormation;
            }
        }
        if (name.ends_with(".yaml") || name.ends_with(".yml"))
            && (name.contains("deployment")
                || name.contains("ingress")
                || name.contains("service")
                || normalized.to_lowercase().contains("/k8s/")
                || normalized.to_lowercase().contains("/kubernetes/"))
        {
            return Language::Kubernetes;
        }

        if let Some(dot) = name.rfind('.') {
            return Self::from_extension(&name[dot + 1..]);
        }
        Language::Unknown
    }

    /// Parse a language name (`typescript`) or file extension (`.ts` / `ts`).
    pub fn parse(value: &str) -> Self {
        let normalized = value.trim().to_lowercase();
        let trimmed = normalized.trim_start_matches('.');
        match trimmed {
            "javascript" | "js" | "jsx" | "mjs" | "cjs" | "node" => Language::JavaScript,
            "typescript" | "ts" | "tsx" | "mts" | "cts" => Language::TypeScript,
            "python" | "py" | "pyw" | "pyi" => Language::Python,
            "java" => Language::Java,
            "csharp" | "c#" | "cs" => Language::CSharp,
            "go" | "golang" => Language::Go,
            "rust" | "rs" => Language::Rust,
            "ruby" | "rb" => Language::Ruby,
            "php" => Language::Php,
            "c" => Language::C,
            "cpp" | "c++" | "cplusplus" => Language::Cpp,
            "swift" => Language::Swift,
            "kotlin" | "kt" => Language::Kotlin,
            "scala" => Language::Scala,
            "dockerfile" | "docker" => Language::Dockerfile,
            "terraform" | "hcl" | "tf" => Language::Terraform,
            "kubernetes" | "k8s" => Language::Kubernetes,
            "helm" => Language::Helm,
            "docker-compose" | "compose" => Language::DockerCompose,
            "cloudformation" | "cfn" => Language::CloudFormation,
            _ => Self::from_extension(trimmed),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Language::JavaScript => "javascript",
            Language::TypeScript => "typescript",
            Language::Python => "python",
            Language::Java => "java",
            Language::CSharp => "csharp",
            Language::Go => "go",
            Language::Rust => "rust",
            Language::Ruby => "ruby",
            Language::Php => "php",
            Language::C => "c",
            Language::Cpp => "cpp",
            Language::Swift => "swift",
            Language::Kotlin => "kotlin",
            Language::Scala => "scala",
            Language::Dockerfile => "dockerfile",
            Language::Terraform => "terraform",
            Language::Kubernetes => "kubernetes",
            Language::Helm => "helm",
            Language::DockerCompose => "docker-compose",
            Language::CloudFormation => "cloudformation",
            Language::Unknown => "unknown",
        }
    }

    /// Title-case label for terminal chrome (e.g. `TypeScript`).
    pub fn display_name(&self) -> &'static str {
        match self {
            Language::JavaScript => "JavaScript",
            Language::TypeScript => "TypeScript",
            Language::Python => "Python",
            Language::Java => "Java",
            Language::CSharp => "C#",
            Language::Go => "Go",
            Language::Rust => "Rust",
            Language::Ruby => "Ruby",
            Language::Php => "PHP",
            Language::C => "C",
            Language::Cpp => "C++",
            Language::Swift => "Swift",
            Language::Kotlin => "Kotlin",
            Language::Scala => "Scala",
            Language::Dockerfile => "Dockerfile",
            Language::Terraform => "Terraform",
            Language::Kubernetes => "Kubernetes",
            Language::Helm => "Helm",
            Language::DockerCompose => "Docker Compose",
            Language::CloudFormation => "CloudFormation",
            Language::Unknown => "Unknown",
        }
    }
}

impl std::fmt::Display for Language {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_taint_depth_serializes_onto_analyze_options() {
        let options = AnalysisOptions {
            max_taint_depth: Some(3),
            ..Default::default()
        };
        let value = serde_json::to_value(&options).expect("options json");
        assert_eq!(value["maxTaintDepth"], 3);
    }

    #[test]
    fn parse_accepts_language_names_and_extensions() {
        assert_eq!(Language::parse("typescript"), Language::TypeScript);
        assert_eq!(Language::parse("ts"), Language::TypeScript);
        assert_eq!(Language::parse(".tsx"), Language::TypeScript);
        assert_eq!(Language::parse("python"), Language::Python);
        assert_eq!(Language::parse("py"), Language::Python);
        assert_eq!(Language::parse("c#"), Language::CSharp);
        assert_eq!(Language::parse("dockerfile"), Language::Dockerfile);
        assert_eq!(Language::parse("terraform"), Language::Terraform);
        assert_eq!(Language::parse("k8s"), Language::Kubernetes);
    }

    #[test]
    fn from_path_detects_iac() {
        assert_eq!(Language::from_path("Dockerfile"), Language::Dockerfile);
        assert_eq!(Language::from_path("infra/main.tf"), Language::Terraform);
        assert_eq!(
            Language::from_path("docker-compose.yml"),
            Language::DockerCompose
        );
        assert_eq!(Language::from_path("charts/app/values.yaml"), Language::Helm);
        assert_eq!(
            Language::from_path("k8s/deployment.yaml"),
            Language::Kubernetes
        );
        assert_eq!(Language::from_path("src/app.ts"), Language::TypeScript);
    }
}
