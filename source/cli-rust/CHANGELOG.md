## [0.2.21] — 2026-08-18

### Fixed
- **`scan .` silently found nothing** — bare directory arguments (`.`, `src`, etc.) were compiled as literal `glob::Pattern`s instead of being expanded to `<dir>/**/*`, so a pattern like `.` matched zero files. `jokalala scan .` now correctly walks the whole tree, honoring `.jokalalarc.json` excludes.
- **Cloud Stage-2 requests capped at a hardcoded 30s** regardless of the configured `timeout_ms` — LLM/CVE/DFG requests to the hosted analyze API routinely take longer, causing spurious "Cloud Stage-2 timed out" fallbacks to Stage-1. Per-request timeout now honors `AnalysisOptions.timeout_ms` (default 120s), falling back to the 30s floor only when unset.

## [0.2.20] — 2026-08-16

### Added
- **Stage-2 Anthropic / Claude provider** — analyzer LLM post-processing supports `anthropic` via `ANTHROPIC_API_KEY` / `CLAUDE_API_KEY`
- Pin with `CODE_ANALYZER_STAGE2_PROVIDER=anthropic` (or `claude`) when DeepSeek/OpenAI keys are also set
- Default Stage-2 resolution order: DeepSeek → Anthropic → OpenAI

### Notes
- Stage-2 runs in the local/cloud analyzer (`JOKALALA_REPO_ROOT` / analyze API), not inside the Rust CLI binary
- Restart the local analyzer after setting Anthropic env so Stage-2 picks up the provider

## [0.2.18] — 2026-08-14

### Fixed
- **Inner markdown fences** — wrapping-only ``` strip so `remediation_code` fences no longer eat the JSON object
- **Quote-before-comma prose** — `"path.join", not concat` no longer closes the string early (`PARSE_FAILURE`)
- Drop C0/C1 junk between tokens; escape U+2028/U+2029 inside strings
- Stage-2 system prompt requires escaped `\\n` / `\\"`; providers still send `json_object`

## [0.2.17] — 2026-08-14

### Fixed
- **Cloud Stage-2 JSON coerce** — schema check no longer rejects valid LLM replies (`confidence` as a string, `is_vulnerable` vs `isVulnerable`, extra fields, truncated objects)
- Providers request `json_object` (OpenAI/DeepSeek `response_format`, Ollama `format: json`) with HTTP 400 retry without it
- Truncated JSON closer + third parse attempt; Stage-2 `maxTokens` 400 → 900
- Parser lives on the cloud analyze API; `--pro --require-llm` uses the live prod endpoint

## [0.2.16] — 2026-08-14

### Fixed
- **Key/value-aware JSON string repair** — no longer treats `":` inside values as terminators (fixes `PARSE_FAILURE` at ~pos 516); repairs invalid backslashes and multi-field newlines
- **Cloud stall** — 30s request / 15s connect timeout, ≤3 retries, backoff capped at 5s; 504 → single Stage-1 fallback (no multi-minute retry storms)
- **Actionable warnings** — `Failed to analyze` prints repo-relative paths (`app/api/.../route.ts`) instead of bare `route.ts`

## [0.2.15] — 2026-08-14

### Fixed
- **LLM JSON parse crash on early-field newlines** — `sanitizeAndExtractJson` escapes raw `\n`/`\r`/`\t`, unescaped interior quotes, and `\`+newline line-continuations inside string literals
- Trailing-comma strip + secondary fancy-quote repair in `parseLlmJsonResponse` (still fails closed — no fabricated scores)
- Regression tests for the v0.2.14 `PARSE_FAILURE: Unterminated string at position 68` failure mode

## [0.2.14] — 2026-08-13

### Fixed
- **Categorized LLM fallback telemetry** — every Stage-2 failure maps to `AUTH_OR_QUOTA_ERROR` / `NETWORK_FAILURE` / `TIMEOUT_ERROR` / `SERVER_ERROR` / `PARSE_FAILURE` / `MALFORMED_REQUEST`
- New metric counters: `authOrQuotaFailures`, `timeoutFailures`, `serverFailures`, `malformedRequestFailures` (+ primary cause fields)
- **`--require-llm` diagnostics** — prints Cause, Hint, and categorized metrics (no more `fallback=1` with all counters at 0)
- Invariant: `attempted = succeeded + Σ(failure categories)` (CLI heals unclassified 0.2.13 payloads)

## [0.2.13] — 2026-08-13

### Fixed
- **Truthful LLM telemetry** — no more false `LLM enhancement done` when Stage-2 falls back to rules
- Per-finding `SUCCESS` / `FALLBACK` / `SKIPPED` status with `llmStatus` + `llmMetrics` in API/JSON summary
- **`--require-llm`** — CI fail-fast (exit 2) when any LLM call degrades

## [0.2.12] — 2026-08-13

### Added
- **Cloud Pro CVE RAG** — `getStage2Layer()` now receives `resolveStage2CveConfig()` (Pinecone if keyed, else Chroma endpoint, else in-memory + bundled corpus)
- Auto-seed 11 CVE pattern records into in-memory/Chroma; RAG **informs** the LLM (no veto on missing CVE neighbors)
- Analyze API meta: `cveRagUsed` / `cveRagProvider`

### Fixed
- **CLI noise:** merge same-line CWE-798 pattern+entropy duplicates; suppress UI `Math.random` / `random.randint` and localStorage key-name FPs
- **Precision gate:** assignment-based weak-RNG triage; benign storage-key classifier; `init` config includes `rag` defaults

## [0.2.11] — 2026-08-12

### Added
- **High-recall secret detection** — entropy-based CWE-798 detector + widened taint source/sink catalog
- Cloud/Pro path wires `precisionMode=high` end-to-end (CLI → `/api/analyze` → engine)

### Fixed
- **CWE-798 multiline + JWT secrets recall** — `matchInStrings`, multiline `SECRET_KEY =`, Supabase `service_role` JWTs
- **JSON-LD / SEO Script XSS FPs (CWE-79)**; metrics/mock Math.random (CWE-330/338)
- **Precision-high noise denylist** + high-signal filter (≈144 → ~16 actionable on `app/`)
- Next.js API CSRF (CWE-352), route-loop (CWE-835), path-only SSRF (CWE-918) suppressions

## [0.2.10] — 2026-08-12

### Fixed
- Precision gate hardening and `--pro` auto-enable (interim npm release)

## [0.2.9] — 2026-08-12

### Fixed
- **Cloud Pro scans now enable Stage-2 precision gate** — `precisionMode=high` wired through CLI → `/api/analyze` → engine (was local-only in 0.2.8)
- **`--pro` auto-enables precision high** — no separate flag required for Pro cloud/local scans
- **Next.js API CSRF (CWE-352) suppressions** — `app/api/**/route.ts` JSON/Bearer routes (~400 FPs in app audit)
- **Route handler loop heuristics (CWE-835)** — bounded `for`/`for..of`/`.map()` in API routes

## [0.2.8] — 2026-08-12

### Added
- **Stage-2 Precision Gate** (`core/precision-gate.ts`) — deterministic DFG/triage filter enriching findings with `source_kind`, `sink_kind`, `exploitability`, `fp_classifier_applied`, and `why_not_fp`
- **`jokalala scan --precision high`** — strict noise reduction profile:
  - `min_confidence: 0.70`
  - `severity_floor: medium`
  - `stage2_fp_filter: enabled`
  - `cwe_1104_enabled: false` (when lockfile present)
  - `offline_critical_suppression: enabled`
- Unified FP classifiers (`utils/fp-classifiers.ts`) for CWE-95/22/79/330/798 severity calibration
- **`testdata/precision_v1/`** benchmark corpus (22 labeled safe/vuln samples) + CI harness (`precision-v1.test.ts`)

### Changed
- CWE-95: suppress `model.eval()` / `net.eval()` ML inference mode; reserve for `eval()`/`exec()`/`Function()`
- CWE-22: suppress `path.join(__dirname, ...)`, tempfile handles, fixed internal dirs
- CWE-918: env-configured URLs suppressed (existing SSRF triage + safe-twin)
- CWE-79: suppress ChartStyle CSS config; downgrade trusted third-party HTML
- CWE-330: suppress UI/mock `Math.random()`; flag crypto/auth token contexts
- CWE-798: Supabase `service_role` JWT → Critical; standard API keys → High

### Suppressed FP Classes (documented)
- `ML_EVAL_MODE_FILTER` — PyTorch/TF `.eval()` inference
- `AST_LITERAL_EVAL_FILTER` — `ast.literal_eval`
- `PATH_LITERAL_JOIN_FILTER` — static path.join literals
- `TEMPFILE_HANDLE_FILTER` — NamedTemporaryFile paths
- `FIXED_INTERNAL_DIR_FILTER` — process.cwd() + /config|static
- `ENV_BASE_URL_FILTER` — process.env backend URLs
- `CHART_STYLE_CSS_FILTER` — shadcn ChartStyle CSS variables
- `UI_MOCK_RANDOM_FILTER` — Math.random in UI/mock/simulation
- `CWE1104_LOCKFILE_RESOLVED` — imports present in lockfile deps
- `SAFE_TWIN_*` — existing parameterized SQL, DOMPurify, allowlists

## [0.2.3] — 2026-08-11
