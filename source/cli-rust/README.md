# Jokalala Security CLI (Rust)

A blazing-fast, native CLI for the Jokalala Static Code Analyzer. Built in Rust for maximum performance and minimal dependencies.

## Features

- **Native Performance**: 10-20ms startup time vs 200-500ms for Node.js
- **Single Binary**: No runtime dependencies, just download and run
- **Cross-Platform**: Windows, macOS, Linux (x64 and ARM64)
- **Claude/Gemini-style UX**: Panel headers, severity-grouped findings, interactive fix menus
- **Offline Mode**: Basic pattern matching without analyzer service
- **Multiple Output Formats**: Terminal, JSON, SARIF, HTML
- **Interactive Fix Mode**: Diff preview, Select menu, verify, git commit/branch
- **CI/CD Ready**: SARIF output for GitHub Code Scanning
- **Themes**: `JOKALALA_THEME=default|cyan|blue|colorblind|mono`

## Quick Start

### Installation

**Via npm (recommended):**

```bash
# Global installation
npm install -g jokalala-cli

# Or use with npx (no installation)
npx jokalala-cli scan --offline src/
```

**From releases:**

```bash
# macOS/Linux
curl -L https://github.com/jkalala/jokalala/releases/latest/download/jokalala-linux-x64.tar.gz | tar xz
sudo mv jokalala /usr/local/bin/

# Windows (PowerShell)
Invoke-WebRequest -Uri "https://github.com/jkalala/jokalala/releases/latest/download/jokalala-win32-x64.zip" -OutFile jokalala.zip
Expand-Archive jokalala.zip -DestinationPath .
```

**From source:**

```bash
cargo install --path .
```

### Basic Usage

```bash
# Initialize configuration
jokalala init --interactive

# Scan your code (quote globs on PowerShell)
jokalala scan "src/**/*.ts"
jokalala scan src/ --pro

# Scan with JSON output
jokalala scan --output json --output-file results.json

# Interactive fix mode
jokalala fix

# Generate HTML or terminal executive report
jokalala report --format html
jokalala report --format terminal --include-fixes

# List rule packs / local plugins
jokalala plugins list
```

UX guide: [`docs/cli/CLI_UX.md`](../docs/cli/CLI_UX.md) · Migration: [`docs/cli/MIGRATION_UX.md`](../docs/cli/MIGRATION_UX.md)

## Commands

### `jokalala scan [files...]`

Scan files for security vulnerabilities.

```bash
jokalala scan                              # Scan files from config
jokalala scan src/**/*.ts lib/**/*.ts      # Scan specific patterns
jokalala scan --severity high              # Only high/critical issues
jokalala scan --output sarif -f report.sarif  # SARIF for GitHub
jokalala scan --offline                    # Offline mode (pattern matching)
jokalala scan --no-llm --no-cve           # Disable enhancements
jokalala scan --no-cross-file             # Cloud: skip multi-hop fileMap upload
```

**Options:**
| Option | Description |
|--------|-------------|
| `-l, --language <lang>` | Force language detection |
| `-o, --output <format>` | Output format: terminal, json, sarif, html |
| `-f, --output-file <file>` | Output file path |
| `--severity <level>` | Minimum severity: low, medium, high, critical |
| `--no-llm` | Disable LLM enhancement |
| `--no-cve` | Disable CVE lookup |
| `--offline` | Run without analyzer service |
| `--fail-on-issues` | Exit with error if any issues found (CI) |
| `--fail-on <severity>` | Exit when issues ≥ severity (low\|medium\|high\|critical) |
| `--pro` | Pro profile (policy, DFG prefer, cross-file, quality) |
| `--quality` | Include PERF/cost-impact findings |
| `--diff-base <ref>` | Only findings on lines changed vs git ref |
| `--stream` | Stream compact findings while scanning |
| `--verbose` | Expand medium/low finding cards |

### `jokalala fix [files...]`

Interactively apply security fixes.

```bash
jokalala fix                   # Interactive mode
jokalala fix --auto            # Apply all fixes automatically
jokalala fix --git-commit      # Create git commits
jokalala fix --git-branch security-fixes  # Create branch first
jokalala fix --dry-run         # Preview without applying
```

**Options:**
| Option | Description |
|--------|-------------|
| `--auto` | Apply all fixes without confirmation |
| `--git-commit` | Create git commit for each fix |
| `--git-branch <name>` | Create branch for fixes |
| `--dry-run` | Show fixes without applying |
| `--skip-types <types>` | Skip specific issue types |

### `jokalala report`

Generate comprehensive security reports.

```bash
jokalala report                           # HTML report
jokalala report --format json -o report.json
jokalala report --include-code --include-fixes
jokalala report --from-json previous-scan.json  # From saved results
```

### `jokalala init`

Initialize configuration file.

```bash
jokalala init                    # Create .jokalalarc.json
jokalala init --format toml      # Create jokalala.config.toml
jokalala init --interactive      # Interactive setup wizard
```

## Configuration

Create `.jokalalarc.json` in your project root:

```json
{
  "files": ["src/**/*.ts", "lib/**/*.js"],
  "exclude": ["node_modules/**", "dist/**"],
  "analyzer": {
    "performance": {
      "parallelAnalysis": true,
      "maxConcurrentAnalyses": 4,
      "timeoutMs": 30000
    },
    "security": {
      "enableTaintAnalysis": true,
      "enableDataFlowAnalysis": true
    }
  },
  "rulePacks": [
    { "id": "jokalala.javascript" },
    { "id": "jokalala.python" },
    { "id": "jokalala.java" },
    { "id": "jokalala.secrets" },
    { "id": "acme.internal", "path": "./security/packs/acme.internal.json" }
  ],
  "llm": {
    "enabled": true,
    "provider": "openai",
    "model": "gpt-4"
  },
  "cve": {
    "enabled": true,
    "topK": 5
  }
}
```

Local `path` packs are resolved relative to the config file and only used by the local analyzer (never sent to cloud).

### Environment Variables

| Variable                         | Description                                                             |
| -------------------------------- | ----------------------------------------------------------------------- |
| `JOKALALA_API_KEY`               | Cloud analyze API key (`jkl_…`) — preferred backend when set            |
| `JOKALALA_API_URL`               | Cloud API base URL (default: `https://www.jokalala.com`)                |
| `JOKALALA_ANALYZER_URL`          | Local analyzer service URL (default: `http://localhost:3847`)           |
| `JOKALALA_REPO_ROOT`             | Monorepo root for local analyzer-service (packs + TS imports)           |
| `JOKALALA_ALLOW_REMOTE_ANALYZER` | Set to `1` to allow non-loopback local analyzer URLs                    |
| `JOKALALA_THEME`                 | Terminal theme: `default` \| `cyan` \| `blue` \| `colorblind` \| `mono` |
| `JOKALALA_CHECK_UPDATES`         | Set to `1` for optional update notices                                  |
| `JOKALALA_LLM_PROVIDER`          | Override LLM provider                                                   |
| `JOKALALA_LLM_MODEL`             | Override LLM model                                                      |
| `JOKALALA_DISABLE_LLM`           | Disable LLM enhancement                                                 |
| `JOKALALA_DISABLE_CVE`           | Disable CVE lookup                                                      |
| `GITHUB_TOKEN`                   | GitHub token for PR integration                                         |

**Backend selection:** `JOKALALA_API_KEY` → cloud `/api/analyze` → healthy local loopback service (`mode: production`) → offline patterns.

**GitHub Action:** use [`.github/actions/jokalala-cli`](../.github/actions/jokalala-cli) for SARIF + `--fail-on` in CI.

## Architecture

```
┌─────────────────────────────────────────┐
│          Rust CLI (jokalala)            │
│  • Fast startup (10-20ms)               │
│  • Native binary                        │
│  • Cross-platform                       │
└─────────────────┬───────────────────────┘
                  │ HTTP/JSON
                  ▼
┌─────────────────────────────────────────┐
│     Analyzer Service (TypeScript)       │
│  • EnhancedStaticCodeAnalyzer           │
│  • LLM Enhancement Layer                │
│  • CVE RAG System                       │
└─────────────────────────────────────────┘
```

The CLI operates in two modes:

1. **Online Mode**: Connects to the TypeScript analyzer service for full-featured analysis with LLM enhancement and CVE lookup.

2. **Offline Mode**: Uses built-in pattern matching for basic vulnerability detection without external dependencies.

## CI/CD Integration

### GitHub Actions

```yaml
- name: Security Scan
  run: |
    curl -L https://github.com/jkalala/jokalala/releases/latest/download/jokalala-linux-x64.tar.gz | tar xz
    ./jokalala scan --output sarif -f results.sarif --fail-on-issues

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

### GitLab CI

```yaml
security_scan:
  script:
    - curl -L $JOKALALA_URL | tar xz
    - ./jokalala scan --output json -f gl-sast-report.json
  artifacts:
    reports:
      sast: gl-sast-report.json
```

## Development

### Prerequisites

- Rust 1.70+
- Node.js 18+ (for analyzer service)

### Building

```bash
# Build debug
cargo build

# Build release
cargo build --release

# Run tests
cargo test

# Build for all platforms
./scripts/build-all.sh
```

### Starting Analyzer Service

```bash
cd analyzer-service
npm install
npm run dev
```

## License

MIT License - see [LICENSE](LICENSE) for details.

## Contributing

Contributions welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) first.
