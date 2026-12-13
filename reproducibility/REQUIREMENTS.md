# Requirements

## Offline mode
- Python 3.10+
- No network
- No credentials
- Disk: ~100 MB for scripts + ability to read deposited JSON/JSONL
- Memory: < 1 GB
- Expected runtime: < 2 minutes on a modern laptop

## Local mode
- Same as offline, plus optional Node.js 18+ for Paper 3 score script if re-running adjudication tooling

## Online mode
- Documents Semgrep/CodeQL/npm registry needs for full rescans; not required for offline recalculation

Pinned remediation commit: `904ad9c1ce84f3e4fadd81e809749504ade444ae`
