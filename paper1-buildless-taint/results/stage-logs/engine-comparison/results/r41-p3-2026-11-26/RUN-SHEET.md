# R41 Phase 3 run sheet — four-repo comparative `pr`

Date: 2026-11-26 / 2026-11-27 (local). One machine. No adjudication. No invented precision/recall.

## Tools

| Tool | Version / identity |
| ---- | ------------------ |
| Freeze tag | `research/r41-phase1-freeze` → `24ca0803c3683416c0b1d9da47d6a0d54eda478d` |
| Harness commit (docs dirty during runs) | `bd37e16b6366ce3718ec7c758abccd8f2a13e508` |
| Jokalala | release `cli-rust/target/release/jokalala.exe` SHA-256 `e99e9d89553503a6c217a3ad1e0d484c83a9405e69ab282f5cafc26aab01a674` |
| Jokalala backend | **offline** (explicit `--backend offline`; not full local DFG) |
| CodeQL | 2.27.5 (`C:\Users\joaqu\codeql-tools\codeql\codeql.cmd`) |
| CodeQL Java mode | **`--build-mode=none`** (R41 P0-11 equalization) |
| Semgrep | 1.173.0 |
| Host | win32 / AMD64 / 12 CPUs (RAM via WMIC unavailable in provenance) |

## Profile `pr` matrix (cold)

All four corpus pins verified. Exit 0 for every row below.

| Target | Commit | Semgrep s / exit / SARIF results | CodeQL db+analyze s / exit / results | Jokalala s / exit / results |
| ------ | ------ | -------------------------------- | ------------------------------------ | --------------------------- |
| petclinic | `500158f7…` | 29.49 / 0 / 16 | 734.54+271.57 / 0 / **0** | 6.13 / 0 / 109 |
| webgoat | `4e98f1cb…` | 155.41 / 0 / 209 | 878.61+270.21 / 0 / 72 | 38.88 / 0 / 229 |
| juice-shop | `c9f99228…` | 146.19 / 0 / 71 | 186.62+401.76 / 0 / 93 | 6.17 / 0 / 183 |
| immich | `eb97880e…` | 237.88 / 0 / 42 | 258.55+780.40 / 0 / 24 | 92.77 / 0 / 357 |

SARIF result counts are raw `runs[].results` lengths. They are **not** precision, recall, or labeled TP/FP.

### Gap closure vs archive

- Immich CodeQL + Jokalala: **present** (archive had Semgrep only).
- WebGoat CodeQL: **present** with `--build-mode=none` (archive Maven `--command` create exited 2).
- Juice Shop Jokalala: exit **0** recorded (archive `exitCode: null`).

## Cold vs warm (PetClinic Jokalala only)

| State | Out dir | Seconds | Exit |
| ----- | ------- | ------- | ---- |
| cold | `petclinic/` | 6.13 | 0 |
| warm | `petclinic-jokalala-warm/` | 0.62 | 0 |

Single pair; not a significance claim.

## Deep profile (partial)

| Target | CodeQL deep db+analyze s / exit | Notes |
| ------ | ------------------------------- | ----- |
| petclinic | 578.95+249.71 / 0 | `security-and-quality` |
| webgoat | 28543.89+686.15 / 0 | long db create |
| Semgrep deep | skipped | `SEMGREP_APP_TOKEN` unset |
| Jokalala `--pro` | skipped | offline backend; blocked pending local/cloud |

## Artifacts

Root: `benchmarks/engine-comparison/results/r41-p3-2026-11-26/`

Each target directory holds `run-meta.json`, `timings.csv`, `*.log`, `*.sarif`. CodeQL database trees (`codeql-db-*`) stay local and are gitignored.
