# Paper 1

This directory holds the Paper 1 materials that were on the measurement machine.

Read `SOURCE.md` before treating any file here as the system that produced a paper count. The source snapshot is later than the measured release files. One release file is in `binaries/`. The other four are not.

| Path | Contents |
| --- | --- |
| `source/` | Analyzer source at monorepo commit `db0bbae16a5ce600a91dc110cbdbcd9a7dc123e4`. |
| `binaries/` | `jokalala-5D6F77D8.exe` only. The confirmatory binary is not in this directory. See `confirmatory/README.md`. |
| `corpora/` | Pinned trees and the Juliet and Vul4J slices that were on disk. |
| `results/sarif/` | SARIF. Five files that contained private-key text are redacted. See `results/WITHHELD.txt`. |
| `results/timing-logs/` | Repeat and timing logs. |
| `results/stage-logs/` | Other logs, stdout, and stderr. |
| `results/tables/` | No CSV or JSON export of the paper tables was produced. |
| `labels/` | Templates. Every human label field is empty. |
| `scripts/` | The benchmark scripts that were on disk. |
| `protocol/` | The 26 November index, the reproduce notes, and the exclusion list. |

CodeQL database directories are in `results/codeql-databases/`. Three query logs larger than 95 MB were left on the measurement machine.
