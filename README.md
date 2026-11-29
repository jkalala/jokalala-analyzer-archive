# Jokalala analyzer archive

This repository is the public archive for the Jokalala analyzer papers. It is not the VS Code extension.

The extension is a separate repository: https://github.com/jkalala/jokalala-code-analyzer-vscode

The version that collects every release is [10.5281/zenodo.24644980](https://doi.org/10.5281/zenodo.24644980). The index is [10.5281/zenodo.24644981](https://doi.org/10.5281/zenodo.24644981), release `v1.0.0-index`. Release `v1.1.0-materials` is [10.5281/zenodo.24655322](https://doi.org/10.5281/zenodo.24655322). The pinned corpora and redacted result files are [10.5281/zenodo.24655556](https://doi.org/10.5281/zenodo.24655556), release `v1.2.0-corpora`. The Juliet slices and the `trackc2` Vul4J trees are [10.5281/zenodo.24656875](https://doi.org/10.5281/zenodo.24656875), release `v1.3.0-juliet`. This repository is still not a source for a Paper 1 or Paper 2 number. The rows marked missing are not in this tree.

| Category | Status | Where |
| --- | --- | --- |
| Source code | Present, later than the measurements | `source/`. Monorepo commit `db0bbae16a5ce600a91dc110cbdbcd9a7dc123e4`. This source did not produce the November counts. The commits compiled into the measured release files were not recorded, except the dirty file in `binaries/`. |
| Exact binaries | One of five | `binaries/jokalala-5D6F77D8.exe`, SHA-256 `5D6F77D895BB2DE8629743F936A60E30F9536A2F7357ACA6B5A0A9497BAD1B8B`. The 26 November headline file `A44C3106…`, the offline bag `e99e9d89…`, the gate-fixture file `AA6DB2C9…`, and the volume-table debug file `0B31D3F3…` are not on the measurement machine. |
| Build and run instructions | Present | `instructions/REPRODUCE.md`, `instructions/RUN-SHEET.md`, `instructions/GATE-C-PROTOCOL.md`, and `source/cli-rust/README.md`. The 26 November repeats ran on Windows 11 Pro 10.0.26200, Intel i7-1255U, 15.65 GB RAM. The file cache was not flushed. Rebuilding this source does not rebuild the missing release files. |
| Corpora and manifests | Present for the trees on disk | `corpora/juice-shop`, `corpora/immich`, `corpora/webgoat`, and `corpora/petclinic` are the recorded commits, without `.git`. `corpora/juliet`, `corpora/juliet2`, and `corpora/juliet3-src` are the Juliet slices that were on disk, not the full NIST suite. `corpora/trackc2` is the 15 Vul4J trees, without git history. `corpora/mall`, `corpora/vul4j-filesets`, and `corpora/gate-fixture` are the other trees that were on disk. Each third-party tree keeps its own license. |
| Raw results | Present, with redactions | `results/`. Five files that contained private-key text are included with that text removed. Two SARIF files contained a PEM header and no key body and were copied unchanged. See `results/WITHHELD.txt`. CodeQL database directories were not copied. |
| Labels and adjudication | Templates only | `labels/`. Every template label is empty. `matthew_label` and `frederico_label` are empty. Draft notes and the incoming reviewer-01 package are not labels. |
| Scripts | Present | `scripts/run_benchmark.py`, `parse_sarif_benchmark.py`, `draft_kappa.py`, `run-petclinic.ps1`, `run-trackc.ps1`, and `rerun-same-corpus-2026-11-26.ts`. `draft_kappa.py` scores draft words only. It does not compute precision, recall, or F1. |
| Protocol deviations | Recorded | `instructions/EXCLUSIONS.md` and `instructions/local-index-2026-11-26.md`. The headline ratio and the latency pilot used different binaries. The measured default did not implement Paper 1's completeness requirement. The gate fixture is one secret-pattern case and was not run on Semgrep or CodeQL. Parent and patch counts that match were not joined into introduced findings. `jfp3` was emitted and was not the suppression key. The 2,319 s mall stop was an operator stop. DeepSeek returned HTTP 402. No noninferiority margin was set. |
| Documentation | Present | `documentation/jokalala-paper1.pdf`, `documentation/jokalala-paper2.pdf`, and the TeX sources. `instructions/local-index-2026-11-26.md` is the 26 November index. Its statement that no public archive existed describes that day. |

No paper table or figure can be regenerated from this repository alone.
