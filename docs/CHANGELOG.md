# Changelog

| Release | DOI | What it contains |
| --- | --- | --- |
| `v1.0.0-index` | 10.5281/zenodo.24644981 | The checklist only. |
| `v1.1.0-materials` | 10.5281/zenodo.24655322 | Source snapshot, the 27 November release file, scripts, logs, and the two paper PDFs. |
| `v1.2.0-corpora` | 10.5281/zenodo.24655556 | Juice Shop, Immich, WebGoat, and PetClinic at the recorded commits, plus redacted result files. |
| `v1.3.0-juliet` | 10.5281/zenodo.24656875 | The Juliet slices and the `trackc2` Vul4J trees. |
| `v1.4.0-layout` | 10.5281/zenodo.24657563 | The same files arranged under `paper1-buildless-taint/` and `paper2-fail-closed-postprocessor/`. |
| `v1.5.0-paper2-scripts` | 10.5281/zenodo.24657759 | The Paper 2 scripts from commit `94a86879` and the two committed copies of `rag-grounding.test.ts`. |
| `v1.6.0-citation` | 10.5281/zenodo.24657893 | The two paper sources cite `10.5281/zenodo.24644980`. |
| `v1.6.1-codeql` | 10.5281/zenodo.24658698 | The CodeQL databases that fit under GitHub's file limit. Three query logs of 95 MB or larger were left out. Human labels are still absent. The four older release binaries are not in this archive. |
| `v1.7.0-ablation` | 10.5281/zenodo.24696667 | Paper 1 records the confirmatory freeze `c6086f73` and the finished Gate C arms A–F. The rows are CLI severity totals, not precision or recall. The confirmatory binary, SARIF, logs, and label files are not in this release. Reviewer columns are empty. Arm G was not started. |
| `v1.8.0-codeql-rerun` | 10.5281/zenodo.24698383 | Paper 1 records the confirmatory CodeQL 2.27.5 alert counts for Juice Shop, Immich, WebGoat, and PetClinic. The rows are SARIF result counts, not precision or recall. PetClinic's count of 0 is a finished SARIF with no results. The confirmatory binary, SARIF, logs, and label files are not in this release. Reviewer columns are empty. Arm G was not started. |
| `v1.9.0-vul4j-files` | 10.5281/zenodo.24698618 | Paper 1 records the freeze-binary alert counts for the fifteen Vul4J diff-tree file sets. The rows are SARIF result counts, not precision or recall. A count of 0 is a finished SARIF. The rows are not pooled with the 27 November Vul4J rows. The confirmatory binary, SARIF, logs, and label files are not in this release. Reviewer columns are empty. Arm G was not started. |
| `v1.10.0-confirmatory-artifacts` | 10.5281/zenodo.24698917 | Adds the confirmatory binary, run logs, SARIF, empty review sheets, and the fifteen Vul4J diff-tree file sets. Reviewer columns are empty. The published SARIF files do not contain PEM key bodies. Arm G, history replay, and the mall track were not run. |
| `v1.11.0-mall` | 10.5281/zenodo.24699643 | Paper 1 records the freeze-binary alert count for mall production Java at `dcaa93b3150352e5044708d7211b5bed0af4509f`. Five SARIF results. Exit 1 is the high-severity gate. Not precision or recall. Not the unrecorded Round 2 commit. Not pooled with the November offline-fallback run. Reviewer columns are empty. Arm G and history replay were not run. |
| `v1.12.0-dois` | 10.5281/zenodo.24699829 | Paper 1 cites the already issued versions `v1.9.0-vul4j-files`, `v1.10.0-confirmatory-artifacts`, and `v1.11.0-mall`. The declarations record that the confirmatory binary is in the archive. The `v1.5.0-paper2-scripts` sentence is unchanged. Precision, recall, and \(F_1\) stay not reported. |
| `v1.13.0-juliet3` | 10.5281/zenodo.24701005 | Paper 1 records the freeze-binary alert count for the Juliet3 file list, 188 paths. 144 SARIF results. Exit 1 is the high-severity gate. Not precision or recall. Not scored from filenames. Not pooled with the 27 November Juliet scan. The OWASP Benchmark holdout was not scanned. Reviewer columns are empty. |
