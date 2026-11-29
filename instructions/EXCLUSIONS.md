# Exclusions and failed runs

Recorded with the reason. This list does not add a result.

| What | Reason |
| --- | --- |
| WebGoat CodeQL query SARIF in the four-repository volume table | Database create exited 2. `run-meta.json` records 185.25 s. No query SARIF was produced. |
| Jokalala and CodeQL rows for Immich in that table | Those rows are absent. The table has Semgrep for Immich only. |
| Semgrep deep profile | Skipped. `SEMGREP_APP_TOKEN` was unset. `p/default` was not substituted and called the deep profile. |
| Semgrep on the 26 November same-corpus sheet | Not invoked. The later PetClinic `--baseline-commit` run is a different invocation. |
| PetClinic `--diff-base` wrapper exit code | The 26 November release-binary invocation wrote `run.sarif` with `executionSuccessful: true` and an empty result list. The wrapper's `exit` field in `run-2.txt` is empty. An earlier attempt, `run.txt`, stopped in 1.79 s with no SARIF because the shallow clone had no merge-base. `git fetch --deepen=1` was then run and HEAD stayed `500158f732419217507c7656904b8e6aa1bcc0d6`. |
| Mall | The checkout is not on disk. Round 2 mall numbers are not a new run. |
| 26 November Juliet and Vul4J CodeQL pass | Same corpora the protocol excludes. Not a fresh Round 3. Counts are in the run sheet and are not in the paper's tables. |
| Juliet file set | Jokalala read 188 files and excluded `testcasesupport`. CodeQL indexed 198 files, including 10 under `testcasesupport`. Three of 150 CodeQL results sit there. |
| Vul4J CodeQL scope | Each database was the truth-listed files plus sibling `.java` in the same directory, not the whole project tree. A zero is a result on that slice. |
| Vul4J strict denominator 11 of 15 | The artifact does not say why four entries are outside the strict count. |
| PetClinic release process exit code | The runner sampled the process and did not call `WaitForExit` before reading the exit code. The seven SARIF files and stdout summaries exist. The script now waits; those seven codes were not recovered. |
| Semgrep `--baseline-commit` on PetClinic, first attempt | Exit 2. Semgrep 1.173.0 reported 0 current findings, then the SARIF writer raised `UnicodeEncodeError` for a character outside cp1252. `semgrep.sarif` is 0 bytes. The UTF-8 retry is `run-2.txt`, exit 0. |
| Juice Shop debug Jokalala exit code | The wrapper crashed while decoding stdout as cp1252 after the scan had written `jokalala-pr.sarif`. `run-meta.json` stores `exitCode: null` and wall clock 2126.51 s. |
| Four-repository volume-table hardware | `run-meta.json` stores the commit, argv, seconds, and exit code. It does not store CPU, RAM, or cache state. |
| Adjudication of Juice Shop, Immich, WebGoat, and PetClinic | Mathhew Collins and Frederico Martins have not labeled a finding. Draft-to-draft Cohen's kappa in `review-packets/draft-kappa.json` is not the reviewers' kappa. All 20 draft disagreements have an empty resolution. |
