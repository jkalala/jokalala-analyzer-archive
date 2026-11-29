# Local archive index, 26 November 2026

This directory is the start of gate I. It is not a public archive. There is no durable URL. Publish only after I1–I13 are all present. Rows below say **present** or **missing**.

The four repository checkouts were read on this date. They are clean. Juliet, Vul4J, and mall are not those checkouts.

| Repository | Commit |
| --- | --- |
| juice-shop | `c9f99228d9d56afb5f5ca7925376292f7fa44b13` |
| immich | `eb97880e569b7f614261efa62e2512a0bac50d71` |
| webgoat | `4e98f1cbbf896fdd06edcc9930515ebe0ade7c69` |
| petclinic | `500158f732419217507c7656904b8e6aa1bcc0d6` |

Analyzer `HEAD` at the time of this index: `20dcfdbcde1bb1498cc88983a74647bdaf0cda00`, with 45 dirty paths. That hash does not by itself describe the release binary.

## I1. Frozen analyzer release and commit

**Missing as a single hash.** The SARIF on disk was produced by more than one tool.

| SARIF | What produced it |
| --- | --- |
| `benchmarks/engine-comparison/results/*-jokalala/jokalala-pr.sarif` | Debug binary `cli-rust/target/debug/jokalala.exe`, recorded in each `run-meta.json`. The file at that path on 26 November 2026 is 23680512 bytes, last written 25 November 2026 10:00:50, SHA-256 `0B31D3F3F81F461BBDB2C326EB9F08711B7E6E0D8FFC92FD1FBFCF6CD875523B`. The three volume-table SARIF files were written later the same morning (11:06, 11:12, and 11:49). The git commit compiled into the file was not recorded. |
| `benchmarks/independent-comparison/rerun-2026-11-26/jokalala/jok-juliet2.csv` and `jokalala/trackc2/` | TypeScript `runJavaFlow` at analyzer commit `20dcfdbc`. The run sheet says `packages/vscode-code-analysis/src/core/java/` was unmodified at that commit. The release binary was not the scanner. |
| `benchmarks/independent-comparison/rerun-2026-11-26/codeql/juliet2.sarif` (689436 bytes) and `codeql/trackc2/*.sarif` (30 files, 5889194 bytes) | CodeQL CLI 2.27.5, pack `codeql/java-queries` 1.12.1, suite `java-security-extended.qls`, `--build-mode=none`. |
| `benchmarks/independent-comparison/rerun-2026-11-26/release-repeats/petclinic/run-1.sarif` through `run-7.sarif`, and `diff-base/petclinic/run.sarif` | Release binary `jokalala 0.2.21`, file `cli-rust/target/release/jokalala.exe`, 5559296 bytes, written 26 November 2026 00:26:52. SHA-256 of that file is `A44C310636CF8923E250F3924AA93A47B423F1EAA3B2A36A3E4E4B90331FD350`. The git hash of the sources that were compiled was not recorded. `HEAD` above is dirty, so it is not that hash. |

Round 2 is cited in the paper as freeze commit `18706400`, extension 2.7.2. No Round 2 SARIF is in `benchmarks/engine-comparison/`.

## I2. Semgrep and CodeQL versions and rule packs

**Present.** Read from the SARIF `tool.driver` and from the analyze logs.

| Run | Version the artifact records |
| --- | --- |
| Semgrep, four-repository `pr` SARIF | `Semgrep OSS` `semanticVersion` 1.173.0. Argv config `p/default`. The same version is in the Juice Shop, Immich, WebGoat, and PetClinic SARIF files. |
| Semgrep, 26 November | Not invoked. |
| Semgrep deep | Not run. |
| CodeQL CLI, volume-table SARIF and the 26 November Juliet SARIF | `semanticVersion` 2.27.5 |
| Volume-table JavaScript analyze | Suite `codeql/javascript-queries:codeql-suites/javascript-security-extended.qls`. The log loads `javascript-queries` 2.5.1. Database create passed `--language=javascript` and did not pass `--build-mode` or `--command`. |
| Volume-table Java analyze | Suite `codeql/java-queries:codeql-suites/java-security-extended.qls`. The PetClinic log loads `java-queries` 1.12.1. PetClinic and WebGoat database create passed `--command` `mvnw.cmd -DskipTests -q package`. They did not pass `--build-mode=none`. WebGoat create exited 2. |
| 26 November Java pass | CLI 2.27.5, `codeql/java-queries` 1.12.1, `codeql/java-all` 9.3.5, suite `java-security-extended.qls`, `--build-mode=none`, in `RUN-SHEET.md`. |
| Jokalala volume-table SARIF | Driver name `Jokalala Security Analyzer`, `version` 0.2.21. The argv in `run-meta.json` is `cli-rust/target/debug/jokalala.exe`. |

## I3. Dataset commits

**Present** for Juice Shop, Immich, WebGoat, and PetClinic. The commits are the table above.

**Missing** for the benchmark tracks. `juliet2` and `trackc2` under `C:\Users\joaqu\Downloads\jokalala-tests (2)\` are not git repositories. Mall is not on disk. Vul4J entry commits that are inside `trackc_truth.json` (`vuln` and `fix` fields) are not a pin of the scanned trees.

## I4. Hardware, OS, and memory

**Present** for the 26 November same-corpus sheet: CPU, RAM, OS, JDK, and per-invocation times are in `RUN-SHEET.md`. The seven PetClinic whole-tree release samples are in `rerun-2026-11-26/release-repeats/petclinic/repeats.txt`. The seven `--diff-base` samples are in `rerun-2026-11-26/diff-base/petclinic-repeats/repeats.txt`. Both series ran on the host named in `RUN-SHEET.md` (12th Gen Intel Core i7-1255U, 10 cores, 12 logical processors, 15.65 GB RAM, Windows 11 Pro 10.0.26200). The file cache was not flushed. Cold and warm were not separated.

**Missing** for the four-repository volume table. `benchmarks/engine-comparison/results/*/run-meta.json` stores commit, argv, seconds, and exit code. It does not store CPU, RAM, or cache state. The PetClinic whole-tree release runner did not store the process exit code. The first successful `--diff-base` invocation, `diff-base/petclinic/run-2.txt`, also left the wrapper exit empty; the seven later runs stored exit code 0. Juice Shop's debug Jokalala wrapper did not store an exit code either: `run-meta.json` has `exitCode: null` after a stdout encoding crash. The SARIF for that scan was written.

## I5. Benchmark scripts

**Commands are written down. A third party still cannot re-run every artifact from this index alone.** The command list is `REPRODUCE.md` in this directory. `corpus.json` now carries the four repository commits, and `run_benchmark.py --clone` checks that commit out. The PetClinic repeat script and the Vul4J CodeQL script take their paths as parameters and refuse to overwrite the archived outputs. The 26 November TypeScript driver reads `JOKALALA_TESTS` and exits if it is unset.

| Script | Role |
| --- | --- |
| `benchmarks/engine-comparison/run_benchmark.py` | Four-repository harness. Requires `--repo` or `--clone`. The argv, seconds, and exit code from the runs that were kept are in `benchmarks/engine-comparison/results/*/run-meta.json`. |
| `benchmarks/engine-comparison/parse_sarif_benchmark.py` | SARIF summary and the vulnerability-id join. |
| `benchmarks/engine-comparison/GATE-C-PROTOCOL.md` | Protocol, including the C7 model-stage sheet and the twelve fingerprint scenarios. |
| `benchmarks/independent-comparison/rerun-2026-11-26/codeql/run-trackc.ps1` | Thirty CodeQL create/analyze pairs on the staged Vul4J file sets. |
| `benchmarks/independent-comparison/rerun-2026-11-26/release-repeats/run-petclinic.ps1` | Seven release repeats. `WaitForExit` was added after those seven runs, so their exit codes are blank. |
| `.cache/rerun-same-corpus-2026-11-26.ts` | Jokalala Juliet and Vul4J driver. It lives under `.cache`. |

**Still missing for a re-run from this index.** Juliet and Vul4J are not in the archive. Mall is not on disk. The debug and release binaries have no recorded source hash. Semgrep and CodeQL are not bundled. I5 stays open.

## I6. Raw SARIF and logs

**Present** for the four-repository volume table, for the 26 November CodeQL invocations, for the seven PetClinic `--diff-base` repeats, and for the PetClinic Semgrep `--baseline-commit` retry. Each volume-table directory under `benchmarks/engine-comparison/results/` has `run-meta.json` (argv, seconds, exit code), a `.log` file, and, where the run finished, a `.sarif` file. CodeQL on 26 November is in `codeql/trackc2/*.sarif`, `codeql/trackc2/*.log`, `codeql/trackc2/invocations.json`, and `codeql/juliet2.sarif`. Those CodeQL invocations exited 0, as the run sheet records. The diff-base repeats are in `diff-base/petclinic-repeats/`: argv and SHA-256 in `repeats.txt`, stdout, stderr, exit code 0, and a SARIF file per run. Semgrep is in `diff-base/petclinic-semgrep/`: `run.txt` is the cp1252 failure, exit 2, and `run-2.txt` is the UTF-8 retry, exit 0, with `semgrep-utf8.sarif`. CodeQL for the same checkout is in `diff-base/petclinic-codeql/`: `run.txt` records create exit 0 at 1172.838 s and analyze exit 0 at 181.797 s, with `codeql.sarif` (0 results). The database yml records `buildMode: none`. The create log also contains an autobuild of one Gradle task. One `--diff-report trace` run is in `diff-base/petclinic-trace/run.txt`: exit 0, 189.691 s, stderr `Scanning 143 files`, SARIF result count 0. Seven Juice Shop `--diff-base` repeats are in `diff-base/juice-shop-repeats/`: exit 0 on every run, 1 file scanned, 1 SARIF result (CWE-22, line 46 of `.ai/skills/write-tests/patterns/cypress.md`). Semgrep and CodeQL were not run on that parent. A later CodeQL re-analyze of the existing PetClinic database is in `diff-base/petclinic-codeql-mem/run.txt`: exit 0, 108.149 s, parent peak working set 3.84 MB, process-tree peak 304.5 MB, SARIF result count 0. Create was not repeated.

**Missing.** WebGoat's volume-table CodeQL create exited 2 and has no query SARIF. Juice Shop's debug Jokalala `exitCode` is null. The seven PetClinic whole-tree release runs have SARIF, stdout, and stderr, and do not have a stored process exit code. The first successful `--diff-base` log, `diff-base/petclinic/run-2.txt`, also has an empty wrapper exit. Round 2 SARIF is not in `benchmarks/engine-comparison/`.

## I7. Ground-truth catalogue

**Missing the C2 join for Juliet.** `juliet_truth.json` is keyed by file name. Each value has `cwe` and `regions` of `[label, start, end]`. There is no vulnerability id, source line, or sink line.

**Partial for Vul4J.** `trackc_truth.json` has a vulnerability id per entry (`VUL4J-24` and the rest), plus `cwe`, `files`, `vuln`, and `fix`. It does not give a source line and a sink line.

## I8. Adjudication records and agreement

**Templates are present and unlabeled.** Each file below has `label: ""` on every row. The sampler used seed 20261125 and the only SARIF in that directory, `semgrep-pr.sarif`. Sibling Jokalala and CodeQL SARIF were not in the draw. WebGoat has no CodeQL query SARIF.

| Target | Rows | SHA-256 |
| --- | --- | --- |
| `results/juice-shop/adjudication-sample.json` | 50 | `ed1d472db67d3145be74a9248a4a40aa6cca6b0e210ddff76ac5715aa51952c1` |
| `results/immich/adjudication-sample.json` | 42 | `173724ab09c135f738bfb09defe686e43ce0473e4fe49a2dce52d2007b36e025` |
| `results/webgoat/adjudication-sample.json` | 50 | `6c0ce1b6ef93c375bef48313e6045232828eed0be0cfa51d4a84a7e5aee94d29` |
| `results/petclinic/adjudication-sample.json` | 16 | `0f5983c143dc63cebc11b4857edfd42e71709ada0095fc03fa3f2ad956f2f132` |

**Draft notes are present and are not labels.** `benchmarks/engine-comparison/review-packets/<target>-evidence-packet.json` and the matching review guide. Two drafts use the same four words on 35 of 50 Juice Shop rows, 40 of 42 Immich rows, 47 of 50 WebGoat rows, and 16 of 16 PetClinic rows. The guides list the other rows first. `matthew_label` and `frederico_label` are empty on every row.

**Draft-to-draft kappa is filed and is not I8.** `review-packets/draft_kappa.py` writes `review-packets/draft-kappa.json`. Unweighted Cohen's kappa on the four draft words is 0.593 (Juice Shop, n=50), 0.919 (Immich, n=42), 0.892 (WebGoat, n=50), 1 (PetClinic, n=16), and 0.817 when the 158 rows are stacked. The stacked figure was not a pre-registered endpoint. The 20 disagreements are kept in that file with `resolution: ""`. They are not averaged and they are not dropped. I8 stays open until both reviewers' labels and a resolution of each disagreement are in the adjudication files.

**An incoming package is not Reviewer 1.** `review-packets/_incoming/reviewer-01/` is the extracted `Jokalala_Reviewer_01_Adjudication_Package_v1.zip`. Its README says it is pending validation and is not an approved reviewer submission. `master-adjudication.json` has status `AI-assisted preliminary; human labels unassigned`. `reviewer1Label`, `reviewer2Label`, and `consensusLabel` are empty on all 158 rows. `aiDraftLabel` is TP on 45, FP on 35, Info on 21, Noise on 18, and empty on 39. The four `adjudication-sample-original.json` files match the template hashes above. The official templates were not overwritten. The declaration PDF names its author as anonymous.

## I9. Statistical scripts

**Draft-to-draft kappa only.** `benchmarks/engine-comparison/review-packets/draft_kappa.py` recomputes unweighted Cohen's kappa from `draft_label` on the four packets. It does not read reviewer fields, and it does not compute an interval, precision, recall, or F1. Reviewer agreement is still missing. No archived table of human labels exists.

## I10. Repeated latency and memory

**Present** for the PetClinic percentiles in the paper. The seven whole-tree rows are in `benchmarks/independent-comparison/rerun-2026-11-26/release-repeats/petclinic/repeats.txt`. The seven `--diff-base` rows are in `benchmarks/independent-comparison/rerun-2026-11-26/diff-base/petclinic-repeats/repeats.txt`. Juice Shop has seven `--diff-base` rows in `diff-base/juice-shop-repeats/repeats.txt` and was not repeated as a whole-tree release run. Immich and WebGoat were not repeated. The file cache was not flushed. The 14.88 s `--diff-base` invocation in `diff-base/petclinic/run-2.txt` is a separate sample with no stored exit code and is not inside either percentile.

## I11. Model identifier, prompts, and configuration

**The C7 sheet is present** in `GATE-C-PROTOCOL.md`. It records provider order, default model names, temperature 0.1, and the prompt fields as read from source on 25 November 2026.

**Three calls were attempted and none returned a completion.** `benchmarks/independent-comparison/rerun-2026-11-26/model-stage/` holds `prompt.txt`, `g2-parser.json`, `g2-live.json` (DeepSeek `deepseek-chat`, HTTP 402), `g2-live-openai.json` (OpenAI `gpt-4-turbo-preview`, HTTP 404), and `g2-live-openai-retry.json` (OpenAI `gpt-4o`, HTTP 429, response said the account has no credits remaining). The Stage-2 fallback string in `lib/services/static-analyzer/llm/stage2-config.ts` was changed from `gpt-4-turbo-preview` to `gpt-4o` before that retry. `DEFAULT_LLM_CONFIG.model` in `types.ts` is still `gpt-4-turbo-preview`. The prompt was assembled for one synthetic finding and was not produced by `buildPrompt`. No token count was returned. The parser result is in `g2-parser.json`: `CVE-2099-99999` is kept, `CVE-99` is dropped, and there is no strip counter. I11 stays open because a completed model response is not archived.

## I12. Fingerprint suite

**Expected outcomes are present** in `GATE-C-PROTOCOL.md` (twelve scenarios: persist, change, or no-inherit).

**The unit suite was executed and the three rates were computed. A baseline file was carried between Windows and Ubuntu 24.04 under WSL. Repository history was not, and a same-id semantics change still keeps the digest.** On 26 November 2026, `cargo test --bin jokalala baseline::tests` in `cli-rust` passed 18 tests on the dirty working tree, and a later run on the Ubuntu-24.04 WSL distribution with rustc 1.100.0 passed 19 tests. The Windows-written file is `benchmarks/independent-comparison/rerun-2026-11-26/f2/windows-baseline.json`. The Linux-written file is `f2/linux-baseline.json`. Each opening found the digest of `src\App.ts` and `src/app.ts`. Case 12 kept the digest on both operating systems. I12 stays open because gate F2 is not met: a rule-semantics change does not invalidate the digest.

## I13. Exclusions and failed runs

**Present.** See `EXCLUSIONS.md` in this directory.

## I14. Public archive

**Missing.** This index has no durable URL. The paper must not cite one.
