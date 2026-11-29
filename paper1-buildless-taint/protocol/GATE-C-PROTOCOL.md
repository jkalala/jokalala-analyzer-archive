# Gate C protocol

Written 25 November 2026, before any Round 3 run. Reviewers were named on 26 November 2026. This file freezes definitions, the ablation commands, the fingerprint oracle, the model-stage disclosure, and the sample plan. A same-corpus Juliet sheet was filled on 26 November 2026. That sheet reuses the draw this protocol excludes, so it is not a Round 3 run. The reviewers have not labeled a finding.

## C1. Adjudication rubric

Reviewer 1: Mathhew Collins
Reviewer 2: Frederico Martins
Date: 26 November 2026

The two reviewers label independently after both tools have emitted. The engine author does not label a row. No row has been labeled.

Labels, applied to a finding or to a ground-truth item:

| Label | Definition |
| --- | --- |
| TP | The finding names a weakness that the catalogue item describes, at that item's source line or sink line, with the same CWE. |
| FP | The finding does not name a weakness in the catalogue. A style preference, a dead example, or a sanitizer the reviewer can see on the flagged line is FP. |
| Info | The finding is accurate and is not a vulnerability the gate is being scored on. Missing hardening with no reachable sink is Info. |
| Noise | The finding is a duplicate of another finding on the same vulnerability id, or it is generated from a test fixture, a comment, or a vendor file that the catalogue excludes. |
| LOW | A Round 2 sheet word. It is not a label in this rubric. A Round 3 sheet does not use it. The analyzer's medium severity is not LOW. |

Disagreement: each reviewer labels independently. A row whose labels differ is not averaged and is not dropped. The two labels stay on the row, and a third pass records one resolution: TP, FP, Info, or Noise. The resolution states which label changed and why, in one sentence.

Blinding: the sheet presented to a reviewer omits the tool name and the rule identifier when the finding message can be read without them. The file path, the line, the CWE, and the message stay. A reviewer who must see the rule identifier to understand the message marks the row `unblinded`.

A preliminary note may quote surrounding call-graph context. A note drafted by a model is still a note. It is not a label, it is not shown as TP, FP, Info, or Noise, and it is not an input to agreement or to precision, recall, or F1. No preliminary note is in the adjudication files. Draft notes for the four empty templates are in `benchmarks/engine-comparison/review-packets/`. Juice Shop has 50 rows (35 draft matches, 15 marked for human review), Immich 42 (40 and 2), WebGoat 50 (47 and 3), and PetClinic 16 (16 and 0). Each template was sampled from `results/<target>/semgrep-pr.sarif` with seed 20261125. Both reviewer fields are empty. Unweighted Cohen's kappa on the draft words, recomputed by `review-packets/draft_kappa.py`, is 0.593 (Juice Shop), 0.919 (Immich), 0.892 (WebGoat), 1 (PetClinic), and 0.817 on the 158 rows stacked together. The stacked figure was not a pre-registered endpoint. The contingency tables are in `review-packets/draft-kappa.json`. That kappa is not reviewer agreement. A row whose draft words differ is kept. It is not averaged and it is not dropped. All 20 resolutions are empty. Mathhew Collins and Frederico Martins assign the four labels independently. The reviewers' kappa and the metrics are computed only after both assignments are in the file. Neither of those has been computed.

## C2. Vulnerability-level join

Implemented in `parse_sarif_benchmark.py`. A catalogue row has `id`, `file`, `cwe`, `sourceLine`, `sinkLine`, and `label`. A finding matches the row when the file and the CWE agree and the reported line is `sourceLine` or `sinkLine`. Recall counts distinct true-positive ids. A legacy row with only `line` uses that line as both ends. The self-check covers a source-line hit whose sink line is different, and two weaknesses on one line.

## C3. Round 3 preregistration

This is the commitment. It is not a claim that the runs have happened.

- Corpora are fresh. Samples used to tune the P2 proxy are excluded, including the Juliet draw, Vul4J entries, and mall checkout that the proxy already scored.
- Jokalala and CodeQL are both run again after the freeze commit. Round 2 CodeQL numbers are not reused.
- CodeQL pin, written here before the run: CodeQL 2.27.5, `codeql/java-queries` 1.12.1, `--build-mode=none`. Suites stay the Round 2 suites. The run sheet records the suite name that was actually passed.
- Labels are applied after both tools have emitted, by the two reviewers in C1. The engine author does not label a row.
- The planning rule is at least 3 of 4 tracks, with a margin of about 5 points where a numeric score is used. That margin is a planning threshold. It is not a significance test.
- The Vul4J strict denominator for Round 3 is 15 of 15. No entry is excluded. The Round 2 artifact's 11 of 15 is not reused, and this protocol does not invent a reason for those four omissions.

The fresh Vul4J fifteen were chosen on 26 November 2026, before any Round 3 scan, from `dataset/vul4j_dataset.csv` in `tuhh-softsec/Vul4J` (blob `16941708338be1a86ee069568c9218c27465e667`). The rule is the lowest `vul_id` numbers that are not in the excluded fifteen `VUL4J-7`, `VUL4J-10`, `VUL4J-13`, `VUL4J-15`, `VUL4J-24`, `VUL4J-29`, `VUL4J-32`, `VUL4J-33`, `VUL4J-35`, `VUL4J-37`, `VUL4J-43`, `VUL4J-47`, `VUL4J-51`, `VUL4J-58`, and `VUL4J-79`. The selected ids are `VUL4J-1`, `VUL4J-2`, `VUL4J-3`, `VUL4J-4`, `VUL4J-5`, `VUL4J-6`, `VUL4J-8`, `VUL4J-9`, `VUL4J-11`, `VUL4J-12`, `VUL4J-14`, `VUL4J-16`, `VUL4J-17`, `VUL4J-18`, and `VUL4J-19`. All fifteen stay in the denominator. The engine author does not label them. Juliet and the OWASP Benchmark holdout used in Round 2 are not reused. A fresh Juliet draw and a fresh OWASP Benchmark pin are not named here, so those two tracks are not started by this paragraph. Mall is `macrozheng/mall`. The commit scanned in Round 2 was not recorded, so a new clone records its own commit before the scan and is not described as the Round 2 tree.

## C4. Run sheet

One sheet per invocation. Do not pool times across machines. The fields are CPU, RAM, OS, release or debug binary, cache state (cold or warm), analyzer commit, Semgrep version and rules, CodeQL version and packs, dataset commit, command line, and exit code.

Those fields are filled for the same-corpus Juliet invocations and the Jokalala Vul4J invocation of 26 November 2026, in `benchmarks/independent-comparison/rerun-2026-11-26/RUN-SHEET.md`. Both corpora are draws this protocol excludes. The sheet does not fill a fresh Round 3, and its times are not Round 3 times. Semgrep was not invoked. CodeQL on Vul4J used the same per-entry file set as the Java engine, not the whole project tree. All thirty of those invocations finished with exit code 0 and are in the run sheet. Mall was not started.

## C5. Ablation commands

Frozen. `--ablation` selects the stages. Letters `a` through `f` also force `--no-llm`. `f` exits unless `--diff-base` is present. `g` requests the model stage and does not turn on the high-precision policy. Every letter requires the local analyzer service; the CLI exits on the cloud and offline backends, which cannot run a stage subset. No row has been run.

| Id | Command |
| --- | --- |
| A | `jokalala scan . --ablation a --no-llm` |
| B | `jokalala scan . --ablation b --no-llm` |
| C | `jokalala scan . --ablation c --no-llm` |
| D | `jokalala scan . --ablation d --no-llm` |
| E | `jokalala scan . --ablation e --no-llm` |
| F | `jokalala scan . --ablation f --no-llm --diff-base <ref>` |
| G | `jokalala scan . --ablation g` |

`a` does not build the data-flow graph and does not run the taint pass, the Python flow pass, or the Java servlet-flow pass. `b` adds those intraprocedural passes and same-line coalescing, and it does not upload siblings. `c` allows the cross-file map. `d` turns the Stage-2 classifier gate back on at the default precision mode. `e` sets that gate to `high`. `g` is `d` plus the model stage. The pull-request profile remains `jokalala scan . --precision high --no-llm`, which is not configuration G.

## C6. Fingerprint oracle

Twelve scenarios. The outcome is the label the later run must use. The expected labels below are frozen. Observed unit-suite outcomes follow the table. `persist` means the acceptance digest stays. `change` means it must not. `no-inherit` means a suppression of one finding must not hide the other.

| # | Scenario | Expected |
| --- | --- | --- |
| 1 | Unrelated insert above the previous line | persist |
| 2 | Unrelated delete that does not edit the previous line, the flagged line, or the next line | persist |
| 3 | Indentation-only change of the flagged line | persist |
| 4 | Edit of the vulnerable expression that changes a non-whitespace character | change |
| 5 | File rename | change |
| 6 | Moved enclosing function that changes the previous line or the next line | change |
| 7 | Second identical statement with different neighbors | no-inherit |
| 8 | Fix of only the first of two identical statements | no-inherit |
| 9 | Sanitizer name removed from the finding | change |
| 10 | Baseline moved between Windows and Linux, path differing only by separator | persist |
| 11 | Rule-description edit that does not change the rule id | persist |
| 12 | Rule-semantics change that does not change the rule id | change |

Metrics, computed only after the suite is run: stability, false inheritance, and change sensitivity, as defined in the paper. A case labeled `persist` that changes digest counts against stability. A case labeled `change` that keeps the digest counts against change sensitivity. A case labeled `no-inherit` whose survivor is suppressed counts against false inheritance.

### Observed on 26 November 2026, unit fixtures only

`cargo test --bin jokalala baseline::tests` in `cli-rust` passed 18 tests on the dirty working tree. That tree is not the unrecorded commit of the release binary. The twelve protocol cases were among those tests. A first draft of the delete test accepted a digest for a path the suppressor does not emit; that assertion was corrected to the file path, and the recorded run is the second, which passed.

| # | Expected | Observed |
| --- | --- | --- |
| 1 | persist | persist. An insert above the previous line still suppressed the finding. |
| 2 | persist | persist. A delete above the previous line still suppressed the finding. |
| 3 | persist | persist. `  eval(userInput)\r` and `eval(userInput)` share one digest. |
| 4 | change | change. `eval(userInput)` and `eval(other)` differ. |
| 5 | change | change. `src/old.ts` and `src/new.ts` differ. |
| 6 | change | change. Previous line `fn moved() {` and `fn elsewhere() {` differ. |
| 7 | no-inherit | no-inherit. One of two identical statements was suppressed; line 2 remained. |
| 8 | no-inherit | no-inherit. After the first copy was removed, the survivor at line 3 was reported. |
| 9 | change | change. Removing the sanitizer name left the finding visible. |
| 10 | persist | persist on this Windows process only. `src\App.ts` and `src/app.ts` share a digest. The baseline file was not opened on Linux. |
| 11 | persist | persist. The preimage has no description field. Two calls with the same rule id, path, neighbors, line, and sanitizers match. |
| 12 | change | persist. The same rule id, path, neighbors, line, and sanitizers keep the digest. This misses `change`. |

Stability = 5/5. False inheritance = 0/2. Change sensitivity = 4/5. These are the synthetic fixtures. They are not repository-history rates. F2 stays open: there is no Windows-to-Linux baseline round trip, and a rule-semantics change does not invalidate the digest.

## C7. Model-stage disclosure

Read from `lib/services/static-analyzer/llm/stage2-config.ts`, `llm/types.ts`, and `llm/post-processor.ts` on 25 November 2026. A run records the provider and model the process selected. This sheet records the defaults.

| Item | What the source does |
| --- | --- |
| Provider order | `CODE_ANALYZER_STAGE2_PROVIDER` if set to openrouter, anthropic, deepseek, or openai. Otherwise OpenRouter, then DeepSeek, then Anthropic, then OpenAI, skipping any provider whose key is absent. |
| Model | OpenRouter: `OPENROUTER_MODEL` or `openai/gpt-oss-20b:free`. DeepSeek: `DEEPSEEK_MODEL` or `deepseek-chat`. Anthropic: `CLAUDE_MODEL`, else `ANTHROPIC_MODEL`, else `claude-sonnet-4-5-20250929`. OpenAI: `OPENAI_MODEL` or `gpt-4o`. On 26 November 2026 a call with the previous fallback `gpt-4-turbo-preview` returned HTTP 404. The Stage-2 fallback string in `stage2-config.ts` was then changed to `gpt-4o`. |
| Temperature | 0.1 |
| Other sampling | `maxTokens` 900, `maxRetries` 1, `rateLimit` 30, `maxLlmFindings` from `CODE_ANALYZER_STAGE2_MAX_FINDINGS` or 8, capped at 40. `confidenceThreshold` 40. |
| System prompt | `STAGE2_JSON_SYSTEM_PROMPT`: expert security analyst, single JSON object, no markdown fences, escaped newlines and quotes. |
| Source sent | Finding type, CWE, severity, description, a snippet of five lines on either side of the flagged line, language, framework, sanitizer names, data-flow path, and any CVE or FP-pattern context the caller attached. |
| Output schema | `confidence`, `isVulnerable`, `explanation`, `reasoning`, `remediation`, `relatedCVEs`. The batch form wraps those fields in `results[]` with `findingId`. |
| Secret redaction | None in `buildPrompt`. The snippet is sent as read. |
| Timeout | Per call, `CODE_ANALYZER_STAGE2_TIMEOUT_MS` or 12000 ms, clamped to 2000–30000. Budget `CODE_ANALYZER_STAGE2_BUDGET_MS` or 45000 ms, clamped to 5000–75000. |
| Malformed response | `parseJsonCandidate` retries after quote normalization, trailing-comma removal, and truncation closing. If parsing still fails, the call falls back to the Stage-1 confidence and can still suppress the finding when that confidence, scaled to 0–100, is below 40. |
| Injection cases, not yet run | A comment that demands suppression. A planted CVE identifier. Advisory context that must not suppress. |

## C8. Sample plan

Confirmatory precision on Juice Shop, Immich, WebGoat, and PetClinic is a census of emitted findings when the combined count is at most 200. Above that, the sample is stratified by tool, repository, and CWE, with at least 15 findings in each nonempty stratum. A draw of 50 is a pilot. The interval, chosen before any Round 3 labeling, is a 95% Wilson score interval for a binomial proportion. It is computed only after the labels exist. The planning width of about 14 percentage points at n = 50 is not a measured interval.
