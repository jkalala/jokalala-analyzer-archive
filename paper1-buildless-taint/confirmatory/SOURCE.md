# Confirmatory study freeze

This file is the Phase 0 record for a new confirmatory study. It is not a result. The logs for the four-repository scans, the gate fixture, and the identity tests are under `docs/papers/confirmatory/runs/2026-11-29/`. The blinded sheet is `docs/papers/confirmatory/review/full-tree-sheet.jsonl`. Both reviewer columns are empty. This file does not copy precision, recall, \(F_1\), kappa, timing, or exit codes out of those logs. Blank cells stay blank until the corresponding artifact exists. Old digests stay in the pilot record and are not copied into a confirmatory table.

The protocol already written is `paper1-buildless-taint/protocol/GATE-C-PROTOCOL.md` in archive `10.5281/zenodo.24644980` (version current in that sentence: the public archive). Sections C1, C3, C5, and C6 are the rubric, the preregistration, the ablation commands, and the twelve identity cases. This file does not replace them.

## Core rule

One clean release binary, one rule-pack tree from the same commit, one backend, and labels written by the two named reviewers. The engine author does not label a row. A model draft is not a label and is not copied into `matthew_label`, `frederico_label`, or a consensus field. Precision, recall, and \(F_1\) stay uncomputed until both reviewer fields are filled. An empty denominator stays undefined. A cell is not filled with zero because a run is missing.

## Exploratory digests, excluded from confirmatory tables

| Role in the November record | SHA-256 | Bytes | Confirmatory use |
| --- | --- | --- | --- |
| 26 November headline series | `A44C310636CF8923E250F3924AA93A47B423F1EAA3B2A36A3E4E4B90331FD350` | 5,559,296 | Pilot only. File not recoverable. |
| Offline four-repository bag | `e99e9d89553503a6c217a3ad1e0d484c83a9405e69ab282f5cafc26aab01a674` | not stored | Pilot only. File not recoverable. |
| 27 November gate fixture and PetClinic pilot | `AA6DB2C9D6178980568897146F872535BC186C8FCC96A0E36A372075D186D220` | 5,597,696 | Pilot only. File not recoverable. Dirty tree. Commit not recorded. |
| Later local file, unused for those measurements | `5D6F77D895BB2DE8629743F936A60E30F9536A2F7357ACA6B5A0A9497BAD1B8B` | 5,603,328 | Not the confirmatory binary. Commit `02d25ce31da5c016198ca801de9c90ff8cc47aa5`, dirty tree. |

## Freeze sheet

Filled only when the artifact exists.

| Item | Value |
| --- | --- |
| Commit (`git rev-parse HEAD`) | `c6086f73b00368a9cdc4df8c86956dcf72e380e4` |
| `GIT_DIRTY` | `false` |
| Binary SHA-256 | `B1352D32C0D06BA3292A49982C73CE4DB5A9EF48784132B3C36862796185D68F` |
| Binary bytes | 5,612,032 |
| Build date and time | 2026-11-29 18:58:58 UTC |
| OS and arch | Windows, `x86_64`. Provenance host fields: `os=windows`, `arch=x86_64`. |
| Backend | `local` |
| Rule-pack tree SHA-256 | `CDD66238C9640C8853F2E2E4E2525B2041A7807D3492F5E17C38C2088019B307` |
| Protocol freeze date | 2026-11-29. The text used is Gate C, written 25 November 2026. |
| Rubric freeze date | 26 November 2026, Gate C section C1. |

`c6086f73` adds `packages/analyzer-rule-packs` from commit `297b4e89` onto `86efc7f6`. The release binary is `C:\Users\joaqu\jokalala\cargo-target-c6086f73\release\jokalala.exe`, built from a detached worktree at `C:\Users\joaqu\jokalala\clean-c6086f73` with `CARGO_TARGET_DIR` outside that worktree. `git status --porcelain` was empty before and after the build. A one-file offline stamp (`const x = 1`) reported `compiledGitCommit` `c6086f73b00368a9cdc4df8c86956dcf72e380e4` and `compiledGitDirty` `false`. That stamp is not a confirmatory scan. The earlier binary `C614514AD87FCF008E07BCAC1452E0C1C46067BA673C0AAF36A979B3F1FEE1BE` was built from `86efc7f6` only and is not this binary.

The rule-pack hash is SHA-256 over the sorted lines `name sha256 bytes` for the seven files in `lib/services/static-analyzer/rules/packs/builtin` at this commit. That is the directory the local service loads. `packages/analyzer-engine/packs` is a different tree and is not this freeze.

`local` is the backend because Gate C section C5 runs ablation through the local analyzer service. The same section says the CLI exits on the cloud and offline backends for a stage subset. The minimum package below does not run ablation. It still uses `local`, so a later ablation arm can use the same binary and the same backend.

The published source snapshot's pack versions are not this freeze. They are `jokalala.javascript` 1.4.0, `jokalala.java` 1.3.0, `jokalala.python` 1.2.0, `jokalala.patterns` 1.6.0, `jokalala.sophisticated` 1.2.1, `jokalala.secrets` 1.0.0, and `jokalala.pro` 1.0.0, under `paper1-buildless-taint/source/static-analyzer/rules/packs/builtin/`. The confirmatory hash is the hash of the packs in the clean commit, computed after that commit is chosen.

## Local service

`/health` on `127.0.0.1:3847` returned `status` healthy, `mode` production, and `analyzerAvailable` true at 2026-11-29T19:01:54Z. `repoRoot` is `C:\Users\joaqu\jokalala\clean-c6086f73`. That process was started from the clean checkout after the earlier service, whose root was the dirty `sprint-p2-wt` tree, was stopped. No corpus scan was sent.

`jokalala serve` from this binary exits on Windows because it spawns `npx` and CreateProcess does not resolve `npx.cmd`. The listening process is `npx.cmd tsx src/server.ts` from `cli-rust/analyzer-service` in the clean checkout, with `JOKALALA_REPO_ROOT` set to that checkout. The checkout stays on disk while that process is running. The product worktree at `297b4e89` stays dirty and is not the freeze.

## Corpora already pinned

| Subject | Commit | In the minimum package |
| --- | --- | --- |
| Juice Shop | `c9f99228d9d56afb5f5ca7925376292f7fa44b13` | Yes. Directory `corpora/juice-shop-c9f99228`. |
| Immich | `eb97880e569b7f614261efa62e2512a0bac50d71` | Yes. Directory `corpora/immich-eb97880e`. |
| WebGoat | `4e98f1cbbf896fdd06edcc9930515ebe0ade7c69` | Yes. Directory `corpora/webgoat-4e98f1cb`. |
| PetClinic | `500158f732419217507c7656904b8e6aa1bcc0d6` | Yes. Directory `corpora/petclinic-500158f7`. |
| Vul4J fifteen | `VUL4J-1`, `VUL4J-2`, `VUL4J-3`, `VUL4J-4`, `VUL4J-5`, `VUL4J-6`, `VUL4J-8`, `VUL4J-9`, `VUL4J-11`, `VUL4J-12`, `VUL4J-14`, `VUL4J-16`, `VUL4J-17`, `VUL4J-18`, `VUL4J-19` | No. Later phase. Denominator stays 15 of 15. |
| mall | `dcaa93b3150352e5044708d7211b5bed0af4509f` | Production Java under `src/main/java`. `document/` is excluded. This is the pin in `R41-CORPORA-PINS.json`. It is not the unrecorded Round 2 commit. |
| Juliet | File list `benchmarks/independent-comparison/round3-freeze/juliet3-file-list.txt`, 188 paths, SHA-256 `ec1439e1139aefd4418f1e652e5e60e3fd65e890f32d98e2ae4773241c696ead`, seed `20261126` | Fresh draw in `R41-CORPORA-PINS.json` track B. Basenames in `jok-juliet2.csv` are excluded. Not the Round 2 draw. |
| OWASP Benchmark holdout | Upstream commit `c6717ea295433deba1b20bb3127614833d005462` is named, and the track status is blocked | No. The Round 2 holdout case-id list is not recoverable. A holdout is not invented. |

## Minimum package, in order

1. Build one clean release. Fill the freeze sheet. Stop if `GIT_DIRTY` is not `false`.
2. Hash the rule packs from that commit. Fill the rule-pack cell.
3. On each of the four pinned repositories, run full-tree, sink-only, and trace-aware with that binary, `--backend local`, and `--no-llm`. Keep SARIF, argv, stdout, stderr, exit code, and wall time. Do not pool these with any November file.
4. Re-run the gate-contract fixture from the manuscript section "Measured gate contract" on this binary. The November fixture remains a pilot row.
5. Re-run the twelve identity cases in Gate C section C6 on this commit. The expected column in C6 stays the oracle. The 26 November unit run was on a dirty tree and stays exploratory. Case 12 of that run kept a digest where C6 says `change`. That observation is not a confirmatory rate.
6. Give the new SARIF to Mathhew Collins and Frederico Martins. They label independently under C1. Agreement is computed from those two columns before any resolution is written.

Impact mode is not in this package. The manuscript describes it as proposed, and Gate C says it still needs instrumentation. Ablation arms A–F finished on the frozen binary, `--backend local`, and `--no-llm`. Their logs are under `docs/papers/confirmatory/runs/2026-11-30/ablation/`. The first Juice Shop arm A process was stopped with no SARIF file; that attempt is `juice-shop/a-stopped-20261129T231521Z/` and is not a completed arm. Arm G requests the model stage and is not started. CodeQL 2.27.5 finished database create and analyze for PetClinic, WebGoat, Juice Shop, and Immich. The SARIF files are under `docs/papers/confirmatory/runs/2026-11-30/codeql/`. The databases were removed after those files were saved. The files are alert output, not precision or recall. The blinded CodeQL sheet is `docs/papers/confirmatory/review/codeql-sheet.jsonl`. Its label columns are empty. The rule identifiers are kept beside the SARIF and are not columns on that sheet. Reviewer 2 returned labels for the freeze-binary full-tree sheet and the CodeQL sheet. Reviewer 1 has not returned labels. The fifteen Vul4J diff-tree file sets were scanned with the freeze binary. The logs are under `docs/papers/confirmatory/runs/2026-11-30/vul4j/`. Those scans are alert output, not precision or recall. The mall pin above was scanned with the freeze binary. The log is under `docs/papers/confirmatory/runs/2026-11-30/mall/`. That scan is alert output, not precision or recall. It is not the unrecorded Round 2 commit and is not pooled with the November offline-fallback run. The Juliet3 file list above was scanned with the freeze binary. The log is under `docs/papers/confirmatory/runs/2026-11-30/juliet/`. That scan is alert output, not precision or recall, and it is not scored from filenames. CodeQL 2.27.5 finished create and analyze on the same 188-file copy. The log is under `docs/papers/confirmatory/runs/2026-11-30/juliet-codeql/`. The database was removed after the SARIF file was saved. That scan is alert output, not precision or recall. CodeQL 2.27.5 finished create and analyze on a copy of the 519 mall production Java files. The log is under `docs/papers/confirmatory/runs/2026-11-30/mall-codeql/`. The database and the copied source were removed after the SARIF file was saved. That scan is alert output, not precision or recall. It is not the unrecorded Round 2 commit and is not pooled with the November offline-fallback run. CodeQL 2.27.5 finished create and analyze on a copy of each of the fifteen Vul4J diff-tree file sets. The logs are under `docs/papers/confirmatory/runs/2026-11-30/vul4j-codeql/`. Each database and copied source were removed after the SARIF file was saved. Those scans are alert output, not precision or recall, and they are not pooled with the 27 November Vul4J CodeQL rows. Paper 1 records the four-repository freeze-binary alert counts for full-tree, sink-only, and trace-aware. They are not precision or recall and are not pooled with the November offline bag. The OWASP Benchmark holdout stays blocked. Semgrep 1.173.0 finished \texttt{p/default} on the four pins. The logs are under `docs/papers/confirmatory/runs/2026-12-03/semgrep/`. Those scans are alert output, not precision or recall, and they are not pooled with the 26 November Semgrep rows. The Immich SARIF contains a private-key body and is not copied into the public archive. Repository-history rates and a larger adversarial set are not started.

## What this file does not contain

No confirmatory precision, recall, \(F_1\), kappa, timing, or exit code. Reviewer 2 returned labels for the freeze-binary full-tree sheet and the CodeQL sheet. Those counts are in Paper 1 and are not precision, recall, or kappa. Reviewer 1's column is empty. No Zenodo version for this study. A later archive version is created only after the binary, the new SARIF and logs, and the completed label files exist. The Results section of a revised paper is written from those files, with the November numbers kept under an exploratory heading.
