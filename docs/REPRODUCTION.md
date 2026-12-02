# Reproduction

The commands that were written down are in `paper1-buildless-taint/protocol/REPRODUCE.md`. The run sheet is `paper1-buildless-taint/protocol/RUN-SHEET.md`. Exclusions are `paper1-buildless-taint/protocol/EXCLUSIONS.md`.

A third party cannot regenerate every paper table from this repository.

Paper 2 names `scripts/paper2-fixture-evidence.ts`, `scripts/vul4j-repair-sandbox.mjs`, and `tests/static-analyzer/rag-grounding.test.ts`. Those files are under `paper2-fail-closed-postprocessor/`. The scripts import `../lib/services/...` from a monorepo root, and this archive does not have that layout. The archived analyzer snapshot does not contain the scripts.

`tests/fix-workflow.test.ts` is the detect-to-fix test from analyzer commit `dfa4b7ee00c56c267726d7a9a135b6715755abfb`. The log is `results/fix-workflow-verification.json`. The patch is `patches/dfa4b7ee-fix-workflow.patch`. The test imports the analyzer tree and does not run from this archive alone. The current offline binary reports no findings unless `JOKALALA_OFFLINE_HEURISTICS=1`. The shipped 0.2.1 binary reports the seeded finding without that variable. The six menu actions in the log were passed with `JOKALALA_FIX_CHOICES`, and chat was not opened (`JOKALALA_CHAT_OPEN=0`).

The four release files that produced the headline series, the offline bag, the gate fixture, and the volume table are not here. Rebuilding `paper1-buildless-taint/source/` does not rebuild them. Human labels are empty, so precision, recall, and F1 are not computed. `draft_kappa.py` scores draft words only. CodeQL database directories are in `paper1-buildless-taint/results/codeql-databases/`. Three query logs of 95 MB or larger were left out. No CSV export of the paper tables is in `paper1-buildless-taint/results/tables/`.
