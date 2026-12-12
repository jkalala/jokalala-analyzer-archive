# Paper 2 — Experiment B (frozen Stage-1 candidates)

Pre-labeling deposit. Dual blinded human labels are **not** included yet.

| Item | Value |
| --- | --- |
| Analyzer source pin | See `SOURCE.txt` (jokalala `main` after PRs #722–#724) |
| CLI | `jokalala-cli@0.2.69` (integrity in `manifest-v2.json`) |
| Panel | `manifest-v2.json` (K = 20 curated web frameworks/apps) |
| Labeling set | `results/extraction-v2-panel20/` — **N = 1,624** post 25% max-share cap |
| Pre-cap audit | `results/extraction-v2-panel20-precap/` — N = 1,863 |
| Superseded panel10 | `results/extraction-v2-panel10/` — N = 275 (do not label) |

## What to use for labeling

1. Read `labeling-rubric.md` and `labeling-handoff.md`.
2. Reviewers open **only** `results/extraction-v2-panel20/reviewer-packets/reviewer-{1,2}.jsonl`.
3. Do **not** open any `blind-key.json` until both label files and adjudication are sealed (`sealed/README.md`).
4. Validate with `validate-labels.mjs`; adjudicate with `adjudicate.mjs prepare|apply`.

## Amendments

`amendments.md` logs D1–D6 (timestamp correction, SCA exclusion, real CWE from SARIF metadata, repo-relative paths, K = 20 expansion rule, max-share cap).
