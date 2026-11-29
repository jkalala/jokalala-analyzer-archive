# Source

No Paper 2 release file is in this directory.

`scripts/paper2-fixture-evidence.ts` and `scripts/vul4j-repair-sandbox.mjs` match commit `94a86879ae5dd48a2822965a46d5c9351f154669` (2026-11-27 14:09:57 +0100). Blob ids are `7694b180d35394655cd8f275389cca65a37d2976` and `e2f852ef84780bc144e09283cbc0f0d669cbd44e`.

The analyzer source snapshot for the archive is `paper1-buildless-taint/source/`, at monorepo commit `db0bbae16a5ce600a91dc110cbdbcd9a7dc123e4`. That snapshot is later than the measured Paper 1 release files. It does not contain the two scripts. The unit test at that commit is `tests/static-analyzer/rag-grounding.test.ts`. The unit test at the script commit is `tests/static-analyzer/rag-grounding-94a86879.test.ts`.
