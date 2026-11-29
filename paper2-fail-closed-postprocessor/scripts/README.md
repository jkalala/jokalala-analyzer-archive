`paper2-fixture-evidence.ts` and `vul4j-repair-sandbox.mjs` are the files named in Paper 2.

Both blobs match commit `94a86879ae5dd48a2822965a46d5c9351f154669` in the main monorepo (2026-11-27 14:09:57 +0100, “Require a minted capability before Stage-2 can drop a Stage-1 finding.”). That commit is not the archive source snapshot `db0bbae16a5ce600a91dc110cbdbcd9a7dc123e4`, and that snapshot does not contain these scripts.

The fixture script imports `../lib/services/...` from a monorepo root. This archive does not have that layout. It reads `OPENAI_API_KEY` from the environment or from a local `.env` when it runs. This copy contains the fixture canary `sk-test-CANARY-0000` and no live key.

The sandbox reads `vul4j_dataset.csv` and `vul4j-fifteen.json` from a sibling `sprint-p2-wt` path. The same bytes are in `../fixtures/`.
