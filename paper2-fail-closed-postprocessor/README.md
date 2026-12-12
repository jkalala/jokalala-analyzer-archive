# Paper 2

The JSON records that were on disk are in `evidence/`.

`paper2-fixture-evidence.json` is the record of `npx tsx scripts/paper2-fixture-evidence.ts` on 27 November 2026. `paper2-vul4j-repair.json` is the Vul4J repair record from the same day. `paper2-protocol-additions.tex` is the protocol note.

`arms-source-reviewer-1.json`, `arms-source-reviewer-2.json`, and `arms-source-agreement.json` each set `notHuman` to true. They are source-subagent drafts. They are not labels by Mathhew Collins or Frederico Martins.

| Path | What is here |
| --- | --- |
| `scripts/paper2-fixture-evidence.ts` | Blob of commit `94a86879ae5dd48a2822965a46d5c9351f154669` |
| `scripts/vul4j-repair-sandbox.mjs` | Same commit |
| `tests/static-analyzer/rag-grounding.test.ts` | The test in source snapshot `db0bbae16a5ce600a91dc110cbdbcd9a7dc123e4` |
| `tests/static-analyzer/rag-grounding-94a86879.test.ts` | The same path at the script commit. It is a different file. |
| `fixtures/vul4j_dataset.csv` | The CSV the sandbox reads. Same bytes as the Paper 1 copy. |
| `fixtures/vul4j-fifteen.json` | The fifteen-id manifest the sandbox reads. Same bytes as the Paper 1 copy. |
| `tests/fix-workflow.test.ts` | The detect-to-fix test at analyzer commit `dfa4b7ee00c56c267726d7a9a135b6715755abfb`. Source path: `tests/paper2/fix-workflow.test.ts`. |
| `results/fix-workflow-verification.json` | The log that test wrote on 2 December 2026. All seven checks passed. |
| `patches/dfa4b7ee-fix-workflow.patch` | The same commit's test and the CLI edits, including the Windows `\\?\` staging fix. |
| `cli-gate-1ff9617d/` | The local import closure of `tests/paper2/cli-gate-check.test.ts` at analyzer commit `1ff9617d7ee05dbac16e7f4cdf9a0c940e3543a1`. It runs in that directory after `npm install --ignore-scripts`. It is not the private analyzer tree. |
| `experiment-b/` | Frozen Stage-1 Experiment B panel (K = 20, N = 1,624 post-cap), scripts, amendments, and blinded reviewer packets. See `experiment-b/README.md`. Human labels are not deposited yet. |

`arms-source-packet.json` was not copied. It contains private-key text.
