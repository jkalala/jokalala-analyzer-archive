# Paper 2

The JSON records that were on disk are in `evidence/`.

`paper2-fixture-evidence.json` is the record of `npx tsx scripts/paper2-fixture-evidence.ts` on 27 November 2026. `paper2-vul4j-repair.json` is the Vul4J repair record from the same day. `paper2-protocol-additions.tex` is the protocol note.

`arms-source-reviewer-1.json`, `arms-source-reviewer-2.json`, and `arms-source-agreement.json` each set `notHuman` to true. They are source-subagent drafts. They are not labels by Mathhew Collins or Frederico Martins.

These files were named in the paper and were not on disk:

| Path | Status |
| --- | --- |
| `scripts/paper2-fixture-evidence.ts` | Missing |
| `scripts/vul4j-repair-sandbox.mjs` | Missing |
| `tests/` | The unit tests named in the paper were not found as a directory |
| `fixtures/` | No separate fixture directory was found |

`arms-source-packet.json` was not copied. It contains private-key text.
