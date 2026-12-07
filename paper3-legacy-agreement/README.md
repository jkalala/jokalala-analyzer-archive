# Suite-relative agreement for legacy review proposals

Study artifact for the Paper 3 case study of Jokalala's `EnterpriseTranslationEngine` on COBOL, Fortran, and Pascal.

The source tree this package was copied from is `benchmarks/paper3-legacy-migration` on `cli/release-gate` at `2782dc04`. The frozen result commits are listed in `manuscript/paper3.md`.

## What is included

- `PROTOCOL.md`, pinned on 1 December 2026 in commit `45bf3648`, and the departures from that pin are described in the manuscript.
- `corpus/`, including the L1, L1b, and L2 programs and the golden stdout files.
- `results/b0-b3`, `results/a1-a5`, `results/b3-v2`, `results/b3-v3`, and `results/l2-security`: proposal JSON, model text, summaries, SARIF, and the blinded review packets.
- `results/l2-security/adjudication-sheet.md` with both reviewer columns filled (Reviewer 1 from `e1da1c43`; Reviewer 2 from the independent `a9250294` packet).
- `results/l2-security/adjudication-key.json` and `adjudication-score.json` (released after both columns were filled so `scripts/score-adjudication.ts` can be re-run).
- `scripts/rebuild-manuscript-tables.ts`, which reprints the manuscript tables from those JSON records.
- `scripts/score-adjudication.ts`, which reprints Cohen's κ, $S_{\mathrm{loss}}$, $S_{\mathrm{new}}$, and $F_{\mathrm{approve}}$.
- `manuscript/paper3.tex`, `manuscript/paper3.md`, `manuscript/paper3.bib`, and `manuscript/paper3.pdf`.

## Adjudication scores (pre-consensus)

From `npx --yes tsx@4.7.0 scripts/score-adjudication.ts`:

| Metric | Value |
| --- | ---: |
| Cohen's κ (decision) | 0.775 |
| Cohen's κ (trace) | 0.692 |
| Paired rows | 37/37 |

| Language | $S_{\mathrm{loss}}$ | $S_{\mathrm{new}}$ | $F_{\mathrm{approve}}$ R1 | $F_{\mathrm{approve}}$ R2 |
| --- | ---: | ---: | ---: | ---: |
| COBOL | 0.333 (n=6) | 0.000 (n=2) | 0.250 | 0.000 |
| Fortran | 0.500 (n=2) | 0.000 (n=2) | 0.333 | 0.333 |
| Pascal | 0.000 (n=2) | NR (n=0) | 0.250 | 0.000 |

Compiled `.class` files and LaTeX build files are not included.

## Rebuild the tables

This repository is the study directory. The public ZIP of the analyzer archive unpacks the same tree as `paper3-legacy-agreement`. Run the script from that directory. It reads `results/` next to `scripts/`. It does not use the engine checkout path.

Prerequisites: Node.js 18 or newer, and `tsx` 4.7 or newer. The script imports only Node's `fs` and `path`. It does not need `pnpm install`, an API key, `javac`, or the Rust scanner.

```text
npx --yes tsx@4.7.0 scripts/rebuild-manuscript-tables.ts
npx --yes tsx@4.7.0 scripts/score-adjudication.ts
```

The same files in an engine checkout are under `benchmarks/paper3-legacy-migration/`. From that repository root, after `pnpm install`, the commands are `pnpm exec tsx benchmarks/paper3-legacy-migration/scripts/rebuild-manuscript-tables.ts` and `.../score-adjudication.ts`.

The scripts read the JSON / sheet only. They do not call a model.

## Archive

This study is deposited with the analyzer archive. The version that pins engine commit `a50b1b3d` (two-rater sheet, score JSON, released key, and this PDF) is https://doi.org/10.5281/zenodo.24928103 (`v1.26.0-paper3-adjudication`). The concept DOI https://doi.org/10.5281/zenodo.24644980 points at the latest version. The earlier rebuild-command deposit remains https://doi.org/10.5281/zenodo.24733300 (`v1.19.0-paper3-rebuild`).

## License

The text, scripts, and synthetic programs in this archive are released under [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/).
