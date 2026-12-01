# Suite-relative agreement for legacy review proposals

Study artifact for the Paper 3 case study of Jokalala's `EnterpriseTranslationEngine` on COBOL, Fortran, and Pascal.

The source tree this package was copied from is `benchmarks/paper3-legacy-migration` on `cli/release-gate` at `2782dc04`. The frozen result commits are listed in `manuscript/paper3.md`.

## What is included

- `PROTOCOL.md`, pinned on 1 December 2026 in commit `45bf3648`, and the departures from that pin are described in the manuscript.
- `corpus/`, including the L1, L1b, and L2 programs and the golden stdout files.
- `results/b0-b3`, `results/a1-a5`, `results/b3-v2`, `results/b3-v3`, and `results/l2-security`: proposal JSON, model text, summaries, SARIF, and the blinded review packets.
- `scripts/rebuild-manuscript-tables.ts`, which reprints the manuscript tables from those JSON records.
- `manuscript/paper3.tex`, `manuscript/paper3.md`, `manuscript/paper3.bib`, and `manuscript/paper3.pdf`.

## What is not included

`results/l2-security/adjudication-key.json` is not in this archive. It names the arm, the compiler result, and the scanner output for each blinded row. Reviewer 2 has not scored the sheet, so that key stays withheld. Cohen's kappa, \(S_{\mathrm{loss}}\), \(S_{\mathrm{new}}\), and \(F_{\mathrm{approve}}\) are unreported. Compiled `.class` files and LaTeX build files are not included.

## Rebuild the tables

From a checkout of the engine repository that contains this directory:

```text
pnpm install
pnpm exec tsx benchmarks/paper3-legacy-migration/scripts/rebuild-manuscript-tables.ts
```

The script reads the JSON only. It does not call a model.

## Archive

Zenodo record for this study, deposited as `v1.18.0-paper3`: https://doi.org/10.5281/zenodo.24732973

The concept DOI https://doi.org/10.5281/zenodo.24644980 points at the latest version of the archive that holds this directory.

## License

The text, scripts, and synthetic programs in this archive are released under [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/).
