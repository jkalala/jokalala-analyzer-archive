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

The public ZIP unpacks this study as the directory `paper3-legacy-agreement`. Run the script from that directory. It reads `results/` next to `scripts/`. It does not use the engine checkout path.

Prerequisites: Node.js 18 or newer, and `tsx` 4.7 or newer. The script imports only Node's `fs` and `path`. It does not need `pnpm install`, an API key, `javac`, or the Rust scanner.

```text
npx --yes tsx@4.7.0 scripts/rebuild-manuscript-tables.ts
```

The same file in an engine checkout is `benchmarks/paper3-legacy-migration/scripts/rebuild-manuscript-tables.ts`. From that repository root, after `pnpm install`, the command is `pnpm exec tsx benchmarks/paper3-legacy-migration/scripts/rebuild-manuscript-tables.ts`.

The script reads the JSON only. It does not call a model.

## Archive

This directory is deposited with the analyzer archive. The version that contains this rebuild command is https://doi.org/10.5281/zenodo.24733300 (`v1.19.0-paper3-rebuild`). The concept DOI https://doi.org/10.5281/zenodo.24644980 points at the latest version.

## License

The text, scripts, and synthetic programs in this archive are released under [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/).
