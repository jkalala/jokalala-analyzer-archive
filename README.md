# Jokalala artifacts

## Public reproducibility correction (v1.30.1 candidate)

[Start here for the tested standalone public recalculation package](docs/PUBLIC-RECALCULATION-v1.30.1.md). It validates selected frozen results of all three papers without private credentials. This is an unpublished correction, not a full experimental replication or a new DOI.

## Research archive (`v1.30.0-research-reproducibility`)

Start at [`00-START-HERE.md`](00-START-HERE.md). Curated package files are in [dist/zenodo-v1.30.0/](dist/zenodo-v1.30.0/). Published version DOI [10.5281/zenodo.25146164](https://doi.org/10.5281/zenodo.25146164).

This repository is the public archive for the two Jokalala SAST papers and the Paper 3 legacy-agreement study. It is not the VS Code extension.

The extension is https://github.com/jkalala/jokalala-code-analyzer-vscode

The DOI that always points at the latest version is [10.5281/zenodo.24644980](https://doi.org/10.5281/zenodo.24644980).

| Release | DOI |
| --- | --- |
| `v1.0.0-index` | [10.5281/zenodo.24644981](https://doi.org/10.5281/zenodo.24644981) |
| `v1.1.0-materials` | [10.5281/zenodo.24655322](https://doi.org/10.5281/zenodo.24655322) |
| `v1.2.0-corpora` | [10.5281/zenodo.24655556](https://doi.org/10.5281/zenodo.24655556) |
| `v1.3.0-juliet` | [10.5281/zenodo.24656875](https://doi.org/10.5281/zenodo.24656875) |
| `v1.4.0-layout` | [10.5281/zenodo.24657563](https://doi.org/10.5281/zenodo.24657563) |
| `v1.5.0-paper2-scripts` | [10.5281/zenodo.24657759](https://doi.org/10.5281/zenodo.24657759) |
| `v1.6.0-citation` | [10.5281/zenodo.24657893](https://doi.org/10.5281/zenodo.24657893) |
| `v1.6.1-codeql` | [10.5281/zenodo.24658698](https://doi.org/10.5281/zenodo.24658698) |
| `v1.7.0-ablation` | [10.5281/zenodo.24696667](https://doi.org/10.5281/zenodo.24696667) |
| `v1.8.0-codeql-rerun` | [10.5281/zenodo.24698383](https://doi.org/10.5281/zenodo.24698383) |
| `v1.9.0-vul4j-files` | [10.5281/zenodo.24698618](https://doi.org/10.5281/zenodo.24698618) |
| `v1.10.0-confirmatory-artifacts` | [10.5281/zenodo.24698917](https://doi.org/10.5281/zenodo.24698917) |
| `v1.11.0-mall` | [10.5281/zenodo.24699643](https://doi.org/10.5281/zenodo.24699643) |
| `v1.12.0-dois` | [10.5281/zenodo.24699829](https://doi.org/10.5281/zenodo.24699829) |
| `v1.13.0-juliet3` | [10.5281/zenodo.24701005](https://doi.org/10.5281/zenodo.24701005) |
| `v1.14.0-juliet-codeql` | [10.5281/zenodo.24702489](https://doi.org/10.5281/zenodo.24702489) |
| `v1.15.0-mall-codeql` | [10.5281/zenodo.24703005](https://doi.org/10.5281/zenodo.24703005) |
| `v1.16.0-vul4j-codeql` | [10.5281/zenodo.24713301](https://doi.org/10.5281/zenodo.24713301) |
| `v1.17.0-four-repo` | [10.5281/zenodo.24724485](https://doi.org/10.5281/zenodo.24724485) |
| `v1.18.0-paper3` | [10.5281/zenodo.24732973](https://doi.org/10.5281/zenodo.24732973) |
| `v1.19.0-paper3-rebuild` | [10.5281/zenodo.24733300](https://doi.org/10.5281/zenodo.24733300) |
| `v1.20.0-paper2-fix` | [10.5281/zenodo.24742131](https://doi.org/10.5281/zenodo.24742131) |
| `v1.21.0-paper2-position` | [10.5281/zenodo.24743339](https://doi.org/10.5281/zenodo.24743339) |
| `v1.22.0-paper2-gate` | [10.5281/zenodo.24752072](https://doi.org/10.5281/zenodo.24752072) |
| `v1.23.0-papers` | [10.5281/zenodo.24773139](https://doi.org/10.5281/zenodo.24773139) |
| `v1.24.0-paper1-pin` | [10.5281/zenodo.24776843](https://doi.org/10.5281/zenodo.24776843) |
| `v1.25.0-semgrep` | [10.5281/zenodo.24777732](https://doi.org/10.5281/zenodo.24777732) |
| `v1.26.0-paper3-adjudication` | [10.5281/zenodo.24928103](https://doi.org/10.5281/zenodo.24928103) |
| `v1.27.0-paper3-twocolumn` | [10.5281/zenodo.24928507](https://doi.org/10.5281/zenodo.24928507) |
| `v1.28.0-reviewer2` | [10.5281/zenodo.24942904](https://doi.org/10.5281/zenodo.24942904) |
| `v1.29.0-paper2-experiment-b` | [10.5281/zenodo.25119690](https://doi.org/10.5281/zenodo.25119690) |
| `v1.30.0-research-reproducibility` | [10.5281/zenodo.25146164](https://doi.org/10.5281/zenodo.25146164) |

`LICENSE` is MIT for analyzer source and remediation scripts. Manuscripts, original project datasets, and remediation docs are CC BY 4.0 (see `RIGHTS-AND-REUSE.md`). Third-party trees under `paper1-buildless-taint/corpora/` keep upstream licenses.

This repository is not a source for a Paper 1 or Paper 2 number. Those tables cannot be regenerated from it alone. The Paper 3 tables can be rebuilt from `paper3-legacy-agreement/`.

| Path | What is here |
| --- | --- |
| `docs/papers/` | The three manuscripts. Paper 1 is `jokalala-paper1.pdf`. Paper 2 is `jokalala-paper2.pdf`. Paper 3 is `jokalala-paper3.pdf`. The directory README names the TeX source for each one. |
| `paper1-buildless-taint/` | The Paper 1 source snapshot, the one release file still on disk, the corpora, the SARIF and logs, the CodeQL databases that fit under the file limit, the empty label templates, and the scripts. The Paper 1 manuscript is `docs/papers/jokalala-paper1.pdf`, not a file in this directory. |
| `paper2-fail-closed-postprocessor/` | The Paper 2 JSON records, the two scripts from commit `94a86879`, the two committed copies of `rag-grounding.test.ts`, the detect-to-fix test and log from commit `dfa4b7ee`, the CLI gate snapshot from commit `1ff9617d`, and `experiment-b/` (K = 20 frozen Stage-1 candidates, N = 1,624 post max-share cap, labeling handoff; human labels not yet included). The Paper 2 manuscript is `docs/papers/jokalala-paper2.pdf`. |
| `paper3-legacy-agreement/` | The Paper 3 corpus, frozen proposal logs, rebuild and score scripts, and manuscript. After both reviewer columns were filled, `adjudication-key.json` and `adjudication-score.json` are included so `scripts/score-adjudication.ts` can be re-run. Those files pin engine commit `a50b1b3d`. `docs/papers/jokalala-paper3.pdf` is a copy of `manuscript/paper3.pdf`. |
| `docs/REPRODUCTION.md` | Which commands exist, and which tables cannot be rebuilt. |
| `common/` | No shared rule packs were copied. They are in the extension repository. |
