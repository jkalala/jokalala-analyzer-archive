# Jokalala SAST Research Archive

**Archive version:** `v1.30.0-research-reproducibility`  
**Previous published Zenodo version:** `v1.29.0-paper2-experiment-b` — DOI [10.5281/zenodo.25119690](https://doi.org/10.5281/zenodo.25119690)  
**Concept DOI (always latest):** [10.5281/zenodo.24644980](https://doi.org/10.5281/zenodo.24644980)

This description is the authoritative research-facing text for the Zenodo deposit. It replaces prior version descriptions that mixed completed, preliminary, degraded, and proposed work.

## 1. Project overview

Jokalala SAST is a buildless, diff-scoped static application security testing (SAST) system with persistent finding identity and fail-closed pull-request gating. This archive deposits research manuscripts, confirmatory scan logs, frozen pre-labeling collections, and reproducibility materials. It is **not** the VS Code extension repository.

## 2. Research objectives

1. Measure comparative detection effectiveness against Semgrep and CodeQL under documented pins (Paper 1).
2. Evaluate fail-closed gating against model-verdict triage under documented CLI evidence (Paper 2).
3. Study relative agreement on a bounded legacy-translation case (Paper 3).
4. Freeze a dual-blind Experiment B candidate set for future independent human labeling (Paper 2 Experiment B).

## 3. Scientific contributions

- A documented confirmatory measurement record for a frozen analyzer binary (`c6086f73`, clean) with alert-count tables (not precision/recall).
- A fail-closed gate protocol and CLI evidence package, including degraded Stage-2-on runs that did not meet prespecified thresholds.
- A frozen Experiment B Stage-1 candidate collection (K=20 applications, N=1,624 post 25% max-share cap) with amendments D1–D6; **human labels pending**.
- A Paper 3 two-rater adjudication score package with published κ on 37 paired rows (bounded case study).

## 4. Paper 1 overview

**Status:** Preliminary discussion draft with confirmatory alert counts and one returned independent label set (Reviewer 2).  
**Current PDF:** `JOKALALA-Paper-1-v1.1.pdf` (560,380 bytes; SHA-256 `CB36991A…`).  
**Completed:** Freeze-binary four-repository scans; Gate C ablation A–F CLI totals; CodeQL 2.27.5 confirmatory scans; Semgrep 1.173.0 confirmatory scans (Immich SARIF withheld for private-key body); Vul4J / mall / Juliet3 confirmatory alert counts; Reviewer 2 (Frederico Martins) labels on full-tree and CodeQL sheets.  
**Pending:** Reviewer 1 (Mathhew Collins) labels; κ; confirmatory P/R/F1; OWASP holdout; ablation G; history rates.  
**Not claimed:** Analyzer superiority, precision, recall, F1, or gate soundness in general.

## 5. Paper 2 overview

**Status:** Revised manuscript with CLI evidence; confirmatory experiments in the protocol are **not run** as completed superiority studies.  
**Current PDF:** `JOKALALA-Paper-2-v1.1.pdf` (441,389 bytes; SHA-256 `339EEE26…`).  
**Completed / deposited:** CLI gate snapshot evidence; revised manuscript; blind-review materials; protocol text for proposed experiments.  
**Degraded / failed (documented, retained):** Stage-2-on runs under CLI 0.2.64 were partial/degraded and exited status 2; final findings and gate outcomes matched Stage 2 off; prespecified precision, recall, and exact-CWE macro-F1 thresholds were **not met**; three Python Stage-2 decision rows lacked matching final findings.  
**Pending:** Independent blind review completion for the revised evidence package; proposed confirmatory experiments.

## 6. Experiment B status

**Status:** Frozen **pre-labeling** collection. Confirmatory conclusions are **pending**.  
**Verified parameters (reconciled to `extraction-v2-panel20/extraction-manifest.json`):**

| Parameter | Value |
| --- | --- |
| Applications (K) | 20 |
| Stage-1 candidates (N, post cap) | 1,624 |
| Pre-cap pool | 1,863 |
| Maximum application contribution | ≤ 25% (post-cap max share = 0.250) |
| Protocol amendments | D1–D6 |
| Independent human labels | Pending |
| Dual labeling | Pending |
| Adjudication | Pending |
| Confirmatory conclusions | Pending |
| CLI used for extraction | `jokalala 0.2.69` |

Blind keys must remain sealed until after dual labeling and adjudication. Public packages must not redistribute unblinding keys.

## 7. Paper 3 overview

**Status:** Bounded legacy-agreement case study with two-rater adjudication.  
**Current PDF:** `JOKALALA-Paper-3-v1.0.pdf` (369,515 bytes; SHA-256 `6D79769A…`).  
**Completed:** Two-rater adjudication at engine commit `a50b1b3d`; Cohen's κ reported in deposited score files (decision 0.775; trace 0.692) on 37/37 paired rows (pre-consensus rates).  
**Limitation:** Does not establish general translation accuracy, behavioral equivalence, calibrated confidence, or security-detection performance.

## 8. Available research artifacts

- Standalone current manuscripts (Paper 1–3 PDFs).
- Paper 1 reproducibility package (TeX, PDF, confirmatory binary, protocol, Reviewer 2 row-level sheets, Vul4J filesets, confirmatory logs/SARIF; Immich Semgrep SARIF withheld).
- Paper 2 revised evidence package and Experiment B pre-labeling freeze (without public blind keys).
- Paper 3 suite with adjudication score/key for recalculation.
- Reproducibility suite with offline recalculation scripts.
- Integrity manifests (`SHA256SUMS`, `ARTIFACT-MANIFEST.json`).
- Citation files (`CITATION.cff`, `CITATION.bib`, `CITATION.ris`).

## 9. Reproduction instructions

Start at `00-START-HERE.md`. For offline recalculation of archived measurements:

```bash
./reproducibility/reproduce.sh --verify
./reproducibility/reproduce.sh --mode offline --paper 1
./reproducibility/reproduce.sh --mode offline --paper 2
./reproducibility/reproduce.sh --mode offline --paper 3
./reproducibility/reproduce.sh --mode offline --all
```

PowerShell equivalents are in `reproducibility/reproduce.ps1`. Offline mode must not require network access or credentials. Online mode documents external dependencies only.

## 10. Scientific limitations

See `LIMITATIONS.md` and `THREATS-TO-VALIDITY.md`. Aggregate Reviewer 2 counts are **not** precision, recall, F1, κ, or ground truth. Paper 2 Stage-2-on evidence is degraded and does not support model correctness or general safety claims. Experiment B human evaluation is pending. Paper 3 is a bounded case study.

## 11. Software and archive versions

| Layer | Version | Notes |
| --- | --- | --- |
| Research archive (published) | `v1.29.0-paper2-experiment-b` | DOI 10.5281/zenodo.25119690 |
| Research archive (this version) | `v1.30.0-research-reproducibility` | FAIR remediation package; version DOI assigned on Zenodo publish |
| Paper 1 confirmatory binary | commit `c6086f73` | SHA-256 `B1352D32…` |
| Paper 2 evidence CLI (prior package) | 0.2.64 | Stage-2-on degraded runs |
| Experiment B extraction CLI | 0.2.69 | Documented in extraction manifest |
| Paper 1 package | v1.1 | |
| Paper 2 revised package | v1.1 | |
| Experiment B package | v1.0 | Pre-labeling |
| Paper 3 package | v1.0 | |

Full matrix: `VERSIONS.json`, `VERSION-MATRIX.md`.

## 12. Licensing and reuse

Zenodo record licenses list **MIT** and **CC BY 4.0**. Original analyzer source and remediation scripts are **MIT**. Original manuscripts (PDF/TeX), original project datasets (including Reviewer 2 returned sheets and Experiment B frozen candidates excluding sealed blind keys), and remediation documentation are **CC BY 4.0** (author-confirmed 2026-12-13). Per-artifact rights are documented in `RIGHTS-AND-REUSE.md`, `LICENSES/`, and `LICENSE-MANIFEST.json`. Third-party corpora retain upstream licenses.

## 13. Citation instructions

Cite the **concept DOI** for the latest archive version: `10.5281/zenodo.24644980`.  
Cite a **version DOI** when reproducing a specific snapshot (for example `10.5281/zenodo.25119690` for `v1.29.0-paper2-experiment-b`).  
See `HOW-TO-CITE.md`, `CITATION.cff`, `CITATION.bib`, and `CITATION.ris`.

## 14. Related research DOIs

| Role | DOI |
| --- | --- |
| Concept (all versions) | 10.5281/zenodo.24644980 |
| Current published archive | 10.5281/zenodo.25119690 |
| Paper 1 related snapshot (Reviewer 2 labels deposit) | 10.5281/zenodo.24942904 |
| Paper 1 self-contained reproducibility zip version | 10.5281/zenodo.25022395 |
| Paper 2 related snapshot (CLI gate) | 10.5281/zenodo.24752072 |
| Paper 3 related snapshot (two-column) | 10.5281/zenodo.24928507 |

Full registry: `DOI-REGISTRY.json`.

## 15. Release history

See root `CHANGELOG.md` and GitHub releases under `jkalala/jokalala-analyzer-archive`. Historical versions remain accessible through Zenodo version history. This remediation does not delete or overwrite prior deposits.
