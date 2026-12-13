# Zenodo remediation register

## ZEN-01

- Status: **COMPLETED**
- Files created: zenodo/DESCRIPTION.md, zenodo/DESCRIPTION.html, zenodo/METADATA.json
- Tests: validate-metadata.py
- Evidence: files exist; sections 1-15 present
- Blockers: none

## ZEN-02

- Status: **COMPLETED**
- Files created: manuscripts/current/*.pdf, EXPERIMENT-B-PROTOCOL.pdf
- Tests: SHA-256 match vs docs/papers
- Evidence: P1 CB36991AFB1EA6BC417F6EB70C3D1CFAD49FBA1CAD67C603454F6BE6BF3AD898
- Blockers: none

## ZEN-03

- Status: **COMPLETED**
- Files created: 00-START-HERE.md, 00-START-HERE.pdf, RESEARCH-INDEX.md, README.md updated
- Tests: start_here_links in validate-release
- Evidence: VALIDATION-REPORT
- Blockers: author email omitted intentionally

## ZEN-04

- Status: **COMPLETED**
- Files created: reproducibility/**
- Tests: run_offline exit 0
- Evidence: expected-results + PASS lines
- Blockers: full online rescans not claimed

## ZEN-05

- Status: **COMPLETED**
- Files created: RIGHTS-AND-REUSE.md, LICENSE-MANIFEST.json, LICENSES/
- Tests: manifest present
- Evidence: CC BY 4.0 manuscripts/datasets confirmed by author 2026-12-13; Zenodo lists MIT + CC BY 4.0
- Blockers: none for licensing classes

## ZEN-06

- Status: **COMPLETED**
- Files created: zenodo/KEYWORDS.json, DISCOVERABILITY.md, METADATA-VALIDATION.md
- Tests: validate-metadata.py
- Evidence: ORCID 0009-0007-3851-8584 verified and set 2026-12-13
- Blockers: funding still absent (optional)

## ZEN-07

- Status: **COMPLETED**
- Files created: VERSIONS.json, VERSION-MATRIX.md, PROVENANCE.json, CHANGELOG.md
- Tests: json parse
- Evidence: distinguishes archive/cli/manuscript
- Blockers: none

## ZEN-08

- Status: **COMPLETED**
- Files created: research-results/*
- Tests: files generated from deposited evidence
- Evidence: measurements.csv from reviewer2/expb/paper3
- Blockers: no fabricated metrics

## ZEN-09

- Status: **COMPLETED**
- Files created: EXPERIMENT-B-STATUS.md, protocol docs, DATASET-PROVENANCE.json
- Tests: expb match True
- Evidence: N=1624 K=20 reconciled
- Blockers: labels pending; keys sealed

## ZEN-10

- Status: **COMPLETED**
- Files created: SHA256SUMS, ARTIFACT-MANIFEST.json, scripts/verify-artifacts.py
- Tests: validate-release integrity parts
- Evidence: dist checksums
- Blockers: none

## ZEN-11

- Status: **COMPLETED**
- Files created: CITATION.cff, CITATION.bib, CITATION.ris, HOW-TO-CITE.md
- Tests: validate-citations.py
- Evidence: concept+version DOIs
- Blockers: candidate DOI not invented

## ZEN-12

- Status: **COMPLETED**
- Files created: DOI-REGISTRY.json, RELATED-RESEARCH.md, RESEARCH-ARCHITECTURE.md
- Tests: registry contains only known DOIs
- Evidence: no fictitious DOI
- Blockers: optional separate records pending author

## ZEN-13

- Status: **COMPLETED**
- Files created: LIMITATIONS.md, THREATS-TO-VALIDITY.md, SCIENTIFIC-CLAIMS-REGISTER.csv
- Tests: files include 11 limitations
- Evidence: negative Paper2 evidence retained
- Blockers: none

## ZEN-14

- Status: **COMPLETED**
- Files created: scripts/validate-*.py, .github/workflows/research-release-validation.yml
- Tests: validate-release exit 0
- Evidence: VALIDATION-REPORT.*
- Blockers: CI runs when pushed

## ZEN-15

- Status: **PARTIALLY COMPLETED**
- Files created: CLEAN-ENVIRONMENT-TEST-REPORT.md, INDEPENDENT-REVIEW-PROTOCOL.md, REPRODUCIBILITY-CHECKLIST.md
- Tests: offline_rc=0
- Evidence: automated clean checks; not human validation
- Blockers: PENDING EXTERNAL VALIDATION for human review; Linux container not executed in this run
