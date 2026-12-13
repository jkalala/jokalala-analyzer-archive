# Clean-environment test report

**Important:** This report documents automated checks executed by the remediation tooling. It is **not** an independent human scientific validation.

## Environment
- Host OS during generation: Windows (author workspace)
- Offline recalculation command: `python reproducibility/validation/run_offline.py --all`
- Offline exit code: `0`
- Network/credentials required for offline checks: no
- Blind keys included in public dist zips: no (validated)

## Checklist results
- Current manuscript identifiable via `00-START-HERE.md`: yes (links to standalone PDFs)
- Limitations identifiable via `LIMITATIONS.md`: yes
- Reproduction instructions via `reproducibility/README.md`: yes
- Integrity verification tooling present: yes (`scripts/verify-artifacts.py`, `SHA256SUMS`)
- Supported offline recalculations: Paper 1 Reviewer 2 tallies; Experiment B K/N; Paper 3 score file parse

## Remaining barriers
- Full scanner repetition needs corpora/tools and is out of offline scope.
- Reviewer 1 labels and Experiment B human labels are pending.
- Linux container execution of the Dockerfile was not required to publish the candidate; Dockerfile is provided for reviewers.
