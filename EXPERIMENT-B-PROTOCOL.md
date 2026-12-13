# Experiment B protocol (generated from verified materials)

This document consolidates `experiment-b/README.md`, `labeling-handoff.md`, `labeling-rubric.md`, `amendments.md`, and `power-analysis.md` without inventing labels.

## Hypotheses / claims in scope

Claim C2-oriented Stage-1 candidate decisions on source-code findings (SCA/dependency advisories excluded per amendment D2).

## Sampling

- K=20 curated OSI-licensed web frameworks/apps pinned in `manifest-v2.json`.
- Candidates extracted with CLI `jokalala 0.2.69`.
- Distinct candidates after path/SCA/dedup filters.
- Amendment D6: max-share cap 25% using seed `20261211` → N=1624.

## Eligibility / exclusion

See exclusion globs and SCA exclusion in amendments D2 and manifests. Superseded v1 extraction and panel10 packets must not be labeled.

## Reviewer independence

Dual blinded packets with independent shuffle orders. Reviewers must not open blind keys, Stage-2/treatment artifacts, or the other reviewer's labels before sealing.

## Disagreement / adjudication

Use `adjudicate.mjs` only after both label files exist and analysis code is frozen (`sealed/README.md`).

## Unblinding conditions

Blind keys remain sealed until both labels + adjudication + analysis code are frozen per handoff.
