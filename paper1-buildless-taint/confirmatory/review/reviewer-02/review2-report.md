# Review 2 - Paper 1

## Recommendation

**Major revision.** The manuscript presents a potentially useful engineering contribution, but the current evidence is preliminary and does not yet support comparative claims about analyzer quality, recall, precision, or gate soundness.

## Summary

The paper proposes a buildless, diff-scoped static analyzer with persistent finding identity and pull-request gating. It frames the design as a multi-objective trade-off among latency, detection effectiveness, and alert friction, and reports preliminary measurements on PetClinic, synthetic identity fixtures, and a four-repository comparison. The paper is strongest as a design-and-measurement protocol; it is not yet a validated security-evaluation study.

## Strengths

1. The problem is important: changed-file analysis, persistent finding identity, and fail-closed behavior are practical concerns for continuous application security.
2. The manuscript distinguishes whole-tree and sink-only latency and reports operational details such as startup and repeated-run behavior.
3. The proposed gate contract is explicit about parse failures, incomplete coverage, worker failures, and exit behavior.
4. The paper is unusually candid that several measurements are preliminary, that ground truth is unavailable for the PetClinic change, and that historical SARIF counts are not precision/recall.
5. The reviewer package provides line-level evidence and separates two labeling sheets, which supports independent adjudication.

## Major concerns

### 1. No defensible ground truth for the principal benchmark

The PetClinic change has no relevant vulnerability ground truth, while the identity fixtures are synthetic and small. The reported `5/5` persistence, `0/2` false inheritances, and `4/5` invalidations are therefore protocol checks, not estimates of analyzer recall or precision. The paper should state this distinction in the abstract, tables, and conclusion.

### 2. Historical repository comparison is not a controlled evaluation

Raw SARIF counts from Semgrep, CodeQL, and the local analyzer are affected by rule sets, versions, configuration, repository state, duplicates, and coverage. They cannot support superiority claims. The paper should either remove the comparative ranking or provide a matched corpus, common CWE mapping, independently adjudicated ground truth, and identical inclusion/exclusion rules.

### 3. Gate soundness is asserted more strongly than demonstrated

The gate equation is clear, but the evidence for parse gaps, incomplete coverage, worker failures, and zero-result traces is heterogeneous. The manuscript should provide an executable test matrix with expected exit code, observed exit code, coverage state, and alert outcome for every gate case. “No findings” must be distinguished from “analysis did not complete.”

### 4. Artifact and provenance records are inconsistent

The manuscript describes multiple release files, digests, timestamps, and commits, including files that were not used for the main measurements. The measured artifact, source commit, dirty-tree state, analyzer configuration, rule database, and exact command line should be bound in one machine-readable manifest. Historical and confirmatory artifacts should not be mixed in the same result table.

### 5. Latency measurements need stronger controls

The PetClinic timing result is based on seven runs and one trace-aware run. The paper should report hardware, OS load, cache state, warm-up policy, process startup treatment, timeout policy, and per-run values. Median alone is insufficient; report spread and a pre-specified paired comparison. The whole-tree and sink-only quantities should not be presented as interchangeable performance metrics.

### 6. Reviewer-label protocol is under-specified

The package rubric defines TP, FP, Info, and Noise, but the manuscript should define the adjudication unit, duplicate handling, CWE matching, trace completeness, and treatment of withheld or missing excerpts before reporting rates. Independent labels must remain independent; do not average disagreements into a single truth value.

## Minor concerns

- Clarify whether “buildless” excludes all project compilation or only target-project compilation.
- Define “changed file,” “sink,” “finding identity,” “persistence,” “inheritance,” and “invalidated” with one formal example each.
- Separate discussion-draft measurements from prospective protocol claims.
- Report all denominators beside percentages and include exact fixture identifiers.
- Avoid calling the nine-case gate fixture a validation set; it is a synthetic contract test.
- Explain why the static analyzer's source-level view is sufficient for each claimed sink class and where it is expected to miss flows.

## Required revisions before publication

1. Reframe the paper as a preliminary protocol and engineering case study.
2. Add a complete executable gate test matrix and artifact manifest.
3. Remove or sharply qualify cross-tool superiority claims.
4. Add independently adjudicated labeled examples with an explicit sampling plan.
5. Report latency distributions, hardware, warm-up, and timeout details.
6. Preserve the raw per-finding records and publish the exact rule/configuration versions.
7. State clearly that the current evidence does not establish recall preservation, precision, comparative superiority, or security-gate soundness in general.

## Overall assessment

The design direction is promising and practically relevant. The manuscript is not ready for acceptance in its current form because the central empirical claims are underpowered, partially ungrounded, and confounded by artifact and tool-configuration differences. A carefully bounded revision could make a publishable contribution as a reproducible evaluation protocol and engineering case study.
