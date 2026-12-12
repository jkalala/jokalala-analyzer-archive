# Experiment B — Pre-Labeling Deviation Log

Status: **all entries below were recorded before any reviewer packet was issued or any label was assigned.**
No candidate has been labeled. No model verdict, treatment, or holdout result has been viewed.

The v1 pre-registration (`manifest.json`, merged on `main`) is not edited in place. Corrections and
amendments are logged here so that the original commit remains auditable.

## D1 — Manifest v1 timestamp correction

- Field: `preregisteredAtUtc` in `manifest.json` (v1).
- Recorded value: `2026-12-11T15:50:00Z`. **This value was written by hand and is wrong.**
- Actual v1 preregistration commit time (`git log -1 --format=%cI origin/main -- manifest.json`):
  `2026-12-11T19:52:49+01:00` = **`2026-12-11T18:52:49Z`**.
- Effect: none on candidates or labels. The correct instant is recorded here; the v1 file is unchanged.

## D2 — SCA / dependency findings excluded from Stage-1 candidates

- Rule IDs with prefixes `sca-osv-` and `sca-unpinned` are dropped before the canonical key is formed.
- Reason: Claim C2 concerns source-code candidate decisions. Dependency advisories are not source-level
  findings and would inflate the candidate pool with a different population.
- Counts are reported per repository as `excludedSca` in `extraction-manifest.json`.

## D3 — CWE taken from SARIF rule metadata, not `ruleId`

- v1 defect: `cwe` fell back to `ruleId` (for example `native.python.flow.path_traversal`), so CWE strata
  were not CWE identifiers at all.
- Fix: CWE is read from `rule.name`, then `rule.properties.tags`, then `rule.shortDescription` / `rule.help`
  (first `CWE-\d+` match). If none matches, the value is `CWE-UNKNOWN`.
- Verified on `pallets/flask`: rule `native.python.flow.path_traversal` → `CWE-22`.

## D4 — Repository-relative paths and source context

- v1 defect: SARIF URIs carried the absolute temp clone prefix
  (`AppData/Local/Temp/paper2-exp-b-extract-<random>/<repo>/...`). Two consequences:
  1. Canonical keys contained a random directory name, so they were not reproducible across runs.
  2. Source-context lookup used the URI relative to the clone, so `context` was `null` for **all 332**
     v1 candidates. Reviewers would have seen no code.
- Fix: paths are normalized to the repository-relative form (text after `/<repo-id>/`). Context is read
  from the clone. Verified on `pallets/flask`: 39/39 candidates have non-null context and
  canonical keys of the form `py-flask|CWE-22|src/flask/app.py|441`.
- **The v1 extraction (332 candidates, `results/experiment-b/extraction/`) is superseded.** It has
  not been labeled, and its reviewer packets must not be used. It is retained only as an audit trail.

## D5 — Panel expansion to K = 20 (`manifest-v2.json`)

- The v1 panel (10 repositories) yielded **275** distinct candidates in `results/experiment-b/extraction-v2-panel10/extraction-manifest.json`, below the \(N \ge 1,000\) target.
- Expansion rule (logged prior to extraction on the new repositories): add 10 curated production web frameworks and web applications across the same four language ecosystems (Python, JS/TS, Go, Java), all strictly disjoint from `excludedCalibrationFamilies`, OSI-licensed, and pinned to exact HEAD commits in `manifest-v2.json`:
  - Python (3): `django/django`, `tornadoweb/tornado`, `Kludex/starlette`
  - JS/TS (3): `strapi/strapi`, `TryGhost/Ghost`, `apollographql/apollo-server`
  - Go (2): `labstack/echo`, `pocketbase/pocketbase`
  - Java (2): `dropwizard/dropwizard`, `javalin/javalin`
- An earlier attempted rule ("top-starred repositories per language, with keyword exclusions") produced a pool that was not representative of application code and was **not used**.
- Extraction output for the expanded K = 20 panel is written to `results/experiment-b/extraction-v2-panel20/`
  (post-cap labeling set) with the uncapped audit trail at `extraction-v2-panel20-precap/`.

## D6 — Max-share cap applied to K = 20 extraction (pre-labeling)

- Pre-cap pool: **1,863** distinct candidates (`extraction-v2-panel20-precap/`).
- Pre-cap `js-ghost` share was **33.9%** (631 / 1,863), violating `power-analysis.md` §4.3 (`max_k m_k / N <= 0.25`).
- Fix: `apply-max-share-cap.mjs` (seed `20261211`) iteratively applied stratified CWE-proportional
  downsampling until every repository share ≤ 0.25:
  - `js-ghost`: 631 → 406 (sampling weight \(631/406\))
  - `ts-strapi`: 420 → 406 (sampling weight \(420/406\))
- Post-cap pool: **1,624** distinct candidates; `meetsMinFindingsTarget: true`; max share = 0.250.
- Sampling log, weights, and content hashes are recorded in
  `extraction-v2-panel20/extraction-manifest.json`. Reviewer packets were regenerated from the
  post-cap set only. No labels have been assigned.

## Not changed

- `manifest.json` v1 pins, exclusion globs, thresholds, and the labeling rubric are unchanged.
- The statistical plan in `power-analysis.md` still assumes K=10 and must be updated before any
  expansion is labeled.
