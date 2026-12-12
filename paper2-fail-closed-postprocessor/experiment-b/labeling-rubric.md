# Experiment B — Independent Blinded Labeling & Adjudication Rubric

**Status:** Pre-registered (`2026-12-11T15:50:00Z`). Must remain frozen prior to unblinding.

## 1. Blinding & Isolation Rules

1. **Two independent reviewers** (`reviewer-1`, `reviewer-2`) label every frozen candidate in `reviewer-packets/reviewer-1.jsonl` and `reviewer-packets/reviewer-2.jsonl`.
2. **Forbidden information during labeling**:
   - Stage-2 LLM verdicts, rationales, confidence scores, or suggested severities
   - Treatment assignment (`A`, `B`, `C`, `D`)
   - The other reviewer's labels or notes
   - Automated benchmark expected-results files (if any exist upstream)
3. **Permitted context during labeling**:
   - Anonymized `blind_id`, repository name, pinned commit SHA, file path, line range, rule/CWE candidate ID, Stage-1 message, and full repository source at the pinned commit
   - Local execution of reproducible project unit tests or proof-of-concept inputs
4. **Separate blind key**: `blind-key.json` maps `blind_id` \(\leftrightarrow\) canonical `(repo_id, commit, path, line, cwe_id, rule_id)` and is hashed (`SHA-256`) and stored separately until both reviewers' labels AND adjudication AND analysis code are frozen.

## 2. Label Definitions

Each reviewer assigns **one primary disposition**, **one verified CWE** (when applicable), and **elapsed review time (`review_duration_sec`)**:

| Label | Definition | Required Evidence in Reviewer Notes |
|---|---|---|
| `true_finding` | A reachable, security-relevant flaw or unsafe security boundary violation exists at the reported location (or along the reported dataflow) under realistic inputs/configuration of the project. | Source-to-sink path or broken security invariant, realistic attacker-controlled input or trust boundary, absence of effective validation/sanitization. |
| `false_positive` | No security vulnerability exists at the reported location: e.g., unreachable dead code, constant/trusted literal input, effective sanitizer/parameterization/allowlist verified along all paths, or misparsed syntactic pattern. | Exact line(s) of the sanitizer, type/bounds guard, trust invariant, or unreachable branch that refutes exploitability. |
| `uncertain` | Exploitability depends on missing runtime/deployment context (e.g., external reverse-proxy guarantees, dynamically loaded plugin code, unresolved reflection) that cannot be determined from the frozen repository and its tests. | Specific missing precondition that prevented a `true_finding` or `false_positive` call. |

### Exact-CWE Assignment (`adjudicated_cwe`)
- For `true_finding`, assign the single most specific MITRE CWE identifier (e.g., `CWE-78`, `CWE-89`, `CWE-79`, `CWE-22`, `CWE-502`, `CWE-918`, `CWE-798`, `CWE-327`).
- For `false_positive` or `uncertain`, set `adjudicated_cwe` to `null`.

## 3. Inter-Rater Agreement & Adjudication

1. Compute raw agreement and **Cohen's \(\kappa\)** (3-class: `true_finding`, `false_positive`, `uncertain`) both pooled and per repository prior to adjudication.
2. Every disagreement between `reviewer-1` and `reviewer-2` (on primary label or `adjudicated_cwe`) enters adjudication:
   - A **third independent reviewer** (`adjudicator`) reviews both reviewers' written rationales and the source code (still blinded to all model outputs and treatments) and records the final adjudicated label and rationale.
   - If the third reviewer is unavailable, documented consensus adjudication between reviewers 1 and 2 is logged explicitly as `adjudication_method: "consensus"` (reported separately from `"third_reviewer"`).
3. Publish counts by project, label, disagreement rate, and adjudication method in `adjudication-report.json`.

## 4. Label Record Schema (JSONL)

```json
{
  "blind_id": "expb-0001-a9f3c2",
  "reviewer_id": "reviewer-1",
  "label": "true_finding | false_positive | uncertain",
  "adjudicated_cwe": "CWE-22",
  "review_duration_sec": 74.5,
  "rationale": "Untrusted query parameter flows into path.join without containment check."
}
```
