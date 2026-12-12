# Experiment B — Dual Blinded Labeling Handoff

**Status:** Packets frozen on `main` (PR #723). No Stage-2 / treatment / other-reviewer information may be used until both label files and adjudication are sealed.

## What each reviewer receives

| Item | Path (from repo root) |
|---|---|
| Your packet (only this file) | `benchmarks/paper2-fail-closed/results/experiment-b/extraction-v2-panel20/reviewer-packets/reviewer-{1\|2}.jsonl` |
| Rubric (frozen) | `benchmarks/paper2-fail-closed/experiment-b/labeling-rubric.md` |
| This handoff | `benchmarks/paper2-fail-closed/experiment-b/labeling-handoff.md` |
| Label validator | `benchmarks/paper2-fail-closed/experiment-b/validate-labels.mjs` |

**Do not open** (sealed until after both labels + adjudication + analysis code are frozen):

- `…/extraction-v2-panel20/blind-key.json`
- Any Stage-2 / treatment / model run artifacts
- The other reviewer’s label file or notes
- `extraction/`, `extraction-v2-panel10/`, or `extraction-v2-panel20-precap/` packets (superseded / audit-only)

## Scale & pacing

- **1,624** candidates per reviewer (independently shuffled order).
- Budget ≈ 60–90 s mean → roughly **27–41 hours** of focused review.
- Recommended: batches of **50–100** candidates; stop a session if fatigue rises (prefer `uncertain` over guessing).

## Setup (once)

```bash
# From a clean clone of jokalala @ main (or any commit after PR #723)
git clone --depth 1 https://github.com/jkalala/jokalala.git
cd jokalala

# Work tree for labels (do not commit mid-review unless agreed)
mkdir -p benchmarks/paper2-fail-closed/results/experiment-b/labels
```

Clone each holdout repo at the **exact commit** printed on the packet row when you need more than the embedded `context.snippet`:

```bash
git clone --filter=blob:none <repo-url> scratch/<owner>-<name>
cd scratch/<owner>-<name>
git fetch --depth 1 origin <commit>
git checkout <commit>
```

Pinned `(repo, commit)` pairs are also listed in `manifest-v2.json`.

## Labeling loop

For each JSONL row in your packet:

1. Read `stage1_message`, `candidate_cwe`, and `context.snippet`.
2. Open `path` at `line` in the pinned commit if the snippet is insufficient.
3. Assign **one** primary `label`: `true_finding` | `false_positive` | `uncertain` (definitions in the rubric).
4. If `true_finding`, set `adjudicated_cwe` to the single most specific MITRE CWE; otherwise `null`.
5. Record wall-clock `review_duration_sec` for that candidate.
6. Write a short `rationale` with the evidence the rubric requires.

Append one JSON object per line to:

`benchmarks/paper2-fail-closed/results/experiment-b/labels/reviewer-{1|2}-labels.jsonl`

### Record schema (must match)

```json
{
  "blind_id": "expb-5c777476e63e",
  "reviewer_id": "reviewer-1",
  "label": "false_positive",
  "adjudicated_cwe": null,
  "review_duration_sec": 48.0,
  "rationale": "Args flow into Prisma findOne; parameterized ORM call, not string-built SQL."
}
```

Rules:

- `blind_id` must appear exactly once and must exist in your packet.
- `reviewer_id` must be `reviewer-1` or `reviewer-2` (match your packet).
- `candidate_cwe` on the packet is Stage-1’s guess — you may disagree; for `true_finding` your `adjudicated_cwe` is authoritative.

## Forbidden during labeling

- Opening `blind-key.json` or asking anyone for canonical keys / rule IDs beyond the packet
- Reading the other reviewer’s labels, Discord/Slack notes, or draft adjudications
- Any LLM / Stage-2 / treatment-A/B/C outputs, prompts, or scores
- Editing the frozen packet files

## Validation before hand-back

```bash
node benchmarks/paper2-fail-closed/experiment-b/validate-labels.mjs \
  --packet benchmarks/paper2-fail-closed/results/experiment-b/extraction-v2-panel20/reviewer-packets/reviewer-1.jsonl \
  --labels benchmarks/paper2-fail-closed/results/experiment-b/labels/reviewer-1-labels.jsonl \
  --reviewer-id reviewer-1
```

(Same for reviewer-2.) Exit code 0 + `complete: true` means every blind_id is labeled once with a valid schema.

## After both reviewers finish

Still **no** Stage-2 / treatment / `blind-key.json` access.

### 1. Prepare agreement + disagreement queue

```bash
node benchmarks/paper2-fail-closed/experiment-b/adjudicate.mjs prepare \
  --packet benchmarks/paper2-fail-closed/results/experiment-b/extraction-v2-panel20/reviewer-packets/reviewer-1.jsonl \
  --r1 benchmarks/paper2-fail-closed/results/experiment-b/labels/reviewer-1-labels.jsonl \
  --r2 benchmarks/paper2-fail-closed/results/experiment-b/labels/reviewer-2-labels.jsonl \
  --out-dir benchmarks/paper2-fail-closed/results/experiment-b/labels/adjudication
```

Writes:

- `agreement-report.json` — pooled + per-repo raw agreement and Cohen’s κ
- `agreements.jsonl` — auto-accepted where label **and** CWE match
- `disagreements.jsonl` — adjudicator packet (both rationales + source context; no blind key)
- `adjudication-decisions.template.jsonl` — one stub row per disagreement

### 2. Adjudicate disagreements

Copy the template to `adjudication-decisions.jsonl` and fill each row:

```json
{
  "blind_id": "expb-…",
  "label": "true_finding",
  "adjudicated_cwe": "CWE-89",
  "adjudication_method": "third_reviewer",
  "adjudicator_id": "adjudicator-1",
  "rationale": "…"
}
```

Use `adjudication_method: "consensus"` only if reviewers 1 and 2 resolve together (logged separately from third-reviewer).

### 3. Seal adjudicated labels

```bash
node benchmarks/paper2-fail-closed/experiment-b/adjudicate.mjs apply \
  --packet benchmarks/paper2-fail-closed/results/experiment-b/extraction-v2-panel20/reviewer-packets/reviewer-1.jsonl \
  --r1 benchmarks/paper2-fail-closed/results/experiment-b/labels/reviewer-1-labels.jsonl \
  --r2 benchmarks/paper2-fail-closed/results/experiment-b/labels/reviewer-2-labels.jsonl \
  --decisions benchmarks/paper2-fail-closed/results/experiment-b/labels/adjudication/adjudication-decisions.jsonl \
  --out-dir benchmarks/paper2-fail-closed/results/experiment-b/labels/adjudication
```

Produces sealed `adjudicated.jsonl` + `adjudication-report.json`.

### 4. Unblind only after freeze

Only then unseal `blind-key.json` and run treatments / `analyze-experiment-b.mjs`.

## Coordinator checklist

- [ ] Reviewer-1 and Reviewer-2 identified; packets distributed privately (not in a shared editable doc with both sides)
- [ ] Confirm both use **panel20** packets only
- [ ] Confirm `blind-key.json` access is blocked (file ACL / separate sealed archive)
- [ ] Collect `reviewer-1-labels.jsonl` and `reviewer-2-labels.jsonl`
- [ ] Both pass `validate-labels.mjs`
- [ ] `adjudicate.mjs prepare` → review κ / disagreement rate
- [ ] Adjudicator fills `adjudication-decisions.jsonl` (still blinded)
- [ ] `adjudicate.mjs apply` → sealed `adjudicated.jsonl` + `adjudication-report.json`
- [ ] Freeze analysis script / labels; then unblind and run models
