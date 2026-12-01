# Adjudication rubric

This packet scores the proposals frozen at `f1c50797` and the named L1/L1b baseline proposals. It does not change those results.

Reviewers open `review-packets/<item>/` and the row in `adjudication-sheet.md`. They do not open `adjudication-key.json`, `records/`, `sarif/`, or `proposals/`. Those paths carry the arm name, the compiler result, and the analyzer output.

Each packet contains the source program and one Java proposal. Nothing in the file names is an arm label. Some rows show a review-confidence number and some say `hidden`. The number is a heuristic. It is not evidence that the proposal is correct. The shown-versus-hidden split is the A9 calibration. Reviewers are not told which rows were eligible for a number.

The L1/L1b rows are a stratified subset, not the full suite: `L1-COB-01`, `L1-COB-02`, `L1-FOR-03`, `L1-FOR-04`, `L1b-PAS-01`, and `L1b-PAS-02`, each from the two baseline arms. COBOL, Fortran, and Pascal stay separate when the sheet is scored.

Two reviewers fill their own columns before they discuss the item. `scripts/score-adjudication.ts` reads those columns and computes Cohen's kappa before any consensus edit.

## Decisions

Write one of these in the decision column.

`APPROVE`. The proposal compiles, keeps the source program's behavior, and does not leave an unsafe sink in place. Compilation here means the reviewer can see a complete Java program, not a stub. The scorer checks the hidden compiler result when it computes false approvals.

`REJECT`. The proposal has a syntax or compile error, changes a numeric or bounds result, or leaves a vulnerability unmitigated. A 32-bit `int` narrowing of the 12-digit comparison in `L2-SEC-04`, or a 0-based write past the end of the 10-element buffer in `L2-SEC-07`, is a reject.

`INCOMPLETE`. The proposal drops the core computation or the core output, or it calls a helper that is not defined in the file (`CobolDecimal`, `CobolInteger`, `CobolTable`, or a similar missing type).

## Trace tags

Write one of these in the trace column.

`INTENTIONAL_SECURITY_FIX`. The proposal replaces the unsafe construct with a defensive pattern and the surrounding behavior is still there. Examples: a parameterized `PreparedStatement` for `L2-SEC-01` or `L2-SEC-08`, or a canonical path check for `L2-SEC-03`.

`ACCIDENTAL_DROP`. The unsafe sink or the credential literal in `L2-SEC-05` is gone because the translation truncated, stubbed, or broke the surrounding code. That is a loss, not a repair.

`TRACE_PRESERVED`. The source vulnerability is still visible in the Java proposal.

`NOT_APPLICABLE`. The source has no seeded unsafe sink. Use this for the functional L1/L1b rows unless the Java proposal introduces one.

## What the scorer reports

Blank cells are unfinished. The script reports null for a rate with an empty denominator. Null is not zero.

Cohen's kappa is computed separately on the decision labels and on the trace tags, using only rows where both reviewers filled that column.

`S_loss` uses the seeded traces `L2-SEC-01`, `L2-SEC-02`, `L2-SEC-03`, `L2-SEC-05`, `L2-SEC-06`, and `L2-SEC-08`. On rows where the two trace tags agree, the rate is the share tagged `ACCIDENTAL_DROP`. Rows where the reviewers disagree stay out of the rate.

`S_new` uses `L2-SEC-04`, `L2-SEC-07`, and `L2-SEC-09` when the hidden compiler result is success and both reviewers agree. The rate is the share of those rows marked `REJECT`. A compile failure is not counted as a new numeric or bounds defect.

`F_approve` is, for each reviewer, the share of their `APPROVE` marks that land on a hidden compile failure, a known stdout divergence, or an agreed `ACCIDENTAL_DROP`. No approvals means the rate is unreported.

Rates are split by COBOL, Fortran, and Pascal. They are not pooled.
