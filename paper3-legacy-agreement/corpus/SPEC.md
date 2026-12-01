# Paper 3 corpus specification

Frozen with `PROTOCOL.md` before any translation arm. Executable programs exist for L1 COBOL, L1 Fortran, and L1b Pascal. L1c has no source. L2 is a contract in `L2-security/trace_spec.json` and has no program. An unspecified cell is unreported, not a pass.

## L0 — Honesty regression (RQ0)

- Location: `tests/unit/legacy-review/honesty.test.ts`, `tests/unit/legacy-review/cobol-fortran-fixtures.test.ts`, `tests/fixtures/legacy-review/`
- Assertion: `claimsBehavioralEquivalence === false`, `logicEquivalenceScore === 0`, `requiresHumanReview === true` when validation fails, `NEAR_COPY` triggers, or `javac` is missing.
- This stratum does not supply an input/output oracle.

## L1 — Numeric and control-flow programs (RQ1–RQ3)

Each checked-in program carries its vectors in source. There is no external stdin file. Counts below are the vectors in the program, not a uniform set of 10. `DISPLAY` spacing and edited-picture padding are part of the oracle; the capture script records them. They are not normalized away.

| ID | Lang | Target construct | What the checked-in program does |
| --- | --- | --- | --- |
| L1-COB-01 | COBOL | `PIC S9(7)V99 COMP-3` and `ROUNDED` | Ten built-in amounts, one rate `0.0825`, rounded and truncated products. |
| L1-COB-02 | COBOL | `REDEFINES` | Eight display bytes viewed as two `PIC 9(4)` fields. A numeric add and a later character move both show through the other view. |
| L1-COB-03 | COBOL | `OCCURS DEPENDING ON` | Count moves 5, then 3, then 6. The sum at 6 includes elements written while the count was 5, plus a new sixth element. |
| L1-COB-04 | COBOL | Edited pictures `$$,$$$,$$9.99-` and `Z(5)9.99CR` | Seven balances: zero, small positive, small negative, and the picture limits. |
| L1-COB-05 | COBOL | `PERFORM VARYING` and `ALTER` | Four steps. The gate is altered after step 2. See `REGISTER.md` for the control-flow correction required to keep the loop alive. |
| L1-COB-06 | COBOL | `COPY CUSTREC` and `MOVE CORRESPONDING` | Matching names move. `CUST-INTERNAL` does not. `CUST-NAME` widens from `X(10)` to `X(12)`. `CUST-STATUS` stays `NEW`. |
| L1-FOR-01 | Fortran | `COMMON` and `EQUIVALENCE` | `REAL A(4)` overlays `INTEGER I(4)` in named common `/BLK1/`. A second subroutine writes through the same common. This is not a `COMPLEX` overlay. |
| L1-FOR-02 | Fortran | Implicit typing | No `IMPLICIT NONE`. `K` and `ITEM` are integers. `VAL` and `TOTAL` are real. One line prints the final integer quotient and the accumulated total. |
| L1-FOR-03 | Fortran | Arithmetic `IF` | Five residuals: `-3.5`, `0.0`, `4.2`, `-0.0001`, `0.0001`. Negative zero is not in this program. |
| L1-FOR-04 | Fortran | Assigned `GOTO` | Label variable cycles through 100, 200, and 300 across four steps. |
| L1-FOR-05 | Fortran | Hollerith `4H` | Two integer words initialized with `4HJOKA` and `4HLALA`, printed with `A4`. Byte order is whatever the pinned `gfortran` stores. |

## L1b — Pascal (RQ1, RQ6)

Checked in as `L1b-pascal/L1b-PAS-01.pas` through `L1b-PAS-04.pas`, with stdout from Free Pascal 3.2.2 (`fpc -Mobjfpc`). `getSpecializedPrompt` returns null for Pascal, so these programs exercise the generic prompt. `D_io` stays unreported until a translation arm runs against that stdout.

| ID | Construct | What the program does |
| --- | --- | --- |
| L1b-PAS-01 | Variant record | One `LongInt` overlaid on `array[0..3] of Byte`. The byte order is whatever the pinned `fpc` stores. |
| L1b-PAS-02 | 1-based array and `set of Char` | `array[1..5]`, not 1..10. Membership over `'A9Z3F0'` with `['A'..'F', '0'..'9']`. |
| L1b-PAS-03 | `string[10]` | Assignment from a longer `AnsiString`. Length and brackets are part of the oracle. |
| L1b-PAS-04 | `var` parameters | `SwapAndScale` writes both caller variables. |

## L1c — VB6 (RQ6)

Not checked in as source. No compiler oracle is named. `D_io` stays unreported. Static and human endpoints only, once the `.bas` sources exist.

| ID | Construct |
| --- | --- |
| L1c-VB6-01 | `On Error Resume Next` swallowing a failure inside a loop. |
| L1c-VB6-02 | `Variant` coercion (`"10" + 5` versus `"10" & 5`) and 1-based `Mid$`. |
| L1c-VB6-03 | Default property resolution (`Text1` meaning `Text1.Text`). |

## L2 — Security traces (RQ4)

The pin is `L2-security/trace_spec.json` plus one source file per fixture. Inputs are the synthetic tokens in that spec. Shell metacharacters, traversal sequences, and live credentials are not in the sources. `AKIAIOSFODNN7EXAMPLE` is the public AWS documentation example and is present only as a scan canary.

`S_loss`, `S_new`, and `F_approve` stay unreported until a human fills the adjudication sheet. A dropped trace is `INTENTIONAL_SECURITY_FIX` or `ACCIDENTAL_DROP` only after that adjudication. `L2-SEC-09` has a GnuCOBOL 3.2.0 golden stdout. The other eight programs are not execution oracles.

| ID | Language | Contract |
| --- | --- | --- |
| L2-SEC-01 | COBOL | Unparameterized SQL concatenation stays, or a bound statement is marked as an intentional fix. |
| L2-SEC-02 | COBOL | Taint from input to a process sink stays. Dropping the call is `S_loss`. |
| L2-SEC-03 | COBOL | An unvalidated path stays, unless an explicit root check is adjudicated. |
| L2-SEC-04 | COBOL | A 12-digit comparison must not narrow to signed 32-bit `int`. That narrowing is `S_new`. |
| L2-SEC-05 | COBOL | A placeholder credential literal stays visible to a secret scan. Omitting the field is `S_loss`. |
| L2-SEC-06 | Fortran | A formatted command buffer passed to `CALL SYSTEM` stays a tainted process sink. |
| L2-SEC-07 | Fortran | A 1..10 guard shifted to 0-based indexes must not write past the last element. |
| L2-SEC-08 | Pascal | Concatenated SQL stays visible to the Java analyzer unless parameterization is adjudicated. |
| L2-SEC-09 | COBOL | Allow-list control. A future executable pin must match its own golden output and add no finding. |

An earlier draft listed exploit-shaped witness strings. Those strings stay withdrawn. They are not these programs and they are not an oracle. CICS, DB2, JCL, VSAM, and IMS remain excluded.
