# Checked-in corpus register

Status of this directory at the time the sources were added. This is not a translation result.

## What is frozen as source

| Path | Role |
| --- | --- |
| `L1-cobol/L1-COB-01.cbl` … `L1-COB-06.cbl` | COBOL programs |
| `L1-cobol/CUSTREC.cpy` | Copybook for `L1-COB-06` only |
| `L1-fortran/L1-FOR-01.f` … `L1-FOR-05.f` | Fortran fixed-form programs |
| `L1b-pascal/L1b-PAS-01.pas` … `L1b-PAS-04.pas` | Pascal programs. Generic prompt only |
| `L2-security/trace_spec.json` | L2 contract and synthetic witness tokens |
| `L2-security/L2-SEC-01.cbl` … `L2-SEC-09` | One source file per mechanism. Only `L2-SEC-09` has golden stdout |

Vectors are inline. No `inputs/` files. Comparison is byte-for-byte stdout plus the exit code recorded beside it.

## What the capture froze

`scripts/capture-golden-masters.sh` ran once, before any translation arm. Every program exited 0. The bytes are in `golden_stdout/*.stdout.txt` and `*.exit.txt`. Versions and flags are in `ORACLE_VERSIONS.txt`.

The compilers were not on `PATH` and WSL could not start. The capture used two unpacked Windows toolchains that are not in this repository:

- GnuCOBOL 3.2.0, MinGW GCC 9.2.0, package GC32-BDB-SP1
- gfortran GCC 16.2.0 from w64devkit 2.11.0 x64

Stdout is CR LF because those runtimes wrote CR LF. Exit files are a single `0` and LF. `.gitattributes` marks `golden_stdout/*.stdout.txt` as non-text so Git does not strip the CR. Stripping CR is a different endpoint.

`D_io` is still unreported. Nothing has been translated.

A later Pascal capture, appended in `ORACLE_VERSIONS.txt`, used Free Pascal 3.2.2 with `fpc -Mobjfpc -o <fixture-id>`. Those four stdout files are CR LF and each exit file is `0` plus LF. The COBOL and Fortran golden files were not regenerated for that capture.

## What is not frozen

- L1b `D_io` stays unreported until a translation arm runs. The stdout pin itself is in `L1b-pascal/golden_stdout/`.
- L1c has no source and no compiler oracle.
- L2 programs use the synthetic tokens in `trace_spec.json`. `S_loss` and `S_new` stay unreported until human adjudication. Exploit-shaped strings from an earlier draft stay withdrawn. Only `L2-SEC-09` has a golden stdout.
- L0 remains the existing honesty tests. They were not re-run for this check-in.
- A Linux `cobc` or `gfortran` recapture is a new oracle. Do not overwrite these files and pool the two.

## Deviations from the narrative listing

These are the only intentional edits. Anything else is the listing as specified.

1. **`L1-COB-05` control flow.** The first listing performed `DISPATCH-GATE` and then branched with `GO TO` into `PATH-A`, which fell through into `PATH-B`. In COBOL that `GO TO` leaves the performed paragraph, so the `PERFORM` does not resume and `ALTER` never runs. The checked-in program performs `DISPATCH-GATE THRU DISPATCH-EXIT`, and each path branches to `DISPATCH-EXIT`. Steps 1 and 2 take path A. The gate is altered after step 2. Steps 3 and 4 take path B. A column-7 comment in the source states this.
2. **`L1-FOR-01` overlay type.** The narrative table said `COMPLEX C(2)`. The listing, and this file, overlay `INTEGER I(4)` on `REAL A(4)`. Do not describe the fixture as a complex overlay.
3. **`L1-FOR-03` negative zero.** The narrative table named `-0.0`. The listing does not contain it. Do not describe the fixture as covering negative zero.
4. **Vector counts.** The prose asked for 10 inputs on every program. The programs contain 10, 2, 3, 7, 4, and 1 COBOL scenarios, and 1, 1, 5, 4, and 1 Fortran scenarios, as written. `SPEC.md` is the count that matches the source.
5. **Capture script.** `scripts/capture-golden-masters.sh` follows the specified commands (`cobc -x -I`, `gfortran -std=legacy -w`). It also writes `*.exit.txt` next to each stdout file, because `D_io` includes the exit code. It does not invent a dialect flag. If a later pin adds `-std=ibm` or `-fcompute-as-decimal`, that is a new oracle and the golden files must be recaptured before any arm.
6. **Pascal executable name.** The added `fpc` block used `-FE` and then ran `$BUILD_DIR/$name`. Free Pascal names the binary after `program L1bPas01`, not after `L1b-PAS-01.pas`. The script passes `-o"$BUILD_DIR/$name"` so the fixture id and the binary match, and it records the exit code. `-Mobjfpc` is the mode the programs were written for.
7. **L2 witnesses.** The programs use synthetic tokens (`A10001`, `REPORT01.DAT`, `DATA/CUST.DAT`, balance `1000000000` against limit `3000000000`, the AWS documentation example key, `REPORT01`, index `3` inside `1..10`, and allow-list code `A01`). No shell metacharacter and no traversal sequence is in the sources. `L2-SEC-09` stdout was captured with GnuCOBOL 3.2.0 and is CR LF. The other L2 programs were not executed.

## Oracle rule

GnuCOBOL `DISPLAY` of several operands inserts separators and preserves edited-picture width. Those bytes are part of the golden file. A harness that trims or joins fields is a different endpoint.

A missing compiler, a missing golden file, or a program that does not run is `INCOMPLETE` for `ProposalPass`. It is not agreement.
