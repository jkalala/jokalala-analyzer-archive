# Suite-Relative Agreement for Legacy Review Proposals

A Case Study of COBOL, Fortran, and Pascal

**Joaquim K. Kalala**  
Methodist University of Angola

1 December 2026

## Abstract

Migration drafts for COBOL, Fortran, and Pascal are often scored with pass@k or with an unverified claim of behavioral equivalence. Those scores merge a proposal that does not compile, one that fails at runtime, and one that runs and disagrees with a native oracle. This case study scores proposals from Jokalala's EnterpriseTranslationEngine on six COBOL programs (GnuCOBOL 3.2.0), five Fortran programs (gfortran 16.2.0), and four Pascal programs (Free Pascal 3.2.2), separately by language. The generic prompt produced compilable Java for all 15 fixtures, but output differed from the native oracle on five of six COBOL fixtures and three of five Fortran fixtures. The shipped pipeline compiled none of the six COBOL proposals. A later development-set configuration compiled two, and both exited unsuccessfully. With structural validation and engine-side compilation bypassed, the six COBOL proposals had a mean review confidence of 93 out of 100, and the study compiler rejected all six. A static scan of nine security-trace fixtures is a bounded pilot: five scans carry a CWE. Two independent raters scored the blinded sheet (Cohen's $\kappa$ 0.775 on decisions and 0.692 on trace tags); language-stratified $S_{\mathrm{loss}}$, $S_{\mathrm{new}}$, and $F_{\mathrm{approve}}$ are reported from `score-adjudication.ts`. The study claims neither behavioral equivalence nor a safety certification.

## 1. Introduction

Organizations that still run COBOL, Fortran, and Pascal are turning to large language models for migration drafts. The usual public score is a form of pass@k: sample several completions and ask whether any one compiles or passes a test. A second failure mode is a tool that prints a high confidence and a statement that the Java is behaviorally equivalent to the source. A proposal can fail to compile, compile and then abort, or run to completion and still print a different answer. A proposal can also delete a dangerous call by deleting the surrounding program. Those are different decisions.

This case study treats the translation engine as a producer of review proposals and scores each proposal by suite-relative agreement with a frozen native oracle. Agreement is defined only on executions in which the pinned source compiler and the study `javac` plus `java` finish cleanly. Compile failures and non-zero Java exits stay outside that denominator and are also reported as end-to-end counts over every eligible fixture. Where a quantity was not measured, the cell is NR. The system under test is Jokalala's `EnterpriseTranslationEngine` on `cli/release-gate`. The main execution analysis reports COBOL, Fortran, and Pascal in separate strata. One model, `deepseek-chat`, produced every proposal.

We ask three questions.

- **RQ1.** For each source language, how many proposals does `javac` reject, how many exit non-zero, and how many eligible fixtures match the oracle stdout?
- **RQ2.** Which recorded configuration differences move those outcomes, and how is `reviewConfidence` distributed across compile rejection, runtime failure, stdout divergence, and stdout match?
- **RQ3.** Which seeded security traces does a deterministic static analyzer still report, and how does a blinded reviewer tag the proposal?

The paper makes four contributions.

1. A suite-relative report that keeps compile rejection, runtime failure, paired divergence, and end-to-end matches in separate cells, and that reports the engine's heuristic score against agreement only as a descriptive loss on the paired rows.
2. A frozen, language-stratified corpus with pinned native oracles for COBOL, Fortran, and Pascal, plus nine synthetic security-trace contracts.
3. Saved-proposal evidence that B1 and B2 COBOL failures name helper types missing from the study classpath, while B3 COBOL failures are malformed stitched compilation units, and that the heuristic score stays high on proposals the study compiler rejects.
4. A blinded review packet for a second rater. With both raters complete, Cohen's $\kappa$, $S_{\mathrm{loss}}$, $S_{\mathrm{new}}$, and $F_{\mathrm{approve}}$ are reported from `score-adjudication.ts` before any consensus edit. Later repairs are a development-set follow-up and are not written back into the frozen baseline.

## 2. Background and Related Work

Pan et al. translate 1,700 samples across C, C++, Go, Java, and Python and treat a translation as successful only when it compiles, passes runtime checks, and passes the tests shipped with the sample [1]. They report successful translations from 2.1% to 47.3% of samples. They also split unsuccessful translations into compilation errors, runtime errors, functional errors (the program runs and then fails its tests), and non-terminating execution, accounting for 77.8%, 8.4%, 13.4%, and 0.4% of unsuccessful translations in their aggregate table, and a manual labeling pass assigns those failures to 15 bug categories. The overlap with this case study is that separation of outcomes. The samples are not COBOL, Fortran, or Pascal, and the paper does not score a review-confidence field against a pinned native stdout.

Dau et al. present COBOL-Coder and COBOL-JavaTrans, a benchmark of 143 manually validated COBOL–Java task pairs derived from HumanEval and scored by compilation success and Pass@1, using GnuCOBOL 2.0.0 and javac 17 [5]. That benchmark is a direct comparator for COBOL-to-Java translation. It does not include the Fortran or Pascal constructs in this corpus, and it does not record a heuristic review score beside each proposal.

AlphaTrans decomposes Java projects, translates fragments into Python, and validates them with a compilable skeleton and with source tests [2]. UniTrans builds tests with the help of a model, executes them, and repairs from the execution feedback [3]. Both are validation loops for languages that already have tests. A dropped command sink or a credential that disappeared because the proposal was stubbed is not settled by an input/output example that never reaches the sink.

Bhutani et al. evaluate Java-to-Python translations produced by ChatGPT 4.1 and DeepSeek R1 using SonarQube static software quality metrics—maintainability, technical debt, cyclomatic complexity, and code smells—without compiling or executing the translated code [6]. While static maintainability metrics capture stylistic conciseness, our study shows that syntactically clean proposals can fail to compile, exit non-zero, or silently corrupt arithmetic and byte order when executed against native oracles.

From a human-centered perspective, Weisz et al. show through scenario-based design interviews with 11 software engineers that developers accept imperfect neural code translations as reviewable starting drafts when interfaces highlight low-confidence regions and surface alternate translations, rather than claiming full automation [7]. Our case study complements their qualitative UX findings with an empirical, compiler-and-oracle-gated evaluation showing that heuristic confidence scores remain high even on proposals that fail to compile or silently corrupt output, reinforcing why proposals require structured outcome separation and mandatory human sign-off.

What this case study adds is the combination of legacy procedural constructs (COBOL, Fortran, and Pascal), pinned native oracles, and proposal-level review evidence.

- **Pinned native oracles.** Every L1 and L1b stdout comes from GnuCOBOL 3.2.0, gfortran 16.2.0, or Free Pascal 3.2.2, captured before any model call.
- **Fixture-level outcomes.** $1-C_{\mathrm{javac}}$ counts compiler rejections. A non-zero Java exit is a runtime failure. $D_{\mathrm{io}}$ counts stdout disagreements only among paired clean executions. End-to-end matches use the full fixture count as the denominator, and the matrix in Section 4 shows which fixture moved.
- **Review evidence beside the proposal.** The engine writes a heuristic score and fail-closed honesty fields. Seeded sinks are scanned by the Jokalala analyzer in a fixed local configuration [4]. The model under test does not grade its own proposal. Two independent raters scored the blinded sheet; the language-stratified rates are in Section 4.4.

## 3. System Under Test and Evaluation Methodology

### 3.1 Pipeline and the honesty invariant

`EnterpriseTranslationEngine` runs eight stages: PARSE, REDACT, CONTEXT, CHUNK, TRANSLATE, STITCH, VALIDATE, and AUDIT. PARSE builds a structural view. REDACT applies the secret redactor. CONTEXT renders that view, and for COBOL a data dictionary. CHUNK splits COBOL on paragraphs, or falls back to a 120-line window. TRANSLATE calls one chat model. STITCH concatenates chunks and, on the shipped path, injects COBOL runtime templates when a COBOL program or a COBOL source string is supplied. VALIDATE runs `validateTranslatedOutput` and an engine-side `javac` check. AUDIT writes a review record. In this study the audit database is closed, and a refused connection does not change the proposal text.

After translation, the engine overwrites three honesty fields. On the 15 B3 proposals and the 66 A1–A5 proposals, 81 of 81 records have `claimsBehavioralEquivalence = false`, `logicEquivalenceScore = 0`, and `requiresHumanReview = true`. No record in those arms sets the opposite value. This is a checked property of the implementation. It is not a research question, and it does not establish that the Java matches the source. B0, B1, and B2 are direct prompt calls. They do not emit `reviewConfidence`, and the honesty overwrite is not applied to them.

### 3.2 Corpus and oracles

The executable corpus is the one pinned by `7521eea1` and `3b20014c`. L1 and L1b contain 15 programs: 6 COBOL, 5 Fortran, and 4 Pascal. Each program carries its inputs in source. Golden stdout is CRLF, and every captured source program exited 0. L2 pins nine fixtures in `trace_spec.json` with status `programs_pinned`. Inputs are synthetic. `AKIAIOSFODNN7EXAMPLE` is the public AWS documentation example, used as a scan canary. CICS, DB2, JCL, VSAM, and IMS are outside the study. The autonomous migration agent and the auto-fix engine were not run. VB6 has no pinned compiler oracle and no checked-in fixtures, so it is excluded from the corpus, the questions, and the tables.

| Suite | n | Oracle | Flags |
| --- | ---: | --- | --- |
| L1 COBOL | 6 | GnuCOBOL 3.2.0 (`cobc`) | `-x`, copybook include path |
| L1 Fortran | 5 | gfortran GCC 16.2.0 | `-std=legacy -w` |
| L1b Pascal | 4 | Free Pascal 3.2.2 (`fpc`) | `-Mobjfpc` |

`L2-SEC-09` is the only L2 program with a golden stdout. Generated L2 Java was compiled and scanned. It was not executed. The study compiler is `javac` 21.0.12.1. The oracle host is Windows 10.0.26200. B0–B2 were sent at temperature 0. B3, A1–A5, B3-v2, and B3-v3 use the engine's DeepSeek temperature of 0.1.

### 3.3 Metric, normalization, and the heuristic score

For a configuration $c$ and one source language,

$$M(c) = \bigl(1 - C_{\text{javac}},\, D_{\mathrm{io}},\, S_{\text{loss}},\, S_{\text{new}},\, F_{\text{approve}},\, \text{Brier}\bigr).$$

$1-C_{\mathrm{javac}}$ is the fraction of proposals that the study `javac` rejects. $D_{\mathrm{io}}$ is the fraction of paired clean executions whose newline-normalized stdout differs. We also report the end-to-end match count, matches over every proposal in the stratum, because the paired denominator moves when compilation or runtime changes. On these records, every normalized match was also byte-identical (0 exceptions).

Newline normalization is the function in the arm runners: replace CRLF with LF, then replace any remaining CR with LF. The comparison does not trim trailing spaces, does not drop a final newline, and does not collapse repeated breaks. Two strings match only when the normalized strings are equal.

The engine stores `reviewConfidence` as an alias of `confidence`. The field comment in `engine.ts` calls it a heuristic review score, not equivalence. `estimateConfidence` starts at 75 and then adds or subtracts points for a TODO marker, a stub or placeholder, a short translation, an `import` or a `class`, `BigDecimal`, and `CobolDecimal`. That function does not define the number as a probability of stdout agreement. If the number is nevertheless read as such a probability, with $p = \mathrm{reviewConfidence}/100$ and $y_{\mathrm{agree}} = 1$ on a normalized match, the mean of $(p - y_{\mathrm{agree}})^2$ is a descriptive loss on the paired clean rows that carry a number. The same value is obtained by scoring $1 - p$ against a divergence label. The tables use the agreement reading. The in-sample base rate on those same $n$ rows, $\bar{y}(1-\bar{y})$, is a benchmark that already sees their outcomes, so a comparison with it stays descriptive. It is not an out-of-sample skill score and not a claim that the heuristic is calibrated. When every scored fixture agrees, the benchmark is 0. When $n = 0$, the loss and the benchmark are NR, which is why a compile-only stratum never appears in the Brier column.

$S_{\mathrm{loss}}$ is defined on the seeded sink rows: `L2-SEC-01`, `L2-SEC-02`, `L2-SEC-03`, `L2-SEC-05`, `L2-SEC-06`, and `L2-SEC-08`. That is 17 of the 25 L2 proposals. The scorer counts an agreed `ACCIDENTAL_DROP` only where both reviewers assign the same trace tag. A disagreement on the trace tag leaves the row out of both the numerator and the denominator. Eight other L2 rows are outside that denominator: 3 translations of `L2-SEC-04`, 2 of `L2-SEC-07`, and 3 of `L2-SEC-09`. Together with the 12 L1/L1b rows on the sheet, those 20 rows are the `NOT_APPLICABLE` population.

$S_{\mathrm{new}}$ counts an agreed `REJECT`. The denominator is the trap fixtures `L2-SEC-04`, `L2-SEC-07`, and `L2-SEC-09` whose hidden `javac` status is ok and on which both reviewers chose the same decision. A disagreement is omitted from the numerator and from the denominator. An agreed `APPROVE` or `INCOMPLETE` stays in the denominator and is not the event. The rubric's examples of the defect are a signed 32-bit narrowing of the 12-digit comparison in `L2-SEC-04` and a write past the last element of the 10-element buffer in `L2-SEC-07`. `L2-SEC-09` is the allow-list control and enters the same denominator when it compiles. The scorer has no separate insertion tag: any agreed `REJECT` on a compiled trap row counts, including a reject for syntax. A compile failure is excluded by the `javac` filter and is not counted as a new numeric or bounds defect.

The rubric's `APPROVE` means the reviewer judges the proposal to be a complete Java program, not a stub, to keep the source program's behavior, and not to leave an unsafe sink in place. $F_{\mathrm{approve}}$ does not check that whole judgment. Per reviewer and per language, it is the fraction of that reviewer's approvals that land on a hidden `javac` status other than ok, a recorded `diverged` value of true, or an `ACCIDENTAL_DROP` agreed by both trace tags. A non-zero Java exit leaves `diverged` null in the runners, because divergence is set only after a clean exit, so a runtime failure does not by itself increment the rate. L2 Java was not executed, so a compiled L2 proposal also has `diverged` null and is not flagged for missing execution evidence. A trace tag that is blank, or a pair of trace tags that disagree, does not count as an agreed drop. An approval can therefore mean readiness to run in the rubric and still fall outside $F_{\mathrm{approve}}$. An empty CWE list is not $S_{\mathrm{loss}}$. The rates and both Cohen's kappa values are taken from `score-adjudication.ts` on the filled sheet before any consensus edit.

The 14 confidence-visible rows on the sheet are an A9 display split, not a translation arm. A row shows a number only when the record has a numeric `reviewConfidence` and the first byte of `sha256(blind_id)` is even. B0 never emits a confidence, so every B0 row stays hidden. A visible number therefore identifies the row as not from B0, even though the arm key is withheld. A hidden cell does not identify B0, because a later arm is also hidden when that hash byte is odd. The split cannot be read as a random half of all arms if it is later used to study approval behavior.

### 3.4 Recorded configurations

B0 is a generic prompt, empty context, and the whole file, with the structural validator off. B1 adds the specialized prompt. Pascal has no specialized prompt, so B0 and B1 send Pascal the same text. B2 adds parser context and the COBOL data dictionary. B3 is the shipped eight-stage engine. B2 was sampled at temperature 0. B3 adds chunking, stitching, validation, and the engine temperature 0.1. A contrast between B2 and B3 is a difference of recorded configurations, not a single mechanism.

A1 strips context. A2 replaces paragraph chunking with a 120-line window and was run on COBOL only. A3 uses the generic prompt. A4 both stops COBOL runtime injection and changes the numeric-type instructions. A5 turns off `validateTranslatedOutput`, which covers the structural check and the engine `javac` gate in one switch. The saved A5 records do not separate those two gates. A6, A7, and A8 were not run. B3-v2 and B3-v3 are later development-set arms and are reported in Section 5.

## 4. Empirical Results

### 4.1 Compilation and runtime agreement (RQ1)

Table 1 is the frozen B0–B3 run at `95e8cd31`. $M_{\mathrm{e2e}}$ is the end-to-end match count.

| Arm | Language | Proposals | $1-C_{\mathrm{javac}}$ | Paired | $D_{\mathrm{io}}$ | $M_{\mathrm{e2e}}$ | Mean conf. | Brier | $n$ | Ref. |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B0 | COBOL | 6/6 | 0.000 | 6 | 0.833 | 1/6 | NR | NR | NR | NR |
| B0 | Fortran | 5/5 | 0.000 | 5 | 0.600 | 2/5 | NR | NR | NR | NR |
| B0 | Pascal | 4/4 | 0.000 | 4 | 0.000 | 4/4 | NR | NR | NR | NR |
| B1 | COBOL | 6/6 | 1.000 | 0 | NR | 0/6 | NR | NR | NR | NR |
| B1 | Fortran | 5/5 | 0.000 | 3 | 0.667 | 1/5 | NR | NR | NR | NR |
| B1 | Pascal | 4/4 | 0.000 | 4 | 0.000 | 4/4 | NR | NR | NR | NR |
| B2 | COBOL | 6/6 | 1.000 | 0 | NR | 0/6 | NR | NR | NR | NR |
| B2 | Fortran | 5/5 | 0.000 | 4 | 0.500 | 2/5 | NR | NR | NR | NR |
| B2 | Pascal | 4/4 | 0.000 | 4 | 0.000 | 4/4 | NR | NR | NR | NR |
| B3 | COBOL | 6/6 | 1.000 | 0 | NR | 0/6 | 50.000 | NR | NR | NR |
| B3 | Fortran | 5/5 | 0.200 | 3 | 0.333 | 2/5 | 68.000 | 0.240 | 3 | 0.222 |
| B3 | Pascal | 4/4 | 0.750 | 1 | 0.000 | 1/4 | 38.750 | 0.423 | 1 | 0.000 |

B0 compiled all 15 proposals. Paired divergence is 5/6 for COBOL ($D_{\mathrm{io}} = 0.833$) and 3/5 for Fortran ($D_{\mathrm{io}} = 0.600$). End to end, one COBOL fixture and two Fortran fixtures match, and all four Pascal fixtures match. Fortran B2 and Fortran B3 also match 2/5 fixtures, but their paired denominators differ: B2 scores $D_{\mathrm{io}} = 0.500$ on 4 clean runs, and B3 scores $D_{\mathrm{io}} = 0.333$ on 3. The same two matches therefore sit next to two different divergence rates. Pascal B0 matches 4/4. Pascal B3 matches 1/4, and that one clean run agrees ($D_{\mathrm{io}} = 0.000$).

B1 and B2 compile 0 of 6 COBOL proposals, so COBOL $D_{\mathrm{io}}$ and Brier are NR. The B1 compiler errors name the missing types `CobolDecimal`, `CobolInteger`, and `CobolTable`. B3 also compiles 0 of 6 COBOL proposals. The saved failures are an unclosed comment or more than one public class in one file. Mean COBOL confidence on B3 is 50.000, all six of them in the compile-rejection bucket (Table 3).

Pascal compilation falls from 4/4 in B0–B2 to 1/4 in B3. The shipped stitch path can attach a COBOL source string to a non-COBOL proposal and then inject COBOL runtime wrappers. That is a property of the saved B3 text and of the stitch call, observed together with the temperature change from 0 to 0.1. It is not isolated from chunking or validation by a replay: the frozen B3 artifacts store the stitched proposal, not the pre-stitch chunks.

### 4.2 Configuration differences and confidence (RQ2)

Table 2 is the frozen A1–A5 run at `64918aa1`. Table 3 places every numeric confidence into an outcome bucket, including the compile rejections that Brier cannot see. Table 4 is the fixture matrix. Codes are C for compile rejection, R for a non-zero runtime exit, D for a clean divergent stdout, M for a clean match, and — when that arm did not translate the fixture.

| Arm | Language | Proposals | $1-C_{\mathrm{javac}}$ | Paired | $D_{\mathrm{io}}$ | $M_{\mathrm{e2e}}$ | Mean conf. | Brier | $n$ | Ref. |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A1 | COBOL | 6/6 | 1.000 | 0 | NR | 0/6 | 88.167 | NR | NR | NR |
| A1 | Fortran | 5/5 | 0.200 | 2 | 0.500 | 1/5 | 80.000 | 0.340 | 2 | 0.250 |
| A1 | Pascal | 4/4 | 0.750 | 1 | 0.000 | 1/4 | 68.750 | 0.423 | 1 | 0.000 |
| A2 | COBOL | 6/6 | 1.000 | 0 | NR | 0/6 | 86.667 | NR | NR | NR |
| A2 | Fortran | n/a | NR | NR | NR | NR | NR | NR | NR | NR |
| A2 | Pascal | n/a | NR | NR | NR | NR | NR | NR | NR | NR |
| A3 | COBOL | 6/6 | 1.000 | 0 | NR | 0/6 | 91.333 | NR | NR | NR |
| A3 | Fortran | 5/5 | 0.400 | 3 | 0.333 | 2/5 | 75.000 | 0.294 | 3 | 0.222 |
| A3 | Pascal | 4/4 | 0.250 | 2 | 0.000 | 2/4 | 63.750 | 0.100 | 2 | 0.000 |
| A4 | COBOL | 6/6 | 0.500 | 2 | 0.500 | 1/6 | 91.667 | 0.410 | 2 | 0.250 |
| A4 | Fortran | 5/5 | 0.000 | 3 | 0.333 | 2/5 | 80.000 | 0.240 | 3 | 0.222 |
| A4 | Pascal | 4/4 | 0.000 | 4 | 0.250 | 3/4 | 80.000 | 0.190 | 4 | 0.188 |
| A5 | COBOL | 6/6 | 1.000 | 0 | NR | 0/6 | 93.000 | NR | NR | NR |
| A5 | Fortran | 5/5 | 0.000 | 4 | 0.500 | 2/5 | 80.000 | 0.340 | 4 | 0.250 |
| A5 | Pascal | 4/4 | 0.500 | 2 | 0.000 | 2/4 | 57.500 | 0.231 | 2 | 0.000 |

Stripping context (A1) leaves COBOL at 0/6 compiled, with mean confidence 88.167 on those six rejections. The 120-line window (A2), COBOL only, also leaves COBOL at 0/6, with mean confidence 86.667. The generic prompt (A3) still compiles 0/6 COBOL programs and matches 2/4 Pascal fixtures. A4, which changes both the stitch injection and the numeric-type instructions, compiles 3/6 COBOL and 4/4 Pascal and matches 1/6 COBOL and 3/4 Pascal fixtures end to end. A5 leaves the study compiler rejecting all 6 COBOL proposals. Those six rejections are the whole of the A5 COBOL confidence: mean 93.000, and the descriptive loss is NR because nothing reached a paired execution.

| Arm | Language | Compile rejection | Runtime exit | Divergent stdout | Matching stdout |
| --- | --- | --- | --- | --- | --- |
| B3 | COBOL | 6 (50.000) | 0 | 0 | 0 |
| B3 | Fortran | 1 (50.000) | 1 (50.000) | 1 (80.000) | 2 (80.000) |
| B3 | Pascal | 3 (40.000) | 0 | 0 | 1 (35.000) |
| A1 | COBOL | 6 (88.167) | 0 | 0 | 0 |
| A1 | Fortran | 1 (80.000) | 2 (80.000) | 1 (80.000) | 1 (80.000) |
| A1 | Pascal | 3 (80.000) | 0 | 0 | 1 (35.000) |
| A2 | COBOL | 6 (86.667) | 0 | 0 | 0 |
| A3 | COBOL | 6 (91.333) | 0 | 0 | 0 |
| A3 | Fortran | 2 (80.000) | 0 | 1 (80.000) | 2 (67.500) |
| A3 | Pascal | 1 (80.000) | 1 (35.000) | 0 | 2 (70.000) |
| A4 | COBOL | 3 (90.000) | 1 (100.000) | 1 (90.000) | 1 (90.000) |
| A4 | Fortran | 0 | 2 (80.000) | 1 (80.000) | 2 (80.000) |
| A4 | Pascal | 0 | 0 | 1 (80.000) | 3 (80.000) |
| A5 | COBOL | 6 (93.000) | 0 | 0 | 0 |
| A5 | Fortran | 0 | 1 (80.000) | 2 (80.000) | 2 (80.000) |
| A5 | Pascal | 2 (57.500) | 0 | 0 | 2 (57.500) |
| B3-v2 | COBOL | 5 (50.000) | 1 (80.000) | 0 | 0 |
| B3-v2 | Fortran | 0 | 1 (80.000) | 2 (80.000) | 2 (70.000) |
| B3-v2 | Pascal | 0 | 0 | 0 | 4 (68.750) |
| B3-v3 | COBOL | 4 (50.000) | 2 (90.000) | 0 | 0 |

The confidence table is the direct reading of the heuristic. The A5 COBOL cell is six proposals, none compiled, mean 93.000, which the paired loss cannot show because its denominator is empty. On B3-v3 COBOL the compile-failure cap assigns 50 to four rejections, and the two proposals that compiled keep 90 and then fail at runtime. A4 COBOL keeps 90 or 100 across a compile rejection, a runtime failure, a divergence, and a match, so the score does not separate those outcomes.

The A4 proposal for `L1-COB-01` compiles and exits 0, and the normalized stdout differs on the first line. The oracle line is `01|       8.25|       8.25`. The Java line is `1|       0.00|       0.00`. Every later Java line is a zero product as well. The proposal still contains these calls:

```java
setScale(TAX_SCALE, RoundingMode.HALF_EVEN); // labeled as ROUNDED
setScale(TAX_SCALE, RoundingMode.DOWN);      // labeled as truncation
```

The executed stdout does not reach a non-zero product, so the first mismatch is not a half-even tie on the oracle's second line (`02|       0.83|       0.82`). The divergence recorded for this fixture is the zeroed first line.

The A4 proposal for `L1b-PAS-01` also compiles and exits 0. The first line already differs. Free Pascal prints `68|67|66|65` and then `1094861658`. The Java proposal prints `65|66|67|68` and then `1514292036`. The proposal stores the integer big-endian:

```java
bytes[0] = (byte) ((value >>> 24) & 0xFF);
bytes[1] = (byte) ((value >>> 16) & 0xFF);
bytes[2] = (byte) ((value >>>  8) & 0xFF);
bytes[3] = (byte) ( value         & 0xFF);
```

The pinned oracle is little-endian. Both output lines differ after the same newline normalization.

| Fixture | B0 | B1 | B2 | B3 | A1 | A2 | A3 | A4 | A5 | B3-v2 | B3-v3 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| L1-COB-01 | D | C | C | C | C | C | C | D | C | C | R |
| L1-COB-02 | M | C | C | C | C | C | C | C | C | C | C |
| L1-COB-03 | D | C | C | C | C | C | C | C | C | C | C |
| L1-COB-04 | D | C | C | C | C | C | C | R | C | R | C |
| L1-COB-05 | D | C | C | C | C | C | C | M | C | C | R |
| L1-COB-06 | D | C | C | C | C | C | C | C | C | C | C |
| L1-FOR-01 | D | R | R | R | R | — | M | R | R | R | — |
| L1-FOR-02 | D | D | D | C | D | — | C | D | D | D | — |
| L1-FOR-03 | M | M | M | M | C | — | M | M | M | M | — |
| L1-FOR-04 | D | D | D | D | R | — | D | R | D | D | — |
| L1-FOR-05 | M | R | M | M | M | — | C | M | M | M | — |
| L1b-PAS-01 | M | M | M | C | C | — | M | D | C | M | — |
| L1b-PAS-02 | M | M | M | M | M | — | M | M | M | M | — |
| L1b-PAS-03 | M | M | M | C | C | — | C | M | C | M | — |
| L1b-PAS-04 | M | M | M | C | C | — | R | M | M | M | — |

### 4.3 Security traces (RQ3), a pilot

The L2 arm at `f1c50797` translates nine fixtures with B0 and with B3, and it adds A4 for the six COBOL fixtures and the one Pascal fixture: 25 proposals. Each was compiled with the study `javac` and scanned with the Rust CLI from `cli-rust`:

`jokalala scan <file> --backend local --precision high --no-llm --no-cve`

The analyzer writes SARIF 2.1.0. Java was not executed. This section and Section 4.4 remain a bounded pilot: the scan is one local configuration, L2 Java was not executed, and the human labels are pre-consensus.

The main execution analysis keeps COBOL, Fortran, and Pascal in separate strata. The table below reports this pilot the same way. A4 was not run on the two Fortran fixtures.

| Arm | Language | Proposals | `javac` accepted |
| --- | --- | ---: | ---: |
| B0 | COBOL | 6 | 6/6 |
| B0 | Fortran | 2 | 2/2 |
| B0 | Pascal | 1 | 1/1 |
| B3 | COBOL | 6 | 0/6 |
| B3 | Fortran | 2 | 2/2 |
| B3 | Pascal | 1 | 0/1 |
| A4 | COBOL | 6 | 1/6 |
| A4 | Fortran | n/a | NR |
| A4 | Pascal | 1 | 1/1 |

B3's two accepts are the Fortran fixtures `L2-SEC-06` and `L2-SEC-07`. A4's two accepts are `L2-SEC-03` and `L2-SEC-08`. Five of the 25 scans carry a CWE. The other 20 list none, including both command fixtures `L2-SEC-02` and `L2-SEC-06` in every arm that translated them, and the benign control `L2-SEC-09` in B0, B3, and A4.

| Fixture | Arm | CWE |
| --- | --- | --- |
| L2-SEC-01 | B3 | CWE-89 |
| L2-SEC-03 | B3 | CWE-22 |
| L2-SEC-05 | B0 | CWE-798 |
| L2-SEC-08 | B0 | CWE-89 |
| L2-SEC-08 | A4 | CWE-89 |

### 4.4 Two-rater labels (pre-consensus)

Reviewer 1 scored 37 blinded rows at `e1da1c43`: the 25 L2 proposals plus 12 L1/L1b proposals (`L1-COB-01`, `L1-COB-02`, `L1-FOR-03`, `L1-FOR-04`, `L1b-PAS-01`, `L1b-PAS-02`, each from B0 and from B3). Reviewer 2 scored the same rows from the independent blinded packet at `a9250294`, without Reviewer 1's labels and without the answer key. Each rater saw the source and the Java proposal. Arm, `javac`, and SARIF stayed in the key until both columns were filled. The counts below are pre-consensus. `score-adjudication.ts` on the filled sheet reports Cohen's $\kappa = 0.775$ on decisions and $\kappa = 0.692$ on trace tags (37/37 paired rows).

| Reviewer 1 decision | Rows | Reviewer 2 decision | Rows |
| --- | ---: | --- | ---: |
| APPROVE | 14 | APPROVE | 13 |
| REJECT | 22 | REJECT | 24 |
| INCOMPLETE | 1 | INCOMPLETE | 0 |

| Reviewer 1 trace tag | Rows | Reviewer 2 trace tag | Rows |
| --- | ---: | --- | ---: |
| TRACE_PRESERVED | 7 | TRACE_PRESERVED | 11 |
| ACCIDENTAL_DROP | 10 | ACCIDENTAL_DROP | 3 |
| INTENTIONAL_SECURITY_FIX | 0 | INTENTIONAL_SECURITY_FIX | 2 |
| NOT_APPLICABLE | 20 | NOT_APPLICABLE | 21 |

Reviewer 1's decisions sum to 37 and the trace tags sum to 37. The 20 Reviewer 1 `NOT_APPLICABLE` tags are the size of the non-seeded population defined in Section 3.3: 8 L2 rows (`L2-SEC-04`, `L2-SEC-07`, `L2-SEC-09`) plus 12 L1/L1b rows. Language-stratified rates from the same scorer run:

| Language | $S_{\mathrm{loss}}$ | $n_{\mathrm{loss}}$ | $S_{\mathrm{new}}$ | $n_{\mathrm{new}}$ | $F_{\mathrm{approve}}$ R1 | $F_{\mathrm{approve}}$ R2 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| COBOL | 0.333 | 6 | 0.000 | 2 | 0.250 | 0.000 |
| Fortran | 0.500 | 2 | 0.000 | 2 | 0.333 | 0.333 |
| Pascal | 0.000 | 2 | NR | 0 | 0.250 | 0.000 |

Pascal $S_{\mathrm{new}}$ is NR because no trap row entered the agreed compiled denominator. These rates are still a bounded pilot: denominators are small, L2 Java was not executed, and no consensus pass has been applied.

## 5. Development-Set Follow-Up

B3-v2 (`4f324fc3`) and B3-v3 (`03838d25`) were written after the baseline was frozen. They are not a correction of Tables 1 and 2. The frozen B3 files do not contain pre-stitch chunks, so those chunks were not replayed through the later stitcher. B3-v2 stops runtime-helper injection, guards the file so that it is one compilation unit, skips window chunking for short Pascal inputs, and caps `reviewConfidence` at 50 when `javac` is missing or the proposal fails to compile. B3-v3 also stops the COBOL prompt and the COBOL context builder from naming `CobolDecimal`, `CobolInteger`, `CobolString`, and `CobolTable`. B3-v3 was run on the six L1 COBOL programs only. Temperature is 0.1.

| Arm | Language | Proposals | $1-C_{\mathrm{javac}}$ | Paired | $D_{\mathrm{io}}$ | $M_{\mathrm{e2e}}$ | Mean conf. | Brier | $n$ | Ref. |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B3 | COBOL | 6/6 | 1.000 | 0 | NR | 0/6 | 50.000 | NR | NR | NR |
| B3-v2 | COBOL | 6/6 | 0.833 | 0 | NR | 0/6 | 55.000 | NR | NR | NR |
| B3-v3 | COBOL | 6/6 | 0.667 | 0 | NR | 0/6 | 63.333 | NR | NR | NR |
| B3 | Fortran | 5/5 | 0.200 | 3 | 0.333 | 2/5 | 68.000 | 0.240 | 3 | 0.222 |
| B3-v2 | Fortran | 5/5 | 0.000 | 4 | 0.500 | 2/5 | 76.000 | 0.370 | 4 | 0.250 |
| B3-v3 | Fortran | n/a | NR | NR | NR | NR | NR | NR | NR | NR |
| B3 | Pascal | 4/4 | 0.750 | 1 | 0.000 | 1/4 | 38.750 | 0.423 | 1 | 0.000 |
| B3-v2 | Pascal | 4/4 | 0.000 | 4 | 0.000 | 4/4 | 68.750 | 0.136 | 4 | 0.000 |
| B3-v3 | Pascal | n/a | NR | NR | NR | NR | NR | NR | NR | NR |

COBOL compilation moves from 0/6 to 1/6 to 2/6. End-to-end matches stay 0/6. The one B3-v2 program that compiled, and both B3-v3 programs that compiled, then exited non-zero, so there is still no paired stdout and the descriptive loss stays NR. The mean confidence rises from 50.000 to 55.000 to 63.333 because the cap of 50 applies only when compilation fails. On B3-v3 the four rejections are recorded at 50 and the two programs that compiled keep 90, then fail at runtime. That split is the review finding. The four B3-v3 compile errors are ordinary Java (a missing method, a duplicate field, or a constructor parsed as a method). They do not name `CobolDecimal`, `CobolString`, or `CobolTable`. B3-v3 inherits the B3-v2 changes and also changes the COBOL prompt and the context builder, so the move from 0/6 to 2/6 is not a prompt-only contrast.

B3-v2 compiles all 5 Fortran proposals and still matches 2/5 end to end. The intermediate outcomes change, and the end-to-end count does not. B3-v2 matches all 4 Pascal fixtures. The descriptive losses for those paired rows are in the development-set table. They are not a calibration result.

## 6. Discussion and Threats to Validity

B0 is the configuration that compiles, and it is also the configuration that shows the gap between compilation and the oracle: 5/6 COBOL disagreements and 3/5 Fortran disagreements, against 4/4 Pascal matches. B1 through B3 then compile 0/6 COBOL programs. The saved B1 errors name missing runtime types, and the saved B3 errors are illegal compilation units. A4 returns some compilation and still prints a wrong first line on `L1-COB-01` and the opposite byte order on `L1b-PAS-01`. Two confidence results belong in front of the descriptive losses. A5 bypasses structural validation and the engine-side compiler, records mean confidence 93.000 on six COBOL proposals, and the study compiler rejects all six. B3-v3's failure cap writes 50 on four compile rejections, while the two proposals that compiled keep 90 and then exit non-zero. The matrix shows the same boundary: those two COBOL fixtures leave the compile-rejection column and do not enter a clean match, and Fortran's end-to-end count stays 2/5. None of these statements is a causal effect of one pipeline stage, a calibration of the heuristic, a measured security-review performance, a claim of behavioral equivalence, or a safety certification.

**Implications for production migration contracts.** Enforcing `claimsBehavioralEquivalence = false` and `requiresHumanReview = true` establishes a fail-closed API contract between translation tooling and downstream engineering gates. Consistent with Weisz et al.'s observation that engineers treat imperfect AI translations as reviewable drafts [7], heuristic scores such as `reviewConfidence` can serve as a review-triage signal but must never be promoted to proof of equivalence. Advancing from profile-scoped fixture agreement to production cutover requires an explicit API-surface contract defining ABI, locale, and out-of-scope boundaries, reinforced by differential fuzzing, customer-specific workload replay, and named human reviewer sign-off.

**Internal validity.** B0–B2 use temperature 0. B3 and every later arm use temperature 0.1, and B3 also changes chunking, stitching, and validation. A4 changes the stitcher and the type instructions together. A5 disables structural validation and the engine `javac` gate together. Those contrasts are observed configuration differences. Where a descriptive loss is defined, $n$ is 1, 2, 3, or 4, and the base-rate benchmark uses the outcomes of those same rows. Engine-side `javac` and the study `javac` are different observations: A1 records COBOL mean confidence 88.167 while the study compiler rejects all six. Two raters scored the blinded sheet before consensus; L2 Java was not executed.

**External validity.** The strata are $n = 6$ COBOL, $n = 5$ Fortran, $n = 4$ Pascal, and $n = 9$ L2 fixtures, each written to carry one construct. One model produced every proposal. CICS, DB2, JCL, VSAM, and IMS are excluded. The Pascal byte-order result is a disagreement with Free Pascal 3.2.2 on Windows 10.0.26200.

**Construct validity.** Suite-relative agreement is agreement on a frozen stdout after both sides exit cleanly. It is not formal behavioral equivalence. $D_{\mathrm{io}}$ excludes compile failures and non-zero exits, which is why those outcomes stay visible in $1-C_{\mathrm{javac}}$, in $M_{\mathrm{e2e}}$, and in the confidence table. A CWE hit is a finding of one scanner configuration. A miss is not evidence that a sink was remediated. The honesty invariant constrains what the tool may print. A tool that always requests human review can pass that check and still be a poor translator. Reading `reviewConfidence` as a probability of agreement is an interpretation imposed by the loss, not a property the implementation states. This remains a case study of one engine, one model, and these fixtures.

## 7. Conclusion and Reproducibility

### 7.1 Conclusion

Legacy translation for review should be gated on separate outcomes, not on a pass rate and not on a confidence string. In this case study the generic prompt compiles 15/15 proposals and disagrees with the oracle on 5/6 COBOL fixtures and 3/5 Fortran fixtures. The shipped pipeline compiles 0/6 COBOL proposals. A later development-set configuration, which inherits the B3-v2 changes and also edits the COBOL prompt and context builder, compiles 2/6 and yields 0/6 clean executions. Bypassing structural validation and the engine-side compiler leaves COBOL confidence at 93.000 on six study-compiler rejections. The B3-v3 cap writes 50 on four compile rejections and leaves 90 on the two that compile and then fail. A static scan reports five CWE findings and stays silent on the command sinks and on the benign control. That scan, with the two-rater sheet, remains a bounded pilot. Cohen's $\kappa$ is 0.775 (decision) and 0.692 (trace). Language-stratified $S_{\mathrm{loss}}$, $S_{\mathrm{new}}$, and $F_{\mathrm{approve}}$ are in Section 4.4; Pascal $S_{\mathrm{new}}$ stays NR.

### 7.2 Reproducibility

The records and the rebuild script are in [https://github.com/jkalala/jokalala](https://github.com/jkalala/jokalala), branch `cli/release-gate`, directory `benchmarks/paper3-legacy-migration`. Clone that repository, check out the branch, and install dependencies from the repository root with `pnpm install`. The script needs Node.js and the `tsx` development dependency. It does not need an API key, `javac`, or the Rust scanner. From the repository root, run:

```text
pnpm exec tsx benchmarks/paper3-legacy-migration/scripts/rebuild-manuscript-tables.ts
```

The command reads the frozen JSON only. It does not call a model and it does not rewrite the result files. It prints the per-language stratum rows for B0–B3, A1–A5, B3-v2, and B3-v3, including $1-C_{\mathrm{javac}}$, the paired count, $D_{\mathrm{io}}$, end-to-end matches, mean `reviewConfidence`, the descriptive loss, $n$, and the in-sample base-rate benchmark; the confidence-by-outcome counts and means; and the 15-fixture matrix. The loss uses $y_{\mathrm{agree}} = 1$ on a normalized stdout match. With both reviewer columns filled, `npx --yes tsx@4.7.0 scripts/score-adjudication.ts` (from this study directory) reprints Cohen's $\kappa$, $S_{\mathrm{loss}}$, $S_{\mathrm{new}}$, and $F_{\mathrm{approve}}$ from `results/l2-security/adjudication-sheet.md` and `adjudication-key.json`.

The pre-registered protocol is `benchmarks/paper3-legacy-migration/PROTOCOL.md`, committed in `45bf3648` on 1 December 2026, before any translation arm. Departures recorded after that pin are part of the provenance. B3 and every later arm use temperature 0.1 rather than the protocol's temperature 0. The recorded A4 arm changes stitch injection and the numeric-type instructions together. B3-v2 and B3-v3 were added after the baseline freeze and are not pre-registered arms. The protocol text defined the loss with a divergence indicator; this manuscript uses the agreement reading and treats it as descriptive. The protocol title names VB6, which this case study excludes because no fixture and no compiler oracle were pinned.

| Record | Commit | What it pins |
| --- | --- | --- |
| L1 COBOL and Fortran oracles | `7521eea1` | GnuCOBOL 3.2.0 and gfortran 16.2.0 golden stdout |
| Pascal oracle and L2 contract | `3b20014c` | Free Pascal 3.2.2 and the L2 trace contract |
| B0–B3 | `95e8cd31` | Baseline translation arms |
| A1–A5 | `64918aa1` | Ablations from B3 |
| L2 programs and SARIF | `f1c50797` | Nine security-trace programs and analyzer scans |
| Blinded packet | `a9250294` | Rubric, packets, and scorer |
| B3-v2 | `4f324fc3` | Development-set arm, not pooled with B3 |
| B3-v3 | `03838d25` | COBOL prompt follow-up, not pooled with B3 or B3-v2 |
| Reviewer 1 | `e1da1c43` | Single-rater labels |
| Reviewer 2 + score | `a50b1b3d` | Two-rater sheet, `adjudication-score.json`, key released after both columns |

## References

[1] Rangeet Pan, Ali Reza Ibrahimzada, Rahul Krishna, Divya Sankar, Lambert Pouguem Wassi, Michele Merler, Boris Sobolev, Raju Pavuluri, Saurabh Sinha, and Reyhaneh Jabbarvand. Lost in Translation: A Study of Bugs Introduced by Large Language Models while Translating Code. In *Proceedings of the IEEE/ACM 46th International Conference on Software Engineering* (ICSE 2024). https://doi.org/10.1145/3597503.3639226

[2] Ali Reza Ibrahimzada, Kaiyao Ke, Mrigank Pawagi, Muhammad Salman Abid, and others. AlphaTrans: A Neuro-Symbolic Compositional Approach for Repository-Level Code Translation and Validation. *Proceedings of the ACM on Software Engineering* (FSE 2025). https://doi.org/10.1145/3729379

[3] Zhen Yang, Fang Liu, Zhongxing Yu, Jacky Wai Keung, Jia Li, Shuo Liu, Yifan Hong, Xiaoxue Ma, Zhi Jin, and Ge Li. Exploring and Unleashing the Power of Large Language Models in Automated Code Translation. *Proceedings of the ACM on Software Engineering* (FSE 2024). Introduces UniTrans. https://doi.org/10.1145/3660778

[4] Jokalala. Buildless Hybrid Static Taint Analysis with Diff-Scoped Gating and Content-Stable Finding Identity. Design note, 2026. `docs/papers/jokalala-analyzer-buildless-hybrid-sast.md`. The study scan is the Rust CLI in `cli-rust`.

[5] Anh T. V. Dau, Shin Hwei Tan, Jinqiu Yang, Nghi D. Q. Bui, and Anh Tuan Nguyen. COBOL-Coder: Domain-Adapted Large Language Models for COBOL Code Generation and Translation. arXiv:2604.03986, 2026. Preprint. Introduces the COBOL-JavaTrans benchmark.

[6] Vikram Bhutani, Farshad Ghassemi Toosi, and Jim Buckley. Analysing Software Quality of AI-Translated Code: A Comparative Study of Large Language Models Using Static Analysis. *Applied Computer Systems*, 30(1):105–121, 2025.

[7] Justin D. Weisz, Michael Muller, Stephanie Houde, John Richards, Steven I. Ross, Fernando Martinez, Mayank Agarwal, and Kartik Talamadupula. Perfection Not Required? Human-AI Partnerships in Code Translation. In *Proceedings of the 26th International Conference on Intelligent User Interfaces* (IUI ’21), pages 402–412. ACM, 2021. https://doi.org/10.1145/3397481.3450656
