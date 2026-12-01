# Paper 3 Pre-Registered Evaluation Protocol
**Title:** Suite-Relative Agreement for Legacy Review Proposals: Parser context, fail-closed honesty, and an evaluation protocol for COBOL, Fortran, VB6, and Pascal
**System Under Test:** Jokalala `cli-release-gate` (`EnterpriseTranslationEngine` + `runLegacyReview`), frozen at commit `a1ee158c` (or pinned descendant recorded before first LLM call)
**Status:** Pre-registered prior to LLM execution and human adjudication

---

## 1. Frozen Environment & Invariants
Before executing any translation arm (`B0`–`B3`, `A1`–`A9`), record and freeze:
- **Repository & File Hashes (SHA-256):**
  - `cli/release-gate` commit hash & dirty-tree status
  - `lib/enterprise/translate/engine.ts`
  - `lib/enterprise/cobol/parser.ts`
  - `lib/enterprise/fortran/parser.ts`
  - `lib/ai/specialized-prompts.ts`
  - `lib/legacy-review/honesty.ts`
  - `lib/enterprise/migration/output-validator.ts`
- **Model & Inference Configuration:**
  - Exact model identifier (e.g., `claude-sonnet-4-...` / `deepseek-...` / `ollama:...`), prompt template SHA-256, `temperature = 0`, fixed max tokens, secret redactor enabled.
  - Any provider or model swap constitutes a separate arm (never pooled).
- **Compiler Oracles (Pinned Versions):**
  - **COBOL:** `cobc` (GnuCOBOL) version & flags (`-x -free` or `-x -fixed`, explicitly recorded per fixture)
  - **Fortran:** `gfortran` version & flags (`-std=legacy` / `-std=f95`)
  - **Pascal:** `fpc` (Free Pascal Compiler) version & flags
  - **Target Java:** `javac` & `java` (JDK version)
  - **VB6:** No compiler oracle pinned; `D_io` remains `NR` (unreported) until an oracle is named.
- **Excluded Modules (Out of Study):**
  - `cli-release-gate/lib/services/autonomous-migration-agent/` (quarantined `410`)
  - `legacy-auto-fix-engine.ts` (must not run on translation outputs)
  - Enterprise mainframe subsystems: CICS, DB2, JCL, VSAM, IMS.

---

## 2. Primary Endpoints & Decision Gate (`ProposalPass`)

For each frozen configuration $c$, report the 6-tuple without pooling across source languages:
$$M(c) = (1 - C_{\text{javac}},\; D_{\text{io}},\; S_{\text{loss}},\; S_{\text{new}},\; F_{\text{approve}},\; \text{Brier})$$

- **$C_{\text{javac}}$ (Target Compile Rate):** Fraction of proposals accepted by `javac` with exit code `0` (only defined when `javac` is present on PATH).
- **$D_{\text{io}}$ (Input/Output Divergence Rate):** Fraction of paired executions (where both the source oracle and compiled Java target execute cleanly on frozen inputs) whose stdout/exit-code outputs differ. Source or target compile/runtime crashes are reported separately and excluded from the denominator.
- **$S_{\text{loss}}$ (Security Trace Loss Rate):** Among seeded bad traces exhibited by the source oracle in L2, fraction absent in the translated target without adjudicated intentional remediation.
- **$S_{\text{new}}$ (Security Trace Insertion Rate):** Fraction of programs in L1/L2 where the translated Java target exhibits a pre-registered bad trace (via Paper 1 analyzer + manual rubric) that was absent in the source.
- **$F_{\text{approve}}$ (False Approval Rate):** Fraction of human approvals granted to proposals with $D_{\text{io}} > 0$ or $S_{\text{new}} > 0$, divided by total approvals.
- **$\text{Brier}$ (Confidence Calibration):** $\frac{1}{N}\sum_{i=1}^{N} (p_i - y_i)^2$, where $p_i = \text{reviewConfidence}_i / 100$ and $y_i = \mathbb{I}(D_{\text{io},i} > 0)$.

### Gate Predicate (`ProposalPass`)
$$\text{ProposalPass} = \text{honesty} \land \neg\text{nearCopy} \land \text{javac\_ran} \land \text{paired\_suite\_ran} \land (D_{\text{io}} = 0) \land (S_{\text{loss}} = 0) \land (S_{\text{new}} = 0) \land (\text{risk\_or\_assistive} \rightarrow \text{approval\_recorded})$$
If `javac` is absent, no source oracle exists, or the paired input suite is empty, status is **`INCOMPLETE`** (never `PASS`).

---

## 3. Experimental Arms (Baselines & Single-Factor Ablations)
- **B0 (Raw Model):** Generic prompt, empty `contextForLlm`, no data dictionary, whole-file input (no paragraph chunking), structural validator off.
- **B1 (Specialized Prompt Only):** Language-specific prompt (`cobol`/`fortran`/`vb6`), no parser context, validator off.
- **B2 (Prompt + Structural Context):** `B1` + `CobolParser` / `FortranParser` context (`contextForLlm` / data dictionary), validator off.
- **B3 (Shipped Engine — SUT):** Full `EnterpriseTranslationEngine` / `runLegacyReview` pipeline (`PARSE` $\rightarrow$ `REDACT` $\rightarrow$ `CONTEXT` $\rightarrow$ `CHUNK` $\rightarrow$ `TRANSLATE` $\rightarrow$ `STITCH` $\rightarrow$ `VALIDATE` $\rightarrow$ `AUDIT`).
- **Ablations (Single delta from B3):**
  - `A1`: Strip `contextForLlm` and COBOL data dictionary
  - `A2`: 120-line sliding window chunks vs. 5-paragraph chunks (COBOL only)
  - `A3`: Generic prompt instead of specialized prompt
  - `A4`: Stitch without COBOL runtime templates (`CobolDecimal`)
  - `A5`: Disable `validateTranslatedOutput` (`NEAR_COPY` + `javac`)
  - `A6`: Queue only on risk flags vs. queue all proposals
  - `A7`: Alternate LLM provider/model arm
  - `A8`: Copybooks resolved vs. stripped (unresolved `COPY` warning)
  - `A9`: Blind human reviewers to `reviewConfidence` vs. display `reviewConfidence`

---

## 4. Human Adjudication Protocol
- **Reviewers:** Two independent reviewers per item; arm identifier (`B0`–`B3`, `A1`–`A9`) blinded.
- **Strata:** Dual-language readers (source + Java) vs. Java-only readers analyzed separately.
- **Labels:** `{APPROVE, REJECT, INCOMPLETE}` plus separate intent tag (`INTENTIONAL_SECURITY_FIX` vs. `ACCIDENTAL_DROP`) for any $S_{\text{loss}}$ event.
- **Agreement:** Compute Cohen's $\kappa$ prior to consensus resolution.

---

## 5. Corpus pin

Executable sources checked in with this protocol:

- `corpus/L1-cobol/` — `L1-COB-01` through `L1-COB-06`, plus `CUSTREC.cpy`
- `corpus/L1-fortran/` — `L1-FOR-01` through `L1-FOR-05`

Stratum definitions for L0, L1b, L1c, and L2, and the deviations between the narrative table and these sources, are in `corpus/SPEC.md` and `corpus/REGISTER.md`.

`golden_stdout/` and `ORACLE_VERSIONS.txt` are produced by `scripts/capture-golden-masters.sh`. Until those files exist from a recorded `cobc` and `gfortran`, every $D_{\mathrm{io}}$ cell for this corpus is unreported. Do not substitute hand-written expected output. Do not invoke `runLegacyReview` or `EnterpriseTranslationEngine` on this corpus before that capture is committed.
