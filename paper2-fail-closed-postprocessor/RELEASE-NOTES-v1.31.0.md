# Paper 2 revision 9 (v1.31.0-paper2-rev9)

Manuscript: `manuscripts/current/JOKALALA-Paper-2-v1.2.pdf` (15 pages), LaTeX source `docs/papers/jokalala-paper2.tex`.
Evidence: `paper2-fail-closed-postprocessor/evidence/rev9/`. Harness scripts: `paper2-fail-closed-postprocessor/scripts/rev9/`.

## What changed since v1.1

- The abstract and Section 4 were rewritten around the removal rule K and L and P and not R. Legacy-modernization and companion-paper material was removed. Theorems are now labelled propositions.
- Paid three-model run (Arm A/B/C on 190 findings) reported with a corrected effective batch timeout. The recorded 25 s limit never governed batched calls because `post-processor.ts` capped them at 30 s. The cap is now overridable with `CODE_ANALYZER_STAGE2_BATCH_TIMEOUT_MS` (default unchanged).
- Rerun at 90 s with two retries (`paid-redteam-90s.json`). Arm B removals differ between the 30 s and 90 s runs.
- Provider-side model substitution is recorded: deepseek-chat requested, deepseek-flash served; OpenRouter slice served by `z-ai/glm-5.3:free` through the free fallback.
- Temperature 0 did not stabilize removal sets across runs.
- Permitted-removal probe on analyzer-marked evidence, and a scripted revision corpus with jfp3 attack checks.
- Shipped Rust CLI 0.3.3 gate matrix (cases A to R). The Rust CLI still uses jfp2 and still treats a degraded verdict as a veto. This differs from the TypeScript rule.

## Not measured (do not infer otherwise)

- No human adjudication. `paper2-armb-adjudication.csv` has empty reviewer columns.
- No human Arm D, no reviewer minutes, no independent labelers.
- No live model call through the Rust CLI.
- No third-party preregistration was filed.
- Source-window kappa 0.509 and path-only kappa 0.514 are between two unadjudicated AI label sets, not human annotators.

## Exclusions

No `.env.local`, `.env.vercel`, API keys, or private analyzer tree are included. The test signing key in the manifest is a documented non-secret test string.
