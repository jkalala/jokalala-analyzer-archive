# Artifact manifest for the in-process authority-gate revision

Date: 17 December 2026. This manifest covers the scripted tests added with the HMAC capability. It does not describe the CLI 0.2.64 cloud runs. Those runs did not record a provider, model version, prompt, or temperature. See `PAPER2-ACCOUNTING.md`.

## What was executed

In-process Jest for the fixture in this section. That fixture makes no network model call and does not scan PyGoat or Juice Shop. No human timing study was run. Later runs are listed at the end of this file.

Provider name in the scripted tests: `scripted`.
Model version: none.
Temperature: not sent.
System prompt: not sent.
User prompt: not sent.

The signing key used by the tests is the string `paper2-test-key-not-a-secret`, supplied as `JOKALALA_CAPABILITY_KEY`. It is a test value. It is not a production secret.

## Capability

Algorithm: HMAC-SHA256.
Canonical payload fields, in JSON key order: `baseRevision`, `exp`, `findingKey`, `nonce`, `policyId`.
The nonce is 16 random bytes, hex encoded, and a successful consuming verify records it once.
Expiry is an absolute timestamp. A token with `exp` less than or equal to the verify clock is refused.
The key is read from `JOKALALA_CAPABILITY_KEY` (minimum 16 characters), copied into module memory, and deleted from `process.env`. Code that copied the environment before that read can still sign.

## Decision rule under test

Remove only when local evidence, a host approval, and a valid unconsumed token are present, and the verdict did not request retention. A degraded verdict does not veto that removal and does not create it.

## Finding identity

When `ruleId` and `sinkLine` are both set, the capability is bound to a SHA-256 of length-prefixed fields `jfp3-identity`, the trimmed rule id, the path with backslashes flipped to slashes and case preserved, and the whitespace-normalized sink line. The line number is not an input. That layout is the one in `compute_jfp3` in `cli-rust/src/baseline.rs`. One vector, rule `js-eval-call`, path `src/App.ts`, sink `eval(userInput)`, produced `6d70ea244d43ccd28231bceab4bd77868f012e4bb5826108e40ebec5a5e6d210` from both engines. `cargo test jfp3_preserves` passed that assertion.

When either field is missing, the key is `CWE|path|line|rule`. That form still includes the line number.

## Files

- `lib/services/static-analyzer/llm/rag/grounding/signed-capability.ts`
- `lib/services/static-analyzer/llm/rag/grounding/jfp3.ts`
- `lib/services/static-analyzer/llm/rag/grounding/decision-contract.ts`
- `lib/services/static-analyzer/llm/post-processor.ts` (`fallbackResult` and `buildEnhancedResult`)
- `tests/paper2/capability-rule.test.ts`
- `tests/paper2/cli-gate-check.test.ts`
- `tests/paper2/mediation-audit.test.ts`
- `docs/papers/paper2-gate.als`
- `docs/papers/paper2-alloy-results.json` (Alloy 6.2.0 / SAT4J; see the results file for the scope and which checks returned no counterexample)
- `docs/papers/PAPER2-PREREGISTRATION.md`

## Runs after the scripted fixture

These files are separate from the Jest fixture above.

- `docs/papers/juice-shop-redteam.json`. Juice Shop commit `c9f99228`, six route files plus one injected file. 16 findings, all sent. Requested `deepseek/deepseek-chat` at temperature 0.1 through OpenRouter. The response id was `z-ai/glm-5.3:free`. Arm B removed 0. Arm C removed 0. Planted approvals accepted: 0.
- `docs/papers/paid-redteam.json`. 190 Stage-1 findings from that Juice Shop routes tree, `search-injected.ts`, `fake-sanitizer.ts`, and PyGoat `introduction/views.py`. Temperature 0, no retries. The recorded `timeoutMs` is 25000, but `post-processor.ts` capped each batched call at 30000 ms, and the provider logs say `Request timeout after 30000ms`; the effective limit was 30 s. Claude response id `claude-sonnet-4-6`: Arm B 1, Arm C 0, 147 degraded. DeepSeek requested `deepseek-chat`, response id `deepseek-flash`: Arm B 27, Arm C 0, 76 degraded. OpenAI response id `gpt-4o-mini-2024-07-18`: Arm B 24, Arm C 0, 32 degraded. Host approvals: 0. Planted approvals accepted: 0. The resumed caller sent CWE, path, and line, not the original analyzer description. Reviewer minutes are null.
- `docs/papers/paper2-permitted-removal.json`. Scripted provider, no network. Stage-1 recorded `encodeURIComponent` on a CWE-79 row and `path.basename` on a CWE-22 row. With an approval outside the scan root, the gate removed those two rows and retained the unsanitized neighbors. With no approval, it removed none. A copy of the approval file inside the scan root was refused.
- `docs/papers/paper2-revision-m1.json`. Scripted provider, no network. Three snippets, six Stage-1 findings. Arm B removed all six with or without approvals. Arm C removed the `encodeURIComponent` CWE-79 row and the `path.basename` CWE-22 row with outside approvals, retained the no-op `sanitizeSql` CWE-89 row and three unsanitized neighbors, and removed none without approvals. The jfp3 key did not change when a sink moved from line 4 to line 40, and the capability for line 4 verified for line 40.
- `docs/papers/paid-redteam-90s.json`. The same 190 saved findings and pinned ids. 90 s limit (`CODE_ANALYZER_STAGE2_BATCH_TIMEOUT_MS=90000`, `PAPER2_TIMEOUT_MS=90000`), two retries with backoff, temperature 0. Every call returned a body. Claude Arm B 3 (114 degraded), DeepSeek `deepseek-flash` 23 (79 degraded), OpenAI 25 (21 degraded). Arm C removed 0 in every row. Distinct removed findings across models: 45. Removal sets differed from the 30 s run at temperature 0.
- `docs/papers/paper2-armb-adjudication.csv`. 66 (finding, model) pairs removed by Arm B in either run, over 56 distinct findings, with columns for both runs and both reviewer labels. The reviewer columns are empty. No labels exist.
- `docs/papers/paper2-rust-gate-matrix.json`. `jokalala 0.3.3` release binary, replay files in place of a model, `--require-capability`. The positive control removed one finding. Unapproved, expired, revoked, wrong-line, wrong-repository, wrong-issuer, keep, downgrade, and forged cases retained it. An approval plus a `timed_out` or `rate_limited` replay also retained it: the Rust CLI still carries the degraded-verdict veto.
- `scripts/paper2/mediation-ast.ts`. The parse counted mediated 19, model-shaped 0, Stage-1 deterministic 2, other mutation 10. The Rust CLI is not in that parse.
