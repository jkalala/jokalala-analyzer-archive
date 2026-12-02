# CLI gate snapshot

These files are the local import closure of `tests/paper2/cli-gate-check.test.ts` at analyzer commit `1ff9617d7ee05dbac16e7f4cdf9a0c940e3543a1`.

The analyzer repository is private. This directory is the source the test loads. `.env` files were not copied. `node_modules` is not included.

The test calls `enhanceFindings` and then `cliBlockingDecision` in-process. It does not spawn the CLI and it does not run Maven.

On 2 December 2026, after `npm install --ignore-scripts` in this directory, this command passed:

`npx jest tests/paper2/cli-gate-check.test.ts --config jest.gate.config.js --no-coverage --watchman=false --forceExit`

The three cases kept their recorded exit codes: 1 with no host approval, 1 with the matching approval and a degraded verdict, and 0 with the matching approval and a non-degraded verdict.
