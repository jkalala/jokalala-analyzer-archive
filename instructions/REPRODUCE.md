# Commands for a re-run

These are the commands that produced the archived artifacts, written so a third party does not need this machine's shell history. Paths below are placeholders. The argv that actually ran is in each `run-meta.json` and in `RUN-SHEET.md`. Do not point a re-run at the existing result directories. Those directories hold the SARIF and the empty adjudication templates.

This file does not close I5. Juliet, Vul4J, and mall are not in this archive. The debug and release Jokalala binaries do not have a recorded source hash. Semgrep and CodeQL are external programs.

## Four repositories

Pins are in `benchmarks/engine-comparison/corpus.json`. `--clone` checks out that commit. An existing dirty checkout at another commit is left where it is.

From the repository root, with `semgrep` and `codeql` on `PATH` and `JOKALALA` set to the binary:

```bash
python benchmarks/engine-comparison/run_benchmark.py \
  --target juice-shop --clone \
  --profiles pr --engines semgrep \
  --out /tmp/jokalala-rerun/juice-shop

python benchmarks/engine-comparison/run_benchmark.py \
  --target juice-shop --clone \
  --profiles pr --engines codeql \
  --out /tmp/jokalala-rerun/juice-shop-codeql

python benchmarks/engine-comparison/run_benchmark.py \
  --target juice-shop --clone \
  --profiles pr --engines jokalala \
  --out /tmp/jokalala-rerun/juice-shop-jokalala
```

Repeat with `--target immich`, `webgoat`, and `petclinic`. Immich has no CodeQL or Jokalala `run-meta.json` in the volume table. WebGoat's CodeQL database create exited 2. Java create passes `--command` `mvnw.cmd -DskipTests -q package` on Windows and `./mvnw -DskipTests -q package` elsewhere. JavaScript create does not pass `--build-mode` or `--command`. No volume-table run passed `--diff-base`. A later PetClinic release-binary sample, one invocation of `scan . --precision high --no-llm --diff-base 0d064b04958da7715a9138459bafbde3bd10949d`, is under `benchmarks/independent-comparison/rerun-2026-11-26/diff-base/petclinic/`. It is not part of the volume table. Semgrep and CodeQL were not run on that diff.

The volume-table Jokalala argv was `scan . --precision high --no-llm --output sarif --output-file <sarif>`, executed in the checkout by `cli-rust/target/debug/jokalala.exe`. That debug binary's compile commit was not recorded.

## PetClinic release repeats

The seven archived samples used release `jokalala 0.2.21` at `cli-rust/target/release/jokalala.exe`, 5559296 bytes, written 26 November 2026 00:26:52. The source hash of that binary was not recorded. The script now takes the binary, the checkout, and an output directory. It refuses to overwrite an existing `repeats.txt` unless `-Force` is passed. The archived file is `benchmarks/independent-comparison/rerun-2026-11-26/release-repeats/petclinic/repeats.txt`.

```powershell
powershell -File benchmarks/independent-comparison/rerun-2026-11-26/release-repeats/run-petclinic.ps1 `
  -Exe <jokalala-release> `
  -Repo <petclinic-at-500158f732419217507c7656904b8e6aa1bcc0d6> `
  -OutDir <empty-directory>
```

The argv is `scan . --precision high --no-llm --output sarif --output-file <run-N.sarif>`.

## 26 November Java sheet

Not a fresh Round 3. The historical Jokalala command, from the repository root, was `npx tsx .cache/rerun-same-corpus-2026-11-26.ts`. Set `JOKALALA_TESTS` to the directory that contains `juliet2`, `trackc2`, and `trackc_truth.json`. That directory is not in this archive. The script reads `JOKALALA_TESTS` and exits 2 when it is unset. Analyzer commit recorded for that TypeScript run: `20dcfdbcde1bb1498cc88983a74647bdaf0cda00`.

CodeQL on that sheet was CLI 2.27.5, pack `codeql/java-queries` 1.12.1, suite `codeql/java-queries:codeql-suites/java-security-extended.qls`, `--build-mode=none`. The thirty Vul4J pairs are `benchmarks/independent-comparison/rerun-2026-11-26/codeql/run-trackc.ps1`. It now takes `-Tests`, `-Codeql`, and `-Out`, and it refuses to overwrite a directory that already contains SARIF unless `-Force` is passed.

```powershell
powershell -File benchmarks/independent-comparison/rerun-2026-11-26/codeql/run-trackc.ps1 `
  -Tests <directory-with-trackc2-and-trackc_truth.json> `
  -Codeql <codeql-2.27.5> `
  -Out <empty-directory>
```
