# Same-corpus Juliet invocations, 26 November 2026

These four invocations re-ran the Juliet draw already scored by the P2 proxy (`juliet2`). They are not a fresh Round 3. No finding was labeled. Times are for one machine and are not pooled.

Machine, read on this host before the scans:

- CPU: 12th Gen Intel(R) Core(TM) i7-1255U, 10 cores, 12 logical processors
- RAM: 15.65 GB visible
- OS: Microsoft Windows 11 Pro 10.0.26200
- JDK on PATH, the JDK CodeQL reported as the system default: OpenJDK 21.0.12.1 Temurin (build 21.0.12.1+1-LTS)

Dataset: `C:\Users\joaqu\Downloads\jokalala-tests (2)\juliet2\scan`. It is not a git repository, so it has no commit. The tree contains 198 `.java` files, of which 10 sit under `testcasesupport`.

Analyzer commit: `20dcfdbcde1bb1498cc88983a74647bdaf0cda00`. `packages/vscode-code-analysis/src/core/java/` is unmodified at that commit. `java-engine.ts` last changed in `e539d8f9`. The worktree has other uncommitted edits. The release CLI rebuilt at 00:26 on 26 November 2026 was not invoked.

Semgrep was not invoked.

## 1. Jokalala Java engine

- Command: `npx tsx .cache/rerun-same-corpus-2026-11-26.ts`
- Working directory: `c:\Users\joaqu\jokalala\sprint-p2-wt`
- Binary: neither the release nor the debug CLI. The scan is `runJavaFlow` with `includeQualityChecks: false`, plus `analyzeJavaProject` when a directory has more than one file.
- Scope: 188 files. `testcasesupport` is excluded.
- Cache: no result cache. Each file was read from disk.
- Exit code: 0
- Process wall clock, including `npx` startup: 138.115 s
- Scan wall clock recorded by the script, after the file list was built: 16.672 s
- Emitted rows: 212, written to `jokalala/jok-juliet2.csv`
- The earlier file `.cache/round3/jok-juliet2-p2.csv` has 238 rows. All 212 rows of this run are among those 238. The 26 rows present only in the earlier file are `new FileInputStream(file)` where `file` is a `File`. Commit `19fa6975` (after that CSV was written, 08:25) suppresses `FileInputStream`/`FileReader` when the argument is an existing `File` handle. Each of those 26 files still has a CWE-22 row on the `new File(...)` line.
- Against `juliet2/juliet_truth.json`, a region counts as hit when a finding on that file has a line inside the region and a CWE equal to the file's CWE or to that CWE's parent in the Juliet manifest map (`CWE-23` and `CWE-36` accept `CWE-22`; `CWE-80`, `CWE-81`, and `CWE-83` accept `CWE-79`; `CWE-78` accepts `CWE-77`; `CWE-328` accepts `CWE-327`). Both CSVs classify the regions the same way: 129 bad regions hit, 62 bad regions missed, 29 good regions hit, 454 good regions missed. This tally is not the published TPR 0.70 / FPR 0.18. That published pair uses a different aggregation, and this sheet does not replace it.
- The CodeQL SARIF from invocation 4, with the 3 `testcasesupport` results left out, classifies the same regions as 81 bad hits, 110 bad misses, 12 good hits, and 471 good misses. That is also not the published CodeQL pair TPR 0.44 / FPR 0.05.

## 2. CodeQL pack resolve

- Command: `codeql pack download codeql/java-queries@1.12.1`
- Binary: `C:\Users\joaqu\AppData\Local\codeql-2.27.5\codeql\codeql.exe`
- Version printed by `codeql version`: CodeQL command-line toolchain release 2.27.5
- Pack: `codeql/java-queries` 1.12.1, `buildMetadata.sha` `ceeaafac4e629e0e39de04d40c719d7d18b4b612`, `buildMetadata.cliVersion` 2.27.5, dependency `codeql/java-all` 9.3.5
- Cache: the pack was already installed under `C:\Users\joaqu\.codeql\packages`. The command reported that it did not need to download any packs.
- Exit code: 0
- Wall clock: 41.329 s

## 3. CodeQL database create

- Command: `codeql database create db-juliet2 --language=java --source-root "C:\Users\joaqu\Downloads\jokalala-tests (2)\juliet2\scan" --build-mode=none --overwrite`
- Binary: the same `codeql.exe` as invocation 2
- Cache: the database directory did not exist before this command (cold database). The query pack was already installed.
- `codeql-database.yml` records `cliVersion: 2.27.5`, `buildMode: none`, `baselineLinesOfCode: 21250`, `finalised: true`
- The log says extraction used `build-mode=none` and the JDK on PATH. No Maven or Gradle build was run.
- Exit code: 0
- Wall clock: 389.96 s

## 4. CodeQL database analyze

- Command: `codeql database analyze db-juliet2 codeql/java-queries:codeql-suites/java-security-extended.qls --format=sarif-latest --output=juliet2.sarif --threads=0`
- Binary and pack: the same as invocations 2 and 3
- Cache: the query compilation cache was not cleared. This invocation is not a known-cold query run.
- The log says CodeQL scanned 198 of 198 Java/Kotlin files. That count includes `testcasesupport`, which invocation 1 excluded.
- Exit code: 0
- Wall clock: 200.35 s
- SARIF results: 150, across 17 rule ids, in `codeql/juliet2.sarif` (689436 bytes). These are emitted results. They are not labeled.

## 5. Jokalala on Vul4J, after the zip-slip receiver fix

- Command: `npx tsx .cache/rerun-same-corpus-2026-11-26.ts trackc`
- Working directory: `c:\Users\joaqu\jokalala\sprint-p2-wt`
- Binary: the TypeScript Java engine, not the Rust CLI
- Corpus: `C:\Users\joaqu\Downloads\jokalala-tests (2)\trackc2`, the 15 entries the P2 proxy already scored. Not a git repository.
- Exit code: 0
- Process wall clock: 108.280 s
- Scan wall clock recorded by the script: 96.989 s
- Output: `jokalala/trackc2/*.txt`

An earlier pass of the same command, before the receiver check, took 140.283 s of scan time and is not the result below. That pass added `Installer.java:272` (`new File(libs, file.getName())`) on both copies of VUL4J-37 because the file also contains a `ZipEntry`. The direct zip-slip pattern now requires the `getName()` receiver to be a declared `ZipEntry`. The Jest cases "flags new File(dest, entry.getName())" and "does not treat File.getName() as a zip entry when the file also uses ZipEntry" passed.

Against `.cache/round3/trackc2-jok-p2` (written 08:25 on 25 November, before the `FileInputStream(File)` suppression), 24 of the 30 files are identical. The six that differ have rows only in the earlier files, on both the vulnerable and the fixed copy:

- VUL4J-10: `DiskFileItem.java:416`, `new FileInputStream(outputFile)`
- VUL4J-58: `SubversionSCM.java:803`, `new FileReader(file)`
- VUL4J-37: four `FileInputStream`/`FileReader` lines on an existing `File`

VUL4J-24, VUL4J-43, and VUL4J-79 match the earlier files, including a finding on the vulnerable copy that the fixed copy does not have. This sheet does not turn those counts into a strict score.

## 6. CodeQL on the same Vul4J file sets

Each invocation stages only the files the Java engine read for that entry and tag, then runs `codeql database create --language=java --build-mode=none` and `codeql database analyze` with `codeql/java-queries:codeql-suites/java-security-extended.qls`, `--format=sarif-latest`, `--threads=0`. Binary: CodeQL 2.27.5, pack `codeql/java-queries` 1.12.1. These are not whole-project databases. A zero is a result on that file set. Times are per invocation and are not pooled. All thirty invocations have finished, all with exit code 0.

| Entry | Files | Create s | Analyze s | SARIF results |
| --- | ---: | ---: | ---: | ---: |
| VUL4J-7 vuln | 52 | 162.64 | 147.43 | 2 |
| VUL4J-7 fixed | 52 | 164.55 | 143.52 | 2 |
| VUL4J-10 vuln | 3 | 139.19 | 76.95 | 0 |
| VUL4J-10 fixed | 3 | 93.31 | 88.01 | 0 |
| VUL4J-13 vuln | 4 | 128.04 | 89.66 | 0 |
| VUL4J-13 fixed | 4 | 128.41 | 92.53 | 0 |
| VUL4J-15 vuln | 9 | 168.59 | 121.27 | 0 |
| VUL4J-15 fixed | 9 | 154.52 | 94.81 | 0 |
| VUL4J-24 vuln | 8 | 135.52 | 82.76 | 0 |
| VUL4J-24 fixed | 8 | 120.29 | 90.80 | 0 |
| VUL4J-29 vuln | 31 | 155.18 | 91.56 | 2 |
| VUL4J-29 fixed | 31 | 149.61 | 103.60 | 2 |

| VUL4J-32 vuln | 4 | 108.56 | 88.60 | 0 |
| VUL4J-32 fixed | 4 | 104.13 | 80.54 | 0 |
| VUL4J-33 vuln | 11 | 147.79 | 117.13 | 0 |
| VUL4J-33 fixed | 11 | 128.65 | 76.91 | 0 |
| VUL4J-35 vuln | 29 | 2788.33 | 98.24 | 0 |
| VUL4J-35 fixed | 29 | 173.76 | 124.11 | 0 |
| VUL4J-37 vuln | 142 | 16528.33 | 154.40 | 34 |
| VUL4J-37 fixed | 142 | 347.84 | 163.25 | 34 |
| VUL4J-43 vuln | 11 | 179.53 | 135.58 | 1 |
| VUL4J-43 fixed | 11 | 219.04 | 209.38 | 0 |
| VUL4J-47 vuln | 8 | 349.10 | 127.09 | 0 |
| VUL4J-47 fixed | 8 | 152.46 | 101.81 | 0 |
| VUL4J-51 vuln | 4 | 288.21 | 148.52 | 0 |
| VUL4J-51 fixed | 4 | 412.31 | 234.24 | 0 |
| VUL4J-58 vuln | 27 | 453.20 | 230.70 | 8 |
| VUL4J-58 fixed | 27 | 470.03 | 186.61 | 8 |
| VUL4J-79 vuln | 23 | 193.70 | 105.32 | 7 |
| VUL4J-79 fixed | 23 | 136.24 | 91.79 | 11 |

All thirty invocations finished with exit code 0. The script exited at 08:12 UTC on 26 November 2026. VUL4J-37 vulnerable spent 16528.33 s creating the database while buildless mode downloaded Maven jars. The fixed copy of the same files then created in 347.84 s. Both copies emitted 34 results: 28 `unsafe-deserialization`, 3 local temp-file results, 2 `unsafe-cert-trust`, and 1 `zipslip`. VUL4J-43 vulnerable emitted one result, rule `java/zipslip`, at `util/src/main/java/org/eclipse/rdf4j/common/io/ZipUtil.java` line 93. The fixed copy emitted none. VUL4J-47 and VUL4J-51 emitted none on either copy. VUL4J-58 emitted the same 8 results on both copies: 5 `log-injection`, 2 `regex-injection`, and 1 local temp-file result. VUL4J-79 vulnerable emitted 7 results: 4 `zipslip` and 3 local temp-file results. The fixed copy emitted those same 7 plus 4 `partial-path-traversal` results. Logs and SARIF files are in `codeql/trackc2/`. No row has been labeled.

## Not run

The mall checkout is not in `C:\Users\joaqu\Downloads\jokalala-tests (2)`. No fresh Juliet draw, Vul4J set, or mall checkout was scanned.
