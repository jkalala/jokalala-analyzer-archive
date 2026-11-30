# CodeQL confirmatory invocations, 30 November 2026

These four invocations are the Round 3 CodeQL rerun. They are not the 26 November volume table. Semgrep was not invoked. The Jokalala binary was not used. The operating-system file cache was not flushed. Cold and warm were not separated.

Host, read on this machine after the runs: Windows 11 Pro 10.0.26200, 12th Gen Intel Core i7-1255U, 10 cores, 12 logical processors, 16,806,248,448 bytes of physical memory.

CodeQL command-line toolchain 2.27.5 at `C:\Users\joaqu\codeql-tools\codeql\codeql.exe`. Each analysis passed `--format=sarif-latest --output=run.sarif --threads=0`. The database directory was removed after the SARIF file was saved. Checkouts were clean and still on the pins below after analyze.

| Repository | Pin | Pack | Suite | Create | Analyze | SARIF results |
| --- | --- | --- | --- | --- | --- | ---: |
| PetClinic | `500158f732419217507c7656904b8e6aa1bcc0d6` | `codeql/java-queries` 1.12.1 | `codeql/java-queries:codeql-suites/java-security-extended.qls` | `--language=java --build-mode=none`, exit 0, 1087.093 s | exit 0, 277.406 s | 0 |
| WebGoat | `4e98f1cbbf896fdd06edcc9930515ebe0ade7c69` | `codeql/java-queries` 1.12.1 | `codeql/java-queries:codeql-suites/java-security-extended.qls` | `--language=java --build-mode=none`, exit 0, 1101.875 s | exit 0, 201.610 s | 72 |
| Juice Shop | `c9f99228d9d56afb5f5ca7925376292f7fa44b13` | `codeql/javascript-queries` 2.5.1 | `codeql/javascript-queries:codeql-suites/javascript-security-extended.qls` | `--language=javascript`, no `--build-mode` and no `--command`, exit 0, 268.626 s | exit 0, 366.156 s | 93 |
| Immich | `eb97880e569b7f614261efa62e2512a0bac50d71` | `codeql/javascript-queries` 2.5.1 | `codeql/javascript-queries:codeql-suites/javascript-security-extended.qls` | `--language=javascript`, no `--build-mode` and no `--command`, exit 0, 384.937 s | exit 0, 543.055 s | 24 |

The result counts are SARIF alert counts. They are not precision or recall.

PetClinic analyze logged two errors for `java/csrf-unprotected-request-type`: the start nodes `initUpdateOwnerForm` and `initUpdateForm` do not appear in the path graph. WebGoat analyze logged one error for the same rule: the start node `login` does not appear in the path graph. Both analyzes still exited 0.
