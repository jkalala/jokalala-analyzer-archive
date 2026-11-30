# Confirmatory review sheet

This sheet is for Mathhew Collins and Frederico Martins. They label independently under Gate C section C1. The engine author does not label a row. A model draft is not a label.

`full-tree-sheet.jsonl` is the blinded extract of the four full-tree SARIF files from `docs/papers/confirmatory/runs/2026-11-29/`. Each row has the file path, the line, the CWE, and the message. `matthew_label`, `frederico_label`, `unblinded`, and `resolution` are empty. The tool name and the rule identifier are not columns. Agreement is computed only after both label columns are filled.

| Repository | Rows |
| --- | ---: |
| Juice Shop | 3032 |
| Immich | 7814 |
| WebGoat | 612 |
| PetClinic | 46 |

Twenty-three rows have an empty `cwe`. Their rules are `potential-memory-leak`, `unbounded-data-fetching`, and `synchronous-operations-blocking-event-loop`, and those rules have no CWE tag. The CWE was not filled in.

Sink-only and trace-aware SARIF files in the same run directory are scope runs of the same binary. They are not a second label sheet. The first Juice Shop trace-aware attempt, `juice-shop/trace-aware/`, has no SARIF. The retry with a SARIF is `juice-shop/trace-aware-longpaths/`.

`codeql-sheet.jsonl` is the blinded extract of the four CodeQL SARIF files in `docs/papers/confirmatory/runs/2026-11-30/codeql/`. The columns match the sheet above. The rule identifier is not a column. A row's `cwe` lists every CWE tag on that query, in the query's order. It is not a chosen primary CWE, and it is not a reviewer label. Both label columns are empty. PetClinic's SARIF has no results, so it contributes no rows.

| Repository | Rows |
| --- | ---: |
| Juice Shop | 93 |
| Immich | 24 |
| WebGoat | 72 |
| PetClinic | 0 |

No one has been asked to fill either sheet.
