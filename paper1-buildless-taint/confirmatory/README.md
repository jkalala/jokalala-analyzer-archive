# Confirmatory freeze

This note records the clean release used for the confirmatory runs. It is not a result table. Precision, recall, \(F_1\), and kappa are not here. Both reviewer columns are empty. Zenodo issued `10.5281/zenodo.24696667` for archive tag `v1.7.0-ablation`. That release contains the Paper 1 PDF and this note. It does not contain the confirmatory binary, SARIF, logs, or label files. Zenodo issued `10.5281/zenodo.24698383` for archive tag `v1.8.0-codeql-rerun`. That release contains the Paper 1 PDF with the CodeQL alert counts. It does not contain the confirmatory binary, SARIF, logs, or label files. Zenodo issued `10.5281/zenodo.24698618` for archive tag `v1.9.0-vul4j-files`. That release contains the Paper 1 PDF with the Vul4J file-set alert counts. It does not contain the confirmatory binary, SARIF, logs, or label files.

| Item | Value |
| --- | --- |
| Commit | `c6086f73b00368a9cdc4df8c86956dcf72e380e4` |
| `GIT_DIRTY` | `false` |
| Binary SHA-256 | `B1352D32C0D06BA3292A49982C73CE4DB5A9EF48784132B3C36862796185D68F` |
| Binary bytes | 5,612,032 |
| Build time | 2026-11-29 18:58:58 UTC |
| Backend | `local` |
| Rule-pack tree SHA-256 | `CDD66238C9640C8853F2E2E4E2525B2041A7807D3492F5E17C38C2088019B307` |

Gate C arms A–F finished on this binary. Arm G was not started. The CLI severity totals are in Paper 1 and are not precision or recall. CodeQL 2.27.5 finished create and analyze on the same four pins. Paper 1 records those SARIF result counts. They are not precision or recall. The fifteen Vul4J diff-tree file sets were scanned with the same freeze binary. Paper 1 records those alert counts. They are not precision or recall. Both reviewer columns are empty. Zenodo issued `10.5281/zenodo.24698917` for archive tag `v1.10.0-confirmatory-artifacts`. That tag contains `binary/jokalala.exe`, `runs/`, `review/`, and `vul4j-filesets/`. The review sheets still have empty label columns. The mall production-Java scan is under `runs/2026-11-30/mall/`. Paper 1 records that alert count. It is not precision or recall, it is not the unrecorded Round 2 commit, and it is not pooled with the November offline-fallback run. Zenodo issued `10.5281/zenodo.24699643` for archive tag `v1.11.0-mall`. That tag is commit `1ce47ee7` and contains the mall scan and the Paper 1 PDF that records the alert count. The tag was not moved. Arm G and a Juice Shop or Immich history replay are not included because those runs were not made. The published SARIF files do not contain PEM key bodies. The Paper 1 source in `docs/papers/jokalala-paper1.tex` names the same binary, cites Zenodo versions `v1.9.0-vul4j-files` (`10.5281/zenodo.24698618`), `v1.10.0-confirmatory-artifacts` (`10.5281/zenodo.24698917`), and `v1.11.0-mall` (`10.5281/zenodo.24699643`), and keeps \(P\), \(R\), and \(F_1\) as not reported. The November files under `binaries/` and `results/` stay the exploratory record.
