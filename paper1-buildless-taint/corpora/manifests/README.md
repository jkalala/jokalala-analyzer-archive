# Corpora

The trees are in the parent directory. Pins and file lists are in this directory.

Each third-party tree keeps the license in its own directory. This archive does not relicense it.

| Directory | Commit | License in the tree |
| --- | --- | --- |
| `juice-shop` | `c9f99228d9d56afb5f5ca7925376292f7fa44b13` | MIT |
| `immich` | `eb97880e569b7f614261efa62e2512a0bac50d71` | AGPL-3.0 |
| `webgoat` | `4e98f1cbbf896fdd06edcc9930515ebe0ade7c69` | GPL-2.0-or-later |
| `petclinic` | `500158f732419217507c7656904b8e6aa1bcc0d6` | Apache-2.0 |
| `mall` | `dcaa93b3150352e5044708d7211b5bed0af4509f` | Apache-2.0 |

`corpus.json` records the same four pins. The checkouts have no `.git` directory. The commit above is the commit that was fetched.

| Directory | What it is |
| --- | --- |
| `juliet` | 215-file Juliet Java slice from `Downloads\jokalala-tests (2)\juliet`. This is not the full NIST suite. |
| `juliet2` | 199-file Juliet Java slice from `Downloads\jokalala-tests (2)\juliet2`, the 26 November set. `juliet_truth.json` is inside it. This is not the full NIST suite. |
| `juliet3-src` | The Juliet slice that was drawn for the 27 November run. The file list is `juliet3-file-list.txt`. |
| `trackc2` | The 15 Vul4J directory trees from `Downloads\jokalala-tests (2)\trackc2`. Git history and `_clones` were not copied. `trackc_truth.json` is the manifest beside this directory. |
| `vul4j-filesets` | The smaller Vul4J parent and patch slices used on 27 November. `vul4j-filesets.json` and `vul4j-fifteen.json` are the manifests. |
| `gate-fixture` | The gate fixture. The candidate string is the public AWS documentation key `AKIAIOSFODNN7EXAMPLE`. |

The full NIST Juliet suite is not here. The Vul4J checkouts that had no files are not here. CodeQL database directories from that download were not copied. The measurement-machine databases are under `paper1-buildless-taint/results/codeql-databases/`.
