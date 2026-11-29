"""Unweighted Cohen's kappa on draft notes only.

Reads subagent_a.draft_label and subagent_b.draft_label from the four
evidence packets. Does not read matthew_label or frederico_label as inputs.
Does not write a resolution. The result is not reviewer agreement.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

CATEGORIES = ("TP", "FP", "Info", "Noise")
TARGETS = ("juice-shop", "immich", "webgoat", "petclinic")


def cohen_kappa(pairs: list[tuple[str, str]]) -> dict:
    n = len(pairs)
    observed = sum(a == b for a, b in pairs) / n
    left = Counter(a for a, _ in pairs)
    right = Counter(b for _, b in pairs)
    expected = sum((left[c] / n) * (right[c] / n) for c in CATEGORIES)
    kappa = None if expected == 1 else (observed - expected) / (1 - expected)
    matrix = {a: {b: 0 for b in CATEGORIES} for a in CATEGORIES}
    for a, b in pairs:
        matrix[a][b] += 1
    return {
        "n": n,
        "po": observed,
        "pe": expected,
        "kappa": kappa,
        "matrix_rows_A_cols_B": matrix,
    }


def main() -> None:
    root = Path(__file__).resolve().parent
    report: dict = {
        "statistic": "unweighted Cohen kappa",
        "raters": ["subagent_a.draft_label", "subagent_b.draft_label"],
        "categories": list(CATEGORIES),
        "not": "reviewer kappa; not an input to P, R, or F1",
        "resolution": "disagreements are kept; resolution is empty",
        "targets": {},
    }
    pooled: list[tuple[str, str]] = []
    for target in TARGETS:
        packet = json.loads((root / f"{target}-evidence-packet.json").read_text(encoding="utf-8"))
        pairs: list[tuple[str, str]] = []
        disagreements = []
        for row in packet["rows"]:
            if row["matthew_label"] != "" or row["frederico_label"] != "":
                raise SystemExit(f"{row['id']} has a reviewer label; this script must not run on labeled rows")
            a = row["subagent_a"]["draft_label"]
            b = row["subagent_b"]["draft_label"]
            if a not in CATEGORIES or b not in CATEGORIES:
                raise SystemExit(f"{row['id']} has a draft word outside {CATEGORIES}")
            pairs.append((a, b))
            if a != b:
                disagreements.append(
                    {
                        "id": row["id"],
                        "file": row["file"],
                        "line": row["line"],
                        "cwe": row["cwe"],
                        "draft_a": a,
                        "draft_b": b,
                        "resolution": "",
                    }
                )
        pooled.extend(pairs)
        report["targets"][target] = {**cohen_kappa(pairs), "disagreements": disagreements}
    report["pooled"] = cohen_kappa(pooled)
    report["pooled"]["note"] = "Stacks the four templates. Not a pre-registered endpoint."
    dest = root / "draft-kappa.json"
    dest.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(dest)


if __name__ == "__main__":
    main()
