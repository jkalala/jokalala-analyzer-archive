#!/usr/bin/env python3
"""Summarize SARIF 2.1.0 runs and score an adjudication file when one exists.

Unlabeled findings are counted. Precision and recall are printed only for
findings that have a TP or FP label. Info/Noise is excluded from both.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections import Counter
from pathlib import Path


SOURCE_SUFFIXES = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".java"}
SKIP_DIRS = {
    "node_modules",
    "dist",
    "build",
    "target",
    ".git",
    ".next",
    "coverage",
    "vendor",
}


def normalize_cwe(text: str) -> str | None:
    upper = text.upper()
    marker = upper.find("CWE-")
    if marker < 0:
        return None
    digits = []
    for ch in upper[marker + 4 :]:
        if ch.isdigit():
            digits.append(ch)
        else:
            break
    if not digits:
        return None
    return "CWE-" + str(int("".join(digits)))


def summarize_sarif(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    results = []
    for run in data.get("runs", []):
        rules = {
            r.get("id"): r
            for r in run.get("tool", {}).get("driver", {}).get("rules", [])
            if r.get("id")
        }
        for res in run.get("results", []):
            rule_id = res.get("ruleId") or "unknown"
            level = res.get("level") or "warning"
            has_flow = bool(res.get("codeFlows"))
            tags = rules.get(rule_id, {}).get("properties", {}).get("tags", []) or []
            cwes = []
            for tag in [*tags, rule_id]:
                normalized = normalize_cwe(str(tag))
                if normalized and normalized not in cwes:
                    cwes.append(normalized)
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            artifact = loc.get("artifactLocation", {}).get("uri", "")
            region = loc.get("region", {})
            results.append(
                {
                    "ruleId": rule_id,
                    "level": level,
                    "hasFlow": has_flow,
                    "cwes": cwes,
                    "file": str(artifact).replace("\\", "/"),
                    "line": region.get("startLine"),
                }
            )
    return results


def count_loc(repo: Path) -> int:
    total = 0
    for path in repo.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in SOURCE_SUFFIXES:
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        try:
            total += sum(1 for _ in path.open("r", encoding="utf-8", errors="ignore"))
        except OSError:
            continue
    return total


def load_labels(path: Path) -> dict[tuple, str]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    rows = raw.get("findings", raw if isinstance(raw, list) else [])
    labels = {}
    for row in rows:
        key = (
            str(row.get("file", "")).replace("\\", "/"),
            int(row["line"]) if row.get("line") is not None else None,
            str(row.get("cwe") or row.get("ruleId") or ""),
        )
        labels[key] = str(row.get("label", "")).upper()
    return labels


def catalog_from_rows(rows: list[dict]) -> list[dict]:
    """One ground-truth item per vulnerability id.

    A row with sourceLine and sinkLine is one item. A legacy row that has only
    line uses that line as both ends and a synthetic id, so older label files
    still score. The id is the join key. Path, line, and CWE are not.
    """
    catalog = []
    for row in rows:
        file_name = str(row.get("file", "")).replace("\\", "/")
        cwe = str(row.get("cwe") or row.get("ruleId") or "")
        sink = row.get("sinkLine", row.get("line"))
        source = row.get("sourceLine", sink)
        vuln_id = row.get("id") or row.get("vulnId")
        if not vuln_id:
            vuln_id = f"{file_name}|{cwe}|{sink}"
        catalog.append(
            {
                "id": str(vuln_id),
                "file": file_name,
                "cwe": cwe,
                "source": int(source) if source is not None else None,
                "sink": int(sink) if sink is not None else None,
                "label": str(row.get("label", "")).upper(),
            }
        )
    return catalog


def load_catalog(path: Path) -> list[dict]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    rows = raw.get("vulnerabilities", raw.get("findings", raw if isinstance(raw, list) else []))
    return catalog_from_rows(rows)


def finding_matches_vulnerability(item: dict, vuln: dict) -> bool:
    if item.get("file") != vuln["file"]:
        return False
    cwe = item["cwes"][0] if item.get("cwes") else ""
    if vuln["cwe"] and vuln["cwe"] not in {cwe, item.get("ruleId") or ""}:
        return False
    line = item.get("line")
    return line is not None and line in {vuln["source"], vuln["sink"]}


def score_vulnerabilities(items: list[dict], catalog: list[dict]) -> dict:
    """Score at vulnerability granularity.

    A finding matches an item when the file and CWE agree and the reported
    line is that item's source line or its sink line. Two items on one line
    stay distinct because their identifiers and CWE values differ. Recall uses
    unique true-positive identifiers. Precision uses emitted findings.
    """
    tp_ids = set()
    fn_ids = set()
    matched_tp = matched_fp = info = unlabeled = 0
    expected_tp = {vuln["id"] for vuln in catalog if vuln["label"] == "TP"}
    for vuln in catalog:
        hits = [item for item in items if finding_matches_vulnerability(item, vuln)]
        if vuln["label"] == "TP":
            if hits:
                tp_ids.add(vuln["id"])
            else:
                fn_ids.add(vuln["id"])
    for item in items:
        hits = [vuln for vuln in catalog if finding_matches_vulnerability(item, vuln)]
        if not hits:
            unlabeled += 1
            continue
        labels = {vuln["label"] for vuln in hits}
        if "TP" in labels:
            matched_tp += 1
        elif "FP" in labels:
            matched_fp += 1
        elif labels & {"INFO", "NOISE"}:
            info += 1
        else:
            unlabeled += 1
    precision = matched_tp / (matched_tp + matched_fp) if matched_tp + matched_fp else None
    recall = (
        len(tp_ids) / (len(tp_ids) + len(fn_ids))
        if expected_tp and (len(tp_ids) + len(fn_ids))
        else None
    )
    if precision is None or recall is None:
        f1 = None
    elif precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return {
        "tp": len(tp_ids),
        "fp": matched_fp,
        "fn": len(fn_ids) if expected_tp else None,
        "info": info,
        "unlabeled": unlabeled,
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def score(items: list[dict], labels: dict[tuple, str]) -> dict:
    tp = fp = fn_labeled = info = unlabeled = 0
    for item in items:
        cwe = item["cwes"][0] if item["cwes"] else ""
        label = labels.get((item["file"], item["line"], cwe))
        if label is None:
            label = labels.get((item["file"], item["line"], item["ruleId"]))
        if label is None:
            unlabeled += 1
            continue
        if label == "TP":
            tp += 1
        elif label == "FP":
            fp += 1
        elif label in {"INFO", "NOISE"}:
            info += 1
        else:
            unlabeled += 1
    precision = tp / (tp + fp) if tp + fp else None
    # Recall needs the adjudicated vulnerable set, which lives in the label
    # file as rows with label TP even when no tool reported them. Those rows
    # use file/line/cwe and label TP. A tool's FN is a TP label with no hit.
    expected_tp = {
        key
        for key, label in labels.items()
        if label == "TP"
    }
    hit_tp = set()
    for item in items:
        cwe = item["cwes"][0] if item["cwes"] else ""
        for key in ((item["file"], item["line"], cwe), (item["file"], item["line"], item["ruleId"])):
            if labels.get(key) == "TP":
                hit_tp.add((item["file"], item["line"], cwe or item["ruleId"]))
    fn = len(expected_tp - hit_tp) if expected_tp else 0
    recall = (len(hit_tp) / (len(hit_tp) + fn)) if expected_tp and (len(hit_tp) + fn) else None
    if precision is None or recall is None:
        f1 = None
    elif precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn if expected_tp else None,
        "info": info,
        "unlabeled": unlabeled,
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def write_sample(items: list[dict], dest: Path, n: int, seed: int) -> None:
    rng = random.Random(seed)
    picked = items if len(items) <= n else rng.sample(items, n)
    rows = [
        {
            "file": item["file"],
            "line": item["line"],
            "ruleId": item["ruleId"],
            "cwe": item["cwes"][0] if item["cwes"] else "",
            "label": "",
        }
        for item in picked
    ]
    dest.write_text(json.dumps({"findings": rows}, indent=2) + "\n", encoding="utf-8")


def print_summary(name: str, items: list[dict], loc: int | None, labels: dict | None) -> None:
    levels = Counter(item["level"] for item in items)
    flows = sum(1 for item in items if item["hasFlow"])
    cwes = Counter(cwe for item in items for cwe in item["cwes"])
    print(f"=== {name} ===")
    print(f"Total: {len(items)} | Levels: {dict(levels)} | With Taint Flow: {flows}")
    print(f"Top CWEs: {cwes.most_common(5)}")
    if loc:
        density = len(items) / (loc / 10000) if loc else 0
        print(f"LOC: {loc} | Alerts per 10k LOC: {density:.2f}")
    if labels is not None:
        scored = score(items, labels)
        def fmt(value):
            return "n/a" if value is None else f"{value:.3f}"
        print(
            "Adjudicated:"
            f" TP={scored['tp']} FP={scored['fp']} FN={scored['fn']}"
            f" info={scored['info']} unlabeled={scored['unlabeled']}"
            f" P={fmt(scored['precision'])} R={fmt(scored['recall'])} F1={fmt(scored['f1'])}"
        )
    print()


def self_check() -> None:
    sample = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {
                                "id": "js-exec-variable-command",
                                "properties": {"tags": ["external/cwe/cwe-078", "CWE-78"]},
                            }
                        ]
                    }
                },
                "results": [
                    {
                        "ruleId": "js-exec-variable-command",
                        "level": "error",
                        "codeFlows": [{"threadFlows": []}],
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/a.ts"},
                                    "region": {"startLine": 4},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "CWE-89",
                        "level": "warning",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/b.ts"},
                                    "region": {"startLine": 9},
                                }
                            }
                        ],
                    },
                ],
            }
        ]
    }
    path = Path(__file__).with_name("_self-check.sarif")
    path.write_text(json.dumps(sample), encoding="utf-8")
    try:
        items = summarize_sarif(path)
        assert len(items) == 2
        assert items[0]["hasFlow"] is True
        assert "CWE-78" in items[0]["cwes"]
        assert items[1]["cwes"] == ["CWE-89"]
        labels = {
            ("src/a.ts", 4, "CWE-78"): "FP",
            ("src/b.ts", 9, "CWE-89"): "TP",
            ("src/missing.ts", 1, "CWE-22"): "TP",
        }
        scored = score(items, labels)
        assert scored["tp"] == 1 and scored["fp"] == 1 and scored["fn"] == 1
        assert scored["precision"] == 0.5
        assert abs(scored["recall"] - 0.5) < 1e-9
        both_zero = score(
            [
                {
                    "file": "src/a.ts",
                    "line": 4,
                    "cwes": ["CWE-78"],
                    "ruleId": "r",
                }
            ],
            {
                ("src/a.ts", 4, "CWE-78"): "FP",
                ("src/missing.ts", 1, "CWE-22"): "TP",
            },
        )
        assert both_zero["precision"] == 0
        assert both_zero["recall"] == 0
        assert both_zero["f1"] == 0.0
        source_hit = score_vulnerabilities(
            [
                {
                    "file": "src/a.ts",
                    "line": 2,
                    "cwes": ["CWE-89"],
                    "ruleId": "sql",
                }
            ],
            catalog_from_rows(
                [
                    {
                        "id": "V1",
                        "file": "src/a.ts",
                        "cwe": "CWE-89",
                        "sourceLine": 2,
                        "sinkLine": 10,
                        "label": "TP",
                    }
                ]
            ),
        )
        assert source_hit["tp"] == 1 and source_hit["fn"] == 0
        collision = score_vulnerabilities(
            [
                {
                    "file": "src/a.ts",
                    "line": 4,
                    "cwes": ["CWE-89"],
                    "ruleId": "sql",
                }
            ],
            catalog_from_rows(
                [
                    {
                        "id": "V1",
                        "file": "src/a.ts",
                        "cwe": "CWE-89",
                        "line": 4,
                        "label": "TP",
                    },
                    {
                        "id": "V2",
                        "file": "src/a.ts",
                        "cwe": "CWE-79",
                        "line": 4,
                        "label": "TP",
                    },
                ]
            ),
        )
        assert collision["tp"] == 1 and collision["fn"] == 1
    finally:
        path.unlink(missing_ok=True)
    print("self-check ok")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("out_dir", nargs="?", type=Path)
    parser.add_argument("--repo", type=Path)
    parser.add_argument("--labels", type=Path)
    parser.add_argument("--sample", type=int, default=0)
    parser.add_argument("--seed", type=int, default=20261125)
    parser.add_argument("--self-check", action="store_true")
    args = parser.parse_args()
    if args.self_check:
        self_check()
        return 0
    if args.out_dir is None:
        parser.error("out_dir is required")
    loc = count_loc(args.repo) if args.repo else None
    catalog = None
    labels = None
    if args.labels:
        raw_labels = json.loads(args.labels.read_text(encoding="utf-8"))
        if isinstance(raw_labels, dict) and raw_labels.get("vulnerabilities"):
            catalog = load_catalog(args.labels)
        else:
            labels = load_labels(args.labels)
    files = sorted(args.out_dir.glob("*.sarif"))
    if not files:
        print(f"no SARIF files in {args.out_dir}", file=sys.stderr)
        return 1
    combined = []
    for sarif_file in files:
        items = summarize_sarif(sarif_file)
        combined.extend(items)
        if catalog is not None:
            scored = score_vulnerabilities(items, catalog)

            def fmt(value):
                return "n/a" if value is None else f"{value:.3f}"

            print(f"=== {sarif_file.name} ===")
            print(
                "Vulnerabilities:"
                f" TP={scored['tp']} FP={scored['fp']} FN={scored['fn']}"
                f" info={scored['info']} unlabeled={scored['unlabeled']}"
                f" P={fmt(scored['precision'])} R={fmt(scored['recall'])} F1={fmt(scored['f1'])}"
            )
            print()
        else:
            print_summary(sarif_file.name, items, loc, labels)
    if args.sample:
        dest = args.out_dir / "adjudication-sample.json"
        write_sample(combined, dest, args.sample, args.seed)
        written = min(args.sample, len(combined))
        print(f"wrote {dest} ({written} rows, seed {args.seed})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
