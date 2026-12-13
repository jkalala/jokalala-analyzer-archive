#!/usr/bin/env python3
import argparse, json, sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

def load_expected(name):
    return json.loads((ROOT / "reproducibility" / "expected-results" / name).read_text(encoding="utf-8"))

def count_labels(path):
    total = Counter()
    n = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        lab = json.loads(line).get("label") or "UNLABELED"
        if lab == "":
            lab = "UNLABELED"
        total[lab] += 1
        n += 1
    return n, total

def paper1():
    exp = load_expected("paper1-reviewer2.json")
    base = ROOT / "paper1-buildless-taint" / "confirmatory" / "review" / "reviewer-02"
    errors = []
    for sheet, key in (("sheet-a-labeled.jsonl", "sheet_a"), ("sheet-b-labeled.jsonl", "sheet_b")):
        n, total = count_labels(base / sheet)
        e = exp[key]
        if n != e["rows"]:
            errors.append(f"{key} rows {n} != {e['rows']}")
        for lab in ("TP", "FP", "Info", "Noise", "UNLABELED"):
            if total.get(lab, 0) != e.get(lab, 0):
                errors.append(f"{key} {lab} {total.get(lab,0)} != {e.get(lab,0)}")
    return errors

def paper2():
    # Offline: verify Experiment B freeze counts; do not claim Stage-2-on success.
    exp = load_expected("experiment-b.json")
    man = json.loads((ROOT / "paper2-fail-closed-postprocessor" / "experiment-b" / "results" / "extraction-v2-panel20" / "extraction-manifest.json").read_text(encoding="utf-8"))
    n = sum(1 for line in (ROOT / "paper2-fail-closed-postprocessor" / "experiment-b" / "results" / "extraction-v2-panel20" / "candidates-frozen.jsonl").read_text(encoding="utf-8").splitlines() if line.strip())
    errors = []
    if man.get("repositoriesExtracted") != exp["K"]:
        errors.append(f"K {man.get('repositoriesExtracted')} != {exp['K']}")
    if man.get("totalDistinctCandidates") != exp["N"] or n != exp["N"]:
        errors.append(f"N mismatch manifest={man.get('totalDistinctCandidates')} jsonl={n} expected={exp['N']}")
    # Ensure blind keys exist but are not required to be opened
    bk = ROOT / "paper2-fail-closed-postprocessor" / "experiment-b" / "results" / "extraction-v2-panel20" / "blind-key.json"
    if not bk.exists():
        errors.append("blind-key.json missing in authoritative tree (sealed file should exist locally for custodians)")
    return errors

def paper3():
    exp = load_expected("paper3.json")
    score = ROOT / "paper3-legacy-agreement" / "results" / "l2-security" / "adjudication-score.json"
    errors = []
    if exp["require_score_file"] and not score.exists():
        errors.append("adjudication-score.json missing")
    else:
        data = json.loads(score.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict) or not data:
            errors.append("adjudication-score.json empty/invalid")
    return errors

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--paper", type=int, choices=[1,2,3])
    args = ap.parse_args()
    papers = [1,2,3] if args.all or args.paper is None else [args.paper]
    # default when called without args from reproduce --all handled externally
    if args.paper is None and not args.all:
        papers = [1,2,3]
    all_errors = []
    for p in papers:
        fn = {1: paper1, 2: paper2, 3: paper3}[p]
        errs = fn()
        if errs:
            print(f"PAPER {p}: FAIL")
            for e in errs:
                print(" ", e)
            all_errors.extend(errs)
        else:
            print(f"PAPER {p}: PASS")
    return 1 if all_errors else 0

if __name__ == "__main__":
    sys.exit(main())
