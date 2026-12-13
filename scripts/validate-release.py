#!/usr/bin/env python3
import json, subprocess, sys, zipfile
from pathlib import Path
root = Path(__file__).resolve().parents[1]
report = {"checks": [], "built_for": "v1.30.0-research-reproducibility"}

def check(name, pred, detail=""):
    report["checks"].append({"name": name, "pass": bool(pred), "detail": detail})
    print(("PASS" if pred else "FAIL"), name, detail)

# manuscripts
for rel, digest in [
    ("manuscripts/current/JOKALALA-Paper-1-v1.1.pdf", "CB36991AFB1EA6BC417F6EB70C3D1CFAD49FBA1CAD67C603454F6BE6BF3AD898"),
    ("manuscripts/current/JOKALALA-Paper-2-v1.1.pdf", "339EEE26D8C4DA7EF4F9EA34A5A3AD81C2FE2B8A7D49ECD1C25B8D6D33BFD776"),
    ("manuscripts/current/JOKALALA-Paper-3-v1.0.pdf", "6D79769A22A0457B6932BA08A5DFF76F8C4C177191A2EE08C1947BBAE12266BE"),
]:
    p = root/rel
    import hashlib
    h = hashlib.sha256(p.read_bytes()).hexdigest().upper() if p.exists() else None
    check(f"pdf:{rel}", p.exists() and h==digest, h or "missing")

# no blind keys in dist zips
dist = root/"dist"/"zenodo-v1.30.0"
blind_hits = []
if dist.exists():
    for zpath in dist.glob("*.zip"):
        with zipfile.ZipFile(zpath) as zf:
            for name in zf.namelist():
                if name.endswith("blind-key.json"):
                    blind_hits.append(f"{zpath.name}:{name}")
check("no_public_blind_keys", len(blind_hits)==0, str(blind_hits))

# credential patterns in new docs (heuristic)
cred_hits = []
for path in (root/"00-START-HERE.md", root/"RIGHTS-AND-REUSE.md", root/"zenodo"/"METADATA.json"):
    text = path.read_text(encoding="utf-8", errors="ignore")
    if "AKIA" in text or "BEGIN PRIVATE KEY" in text:
        cred_hits.append(str(path))
check("no_credential_markers_in_core_docs", len(cred_hits)==0, str(cred_hits))

# offline recalc
rc = subprocess.call([sys.executable, str(root/"reproducibility"/"validation"/"run_offline.py"), "--all"])
check("offline_recalc", rc==0, f"exit={rc}")

rc = subprocess.call([sys.executable, str(root/"scripts"/"validate-citations.py")])
check("citations", rc==0)
rc = subprocess.call([sys.executable, str(root/"scripts"/"validate-metadata.py")])
check("metadata", rc==0)

# links in 00-START-HERE (markdown links only)
start = (root/"00-START-HERE.md").read_text(encoding="utf-8")
import re
missing_links = []
for rel in re.findall(r"\[[^\]]+\]\(([^)]+)\)", start):
    if rel.startswith("http") or rel.startswith("#") or rel.startswith("mailto:"):
        continue
    if not (root/rel).exists():
        missing_links.append(rel)
check("start_here_links", len(missing_links)==0, str(missing_links[:10]))

report["summary"] = {
    "passed": sum(1 for c in report["checks"] if c["pass"]),
    "failed": sum(1 for c in report["checks"] if not c["pass"]),
}
(root/"VALIDATION-REPORT.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
lines = ["# Validation report", "", f"Passed: {report['summary']['passed']}", f"Failed: {report['summary']['failed']}", ""]
for c in report["checks"]:
    lines.append(f"- {'PASS' if c['pass'] else 'FAIL'}: {c['name']} ({c['detail']})")
(root/"VALIDATION-REPORT.md").write_text("\n".join(lines)+"\n", encoding="utf-8")
sys.exit(0 if report["summary"]["failed"]==0 else 1)
