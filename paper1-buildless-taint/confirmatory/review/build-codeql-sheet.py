import json
from pathlib import Path

base = Path(r"C:\Users\joaqu\jokalala\sprint-p2-wt\docs\papers\confirmatory\runs\2026-11-30\codeql")
review = Path(r"C:\Users\joaqu\jokalala\sprint-p2-wt\docs\papers\confirmatory\review")
repos = ["juice-shop", "immich", "webgoat", "petclinic"]
rows = []
keys = []
secret_hits = []
rule_in_message = 0
empty_cwe = 0
multi_cwe = 0

for repo in repos:
    sarif_path = base / repo / "run.sarif"
    data = json.loads(sarif_path.read_text(encoding="utf-8"))
    run = data["runs"][0]
    rules = {rule["id"]: rule for rule in run["tool"]["driver"].get("rules", [])}
    for index, result in enumerate(run.get("results") or [], start=1):
        rule_id = result.get("ruleId") or ""
        tags = rules.get(rule_id, {}).get("properties", {}).get("tags", [])
        cwes = []
        for tag in tags:
            prefix = "external/cwe/cwe-"
            if tag.startswith(prefix):
                number = tag[len(prefix):]
                cwes.append("CWE-" + str(int(number)))
        if not cwes:
            empty_cwe += 1
        if len(cwes) > 1:
            multi_cwe += 1
        location = result["locations"][0]["physicalLocation"]
        message = result.get("message", {}).get("text") or ""
        if rule_id and rule_id in message:
            rule_in_message += 1
        lowered = message.lower()
        if "begin private key" in lowered or "begin rsa private key" in lowered or "akia" in lowered:
            secret_hits.append(f"{repo}-{index:05d}")
            message = "[message omitted: private-key material]"
        row_id = f"{repo}-{index:05d}"
        rows.append({
            "row": row_id,
            "repository": repo,
            "path": location["artifactLocation"]["uri"],
            "line": location.get("region", {}).get("startLine", ""),
            "cwe": ",".join(cwes),
            "message": message,
            "matthew_label": "",
            "frederico_label": "",
            "unblinded": "",
            "resolution": "",
        })
        keys.append({
            "row": row_id,
            "repository": repo,
            "ruleId": rule_id,
            "sarif": str(sarif_path),
        })

sheet = review / "codeql-sheet.jsonl"
key_path = base / "sheet-key.jsonl"
sheet.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
key_path.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in keys), encoding="utf-8")
print(f"rows={len(rows)} empty_cwe={empty_cwe} multi_cwe={multi_cwe} rule_in_message={rule_in_message} secrets={len(secret_hits)}")
for repo in repos:
    print(repo, sum(1 for row in rows if row["repository"] == repo))
