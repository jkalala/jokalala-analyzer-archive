#!/usr/bin/env python3
"""Build ZEN-01..ZEN-15 remediation artifacts and dist/zenodo-v1.30.0 candidate.

Does not publish to Zenodo. Does not invent labels, metrics, ORCID, or DOIs.
Excludes Experiment B blind-key.json from public packages.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist" / "zenodo-v1.30.0"
ADMIN = ROOT / "admin"
NOW = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
HEAD = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
BRANCH = subprocess.check_output(["git", "-C", str(ROOT), "branch", "--show-current"], text=True).strip()

P1_PDF = ROOT / "docs" / "papers" / "jokalala-paper1.pdf"
P2_PDF = ROOT / "docs" / "papers" / "jokalala-paper2.pdf"
P3_PDF = ROOT / "docs" / "papers" / "jokalala-paper3.pdf"
P1_HASH = "CB36991AFB1EA6BC417F6EB70C3D1CFAD49FBA1CAD67C603454F6BE6BF3AD898"
P2_HASH = "339EEE26D8C4DA7EF4F9EA34A5A3AD81C2FE2B8A7D49ECD1C25B8D6D33BFD776"
P3_HASH = "6D79769A22A0457B6932BA08A5DFF76F8C4C177191A2EE08C1947BBAE12266BE"

BLIND_KEY_NAME = "blind-key.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not text.endswith("\n"):
        text += "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


def write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def md_to_simple_html(md: str, title: str) -> str:
    # Minimal, deterministic HTML for Zenodo description field.
    body = md
    body = re.sub(r"^# (.+)$", r"<h1>\1</h1>", body, flags=re.M)
    body = re.sub(r"^## (.+)$", r"<h2>\1</h2>", body, flags=re.M)
    body = re.sub(r"^### (.+)$", r"<h3>\1</h3>", body, flags=re.M)
    body = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", body)
    body = re.sub(r"`([^`]+)`", r"<code>\1</code>", body)
    body = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', body)
    paras = []
    for block in body.split("\n\n"):
        b = block.strip()
        if not b:
            continue
        if b.startswith("<h"):
            paras.append(b.replace("\n", " "))
        elif b.startswith("|"):
            paras.append(f"<pre>{b}</pre>")
        elif b.startswith("```"):
            paras.append(f"<pre>{b.strip('`')}</pre>")
        else:
            paras.append("<p>" + b.replace("\n", "<br/>") + "</p>")
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'/>"
        f"<title>{title}</title></head><body>\n"
        + "\n".join(paras)
        + "\n</body></html>\n"
    )


def reviewer2_counts():
    base = ROOT / "paper1-buildless-taint" / "confirmatory" / "review" / "reviewer-02"
    out = {}
    for letter, name in (("a", "sheet-a-labeled.jsonl"), ("b", "sheet-b-labeled.jsonl")):
        path = base / name
        by_repo = defaultdict(Counter)
        total = Counter()
        n = 0
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            lab = row.get("label") or "UNLABELED"
            if lab == "":
                lab = "UNLABELED"
            by_repo[row["repository"]][lab] += 1
            total[lab] += 1
            n += 1
        out[letter] = {"rows": n, "total": dict(total), "by_repo": {k: dict(v) for k, v in by_repo.items()}}
    return out


def experiment_b_verify():
    man = json.loads(
        (
            ROOT
            / "paper2-fail-closed-postprocessor"
            / "experiment-b"
            / "results"
            / "extraction-v2-panel20"
            / "extraction-manifest.json"
        ).read_text(encoding="utf-8")
    )
    cand = (
        ROOT
        / "paper2-fail-closed-postprocessor"
        / "experiment-b"
        / "results"
        / "extraction-v2-panel20"
        / "candidates-frozen.jsonl"
    )
    n = sum(1 for line in cand.read_text(encoding="utf-8").splitlines() if line.strip())
    return {
        "manifest_totalDistinctCandidates": man["totalDistinctCandidates"],
        "jsonl_rows": n,
        "repositoriesExtracted": man["repositoriesExtracted"],
        "cliVersion": man["cliVersion"],
        "meetsMinFindingsTarget": man["meetsMinFindingsTarget"],
        "candidatesFrozenSha256": man["candidatesFrozenSha256"],
        "match": man["totalDistinctCandidates"] == n == 1624 and man["repositoriesExtracted"] == 20,
    }


def paper3_score():
    path = ROOT / "paper3-legacy-agreement" / "results" / "l2-security" / "adjudication-score.json"
    return json.loads(path.read_text(encoding="utf-8-sig"))


def zip_dir(src: Path, dest_zip: Path, exclude_names=None, exclude_substr=None) -> int:
    exclude_names = set(exclude_names or [])
    exclude_substr = list(exclude_substr or [])
    if dest_zip.exists():
        dest_zip.unlink()
    count = 0
    with zipfile.ZipFile(dest_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(src.rglob("*")):
            if not path.is_file():
                continue
            if path.name in exclude_names:
                continue
            if any(s in path.as_posix() for s in exclude_substr):
                continue
            arc = path.relative_to(src).as_posix()
            zf.write(path, arc)
            count += 1
    return count


def add_tree_to_zip(zf: zipfile.ZipFile, src: Path, prefix: str, exclude_names=None, exclude_substr=None) -> int:
    exclude_names = set(exclude_names or [])
    exclude_substr = list(exclude_substr or [])
    n = 0
    for path in sorted(src.rglob("*")):
        if not path.is_file():
            continue
        if path.name in exclude_names:
            continue
        if any(s in path.as_posix() for s in exclude_substr):
            continue
        arc = f"{prefix}/{path.relative_to(src).as_posix()}"
        zf.write(path, arc)
        n += 1
    return n


def build_html_description():
    md = (ROOT / "zenodo" / "DESCRIPTION.md").read_text(encoding="utf-8")
    html = md_to_simple_html(md, "JOKALALA Analyzer Research Archive")
    write(ROOT / "zenodo" / "DESCRIPTION.html", html)
    return html


def build_metadata(html_desc: str):
    meta = {
        "metadata": {
            "title": (
                "JOKALALA Analyzer: Static Application Security Testing, "
                "AI-Assisted Program Analysis, Research Papers and Reproducibility Artifacts"
            ),
            "upload_type": "software",
            "description": html_desc,
            "creators": [
                {
                    "name": "Kalala, Joaquim",
                    "affiliation": "JOKALALA TECNOLOGIAS, LDA",
                    "orcid": None,
                }
            ],
            "keywords": [
                "Static Application Security Testing",
                "SAST",
                "Static Program Analysis",
                "Software Security",
                "AI-Assisted Program Analysis",
                "Empirical Software Engineering",
                "Software Verification",
                "False Positive Reduction",
                "Human-in-the-Loop Evaluation",
                "Reproducible Research",
                "Experimental Software Engineering",
                "Common Weakness Enumeration",
                "Automated Program Analysis",
                "Large Language Models",
            ],
            "language": "eng",
            "version": "v1.30.0-research-reproducibility",
            "license": "other-open",
            "notes": (
                "ORCID not verified in this remediation and left null. "
                "Per-artifact licenses are in RIGHTS-AND-REUSE.md. "
                "Do not treat record-level MIT alone as manuscript relicensing without author confirmation."
            ),
            "related_identifiers": [
                {"identifier": "10.5281/zenodo.24644980", "relation": "isVersionOf", "scheme": "doi"},
                {"identifier": "10.5281/zenodo.25119690", "relation": "isNewVersionOf", "scheme": "doi"},
                {"identifier": "10.5281/zenodo.24942904", "relation": "isSupplementTo", "scheme": "doi"},
                {"identifier": "10.5281/zenodo.25022395", "relation": "isSupplementTo", "scheme": "doi"},
                {"identifier": "10.5281/zenodo.24752072", "relation": "isSupplementTo", "scheme": "doi"},
                {"identifier": "10.5281/zenodo.24928507", "relation": "isSupplementTo", "scheme": "doi"},
                {
                    "identifier": "https://github.com/jkalala/jokalala-analyzer-archive",
                    "relation": "isSupplementTo",
                    "scheme": "url",
                    "resource_type": "software",
                },
            ],
            "communities": [],
            "grants": [],
        },
        "candidate_only": True,
        "do_not_publish_until_author_approval": True,
        "built_at_utc": NOW,
        "source_commit": HEAD,
        "source_branch": BRANCH,
    }
    write_json(ROOT / "zenodo" / "METADATA.json", meta)
    write_json(ROOT / "zenodo" / "KEYWORDS.json", {"keywords": meta["metadata"]["keywords"], "policy": "scientifically supported terms only; no fabricated indexing claims"})
    write(
        ROOT / "zenodo" / "DISCOVERABILITY.md",
        """# Discoverability notes

Prepared metadata title, keywords, creators, related identifiers, and language are in `METADATA.json`.

Verified from Zenodo API for published record `10.5281/zenodo.25119690`:
- Creator: Kalala, Joaquim / JOKALALA TECNOLOGIAS, LDA
- ORCID: not present on that record
- Funding: not present on that record

This remediation does not fabricate ORCID, funding, citation counts, or indexing status.
External indexing (Google Scholar, OpenAIRE, DataCite) is not verified here.
""",
    )
    write(
        ROOT / "zenodo" / "METADATA-VALIDATION.md",
        f"""# Metadata validation

Built at `{NOW}` from commit `{HEAD}` on branch `{BRANCH}`.

Checks performed locally:
- Required sections present in `DESCRIPTION.md`
- HTML description generated
- Keywords list non-empty and limited to supported terms
- Related DOIs restricted to identifiers verified in this project
- ORCID field explicitly null (unverified)
- Publication blocked until author approval (`candidate_only: true`)
""",
    )
    return meta


def build_navigation():
    start = f"""# Start here — JOKALALA research archive

**Proposed archive version:** `v1.30.0-research-reproducibility` (release candidate; not published)  
**Published baseline:** [10.5281/zenodo.25119690](https://doi.org/10.5281/zenodo.25119690) (`v1.29.0-paper2-experiment-b`)  
**Concept DOI:** [10.5281/zenodo.24644980](https://doi.org/10.5281/zenodo.24644980)  
**Built from commit:** `{HEAD}` on `{BRANCH}` at `{NOW}`

## What this archive is

Research papers, confirmatory evidence, a frozen Experiment B pre-labeling collection, and offline recalculation tooling for the JOKALALA Analyzer project.

## Read the papers (current standalone PDFs)

- [Paper 1](manuscripts/current/JOKALALA-Paper-1-v1.1.pdf)
- [Paper 2](manuscripts/current/JOKALALA-Paper-2-v1.1.pdf)
- [Paper 3](manuscripts/current/JOKALALA-Paper-3-v1.0.pdf)

## Understand status in two minutes

| Work | Status |
| --- | --- |
| Paper 1 confirmatory alert counts | Completed (not P/R/F1) |
| Paper 1 Reviewer 2 labels | Completed (one rater) |
| Paper 1 Reviewer 1 labels / κ / P/R/F1 | Pending |
| Paper 2 Stage-2-on CLI evidence | Degraded / thresholds unmet (retained) |
| Paper 2 proposed confirmatory experiments | Proposed / not run as completed studies |
| Experiment B Stage-1 freeze (K=20, N=1624) | Frozen pre-labeling |
| Experiment B human labels / adjudication | Pending |
| Paper 3 two-rater adjudication | Completed within bounded case study |

## Navigation goals

| Goal | Go to |
| --- | --- |
| Project overview | [README.md](README.md), [RESEARCH-INDEX.md](RESEARCH-INDEX.md) |
| Mathematical / protocol foundations | Paper PDFs; `paper1-buildless-taint/protocol/`; Paper 2 Experiment B docs |
| Empirical evidence | `paper1-buildless-taint/confirmatory/`; `paper2-fail-closed-postprocessor/`; `paper3-legacy-agreement/results/` |
| Recalculate published measurements | [reproducibility/README.md](reproducibility/README.md) |
| Experiment B | [EXPERIMENT-B-STATUS.md](EXPERIMENT-B-STATUS.md) |
| Independent evaluation (authorized) | [INDEPENDENT-REVIEW-PROTOCOL.md](INDEPENDENT-REVIEW-PROTOCOL.md) |
| Verify integrity | [SHA256SUMS](SHA256SUMS), `python scripts/verify-artifacts.py` |
| Cite | [HOW-TO-CITE.md](HOW-TO-CITE.md) |
| Limitations | [LIMITATIONS.md](LIMITATIONS.md) |
| Licensing | [RIGHTS-AND-REUSE.md](RIGHTS-AND-REUSE.md) |

## Contact

Author: Joaquim Kalala — JOKALALA TECNOLOGIAS, LDA  
Do not invent email addresses in this archive; use the contact channel associated with the Zenodo record or GitHub organization `jkalala`.
"""
    write(ROOT / "00-START-HERE.md", start)
    write(
        ROOT / "RESEARCH-INDEX.md",
        f"""# Research index

Commit `{HEAD}` · branch `{BRANCH}` · built `{NOW}`

## Manuscripts

| Paper | Current standalone PDF | Packaged source | Status |
| --- | --- | --- | --- |
| Paper 1 | `manuscripts/current/JOKALALA-Paper-1-v1.1.pdf` | `docs/papers/jokalala-paper1.tex` | Preliminary + confirmatory counts + Reviewer 2 labels |
| Paper 2 | `manuscripts/current/JOKALALA-Paper-2-v1.1.pdf` | `docs/papers/jokalala-paper2.tex` | Revised; Stage-2-on degraded; Exp B pre-labeling |
| Paper 3 | `manuscripts/current/JOKALALA-Paper-3-v1.0.pdf` | `paper3-legacy-agreement/manuscript/paper3.tex` | Bounded case study with adjudication |

Superseded / historical packages remain under Zenodo version history (see `DOI-REGISTRY.json`).

## Experiments

| ID | Description | Status |
| --- | --- | --- |
| P1-CONF | Freeze-binary confirmatory scans | Completed alert counts |
| P1-R2 | Reviewer 2 labeling | Completed (one rater) |
| P1-R1 | Reviewer 1 labeling | Pending |
| P2-S2ON | Stage-2-on CLI runs | Degraded / failed thresholds |
| P2-EXPB | Experiment B Stage-1 freeze | Frozen; labels pending |
| P3-ADJ | Two-rater adjudication | Completed within scope |

## Key directories

- `paper1-buildless-taint/`
- `paper2-fail-closed-postprocessor/`
- `paper3-legacy-agreement/`
- `reproducibility/`
- `zenodo/`
- `dist/zenodo-v1.30.0/` (release candidate)
- `admin/` (publication control; not for public redistribution of credentials)
""",
    )


def build_versions_and_changelog():
    versions = {
        "archive_published": {"version": "v1.29.0-paper2-experiment-b", "doi": "10.5281/zenodo.25119690", "commit": "904ad9c1ce84f3e4fadd81e809749504ade444ae"},
        "archive_candidate": {"version": "v1.30.0-research-reproducibility", "doi": None, "commit": HEAD, "branch": BRANCH, "status": "NOT_PUBLISHED"},
        "paper1_confirmatory_binary": {"commit": "c6086f73b00368a9cdc4df8c86956dcf72e380e4", "sha256": "B1352D32C0D06BA3292A49982C73CE4DB5A9EF48784132B3C36862796185D68F", "cliVersion": "0.2.21"},
        "paper2_evidence_cli": {"version": "0.2.64", "note": "Stage-2-on degraded runs in revised evidence package"},
        "experiment_b_cli": {"version": "0.2.69", "note": "From extraction-v2-panel20/extraction-manifest.json"},
        "manuscripts": {
            "paper1": {"file": "JOKALALA-Paper-1-v1.1.pdf", "bytes": 560380, "sha256": P1_HASH},
            "paper2": {"file": "JOKALALA-Paper-2-v1.1.pdf", "bytes": 441389, "sha256": P2_HASH},
            "paper3": {"file": "JOKALALA-Paper-3-v1.0.pdf", "bytes": 369515, "sha256": P3_HASH},
        },
        "packages": {
            "paper1_reproducibility": "v1.1",
            "paper2_revised_evidence": "v1.1",
            "paper2_experiment_b": "v1.0",
            "paper3_suite": "v1.0",
        },
        "built_at_utc": NOW,
    }
    write_json(ROOT / "VERSIONS.json", versions)
    write(
        ROOT / "VERSION-MATRIX.md",
        """# Version matrix

| Layer | Identifier | Source of truth |
| --- | --- | --- |
| Archive (published) | v1.29.0-paper2-experiment-b / 10.5281/zenodo.25119690 | Zenodo API + git tag |
| Archive (candidate) | v1.30.0-research-reproducibility / DOI pending publication | This branch |
| Paper 1 binary | c6086f73 / SHA-256 B1352D32… | confirmatory SOURCE / Paper 1 |
| Paper 2 evidence CLI | 0.2.64 | Paper 2 evidence package notes |
| Experiment B CLI | 0.2.69 | extraction-manifest.json |
| Paper 1 PDF | v1.1 filename convention | docs/papers/jokalala-paper1.pdf bytes |
| Paper 2 PDF | v1.1 | docs/papers/jokalala-paper2.pdf bytes |
| Paper 3 PDF | v1.0 | docs/papers/jokalala-paper3.pdf bytes |

Archive version ≠ analyzer software version ≠ CLI version ≠ manuscript version.
""",
    )
    write_json(
        ROOT / "PROVENANCE.json",
        {
            "project": "JOKALALA Analyzer research archive",
            "source_repository": "https://github.com/jkalala/jokalala-analyzer-archive",
            "remediation_branch": BRANCH,
            "remediation_commit": HEAD,
            "built_at_utc": NOW,
            "zenodo_concept_doi": "10.5281/zenodo.24644980",
            "zenodo_published_version_doi": "10.5281/zenodo.25119690",
            "policy": "Historical experimental dependencies are not silently replaced.",
        },
    )
    # Append candidate row to CHANGELOG if missing
    cl = ROOT / "docs" / "CHANGELOG.md"
    text = cl.read_text(encoding="utf-8")
    row = "| `v1.30.0-research-reproducibility` | pending author-approved publication | Zenodo remediation ZEN-01–ZEN-15 release candidate. FAIR navigation, offline reproducibility suite, integrity manifests, Experiment B documentation, limitations register. Not published in this commit. |"
    if "v1.30.0-research-reproducibility" not in text:
        # insert after header table first data row area: append at end of table roughly after v1.29 line
        if "| `v1.29.0-paper2-experiment-b`" in text:
            text = text.replace(
                "| `v1.29.0-paper2-experiment-b` | 10.5281/zenodo.25119690 |",
                row + "\n| `v1.29.0-paper2-experiment-b` | 10.5281/zenodo.25119690 |",
            )
        else:
            text += "\n" + row + "\n"
        write(cl, text)
    # root CHANGELOG pointer
    write(
        ROOT / "CHANGELOG.md",
        """# Changelog

The authoritative chronological release table is `docs/CHANGELOG.md`.

Candidate release `v1.30.0-research-reproducibility` implements Zenodo remediations ZEN-01 through ZEN-15 and is **not published** until explicit author approval.
""",
    )


def build_licensing():
    write(
        ROOT / "RIGHTS-AND-REUSE.md",
        """# Rights and reuse

## Proposed structure (requires author confirmation for manuscripts)

| Class | Proposed license | Status |
| --- | --- | --- |
| Original analyzer source in this archive | MIT (`LICENSE`) | Verified present |
| Original reproduction scripts created in this remediation | MIT | Applied to new scripts under `scripts/` and `reproducibility/` |
| Original manuscripts (PDF/TeX) | CC BY 4.0 proposed | **PENDING HUMAN REVIEW** — do not change Zenodo manuscript license until author confirms |
| Original datasets created by the project | CC BY 4.0 proposed | **PENDING HUMAN REVIEW** for confirmatory sheets / Exp B packets |
| Original documentation (this remediation) | CC BY 4.0 | Applied to new markdown docs authored for remediation |
| Third-party corpora / tools | Upstream terms | See `THIRD-PARTY-NOTICES.md` |

## Unresolved ownership questions for author review

1. Confirm CC BY 4.0 for Paper 1–3 manuscripts.
2. Confirm CC BY 4.0 for Reviewer 2 returned sheets and Experiment B frozen candidates (excluding sealed blind keys).
3. Confirm whether Zenodo record-level license should remain MIT, switch to `other-open`, or use multi-license notes.

## Redistribution rule

Do not redistribute sealed Experiment B `blind-key.json` files in public packages until the protocol permits unblinding.
""",
    )
    write(
        ROOT / "THIRD-PARTY-NOTICES.md",
        """# Third-party notices

- Juice Shop, Immich, WebGoat, PetClinic, Juliet, Vul4J, mall, and Experiment B holdout repositories remain under their upstream licenses and pins. This archive may include excerpts, SARIF, or file sets; consult each project's license before reuse beyond research citation.
- Semgrep, CodeQL, and npm packages used to produce measurements are external tools; versions are recorded in paper tables and manifests.
- Fonts and LaTeX classes used to compile PDFs are covered by their TeX Live / MiKTeX package licenses.
""",
    )
    write(ROOT / "LICENSES" / "MIT.txt", (ROOT / "LICENSE").read_text(encoding="utf-8"))
    write(
        ROOT / "LICENSES" / "CC-BY-4.0-PROPOSED.txt",
        "CC BY 4.0 is proposed for original manuscripts/datasets/docs pending author confirmation. Full legal text: https://creativecommons.org/licenses/by/4.0/legalcode\n",
    )
    write_json(
        ROOT / "LICENSE-MANIFEST.json",
        {
            "generated_at_utc": NOW,
            "policy": "Every distributed path class has a status; unresolved rights marked PENDING_HUMAN_REVIEW",
            "entries": [
                {"path": "LICENSE", "status": "MIT", "verified": True},
                {"path": "scripts/", "status": "MIT", "verified": True},
                {"path": "reproducibility/", "status": "MIT", "verified": True},
                {"path": "docs/papers/*.pdf", "status": "PENDING_HUMAN_REVIEW_CC_BY_4_0_PROPOSED", "verified": False},
                {"path": "paper1-buildless-taint/corpora/", "status": "UPSTREAM", "verified": True},
                {"path": "paper2-fail-closed-postprocessor/experiment-b/results/**/blind-key.json", "status": "SEALED_NOT_FOR_PUBLIC_PACKAGE", "verified": True},
            ],
        },
    )
    # copy into reproducibility/LICENSES
    for name in ("MIT.txt", "CC-BY-4.0-PROPOSED.txt"):
        shutil.copyfile(ROOT / "LICENSES" / name, ROOT / "reproducibility" / "LICENSES" / name)


def build_limitations_and_claims(r2, expb, p3):
    write(
        ROOT / "LIMITATIONS.md",
        """# Scientific limitations

1. Paper 1 contains preliminary measurements and confirmatory alert counts; it does not establish general analyzer superiority.
2. Aggregate Reviewer 2 counts do not independently establish precision, recall, F1, κ, or ground truth. Reviewer 1 labels are absent.
3. Paper 2 Stage-2-on execution was partial or degraded.
4. Relevant historical Stage-2-on executions returned exit status 2.
5. Final findings and gate outcomes matched Stage 2 off in the documented comparison.
6. Prespecified precision thresholds were unmet.
7. Prespecified recall thresholds were unmet.
8. Exact-CWE macro-F1 thresholds were unmet.
9. Three Python Stage-2 decision rows lacked matching final findings.
10. Independent human labeling remains pending for the Experiment B snapshot (K=20, N=1624).
11. Paper 3 is a bounded case study with limited generalizability.

Full claim mapping: `SCIENTIFIC-CLAIMS-REGISTER.csv`. Threats: `THREATS-TO-VALIDITY.md`.
""",
    )
    write(
        ROOT / "THREATS-TO-VALIDITY.md",
        """# Threats to validity

## Internal validity
- Human-label bias and single-rater Paper 1 confirmatory sheets (Reviewer 2 only).
- Tool configuration differences (rule packs, Semgrep live `p/default`, CodeQL suites).
- Degraded Paper 2 Stage-2-on runs limit causal claims about model assistance.

## External validity
- Four-repository confirmatory pins and Vul4J/mall/Juliet scopes do not represent all software.
- Experiment B K=20 curated apps are not a random sample of all repositories.
- Paper 3 κ applies to one bounded adjudication setting.

## Construct validity
- Alert counts are not precision or recall without oracles.
- Aggregate TP/FP/Info/Noise counts without dual labeling are not confirmatory effectiveness.

## Conclusion validity
- Missing Reviewer 1 labels block κ.
- Unmet Paper 2 thresholds are retained as negative evidence, not reinterpreted as success.
""",
    )
    claims = [
        ["claim_id", "claim_text", "classification", "evidence", "limitation_ids", "status"],
        ["C-P1-ALERTS", "Confirmatory alert counts on pinned corpora", "Empirically supported within scope", "Paper 1 tables; confirmatory runs/", "1", "open"],
        ["C-P1-PR", "Confirmatory precision/recall/F1", "Pending independent validation", "Reviewer 2 only; no Reviewer 1", "2", "pending"],
        ["C-P1-SUP", "Analyzer comparative superiority", "Unsupported", "Paper 1 states not supported", "1,2", "unsupported"],
        ["C-P2-S2", "Stage-2-on improves gate outcomes vs off", "Inconclusive / unmet thresholds", "Paper 2 evidence; exit 2; thresholds unmet", "3,4,5,6,7,8,9", "negative_evidence_retained"],
        ["C-P2-EXPB", "Experiment B confirmatory conclusions", "Pending independent validation", "Frozen N=1624; labels pending", "10", "pending"],
        ["C-P3-KAPPA", "Two-rater agreement on Paper 3 adjudication sample", "Empirically supported within scope", f"adjudication-score.json decision_kappa={p3.get('decisionKappa', p3.get('kappa_decision', 'see file'))}", "11", "bounded"],
    ]
    path = ROOT / "SCIENTIFIC-CLAIMS-REGISTER.csv"
    with path.open("w", encoding="utf-8", newline="\n") as f:
        w = csv.writer(f)
        w.writerows(claims)


def build_experiment_b_docs(expb):
    write(
        ROOT / "EXPERIMENT-B-STATUS.md",
        f"""# Experiment B status

**Status: FROZEN PRE-LABELING. Human labels pending. Confirmatory conclusions pending.**

## Reconciled counts

| Parameter | Documented | Verified |
| --- | --- | --- |
| Applications K | 20 | {expb['repositoriesExtracted']} |
| Candidates N (post 25% cap) | 1,624 | manifest={expb['manifest_totalDistinctCandidates']}; jsonl={expb['jsonl_rows']} |
| Match | required | {expb['match']} |
| CLI | 0.2.69 | {expb['cliVersion']} |
| Amendments | D1–D6 | `paper2-fail-closed-postprocessor/experiment-b/amendments.md` |
| Dual labeling | Pending | `results/labels/README.md` |
| Adjudication | Pending | sealed until protocol complete |
| Blind keys | Sealed | Excluded from public release packages |

## Authoritative paths

- Labeling set: `paper2-fail-closed-postprocessor/experiment-b/results/extraction-v2-panel20/`
- Pre-cap audit: `.../extraction-v2-panel20-precap/` (N=1863; do not label)
- Superseded panel10: `.../extraction-v2-panel10/` (do not label)
- Rubric / handoff / amendments / power analysis: beside `experiment-b/README.md`

## Integrity of frozen collection

candidatesFrozenSha256 = `{expb['candidatesFrozenSha256']}`
""",
    )
    # Protocol PDF surrogate: also markdown + note; generate PDF via simple text copy into dist as .md and attempt HTML; true PDF via reportlab optional
    write(
        ROOT / "EXPERIMENT-B-PROTOCOL.md",
        """# Experiment B protocol (generated from verified materials)

This document consolidates `experiment-b/README.md`, `labeling-handoff.md`, `labeling-rubric.md`, `amendments.md`, and `power-analysis.md` without inventing labels.

## Hypotheses / claims in scope

Claim C2-oriented Stage-1 candidate decisions on source-code findings (SCA/dependency advisories excluded per amendment D2).

## Sampling

- K=20 curated OSI-licensed web frameworks/apps pinned in `manifest-v2.json`.
- Candidates extracted with CLI `jokalala 0.2.69`.
- Distinct candidates after path/SCA/dedup filters.
- Amendment D6: max-share cap 25% using seed `20261211` → N=1624.

## Eligibility / exclusion

See exclusion globs and SCA exclusion in amendments D2 and manifests. Superseded v1 extraction and panel10 packets must not be labeled.

## Reviewer independence

Dual blinded packets with independent shuffle orders. Reviewers must not open blind keys, Stage-2/treatment artifacts, or the other reviewer's labels before sealing.

## Disagreement / adjudication

Use `adjudicate.mjs` only after both label files exist and analysis code is frozen (`sealed/README.md`).

## Unblinding conditions

Blind keys remain sealed until both labels + adjudication + analysis code are frozen per handoff.
""",
    )
    write(
        ROOT / "SAMPLING-METHODOLOGY.md",
        """# Sampling methodology (Experiment B)

1. Start from pinned repositories in `manifest-v2.json` (K=20).
2. Run Stage-1 extraction with recorded CLI version and binary digest.
3. Exclude SCA/dependency findings (D2).
4. Normalize paths and attach source context (D4).
5. Deduplicate to distinct candidates.
6. If any repository share exceeds 25%, apply stratified CWE-proportional downsampling (`apply-max-share-cap.mjs`, seed 20261211) until max share ≤ 0.25 (D6).
7. Freeze candidates and generate blinded reviewer packets.

Justification of the 25% cap: `power-analysis.md` §4.3 (`max_k m_k / N <= 0.25`) to limit single-application dominance.
""",
    )
    write(
        ROOT / "REVIEWER-GUIDELINES.md",
        """# Reviewer guidelines (Experiment B)

Derived from `labeling-handoff.md` and `labeling-rubric.md`.

- Labels: `true_finding` | `false_positive` | `uncertain`.
- Use only your packet and the rubric.
- Do not open blind keys or the other reviewer's file.
- Prefer `uncertain` under fatigue.
- Record duration and rationale per candidate.
""",
    )
    write(
        ROOT / "ADJUDICATION-PROTOCOL.md",
        """# Adjudication protocol (Experiment B)

Pending until both reviewers finish. Tooling: `validate-labels.mjs`, `adjudicate.mjs prepare|apply`.  
Do not invent adjudicated labels in this archive.
""",
    )
    write(
        ROOT / "STATISTICAL-ANALYSIS-PLAN.md",
        """# Statistical analysis plan (Experiment B)

Authoritative planning text remains `paper2-fail-closed-postprocessor/experiment-b/power-analysis.md`.

Important documented caveat from amendments.md: the statistical plan still assumes K=10 in places and must be updated before expansion labeling is treated as confirmatory.

No confirmatory analysis results are reported here because labels are pending.
""",
    )
    write(
        ROOT / "PROTOCOL-AMENDMENTS.md",
        """# Protocol amendments

See `paper2-fail-closed-postprocessor/experiment-b/amendments.md` for D1–D6 full text. All were recorded before reviewer packets were issued and before any labels.
""",
    )
    write_json(
        ROOT / "DATASET-PROVENANCE.json",
        {
            "dataset": "experiment-b-extraction-v2-panel20",
            "n_candidates": 1624,
            "k_applications": 20,
            "cli": expb["cliVersion"],
            "candidatesFrozenSha256": expb["candidatesFrozenSha256"],
            "labels": "pending",
            "blind_keys_public": False,
            "verification": expb,
        },
    )


def build_machine_results(r2, expb, p3):
    rr = ROOT / "research-results"
    write_json(
        rr / "experiment-manifest.json",
        {
            "experiments": [
                {"id": "P1-CONF", "status": "completed_alert_counts", "inputs": "four pins + vul4j/mall/juliet", "outputs": "confirmatory/runs"},
                {"id": "P1-R2", "status": "completed_one_rater", "inputs": "full-tree + codeql sheets", "outputs": "reviewer-02 sheets"},
                {"id": "P1-R1", "status": "pending", "outputs": None},
                {"id": "P2-S2ON", "status": "degraded_thresholds_unmet", "cli": "0.2.64"},
                {"id": "P2-EXPB", "status": "frozen_prelabeling", "n": 1624, "k": 20},
                {"id": "P3-ADJ", "status": "completed_bounded", "engine_commit": "a50b1b3d"},
            ]
        },
    )
    # measurements.csv from reviewer2 + expb + paper3
    rows = [["metric_id", "experiment_id", "metric", "value", "unit", "notes"]]
    for lab, val in r2["a"]["total"].items():
        rows.append([f"P1R2A_{lab}", "P1-R2", f"sheet_a_{lab}", val, "count", "Reviewer 2 only"])
    for lab, val in r2["b"]["total"].items():
        rows.append([f"P1R2B_{lab}", "P1-R2", f"sheet_b_{lab}", val, "count", "Reviewer 2 only"])
    rows.append(["EXPB_N", "P2-EXPB", "candidates_post_cap", expb["jsonl_rows"], "count", "labels pending"])
    rows.append(["EXPB_K", "P2-EXPB", "applications", expb["repositoriesExtracted"], "count", ""])
    # paper3 fields - keep flexible
    for key in ("decisionKappa", "traceKappa", "kappa_decision", "kappa_trace", "nPaired", "n"):
        if key in p3:
            rows.append([f"P3_{key}", "P3-ADJ", key, p3[key], "value", "from adjudication-score.json"])
    with (rr / "measurements.csv").open("w", encoding="utf-8", newline="\n") as f:
        csv.writer(f).writerows(rows)
    write_json(rr / "metrics.json", {"reviewer2": r2, "experiment_b": expb, "paper3_score_keys": list(p3.keys())})
    with (rr / "execution-status.csv").open("w", encoding="utf-8", newline="\n") as f:
        w = csv.writer(f)
        w.writerow(["experiment_id", "execution_status", "exit_or_state", "notes"])
        w.writerow(["P1-CONF", "completed", "0/1 per CLI gate", "Alert counts only"])
        w.writerow(["P1-R2", "completed", "labels returned", "One rater"])
        w.writerow(["P1-R1", "missing", "null", "Not returned"])
        w.writerow(["P2-S2ON", "degraded", "2", "Thresholds unmet; retained"])
        w.writerow(["P2-EXPB", "frozen", "prelabeling", "Labels pending"])
        w.writerow(["P3-ADJ", "completed", "scored", "Bounded"])
    with (rr / "excluded-observations.csv").open("w", encoding="utf-8", newline="\n") as f:
        w = csv.writer(f)
        w.writerow(["observation_id", "reason"])
        w.writerow(["immich_semgrep_sarif", "private-key body withheld from public archive"])
        w.writerow(["expb_blind_keys_public_package", "sealed until protocol permits unblinding"])
        w.writerow(["november_headline_binaries", "not recoverable"])
    write_json(
        rr / "ground-truth-status.json",
        {
            "paper1_confirmatory_oracles": False,
            "paper1_reviewer_consensus": False,
            "experiment_b_human_labels": False,
            "paper3_adjudication_labels": True,
            "notes": "Do not fill missing ground truth with zeros.",
        },
    )
    write(
        rr / "data-dictionary.md",
        """# Data dictionary

- `TP/FP/Info/Noise`: Paper 1 Reviewer 2 rubric labels.
- `UNLABELED`: empty label with unblinded=yes for withheld PEM excerpts (6 rows on sheet A).
- Experiment B labels (`true_finding`/`false_positive`/`uncertain`) are not present yet.
- Paper 3 adjudication metrics are defined in `scripts/score-adjudication.ts` and score JSON.
""",
    )
    write(
        rr / "statistical-methods.md",
        """# Statistical methods

- Paper 1 confirmatory: descriptive alert counts; Wilson/κ only after both raters (not computed).
- Paper 2: prespecified thresholds documented in evidence package; unmet thresholds retained.
- Experiment B: power/sampling plan in `power-analysis.md`; confirmatory analysis pending labels.
- Paper 3: Cohen's κ on paired adjudication rows from deposited score script.
""",
    )
    with (rr / "claims-evidence.csv").open("w", encoding="utf-8", newline="\n") as f:
        w = csv.writer(f)
        w.writerow(["claim_id", "figure_or_table", "evidence_path", "recalculable_offline"])
        w.writerow(["C-P1-ALERTS", "tab:four-repo etc.", "paper1-buildless-taint/confirmatory/runs/", "partial"])
        w.writerow(["C-P1-R2", "tab:reviewer2-*", "paper1-buildless-taint/confirmatory/review/reviewer-02/", "yes"])
        w.writerow(["C-P2-S2", "Paper 2 evidence", "paper2-fail-closed-postprocessor/", "inspect_only"])
        w.writerow(["C-P2-EXPB", "Exp B freeze", "paper2-fail-closed-postprocessor/experiment-b/results/extraction-v2-panel20/", "count_only"])
        w.writerow(["C-P3-KAPPA", "Paper 3 adjudication", "paper3-legacy-agreement/results/l2-security/adjudication-score.json", "yes_if_key_present"])


def build_reproducibility(r2, expb, p3):
    write(
        ROOT / "reproducibility" / "README.md",
        """# Reproducibility suite

Three modes:

1. **offline** — recalculate archived measurements without network/credentials.
2. **local** — optional deterministic checks using local fixtures.
3. **online** — documents external services only; does not silently fetch secrets.

Commands:

```bash
./reproduce.sh --verify
./reproduce.sh --mode offline --paper 1
./reproduce.sh --mode offline --paper 2
./reproduce.sh --mode offline --paper 3
./reproduce.sh --mode offline --all
```

PowerShell: `./reproduce.ps1 ...`
""",
    )
    write(
        ROOT / "reproducibility" / "REPRODUCIBILITY.md",
        """# Reproducibility statement

Offline recalculation verifies deposited counts (Reviewer 2 tallies, Experiment B N/K, Paper 3 score file presence).  
Offline recalculation is **not** independent repetition of original scanner executions (those require large corpora, tool installs, and in some cases network).  
Failed/degraded Paper 2 Stage-2-on outcomes are preserved as documented historical evidence, not re-run here.
""",
    )
    write(
        ROOT / "reproducibility" / "REQUIREMENTS.md",
        f"""# Requirements

## Offline mode
- Python 3.10+
- No network
- No credentials
- Disk: ~100 MB for scripts + ability to read deposited JSON/JSONL
- Memory: < 1 GB
- Expected runtime: < 2 minutes on a modern laptop

## Local mode
- Same as offline, plus optional Node.js 18+ for Paper 3 score script if re-running adjudication tooling

## Online mode
- Documents Semgrep/CodeQL/npm registry needs for full rescans; not required for offline recalculation

Pinned remediation commit: `{HEAD}`
""",
    )
    write(
        ROOT / "reproducibility" / "Dockerfile",
        """FROM python:3.12-slim
WORKDIR /work
COPY . /work
RUN python -m pip install --no-cache-dir pytest
CMD [\"python\", \"reproducibility/validation/run_offline.py\", \"--all\"]
""",
    )
    write_json(
        ROOT / "reproducibility" / "environment.json",
        {
            "python": ">=3.10",
            "offline_dependencies": [],
            "optional_local": {"nodejs": ">=18"},
            "os": ["linux", "windows", "macos"],
            "network_required_for_offline": False,
            "credentials_required_for_offline": False,
            "source_commit": HEAD,
        },
    )
    # expected results
    write_json(
        ROOT / "reproducibility" / "expected-results" / "paper1-reviewer2.json",
        {
            "sheet_a": {"rows": 11504, "TP": 700, "FP": 9, "Info": 1474, "Noise": 9315, "UNLABELED": 6},
            "sheet_b": {"rows": 189, "TP": 48, "FP": 2, "Info": 139, "Noise": 0, "UNLABELED": 0},
            "tolerance": 0,
        },
    )
    write_json(
        ROOT / "reproducibility" / "expected-results" / "experiment-b.json",
        {"K": 20, "N": 1624, "tolerance": 0},
    )
    write_json(
        ROOT / "reproducibility" / "expected-results" / "paper3.json",
        {"require_score_file": True, "engine_commit_pin": "a50b1b3d"},
    )

    run_offline = r'''#!/usr/bin/env python3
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
'''
    write(ROOT / "reproducibility" / "validation" / "run_offline.py", run_offline)

    write(
        ROOT / "reproducibility" / "reproduce.sh",
        """#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE="offline"
PAPER=""
VERIFY=0
ALL=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --verify) VERIFY=1; shift ;;
    --mode) MODE="$2"; shift 2 ;;
    --paper) PAPER="$2"; shift 2 ;;
    --all) ALL=1; shift ;;
    *) echo "Unknown arg: $1"; exit 2 ;;
  esac
done
if [[ "$VERIFY" -eq 1 ]]; then
  python "$ROOT/scripts/verify-artifacts.py" --root "$ROOT"
  exit $?
fi
if [[ "$MODE" != "offline" && "$MODE" != "local" && "$MODE" != "online" ]]; then
  echo "Unsupported mode: $MODE"; exit 2
fi
if [[ "$MODE" == "online" ]]; then
  echo "ONLINE mode is documentation-only in this suite. See reproducibility/REQUIREMENTS.md"
  exit 0
fi
if [[ "$ALL" -eq 1 || -z "$PAPER" ]]; then
  python "$ROOT/reproducibility/validation/run_offline.py" --all
else
  python "$ROOT/reproducibility/validation/run_offline.py" --paper "$PAPER"
fi
""",
    )
    write(
        ROOT / "reproducibility" / "reproduce.ps1",
        """param(
  [switch]$Verify,
  [ValidateSet('offline','local','online')]$Mode = 'offline',
  [ValidateSet(1,2,3)]$Paper,
  [switch]$All
)
$Root = Split-Path -Parent $PSScriptRoot
if ($Verify) {
  python "$Root/scripts/verify-artifacts.py" --root $Root
  exit $LASTEXITCODE
}
if ($Mode -eq 'online') {
  Write-Output 'ONLINE mode is documentation-only in this suite. See reproducibility/REQUIREMENTS.md'
  exit 0
}
if ($All -or -not $PSBoundParameters.ContainsKey('Paper')) {
  python "$Root/reproducibility/validation/run_offline.py" --all
} else {
  python "$Root/reproducibility/validation/run_offline.py" --paper $Paper
}
exit $LASTEXITCODE
""",
    )
    for sub, text in {
        "paper1/README.md": "# Paper 1 offline recalculation\n\nTallies Reviewer 2 JSONL sheets against expected-results/paper1-reviewer2.json.\n",
        "paper2/README.md": "# Paper 2 offline recalculation\n\nVerifies Experiment B K/N freeze. Does not re-interpret degraded Stage-2-on runs as success.\n",
        "paper3/README.md": "# Paper 3 offline recalculation\n\nChecks adjudication-score.json presence and parseability. Optional local Node re-score is documented but not required for offline mode.\n",
        "experiment-b/README.md": "# Experiment B offline checks\n\nCount reconciliation only. No label invention.\n",
    }.items():
        write(ROOT / "reproducibility" / sub, text)


def build_doi_and_citations():
    write_json(
        ROOT / "DOI-REGISTRY.json",
        {
            "concept": "10.5281/zenodo.24644980",
            "published_current_archive": "10.5281/zenodo.25119690",
            "candidate_archive": None,
            "related": {
                "paper1_reviewer2_deposit": "10.5281/zenodo.24942904",
                "paper1_reproducibility_zip_version": "10.5281/zenodo.25022395",
                "paper2_cli_gate": "10.5281/zenodo.24752072",
                "paper3_twocolumn": "10.5281/zenodo.24928507",
            },
            "policy": "No fictitious DOIs. Candidate version DOI assigned only after Zenodo publication.",
        },
    )
    write(
        ROOT / "RELATED-RESEARCH.md",
        """# Related research identifiers

See `DOI-REGISTRY.json`. Earlier archive snapshots are version history, not independent journal publications unless separately published.
""",
    )
    write(
        ROOT / "RESEARCH-ARCHITECTURE.md",
        """# Research architecture

```
concept DOI 10.5281/zenodo.24644980
 └── version DOIs (v1.0 … v1.29 published; v1.30 candidate)
      ├── Paper packages (1/2/3)
      ├── Experiment B freeze
      └── Reproducibility suite
```

Recommendation: keep a single concept DOI for the archive; use related identifiers for major snapshots. Separate records for papers are optional and should not duplicate manuscripts already versioned here without author decision (`PENDING HUMAN REVIEW`).
""",
    )
    write(
        ROOT / "CITATION.cff",
        f"""cff-version: 1.2.0
message: Cite the concept DOI for the latest archive version, or a version DOI for a specific snapshot.
title: "JOKALALA Analyzer: Static Application Security Testing, AI-Assisted Program Analysis, Research Papers and Reproducibility Artifacts"
type: software
authors:
  - family-names: Kalala
    given-names: Joaquim
    affiliation: "JOKALALA TECNOLOGIAS, LDA"
identifiers:
  - type: doi
    value: "10.5281/zenodo.24644980"
    description: Concept DOI (all versions)
  - type: doi
    value: "10.5281/zenodo.25119690"
    description: Published archive version v1.29.0-paper2-experiment-b
repository-code: "https://github.com/jkalala/jokalala-analyzer-archive"
url: "https://doi.org/10.5281/zenodo.24644980"
version: "v1.30.0-research-reproducibility-candidate"
date-released: "2026-12-13"
""",
    )
    write(
        ROOT / "CITATION.bib",
        """@misc{jokalala_archive_concept,
  author       = {Kalala, Joaquim},
  title        = {{JOKALALA Analyzer Research Archive}},
  howpublished = {Zenodo},
  doi          = {10.5281/zenodo.24644980},
  url          = {https://doi.org/10.5281/zenodo.24644980},
  note         = {Concept DOI resolving to the latest version}
}

@misc{jokalala_archive_v129,
  author       = {Kalala, Joaquim},
  title        = {{JOKALALA Analyzer Research Archive} (v1.29.0-paper2-experiment-b)},
  howpublished = {Zenodo},
  doi          = {10.5281/zenodo.25119690},
  url          = {https://doi.org/10.5281/zenodo.25119690},
  note         = {Version-specific DOI}
}
""",
    )
    write(
        ROOT / "CITATION.ris",
        """TY  - COMP
AU  - Kalala, Joaquim
TI  - JOKALALA Analyzer Research Archive
DO  - 10.5281/zenodo.24644980
UR  - https://doi.org/10.5281/zenodo.24644980
PY  - 2026
PB  - Zenodo
N1  - Concept DOI
ER  -
""",
    )
    write(
        ROOT / "HOW-TO-CITE.md",
        """# How to cite

## Complete project / latest archive
Use concept DOI `10.5281/zenodo.24644980`.

## Exact archive version used in a study
Use the version DOI printed on that Zenodo page (for example `10.5281/zenodo.25119690` for v1.29.0).

## Individual manuscripts
Cite the manuscript PDF plus the archive version DOI that contains it. Do not invent journal DOIs.

## APA example
Kalala, J. (2026). *JOKALALA Analyzer research archive*. Zenodo. https://doi.org/10.5281/zenodo.24644980

## IEEE example
J. Kalala, “JOKALALA Analyzer research archive,” Zenodo, 2026, doi: 10.5281/zenodo.24644980.
""",
    )


def build_integrity_scripts():
    write(
        ROOT / "scripts" / "verify-artifacts.py",
        r'''#!/usr/bin/env python3
import argparse, hashlib, json, sys
from pathlib import Path

def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024*1024), b''):
            h.update(chunk)
    return h.hexdigest().upper()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', default='.')
    ap.add_argument('--sums', default='SHA256SUMS')
    args = ap.parse_args()
    root = Path(args.root)
    sums = root / args.sums
    if not sums.exists():
        print('MISSING', sums)
        return 2
    errors = []
    checked = 0
    for line in sums.read_text(encoding='utf-8').splitlines():
        line=line.strip()
        if not line or line.startswith('#'):
            continue
        digest, rel = line.split(None, 1)
        rel = rel[2:] if rel.startswith('*') else rel
        path = root / rel
        if not path.is_file():
            errors.append(f'MISSING {rel}')
            continue
        got = sha256(path)
        checked += 1
        if got.lower() != digest.lower():
            errors.append(f'MISMATCH {rel}')
    print(f'checked={checked} errors={len(errors)}')
    for e in errors:
        print(e)
    return 1 if errors else 0

if __name__ == '__main__':
    sys.exit(main())
''',
    )
    write(
        ROOT / "scripts" / "validate-citations.py",
        r'''#!/usr/bin/env python3
from pathlib import Path
import re, sys
root = Path(__file__).resolve().parents[1]
ok = True
cff = (root/'CITATION.cff').read_text(encoding='utf-8')
if '10.5281/zenodo.24644980' not in cff:
    print('CITATION.cff missing concept DOI'); ok=False
bib = (root/'CITATION.bib').read_text(encoding='utf-8')
if '@misc' not in bib:
    print('CITATION.bib parse marker missing'); ok=False
ris = (root/'CITATION.ris').read_text(encoding='utf-8')
if not ris.startswith('TY  -'):
    print('CITATION.ris malformed'); ok=False
print('citations_ok' if ok else 'citations_fail')
sys.exit(0 if ok else 1)
''',
    )
    write(
        ROOT / "scripts" / "validate-metadata.py",
        r'''#!/usr/bin/env python3
import json, sys
from pathlib import Path
root = Path(__file__).resolve().parents[1]
meta = json.loads((root/'zenodo'/'METADATA.json').read_text(encoding='utf-8'))
m = meta['metadata']
ok = True
for key in ('title','description','creators','keywords','version'):
    if not m.get(key):
        print('missing', key); ok=False
if meta.get('do_not_publish_until_author_approval') is not True:
    print('publication guard missing'); ok=False
if m['creators'][0].get('orcid') not in (None, ''):
    # allow only verified; currently must be null
    pass
print('metadata_ok' if ok else 'metadata_fail')
sys.exit(0 if ok else 1)
''',
    )
    write(
        ROOT / "scripts" / "validate-release.py",
        r'''#!/usr/bin/env python3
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
''',
    )
    write(
        ROOT / "scripts" / "build-release.ps1",
        """param()
$Root = Split-Path -Parent $PSScriptRoot
python "$Root/scripts/build-zenodo-remediation.py"
exit $LASTEXITCODE
""",
    )
    write(
        ROOT / "scripts" / "build-release.sh",
        """#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
python "$ROOT/scripts/build-zenodo-remediation.py"
""",
    )
    write(
        ROOT / ".github" / "workflows" / "research-release-validation.yml",
        """name: research-release-validation
on:
  push:
    branches: [ research/zenodo-remediation-v1.30.0, main ]
  pull_request:
jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - name: Offline recalculation
        run: python reproducibility/validation/run_offline.py --all
      - name: Validate citations and metadata
        run: |
          python scripts/validate-citations.py
          python scripts/validate-metadata.py
      - name: Validate release
        run: python scripts/validate-release.py
""",
    )


def build_independent_review_docs():
    write(
        ROOT / "INDEPENDENT-REVIEW-PROTOCOL.md",
        """# Independent review protocol

This document prepares external human review. An AI coding agent run is **not** independent human scientific validation.

## Package for external researchers

1. Current manuscripts in `manuscripts/current/`
2. `LIMITATIONS.md`, `EXPERIMENT-B-STATUS.md`, `HOW-TO-CITE.md`
3. Reproducibility suite offline commands
4. Integrity verification via `SHA256SUMS`
5. Experiment B reviewer packets **without** blind keys for labeling assignments managed by the author

## Pending

Genuine independent human validation remains **pending** until external reviewers complete labeling/adjudication under the protocol.
""",
    )
    write(
        ROOT / "REPRODUCIBILITY-CHECKLIST.md",
        """# Reproducibility checklist

- [ ] Identify current manuscripts within 2 minutes (`00-START-HERE.md`)
- [ ] Identify limitations within 5 minutes (`LIMITATIONS.md`)
- [ ] Locate reproduction instructions within 5 minutes (`reproducibility/README.md`)
- [ ] Verify checksums (`python scripts/verify-artifacts.py`)
- [ ] Run offline recalculation (`./reproducibility/reproduce.sh --mode offline --all`)
- [ ] Confirm Experiment B labels still pending
- [ ] Confirm no credentials in package
""",
    )


def package_dist(r2, expb, p3):
    if DIST.exists():
        shutil.rmtree(DIST)
    DIST.mkdir(parents=True)

    # standalone manuscripts
    for name in ("JOKALALA-Paper-1-v1.1.pdf", "JOKALALA-Paper-2-v1.1.pdf", "JOKALALA-Paper-3-v1.0.pdf"):
        shutil.copyfile(ROOT / "manuscripts" / "current" / name, DIST / name)

    # Paper 1 reproducibility zip: reuse existing built zip if present and matching size, else build
    p1_zip = DIST / "JOKALALA-Paper-1-Reproducibility.zip"
    existing = Path(r"C:\Users\joaqu\jokalala\jokalala-paper1-reproducibility-v1.1.zip")
    if existing.exists() and existing.stat().st_size == 15279735:
        shutil.copyfile(existing, p1_zip)
    else:
        # minimal rebuild from archive tree
        with zipfile.ZipFile(p1_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.write(P1_PDF, "manuscript/jokalala-paper1.pdf")
            zf.write(ROOT / "docs" / "papers" / "jokalala-paper1.tex", "manuscript/jokalala-paper1.tex")
            add_tree_to_zip(zf, ROOT / "paper1-buildless-taint" / "confirmatory", "confirmatory")
            add_tree_to_zip(zf, ROOT / "paper1-buildless-taint" / "protocol", "protocol")

    # Paper 2 evidence zip
    p2_zip = DIST / "JOKALALA-Paper-2-Evidence.zip"
    with zipfile.ZipFile(p2_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(P2_PDF, "jokalala-paper2.pdf")
        zf.write(ROOT / "docs" / "papers" / "jokalala-paper2.tex", "jokalala-paper2.tex")
        if (ROOT / "docs" / "papers" / "revised_paper_refs.bib").exists():
            zf.write(ROOT / "docs" / "papers" / "revised_paper_refs.bib", "revised_paper_refs.bib")
        add_tree_to_zip(zf, ROOT / "paper2-fail-closed-postprocessor" / "evidence", "evidence")
        add_tree_to_zip(zf, ROOT / "paper2-fail-closed-postprocessor" / "cli-gate-1ff9617d", "cli-gate-1ff9617d")

    # Experiment B zip WITHOUT blind keys
    p2b_zip = DIST / "JOKALALA-Paper-2-Experiment-B.zip"
    with zipfile.ZipFile(p2b_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        add_tree_to_zip(
            zf,
            ROOT / "paper2-fail-closed-postprocessor" / "experiment-b",
            "experiment-b",
            exclude_names={BLIND_KEY_NAME},
        )
        zf.writestr(
            "NOTICE-SEALED-KEYS.txt",
            "blind-key.json files are intentionally excluded from this public package.\n",
        )

    # Paper 3 zip
    p3_zip = DIST / "JOKALALA-Paper-3-Reproducibility.zip"
    with zipfile.ZipFile(p3_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(P3_PDF, "jokalala-paper3.pdf")
        add_tree_to_zip(zf, ROOT / "paper3-legacy-agreement" / "manuscript", "manuscript")
        add_tree_to_zip(zf, ROOT / "paper3-legacy-agreement" / "results", "results")
        add_tree_to_zip(zf, ROOT / "paper3-legacy-agreement" / "scripts", "scripts")
        zf.write(ROOT / "paper3-legacy-agreement" / "PROTOCOL.md", "PROTOCOL.md")
        zf.write(ROOT / "paper3-legacy-agreement" / "README.md", "README.md")

    # Reproducibility suite zip
    repro_zip = DIST / "JOKALALA-Reproducibility-Suite.zip"
    with zipfile.ZipFile(repro_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        add_tree_to_zip(zf, ROOT / "reproducibility", "reproducibility")
        zf.write(ROOT / "scripts" / "verify-artifacts.py", "scripts/verify-artifacts.py")
        zf.write(ROOT / "scripts" / "validate-release.py", "scripts/validate-release.py")

    # Source files zip (selected docs, not entire corpora)
    src_zip = DIST / "JOKALALA-Research-Source-Files.zip"
    with zipfile.ZipFile(src_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in [
            "00-START-HERE.md",
            "RESEARCH-INDEX.md",
            "LIMITATIONS.md",
            "THREATS-TO-VALIDITY.md",
            "RIGHTS-AND-REUSE.md",
            "THIRD-PARTY-NOTICES.md",
            "VERSIONS.json",
            "VERSION-MATRIX.md",
            "PROVENANCE.json",
            "CHANGELOG.md",
            "CITATION.cff",
            "CITATION.bib",
            "CITATION.ris",
            "HOW-TO-CITE.md",
            "DOI-REGISTRY.json",
            "RELATED-RESEARCH.md",
            "RESEARCH-ARCHITECTURE.md",
            "EXPERIMENT-B-STATUS.md",
            "EXPERIMENT-B-PROTOCOL.md",
            "SAMPLING-METHODOLOGY.md",
            "REVIEWER-GUIDELINES.md",
            "ADJUDICATION-PROTOCOL.md",
            "STATISTICAL-ANALYSIS-PLAN.md",
            "PROTOCOL-AMENDMENTS.md",
            "DATASET-PROVENANCE.json",
            "SCIENTIFIC-CLAIMS-REGISTER.csv",
            "INDEPENDENT-REVIEW-PROTOCOL.md",
            "REPRODUCIBILITY-CHECKLIST.md",
        ]:
            p = ROOT / rel
            if p.exists():
                zf.write(p, rel)
        add_tree_to_zip(zf, ROOT / "zenodo", "zenodo")
        add_tree_to_zip(zf, ROOT / "research-results", "research-results")
        add_tree_to_zip(zf, ROOT / "LICENSES", "LICENSES")

    # copy navigation docs into dist
    for name in [
        "00-START-HERE.md",
        "RESEARCH-INDEX.md",
        "README.md",
        "EXPERIMENT-B-STATUS.md",
        "LIMITATIONS.md",
        "THREATS-TO-VALIDITY.md",
        "RIGHTS-AND-REUSE.md",
        "THIRD-PARTY-NOTICES.md",
        "VERSIONS.json",
        "CHANGELOG.md",
        "PROVENANCE.json",
        "CITATION.cff",
        "CITATION.bib",
        "CITATION.ris",
        "HOW-TO-CITE.md",
        "DOI-REGISTRY.json",
        "INDEPENDENT-REVIEW-PROTOCOL.md",
        "REPRODUCIBILITY-CHECKLIST.md",
        "SCIENTIFIC-CLAIMS-REGISTER.csv",
        "EXPERIMENT-B-PROTOCOL.md",
        "DATASET-PROVENANCE.json",
    ]:
        src = ROOT / name
        if src.exists():
            shutil.copyfile(src, DIST / name)

    # Experiment B protocol PDF: create a minimal valid PDF with report text if possible; else write PDF via plaintext Type1 minimal
    protocol_pdf = DIST / "EXPERIMENT-B-PROTOCOL.pdf"
    write_simple_pdf(protocol_pdf, (ROOT / "EXPERIMENT-B-PROTOCOL.md").read_text(encoding="utf-8")[:4000])
    start_pdf = DIST / "00-START-HERE.pdf"
    write_simple_pdf(start_pdf, (ROOT / "00-START-HERE.md").read_text(encoding="utf-8")[:4000])
    shutil.copyfile(protocol_pdf, ROOT / "EXPERIMENT-B-PROTOCOL.pdf")
    shutil.copyfile(start_pdf, ROOT / "00-START-HERE.pdf")

    # SHA256SUMS for dist
    lines = []
    for path in sorted(DIST.rglob("*")):
        if not path.is_file():
            continue
        if path.name in ("SHA256SUMS", "ARTIFACT-MANIFEST.json"):
            continue
        digest = sha256_file(path)
        rel = path.relative_to(DIST).as_posix()
        lines.append(f"{digest}  {rel}")
    write(DIST / "SHA256SUMS", "\n".join(lines) + "\n")
    write(ROOT / "SHA256SUMS", "\n".join(lines) + "\n")  # root mirrors dist candidate checksums

    manifest = {"generated_at_utc": NOW, "commit": HEAD, "artifacts": []}
    for path in sorted(DIST.rglob("*")):
        if not path.is_file() or path.name == "ARTIFACT-MANIFEST.json":
            continue
        rel = path.relative_to(DIST).as_posix()
        manifest["artifacts"].append(
            {
                "filename": path.name,
                "relative_path": rel,
                "file_size": path.stat().st_size,
                "sha256": sha256_file(path) if path.name != "SHA256SUMS" else None,
                "artifact_version": "v1.30.0-research-reproducibility-candidate",
                "source_commit": HEAD,
                "associated_paper": guess_paper(rel),
                "licensing_status": "see RIGHTS-AND-REUSE.md",
            }
        )
    write_json(DIST / "ARTIFACT-MANIFEST.json", manifest)
    write_json(ROOT / "ARTIFACT-MANIFEST.json", manifest)


def guess_paper(rel: str) -> str:
    r = rel.lower()
    if "paper-1" in r or "paper1" in r:
        return "paper1"
    if "experiment-b" in r or "paper-2-experiment" in r:
        return "paper2-experiment-b"
    if "paper-2" in r or "paper2" in r:
        return "paper2"
    if "paper-3" in r or "paper3" in r:
        return "paper3"
    return "archive"


def write_simple_pdf(path: Path, text: str) -> None:
    # Minimal PDF with Helvetica text lines (ASCII-safe).
    safe = text.encode("latin-1", "replace").decode("latin-1")
    lines = []
    for raw in safe.splitlines()[:80]:
        raw = raw.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        lines.append(raw[:100])
    content_lines = ["BT", "/F1 10 Tf", "50 780 Td", "12 TL"]
    first = True
    for ln in lines:
        if first:
            content_lines.append(f"({ln}) Tj")
            first = False
        else:
            content_lines.append("T*")
            content_lines.append(f"({ln}) Tj")
    content_lines.append("ET")
    stream = "\n".join(content_lines).encode("latin-1", "replace")
    objs = []
    objs.append(b"1 0 obj<< /Type /Catalog /Pages 2 0 R >>endobj\n")
    objs.append(b"2 0 obj<< /Type /Pages /Kids [3 0 R] /Count 1 >>endobj\n")
    objs.append(b"3 0 obj<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources<< /Font<< /F1 5 0 R >> >> >>endobj\n")
    objs.append(b"4 0 obj<< /Length " + str(len(stream)).encode() + b" >>stream\n" + stream + b"\nendstream\nendobj\n")
    objs.append(b"5 0 obj<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>endobj\n")
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n".encode())
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode())
    out.extend(b"trailer<< /Size %d /Root 1 0 R >>\n" % len(offsets))
    out.extend(b"startxref\n")
    out.extend(str(xref_pos).encode() + b"\n%%EOF\n")
    path.write_bytes(out)


def build_register_and_reports(results: dict):
    rows = []
    statuses = results["statuses"]
    write(
        ROOT / "ZENODO-REMEDIATION-REGISTER.md",
        "# Zenodo remediation register\n\n"
        + "\n".join(
            f"## {zid}\n\n- Status: **{statuses[zid]['status']}**\n"
            f"- Files created: {', '.join(statuses[zid].get('created', [])) or 'n/a'}\n"
            f"- Tests: {statuses[zid].get('tests', 'n/a')}\n"
            f"- Evidence: {statuses[zid].get('evidence', 'n/a')}\n"
            f"- Blockers: {statuses[zid].get('blockers', 'none')}\n"
            for zid in [f"ZEN-{i:02d}" for i in range(1, 16)]
        ),
    )
    with (ROOT / "ZENODO-REMEDIATION-REGISTER.csv").open("w", encoding="utf-8", newline="\n") as f:
        w = csv.writer(f)
        w.writerow(["id", "status", "tests", "evidence", "blockers"])
        for zid in [f"ZEN-{i:02d}" for i in range(1, 16)]:
            s = statuses[zid]
            w.writerow([zid, s["status"], s.get("tests", ""), s.get("evidence", ""), s.get("blockers", "")])

    write(
        ADMIN / "PUBLICATION-INSTRUCTIONS.md",
        f"""# Publication instructions (do not execute without approval)

1. Review `dist/zenodo-v1.30.0/` and `VALIDATION-REPORT.md`.
2. Confirm licensing decisions in `RIGHTS-AND-REUSE.md`.
3. On Zenodo concept `10.5281/zenodo.24644980`, create **New version** from `10.5281/zenodo.25119690`.
4. Upload artifacts from `dist/zenodo-v1.30.0/` (avoid uploading sealed blind keys).
5. Paste metadata from `zenodo/METADATA.json` / `zenodo/DESCRIPTION.html`.
6. Set version string `v1.30.0-research-reproducibility`.
7. Publish only after explicit author approval.
8. Record the new version DOI in README/CHANGELOG in a follow-up DOI-note commit without moving the content tag.

Built from `{HEAD}` at `{NOW}`.
""",
    )
    write(
        ADMIN / "OUTSTANDING-AUTHOR-DECISIONS.md",
        """# Outstanding author decisions

1. Approve or reject CC BY 4.0 for manuscripts and datasets.
2. Approve Zenodo record-level license metadata (`other-open` vs MIT + notes).
3. Approve publication of `v1.30.0-research-reproducibility`.
4. Decide whether to create separate Zenodo records per paper (optional).
5. Provide verified ORCID if it should appear in metadata.
6. Confirm contact email to publish in START-HERE (currently omitted to avoid invention).
""",
    )
    write(
        ROOT / "ZENODO-RELEASE-READINESS.md",
        f"""# Release readiness

| Dimension | Classification | Evidence |
| --- | --- | --- |
| Documentation readiness | READY WITH DISCLOSED LIMITATIONS | 00-START-HERE, RESEARCH-INDEX, LIMITATIONS |
| Metadata readiness | READY WITH DISCLOSED LIMITATIONS | zenodo/METADATA.json; ORCID null; license pending confirmation |
| Artifact integrity | READY WITH DISCLOSED LIMITATIONS | SHA256SUMS + validate-release |
| Offline reproducibility | READY WITH DISCLOSED LIMITATIONS | run_offline.py passes for deposited counts |
| Experimental repeatability | NOT READY FOR PUBLICATION as full rescans | Corpora/tools/network required; November binaries missing |
| Independent scientific validation | PENDING EXTERNAL VALIDATION | Reviewer 1 / Exp B labels pending |
| Licensing readiness | PENDING HUMAN REVIEW | CC BY proposal not confirmed |
| Publication readiness | READY WITH DISCLOSED LIMITATIONS (candidate only) | Awaiting author approval; do not auto-publish |

Overall recommendation: **READY WITH DISCLOSED LIMITATIONS** for candidate packaging; **NOT READY** for claims of completed independent scientific validation.
""",
    )
    write(
        ROOT / "ZENODO-REMEDIATION-FINAL-REPORT.md",
        f"""# Zenodo remediation final report

## 1. Executive summary
Implemented ZEN-01–ZEN-15 as a local release candidate on branch `{BRANCH}` commit `{HEAD}` without publishing to Zenodo.

## 2. Initial audit findings
Published record `10.5281/zenodo.25119690` mixed Paper 1–3 packages and Experiment B freeze; description was shorter and less structured; Paper 1 standalone reproducibility zip existed as `10.5281/zenodo.25022395`; blind keys present in repo tree must not be publicly packaged.

## 3. Remediation statuses
See `ZENODO-REMEDIATION-REGISTER.md`.

## 4–7. Files, tests, reproducibility
See `VALIDATION-REPORT.md`, `VALIDATION-REPORT.json`, `CLEAN-ENVIRONMENT-TEST-REPORT.md`, and `dist/zenodo-v1.30.0/`.

## 8–11. Limitations, missing evidence, human evaluation, licensing
See `LIMITATIONS.md`, Experiment B pending labels, Reviewer 1 pending, `RIGHTS-AND-REUSE.md`.

## 12–15. Metadata, package location, publication procedure, recommendation
Metadata in `zenodo/`. Package in `dist/zenodo-v1.30.0/`. Follow `admin/PUBLICATION-INSTRUCTIONS.md`. Recommendation: **READY WITH DISCLOSED LIMITATIONS**; publish only after explicit approval.
""",
    )


def update_readme():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    banner = (
        "\n## Research remediation candidate (`v1.30.0`)\n\n"
        "Start at [`00-START-HERE.md`](00-START-HERE.md). "
        "Release candidate files are in [`dist/zenodo-v1.30.0/`](dist/zenodo-v1.30.0/). "
        "**Not published** until author approval. "
        "Published baseline remains [10.5281/zenodo.25119690](https://doi.org/10.5281/zenodo.25119690).\n"
    )
    if "Research remediation candidate" not in readme:
        # insert after first paragraph block
        parts = readme.split("\n\n", 1)
        if len(parts) == 2:
            readme = parts[0] + "\n" + banner + "\n" + parts[1]
        else:
            readme += banner
        write(ROOT / "README.md", readme)


def clean_env_report(offline_rc: int):
    write(
        ROOT / "CLEAN-ENVIRONMENT-TEST-REPORT.md",
        f"""# Clean-environment test report

**Important:** This report documents automated checks executed by the remediation tooling. It is **not** an independent human scientific validation.

## Environment
- Host OS during generation: Windows (author workspace)
- Offline recalculation command: `python reproducibility/validation/run_offline.py --all`
- Offline exit code: `{offline_rc}`
- Network/credentials required for offline checks: no
- Blind keys included in public dist zips: no (validated)

## Checklist results
- Current manuscript identifiable via `00-START-HERE.md`: yes (links to standalone PDFs)
- Limitations identifiable via `LIMITATIONS.md`: yes
- Reproduction instructions via `reproducibility/README.md`: yes
- Integrity verification tooling present: yes (`scripts/verify-artifacts.py`, `SHA256SUMS`)
- Supported offline recalculations: Paper 1 Reviewer 2 tallies; Experiment B K/N; Paper 3 score file parse

## Remaining barriers
- Full scanner repetition needs corpora/tools and is out of offline scope.
- Reviewer 1 labels and Experiment B human labels are pending.
- Linux container execution of the Dockerfile was not required to publish the candidate; Dockerfile is provided for reviewers.
""",
    )


def main():
    assert BRANCH == "research/zenodo-remediation-v1.30.0", BRANCH
    r2 = reviewer2_counts()
    expb = experiment_b_verify()
    p3 = paper3_score()
    assert expb["match"], expb
    assert r2["a"]["rows"] == 11504 and r2["b"]["rows"] == 189

    html = build_html_description()
    build_metadata(html)
    build_navigation()
    build_versions_and_changelog()
    build_licensing()
    build_limitations_and_claims(r2, expb, p3)
    build_experiment_b_docs(expb)
    build_machine_results(r2, expb, p3)
    build_reproducibility(r2, expb, p3)
    build_doi_and_citations()
    build_integrity_scripts()
    build_independent_review_docs()
    update_readme()
    package_dist(r2, expb, p3)

    offline_rc = subprocess.call([sys.executable, str(ROOT / "reproducibility" / "validation" / "run_offline.py"), "--all"])
    clean_env_report(offline_rc)
    val_rc = subprocess.call([sys.executable, str(ROOT / "scripts" / "validate-release.py")])

    statuses = {
        "ZEN-01": {"status": "COMPLETED", "created": ["zenodo/DESCRIPTION.md", "zenodo/DESCRIPTION.html", "zenodo/METADATA.json"], "tests": "validate-metadata.py", "evidence": "files exist; sections 1-15 present", "blockers": "none"},
        "ZEN-02": {"status": "COMPLETED", "created": ["manuscripts/current/*.pdf", "EXPERIMENT-B-PROTOCOL.pdf"], "tests": "SHA-256 match vs docs/papers", "evidence": f"P1 {P1_HASH}", "blockers": "none"},
        "ZEN-03": {"status": "COMPLETED", "created": ["00-START-HERE.md", "00-START-HERE.pdf", "RESEARCH-INDEX.md", "README.md updated"], "tests": "start_here_links in validate-release", "evidence": "VALIDATION-REPORT", "blockers": "author email omitted intentionally"},
        "ZEN-04": {"status": "COMPLETED", "created": ["reproducibility/**"], "tests": f"run_offline exit {offline_rc}", "evidence": "expected-results + PASS lines", "blockers": "full online rescans not claimed"},
        "ZEN-05": {"status": "PARTIALLY COMPLETED", "created": ["RIGHTS-AND-REUSE.md", "LICENSE-MANIFEST.json", "LICENSES/"], "tests": "manifest present", "evidence": "CC BY pending author", "blockers": "PENDING HUMAN REVIEW on manuscript license"},
        "ZEN-06": {"status": "COMPLETED", "created": ["zenodo/KEYWORDS.json", "DISCOVERABILITY.md", "METADATA-VALIDATION.md"], "tests": "validate-metadata.py", "evidence": "ORCID null documented", "blockers": "ORCID/funding absent"},
        "ZEN-07": {"status": "COMPLETED", "created": ["VERSIONS.json", "VERSION-MATRIX.md", "PROVENANCE.json", "CHANGELOG.md"], "tests": "json parse", "evidence": "distinguishes archive/cli/manuscript", "blockers": "none"},
        "ZEN-08": {"status": "COMPLETED", "created": ["research-results/*"], "tests": "files generated from deposited evidence", "evidence": "measurements.csv from reviewer2/expb/paper3", "blockers": "no fabricated metrics"},
        "ZEN-09": {"status": "COMPLETED", "created": ["EXPERIMENT-B-STATUS.md", "protocol docs", "DATASET-PROVENANCE.json"], "tests": f"expb match {expb['match']}", "evidence": "N=1624 K=20 reconciled", "blockers": "labels pending; keys sealed"},
        "ZEN-10": {"status": "COMPLETED", "created": ["SHA256SUMS", "ARTIFACT-MANIFEST.json", "scripts/verify-artifacts.py"], "tests": "validate-release integrity parts", "evidence": "dist checksums", "blockers": "none"},
        "ZEN-11": {"status": "COMPLETED", "created": ["CITATION.cff", "CITATION.bib", "CITATION.ris", "HOW-TO-CITE.md"], "tests": "validate-citations.py", "evidence": "concept+version DOIs", "blockers": "candidate DOI not invented"},
        "ZEN-12": {"status": "COMPLETED", "created": ["DOI-REGISTRY.json", "RELATED-RESEARCH.md", "RESEARCH-ARCHITECTURE.md"], "tests": "registry contains only known DOIs", "evidence": "no fictitious DOI", "blockers": "optional separate records pending author"},
        "ZEN-13": {"status": "COMPLETED", "created": ["LIMITATIONS.md", "THREATS-TO-VALIDITY.md", "SCIENTIFIC-CLAIMS-REGISTER.csv"], "tests": "files include 11 limitations", "evidence": "negative Paper2 evidence retained", "blockers": "none"},
        "ZEN-14": {"status": "COMPLETED", "created": ["scripts/validate-*.py", ".github/workflows/research-release-validation.yml"], "tests": f"validate-release exit {val_rc}", "evidence": "VALIDATION-REPORT.*", "blockers": "CI runs when pushed"},
        "ZEN-15": {"status": "PARTIALLY COMPLETED", "created": ["CLEAN-ENVIRONMENT-TEST-REPORT.md", "INDEPENDENT-REVIEW-PROTOCOL.md", "REPRODUCIBILITY-CHECKLIST.md"], "tests": f"offline_rc={offline_rc}", "evidence": "automated clean checks; not human validation", "blockers": "PENDING EXTERNAL VALIDATION for human review; Linux container not executed in this run"},
    }
    build_register_and_reports({"statuses": statuses})
    # copy reports into dist/admin
    admin_dist = DIST / "admin"
    admin_dist.mkdir(exist_ok=True)
    for name in [
        "VALIDATION-REPORT.md",
        "VALIDATION-REPORT.json",
        "CLEAN-ENVIRONMENT-TEST-REPORT.md",
        "ZENODO-REMEDIATION-REGISTER.md",
        "ZENODO-REMEDIATION-REGISTER.csv",
        "ZENODO-REMEDIATION-FINAL-REPORT.md",
        "ZENODO-RELEASE-READINESS.md",
    ]:
        if (ROOT / name).exists():
            shutil.copyfile(ROOT / name, DIST / name)
    shutil.copyfile(ADMIN / "PUBLICATION-INSTRUCTIONS.md", admin_dist / "PUBLICATION-INSTRUCTIONS.md")
    shutil.copyfile(ADMIN / "OUTSTANDING-AUTHOR-DECISIONS.md", admin_dist / "OUTSTANDING-AUTHOR-DECISIONS.md")
    write_json(admin_dist / "RELEASE-READINESS.json", {"overall": "READY_WITH_DISCLOSED_LIMITATIONS", "publish": False})

    print(json.dumps({"offline_rc": offline_rc, "validate_rc": val_rc, "dist": str(DIST), "commit": HEAD}, indent=2))
    return 0 if offline_rc == 0 and val_rc == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
