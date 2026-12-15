#!/usr/bin/env python3
"""Validate archival metadata and its recorded publication lifecycle.

A protected candidate must keep its publication guard enabled. A published
snapshot may have that guard disabled only with documented approval and
matching version/DOI records. This script never publishes a deposit.
"""
import json
import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOI = re.compile(r"10\.5281/zenodo\.[0-9]+")


def validate(meta, versions, registry):
    errors = []
    m = meta.get("metadata")
    if not isinstance(m, dict):
        return ["metadata missing or invalid"]
    for key in ("title", "description", "creators", "keywords", "version"):
        if not m.get(key):
            errors.append(f"missing {key}")

    candidate = meta.get("candidate_only")
    guard = meta.get("do_not_publish_until_author_approval")
    approved = meta.get("author_publish_approved_at_utc")
    if candidate is True:
        if guard is not True:
            errors.append("publication guard missing for unapproved candidate")
        if approved is not None:
            errors.append("unapproved candidate has conflicting approval timestamp")
    elif candidate is False:
        if guard is not False:
            errors.append("approved snapshot must record explicit guard state")
        try:
            if not isinstance(approved, str) or not approved.endswith("Z"):
                raise ValueError("expected UTC timestamp")
            datetime.fromisoformat(approved.replace("Z", "+00:00"))
        except (TypeError, ValueError):
            errors.append("approved snapshot requires a valid UTC author approval timestamp")

        published = versions.get("archive_published", {})
        if not isinstance(published, dict):
            published = {}
        doi = published.get("doi")
        if published.get("version") != m.get("version"):
            errors.append("approved snapshot version does not match published registry")
        if not isinstance(doi, str) or not DOI.fullmatch(doi):
            errors.append("approved snapshot requires a registered Zenodo version DOI")
        elif registry.get("published_current_archive") != doi or registry.get("concept") == doi:
            errors.append("published version DOI conflicts with DOI registry or concept DOI")
    else:
        errors.append("candidate_only must be explicitly true or false")
    return errors


def main():
    try:
        def read(path):
            return json.loads((ROOT / path).read_text(encoding="utf-8"))
        errors = validate(read("zenodo/METADATA.json"), read("VERSIONS.json"), read("DOI-REGISTRY.json"))
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        errors = [f"invalid validation input: {exc}"]
    for error in errors:
        print(error)
    print("metadata_fail" if errors else "metadata_ok")
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
