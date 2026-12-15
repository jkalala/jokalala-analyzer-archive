#!/usr/bin/env python3
"""Run the audited public frozen-data recalculation from the verified standalone bundle.

The published v1.30.0 tag preserves the previous validator. This entry point
uses the self-contained v1.30.1 candidate so a public checkout needs no sealed
key, private credentials, or installed third-party packages.
"""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "dist" / "JOKALALA_v1.30.1_Public_Reproducibility_Fix.zip"
SHA256 = "0987cef3f45352fea37f5fb79b054d075d89bafcd87294a364714f22f95fa2bc"

def main():
    if not BUNDLE.is_file():
        print("Missing public reproducibility bundle:", BUNDLE, file=sys.stderr)
        return 2
    if hashlib.sha256(BUNDLE.read_bytes()).hexdigest() != SHA256:
        print("Public bundle SHA-256 mismatch; refusing execution.", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="jokalala-public-") as tmp:
        path = Path(tmp)
        with zipfile.ZipFile(BUNDLE) as archive:
            archive.extractall(path)
        rc = subprocess.call([sys.executable, str(path / "scripts/verify-artifacts.py")])
        if rc:
            return rc
        return subprocess.call([
            sys.executable, str(path / "reproducibility/validation/run_offline.py"), *sys.argv[1:]
        ])

if __name__ == "__main__":
    sys.exit(main())
