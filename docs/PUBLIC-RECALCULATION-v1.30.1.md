# Public reproducibility correction — v1.30.1 candidate

**Status:** unpublished remediation candidate, not a new Zenodo record. Published baseline: [10.5281/zenodo.25146164](https://doi.org/10.5281/zenodo.25146164), tag `v1.30.0-research-reproducibility` at `f709e56b2a85fb3e05b04cc0c0bc21387d40b944`. This branch builds on main at `192144ab4767b1aeb8bd481b238bdb0eda83e19b`, retaining subsequent metadata corrections.

## Download and verify

[Standalone public ZIP](../dist/JOKALALA_v1.30.1_Public_Reproducibility_Fix.zip)

SHA-256: `0987cef3f45352fea37f5fb79b054d075d89bafcd87294a364714f22f95fa2bc`.

From a public checkout, run `python reproducibility/validation/run_offline.py --all`. This verifies the bundle digest, its complete checksum manifest and the archived-data calculations. To validate independently without the checkout, unzip the standalone ZIP in a new directory, then run:

```sh
python scripts/validate-release.py
python -X utf8 tests/test_public_validator.py
python reproducibility/validation/run_offline.py --all --report ../offline-results.json
```

Python 3.10+ and its standard library suffice. No credentials, network or external packages are required for these checks. The accompanying workflow tests Python 3.12 on Linux and Windows; CI status is independent of the local audit results.

## Verified scope

- Paper 1: archived SARIF counts and Reviewer 2 label tallies; not a new scanner comparison or ground-truth estimate.
- Paper 2: frozen Experiment B candidate identity, counts, public commitment, packet alignment and earlier non-human review agreement; sealed key absent by design. Human labels and treatment runs remain pending.
- Paper 3: recalculated paired adjudication statistics and selected manuscript headline cells from archived records; not fresh model or compiler runs.

Local clean-extraction validation reported 253 matching file hashes, three paper checks and 14 passing regression tests. See [machine-readable results](PUBLIC-RECALCULATION-v1.30.1-results.json) and [REP-01–REP-20 remediation register](REP-01-to-REP-20-v1.30.1.csv). The register is the candidate audit snapshot; its remaining acceptance actions still apply.

## GitHub checkout compatibility

The initial hosted workflow failed during full repository checkout on both platforms: a historical Paper 1 gate-fixtures gitlink has no URL in `.gitmodules`; Windows additionally encountered long CodeQL cache paths. These are full-archive checkout defects, not failed numerical calculations. The corrected workflow performs a credential-free sparse checkout at the exact workflow SHA, materializing only the standalone ZIP and public entry point, without traversing submodules. UTF-8 mode is explicit for cross-platform regression tests. Full archival checkout and the malformed gitlink remain separate remediation work; no historical research evidence has been deleted or modified to unblock CI.

## Limitations and publication guardrails

Do not disclose the sealed Experiment B blind key; only an authorized custodian may verify the external key under the protocol. No new outcomes, labels or DOI are claimed. Missing historical binaries/raw evidence, independently executed scanner/model/compiler experiments, human adjudication and formal proof review remain open. Prior manuscripts and deposited artifacts remain intact. The standalone verifier is intentionally scoped to the curated ZIP, not the repository-wide historical manifest. Publish a new Zenodo version only after review of the branch, CI, licensing and release metadata.
