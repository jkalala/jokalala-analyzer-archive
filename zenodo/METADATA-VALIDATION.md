# Metadata validation

Built at `2026-12-13T06:46:38Z` from commit `904ad9c1ce84f3e4fadd81e809749504ade444ae` on branch `research/zenodo-remediation-v1.30.0`.

Checks performed locally:
- Required sections present in `DESCRIPTION.md`
- HTML description generated
- Keywords list non-empty and limited to supported terms
- Related DOIs restricted to identifiers verified in this project
- ORCID field set to `0009-0007-3851-8584` (verified 2026-12-13 against orcid.org)
- Publication blocked until author approval (`candidate_only: true`)

## Publication lifecycle validation (v1.30.1 remediation)

The original candidate check above describes the pre-approval build. The existing v1.30.0 metadata records explicit author approval at 2026-12-13T07:00:14Z and the version is registered under DOI 10.5281/zenodo.25146164. The validation now distinguishes an unapproved candidate (guard required; approval absent) from an approved published snapshot (explicit guard state, valid UTC approval timestamp, matching published version and version DOI in both registries). An approved but not yet registered snapshot will not pass the published-snapshot check. These checks establish internal consistency, not independent proof of authorization or permission to publish a new version. The v1.30.1 candidate remains unpublished.
