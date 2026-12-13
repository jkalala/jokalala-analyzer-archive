param(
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
