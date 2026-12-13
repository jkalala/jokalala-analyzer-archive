param()
$Root = Split-Path -Parent $PSScriptRoot
python "$Root/scripts/build-zenodo-remediation.py"
exit $LASTEXITCODE
