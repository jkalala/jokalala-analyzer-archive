# Smoke test for comment suppressions + path-alias false-positive fix.
# Requires the analyzer service on :3847 (start: cli-rust/analyzer-service, npx tsx src/server.ts).
#
#   powershell -File cli-rust\scripts\test-suppressions.ps1

$ErrorActionPreference = 'Stop'

$repo = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$jk = Join-Path $repo 'cli-rust\target\debug\jokalala.exe'
$work = Join-Path $env:TEMP 'jokalala-suppression-test'
$probe = Join-Path $work 'probe.ts'
$out = Join-Path $work 'result.json'

if (-not (Test-Path $jk)) { throw "Build the CLI first: cargo build --manifest-path cli-rust\Cargo.toml" }
try { $null = Invoke-WebRequest -Uri http://127.0.0.1:3847/health -UseBasicParsing -TimeoutSec 3 }
catch { throw 'Analyzer service is not running on :3847' }

New-Item -ItemType Directory -Force $work | Out-Null

function Invoke-Scan([string[]]$Lines, [string]$Label) {
    [System.IO.File]::WriteAllLines($probe, $Lines)
    # PowerShell turns native stderr into terminating errors under EAP=Stop,
    # so relax it and capture both streams to a log while the scan runs.
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & $jk scan $probe --no-llm --no-cve -o json -f $out 2>&1 |
        Out-File -FilePath (Join-Path $work 'scan.log') -Encoding utf8
    $ErrorActionPreference = $prevEap
    $r = Get-Content $out -Raw | ConvertFrom-Json
    $res = $r.files[0][1]
    [PSCustomObject]@{
        Label      = $Label
        Findings   = $res.securityIssues.Count
        Suppressed = [int]$res.metadata.suppressedByComments
        Lines      = ($res.securityIssues | ForEach-Object { "L$($_.line) $($_.cweId)" }) -join ', '
    }
}

Write-Host "`n=== 1. Baseline: three SQL injections, no suppressions ===" -ForegroundColor Cyan
$baseline = Invoke-Scan @(
    'export function a(req: any) {'
    '  const id = req.query.id'
    "  return db.query('SELECT * FROM users WHERE id = ' + id)"
    '}'
    'export function b(req: any) {'
    '  const id2 = req.query.id'
    "  return db.query('SELECT * FROM t WHERE x = ' + id2)"
    '}'
    'export function c(req: any) {'
    '  const id3 = req.query.id'
    "  return db.query('SELECT * FROM u WHERE y = ' + id3)"
    '}'
) 'baseline'
$baseline | Format-List

Write-Host '=== 2. Suppressions: matching CWE silenced, wrong CWE kept ===' -ForegroundColor Cyan
# Same three functions, now annotated. Kept free of import statements and
# trailing comments: mixing those with directives perturbs the engine's own
# finding count, which would make this test measure the wrong thing.
$suppressed = Invoke-Scan @(
    'export function a(req: any) {'
    '  const id = req.query.id'
    '  // jokalala-ignore-next-line CWE-89 -- id is validated upstream'
    "  return db.query('SELECT * FROM users WHERE id = ' + id)"
    '}'
    'export function b(req: any) {'
    '  const id2 = req.query.id'
    "  return db.query('SELECT * FROM t WHERE x = ' + id2)"
    '}'
    'export function c(req: any) {'
    '  const id3 = req.query.id'
    '  // jokalala-ignore-next-line CWE-79 -- wrong CWE, must NOT suppress'
    "  return db.query('SELECT * FROM u WHERE y = ' + id3)"
    '}'
) 'suppressed'
$suppressed | Format-List

Write-Host '=== 3. Path aliases: @/ import must not be flagged as a package ===' -ForegroundColor Cyan
$alias = Invoke-Scan @(
    "import { db } from '@/lib/database/connection'"
    "import { auth } from '~/utils/auth'"
    "import fake from 'totally-fake-pkg-xyz-9999'"
    'export const x = 1'
) 'aliases'
$aliasFindings = $alias.Findings
Write-Host "  findings: $aliasFindings (expect exactly 1: the fake package)"

Write-Host "`n=== Result ===" -ForegroundColor Cyan
$expected = $baseline.Findings - 1
$suppressionOk = ($suppressed.Findings -eq $expected) -and ($suppressed.Suppressed -eq 1)
$aliasOk = ($aliasFindings -eq 1)

if ($suppressionOk) {
    Write-Host "PASS  suppression: $($baseline.Findings) findings -> $($suppressed.Findings), 1 suppressed" -ForegroundColor Green
    Write-Host '      matching CWE silenced; wrong CWE correctly kept' -ForegroundColor Green
} else {
    Write-Host "FAIL  suppression: expected $expected findings and 1 suppressed," -ForegroundColor Red
    Write-Host "      got $($suppressed.Findings) findings and $($suppressed.Suppressed) suppressed" -ForegroundColor Red
}
if ($aliasOk) {
    Write-Host 'PASS  aliases: @/ and ~/ imports ignored, fake package still flagged' -ForegroundColor Green
} else {
    Write-Host "FAIL  aliases: expected 1 finding, got $aliasFindings" -ForegroundColor Red
}
$ok = $suppressionOk -and $aliasOk

Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
if (-not $ok) { exit 1 }
