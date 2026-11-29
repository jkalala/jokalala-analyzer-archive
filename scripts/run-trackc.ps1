param(
    [Parameter(Mandatory = $true)][string]$Tests,
    [Parameter(Mandatory = $true)][string]$Codeql,
    [Parameter(Mandatory = $true)][string]$Out,
    [switch]$Force
)
$ErrorActionPreference = 'Continue'
if ((Test-Path -LiteralPath $Out) -and (Get-ChildItem -LiteralPath $Out -Filter *.sarif -ErrorAction SilentlyContinue) -and -not $Force) {
    throw "Refusing to overwrite SARIF in $Out. The archived results stay unless -Force is passed."
}
$tests = $Tests
$root = Join-Path $tests 'trackc2'
$truth = Get-Content (Join-Path $tests 'trackc_truth.json') -Raw | ConvertFrom-Json
$codeql = $Codeql
$out = $Out
$suite = 'codeql/java-queries:codeql-suites/java-security-extended.qls'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$rows = @()

function Collect-Files([string]$vid, [string]$tag) {
  $info = $truth.$vid
  $tagDir = Join-Path (Join-Path $root $vid) $tag
  $files = New-Object System.Collections.Generic.List[string]
  $seen = @{}
  foreach ($rel in @($info.files)) {
    $abs = Join-Path $tagDir ($rel -replace '/', '\')
    if (-not (Test-Path -LiteralPath $abs)) {
      Write-Output "MISSING $vid/$tag/$rel"
      continue
    }
    if (-not $seen.ContainsKey($abs)) { $seen[$abs] = $true; $files.Add($abs) }
    $dir = Split-Path -Parent $abs
    Get-ChildItem -LiteralPath $dir -Filter *.java -File | ForEach-Object {
      if (-not $seen.ContainsKey($_.FullName)) { $seen[$_.FullName] = $true; $files.Add($_.FullName) }
    }
  }
  return @{ TagDir = $tagDir; Files = $files }
}

foreach ($vid in ($truth.PSObject.Properties.Name | Sort-Object { [int]($_ -split '-')[1] })) {
  foreach ($tag in @('vuln', 'fixed')) {
    $name = "$vid-$tag"
    $got = Collect-Files $vid $tag
    $n = $got.Files.Count
    $stage = Join-Path $env:TEMP "jok-trackc-codeql\$name"
    $db = Join-Path $out "db-$name"
    $sarif = Join-Path $out "$name.sarif"
    $log = Join-Path $out "$name.log"
    if (Test-Path $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    foreach ($abs in $got.Files) {
      $rel = $abs.Substring($got.TagDir.Length).TrimStart('\')
      $dest = Join-Path $stage $rel
      New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
      Copy-Item -LiteralPath $abs -Destination $dest
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $createLog = & $codeql database create $db --language=java --source-root $stage --build-mode=none --overwrite 2>&1 | Out-String
    $createExit = $LASTEXITCODE
    $sw.Stop()
    $createS = [math]::Round($sw.Elapsed.TotalSeconds, 2)
    $analyzeS = $null
    $analyzeExit = $null
    $analyzeLog = ''
    if ($createExit -eq 0) {
      $sw2 = [Diagnostics.Stopwatch]::StartNew()
      $analyzeLog = & $codeql database analyze $db $suite --format=sarif-latest --output=$sarif --threads=0 2>&1 | Out-String
      $analyzeExit = $LASTEXITCODE
      $sw2.Stop()
      $analyzeS = [math]::Round($sw2.Elapsed.TotalSeconds, 2)
      if (Test-Path $db) { Remove-Item -LiteralPath $db -Recurse -Force }
    }
    @"
# $name
files=$n
create_exit=$createExit create_s=$createS
analyze_exit=$analyzeExit analyze_s=$analyzeS
command_create: codeql database create db-$name --language=java --source-root <staged $n files from $vid/$tag> --build-mode=none --overwrite
command_analyze: codeql database analyze db-$name $suite --format=sarif-latest --output=$name.sarif --threads=0

--- create ---
$createLog
--- analyze ---
$analyzeLog
"@ | Set-Content -LiteralPath $log -Encoding utf8
    $rows += [pscustomobject]@{ name = $name; files = $n; create_exit = $createExit; create_s = $createS; analyze_exit = $analyzeExit; analyze_s = $analyzeS }
    Write-Output ("DONE {0} files={1} create={2}/{3}s analyze={4}/{5}s" -f $name, $n, $createExit, $createS, $analyzeExit, $analyzeS)
    if (Test-Path $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
  }
}
$rows | ConvertTo-Json | Set-Content (Join-Path $out 'invocations.json') -Encoding utf8
Write-Output 'TRACKC_CODEQL_DONE'
