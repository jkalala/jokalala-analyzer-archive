$ErrorActionPreference = 'Continue'
$env:GIT_CONFIG_COUNT = '1'
$env:GIT_CONFIG_KEY_0 = 'core.longpaths'
$env:GIT_CONFIG_VALUE_0 = 'true'

$script:LogPath = 'C:\Users\joaqu\jokalala\sprint-p2-wt\docs\papers\confirmatory\runs\2026-11-30\codeql\series-log.txt'
function Log([string]$Message) {
  $line = '{0} {1}' -f [DateTime]::UtcNow.ToString('o'), $Message
  Add-Content -LiteralPath $script:LogPath -Value $line
  Write-Output $line
}

function Porcelain([string]$Path) {
  $out = & git -C $Path status --porcelain
  return (($out | Out-String).Trim())
}

$codeql = 'C:\Users\joaqu\codeql-tools\codeql\codeql.exe'
$base = 'C:\Users\joaqu\jokalala\sprint-p2-wt\docs\papers\confirmatory\runs\2026-11-30\codeql'
$checkoutRoot = 'C:\Users\joaqu\jokalala\sprint-p2-wt\benchmarks\engine-comparison\checkouts'
$minFree = 4GB

$repos = @(
  @{
    Name = 'webgoat'
    Language = 'java'
    BuildMode = 'none'
    Suite = 'codeql/java-queries:codeql-suites/java-security-extended.qls'
    Pack = 'codeql/java-queries/1.12.1'
    Pin = '4e98f1cbbf896fdd06edcc9930515ebe0ade7c69'
  },
  @{
    Name = 'juice-shop'
    Language = 'javascript'
    BuildMode = ''
    Suite = 'codeql/javascript-queries:codeql-suites/javascript-security-extended.qls'
    Pack = 'codeql/javascript-queries/2.5.1'
    Pin = 'c9f99228d9d56afb5f5ca7925376292f7fa44b13'
  },
  @{
    Name = 'immich'
    Language = 'javascript'
    BuildMode = ''
    Suite = 'codeql/javascript-queries:codeql-suites/javascript-security-extended.qls'
    Pack = 'codeql/javascript-queries/2.5.1'
    Pin = 'eb97880e569b7f614261efa62e2512a0bac50d71'
  }
)

Log 'SERIES_START'
foreach ($repo in $repos) {
  $name = $repo.Name
  $src = Join-Path $checkoutRoot $name
  $outDir = Join-Path $base $name
  New-Item -ItemType Directory -Force -Path $outDir | Out-Null
  $free = (Get-PSDrive C).Free
  Log ("CHECK {0} free={1}" -f $name, $free)
  if ($free -lt $minFree) {
    Set-Content -LiteralPath (Join-Path $outDir 'not-started.txt') -Value ("free_bytes={0}`nminimum_bytes={1}`nreason=free space below 4 GiB" -f $free, $minFree)
    Log ("STOP {0} free space below 4 GiB" -f $name)
    break
  }
  if (Test-Path -LiteralPath (Join-Path $outDir 'analyze-exit.txt')) {
    Log ("SKIP {0} analyze-exit.txt already exists" -f $name)
    continue
  }

  $head = (& git -C $src rev-parse HEAD).Trim()
  $before = Porcelain $src
  if ($head -ne $repo.Pin -or $before) {
    Set-Content -LiteralPath (Join-Path $outDir 'not-started.txt') -Value ("head={0}`npin={1}`nporcelain={2}" -f $head, $repo.Pin, $before)
    Log ("REFUSED {0} pin or porcelain" -f $name)
    break
  }

  $create = @('database', 'create', (Join-Path $outDir 'db'), '--language', $repo.Language, '--source-root', $src)
  if ($repo.Language -eq 'java') { $create += @('--build-mode', 'none') }
  $analyze = @(
    'database', 'analyze', (Join-Path $outDir 'db'), $repo.Suite,
    '--format=sarif-latest', '--output', (Join-Path $outDir 'run.sarif'), '--threads=0'
  )
  $version = & $codeql version
  $argvText = @(
    "codeql=$codeql",
    ($version | Out-String).Trim(),
    "pack=$($repo.Pack)",
    "suite=$($repo.Suite)",
    "source=$src",
    "head=$head",
    $(if ($repo.Language -eq 'java') { 'build_mode=none' } else { 'build_mode=not_passed' }),
    "started_utc=$([DateTime]::UtcNow.ToString('o'))",
    "free_bytes=$free",
    ("create=database create db --language={0} --source-root <{1}>{2}" -f $repo.Language, $name, $(if ($repo.Language -eq 'java') { ' --build-mode=none' } else { '' })),
    'analyze=database analyze db <suite> --format=sarif-latest --output=run.sarif --threads=0'
  ) -join "`r`n"
  Set-Content -LiteralPath (Join-Path $outDir 'argv.txt') -Value $argvText

  $db = Join-Path $outDir 'db'
  if (Test-Path -LiteralPath $db) {
    Log ("REMOVE_PARTIAL_DB {0}" -f $name)
    cmd /c "rmdir /s /q `"$db`""
  }

  Log ("CREATE_START {0}" -f $name)
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $proc = Start-Process -FilePath $codeql -ArgumentList $create -WorkingDirectory $outDir -Wait -PassThru -RedirectStandardOutput (Join-Path $outDir 'create-stdout.txt') -RedirectStandardError (Join-Path $outDir 'create-stderr.txt')
  $sw.Stop()
  $createExit = $proc.ExitCode
  Set-Content -LiteralPath (Join-Path $outDir 'create-exit.txt') -Value ("{0}`nwall_seconds={1:F3}" -f $createExit, $sw.Elapsed.TotalSeconds)
  Log ("CREATE_EXIT {0} {1} wall={2:F3}" -f $name, $createExit, $sw.Elapsed.TotalSeconds)

  $afterCreate = Porcelain $src
  if ($afterCreate) {
    Set-Content -LiteralPath (Join-Path $outDir 'checkout-dirty.txt') -Value $afterCreate
    Log ("DIRTY_AFTER_CREATE {0}" -f $name)
    break
  }
  if ($createExit -ne 0) {
    if (Test-Path -LiteralPath $db) {
      cmd /c "rmdir /s /q `"$db`""
      Set-Content -LiteralPath (Join-Path $outDir 'db-removed.txt') -Value ("removed after create exit {0}. Logs were kept." -f $createExit)
    }
    Log ("CREATE_FAILED {0}" -f $name)
    continue
  }

  Log ("ANALYZE_START {0}" -f $name)
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $proc = Start-Process -FilePath $codeql -ArgumentList $analyze -WorkingDirectory $outDir -Wait -PassThru -RedirectStandardOutput (Join-Path $outDir 'analyze-stdout.txt') -RedirectStandardError (Join-Path $outDir 'analyze-stderr.txt')
  $sw.Stop()
  $analyzeExit = $proc.ExitCode
  Set-Content -LiteralPath (Join-Path $outDir 'analyze-exit.txt') -Value ("{0}`nwall_seconds={1:F3}" -f $analyzeExit, $sw.Elapsed.TotalSeconds)
  Log ("ANALYZE_EXIT {0} {1} wall={2:F3}" -f $name, $analyzeExit, $sw.Elapsed.TotalSeconds)

  $sarif = Join-Path $outDir 'run.sarif'
  $sarifOk = (Test-Path -LiteralPath $sarif) -and ((Get-Item -LiteralPath $sarif).Length -gt 0)
  if ($analyzeExit -eq 0 -and $sarifOk) {
    cmd /c "rmdir /s /q `"$db`""
    Set-Content -LiteralPath (Join-Path $outDir 'db-removed.txt') -Value 'removed after SARIF was saved'
    Log ("DB_REMOVED {0}" -f $name)
  } elseif (Test-Path -LiteralPath $db) {
    cmd /c "rmdir /s /q `"$db`""
    Set-Content -LiteralPath (Join-Path $outDir 'db-removed.txt') -Value ("removed after analyze exit {0}. Logs were kept." -f $analyzeExit)
    Log ("DB_REMOVED_AFTER_ANALYZE_FAILURE {0}" -f $name)
  }

  $afterAnalyze = Porcelain $src
  if ($afterAnalyze) {
    Set-Content -LiteralPath (Join-Path $outDir 'checkout-dirty.txt') -Value $afterAnalyze
    Log ("DIRTY_AFTER_ANALYZE {0}" -f $name)
    break
  }
}
Log 'SERIES_DONE'
