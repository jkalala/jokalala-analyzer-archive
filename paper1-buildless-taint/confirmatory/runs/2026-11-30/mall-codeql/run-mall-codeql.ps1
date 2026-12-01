$ErrorActionPreference = 'Stop'
$codeql = 'C:\Users\joaqu\codeql-tools\codeql\codeql.exe'
$mall = 'C:\Users\joaqu\jokalala\sprint-p2-wt\benchmarks\independent-comparison\round3-2026-11-26\mall'
$pin = 'dcaa93b3150352e5044708d7211b5bed0af4509f'
$outDir = 'C:\Users\joaqu\jokalala\sprint-p2-wt\docs\papers\confirmatory\runs\2026-11-30\mall-codeql'
$suite = 'codeql/java-queries:codeql-suites/java-security-extended.qls'
$dirs = @(
    'mall-admin\src\main\java',
    'mall-common\src\main\java',
    'mall-demo\src\main\java',
    'mall-mbg\src\main\java',
    'mall-portal\src\main\java',
    'mall-search\src\main\java',
    'mall-security\src\main\java'
)
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$head = (git -C $mall rev-parse HEAD).Trim()
if ($head -ne $pin) { throw "mall HEAD $head" }
$por = git -C $mall status --porcelain
if ($por) { throw 'mall dirty before copy' }
$free = (Get-PSDrive C).Free
if ($free -lt 4GB) { throw "free space $free" }
$version = (& $codeql version --format=terse).Trim()
if ($version -ne '2.27.5') { throw "codeql version $version" }

$stage = Join-Path $outDir 'src'
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage | Out-Null
$copied = 0
foreach ($rel in $dirs) {
    $from = Join-Path $mall $rel
    $to = Join-Path $stage $rel
    New-Item -ItemType Directory -Force -Path $to | Out-Null
    & robocopy $from $to *.java /S /NFL /NDL /NJH /NJS /NC /NS | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "robocopy $rel exit $LASTEXITCODE" }
}
$copied = (Get-ChildItem -LiteralPath $stage -Recurse -Filter *.java -File).Count
if ($copied -ne 519) { throw "copied $copied" }
$headAfter = (git -C $mall rev-parse HEAD).Trim()
$porAfter = git -C $mall status --porcelain
if ($headAfter -ne $pin -or $porAfter) { throw 'mall worktree changed during copy' }

$db = Join-Path $outDir 'db'
$sarif = Join-Path $outDir 'run.sarif'
$create = @('database', 'create', $db, '--language', 'java', '--source-root', $stage, '--build-mode', 'none')
$analyze = @('database', 'analyze', $db, $suite, '--format=sarif-latest', '--output', $sarif, '--threads=0')
[System.IO.File]::WriteAllText((Join-Path $outDir 'argv.txt'), @"
codeql=$codeql
version=$version
pack=codeql/java-queries 1.12.1
suite=$suite
mall=$mall
mallHead=$head
scope=production Java under src/main/java; document/ excluded
java_files=$copied
build_mode=none
free_bytes=$free
create=database create db --language=java --source-root <seven src/main/java copies> --build-mode=none
analyze=database analyze db $suite --format=sarif-latest --output=run.sarif --threads=0
started_utc=$([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))
notRound2=The Round 2 mall commit was not recorded. This pin is dcaa93b3150352e5044708d7211b5bed0af4509f.
notNovember=Not pooled with the November mall offline-fallback run.
"@)
if (Test-Path -LiteralPath $db) { cmd /c "rmdir /s /q `"$db`"" }
Write-Output "CREATE_START"
$sw = [Diagnostics.Stopwatch]::StartNew()
$proc = Start-Process -FilePath $codeql -ArgumentList $create -WorkingDirectory $outDir -Wait -PassThru -RedirectStandardOutput (Join-Path $outDir 'create-stdout.txt') -RedirectStandardError (Join-Path $outDir 'create-stderr.txt')
$sw.Stop()
$createExit = $proc.ExitCode
[System.IO.File]::WriteAllText((Join-Path $outDir 'create-exit.txt'), "$createExit`nwall_seconds=$([math]::Round($sw.Elapsed.TotalSeconds, 3))`n")
Write-Output "CREATE_EXIT $createExit wall=$([math]::Round($sw.Elapsed.TotalSeconds, 3))"
if ($createExit -ne 0) {
    if (Test-Path -LiteralPath $db) { cmd /c "rmdir /s /q `"$db`"" }
    throw "create failed $createExit"
}
Write-Output "ANALYZE_START"
$sw = [Diagnostics.Stopwatch]::StartNew()
$proc = Start-Process -FilePath $codeql -ArgumentList $analyze -WorkingDirectory $outDir -Wait -PassThru -RedirectStandardOutput (Join-Path $outDir 'analyze-stdout.txt') -RedirectStandardError (Join-Path $outDir 'analyze-stderr.txt')
$sw.Stop()
$analyzeExit = $proc.ExitCode
[System.IO.File]::WriteAllText((Join-Path $outDir 'analyze-exit.txt'), "$analyzeExit`nwall_seconds=$([math]::Round($sw.Elapsed.TotalSeconds, 3))`n")
Write-Output "ANALYZE_EXIT $analyzeExit wall=$([math]::Round($sw.Elapsed.TotalSeconds, 3))"
$sarifOk = (Test-Path -LiteralPath $sarif) -and ((Get-Item -LiteralPath $sarif).Length -gt 0)
if ($analyzeExit -eq 0 -and $sarifOk) {
    cmd /c "rmdir /s /q `"$db`""
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    [System.IO.File]::WriteAllText((Join-Path $outDir 'db-removed.txt'), "removed after SARIF was saved`nsrc copy removed after SARIF was saved`n")
}
Write-Output "DONE create=$createExit analyze=$analyzeExit sarif=$sarifOk"
