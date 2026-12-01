$ErrorActionPreference = 'Stop'
$codeql = 'C:\Users\joaqu\codeql-tools\codeql\codeql.exe'
$filesets = 'C:\Users\joaqu\jokalala\sprint-p2-wt\benchmarks\independent-comparison\round3-freeze\vul4j-filesets'
$outRoot = 'C:\Users\joaqu\jokalala\sprint-p2-wt\docs\papers\confirmatory\runs\2026-11-30\vul4j-codeql'
$suite = 'codeql/java-queries:codeql-suites/java-security-extended.qls'
$ids = @('VUL4J-1','VUL4J-2','VUL4J-3','VUL4J-4','VUL4J-5','VUL4J-6','VUL4J-8','VUL4J-9','VUL4J-11','VUL4J-12','VUL4J-14','VUL4J-16','VUL4J-17','VUL4J-18','VUL4J-19')
New-Item -ItemType Directory -Force -Path $outRoot | Out-Null
$version = (& $codeql version --format=terse).Trim()
if ($version -ne '2.27.5') { throw "codeql version $version" }
$log = Join-Path $outRoot 'series-log.txt'
function Log([string]$line) {
    $stamp = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    Add-Content -LiteralPath $log -Value "$stamp $line"
    Write-Output $line
}
Log "SERIES_START version=$version"
foreach ($id in $ids) {
    foreach ($side in @('parent','patch')) {
        $name = "$id $side"
        $outDir = Join-Path $outRoot "$id\$side"
        New-Item -ItemType Directory -Force -Path $outDir | Out-Null
        if (Test-Path -LiteralPath (Join-Path $outDir 'analyze-exit.txt')) {
            Log "SKIP $name"
            continue
        }
        $free = (Get-PSDrive C).Free
        if ($free -lt 1GB) { Log "STOP $name free=$free"; throw "free space $free" }
        $src = Join-Path $filesets "$id\$side"
        if (-not (Test-Path -LiteralPath $src)) { throw "missing $src" }
        $stage = Join-Path $outDir 'src'
        if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
        New-Item -ItemType Directory -Force -Path $stage | Out-Null
        & robocopy $src $stage /E /NFL /NDL /NJH /NJS /NC /NS | Out-Null
        if ($LASTEXITCODE -ge 8) { throw "robocopy $name exit $LASTEXITCODE" }
        $java = (Get-ChildItem -LiteralPath $stage -Recurse -Filter *.java -File).Count
        $db = Join-Path $outDir 'db'
        $sarif = Join-Path $outDir 'run.sarif'
        if (Test-Path -LiteralPath $db) { cmd /c "rmdir /s /q `"$db`"" }
        [System.IO.File]::WriteAllText((Join-Path $outDir 'argv.txt'), @"
codeql=$codeql
version=$version
pack=codeql/java-queries 1.12.1
suite=$suite
id=$id
side=$side
source=$src
java_files=$java
build_mode=none
free_bytes=$free
create=database create db --language=java --source-root <file set copy> --build-mode=none
analyze=database analyze db $suite --format=sarif-latest --output=run.sarif --threads=0
started_utc=$([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))
notNovember=Not pooled with the 27 November Vul4J CodeQL rows.
"@)
        Log "CREATE_START $name java=$java"
        $create = @('database', 'create', $db, '--language', 'java', '--source-root', $stage, '--build-mode', 'none')
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $proc = Start-Process -FilePath $codeql -ArgumentList $create -WorkingDirectory $outDir -Wait -PassThru -RedirectStandardOutput (Join-Path $outDir 'create-stdout.txt') -RedirectStandardError (Join-Path $outDir 'create-stderr.txt')
        $sw.Stop()
        $createExit = $proc.ExitCode
        [System.IO.File]::WriteAllText((Join-Path $outDir 'create-exit.txt'), "$createExit`nwall_seconds=$([math]::Round($sw.Elapsed.TotalSeconds, 3))`n")
        Log "CREATE_EXIT $name $createExit wall=$([math]::Round($sw.Elapsed.TotalSeconds, 3))"
        if ($createExit -ne 0) {
            if (Test-Path -LiteralPath $db) { cmd /c "rmdir /s /q `"$db`"" }
            if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
            Log "CREATE_FAILED $name"
            continue
        }
        Log "ANALYZE_START $name"
        $analyze = @('database', 'analyze', $db, $suite, '--format=sarif-latest', '--output', $sarif, '--threads=0')
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $proc = Start-Process -FilePath $codeql -ArgumentList $analyze -WorkingDirectory $outDir -Wait -PassThru -RedirectStandardOutput (Join-Path $outDir 'analyze-stdout.txt') -RedirectStandardError (Join-Path $outDir 'analyze-stderr.txt')
        $sw.Stop()
        $analyzeExit = $proc.ExitCode
        [System.IO.File]::WriteAllText((Join-Path $outDir 'analyze-exit.txt'), "$analyzeExit`nwall_seconds=$([math]::Round($sw.Elapsed.TotalSeconds, 3))`n")
        Log "ANALYZE_EXIT $name $analyzeExit wall=$([math]::Round($sw.Elapsed.TotalSeconds, 3))"
        $sarifOk = (Test-Path -LiteralPath $sarif) -and ((Get-Item -LiteralPath $sarif).Length -gt 0)
        if ($analyzeExit -eq 0 -and $sarifOk) {
            if (Test-Path -LiteralPath $db) { cmd /c "rmdir /s /q `"$db`"" }
            if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
            [System.IO.File]::WriteAllText((Join-Path $outDir 'db-removed.txt'), "removed after SARIF was saved`nsrc copy removed after SARIF was saved`n")
        }
    }
}
Log 'SERIES_DONE'
Write-Output 'SERIES_DONE'
