$ErrorActionPreference = 'Stop'
$exe = 'C:\Users\joaqu\jokalala\cargo-target-c6086f73\release\jokalala.exe'
$filesRoot = 'C:\Users\joaqu\jokalala\sprint-p2-wt\benchmarks\independent-comparison\round3-freeze\vul4j-filesets'
$outRoot = 'C:\Users\joaqu\jokalala\sprint-p2-wt\docs\papers\confirmatory\runs\2026-11-30\vul4j'
$expectedSha = 'B1352D32C0D06BA3292A49982C73CE4DB5A9EF48784132B3C36862796185D68F'
$sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash
if ($sha -ne $expectedSha) { throw "binary sha $sha" }

Remove-Item Env:JOKALALA_API_KEY -ErrorAction SilentlyContinue
Remove-Item Env:JOKALALA_REPO_ROOT -ErrorAction SilentlyContinue
$env:JOKALALA_AUTO_ENGINE = '0'
$env:JOKALALA_ANALYZER_URL = 'http://127.0.0.1:3847'
$env:GIT_CONFIG_COUNT = '1'
$env:GIT_CONFIG_KEY_0 = 'core.longpaths'
$env:GIT_CONFIG_VALUE_0 = 'true'
$env:JOKALALA_ANALYZER_TOKEN = ([System.IO.File]::ReadAllText('C:\Users\joaqu\jokalala\clean-c6086f73\.jokalala\analyzer-token')).Trim()
foreach ($ciName in @('CI','GITHUB_ACTIONS','GITLAB_CI','CIRCLECI','JENKINS_URL','BUILDKITE','TF_BUILD','GITHUB_BASE_REF')) {
    Remove-Item "Env:$ciName" -ErrorAction SilentlyContinue
}

$health = (Invoke-WebRequest -Uri http://127.0.0.1:3847/health -UseBasicParsing -TimeoutSec 20).Content
if ($health -notmatch '"mode":"production"' -or $health -notmatch 'clean-c6086f73') {
    throw "health is not the clean production service"
}

$ids = @('VUL4J-1','VUL4J-2','VUL4J-3','VUL4J-4','VUL4J-5','VUL4J-6','VUL4J-8','VUL4J-9','VUL4J-11','VUL4J-12','VUL4J-14','VUL4J-16','VUL4J-17','VUL4J-18','VUL4J-19')
$log = Join-Path $outRoot 'series-log.txt'
function Log([string]$Message) {
    $line = '{0} {1}' -f [DateTime]::UtcNow.ToString('o'), $Message
    Add-Content -LiteralPath $log -Value $line
    Write-Output $line
}

Log 'SERIES_START'
foreach ($id in $ids) {
    foreach ($side in @('parent','patch')) {
        $cwd = Join-Path $filesRoot "$id\$side"
        if (-not (Test-Path -LiteralPath $cwd)) { throw "missing fileset $cwd" }
        $dest = Join-Path $outRoot "$id\$side"
        New-Item -ItemType Directory -Force -Path $dest | Out-Null
        if (Test-Path -LiteralPath (Join-Path $dest 'exit.txt')) {
            Log "SKIP $id $side"
            continue
        }
        $names = Get-ChildItem -LiteralPath $cwd -Recurse -File | ForEach-Object { $_.FullName.Substring($cwd.Length).TrimStart('\') }
        [System.IO.File]::WriteAllLines((Join-Path $dest 'files.txt'), $names)
        $sarif = Join-Path $dest 'run.sarif'
        $argv = @('scan', '.', '--backend', 'local', '--precision', 'high', '--no-llm', '--output', 'sarif', '--output-file', $sarif)
        $argvLine = 'scan . --backend local --precision high --no-llm --output sarif --output-file <run.sarif>'
        $started = [DateTime]::UtcNow
        [System.IO.File]::WriteAllText((Join-Path $dest 'argv.txt'), @"
binary=$exe
sha256=$sha
compiledGitCommit=c6086f73b00368a9cdc4df8c86956dcf72e380e4
fileset=$cwd
fileCount=$($names.Count)
cwd=$cwd
argv=$argvLine
started_utc=$($started.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))
scope=existing diff-tree fileset, not the whole repository
"@)
        Log "START $id $side files=$($names.Count)"
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $proc = Start-Process -FilePath $exe -ArgumentList $argv -WorkingDirectory $cwd -RedirectStandardOutput (Join-Path $dest 'stdout.txt') -RedirectStandardError (Join-Path $dest 'stderr.txt') -Wait -PassThru -WindowStyle Hidden
        $sw.Stop()
        $code = $proc.ExitCode
        [System.IO.File]::WriteAllText((Join-Path $dest 'exit.txt'), "$code`nwall_seconds=$([math]::Round($sw.Elapsed.TotalSeconds, 3))`n")
        Log "DONE $id $side exit=$code wall=$([math]::Round($sw.Elapsed.TotalSeconds, 3))"
    }
}
Log 'SERIES_DONE'
