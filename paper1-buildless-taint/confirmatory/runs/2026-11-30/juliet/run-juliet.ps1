$ErrorActionPreference = 'Stop'
$exe = 'C:\Users\joaqu\jokalala\cargo-target-c6086f73\release\jokalala.exe'
$dest = 'C:\Users\joaqu\jokalala\sprint-p2-wt\docs\papers\confirmatory\runs\2026-11-30\juliet'
$srcRoot = 'C:\Users\joaqu\Downloads\juliet-raw'
$listPath = 'C:\Users\joaqu\jokalala\sprint-p2-wt\benchmarks\independent-comparison\round3-freeze\juliet3-file-list.txt'
$expectedSha = 'B1352D32C0D06BA3292A49982C73CE4DB5A9EF48784132B3C36862796185D68F'
$expectedList = 'ec1439e1139aefd4418f1e652e5e60e3fd65e890f32d98e2ae4773241c696ead'
$sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash
if ($sha -ne $expectedSha) { throw "binary sha $sha" }

$bytes = [System.IO.File]::ReadAllBytes($listPath)
$text = [System.Text.Encoding]::UTF8.GetString($bytes).TrimEnd("`r","`n")
$norm = $text -replace "`r`n","`n" -replace "`r","`n"
$listSha = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes($norm))).Replace('-','').ToLower()
if ($listSha -ne $expectedList) { throw "list sha $listSha" }
$lines = @($norm -split "`n")
if ($lines.Count -ne 188) { throw "list count $($lines.Count)" }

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
    throw 'health is not the clean production service'
}

$stage = Join-Path $dest 'src'
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage | Out-Null
$copied = 0
foreach ($rel in $lines) {
    $from = Join-Path $srcRoot ($rel -replace '/','\')
    if (-not (Test-Path -LiteralPath $from)) { throw "missing $rel" }
    $to = Join-Path $stage ($rel -replace '/','\')
    $parent = Split-Path -Parent $to
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
    Copy-Item -LiteralPath $from -Destination $to -Force
    $copied++
}
if ($copied -ne 188) { throw "copied $copied" }

$sarif = Join-Path $dest 'run.sarif'
$argv = @('scan', '.', '--backend', 'local', '--precision', 'high', '--no-llm', '--output', 'sarif', '--output-file', $sarif)
$started = [DateTime]::UtcNow
[System.IO.File]::WriteAllText((Join-Path $dest 'argv.txt'), @"
binary=$exe
sha256=$sha
compiledGitCommit=c6086f73b00368a9cdc4df8c86956dcf72e380e4
list=$listPath
list_sha256=$listSha
paths=188
copied_java=$copied
stage=$stage
sourceRoot=$srcRoot
argv=scan . --backend local --precision high --no-llm --output sarif --output-file run.sarif
started_utc=$($started.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))
notRound2=Basenames present in jok-juliet2.csv were checked and none of these 188 paths overlap. This is not pooled with the 27 November Juliet scan.
notScoredFromFilenames=Alert counts only. Good and bad suffixes are not labels.
"@)
Write-Output "START $($started.ToString('o'))"
$sw = [Diagnostics.Stopwatch]::StartNew()
$proc = Start-Process -FilePath $exe -ArgumentList $argv -WorkingDirectory $stage -RedirectStandardOutput (Join-Path $dest 'stdout.txt') -RedirectStandardError (Join-Path $dest 'stderr.txt') -Wait -PassThru -WindowStyle Hidden
$sw.Stop()
$code = $proc.ExitCode
$peak = $proc.PeakWorkingSet64
[System.IO.File]::WriteAllText((Join-Path $dest 'exit.txt'), "$code`nwall_seconds=$([math]::Round($sw.Elapsed.TotalSeconds, 3))`npeak_working_set_bytes=$peak`n")
Write-Output "DONE exit=$code wall=$([math]::Round($sw.Elapsed.TotalSeconds, 3)) peak=$peak"
