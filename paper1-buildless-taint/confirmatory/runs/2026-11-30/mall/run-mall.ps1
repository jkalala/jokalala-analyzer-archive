$ErrorActionPreference = 'Stop'
$exe = 'C:\Users\joaqu\jokalala\cargo-target-c6086f73\release\jokalala.exe'
$mall = 'C:\Users\joaqu\jokalala\sprint-p2-wt\benchmarks\independent-comparison\round3-2026-11-26\mall'
$dest = 'C:\Users\joaqu\jokalala\sprint-p2-wt\docs\papers\confirmatory\runs\2026-11-30\mall'
$pin = 'dcaa93b3150352e5044708d7211b5bed0af4509f'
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
    throw 'health is not the clean production service'
}
$head = (git -C $mall rev-parse HEAD).Trim()
if ($head -ne $pin) { throw "mall HEAD $head" }
$por = git -C $mall status --porcelain
if ($por) { throw 'mall dirty before scan' }

$dirs = @(
    'mall-admin\src\main\java',
    'mall-common\src\main\java',
    'mall-demo\src\main\java',
    'mall-mbg\src\main\java',
    'mall-portal\src\main\java',
    'mall-search\src\main\java',
    'mall-security\src\main\java'
)
New-Item -ItemType Directory -Force -Path $dest | Out-Null
$sarif = Join-Path $dest 'run.sarif'
$argv = @('scan') + $dirs + @('--backend', 'local', '--precision', 'high', '--no-llm', '--output', 'sarif', '--output-file', $sarif)
$started = [DateTime]::UtcNow
[System.IO.File]::WriteAllText((Join-Path $dest 'argv.txt'), @"
binary=$exe
sha256=$sha
compiledGitCommit=c6086f73b00368a9cdc4df8c86956dcf72e380e4
mall=$mall
mallHead=$head
scope=production Java under src/main/java; document/ excluded
paths=$($dirs -join ', ')
argv=scan <seven src/main/java directories> --backend local --precision high --no-llm --output sarif --output-file run.sarif
started_utc=$($started.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))
notRound2=The Round 2 mall commit was not recorded. This pin is dcaa93b3150352e5044708d7211b5bed0af4509f.
"@)
Write-Output "START $($started.ToString('o'))"
$sw = [Diagnostics.Stopwatch]::StartNew()
$proc = Start-Process -FilePath $exe -ArgumentList $argv -WorkingDirectory $mall -RedirectStandardOutput (Join-Path $dest 'stdout.txt') -RedirectStandardError (Join-Path $dest 'stderr.txt') -Wait -PassThru -WindowStyle Hidden
$sw.Stop()
$code = $proc.ExitCode
[System.IO.File]::WriteAllText((Join-Path $dest 'exit.txt'), "$code`nwall_seconds=$([math]::Round($sw.Elapsed.TotalSeconds, 3))`n")
$headAfter = (git -C $mall rev-parse HEAD).Trim()
$porAfter = git -C $mall status --porcelain
if ($headAfter -ne $pin -or $porAfter) { throw 'mall worktree changed during scan' }
Write-Output "DONE exit=$code wall=$([math]::Round($sw.Elapsed.TotalSeconds, 3))"
