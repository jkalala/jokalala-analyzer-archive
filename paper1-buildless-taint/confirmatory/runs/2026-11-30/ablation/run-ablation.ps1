$ErrorActionPreference = 'Stop'
$exe = 'C:\Users\joaqu\jokalala\cargo-target-c6086f73\release\jokalala.exe'
$outRoot = 'C:\Users\joaqu\jokalala\sprint-p2-wt\docs\papers\confirmatory\runs\2026-11-30\ablation'
$checkoutRoot = 'C:\Users\joaqu\jokalala\sprint-p2-wt\benchmarks\engine-comparison\checkouts'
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

$health = (Invoke-WebRequest -Uri http://127.0.0.1:3847/health -UseBasicParsing -TimeoutSec 15).Content
if ($health -notmatch '"mode":"production"' -or $health -notmatch 'clean-c6086f73') {
    throw "health is not the clean production service"
}

$repos = @(
    @{ name = 'juice-shop'; head = 'c9f99228d9d56afb5f5ca7925376292f7fa44b13'; parent = '266448aba68cd8ba5915f526a128da4fa7bc3f9f' },
    @{ name = 'immich'; head = 'eb97880e569b7f614261efa62e2512a0bac50d71'; parent = '2330bca77f9abe1ee70faca5f2a0d13bbba3c58a' },
    @{ name = 'webgoat'; head = '4e98f1cbbf896fdd06edcc9930515ebe0ade7c69'; parent = '405f43b6f3c1796aed39328d95a4fb1683c831d5' },
    @{ name = 'petclinic'; head = '500158f732419217507c7656904b8e6aa1bcc0d6'; parent = '0d064b04958da7715a9138459bafbde3bd10949d' }
)

foreach ($repo in $repos) {
    foreach ($arm in @('a','b','c','d','e','f')) {
        $dir = Join-Path $checkoutRoot $repo.name
        $head = (git -C $dir rev-parse HEAD).Trim()
        if ($head -ne $repo.head) { throw "$($repo.name) HEAD $head" }
        $por = git -C $dir status --porcelain
        if ($por) { throw "$($repo.name) dirty before $arm" }
        $dest = Join-Path $outRoot "$($repo.name)\$arm"
        New-Item -ItemType Directory -Force -Path $dest | Out-Null
        if (Test-Path -LiteralPath (Join-Path $dest 'exit.txt')) {
            Write-Output "SKIP $($repo.name) $arm exit.txt present"
            continue
        }
        $sarif = Join-Path $dest 'run.sarif'
        $stdout = Join-Path $dest 'stdout.txt'
        $stderr = Join-Path $dest 'stderr.txt'
        foreach ($p in @($sarif, $stdout, $stderr)) {
            if (Test-Path -LiteralPath $p) { throw "refusing to overwrite $p" }
        }
        $argv = @('scan', '.', '--backend', 'local', '--ablation', $arm, '--no-llm', '--output', 'sarif', '--output-file', $sarif)
        if ($arm -eq 'f') { $argv += @('--diff-base', $repo.parent) }
        $argvLine = ($argv | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
        $started = [DateTime]::UtcNow
        [System.IO.File]::WriteAllText((Join-Path $dest 'argv.txt'), @"
binary=$exe
sha256=$sha
compiledGitCommit=c6086f73b00368a9cdc4df8c86956dcf72e380e4
corpus=$($repo.name)
corpusHead=$head
arm=$arm
diffBase=$(if ($arm -eq 'f') { $repo.parent } else { '' })
cwd=$dir
argv=$argvLine
started_utc=$($started.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))
"@)
        Write-Output "START $($repo.name) $arm $($started.ToString('o'))"
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $proc = Start-Process -FilePath $exe -ArgumentList $argv -WorkingDirectory $dir -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -WindowStyle Hidden
        $sw.Stop()
        $code = $proc.ExitCode
        [System.IO.File]::WriteAllText((Join-Path $dest 'exit.txt'), "$code`n")
        [System.IO.File]::WriteAllText((Join-Path $dest 'wall.txt'), "wall_seconds=$([math]::Round($sw.Elapsed.TotalSeconds, 3))`nended_utc=$([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))`nexit=$code`n")
        $headAfter = (git -C $dir rev-parse HEAD).Trim()
        $porAfter = git -C $dir status --porcelain
        if ($headAfter -ne $repo.head -or $porAfter) { throw "$($repo.name) worktree changed during $arm" }
        Write-Output "DONE $($repo.name) $arm exit=$code wall=$([math]::Round($sw.Elapsed.TotalSeconds, 3))"
    }
}
Write-Output 'ABLATION_SERIES_COMPLETE'
