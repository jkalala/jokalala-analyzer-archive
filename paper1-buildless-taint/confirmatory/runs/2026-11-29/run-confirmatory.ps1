$ErrorActionPreference = 'Stop'
$exe = 'C:\Users\joaqu\jokalala\cargo-target-c6086f73\release\jokalala.exe'
$outRoot = 'C:\Users\joaqu\jokalala\sprint-p2-wt\docs\papers\confirmatory\runs\2026-11-29'
$checkoutRoot = 'C:\Users\joaqu\jokalala\sprint-p2-wt\benchmarks\engine-comparison\checkouts'
$expectedSha = 'B1352D32C0D06BA3292A49982C73CE4DB5A9EF48784132B3C36862796185D68F'
$env:JOKALALA_AUTO_ENGINE = '0'
Remove-Item Env:JOKALALA_REPO_ROOT -ErrorAction SilentlyContinue
$tokenFile = 'C:\Users\joaqu\jokalala\clean-c6086f73\.jokalala\analyzer-token'
$env:JOKALALA_ANALYZER_TOKEN = ([System.IO.File]::ReadAllText($tokenFile)).Trim()
if ($env:JOKALALA_ANALYZER_TOKEN.Length -lt 16) { throw 'clean checkout analyzer token is missing' }

function Write-Text([string]$path, [string]$text) {
    [System.IO.File]::WriteAllText($path, $text)
}

if (-not (Test-Path -LiteralPath $exe)) { throw "missing binary $exe" }
$sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash
if ($sha -ne $expectedSha) { throw "binary sha $sha != $expectedSha" }

$health = (Invoke-WebRequest -Uri http://127.0.0.1:3847/health -UseBasicParsing -TimeoutSec 15).Content
Write-Text (Join-Path $outRoot 'health-before.txt') ($health + "`n")
if ($health -notmatch '"mode":"production"' -or $health -notmatch 'clean-c6086f73') {
    throw "health is not the clean production service: $health"
}

$repos = @(
    @{ name = 'juice-shop'; head = 'c9f99228d9d56afb5f5ca7925376292f7fa44b13'; parent = '266448aba68cd8ba5915f526a128da4fa7bc3f9f' },
    @{ name = 'immich'; head = 'eb97880e569b7f614261efa62e2512a0bac50d71'; parent = '2330bca77f9abe1ee70faca5f2a0d13bbba3c58a' },
    @{ name = 'webgoat'; head = '4e98f1cbbf896fdd06edcc9930515ebe0ade7c69'; parent = '405f43b6f3c1796aed39328d95a4fb1683c831d5' },
    @{ name = 'petclinic'; head = '500158f732419217507c7656904b8e6aa1bcc0d6'; parent = '0d064b04958da7715a9138459bafbde3bd10949d' }
)

foreach ($repo in $repos) {
    foreach ($mode in @('full-tree', 'sink-only', 'trace-aware')) {
        $dir = Join-Path $checkoutRoot $repo.name
        $head = (git -C $dir rev-parse HEAD).Trim()
        if ($head -ne $repo.head) { throw "$($repo.name) HEAD $head is not the pin" }
        $parent = (git -C $dir rev-parse 'HEAD^').Trim()
        if ($parent -ne $repo.parent) { throw "$($repo.name) parent $parent is not the recorded first parent" }
        $por = git -C $dir status --porcelain
        if ($por) { throw "$($repo.name) is dirty before $mode" }

        $dest = Join-Path $outRoot "$($repo.name)\$mode"
        New-Item -ItemType Directory -Force -Path $dest | Out-Null
        $sarif = Join-Path $dest 'run.sarif'
        $stdout = Join-Path $dest 'stdout.txt'
        $stderr = Join-Path $dest 'stderr.txt'
        foreach ($p in @($sarif, $stdout, $stderr)) {
            if (Test-Path -LiteralPath $p) { throw "refusing to overwrite $p" }
        }

        $argv = @('scan', '.', '--backend', 'local', '--no-llm', '--output', 'sarif', '--output-file', $sarif)
        if ($mode -eq 'sink-only') { $argv += @('--diff-base', $repo.parent, '--diff-report', 'sink') }
        if ($mode -eq 'trace-aware') { $argv += @('--diff-base', $repo.parent, '--diff-report', 'trace') }
        $argvLine = ($argv | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '

        $started = [DateTime]::UtcNow
        Write-Text (Join-Path $dest 'argv.txt') @"
binary=$exe
sha256=$sha
compiledGitCommit=c6086f73b00368a9cdc4df8c86956dcf72e380e4
corpus=$($repo.name)
corpusHead=$head
diffBase=$(if ($mode -eq 'full-tree') { '' } else { $repo.parent })
mode=$mode
cwd=$dir
argv=$argvLine
started_utc=$($started.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))
"@
        Write-Output "START $($repo.name) $mode $($started.ToString('o'))"

        $sw = [Diagnostics.Stopwatch]::StartNew()
        $proc = Start-Process -FilePath $exe -ArgumentList $argv -WorkingDirectory $dir -RedirectStandardOutput $stdout -RedirectStandardError $stderr -Wait -PassThru -WindowStyle Hidden
        $sw.Stop()
        $ended = [DateTime]::UtcNow
        $code = $proc.ExitCode
        Write-Text (Join-Path $dest 'exit.txt') "$code`n"
        Write-Text (Join-Path $dest 'wall.txt') @"
wall_seconds=$([math]::Round($sw.Elapsed.TotalSeconds, 3))
ended_utc=$($ended.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))
exit=$code
"@

        $headAfter = (git -C $dir rev-parse HEAD).Trim()
        $porAfter = git -C $dir status --porcelain
        if ($headAfter -ne $repo.head -or $porAfter) {
            Write-Text (Join-Path $dest 'workdir-after.txt') "HEAD=$headAfter`n$porAfter`n"
            throw "$($repo.name) worktree changed during $mode"
        }
        Write-Output "DONE $($repo.name) $mode exit=$code wall=$([math]::Round($sw.Elapsed.TotalSeconds, 3))"
    }
}
Write-Output 'SERIES_COMPLETE'
