$ErrorActionPreference = 'Stop'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$semgrep = 'C:\Users\joaqu\AppData\Local\Programs\Python\Python313\Scripts\semgrep.exe'
$root = 'C:\Users\joaqu\jokalala\sprint-p2-wt\benchmarks\engine-comparison\checkouts'
$outRoot = 'C:\Users\joaqu\jokalala\sprint-p2-wt\docs\papers\confirmatory\runs\2026-12-03\semgrep'
New-Item -ItemType Directory -Force -Path $outRoot | Out-Null
$log = Join-Path $outRoot 'series-log.txt'
function Write-Log([string]$message) {
  Add-Content -LiteralPath $log -Value $message
  Write-Output $message
}
$versionOut = Join-Path $outRoot 'version-stdout.txt'
$versionErr = Join-Path $outRoot 'version-stderr.txt'
$version = Start-Process -FilePath $semgrep -ArgumentList @('--version') -RedirectStandardOutput $versionOut -RedirectStandardError $versionErr -PassThru -WindowStyle Hidden
$version.WaitForExit()
Write-Log ("VERSION_EXIT " + $version.ExitCode)
$repos = @(
  @{ Name = 'petclinic'; Commit = '500158f732419217507c7656904b8e6aa1bcc0d6' },
  @{ Name = 'webgoat'; Commit = '4e98f1cbbf896fdd06edcc9930515ebe0ade7c69' },
  @{ Name = 'juice-shop'; Commit = 'c9f99228d9d56afb5f5ca7925376292f7fa44b13' },
  @{ Name = 'immich'; Commit = 'eb97880e569b7f614261efa62e2512a0bac50d71' }
)
Write-Log 'SERIES_START config=p/default metrics=off PYTHONUTF8=1'
foreach ($repo in $repos) {
  $dir = Join-Path $outRoot $repo.Name
  if (Test-Path -LiteralPath (Join-Path $dir 'exit.txt')) {
    Write-Log ("SKIP " + $repo.Name)
    continue
  }
  $free = (Get-PSDrive -Name C).Free
  if ($free -lt 2147483648) {
    Write-Log ("STOP_DISK " + $free)
    exit 1
  }
  $cwd = Join-Path $root $repo.Name
  $head = git -C $cwd -c core.longpaths=true rev-parse HEAD
  $dirty = git -C $cwd -c core.longpaths=true status --porcelain
  if ($head -ne $repo.Commit -or -not [string]::IsNullOrWhiteSpace($dirty)) {
    Write-Log ("STOP_PIN " + $repo.Name + " head=" + $head)
    exit 1
  }
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $sarif = Join-Path $dir 'run.sarif'
  $argvText = @(
    "semgrep=$semgrep",
    "commit=$head",
    "cwd=$cwd",
    "argv=scan --config p/default --metrics=off --sarif --output $sarif .",
    "PYTHONUTF8=1",
    "PYTHONIOENCODING=utf-8"
  ) -join "`n"
  [System.IO.File]::WriteAllText((Join-Path $dir 'argv.txt'), $argvText + "`n")
  $stdout = Join-Path $dir 'stdout.txt'
  $stderr = Join-Path $dir 'stderr.txt'
  Write-Log ("START " + $repo.Name + " " + [DateTime]::UtcNow.ToString('o'))
  $started = Get-Date
  $proc = Start-Process -FilePath $semgrep -ArgumentList @('scan','--config','p/default','--metrics=off','--sarif','--output',$sarif,'.') -WorkingDirectory $cwd -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru -WindowStyle Hidden
  $null = $proc.Handle
  $proc.WaitForExit()
  $code = $proc.ExitCode
  if ($null -eq $code) { $code = 'unreported' }
  $wall = ((Get-Date) - $started).TotalSeconds
  [System.IO.File]::WriteAllText((Join-Path $dir 'exit.txt'), [string]$code + "`n")
  $wallText = [string]::Format([Globalization.CultureInfo]::InvariantCulture, "wall_seconds={0:F3}`nexit={1}`n", $wall, $code)
  [System.IO.File]::WriteAllText((Join-Path $dir 'wall.txt'), $wallText)
  $dirtyAfter = git -C $cwd -c core.longpaths=true status --porcelain
  if (-not [string]::IsNullOrWhiteSpace($dirtyAfter)) {
    [System.IO.File]::WriteAllText((Join-Path $dir 'dirty-after.txt'), $dirtyAfter)
    Write-Log ("STOP_DIRTY " + $repo.Name)
    exit 1
  }
  $wallLog = [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0:F3}', $wall)
  Write-Log ("EXIT " + $repo.Name + " " + $code + " wall=" + $wallLog)
}
Write-Log 'SERIES_DONE'
