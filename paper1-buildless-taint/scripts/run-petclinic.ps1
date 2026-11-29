param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [Parameter(Mandatory = $true)][string]$Repo,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [switch]$Force
)
$ErrorActionPreference = 'Continue'
$log = Join-Path $OutDir 'repeats.txt'
if ((Test-Path -LiteralPath $log) -and -not $Force) {
    throw "Refusing to overwrite $log. The archived samples stay unless -Force is passed."
}
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$log = Join-Path $outDir 'repeats.txt'
$commit = (git -C $repo rev-parse HEAD).Trim()
$ver = (& $exe --version | Out-String).Trim()
$header = @(
  "started_utc=$((Get-Date).ToUniversalTime().ToString('o'))"
  "binary=$exe"
  "version=$ver"
  "repo=$repo"
  "commit=$commit"
  "argv=scan . --precision high --no-llm --output sarif --output-file <run-N.sarif>"
  "cache=file cache not flushed; cold and warm are not separated"
  "memory=peak WorkingSet64 of the jokalala process, sampled every 250 ms"
) -join "`n"
Set-Content -Path $log -Value $header -Encoding utf8
Write-Output $header
1..7 | ForEach-Object {
  $i = $_
  $sarif = Join-Path $outDir "run-$i.sarif"
  $stdout = Join-Path $outDir "run-$i.stdout.txt"
  $stderr = Join-Path $outDir "run-$i.stderr.txt"
  if (Test-Path $sarif) { Remove-Item $sarif -Force }
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $p = Start-Process -FilePath $exe -ArgumentList @('scan','.','--precision','high','--no-llm','--output','sarif','--output-file',$sarif) -WorkingDirectory $repo -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
  $peak = [int64]0
  while (-not $p.HasExited) {
    try {
      $p.Refresh()
      if ($p.WorkingSet64 -gt $peak) { $peak = [int64]$p.WorkingSet64 }
    } catch {}
    Start-Sleep -Milliseconds 250
  }
  $p.WaitForExit()
  $p.Refresh()
  try { if ($p.WorkingSet64 -gt $peak) { $peak = [int64]$p.WorkingSet64 } } catch {}
  $sw.Stop()
  $sec = [math]::Round($sw.Elapsed.TotalSeconds, 3)
  $mb = [math]::Round($peak / 1MB, 2)
  $line = "run=$i exit=$($p.ExitCode) wall_s=$sec peak_working_set_mb=$mb"
  Add-Content -Path $log -Value $line
  Write-Output $line
}
Write-Output 'RELEASE_REPEATS_DONE'
