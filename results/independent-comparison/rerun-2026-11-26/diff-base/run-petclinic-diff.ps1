param(
    [Parameter(Mandatory = $true)][string]$Binary,
    [Parameter(Mandatory = $true)][string]$Repo,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [Parameter(Mandatory = $true)][string]$DiffBase
)
$ErrorActionPreference = 'Stop'
$log = Join-Path $OutDir 'repeats.txt'
if (Test-Path -LiteralPath $log) {
    throw "Refusing to overwrite $log."
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$commit = (git -C $Repo rev-parse HEAD).Trim()
$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Binary).Hash
$argv = "scan . --precision high --no-llm --diff-base $DiffBase --output sarif --output-file <run-N.sarif>"
$header = @(
    "started_utc=$((Get-Date).ToUniversalTime().ToString('o'))"
    "binary=$Binary"
    "sha256=$hash"
    "bytes=$((Get-Item -LiteralPath $Binary).Length)"
    "written=$((Get-Item -LiteralPath $Binary).LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))"
    "repo=$Repo"
    "commit=$commit"
    "diffBase=$DiffBase"
    "argv=$argv"
    "cache=file cache not flushed; cold and warm are not separated"
    "memory=peak WorkingSet64 of the jokalala process, sampled every 250 ms"
) -join "`n"
Set-Content -Path $log -Value $header -Encoding utf8
1..7 | ForEach-Object {
    $i = $_
    $sarif = Join-Path $OutDir "run-$i.sarif"
    $stdoutPath = Join-Path $OutDir "run-$i.stdout.txt"
    $stderrPath = Join-Path $OutDir "run-$i.stderr.txt"
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Binary
    $psi.Arguments = "scan . --precision high --no-llm --diff-base $DiffBase --output sarif --output-file `"$sarif`""
    $psi.WorkingDirectory = $Repo
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $sw = [Diagnostics.Stopwatch]::StartNew()
    [void]$proc.Start()
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $peak = [int64]0
    while (-not $proc.WaitForExit(250)) {
        try {
            $proc.Refresh()
            if ($proc.WorkingSet64 -gt $peak) { $peak = [int64]$proc.WorkingSet64 }
        } catch {}
    }
    $proc.WaitForExit()
    $proc.Refresh()
    try { if ($proc.WorkingSet64 -gt $peak) { $peak = [int64]$proc.WorkingSet64 } } catch {}
    $sw.Stop()
    [IO.File]::WriteAllText($stdoutPath, $outTask.Result)
    [IO.File]::WriteAllText($stderrPath, $errTask.Result)
    $sec = [math]::Round($sw.Elapsed.TotalSeconds, 3)
    $mb = [math]::Round($peak / 1MB, 2)
    $line = "run=$i exit=$($proc.ExitCode) wall_s=$sec peak_working_set_mb=$mb"
    Add-Content -Path $log -Value $line -Encoding utf8
    Write-Output $line
}
$after = (git -C $Repo rev-parse HEAD).Trim()
Add-Content -Path $log -Value "head_after=$after" -Encoding utf8
Write-Output "head_after=$after"
