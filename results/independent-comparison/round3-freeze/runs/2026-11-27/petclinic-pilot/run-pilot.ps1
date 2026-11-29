$ErrorActionPreference = 'Stop'
$root = 'c:\Users\joaqu\jokalala\sprint-p2-wt\benchmarks\independent-comparison\round3-freeze\runs\2026-11-27\petclinic-pilot'
$repo = 'c:\Users\joaqu\jokalala\sprint-p2-wt\benchmarks\engine-comparison\checkouts\petclinic'
$bin = 'c:\Users\joaqu\jokalala\sprint-p2-wt\cli-rust\target\release\jokalala.exe'
$utf8 = New-Object System.Text.UTF8Encoding $false
New-Item -ItemType Directory -Force -Path $root | Out-Null
Remove-Item Env:JOKALALA_API_KEY -ErrorAction SilentlyContinue
$env:JOKALALA_ANALYZER_PORT = '3857'
$env:JOKALALA_ANALYZER_URL = 'http://127.0.0.1:3857'
Set-Location $repo
$head = (git rev-parse HEAD).Trim()
if ($head -ne '500158f732419217507c7656904b8e6aa1bcc0d6') { throw "pin moved: $head" }
$env:JOKALALA_REPO_ROOT = 'c:\Users\joaqu\jokalala\sprint-p2-wt'

function Get-TreeBytes([int]$rootPid) {
    $all = @(Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, WorkingSetSize)
    $seen = New-Object 'System.Collections.Generic.HashSet[int]'
    [void]$seen.Add($rootPid)
    $grew = $true
    while ($grew) {
        $grew = $false
        foreach ($proc in $all) {
            $parent = [int]$proc.ParentProcessId
            $id = [int]$proc.ProcessId
            if ($seen.Contains($parent) -and $seen.Add($id)) { $grew = $true }
        }
    }
    $sum = [int64]0
    foreach ($proc in $all) {
        if ($seen.Contains([int]$proc.ProcessId)) { $sum += [int64]$proc.WorkingSetSize }
    }
    return $sum
}

function Invoke-Pilot([string]$name, [string]$extra) {
    $sarif = Join-Path $root "$name.sarif"
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $bin
    $psi.WorkingDirectory = $repo
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.Arguments = "scan . --backend local --precision high --no-llm --output sarif --output-file `"$sarif`" $extra"
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    [void]$p.Start()
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    $peak = [int64]0
    while (-not $p.HasExited) {
        try {
            $bytes = Get-TreeBytes $p.Id
            if ($bytes -gt $peak) { $peak = $bytes }
        } catch {}
        Start-Sleep -Milliseconds 500
    }
    $sw.Stop()
    $deadline = [datetime]::UtcNow.AddSeconds(3)
    while ((-not $outTask.IsCompleted -or -not $errTask.IsCompleted) -and [datetime]::UtcNow -lt $deadline) {
        Start-Sleep -Milliseconds 100
    }
    $stdout = if ($outTask.IsCompleted) { $outTask.Result } else { '' }
    $stderr = if ($errTask.IsCompleted) { $errTask.Result } else { '' }
    [System.IO.File]::WriteAllText((Join-Path $root "$name.stdout.txt"), $stdout, $utf8)
    [System.IO.File]::WriteAllText((Join-Path $root "$name.stderr.txt"), $stderr, $utf8)
    $count = -1
    if (Test-Path $sarif) {
        $doc = Get-Content $sarif -Raw | ConvertFrom-Json
        $count = @($doc.runs[0].results).Count
        if ($null -eq $doc.runs[0].results) { $count = 0 }
    }
    $stage = (($stderr -split "`n") | Where-Object { $_ -like 'STAGE_MS*' } | Select-Object -First 1)
    $line = "name=$name exit=$($p.ExitCode) wall_s=$([math]::Round($sw.Elapsed.TotalSeconds,3)) results=$count peak_bytes=$peak stage=$stage"
    Add-Content -Path (Join-Path $root 'pilot.txt') -Value $line
    Write-Output $line
}

Set-Content -Path (Join-Path $root 'pilot.txt') -Value "head=$head os_cache=not_flushed service_port=3857"
Invoke-Pilot 'whole-first' '--skip-cache'
Invoke-Pilot 'whole-second' ''
Invoke-Pilot 'sink-first' '--skip-cache --diff-base 0d064b04958da7715a9138459bafbde3bd10949d'
Invoke-Pilot 'sink-second' '--diff-base 0d064b04958da7715a9138459bafbde3bd10949d'
Write-Output 'pilot_done'
