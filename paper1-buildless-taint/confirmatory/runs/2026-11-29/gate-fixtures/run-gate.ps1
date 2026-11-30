$ErrorActionPreference = 'Stop'
$root = 'C:\Users\joaqu\jokalala\sprint-p2-wt\docs\papers\confirmatory\runs\2026-11-29\gate-fixtures'
$repo = Join-Path $root 'repo'
$logs = Join-Path $root 'logs'
$bin = 'C:\Users\joaqu\jokalala\cargo-target-c6086f73\release\jokalala.exe'
$base = (Get-Content (Join-Path $root 'base.txt') -Raw).Trim()
$utf8 = New-Object System.Text.UTF8Encoding $false
New-Item -ItemType Directory -Force -Path $logs | Out-Null

Remove-Item Env:JOKALALA_API_KEY -ErrorAction SilentlyContinue
Remove-Item Env:JOKALALA_REPO_ROOT -ErrorAction SilentlyContinue
$env:JOKALALA_AUTO_ENGINE = '0'
$env:JOKALALA_ANALYZER_URL = 'http://127.0.0.1:3847'
$env:JOKALALA_ANALYZER_TOKEN = ([System.IO.File]::ReadAllText('C:\Users\joaqu\jokalala\clean-c6086f73\.jokalala\analyzer-token')).Trim()
foreach ($name in @('CI','GITHUB_ACTIONS','GITLAB_CI','CIRCLECI','JENKINS_URL','BUILDKITE','TF_BUILD','GITHUB_BASE_REF')) {
    Remove-Item "Env:$name" -ErrorAction SilentlyContinue
}

function Invoke-Scan([string]$name, [string]$cwd, [string]$extra) {
    $sarif = Join-Path $logs "$name.sarif"
    if (Test-Path $sarif) { throw "refusing to overwrite $sarif" }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $bin
    $psi.WorkingDirectory = $cwd
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.Arguments = "scan . --backend local --precision high --no-llm --output sarif --output-file `"$sarif`" $extra"
    foreach ($key in @('JOKALALA_AUTO_ENGINE','JOKALALA_ANALYZER_URL','JOKALALA_ANALYZER_TOKEN')) {
        $psi.EnvironmentVariables[$key] = (Get-Item "Env:$key").Value
    }
    foreach ($ciName in @('CI','GITHUB_ACTIONS','GITLAB_CI','CIRCLECI','JENKINS_URL','BUILDKITE','TF_BUILD','GITHUB_BASE_REF','JOKALALA_API_KEY','JOKALALA_REPO_ROOT')) {
        $psi.EnvironmentVariables.Remove($ciName)
    }
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    [void]$p.Start()
    $stdoutTask = $p.StandardOutput.ReadToEndAsync()
    $stderrTask = $p.StandardError.ReadToEndAsync()
    $p.WaitForExit()
    $stdout = $stdoutTask.Result
    $stderr = $stderrTask.Result
    [System.IO.File]::WriteAllText((Join-Path $logs "$name.stdout.txt"), $stdout, $utf8)
    [System.IO.File]::WriteAllText((Join-Path $logs "$name.stderr.txt"), $stderr, $utf8)
    $count = 0
    $rules = @()
    if (Test-Path $sarif) {
        $doc = Get-Content $sarif -Raw | ConvertFrom-Json
        $results = @()
        if ($null -ne $doc.runs[0].results) { $results = @($doc.runs[0].results) }
        $count = $results.Count
        $rules = @($results | ForEach-Object { "$($_.ruleId) $($_.level) $($_.locations[0].physicalLocation.artifactLocation.uri)" })
    }
    [pscustomobject]@{
        name = $name
        exit = $p.ExitCode
        results = $count
        rules = ($rules -join ' | ')
        stage = (($stderr -split "`n") | Where-Object { $_ -like 'STAGE_MS*' } | Select-Object -First 1)
    }
}

Set-Location $repo
$secret = "public class Secret {`r`n    static final String KEY = `"AKIAIOSFODNN7EXAMPLE`";`r`n}`r`n"
$ignored = "public class Secret {`r`n    static final String KEY = `"AKIAIOSFODNN7EXAMPLE`"; // jokalala-ignore`r`n}`r`n"
[System.IO.File]::WriteAllText((Join-Path $repo 'Secret.java'), $secret, $utf8)
if (Test-Path (Join-Path $repo '.jokalalarc.json')) { Remove-Item (Join-Path $repo '.jokalalarc.json') }
if (Test-Path (Join-Path $repo 'accepted.json')) { Remove-Item (Join-Path $repo 'accepted.json') }

$rows = @()
$rows += Invoke-Scan 'clean-diff' $repo "--diff-base $base"

$sarif = Join-Path $logs 'clean-diff.sarif'
$fp = $null
if (Test-Path $sarif) {
    $doc = Get-Content $sarif -Raw | ConvertFrom-Json
    $picked = @($doc.runs[0].results) | Where-Object { $_.ruleId -match '798' } | Select-Object -First 1
    if ($null -eq $picked) { $picked = @($doc.runs[0].results) | Select-Object -First 1 }
    if ($null -ne $picked) { $fp = $picked.partialFingerprints.primaryLocationLineHash }
}
"fingerprint_present=$([bool]$fp)"

[System.IO.File]::WriteAllText((Join-Path $repo 'Secret.java'), $ignored, $utf8)
$rows += Invoke-Scan 'worktree-ignore' $repo ''
$rows += Invoke-Scan 'base-ignore' $repo "--diff-base $base"

[System.IO.File]::WriteAllText((Join-Path $repo 'Secret.java'), $secret, $utf8)
[System.IO.File]::WriteAllText((Join-Path $repo '.jokalalarc.json'), "{`r`n  `"policyPacks`": [`r`n    { `"id`": `"candidate.weaken`", `"disabledCwes`": [`"CWE-798`"] }`r`n  ]`r`n}`r`n", $utf8)
$rows += Invoke-Scan 'worktree-config' $repo ''
$rows += Invoke-Scan 'base-config' $repo "--diff-base $base"
Remove-Item (Join-Path $repo '.jokalalarc.json')

if ($fp) {
    [System.IO.File]::WriteAllText((Join-Path $repo 'accepted.json'), "{ `"fingerprints`": [`"$fp`"] }`r`n", $utf8)
    $rows += Invoke-Scan 'worktree-baseline' $repo '--baseline accepted.json'
    $rows += Invoke-Scan 'base-baseline' $repo "--baseline accepted.json --diff-base $base"
} else {
    'baseline cases skipped: clean-diff emitted no fingerprint'
}

$psiNote = Join-Path $logs 'prose.sarif'
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $bin
$psi.WorkingDirectory = $repo
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.Arguments = "scan notes.md --backend local --precision high --no-llm --output sarif --output-file `"$psiNote`""
foreach ($key in @('JOKALALA_AUTO_ENGINE','JOKALALA_ANALYZER_URL','JOKALALA_ANALYZER_TOKEN')) {
    $psi.EnvironmentVariables[$key] = (Get-Item "Env:$key").Value
}
$p = New-Object System.Diagnostics.Process
$p.StartInfo = $psi
[void]$p.Start()
$stdoutTask = $p.StandardOutput.ReadToEndAsync()
$stderrTask = $p.StandardError.ReadToEndAsync()
$p.WaitForExit()
[System.IO.File]::WriteAllText((Join-Path $logs 'prose.stdout.txt'), $stdoutTask.Result, $utf8)
[System.IO.File]::WriteAllText((Join-Path $logs 'prose.stderr.txt'), $stderrTask.Result, $utf8)
$rows += [pscustomobject]@{ name = 'prose'; exit = $p.ExitCode; results = $(if (Test-Path $psiNote) { 'sarif-written' } else { 'no-sarif' }); rules = ''; stage = '' }

$parseDir = Join-Path $root 'parse'
$parseSarif = Join-Path $logs 'parse.sarif'
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $bin
$psi.WorkingDirectory = $parseDir
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.Arguments = "scan . --backend local --precision high --no-llm --fail-on-parse --output sarif --output-file `"$parseSarif`""
foreach ($key in @('JOKALALA_AUTO_ENGINE','JOKALALA_ANALYZER_URL','JOKALALA_ANALYZER_TOKEN')) {
    $psi.EnvironmentVariables[$key] = (Get-Item "Env:$key").Value
}
$p = New-Object System.Diagnostics.Process
$p.StartInfo = $psi
[void]$p.Start()
$stdoutTask = $p.StandardOutput.ReadToEndAsync()
$stderrTask = $p.StandardError.ReadToEndAsync()
$p.WaitForExit()
$parseErr = $stderrTask.Result
[System.IO.File]::WriteAllText((Join-Path $logs 'parse.stdout.txt'), $stdoutTask.Result, $utf8)
[System.IO.File]::WriteAllText((Join-Path $logs 'parse.stderr.txt'), $parseErr, $utf8)
$rows += [pscustomobject]@{ name = 'parse'; exit = $p.ExitCode; results = ''; rules = ''; stage = (($parseErr -split "`n") | Where-Object { $_ -like 'STAGE_MS*' -or $_ -like '*Incomplete*' -or $_ -like '*ERROR*' } | Select-Object -First 1) }

$rows | Format-Table -AutoSize | Out-String | Write-Output
$rows | ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $root 'results.json')
'GATE_DONE'
