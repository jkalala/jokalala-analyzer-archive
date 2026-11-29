# DO NOT use this script to publish to npm.
#
# Platform packages require cross-built binaries from CI. Running this locally
# creates PLACEHOLDER files for non-current platforms and can publish broken
# empty packages.
#
# Use instead:
#   .github/workflows/cli-rust-release.yml
#   (workflow_dispatch with dry_run=true, then publish)
#
# To force (CI debugging only): -ForceCI

param(
    [switch]$DryRun,
    [switch]$SkipBuild,
    [switch]$ForceCI,
    [string]$Version = "0.2.4"
)

$ErrorActionPreference = "Stop"

Write-Host ""
Write-Host "========================================================" -ForegroundColor Red
Write-Host "  BLOCKED: Local npm publish is quarantined             " -ForegroundColor Red
Write-Host "========================================================" -ForegroundColor Red
Write-Host ""
Write-Host "This script can publish empty platform packages." -ForegroundColor Yellow
Write-Host "Publish only via GitHub Actions:" -ForegroundColor Yellow
Write-Host "  .github/workflows/cli-rust-release.yml" -ForegroundColor Cyan
Write-Host ""

if (-not $ForceCI) {
    Write-Host "Refusing to continue. Pass -ForceCI only for intentional CI debugging." -ForegroundColor Red
    exit 1
}

Write-Host "ForceCI set — proceeding (you are responsible for binary completeness)." -ForegroundColor Yellow
Write-Host ""

$scriptDir = $PSScriptRoot
$rootDir = Split-Path -Parent $scriptDir
$npmDir = Join-Path $rootDir "npm"
$distDir = Join-Path $rootDir "dist"

$platforms = @(
    @{ name = "win32-x64"; target = "x86_64-pc-windows-msvc"; os = "win32"; cpu = "x64"; ext = ".exe" },
    @{ name = "darwin-x64"; target = "x86_64-apple-darwin"; os = "darwin"; cpu = "x64"; ext = "" },
    @{ name = "darwin-arm64"; target = "aarch64-apple-darwin"; os = "darwin"; cpu = "arm64"; ext = "" },
    @{ name = "linux-x64"; target = "x86_64-unknown-linux-gnu"; os = "linux"; cpu = "x64"; ext = "" },
    @{ name = "linux-arm64"; target = "aarch64-unknown-linux-gnu"; os = "linux"; cpu = "arm64"; ext = "" }
)

if (-not (Test-Path $distDir)) {
    New-Item -ItemType Directory -Path $distDir | Out-Null
}

function Update-Version {
    param($file, $version)

    $content = Get-Content $file -Raw | ConvertFrom-Json
    $content.version = $version

    if ($content.optionalDependencies) {
        $deps = $content.optionalDependencies.PSObject.Properties
        foreach ($dep in $deps) {
            $content.optionalDependencies.($dep.Name) = $version
        }
    }

    $content | ConvertTo-Json -Depth 10 | Set-Content $file
}

if (-not $SkipBuild) {
    Write-Host "Building for current platform..." -ForegroundColor Yellow
    Set-Location $rootDir
    $cargoPath = Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe"
    & $cargoPath build --release
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Build failed!" -ForegroundColor Red
        exit 1
    }
}

Write-Host "Creating platform packages (current platform binary only)..." -ForegroundColor Yellow

foreach ($platform in $platforms) {
    $platformName = $platform.name
    $packageDir = Join-Path $distDir "@jokalala-cli/cli-$platformName"
    $binDir = Join-Path $packageDir "bin"

    if (Test-Path $packageDir) {
        Remove-Item -Recurse -Force $packageDir
    }
    New-Item -ItemType Directory -Path $binDir -Force | Out-Null

    $packageJson = @{
        name = "@jokalala-cli/cli-$platformName"
        version = $Version
        description = "Jokalala CLI binary for $platformName"
        os = @($platform.os)
        cpu = @($platform.cpu)
        files = @("bin", "LICENSE")
        license = "MIT"
        repository = @{
            type = "git"
            url = "https://github.com/jkalala/jokalala.git"
        }
        publishConfig = @{ access = "public" }
        preferUnplugged = $true
    }

    $packageJson | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $packageDir "package.json")
    Copy-Item (Join-Path $rootDir "LICENSE") (Join-Path $packageDir "LICENSE") -ErrorAction SilentlyContinue

    $binaryName = "jokalala" + $platform.ext
    $sourceBinary = Join-Path $rootDir "target\release\$binaryName"

    if ($platformName -eq "win32-x64" -and (Test-Path $sourceBinary)) {
        Copy-Item $sourceBinary (Join-Path $binDir $binaryName)
        Write-Host "  $platformName: binary copied" -ForegroundColor Green
    } else {
        Write-Host "  $platformName: SKIPPED (no binary — will not publish)" -ForegroundColor Yellow
        Remove-Item -Recurse -Force $packageDir
    }
}

$mainPackageDir = Join-Path $distDir "jokalala-cli"
if (Test-Path $mainPackageDir) {
    Remove-Item -Recurse -Force $mainPackageDir
}
Copy-Item -Recurse (Join-Path $npmDir "jokalala-cli") $mainPackageDir
Copy-Item (Join-Path $rootDir "LICENSE") (Join-Path $mainPackageDir "LICENSE") -Force
Update-Version (Join-Path $mainPackageDir "package.json") $Version

$publishArgs = @("publish", "--access", "public")
if ($DryRun) {
    $publishArgs += "--dry-run"
    Write-Host "(DRY RUN)" -ForegroundColor Yellow
}

Get-ChildItem (Join-Path $distDir "@jokalala") -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    Write-Host "  Publishing $($_.Name)..." -ForegroundColor Gray
    Push-Location $_.FullName
    try { & npm @publishArgs } finally { Pop-Location }
}

Write-Host "  Publishing jokalala-cli..." -ForegroundColor Gray
Push-Location $mainPackageDir
try { & npm @publishArgs } finally { Pop-Location }

Set-Location $rootDir
Write-Host "Done." -ForegroundColor Green
