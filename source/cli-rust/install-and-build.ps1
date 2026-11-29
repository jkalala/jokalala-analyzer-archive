# Complete installer and build script for Jokalala CLI
# Installs all dependencies and builds the project

param(
    [switch]$InstallMSVC,
    [switch]$InstallMinGW,
    [switch]$SkipInstall,
    [switch]$Help
)

Write-Host ""
Write-Host "========================================================" -ForegroundColor Blue
Write-Host "  Jokalala CLI - Complete Setup & Build                 " -ForegroundColor Blue
Write-Host "========================================================" -ForegroundColor Blue
Write-Host ""

if ($Help) {
    Write-Host "Usage: .\install-and-build.ps1 [options]"
    Write-Host ""
    Write-Host "Options:"
    Write-Host "  -InstallMSVC    Install Visual Studio Build Tools (recommended)"
    Write-Host "  -InstallMinGW   Install MinGW-w64 (alternative)"
    Write-Host "  -SkipInstall    Skip dependency installation"
    Write-Host "  -Help           Show this help"
    Write-Host ""
    exit 0
}

$cargoPath = Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe"
$rustupPath = Join-Path $env:USERPROFILE ".cargo\bin\rustup.exe"

# Check what's available
function Test-Command($cmd) {
    $null = Get-Command $cmd -ErrorAction SilentlyContinue
    return $?
}

# Install MSVC Build Tools
if ($InstallMSVC) {
    Write-Host "Installing Visual Studio Build Tools..." -ForegroundColor Yellow
    Write-Host "This may take 10-20 minutes and requires ~6GB of disk space." -ForegroundColor Gray
    Write-Host ""

    if (Test-Command "winget") {
        $args = @(
            "install"
            "Microsoft.VisualStudio.2022.BuildTools"
            "--override"
            "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
        )
        Start-Process "winget" -ArgumentList $args -Wait -NoNewWindow
        Write-Host "MSVC Build Tools installation initiated." -ForegroundColor Green
        Write-Host "Please wait for installation to complete, then run this script again with -SkipInstall" -ForegroundColor Yellow
        exit 0
    } else {
        Write-Host "winget not found. Please install Build Tools manually from:" -ForegroundColor Red
        Write-Host "https://visualstudio.microsoft.com/visual-cpp-build-tools/" -ForegroundColor Cyan
        exit 1
    }
}

# Install MinGW
if ($InstallMinGW) {
    Write-Host "Installing MinGW-w64..." -ForegroundColor Yellow

    if (Test-Command "winget") {
        winget install -e --id MSYS2.MSYS2 --accept-package-agreements --accept-source-agreements
        Write-Host ""
        Write-Host "MSYS2 installed. Now run these commands in MSYS2 terminal:" -ForegroundColor Yellow
        Write-Host "  pacman -Syu" -ForegroundColor White
        Write-Host "  pacman -S mingw-w64-x86_64-toolchain" -ForegroundColor White
        Write-Host ""
        Write-Host "Then add to PATH: C:\msys64\mingw64\bin" -ForegroundColor Yellow
        exit 0
    } else {
        Write-Host "winget not found. Please install MSYS2 manually from:" -ForegroundColor Red
        Write-Host "https://www.msys2.org/" -ForegroundColor Cyan
        exit 1
    }
}

# Check for linker
Write-Host "Checking build environment..." -ForegroundColor Yellow

$hasLinker = $false

# Check for MSVC
$vsWhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $vsWhere) {
    $vsPath = & $vsWhere -latest -property installationPath 2>$null
    if ($vsPath) {
        Write-Host "[OK] Visual Studio found at: $vsPath" -ForegroundColor Green
        $hasLinker = $true
    }
}

# Check for MinGW
if (Test-Command "gcc") {
    Write-Host "[OK] GCC found" -ForegroundColor Green
    $hasLinker = $true
}

if (-not $hasLinker -and -not $SkipInstall) {
    Write-Host ""
    Write-Host "[!!] No C/C++ compiler found!" -ForegroundColor Red
    Write-Host ""
    Write-Host "You need either:" -ForegroundColor Yellow
    Write-Host "  1. Visual Studio Build Tools (recommended):" -ForegroundColor White
    Write-Host "     .\install-and-build.ps1 -InstallMSVC" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  2. MinGW-w64 via MSYS2:" -ForegroundColor White
    Write-Host "     .\install-and-build.ps1 -InstallMinGW" -ForegroundColor Cyan
    Write-Host ""
    exit 1
}

# Set up Rust toolchain
Write-Host ""
Write-Host "Setting up Rust toolchain..." -ForegroundColor Yellow
& $rustupPath default stable-x86_64-pc-windows-msvc 2>$null

# Clean and build
Write-Host ""
Write-Host "Cleaning previous build..." -ForegroundColor Yellow
if (Test-Path "target") {
    Remove-Item -Recurse -Force "target" -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "Building Jokalala CLI (release mode)..." -ForegroundColor Yellow
Write-Host ""

# Try to find VS Developer Command Prompt and use it
$vsDevCmd = $null
$vsInstallPaths = @(
    "${env:ProgramFiles}\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat",
    "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat",
    "${env:ProgramFiles}\Microsoft Visual Studio\2022\Professional\Common7\Tools\VsDevCmd.bat",
    "${env:ProgramFiles}\Microsoft Visual Studio\2022\Enterprise\Common7\Tools\VsDevCmd.bat",
    "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2019\BuildTools\Common7\Tools\VsDevCmd.bat",
    "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2019\Community\Common7\Tools\VsDevCmd.bat"
)

foreach ($path in $vsInstallPaths) {
    if (Test-Path $path) {
        $vsDevCmd = $path
        break
    }
}

if ($vsDevCmd) {
    Write-Host "Using Visual Studio environment from: $vsDevCmd" -ForegroundColor Gray

    # Run cargo in VS Developer environment
    $buildCmd = @"
call "$vsDevCmd" -arch=amd64 -no_logo
cd /d "$PWD"
"$cargoPath" build --release
"@

    $buildCmd | Out-File -FilePath ".\build-temp.cmd" -Encoding ascii
    $process = Start-Process "cmd.exe" -ArgumentList "/c", "build-temp.cmd" -Wait -PassThru -NoNewWindow
    Remove-Item ".\build-temp.cmd" -ErrorAction SilentlyContinue
    $exitCode = $process.ExitCode
} else {
    # Try direct build (might work if PATH is set up correctly)
    & $cargoPath build --release
    $exitCode = $LASTEXITCODE
}

Write-Host ""
if ($exitCode -eq 0) {
    Write-Host "========================================================" -ForegroundColor Green
    Write-Host "  BUILD SUCCESSFUL!" -ForegroundColor Green
    Write-Host "========================================================" -ForegroundColor Green

    $binaryPath = "target\release\jokalala.exe"
    if (Test-Path $binaryPath) {
        $size = [math]::Round((Get-Item $binaryPath).Length / 1MB, 2)
        Write-Host ""
        Write-Host "Binary: $((Get-Item $binaryPath).FullName)" -ForegroundColor Cyan
        Write-Host "Size:   $size MB" -ForegroundColor Cyan
        Write-Host ""
        Write-Host "Test it with:" -ForegroundColor Yellow
        Write-Host "  .\target\release\jokalala.exe --help" -ForegroundColor White
        Write-Host "  .\target\release\jokalala.exe init" -ForegroundColor White
        Write-Host "  .\target\release\jokalala.exe scan --offline src\**\*.ts" -ForegroundColor White
    }
} else {
    Write-Host "========================================================" -ForegroundColor Red
    Write-Host "  BUILD FAILED" -ForegroundColor Red
    Write-Host "========================================================" -ForegroundColor Red
    Write-Host ""
    Write-Host "Try installing Visual Studio Build Tools:" -ForegroundColor Yellow
    Write-Host "  .\install-and-build.ps1 -InstallMSVC" -ForegroundColor White
}

Write-Host ""
exit $exitCode
