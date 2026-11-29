#Requires -Version 5.1
# Jokalala CLI - Rust Setup and Build Script

param(
    [switch]$SkipRustInstall,
    [switch]$Release,
    [switch]$Run,
    [switch]$Help
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

function Write-Step { param($msg) Write-Host "`n[->] $msg" -ForegroundColor Cyan }
function Write-Success { param($msg) Write-Host "[OK] $msg" -ForegroundColor Green }
function Write-Warn { param($msg) Write-Host "[!!] $msg" -ForegroundColor Yellow }
function Write-Err { param($msg) Write-Host "[XX] $msg" -ForegroundColor Red }
function Write-Info { param($msg) Write-Host "    $msg" -ForegroundColor Gray }

function Show-Banner {
    Write-Host ""
    Write-Host "    =======================================================" -ForegroundColor Blue
    Write-Host "    |   Jokalala Security CLI - Rust Build Script         |" -ForegroundColor Blue
    Write-Host "    =======================================================" -ForegroundColor Blue
    Write-Host ""
}

if ($Help) {
    Show-Banner
    Write-Host "Usage: .\setup-and-build.ps1 [options]"
    Write-Host ""
    Write-Host "Options:"
    Write-Host "  -SkipRustInstall  Skip Rust installation check"
    Write-Host "  -Release          Build in release mode (optimized)"
    Write-Host "  -Run              Run the CLI after building"
    Write-Host "  -Help             Show this help message"
    Write-Host ""
    exit 0
}

Show-Banner

# Step 1: Check/Install Rust
Write-Step "Checking Rust installation..."

$rustInstalled = $false
$cargoPath = $null
$cargoHome = $env:USERPROFILE + "\.cargo\bin"
$cargoExe = $cargoHome + "\cargo.exe"

# Check common Rust paths
if (Test-Path $cargoExe) {
    $cargoPath = $cargoExe
    $rustInstalled = $true
}

# Also check PATH
if (-not $rustInstalled) {
    $cargoInPath = Get-Command cargo -ErrorAction SilentlyContinue
    if ($cargoInPath) {
        $cargoPath = $cargoInPath.Source
        $rustInstalled = $true
    }
}

if ($rustInstalled) {
    $rustVersion = & $cargoPath --version 2>$null
    Write-Success "Rust is installed: $rustVersion"
    Write-Info "Cargo path: $cargoPath"
} elseif (-not $SkipRustInstall) {
    Write-Warn "Rust is not installed. Installing now..."

    $rustupUrl = "https://win.rustup.rs/x86_64"
    $rustupPath = $env:TEMP + "\rustup-init.exe"

    Write-Info "Downloading rustup installer..."
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $rustupUrl -OutFile $rustupPath -UseBasicParsing
        Write-Success "Downloaded rustup-init.exe"
    } catch {
        Write-Err "Failed to download rustup: $_"
        Write-Host ""
        Write-Host "Please install Rust manually from: https://rustup.rs" -ForegroundColor Yellow
        exit 1
    }

    Write-Info "Installing Rust (this may take a few minutes)..."
    try {
        $proc = Start-Process -FilePath $rustupPath -ArgumentList "-y", "--default-toolchain", "stable" -Wait -PassThru -NoNewWindow
        if ($proc.ExitCode -ne 0) {
            throw "Rustup exited with code $($proc.ExitCode)"
        }
        Write-Success "Rust installed successfully!"
    } catch {
        Write-Err "Failed to install Rust: $_"
        Write-Host ""
        Write-Host "Please install Rust manually from: https://rustup.rs" -ForegroundColor Yellow
        exit 1
    }

    # Update PATH for current session
    $env:PATH = $cargoHome + ";" + $env:PATH
    $cargoPath = $cargoExe

    # Verify installation
    if (Test-Path $cargoPath) {
        $rustVersion = & $cargoPath --version
        Write-Success "Verified: $rustVersion"
    } else {
        Write-Err "Rust installation could not be verified"
        Write-Host "Please restart your terminal and run this script again" -ForegroundColor Yellow
        exit 1
    }
} else {
    Write-Err "Rust is not installed and -SkipRustInstall was specified"
    exit 1
}

# Step 2: Navigate to project directory
Write-Step "Preparing build environment..."

$projectDir = $PSScriptRoot
if (-not $projectDir) {
    $projectDir = Split-Path -Parent $MyInvocation.MyCommand.Path
}

Write-Info "Project directory: $projectDir"

$cargoToml = $projectDir + "\Cargo.toml"
if (-not (Test-Path $cargoToml)) {
    Write-Err "Cargo.toml not found in $projectDir"
    exit 1
}

Set-Location $projectDir

# Step 3: Build the project
Write-Step "Building Jokalala CLI..."

$buildArgs = @("build")
if ($Release) {
    $buildArgs += "--release"
    Write-Info "Building in RELEASE mode (optimized)"
} else {
    Write-Info "Building in DEBUG mode"
}

try {
    Write-Host ""
    $buildOutput = & $cargoPath $buildArgs 2>&1
    $buildOutput | ForEach-Object {
        $line = $_.ToString()
        if ($line -match "error") {
            Write-Host $line -ForegroundColor Red
        } elseif ($line -match "warning") {
            Write-Host $line -ForegroundColor Yellow
        } elseif ($line -match "Compiling|Downloading|Finished") {
            Write-Host $line -ForegroundColor Cyan
        } else {
            Write-Host $line
        }
    }

    if ($LASTEXITCODE -ne 0) {
        throw "Build failed with exit code $LASTEXITCODE"
    }

    Write-Host ""
    Write-Success "Build completed successfully!"
} catch {
    Write-Host ""
    Write-Err "Build failed: $_"
    exit 1
}

# Step 4: Show binary location
if ($Release) {
    $binaryPath = $projectDir + "\target\release\jokalala.exe"
} else {
    $binaryPath = $projectDir + "\target\debug\jokalala.exe"
}

if (Test-Path $binaryPath) {
    $fileInfo = Get-Item $binaryPath
    $sizeMB = [math]::Round($fileInfo.Length / 1MB, 2)

    Write-Step "Build Output"
    Write-Info "Binary: $binaryPath"
    Write-Info "Size: $sizeMB MB"

    Write-Host ""
    & $binaryPath --version
}

# Step 5: Run if requested
if ($Run) {
    Write-Step "Running Jokalala CLI..."
    Write-Host ""
    & $binaryPath --help
}

# Final summary
Write-Host ""
Write-Host "=======================================================" -ForegroundColor Blue
Write-Host ""
Write-Host "  Build successful! You can now run:" -ForegroundColor Green
Write-Host ""
Write-Host "    # Show help" -ForegroundColor Gray
Write-Host "    $binaryPath --help" -ForegroundColor White
Write-Host ""
Write-Host "    # Initialize config" -ForegroundColor Gray
Write-Host "    $binaryPath init" -ForegroundColor White
Write-Host ""
Write-Host "    # Scan code (offline mode)" -ForegroundColor Gray
Write-Host "    $binaryPath scan --offline src/**/*.ts" -ForegroundColor White
Write-Host ""
Write-Host "=======================================================" -ForegroundColor Blue
Write-Host ""
