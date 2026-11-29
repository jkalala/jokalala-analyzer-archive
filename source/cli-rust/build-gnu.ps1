# Build script using GNU toolchain (no MSVC required)
# This uses MinGW-w64 instead of Visual Studio

Write-Host "Jokalala CLI Build (GNU Toolchain)" -ForegroundColor Cyan
Write-Host "====================================" -ForegroundColor Cyan

$cargoPath = Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe"
$rustupPath = Join-Path $env:USERPROFILE ".cargo\bin\rustup.exe"

# Check if GNU target is installed
Write-Host "`nChecking GNU toolchain..." -ForegroundColor Yellow
$targets = & $rustupPath target list --installed 2>&1
if ($targets -notmatch "x86_64-pc-windows-gnu") {
    Write-Host "Installing GNU target..." -ForegroundColor Yellow
    & $rustupPath target add x86_64-pc-windows-gnu
    & $rustupPath toolchain install stable-x86_64-pc-windows-gnu
}

# Set default toolchain to GNU
Write-Host "Setting default toolchain to GNU..." -ForegroundColor Yellow
& $rustupPath default stable-x86_64-pc-windows-gnu

# Clean build
Write-Host "`nCleaning previous build..." -ForegroundColor Yellow
if (Test-Path "target") {
    Remove-Item -Recurse -Force "target" -ErrorAction SilentlyContinue
}

Write-Host "`nBuilding release binary..." -ForegroundColor Yellow
Write-Host ""

# Run cargo build with GNU target
& $cargoPath build --release

$exitCode = $LASTEXITCODE

if ($exitCode -eq 0) {
    Write-Host ""
    Write-Host "Build successful!" -ForegroundColor Green

    $binaryPath = "target\release\jokalala.exe"
    if (Test-Path $binaryPath) {
        $size = [math]::Round((Get-Item $binaryPath).Length / 1MB, 2)
        Write-Host "Binary: $binaryPath ($size MB)" -ForegroundColor Cyan

        Write-Host "`nRunning --help:" -ForegroundColor Yellow
        & ".\$binaryPath" --help
    }
} else {
    Write-Host ""
    Write-Host "Build failed with exit code $exitCode" -ForegroundColor Red
    Write-Host ""
    Write-Host "The GNU toolchain requires MinGW-w64. Install it with:" -ForegroundColor Yellow
    Write-Host "  winget install -e --id mingw.mingw-w64-gcc" -ForegroundColor White
    Write-Host ""
    Write-Host "Or install MSVC Build Tools instead:" -ForegroundColor Yellow
    Write-Host "  winget install Microsoft.VisualStudio.2022.BuildTools" -ForegroundColor White
}

# Restore default toolchain
& $rustupPath default stable-x86_64-pc-windows-msvc 2>$null

exit $exitCode
