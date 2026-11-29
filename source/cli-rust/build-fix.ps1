# Build script that fixes PATH conflict with Git's link.exe
# The issue: Git for Windows includes a link.exe that conflicts with MSVC's linker

Write-Host "Jokalala CLI Build (with PATH fix)" -ForegroundColor Cyan
Write-Host "====================================" -ForegroundColor Cyan

# Clean build
Write-Host "`nCleaning previous build..." -ForegroundColor Yellow
if (Test-Path "target") {
    Remove-Item -Recurse -Force "target"
}

# Filter out Git's usr\bin from PATH
Write-Host "Fixing PATH (removing Git usr\bin)..." -ForegroundColor Yellow
$originalPath = $env:PATH
$filteredPath = ($env:PATH -split ';' | Where-Object {
    $_ -notmatch 'Git[\\/]usr[\\/]bin'
}) -join ';'
$env:PATH = $filteredPath

Write-Host "Building release binary..." -ForegroundColor Yellow
Write-Host ""

# Run cargo build
$cargoPath = Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe"
& $cargoPath build --release

$exitCode = $LASTEXITCODE

# Restore PATH
$env:PATH = $originalPath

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
}

exit $exitCode
