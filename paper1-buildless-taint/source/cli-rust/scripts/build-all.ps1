# Build script for Windows
# PowerShell script for building Jokalala CLI

$ErrorActionPreference = "Stop"

# Get version from Cargo.toml
$cargoContent = Get-Content "Cargo.toml" -Raw
if ($cargoContent -match 'version\s*=\s*"([^"]+)"') {
    $VERSION = $Matches[1]
} else {
    $VERSION = "1.0.0"
}

$OUTPUT_DIR = "dist"

Write-Host "Building Jokalala CLI v$VERSION" -ForegroundColor Cyan
Write-Host "================================" -ForegroundColor Cyan

# Create output directory
New-Item -ItemType Directory -Force -Path $OUTPUT_DIR | Out-Null

# Build for current platform (Windows)
Write-Host ""
Write-Host "Building for Windows x86_64..." -ForegroundColor Yellow

cargo build --release

if ($LASTEXITCODE -eq 0) {
    Copy-Item "target\release\jokalala.exe" "$OUTPUT_DIR\jokalala-$VERSION-x86_64-pc-windows-msvc.exe"
    Write-Host "Success!" -ForegroundColor Green
} else {
    Write-Host "Build failed!" -ForegroundColor Red
    exit 1
}

# Check for cross-compilation tools
$hasCross = Get-Command cross -ErrorAction SilentlyContinue

if ($hasCross) {
    $targets = @(
        "x86_64-unknown-linux-gnu",
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-gnu"
    )

    foreach ($target in $targets) {
        Write-Host ""
        Write-Host "Building for $target..." -ForegroundColor Yellow

        cross build --release --target $target

        if ($LASTEXITCODE -eq 0) {
            Copy-Item "target\$target\release\jokalala" "$OUTPUT_DIR\jokalala-$VERSION-$target"
            Write-Host "Success!" -ForegroundColor Green
        } else {
            Write-Host "Warning: Failed to build for $target" -ForegroundColor Yellow
        }
    }
} else {
    Write-Host ""
    Write-Host "Note: 'cross' not installed. Only building for Windows." -ForegroundColor Yellow
    Write-Host "Install with: cargo install cross" -ForegroundColor Yellow
}

# Create checksums
Write-Host ""
Write-Host "Creating checksums..." -ForegroundColor Yellow

$files = Get-ChildItem "$OUTPUT_DIR\jokalala-*"
$checksums = @()

foreach ($file in $files) {
    $hash = Get-FileHash $file.FullName -Algorithm SHA256
    $checksums += "$($hash.Hash.ToLower())  $($file.Name)"
}

$checksums | Out-File "$OUTPUT_DIR\checksums.sha256" -Encoding utf8

Write-Host ""
Write-Host "Build complete!" -ForegroundColor Green
Write-Host "Binaries are in: $OUTPUT_DIR\" -ForegroundColor Cyan

Get-ChildItem $OUTPUT_DIR | Format-Table Name, Length, LastWriteTime
