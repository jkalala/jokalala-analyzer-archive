#!/bin/bash
# Build script for all platforms
# Requires: rustup, cross (cargo install cross)

set -e

VERSION=$(grep '^version' Cargo.toml | head -1 | sed 's/.*= *"//' | sed 's/".*//')
OUTPUT_DIR="dist"

echo "Building Jokalala CLI v${VERSION}"
echo "================================"

# Create output directory
mkdir -p "${OUTPUT_DIR}"

# Build targets
TARGETS=(
    "x86_64-unknown-linux-gnu"
    "x86_64-unknown-linux-musl"
    "aarch64-unknown-linux-gnu"
    "x86_64-apple-darwin"
    "aarch64-apple-darwin"
    "x86_64-pc-windows-msvc"
    "x86_64-pc-windows-gnu"
)

# Build for current platform first (native build)
echo ""
echo "Building for current platform..."
cargo build --release

CURRENT_TARGET=$(rustc -vV | grep host | cut -d' ' -f2)
cp "target/release/jokalala" "${OUTPUT_DIR}/jokalala-${VERSION}-${CURRENT_TARGET}" 2>/dev/null || \
cp "target/release/jokalala.exe" "${OUTPUT_DIR}/jokalala-${VERSION}-${CURRENT_TARGET}.exe" 2>/dev/null || true

# Cross-compile for other platforms (requires cross)
if command -v cross &> /dev/null; then
    for target in "${TARGETS[@]}"; do
        if [ "$target" != "$CURRENT_TARGET" ]; then
            echo ""
            echo "Building for ${target}..."

            cross build --release --target "${target}" || {
                echo "Warning: Failed to build for ${target}, skipping..."
                continue
            }

            # Copy binary
            if [[ "$target" == *"windows"* ]]; then
                cp "target/${target}/release/jokalala.exe" "${OUTPUT_DIR}/jokalala-${VERSION}-${target}.exe" 2>/dev/null || true
            else
                cp "target/${target}/release/jokalala" "${OUTPUT_DIR}/jokalala-${VERSION}-${target}" 2>/dev/null || true
            fi
        fi
    done
else
    echo ""
    echo "Note: 'cross' not installed. Only building for current platform."
    echo "Install with: cargo install cross"
fi

# Create checksums
echo ""
echo "Creating checksums..."
cd "${OUTPUT_DIR}"
if command -v sha256sum &> /dev/null; then
    sha256sum jokalala-* > checksums.sha256
elif command -v shasum &> /dev/null; then
    shasum -a 256 jokalala-* > checksums.sha256
fi

echo ""
echo "Build complete!"
echo "Binaries are in: ${OUTPUT_DIR}/"
ls -la
