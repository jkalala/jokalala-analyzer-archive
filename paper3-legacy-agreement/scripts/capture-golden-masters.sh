#!/usr/bin/env bash
# Capture source-oracle stdout and exit codes for Paper 3 L1.
# Commit ORACLE_VERSIONS.txt, golden_stdout/, and *.exit.txt before any
# translation arm. Do not hand-write those files.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT/.build-oracles"
mkdir -p "$BUILD_DIR"

COBOL_FLAGS=(-x -I "$ROOT/corpus/L1-cobol")
FORTRAN_FLAGS=(-std=legacy -w)
# -o names the executable after the fixture id. fpc otherwise uses the
# program identifier (L1bPas01), which is not the source-file id.
PASCAL_FLAGS=(-Mobjfpc)

{
  echo "=== Compiler versions ==="
  cobc --version | head -n 1
  gfortran --version | head -n 1
  if command -v fpc >/dev/null 2>&1; then
    echo "fpc $(fpc -iV)"
  else
    echo "fpc: ABSENT"
  fi
  echo "=== Commands ==="
  echo "cobc ${COBOL_FLAGS[*]} -o <build> <source>"
  echo "gfortran ${FORTRAN_FLAGS[*]} -o <build> <source>"
  echo "fpc ${PASCAL_FLAGS[*]} -o <build>/<fixture-id> <source>"
  echo "Captured: stdout bytes and the process exit code."
  echo "A missing compiler is INCOMPLETE, not an empty golden file."
} | tee "$ROOT/ORACLE_VERSIONS.txt"

echo "=== Capturing COBOL L1 golden masters ==="
mkdir -p "$ROOT/corpus/L1-cobol/golden_stdout"
for src in "$ROOT"/corpus/L1-cobol/L1-COB-*.cbl; do
  name="$(basename "$src" .cbl)"
  cobc "${COBOL_FLAGS[@]}" -o "$BUILD_DIR/$name" "$src"
  set +e
  "$BUILD_DIR/$name" > "$ROOT/corpus/L1-cobol/golden_stdout/${name}.stdout.txt"
  status=$?
  set -e
  printf '%s\n' "$status" > "$ROOT/corpus/L1-cobol/golden_stdout/${name}.exit.txt"
  echo "Captured $name exit=$status"
done

echo "=== Capturing Fortran L1 golden masters ==="
mkdir -p "$ROOT/corpus/L1-fortran/golden_stdout"
for src in "$ROOT"/corpus/L1-fortran/L1-FOR-*.f; do
  name="$(basename "$src" .f)"
  gfortran "${FORTRAN_FLAGS[@]}" -o "$BUILD_DIR/$name" "$src"
  set +e
  "$BUILD_DIR/$name" > "$ROOT/corpus/L1-fortran/golden_stdout/${name}.stdout.txt"
  status=$?
  set -e
  printf '%s\n' "$status" > "$ROOT/corpus/L1-fortran/golden_stdout/${name}.exit.txt"
  echo "Captured $name exit=$status"
done

echo "=== Capturing Pascal L1b golden masters ==="
if ! command -v fpc >/dev/null 2>&1; then
  echo "fpc is not on PATH. L1b was not captured." >&2
  echo "This run already rewrote ORACLE_VERSIONS.txt and the COBOL and Fortran golden files." >&2
  exit 2
fi
mkdir -p "$ROOT/corpus/L1b-pascal/golden_stdout"
for src in "$ROOT"/corpus/L1b-pascal/L1b-PAS-*.pas; do
  name="$(basename "$src" .pas)"
  fpc "${PASCAL_FLAGS[@]}" -o"$BUILD_DIR/$name" "$src" >/dev/null
  set +e
  "$BUILD_DIR/$name" > "$ROOT/corpus/L1b-pascal/golden_stdout/${name}.stdout.txt"
  status=$?
  set -e
  printf '%s\n' "$status" > "$ROOT/corpus/L1b-pascal/golden_stdout/${name}.exit.txt"
  echo "Captured $name exit=$status"
done

rm -rf "$BUILD_DIR"
echo "Done. Commit ORACLE_VERSIONS.txt and golden_stdout/ before any LLM arm."
