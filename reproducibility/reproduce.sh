#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE="offline"
PAPER=""
VERIFY=0
ALL=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --verify) VERIFY=1; shift ;;
    --mode) MODE="$2"; shift 2 ;;
    --paper) PAPER="$2"; shift 2 ;;
    --all) ALL=1; shift ;;
    *) echo "Unknown arg: $1"; exit 2 ;;
  esac
done
if [[ "$VERIFY" -eq 1 ]]; then
  python "$ROOT/scripts/verify-artifacts.py" --root "$ROOT"
  exit $?
fi
if [[ "$MODE" != "offline" && "$MODE" != "local" && "$MODE" != "online" ]]; then
  echo "Unsupported mode: $MODE"; exit 2
fi
if [[ "$MODE" == "online" ]]; then
  echo "ONLINE mode is documentation-only in this suite. See reproducibility/REQUIREMENTS.md"
  exit 0
fi
if [[ "$ALL" -eq 1 || -z "$PAPER" ]]; then
  python "$ROOT/reproducibility/validation/run_offline.py" --all
else
  python "$ROOT/reproducibility/validation/run_offline.py" --paper "$PAPER"
fi
