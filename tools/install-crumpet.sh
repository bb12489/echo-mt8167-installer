#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-python3}"
if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "Python 3.9+ is required (python3 not found on PATH)." >&2
  exit 1
fi
exec "$PYTHON" "$DIR/tools/install_crumpet.py" "$@"
