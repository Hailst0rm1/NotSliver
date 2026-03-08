#!/usr/bin/env bash
# Run NotSliver from a nix-shell/direnv environment.
# Usage: ./run.sh [args...]
#   e.g. ./run.sh -c /path/to/operator.cfg

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_PYTHON="$SCRIPT_DIR/.venv/bin/python"

if [[ ! -f "$VENV_PYTHON" ]]; then
    echo "Error: venv not found at $SCRIPT_DIR/.venv"
    echo "Enter the nix shell first (direnv allow / nix-shell) to create it."
    exit 1
fi

exec "$VENV_PYTHON" -m src.main "$@"
