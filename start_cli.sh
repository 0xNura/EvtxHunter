#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [ ! -d ".venv" ]; then
    echo "Creating project-local virtual environment in .venv..."
    python3 -m venv .venv
    .venv/bin/python -m pip install --upgrade pip
    .venv/bin/python -m pip install -r requirements.txt
fi

# shellcheck disable=SC1091
source ".venv/bin/activate"
python evtxhunter.py --help
echo ""
echo "EvtxHunter isolated environment active. Example: python evtxhunter.py Security.evtx"
exec "${SHELL:-/bin/bash}" -i
