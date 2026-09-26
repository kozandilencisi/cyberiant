#!/usr/bin/env bash
# Analyst Workbench (local) — set up and run on your Kali box.
# AUTHORIZED USE ONLY.
set -euo pipefail
cd "$(dirname "$0")"

python3 -m venv .venv 2>/dev/null || true
# shellcheck disable=SC1091
source .venv/bin/activate
pip install -q -r requirements.txt

# Load .env if present (export KEY=VALUE lines)
if [ -f .env ]; then set -a; . ./.env; set +a; fi

PORT="${WORKBENCH_PORT:-2000}"
echo "Starting Analyst Workbench on http://127.0.0.1:${PORT}  (Ctrl+C to stop)"
exec python3 server.py
