#!/usr/bin/env bash
# Quick smoke test: the CLI boots and the browser server serves the UI (no Ollama needed).
# Usage:  bash scripts/smoke.sh
set -euo pipefail
export CYBERIANT_HOME="${CYBERIANT_HOME:-$(mktemp -d)}"
cd "$(dirname "$0")/.."
PORT="${PORT:-7979}"

echo "== CLI boots =="
python3 -m cyberiant hermes list    >/dev/null && echo "  hermes list OK"
python3 -m cyberiant health --json  >/dev/null && echo "  health OK"
python3 -m cyberiant knowledge stats >/dev/null && echo "  knowledge stats OK"

echo "== browser server serves the UI =="
python3 -m cyberiant serve --no-open --port "$PORT" > "$CYBERIANT_HOME/serve.log" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT
sleep 5
URL=$(grep -oE "http://127.0.0.1:[0-9]+/\?t=[A-Za-z0-9_-]+" "$CYBERIANT_HOME/serve.log" | head -1)
if [ -z "$URL" ]; then echo "  FAIL: server did not print a URL"; cat "$CYBERIANT_HOME/serve.log"; exit 1; fi
code=$(curl -s -o /dev/null -w '%{http_code}' "$URL")
[ "$code" = "200" ] && echo "  UI served (200)" || { echo "  FAIL: got HTTP $code"; exit 1; }
if curl -s "$URL" | grep -q "Cyberiant"; then echo "  page title OK"; else echo "  FAIL: brand not found"; exit 1; fi
echo "SMOKE OK"
