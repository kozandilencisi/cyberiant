#!/usr/bin/env bash
# Grow the Analyst Workbench knowledge base by cloning reputable public security
# references into ./knowledge/, then rebuild the index in the app (Knowledge tab -> Rebuild),
# or it rebuilds automatically on next start.
#
#   ./ingest_knowledge.sh            # clone the default corpora (well over 20 MB of markdown)
#
# These are public educational security references for AUTHORIZED testing.
set -u
cd "$(dirname "$0")"
mkdir -p knowledge
cd knowledge

clone() { # repo  dir
  if [ -d "$2/.git" ]; then echo "  [=] $2 already present — pulling"; git -C "$2" pull --depth 1 -q 2>/dev/null || true;
  else echo "  [*] cloning $2"; git clone --depth 1 -q "$1" "$2" 2>/dev/null || echo "      (failed: $1)"; fi
}

echo "[*] Cloning public security knowledge corpora into ./knowledge …"
clone https://github.com/swisskyrepo/PayloadsAllTheThings.git   PayloadsAllTheThings
clone https://github.com/OWASP/wstg.git                          OWASP-WSTG
clone https://github.com/OWASP/CheatSheetSeries.git              OWASP-CheatSheets
clone https://github.com/OWASP/API-Security.git                  OWASP-API-Security
clone https://github.com/carlospolop/hacktricks.git             HackTricks
clone https://github.com/riramar/Web-Attack-Cheat-Sheet.git      Web-Attack-Cheat-Sheet

# keep only text so the index stays clean and the folder small-ish
echo "[*] Pruning non-text files…"
find . -type f ! -iname '*.md' ! -iname '*.markdown' ! -iname '*.txt' ! -iname '*.rst' -delete 2>/dev/null || true
find . -type d -empty -delete 2>/dev/null || true

TOTAL=$(du -sh . 2>/dev/null | cut -f1)
FILES=$(find . -type f | wc -l | tr -d ' ')
echo
echo "[*] Knowledge corpus ready: $FILES text files, $TOTAL on disk."
echo "    Open the app -> Knowledge tab -> Rebuild (or restart the app) to index it."
echo "    AUTHORIZED USE ONLY — these are references; apply them only to targets you may test."
