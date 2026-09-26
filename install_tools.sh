#!/usr/bin/env bash
# Install the security tools the Analyst Workbench can run.
# For Kali / Debian / Ubuntu. Run:   sudo ./install_tools.sh
# AUTHORIZED USE ONLY — these are standard pentest tools; use them only on targets you may test.
set -u

echo "[*] Analyst Workbench — tool installer (Kali/Debian)"
if [ "$(id -u)" -ne 0 ]; then
  echo "    Re-run with sudo:  sudo ./install_tools.sh"; exit 1
fi

echo "[*] apt packages…"
apt-get update -y
# Kali metapackages cover most of these in one shot:
apt-get install -y kali-tools-information-gathering kali-tools-web 2>/dev/null || true
# Individual fallbacks (safe to run on any Debian/Ubuntu):
apt-get install -y nmap whatweb nikto wpscan sqlmap ffuf feroxbuster golang-go python3-pip 2>/dev/null || true

echo "[*] Go-based tools (ProjectDiscovery + friends)…"
if command -v go >/dev/null 2>&1; then
  export GOBIN="/usr/local/bin"
  for pkg in \
    github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
    github.com/projectdiscovery/httpx/cmd/httpx@latest \
    github.com/projectdiscovery/naabu/v2/cmd/naabu@latest \
    github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
    github.com/projectdiscovery/katana/cmd/katana@latest \
    github.com/tomnomnom/assetfinder@latest \
    github.com/tomnomnom/waybackurls@latest \
    github.com/lc/gau/v2/cmd/gau@latest \
    github.com/hahwul/dalfox/v2@latest ; do
    echo "    go install $pkg"
    go install "$pkg" 2>/dev/null || echo "      (skipped $pkg)"
  done
else
  echo "    Go not found; skipping Go tools. Install Go, then re-run."
fi

echo "[*] pip tools…"
pip3 install --quiet arjun 2>/dev/null || pip3 install --break-system-packages --quiet arjun 2>/dev/null || true

echo "[*] nuclei templates…"
command -v nuclei >/dev/null 2>&1 && nuclei -update-templates 2>/dev/null || true

echo
echo "[*] Done. Check what's available:"
for t in subfinder assetfinder gau waybackurls whatweb httpx katana naabu nmap nuclei ffuf feroxbuster nikto wpscan arjun sqlmap dalfox; do
  if command -v "$t" >/dev/null 2>&1; then echo "    ✓ $t"; else echo "    ✗ $t (not installed)"; fi
done
echo
echo "Tip: some Go tools install to ~/go/bin — add it to PATH:  export PATH=\$PATH:\$HOME/go/bin:/usr/local/bin"
