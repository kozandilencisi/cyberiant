#!/usr/bin/env bash
# Install the security tools the Analyst Workbench can run — the full Kali set.
# For Kali / Debian / Ubuntu.  Run:   sudo ./install_tools.sh
# AUTHORIZED USE ONLY — standard pentest tools; use only on targets you may test.
set -u

echo "[*] Analyst Workbench — full tool installer (Kali/Debian)"
if [ "$(id -u)" -ne 0 ]; then
  echo "    Re-run with sudo:  sudo ./install_tools.sh"; exit 1
fi

echo "[*] apt update…"; apt-get update -y

echo "[*] Kali metapackages (installs the full recon / web / vuln / fuzzing tool groups)…"
for mp in kali-tools-information-gathering kali-tools-web kali-tools-vulnerability \
          kali-tools-fuzzing kali-tools-passwords seclists; do
  echo "    apt install $mp"
  apt-get install -y "$mp" 2>/dev/null || echo "      (skipped $mp — not on this distro)"
done

echo "[*] Individual apt packages (fallbacks for non-Kali Debian/Ubuntu)…"
apt-get install -y nmap masscan whatweb wafw00f nikto wpscan sqlmap commix \
  ffuf feroxbuster gobuster dirb wfuzz dnsutils dnsrecon dnsenum fierce \
  sslscan testssl.sh nuclei amass sublist3r golang-go python3-pip git jq 2>/dev/null || true

echo "[*] Go-based tools (ProjectDiscovery + friends)…"
if command -v go >/dev/null 2>&1; then
  export GOBIN="/usr/local/bin"
  for pkg in \
    github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
    github.com/projectdiscovery/httpx/cmd/httpx@latest \
    github.com/projectdiscovery/naabu/v2/cmd/naabu@latest \
    github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
    github.com/projectdiscovery/katana/cmd/katana@latest \
    github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
    github.com/tomnomnom/assetfinder@latest \
    github.com/tomnomnom/waybackurls@latest \
    github.com/tomnomnom/gf@latest \
    github.com/lc/gau/v2/cmd/gau@latest \
    github.com/hahwul/dalfox/v2@latest \
    github.com/jaeles-project/gospider@latest \
    github.com/hakluke/hakrawler@latest \
    github.com/ffuf/ffuf/v2@latest ; do
    echo "    go install $pkg"; go install "$pkg" 2>/dev/null || echo "      (skipped $pkg)"
  done
else
  echo "    Go not found; install golang-go and re-run for the Go tools."
fi

echo "[*] pip tools (arjun, xsstrike, jwt_tool, trufflehog-ish helpers)…"
PIPFLAGS=""; pip3 install --quiet arjun >/dev/null 2>&1 || PIPFLAGS="--break-system-packages"
for p in arjun xsstrike; do pip3 install $PIPFLAGS --quiet "$p" 2>/dev/null || true; done
command -v gitleaks >/dev/null 2>&1 || apt-get install -y gitleaks 2>/dev/null || true
# jwt_tool (git)
if [ ! -d /opt/jwt_tool ]; then git clone --depth 1 https://github.com/ticarpi/jwt_tool /opt/jwt_tool 2>/dev/null || true; fi

echo "[*] nuclei templates…"
command -v nuclei >/dev/null 2>&1 && nuclei -update-templates 2>/dev/null || true

echo
echo "[*] Availability check (tools the app wires up):"
for t in subfinder assetfinder gau waybackurls whatweb httpx katana naabu nmap \
         nuclei ffuf feroxbuster nikto wpscan arjun sqlmap dalfox; do
  if command -v "$t" >/dev/null 2>&1; then echo "    ✓ $t"; else echo "    ✗ $t"; fi
done
echo
echo "Add Go bin to PATH if some tools are missing:  export PATH=\$PATH:\$HOME/go/bin:/usr/local/bin"
echo "Done. Start the app:  ./run.sh   →  http://127.0.0.1:2000  (AUTHORIZED targets only)"
