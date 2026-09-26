# Kali Linux Toolkit (for authorized bug bounty)

> **Authorized use only.** Every tool here is for testing assets you own or that are explicitly in an
> authorized bug-bounty / VDP / pentest scope. Stay in scope, respect rate limits, avoid denial-of-service,
> keep tests non-destructive, and never touch systems you are not permitted to test. Many of these tools are
> loud or intrusive — throttle them and confirm scope first.

This is a practical map of the tools shipped with (or easily installed on) Kali Linux that matter for **web
and API bug bounty**, organized by methodology phase. Each maps to the phase files in this skill and to the
`burp-suite` skill. Install with `sudo apt install <tool>`, `pipx install <tool>`, or `go install` as noted;
Kali's metapackages (`kali-tools-web`, `kali-tools-information-gathering`, `kali-tools-vulnerability`) bundle
most of them.

Golden rules: scope every tool to authorized hosts, rate-limit (`-rate`, `-t`, `--delay`), prefer passive
sources first, and pipe discovery tools together (`subfinder -d target | httpx | nuclei`).

---

## 1. Reconnaissance & OSINT — maps to `02-recon-and-asset-discovery.md`

| Tool | Purpose | Example (authorized target) |
| --- | --- | --- |
| `amass` | Subdomain enum (passive + active), DNS mapping | `amass enum -passive -d target.com` |
| `subfinder` | Fast passive subdomain enum | `subfinder -d target.com -all -silent` |
| `assetfinder` | Subdomains from many sources | `assetfinder --subs-only target.com` |
| `findomain` | Fast subdomain resolver | `findomain -t target.com` |
| `dnsx` | DNS resolution/liveness, bruteforce | `dnsx -l hosts.txt -resp` |
| `massdns` | High-speed DNS resolution | `massdns -r resolvers.txt -t A hosts.txt` |
| `dnsenum` / `dnsrecon` / `fierce` | DNS enumeration, zone transfer checks | `dnsrecon -d target.com` |
| `theHarvester` | Emails, hosts, subdomains from OSINT | `theHarvester -d target.com -b all` |
| `recon-ng` | Modular OSINT framework | `recon-ng` (workspace + modules) |
| `spiderfoot` | Automated OSINT correlation | `spiderfoot -s target.com` |
| `gau` / `waybackurls` | Historic URLs (Wayback, CommonCrawl, OTX) | `gau target.com` |
| `github-subdomains` / `git-hound` | Assets & secrets from GitHub | `github-subdomains -d target.com` |
| `shodan` / `censys` CLI | Internet-exposure intel | `shodan search hostname:target.com` |
| `crt.sh` (web/API) | Certificate-transparency subdomains | `curl "https://crt.sh/?q=%25.target.com&output=json"` |

## 2. Crawling, endpoints & parameter discovery — `02` / `03`

| Tool | Purpose | Example |
| --- | --- | --- |
| `katana` | Fast crawler (headless, JS-aware) | `katana -u https://target.com -jc` |
| `hakrawler` / `gospider` | Crawl for links, forms, JS | `hakrawler -url https://target.com` |
| `gau` + `uro` | Collect + de-duplicate URLs | `gau target.com | uro` |
| `LinkFinder` / `getJS` / `SecretFinder` | Endpoints & secrets in JS | `python linkfinder.py -i https://target.com -o cli` |
| `arjun` | HTTP parameter discovery | `arjun -u https://target.com/api` |
| `paramspider` / `x8` | Mine parameters from archives / bruteforce | `paramspider -d target.com` |

## 3. Content discovery / fuzzing — `02` / `03`

| Tool | Purpose | Example |
| --- | --- | --- |
| `ffuf` | Fast web fuzzer (dirs, params, vhosts, auth) | `ffuf -u https://target.com/FUZZ -w wordlist -mc 200,301` |
| `feroxbuster` | Recursive content discovery | `feroxbuster -u https://target.com` |
| `gobuster` | Dir/DNS/vhost brute force | `gobuster dir -u https://target.com -w wordlist` |
| `dirsearch` | Content discovery with smart extensions | `dirsearch -u https://target.com` |
| `wfuzz` | Flexible fuzzer (params, headers) | `wfuzz -u https://target.com/FUZZ -w wordlist` |
| `SecLists` (wordlists) | The standard wordlist collection | `/usr/share/seclists/...` |

## 4. Scanning, fingerprinting & templated checks — `03` / all classes

| Tool | Purpose | Example |
| --- | --- | --- |
| `nuclei` | Templated vuln/misconfig/exposure scanner | `nuclei -l live.txt -severity medium,high,critical` |
| `nmap` (+ NSE) | Port/service scan, scripted checks | `nmap -sV --script=http-* -p80,443 target.com` |
| `masscan` / `naabu` / `rustscan` | Fast port discovery | `naabu -host target.com -top-ports 1000` |
| `httpx` | Probe live hosts, titles, tech, status | `httpx -l hosts.txt -title -tech-detect -sc` |
| `whatweb` / `wafw00f` | Tech + WAF fingerprinting | `whatweb target.com` ; `wafw00f https://target.com` |
| `testssl.sh` / `sslscan` / `sslyze` | TLS/cipher configuration review | `testssl.sh https://target.com` |
| `nikto` / `wapiti` | Classic web server/app scanners | `nikto -h https://target.com` |
| `bbot` | Recursive OSINT/scan framework | `bbot -t target.com -f subdomain-enum web-basic` |

## 5. Web proxies & interception — see the `burp-suite` skill

| Tool | Purpose |
| --- | --- |
| **Burp Suite** | Primary proxy/Repeater/Intruder/Scanner — the whole `burp-suite` skill |
| **OWASP ZAP** | Free proxy + active/passive scanner + automation (`zap-cli`, ZAP API) |
| `mitmproxy` | Scriptable CLI proxy for APIs/mobile/CI |

## 6. Injection & class-specific testing — `06`–`10`

| Tool | Class | Example (non-destructive) |
| --- | --- | --- |
| `sqlmap` | SQL injection | `sqlmap -u "https://target.com/?id=1" --batch --level=2 --risk=1 --technique=BEUST --dbs` |
| `ghauri` | SQL injection (fast, modern) | `ghauri -u "https://target.com/?id=1"` |
| `NoSQLMap` | NoSQL injection | test MongoDB/CouchDB auth-bypass patterns |
| `commix` | Command injection | `commix -u "https://target.com/?q=test"` |
| `tplmap` | Server-side template injection | `tplmap -u "https://target.com/?name=test"` |
| `dalfox` / `XSStrike` / `kxss` | XSS discovery & confirmation | `dalfox url https://target.com/?q=test` |
| `crlfuzz` | CRLF / header injection | `crlfuzz -u https://target.com` |
| `jwt_tool` | JWT attacks (alg/none, jwk/jku, weak secret) | `jwt_tool <token> -M at` |
| `interactsh-client` | OOB / blind detection (Collaborator alternative) | `interactsh-client` (use its host as the callback) |
| `SSRFmap` / `Gopherus` | SSRF exploitation / payload gen (authorized) | confirm with your own OOB host only |

## 7. CMS, API & GraphQL — `09`

| Tool | Purpose | Example |
| --- | --- | --- |
| `wpscan` | WordPress enum/vuln (API token for CVEs) | `wpscan --url https://target.com --enumerate vp` |
| `joomscan` / `droopescan` / `CMSeeK` | Joomla/Drupal/multi-CMS scanning | `joomscan -u https://target.com` |
| `graphw00f` | GraphQL engine fingerprint | `graphw00f -t https://target.com/graphql` |
| `InQL` / `graphql-cop` / `clairvoyance` | GraphQL introspection, audit, schema recovery | `graphql-cop -t https://target.com/graphql` |
| `kiterunner` | API route/content discovery | `kr scan https://target.com -w routes.kite` |
| `postman` / `newman` | API collection testing & automation | `newman run collection.json` |

## 8. Credential & hash tooling (authorized, lockout-aware) — `05`

Use only with test accounts you control or where the program permits, and always respect account lockout.

| Tool | Purpose | Example |
| --- | --- | --- |
| `hydra` | Online login brute/spray | `hydra -L users -P pass target.com http-post-form ...` |
| `medusa` / `patator` | Alternative online brute-forcers | protocol-specific |
| `hashcat` / `john` | Offline cracking of hashes YOU captured in test | `hashcat -m 0 hashes wordlist` |
| `cewl` / `crunch` | Target-specific wordlist generation | `cewl https://target.com -w words.txt` |
| Wordlists: `rockyou.txt`, `SecLists` | Standard credential/fuzz lists | `/usr/share/wordlists/` |

## 9. Recon/automation frameworks (orchestration)

| Tool | Purpose |
| --- | --- |
| `reconftw` | End-to-end recon automation pipeline |
| `Osmedeus` | Automated recon + scanning framework |
| `reNgine` | Web recon platform with a UI |
| `Sn1per` | Attack-surface + scan automation |
| `Axiom` / `bbot` | Distributed / modular recon at scale |

> Frameworks fan out fast and hit hard — set their scope and rate limits carefully so you never exceed
> authorization or degrade the target.

## 10. Notes, evidence & reporting — `12`

| Tool | Purpose |
| --- | --- |
| `Obsidian` / `CherryTree` | Engagement notes and PoC steps |
| `Faraday` / `Dradis` / `WriteHat` | Collaborative findings management & report generation |
| `flameshot` / `asciinema` | Screenshot / terminal capture for PoC evidence |

---

## Phase → tool quick map

- **Recon:** `subfinder`, `amass`, `dnsx`, `gau`, `httpx`
- **Discovery:** `katana`, `ffuf`, `feroxbuster`, `arjun`
- **Scan/triage:** `nuclei`, `nmap`, `whatweb`, `testssl.sh`, Burp Scanner
- **Manual web:** Burp (Repeater/Intruder), `sqlmap`, `dalfox`, `jwt_tool`, `interactsh`
- **API/GraphQL:** `kiterunner`, `graphql-cop`, `InQL`, Postman
- **Verify/report:** Burp, `interactsh`, notes/report tooling

## Resources

- Kali tools directory: https://www.kali.org/tools/
- ProjectDiscovery suite (subfinder/httpx/nuclei/katana/naabu/dnsx): https://github.com/projectdiscovery
- SecLists wordlists: https://github.com/danielmiessler/SecLists
- OWASP Web Security Testing Guide (WSTG): https://owasp.org/www-project-web-security-testing-guide/
- PortSwigger Web Security Academy: https://portswigger.net/web-security
