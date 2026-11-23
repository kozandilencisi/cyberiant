"""Kali / security tool knowledge base.

Structured docs for common offensive/defensive tools. `seed()` embeds them into
the brain (category 'kali') so they surface in search and RAG answers; direct
lookup is also available. Content is reference material for authorized testing
only.
"""
from __future__ import annotations

from . import embeddings, vectorstore
from .db import content_hash, new_uuid, now_iso

TOOLS: dict[str, dict] = {
    "nmap": {
        "purpose": "Network discovery and port/service/OS scanning.",
        "install": "apt install nmap",
        "syntax": "nmap [scan type] [options] <target>",
        "options": "-sS SYN scan; -sT connect; -sU UDP; -sV version; -O OS; -p ports; -A aggressive; -T0..5 timing; -Pn no ping; --script NSE",
        "examples": "nmap -sS -sV -p- 10.0.0.5 ; nmap -A -T4 host ; nmap --script vuln 10.0.0.5",
        "limitations": "SYN scan needs root; scans are logged by IDS/firewalls; UDP is slow.",
        "common_errors": "'requires root' -> sudo; everything 'filtered' -> host firewalled.",
        "use_cases": "Recon, service enumeration, attack-surface mapping.",
        "related": "masscan, netcat, searchsploit, nuclei",
    },
    "masscan": {
        "purpose": "Internet-scale asynchronous TCP port scanner (very fast).",
        "install": "apt install masscan",
        "syntax": "masscan <range> -p<ports> --rate <pps>",
        "options": "-p ports; --rate packets/sec; -oL/-oJ output; --banners grab banners.",
        "examples": "masscan 10.0.0.0/24 -p80,443 --rate 1000",
        "limitations": "Needs root/raw sockets; high rates are noisy and can disrupt networks.",
        "common_errors": "No results -> rate too high / dropped; permission -> run as root.",
        "use_cases": "Fast wide sweeps before targeted nmap.",
        "related": "nmap",
    },
    "netcat": {
        "purpose": "TCP/UDP read/write 'swiss-army knife' for connections, listeners, transfers.",
        "install": "apt install netcat-traditional (or ncat from nmap)",
        "syntax": "nc [options] <host> <port>",
        "options": "-l listen; -v verbose; -p port; -e program (traditional); -n no DNS.",
        "examples": "nc -lvnp 4444 ; nc 10.0.0.5 80 ; nc -lvnp 4444 > file (receive)",
        "limitations": "-e removed in many builds; plaintext; use ncat --ssl for TLS.",
        "common_errors": "'command not found' -> install ncat; connection refused -> port closed.",
        "use_cases": "Reverse/bind shells, banner grabbing, quick file transfer, debugging.",
        "related": "ncat, socat, metasploit",
    },
    "nikto": {
        "purpose": "Web server scanner for known issues, misconfigs, outdated software.",
        "install": "apt install nikto",
        "syntax": "nikto -h <url>",
        "options": "-h host; -ssl; -port; -Tuning test categories; -o output.",
        "examples": "nikto -h https://10.0.0.5 -o report.txt",
        "limitations": "Noisy, high false positives; signature-based; not stealthy.",
        "common_errors": "SSL errors -> add -ssl; slow -> tune with -Tuning.",
        "use_cases": "Quick first-pass web assessment.",
        "related": "gobuster, wpscan, zaproxy, burpsuite",
    },
    "gobuster": {
        "purpose": "Fast brute-forcer for directories/files, DNS subdomains, vhosts.",
        "install": "apt install gobuster",
        "syntax": "gobuster <mode> -u <url> -w <wordlist>",
        "options": "dir|dns|vhost modes; -w wordlist; -x extensions; -t threads; -k skip TLS verify.",
        "examples": "gobuster dir -u http://10.0.0.5 -w /usr/share/wordlists/dirb/common.txt -x php,txt",
        "limitations": "Only as good as the wordlist; can trigger WAF/rate limits.",
        "common_errors": "All 403/401 -> auth/WAF; wordlist not found -> install seclists.",
        "use_cases": "Content discovery, subdomain enumeration.",
        "related": "feroxbuster, ffuf, wpscan",
    },
    "feroxbuster": {
        "purpose": "Recursive content discovery (fast, Rust).",
        "install": "apt install feroxbuster",
        "syntax": "feroxbuster -u <url> -w <wordlist>",
        "options": "-r recurse; -x extensions; -t threads; -d depth; -k insecure.",
        "examples": "feroxbuster -u http://10.0.0.5 -x php -d 2",
        "limitations": "Recursion can explode scope; mind rate limits.",
        "common_errors": "Too slow -> lower depth/threads; TLS errors -> -k.",
        "use_cases": "Deep directory enumeration.",
        "related": "gobuster, ffuf",
    },
    "wpscan": {
        "purpose": "WordPress security scanner (core/plugins/themes/users).",
        "install": "apt install wpscan",
        "syntax": "wpscan --url <url> [--enumerate ...]",
        "options": "--enumerate u,vp,vt; --api-token (vuln DB); --passwords for login brute.",
        "examples": "wpscan --url http://site --enumerate u,vp --api-token TOKEN",
        "limitations": "Vuln data needs API token; brute force is noisy.",
        "common_errors": "Rate-limited by WPVulnDB; blocked -> WAF.",
        "use_cases": "WordPress assessments, user enumeration.",
        "related": "nikto, hydra",
    },
    "sqlmap": {
        "purpose": "Automated SQL injection detection and exploitation.",
        "install": "apt install sqlmap",
        "syntax": "sqlmap -u <url> [options]",
        "options": "-u URL; --data POST; -p param; --dbs/--tables/--dump; --risk/--level; --batch; --technique.",
        "examples": "sqlmap -u 'http://site/p?id=1' --dbs --batch ; sqlmap -r request.txt --dump",
        "limitations": "Can be slow/noisy; destructive options exist; WAFs block it.",
        "common_errors": "Not injectable -> raise --level/--risk; WAF -> --tamper scripts.",
        "use_cases": "Confirming and exploiting SQLi (authorized only).",
        "related": "burpsuite, searchsploit",
    },
    "burpsuite": {
        "purpose": "Intercepting web proxy + scanner + repeater/intruder for web testing.",
        "install": "apt install burpsuite (Community) or vendor installer",
        "syntax": "GUI; set browser proxy to 127.0.0.1:8080",
        "options": "Proxy, Repeater, Intruder, Decoder, Comparer; Pro adds active scanner.",
        "examples": "Intercept login, send to Repeater, fuzz with Intruder.",
        "limitations": "Community lacks the active scanner and throttles Intruder.",
        "common_errors": "No traffic -> proxy/cert not set; HTTPS -> install Burp CA cert.",
        "use_cases": "Manual web app testing, request tampering, auth testing.",
        "related": "zaproxy, sqlmap",
    },
    "zaproxy": {
        "purpose": "OWASP ZAP: open-source web proxy and automated scanner.",
        "install": "apt install zaproxy",
        "syntax": "GUI or `zap.sh -cmd -quickurl <url> -quickout report.html`",
        "options": "Spider, Active Scan, Fuzzer, API for automation.",
        "examples": "zap-baseline.py -t https://site -r report.html",
        "limitations": "Active scan can be intrusive; tune scope first.",
        "common_errors": "Nothing found -> scope/context not set.",
        "use_cases": "Automated web scanning, CI DAST.",
        "related": "burpsuite, nikto",
    },
    "metasploit": {
        "purpose": "Exploitation framework: exploits, payloads, post modules, handlers.",
        "install": "apt install metasploit-framework",
        "syntax": "msfconsole; use <module>; set <opt>; run",
        "options": "search; use; set RHOSTS/LHOST; exploit; sessions; msfvenom for payloads.",
        "examples": "use exploit/multi/handler; set payload windows/meterpreter/reverse_tcp; set LHOST ...; run",
        "limitations": "Signatures are well-known to AV/EDR; authorized use only.",
        "common_errors": "'Exploit completed, no session' -> wrong target/payload/AV.",
        "use_cases": "Validating exploitability, payload generation, post-exploitation (authorized).",
        "related": "searchsploit, netcat",
    },
    "hydra": {
        "purpose": "Network login brute-forcer (many protocols).",
        "install": "apt install hydra",
        "syntax": "hydra -l/-L user -p/-P pass <target> <service>",
        "options": "-L userlist; -P passlist; -s port; -t tasks; http-post-form for web.",
        "examples": "hydra -l admin -P rockyou.txt ssh://10.0.0.5",
        "limitations": "Lockouts/rate limits; very noisy; legal only with authorization.",
        "common_errors": "False positives on web forms -> set correct failure string.",
        "use_cases": "Credential testing against authorized targets.",
        "related": "john, hashcat, wpscan",
    },
    "john": {
        "purpose": "John the Ripper: offline password hash cracking.",
        "install": "apt install john",
        "syntax": "john [--format=...] <hashfile>",
        "options": "--wordlist; --rules; --format; --show results; unshadow for /etc.",
        "examples": "john --wordlist=rockyou.txt hashes.txt ; john --show hashes.txt",
        "limitations": "CPU-bound (hashcat is faster on GPU); format detection can misfire.",
        "common_errors": "'No password hashes loaded' -> wrong --format.",
        "use_cases": "Cracking captured hashes (authorized).",
        "related": "hashcat, hydra",
    },
    "hashcat": {
        "purpose": "GPU-accelerated password hash cracking.",
        "install": "apt install hashcat",
        "syntax": "hashcat -m <mode> -a <attack> <hashfile> <wordlist>",
        "options": "-m hash type; -a 0 straight/3 brute; -r rules; --show.",
        "examples": "hashcat -m 0 -a 0 hashes.txt rockyou.txt   (0 = MD5)",
        "limitations": "Needs a capable GPU; a GTX 1660 Ti is modest; mode must match hash.",
        "common_errors": "'Separator unmatched' / wrong -m -> identify hash first.",
        "use_cases": "Fast offline cracking (authorized).",
        "related": "john",
    },
    "wireshark": {
        "purpose": "Packet capture and protocol analysis (GUI); tshark is the CLI.",
        "install": "apt install wireshark",
        "syntax": "wireshark; or tshark -i <iface> -f '<bpf>' -Y '<display filter>'",
        "options": "Capture (BPF) vs display filters; Follow Stream; statistics.",
        "examples": "tshark -i eth0 -f 'tcp port 80' -Y 'http.request'",
        "limitations": "Capture needs privileges; HTTPS needs keys to decrypt.",
        "common_errors": "No packets -> wrong interface/permissions.",
        "use_cases": "Traffic analysis, protocol debugging, incident response.",
        "related": "tcpdump, bettercap",
    },
    "aircrack-ng": {
        "purpose": "Wi-Fi (802.11) auditing: capture, deauth, WEP/WPA handshake cracking.",
        "install": "apt install aircrack-ng",
        "syntax": "airmon-ng; airodump-ng; aireplay-ng; aircrack-ng",
        "options": "airmon-ng start wlan0; airodump-ng capture; aircrack-ng -w wordlist cap.",
        "examples": "airodump-ng wlan0mon ; aircrack-ng -w rockyou.txt capture-01.cap",
        "limitations": "Needs monitor-mode adapter; authorized networks only.",
        "common_errors": "No monitor mode -> unsupported adapter/driver.",
        "use_cases": "Authorized wireless assessments.",
        "related": "bettercap, wireshark",
    },
    "searchsploit": {
        "purpose": "Offline search of the Exploit-DB archive.",
        "install": "apt install exploitdb",
        "syntax": "searchsploit <terms>",
        "options": "-m copy exploit; -x examine; -u update DB; --cve search by CVE.",
        "examples": "searchsploit apache 2.4 ; searchsploit --cve 2021-41773",
        "limitations": "Local copy can be stale -> searchsploit -u.",
        "common_errors": "No results -> broaden terms / update.",
        "use_cases": "Mapping a version/CVE to public PoCs.",
        "related": "metasploit, nmap",
    },
    "nuclei": {
        "purpose": "Template-based vulnerability/misconfig scanner.",
        "install": "apt install nuclei (or go install)",
        "syntax": "nuclei -u <url> -t <templates>",
        "options": "-t templates; -severity; -l list of targets; -rl rate limit.",
        "examples": "nuclei -u https://site -severity critical,high",
        "limitations": "Only finds what templates cover; keep templates updated.",
        "common_errors": "No output -> update templates (nuclei -update-templates).",
        "use_cases": "Scalable known-issue scanning, CI security checks.",
        "related": "nikto, nmap",
    },
}


def format_tool(name: str, d: dict) -> str:
    return (f"{name} — {d['purpose']}\n"
            f"Install: {d['install']}\nSyntax: {d['syntax']}\nOptions: {d['options']}\n"
            f"Examples: {d['examples']}\nLimitations: {d['limitations']}\n"
            f"Common errors: {d['common_errors']}\nUse cases: {d['use_cases']}\nRelated: {d['related']}")


def seed(category: str = "kali") -> dict:
    conn = vectorstore.vconnect()
    added = skipped = 0
    try:
        for name, d in TOOLS.items():
            content = format_tool(name, d)
            h = content_hash(content)
            if conn.execute("SELECT 1 FROM knowledge WHERE hash=?", (h,)).fetchone():
                skipped += 1
                continue
            vec = embeddings.embed_one(content)
            vectorstore.ensure_table(conn, len(vec))
            cur = conn.execute(
                "INSERT INTO knowledge(uuid,title,content,category,source_ref,confidence,"
                "verification_status,hash,tokens,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (new_uuid(), f"tool:{name}", content, category, "builtin:tools", 0.85,
                 "verified", h, len(content) // 4, now_iso(), now_iso()),
            )
            vectorstore.add(conn, cur.lastrowid, vec)
            added += 1
        conn.commit()
    finally:
        conn.close()
    return {"added": added, "skipped": skipped, "total": len(TOOLS)}
