"""Specialist intelligence seeds (directive §4, §6, §7, §9).

Embeds concise, accurate, defensively-framed knowledge into the existing brain
(no new DB): Burp Suite methodology + finding interpretation, PHP information-
disclosure, brute-force/credential security, and extra Kali tool intelligence.
Each entry is retrievable via `ask`/`search`, with a source tag and verification
status. Educational/analytical — nothing is executed; testing is lab/authorised-only.
"""
from __future__ import annotations

from . import embeddings, vectorstore
from .db import content_hash, new_uuid, now_iso

# (title, category, body)
ENTRIES: list[tuple[str, str, str]] = [
    # ── §6 Burp Suite ──
    ("Burp Suite: core tools", "burp",
     "Proxy intercepts/modifies HTTP(S) between browser and server (configure browser+CA cert). "
     "Repeater: manually re-send and tweak a single request to probe behaviour. Intruder: automate "
     "payload-driven requests (Sniper/Battering ram/Pitchfork/Cluster bomb) for fuzzing/brute/enumeration. "
     "Scanner (Pro): active/passive vuln detection. Decoder: encode/decode (URL/base64/hex/HTML). "
     "Comparer: diff two responses (spot boolean-blind differences). Sequencer: analyse token randomness "
     "(session/CSRF). Collaborator: out-of-band (OAST) interactions for blind SSRF/SQLi/RCE. "
     "Site map + HTTP history track the attack surface. Use only on authorised targets."),
    ("Burp Suite: interpreting a finding", "burp",
     "To triage a Burp issue: 1) read the issue type + confidence/severity; 2) understand the underlying "
     "vulnerability class; 3) open the exact request Burp flagged; 4) analyse the response (reflected input, "
     "errors, timing, headers); 5) distinguish false positives (e.g. reflected value that is encoded, or a "
     "self-XSS); 6) validate safely by reproducing in Repeater with a benign proof; 7) look for related "
     "weaknesses on the same endpoint; 8) write remediation tied to the root cause; 9) produce a professional "
     "report with request/response evidence, impact, and fix. A scanner hit is a lead, not proof — confirm it."),
    ("Burp Suite: Intruder for auth testing (authorised)", "burp",
     "Intruder positions mark where payloads go. For login testing on OWNED/authorised systems: Cluster-bomb "
     "for user×password matrices, Sniper for a single list. Use Grep-Match/Grep-Extract and response length/"
     "status to distinguish success. Respect lockout/rate-limit; prefer password spraying cadence. Never run "
     "against third-party systems. Pair with Comparer to spot subtle true/false differences."),
    ("Burp Suite: extensions safety", "burp",
     "BApp Store extensions (e.g. Logger++, Autorize for access-control, Param Miner for hidden params/"
     "cache poisoning, Turbo Intruder, JWT Editor, ActiveScan++) extend Burp. Only install trusted, "
     "maintained extensions; review permissions/source for custom ones; extensions run with Burp's access. "
     "Autorize is excellent for IDOR/broken-access-control; Param Miner finds unkeyed inputs + cache issues."),
    # ── §4 PHP information disclosure ──
    ("PHP information disclosure: phpinfo and version leaks", "php",
     "Exposed phpinfo() pages (info.php, phpinfo.php, test.php) leak PHP version, loaded extensions, full "
     "paths, environment variables, and configuration — a recon goldmine mapping to version-specific CVEs. "
     "Detection: crawl for common filenames; check X-Powered-By/Server headers for version. Remediation: "
     "remove phpinfo pages, set expose_php=Off, strip version headers, restrict access."),
    ("PHP information disclosure: source and backup exposure", "php",
     "Source-code disclosure arises when .php is served as text (misconfig), or via backup/editor files "
     "(.php.bak, .php~, .php.save, copies, .swp), VCS exposure (.git/, .svn/), and archive leftovers "
     "(.zip/.tar.gz in webroot). .env files expose DB creds/API keys. Detection: content discovery "
     "(feroxbuster/ffuf with backup-extension wordlists), check for /.git/config. Remediation: deny dotfiles/"
     "backups at the web server, keep VCS/backups outside webroot, rotate any leaked secret immediately."),
    ("PHP information disclosure: debug and error leaks", "php",
     "display_errors=On and framework debug modes (Laravel APP_DEBUG=true, Symfony dev, Whoops, Xdebug) leak "
     "stack traces, file paths, SQL, and config on error — revealing structure and sometimes secrets. "
     "Detection: trigger errors (bad params, type confusion) and inspect responses. Remediation: "
     "display_errors=Off in production, log server-side only, disable framework debug, generic error pages."),
    ("PHP framework vulnerability awareness", "php",
     "PHP CMS/frameworks drive most PHP CVEs: WordPress (plugin/theme vulns dominate — enumerate with WPScan), "
     "Laravel (APP_DEBUG/APP_KEY exposure, deserialization gadget chains), Symfony (debug/profiler exposure), "
     "Drupal (Drupalgeddon RCE history), Joomla (component SQLi/LFI). Correlate exact product+version against "
     "NVD/vendor advisories; never assume a version is safe without checking. Handle any found secret responsibly."),
    # ── §7 brute-force / credential security ──
    ("Credential attack methodology", "auth",
     "Online brute-force (guess against the live service — noisy, lockout-prone), password spraying (few common "
     "passwords across many users — evades per-account lockout), credential stuffing (reuse breached user:pass "
     "pairs), dictionary attacks (wordlist), and offline cracking (recovered hashes). Defenders: MFA, smart "
     "lockout/throttling, banned-password lists, breach-password checks, anomaly detection on failed-login "
     "patterns. Test only owned/authorised accounts and datasets."),
    ("Password cracking tools (authorised use)", "auth",
     "Hashcat: GPU-accelerated offline cracking; identify hash mode (-m) and use attack modes (0=straight, "
     "3=mask/brute, 6/7=hybrid). John the Ripper: CPU cracking, auto-detects many formats, good for mixed hashes. "
     "Hydra/Medusa: online protocol brute (SSH/FTP/HTTP forms) — rate-limited, lockout-prone. CeWL: scrape a site "
     "to build a target wordlist. Crunch: generate wordlists by pattern. Always identify the hash first "
     "(hashid/hash-identifier); respect KDFs (bcrypt/argon2/PBKDF2) which are deliberately slow."),
    # ── §9 extra Kali tool intelligence ──
    ("Recon tools: amass, subfinder, ksubdomain", "kali",
     "amass: in-depth subdomain enumeration + attack-surface mapping (passive sources + active DNS). "
     "subfinder: fast passive subdomain discovery from many sources. ksubdomain: very fast async DNS brute "
     "using pcap. Workflow: subfinder/amass for discovery → dnsx/httpx to resolve+probe live → feed into "
     "scanners. Verify commands against current docs; outputs feed asset inventory."),
    ("Traffic + network tools: tcpdump, Wireshark, bettercap", "kali",
     "tcpdump: CLI packet capture/filter (BPF syntax) for quick capture on a host. Wireshark: GUI deep packet "
     "analysis, follow streams, decode protocols. bettercap: MITM/network-attack framework (ARP/DNS spoof, "
     "sniffing) — authorised lab networks only. Use for protocol-weakness analysis and traffic forensics."),
    ("Binary + privesc tools: GDB, Ghidra, LinPEAS, Impacket, BloodHound", "kali",
     "GDB: dynamic debugging of binaries. Ghidra: static reverse-engineering/decompilation. LinPEAS/WinPEAS "
     "(PEASS-ng): enumerate local privilege-escalation vectors. Impacket: Python classes for SMB/Kerberos/"
     "network protocols (lateral movement on authorised AD). BloodHound: graph AD attack paths. "
     "Use only on owned/authorised systems; never run collected tooling blindly."),
    ("Web scanners: nuclei, nikto, WPScan, katana", "kali",
     "nuclei: template-based scanner (community + custom YAML templates) — fast, low-false-positive when "
     "templates are good. nikto: classic web-server misconfig/outdated-software scanner. WPScan: WordPress "
     "enumeration (plugins/themes/users) + known-vuln matching. katana: next-gen crawler/spider to map the "
     "surface before scanning. Confirm nuclei template provenance; a scanner hit is a lead to validate."),
]


def seed(only_category: str | None = None) -> dict:
    conn = vectorstore.vconnect()
    added = skipped = 0
    try:
        for title, cat, body in ENTRIES:
            if only_category and only_category.lower() not in cat.lower():
                continue
            full = f"{title}\n{body}"
            h = content_hash(full)
            if conn.execute("SELECT 1 FROM knowledge WHERE hash=?", (h,)).fetchone():
                skipped += 1
                continue
            vec = embeddings.embed_one(full)
            vectorstore.ensure_table(conn, len(vec))
            cur = conn.execute(
                "INSERT INTO knowledge(uuid,title,content,category,source_ref,confidence,"
                "verification_status,hash,tokens,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (new_uuid(), title, full, cat, "cyberiant:intel-seed", 0.65, "source-supported",
                 h, len(full) // 4, now_iso(), now_iso()))
            vectorstore.add(conn, cur.lastrowid, vec)
            conn.execute("INSERT OR REPLACE INTO chunk_vectors(knowledge_id,dim,model,created) VALUES(?,?,?,?)",
                         (cur.lastrowid, len(vec), "nomic-embed-text", now_iso()))
            added += 1
        conn.commit()
    finally:
        conn.close()
    return {"added": added, "skipped": skipped, "total_in_seed": len(ENTRIES)}
