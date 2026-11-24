"""MITRE ATT&CK knowledge (directive §1A).

Seeds the 14 Enterprise tactics plus a curated set of high-value techniques, each
with description, DETECTION opportunities and MITIGATIONS (defensive framing).
Embedded into the brain (category 'mitre') and graph-linked technique->tactic.

This is a curated core, not the full 600+ techniques — the complete ATT&CK STIX
bundle can be bulk-ingested later (embedding that many entries is slow on this
hardware); `learn mitre` seeds this core now. Source: MITRE ATT&CK Enterprise.
"""
from __future__ import annotations

from . import embeddings, vectorstore
from .db import content_hash, new_uuid, now_iso

TACTICS = [
    ("TA0043", "Reconnaissance", "Gathering information to plan future operations (scanning, OSINT, victim info)."),
    ("TA0042", "Resource Development", "Establishing resources to support operations (infrastructure, accounts, capabilities)."),
    ("TA0001", "Initial Access", "Getting into the network (phishing, exploit public-facing app, valid accounts)."),
    ("TA0002", "Execution", "Running adversary-controlled code on a local/remote system."),
    ("TA0003", "Persistence", "Maintaining a foothold across restarts/credential changes."),
    ("TA0004", "Privilege Escalation", "Gaining higher-level permissions."),
    ("TA0005", "Defense Evasion", "Avoiding detection (disable tooling, obfuscate, masquerade)."),
    ("TA0006", "Credential Access", "Stealing credentials (dumping, brute force, Kerberoasting)."),
    ("TA0007", "Discovery", "Learning about the environment (hosts, services, accounts)."),
    ("TA0008", "Lateral Movement", "Moving through the environment (remote services, pass-the-hash)."),
    ("TA0009", "Collection", "Gathering data of interest."),
    ("TA0011", "Command and Control", "Communicating with compromised systems to control them."),
    ("TA0010", "Exfiltration", "Stealing data out of the network."),
    ("TA0040", "Impact", "Manipulate, interrupt or destroy systems/data (ransomware, wiping)."),
]

# id, name, tactic, description, detection, mitigation
TECHNIQUES = [
    ("T1595", "Active Scanning", "Reconnaissance", "Port/vuln scanning of target infrastructure.",
     "IDS/NetFlow for scan patterns; honeypots; rate anomalies.", "Minimise exposed surface; filter at the edge."),
    ("T1190", "Exploit Public-Facing Application", "Initial Access", "Exploit an internet-facing app flaw (SQLi, RCE, deserialization) to get in.",
     "WAF/IDS signatures; DB error spikes; unexpected app-account DB auth; patch-gap monitoring.", "Patch promptly; WAF; least-privilege app DB account; segment DMZ."),
    ("T1566", "Phishing", "Initial Access", "Spearphishing links/attachments to gain access or creds.",
     "Mail security, URL detonation, user reporting, auth anomalies.", "MFA, mail filtering, user training, attachment sandboxing."),
    ("T1078", "Valid Accounts", "Initial Access", "Use legitimate credentials (default/stolen/leaked) to access.",
     "Impossible-travel, new-device, off-hours logins; failed-then-success.", "MFA, strong/unique passwords, disable defaults, conditional access."),
    ("T1059", "Command and Scripting Interpreter", "Execution", "Abuse PowerShell/bash/cmd/python to run code.",
     "Script-block logging, process-creation with suspicious parents/args, EDR.", "Constrained language mode, allowlisting, logging, least privilege."),
    ("T1053", "Scheduled Task/Job", "Persistence", "cron/systemd/Task Scheduler for persistence or privesc.",
     "Audit task creation/modification; unusual task authors/commands.", "Restrict who can create tasks; monitor; least privilege."),
    ("T1136", "Create Account", "Persistence", "Create a local/domain/cloud account for persistence.",
     "Account-creation events (4720); new privileged accounts.", "Restrict account creation; alert on new admins; review regularly."),
    ("T1548", "Abuse Elevation Control Mechanism", "Privilege Escalation", "sudo/SUID/UAC/setuid abuse to elevate.",
     "Monitor sudo use, SUID exec, UAC-bypass patterns.", "Minimise SUID/sudo rules; UAC high; least privilege; GTFOBins-aware hardening."),
    ("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation", "Exploit a kernel/service flaw to elevate.",
     "EDR on exploit behaviour; crash/anomaly logs; patch-gap.", "Patch kernels/services; exploit mitigations; least privilege."),
    ("T1055", "Process Injection", "Defense Evasion", "Inject code into another process to evade/elevate.",
     "EDR on remote-thread/hollowing; API-call anomalies.", "EDR, exploit protection, code integrity."),
    ("T1562", "Impair Defenses", "Defense Evasion", "Disable AV/EDR/logging to avoid detection.",
     "Service-stop events; log-clearing (1102); tamper alerts.", "Tamper protection; forward logs off-host; alert on security-tool stops."),
    ("T1110", "Brute Force", "Credential Access", "Guess/spray/stuff credentials online or crack offline.",
     "Many failed logins across accounts; spray cadence; MFA-fail spikes.", "MFA, lockout/throttle, banned-password lists, breach checks."),
    ("T1003", "OS Credential Dumping", "Credential Access", "Dump LSASS/SAM/ntds.dit or /etc/shadow for creds.",
     "LSASS access by non-system procs; ntds.dit access; EDR cred-theft rules.", "Credential Guard, LSA protection, least privilege, tiering."),
    ("T1558", "Steal or Forge Kerberos Tickets", "Credential Access", "Kerberoasting/AS-REP roasting/golden-silver tickets.",
     "Abnormal TGS requests (RC4), many SPN requests, ticket anomalies.", "Strong service passwords/gMSA; AES; disable RC4; monitor."),
    ("T1046", "Network Service Discovery", "Discovery", "Scan internally for services to target.",
     "Internal scan patterns; East-West NetFlow anomalies.", "Segment; internal IDS; least privilege."),
    ("T1083", "File and Directory Discovery", "Discovery", "Enumerate files/dirs for targeting/collection.",
     "Mass file enumeration by unusual processes.", "Least privilege; sensitive-data access monitoring."),
    ("T1021", "Remote Services", "Lateral Movement", "SMB/RDP/SSH/WinRM to move laterally.",
     "Unusual remote-logon (type 3/10), new admin sessions, pass-the-hash.", "MFA, segmentation, restrict admin logons, just-in-time access."),
    ("T1210", "Exploitation of Remote Services", "Lateral Movement", "Exploit an internal service flaw to move laterally.",
     "IDS on internal exploit traffic; service crashes.", "Patch internal services; segment; least privilege."),
    ("T1071", "Application Layer Protocol", "Command and Control", "C2 over HTTP(S)/DNS to blend with traffic.",
     "Beaconing patterns, rare domains, JA3/TLS anomalies, DNS volume.", "Egress filtering/proxy, DNS monitoring, block known C2."),
    ("T1572", "Protocol Tunneling", "Command and Control", "Tunnel C2 inside another protocol (DNS/ICMP).",
     "DNS/ICMP volume anomalies; long encoded subdomains.", "Egress controls; inspect/limit tunneling-prone protocols."),
    ("T1041", "Exfiltration Over C2 Channel", "Exfiltration", "Steal data back through the C2 channel.",
     "Large/odd outbound to C2; data-size anomalies.", "DLP, egress filtering, segment sensitive data."),
    ("T1486", "Data Encrypted for Impact", "Impact", "Ransomware encrypts data to extort.",
     "Mass file writes/renames; shadow-copy deletion; EDR ransomware rules.", "Offline backups, least privilege, EDR, segmentation, MFA."),
    ("T1649", "Steal or Forge Authentication Certificates", "Credential Access", "Abuse AD CS (ESC1-8) to forge certs/escalate.",
     "Abnormal cert enrollments; template misuse; CA log review.", "Harden AD CS templates; monitor enrollment; tiering."),
    ("T1098", "Account Manipulation", "Persistence", "Modify accounts/permissions to keep access.",
     "Group/permission changes (4728/4732); new keys/MFA devices.", "Alert on privilege changes; review admin group membership."),
]


def seed() -> dict:
    conn = vectorstore.vconnect()
    added = skipped = 0
    try:
        from . import graph as G
        g = G._load()
        now = now_iso()

        def put(title, body, cat="mitre"):
            nonlocal added, skipped
            h = content_hash(body)
            if conn.execute("SELECT 1 FROM knowledge WHERE hash=?", (h,)).fetchone():
                skipped += 1
                return
            vec = embeddings.embed_one(body)
            vectorstore.ensure_table(conn, len(vec))
            cur = conn.execute(
                "INSERT INTO knowledge(uuid,title,content,category,source_ref,confidence,"
                "verification_status,hash,tokens,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (new_uuid(), title, body, cat, "https://attack.mitre.org/", 0.75, "source-supported",
                 h, len(body) // 4, now, now))
            vectorstore.add(conn, cur.lastrowid, vec)
            conn.execute("INSERT OR REPLACE INTO chunk_vectors(knowledge_id,dim,model,created) VALUES(?,?,?,?)",
                         (cur.lastrowid, len(vec), "nomic-embed-text", now))
            added += 1

        for tid, name, desc in TACTICS:
            put(f"ATT&CK tactic {tid}: {name}", f"MITRE ATT&CK tactic {tid} — {name}: {desc}")
            g.add_node(f"{name}", kind="tactic")
        for tid, name, tactic, desc, det, mit in TECHNIQUES:
            body = (f"MITRE ATT&CK technique {tid} — {name} (tactic: {tactic})\n"
                    f"Description: {desc}\nDetection: {det}\nMitigation: {mit}")
            put(f"ATT&CK {tid}: {name}", body)
            node = f"{tid} {name}"
            g.add_node(node, kind="attack-technique")
            g.add_node(tactic, kind="tactic")
            g.add_edge(node, tactic, rel="tactic")
        try:
            G._save(g)
        except Exception:
            pass
        conn.commit()
    finally:
        conn.close()
    return {"added": added, "skipped": skipped,
            "tactics": len(TACTICS), "techniques": len(TECHNIQUES)}
