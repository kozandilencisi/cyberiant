"""Domain-specialist personas + kill-chain phase taxonomy.

A single local model gets much of the benefit of a specialist agent swarm by
swapping in a focused persona preamble per question (pick() auto-selects by
keywords), and findings/payloads are tagged with their ATT&CK kill-chain phase for
structured navigation. All local, no extra model calls for selection.
"""
from __future__ import annotations

import re

PERSONAS: dict[str, dict] = {
    "web": {
        "label": "Web Application Security",
        "keywords": ["web", "http", "xss", "sqli", "sql injection", "ssrf", "ssti", "csrf", "idor",
                     "jwt", "cookie", "session", "api", "graphql", "cors", "xxe", "deserial", "php",
                     "javascript", "owasp", "upload", "redirect"],
        "preamble": "Work as a senior WEB APPLICATION security analyst: focus on the HTTP attack surface "
                    "(auth, access control, injection, SSRF/SSTI, deserialization, client-side), citing "
                    "concrete requests, parameters, payloads and OWASP/CWE mappings.",
    },
    "ad": {
        "label": "Active Directory / Windows",
        "keywords": ["active directory", "kerberos", "ntlm", "ldap", "domain controller", "bloodhound",
                     "kerberoast", "asrep", "mimikatz", "smb", "gpo", "dcsync", "windows", "lsass",
                     "pass-the-hash", "pth", "delegation"],
        "preamble": "Work as a senior ACTIVE DIRECTORY / Windows internals analyst: focus on domain trust, "
                    "Kerberos/NTLM, credential theft, delegation and ACL abuse, and lateral movement, with "
                    "concrete tools and ATT&CK techniques.",
    },
    "cloud": {
        "label": "Cloud Security",
        "keywords": ["aws", "azure", "gcp", "s3", "iam", "lambda", "ec2", "kubernetes", "k8s", "container",
                     "docker", "cloud", "metadata", "sts", "eks", "gke", "serverless", "terraform", "bucket"],
        "preamble": "Work as a senior CLOUD security analyst: focus on IAM misconfiguration, metadata/SSRF to "
                    "cloud credentials, storage exposure, and container/orchestrator escape and privilege "
                    "escalation across AWS/Azure/GCP/Kubernetes.",
    },
    "reversing": {
        "label": "Malware / Reverse Engineering",
        "keywords": ["malware", "reverse", "binary", "disassembl", "ghidra", "ida", "shellcode", "packer",
                     "yara", "elf", "obfuscat", "unpack", "assembly", "decompil", "firmware", "exploit dev"],
        "preamble": "Work as a senior MALWARE / reverse-engineering analyst: focus on static/dynamic analysis, "
                    "unpacking, IOCs, capability identification and detection (YARA / behavioural), and be "
                    "precise about binary internals.",
    },
    "network": {
        "label": "Network / Infrastructure",
        "keywords": ["nmap", "port", "scan", "dns", "subdomain", "firewall", "vpn", "tls", "ssl", "smtp",
                     "snmp", "network", "recon", "service", "banner", "ssh", "rdp", "infrastructure"],
        "preamble": "Work as a senior NETWORK / infrastructure security analyst: focus on service "
                    "enumeration, exposed protocols, TLS/certificate issues, segmentation and recon method.",
    },
    "analyst": {
        "label": "General Cyber Analyst",
        "keywords": [],
        "preamble": "Work as a senior cybersecurity analyst: give a complete, well-structured, evidence-based "
                    "answer and cite specifics where the knowledge supports them.",
    },
}


def pick(text: str) -> str:
    """Choose the best persona key for a question (keyword scoring; analyst default)."""
    t = (text or "").lower()
    best, score = "analyst", 0
    for key, p in PERSONAS.items():
        s = sum(1 for kw in p["keywords"] if re.search(r"\b" + re.escape(kw), t))
        if s > score:
            best, score = key, s
    return best


def preamble(key: str) -> str:
    return PERSONAS.get(key, PERSONAS["analyst"])["preamble"]


def label(key: str) -> str:
    return PERSONAS.get(key, PERSONAS["analyst"])["label"]


# ── kill-chain phases (MITRE ATT&CK tactics) ──────────────────────────────────
KILL_CHAIN = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
              "privilege-escalation", "defense-evasion", "credential-access", "discovery",
              "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"]

_PHASE_KW: dict[str, list[str]] = {
    "reconnaissance": ["recon", "osint", "subdomain", "port scan", "enumerat", "fingerprint", "whois", "dns"],
    "initial-access": ["phishing", "exploit public", "sqli", "sql injection", "injection", "xss", "ssrf",
                       "file upload", "rce", "initial access", "drive-by", "valid account", "xxe", "ssti"],
    "execution": ["execution", "command injection", "macro", "powershell", "run command", "payload exec", "deserial"],
    "persistence": ["persistence", "backdoor", "scheduled task", "cron", "registry run", "webshell", "service create"],
    "privilege-escalation": ["privilege escalation", "privesc", "sudo", "setuid", "token", "uac bypass", "kernel exploit"],
    "defense-evasion": ["evasion", "obfuscat", "disable av", "bypass", "clear log", "masquerad", "unhook"],
    "credential-access": ["credential", "password", "hash", "kerberoast", "lsass", "mimikatz", "secret",
                          "jwt", "brute force", "leaked", "token theft"],
    "discovery": ["discovery", "enumerate users", "situational", "list shares", "whoami", "network discovery"],
    "lateral-movement": ["lateral", "pass-the-hash", "psexec", "wmi", "pivot", "remote service"],
    "collection": ["collection", "screenshot", "keylog", "data staged", "archive data"],
    "command-and-control": ["c2", "command and control", "beacon", "implant", "callback", "tunnel"],
    "exfiltration": ["exfiltrat", "data transfer", "dns tunnel", "exfil"],
    "impact": ["ransom", "wipe", "denial of service", "dos", "destruct", "encrypt data", "deface"],
}


def classify_phase(text: str) -> str:
    """Best-guess ATT&CK kill-chain phase for a finding/payload description."""
    t = (text or "").lower()
    best, score = "", 0
    for phase, kws in _PHASE_KW.items():
        s = sum(1 for kw in kws if re.search(r"\b" + re.escape(kw), t))
        if s > score:
            best, score = phase, s
    return best or "initial-access"
