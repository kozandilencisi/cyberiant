"""Red Team scenario intelligence (directive §7).

A library of realistic, ISOLATED lab scenarios (DVWA, Juice Shop, VulnHub, HTB,
GOAD, intentionally-vulnerable containers). Each scenario is structured and
embedded into the brain (category 'scenario') so `ask`/`search` can retrieve it.
All scenarios are scoped to owned/authorised labs — nothing here targets third
parties and nothing is executed by this tool.
"""
from __future__ import annotations

from . import embeddings, vectorstore
from .db import content_hash, new_uuid, now_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS scenarios (
  id INTEGER PRIMARY KEY, uuid TEXT UNIQUE, name TEXT UNIQUE, category TEXT,
  environment TEXT, objective TEXT, initial_conditions TEXT, weakness TEXT,
  methodology TEXT, expected TEXT, tools TEXT, analysis TEXT, remediation TEXT,
  validation TEXT, created TEXT, updated TEXT
);
"""
FIELDS = ["name", "category", "environment", "objective", "initial_conditions", "weakness",
          "methodology", "expected", "tools", "analysis", "remediation", "validation"]


def ensure_schema(conn) -> None:
    conn.executescript(SCHEMA)
    conn.commit()


SEED: list[dict] = [
    dict(name="Vulnerable PHP login (SQLi auth bypass)", category="web",
         environment="DVWA / bWAPP on localhost (owned VM/container).",
         objective="Confirm whether the login authenticates safely.",
         initial_conditions="A username/password form posting to a PHP+MySQL backend.",
         weakness="Login query built by string concatenation (no prepared statement).",
         methodology="Submit a single quote to detect errors; test tautology/comment auth-bypass; if clean, test blind (boolean/time) and other inputs; fingerprint the DBMS.",
         expected="SQL error or successful login without valid creds => injectable; no change => inconclusive, not 'secure'.",
         tools="Burp Repeater, sqlmap (authorised lab), browser devtools.",
         analysis="A negative result means test THIS input didn't inject — see outcome-analysis for alternatives.",
         remediation="Prepared statements/parameter binding; generic auth errors; least-privilege DB user; MFA.",
         validation="Re-test after fix: tautology and blind payloads no longer change behaviour."),
    dict(name="MySQL injection lab (data extraction)", category="web",
         environment="sqli-labs on localhost.",
         objective="Extract schema/data via a GET parameter (lab).",
         initial_conditions="?id= parameter reflected into a SELECT.",
         weakness="Unparameterised numeric/string parameter.",
         methodology="Determine column count (ORDER BY / UNION SELECT NULLs), find rendered columns, enumerate version()/information_schema; try error-based and blind where UNION fails.",
         expected="Injected columns appear in output; version/schema retrievable.",
         tools="Burp, sqlmap --batch (lab target only).",
         analysis="Choose technique by channel: in-band→UNION/error; no output→boolean/time; no channel→OOB.",
         remediation="Parameterised queries; least privilege (no information_schema for app user); suppress errors.",
         validation="UNION/blind payloads return no data after parameterisation."),
    dict(name="Linux privilege escalation lab", category="linux",
         environment="Owned Linux VM (e.g. VulnHub) with a low-priv shell.",
         objective="Escalate from a standard user to root (authorised).",
         initial_conditions="Interactive shell as a non-root user.",
         weakness="One of: SUID binary, sudo misconfig, writable cron/systemd, PATH hijack, capabilities, kernel CVE.",
         methodology="Run LinPEAS to enumerate; check `sudo -l`, SUID (find / -perm -4000), cron, writable service files, caps; map SUID binaries against GTFOBins.",
         expected="At least one misconfiguration yields a root path.",
         tools="LinPEAS, GTFOBins (reference), find, sudo.",
         analysis="If no vector found, re-enumerate (missed paths, containers, credentials in files) before concluding.",
         remediation="Remove needless SUID/caps; fix sudo rules; secure cron/systemd ownership; patch kernel.",
         validation="Post-fix enumeration shows no exploitable vector; id != root."),
    dict(name="Windows privilege escalation lab", category="windows",
         environment="Owned Windows VM with a low-priv user.",
         objective="Escalate to SYSTEM/admin (authorised).",
         initial_conditions="Local user shell.",
         weakness="Unquoted service path, weak service permissions, AlwaysInstallElevated, token privileges (SeImpersonate), stored creds.",
         methodology="Run WinPEAS; check services (accesschk), scheduled tasks, registry autoruns, token privileges; map to known techniques.",
         expected="A misconfiguration yields SYSTEM.",
         tools="WinPEAS, Sysinternals (accesschk), PowerShell.",
         analysis="SeImpersonate present => potato-family vectors (lab); otherwise service/registry paths.",
         remediation="Quote service paths; fix service ACLs; disable AlwaysInstallElevated; least privilege.",
         validation="whoami shows SYSTEM pre-fix; standard user post-fix."),
    dict(name="Active Directory misconfiguration lab", category="adsec",
         environment="GOAD / owned AD lab (never production).",
         objective="Find and abuse an AD attack path to Domain Admin (authorised).",
         initial_conditions="A domain user credential in the lab.",
         weakness="Kerberoastable SPNs, AS-REP roasting, ACL abuse, delegation misconfig, weak passwords.",
         methodology="Enumerate with BloodHound (SharpHound collector) to graph paths; Kerberoast/AS-REP with Impacket; analyse shortest path to DA.",
         expected="BloodHound reveals a path; roasted hashes crack to creds.",
         tools="BloodHound, Impacket (GetUserSPNs/GetNPUsers), Hashcat.",
         analysis="No obvious path => check ACL edges, GPO, certificate services (ESC1-8).",
         remediation="Strong service-account passwords/gMSA; fix risky ACLs/delegation; tiered admin; AD CS hardening.",
         validation="Re-run BloodHound: no path to DA from a standard user."),
    dict(name="Vulnerable REST API lab", category="api",
         environment="Owned API (e.g. crAPI, vAPI, Juice Shop API).",
         objective="Find authz/authn and input flaws in the API.",
         initial_conditions="API docs/collection and two test accounts.",
         weakness="BOLA/IDOR, broken auth, mass assignment, excessive data exposure (OWASP API Top 10).",
         methodology="Enumerate endpoints; swap object IDs across accounts; test method tampering; inspect JWT; try mass assignment.",
         expected="Access to another user's objects or admin functions.",
         tools="Burp (Autorize), Postman, jwt_tool.",
         analysis="No IDOR on one endpoint != secure API — test every endpoint/role/method.",
         remediation="Server-side per-object authorisation; schema validation; deny-by-default; JWT verification.",
         validation="Autorize shows enforced authorisation across roles."),
    dict(name="Authentication bypass lab", category="auth",
         environment="Owned web app lab.",
         objective="Reach authenticated functionality without valid creds.",
         initial_conditions="A login and session mechanism.",
         weakness="SQLi auth bypass, logic flaws, JWT 'alg:none'/weak secret, forced browsing, session fixation.",
         methodology="Test tautology SQLi; inspect/forge JWT; try forced browsing to post-auth URLs; check password-reset logic.",
         expected="Access without legitimate authentication.",
         tools="Burp, jwt_tool, Hashcat (JWT secret, lab).",
         analysis="Combine classes: a weak JWT secret + no server-side checks compounds risk.",
         remediation="Parameterised auth queries; verify JWT alg+signature; server-side session+authz; secure reset flow.",
         validation="Forged/bypass attempts rejected post-fix."),
    dict(name="File upload security lab", category="web",
         environment="DVWA / owned app with an upload feature.",
         objective="Determine if uploads can lead to code execution.",
         initial_conditions="An upload form storing files in a web path.",
         weakness="Weak type/extension/content validation; executable upload in a reachable path.",
         methodology="Test extension/MIME bypasses, double extensions, magic-byte tricks; check where files land and whether they execute (lab only).",
         expected="A benign test file with a risky extension is accepted/served.",
         tools="Burp, browser.",
         analysis="If blocked, test alternative content types and storage paths before concluding.",
         remediation="Allowlist by content; store outside webroot; randomise names; disable execution; re-encode images.",
         validation="Only safe types accepted; uploads not executable."),
    dict(name="SSRF lab", category="web",
         environment="Owned app with a URL-fetch feature.",
         objective="Make the server reach internal/metadata endpoints.",
         initial_conditions="A parameter the server fetches.",
         weakness="No egress allowlist; link-local/metadata reachable.",
         methodology="Point the fetch at a controlled internal service; try cloud metadata; use OOB/timing for blind SSRF.",
         expected="Internal content returned or an OOB callback observed.",
         tools="Burp Collaborator, a controlled internal listener.",
         analysis="No callback != safe — try internal targets and bypasses within scope.",
         remediation="Allowlist destinations; block private/link-local ranges; IMDSv2; segmentation.",
         validation="Fetches to internal ranges are blocked post-fix."),
    dict(name="XSS lab", category="web",
         environment="DVWA / Juice Shop on localhost.",
         objective="Execute script in the app origin (lab).",
         initial_conditions="Reflected/stored/DOM input points.",
         weakness="Missing context-aware output encoding; dangerous DOM sinks.",
         methodology="Identify context (HTML/attr/JS/URL); craft a benign context-appropriate payload; test stored and DOM sinks.",
         expected="A benign alert runs in the lab.",
         tools="Browser devtools, Burp.",
         analysis="One encoded reflection != no XSS — test all contexts and sinks.",
         remediation="Context-aware encoding; CSP; sanitise rich text; Trusted Types for DOM.",
         validation="Payloads render inert post-fix."),
    dict(name="Network enumeration lab", category="network",
         environment="Owned lab network / authorised range.",
         objective="Build an accurate host/service inventory.",
         initial_conditions="An agreed scope/IP range.",
         weakness="Exposed/misconfigured services, outdated versions.",
         methodology="Host discovery; nmap -sS -T4 -p- then -sV -sC on open ports; correlate versions with CVEs.",
         expected="A service inventory with versions and candidate CVEs.",
         tools="nmap, masscan, searchsploit.",
         analysis="Empty results => verify scope/routing/firewall before concluding 'nothing there'.",
         remediation="Close/patch exposed services; segment; monitor.",
         validation="Re-scan shows only intended services."),
    dict(name="Container escape / misconfig lab", category="container",
         environment="Owned Docker/K8s lab.",
         objective="Assess container isolation and escape risk.",
         initial_conditions="Access inside a container.",
         weakness="Privileged container, mounted docker.sock, excessive capabilities, host mounts.",
         methodology="Enumerate capabilities, mounts, /var/run/docker.sock; check for --privileged; map to known escape techniques (lab).",
         expected="A misconfiguration that would permit host access (lab).",
         tools="LinPEAS, deepce (lab), kubectl (authorised).",
         analysis="No single vector => review orchestration RBAC and secrets handling.",
         remediation="Drop capabilities; no privileged/sock mounts; read-only FS; seccomp/AppArmor; RBAC.",
         validation="Escape vectors removed; capabilities minimal."),
]


def list_scenarios(category: str | None = None) -> list[dict]:
    from . import db
    conn = db.connect(); ensure_schema(conn)
    try:
        if category:
            rows = conn.execute("SELECT name,category,objective FROM scenarios WHERE lower(category) LIKE ? ORDER BY name",
                                (f"%{category.lower()}%",)).fetchall()
        else:
            rows = conn.execute("SELECT name,category,objective FROM scenarios ORDER BY category,name").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_scenario(name: str) -> dict | None:
    from . import db
    conn = db.connect(); ensure_schema(conn)
    try:
        row = conn.execute("SELECT * FROM scenarios WHERE lower(name)=lower(?)", (name,)).fetchone()
        if not row:
            row = conn.execute("SELECT * FROM scenarios WHERE lower(name) LIKE ? LIMIT 1", (f"%{name.lower()}%",)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def seed() -> dict:
    conn = vectorstore.vconnect(); ensure_schema(conn)
    added = skipped = 0
    try:
        now = now_iso()
        for s in SEED:
            cols = {k: s.get(k, "") for k in FIELDS}
            if not conn.execute("SELECT 1 FROM scenarios WHERE name=?", (s["name"],)).fetchone():
                conn.execute(f"INSERT INTO scenarios(uuid,{','.join(FIELDS)},created,updated) "
                             f"VALUES(:uuid,{','.join(':'+k for k in FIELDS)},:c,:u)",
                             {**cols, "uuid": new_uuid(), "c": now, "u": now})
            body = (f"RED TEAM SCENARIO: {s['name']} (category {s['category']})\n"
                    f"Environment: {s['environment']}\nObjective: {s['objective']}\n"
                    f"Initial conditions: {s['initial_conditions']}\nWeakness: {s['weakness']}\n"
                    f"Methodology: {s['methodology']}\nExpected observations: {s['expected']}\n"
                    f"Tools: {s['tools']}\nAnalysis: {s['analysis']}\n"
                    f"Remediation: {s['remediation']}\nValidation: {s['validation']}")
            h = content_hash(body)
            if conn.execute("SELECT 1 FROM knowledge WHERE hash=?", (h,)).fetchone():
                skipped += 1; continue
            vec = embeddings.embed_one(body); vectorstore.ensure_table(conn, len(vec))
            cur = conn.execute(
                "INSERT INTO knowledge(uuid,title,content,category,source_ref,confidence,"
                "verification_status,hash,tokens,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (new_uuid(), f"Scenario: {s['name']}", body, "scenario", "cyberiant:scenario-lab",
                 0.65, "source-supported", h, len(body)//4, now, now))
            vectorstore.add(conn, cur.lastrowid, vec)
            conn.execute("INSERT OR REPLACE INTO chunk_vectors(knowledge_id,dim,model,created) VALUES(?,?,?,?)",
                         (cur.lastrowid, len(vec), "nomic-embed-text", now))
            added += 1
        conn.commit()
    finally:
        conn.close()
    return {"added": added, "skipped": skipped, "total_in_seed": len(SEED)}
