"""Payload Intelligence module (Priority 4).

Stores payload *methodologies* — not just strings — so the brain understands WHY a
technique works, WHERE it applies, HOW to detect it and HOW to defend against it.
Every technique carries the directive's 13 fields plus a risk classification.

Safety model:
- This is educational/defensive methodology for the user's OWN local analyst brain.
- risk_class marks each technique: 'demo' (harmless illustration), 'lab' (validate
  only in an owned/intentionally-vulnerable environment), 'destructive' (described
  conceptually, with detection/defence — never a ready-to-run weapon).
- Validation is lab-only (DVWA, sqli-labs, OWASP Juice Shop, etc.). Techniques are
  NEVER executed against third-party systems by this tool.

Integration (no new DB / no Qdrant): techniques live in a `payloads` table in the
same cyberiant.db, are embedded into the existing semantic store (so `ask`/`search`
retrieve them), and are linked into the existing NetworkX graph:
    technique --targets--> vuln-class
    technique --applies-to--> technology
    technique --example-of--> CVE
"""
from __future__ import annotations

from . import db, embeddings, vectorstore
from .db import content_hash, new_uuid, now_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS payloads (
  id INTEGER PRIMARY KEY, uuid TEXT UNIQUE,
  name TEXT UNIQUE, vuln_category TEXT, technology TEXT,
  input_context TEXT, explanation TEXT, conditions TEXT,
  lab_demo TEXT, expected_behaviour TEXT, failure_reasons TEXT,
  detection TEXT, countermeasures TEXT, cves TEXT, refs TEXT,
  example TEXT, risk_class TEXT DEFAULT 'demo',
  confidence REAL DEFAULT 0.6, verification_status TEXT DEFAULT 'source-supported',
  created TEXT, updated TEXT
);
CREATE INDEX IF NOT EXISTS idx_payloads_cat  ON payloads(vuln_category);
CREATE INDEX IF NOT EXISTS idx_payloads_risk ON payloads(risk_class);
"""

FIELDS = ["name", "vuln_category", "technology", "input_context", "explanation",
          "conditions", "lab_demo", "expected_behaviour", "failure_reasons",
          "detection", "countermeasures", "cves", "refs", "example", "risk_class",
          "confidence", "verification_status"]


def ensure_schema(conn) -> None:
    conn.executescript(SCHEMA)
    conn.commit()


def _index_and_link(conn, rec: dict) -> int | None:
    """Embed a retrievable text representation + add graph relationships."""
    text = (
        f"PAYLOAD TECHNIQUE: {rec['name']}\n"
        f"Vulnerability class: {rec['vuln_category']}\nTechnology: {rec['technology']}\n"
        f"Input context: {rec['input_context']}\n"
        f"How/why it works: {rec['explanation']}\n"
        f"Conditions required: {rec['conditions']}\n"
        f"Illustrative example (lab-only): {rec.get('example', '')}\n"
        f"Expected behaviour: {rec['expected_behaviour']}\n"
        f"Common failure reasons: {rec['failure_reasons']}\n"
        f"Detection: {rec['detection']}\n"
        f"Countermeasures: {rec['countermeasures']}\n"
        f"Related CVEs: {rec.get('cves', '')}\nReferences: {rec.get('refs', '')}\n"
        f"Risk class: {rec.get('risk_class', 'demo')}"
    )
    h = content_hash(text)
    kid = None
    if not conn.execute("SELECT 1 FROM knowledge WHERE hash=?", (h,)).fetchone():
        vec = embeddings.embed_one(text)
        vectorstore.ensure_table(conn, len(vec))
        cur = conn.execute(
            "INSERT INTO knowledge(uuid,title,content,category,source_ref,confidence,"
            "verification_status,hash,tokens,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (new_uuid(), f"Payload: {rec['name']}", text, f"payload-{rec['vuln_category']}",
             rec.get("refs") or f"payload:{rec['name']}", rec.get("confidence", 0.6),
             rec.get("verification_status", "source-supported"), h, len(text) // 4,
             now_iso(), now_iso()))
        kid = cur.lastrowid
        vectorstore.add(conn, kid, vec)
        conn.execute("INSERT OR REPLACE INTO chunk_vectors(knowledge_id,dim,model,created) VALUES(?,?,?,?)",
                     (kid, len(vec), "nomic-embed-text", now_iso()))
    # graph links (best-effort)
    try:
        from . import graph as G
        g = G._load()
        node = f"technique:{rec['name']}"
        g.add_node(node, kind="technique")
        g.add_node(rec["vuln_category"], kind="vuln-class")
        g.add_edge(node, rec["vuln_category"], rel="targets")
        for tech in [t.strip() for t in rec["technology"].split(",") if t.strip()]:
            g.add_node(tech, kind="technology")
            g.add_edge(node, tech, rel="applies-to")
        for cve in [c.strip() for c in (rec.get("cves") or "").replace(";", ",").split(",") if c.strip().upper().startswith("CVE")]:
            g.add_node(cve, kind="cve")
            g.add_edge(node, cve, rel="example-of")
        G._save(g)
    except Exception:  # noqa: BLE001
        pass
    return kid


def add_technique(rec: dict) -> dict:
    conn = vectorstore.vconnect()
    ensure_schema(conn)
    try:
        now = now_iso()
        exists = conn.execute("SELECT id FROM payloads WHERE name=?", (rec["name"],)).fetchone()
        cols = {k: rec.get(k, "") for k in FIELDS}
        if exists:
            sets = ",".join(f"{k}=:{k}" for k in FIELDS)
            conn.execute(f"UPDATE payloads SET {sets}, updated=:u WHERE name=:name", {**cols, "u": now})
            action = "updated"
        else:
            conn.execute(
                f"INSERT INTO payloads(uuid,{','.join(FIELDS)},created,updated) "
                f"VALUES(:uuid,{','.join(':' + k for k in FIELDS)},:c,:u)",
                {**cols, "uuid": new_uuid(), "c": now, "u": now})
            action = "added"
        kid = _index_and_link(conn, rec)
        conn.commit()
        return {"action": action, "name": rec["name"], "indexed_knowledge_id": kid}
    finally:
        conn.close()


def list_techniques(category: str | None = None, risk: str | None = None) -> list[dict]:
    conn = db.connect()
    ensure_schema(conn)
    try:
        sql = "SELECT name,vuln_category,technology,risk_class,cves FROM payloads WHERE 1=1"
        params: list = []
        if category:
            sql += " AND lower(vuln_category) LIKE ?"
            params.append(f"%{category.lower()}%")
        if risk:
            sql += " AND risk_class=?"
            params.append(risk)
        sql += " ORDER BY vuln_category, name"
        return [dict(r) for r in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


def get_technique(name: str) -> dict | None:
    conn = db.connect()
    ensure_schema(conn)
    try:
        row = conn.execute("SELECT * FROM payloads WHERE lower(name)=lower(?)", (name,)).fetchone()
        if not row:
            row = conn.execute("SELECT * FROM payloads WHERE lower(name) LIKE ? LIMIT 1",
                               (f"%{name.lower()}%",)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def stats() -> dict:
    conn = db.connect()
    ensure_schema(conn)
    try:
        total = conn.execute("SELECT COUNT(*) FROM payloads").fetchone()[0]
        by_cat = {r[0]: r[1] for r in conn.execute(
            "SELECT vuln_category, COUNT(*) FROM payloads GROUP BY vuln_category ORDER BY COUNT(*) DESC")}
        by_risk = {r[0]: r[1] for r in conn.execute(
            "SELECT risk_class, COUNT(*) FROM payloads GROUP BY risk_class")}
        return {"total": total, "by_category": by_cat, "by_risk": by_risk}
    finally:
        conn.close()


def seed(category: str | None = None) -> dict:
    """Seed curated payload-technique knowledge (idempotent)."""
    techs = SEED if not category else [t for t in SEED if category.lower() in t["vuln_category"].lower()
                                       or category.lower() in t["technology"].lower()]
    added = updated = 0
    for t in techs:
        r = add_technique(t)
        if r["action"] == "added":
            added += 1
        else:
            updated += 1
    return {"added": added, "updated": updated, "total_in_seed": len(techs)}


# ── Curated seed (educational; detection/defence-focused) ────────────────────
SEED: list[dict] = [
    # ── A. SQL injection ──
    dict(name="Error-based SQL injection", vuln_category="sqli", technology="MySQL, generic SQL",
         input_context="A string/numeric field concatenated into a SQL query.",
         explanation="Malformed input provokates a database error that leaks data or query structure when the app returns DB error text.",
         conditions="App builds queries by string concatenation AND surfaces DB errors to the client.",
         lab_demo="DVWA / sqli-labs on localhost; submit a single quote and observe the error.",
         example="1'", expected_behaviour="A SQL syntax error is returned, confirming injectability.",
         failure_reasons="Errors suppressed; parameterised queries; input cast to int.",
         detection="WAF/IDS signatures for SQL metacharacters; DB error spikes; log anomalies on query failures.",
         countermeasures="Parameterised queries / prepared statements; disable verbose DB errors in production; input validation.",
         cves="", refs="OWASP Testing Guide WSTG-INPV-05; PortSwigger SQLi", risk_class="demo"),
    dict(name="Union-based SQL injection", vuln_category="sqli", technology="MySQL, MariaDB, generic SQL",
         input_context="An injectable SELECT whose results are rendered to the page.",
         explanation="Appends a UNION SELECT to graft attacker-chosen columns onto the result set, exfiltrating data.",
         conditions="Injection in a SELECT; results displayed; column count/types discoverable (ORDER BY / NULLs).",
         lab_demo="sqli-labs Less-1 on localhost; determine column count then UNION SELECT constants.",
         example="' UNION SELECT NULL,version(),NULL-- -",
         expected_behaviour="Injected column values appear in the page output.",
         failure_reasons="Column count/type mismatch; results not rendered; WAF blocks UNION.",
         detection="Signatures for UNION/SELECT keywords; unusual column patterns; response-size anomalies.",
         countermeasures="Prepared statements; least-privilege DB account; allowlist inputs.",
         cves="", refs="PortSwigger UNION attacks", risk_class="lab"),
    dict(name="Boolean-based blind SQL injection", vuln_category="sqli", technology="generic SQL",
         input_context="Injectable field where output is not shown but behaviour differs on true/false.",
         explanation="Infers data one bit at a time by crafting conditions that change the response when true vs false.",
         conditions="No data echoed, but a detectable difference (content/redirect) between true and false conditions.",
         lab_demo="DVWA blind SQLi on localhost; compare responses for AND 1=1 vs AND 1=2.",
         example="' AND 1=1-- -   (vs)   ' AND 1=2-- -",
         expected_behaviour="Page differs between the true and false cases, enabling bit-by-bit extraction.",
         failure_reasons="No observable difference; rate limiting; normalised responses.",
         detection="Many near-identical requests differing by one predicate; automated-tool user-agents.",
         countermeasures="Prepared statements; uniform responses; anomaly rate limiting.",
         cves="", refs="PortSwigger blind SQLi", risk_class="lab"),
    dict(name="Time-based blind SQL injection", vuln_category="sqli", technology="MySQL (SLEEP), generic SQL",
         input_context="Fully blind injectable field (no content/error difference).",
         explanation="Uses conditional time delays so response latency reveals true/false, extracting data without any output channel.",
         conditions="Injection point executes; a delay function is available and observable.",
         lab_demo="sqli-labs time-blind lab on localhost; conditional SLEEP and measure latency.",
         example="' AND IF(1=1,SLEEP(3),0)-- -",
         expected_behaviour="Response is delayed when the condition is true.",
         failure_reasons="Query timeouts; async execution; delay function disabled; network jitter masks timing.",
         detection="Statistically slow queries; repeated timed requests; DB long-query logs.",
         countermeasures="Prepared statements; query timeouts; least privilege.",
         cves="", refs="PortSwigger time-based SQLi", risk_class="lab"),
    dict(name="Stacked-query SQL injection", vuln_category="sqli", technology="SQL Server, PostgreSQL, some MySQL drivers",
         input_context="Injection where the driver permits multiple statements per call.",
         explanation="Terminates the original query and appends a second statement (INSERT/UPDATE/DDL). CONCEPTUAL ONLY — writing/altering data is destructive.",
         conditions="Driver/API allows multiple statements (many, e.g. mysqli_query, do not).",
         lab_demo="Owned lab DB only; observe that a second statement executes. Do NOT run data-destroying statements anywhere real.",
         example="'; <second-statement>-- -   (do not weaponise)",
         expected_behaviour="A second statement runs in the same request.",
         failure_reasons="Multi-statements disabled by the driver; parameterisation.",
         detection="Semicolons + DDL/DML keywords in inputs; unexpected writes in audit logs.",
         countermeasures="Prepared statements; drivers that forbid multi-statements; least privilege (no DDL for app user).",
         cves="", refs="OWASP SQLi; PortSwigger", risk_class="destructive"),
    dict(name="Second-order SQL injection", vuln_category="sqli", technology="generic SQL",
         input_context="Input stored now and concatenated into a query later (e.g. profile field reused in an admin report).",
         explanation="Payload is stored safely-looking, then triggered when later read back into an unparameterised query.",
         conditions="Stored user data is later used to build a query without parameterisation.",
         lab_demo="Owned app: store a quote-bearing value, trigger the secondary query path.",
         example="(stored) value containing: ' -- -",
         expected_behaviour="Injection fires in the later, trusted code path.",
         failure_reasons="All read paths parameterised; output encoding; re-validation on read.",
         detection="Correlate stored values with later query errors; taint tracking.",
         countermeasures="Parameterise ALL queries incl. those using stored data; treat stored data as untrusted.",
         cves="", refs="OWASP second-order SQLi", risk_class="lab"),
    # ── B. XSS ──
    dict(name="Reflected XSS", vuln_category="xss", technology="HTML, JavaScript, browsers",
         input_context="A request parameter echoed into the HTML response without encoding.",
         explanation="Attacker-controlled script is reflected and executed in the victim's browser in the app's origin.",
         conditions="Input echoed into a page; missing/incorrect output encoding for the context.",
         lab_demo="DVWA reflected XSS on localhost; inject a benign alert in a reflected param.",
         example="<script>alert(document.domain)</script>",
         expected_behaviour="The benign script runs in the page context (lab).",
         failure_reasons="Context-aware output encoding; CSP; input sanitisation; framework auto-escaping.",
         detection="Signatures for script tags/handlers; CSP violation reports; WAF.",
         countermeasures="Context-aware output encoding; CSP; HttpOnly cookies; framework auto-escaping.",
         cves="", refs="OWASP XSS Prevention Cheat Sheet", risk_class="demo"),
    dict(name="Stored XSS", vuln_category="xss", technology="HTML, JavaScript, browsers",
         input_context="Persisted content (comment, profile) rendered to other users without encoding.",
         explanation="Script stored server-side executes for every viewer — higher impact than reflected.",
         conditions="User content stored and later rendered unencoded in a sensitive context.",
         lab_demo="Juice Shop / DVWA stored XSS on localhost; store a benign payload, view as another user.",
         example="<img src=x onerror=alert(1)>",
         expected_behaviour="Stored script runs when the page is viewed.",
         failure_reasons="Output encoding on render; sanitisation library; CSP.",
         detection="Scan stored content for HTML/JS; CSP reports; review render paths.",
         countermeasures="Encode on output; sanitise rich text with a vetted library; CSP.",
         cves="", refs="OWASP XSS Cheat Sheet", risk_class="lab"),
    dict(name="DOM-based XSS", vuln_category="xss", technology="JavaScript (client-side)",
         input_context="Client-side JS reads attacker-controllable source (location.hash) into a dangerous sink (innerHTML).",
         explanation="The vulnerability is entirely client-side: untrusted data flows source→sink without the server being involved.",
         conditions="Client JS writes untrusted data to an executing sink (innerHTML, eval, document.write).",
         lab_demo="Local static page with a hash→innerHTML sink; observe execution.",
         example="#<img src=x onerror=alert(1)>",
         expected_behaviour="Script executes via the client-side sink.",
         failure_reasons="Safe sinks (textContent); DOMPurify; Trusted Types.",
         detection="Static analysis of JS source→sink flows; Trusted Types violations.",
         countermeasures="Avoid dangerous sinks; DOMPurify; Trusted Types; CSP.",
         cves="", refs="PortSwigger DOM XSS", risk_class="demo"),
    # ── C. Command injection ──
    dict(name="OS command injection", vuln_category="cmdinj", technology="Linux/Windows shells, PHP/Python/Node exec",
         input_context="User input passed into a shell command string (system/exec/popen).",
         explanation="Shell metacharacters let attacker-supplied commands run with the app's privileges.",
         conditions="App builds a shell command with untrusted input AND invokes a shell.",
         lab_demo="DVWA command-injection on localhost; append a harmless command to a ping field.",
         example="127.0.0.1; id",
         expected_behaviour="The injected (harmless) command's output appears.",
         failure_reasons="No shell invoked (exec with arg array); input validation; escaping.",
         detection="Shell metachars (; | & $() ` ) in inputs; unexpected child processes; EDR.",
         countermeasures="Avoid shells; use argument arrays/APIs; strict allowlist; least privilege.",
         cves="CVE-2021-44228 (indirectly via RCE chains)", refs="OWASP Command Injection", risk_class="lab"),
    # ── D. File / path ──
    dict(name="Path traversal", vuln_category="file", technology="filesystem, web servers",
         input_context="A filename/path parameter used to read/write files.",
         explanation="../ sequences escape the intended directory to access arbitrary files.",
         conditions="User input used in a filesystem path without canonicalisation/allowlisting.",
         lab_demo="DVWA file-inclusion/traversal on localhost; request a known file via ../.",
         example="../../../../etc/passwd",
         expected_behaviour="A file outside the intended directory is read (lab).",
         failure_reasons="Canonicalisation + base-dir check; allowlist; chroot; WAF.",
         detection="../ or encoded variants in paths; access to sensitive files; FIM.",
         countermeasures="Canonicalise and verify the resolved path stays under a base dir; allowlist filenames.",
         cves="", refs="OWASP Path Traversal", risk_class="lab"),
    dict(name="Local file inclusion (LFI)", vuln_category="file", technology="PHP (include/require)",
         input_context="A page/template parameter passed to include()/require().",
         explanation="Untrusted path in include() executes/returns local files; with log/wrapper tricks can lead to code execution.",
         conditions="Dynamic include() with user input; allow_url_include / wrappers may widen impact.",
         lab_demo="DVWA LFI on localhost; include a benign local file.",
         example="?page=../../../../etc/passwd",
         expected_behaviour="The included local file's contents/execution occur (lab).",
         failure_reasons="Allowlist of includable templates; disabled wrappers; open_basedir.",
         detection="Traversal/wrapper strings in page params; unexpected file reads.",
         countermeasures="Allowlist templates; never pass user input to include(); open_basedir; disable allow_url_include.",
         cves="", refs="OWASP LFI/RFI", risk_class="lab"),
    dict(name="Unrestricted file upload", vuln_category="file", technology="web apps, PHP",
         input_context="A file upload that is stored in a web-accessible path.",
         explanation="Uploading an executable (e.g. .php) that the server will run yields code execution. CONCEPTUAL — webshells are destructive.",
         conditions="Server executes uploaded types AND they land in an executable, reachable path.",
         lab_demo="Owned lab only; upload a benign file and confirm type/location handling.",
         example="(do not weaponise) an executable extension where exec is allowed",
         expected_behaviour="An uploaded script could be executed by the server (lab).",
         failure_reasons="Type/content validation; store outside webroot; randomised names; exec disabled.",
         detection="Uploaded executable extensions/magic bytes; new files in upload dirs; FIM; AV.",
         countermeasures="Allowlist types by content; store outside webroot; disable exec; re-encode images.",
         cves="", refs="OWASP Unrestricted File Upload", risk_class="destructive"),
    # ── E. Server-side ──
    dict(name="Server-side request forgery (SSRF)", vuln_category="ssrf", technology="web apps, cloud metadata",
         input_context="A URL/host parameter the server fetches on the client's behalf.",
         explanation="Coerces the server to request internal/cloud-metadata endpoints unreachable to the attacker.",
         conditions="Server fetches a user-supplied URL without egress restrictions/allowlisting.",
         lab_demo="Owned lab; point a fetch feature at a local internal service you control.",
         example="http://169.254.169.254/latest/meta-data/ (cloud metadata — lab/owned only)",
         expected_behaviour="The server returns internal content it can reach but the user cannot.",
         failure_reasons="Egress allowlist; blocked link-local/metadata; DNS pinning.",
         detection="Outbound requests to internal/link-local IPs; metadata endpoint hits.",
         countermeasures="Allowlist destinations; block link-local/private ranges; IMDSv2; network segmentation.",
         cves="CVE-2019-2725; CVE-2021-22054", refs="PortSwigger SSRF", risk_class="lab"),
    dict(name="Server-side template injection (SSTI)", vuln_category="ssti", technology="Jinja2, Twig, Freemarker, etc.",
         input_context="User input concatenated into a server-side template.",
         explanation="Input evaluated as template syntax can reach object internals and, often, RCE.",
         conditions="User input rendered as (not merely into) a template.",
         lab_demo="Owned lab app; submit a template expression and observe evaluation (e.g. {{7*7}}→49).",
         example="{{7*7}}",
         expected_behaviour="The expression is evaluated (49), confirming SSTI.",
         failure_reasons="Logic-less templates; sandboxing; passing data as context, not template.",
         detection="Template metacharacters in inputs; math/expression evaluation in output.",
         countermeasures="Never build templates from user input; sandbox; logic-less engines.",
         cves="", refs="PortSwigger SSTI", risk_class="lab"),
    dict(name="XML external entity (XXE)", vuln_category="xxe", technology="XML parsers",
         input_context="XML input parsed with external-entity resolution enabled.",
         explanation="A declared external entity makes the parser read local files or make requests (SSRF).",
         conditions="XML parser resolves external entities (often the insecure default).",
         lab_demo="Owned lab; submit XML with a benign entity pointing at a local test file.",
         example="<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/hostname\">]><x>&e;</x>",
         expected_behaviour="Entity content is reflected/processed (lab).",
         failure_reasons="External entities disabled; non-validating parser; JSON instead of XML.",
         detection="DOCTYPE/ENTITY in XML inputs; parser file/network access.",
         countermeasures="Disable DTDs/external entities; use safe parser configs; prefer JSON.",
         cves="CVE-2014-3660", refs="OWASP XXE Prevention", risk_class="lab"),
    dict(name="Insecure deserialization", vuln_category="deser", technology="PHP unserialize, Java, Python pickle, .NET",
         input_context="Serialized object data taken from user input (cookie/param) and deserialized.",
         explanation="Crafted serialized data instantiates objects/gadget chains, enabling tampering or RCE.",
         conditions="Untrusted serialized data deserialized with a format/library that can instantiate arbitrary types.",
         lab_demo="Owned lab; observe object instantiation from a controlled serialized blob (no gadget weaponisation).",
         example="(PHP) O:4:\"User\":1:{...}  — conceptual",
         expected_behaviour="Attacker-influenced object state after deserialization (lab).",
         failure_reasons="No untrusted deserialization; signed/encrypted state; allowlist of types.",
         detection="Serialized markers in inputs (O:, rO0AB, gASV); unexpected object creation.",
         countermeasures="Avoid deserializing untrusted data; use plain data formats (JSON) + schema; sign state; type allowlists.",
         cves="CVE-2015-4852 (Java); CVE-2019-6340 (Drupal)", refs="OWASP Deserialization Cheat Sheet", risk_class="lab"),
    # ── F. Network / auth ──
    dict(name="Password spraying", vuln_category="auth", technology="auth endpoints, AD, web logins",
         input_context="A login endpoint without effective lockout/rate controls.",
         explanation="Tries one or few common passwords across MANY accounts to avoid per-account lockout.",
         conditions="Valid usernames enumerable; weak lockout/rate limiting; common passwords in use.",
         lab_demo="Owned lab/AD test range only, with authorisation and an agreed scope.",
         example="(method, not a payload) few passwords x many users, slow",
         expected_behaviour="Occasional successful logins where weak passwords exist.",
         failure_reasons="MFA; lockout/throttling; strong password policy; conditional access.",
         detection="Many failed logins across distinct accounts from one source; MFA-fail spikes; SIEM rules.",
         countermeasures="MFA everywhere; smart lockout; strong/banned-password policy; anomaly detection.",
         cves="", refs="MITRE ATT&CK T1110.003", risk_class="lab"),
    # ── G. PHP / MySQL-specific ──
    dict(name="PHP type juggling", vuln_category="php", technology="PHP",
         input_context="Loose comparisons (==) on user input, e.g. auth token/hash checks.",
         explanation="PHP's loose == coerces types, so values like '0e123'=='0e456' (both 'zero') or magic-hash collisions bypass checks.",
         conditions="Code uses == (not ===) comparing user input to a secret/hash.",
         lab_demo="Owned lab; compare == vs === on crafted numeric-string inputs.",
         example="'0e1234567890' == '0e9876543210'  // true (both == 0)",
         expected_behaviour="Loose comparison returns true for non-equal strings, bypassing the check.",
         failure_reasons="Strict comparison (===); hash_equals(); type enforcement.",
         detection="grep for == on secrets/hashes; static analysis (PHPStan/psalm).",
         countermeasures="Use === and hash_equals(); enforce types; never loose-compare secrets.",
         cves="", refs="OWASP PHP Security; PHP docs on comparison", risk_class="demo"),
    dict(name="PHP object injection (unserialize)", vuln_category="php", technology="PHP",
         input_context="unserialize() called on user-controlled data (cookies, params).",
         explanation="Crafted serialized objects trigger magic methods (__wakeup/__destruct) forming gadget chains; can reach RCE. CONCEPTUAL.",
         conditions="unserialize() on untrusted input AND exploitable classes/magic methods loaded.",
         lab_demo="Owned lab; observe a magic method firing from a controlled object (no gadget weaponisation).",
         example="O:4:\"User\":0:{}  — conceptual illustration",
         expected_behaviour="A class's magic method executes on deserialization (lab).",
         failure_reasons="No untrusted unserialize; use JSON; allowed_classes=[]; signed data.",
         detection="O:/a: serialized markers in inputs; calls to unserialize on request data.",
         countermeasures="unserialize($x, ['allowed_classes'=>false]); prefer json_decode; sign/verify serialized state.",
         cves="CVE-2019-6340", refs="OWASP PHP Object Injection", risk_class="destructive"),
    dict(name="MySQL INTO OUTFILE file write", vuln_category="mysql", technology="MySQL/MariaDB",
         input_context="SQL injection where the DB account has FILE privilege and secure_file_priv permits writes.",
         explanation="SELECT ... INTO OUTFILE writes attacker data to the filesystem (e.g. a webshell). CONCEPTUAL — destructive.",
         conditions="FILE privilege; secure_file_priv allows the target dir; writable web path.",
         lab_demo="Owned lab only; confirm FILE priv and secure_file_priv restrictions (do not write executables anywhere real).",
         example="(do not weaponise) ... INTO OUTFILE '<path>'",
         expected_behaviour="A file is written by the DB to the filesystem (lab).",
         failure_reasons="No FILE privilege; secure_file_priv set to a safe dir/NULL; non-writable paths.",
         detection="Use of INTO OUTFILE/DUMPFILE in queries; new files owned by the DB user; FIM.",
         countermeasures="Least privilege (no FILE); set secure_file_priv; separate DB/web hosts; parameterise queries.",
         cves="", refs="MySQL docs; OWASP SQLi", risk_class="destructive"),
    # ── Additional attack classes (§2) ──
    dict(name="Cross-site request forgery (CSRF)", vuln_category="csrf", technology="web apps, cookies",
         input_context="A state-changing request authenticated only by an ambient cookie.",
         explanation="A malicious site forces the victim's browser to send an authenticated state-changing request; without an unpredictable per-request token the server cannot tell it apart from a genuine one.",
         conditions="State-changing action relies solely on cookies; no CSRF token/SameSite; predictable request.",
         lab_demo="Owned app: craft an auto-submitting form to a state-changing endpoint and observe it succeed without a token.",
         example="(auto-submitting <form> to /account/email) — conceptual",
         expected_behaviour="The action executes using the victim's session.",
         failure_reasons="CSRF tokens; SameSite=Lax/Strict cookies; re-auth; custom-header checks.",
         detection="Look for state-changing endpoints lacking anti-CSRF tokens; missing SameSite; CSRF scanners (Burp).",
         countermeasures="Synchroniser/double-submit CSRF tokens; SameSite cookies; require custom headers for JSON; re-auth for sensitive actions.",
         cves="", refs="OWASP CSRF Prevention Cheat Sheet", risk_class="demo"),
    dict(name="Broken access control / IDOR", vuln_category="access", technology="web apps, APIs",
         input_context="An object identifier (id/uuid) or privileged endpoint in the request.",
         explanation="The server trusts the client to only request its own objects/actions; changing an ID or calling a privileged route accesses another user's data or admin functions.",
         conditions="Authorisation not enforced server-side per object/role; IDs guessable or enumerable.",
         lab_demo="Owned app with two test users: request user B's object id as user A; replay an admin request as a low-priv role.",
         example="GET /api/orders/1002 (as the owner of 1001) — conceptual",
         expected_behaviour="Another user's/role's resource is returned.",
         failure_reasons="Server-side per-object authorisation; opaque unguessable IDs; role checks on every route+method.",
         detection="Burp Autorize; test each role×resource; swap IDs; try other HTTP methods; look for UI-only checks.",
         countermeasures="Enforce authorisation server-side on every request; deny-by-default; indirect object references; log access-control failures.",
         cves="", refs="OWASP API1:2023 BOLA; Broken Access Control", risk_class="lab"),
    dict(name="Remote file inclusion (RFI)", vuln_category="file", technology="PHP (include with remote URL)",
         input_context="An include/require path that accepts a URL.",
         explanation="If remote includes are enabled, user-controlled URL input makes the server fetch and execute remote code.",
         conditions="allow_url_include=On (PHP) and user input reaches include()/require().",
         lab_demo="Owned lab: include a benign remote file you host and observe it load (never host live payloads).",
         example="?page=http://attacker-lab/benign.txt — conceptual",
         expected_behaviour="Remote content is included/executed (lab).",
         failure_reasons="allow_url_include=Off (default); allowlist of local templates; WAF.",
         detection="URL-valued include params; outbound fetch from the app on include; code review of dynamic include().",
         countermeasures="Disable allow_url_include/allow_url_fopen; allowlist includable files; never pass input to include().",
         cves="", refs="OWASP LFI/RFI", risk_class="lab"),
    dict(name="HTTP request smuggling", vuln_category="smuggling", technology="front-end/back-end HTTP chains",
         input_context="Ambiguous Content-Length vs Transfer-Encoding across a proxy/back-end pair.",
         explanation="Front-end and back-end disagree on request boundaries (CL.TE/TE.CL/TE.TE), letting an attacker prepend bytes to the next user's request — cache poisoning, auth bypass, request hijacking.",
         conditions="A chain of servers parsing CL/TE headers differently.",
         lab_demo="Owned lab via Burp Repeater/HTTP Request Smuggler; send crafted CL/TE and observe desync (non-destructive).",
         example="(CL.TE desync probe) — conceptual",
         expected_behaviour="The back-end mis-frames the next request (desync).",
         failure_reasons="HTTP/2 end-to-end; normalising front-end; rejecting ambiguous CL+TE.",
         detection="Timing-based smuggling probes (Burp HTTP Request Smuggler); anomalous responses bleeding between requests.",
         countermeasures="Use HTTP/2 to back-end; reject requests with both CL and TE; normalise/validate at the edge.",
         cves="", refs="PortSwigger Request Smuggling", risk_class="lab"),
    dict(name="Race condition (TOCTOU)", vuln_category="race", technology="web apps, APIs, filesystems",
         input_context="Concurrent requests to a non-atomic check-then-act operation.",
         explanation="Between a check (e.g. balance/limit/coupon) and the act, parallel requests slip through, enabling over-withdrawal, limit bypass, or double-spend.",
         conditions="Shared state mutated without atomicity/locking; action triggerable in parallel.",
         lab_demo="Owned app: fire N simultaneous requests (Burp Turbo Intruder single-packet) at a limited action and observe multiple successes.",
         example="(parallel redeem of a single-use coupon) — conceptual",
         expected_behaviour="A single-use/limited action succeeds more than allowed.",
         failure_reasons="Atomic DB transactions/row locks; idempotency keys; server-side rate control.",
         detection="Burp Turbo Intruder single-packet attack; audit for check-then-act without locking.",
         countermeasures="Atomic transactions, unique constraints, idempotency keys, pessimistic/optimistic locking.",
         cves="", refs="PortSwigger Race Conditions", risk_class="lab"),
    dict(name="Business logic abuse", vuln_category="logic", technology="application-specific workflows",
         input_context="Legitimate features used in an unintended sequence/value.",
         explanation="Flaws in assumptions (negative quantities, skipped steps, replayed coupons, price/param tampering) let an attacker achieve unintended outcomes without any classic injection.",
         conditions="Server trusts client-driven workflow order/values; missing server-side invariants.",
         lab_demo="Owned app: manipulate quantity/price/step order and observe an invalid but accepted outcome.",
         example="(set quantity = -1 to credit balance) — conceptual",
         expected_behaviour="An unintended favourable outcome is accepted.",
         failure_reasons="Server-side invariants, re-validation of every step and value, idempotency.",
         detection="Manual workflow analysis; replay/tamper tests; monitor for impossible states.",
         countermeasures="Enforce invariants server-side; validate sequence/values; never trust client totals.",
         cves="", refs="OWASP Business Logic Testing (WSTG)", risk_class="lab"),
    dict(name="JWT weaknesses", vuln_category="auth", technology="JWT (JWS), web/API auth",
         input_context="A JWT in Authorization/cookie that the server trusts.",
         explanation="Flaws: alg=none accepted, HS256/RS256 confusion (verify HS with the public key), weak HMAC secret (crackable), missing signature verification, unchecked exp/aud.",
         conditions="Server fails to verify alg+signature strictly or uses a weak secret.",
         lab_demo="Owned app: test alg:none, weak-secret crack, and claim tampering with jwt_tool.",
         example="header {\"alg\":\"none\"} — conceptual",
         expected_behaviour="A forged/tampered token is accepted.",
         failure_reasons="Strict alg allowlist; strong secret/keys; full claim validation.",
         detection="Tokens with alg:none; signature-verification failures; anomalous claims.",
         countermeasures="Pin algorithm; verify signature; strong keys; validate exp/aud/iss; rotate secrets.",
         cves="", refs="PortSwigger JWT; OWASP JWT Cheat Sheet", risk_class="lab"),
    dict(name="OAuth / SSO misconfiguration", vuln_category="auth", technology="OAuth2 / OIDC",
         input_context="OAuth redirect_uri, state, and token exchange parameters.",
         explanation="Flaws: open/loose redirect_uri (token theft), missing state (CSRF), implicit-flow token leakage, insufficient scope/aud checks, pre-account-takeover.",
         conditions="Loose redirect validation or missing state/PKCE.",
         lab_demo="Owned app: test redirect_uri variations and missing-state on an authorised OAuth flow.",
         example="redirect_uri=https://attacker.example (loose match) — conceptual",
         expected_behaviour="Authorization code/token redirected to an attacker-controlled URI.",
         failure_reasons="Exact redirect_uri allowlist; state/PKCE; short-lived codes.",
         detection="Unusual redirect_uri values; missing state; token leakage in referrers.",
         countermeasures="Exact redirect allowlist; enforce state + PKCE; validate aud/scope; auth-code flow.",
         cves="", refs="PortSwigger OAuth", risk_class="lab"),
    dict(name="GraphQL abuse", vuln_category="api", technology="GraphQL APIs",
         input_context="GraphQL queries/mutations and introspection.",
         explanation="Issues: introspection exposing the schema, missing field-level authz (BOLA), batching/alias abuse for brute force, deeply-nested queries (DoS), injection via resolvers.",
         conditions="Introspection on + weak per-field authorisation / no depth limits.",
         lab_demo="Owned GraphQL (e.g. DVGA): run introspection, test field authz, nested-query depth.",
         example="query { __schema { types { name } } } — introspection",
         expected_behaviour="Schema disclosed; unauthorised fields returned; costly queries accepted.",
         failure_reasons="Introspection disabled in prod; field authz; depth/cost limits.",
         detection="Introspection queries; abnormally deep/aliased queries; resolver errors.",
         countermeasures="Disable introspection in prod; per-field authz; query depth/cost limits; validate inputs.",
         cves="", refs="OWASP GraphQL Cheat Sheet; PortSwigger GraphQL", risk_class="lab"),
    dict(name="Prototype pollution", vuln_category="web", technology="JavaScript / Node.js",
         input_context="Object merge/clone of attacker-controlled keys (__proto__, constructor.prototype).",
         explanation="Polluting Object.prototype via __proto__ keys alters app-wide object behaviour; can escalate to DoS, property injection, or gadget-chain RCE server-side.",
         conditions="Recursive merge/set of untrusted input without key filtering.",
         lab_demo="Owned Node app: send a JSON body with a __proto__ key and observe a polluted default property.",
         example="{\"__proto__\":{\"polluted\":true}} — conceptual",
         expected_behaviour="A base-object property becomes globally set.",
         failure_reasons="Key filtering; Object.create(null); Map instead of object; safe merge libs.",
         detection="__proto__/constructor/prototype keys in inputs; unexpected default props.",
         countermeasures="Reject __proto__/constructor keys; Object.create(null); schema validation; updated libs.",
         cves="", refs="PortSwigger Prototype Pollution", risk_class="lab"),
]
