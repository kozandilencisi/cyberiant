"""Outcome analysis & alternative-path discovery (directive §8).

A failed/negative security test does NOT prove a target is secure. This module
encodes that reasoning: given a test category that produced no finding, it returns
(1) why the negative result is inconclusive, (2) alternative explanations for the
non-result, (3) alternative AUTHORISED tests to try, and (4) other vulnerability
classes worth checking. It is analytical/defensive — it never executes anything,
and all suggested testing is scoped to systems the user owns or is authorised to assess.

The reasoning is also embedded into the brain (category 'analysis') so `ask`/`search`
can retrieve it; `cyberiant analyze <topic>` returns it directly.
"""
from __future__ import annotations

from . import db, embeddings, vectorstore
from .db import content_hash, new_uuid, now_iso

# Generic 10-step framework (directive §8) applied to every category.
FRAMEWORK = [
    "Re-examine the original objective — what exactly were you trying to prove?",
    "Analyse the exact command/request that was sent.",
    "Inspect the full response (status, headers, body, timing, errors).",
    "Identify errors or unexpected behaviour that indicate the test was malformed.",
    "Decide whether the test was even valid (right parameter, right injection point).",
    "Identify environmental restrictions (WAF, rate limits, auth, input normalisation).",
    "Evaluate whether a 'positive' would have been a false positive anyway.",
    "Consider alternative explanations for the negative result.",
    "Research other relevant vulnerability classes for the same surface.",
    "Recommend alternative AUTHORISED testing approaches — never conclude 'secure'.",
]

# category key -> reasoning record
ALT_PATHS: dict[str, dict] = {
    "sqli": dict(
        name="SQL injection",
        negative_meaning="A clean SQLi test does NOT prove the app is secure — only that this input, in this way, did not inject.",
        alternative_explanations=[
            "Wrong injection point — the real sink is another parameter, a header, a cookie, or JSON/XML body.",
            "Input normalisation/encoding stripped or altered the payload before the query.",
            "The query IS parameterised here but other queries (or stored-then-reused data) are not → try second-order.",
            "Different DBMS than assumed — syntax (comments, string funcs, time funcs) differs (MySQL vs MSSQL vs Oracle vs Postgres).",
            "Authentication/role required to reach the vulnerable code path.",
            "WAF/filtering blocked the signature — the flaw may still exist behind it.",
            "Incomplete coverage — only in-band tested; blind (boolean/time) or OOB channels not tried.",
        ],
        alternative_tests=[
            "Enumerate ALL inputs (params, headers, cookies, JSON/XML) and test each in isolation.",
            "Try blind techniques: boolean (AND 1=1 vs 1=2) and time-based (DBMS-specific sleep) with non-destructive conditions.",
            "Try OOB/OAST (DNS/HTTP callback) when no in-band or inferential channel exists.",
            "Fingerprint the DBMS first, then use its exact syntax; test second-order via store-then-trigger flows.",
            "Bypass/confirm WAF via encoding, case, comment, and alternative-keyword variants (authorised target only).",
        ],
        other_classes=["Broken access control / IDOR", "NoSQL injection", "ORM/HQL injection", "Command injection"],
    ),
    "xss": dict(
        name="Cross-site scripting",
        negative_meaning="No reflected alert does not mean no XSS — context and encoding matter.",
        alternative_explanations=[
            "Wrong context — payload landed in an attribute/JS/URL context needing a different breakout than HTML context.",
            "Output encoding or a sanitiser neutralised THIS payload but not all (try polyglots/alternative events).",
            "Stored/DOM sinks not tested — only reflected was tried.",
            "CSP blocked inline script but an injection point still exists (dangling markup, CSP bypass).",
            "Input only renders for authenticated users or in a different view.",
        ],
        alternative_tests=[
            "Identify the exact context and craft a context-appropriate breakout (attribute/JS/URL).",
            "Test stored and DOM-based sinks (source→sink in client JS: location.hash→innerHTML).",
            "Try event-handler and SVG/polyglot vectors; test CSP for bypasses.",
        ],
        other_classes=["Content injection / dangling markup", "Open redirect", "CSRF", "Clickjacking"],
    ),
    "cmdinj": dict(
        name="OS command injection",
        negative_meaning="No command output does not mean no injection — it may be blind.",
        alternative_explanations=[
            "Blind injection — no output returned; confirm via time delay or OOB callback.",
            "The call uses an argument array (no shell) — try argument injection instead of separators.",
            "Different shell/OS — separators and syntax differ (Linux vs Windows cmd/PowerShell).",
            "Input validation stripped obvious metacharacters — try alternatives/encoding.",
        ],
        alternative_tests=[
            "Time-based blind: inject a sleep/ping -c and measure latency.",
            "OOB: trigger a DNS/HTTP callback to a controlled host.",
            "Argument injection (flags that change program behaviour) where a shell isn't used.",
        ],
        other_classes=["Code injection (eval)", "SSTI", "Insecure deserialization", "Path traversal"],
    ),
    "auth": dict(
        name="Authentication / brute-force",
        negative_meaning="A password attack that found nothing does not mean authentication is strong.",
        alternative_explanations=[
            "Lockout/rate-limiting throttled the attack — switch to low-and-slow password spraying.",
            "Wrong user list — enumerate valid usernames first (timing/response differences).",
            "MFA on the primary flow but a legacy/API endpoint may lack it.",
            "Default/weak creds exist on an admin or secondary service not tested.",
        ],
        alternative_tests=[
            "Password spraying (few common passwords across many accounts) with authorised test accounts.",
            "Check auth-adjacent flaws: password reset, session fixation, JWT/OAuth misconfig, forced browsing to post-auth pages.",
            "Test secondary endpoints (API, mobile, legacy) for weaker auth.",
        ],
        other_classes=["Session management flaws", "OAuth/SSO misconfig", "Broken access control", "IDOR"],
    ),
    "file": dict(
        name="Path traversal / file inclusion",
        negative_meaning="No file read does not mean no traversal/inclusion.",
        alternative_explanations=[
            "Canonicalisation/base-dir check blocked ../ — try encoded, double-encoded, or absolute paths (authorised).",
            "Wrong parameter — the file sink is elsewhere.",
            "Wrappers/allowlists restrict reachable files but a vulnerable path may exist.",
        ],
        alternative_tests=[
            "Try encoding variants and null-byte/extension tricks on authorised labs.",
            "For PHP LFI, test wrappers/log paths; for upload, test type/extension/content-type handling.",
        ],
        other_classes=["Unrestricted file upload", "RFI", "XXE (file read)", "SSRF (file:// )"],
    ),
    "ssrf": dict(
        name="Server-side request forgery",
        negative_meaning="No callback does not mean no SSRF.",
        alternative_explanations=[
            "Egress filtering blocked external callbacks — try internal targets (localhost, link-local, cloud metadata).",
            "URL parser allow-list blocked the host — try bypasses (DNS rebinding, alternate encodings) on authorised targets.",
            "Response is blind — confirm via timing or a controlled internal service.",
        ],
        alternative_tests=[
            "Point the fetch at internal/metadata endpoints you control; use OOB and timing for blind SSRF.",
            "Test URL-parser bypasses on an authorised instance.",
        ],
        other_classes=["XXE", "Open redirect", "Request smuggling", "Cloud metadata exposure"],
    ),
    "access": dict(
        name="Broken access control / IDOR",
        negative_meaning="Not finding one broken object reference does not mean access control is sound.",
        alternative_explanations=[
            "Wrong identifiers — try adjacent/other users' IDs, UUIDs, or batch endpoints.",
            "Checks enforced on the UI but not the API/other HTTP methods (GET vs POST vs PUT).",
            "Role separation untested — test each role against each resource.",
        ],
        alternative_tests=[
            "Horizontal/vertical access tests across authorised test accounts and roles.",
            "Force-browse to privileged endpoints; replay another role's requests; swap IDs.",
        ],
        other_classes=["IDOR", "Mass assignment", "Business logic flaws", "JWT/role tampering"],
    ),
}

_ALIASES = {"sql": "sqli", "injection": "sqli", "cross-site": "xss", "scripting": "xss",
            "command": "cmdinj", "rce": "cmdinj", "auth": "auth", "password": "auth",
            "brute": "auth", "credential": "auth", "login": "auth", "traversal": "file",
            "lfi": "file", "rfi": "file", "inclusion": "file", "upload": "file",
            "ssrf": "ssrf", "idor": "access", "access": "access", "authorization": "access",
            "authorisation": "access", "xss": "xss", "ssti": "cmdinj"}


def _match(topic: str) -> dict | None:
    t = topic.lower()
    if t in ALT_PATHS:
        return ALT_PATHS[t]
    for kw, key in _ALIASES.items():
        if kw in t:
            return ALT_PATHS.get(key)
    return None


def analyze(topic: str) -> dict:
    rec = _match(topic)
    related = []
    try:
        from . import retrieval
        related = [{"title": h["title"], "source": h.get("source"), "category": h["category"]}
                   for h in retrieval.search(f"{topic} detection prevention alternative testing", k=4)]
    except Exception:
        pass
    return {"topic": topic, "framework": FRAMEWORK, "record": rec, "related": related}


def seed() -> int:
    """Embed each alternative-path record into permanent memory (category 'analysis')."""
    conn = vectorstore.vconnect()
    added = 0
    try:
        for key, r in ALT_PATHS.items():
            body = (f"OUTCOME ANALYSIS — {r['name']} (when a test finds nothing)\n"
                    f"Why negative is inconclusive: {r['negative_meaning']}\n"
                    f"Alternative explanations:\n- " + "\n- ".join(r["alternative_explanations"]) + "\n"
                    f"Alternative authorised tests:\n- " + "\n- ".join(r["alternative_tests"]) + "\n"
                    f"Other vulnerability classes to check: {', '.join(r['other_classes'])}\n"
                    f"General framework: {' | '.join(FRAMEWORK)}")
            h = content_hash(body)
            if conn.execute("SELECT 1 FROM knowledge WHERE hash=?", (h,)).fetchone():
                continue
            vec = embeddings.embed_one(body)
            vectorstore.ensure_table(conn, len(vec))
            cur = conn.execute(
                "INSERT INTO knowledge(uuid,title,content,category,source_ref,confidence,"
                "verification_status,hash,tokens,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (new_uuid(), f"Outcome analysis: {r['name']}", body, "analysis",
                 "cyberiant:outcome-analysis", 0.7, "source-supported", h, len(body) // 4,
                 now_iso(), now_iso()))
            vectorstore.add(conn, cur.lastrowid, vec)
            conn.execute("INSERT OR REPLACE INTO chunk_vectors(knowledge_id,dim,model,created) VALUES(?,?,?,?)",
                         (cur.lastrowid, len(vec), "nomic-embed-text", now_iso()))
            added += 1
        conn.commit()
    finally:
        conn.close()
    return added
