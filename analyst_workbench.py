#!/usr/bin/env python3
"""
Analyst Workbench (Pro) — local platform for AUTHORIZED bug-bounty / pentest work.

  Agent        Claude autonomously runs recon -> map -> test -> verify using tools,
               web search, the knowledge base, and a scope-locked HTTP probe; records
               structured findings. Missions focus it. Gates enforced server-side.
  Manual       Run an allowlist of security tools, scope-locked to one authorized target.
  Probe        Scope-locked request sender + bounded fuzzer with a non-destructive
               detection-payload library ("different loads").
  Payloads     Curated, non-destructive detection payloads by vulnerability class.
  Findings     Structured findings that persist across runs; export MD/HTML report.
  Knowledge    SQLite FTS index of the bundled methodology/Burp/Kali/incidents/intel (RAG).

Run:  pip install -r requirements.txt   &&   python3 analyst_workbench.py   (http://127.0.0.1:2000)
Paste your Anthropic API key in the UI (memory only). AUTHORIZED USE ONLY.
"""
import json
import os
import re
import shutil
import sqlite3
import subprocess
import threading
import time
import urllib.request
import urllib.error
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get("WORKBENCH_PORT", "2000"))
RUN_TIMEOUT = int(os.environ.get("WORKBENCH_RUN_TIMEOUT", "600"))
MAX_LINES = int(os.environ.get("WORKBENCH_MAX_LINES", "4000"))
AGENT_MAX_STEPS = int(os.environ.get("WORKBENCH_AGENT_STEPS", "16"))
AGENT_TOOL_TIMEOUT = int(os.environ.get("WORKBENCH_AGENT_TOOL_TIMEOUT", "300"))
PROBE_MAX_PAYLOADS = int(os.environ.get("WORKBENCH_FUZZ_MAX", "40"))
FUZZ_DELAY = float(os.environ.get("WORKBENCH_FUZZ_DELAY", "0.35"))
DB_PATH = os.environ.get("WORKBENCH_DB", os.path.join(HERE, "workbench.db"))

STATE = {
    "target": "", "authorized": False, "intrusive": False,
    "api_key": os.environ.get("ANTHROPIC_API_KEY", ""),
    "model": os.environ.get("ANTHROPIC_MODEL", "claude-opus-5"),
}

# Persist the API key/model locally so it is remembered next time.
CONFIG_DIR = os.environ.get("WORKBENCH_CONFIG_DIR", os.path.join(os.path.expanduser("~"), ".analyst_workbench"))
CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")

def load_config():
    try:
        d = json.load(open(CONFIG_PATH, encoding="utf-8"))
        if d.get("api_key") and not STATE["api_key"]:
            STATE["api_key"] = d["api_key"]
        if d.get("model"):
            STATE["model"] = d["model"]
    except Exception:
        pass

def save_config():
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        try:
            os.chmod(CONFIG_DIR, 0o700)
        except Exception:
            pass
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump({"api_key": STATE["api_key"], "model": STATE["model"]}, f)
        try:
            os.chmod(CONFIG_PATH, 0o600)
        except Exception:
            pass
        return True
    except Exception:
        return False

def forget_config():
    try:
        os.remove(CONFIG_PATH)
    except Exception:
        pass

# ---------------------------------------------------------------- helpers
def host_of(t):
    t = (t or "").strip()
    if "://" not in t:
        t = "http://" + t
    return urlparse(t).hostname or ""

def url_of(t):
    t = (t or "").strip()
    return t if "://" in t else "http://" + t

def scope_ok(u):
    h = host_of(u)
    return bool(h) and h.lower() == host_of(STATE["target"]).lower()

# small built-in content-discovery wordlist (used if SecLists isn't installed)
_BUILTIN_WORDS = ["admin", "login", "register", "api", "api/v1", "user", "users", "account",
    "config", "backup", "backup.zip", ".git/config", ".env", "robots.txt", "sitemap.xml",
    "dashboard", "debug", "test", "dev", "staging", "upload", "uploads", "files", "images",
    "js", "css", "assets", "static", "graphql", "swagger", "openapi.json", "health", "status",
    "metrics", "actuator", "server-status", "phpinfo.php", "wp-login.php", "wp-admin", ".well-known"]

def wordlist_path():
    for p in ["/usr/share/seclists/Discovery/Web-Content/common.txt",
              "/usr/share/wordlists/dirb/common.txt"]:
        if os.path.exists(p):
            return p
    bp = os.path.join(HERE, ".builtin_wordlist.txt")
    if not os.path.exists(bp):
        try:
            open(bp, "w").write("\n".join(_BUILTIN_WORDS) + "\n")
        except Exception:
            pass
    return bp

# ---------------------------------------------------------------- tools (allowlist)
TOOLS = {
    # recon (passive)
    "subfinder": {"group": "Recon", "intrusive": False, "bin": "subfinder", "desc": "Passive subdomain enum",
                  "argv": lambda t: ["subfinder", "-d", host_of(t), "-silent"]},
    "assetfinder": {"group": "Recon", "intrusive": False, "bin": "assetfinder", "desc": "Subdomains from many sources",
                    "argv": lambda t: ["assetfinder", "--subs-only", host_of(t)]},
    "gau": {"group": "Recon", "intrusive": False, "bin": "gau", "desc": "Historic URLs (Wayback/CommonCrawl)",
            "argv": lambda t: ["gau", host_of(t)]},
    "waybackurls": {"group": "Recon", "intrusive": False, "bin": "waybackurls", "desc": "URLs from the Wayback Machine",
                    "argv": lambda t: ["waybackurls", host_of(t)]},
    "whatweb": {"group": "Recon", "intrusive": False, "bin": "whatweb", "desc": "Technology fingerprinting",
                "argv": lambda t: ["whatweb", "--color=never", url_of(t)]},
    "httpx": {"group": "Recon", "intrusive": False, "bin": "httpx", "desc": "Probe: status, title, tech",
              "argv": lambda t: ["httpx", "-u", url_of(t), "-sc", "-title", "-tech-detect", "-silent"]},
    "katana": {"group": "Recon", "intrusive": False, "bin": "katana", "desc": "Crawl endpoints (JS-aware)",
               "argv": lambda t: ["katana", "-u", url_of(t), "-jc", "-silent"]},
    # scanning / discovery (intrusive)
    "naabu": {"group": "Scan", "intrusive": True, "bin": "naabu", "desc": "Fast port discovery (top 100)",
              "argv": lambda t: ["naabu", "-host", host_of(t), "-top-ports", "100", "-silent"]},
    "nmap": {"group": "Scan", "intrusive": True, "bin": "nmap", "desc": "Service/version scan (top ports)",
             "argv": lambda t: ["nmap", "-sV", "-T3", "--top-ports", "1000", host_of(t)]},
    "nuclei": {"group": "Scan", "intrusive": True, "bin": "nuclei", "desc": "Templated vuln/misconfig scan",
               "argv": lambda t: ["nuclei", "-u", url_of(t), "-severity", "medium,high,critical", "-silent"]},
    "ffuf": {"group": "Scan", "intrusive": True, "bin": "ffuf", "desc": "Content discovery (dir/file fuzzing)",
             "argv": lambda t: ["ffuf", "-u", url_of(t).rstrip("/") + "/FUZZ", "-w", wordlist_path(),
                                 "-mc", "200,204,301,302,307,401,403", "-t", "20", "-s"]},
    "feroxbuster": {"group": "Scan", "intrusive": True, "bin": "feroxbuster", "desc": "Recursive content discovery",
                    "argv": lambda t: ["feroxbuster", "-u", url_of(t), "-w", wordlist_path(), "-q", "-k", "--silent"]},
    "nikto": {"group": "Scan", "intrusive": True, "bin": "nikto", "desc": "Classic web server scanner",
              "argv": lambda t: ["nikto", "-h", url_of(t), "-ask", "no"]},
    "wpscan": {"group": "Scan", "intrusive": True, "bin": "wpscan", "desc": "WordPress enum/vuln",
               "argv": lambda t: ["wpscan", "--url", url_of(t), "--no-banner", "--random-user-agent", "--enumerate", "vp"]},
    "arjun": {"group": "Scan", "intrusive": True, "bin": "arjun", "desc": "HTTP parameter discovery",
              "argv": lambda t: ["arjun", "-u", url_of(t)]},
    # web app testing (intrusive, non-destructive defaults)
    "sqlmap": {"group": "Injection", "intrusive": True, "bin": "sqlmap", "desc": "SQLi detection (non-destructive)",
               "argv": lambda t: ["sqlmap", "-u", url_of(t), "--batch", "--level=1", "--risk=1",
                                   "--technique=BEUST", "--crawl=1", "--flush-session"]},
    "dalfox": {"group": "Injection", "intrusive": True, "bin": "dalfox", "desc": "XSS discovery (benign markers)",
               "argv": lambda t: ["dalfox", "url", url_of(t), "--silence"]},
}

def tools_status():
    return [{"name": n, "group": s["group"], "intrusive": s["intrusive"], "desc": s["desc"],
             "installed": shutil.which(s["bin"]) is not None} for n, s in TOOLS.items()]

def run_tool_capture(name, timeout):
    spec = TOOLS.get(name)
    if not spec:
        return ("Unknown tool: %s" % name, True)
    if spec["intrusive"] and not STATE["intrusive"]:
        return ("Blocked: '%s' is intrusive; enable intrusive testing to run it." % name, True)
    if not shutil.which(spec["bin"]):
        return ("%s is not installed on this machine." % spec["bin"], True)
    argv = spec["argv"](STATE["target"])
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
        out = p.stdout or ""
        lines = out.splitlines()
        if len(lines) > MAX_LINES:
            out = "\n".join(lines[:MAX_LINES]) + "\n[...truncated %d lines...]" % (len(lines) - MAX_LINES)
        return ("$ " + " ".join(argv) + "\n" + out + "\n[exit %s]" % p.returncode, False)
    except subprocess.TimeoutExpired:
        return ("$ " + " ".join(argv) + "\n[timed out after %ds]" % timeout, True)
    except Exception as e:
        return ("failed to run: %s" % e, True)

def run_argv(argv, timeout):
    """Run an explicit argv (used for structured tool modes like nuclei -jsonl)."""
    if not shutil.which(argv[0]):
        return ("", True)
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
        return (p.stdout or "", False)
    except subprocess.TimeoutExpired:
        return ("[timed out]", True)
    except Exception as e:
        return (str(e), True)

def parse_nuclei_jsonl(out):
    """Parse `nuclei -jsonl` output into finding dicts."""
    findings = []
    for line in (out or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            o = json.loads(line)
        except Exception:
            continue
        info = o.get("info", {}) or {}
        findings.append({
            "title": info.get("name") or o.get("template-id") or "nuclei match",
            "vuln_class": (o.get("type") or "nuclei") + "/" + (o.get("template-id") or ""),
            "severity": (info.get("severity") or "info").lower(),
            "cvss": str((info.get("classification", {}) or {}).get("cvss-score", "") or ""),
            "location": o.get("matched-at") or o.get("host") or "",
            "evidence": ("nuclei %s — %s" % (o.get("template-id", ""), o.get("matched-at", "")))[:500],
            "remediation": (info.get("remediation") or "")[:500],
        })
    return findings

# ---------------------------------------------------------------- payload library (non-destructive detection)
PAYLOADS = {
    "sqli": ["'", "\"", "' OR '1'='1", "') OR ('1'='1", "' AND 1=1-- -", "' AND 1=2-- -",
             "' AND SLEEP(3)-- -", "'; SELECT pg_sleep(3)-- -", "1 AND 1=1", "1 AND 1=2"],
    "xss": ["<svg onload=alert(1)>", "\"><img src=x onerror=alert(1)>", "'\"><b>bbx</b>",
            "javascript:alert(1)", "<script>alert(1)</script>", "\"><svg/onload=alert(document.domain)>"],
    "ssti": ["{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "{{7*'7'}}", "${{7*7}}"],
    "lfi": ["../../../../etc/hostname", "..%2f..%2f..%2fetc%2fhostname", "/etc/hostname",
            "....//....//....//etc/hostname", "php://filter/convert.base64-encode/resource=index"],
    "ssrf": ["http://127.0.0.1/", "http://localhost:80/", "http://169.254.169.254/latest/meta-data/",
             "http://[::1]/", "http://0.0.0.0:80/"],
    "cmdi": [";id", "|id", "`id`", "$(id)", "%0aid", "& id"],
    "open_redirect": ["//evil.example", "https://evil.example", "/\\evil.example", "https:evil.example"],
    "crlf": ["%0d%0aSet-Cookie:bbtest=1", "%0d%0aX-BB-Test:1"],
    "path_traversal": ["../", "..%2f", "..\\", "%2e%2e%2f"],
}
PAYLOAD_NOTE = ("Non-destructive DETECTION payloads for authorized testing only. They prove a class exists "
                "(reflection, error, time delay, OOB) — they are not weaponized exploits. Confirm impact "
                "safely and report responsibly.")

# ---------------------------------------------------------------- scope-locked HTTP probe / fuzz
def http_probe(url, method="GET", headers=None, body=None, timeout=20):
    if not scope_ok(url):
        return {"error": "out of scope — the request host must equal the authorized target host."}
    data = body.encode() if isinstance(body, str) and body else None
    req = urllib.request.Request(url, data=data, method=(method or "GET").upper(),
                                 headers={"User-Agent": "AnalystWorkbench/authorized", **(headers or {})})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(300000)
            return {"status": r.status, "ms": int((time.time() - t0) * 1000), "len": len(raw),
                    "headers": {k: v for k, v in list(r.headers.items())[:20]},
                    "body": raw[:4000].decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        raw = e.read(300000)
        return {"status": e.code, "ms": int((time.time() - t0) * 1000), "len": len(raw),
                "headers": {k: v for k, v in list(e.headers.items())[:20]},
                "body": raw[:4000].decode("utf-8", "replace")}
    except Exception as e:
        return {"error": str(e), "ms": int((time.time() - t0) * 1000)}

def fuzz(template, cls, method, emit):
    if "FUZZ" not in template:
        emit("row", {"error": "template must contain the marker FUZZ"}); emit("done"); return
    if not scope_ok(template.replace("FUZZ", "x")):
        emit("row", {"error": "template host must equal the authorized target host"}); emit("done"); return
    base = http_probe(template.replace("FUZZ", "bbBASELINE"), method)
    emit("row", {"payload": "(baseline)", "status": base.get("status"), "len": base.get("len"), "ms": base.get("ms")})
    for p in PAYLOADS.get(cls, [])[:PROBE_MAX_PAYLOADS]:
        url = template.replace("FUZZ", urllib.parse.quote(p, safe=""))
        r = http_probe(url, method)
        emit("row", {"payload": p, "status": r.get("status"), "len": r.get("len"), "ms": r.get("ms"), "error": r.get("error")})
        time.sleep(FUZZ_DELAY)
    emit("done")

# ---------------------------------------------------------------- database (KB + memory)
_db_lock = threading.Lock()
_db = sqlite3.connect(DB_PATH, check_same_thread=False)
_db.row_factory = sqlite3.Row
_FTS = True
try:
    _db.execute("CREATE VIRTUAL TABLE IF NOT EXISTS kb USING fts5(source, title, body)")
except sqlite3.OperationalError:
    _FTS = False
    _db.execute("CREATE TABLE IF NOT EXISTS kb (source TEXT, title TEXT, body TEXT)")
_db.execute("""CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, target TEXT, title TEXT, vuln_class TEXT,
    severity TEXT, cvss TEXT, location TEXT, evidence TEXT, remediation TEXT, status TEXT)""")
_db.commit()

def _chunk_md(text):
    chunks, title, buf = [], None, []
    for line in text.splitlines():
        if re.match(r"^#{1,3}\s+", line):
            if buf and title:
                chunks.append((title, "\n".join(buf).strip()[:2000]))
            title = re.sub(r"^#{1,3}\s+", "", line).strip()
            buf = []
        else:
            buf.append(line)
    if buf and title:
        chunks.append((title, "\n".join(buf).strip()[:2000]))
    return [(t, b) for t, b in chunks if b]

def build_kb():
    with _db_lock:
        _db.execute("DELETE FROM kb")
        n = 0
        for root in [os.path.join(HERE, ".claude", "skills"), os.path.join(HERE, "knowledge")]:
            for dp, _, files in os.walk(root):
                for f in files:
                    if not f.lower().endswith((".md", ".markdown", ".txt", ".rst")):
                        continue
                    fp = os.path.join(dp, f)
                    try:
                        if os.path.getsize(fp) > 2_000_000:   # skip pathologically large single files
                            continue
                    except Exception:
                        pass
                    rel = os.path.relpath(fp, HERE)
                    try:
                        text = open(fp, encoding="utf-8", errors="ignore").read()
                        chunks = _chunk_md(text)
                        if not chunks:  # plain text with no headings -> chunk by size
                            chunks = [(os.path.basename(fp), text[i:i + 1800]) for i in range(0, min(len(text), 60000), 1800)]
                        for title, body in chunks:
                            _db.execute("INSERT INTO kb (source,title,body) VALUES (?,?,?)", (rel, title, body)); n += 1
                    except Exception:
                        pass
        ij = os.path.join(HERE, "threat-intel", "intel.json")
        if os.path.exists(ij):
            try:
                for e in json.load(open(ij, encoding="utf-8")).get("entries", []):
                    body = (e.get("summary", "") + "\n" + e.get("takeaway", "") + "\nSource: " + e.get("url", ""))[:2000]
                    _db.execute("INSERT INTO kb (source,title,body) VALUES (?,?,?)",
                                ("threat-intel/" + e.get("class", ""), e.get("title", ""), body)); n += 1
            except Exception:
                pass
        _db.commit()
        return n

def kb_search(q, k=6):
    terms = re.findall(r"[A-Za-z0-9]{2,}", q or "")
    if not terms:
        return []
    with _db_lock:
        try:
            if _FTS:
                rows = _db.execute("SELECT source,title,body FROM kb WHERE kb MATCH ? ORDER BY rank LIMIT ?",
                                   (" OR ".join(terms), k)).fetchall()
            else:
                like = "%" + terms[0] + "%"
                rows = _db.execute("SELECT source,title,body FROM kb WHERE title LIKE ? OR body LIKE ? LIMIT ?",
                                   (like, like, k)).fetchall()
        except sqlite3.OperationalError:
            rows = []
    return [{"source": r["source"], "title": r["title"], "body": r["body"]} for r in rows]

def kb_context(q, k=6):
    hits = kb_search(q, k)
    if not hits:
        return ""
    return "\n\nRelevant knowledge-base excerpts (cite the source path when used):\n" + "\n".join(
        "[%s] %s\n%s" % (h["source"], h["title"], h["body"][:700]) for h in hits)

def add_finding(d):
    with _db_lock:
        cur = _db.execute(
            "INSERT INTO findings (ts,target,title,vuln_class,severity,cvss,location,evidence,remediation,status) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (time.strftime("%Y-%m-%d %H:%M"), STATE["target"], d.get("title", ""), d.get("vuln_class", ""),
             d.get("severity", "info"), d.get("cvss", ""), d.get("location", ""), d.get("evidence", ""),
             d.get("remediation", ""), d.get("status", "open")))
        _db.commit()
        return cur.lastrowid

def add_finding_dedup(d):
    """Insert a finding unless one with the same title+location already exists for this target."""
    with _db_lock:
        exists = _db.execute(
            "SELECT 1 FROM findings WHERE target=? AND title=? AND IFNULL(location,'')=? LIMIT 1",
            (STATE["target"], d.get("title", ""), d.get("location", "") or "")).fetchone()
        if exists:
            return None
    return add_finding(d)

def update_finding(fid, fields):
    cols = [c for c in ("severity", "cvss", "status", "remediation") if c in fields]
    if not cols:
        return
    with _db_lock:
        _db.execute("UPDATE findings SET %s WHERE id=?" % ",".join(c + "=?" for c in cols),
                    [fields[c] for c in cols] + [fid])
        _db.commit()

def list_findings():
    with _db_lock:
        return [dict(r) for r in _db.execute("SELECT * FROM findings ORDER BY id DESC").fetchall()]

def delete_finding(fid):
    with _db_lock:
        _db.execute("DELETE FROM findings WHERE id=?", (fid,)); _db.commit()

# ---------------------------------------------------------------- Claude / agent
SYS_ANALYST = (
    "You are a senior cybersecurity analyst on an AUTHORIZED bug-bounty / pentest engagement. Interpret "
    "tool output: identify likely findings and their class (OWASP Top 10 / API Top 10), rate severity, flag "
    "false positives, and recommend the next non-destructive steps and tool/Burp workflow. Cite KB sources "
    "by path. Keep PoCs minimal and non-destructive; never suggest DoS, out-of-scope testing, or accessing "
    "real user data beyond a minimal proof.")

SYS_AGENT = (
    "You are an autonomous senior bug-bounty hunter on an AUTHORIZED engagement against the target below. "
    "Work in phases: recon -> attack-surface mapping -> systematic testing by vulnerability class -> "
    "verification. Use run_tool (allowlisted tools, always against the authorized target), http_probe (send a "
    "crafted request to the authorized host to test a payload), kb_search (methodology/knowledge base), "
    "web_search (current techniques/CVEs), and record_finding for each confirmed or strongly-suspected issue. "
    "Non-destructive only; stay strictly in scope; if an intrusive tool is blocked, adapt. Summarize and stop "
    "when you have made solid progress or need operator input.")

MISSIONS = {
    "full": "Run a full assessment: recon, map the attack surface, then test the highest-impact vulnerability classes. Record findings.",
    "recon": "Do deep recon and attack-surface mapping only: enumerate subdomains/hosts, endpoints, parameters, and technologies. Summarize the surface and where to test next.",
    "auth": "Focus on authentication, session, and access-control (IDOR/BOLA) on the login/registration/account flows. Record findings.",
    "injection": "Focus on injection and input-handling: SQLi, XSS, SSTI, command injection, SSRF. Use http_probe with detection payloads to confirm non-destructively. Record findings.",
    "api": "Focus on the API/GraphQL surface: BOLA/BFLA, mass assignment, excessive data exposure, introspection. Record findings.",
}

def get_client():
    import anthropic
    return anthropic.Anthropic(api_key=STATE["api_key"])

def analyze(context):
    user = ("Target: %s\n%s\n\nTool output to analyze:\n\n%s" %
            (STATE["target"] or "(unset)", kb_context(context), context))[:200000]
    resp = get_client().messages.create(
        model=STATE["model"], max_tokens=8000, system=SYS_ANALYST,
        thinking={"type": "adaptive"}, messages=[{"role": "user", "content": user}])
    return "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")

AGENT_TOOLS = [
    {"name": "run_tool", "description": "Run one allowlisted security tool against the authorized target.",
     "input_schema": {"type": "object", "properties": {"tool": {"type": "string", "enum": list(TOOLS.keys())}},
                      "required": ["tool"]}},
    {"name": "http_probe", "description": "Send one HTTP request to the AUTHORIZED target host to test a payload or endpoint. Host must equal the authorized target.",
     "input_schema": {"type": "object", "properties": {
         "url": {"type": "string"}, "method": {"type": "string", "enum": ["GET", "POST", "PUT", "DELETE", "OPTIONS"]},
         "body": {"type": "string"}}, "required": ["url"]}},
    {"name": "kb_search", "description": "Search the local methodology/knowledge base.",
     "input_schema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    {"name": "record_finding", "description": "Record a structured security finding.",
     "input_schema": {"type": "object", "properties": {
         "title": {"type": "string"}, "vuln_class": {"type": "string"},
         "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
         "cvss": {"type": "string"}, "location": {"type": "string"}, "evidence": {"type": "string"},
         "remediation": {"type": "string"}}, "required": ["title", "vuln_class", "severity"]}},
]
WEB_SEARCH_TOOL = {"type": "web_search_20260209", "name": "web_search", "max_uses": 6}

def agent_dispatch(name, inp, emit):
    if name == "run_tool":
        emit("tool", {"name": "run_tool", "arg": inp.get("tool")})
        out, err = run_tool_capture(inp.get("tool"), AGENT_TOOL_TIMEOUT)
        emit("result", out[:1500]); return out[:8000], err
    if name == "http_probe":
        u = inp.get("url", "")
        emit("tool", {"name": "http_probe", "arg": (inp.get("method", "GET") + " " + u)[:120]})
        if not STATE["intrusive"]:
            emit("result", "blocked: enable intrusive testing to send probes"); return "blocked: intrusive testing disabled", True
        r = http_probe(u, inp.get("method", "GET"), None, inp.get("body"))
        summ = json.dumps({k: r.get(k) for k in ("status", "len", "ms", "error")})
        emit("result", summ + " " + (r.get("body", "")[:200] if not r.get("error") else ""))
        return json.dumps(r)[:8000], bool(r.get("error"))
    if name == "kb_search":
        emit("tool", {"name": "kb_search", "arg": inp.get("query")})
        hits = kb_search(inp.get("query", ""))
        txt = "\n\n".join("[%s] %s\n%s" % (h["source"], h["title"], h["body"][:500]) for h in hits) or "no results"
        emit("result", txt[:1000]); return txt[:6000], False
    if name == "record_finding":
        fid = add_finding(inp); emit("finding", {"id": fid, **inp}); return "recorded finding #%d" % fid, False
    return "unknown tool", True

def agent_run(goal, emit):
    try:
        client = get_client()
    except Exception as e:
        emit("error", "Anthropic SDK not available: %s (pip install anthropic)" % e); return
    system = SYS_AGENT + "\n\nAuthorized target: " + STATE["target"] + (
        "\nIntrusive testing: %s" % ("ENABLED" if STATE["intrusive"] else "DISABLED (passive tools + read-only probes only)")
    ) + kb_context(goal)
    tools = AGENT_TOOLS + [WEB_SEARCH_TOOL]
    messages = [{"role": "user", "content": goal}]
    restarts = 0
    for _ in range(AGENT_MAX_STEPS):
        try:
            resp = client.messages.create(model=STATE["model"], max_tokens=8000, system=system,
                                          thinking={"type": "adaptive"}, tools=tools, messages=messages)
        except Exception as e:
            emit("error", "Claude error: %s" % e); return
        for b in resp.content:
            if getattr(b, "type", "") == "text" and b.text.strip():
                emit("text", b.text)
        if resp.stop_reason == "end_turn":
            emit("done", "agent finished"); return
        if resp.stop_reason == "pause_turn":
            restarts += 1
            if restarts > 6:
                emit("done", "stopped (pause limit)"); return
            messages.append({"role": "assistant", "content": resp.content}); continue
        tool_uses = [b for b in resp.content if getattr(b, "type", "") == "tool_use"]
        if not tool_uses:
            emit("done", "no further actions (%s)" % resp.stop_reason); return
        messages.append({"role": "assistant", "content": resp.content})
        results = []
        for tu in tool_uses:
            out, err = agent_dispatch(tu.name, tu.input, emit)
            r = {"type": "tool_result", "tool_use_id": tu.id, "content": out}
            if err:
                r["is_error"] = True
            results.append(r)
        messages.append({"role": "user", "content": results})
    emit("done", "step cap reached (%d)" % AGENT_MAX_STEPS)

# ---------------------------------------------------------------- one-click full sweep
def _extract_json(raw):
    try:
        return json.loads(raw)
    except Exception:
        pass
    i, j = raw.find("{"), raw.rfind("}")
    if i >= 0 and j > i:
        try:
            return json.loads(raw[i:j + 1])
        except Exception:
            return None
    return None

def analyze_and_record(text, emit):
    prompt = (
        "Target: %s\n%s\n\nCombined output from a full automated sweep of the AUTHORIZED target:\n\n%s\n\n"
        "You are a senior bug-bounty hunter. Analyze everything above and return ONLY a JSON object with two keys:\n"
        '{"summary": "<markdown: attack-surface overview; WHERE TO PROCEED next, prioritized; any weak points, '
        'information leaks, exposed data/files, or databases observed; and the specific tool/Burp workflow for each next step>", '
        '"findings": [{"title","vuln_class","severity","cvss","location","evidence","remediation"}]}\n'
        "Only include findings actually supported by the output. Keep everything non-destructive and authorized; "
        "recommend confirmation steps, not exploitation that harms the target or its users."
    ) % (STATE["target"], kb_context(text[:2000]), text)
    resp = get_client().messages.create(
        model=STATE["model"], max_tokens=8000, system=SYS_ANALYST,
        thinking={"type": "adaptive"}, messages=[{"role": "user", "content": prompt}])
    raw = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
    obj = _extract_json(raw)
    if obj:
        for f in obj.get("findings", []):
            try:
                fid = add_finding(f)
                emit("finding", {"id": fid, **f})
            except Exception:
                pass
        return obj.get("summary", raw)
    return raw

def verify_findings(emit):
    """One bounded Claude pass over recorded findings: set CVSS/severity, flag likely
    false positives (status), and keep it deduped. Non-destructive; only annotates."""
    fs = [f for f in list_findings() if f.get("target") == STATE["target"]][:40]
    if not fs:
        return
    emit("line", "== verifying / scoring %d findings ==" % len(fs))
    slim = [{"id": f["id"], "title": f["title"], "vuln_class": f["vuln_class"],
             "severity": f["severity"], "location": f["location"], "evidence": (f["evidence"] or "")[:300]} for f in fs]
    prompt = ("You are triaging findings from an authorized scan of %s. For each, judge if it is likely real "
              "(vs a false positive/informational), assign CVSS 3.1 (0-10) and a severity "
              "(critical/high/medium/low/info). Return ONLY JSON: "
              '{"updates":[{"id":<int>,"severity":"..","cvss":"..","status":"verified|needs-review|false-positive"}]}\n\n'
              "Findings:\n%s") % (STATE["target"], json.dumps(slim))
    try:
        resp = get_client().messages.create(model=STATE["model"], max_tokens=4000, system=SYS_ANALYST,
                                            thinking={"type": "adaptive"}, messages=[{"role": "user", "content": prompt}])
        raw = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
        obj = _extract_json(raw) or {}
        for u in obj.get("updates", []):
            try:
                update_finding(int(u["id"]), {k: u[k] for k in ("severity", "cvss", "status") if k in u})
            except Exception:
                pass
        emit("line", "scored %d findings" % len(obj.get("updates", [])))
    except Exception as e:
        emit("line", "verify skipped: %s" % e)

def sweep(emit):
    """AUTO pipeline: recon -> structured nuclei scan -> other tools -> Claude analysis -> verify/score."""
    combined = []
    emit("line", "== Recon (chaining) ==")
    for name in ("subfinder", "assetfinder", "whatweb", "httpx", "katana", "gau", "waybackurls"):
        spec = TOOLS.get(name)
        if not spec or not shutil.which(spec["bin"]):
            emit("line", "  · skip %s (not installed)" % name); continue
        if spec["intrusive"] and not STATE["intrusive"]:
            emit("line", "  · skip %s (enable intrusive)" % name); continue
        emit("tool", name)
        out, _ = run_tool_capture(name, AGENT_TOOL_TIMEOUT)
        emit("line", out[:900]); combined.append("### %s\n%s" % (name, out[:5000]))

    emit("line", "== Vulnerability scan ==")
    if STATE["intrusive"] and shutil.which("nuclei"):
        emit("tool", "nuclei (structured)")
        out, _ = run_argv(["nuclei", "-u", url_of(STATE["target"]), "-jsonl",
                           "-severity", "info,low,medium,high,critical", "-silent"], RUN_TIMEOUT)
        fnd = parse_nuclei_jsonl(out)
        emit("line", "nuclei: %d results" % len(fnd))
        for f in fnd:
            if add_finding_dedup(f):
                emit("finding", f)
        combined.append("### nuclei\n" + out[:6000])
    elif not STATE["intrusive"]:
        emit("line", "  · nuclei needs intrusive testing enabled")

    for name in ("naabu", "nmap", "nikto", "wpscan", "arjun", "ffuf", "feroxbuster", "sqlmap", "dalfox"):
        spec = TOOLS.get(name)
        if not spec or not shutil.which(spec["bin"]):
            continue
        if spec["intrusive"] and not STATE["intrusive"]:
            continue
        emit("tool", name)
        out, _ = run_tool_capture(name, AGENT_TOOL_TIMEOUT)
        emit("line", out[:900]); combined.append("### %s\n%s" % (name, out[:5000]))

    if not combined:
        emit("line", "No tools available. Run install_tools.sh and enable intrusive testing.")
    emit("line", "== Claude analysis ==")
    summary = ""
    try:
        summary = analyze_and_record("\n\n".join(combined)[:150000] or "(no tool output)", emit)
    except Exception as e:
        emit("error", "analysis failed: %s" % e)
    try:
        verify_findings(emit)
    except Exception as e:
        emit("error", "verify failed: %s" % e)
    emit("summary", summary)
    emit("done", "auto pipeline complete — see Findings + report")

# ---------------------------------------------------------------- reports
def report_md():
    fs = list_findings()
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    fs.sort(key=lambda f: order.get(f["severity"], 5))
    L = ["# Security assessment — %s" % (STATE["target"] or "(target)"),
         "_Generated %s · %d findings · authorized testing, non-destructive PoCs_\n" % (time.strftime("%Y-%m-%d"), len(fs))]
    if not fs:
        L.append("_No findings recorded yet._")
    for i, f in enumerate(fs, 1):
        L.append("## %d. %s  [%s]" % (i, f["title"], (f["severity"] or "").upper()))
        meta = [x for x in ["Class: " + (f["vuln_class"] or "?"),
                            ("CVSS: " + f["cvss"]) if f["cvss"] else "",
                            ("Location: " + f["location"]) if f["location"] else "",
                            "Logged: " + (f["ts"] or "")] if x]
        L.append("- " + "  |  ".join(meta))
        if f["evidence"]:
            L.append("\n**Evidence / steps**\n\n```\n%s\n```" % f["evidence"])
        if f["remediation"]:
            L.append("\n**Remediation:** %s" % f["remediation"])
        L.append("")
    return "\n".join(L)

def report_html():
    import html
    return ("<!doctype html><meta charset=utf-8><title>Report</title>"
            "<body style='font:14px system-ui;max-width:820px;margin:40px auto;padding:0 16px'>"
            "<pre style='white-space:pre-wrap'>%s</pre></body>" % html.escape(report_md()))

# ---------------------------------------------------------------- HTTP server
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, ctype, data, extra=None):
        if isinstance(data, str):
            data = data.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, obj, code=200):
        self._send(code, "application/json", json.dumps(obj))

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def _kb_count(self):
        with _db_lock:
            try:
                return _db.execute("SELECT count(*) c FROM kb").fetchone()["c"]
            except Exception:
                return 0

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/" or path.startswith("/index"):
            self._send(200, "text/html; charset=utf-8", PAGE)
        elif path == "/api/status":
            self._json({"target": STATE["target"], "authorized": STATE["authorized"], "intrusive": STATE["intrusive"],
                        "model": STATE["model"], "claude_key": bool(STATE["api_key"]), "tools": tools_status(),
                        "kb_count": self._kb_count(), "missions": list(MISSIONS.keys()),
                        "remembered": os.path.exists(CONFIG_PATH)})
        elif path == "/api/findings":
            self._json({"findings": list_findings()})
        elif path == "/api/payloads":
            self._json({"payloads": PAYLOADS, "note": PAYLOAD_NOTE})
        elif path == "/api/kb/search":
            self._json({"results": kb_search(parse_qs(urlparse(self.path).query).get("q", [""])[0], 12)})
        elif path == "/api/report":
            fmt = parse_qs(urlparse(self.path).query).get("fmt", ["md"])[0]
            if fmt == "html":
                self._send(200, "text/html; charset=utf-8", report_html(), {"Content-Disposition": "attachment; filename=report.html"})
            else:
                self._send(200, "text/markdown; charset=utf-8", report_md(), {"Content-Disposition": "attachment; filename=report.md"})
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/key":
            d = self._body(); STATE["api_key"] = (d.get("key") or "").strip()
            if d.get("model"):
                STATE["model"] = d["model"].strip()
            remembered = False
            if d.get("remember", True) and STATE["api_key"]:
                remembered = save_config()
            elif not d.get("remember", True):
                forget_config()
            self._json({"ok": True, "claude_key": bool(STATE["api_key"]), "model": STATE["model"], "remembered": remembered})
        elif path == "/api/authorize":
            d = self._body(); target = (d.get("target") or "").strip()
            if not target or not d.get("confirm"):
                STATE.update(target="", authorized=False, intrusive=False)
                return self._json({"ok": False, "error": "Target and authorization confirmation are both required."}, 400)
            if not host_of(target):
                return self._json({"ok": False, "error": "Could not parse a hostname from that target."}, 400)
            STATE.update(target=target, authorized=True, intrusive=bool(d.get("intrusive")))
            self._json({"ok": True, "target": target, "intrusive": STATE["intrusive"]})
        elif path == "/api/deauthorize":
            STATE.update(target="", authorized=False, intrusive=False); self._json({"ok": True})
        elif path == "/api/kb/rebuild":
            self._json({"ok": True, "count": build_kb()})
        elif path == "/api/finding/delete":
            delete_finding(int(self._body().get("id", 0))); self._json({"ok": True})
        elif path == "/api/probe":
            self._probe()
        elif path == "/api/run":
            self._run_stream()
        elif path == "/api/fuzz":
            self._fuzz_stream()
        elif path == "/api/analyze":
            self._analyze()
        elif path == "/api/agent":
            self._agent_stream()
        elif path == "/api/sweep":
            self._sweep_stream()
        else:
            self._json({"error": "not found"}, 404)

    def _probe(self):
        if not STATE["authorized"]:
            return self._json({"error": "Authorize a target first."}, 403)
        d = self._body()
        r = http_probe(d.get("url", ""), d.get("method", "GET"), d.get("headers"), d.get("body"))
        self._json(r)

    def _sse_open(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()

    def _emit(self, typ, data=""):
        try:
            self.wfile.write(("data: " + json.dumps({"type": typ, "data": data}) + "\n\n").encode()); self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            raise

    def _run_stream(self):
        d = self._body(); name = d.get("tool"); spec = TOOLS.get(name)
        if not STATE["authorized"]:
            return self._json({"error": "Authorize a target first."}, 403)
        if not spec:
            return self._json({"error": "Unknown tool."}, 400)
        if spec["intrusive"] and not STATE["intrusive"]:
            return self._json({"error": "Intrusive tool; enable intrusive testing to run it."}, 403)
        if not shutil.which(spec["bin"]):
            return self._json({"error": spec["bin"] + " is not installed."}, 400)
        argv = spec["argv"](STATE["target"]); self._sse_open()
        try:
            self._emit("line", "$ " + " ".join(argv))
            try:
                proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
            except Exception as e:
                self._emit("line", "[error] " + str(e)); return
            timed = {"v": False}
            timer = threading.Timer(RUN_TIMEOUT, lambda: (timed.update(v=True), proc.kill()))
            timer.start(); n = 0
            try:
                for line in iter(proc.stdout.readline, ""):
                    n += 1
                    if n > MAX_LINES:
                        self._emit("line", "[truncated at %d lines]" % MAX_LINES); proc.kill(); break
                    self._emit("line", line.rstrip("\n"))
            finally:
                timer.cancel(); proc.wait()
            if timed["v"]:
                self._emit("line", "[timed out]")
            self._emit("line", "[exit %s]" % proc.returncode)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _fuzz_stream(self):
        d = self._body()
        if not STATE["authorized"]:
            return self._json({"error": "Authorize a target first."}, 403)
        if not STATE["intrusive"]:
            return self._json({"error": "Fuzzing is intrusive; enable intrusive testing."}, 403)
        self._sse_open()
        try:
            fuzz(d.get("template", ""), d.get("cls", "sqli"), d.get("method", "GET"), self._emit)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _sweep_stream(self):
        if not STATE["authorized"]:
            return self._json({"error": "Authorize a target first."}, 403)
        if not STATE["api_key"]:
            return self._json({"error": "No Anthropic API key set (paste it in the Claude box)."}, 400)
        self._sse_open()
        try:
            sweep(self._emit)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            try:
                self._emit("error", str(e))
            except Exception:
                pass

    def _analyze(self):
        d = self._body(); ctx = (d.get("context") or "").strip()
        if not ctx:
            return self._json({"error": "Nothing to analyze — run a tool first."}, 400)
        if not STATE["api_key"]:
            return self._json({"error": "No Anthropic API key set (paste it in the Claude box)."}, 400)
        try:
            self._json({"ok": True, "analysis": analyze(ctx[:120000]), "model": STATE["model"]})
        except Exception as e:
            self._json({"error": "Analyze failed: %s" % e}, 500)

    def _agent_stream(self):
        d = self._body(); goal = (d.get("goal") or "").strip()
        mission = d.get("mission")
        if not STATE["authorized"]:
            return self._json({"error": "Authorize a target first."}, 403)
        if not STATE["api_key"]:
            return self._json({"error": "No Anthropic API key set (paste it in the Claude box)."}, 400)
        if mission in MISSIONS and not goal:
            goal = MISSIONS[mission]
        if not goal:
            goal = MISSIONS["full"]
        self._sse_open()
        try:
            agent_run(goal, self._emit)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:
            try:
                self._emit("error", str(e))
            except Exception:
                pass


PAGE = r"""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1"><title>Analyst Workbench</title>
<style>
:root{--bg:#0b0f14;--surface:#131a22;--surface2:#1a222c;--ink:#e8eef4;--muted:#8b98a8;--line:#233040;--accent:#22b8cf;--accent-ink:#04222a;--ok:#5ecb90;--warn:#f0a35e;--crit:#f0796b;--mono:"IBM Plex Mono",ui-monospace,Menlo,monospace;--sans:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color-scheme:dark}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font-family:var(--sans);font-size:14px;line-height:1.5}
a{color:var(--accent)}.wrap{max-width:1180px;margin:0 auto;padding:16px}
header{display:flex;align-items:center;gap:10px;flex-wrap:wrap;border-bottom:1px solid var(--line);padding-bottom:12px}
header h1{font-size:16px;margin:0;letter-spacing:.2px}.spacer{flex:1}
.pill{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.4px;padding:4px 9px;border-radius:999px;border:1px solid var(--line);color:var(--muted)}
.pill.ok{color:var(--ok);border-color:var(--ok)}.pill.warn{color:var(--warn);border-color:var(--warn)}
.bar{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:13px;margin-top:12px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
input[type=text],input[type=password],textarea,select{flex:1;min-width:150px;font-family:var(--mono);font-size:13px;background:var(--bg);border:1px solid var(--line);color:var(--ink);border-radius:9px;padding:9px 11px}
textarea{width:100%;min-height:56px;resize:vertical}select{font-family:var(--sans)}
input:focus,textarea:focus,select:focus{outline:2px solid var(--accent);border-color:var(--accent)}
label.cb{display:flex;gap:7px;align-items:center;font-size:13px}label.cb input{width:16px;height:16px;accent-color:var(--accent)}
button{font-family:inherit;cursor:pointer}
.btn{background:var(--accent);color:var(--accent-ink);border:none;border-radius:9px;padding:9px 14px;font-weight:600;font-size:13px}
.btn.ghost{background:transparent;color:var(--ink);border:1px solid var(--line)}.btn.ghost:hover{border-color:var(--accent)}
.btn.sm{padding:6px 10px;font-size:12px}.btn:disabled{opacity:.45;cursor:not-allowed}
.status{font-size:12.5px;color:var(--muted);margin-top:8px}.status b{color:var(--ok)}
.tabs{display:flex;gap:5px;margin-top:16px;flex-wrap:wrap}
.tab{background:var(--surface);border:1px solid var(--line);border-bottom:none;border-radius:9px 9px 0 0;padding:9px 14px;color:var(--muted);font-weight:600;font-size:13px}
.tab.on{color:var(--ink);border-color:var(--accent);background:var(--surface2)}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:0 12px 12px 12px;padding:14px}
.cols{display:grid;grid-template-columns:280px 1fr;gap:14px}
.grp{font-size:11px;font-weight:700;letter-spacing:.5px;color:var(--muted);margin:12px 0 6px}
.tool{margin:5px 0}.tool button{width:100%;text-align:left;background:var(--surface2);border:1px solid var(--line);color:var(--ink);border-radius:8px;padding:8px 10px;font-size:12.5px}
.tool button:hover:not(:disabled){border-color:var(--accent)}.tool .d{font-size:11px;color:var(--muted);display:block;margin-top:2px}
.tag{font-size:9.5px;font-weight:700;text-transform:uppercase;padding:1px 6px;border-radius:999px;border:1px solid var(--line);color:var(--muted)}
.tag.i{color:var(--warn);border-color:var(--warn)}.tag.m{color:var(--crit);border-color:var(--crit)}
.con{background:#05080c;border:1px solid var(--line);border-radius:10px;padding:12px;font-family:var(--mono);font-size:12px;white-space:pre-wrap;word-break:break-word;height:46vh;overflow:auto;color:#cfe6ea}
.con .cmd{color:var(--accent)}.con .meta{color:var(--muted)}.con .t{color:#e8eef4;margin:6px 0}.con .tool{color:var(--warn)}.con .find{color:var(--ok)}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;align-items:center}
.mission{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0}
.analysis{background:var(--surface2);border:1px solid var(--line);border-radius:10px;padding:12px;margin-top:10px;white-space:pre-wrap;font-size:13px}
table{width:100%;border-collapse:collapse;font-size:12.5px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
.sev{font-weight:700}.sev.critical{color:var(--crit)}.sev.high{color:var(--warn)}.sev.medium{color:#e6c766}.sev.low{color:#7fb0f2}
.note{font-size:12px;color:var(--muted);background:var(--surface2);border:1px dashed var(--line);border-radius:9px;padding:10px;margin-top:12px}.note b{color:var(--warn)}
.kbhit,.plgroup{border:1px solid var(--line);border-radius:9px;padding:9px;margin-top:8px}.kbhit .s{font-size:11px;color:var(--muted)}
.pl{font-family:var(--mono);font-size:12px;background:var(--surface2);border:1px solid var(--line);border-radius:7px;padding:5px 8px;margin:4px 4px 0 0;display:inline-block}
@media(max-width:820px){.cols{grid-template-columns:1fr}}
</style></head><body><div class=wrap>
<header><h1>🛡️ Analyst Workbench <span style="color:var(--muted);font-weight:400">Pro</span></h1>
<span class=spacer></span><span class="pill warn">Authorized use only</span><span class=pill id=kb-pill>KB —</span><span class=pill id=key-pill>Claude —</span></header>

<div class=bar><div class=row>
  <input type=password id=apikey placeholder="Anthropic API key (sk-ant-…) — memory only" autocomplete=off>
  <input type=text id=model placeholder=model style="max-width:160px;flex:0 0 auto">
  <button class=btn id=key-btn>Save key</button>
  <label class=cb style="flex:0 0 auto"><input type=checkbox id=remember checked> remember</label>
</div><div class=status>Key: <a href="https://console.anthropic.com/settings/keys" target=_blank rel=noopener>console.anthropic.com/settings/keys</a> · with "remember" on it is saved to ~/.analyst_workbench/config.json (chmod 600) so it loads next time.</div></div>

<div class=bar><div class=row>
  <input type=text id=target placeholder="https://app.example.com — a target you are authorized to test" autocomplete=off spellcheck=false>
  <button class=btn id=auth-btn>Authorize</button><button class="btn ghost" id=deauth-btn hidden>Change</button>
</div>
<div class=row style="margin-top:10px"><label class=cb><input type=checkbox id=confirm> I own this target or it is explicitly in an authorized scope, and I will follow the rules of engagement.</label></div>
<div class=row style="margin-top:6px"><label class=cb><input type=checkbox id=intrusive> Enable intrusive tools &amp; active probing (nuclei, nmap, sqlmap, fuzzing…).</label></div>
<div class=status id=status>Enter a target and confirm authorization to begin.</div></div>

<div class=tabs id=tabs></div><div id=view></div>
</div>
<script>
var S={authorized:false,running:false,tab:'agent',status:{}};
function $(s,r){return (r||document).querySelector(s)}
function el(t,c,h){var e=document.createElement(t);if(c)e.className=c;if(h!=null)e.innerHTML=h;return e}
function esc(s){return String(s==null?'':s).replace(/[&<>]/g,function(m){return{'&':'&amp;','<':'&lt;','>':'&gt;'}[m]})}
var TABS=[['agent','Agent'],['manual','Tools'],['probe','Probe & Fuzz'],['payloads','Payloads'],['findings','Findings'],['kb','Knowledge']];
function renderTabs(){var t=$('#tabs');t.innerHTML='';TABS.forEach(function(x){var b=el('button','tab'+(S.tab===x[0]?' on':''),x[1]);b.onclick=function(){S.tab=x[0];renderTabs();renderView()};t.appendChild(b)})}
function loadStatus(cb){fetch('/api/status').then(function(r){return r.json()}).then(function(d){S.status=d;S.authorized=d.authorized;
  var kp=$('#key-pill');kp.textContent='Claude '+(d.claude_key?'key set':'no key');kp.className='pill '+(d.claude_key?'ok':'warn');
  $('#kb-pill').textContent='KB '+d.kb_count;if(!$('#model').value)$('#model').value=d.model||'claude-opus-5';
  if(d.authorized){$('#status').innerHTML='Authorized: <b>'+esc(d.target)+'</b>'+(d.intrusive?' · intrusive':' · passive');
    $('#target').value=d.target;$('#target').disabled=true;$('#confirm').checked=true;$('#confirm').disabled=true;$('#intrusive').checked=d.intrusive;$('#intrusive').disabled=true;$('#auth-btn').hidden=true;$('#deauth-btn').hidden=false;
  }else{$('#target').disabled=false;$('#confirm').disabled=false;$('#intrusive').disabled=false;$('#auth-btn').hidden=false;$('#deauth-btn').hidden=true}
  if(cb)cb()})}
function view(){return $('#view')}
function renderView(){var v=view();v.innerHTML='';({agent:aView,manual:mView,probe:pView,payloads:plView,findings:fView,kb:kView}[S.tab])(v)}

function aView(v){var p=el('div','panel');
  p.appendChild(el('div','grp','AUTO — PUT THE URL, RUN EVERYTHING'));
  var sw=el('div','actions');var sb=el('button','btn','▶ Auto: run the full pipeline');sb.id='sweep-btn';sb.onclick=runSweep;sw.appendChild(sb);p.appendChild(sw);
  p.appendChild(el('div','status','Once a target is authorized, this chains recon → live-host probe → structured nuclei scan (auto-recorded as findings) → the rest of the toolset → Claude analysis (where to proceed, weak points, leaks, exposed data/databases) → verify & CVSS-score each finding. Comprehensive but non-destructive, rate-limited, scope-locked. Enable "intrusive" for scan/injection tools.'));
  var sres=el('div','analysis');sres.id='sweep-summary';sres.hidden=true;p.appendChild(sres);
  p.appendChild(el('div','grp','AUTONOMOUS AGENT'));
  var ms=el('div','mission');[['full','Full assessment'],['recon','Recon'],['auth','Auth & access control'],['injection','Injection'],['api','API / GraphQL']].forEach(function(m){var b=el('button','btn ghost sm',m[1]);b.onclick=function(){runAgent(m[0])};ms.appendChild(b)});p.appendChild(ms);
  var ta=el('textarea');ta.id='goal';ta.placeholder='Custom goal (optional) — or click a mission above.';p.appendChild(ta);
  var act=el('div','actions');var run=el('button','btn','▶ Run agent');run.id='agent-run';run.onclick=function(){runAgent(null)};act.appendChild(run);p.appendChild(act);
  p.appendChild(el('div','status','The agent uses tools + web search + the knowledge base + scope-locked probes, records findings, then stops. Non-destructive, scope-locked.'));
  var con=el('div','con');con.id='agent-con';con.innerHTML='<span class=meta>Agent transcript appears here.</span>';p.appendChild(con);
  if(!S.authorized)p.appendChild(el('div','note','<b>Authorize a target first</b> to run the agent.'));v.appendChild(p)}
function runSweep(){if(!S.authorized){alert('Authorize a target first.');return}if(!S.status.claude_key){alert('Save your Anthropic API key first.');return}
  var con=$('#agent-con');con.innerHTML='';var sb=$('#sweep-btn');sb.disabled=true;var sres=$('#sweep-summary');sres.hidden=false;sres.textContent='Running full sweep…';
  sse('/api/sweep',{},function(ev){var c=$('#agent-con');
    if(ev.type==='line')c.appendChild(el('div','meta',esc(String(ev.data).slice(0,1200))));
    else if(ev.type==='tool')c.appendChild(el('div','tool','⚙ '+esc(ev.data)));
    else if(ev.type==='finding')c.appendChild(el('div','find','✓ '+esc(ev.data.title)+' ['+esc(ev.data.severity)+']'));
    else if(ev.type==='summary')$('#sweep-summary').textContent=ev.data;
    else if(ev.type==='error')c.appendChild(el('div','meta','[error] '+esc(ev.data)));
    else if(ev.type==='done')c.appendChild(el('div','meta','— '+esc(ev.data||'done')+' —'));
    c.scrollTop=c.scrollHeight;},function(){$('#sweep-btn').disabled=false})}
function runAgent(mission){if(!S.authorized){alert('Authorize a target first.');return}if(!S.status.claude_key){alert('Save your Anthropic API key first.');return}
  var con=$('#agent-con');con.innerHTML='';var run=$('#agent-run');run.disabled=true;
  sse('/api/agent',{goal:$('#goal').value,mission:mission},function(ev){var c=$('#agent-con');
    if(ev.type==='text')c.appendChild(el('div','t',esc(ev.data)));
    else if(ev.type==='tool')c.appendChild(el('div','tool','⚙ '+esc(ev.data.name)+'('+esc(ev.data.arg||'')+')'));
    else if(ev.type==='result')c.appendChild(el('div','meta',esc(String(ev.data).slice(0,600))));
    else if(ev.type==='finding')c.appendChild(el('div','find','✓ '+esc(ev.data.title)+' ['+esc(ev.data.severity)+']'));
    else if(ev.type==='error')c.appendChild(el('div','meta','[error] '+esc(ev.data)));
    else if(ev.type==='done'){c.appendChild(el('div','meta','— '+esc(ev.data||'done')+' —'));$('#agent-run').disabled=false}
    c.scrollTop=c.scrollHeight;},function(){$('#agent-run').disabled=false})}

function mView(v){var c=el('div','cols');var left=el('div','panel');left.appendChild(el('div','grp','TOOLS'));var tw=el('div');tw.id='tools';left.appendChild(tw);
  left.appendChild(el('div','note','<b>Scope-locked</b> to the authorized target; fixed non-destructive commands.'));c.appendChild(left);
  var right=el('div','panel');right.appendChild(el('div','grp','LIVE OUTPUT'));var con=el('div','con');con.id='mcon';con.innerHTML='<span class=meta>Run a tool.</span>';right.appendChild(con);
  var act=el('div','actions');var an=el('button','btn','Analyze with Claude');an.disabled=!S.authorized;an.onclick=mAnalyze;var cl=el('button','btn ghost','Clear');cl.onclick=function(){con.innerHTML='<span class=meta>Cleared.</span>';var a=$('#man-an');if(a)a.remove()};
  act.appendChild(an);act.appendChild(cl);right.appendChild(act);c.appendChild(right);v.appendChild(c);renderTools()}
function renderTools(){var box=$('#tools');if(!box)return;box.innerHTML='';if(!S.authorized){box.appendChild(el('div','status','Authorize a target to enable tools.'));return}
  var g={};(S.status.tools||[]).forEach(function(t){(g[t.group]=g[t.group]||[]).push(t)});
  Object.keys(g).forEach(function(k){box.appendChild(el('div','grp',k));g[k].forEach(function(t){var w=el('div','tool');var b=el('button');var lab='<span>'+esc(t.name)+'</span>';if(t.intrusive)lab+=' <span class="tag i">intrusive</span>';if(!t.installed)lab+=' <span class="tag m">not installed</span>';b.innerHTML=lab+'<span class=d>'+esc(t.desc)+'</span>';b.disabled=!t.installed||(t.intrusive&&!S.status.intrusive)||S.running;b.onclick=function(){mRun(t.name)};w.appendChild(b);box.appendChild(w)})})}
function mRun(name){if(S.running)return;S.running=true;renderTools();var con=$('#mcon');con.appendChild(el('div',null,''));
  sse('/api/run',{tool:name},function(ev){if(ev.type==='line'){var c=ev.data.indexOf('$ ')===0?'cmd':(ev.data.indexOf('[')===0?'meta':null);$('#mcon').appendChild(el('div',c,esc(ev.data)));$('#mcon').scrollTop=$('#mcon').scrollHeight}},function(){S.running=false;renderTools()})}
function mAnalyze(){var con=$('#mcon');var ctx=con.innerText.trim();if(!ctx){alert('Run a tool first.');return}var old=$('#man-an');if(old)old.remove();var a=el('div','analysis');a.id='man-an';a.textContent='Analyzing…';con.parentNode.appendChild(a);
  fetch('/api/analyze',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({context:ctx.slice(-60000)})}).then(function(r){return r.json()}).then(function(d){a.textContent=d.error?('Error: '+d.error):d.analysis}).catch(function(e){a.textContent='Error: '+e})}

function pView(v){var p=el('div','panel');p.appendChild(el('div','grp','SCOPE-LOCKED REQUEST / FUZZER'));
  if(!S.authorized){p.appendChild(el('div','note','<b>Authorize a target first.</b>'));v.appendChild(p);return}
  var host=S.status.target;
  var r1=el('div','row');var m=el('select');m.id='p-method';['GET','POST','PUT','DELETE','OPTIONS'].forEach(function(x){var o=el('option');o.value=x;o.textContent=x;m.appendChild(o)});m.style.maxWidth='110px';m.style.flex='0 0 auto';
  var u=el('input');u.type='text';u.id='p-url';u.value=host.replace(/\/$/,'')+'/?q=FUZZ';
  r1.appendChild(m);r1.appendChild(u);p.appendChild(r1);
  var r2=el('div','row');r2.style.marginTop='8px';var cls=el('select');cls.id='p-cls';['sqli','xss','ssti','lfi','ssrf','cmdi','open_redirect','crlf','path_traversal'].forEach(function(x){var o=el('option');o.value=x;o.textContent=x;cls.appendChild(o)});cls.style.maxWidth='170px';cls.style.flex='0 0 auto';
  var send=el('button','btn','Send once');send.onclick=probeOnce;var fz=el('button','btn','Fuzz FUZZ point');fz.onclick=fuzzGo;
  r2.appendChild(cls);r2.appendChild(send);r2.appendChild(fz);p.appendChild(r2);
  p.appendChild(el('div','status','"Send once" sends the URL as-is. "Fuzz" replaces the FUZZ marker with each detection payload of the selected class (requires intrusive). Requests go only to the authorized host.'));
  var con=el('div','con');con.id='pcon';con.style.height='40vh';con.innerHTML='<span class=meta>Response / results appear here.</span>';p.appendChild(con);v.appendChild(p)}
function probeOnce(){var con=$('#pcon');con.innerHTML='';fetch('/api/probe',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:$('#p-url').value,method:$('#p-method').value})}).then(function(r){return r.json()}).then(function(d){
  if(d.error){con.appendChild(el('div','meta','[error] '+esc(d.error)));return}
  con.appendChild(el('div','cmd',$('#p-method').value+' '+$('#p-url').value+'  → '+d.status+'  '+d.len+'b  '+d.ms+'ms'));
  con.appendChild(el('div','meta',esc(JSON.stringify(d.headers))));con.appendChild(el('div',null,esc((d.body||'').slice(0,2000))))})}
function fuzzGo(){if(!S.status.intrusive){alert('Enable intrusive testing to fuzz.');return}var con=$('#pcon');con.innerHTML='';var head=el('div','cmd','payload → status / length / ms');con.appendChild(head);
  sse('/api/fuzz',{template:$('#p-url').value,cls:$('#p-cls').value,method:$('#p-method').value},function(ev){if(ev.type==='row'){var d=ev.data;var line=d.error?('  '+d.payload+'  [error] '+d.error):('  '+String(d.payload).slice(0,50)+'  → '+d.status+'  '+d.len+'b  '+d.ms+'ms');con.appendChild(el('div',null,esc(line)));con.scrollTop=con.scrollHeight}},function(){con.appendChild(el('div','meta','— done —'))})}

function plView(v){var p=el('div','panel');p.appendChild(el('div','grp','PAYLOAD LIBRARY (detection, non-destructive)'));
  fetch('/api/payloads').then(function(r){return r.json()}).then(function(d){p.appendChild(el('div','note','<b>Use responsibly:</b> '+esc(d.note)));
    Object.keys(d.payloads).forEach(function(k){var g=el('div','plgroup');g.appendChild(el('div',null,'<b>'+esc(k)+'</b>'));d.payloads[k].forEach(function(pl){var s=el('span','pl');s.textContent=pl;s.title='click to copy';s.onclick=function(){navigator.clipboard&&navigator.clipboard.writeText(pl)};g.appendChild(s)});p.appendChild(g)})});v.appendChild(p)}

function fView(v){var p=el('div','panel');p.appendChild(el('div','grp','FINDINGS (persist across runs)'));
  var act=el('div','actions');var md=el('a','btn ghost','Export report (MD)');md.href='/api/report?fmt=md';var htm=el('a','btn ghost','Export (HTML)');htm.href='/api/report?fmt=html';var rf=el('button','btn ghost','Refresh');rf.onclick=function(){renderView()};act.appendChild(md);act.appendChild(htm);act.appendChild(rf);p.appendChild(act);
  var box=el('div');box.style.marginTop='10px';p.appendChild(box);v.appendChild(p);
  fetch('/api/findings').then(function(r){return r.json()}).then(function(d){var fs=d.findings||[];if(!fs.length){box.innerHTML='<div class=status>No findings yet. Run the agent, or record from analysis.</div>';return}
    var t=el('table');t.innerHTML='<tr><th>Sev</th><th>Title</th><th>Class</th><th>CVSS</th><th>Location</th><th></th></tr>';
    fs.forEach(function(f){var tr=el('tr');tr.innerHTML='<td class="sev '+esc(f.severity)+'">'+esc((f.severity||'').toUpperCase())+'</td><td>'+esc(f.title)+'</td><td>'+esc(f.vuln_class)+'</td><td>'+esc(f.cvss)+'</td><td>'+esc(f.location)+'</td>';var td=el('td');var del=el('button','btn ghost sm','×');del.onclick=function(){fetch('/api/finding/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:f.id})}).then(function(){renderView()})};td.appendChild(del);tr.appendChild(td);t.appendChild(tr)});box.appendChild(t)})}

function kView(v){var p=el('div','panel');p.appendChild(el('div','grp','KNOWLEDGE BASE ('+(S.status.kb_count||0)+' chunks)'));
  var row=el('div','row');var inp=el('input');inp.type='text';inp.id='kbq';inp.placeholder='Search methodology / Burp / Kali / incidents / intel…';var go=el('button','btn','Search');go.onclick=kSearch;var rb=el('button','btn ghost','Rebuild');rb.onclick=function(){fetch('/api/kb/rebuild',{method:'POST'}).then(function(r){return r.json()}).then(function(){loadStatus(renderView)})};
  row.appendChild(inp);row.appendChild(go);row.appendChild(rb);p.appendChild(row);var box=el('div');box.id='kbbox';box.style.marginTop='10px';p.appendChild(box);v.appendChild(p);inp.addEventListener('keydown',function(e){if(e.key==='Enter')kSearch()})}
function kSearch(){var q=$('#kbq').value;var box=$('#kbbox');box.innerHTML='<div class=status>Searching…</div>';fetch('/api/kb/search?q='+encodeURIComponent(q)).then(function(r){return r.json()}).then(function(d){box.innerHTML='';var rs=d.results||[];if(!rs.length){box.innerHTML='<div class=status>No matches.</div>';return}rs.forEach(function(h){var it=el('div','kbhit');it.appendChild(el('div',null,'<b>'+esc(h.title)+'</b>'));it.appendChild(el('div','s',esc(h.source)));it.appendChild(el('div',null,esc(h.body.slice(0,400))));box.appendChild(it)})})}

function sse(url,body,onev,ondone){fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}).then(function(resp){
  if(!resp.ok){return resp.json().then(function(e){onev({type:'error',data:e.error||resp.status});if(ondone)ondone()})}
  var rd=resp.body.getReader(),dec=new TextDecoder(),buf='';
  function pump(){return rd.read().then(function(res){if(res.done){if(ondone)ondone();return}buf+=dec.decode(res.value,{stream:true});var parts=buf.split('\n\n');buf=parts.pop();
    parts.forEach(function(blk){var line=blk.split('\n').filter(function(l){return l.indexOf('data:')===0}).map(function(l){return l.slice(5).trim()}).join('');if(!line)return;try{onev(JSON.parse(line))}catch(e){}});return pump()})}
  return pump()}).catch(function(e){onev({type:'error',data:String(e)});if(ondone)ondone()})}

$('#key-btn').onclick=function(){fetch('/api/key',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({key:$('#apikey').value,model:$('#model').value,remember:$('#remember').checked})}).then(function(r){return r.json()}).then(function(){$('#apikey').value='';loadStatus(renderView)})};
$('#auth-btn').onclick=function(){fetch('/api/authorize',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:$('#target').value,confirm:$('#confirm').checked,intrusive:$('#intrusive').checked})}).then(function(r){return r.json()}).then(function(d){if(!d.ok){alert(d.error||'Authorization failed');return}loadStatus(renderView)})};
$('#deauth-btn').onclick=function(){fetch('/api/deauthorize',{method:'POST'}).then(function(){loadStatus(renderView)})};
renderTabs();loadStatus(renderView);
</script></body></html>"""


def _kb_empty():
    with _db_lock:
        try:
            return _db.execute("SELECT count(*) c FROM kb").fetchone()["c"] == 0
        except Exception:
            return True


def main():
    load_config()
    if STATE["api_key"]:
        print("Loaded saved API key from %s" % CONFIG_PATH)
    if _kb_empty():
        try:
            print("Building knowledge base index…")
            print("  indexed %d chunks" % build_kb())
        except Exception as e:
            print("  KB build skipped: %s" % e)
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print("Analyst Workbench (Pro) — http://127.0.0.1:%d" % PORT)
    print("AUTHORIZED USE ONLY. Localhost only. Paste your Anthropic API key in the UI. Ctrl+C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
