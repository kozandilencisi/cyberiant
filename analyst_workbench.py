#!/usr/bin/env python3
"""
Analyst Workbench (Pro) — local app for AUTHORIZED security testing.

Features
  - Manual tools: run an allowlist of security tools, scope-locked to one authorized target.
  - Agent: Claude autonomously plans, calls tools + web search + the knowledge base in a loop,
    and records structured findings. Auth/scope/intrusive gates are enforced server-side.
  - Knowledge base + memory: a SQLite FTS5 index of the bundled methodology / Burp / Kali /
    incidents / intel, retrieved into every analysis (RAG). Findings persist across runs.
  - Findings + report: structured findings with CVSS/severity, exportable as Markdown/HTML.

Run:
    pip install -r requirements.txt      # just: anthropic
    python3 analyst_workbench.py         # http://127.0.0.1:2000

Paste your Anthropic API key in the UI (top box) — kept in memory, never written to disk.

AUTHORIZED USE ONLY. Test assets you own or are explicitly permitted to test.
"""
import json
import os
import re
import shutil
import sqlite3
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get("WORKBENCH_PORT", "2000"))
RUN_TIMEOUT = int(os.environ.get("WORKBENCH_RUN_TIMEOUT", "600"))
MAX_LINES = int(os.environ.get("WORKBENCH_MAX_LINES", "4000"))
AGENT_MAX_STEPS = int(os.environ.get("WORKBENCH_AGENT_STEPS", "14"))
AGENT_TOOL_TIMEOUT = int(os.environ.get("WORKBENCH_AGENT_TOOL_TIMEOUT", "300"))
DB_PATH = os.environ.get("WORKBENCH_DB", os.path.join(HERE, "workbench.db"))

STATE = {
    "target": "", "authorized": False, "intrusive": False,
    "api_key": os.environ.get("ANTHROPIC_API_KEY", ""),
    "model": os.environ.get("ANTHROPIC_MODEL", "claude-opus-5"),
}

# ---------------------------------------------------------------- tools
def host_of(t):
    t = (t or "").strip()
    if "://" not in t:
        t = "http://" + t
    return urlparse(t).hostname or ""

def url_of(t):
    t = (t or "").strip()
    return t if "://" in t else "http://" + t

TOOLS = {
    "subfinder": {"group": "Recon", "intrusive": False, "bin": "subfinder", "desc": "Passive subdomain enumeration",
                  "argv": lambda t: ["subfinder", "-d", host_of(t), "-silent"]},
    "gau": {"group": "Recon", "intrusive": False, "bin": "gau", "desc": "Historic URLs (Wayback/CommonCrawl)",
            "argv": lambda t: ["gau", host_of(t)]},
    "whatweb": {"group": "Recon", "intrusive": False, "bin": "whatweb", "desc": "Technology fingerprinting",
                "argv": lambda t: ["whatweb", "--color=never", url_of(t)]},
    "httpx": {"group": "Recon", "intrusive": False, "bin": "httpx", "desc": "Probe host: status, title, tech",
              "argv": lambda t: ["httpx", "-u", url_of(t), "-sc", "-title", "-tech-detect", "-silent"]},
    "katana": {"group": "Recon", "intrusive": False, "bin": "katana", "desc": "Crawl endpoints (JS-aware)",
               "argv": lambda t: ["katana", "-u", url_of(t), "-jc", "-silent"]},
    "nuclei": {"group": "Scan", "intrusive": True, "bin": "nuclei", "desc": "Templated vuln/misconfig scan",
               "argv": lambda t: ["nuclei", "-u", url_of(t), "-severity", "medium,high,critical", "-silent"]},
    "nmap": {"group": "Scan", "intrusive": True, "bin": "nmap", "desc": "Service/version scan (top ports)",
             "argv": lambda t: ["nmap", "-sV", "-T3", "--top-ports", "1000", host_of(t)]},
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
    """Run an allowlisted tool against the authorized target; return (text, is_error)."""
    spec = TOOLS.get(name)
    if not spec:
        return ("Unknown tool: %s" % name, True)
    if spec["intrusive"] and not STATE["intrusive"]:
        return ("Blocked: '%s' is intrusive and intrusive testing is not enabled." % name, True)
    if not shutil.which(spec["bin"]):
        return ("%s is not installed on this machine." % spec["bin"], True)
    argv = spec["argv"](STATE["target"])
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, timeout=timeout)
        out = p.stdout or ""
        lines = out.splitlines()
        if len(lines) > MAX_LINES:
            out = "\n".join(lines[:MAX_LINES]) + "\n[...truncated %d lines...]" % (len(lines) - MAX_LINES)
        return ("$ " + " ".join(argv) + "\n" + out + "\n[exit %s]" % p.returncode, False)
    except subprocess.TimeoutExpired:
        return ("$ " + " ".join(argv) + "\n[timed out after %ds]" % timeout, True)
    except Exception as e:
        return ("failed to run: %s" % e, True)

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
        roots = [os.path.join(HERE, ".claude", "skills"), os.path.join(HERE, "knowledge")]
        n = 0
        for root in roots:
            for dp, _, files in os.walk(root):
                for f in files:
                    if not f.endswith(".md"):
                        continue
                    fp = os.path.join(dp, f)
                    rel = os.path.relpath(fp, HERE)
                    try:
                        for title, body in _chunk_md(open(fp, encoding="utf-8").read()):
                            _db.execute("INSERT INTO kb (source,title,body) VALUES (?,?,?)", (rel, title, body))
                            n += 1
                    except Exception:
                        pass
        ij = os.path.join(HERE, "threat-intel", "intel.json")
        if os.path.exists(ij):
            try:
                for e in json.load(open(ij, encoding="utf-8")).get("entries", []):
                    body = (e.get("summary", "") + "\n" + e.get("takeaway", "") + "\nSource: " + e.get("url", ""))[:2000]
                    _db.execute("INSERT INTO kb (source,title,body) VALUES (?,?,?)",
                                ("threat-intel/" + e.get("class", ""), e.get("title", ""), body))
                    n += 1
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
                rows = _db.execute(
                    "SELECT source,title,body FROM kb WHERE kb MATCH ? ORDER BY rank LIMIT ?",
                    (" OR ".join(terms), k)).fetchall()
            else:
                like = "%" + terms[0] + "%"
                rows = _db.execute(
                    "SELECT source,title,body FROM kb WHERE title LIKE ? OR body LIKE ? LIMIT ?",
                    (like, like, k)).fetchall()
        except sqlite3.OperationalError:
            rows = []
    return [{"source": r["source"], "title": r["title"], "body": r["body"]} for r in rows]

def kb_context(q, k=6):
    hits = kb_search(q, k)
    if not hits:
        return ""
    return "\n\nRelevant knowledge base excerpts (cite the source path when you use one):\n" + "\n".join(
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

def list_findings():
    with _db_lock:
        rows = _db.execute("SELECT * FROM findings ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]

def delete_finding(fid):
    with _db_lock:
        _db.execute("DELETE FROM findings WHERE id=?", (fid,))
        _db.commit()

# ---------------------------------------------------------------- Claude
SYS_ANALYST = (
    "You are a senior cybersecurity analyst on an AUTHORIZED bug-bounty / pentest engagement. "
    "Interpret tool output: identify likely findings and their class (OWASP Top 10 / API Top 10), rate "
    "severity, flag false positives, and recommend the next non-destructive steps and the tool or Burp "
    "workflow to use. Cite knowledge-base sources by their path when you rely on one. Keep PoCs minimal "
    "and non-destructive; never suggest DoS, out-of-scope testing, or accessing real user data beyond a "
    "minimal proof.")

SYS_AGENT = (
    "You are an autonomous senior cybersecurity analyst running an AUTHORIZED engagement against the "
    "target below. Work methodically: recon -> map -> test by vulnerability class -> verify. Use the "
    "tools: call run_tool to run a security tool (only the allowlisted ones, always against the "
    "authorized target), kb_search to consult the methodology/knowledge base, web_search to research "
    "current techniques/CVEs, and record_finding for each confirmed or strongly-suspected issue. "
    "Only non-destructive actions; stay in scope; if an intrusive tool is blocked, adapt. When you have "
    "made reasonable progress or need operator input, summarize and stop.")

def get_client():
    import anthropic
    return anthropic.Anthropic(api_key=STATE["api_key"])

def analyze(context):
    import anthropic  # noqa
    user = ("Target: %s\n%s\n\nTool output to analyze:\n\n%s" %
            (STATE["target"] or "(unset)", kb_context(context), context))[:200000]
    client = get_client()
    resp = client.messages.create(
        model=STATE["model"], max_tokens=8000, system=SYS_ANALYST,
        thinking={"type": "adaptive"},
        messages=[{"role": "user", "content": user}])
    return "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")

AGENT_TOOLS = [
    {"name": "run_tool", "description": "Run one allowlisted security tool against the authorized target.",
     "input_schema": {"type": "object", "properties": {
         "tool": {"type": "string", "enum": list(TOOLS.keys())}}, "required": ["tool"]}},
    {"name": "kb_search", "description": "Search the local methodology/knowledge base.",
     "input_schema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    {"name": "record_finding", "description": "Record a structured security finding.",
     "input_schema": {"type": "object", "properties": {
         "title": {"type": "string"}, "vuln_class": {"type": "string"},
         "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
         "cvss": {"type": "string"}, "location": {"type": "string"},
         "evidence": {"type": "string"}, "remediation": {"type": "string"}},
         "required": ["title", "vuln_class", "severity"]}},
]
WEB_SEARCH_TOOL = {"type": "web_search_20260209", "name": "web_search", "max_uses": 6}

def agent_dispatch(name, inp, emit):
    if name == "run_tool":
        emit("tool", {"name": "run_tool", "arg": inp.get("tool")})
        out, err = run_tool_capture(inp.get("tool"), AGENT_TOOL_TIMEOUT)
        emit("result", out[:1500])
        return out[:8000], err
    if name == "kb_search":
        emit("tool", {"name": "kb_search", "arg": inp.get("query")})
        hits = kb_search(inp.get("query", ""))
        txt = "\n\n".join("[%s] %s\n%s" % (h["source"], h["title"], h["body"][:500]) for h in hits) or "no results"
        emit("result", txt[:1200])
        return txt[:6000], False
    if name == "record_finding":
        fid = add_finding(inp)
        emit("finding", {"id": fid, **inp})
        return "recorded finding #%d" % fid, False
    return "unknown tool", True

def agent_run(goal, emit):
    try:
        client = get_client()
    except Exception as e:
        emit("error", "Anthropic SDK not available: %s (run: pip install anthropic)" % e)
        return
    system = SYS_AGENT + "\n\nAuthorized target: " + STATE["target"] + kb_context(goal)
    tools = AGENT_TOOLS + [WEB_SEARCH_TOOL]
    messages = [{"role": "user", "content": goal}]
    restarts = 0
    for step in range(AGENT_MAX_STEPS):
        try:
            resp = client.messages.create(
                model=STATE["model"], max_tokens=8000, system=system,
                thinking={"type": "adaptive"}, tools=tools, messages=messages)
        except Exception as e:
            emit("error", "Claude error: %s" % e)
            return
        for b in resp.content:
            if getattr(b, "type", "") == "text" and b.text.strip():
                emit("text", b.text)
        if resp.stop_reason == "end_turn":
            emit("done", "agent finished")
            return
        if resp.stop_reason == "pause_turn":
            restarts += 1
            if restarts > 6:
                emit("done", "stopped (pause limit)")
                return
            messages.append({"role": "assistant", "content": resp.content})
            continue
        tool_uses = [b for b in resp.content if getattr(b, "type", "") == "tool_use"]
        if not tool_uses:
            emit("done", "no further actions (%s)" % resp.stop_reason)
            return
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
    body = html.escape(report_md())
    return ("<!doctype html><meta charset=utf-8><title>Report</title>"
            "<body style='font:14px system-ui;max-width:820px;margin:40px auto;padding:0 16px'>"
            "<pre style='white-space:pre-wrap'>%s</pre></body>" % body)

# ---------------------------------------------------------------- HTTP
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

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/" or path.startswith("/index"):
            self._send(200, "text/html; charset=utf-8", PAGE)
        elif path == "/api/status":
            self._json({"target": STATE["target"], "authorized": STATE["authorized"],
                        "intrusive": STATE["intrusive"], "model": STATE["model"],
                        "claude_key": bool(STATE["api_key"]), "tools": tools_status(),
                        "kb_count": self._kb_count()})
        elif path == "/api/findings":
            self._json({"findings": list_findings()})
        elif path == "/api/kb/search":
            q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
            self._json({"results": kb_search(q, 12)})
        elif path == "/api/report":
            fmt = parse_qs(urlparse(self.path).query).get("fmt", ["md"])[0]
            if fmt == "html":
                self._send(200, "text/html; charset=utf-8", report_html(),
                           {"Content-Disposition": "attachment; filename=report.html"})
            else:
                self._send(200, "text/markdown; charset=utf-8", report_md(),
                           {"Content-Disposition": "attachment; filename=report.md"})
        else:
            self._json({"error": "not found"}, 404)

    def _kb_count(self):
        with _db_lock:
            try:
                return _db.execute("SELECT count(*) c FROM kb").fetchone()["c"]
            except Exception:
                return 0

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/key":
            d = self._body()
            STATE["api_key"] = (d.get("key") or "").strip()
            if d.get("model"):
                STATE["model"] = d["model"].strip()
            self._json({"ok": True, "claude_key": bool(STATE["api_key"]), "model": STATE["model"]})
        elif path == "/api/authorize":
            d = self._body()
            target = (d.get("target") or "").strip()
            if not target or not d.get("confirm"):
                STATE.update(target="", authorized=False, intrusive=False)
                return self._json({"ok": False, "error": "Target and authorization confirmation are both required."}, 400)
            if not host_of(target):
                return self._json({"ok": False, "error": "Could not parse a hostname from that target."}, 400)
            STATE.update(target=target, authorized=True, intrusive=bool(d.get("intrusive")))
            self._json({"ok": True, "target": target, "intrusive": STATE["intrusive"]})
        elif path == "/api/deauthorize":
            STATE.update(target="", authorized=False, intrusive=False)
            self._json({"ok": True})
        elif path == "/api/kb/rebuild":
            self._json({"ok": True, "count": build_kb()})
        elif path == "/api/finding/delete":
            delete_finding(int(self._body().get("id", 0)))
            self._json({"ok": True})
        elif path == "/api/run":
            self._run_stream()
        elif path == "/api/analyze":
            self._analyze()
        elif path == "/api/agent":
            self._agent_stream()
        else:
            self._json({"error": "not found"}, 404)

    def _sse_open(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()

    def _emit(self, typ, data=""):
        try:
            self.wfile.write(("data: " + json.dumps({"type": typ, "data": data}) + "\n\n").encode())
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            raise

    def _run_stream(self):
        d = self._body()
        name = d.get("tool")
        spec = TOOLS.get(name)
        if not STATE["authorized"]:
            return self._json({"error": "Authorize a target first."}, 403)
        if not spec:
            return self._json({"error": "Unknown tool."}, 400)
        if spec["intrusive"] and not STATE["intrusive"]:
            return self._json({"error": "Intrusive tool; enable intrusive testing to run it."}, 403)
        if not shutil.which(spec["bin"]):
            return self._json({"error": spec["bin"] + " is not installed."}, 400)
        argv = spec["argv"](STATE["target"])
        self._sse_open()
        try:
            self._emit("line", "$ " + " ".join(argv))
            try:
                proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
            except Exception as e:
                self._emit("line", "[error] " + str(e)); return
            timed = {"v": False}
            timer = threading.Timer(RUN_TIMEOUT, lambda: (timed.update(v=True), proc.kill()))
            timer.start()
            n = 0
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

    def _analyze(self):
        d = self._body()
        ctx = (d.get("context") or "").strip()
        if not ctx:
            return self._json({"error": "Nothing to analyze — run a tool first."}, 400)
        if not STATE["api_key"]:
            return self._json({"error": "No Anthropic API key set (paste it in the Claude box)."}, 400)
        try:
            self._json({"ok": True, "analysis": analyze(ctx[:120000]), "model": STATE["model"]})
        except Exception as e:
            self._json({"error": "Analyze failed: %s" % e}, 500)

    def _agent_stream(self):
        d = self._body()
        goal = (d.get("goal") or "").strip()
        if not STATE["authorized"]:
            return self._json({"error": "Authorize a target first."}, 403)
        if not STATE["api_key"]:
            return self._json({"error": "No Anthropic API key set (paste it in the Claude box)."}, 400)
        if not goal:
            goal = "Assess %s: recon, map the attack surface, and test the highest-impact vulnerability classes. Record findings." % STATE["target"]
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
:root{--bg:#0c1117;--surface:#141b23;--surface2:#1b232d;--ink:#e7edf3;--muted:#8b98a8;--line:#243040;--accent:#22b8cf;--accent-ink:#04222a;--ok:#5ecb90;--warn:#f0a35e;--crit:#f0796b;--mono:"IBM Plex Mono",ui-monospace,Menlo,monospace;--sans:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color-scheme:dark}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font-family:var(--sans);font-size:14px;line-height:1.5}
a{color:var(--accent)}.wrap{max-width:1200px;margin:0 auto;padding:16px}
header{display:flex;align-items:center;gap:10px;flex-wrap:wrap;border-bottom:1px solid var(--line);padding-bottom:12px}
header h1{font-size:17px;margin:0}.spacer{flex:1}
.pill{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.4px;padding:4px 9px;border-radius:999px;border:1px solid var(--line);color:var(--muted)}
.pill.ok{color:var(--ok);border-color:var(--ok)}.pill.warn{color:var(--warn);border-color:var(--warn)}
.bar{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:14px;margin-top:14px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
input[type=text],input[type=password],textarea{flex:1;min-width:200px;font-family:var(--mono);font-size:13px;background:var(--bg);border:1px solid var(--line);color:var(--ink);border-radius:9px;padding:9px 11px}
textarea{width:100%;min-height:58px;resize:vertical}
input:focus,textarea:focus{outline:2px solid var(--accent);border-color:var(--accent)}
label.cb{display:flex;gap:7px;align-items:center;font-size:13px}label.cb input{width:16px;height:16px;accent-color:var(--accent)}
button{font-family:inherit;cursor:pointer}
.btn{background:var(--accent);color:var(--accent-ink);border:none;border-radius:9px;padding:9px 15px;font-weight:600;font-size:13px}
.btn.ghost{background:transparent;color:var(--ink);border:1px solid var(--line)}.btn.ghost:hover{border-color:var(--accent)}
.btn:disabled{opacity:.45;cursor:not-allowed}
.status{font-size:12.5px;color:var(--muted);margin-top:8px}.status b{color:var(--ok)}
.tabs{display:flex;gap:6px;margin-top:16px;flex-wrap:wrap}
.tab{background:var(--surface);border:1px solid var(--line);border-radius:9px 9px 0 0;padding:9px 15px;color:var(--muted);font-weight:600;font-size:13px}
.tab.on{color:var(--ink);border-color:var(--accent);background:var(--surface2)}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:14px;margin-top:0}
.cols{display:grid;grid-template-columns:280px 1fr;gap:16px}
.grp{font-size:11px;font-weight:700;letter-spacing:.5px;color:var(--muted);margin:12px 0 6px}
.tool{margin:5px 0}.tool button{width:100%;text-align:left;background:var(--surface2);border:1px solid var(--line);color:var(--ink);border-radius:8px;padding:8px 10px;font-size:12.5px}
.tool button:hover:not(:disabled){border-color:var(--accent)}.tool .d{font-size:11px;color:var(--muted);display:block;margin-top:2px}
.tag{font-size:9.5px;font-weight:700;text-transform:uppercase;padding:1px 6px;border-radius:999px;border:1px solid var(--line);color:var(--muted)}
.tag.i{color:var(--warn);border-color:var(--warn)}.tag.m{color:var(--crit);border-color:var(--crit)}
.con{background:#070a0e;border:1px solid var(--line);border-radius:10px;padding:12px;font-family:var(--mono);font-size:12px;white-space:pre-wrap;word-break:break-word;height:48vh;overflow:auto;color:#cfe6ea}
.con .cmd{color:var(--accent)}.con .meta{color:var(--muted)}.con .t{color:#e7edf3;margin:6px 0}.con .tool{color:var(--warn)}.con .find{color:var(--ok)}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
.analysis{background:var(--surface2);border:1px solid var(--line);border-radius:10px;padding:12px;margin-top:10px;white-space:pre-wrap;font-size:13px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
.sev{font-weight:700}.sev.critical{color:var(--crit)}.sev.high{color:var(--warn)}.sev.medium{color:#e6c766}.sev.low{color:#7fb0f2}
.note{font-size:12px;color:var(--muted);background:var(--surface2);border:1px dashed var(--line);border-radius:9px;padding:10px;margin-top:12px}.note b{color:var(--warn)}
.kbhit{border:1px solid var(--line);border-radius:9px;padding:9px;margin-top:8px}.kbhit .s{font-size:11px;color:var(--muted)}
@media(max-width:820px){.cols{grid-template-columns:1fr}}
</style></head><body><div class=wrap>
<header><h1>🛡️ Analyst Workbench <span style="color:var(--muted);font-weight:400">Pro · local</span></h1>
<span class=spacer></span><span class="pill warn">Authorized use only</span><span class=pill id=kb-pill>KB —</span><span class=pill id=key-pill>Claude —</span></header>

<div class=bar><div class=row>
  <input type=password id=apikey placeholder="Anthropic API key (sk-ant-…) — memory only" autocomplete=off>
  <input type=text id=model placeholder=model style="max-width:170px;flex:0 0 auto">
  <button class=btn id=key-btn>Save key</button>
</div><div class=status>Key at <a href="https://console.anthropic.com/settings/keys" target=_blank rel=noopener>console.anthropic.com/settings/keys</a> · kept in memory, never written to disk.</div></div>

<div class=bar><div class=row>
  <input type=text id=target placeholder="https://app.example.com — a target you are authorized to test" autocomplete=off spellcheck=false>
  <button class=btn id=auth-btn>Authorize</button><button class="btn ghost" id=deauth-btn hidden>Change</button>
</div>
<div class=row style="margin-top:10px"><label class=cb><input type=checkbox id=confirm> I own this target or it is explicitly in an authorized scope, and I will follow the rules of engagement.</label></div>
<div class=row style="margin-top:6px"><label class=cb><input type=checkbox id=intrusive> Enable intrusive tools (nuclei, nmap, sqlmap, dalfox).</label></div>
<div class=status id=status>Enter a target and confirm authorization to begin.</div></div>

<div class=tabs id=tabs></div>
<div id=view></div>
</div>
<script>
var S={authorized:false,running:false,tab:'agent',status:{}};
function $(s,r){return (r||document).querySelector(s)}
function el(t,c,h){var e=document.createElement(t);if(c)e.className=c;if(h!=null)e.innerHTML=h;return e}
function esc(s){return String(s==null?'':s).replace(/[&<>]/g,function(m){return{'&':'&amp;','<':'&lt;','>':'&gt;'}[m]})}
var TABS=[['agent','Agent'],['manual','Manual tools'],['findings','Findings'],['kb','Knowledge']];
function renderTabs(){var t=$('#tabs');t.innerHTML='';TABS.forEach(function(x){var b=el('button','tab'+(S.tab===x[0]?' on':''),x[1]);b.onclick=function(){S.tab=x[0];renderTabs();renderView()};t.appendChild(b)})}
function loadStatus(cb){fetch('/api/status').then(function(r){return r.json()}).then(function(d){S.status=d;S.authorized=d.authorized;
  var kp=$('#key-pill');kp.textContent='Claude '+(d.claude_key?'key set':'no key');kp.className='pill '+(d.claude_key?'ok':'warn');
  $('#kb-pill').textContent='KB '+d.kb_count;
  if(!$('#model').value)$('#model').value=d.model||'claude-opus-5';
  if(d.authorized){$('#status').innerHTML='Authorized: <b>'+esc(d.target)+'</b>'+(d.intrusive?' · intrusive':' · passive');
    $('#target').value=d.target;$('#target').disabled=true;$('#confirm').checked=true;$('#confirm').disabled=true;$('#intrusive').checked=d.intrusive;$('#intrusive').disabled=true;$('#auth-btn').hidden=true;$('#deauth-btn').hidden=false;
  }else{$('#target').disabled=false;$('#confirm').disabled=false;$('#intrusive').disabled=false;$('#auth-btn').hidden=false;$('#deauth-btn').hidden=true}
  if(cb)cb()})}
function view(){return $('#view')}
function renderView(){var v=view();v.innerHTML='';if(S.tab==='manual')mView(v);else if(S.tab==='agent')aView(v);else if(S.tab==='findings')fView(v);else kView(v)}

/* ---- Agent ---- */
function aView(v){var p=el('div','panel');
  p.appendChild(el('div','grp','AUTONOMOUS AGENT'));
  var ta=el('textarea');ta.id='goal';ta.placeholder='Goal (optional). e.g. "Find access-control and injection issues on the login/registration flow." Leave blank for a full assessment.';p.appendChild(ta);
  var act=el('div','actions');var run=el('button','btn','▶ Run agent');run.id='agent-run';run.onclick=runAgent;var stop=el('div','status','The agent uses tools + web search + the knowledge base, records findings, and stops when done. Non-destructive, scope-locked.');
  act.appendChild(run);p.appendChild(act);p.appendChild(stop);
  var con=el('div','con');con.id='agent-con';con.innerHTML='<span class=meta>Agent transcript will appear here.</span>';p.appendChild(con);
  if(!S.authorized)p.appendChild(el('div','note','<b>Authorize a target first</b> to run the agent.'));
  v.appendChild(p)}
function runAgent(){if(!S.authorized){alert('Authorize a target first.');return}if(!S.status.claude_key){alert('Save your Anthropic API key first.');return}
  var con=$('#agent-con');con.innerHTML='';var run=$('#agent-run');run.disabled=true;
  sse('/api/agent',{goal:$('#goal').value},function(ev){
    if(ev.type==='text')con.appendChild(el('div','t',esc(ev.data)));
    else if(ev.type==='tool')con.appendChild(el('div','tool','⚙ '+esc(ev.data.name)+'('+esc(ev.data.arg||'')+')'));
    else if(ev.type==='result')con.appendChild(el('div','meta',esc(String(ev.data).slice(0,600))));
    else if(ev.type==='finding')con.appendChild(el('div','find','✓ finding recorded: '+esc(ev.data.title)+' ['+esc(ev.data.severity)+']'));
    else if(ev.type==='error')con.appendChild(el('div','meta','[error] '+esc(ev.data)));
    else if(ev.type==='done'){con.appendChild(el('div','meta','— '+esc(ev.data||'done')+' —'));run.disabled=false}
    con.scrollTop=con.scrollHeight;
  },function(){run.disabled=false})}

/* ---- Manual ---- */
function mView(v){var c=el('div','cols');var left=el('div','panel');left.appendChild(el('div','grp','TOOLS'));var tw=el('div');tw.id='tools';left.appendChild(tw);
  left.appendChild(el('div','note','<b>Scope-locked</b> to the authorized target; fixed non-destructive commands.'));c.appendChild(left);
  var right=el('div','panel');right.appendChild(el('div','grp','LIVE OUTPUT'));var con=el('div','con');con.id='mcon';con.innerHTML='<span class=meta>Run a tool.</span>';right.appendChild(con);
  var act=el('div','actions');var an=el('button','btn','Analyze with Claude');an.id='an';an.disabled=!S.authorized;an.onclick=mAnalyze;var cl=el('button','btn ghost','Clear');cl.onclick=function(){con.innerHTML='<span class=meta>Cleared.</span>';var a=$('#man-an');if(a)a.remove()};
  act.appendChild(an);act.appendChild(cl);right.appendChild(act);c.appendChild(right);v.appendChild(c);renderTools()}
function renderTools(){var box=$('#tools');if(!box)return;box.innerHTML='';if(!S.authorized){box.appendChild(el('div','status','Authorize a target to enable tools.'));return}
  var g={};(S.status.tools||[]).forEach(function(t){(g[t.group]=g[t.group]||[]).push(t)});
  Object.keys(g).forEach(function(k){box.appendChild(el('div','grp',k));g[k].forEach(function(t){var w=el('div','tool');var b=el('button');var lab='<span>'+esc(t.name)+'</span>';if(t.intrusive)lab+=' <span class="tag i">intrusive</span>';if(!t.installed)lab+=' <span class="tag m">not installed</span>';b.innerHTML=lab+'<span class=d>'+esc(t.desc)+'</span>';b.disabled=!t.installed||(t.intrusive&&!S.status.intrusive)||S.running;b.onclick=function(){mRun(t.name)};w.appendChild(b);box.appendChild(w)})})}
function mRun(name){if(S.running)return;S.running=true;renderTools();var con=$('#mcon');con.appendChild(el('div',null,''));
  sse('/api/run',{tool:name},function(ev){if(ev.type==='line'){var c=ev.data.indexOf('$ ')===0?'cmd':(ev.data.indexOf('[')===0?'meta':null);con.appendChild(el('div',c,esc(ev.data)));con.scrollTop=con.scrollHeight}},function(){S.running=false;renderTools()})}
function mAnalyze(){var con=$('#mcon');var ctx=con.innerText.trim();if(!ctx){alert('Run a tool first.');return}var old=$('#man-an');if(old)old.remove();var a=el('div','analysis');a.id='man-an';a.textContent='Analyzing…';con.parentNode.appendChild(a);
  fetch('/api/analyze',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({context:ctx.slice(-60000)})}).then(function(r){return r.json()}).then(function(d){a.textContent=d.error?('Error: '+d.error):d.analysis}).catch(function(e){a.textContent='Error: '+e})}

/* ---- Findings ---- */
function fView(v){var p=el('div','panel');p.appendChild(el('div','grp','FINDINGS (persist across runs)'));
  var act=el('div','actions');var md=el('a','btn ghost','Export report (MD)');md.href='/api/report?fmt=md';var htm=el('a','btn ghost','Export (HTML)');htm.href='/api/report?fmt=html';var rf=el('button','btn ghost','Refresh');rf.onclick=function(){fView(view().firstChild?view():v)};act.appendChild(md);act.appendChild(htm);p.appendChild(act);
  var box=el('div');box.id='fbox';box.style.marginTop='10px';p.appendChild(box);v.innerHTML='';v.appendChild(p);
  fetch('/api/findings').then(function(r){return r.json()}).then(function(d){var fs=d.findings||[];if(!fs.length){box.innerHTML='<div class=status>No findings yet. Run the agent, or record them from analysis.</div>';return}
    var t=el('table');t.innerHTML='<tr><th>Sev</th><th>Title</th><th>Class</th><th>CVSS</th><th>Location</th><th></th></tr>';
    fs.forEach(function(f){var tr=el('tr');tr.innerHTML='<td class="sev '+esc(f.severity)+'">'+esc((f.severity||'').toUpperCase())+'</td><td>'+esc(f.title)+'</td><td>'+esc(f.vuln_class)+'</td><td>'+esc(f.cvss)+'</td><td>'+esc(f.location)+'</td>';var td=el('td');var del=el('button','btn ghost','×');del.onclick=function(){fetch('/api/finding/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:f.id})}).then(function(){fView(v)})};td.appendChild(del);tr.appendChild(td);t.appendChild(tr)});box.appendChild(t)})}

/* ---- Knowledge ---- */
function kView(v){var p=el('div','panel');p.appendChild(el('div','grp','KNOWLEDGE BASE ('+ (S.status.kb_count||0) +' chunks)'));
  var row=el('div','row');var inp=el('input');inp.type='text';inp.id='kbq';inp.placeholder='Search methodology / Burp / Kali / incidents / intel…';var go=el('button','btn','Search');go.onclick=kSearch;var rb=el('button','btn ghost','Rebuild index');rb.onclick=function(){fetch('/api/kb/rebuild',{method:'POST'}).then(function(r){return r.json()}).then(function(d){loadStatus(function(){kView(v)})})};
  row.appendChild(inp);row.appendChild(go);row.appendChild(rb);p.appendChild(row);var box=el('div');box.id='kbbox';box.style.marginTop='10px';p.appendChild(box);v.innerHTML='';v.appendChild(p);inp.addEventListener('keydown',function(e){if(e.key==='Enter')kSearch()})}
function kSearch(){var q=$('#kbq').value;var box=$('#kbbox');box.innerHTML='<div class=status>Searching…</div>';fetch('/api/kb/search?q='+encodeURIComponent(q)).then(function(r){return r.json()}).then(function(d){box.innerHTML='';var rs=d.results||[];if(!rs.length){box.innerHTML='<div class=status>No matches.</div>';return}rs.forEach(function(h){var it=el('div','kbhit');it.appendChild(el('div',null,'<b>'+esc(h.title)+'</b>'));it.appendChild(el('div','s',esc(h.source)));it.appendChild(el('div',null,esc(h.body.slice(0,400))));box.appendChild(it)})})}

/* ---- SSE POST helper ---- */
function sse(url,body,onev,ondone){fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}).then(function(resp){
  if(!resp.ok){return resp.json().then(function(e){onev({type:'error',data:e.error||resp.status});if(ondone)ondone()})}
  var reader=resp.body.getReader(),dec=new TextDecoder(),buf='';
  function pump(){return reader.read().then(function(res){if(res.done){if(ondone)ondone();return}buf+=dec.decode(res.value,{stream:true});var parts=buf.split('\n\n');buf=parts.pop();
    parts.forEach(function(blk){var line=blk.split('\n').filter(function(l){return l.indexOf('data:')===0}).map(function(l){return l.slice(5).trim()}).join('');if(!line)return;try{onev(JSON.parse(line))}catch(e){}});return pump()})}
  return pump()}).catch(function(e){onev({type:'error',data:String(e)});if(ondone)ondone()})}

/* ---- wire top bars ---- */
$('#key-btn').onclick=function(){fetch('/api/key',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({key:$('#apikey').value,model:$('#model').value})}).then(function(r){return r.json()}).then(function(){$('#apikey').value='';loadStatus(renderView)})};
$('#auth-btn').onclick=function(){fetch('/api/authorize',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:$('#target').value,confirm:$('#confirm').checked,intrusive:$('#intrusive').checked})}).then(function(r){return r.json()}).then(function(d){if(!d.ok){alert(d.error||'Authorization failed');return}loadStatus(renderView)})};
$('#deauth-btn').onclick=function(){fetch('/api/deauthorize',{method:'POST'}).then(function(){loadStatus(renderView)})};
renderTabs();loadStatus(renderView);
</script></body></html>"""


def main():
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


def _kb_empty():
    with _db_lock:
        try:
            return _db.execute("SELECT count(*) c FROM kb").fetchone()["c"] == 0
        except Exception:
            return True


if __name__ == "__main__":
    main()
