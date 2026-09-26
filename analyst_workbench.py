#!/usr/bin/env python3
"""
Analyst Workbench — single-file local app for AUTHORIZED security testing.

Run it (no install needed, Python 3.8+ standard library only):

    python3 analyst_workbench.py

Then open http://127.0.0.1:2000 in your browser. Paste your Anthropic API key in the
UI (top-right "Claude" box) — nothing is written to disk. Authorize a target you are
allowed to test, run tools, and click "Analyze with Claude".

Security model: binds to localhost only; every tool runs ONLY against the one target you
authorize; tools are an allowlist run with no shell (no command injection); intrusive
tools are gated behind a checkbox; timeouts and output caps bound each run.

AUTHORIZED USE ONLY. Test assets you own or are explicitly permitted to test.
"""
import json
import os
import shutil
import subprocess
import threading
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

PORT = int(os.environ.get("WORKBENCH_PORT", "2000"))
RUN_TIMEOUT = int(os.environ.get("WORKBENCH_RUN_TIMEOUT", "600"))
MAX_LINES = int(os.environ.get("WORKBENCH_MAX_LINES", "4000"))

# In-memory state (single local operator). Nothing is persisted to disk.
STATE = {
    "target": "", "authorized": False, "intrusive": False,
    "api_key": os.environ.get("ANTHROPIC_API_KEY", ""),
    "model": os.environ.get("ANTHROPIC_MODEL", "claude-opus-5"),
}


def host_of(target):
    t = (target or "").strip()
    if "://" not in t:
        t = "http://" + t
    return urlparse(t).hostname or ""


def url_of(target):
    t = (target or "").strip()
    return t if "://" in t else "http://" + t


TOOLS = {
    "subfinder": {"group": "Recon", "intrusive": False, "bin": "subfinder", "desc": "Passive subdomain enumeration",
                  "argv": lambda t: ["subfinder", "-d", host_of(t), "-silent"]},
    "gau": {"group": "Recon", "intrusive": False, "bin": "gau", "desc": "Historic URLs (Wayback / CommonCrawl)",
            "argv": lambda t: ["gau", host_of(t)]},
    "whatweb": {"group": "Recon", "intrusive": False, "bin": "whatweb", "desc": "Technology fingerprinting",
                "argv": lambda t: ["whatweb", "--color=never", url_of(t)]},
    "httpx": {"group": "Recon", "intrusive": False, "bin": "httpx", "desc": "Probe host: status, title, tech",
              "argv": lambda t: ["httpx", "-u", url_of(t), "-sc", "-title", "-tech-detect", "-silent"]},
    "katana": {"group": "Recon", "intrusive": False, "bin": "katana", "desc": "Crawl for endpoints (JS-aware)",
               "argv": lambda t: ["katana", "-u", url_of(t), "-jc", "-silent"]},
    "nuclei": {"group": "Scan", "intrusive": True, "bin": "nuclei", "desc": "Templated vuln/misconfig scan (medium+)",
               "argv": lambda t: ["nuclei", "-u", url_of(t), "-severity", "medium,high,critical", "-silent"]},
    "nmap": {"group": "Scan", "intrusive": True, "bin": "nmap", "desc": "Service/version scan, top ports",
             "argv": lambda t: ["nmap", "-sV", "-T3", "--top-ports", "1000", host_of(t)]},
    "sqlmap": {"group": "Injection", "intrusive": True, "bin": "sqlmap", "desc": "SQLi detection (non-destructive)",
               "argv": lambda t: ["sqlmap", "-u", url_of(t), "--batch", "--level=1", "--risk=1",
                                   "--technique=BEUST", "--crawl=1", "--flush-session"]},
    "dalfox": {"group": "Injection", "intrusive": True, "bin": "dalfox", "desc": "XSS discovery (benign markers)",
               "argv": lambda t: ["dalfox", "url", url_of(t), "--silence"]},
}

SEED_INTEL = [
    {"date": "2026-09-26", "class": "injection", "source": "PortSwigger Research",
     "title": "Successful Errors: new code injection & SSTI techniques (Top 10 2025 #1)",
     "url": "https://portswigger.net/research/top-10-web-hacking-techniques-of-2025",
     "takeaway": "Use polyglot error-based probes for blind SSTI (see 06-injection)."},
    {"date": "2026-09-26", "class": "api", "source": "PortSwigger Research",
     "title": "ORM Leaking More Than You Joined For (Top 10 2025 #2)",
     "url": "https://portswigger.net/research/top-10-web-hacking-techniques-of-2025",
     "takeaway": "Test every search/filter/sort param for relational leakage (09-api)."},
    {"date": "2026-09-26", "class": "ssrf", "source": "SquidSec",
     "title": "SSRF in 2025: internal services + cloud-metadata bypasses",
     "url": "https://squidhacker.com/2025/05/mastering-server-side-request-forgery-ssrf-exploitation-in-2025/",
     "takeaway": "Confirm blind SSRF out-of-band; IMDSv2 is the fix (08-server-side)."},
    {"date": "2026-09-26", "class": "access", "source": "Hackersatty",
     "title": "IDOR in a project-management API — tenant isolation break",
     "url": "https://hackersatty.com/idor-vulnerability-api-bug-bounty-case-study/",
     "takeaway": "Replay object requests as another tenant; test write too (04-access)."},
]


def status_payload():
    tools = []
    for name, spec in TOOLS.items():
        tools.append({"name": name, "group": spec["group"], "intrusive": spec["intrusive"],
                      "desc": spec["desc"], "installed": shutil.which(spec["bin"]) is not None})
    return {"target": STATE["target"], "authorized": STATE["authorized"], "intrusive": STATE["intrusive"],
            "model": STATE["model"], "claude_key": bool(STATE["api_key"]), "tools": tools}


SYS_PROMPT = (
    "You are a senior cybersecurity analyst assisting with an AUTHORIZED bug-bounty / pentest "
    "engagement. You are given raw output from security tools run against a target the operator "
    "confirmed they are authorized to test. Interpret it: identify likely findings and their class "
    "(OWASP Top 10 / API Top 10), rate severity, flag false positives, and recommend the next "
    "non-destructive steps and which tool or Burp workflow to use. Keep PoCs minimal and "
    "non-destructive; never suggest DoS, out-of-scope testing, or accessing real user data beyond a "
    "minimal proof. Be concise and practical."
)


def call_claude(user_text):
    body = json.dumps({
        "model": STATE["model"], "max_tokens": 8000, "system": SYS_PROMPT,
        "thinking": {"type": "adaptive"},
        "messages": [{"role": "user", "content": user_text}],
    }).encode()
    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages", data=body,
        headers={"x-api-key": STATE["api_key"], "anthropic-version": "2023-06-01",
                 "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=180) as r:
        data = json.loads(r.read())
    return "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/index"):
            b = PAGE.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        elif self.path == "/api/status":
            self._json(status_payload())
        elif self.path == "/intel.json":
            self._json({"updated": "2026-09-26", "source_focus": "Bug-bounty writeups & techniques",
                        "entries": SEED_INTEL})
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        if self.path == "/api/key":
            d = self._body()
            STATE["api_key"] = (d.get("key") or "").strip()
            if d.get("model"):
                STATE["model"] = d["model"].strip()
            self._json({"ok": True, "claude_key": bool(STATE["api_key"]), "model": STATE["model"]})
        elif self.path == "/api/authorize":
            d = self._body()
            target = (d.get("target") or "").strip()
            if not target or not d.get("confirm"):
                STATE.update(target="", authorized=False, intrusive=False)
                return self._json({"ok": False, "error": "A target and the authorization confirmation are both required."}, 400)
            if not host_of(target):
                return self._json({"ok": False, "error": "Could not parse a hostname from that target."}, 400)
            STATE.update(target=target, authorized=True, intrusive=bool(d.get("intrusive")))
            self._json({"ok": True, "target": target, "intrusive": STATE["intrusive"]})
        elif self.path == "/api/deauthorize":
            STATE.update(target="", authorized=False, intrusive=False)
            self._json({"ok": True})
        elif self.path == "/api/run":
            self._run()
        elif self.path == "/api/analyze":
            self._analyze()
        else:
            self._json({"error": "not found"}, 404)

    def _sse(self, line):
        try:
            self.wfile.write(("data: " + json.dumps({"line": line}) + "\n\n").encode())
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            raise

    def _run(self):
        d = self._body()
        name = d.get("tool")
        spec = TOOLS.get(name)
        if not STATE["authorized"]:
            return self._json({"error": "Authorize a target first."}, 403)
        if not spec:
            return self._json({"error": "Unknown tool."}, 400)
        if spec["intrusive"] and not STATE["intrusive"]:
            return self._json({"error": "This tool is intrusive; enable intrusive testing at authorization to run it."}, 403)
        if not shutil.which(spec["bin"]):
            return self._json({"error": spec["bin"] + " is not installed on this machine."}, 400)
        argv = spec["argv"](STATE["target"])
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        try:
            self._sse("$ " + " ".join(argv))
            try:
                proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
            except Exception as e:
                self._sse("[error] failed to start: " + str(e))
                return
            timed = {"v": False}

            def killer():
                timed["v"] = True
                try:
                    proc.kill()
                except Exception:
                    pass
            timer = threading.Timer(RUN_TIMEOUT, killer)
            timer.start()
            n = 0
            try:
                for line in iter(proc.stdout.readline, ""):
                    n += 1
                    if n > MAX_LINES:
                        self._sse("[output truncated at %d lines]" % MAX_LINES)
                        proc.kill()
                        break
                    self._sse(line.rstrip("\n"))
            finally:
                timer.cancel()
                proc.wait()
            if timed["v"]:
                self._sse("[timed out after %ds]" % RUN_TIMEOUT)
            self._sse("[exit %s]" % proc.returncode)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _analyze(self):
        d = self._body()
        ctx = (d.get("context") or "").strip()
        if not ctx:
            return self._json({"error": "Nothing to analyze yet — run a tool first."}, 400)
        if not STATE["api_key"]:
            return self._json({"error": "No Anthropic API key set. Paste it in the Claude box (top-right)."}, 400)
        user = ("Target: %s\n\nTool output to analyze:\n\n%s" % (STATE["target"] or "(unset)", ctx))[:200000]
        try:
            text = call_claude(user)
            self._json({"ok": True, "analysis": text, "model": STATE["model"]})
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read()).get("error", {}).get("message", str(e))
            except Exception:
                msg = str(e)
            self._json({"error": "Claude API error (%s): %s" % (e.code, msg)}, 502)
        except Exception as e:
            self._json({"error": "Analyze failed: %s" % e}, 500)


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Analyst Workbench</title>
<style>
  :root{--bg:#0c1117;--surface:#141b23;--surface2:#1b232d;--ink:#e7edf3;--muted:#8b98a8;--line:#243040;
    --accent:#22b8cf;--accent-ink:#04222a;--ok:#5ecb90;--warn:#f0a35e;--crit:#f0796b;
    --mono:"IBM Plex Mono",ui-monospace,Menlo,monospace;--sans:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color-scheme:dark;}
  *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font-family:var(--sans);font-size:14px;line-height:1.5}
  a{color:var(--accent)}.wrap{max-width:1200px;margin:0 auto;padding:16px}
  header{display:flex;align-items:center;gap:10px;flex-wrap:wrap;border-bottom:1px solid var(--line);padding-bottom:12px}
  header h1{font-size:17px;margin:0;font-weight:600}.spacer{flex:1}
  .pill{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.4px;padding:4px 9px;border-radius:999px;border:1px solid var(--line);color:var(--muted)}
  .pill.warn{color:var(--warn);border-color:var(--warn)}.pill.ok{color:var(--ok);border-color:var(--ok)}
  .bar{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:14px;margin-top:14px}
  .row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
  input[type=text],input[type=password]{flex:1;min-width:200px;font-family:var(--mono);font-size:13px;background:var(--bg);border:1px solid var(--line);color:var(--ink);border-radius:9px;padding:9px 11px}
  input:focus{outline:2px solid var(--accent);border-color:var(--accent)}
  label.cb{display:flex;gap:7px;align-items:center;font-size:13px}label.cb input{width:16px;height:16px;accent-color:var(--accent)}
  button{font-family:inherit;cursor:pointer}
  .btn{background:var(--accent);color:var(--accent-ink);border:none;border-radius:9px;padding:9px 15px;font-weight:600;font-size:13px}
  .btn.ghost{background:transparent;color:var(--ink);border:1px solid var(--line)}.btn.ghost:hover{border-color:var(--accent)}
  .btn:disabled{opacity:.45;cursor:not-allowed}
  .status{font-size:12.5px;color:var(--muted);margin-top:8px}.status b{color:var(--ok)}
  .cols{display:grid;grid-template-columns:290px 1fr;gap:16px;margin-top:16px}
  .panel{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:14px}
  .panel h2{font-size:12px;text-transform:uppercase;letter-spacing:.5px;color:var(--muted);margin:0 0 10px}
  .grp{font-size:11px;font-weight:700;letter-spacing:.5px;color:var(--muted);margin:12px 0 6px}
  .tool{margin:5px 0}.tool button{width:100%;text-align:left;background:var(--surface2);border:1px solid var(--line);color:var(--ink);border-radius:8px;padding:8px 10px;font-size:12.5px}
  .tool button:hover:not(:disabled){border-color:var(--accent)}.tool .t-desc{font-size:11px;color:var(--muted);display:block;margin-top:2px}
  .tag{font-size:9.5px;font-weight:700;text-transform:uppercase;padding:1px 6px;border-radius:999px;border:1px solid var(--line);color:var(--muted)}
  .tag.intr{color:var(--warn);border-color:var(--warn)}.tag.miss{color:var(--crit);border-color:var(--crit)}
  #console{background:#070a0e;border:1px solid var(--line);border-radius:10px;padding:12px;font-family:var(--mono);font-size:12px;white-space:pre-wrap;word-break:break-word;height:50vh;overflow:auto;color:#cfe6ea}
  #console .cmd{color:var(--accent)}#console .meta{color:var(--muted)}
  .actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
  .analysis{background:var(--surface2);border:1px solid var(--line);border-radius:10px;padding:12px;margin-top:10px;white-space:pre-wrap;font-size:13px}
  .note{font-size:12px;color:var(--muted);background:var(--surface2);border:1px dashed var(--line);border-radius:9px;padding:10px;margin-top:12px}.note b{color:var(--warn)}
  details.intel{margin-top:14px}details.intel summary{cursor:pointer;font-weight:600}
  .ientry{border:1px solid var(--line);border-radius:9px;padding:9px;margin-top:8px}.ientry .it{font-weight:600;font-size:13px}.ientry .im{font-size:11px;color:var(--muted);margin-top:3px}
  @media(max-width:820px){.cols{grid-template-columns:1fr}}
</style></head>
<body><div class="wrap">
  <header>
    <h1>🛡️ Analyst Workbench <span style="color:var(--muted);font-weight:400">· local</span></h1>
    <span class="spacer"></span>
    <span class="pill warn">Authorized use only</span>
    <span class="pill" id="key-pill">Claude —</span>
  </header>

  <div class="bar">
    <div class="row">
      <input type="password" id="apikey" placeholder="Anthropic API key (sk-ant-…) — kept in memory only" autocomplete="off">
      <input type="text" id="model" placeholder="model" style="max-width:170px;flex:0 0 auto">
      <button class="btn" id="key-btn">Save key</button>
    </div>
    <div class="status">Get a key at <a href="https://console.anthropic.com/settings/keys" target="_blank" rel="noopener">console.anthropic.com/settings/keys</a>. It stays in this process's memory and is never written to disk.</div>
  </div>

  <div class="bar">
    <div class="row">
      <input type="text" id="target" placeholder="https://app.example.com — a target you are authorized to test" autocomplete="off" spellcheck="false">
      <button class="btn" id="auth-btn">Authorize</button>
      <button class="btn ghost" id="deauth-btn" hidden>Change target</button>
    </div>
    <div class="row" style="margin-top:10px"><label class="cb"><input type="checkbox" id="confirm"> I own this target or it is explicitly in an authorized program scope, and I will follow the rules of engagement.</label></div>
    <div class="row" style="margin-top:6px"><label class="cb"><input type="checkbox" id="intrusive"> Enable intrusive scans (nuclei, nmap, sqlmap, dalfox) — only if active testing is permitted.</label></div>
    <div class="status" id="status">Enter a target and confirm authorization to begin.</div>
  </div>

  <div class="cols">
    <div class="panel">
      <h2>Actions</h2>
      <div id="tools"><div class="status">Authorize a target to enable tools.</div></div>
      <div class="note"><b>Scope-locked:</b> every tool runs only against the authorized target above, with fixed non-destructive commands.</div>
      <details class="intel"><summary>Threat intel</summary><div id="intel"></div></details>
    </div>
    <div class="panel">
      <h2>Live output</h2>
      <div id="console"><span class="meta">Console ready. Run a tool to see live output.</span></div>
      <div class="actions">
        <button class="btn" id="analyze-btn" disabled>Analyze with Claude</button>
        <button class="btn ghost" id="clear-btn">Clear</button>
      </div>
      <div class="analysis" id="analysis" hidden></div>
    </div>
  </div>
</div>
<script>
var S={authorized:false,running:false};
function $(s){return document.querySelector(s);}
function el(t,c,h){var e=document.createElement(t);if(c)e.className=c;if(h!=null)e.innerHTML=h;return e;}
function esc(s){return String(s).replace(/[&<>]/g,function(m){return{'&':'&amp;','<':'&lt;','>':'&gt;'}[m];});}
function cput(line,cls){var c=$('#console');var d=el('div',cls||null);d.textContent=line;c.appendChild(d);c.scrollTop=c.scrollHeight;}
function loadStatus(){fetch('/api/status').then(function(r){return r.json();}).then(function(d){
  S.authorized=d.authorized;
  var kp=$('#key-pill');kp.textContent='Claude '+(d.claude_key?'key set':'no key');kp.className='pill '+(d.claude_key?'ok':'warn');
  if(!$('#model').value)$('#model').value=d.model||'claude-opus-5';
  if(d.authorized){$('#status').innerHTML='Authorized: <b>'+esc(d.target)+'</b>'+(d.intrusive?' · intrusive enabled':' · passive only');
    $('#target').value=d.target;$('#target').disabled=true;$('#confirm').checked=true;$('#confirm').disabled=true;$('#intrusive').checked=d.intrusive;$('#intrusive').disabled=true;$('#auth-btn').hidden=true;$('#deauth-btn').hidden=false;
  }else{$('#target').disabled=false;$('#confirm').disabled=false;$('#intrusive').disabled=false;$('#auth-btn').hidden=false;$('#deauth-btn').hidden=true;}
  renderTools(d.tools,d.authorized,d.intrusive);$('#analyze-btn').disabled=!d.authorized;
});}
function renderTools(tools,authorized,intrusive){var box=$('#tools');box.innerHTML='';
  if(!authorized){box.appendChild(el('div','status','Authorize a target to enable tools.'));return;}
  var groups={};tools.forEach(function(t){(groups[t.group]=groups[t.group]||[]).push(t);});
  Object.keys(groups).forEach(function(g){box.appendChild(el('div','grp',g));
    groups[g].forEach(function(t){var wrap=el('div','tool');var b=el('button');
      var label='<span>'+esc(t.name)+'</span>';if(t.intrusive)label+=' <span class="tag intr">intrusive</span>';if(!t.installed)label+=' <span class="tag miss">not installed</span>';
      b.innerHTML=label+'<span class="t-desc">'+esc(t.desc)+'</span>';
      b.disabled=!t.installed||(t.intrusive&&!intrusive)||S.running;
      b.addEventListener('click',function(){runTool(t.name);});wrap.appendChild(b);box.appendChild(wrap);});});}
function setRunning(v){S.running=v;loadStatus();}
function runTool(name){if(S.running)return;setRunning(true);cput('','');
  fetch('/api/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({tool:name})}).then(function(resp){
    if(!resp.ok){return resp.json().then(function(e){cput('[error] '+(e.error||resp.status),'meta');setRunning(false);});}
    var reader=resp.body.getReader(),dec=new TextDecoder(),buf='';
    function pump(){return reader.read().then(function(res){if(res.done){setRunning(false);return;}
      buf+=dec.decode(res.value,{stream:true});var blocks=buf.split('\n\n');buf=blocks.pop();
      blocks.forEach(function(blk){var line=blk.split('\n').filter(function(l){return l.indexOf('data:')===0;}).map(function(l){return l.slice(5).trim();}).join('');
        if(!line)return;try{var o=JSON.parse(line);if(o.line!=null){var cls=o.line.indexOf('$ ')===0?'cmd':(o.line.indexOf('[')===0?'meta':null);cput(o.line,cls);}}catch(e){}});
      return pump();});}
    return pump();}).catch(function(e){cput('[error] '+e,'meta');setRunning(false);});}
function analyze(){var ctx=$('#console').innerText.trim();if(!ctx){alert('Run a tool first.');return;}
  var a=$('#analysis');a.hidden=false;a.textContent='Analyzing with Claude…';
  fetch('/api/analyze',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({context:ctx.slice(-60000)})}).then(function(r){return r.json();}).then(function(d){a.textContent=d.error?('Error: '+d.error):(d.analysis||'(no response)');}).catch(function(e){a.textContent='Error: '+e;});}
function loadIntel(){fetch('/intel.json').then(function(r){return r.json();}).then(function(d){var box=$('#intel');box.innerHTML='';
  (d.entries||[]).forEach(function(e){var it=el('div','ientry');it.appendChild(el('div','it',esc(e.title)));var a=el('a');a.href=e.url;a.target='_blank';a.rel='noopener';a.textContent=(e.class||'')+' · '+(e.source||'');var m=el('div','im');m.appendChild(a);it.appendChild(m);box.appendChild(it);});}).catch(function(){});}
$('#key-btn').addEventListener('click',function(){fetch('/api/key',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({key:$('#apikey').value,model:$('#model').value})}).then(function(r){return r.json();}).then(function(){$('#apikey').value='';loadStatus();});});
$('#auth-btn').addEventListener('click',function(){fetch('/api/authorize',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:$('#target').value,confirm:$('#confirm').checked,intrusive:$('#intrusive').checked})}).then(function(r){return r.json();}).then(function(d){if(!d.ok){alert(d.error||'Authorization failed');return;}loadStatus();});});
$('#deauth-btn').addEventListener('click',function(){fetch('/api/deauthorize',{method:'POST'}).then(loadStatus);});
$('#analyze-btn').addEventListener('click',analyze);
$('#clear-btn').addEventListener('click',function(){$('#console').innerHTML='<span class="meta">Cleared.</span>';$('#analysis').hidden=true;});
loadStatus();loadIntel();
</script></body></html>"""


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print("Analyst Workbench — http://127.0.0.1:%d" % PORT)
    print("AUTHORIZED USE ONLY. Localhost only. Paste your Anthropic API key in the UI.")
    print("Ctrl+C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
