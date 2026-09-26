"""Analyst Workbench — local server for authorized security testing.

Runs on your own Kali box, binds to localhost only, and executes an allowlist of
security tools ONLY against a target you have confirmed you are authorized to test.
Integrates with Claude (Anthropic API) so the cybersecurity analyst reasons over
the collected output.

    python3 server.py            # serves http://127.0.0.1:2000

AUTHORIZED USE ONLY. Test assets you own or are explicitly permitted to test.
"""
import os
import shutil
import subprocess
import threading
import json
from pathlib import Path

from flask import Flask, request, Response, jsonify, send_from_directory

import tools as tool_mod

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
PORT = int(os.environ.get("WORKBENCH_PORT", "2000"))
MODEL = os.environ.get("ANTHROPIC_MODEL", "claude-opus-5")
RUN_TIMEOUT = int(os.environ.get("WORKBENCH_RUN_TIMEOUT", "600"))  # seconds per tool
MAX_LINES = int(os.environ.get("WORKBENCH_MAX_LINES", "4000"))     # output cap per run

app = Flask(__name__, static_folder=str(HERE / "static"), static_url_path="")

# Server-side session state (single local operator).
STATE = {"target": "", "authorized": False, "intrusive": False}


def _sys_prompt():
    return (
        "You are a senior cybersecurity analyst assisting with an AUTHORIZED bug-bounty / "
        "pentest engagement. You are given raw output from security tools run against a target "
        "the operator has confirmed they are authorized to test. Interpret the output: identify "
        "likely findings and their vulnerability class (OWASP Top 10 / API Top 10), rate severity, "
        "call out false positives, and recommend the next non-destructive steps and which tool or "
        "Burp workflow to use. Keep proofs-of-concept minimal and non-destructive; never suggest "
        "DoS, destructive actions, out-of-scope testing, or accessing real user data beyond a "
        "minimal proof. Be concise and practical."
    )


@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.get("/intel.json")
def intel():
    f = REPO / "threat-intel" / "intel.json"
    if f.exists():
        return Response(f.read_text(encoding="utf-8"), mimetype="application/json")
    return jsonify({"updated": None, "entries": []})


@app.get("/api/status")
def status():
    return jsonify({
        "target": STATE["target"], "authorized": STATE["authorized"],
        "intrusive": STATE["intrusive"], "model": MODEL,
        "claude_key": bool(os.environ.get("ANTHROPIC_API_KEY")),
        "tools": tool_mod.list_tools(None),
    })


@app.post("/api/authorize")
def authorize():
    data = request.get_json(force=True, silent=True) or {}
    target = (data.get("target") or "").strip()
    confirm = bool(data.get("confirm"))
    if not target or not confirm:
        STATE.update(target="", authorized=False, intrusive=False)
        return jsonify({"ok": False, "error": "A target and the authorization confirmation are both required."}), 400
    if not tool_mod.host_of(target):
        return jsonify({"ok": False, "error": "Could not parse a hostname from that target."}), 400
    STATE.update(target=target, authorized=True, intrusive=bool(data.get("intrusive")))
    return jsonify({"ok": True, "target": target, "intrusive": STATE["intrusive"], "host": tool_mod.host_of(target)})


@app.post("/api/deauthorize")
def deauthorize():
    STATE.update(target="", authorized=False, intrusive=False)
    return jsonify({"ok": True})


def _sse(line):
    return "data: " + json.dumps({"line": line}) + "\n\n"


@app.post("/api/run")
def run():
    data = request.get_json(force=True, silent=True) or {}
    name = data.get("tool")
    spec = tool_mod.TOOLS.get(name)
    if not STATE["authorized"]:
        return jsonify({"error": "Authorize a target first."}), 403
    if not spec:
        return jsonify({"error": "Unknown tool."}), 400
    if spec["intrusive"] and not STATE["intrusive"]:
        return jsonify({"error": "This tool is intrusive; enable intrusive testing at authorization to run it."}), 403
    if not shutil.which(spec["bin"]):
        return jsonify({"error": spec["bin"] + " is not installed on this machine."}), 400

    argv = spec["argv"](STATE["target"])  # target is fixed to the authorized one

    def generate():
        yield _sse("$ " + " ".join(argv))
        try:
            proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, bufsize=1)
        except Exception as e:  # noqa: BLE001
            yield _sse("[error] failed to start: " + str(e))
            yield "event: done\ndata: {}\n\n"
            return

        timed_out = {"v": False}

        def killer():
            timed_out["v"] = True
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass
        timer = threading.Timer(RUN_TIMEOUT, killer)
        timer.start()
        n = 0
        try:
            for line in iter(proc.stdout.readline, ""):
                n += 1
                if n > MAX_LINES:
                    yield _sse("[output truncated at %d lines]" % MAX_LINES)
                    proc.kill()
                    break
                yield _sse(line.rstrip("\n"))
        finally:
            timer.cancel()
            proc.wait()
        if timed_out["v"]:
            yield _sse("[timed out after %ds]" % RUN_TIMEOUT)
        yield _sse("[exit %s]" % proc.returncode)
        yield "event: done\ndata: {}\n\n"

    return Response(generate(), mimetype="text/event-stream")


@app.post("/api/analyze")
def analyze():
    data = request.get_json(force=True, silent=True) or {}
    context = (data.get("context") or "").strip()
    if not context:
        return jsonify({"error": "Nothing to analyze yet — run a tool first."}), 400
    if not os.environ.get("ANTHROPIC_API_KEY"):
        return jsonify({"error": "ANTHROPIC_API_KEY is not set. Add it to .env (see .env.example)."}), 400
    try:
        import anthropic
    except ImportError:
        return jsonify({"error": "The 'anthropic' package is not installed. Run: pip install -r requirements.txt"}), 500

    user = ("Target: %s\n\nTool output to analyze:\n\n%s" % (STATE["target"] or "(unset)", context))[:200000]
    try:
        client = anthropic.Anthropic()
        resp = client.messages.create(
            model=MODEL, max_tokens=8000,
            system=_sys_prompt(),
            thinking={"type": "adaptive"},
            messages=[{"role": "user", "content": user}],
        )
        text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text")
        return jsonify({"ok": True, "analysis": text, "model": MODEL})
    except anthropic.APIStatusError as e:  # noqa: BLE001
        return jsonify({"error": "Claude API error: %s" % e}), 502
    except Exception as e:  # noqa: BLE001
        return jsonify({"error": "Analyze failed: %s" % e}), 500


if __name__ == "__main__":
    print("Analyst Workbench (local) — http://127.0.0.1:%d" % PORT)
    print("AUTHORIZED USE ONLY. Bind: localhost. Model: %s" % MODEL)
    # host is fixed to localhost so the runner is never exposed on the network.
    app.run(host="127.0.0.1", port=PORT, threaded=True)
