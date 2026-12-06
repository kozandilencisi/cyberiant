"""CYBERIANT command-line interface.

The full command surface (ask, search, research, deepsearch, learn, cve, memory,
archive, payloads, scenario, agent, backup, doctor, models, setup, serve, ...) is
implemented across the Typer sub-apps registered below.
"""
from __future__ import annotations

import importlib
import platform
import sys

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from . import __version__, config, db, llm, ollama
from .paths import DB_PATH, HOME

# Windows consoles default to a legacy codepage (e.g. cp1254 on Turkish Windows),
# which raises UnicodeEncodeError on repo names/emoji. Force UTF-8 with replacement
# so no command ever crashes on output encoding.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    except Exception:  # noqa: BLE001
        pass

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  help="CYBERIANT — local, persistent cybersecurity intelligence brain.")
console = Console()


@app.command()
def version() -> None:
    """Show the CYBERIANT version."""
    console.print(f"CYBERIANT {__version__}")


@app.command()
def setup(
    yes: bool = typer.Option(False, "--yes", "-y", help="non-interactive: fetch only the default model"),
    model: list[str] = typer.Option(None, "--model", "-m", help="extra model keys to also download (qwen-coder|mini)"),
) -> None:
    """First-run setup: download the default model (+optional extras) and the embedding backend (Ollama)."""
    from . import dist
    raise typer.Exit(dist.first_run_setup(assume_yes=yes, extra_models=list(model or [])))


@app.command()
def serve() -> None:
    """Start the bundled engine (model-check + GPU/CPU auto-select, localhost-only) and open the console."""
    from . import serve as _serve
    raise typer.Exit(_serve.serve([]))


@app.command()
def init() -> None:
    """Create the data brain (directories + database)."""
    from .paths import ensure_dirs
    ensure_dirs()
    db.init_db()
    console.print(f"[green]Initialised[/] brain at {HOME}")


@app.command()
def status() -> None:
    """Show brain + model status."""
    db.init_db()
    s = db.stats()
    chat_ok, chat_label = llm.health()
    emb_ok = ollama.health()
    t = Table(show_header=False, title="CYBERIANT status")
    t.add_row("Version", __version__)
    t.add_row("Data home", str(HOME))
    t.add_row("Database", str(DB_PATH))
    t.add_row("Chat model", f"{llm.model()}  [{'green' if chat_ok else 'red'}]({chat_label})[/]")
    t.add_row("Embeddings",
              f"{config.get('llm.embed_model')}  [{'green' if emb_ok else 'red'}](ollama {config.get('llm.ollama_host')})[/]")
    # egress policy (net.py): internet is read-only; documents are never uploaded
    _inet = str(config.get("security.allow_internet", True)).strip().lower() in ("1", "true", "yes", "on")
    t.add_row("Internet", "[green]read-only[/] — reads allowed, uploads blocked" if _inet
              else "[yellow]air-gapped[/] — no network egress")
    # cross-encoder reranker (crossencoder.py)
    try:
        from . import crossencoder
        if str(config.get("retrieval.cross_encoder", True)).strip().lower() not in ("1", "true", "yes", "on"):
            _ce = "off (disabled in config)"
        elif crossencoder.available():
            _ce = f"[green]on[/] ({crossencoder._model_name()})"
        else:
            _ce = "[yellow]enabled, model not fetched[/] — run `cyberiant setup`"
    except Exception:
        _ce = "unavailable"
    t.add_row("Reranker", _ce)
    t.add_row("Knowledge", str(s["knowledge"]))
    t.add_row("CVEs", str(s["cve"]))
    t.add_row("Investigations", str(s["investigations"]))
    t.add_row("Feedback", str(s["feedback"]))
    console.print(t)


@app.command()
def models(tools: bool = typer.Option(False, "--tools", help="Probe each Ollama model for tool-calling (slow).")) -> None:
    """List available chat models (the active one plus swappable Ollama models)."""
    console.print(f"Active provider: [bold]{llm.provider()}[/]   model: [bold]{llm.model()}[/]")
    if not ollama.health():
        console.print("[yellow]Ollama not reachable[/] — only the llama.cpp provider is available.")
        return
    cols = ["Ollama model", "Size"] + (["Tools"] if tools else [])
    t = Table(*cols)
    for m in ollama.list_models():
        name = m.get("name", "")
        size = f"{round(m.get('size', 0) / 1e9, 1)} GB"
        row = [name, size] + ([("yes" if ollama.supports_tools(name) else "no")] if tools else [])
        t.add_row(*row)
    console.print(t)


@app.command()
def doctor() -> None:
    """Check environment, dependencies, models, and the brain."""
    console.print(f"[bold]CYBERIANT doctor[/] — v{__version__}")
    console.print(f"Python {platform.python_version()}  ({sys.executable})")
    for d in ["numpy", "httpx", "typer", "rich", "networkx", "pypdf", "bs4", "docx", "feedparser", "sqlite_vec"]:
        try:
            importlib.import_module(d)
            console.print(f"  [green]ok[/]      {d}")
        except Exception as e:  # noqa: BLE001
            console.print(f"  [red]MISSING[/] {d}: {e}")
    try:
        import sqlite3
        import sqlite_vec
        c = sqlite3.connect(":memory:")
        c.enable_load_extension(True)
        sqlite_vec.load(c)
        console.print(f"  [green]ok[/]      sqlite-vec {c.execute('select vec_version()').fetchone()[0]}")
    except Exception as e:  # noqa: BLE001
        console.print(f"  [red]FAIL[/]    sqlite-vec load: {e}")

    chat_ok, chat_label = llm.health()
    console.print(("  [green]ok[/]      " if chat_ok else "  [red]FAIL[/]    ")
                  + f"chat backend: {chat_label}  (model {llm.model()})")

    if ollama.health():
        names = ollama.model_names()
        em = str(config.get("llm.embed_model"))
        console.print(("  [green]ok[/]      " if any(em in n for n in names) else "  [red]MISSING[/] ")
                      + f"embed model {em}   ({len(names)} Ollama models present)")
    else:
        console.print("  [red]FAIL[/]    Ollama unreachable (needed for embeddings)")

    try:
        db.init_db()
        s = db.stats()
        console.print(f"  [green]ok[/]      database ({s['knowledge']} knowledge, {s['cve']} CVE)")
    except Exception as e:  # noqa: BLE001
        console.print(f"  [red]FAIL[/]    database: {e}")


def _learn_file(path: str, category: str = None, verified: bool = False) -> None:
    """Ingest a document (or folder) into the brain: chunk, embed, store."""
    from pathlib import Path
    from . import ingest
    p = Path(path).expanduser()
    if not p.exists():
        console.print(f"[red]not found:[/] {p}")
        raise typer.Exit(1)
    if not ollama.health():
        console.print("[red]Ollama not reachable[/] (needed for embeddings).")
        raise typer.Exit(1)
    db.init_db()
    res = ingest.ingest_path(
        p, category=category,
        verification="verified" if verified else "unverified",
        confidence=0.8 if verified else 0.5,
    )
    added = skipped = 0
    for r in res:
        if "error" in r:
            console.print(f"  [red]error[/] {r['file']}: {r['error']}")
        else:
            console.print(f"  [green]+{r['added']}[/] (skip {r['skipped']}) {escape(r['file'])}  ({r['category']})")
            added += r["added"]
            skipped += r["skipped"]
    console.print(f"[bold]Learned {added} new chunks[/] ({skipped} duplicates skipped).")


@app.command()
def search(query: str = typer.Argument(...), k: int = typer.Option(8, "-k")) -> None:
    """Hybrid semantic + keyword search of the brain."""
    from . import retrieval
    db.init_db()
    hits = retrieval.search(query, k=k)
    if not hits:
        console.print("[yellow]no matches[/]")
        return
    for h in hits:
        console.print(f"[bold cyan]{h['score']}[/]  ({h['category']}/{h['verification']})  {escape(h['title'])}")
        preview = " ".join(h["content"][:220].split())
        console.print("   " + escape(preview) + "…")
        console.print(f"   [dim]{escape(h['source'])}[/]")


@app.command()
def ask(
    question: str = typer.Argument(...),
    k: int = typer.Option(6, "-k", help="How many knowledge chunks to retrieve."),
    sources: bool = typer.Option(False, "--sources/--no-sources",
                                 help="Also print the list of retrieved sources (off by default)."),
    deep: bool = typer.Option(False, "--deep",
                              help="Decompose into sub-questions + map-reduce retrieve (better recall)."),
    persona: str = typer.Option("", "--persona",
                                help="web|ad|cloud|reversing|network|analyst (auto-selected if blank)."),
) -> None:
    """Answer a question using the brain (retrieval-augmented) via the active chat model."""
    from . import retrieval
    db.init_db()
    ok, label = llm.health()
    if not ok:
        console.print(f"[red]chat backend unreachable:[/] {label}")
        raise typer.Exit(1)
    if deep:
        from . import reasoning
        hits = reasoning.deep_retrieve(question, k=k)
    else:
        hits = retrieval.search(question, k=k)
    from . import episodic, prompts
    episodic.record_last_answer(question, [h["id"] for h in hits])
    context, _nonce = prompts.frame_context(hits)   # nonce-framed = injection-hardened
    from . import personas as _pers
    _pkey = persona if persona in _pers.PERSONAS else _pers.pick(question)
    cite_rule = (
        "Where the REFERENCE KNOWLEDGE adds specifics, evidence, or CVEs, cite those parts inline using "
        "each source's bracketed number, e.g. [1] or [3] (never the literal '[n]')."
        if sources else
        "Write a clean, self-contained answer with NO citation markers or source numbers."
    )
    system = (
        f"You are CYBERIANT. {_pers.preamble(_pkey)} Answer the question fully and accurately by "
        "COMBINING two sources: (1) your own expert knowledge of cybersecurity, and (2) the REFERENCE "
        "KNOWLEDGE retrieved from the local brain below. Give a complete, direct answer from your own "
        "expertise and integrate the REFERENCE KNOWLEDGE where it adds specifics, evidence, or CVEs. "
        f"{cite_rule} If the references are thin, tangential, or empty, answer from your own knowledge. "
        "Be concise and well-structured: make each key point once, use at most two or three concrete "
        "examples, and never repeat yourself or pad the answer with near-duplicate items. "
        + prompts.injection_guard(_nonce) +
        " Never fabricate CVE details, sources, or citations."
    )
    user = (
        f"REFERENCE KNOWLEDGE (retrieved from the brain):\n"
        f"{context or '(nothing relevant retrieved -- answer from your own expert knowledge)'}\n\n"
        f"QUESTION: {question}"
    )
    console.print(f"[dim]persona: {_pers.label(_pkey)}[/]")
    with console.status("thinking…"):
        out = llm.chat([{"role": "system", "content": system}, {"role": "user", "content": user}],
                       max_tokens=llm.effort_max_tokens())
    answer = (out["content"] or "").strip()
    console.print(answer if answer else "(no answer)", markup=False)
    if sources and hits:
        console.print("\n[dim]sources:[/]")
        for i, h in enumerate(hits):
            console.print(f"  [{i + 1}] {h['source']}  ({h['category']}/{h['verification']})", markup=False)


@app.command()
def cve(
    cve_id: str = typer.Argument(..., help="e.g. CVE-2026-6460"),
    offline: bool = typer.Option(False, "--offline", help="Use cache/DB only; no network."),
) -> None:
    """Look up a CVE (NVD, cache-first), store it in the brain, and show it."""
    from . import research
    db.init_db()
    cid = cve_id.upper().strip()
    rec = research.cached_or_db(cid) if offline else research.fetch_cve(cid)
    if not rec:
        tail = "" if offline else " (no NVD data or network failed)"
        console.print(f"[yellow]not found:[/] {cid}{tail}")
        raise typer.Exit(1)
    is_new = research.store_cve(rec)
    t = Table(show_header=False, title=cid)
    t.add_row("Severity", f"{rec.get('severity') or '?'}  (CVSS {rec.get('cvss')})")
    t.add_row("Attack vector", str(rec.get("attack_vector")))
    t.add_row("CWE", rec.get("root_cause") or "-")
    t.add_row("Exploitation", str(rec.get("exploitation")))
    t.add_row("Products", escape((rec.get("products") or "-")[:200]))
    t.add_row("Published", str(rec.get("published")))
    console.print(t)
    console.print(escape((rec.get("description") or "")[:600]))
    console.print(f"[dim]{'stored (new)' if is_new else 'updated'} · source NVD[/]")


@app.command()
def research(
    action: str = typer.Argument("run", help="run | import | status | pause | resume"),
    days: int = typer.Option(7, "--days", help="run: look back this many days on NVD"),
    max_items: int = typer.Option(None, "--max", help="run: cap CVEs fetched this cycle"),
) -> None:
    """Research operations: autonomous learning cycle ('run'), migrate the intel-cache ('import'), or control the loop."""
    from . import learning
    from . import research as R
    db.init_db()
    if action == "run":
        if not ollama.health():
            console.print("[red]Ollama not reachable[/] (needed to embed).")
            raise typer.Exit(1)
        console.print("[dim]learning cycle: fetching recent CVEs from NVD…[/]")
        res = learning.run_cycle(days=days, max_items=max_items)
        if res.get("error"):
            console.print(f"[yellow]cycle held:[/] {res['error']}")
            return
        console.print(f"[bold]cycle complete[/]: fetched {res.get('fetched', 0)}, "
                      f"[green]{res.get('cves_new', 0)} new[/], {res.get('cves_seen', 0)} already known")
        if res.get("graph"):
            console.print(f"  graph: {res['graph']['nodes']} nodes / {res['graph']['edges']} edges")
        if "dataset_examples" in res:
            console.print(f"  training set: {res['dataset_examples']} verified examples")
        if res.get("errors"):
            console.print(f"  [yellow]{len(res['errors'])} item error(s)[/]")
    elif action == "import":
        if not ollama.health():
            console.print("[red]Ollama not reachable[/] (needed to embed CVE summaries).")
            raise typer.Exit(1)
        res = R.import_cache()
        console.print(f"[bold]Imported {res['imported']} CVEs[/] from cache "
                      f"({res['files']} files, {res['failed']} failed).")
    elif action == "kev":
        if not ollama.health():
            console.print("[red]Ollama not reachable[/] (needed to embed).")
            raise typer.Exit(1)
        console.print("[dim]fetching CISA Known Exploited Vulnerabilities…[/]")
        res = R.import_kev(max_items=(max_items or 60))
        if res.get("error"):
            console.print(f"[yellow]KEV fetch failed:[/] {res['error']}")
        else:
            console.print(f"[bold]Imported {res['imported']} KEV entries[/] "
                          f"(of {res['considered']} considered; confirmed exploited in the wild).")
    elif action == "status":
        s = learning.read_status()
        console.print(f"cycles run: {s.get('cycles_run', 0)} · paused: {s.get('paused', False)} "
                      f"· last: {s.get('last_cycle_at', 'never')}")
        if s.get("last_cycle"):
            console.print(f"  last cycle: {s['last_cycle']}")
        for e in (s.get("errors_recent") or [])[-3:]:
            console.print(f"  [dim]{escape(str(e))}[/]")
    elif action == "pause":
        learning.set_paused(True)
        console.print("[yellow]learning paused[/]")
    elif action == "resume":
        learning.set_paused(False)
        console.print("[green]learning resumed[/]")
    else:
        console.print(f"[yellow]unknown action:[/] {action}  (run | import | kev | status | pause | resume)")


@app.command()
def recon(
    domain: str = typer.Argument(..., help="apex domain, host, or URL — e.g. example.com"),
    resolve: bool = typer.Option(True, "--resolve/--no-resolve", help="resolve each subdomain to its IP(s)."),
    limit: int = typer.Option(0, "--limit", help="cap how many subdomains to resolve (0 = all)."),
    as_json: bool = typer.Option(False, "--json", help="emit raw JSON instead of tables."),
    save: bool = typer.Option(False, "--save", help="store the findings in the brain (needs embeddings)."),
) -> None:
    """Passively map a domain's subdomains and their IPs (Certificate Transparency + DNS).

    OSINT only — uses public CT logs and name resolution; sends no traffic to the
    target's services beyond DNS. Run only on domains you own or are authorized to map.
    """
    from . import recon as _recon
    dom = _recon.normalize_domain(domain)
    if not dom or "." not in dom:
        console.print(f"[red]not a valid domain:[/] {escape(domain)}")
        raise typer.Exit(1)

    with console.status(f"reconning {dom} …") as _st:
        data = _recon.enumerate_domain(
            dom, do_resolve=resolve, limit=limit,
            progress=lambda m: _st.update(m))

    if as_json:
        import json
        console.print_json(json.dumps(data))
        raise typer.Exit(0)

    if data["ct_error"]:
        if not config.get("security.allow_internet", True):
            console.print("[yellow]internet is off (security.allow_internet=false) — "
                          "Certificate Transparency lookup skipped; DNS only.[/]")
        else:
            console.print("[yellow]Certificate Transparency lookup failed (crt.sh unreachable/rate-limited) — "
                          "showing what DNS could resolve.[/]")

    subs = data["subdomains"]
    if not subs or (len(subs) == 1 and subs[0] == dom and not data["hosts"][0:1]):
        console.print(f"[yellow]no subdomains discovered for[/] {dom}")

    # 1) per-host -> IPs
    if resolve and data["hosts"]:
        t = Table("subdomain", "IP address(es)", title=f"{dom} — subdomains → IPs")
        for h in data["hosts"]:
            ips = ", ".join(h["ips"]) if h["ips"] else "[dim](no A/AAAA record)[/]"
            t.add_row(escape(h["host"]), ips)
        console.print(t)
    elif not resolve:
        t = Table("subdomain", title=f"{dom} — subdomains (not resolved)")
        for s in subs:
            t.add_row(escape(s))
        console.print(t)

    # 2) grouped by IP (infrastructure clustering — the "linked" view)
    if resolve and data["by_ip"]:
        g = Table("IP address", "# hosts", "subdomains sharing this IP",
                  title="hosts grouped by IP (shared infrastructure)")
        for ip, hs in data["by_ip"].items():
            g.add_row(escape(ip), str(len(hs)), escape(", ".join(hs)))
        console.print(g)

    s = data["stats"]
    console.print(f"[dim]{s['subdomains']} subdomains · {s['resolved']} resolved · "
                  f"{s['distinct_ips']} distinct IPs · {s['unresolved']} unresolved[/]")

    if save and (subs and len(subs) > 0):
        try:
            if not ollama.health():
                console.print("[yellow]--save skipped:[/] Ollama/embeddings not reachable.")
            else:
                from . import embeddings, vectorstore
                from .db import content_hash, new_uuid, now_iso
                lines = [f"Passive recon of {dom}.",
                         f"Subdomains ({s['subdomains']}): " + ", ".join(subs[:200])]
                for ip, hs in data["by_ip"].items():
                    lines.append(f"IP {ip}: " + ", ".join(hs))
                content = "\n".join(lines)
                conn = vectorstore.vconnect()
                try:
                    h = content_hash(content)
                    if not conn.execute("SELECT 1 FROM knowledge WHERE hash=?", (h,)).fetchone():
                        vec = embeddings.embed_one(content)
                        vectorstore.ensure_table(conn, len(vec))
                        cur = conn.execute(
                            "INSERT INTO knowledge(uuid,title,content,category,source_ref,confidence,"
                            "verification_status,hash,tokens,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                            (new_uuid(), f"recon:{dom}", content, "recon", f"crt.sh+dns:{dom}", 0.8,
                             "verified", h, len(content) // 4, now_iso(), now_iso()))
                        vectorstore.add(conn, cur.lastrowid, vec)
                        conn.commit()
                        console.print(f"[green]saved to brain[/] (recon:{dom})")
                    else:
                        console.print("[dim]already in brain (unchanged).[/]")
                finally:
                    conn.close()
        except Exception as e:  # noqa: BLE001
            console.print(f"[yellow]--save failed:[/] {escape(str(e))}")


@app.command()
def auto(
    goal: str = typer.Argument(..., help="what to accomplish, e.g. 'map and fingerprint example.com'"),
    target: list[str] = typer.Option(None, "--target", "-t",
                                     help="authorized scope: domain/host/IP/CIDR (repeatable or comma-separated)."),
    steps: int = typer.Option(14, "--steps", help="max autonomous steps."),
    yes: bool = typer.Option(False, "--yes", help="skip the one-time authorization confirmation."),
) -> None:
    """Autonomous operator — the model PICKS and RUNS built-in recon/scan tools to reach a goal.

    Active but non-destructive (recon, DNS, HTTP, TLS, TCP port scan, CVE, RDAP), confined to the
    authorized scope. No per-step approval. Use ONLY on systems you own or are authorized to test.
    """
    import json as _json
    import re as _re
    from . import autops
    scope_items: list[str] = []
    for t in (target or []):
        scope_items += [s.strip() for s in t.split(",") if s.strip()]
    if not scope_items:
        scope_items = _re.findall(r"\b(?:\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9-]+(?:\.[a-z0-9-]+)+)\b", goal.lower())[:4]
    if not scope_items:
        console.print("[red]no target in scope[/] — pass --target <domain|host|IP|CIDR>.")
        raise typer.Exit(1)

    ok, label = llm.health()
    if not ok:
        console.print(f"[red]chat backend unreachable:[/] {label} — start the engine (Start CYBERIANT.bat).")
        raise typer.Exit(1)

    console.print(f"[bold bright_cyan]:: AUTONOMOUS OPERATOR ::[/]  goal: {escape(goal)}")
    console.print(f"[dim]authorized scope:[/] [cyan]{', '.join(scope_items)}[/]")
    console.print("[yellow]Active, NON-DESTRUCTIVE recon + port scanning will run with NO per-step approval.[/]")
    if not yes:
        if not typer.confirm("Confirm you OWN or are AUTHORIZED to actively test this scope?", default=False):
            console.print("[dim]aborted — authorization not confirmed.[/]")
            raise typer.Exit(1)
    db.init_db()

    def ev(kind: str, p: dict) -> None:
        if kind == "plan":
            th = p.get("thought") or ""
            if th:
                console.print(f"[dim]#{p.get('step')} ·[/] {escape(th)}")
        elif kind == "action":
            console.print(f"[bold cyan]  → {p.get('name')}[/] [dim]{escape(_json.dumps(p.get('args', {})))}[/]")
        elif kind == "result":
            console.print(escape(p.get("text") or ""), markup=False)
        elif kind == "done":
            console.print(f"\n[bold green]■ FINDINGS[/]")
            console.print(escape(p.get("summary") or "(no summary)"), markup=False)

    res = autops.run(goal, scope_items, max_steps=steps, on_event=ev)

    findings = res.get("findings") or []
    if findings:
        colour = {"validated": "bold red", "demonstrated": "bold red", "suspected": "yellow",
                  "identified": "cyan", "discovered": "dim"}
        ft = Table("status", "conf", "finding", title="findings (independently verified)")
        for f in findings:
            ft.add_row(f"[{colour.get(f['status'], 'white')}]{f['status']}[/]",
                       f"{f['confidence']:.2f}", escape(f["title"]))
        console.print()
        console.print(ft)
        for f in findings:
            if f["status"] in ("validated", "demonstrated", "suspected"):
                console.print(f"\n[bold]{escape(f['title'])}[/]  [dim]({f['status']}, conf {f['confidence']:.2f})[/]")
                if f["evidence"]:
                    console.print(f"  evidence: {escape(f['evidence'])}", markup=False)
                if f["impact"]:
                    console.print(f"  impact: {escape(f['impact'])}", markup=False)
                if f["recommendation"]:
                    console.print(f"  fix: {escape(f['recommendation'])}", markup=False)
    else:
        console.print("\n[dim]no evidence-bound findings produced[/]")

    console.print(f"\n[dim]{len(res['steps'])} actions · {len(res['hosts'])} hosts · "
                  f"{len(res['ips'])} IPs in scope · {len(findings)} findings[/]")


@app.command()
def env() -> None:
    """Detect the execution environment + available security tools (spec §1)."""
    from . import capabilities as cap
    d = cap.detect()
    h = d["host"]
    console.print("[bold bright_cyan]:: ENVIRONMENT ::[/]")
    console.print(f"  host   : {escape(h['platform'])}")
    console.print(f"           {h['cpu']} cores · {h['ram_gb']} GB RAM · admin={h['admin']}")
    console.print(f"  best   : [cyan]{escape(d['best_env'])}[/]  [dim](where CYBERIANT will prefer to run tools)[/]")
    if d["wsl"]:
        wt = Table("WSL distro", "state", "ver", "kali", title="WSL")
        for w in d["wsl"]:
            wt.add_row(escape(w["name"]), w["state"], w["version"], "yes" if w["kali"] else "")
        console.print(wt)
    else:
        console.print("  wsl    : none")
    console.print(f"  docker : {'running' if d['docker_running'] else 'not running'}")

    t = Table("tool", "category", "available", "where / how to get", title="security tools")
    for name, info in d["tools"].items():
        if info["available"]:
            t.add_row(name, info["category"], "[green]yes[/]", ", ".join(info["where"]))
        else:
            t.add_row(name, info["category"], "[red]no[/]", f"[dim]{escape(info['install'])}[/]")
    console.print(t)
    avail = sum(1 for i in d["tools"].values() if i["available"])
    console.print(f"[dim]{avail}/{len(d['tools'])} catalogue tools available[/]")
    console.print("\n[bold]recommendations[/]")
    for r in cap.recommendations(d):
        console.print(f"  • {escape(r)}")


@app.command()
def kali(
    set_host: str = typer.Option("", "--set-host", help="configure the Kali host (Tailscale IP or name) and enable it."),
    set_user: str = typer.Option("", "--set-user", help="SSH user for the Kali box (default kali)."),
    set_key: str = typer.Option("", "--set-key", help="private-key path (default ~/.ssh/cyberiant_kali)."),
    recheck: bool = typer.Option(False, "--recheck", help="force a fresh reachability probe."),
) -> None:
    """Show (or configure) the remote Kali execution backend reached over SSH.

    When configured + reachable, ops/auto run tools the Windows host lacks (nmap,
    nuclei, …) ON the Kali box over SSH. SSH carries only the tool + target argv —
    never your brain's data.
    """
    import os as _os
    from . import remote
    if set_host:
        updates = {"remote.kali.host": set_host.strip(), "remote.kali.enabled": True}
        if set_user.strip():
            updates["remote.kali.user"] = set_user.strip()
        if set_key.strip():
            updates["remote.kali.key"] = set_key.strip()
        config.set_values(updates)
        remote.reset_cache()
        console.print(f"[green]configured[/] remote Kali → "
                      f"{updates.get('remote.kali.user', remote.cfg()['user'])}@{set_host.strip()} (enabled)")
    if recheck:
        remote.reset_cache()
    c = remote.cfg()
    if not remote.configured():
        console.print("[yellow]remote Kali not configured.[/]")
        console.print("[dim]set it with:  cyberiant kali --set-host <tailscale-ip-or-name> [--set-user kali][/]")
        return
    with console.status(f"probing {c['user']}@{c['host']} …"):
        ch = remote.check(force=True)
    t = Table(show_header=False, title="remote Kali backend")
    t.add_row("Host", f"{c['user']}@{c['host']}:{c['port']}")
    t.add_row("Reachable", "[green]yes[/]" if ch["reachable"] else "[red]no[/]")
    t.add_row("Authenticated", "[green]yes[/]" if ch["authenticated"] else "[red]no[/]")
    if ch.get("uname"):
        t.add_row("System", escape(ch["uname"]))
    if ch.get("user"):
        t.add_row("Remote user", escape(ch["user"]))
    if ch.get("error"):
        t.add_row("Note", f"[yellow]{escape(ch['error'])}[/]")
    console.print(t)
    if ch["authenticated"]:
        from . import capabilities as cap
        with console.status("probing installed tools …"):
            tset = remote.which(list(cap.TOOL_CATALOG))
        if tset:
            tt = Table("tool", "remote path", title=f"tools on {c['host']}")
            for name, path in sorted(tset.items()):
                tt.add_row(name, escape(path))
            console.print(tt)
            console.print(f"[green]{len(tset)} catalogue tool(s) available on Kali[/] — ops/auto route there automatically.")
        else:
            console.print("[yellow]authenticated, but none of the catalogue tools were found[/] — "
                          "install e.g. `sudo apt install -y nmap nuclei ffuf whatweb`.")
    elif ch["reachable"]:
        pub = _os.path.join(_os.path.expanduser("~"), ".ssh", "cyberiant_kali.pub")
        console.print("[yellow]Reachable but not authenticated.[/] Authorize CYBERIANT's key on the Kali box:")
        if _os.path.exists(pub):
            try:
                keytext = open(pub, encoding="utf-8").read().strip()
            except Exception:
                keytext = ""
            if keytext:
                console.print(f'  mkdir -p ~/.ssh && echo "{keytext}" >> ~/.ssh/authorized_keys '
                              '&& chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys', markup=False)
        else:
            console.print("  [dim]append ~/.ssh/cyberiant_kali.pub to ~/.ssh/authorized_keys on the box[/]")


@app.command()
def fingerprint(
    host: str = typer.Argument(..., help="host / IP / URL to fingerprint (authorized targets only)."),
    ports: str = typer.Option("", "--ports", "-p", help="comma-separated ports (default: common set)."),
    cve: bool = typer.Option(False, "--cve", help="also correlate with NVD + CISA KEV (slower)."),
    as_json: bool = typer.Option(False, "--json", help="emit raw JSON instead of tables."),
) -> None:
    """Fingerprint a host's services → product/version, and optionally candidate CVEs.

    Light + active (service banner + HTTP header reads only). Candidate CVEs are
    version-based inference (status 'suspected'), never proof. Run only on systems
    you own or are authorized to test.
    """
    import json as _json
    import re as _re
    from . import fingerprint as fp
    plist = [int(x) for x in _re.findall(r"\d+", ports)] if ports else None
    with console.status(f"fingerprinting {host} …"):
        data = fp.fingerprint_host(host, plist)
    if as_json:
        if cve:
            from . import vulnmatch
            data["cve_candidates"] = vulnmatch.correlate(data["products"])  # {findings, errors}
        console.print_json(_json.dumps(data))
        raise typer.Exit(0)
    if not data["services"]:
        console.print(f"[yellow]no open services fingerprinted on[/] {escape(data['host'])} "
                      f"({', '.join(data['ips']) or 'no A/AAAA'})")
        raise typer.Exit(0)
    t = Table("port", "service", "product / version", "evidence", title=f"{data['host']} — fingerprint")
    for s in data["services"]:
        prods = "; ".join(f"{p['product']} {p['version']}".strip() for p in s["products"]) or \
            (s.get("banner") or (f"HTTP {s.get('http', {}).get('status')}" if "http" in s else "(open)"))
        ev = s["products"][0]["evidence"] if s["products"] else (s.get("banner", "") or "")
        t.add_row(str(s["port"]), s["service"], escape(prods[:48]), escape((ev or "")[:48]))
    console.print(t)
    console.print(f"[dim]{', '.join(data['ips']) or 'no A/AAAA'} · {len(data['services'])} open service(s) · "
                  f"{len(data['products'])} product(s) identified[/]")
    if cve:
        from . import vulnmatch
        with console.status("correlating with NVD + CISA KEV …"):
            res = vulnmatch.correlate(data["products"])
        findings, errs = res["findings"], res["errors"]
        for e in errs[:3]:
            console.print(f"[yellow]lookup warning:[/] {escape(e)}")
        if not findings:
            console.print("[yellow]CVE lookup unavailable — results incomplete.[/]" if errs
                          else "[dim]no candidate CVEs found via NVD/KEV.[/]")
            return
        ct = Table("CVE", "product", "sev", "CVSS", "KEV", "match", "summary",
                   title="candidate CVEs — version-based inference, NOT proof")
        for f in findings[:20]:
            mt = f.get("match", "keyword")
            ct.add_row(f["cve_id"], escape(f"{f['product']} {f['version']}".strip()),
                       str(f["severity"] or "?"), str(f["cvss"] or "?"),
                       "[red]yes[/]" if f["known_exploited"] else "",
                       "[green]cpe[/]" if mt == "cpe" else "[dim]kw[/]",
                       escape((f["summary"] or "")[:52]))
        console.print(ct)
        n_cpe = sum(1 for f in findings if f.get("match") == "cpe")
        console.print(f"[dim]{n_cpe} via CPE version-range match, {len(findings) - n_cpe} via keyword; "
                      "status 'suspected' — verify applicability on the target before acting.[/]")


@app.command()
def investigate(
    objective: str = typer.Argument(...),
    target: str = typer.Option("", "--target"),
    tools: str = typer.Option("", "--tools"),
    results: str = typer.Option("", "--results"),
    vulnerabilities: str = typer.Option("", "--vulns"),
    solutions: str = typer.Option("", "--solutions"),
    lessons: str = typer.Option("", "--lessons"),
) -> None:
    """Save an investigation to episodic memory (and embed it for recall)."""
    from . import episodic
    if not ollama.health():
        console.print("[red]Ollama not reachable[/] (needed to embed the investigation).")
        raise typer.Exit(1)
    db.init_db()
    uid = episodic.save_investigation(objective, target=target, tools=tools, results=results,
                                      vulnerabilities=vulnerabilities, solutions=solutions, lessons=lessons)
    console.print(f"[green]Saved investigation[/] {uid}")


@app.command()
def investigations(limit: int = typer.Option(20, "-n")) -> None:
    """List recent investigations."""
    from . import episodic
    db.init_db()
    rows = episodic.list_investigations(limit)
    if not rows:
        console.print("[yellow]no investigations yet[/]")
        return
    t = Table("ID", "Date", "Status", "Objective")
    for r in rows:
        t.add_row(str(r["id"]), (r["date"] or "")[:10], r["status"], escape((r["objective"] or "")[:60]))
    console.print(t)


def _memory_retrieve(query: str, k: int = 6) -> None:
    """Search the brain's memory (documents, CVEs, investigations)."""
    from . import retrieval
    db.init_db()
    hits = retrieval.search(query, k=k)
    if not hits:
        console.print("[yellow]no matches[/]")
        return
    for h in hits:
        console.print(f"[bold cyan]{h['score']}[/]  ({h['category']}/{h['verification']})  {escape(h['title'])}")
        console.print("   " + escape(" ".join(h["content"][:200].split())) + "…")


@app.command()
def feedback(
    rating: str = typer.Argument(..., help="correct|incorrect|incomplete|outdated|useful|needs_research"),
    query: str = typer.Option("", "--query", "-q"),
    note: str = typer.Option("", "--note"),
) -> None:
    """Record feedback on an answer (feedback learning; never auto-promoted to fact)."""
    from . import episodic
    if rating not in episodic.FEEDBACK_RATINGS:
        console.print(f"[red]invalid rating[/]; use: {', '.join(sorted(episodic.FEEDBACK_RATINGS))}")
        raise typer.Exit(1)
    db.init_db()
    res = episodic.apply_feedback(rating, note=note)
    if res["applied_to"]:
        console.print(f"[green]feedback recorded[/] ({rating}); adjusted {res['applied_to']} retrieved source(s) in ranking.")
    else:
        episodic.add_feedback(rating, query=query, note=note)
        console.print(f"[green]feedback recorded[/] ({rating}); no prior `ask` to attribute it to.")


@app.command()
def backup() -> None:
    """Create a compressed backup of the whole brain."""
    from . import backup as B
    out = B.create_backup()
    console.print(f"[green]backup created:[/] {out}  ({out.stat().st_size // 1024} KB)")


@app.command()
def backups() -> None:
    """List available backups."""
    from . import backup as B
    bs = B.list_backups()
    if not bs:
        console.print("[yellow]no backups[/]")
        return
    for b in bs:
        console.print(f"  {b.name}  ({b.stat().st_size // 1024} KB)")


@app.command()
def restore(
    backup_file: str = typer.Argument(..., help="backup file name (in backups/) or full path"),
    yes: bool = typer.Option(False, "--yes", help="confirm overwriting the current brain"),
) -> None:
    """Restore the brain from a backup. OVERWRITES current data (needs --yes)."""
    from pathlib import Path
    from . import backup as B
    from .paths import BACKUPS_DIR
    p = Path(backup_file).expanduser()
    if not p.exists():
        p = BACKUPS_DIR / backup_file
    if not p.exists():
        console.print(f"[red]backup not found:[/] {backup_file}")
        raise typer.Exit(1)
    if not yes:
        console.print(f"[yellow]This OVERWRITES the current brain at {HOME} with {p.name}.[/]")
        console.print("Re-run with [bold]--yes[/] to confirm.")
        raise typer.Exit(1)
    res = B.restore_backup(p)
    console.print(f"[green]restored[/] {res['restored']} files into {res['home']}")


@app.command()
def tools(
    name: str = typer.Argument(None, help="Tool to show; omit to list all."),
    seed: bool = typer.Option(False, "--seed", help="Embed the tool KB into the brain."),
) -> None:
    """Kali/security tool knowledge base: list, show <tool>, or --seed."""
    from . import tools as T
    if seed:
        if not ollama.health():
            console.print("[red]Ollama not reachable[/] (needed to embed tools).")
            raise typer.Exit(1)
        db.init_db()
        r = T.seed()
        console.print(f"[green]seeded {r['added']} tools[/] ({r['skipped']} already present, {r['total']} total).")
        return
    if not name:
        console.print("Tools: " + ", ".join(sorted(T.TOOLS)))
        console.print("[dim]cyberiant tools <name> · cyberiant tools --seed[/]")
        return
    d = T.TOOLS.get(name.lower())
    if not d:
        console.print(f"[yellow]unknown tool:[/] {name}")
        return
    t = Table(show_header=False, title=name.lower())
    for key in ["purpose", "install", "syntax", "options", "examples", "limitations",
                "common_errors", "use_cases", "related"]:
        t.add_row(key, escape(d[key]))
    console.print(t)


@app.command()
def graph(
    node: str = typer.Argument(None, help="Node to inspect (CVE id, product, CWE); omit to show stats."),
    build: bool = typer.Option(False, "--build", help="(Re)build the graph from CVE records."),
) -> None:
    """Knowledge graph: --build from CVEs, or show a node's relationships."""
    from . import graph as G
    db.init_db()
    if build or not node:
        r = G.build()
        console.print(f"[green]graph:[/] {r['nodes']} nodes, {r['edges']} edges")
        if not node:
            s = G.stats()
            console.print("kinds: " + ", ".join(f"{k}={v}" for k, v in sorted(s["kinds"].items())))
            return
    nb = G.neighbors(node)
    if not nb:
        console.print(f"[yellow]node not found:[/] {node}  (try: cyberiant graph --build)")
        return
    console.print(f"[bold]{escape(nb['node'])}[/] ({nb['kind']})")
    for e in nb["out"]:
        console.print(f"  --{e['rel']}--> {escape(e['name'])} ({e['kind']})")
    for e in nb["in"]:
        console.print(f"  <--{e['rel']}-- {escape(e['name'])} ({e['kind']})")


@app.command()
def train(action: str = typer.Argument("assess", help="assess | export")) -> None:
    """Fine-tuning prep: 'assess' feasibility, or 'export' the verified training set."""
    from . import train as T
    db.init_db()
    if action == "assess":
        a = T.assess()
        console.print("[bold]LoRA / QLoRA feasibility[/]")
        for key in ["gpu", "verdict", "recommended", "never"]:
            console.print(f"  [cyan]{key}[/]: {a[key]}")
        console.print("  [cyan]stack if pursued[/]: " + ", ".join(a["stack_if_pursued"]))
    elif action == "export":
        r = T.export_dataset()
        console.print(f"[green]exported {r['examples']} verified examples[/] -> {r['path']}")
    else:
        console.print(f"[yellow]unknown action:[/] {action}  (assess | export)")


def _brain_overview() -> None:
    """One-screen overview of the whole brain."""
    from . import graph as G
    from . import learning
    db.init_db()
    s = db.stats()
    conn = db.connect()
    cats = conn.execute("SELECT category, COUNT(*) c FROM knowledge GROUP BY category ORDER BY c DESC").fetchall()
    conn.close()
    gs = G.stats()
    ls = learning.read_status()
    chat_ok, _ = llm.health()
    t = Table(show_header=False, title="CYBERIANT brain")
    t.add_row("Chat model", f"{llm.model()}  {'[green]up[/]' if chat_ok else '[red]down[/]'}")
    t.add_row("Embeddings", str(config.get("llm.embed_model")))
    t.add_row("Knowledge", str(s["knowledge"]))
    t.add_row("  by category", ", ".join(f"{r['category']}={r['c']}" for r in cats) or "-")
    t.add_row("CVEs", str(s["cve"]))
    t.add_row("Investigations", str(s["investigations"]))
    t.add_row("Feedback", str(s["feedback"]))
    t.add_row("Graph", f"{gs['nodes']} nodes / {gs['edges']} edges")
    t.add_row("Learning", f"{ls.get('cycles_run', 0)} cycles · last {ls.get('last_cycle_at', 'never')} · paused={ls.get('paused', False)}")
    console.print(t)


@app.command()
def audit() -> None:
    """Integrity + security audit of the brain."""
    from . import vectorstore
    db.init_db()
    conn = db.connect()
    integ = conn.execute("PRAGMA integrity_check").fetchone()[0]
    kn = conn.execute("SELECT COUNT(*) FROM knowledge").fetchone()[0]
    unver = conn.execute("SELECT COUNT(*) FROM knowledge WHERE verification_status!='verified'").fetchone()[0]
    conn.close()
    vconn = vectorstore.vconnect()
    try:
        try:
            vc = vconn.execute("SELECT COUNT(*) FROM vec_knowledge").fetchone()[0]
        except Exception:
            vc = 0
    finally:
        vconn.close()
    console.print("[bold]CYBERIANT audit[/]")
    console.print(f"  DB integrity: {'[green]ok[/]' if integ == 'ok' else '[red]' + escape(str(integ)) + '[/]'}")
    aligned = "[green](aligned)[/]" if abs(vc - kn) <= 1 else "[yellow](mismatch)[/]"
    console.print(f"  knowledge rows: {kn}   vectors: {vc}   {aligned}")
    console.print(f"  unverified knowledge: {unver}")
    console.print(f"  bind host: {config.get('security.bind_host')}  (localhost-only)")
    console.print("  backends: local llama.cpp :8080 + local ollama :11434 — no cloud AI/API")


@app.command()
def model(
    action: str = typer.Argument(None, help="omit to show; 'use' to switch"),
    provider: str = typer.Argument(None, help="llamacpp | ollama"),
    name: str = typer.Argument(None, help="model name"),
) -> None:
    """Show or switch the brain's chat model. Memory/vectors are identical across models."""
    if action in (None, "show"):
        console.print(f"provider: [bold]{llm.provider()}[/]   model: [bold]{llm.model()}[/]")
        return
    if action == "use":
        if not provider or not name:
            console.print("usage: cyberiant model use <llamacpp|ollama> <model-name>")
            raise typer.Exit(1)
        config.set_values({"llm.provider": provider, "llm.model": name})
        console.print(f"[green]switched[/] chat model -> {provider}:{name}  (memory unchanged)")
    else:
        console.print(f"[yellow]unknown action:[/] {action}  (use)")


@app.command("models")
def models_cmd(
    action: str = typer.Argument("", help="omit to list; 'use' to switch"),
    key: str = typer.Argument("", help="profile key (e.g. inkling | qwen-coder)"),
) -> None:
    """List chat-model profiles or switch the active one (reloads the model, ~15-40s)."""
    import time, subprocess
    import httpx
    from pathlib import Path
    profiles = llm.MODEL_PROFILES
    active = llm.model_profile()

    if action in ("", "list", "show"):
        console.print("[bold]Chat models[/] [dim](one GPU-resident at a time; switching reloads)[/]:")
        for k, p in profiles.items():
            mark = "  [green]<- active[/]" if k == active else ""
            console.print(f"  [cyan]{k:<11}[/] [bold]{p['label']}[/]  [dim]{p['size']} | {p['speed']} | {p['ctx']} ctx[/]{mark}")
            console.print(f"              [dim]{p['note']}[/]")
        console.print("[dim]switch with: [cyan]cyberiant models use <key>[/][/]")
        return

    if action != "use":
        console.print(f"[yellow]unknown action:[/] {action}  (use)"); raise typer.Exit(1)
    if key not in profiles:
        console.print(f"[red]unknown model:[/] {key}   choices: {', '.join(profiles)}"); raise typer.Exit(1)
    if key == active:
        console.print(f"[dim]already on [bold]{profiles[key]['label']}[/].[/]"); return

    prof = profiles[key]
    mf = prof.get("model_file")
    if mf and not Path(mf).exists():
        console.print(f"[red]model file not present yet:[/] {Path(mf).name}  (still downloading?)"); raise typer.Exit(1)
    if not Path(prof["launch"]).exists():
        console.print(f"[red]launch script missing:[/] {prof['launch']}"); raise typer.Exit(1)
    # 1) point the supervisor at the chosen launch script
    try:
        Path(llm.ACTIVE_MODEL_POINTER).write_text(prof["launch"], encoding="utf-8")
    except Exception as e:
        console.print(f"[red]could not write model pointer:[/] {e}"); raise typer.Exit(1)
    # 2) update config so requests use the right served alias
    config.set_values({"llm.model_profile": key, "llm.model": prof["alias"]})
    # 3) free :8080 (NEVER ollama's :11434) so the supervisor relaunches the new model
    console.print(f"[cyan]switching -> {prof['label']}[/]  [dim]reloading model, ~15-40s…[/]")
    subprocess.run(["powershell", "-NoProfile", "-Command",
        "Get-NetTCPConnection -LocalPort 8080 -State Listen -ErrorAction SilentlyContinue | "
        "ForEach-Object { $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; "
        "if ($p -and $p.ProcessName -like '*llama*') "
        "{ Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }"],
        capture_output=True)
    # 4) wait for the new model to answer on :8080
    api = llm._llamacpp_api()
    ok = False
    for _ in range(40):
        time.sleep(3)
        try:
            if httpx.get(api + "/models", timeout=3).status_code == 200:
                ok = True; break
        except Exception:
            pass
    if ok:
        console.print(f"[green]active model -> {prof['label']}[/]  [dim]({prof['speed']}, {prof['ctx']} ctx); memory/vectors unchanged.[/]")
    else:
        console.print("[yellow]config switched, but the server isn't up yet[/] — it may still be loading "
                      "(check [cyan]/status[/]), or the supervisor task isn't running.")


@app.command()
def bench(
    query: str = typer.Option("SQL injection in a PHP login form", "--query"),
    runs: int = typer.Option(5, "-n"),
) -> None:
    """Measure embedding + retrieval latency over the current brain."""
    import time
    from . import embeddings, retrieval
    db.init_db()
    if not ollama.health():
        console.print("[red]Ollama not reachable[/] (needed for embeddings).")
        raise typer.Exit(1)
    embeddings.embed_one(query)  # warm up
    t0 = time.perf_counter()
    for _ in range(runs):
        embeddings.embed_one(query)
    emb = (time.perf_counter() - t0) / runs
    t0 = time.perf_counter()
    for _ in range(runs):
        retrieval.search(query)
    ret = (time.perf_counter() - t0) / runs
    n = db.stats()["knowledge"]
    console.print(f"[bold]bench[/] over {n} knowledge chunks ({runs} runs):")
    console.print(f"  embedding (nomic-embed-text): {emb * 1000:.0f} ms/query")
    console.print(f"  hybrid retrieval (embed+vector+FTS+RRF): {ret * 1000:.0f} ms/query")


# ─────────────────────────────────────────────────────────────────────────────
# ARCHIVE — the CYBERSECURITY_ARCHIVE: GitHub discovery, cataloguing, ingestion.
# ─────────────────────────────────────────────────────────────────────────────
archive_app = typer.Typer(no_args_is_help=True,
                          help="Massive local cybersecurity repository archive, integrated into the brain.")
app.add_typer(archive_app, name="archive")


@archive_app.command("status")
def archive_status() -> None:
    """Archive catalogue + storage status."""
    from . import archive, github
    archive.create_structure()
    s = archive.catalog_stats()
    st = archive.storage()
    t = Table(show_header=False, title="CYBERSECURITY_ARCHIVE")
    t.add_row("Archive root", st["root"])
    t.add_row("Repos catalogued", str(s["total"]))
    t.add_row("By grade", ", ".join(f"{g}:{n}" for g, n in sorted(s["by_grade"].items())) or "-")
    t.add_row("By status", ", ".join(f"{k}:{v}" for k, v in s["by_status"].items()) or "-")
    t.add_row("Indexed chunks", str(s["indexed_chunks"]))
    t.add_row("Archive size", f"{st['archive_mb']} MB")
    t.add_row("Disk free", f"{st['disk_free_gb']} GB" if st["disk_free_gb"] else "?")
    rl = None
    try:
        rl = github.rate_limit()
    except Exception:  # noqa: BLE001
        pass
    if rl:
        t.add_row("GitHub auth", "token" if rl["authenticated"] else "unauthenticated")
        t.add_row("API budget", f"core {rl['core'].get('remaining')}/{rl['core'].get('limit')}, "
                                f"search {rl['search'].get('remaining')}/{rl['search'].get('limit')}")
    console.print(t)


@archive_app.command("discover")
def archive_discover(
    max_queries: int = typer.Option(0, "--max-queries", help="Limit number of search queries (0 = all)."),
    per_query: int = typer.Option(0, "--per-query", help="Results per query (0 = config default)."),
    seed: bool = typer.Option(False, "--seed", help="Also catalogue the named priority collections (uses core API)."),
) -> None:
    """Search GitHub and catalogue cybersecurity repositories (no downloads)."""
    from . import archive
    console.print("[bold]Discovering[/] cybersecurity repositories on GitHub (search API only)…")
    res = archive.discover(max_queries=max_queries or None, per_query=per_query or None)
    console.print(f"  queries run: {res['queries_run']}   results seen: {res['results_seen']}   "
                  f"[green]new: {res['new']}[/]   updated: {res['updated']}")
    if seed:
        sres = archive.seed_priority()
        console.print(f"  priority seed: added {sres['added']}, present {sres['already_present']}, failed {sres['failed']}")
    s = archive.catalog_stats()
    console.print(f"Catalogue now holds [bold]{s['total']}[/] repositories.")


@archive_app.command("scan")
def archive_scan() -> None:
    """Full discovery sweep across all categories + priority collections."""
    from . import archive
    res = archive.discover()
    archive.seed_priority()
    console.print(f"[green]Scan complete[/]: {res['new']} new, {res['updated']} updated "
                  f"across {res['queries_run']} queries.")


@archive_app.command("update")
def archive_update(
    section: str = typer.Option("", "--section", help="Limit to a section/category."),
) -> None:
    """Refresh catalogue metadata (re-runs discovery, upserts changes)."""
    from . import archive
    res = archive.discover()
    console.print(f"Updated catalogue: {res['new']} new, {res['updated']} refreshed.")


@archive_app.command("index")
def archive_index(
    limit: int = typer.Option(5, "--limit", help="How many approved repos to clone + index."),
    section: str = typer.Option("", "--section", help="Restrict to a section/category."),
    grades: str = typer.Option("", "--grades", help="Comma grades to approve (default from config, e.g. A,B)."),
) -> None:
    """Clone (shallow, read-only) + ingest approved repos into the brain."""
    from . import archive
    glist = [g.strip().upper() for g in grades.split(",") if g.strip()] or None
    console.print(f"[bold]Indexing[/] up to {limit} approved repos"
                  + (f" in {section}" if section else "") + " … (clone is read-only; code is never executed)")
    res = archive.approve_and_index(grades=glist, limit=limit, section=section or None)
    for r in res["results"]:
        if "error" in r:
            console.print(f"  [yellow]skip[/] {escape(str(r.get('error')))}", markup=True)
        else:
            console.print(f"  [green]indexed[/] {escape(r['repo'])}: {r['files_ingested']} files, "
                          f"{r['chunks_added']} chunks (+{r['chunks_skipped']} dup)")
    console.print(f"Processed {res['processed']} repositories.")


@archive_app.command("search")
def archive_search(query: str = typer.Argument(..., help="Search the repository catalogue.")) -> None:
    """Search the catalogue by name / description / topic / category."""
    from . import archive
    rows = archive.search_catalog(query)
    if not rows:
        console.print("[yellow]No matching repositories.[/]")
        return
    t = Table("Grade", "Repo", "★", "Lang", "Section", "Status")
    for r in rows:
        t.add_row(r["quality_grade"] or "?", escape(r["full_name"]), str(r["stars"]),
                  escape(r["language"] or ""), escape((r["section"] or "")[:18]), r["status"])
    console.print(t)


@archive_app.command("repository")
def archive_repository(name: str = typer.Argument(..., help="owner/name or a fragment.")) -> None:
    """Show a catalogued repository's full record."""
    from . import archive
    r = archive.get_record(name)
    if not r:
        console.print(f"[yellow]Not in catalogue:[/] {escape(name)}")
        return
    t = Table(show_header=False, title=r["full_name"])
    for k in ["url", "description", "language", "license", "topics", "stars", "size_kb",
              "pushed_at", "quality_grade", "quality_score", "quality_reasons", "flags",
              "status", "section", "indexed_chunks", "local_path"]:
        v = r.get(k)
        if v not in (None, "", 0):
            t.add_row(k, escape(str(v)))
    console.print(t)


@archive_app.command("category")
def archive_category(name: str = typer.Argument(..., help="Section or category, e.g. red-team / 01_RED_TEAM.")) -> None:
    """List catalogued repositories in a section/category."""
    from . import archive
    rows = archive.list_by_category(name)
    if not rows:
        console.print("[yellow]No repositories in that category.[/]")
        return
    t = Table("Grade", "Repo", "★", "Status")
    for r in rows:
        t.add_row(r["quality_grade"] or "?", escape(r["full_name"]), str(r["stars"]), r["status"])
    console.print(t)


@archive_app.command("report")
def archive_report() -> None:
    """Full archive report: counts, grades, sections, top repositories."""
    from . import archive
    s = archive.catalog_stats()
    console.print(f"[bold]CYBERSECURITY_ARCHIVE report[/] — {s['total']} repositories catalogued")
    console.print("Grades: " + ", ".join(f"{g}={n}" for g, n in sorted(s["by_grade"].items())))
    console.print("Status: " + ", ".join(f"{k}={v}" for k, v in s["by_status"].items()))
    console.print(f"Indexed knowledge chunks from repos: {s['indexed_chunks']}")
    t = Table("Section", "Repos")
    for sec, n in list(s["by_section"].items())[:20]:
        t.add_row(escape(sec or "?"), str(n))
    console.print(t)


@archive_app.command("duplicates")
def archive_duplicates() -> None:
    """Show repos sharing a short name (possible forks/duplicates)."""
    from . import archive
    dups = archive.duplicates()
    if not dups:
        console.print("[green]No duplicate short-names found.[/]")
        return
    for d in dups[:40]:
        names = ", ".join(f"{n} (★{s})" for n, s in d["repos"])
        console.print(f"  [bold]{escape(d['name'])}[/]: {escape(names)}")


@archive_app.command("verify")
def archive_verify() -> None:
    """Integrity + safety checks on the catalogue and archive directory."""
    from . import archive
    v = archive.verify()
    t = Table(show_header=False, title="archive verify")
    t.add_row("Archive root", v["archive_root"])
    t.add_row("Directory structure", "[green]ok[/]" if v["structure_ok"] else "[red]INCOMPLETE[/]")
    t.add_row("Catalogued", str(v["catalogued"]))
    t.add_row("Flagged for review", f"[yellow]{v['flagged_for_review']}[/]")
    t.add_row("Cloned/indexed", str(v["cloned_or_indexed"]))
    t.add_row("Missing local dirs", str(len(v["missing_local_dirs"])))
    console.print(t)


@archive_app.command("backup")
def archive_backup() -> None:
    """Export the repository catalogue to 99_ARCHIVE_METADATA (CSV + JSON)."""
    import csv as _csv
    import json as _json
    from . import archive
    meta = archive.root() / "99_ARCHIVE_METADATA"
    meta.mkdir(parents=True, exist_ok=True)
    conn = db.connect()
    archive.ensure_schema(conn)
    try:
        rows = [dict(r) for r in conn.execute("SELECT * FROM repos ORDER BY stars DESC")]
    finally:
        conn.close()
    (meta / "catalogue.json").write_text(_json.dumps(rows, indent=2), encoding="utf-8")
    if rows:
        with open(meta / "catalogue.csv", "w", newline="", encoding="utf-8") as f:
            w = _csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)
    console.print(f"[green]Exported[/] {len(rows)} catalogue rows to {meta}")
    console.print("(The full brain DB is backed up separately with: [bold]cyberiant backup[/])")


# ─────────────────────────────────────────────────────────────────────────────
# BRAIN — memory overview, audit, consolidation, optimisation, relationships.
# ─────────────────────────────────────────────────────────────────────────────
brain_app = typer.Typer(no_args_is_help=True, help="Inspect, audit, consolidate and optimise the memory brain.")
app.add_typer(brain_app, name="brain")


@brain_app.command("status")
def brain_status() -> None:
    """One-screen overview of the whole brain (all memory layers)."""
    _brain_overview()
    from . import memory_ext
    m = memory_ext.stats()
    console.print(f"Procedural: {m['procedures']}   Working-mem: {m['working_memory']}   "
                  f"History: {m['knowledge_history']}   Benchmarks: {m['benchmark_runs']}   "
                  f"Consolidations: {m['consolidations']}")


@brain_app.command("audit")
def brain_audit() -> None:
    """Integrity + security audit of the brain."""
    audit()


@brain_app.command("consolidate")
def brain_consolidate() -> None:
    """Merge duplicate knowledge (preserving every source) + flag contradictions. Backs up first."""
    from . import memory_ext
    console.print("[bold]Consolidating[/] memory (backup first)…")
    r = memory_ext.consolidate()
    console.print(f"  backup: {escape(str(r['backup']))}")
    console.print(f"  merged groups: {r['merged_groups']}   rows removed: {r['rows_removed']}   "
                  f"contradictions flagged: {r['contradictions_flagged']}")


@brain_app.command("optimise")
def brain_optimise() -> None:
    """VACUUM + ANALYZE the database (maintenance)."""
    from . import memory_ext
    r = memory_ext.optimise()
    console.print(f"[green]optimised[/] — vacuum={r['vacuumed']} analyze={r['analyzed']}")


@brain_app.command("reindex")
def brain_reindex() -> None:
    """Repair data completeness: embed any knowledge missing a vector + verify FTS."""
    from . import memory_ext
    console.print("[bold]Reindexing[/] — backfilling missing embeddings (so every entry is semantically searchable)…")
    r = memory_ext.reindex()
    console.print(f"  missing before: {r['missing_before']}   relinked: {r['relinked']}   "
                  f"embedded: {r['embedded']}   failed: {r['failed']}   fts_rebuilt: {r['fts_rebuilt']}")
    colour = "green" if r["coverage_pct"] >= 100 else "yellow"
    console.print(f"  [{colour}]vector coverage: {r['coverage_pct']}%[/] ({r['vectors']}/{r['knowledge']})")


@brain_app.command("freshness")
def brain_freshness(
    mark: bool = typer.Option(False, "--mark", help="flag stale time-sensitive entries 'outdated' (down-ranks them)"),
    max_age_days: int = typer.Option(540, "--max-age-days"),
) -> None:
    """Report knowledge freshness; with --mark, down-rank stale time-sensitive entries so answers stay current."""
    from . import memory_ext
    r = memory_ext.freshness(mark=mark, max_age_days=max_age_days)
    t = Table(title="knowledge age (freshness)")
    t.add_column("bucket"); t.add_column("count", justify="right")
    for kk, vv in r["age_buckets"].items():
        t.add_row(kk, str(vv))
    console.print(t)
    if mark:
        console.print(f"stale time-sensitive [green]marked outdated: {r['marked']}[/] "
                      f"(>{r['max_age_days']}d, unverified/archived)")
    else:
        console.print(f"stale time-sensitive [yellow]candidates: {r['stale_candidates']}[/] "
                      f"(>{r['max_age_days']}d, unverified/archived) — add [bold]--mark[/] to down-rank them")
    if r.get("cve"):
        console.print(f"[dim]CVE table: {r['cve']}[/]")


@app.command("recall")
def recall_cmd(
    query: str,
    k: int = typer.Option(8, "--k", "-k"),
    full: bool = typer.Option(False, "--full", help="use the full ask pipeline (slower, highest quality)"),
) -> None:
    """Fast knowledge lookup for scripts/shell — RRF hybrid, cached (add --full for ask-quality)."""
    from . import retrieval
    hits = retrieval.recall(query, k=k, mode="full" if full else "fast")
    if not hits:
        console.print("[dim]no matches[/]"); return
    for h in hits:
        console.print(f"[cyan]#{h['id']}[/] [dim][{h.get('category', '?')}][/] "
                      f"{escape((h.get('title') or '')[:72])}")


@brain_app.command("verify")
def brain_verify() -> None:
    """Show knowledge verification/quality breakdown."""
    db.init_db()
    conn = db.connect()
    try:
        rows = conn.execute("SELECT COALESCE(verification_status,'unverified') v, COUNT(*) c "
                            "FROM knowledge GROUP BY v ORDER BY c DESC").fetchall()
    finally:
        conn.close()
    t = Table("Verification status", "Count")
    for r in rows:
        t.add_row(escape(r["v"]), str(r["c"]))
    console.print(t)
    console.print("Scheme: unverified < source-supported/archived < cross-referenced < lab-validated; "
                  "plus historical, disputed. Unverified is never auto-promoted to fact.")


@brain_app.command("relationships")
def brain_relationships(node: str = typer.Argument("", help="Optional node to expand (CVE, product, repo, topic).")) -> None:
    """Explore the knowledge graph (stats, or a node's neighbours)."""
    from . import graph as G
    if node:
        nb = G.neighbors(node)
        if not nb:
            console.print(f"[yellow]node not found:[/] {escape(node)}")
            return
        console.print(f"[bold]{escape(nb['node'])}[/] ({nb['kind']})")
        for e in nb["out"]:
            console.print(f"  → [{e['rel']}] {escape(e['name'])} ({e['kind']})")
        for e in nb["in"]:
            console.print(f"  ← [{e['rel']}] {escape(e['name'])} ({e['kind']})")
    else:
        s = G.stats()
        console.print(f"[bold]graph[/]: {s['nodes']} nodes, {s['edges']} edges")
        console.print("by kind: " + ", ".join(f"{k}={v}" for k, v in s["kinds"].items()))


# ─────────────────────────────────────────────────────────────────────────────
# MEMORY — retrieve / inspect / export / backup / history.
# ─────────────────────────────────────────────────────────────────────────────
memory_app = typer.Typer(no_args_is_help=True, help="Query and manage the persistent memory.")
app.add_typer(memory_app, name="memory")


@memory_app.command("retrieve")
def memory_retrieve(query: str = typer.Argument(...), k: int = typer.Option(6, "-k")) -> None:
    """Semantic + keyword retrieval over all memory."""
    _memory_retrieve(query, k)


@memory_app.command("inspect")
def memory_inspect() -> None:
    """Cross-layer memory inventory."""
    from . import graph as G
    from . import memory_ext
    db.init_db()
    s = db.stats()
    m = memory_ext.stats()
    gs = G.stats()
    t = Table("Memory layer", "Records")
    t.add_row("Semantic (knowledge+vectors)", str(s["knowledge"]))
    t.add_row("Episodic (investigations)", str(s["investigations"]))
    t.add_row("Procedural (procedures)", str(m["procedures"]))
    t.add_row("Relational (graph nodes/edges)", f"{gs['nodes']}/{gs['edges']}")
    t.add_row("Feedback", str(s["feedback"]))
    t.add_row("Working memory", str(m["working_memory"]))
    t.add_row("Knowledge history (versions)", str(m["knowledge_history"]))
    t.add_row("CVEs", str(s["cve"]))
    console.print(t)


@memory_app.command("export")
def memory_export(out: str = typer.Option("", "--out", help="Output JSON path (default: ~/.cyberiant/export).")) -> None:
    """Export knowledge + procedures to JSON (model-independent, portable)."""
    import json as _json
    from .paths import HOME
    db.init_db()
    conn = db.connect()
    try:
        know = [dict(r) for r in conn.execute("SELECT id,title,content,category,source_ref,"
                "confidence,verification_status,created FROM knowledge")]
        procs = [dict(r) for r in conn.execute("SELECT * FROM procedures")] if \
            conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='procedures'").fetchone() else []
    finally:
        conn.close()
    dest = __import__("pathlib").Path(out) if out else (HOME / "export")
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "knowledge.json").write_text(_json.dumps(know, indent=2), encoding="utf-8")
    (dest / "procedures.json").write_text(_json.dumps(procs, indent=2), encoding="utf-8")
    console.print(f"[green]exported[/] {len(know)} knowledge + {len(procs)} procedures to {dest}")


@memory_app.command("backup")
def memory_backup() -> None:
    """Back up the whole brain (same as `cyberiant backup`)."""
    backup()


@memory_app.command("history")
def memory_history(knowledge_id: int = typer.Argument(..., help="knowledge row id")) -> None:
    """Show the version history of a knowledge record."""
    from . import memory_ext
    h = memory_ext.history(knowledge_id)
    if not h:
        console.print("[yellow]no history for that record (never corrected/overwritten).[/]")
        return
    for v in h:
        console.print(f"  {v['changed_at']}  ({escape(v['reason'] or '')})  "
                      f"[{escape(v['old_verification'] or '')}] {escape(v['snippet'] or '')}…")


# ─────────────────────────────────────────────────────────────────────────────
# PROCEDURE — procedural (how-to) memory.
# ─────────────────────────────────────────────────────────────────────────────
procedure_app = typer.Typer(no_args_is_help=True, help="Reusable how-to methodologies (procedural memory).")
app.add_typer(procedure_app, name="procedure")


@procedure_app.command("seed")
def procedure_seed() -> None:
    """Seed the core security methodologies."""
    from . import memory_ext
    n = memory_ext.seed_procedures()
    console.print(f"[green]seeded[/] {n} new procedure(s).")


@procedure_app.command("list")
def procedure_list(category: str = typer.Argument("", help="optional category filter")) -> None:
    """List stored procedures."""
    from . import memory_ext
    rows = memory_ext.list_procedures(category or None)
    if not rows:
        console.print("[yellow]no procedures (run: cyberiant procedure seed)[/]")
        return
    t = Table("Name", "Category", "When to use")
    for r in rows:
        t.add_row(escape(r["name"]), escape(r["category"] or ""), escape((r["when_to_use"] or "")[:60]))
    console.print(t)


@procedure_app.command("show")
def procedure_show(name: str = typer.Argument(...)) -> None:
    """Show a procedure's full steps."""
    from . import memory_ext
    p = memory_ext.get_procedure(name)
    if not p:
        console.print(f"[yellow]not found:[/] {escape(name)}")
        return
    console.print(f"[bold]{escape(p['name'])}[/]  ({escape(p['category'] or '')})")
    console.print(f"When: {escape(p['when_to_use'] or '')}")
    console.print(f"Tools: {escape(p['tools'] or '')}")
    console.print(f"Prerequisites: {escape(p['prerequisites'] or '')}")
    console.print("Steps:\n" + escape(p["steps"] or ""))


@procedure_app.command("add")
def procedure_add(
    name: str = typer.Argument(...),
    category: str = typer.Option("general", "--category"),
    when: str = typer.Option("", "--when"),
    steps: str = typer.Option(..., "--steps"),
    tools: str = typer.Option("", "--tools"),
) -> None:
    """Add a procedure (also indexed for retrieval)."""
    from . import memory_ext
    r = memory_ext.add_procedure(name, category=category, when_to_use=when, steps=steps, tools=tools)
    console.print(f"[green]{r['action']}[/] procedure '{escape(name)}'.")


# ─────────────────────────────────────────────────────────────────────────────
# WORKING — temporary active-investigation state (never permanent knowledge).
# ─────────────────────────────────────────────────────────────────────────────
working_app = typer.Typer(no_args_is_help=True, help="Temporary working memory for the active investigation.")
app.add_typer(working_app, name="working")


@working_app.command("set")
def working_set_cmd(
    objective: str = typer.Option("", "--objective"),
    finding: str = typer.Option("", "--finding"),
    step: str = typer.Option("", "--step"),
    question: str = typer.Option("", "--question"),
    next_step: str = typer.Option("", "--next"),
) -> None:
    """Set objective / append a finding, step, question or next-step."""
    from . import memory_ext
    kw = {}
    if objective:
        kw["objective"] = objective
    if finding:
        kw["findings"] = finding
    if step:
        kw["steps"] = step
    if question:
        kw["open_questions"] = question
    if next_step:
        kw["next_steps"] = next_step
    if not kw:
        console.print("[yellow]nothing to set[/] (use --objective/--finding/--step/--question/--next)")
        return
    memory_ext.working_set(**kw)
    console.print("[green]working memory updated[/]")


@working_app.command("show")
def working_show() -> None:
    """Show the current working memory."""
    from . import memory_ext
    st = memory_ext.working_get()
    console.print(f"[bold]Objective:[/] {escape(st.get('objective') or '(none)')}")
    for key in ("findings", "steps", "open_questions", "next_steps", "files"):
        items = st.get(key) or []
        if items:
            console.print(f"[bold]{key}:[/]")
            for it in items:
                console.print(f"  - {escape(str(it))}")


@working_app.command("clear")
def working_clear_cmd() -> None:
    """Clear working memory (does NOT touch permanent knowledge)."""
    from . import memory_ext
    memory_ext.working_clear()
    console.print("[green]working memory cleared[/]")


@app.command()
def benchmark(label: str = typer.Option("adhoc", "--label"), k: int = typer.Option(8, "-k")) -> None:
    """Run the retrieval benchmark and show the score (compare runs over time)."""
    from . import memory_ext
    db.init_db()
    if not ollama.health():
        console.print("[red]Ollama not reachable[/] (needed for embeddings).")
        raise typer.Exit(1)
    r = memory_ext.benchmark(label=label, k=k)
    console.print(f"[bold]benchmark[/] ({label}): {r['passed']}/{r['total']} probes hit  "
                  f"→ hit-rate [bold]{r['hit_rate']}[/]")
    hist = memory_ext.benchmark_history(6)
    if len(hist) > 1:
        console.print("recent runs: " + ", ".join(f"{h['label']}={h['hit_rate']}" for h in hist))


# ─────────────────────────────────────────────────────────────────────────────
# PAYLOADS — payload-technique intelligence (methodology, detection, defence).
# ─────────────────────────────────────────────────────────────────────────────
payloads_app = typer.Typer(no_args_is_help=True, help="Payload-technique intelligence (why it works, detect, defend).")
app.add_typer(payloads_app, name="payloads")


@payloads_app.command("seed")
def payloads_seed(category: str = typer.Argument("", help="optional category/tech filter")) -> None:
    """Seed/refresh the curated payload-technique knowledge (embedded + graph-linked)."""
    from . import payloads
    if not ollama.health():
        console.print("[red]Ollama not reachable[/] (needed for embeddings).")
        raise typer.Exit(1)
    r = payloads.seed(category or None)
    console.print(f"[green]payloads[/]: added {r['added']}, updated {r['updated']} (of {r['total_in_seed']} in seed).")


@payloads_app.command("list")
def payloads_list(category: str = typer.Argument("", help="vuln category e.g. sqli/xss/php"),
                  risk: str = typer.Option("", "--risk", help="demo|lab|destructive")) -> None:
    """List payload techniques."""
    from . import payloads
    rows = payloads.list_techniques(category or None, risk or None)
    if not rows:
        console.print("[yellow]no techniques (run: cyberiant payloads seed)[/]")
        return
    t = Table("Risk", "Category", "Technique", "Technology")
    colour = {"demo": "green", "lab": "yellow", "destructive": "red"}
    for r in rows:
        rc = r["risk_class"] or "demo"
        t.add_row(f"[{colour.get(rc,'white')}]{rc}[/]", escape(r["vuln_category"] or ""),
                  escape(r["name"]), escape((r["technology"] or "")[:28]))
    console.print(t)


@payloads_app.command("show")
def payloads_show(name: str = typer.Argument(...)) -> None:
    """Show a payload technique's full 13-field record."""
    from . import payloads
    p = payloads.get_technique(name)
    if not p:
        console.print(f"[yellow]not found:[/] {escape(name)}")
        return
    t = Table(show_header=False, title=f"{p['name']}  [{p['risk_class']}]")
    for k in ["vuln_category", "technology", "input_context", "explanation", "conditions",
              "lab_demo", "example", "expected_behaviour", "failure_reasons", "detection",
              "countermeasures", "cves", "refs"]:
        v = p.get(k)
        if v:
            t.add_row(k, escape(str(v)))
    console.print(t)


@payloads_app.command("search")
def payloads_search(query: str = typer.Argument(...)) -> None:
    """Semantic search over payload intelligence (via the brain)."""
    from . import retrieval
    hits = [h for h in retrieval.search(query, k=8) if (h["category"] or "").startswith("payload")]
    if not hits:
        console.print("[yellow]no payload matches (seed first, or broaden the query).[/]")
        return
    for h in hits[:6]:
        console.print(f"[cyan]{h['score']}[/] {escape(h['title'])}")
        console.print("   " + escape(" ".join(h["content"][:180].split())) + "…")


@payloads_app.command("stats")
def payloads_stats() -> None:
    """Payload-intelligence counts by category and risk."""
    from . import payloads
    s = payloads.stats()
    console.print(f"[bold]payload techniques:[/] {s['total']}")
    console.print("by category: " + ", ".join(f"{k}={v}" for k, v in s["by_category"].items()))
    console.print("by risk: " + ", ".join(f"{k}={v}" for k, v in s["by_risk"].items()))


# ─────────────────────────────────────────────────────────────────────────────
# LEARN — acquire knowledge into the brain (files, payloads, github, cve, …).
# ─────────────────────────────────────────────────────────────────────────────
learn_app = typer.Typer(no_args_is_help=True, help="Acquire knowledge into the brain.")
app.add_typer(learn_app, name="learn")


@learn_app.command("file")
def learn_file(
    path: str = typer.Argument(..., help="File or folder to ingest."),
    category: str = typer.Option(None, "--category", "-c"),
    verified: bool = typer.Option(False, "--verified"),
) -> None:
    """Ingest a document or folder (chunk, embed, store)."""
    _learn_file(path, category, verified)


@learn_app.command("payloads")
def learn_payloads(category: str = typer.Argument("", help="optional filter e.g. sqli/php")) -> None:
    """Learn the payload-technique intelligence."""
    payloads_seed(category)


@learn_app.command("php")
def learn_php() -> None:
    """Learn PHP-specific payload/security intelligence."""
    payloads_seed("php")


@learn_app.command("mysql")
def learn_mysql() -> None:
    """Learn MySQL-specific payload/security intelligence."""
    payloads_seed("mysql")


@learn_app.command("cve")
def learn_cve() -> None:
    """Pull recent CVEs into the brain (NVD/CISA, via the learning cycle)."""
    from . import learning
    console.print("[bold]learning CVEs[/] (NVD recent + CISA KEV)…")
    r = learning.run_cycle()
    console.print(f"  {escape(str(r))}")


@learn_app.command("github")
def learn_github() -> None:
    """Discover + catalogue cybersecurity repos (archive scan; catalogue only)."""
    from . import archive
    res = archive.discover()
    archive.seed_priority()
    console.print(f"[green]github[/]: {res['new']} new, {res['updated']} updated repos catalogued.")


@learn_app.command("x")
def learn_x() -> None:
    """X/Twitter research (requires API credentials)."""
    import os
    if not (os.environ.get("X_BEARER_TOKEN") or os.environ.get("TWITTER_BEARER_TOKEN")):
        console.print("[yellow]X ingestion needs an API key.[/] The X API is paid/credential-gated and its "
                      "terms forbid scraping. Set X_BEARER_TOKEN to enable this (pipeline is scaffolded, "
                      "fetching is disabled without it).")
        raise typer.Exit(1)
    console.print("[yellow]X fetch not yet implemented in this build[/] (token present; ingestion pipeline pending).")


@app.command()
def deepsearch(
    topic: str = typer.Argument(..., help="research objective, e.g. 'SQL injection'"),
    depth: int = typer.Option(-1, "--depth", help="recursion depth (-1 = config default)"),
    synthesize: bool = typer.Option(False, "--synthesize", help="add a local-model narrative (slower)"),
) -> None:
    """Multi-stage research: gather memory + NVD + GitHub, cross-reference, save to memory, report."""
    from . import deepsearch as DS
    db.init_db()
    console.print(f"[bold]DeepSearch[/] — researching: {escape(topic)} … (read-only, multi-source)")
    r = DS.research_topic(topic, depth=None if depth < 0 else depth, synthesize=synthesize)
    c = r["counts"]
    console.print(f"gathered {c['total']} findings (memory {c['memory']}, NVD {c['vuln_db']}, "
                  f"GitHub {c['github']}, arXiv {c.get('academic', 0)}) · {r['ops_used']} source-ops")
    if r["cross_referenced"]:
        console.print("cross-referenced: " + ", ".join(
            f"{escape(x['concept'])}({'+'.join(x['source_classes'])})" for x in r["cross_referenced"][:6]))
    if r["sub_topics"]:
        console.print("recursed into: " + ", ".join(escape(s) for s in r["sub_topics"]))
    console.print(f"saved → knowledge id {r['saved_knowledge_id']} ({'cross-referenced' if r['cross_referenced'] else 'source-supported'})")
    console.print(f"report: {escape(str(r['report_path']))}")


# ─────────────────────────────────────────────────────────────────────────────
# SOURCES — authoritative security research feeds (P7 source expansion).
# ─────────────────────────────────────────────────────────────────────────────
sources_app = typer.Typer(no_args_is_help=True, help="Authoritative security sources (RSS/Atom + arXiv).")
app.add_typer(sources_app, name="sources")


@sources_app.command("list")
def sources_list() -> None:
    """List the registered research sources."""
    from . import sources as S
    t = Table("Source", "Class", "Credibility", "Category")
    for s in S.list_sources():
        t.add_row(escape(s["name"]), s["source_class"], s["credibility"], s["category"])
    console.print(t)


@sources_app.command("fetch")
def sources_fetch(name: str = typer.Argument(..., help="source name (see `sources list`)"),
                  limit: int = typer.Option(12, "--limit")) -> None:
    """Fetch + ingest one source into the brain."""
    from . import sources as S
    if not ollama.health():
        console.print("[red]Ollama not reachable[/] (needed for embeddings).")
        raise typer.Exit(1)
    r = S.fetch_and_ingest(name, limit)
    if r.get("error"):
        console.print(f"[yellow]{escape(r['error'])}[/]")
    console.print(f"[green]{escape(name)}[/]: fetched {r['fetched']}, added {r.get('added',0)}, "
                  f"skipped {r.get('skipped',0)}")


@sources_app.command("fetch-all")
def sources_fetch_all(limit: int = typer.Option(10, "--limit")) -> None:
    """Fetch + ingest ALL registered sources."""
    from . import config
    from . import sources as S
    if not ollama.health():
        console.print("[red]Ollama not reachable[/] (needed for embeddings).")
        raise typer.Exit(1)
    only = list(config.get("sources.enabled", []) or [])
    console.print("[bold]Fetching sources[/] (public feeds only)…")
    r = S.fetch_all(limit, only=only or None)
    for n, v in r["per_source"].items():
        tag = f"[red]{v['error']}[/]" if v.get("error") else f"+{v['added']} (fetched {v['fetched']}, dup {v['skipped']})"
        console.print(f"  {escape(n):22} {tag}")
    console.print(f"[bold]Total[/]: {r['added']} new entries from {r['sources']} sources.")


@sources_app.command("arxiv")
def sources_arxiv(query: str = typer.Argument(..., help="arXiv cs.CR keyword query"),
                  limit: int = typer.Option(10, "--limit")) -> None:
    """Fetch + ingest recent arXiv cs.CR papers matching a query."""
    from . import sources as S
    if not ollama.health():
        console.print("[red]Ollama not reachable[/] (needed for embeddings).")
        raise typer.Exit(1)
    entries = S.fetch_arxiv(query, limit)
    res = S.ingest_entries(entries)
    console.print(f"arXiv '{escape(query)}': fetched {len(entries)}, added {res.get('added',0)}, "
                  f"skipped {res.get('skipped',0)}")


@learn_app.command("sources")
def learn_sources(limit: int = typer.Option(10, "--limit")) -> None:
    """Pull all authoritative research feeds into the brain."""
    sources_fetch_all(limit)


@app.command()
def analyze(topic: str = typer.Argument(..., help="a test category, e.g. 'SQL injection' or 'IDOR'")) -> None:
    """Outcome analysis: why a negative test isn't proof of security + alternative authorised tests (§8)."""
    from . import analysis
    db.init_db()
    r = analysis.analyze(topic)
    rec = r["record"]
    if not rec:
        console.print(f"[yellow]No specific alternative-path record for '{escape(topic)}'.[/] "
                      "Known: sqli, xss, cmdinj, auth/brute-force, file/LFI, ssrf, access/IDOR.")
    else:
        console.print(f"[bold]Outcome analysis — {escape(rec['name'])}[/]")
        console.print(f"[yellow]{escape(rec['negative_meaning'])}[/]\n")
        console.print("[bold]Alternative explanations for the negative result:[/]")
        for x in rec["alternative_explanations"]:
            console.print(f"  • {escape(x)}")
        console.print("\n[bold]Alternative AUTHORISED tests:[/]")
        for x in rec["alternative_tests"]:
            console.print(f"  • {escape(x)}")
        console.print(f"\n[bold]Other classes to check:[/] {escape(', '.join(rec['other_classes']))}")
    if r["related"]:
        console.print("\n[bold]Related in memory:[/]")
        for h in r["related"][:4]:
            console.print(f"  - [{h['category']}] {escape(h['title'][:60])}")


@app.command()
def dashboard() -> None:
    """Research dashboard — real metrics from the live database (§13; never fabricated)."""
    from . import graph as G
    from . import learning, memory_ext
    db.init_db()
    conn = db.connect()
    def q1(sql, *p):
        try:
            return conn.execute(sql, p).fetchone()[0]
        except Exception:
            return 0
    s = db.stats()
    kn_cat = {r[0]: r[1] for r in conn.execute("SELECT category,COUNT(*) FROM knowledge GROUP BY category")}
    critical = q1("SELECT COUNT(*) FROM cve WHERE upper(severity)='CRITICAL'")
    latest_cve = q1("SELECT MAX(published) FROM cve")
    verified = q1("SELECT COUNT(*) FROM knowledge WHERE verification_status='verified'")
    unverified = q1("SELECT COUNT(*) FROM knowledge WHERE verification_status='unverified'")
    integrity = "ok"
    try:
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
    except Exception as e:  # noqa: BLE001
        integrity = str(e)
    conn.close()
    try:
        from . import payloads
        ptotal = payloads.stats()["total"]
    except Exception:
        ptotal = 0
    try:
        from . import archive
        a = archive.catalog_stats()
    except Exception:
        a = {"total": 0, "by_status": {}}
    bench = memory_ext.benchmark_history(1)
    ls = learning.read_status()
    try:
        from . import backup as B
        bks = B.list_backups()
        last_backup = bks[-1].name if bks else "none"
    except Exception:
        last_backup = "?"
    g = G.stats()

    def cat(name):
        return sum(v for k, v in kn_cat.items() if name in k)

    t = Table(show_header=False, title="CYBERIANT research dashboard")
    t.add_row("CVEs acquired", f"{s['cve']}  (critical: {critical})")
    t.add_row("Latest CVE published", str(latest_cve or "—"))
    t.add_row("PHP knowledge", str(cat("php")))
    t.add_row("MySQL knowledge", str(cat("mysql")))
    t.add_row("Payload techniques", str(ptotal))
    t.add_row("Kali tool knowledge", str(cat("kali")))
    t.add_row("Burp Suite knowledge", str(kn_cat.get("burp", 0)))
    t.add_row("Outcome-analysis records", str(kn_cat.get("analysis", 0)))
    t.add_row("Research docs", str(kn_cat.get("research", 0)))
    t.add_row("GitHub repos catalogued", f"{a.get('total', 0)}  (indexed: {a.get('by_status', {}).get('indexed', 0)})")
    t.add_row("Total knowledge records", str(s["knowledge"]))
    t.add_row("Verified / Unverified", f"{verified} / {unverified}")
    t.add_row("Knowledge-graph relationships", f"{g['edges']} edges, {g['nodes']} nodes")
    t.add_row("Retrieval accuracy (last benchmark)", f"{bench[0]['hit_rate']} ({bench[0]['run_at']})" if bench else "—")
    t.add_row("Last research cycle", str(ls.get("last_cycle_at", "never")))
    t.add_row("Database health", "[green]ok[/]" if integrity == "ok" else f"[red]{escape(str(integrity))}[/]")
    t.add_row("Last backup", escape(str(last_backup)))
    console.print(t)


@learn_app.command("analysis")
def learn_analysis() -> None:
    """Seed outcome-analysis / alternative-path knowledge (§8)."""
    from . import analysis
    if not ollama.health():
        console.print("[red]Ollama not reachable[/] (needed for embeddings)."); raise typer.Exit(1)
    n = analysis.seed()
    console.print(f"[green]seeded[/] {n} outcome-analysis record(s).")


@learn_app.command("intel")
def learn_intel(category: str = typer.Argument("", help="optional: burp|php|auth|kali")) -> None:
    """Seed specialist intelligence: Burp, PHP info-disclosure, credential security, Kali tools (§4/§6/§7/§9)."""
    from . import intel
    if not ollama.health():
        console.print("[red]Ollama not reachable[/] (needed for embeddings)."); raise typer.Exit(1)
    r = intel.seed(category or None)
    console.print(f"[green]intel[/]: added {r['added']}, skipped {r['skipped']} (of {r['total_in_seed']}).")


@learn_app.command("burp")
def learn_burp() -> None:
    """Seed Burp Suite specialist knowledge (§6)."""
    learn_intel("burp")


# ─────────────────────────────────────────────────────────────────────────────
# SCENARIO — Red Team lab scenario library (§7).
# ─────────────────────────────────────────────────────────────────────────────
scenario_app = typer.Typer(no_args_is_help=True, help="Red Team lab scenario library (owned/authorised labs only).")
app.add_typer(scenario_app, name="scenario")


@scenario_app.command("list")
def scenario_list(category: str = typer.Argument("", help="optional category filter")) -> None:
    """List lab scenarios."""
    from . import scenarios as S
    rows = S.list_scenarios(category or None)
    if not rows:
        console.print("[yellow]no scenarios (run: cyberiant learn scenarios)[/]"); return
    t = Table("Category", "Scenario", "Objective")
    for r in rows:
        t.add_row(escape(r["category"] or ""), escape(r["name"]), escape((r["objective"] or "")[:50]))
    console.print(t)


@scenario_app.command("show")
def scenario_show(name: str = typer.Argument(...)) -> None:
    """Show a scenario's full playbook."""
    from . import scenarios as S
    s = S.get_scenario(name)
    if not s:
        console.print(f"[yellow]not found:[/] {escape(name)}"); return
    t = Table(show_header=False, title=s["name"])
    for k in ["category", "environment", "objective", "initial_conditions", "weakness",
              "methodology", "expected", "tools", "analysis", "remediation", "validation"]:
        if s.get(k):
            t.add_row(k, escape(str(s[k])))
    console.print(t)


@learn_app.command("scenarios")
def learn_scenarios() -> None:
    """Seed the Red Team lab scenario library (§7)."""
    from . import scenarios as S
    if not ollama.health():
        console.print("[red]Ollama not reachable[/] (needed for embeddings)."); raise typer.Exit(1)
    r = S.seed()
    console.print(f"[green]scenarios[/]: added {r['added']}, skipped {r['skipped']} (of {r['total_in_seed']}).")


@learn_app.command("mitre")
def learn_mitre() -> None:
    """Seed MITRE ATT&CK tactics + curated techniques (§1A)."""
    from . import mitre
    if not ollama.health():
        console.print("[red]Ollama not reachable[/] (needed for embeddings)."); raise typer.Exit(1)
    r = mitre.seed()
    console.print(f"[green]ATT&CK[/]: added {r['added']}, skipped {r['skipped']} "
                  f"({r['tactics']} tactics + {r['techniques']} techniques in seed).")


# ── OPS — scope-gated offensive operations for AUTHORISED engagements ─────────
ops_app = typer.Typer(no_args_is_help=True,
                      help="Offensive ops: scope-gated tool orchestration for AUTHORISED engagements.")
app.add_typer(ops_app, name="ops")


def _ops_approve(cmd: str, destructive: bool) -> bool:
    tag = "[bold red]DESTRUCTIVE[/] " if destructive else ""
    console.print(f"  {tag}run: [cyan]{escape(cmd)}[/]")
    try:
        return typer.confirm("  execute this?", default=not destructive)
    except Exception:
        return False


@ops_app.command("new")
def ops_new(name: str = typer.Argument(...), goal: str = typer.Option("", "--goal", "-g"),
            scope: list[str] = typer.Option(None, "--scope", "-s", help="authorised target(s)")) -> None:
    """Create an engagement (optionally with goal + authorised scope)."""
    from . import investigation as inv
    eid = inv.create_engagement(name, goal=goal, scope=list(scope or []))
    tail = (f"  scope: {', '.join(scope)}" if scope else
            "  [yellow](no scope yet — set one before running tools)[/]")
    console.print(f"[green]engagement #{eid}[/] '{escape(name)}' created" + tail)


@ops_app.command("list")
def ops_list() -> None:
    """List engagements."""
    from . import investigation as inv
    t = Table(title="Engagements", header_style="bold cyan")
    for c in ("#", "name", "goal", "status"):
        t.add_column(c)
    for e in inv.list_engagements():
        t.add_row(str(e["id"]), e["name"], (e.get("goal") or "")[:48], e["status"])
    console.print(t)


@ops_app.command("scope")
def ops_scope(eid: int = typer.Argument(...),
              targets: list[str] = typer.Argument(None, help="hosts/domains/CIDRs; omit to list")) -> None:
    """Show or add authorised scope for an engagement (default-deny)."""
    from . import ops
    if not targets:
        cur = ops.get_scope(eid)
        console.print(f"scope #{eid}: " + (", ".join(cur) if cur else "[yellow](empty — all targets denied)[/]"))
        return
    console.print("[yellow]Only add targets you OWN or are AUTHORISED IN WRITING to test.[/]")
    if not typer.confirm(f"Confirm you are authorised to test: {', '.join(targets)}", default=False):
        console.print("Aborted."); raise typer.Exit(1)
    console.print(f"[green]scope #{eid}[/]: {', '.join(ops.add_scope(eid, list(targets)))}")


@ops_app.command("tools")
def ops_tools() -> None:
    """List the pentest tools ops can orchestrate + whether each is installed."""
    from . import ops
    t = Table(title="Ops tool catalogue", header_style="bold cyan")
    for c in ("tool", "phase", "installed", "description"):
        t.add_column(c)
    for r in ops.catalogue():
        name = r["tool"] + (" [red](destructive)[/]" if r["destructive"] else "")
        t.add_row(name, r["phase"], "[green]yes[/]" if r["installed"] else "[dim]no[/]", r["desc"])
    console.print(t)


@ops_app.command("run")
def ops_run(eid: int = typer.Argument(...), tool: str = typer.Argument(...), target: str = typer.Argument(...),
            extra: str = typer.Option("", "--args", help="extra flags"),
            wordlist: str = typer.Option("", "--wordlist"),
            yes: bool = typer.Option(False, "--yes", "-y", help="skip the per-command confirm")) -> None:
    """Run ONE tool against an IN-SCOPE target; records the output as evidence."""
    from . import ops
    db.init_db()

    def _appr(cmd, destr):
        if yes and not destr:   # --yes auto-approves only non-destructive tools
            console.print(f"  [dim]auto-run:[/] {escape(cmd)}"); return True
        return _ops_approve(cmd, destr)
    try:
        res = ops.run_tool(eid, tool, target, extra=extra, wordlist=wordlist, approve=_appr)
    except ops.ScopeError as e:
        console.print(f"[red]SCOPE[/] {e}"); raise typer.Exit(2)
    except ValueError as e:
        console.print(f"[yellow]{e}[/]"); raise typer.Exit(1)
    if not res.get("ok"):
        console.print(f"[yellow]{res.get('error') or ('skipped' if res.get('skipped') else 'failed')}[/]"); return
    console.print(f"[green]ok[/] recorded as fact #{res['fact_id']}\n")
    console.print(res["output"][:4000], markup=False)


@ops_app.command("auto")
def ops_auto(eid: int = typer.Argument(...), max_steps: int = typer.Option(6, "--max-steps"),
             yes: bool = typer.Option(False, "--yes", "-y", help="auto-approve non-destructive steps")) -> None:
    """Autonomous loop: the local model proposes the next in-scope tool action, you
    approve, it runs, evidence is recorded — repeat until the objective is met."""
    from . import ops
    db.init_db()
    if not llm.health()[0]:
        console.print("[red]model engine offline[/] (:8080) — start CYBERIANT first."); raise typer.Exit(1)
    eng = ops._engagement(eid)
    if not eng["scope"]:
        console.print(f"[red]no scope set[/] — authorise targets first:  ops scope {eid} <target>"); raise typer.Exit(1)
    console.print(f"[bold red]ops auto[/] #{eid} — scope: {', '.join(eng['scope'])}")
    for step in range(1, max_steps + 1):
        console.print(f"\n[bold]— step {step}/{max_steps} — planning…[/]")
        p = ops.plan_next(eid)
        if p["done"] or not p["tool"]:
            console.print(f"[green]planner: done[/] ({escape(p.get('reason', ''))})"); break
        console.print(f"  proposed [cyan]{p['tool']}[/] -> {escape(p['target'])}  [dim]{escape(p.get('reason', ''))}[/]")
        if not ops.in_scope(eid, p["target"]):
            console.print(f"  [yellow]skip: {escape(p['target'])} out of scope[/]"); continue

        def _appr(cmd, destr):
            if yes and not destr:
                console.print(f"  [dim]auto-run:[/] {escape(cmd)}"); return True
            return _ops_approve(cmd, destr)
        try:
            # NOTE: the planner's free-form ARGS is untrusted model output derived
            # from (untrusted) tool evidence, so it is NOT forwarded as extra flags
            # in the autonomous loop — only the scope-checked tool + target are used.
            res = ops.run_tool(eid, p["tool"], p["target"], approve=_appr)
        except (ops.ScopeError, ValueError) as e:
            console.print(f"  [yellow]{e}[/]"); continue
        console.print(f"  [green]ok[/] -> fact #{res['fact_id']}" if res.get("ok")
                      else f"  [yellow]{res.get('error') or 'skipped'}[/]")


@ops_app.command("overview")
def ops_overview(eid: int = typer.Argument(...)) -> None:
    """Show the engagement graph (goals / facts / findings / coverage)."""
    from . import investigation as inv
    console.print_json(data=inv.overview(eid))


@ops_app.command("entities")
def ops_entities(eid: int = typer.Argument(..., help="engagement id to harvest + show entities for"),
                 kind: str = typer.Option("", "--kind", help="filter: ipv4/domain/cve/technique/url/email/...")) -> None:
    """Harvest entities from an engagement's facts/findings into the persistent
    cross-investigation graph, then list them."""
    from . import entities as ent
    db.init_db()
    r = ent.harvest(eid)
    console.print(f"[green]harvested[/] {r['entities']} entities / {r['links']} links from {r['nodes_scanned']} nodes")
    t = Table(title="Entities", header_style="bold cyan")
    for c in ("kind", "name", "engagements", "last seen"):
        t.add_column(c)
    for e in ent.list_entities(kind=kind or None)[:100]:
        t.add_row(e["kind"], e["name"], str(e["engagements"]), (e.get("last_seen") or "")[:10])
    console.print(t)


@ops_app.command("entity")
def ops_entity(name: str = typer.Argument(..., help="entity name (host/ip/domain/CVE/...)"),
               kind: str = typer.Option("", "--kind")) -> None:
    """Show which engagements an entity appears in (cross-investigation recall)."""
    from . import entities as ent
    engs = ent.entity_engagements(name, kind=kind or None)
    if not engs:
        console.print(f"[yellow]no record of[/] {escape(name)}"); return
    console.print(f"[bold]{escape(name)}[/] appears in engagements: " + ", ".join(f"#{e}" for e in engs))


@ops_app.command("report")
def ops_report(eid: int = typer.Argument(...),
               out: str = typer.Option("", "--out", "-o", help="write to a .md file instead of printing")) -> None:
    """Render an engagement into a shareable Markdown report."""
    from . import reports
    db.init_db()
    if out:
        reports.write(eid, out)
        console.print(f"[green]report written[/] -> {escape(out)}")
    else:
        console.print(reports.markdown(eid), markup=False)


@ops_app.command("export")
def ops_export(eid: int = typer.Argument(...),
               fmt: str = typer.Option("navigator", "--format", "-f", help="navigator | sigma | iocs | misp"),
               out: str = typer.Option("", "--out", "-o", help="write to a file instead of printing")) -> None:
    """Export detection artifacts from an engagement (open formats)."""
    import json as _json
    from . import detections as d
    db.init_db()
    fmt = fmt.lower()
    if fmt == "navigator":
        text = _json.dumps(d.navigator_layer(eid), indent=2)
    elif fmt == "misp":
        text = _json.dumps(d.misp_event(eid), indent=2)
    elif fmt == "iocs":
        text = d.iocs_csv(eid)
    elif fmt == "sigma":
        text = "\n---\n".join(d.sigma_stubs(eid)) or "# no findings to template"
    else:
        console.print(f"[yellow]unknown format {fmt}[/] (navigator|sigma|iocs|misp)"); raise typer.Exit(1)
    if out:
        from pathlib import Path as _P
        _P(out).write_text(text, encoding="utf-8")
        console.print(f"[green]{fmt} written[/] -> {escape(out)}")
    else:
        console.print(text, markup=False)


@app.command()
def scan(
    path: str = typer.Argument(..., help="file or directory to scan for leaked secrets"),
    engagement: int = typer.Option(0, "--engagement", "-e", help="record hits as findings in this engagement"),
) -> None:
    """Scan files/dirs for leaked credentials (regex + entropy) — fully offline, redacted."""
    from pathlib import Path as _P
    from . import secrets_scan as ss
    hits = ss.scan_path(_P(path))
    if not hits:
        console.print("[green]no secrets detected[/]"); return
    t = Table(title=f"Potential secrets in {escape(path)}", header_style="bold red")
    for c in ("file", "line", "rule", "match", "entropy"):
        t.add_column(c)
    for h in hits[:200]:
        t.add_row(_P(h.get("file", path)).name, str(h["line"]), h["rule"], h["match"], str(h["entropy"]))
    console.print(t)
    console.print(f"[yellow]{len(hits)} potential secret(s)[/] (values redacted).")
    if engagement:
        from . import investigation as inv
        for h in hits:
            inv.add_finding(engagement, "secret-leak", "high",
                            f"{h['rule']} in {_P(h.get('file', '')).name}:{h['line']} ({h['match']})",
                            evidence=f"entropy={h['entropy']}")
        console.print(f"[green]recorded {len(hits)} finding(s) in engagement #{engagement}[/]")


@app.command()
def agent(
    goal: str = typer.Argument(..., help="what to accomplish on an OWNED / authorised system"),
    max_steps: int = typer.Option(8, "--max-steps"),
    auto_safe: bool = typer.Option(False, "--auto-safe", help="auto-run read-only 'safe' steps; still confirm caution/destructive"),
    dry_run: bool = typer.Option(False, "--dry-run", help="show the first proposed step only; execute nothing"),
) -> None:
    """Interactive operator agent: plans from the brain, proposes a command, runs it ONLY on your approval."""
    from . import agent as AG
    db.init_db()
    console.print("[bold red]CYBERIANT agent[/] — confirm-before-execute. "
                  "Targets MUST be systems you own or are authorised to test.")
    if not dry_run and not typer.confirm("Confirm every target this session is owned/authorised by you", default=False):
        console.print("Aborted."); raise typer.Exit(1)
    context = AG.retrieve_context(goal)
    history: list = []
    for step in range(1, max_steps + 1):
        console.print(f"\n[bold]— step {step}/{max_steps} —[/] (planning on {escape(llm.model())}…)")
        p = AG.plan(goal, history, context)
        if p["thought"]:
            console.print(f"[cyan]plan:[/] {escape(p['thought'])}")
        if p["done"] or not p["command"]:
            console.print(f"[green]agent finished.[/] {escape(p['thought'])}"); break
        rc = {"safe": "green", "caution": "yellow", "destructive": "red"}.get(p["risk"], "yellow")
        console.print(f"[bold]proposed:[/] [{rc}]{escape(p['command'])}[/]  "
                      f"(shell={p['shell']}, admin={p['admin']}, risk={p['risk']})")
        if p["admin"]:
            console.print("[yellow]note: needs admin — launch CYBERIANT from an elevated terminal for this to work.[/]")
        destructive = AG.is_destructive(p["command"]) or p["risk"] == "destructive"
        if dry_run:
            console.print("[dim](dry-run: nothing executed)[/]"); break
        if destructive:
            console.print("[red]⚠ destructive command detected.[/]")
            if input("   type exactly 'yes i am sure' to run: ").strip().lower() != "yes i am sure":
                console.print("skipped."); history.append({"command": p["command"], "output": "(skipped destructive)"}); continue
            run = True
        elif auto_safe and p["risk"] == "safe":
            run = True; console.print("[dim](auto-safe: read-only)[/]")
        else:
            run = typer.confirm("   run this command?", default=False)
        if not run:
            console.print("skipped."); history.append({"command": p["command"], "output": "(user skipped)"}); continue
        out = AG.execute(p["command"], p["shell"], p["admin"])
        console.print(f"[dim]{escape(out[:1500])}[/]")
        history.append({"command": p["command"], "output": out})
    console.print("\n[bold]agent session ended.[/]")


@app.command("effort")
def effort_cmd(level: str = typer.Argument("", help="low | medium | high  (omit to show current)")) -> None:
    """Show or set answer effort — depth vs speed (same model, no reload)."""
    if not level:
        console.print(f"effort: [bold]{llm.effort()}[/]  (~{llm.effort_max_tokens()} max tokens)   "
                      "set with: [cyan]cyberiant effort low|medium|high[/]")
        return
    lvl = level.lower()
    if lvl not in llm.EFFORT_TOKENS:
        console.print("[red]invalid[/] — use: low | medium | high"); raise typer.Exit(1)
    config.set_values({"llm.effort": lvl})
    console.print(f"[green]effort -> {lvl}[/]  (~{llm.EFFORT_TOKENS[lvl]} max tokens). "
                  "low = faster/shorter, high = deeper/longer.")


# ─────────────────────────────────────────────────────────────────────────────
# INVESTIGATION — provenance-tracked engagement graph (goals/intents/facts/…).
# ─────────────────────────────────────────────────────────────────────────────
investigation_app = typer.Typer(no_args_is_help=True, help="Case/engagement investigation graph.")
app.add_typer(investigation_app, name="investigation")


@investigation_app.command("new")
def inv_new(name: str, goal: str = typer.Option("", "--goal", "-g")) -> None:
    """Create an engagement (optionally with a root goal)."""
    from . import investigation as inv
    eid = inv.create_engagement(name, goal=goal)
    console.print(f"[green]created engagement #{eid}[/]  {escape(name)}")


@investigation_app.command("list")
def inv_list() -> None:
    """List engagements."""
    from . import investigation as inv
    rows = inv.list_engagements()
    if not rows:
        console.print("[dim]no engagements yet — 'investigation new <name> --goal ...'[/]"); return
    t = Table(title="Engagements")
    for c in ("id", "name", "goal", "status"):
        t.add_column(c)
    for r in rows:
        t.add_row(str(r["id"]), escape(r["name"]), escape((r["goal"] or "")[:50]), r["status"])
    console.print(t)


@investigation_app.command("show")
def inv_show(engagement_id: int) -> None:
    """Re-orient: goals, open-intent frontier, findings, coverage and gaps."""
    from . import investigation as inv
    ov = inv.overview(engagement_id)
    e = ov["engagement"]
    console.print(f"[bold cyan]#{e['id']} {escape(e['name'])}[/]  [{e['status']}]")
    gt = Table(title="goals"); gt.add_column("id"); gt.add_column("state"); gt.add_column("text")
    for g in ov["goals"]:
        col = {"met": "green", "open": "yellow", "abandoned": "red"}.get(g["state"], "white")
        gt.add_row(str(g["id"]), f"[{col}]{g['state']}[/]", escape(g.get("text", "")[:60]))
    console.print(gt)
    if ov["open_intents"]:
        it = Table(title="open intents (work frontier)")
        it.add_column("id"); it.add_column("state"); it.add_column("summary")
        for i in ov["open_intents"]:
            it.add_row(str(i["id"]), i["state"], escape(i.get("summary", "")[:60]))
        console.print(it)
    if ov["findings"]:
        ft = Table(title="findings")
        for c in ("id", "sev", "class", "summary"):
            ft.add_column(c)
        for f in ov["findings"]:
            ft.add_row(str(f["id"]), f.get("severity", "?"), f.get("vulnclass", "?"),
                       escape(f.get("summary", "")[:50]))
        console.print(ft)
    console.print(f"[dim]facts={ov['facts']}  coverage={ov['coverage']}[/]")
    if ov["gaps"]:
        console.print(f"[yellow]{len(ov['gaps'])} open gap(s):[/] "
                      + ", ".join(sorted({g['kind'] for g in ov['gaps']})))


@investigation_app.command("intent")
def inv_intent(engagement_id: int, summary: str,
               goal: int = typer.Option(None, "--goal", help="goal id this intent advances")) -> None:
    """Add a planned investigative step (optionally spawned by a goal)."""
    from . import investigation as inv
    console.print(f"intent #{inv.add_intent(engagement_id, summary, spawned_by=goal)} added")


@investigation_app.command("fact")
def inv_fact(engagement_id: int, text: str) -> None:
    """Record an observation."""
    from . import investigation as inv
    console.print(f"fact #{inv.add_fact(engagement_id, text)} added")


@investigation_app.command("finding")
def inv_finding(engagement_id: int, vulnclass: str, severity: str, summary: str,
                intent: int = typer.Option(None, "--intent", help="intent that yielded it")) -> None:
    """Record a confirmed finding."""
    from . import investigation as inv
    console.print(f"finding #{inv.add_finding(engagement_id, vulnclass, severity, summary, by_intent=intent)} added")


@investigation_app.command("prove")
def inv_prove(goal_id: int, evidence_id: int) -> None:
    """Prove a goal with a live finding/fact (goal -> met)."""
    from . import investigation as inv
    try:
        g = inv.prove_goal(goal_id, evidence_id)
        console.print(f"[green]goal #{goal_id} -> {g['state']}[/] (proven by #{evidence_id})")
    except inv.InvestigationError as e:
        console.print(f"[red]{e}[/]")


@investigation_app.command("dismiss")
def inv_dismiss(node_id: int) -> None:
    """Dismiss a finding/fact; any goal left unproven auto-reopens."""
    from . import investigation as inv
    res = inv.dismiss_node(node_id)
    msg = f"node #{node_id} dismissed"
    if res["reopened_goals"]:
        msg += f"  [yellow]-> auto-reopened goal(s) {res['reopened_goals']}[/]"
    console.print(msg)


@investigation_app.command("coverage")
def inv_coverage(engagement_id: int, surface: str, risk_area: str, outcome: str,
                 evidence: str = typer.Option("", "--evidence"),
                 reason: str = typer.Option("", "--reason")) -> None:
    """Record what was examined (outcome: reported/no_issue_found/ruled_out/not_applicable/needs_follow_up)."""
    from . import investigation as inv
    try:
        inv.record_coverage(engagement_id, surface, risk_area, outcome, evidence=evidence, reason=reason)
        console.print(f"coverage recorded: {surface}/{risk_area} = {outcome}")
    except inv.InvestigationError as e:
        console.print(f"[red]{e}[/]")


@investigation_app.command("gaps")
def inv_gaps(engagement_id: int) -> None:
    """Show open questions: weak coverage + unproven goals + unresolved intents."""
    from . import investigation as inv
    gaps = inv.coverage_gaps(engagement_id)
    if not gaps:
        console.print("[green]no gaps — coverage looks complete[/]"); return
    t = Table(title="coverage gaps"); t.add_column("kind"); t.add_column("detail")
    for g in gaps:
        detail = g.get("where") or g.get("text") or g.get("summary") or g.get("why") or ""
        t.add_row(g["kind"], escape(str(detail)[:70]))
    console.print(t)


@app.command("console")
def console_cmd() -> None:
    """Launch the interactive CYBERIANT console (banner, mode switching, HERMES handoff)."""
    from . import console as C
    C.run()


def main() -> None:
    app()
