"""Assessment reports: HTML, CSV, JSON and PDF.

Reports are built from stored findings, so they reflect triage (false positives excluded,
human status shown). HTML is self-contained (no external assets) and print-ready; PDF uses
fpdf2 (pure-Python, bundled in the security extra). Nothing here calls out to the network.
"""
from __future__ import annotations

import csv
import html
import io
import json
import time
from pathlib import Path

from .findings import Finding, Severity

_SEV_COLOR = {"Critical": "#ff4d4f", "High": "#ff7a45", "Medium": "#ffc53d",
              "Low": "#40a9ff", "Info": "#8c8c8c"}


def _ordered(findings: list[Finding]) -> list[Finding]:
    return sorted([f for f in findings if f.status != "false_positive"],
                  key=lambda f: f.risk_score(), reverse=True)


def summarize(findings: list[Finding]) -> dict:
    counts = {s.label: 0 for s in Severity}
    kev = 0
    for f in findings:
        if f.status == "false_positive":
            continue
        counts[f.severity.label] += 1
        if f.kev:
            kev += 1
    active = [f for f in findings if f.status != "false_positive"]
    return {"counts": counts, "kev": kev, "total": len(active),
            "risk": round(sum(f.risk_score() for f in active) / len(active), 1) if active else 0.0}


# --------------------------------------------------------------- CSV / JSON
def _csv_safe(value) -> str:
    """Neutralize spreadsheet formula injection: a cell starting with = + - @ (or tab/CR)
    is executed by Excel/Sheets, so prefix it with a quote."""
    s = "" if value is None else str(value)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def to_csv(findings: list[Finding]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "risk", "title", "location", "category", "scanner", "status",
                "confidence", "cve", "cwe", "cvss", "epss", "kev", "mitre_attack",
                "recommendation", "evidence"])
    for f in _ordered(findings):
        w.writerow([_csv_safe(x) for x in (
            f.severity.label, f.risk_score(), f.title, f.location, f.category, f.scanner,
            f.status, f.confidence, ";".join(f.cve), ";".join(f.cwe), f.cvss or "",
            f.epss or "", "yes" if f.kev else "", ";".join(f.attack),
            f.recommendation, f.evidence)])
    return buf.getvalue()


def to_json(findings: list[Finding], meta: dict | None = None) -> str:
    from dataclasses import asdict
    data = {"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "meta": meta or {},
            "summary": summarize(findings),
            "findings": [{**asdict(f), "severity": f.severity.label, "risk": f.risk_score(),
                          "fingerprint": f.fingerprint()} for f in _ordered(findings)]}
    return json.dumps(data, indent=2, default=str)


# --------------------------------------------------------------- HTML
def to_html(findings: list[Finding], title: str = "CYBERIANT Security Assessment",
            meta: dict | None = None) -> str:
    s = summarize(findings)
    meta = meta or {}
    rows = []
    for f in _ordered(findings):
        tags = []
        if f.kev:
            tags.append('<span class="tag kev">CISA KEV</span>')
        if f.epss is not None:
            tags.append(f'<span class="tag">EPSS {f.epss:.0%}</span>')
        for c in f.cve[:3]:
            tags.append(f'<span class="tag">{html.escape(c)}</span>')
        for a in f.attack[:3]:
            tags.append(f'<span class="tag att">{html.escape(a)}</span>')
        rows.append(f"""<tr>
          <td><span class="sev" style="background:{_SEV_COLOR[f.severity.label]}">{f.severity.label}</span></td>
          <td class="risk">{f.risk_score()}</td>
          <td><div class="ttl">{html.escape(f.title)}</div>
              <div class="loc">{html.escape(f.location)}</div>
              <div class="tags">{''.join(tags)}</div></td>
          <td>{html.escape(f.recommendation)}
              {f'<div class="ai">AI: {html.escape(f.ai_note)}</div>' if f.ai_note else ''}
              <div class="meta">scanner: {html.escape(f.scanner)} · confidence: {html.escape(f.confidence)} · status: {html.escape(f.status)}</div></td>
        </tr>""")
    cards = "".join(
        f'<div class="card" style="border-color:{_SEV_COLOR[k]}"><div class="n">{s["counts"][k]}</div>'
        f'<div class="l">{k}</div></div>' for k in ("Critical", "High", "Medium", "Low", "Info"))
    meta_rows = "".join(f"<tr><th>{html.escape(str(k))}</th><td>{html.escape(str(v))}</td></tr>"
                        for k, v in meta.items())
    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>{html.escape(title)}</title><style>
  :root {{ color-scheme: dark; }}
  body {{ font: 14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif; margin:0; background:#0b1220; color:#e6edf3; }}
  header {{ padding:28px 32px; background:linear-gradient(135deg,#0b1220,#13233f); border-bottom:1px solid #1f3254; }}
  h1 {{ margin:0 0 4px; font-size:22px; }} .sub {{ color:#8aa0c0; font-size:13px; }}
  main {{ padding:24px 32px; max-width:1100px; }}
  .cards {{ display:flex; gap:12px; flex-wrap:wrap; margin:18px 0; }}
  .card {{ border:1px solid; border-radius:10px; padding:14px 20px; min-width:90px; background:#0f1a2e; }}
  .card .n {{ font-size:28px; font-weight:700; }} .card .l {{ color:#8aa0c0; font-size:12px; text-transform:uppercase; }}
  .risktop {{ display:flex; gap:24px; align-items:center; margin:8px 0 22px; }}
  .big {{ font-size:34px; font-weight:800; }} .kevn {{ color:#ff4d4f; font-weight:700; }}
  table {{ width:100%; border-collapse:collapse; }}
  td,th {{ text-align:left; vertical-align:top; padding:10px 12px; border-bottom:1px solid #1b2b47; }}
  th {{ color:#8aa0c0; font-weight:600; font-size:12px; text-transform:uppercase; }}
  .sev {{ color:#09101c; padding:2px 9px; border-radius:20px; font-weight:700; font-size:12px; }}
  .risk {{ font-weight:700; }} .ttl {{ font-weight:600; }} .loc {{ color:#8aa0c0; font-size:12px; font-family:ui-monospace,monospace; }}
  .tags {{ margin-top:6px; }} .tag {{ display:inline-block; background:#1b2b47; color:#bcd; padding:1px 8px; border-radius:6px; font-size:11px; margin:2px 4px 0 0; }}
  .tag.kev {{ background:#4a0d0d; color:#ff8f8f; }} .tag.att {{ background:#0d2f4a; color:#8fd0ff; }}
  .ai {{ color:#9fd3a7; font-size:12px; margin-top:6px; font-style:italic; }}
  .meta {{ color:#6b7f9c; font-size:11px; margin-top:6px; }}
  .metatab th {{ width:160px; text-transform:none; color:#bcd; }}
  footer {{ padding:20px 32px; color:#6b7f9c; font-size:12px; }}
  @media print {{ body {{ background:#fff; color:#000; }} header,main {{ background:#fff; }} .card {{ background:#fafafa; }} }}
</style></head><body>
<header><h1>{html.escape(title)}</h1>
  <div class="sub">Generated {time.strftime('%Y-%m-%d %H:%M')} · CYBERIANT security assessment · authorized testing only</div>
</header>
<main>
  <div class="risktop"><div><div class="big">{s['risk']}</div><div class="sub">avg risk score</div></div>
    <div><div class="big">{s['total']}</div><div class="sub">active findings</div></div>
    <div><div class="big kevn">{s['kev']}</div><div class="sub">known-exploited (KEV)</div></div></div>
  <div class="cards">{cards}</div>
  {f'<table class="metatab">{meta_rows}</table>' if meta_rows else ''}
  <h2>Findings</h2>
  <table><thead><tr><th>Severity</th><th>Risk</th><th>Finding</th><th>Recommendation</th></tr></thead>
  <tbody>{''.join(rows) or '<tr><td colspan=4>No active findings.</td></tr>'}</tbody></table>
</main>
<footer>Scores: risk blends severity, EPSS (exploit probability) and CISA KEV. Findings are from
real scanners and triage — verify before acting. This report documents a defensive/authorized assessment.</footer>
</body></html>"""


def to_pdf(findings: list[Finding], path: Path, title: str = "CYBERIANT Security Assessment",
           meta: dict | None = None) -> Path:
    try:
        from fpdf import FPDF
    except ImportError:
        raise RuntimeError("PDF export needs fpdf2. Install it (pip install fpdf2) or use the "
                           "HTML report and Print to PDF.") from None
    s = summarize(findings)
    pdf = FPDF(format="A4")
    pdf.set_auto_page_break(True, margin=15)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, title, new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(110, 110, 110)
    pdf.cell(0, 6, f"Generated {time.strftime('%Y-%m-%d %H:%M')} - authorized assessment",
             new_x="LMARGIN", new_y="NEXT")
    for k, v in (meta or {}).items():
        pdf.cell(0, 5, f"{k}: {v}"[:120], new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)
    pdf.set_text_color(20, 20, 20)
    pdf.set_font("Helvetica", "B", 11)
    c = s["counts"]
    pdf.cell(0, 7, f"Risk {s['risk']} | active {s['total']} | KEV {s['kev']} | "
                   f"Crit {c['Critical']}  High {c['High']}  Med {c['Medium']}  Low {c['Low']}",
             new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)
    for f in _ordered(findings):
        pdf.set_font("Helvetica", "B", 10)
        col = _SEV_COLOR[f.severity.label].lstrip("#")
        pdf.set_text_color(int(col[0:2], 16), int(col[2:4], 16), int(col[4:6], 16))
        pdf.multi_cell(0, 5, f"[{f.severity.label} / risk {f.risk_score()}] {f.title}"[:160],
                       new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_color(60, 60, 60)
        pdf.set_font("Helvetica", "", 8)
        line = f"{f.location}"
        if f.cve:
            line += "  " + ", ".join(f.cve[:3])
        if f.kev:
            line += "  [CISA KEV]"
        if f.epss is not None:
            line += f"  EPSS {f.epss:.0%}"
        pdf.multi_cell(0, 4, line[:200], new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_color(20, 20, 20)
        pdf.multi_cell(0, 4, f"Fix: {f.recommendation}"[:400], new_x="LMARGIN", new_y="NEXT")
        if f.ai_note:
            pdf.set_text_color(60, 110, 70)
            pdf.multi_cell(0, 4, f"AI: {f.ai_note}"[:300], new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1.5)
    path = Path(path)
    pdf.output(str(path))
    return path


def write_report(findings: list[Finding], out_dir: Path, fmt: str = "html",
                 title: str = "CYBERIANT Security Assessment", meta: dict | None = None) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    fmt = fmt.lower()
    if fmt == "html":
        p = out_dir / f"security-report-{stamp}.html"
        p.write_text(to_html(findings, title, meta), encoding="utf-8")
    elif fmt == "csv":
        p = out_dir / f"security-report-{stamp}.csv"
        p.write_text(to_csv(findings), encoding="utf-8")
    elif fmt == "json":
        p = out_dir / f"security-report-{stamp}.json"
        p.write_text(to_json(findings, meta), encoding="utf-8")
    elif fmt == "pdf":
        p = to_pdf(findings, out_dir / f"security-report-{stamp}.pdf", title, meta)
    else:
        raise ValueError("format must be html, csv, json or pdf")
    return p
