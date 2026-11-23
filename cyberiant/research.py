"""Cybersecurity research + CVE ingestion.

Pulls authoritative vulnerability data from NVD (cache-first), parses it into
structured records, and also embeds a summary so CVEs are semantically
searchable alongside document knowledge. NVD data is marked 'verified'; this
module never invents CVE fields or marks an unverified exploit as confirmed.
"""
from __future__ import annotations

import json

import httpx

from . import embeddings, vectorstore
from .db import connect, content_hash, new_uuid, now_iso
from .paths import INTEL_CACHE

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _first_en(descriptions) -> str:
    for d in descriptions or []:
        if d.get("lang") == "en":
            return d.get("value", "")
    return descriptions[0].get("value", "") if descriptions else ""


def _cvss(metrics: dict) -> dict:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = (metrics or {}).get(key)
        if arr:
            cd = arr[0].get("cvssData", {})
            return {
                "score": cd.get("baseScore"),
                "severity": cd.get("baseSeverity") or arr[0].get("baseSeverity"),
                "attack_vector": cd.get("attackVector") or cd.get("accessVector"),
                "vector": cd.get("vectorString"),
            }
    return {"score": None, "severity": None, "attack_vector": None, "vector": None}


def _products_versions(cve: dict) -> tuple[str, str]:
    prods: list[str] = []
    vers: list[str] = []
    for aff in cve.get("affected", []):
        for ad in aff.get("affectedData", []):
            p = ad.get("product")
            if p and p not in prods:
                prods.append(p)
            for v in ad.get("versions", []):
                base, lt = v.get("version"), v.get("lessThan")
                if lt:
                    vers.append(f"{p}: {base} < {lt}")
                elif base:
                    vers.append(f"{p}: {base}")
    return "; ".join(prods), "; ".join(vers)


def _cwe(cve: dict) -> str:
    out: list[str] = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            v = d.get("value")
            if v and v not in out:
                out.append(v)
    return ", ".join(out)


def _exploitation(cve: dict) -> str | None:
    for m in (cve.get("metrics", {}) or {}).get("ssvcV203", []):
        for opt in m.get("ssvcData", {}).get("options", []):
            if "exploitation" in opt:
                return opt["exploitation"]   # none | poc | active
    return None


def _parse_cve(cve: dict, raw: dict) -> dict | None:
    cid = cve.get("id")
    if not cid:
        return None
    cvss = _cvss(cve.get("metrics", {}))
    prods, vers = _products_versions(cve)
    expl = _exploitation(cve)
    refs = "; ".join(r.get("url", "") for r in cve.get("references", []) if r.get("url"))
    return {
        "cve_id": cid, "name": cid,
        "description": _first_en(cve.get("descriptions")),
        "products": prods, "versions": vers,
        "cvss": cvss["score"], "severity": cvss["severity"],
        "attack_vector": cvss["attack_vector"],
        "exploitation": expl,
        "exploit_available": 1 if expl in ("poc", "active") else 0,
        "root_cause": _cwe(cve),
        "detection": "", "mitigation": "",
        "refs": refs,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "source": "NVD", "verification_status": "verified",
        "raw_json": json.dumps(raw, ensure_ascii=False),
    }


def parse_nvd(obj: dict) -> dict | None:
    """Accepts a wrapped cache object {_at, data} or a raw NVD response (first CVE)."""
    data = obj.get("data", obj)
    vulns = data.get("vulnerabilities") or []
    if not vulns:
        return None
    return _parse_cve(vulns[0].get("cve", {}), obj)


def parse_all(obj: dict) -> list[dict]:
    """Parse every CVE in an NVD response."""
    data = obj.get("data", obj)
    out: list[dict] = []
    for v in data.get("vulnerabilities", []):
        rec = _parse_cve(v.get("cve", {}), {"data": {"vulnerabilities": [v]}})
        if rec:
            out.append(rec)
    return out


def fetch_recent(days: int = 7, max_items: int = 40, timeout: float = 60.0) -> list[dict]:
    """Fetch CVEs modified in the last `days` days from NVD (bounded by max_items)."""
    from datetime import datetime, timedelta, timezone
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=min(max(days, 1), 120))
    params = {
        "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "lastModEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": min(max(max_items, 1), 100),
    }
    try:
        r = httpx.get(NVD_API, params=params, timeout=timeout,
                      headers={"User-Agent": "cyberiant-local-research"})
        r.raise_for_status()
        return parse_all({"data": r.json()})
    except Exception:
        return []


def store_cve(rec: dict) -> bool:
    """Insert/update a CVE and embed a searchable summary. Returns True if new."""
    conn = vectorstore.vconnect()
    try:
        existed = conn.execute("SELECT 1 FROM cve WHERE cve_id=?", (rec["cve_id"],)).fetchone() is not None
        conn.execute(
            """INSERT INTO cve(cve_id,name,description,products,versions,cvss,severity,attack_vector,
               exploitation,root_cause,exploit_available,detection,mitigation,refs,published,last_modified,
               source,verification_status,raw_json,created,updated)
               VALUES(:cve_id,:name,:description,:products,:versions,:cvss,:severity,:attack_vector,
               :exploitation,:root_cause,:exploit_available,:detection,:mitigation,:refs,:published,
               :last_modified,:source,:verification_status,:raw_json,:created,:updated)
               ON CONFLICT(cve_id) DO UPDATE SET description=excluded.description, cvss=excluded.cvss,
               severity=excluded.severity, last_modified=excluded.last_modified,
               raw_json=excluded.raw_json, updated=excluded.updated""",
            {**rec, "created": now_iso(), "updated": now_iso()},
        )
        summary = (
            f"{rec['cve_id']} ({rec.get('severity') or '?'}, CVSS {rec.get('cvss')}): {rec['description']}\n"
            f"Affected: {rec['products']} {rec['versions']}\nCWE: {rec['root_cause']}"
        )
        h = content_hash(summary)
        if not conn.execute("SELECT 1 FROM knowledge WHERE hash=?", (h,)).fetchone():
            vec = embeddings.embed_one(summary)
            vectorstore.ensure_table(conn, len(vec))
            cur = conn.execute(
                "INSERT INTO knowledge(uuid,title,content,category,source_ref,confidence,"
                "verification_status,hash,tokens,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (new_uuid(), rec["cve_id"], summary, "vuln", rec["refs"] or "NVD", 0.9,
                 "verified", h, len(summary) // 4, now_iso(), now_iso()),
            )
            vectorstore.add(conn, cur.lastrowid, vec)
        conn.commit()
        return not existed
    finally:
        conn.close()


def fetch_cve(cve_id: str, *, use_cache: bool = True, timeout: float = 30.0) -> dict | None:
    cid = cve_id.upper().strip()
    cache = INTEL_CACHE / f"nvd_{cid}.json"
    if use_cache and cache.exists():
        try:
            return parse_nvd(json.loads(cache.read_text(encoding="utf-8", errors="replace")))
        except Exception:
            pass
    try:
        r = httpx.get(NVD_API, params={"cveId": cid}, timeout=timeout,
                      headers={"User-Agent": "cyberiant-local-research"})
        r.raise_for_status()
        obj = r.json()
        INTEL_CACHE.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps({"_at": None, "data": obj}, ensure_ascii=False), encoding="utf-8")
        return parse_nvd({"data": obj})
    except Exception:
        return None


def cached_or_db(cve_id: str) -> dict | None:
    cid = cve_id.upper().strip()
    cache = INTEL_CACHE / f"nvd_{cid}.json"
    if cache.exists():
        try:
            return parse_nvd(json.loads(cache.read_text(encoding="utf-8", errors="replace")))
        except Exception:
            pass
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM cve WHERE cve_id=?", (cid,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def import_cache() -> dict:
    INTEL_CACHE.mkdir(parents=True, exist_ok=True)
    files = sorted(INTEL_CACHE.glob("nvd_*.json"))
    imported = failed = 0
    for f in files:
        try:
            rec = parse_nvd(json.loads(f.read_text(encoding="utf-8", errors="replace")))
            if rec:
                store_cve(rec)
                imported += 1
            else:
                failed += 1
        except Exception:
            failed += 1
    return {"files": len(files), "imported": imported, "failed": failed}


def import_kev(max_items: int = 60, timeout: float = 60.0) -> dict:
    """Ingest the most recent CISA Known Exploited Vulnerabilities (authoritative —
    confirmed exploited in the wild). Marks matching CVEs as exploit_available."""
    try:
        r = httpx.get(KEV_URL, timeout=timeout, headers={"User-Agent": "cyberiant-local-research"})
        r.raise_for_status()
        vulns = r.json().get("vulnerabilities", [])
    except Exception as e:  # noqa: BLE001
        return {"error": str(e), "imported": 0, "considered": 0}
    vulns = sorted(vulns, key=lambda v: v.get("dateAdded", ""), reverse=True)[:max(max_items, 1)]
    conn = vectorstore.vconnect()
    added = 0
    try:
        for v in vulns:
            cid = v.get("cveID", "")
            text = (f"{cid} CISA KEV: {v.get('vulnerabilityName', '')} — {v.get('vendorProject', '')} "
                    f"{v.get('product', '')}. {v.get('shortDescription', '')} Required action: "
                    f"{v.get('requiredAction', '')} (due {v.get('dueDate', '')}). Known exploited in the wild "
                    f"(added {v.get('dateAdded', '')}). Ransomware use: {v.get('knownRansomwareCampaignUse', '')}.")
            h = content_hash(text)
            if conn.execute("SELECT 1 FROM knowledge WHERE hash=?", (h,)).fetchone():
                continue
            vec = embeddings.embed_one(text)
            vectorstore.ensure_table(conn, len(vec))
            cur = conn.execute(
                "INSERT INTO knowledge(uuid,title,content,category,source_ref,confidence,"
                "verification_status,hash,tokens,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (new_uuid(), f"KEV {cid}", text, "vuln", "CISA KEV", 0.95, "verified", h,
                 len(text) // 4, now_iso(), now_iso()),
            )
            vectorstore.add(conn, cur.lastrowid, vec)
            conn.execute("UPDATE cve SET exploit_available=1, exploitation='active' WHERE cve_id=?", (cid,))
            added += 1
        conn.commit()
    finally:
        conn.close()
    return {"imported": added, "considered": len(vulns)}
