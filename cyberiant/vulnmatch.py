"""CVE / KEV correlation (spec §7-§8 intelligence, honest about certainty).

Given concrete (product, version) observations from fingerprint.py, this finds
*candidate* CVEs — from NVD keyword search and the CISA Known-Exploited-
Vulnerabilities (KEV) catalogue — and flags the ones confirmed exploited in the
wild.

Truthfulness rules (match the directive's constraints):
  * Correlation is INTELLIGENCE, not proof. A keyword/version match does NOT mean
    this host is exploitable, so findings are emitted as status 'suspected'
    (never 'validated'/'demonstrated' — those require evidence from the target
    itself, produced by autops' verification analyst).
  * KEV membership is a hard, authoritative fact (CISA), so it raises confidence
    and sets a known_exploited flag — but still does not, by itself, prove this
    host's version is affected.
  * Nothing is invented: every candidate comes straight from NVD/KEV data.

All network reads are GET-only (net.py's read-only egress guarantee applies).
Results are cached under INTEL_CACHE; NVD is rate-limited, so requests are
spaced and bounded.
"""
from __future__ import annotations

import json
import re
import time

import httpx

from .paths import INTEL_CACHE
from .research import KEV_URL, NVD_API, parse_all

_KEV_TTL = 24 * 3600          # refresh the KEV catalogue at most once a day
_NVD_TTL = 7 * 24 * 3600      # keyword-search cache lifetime
_UA = {"User-Agent": "cyberiant-local-research"}


class LookupUnavailable(RuntimeError):
    """A CVE/KEV source could not be reached — distinct from 'found nothing', so
    callers never present a failed lookup as an authoritative 'no known CVEs'."""


# ── CISA KEV catalogue (authoritative "exploited in the wild") ───────────────
def kev_catalog(*, timeout: float = 45.0) -> list[dict]:
    """Return the KEV vulnerability list (cache-first, daily refresh)."""
    cache = INTEL_CACHE / "kev_catalog.json"
    if cache.exists():
        try:
            obj = json.loads(cache.read_text(encoding="utf-8", errors="replace"))
            if (time.time() - obj.get("_at", 0)) < _KEV_TTL:
                return obj.get("vulnerabilities", [])
        except Exception:
            pass
    try:
        r = httpx.get(KEV_URL, timeout=timeout, headers=_UA)
        r.raise_for_status()
        vulns = r.json().get("vulnerabilities", [])
        INTEL_CACHE.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps({"_at": time.time(), "vulnerabilities": vulns},
                                    ensure_ascii=False), encoding="utf-8")
        return vulns
    except Exception as e:  # noqa: BLE001
        # Fall back to a stale cache if we have one — better than nothing offline.
        if cache.exists():
            try:
                return json.loads(cache.read_text(encoding="utf-8", errors="replace")).get("vulnerabilities", [])
            except Exception:
                pass
        raise LookupUnavailable(f"KEV fetch failed: {type(e).__name__}") from e


def _kev_index() -> dict[str, dict]:
    idx: dict[str, dict] = {}
    for v in kev_catalog():   # may raise LookupUnavailable
        cid = (v.get("cveID") or "").upper().strip()
        if cid:
            idx[cid] = v
    return idx


# ── NVD keyword search ───────────────────────────────────────────────────────
def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", (s or "").lower()).strip("_")


def search_nvd_keyword(keyword: str, *, max_items: int = 8, timeout: float = 45.0,
                       use_cache: bool = True) -> list[dict]:
    """NVD keyword search → parsed CVE records (cache-first)."""
    kw = (keyword or "").strip()
    if not kw:
        return []
    cache = INTEL_CACHE / f"nvd_kw_{_slug(kw)}.json"
    if use_cache and cache.exists():
        try:
            obj = json.loads(cache.read_text(encoding="utf-8", errors="replace"))
            if (time.time() - obj.get("_at", 0)) < _NVD_TTL:
                return parse_all({"data": obj.get("data", {})})[:max_items]
        except Exception:
            pass
    params = {"keywordSearch": kw, "resultsPerPage": min(max(max_items, 1), 50)}
    try:
        r = httpx.get(NVD_API, params=params, timeout=timeout, headers=_UA)
        r.raise_for_status()
        data = r.json()
        INTEL_CACHE.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps({"_at": time.time(), "data": data}, ensure_ascii=False),
                         encoding="utf-8")
        return parse_all({"data": data})[:max_items]
    except Exception as e:  # noqa: BLE001
        # A failed lookup must NOT look like 'no CVEs' — signal it to the caller.
        raise LookupUnavailable(f"NVD keyword search failed for {kw!r}: {type(e).__name__}") from e


def _version_hint(cve: dict, version: str) -> bool:
    """Best-effort: does the CVE's affected-version text mention this version?
    A positive is a weak signal (not a real range check); a negative means
    'could not confirm', never 'not affected'. Matches the version as a whole
    numeric token so '1.2' does NOT falsely match inside '1.21.0'."""
    if not version:
        return False
    hay = f"{cve.get('versions', '')} {cve.get('description', '')}".lower()

    def _tok(val: str) -> bool:
        # bounded by non-[digit.] on each side, so it's a standalone version token
        return re.search(rf"(?<![\d.]){re.escape(val)}(?![\d.])", hay) is not None

    v = version.lower()
    if _tok(v):
        return True
    parts = v.split(".")
    if len(parts) >= 2 and _tok(f"{parts[0]}.{parts[1]}"):   # major.minor, still bounded
        return True
    return False


def correlate(products: list[dict], *, max_cves_per: int = 5, max_products: int = 6,
              space_s: float = 6.5) -> dict:
    """Correlate (product, version) observations with NVD + KEV.

    Returns {"findings": [...], "errors": [...]} — so a caller can tell a genuine
    'no known CVEs' (errors empty) from a failed lookup (errors populated) and
    never present a network failure as an authoritative clean result. Findings
    are sorted most-serious first:
    {product, version, cve_id, cvss, severity, known_exploited, known_ransomware,
     version_hint, summary, evidence, status, confidence, refs}.
    """
    errors: list[str] = []
    try:
        kev = _kev_index()
    except LookupUnavailable as e:
        kev = {}
        errors.append(str(e))
    # De-dupe by product (keep the most-confident version seen) and bound count.
    uniq: dict[str, dict] = {}
    for p in products:
        name = (p.get("product") or "").strip()
        if not name:
            continue
        cur = uniq.get(name.lower())
        if cur is None or float(p.get("confidence", 0)) > float(cur.get("confidence", 0)):
            uniq[name.lower()] = p
    chosen = sorted(uniq.values(), key=lambda x: -float(x.get("confidence", 0)))[:max_products]

    findings: list[dict] = []
    for i, p in enumerate(chosen):
        product, version = p["product"], p.get("version", "")
        if i:
            time.sleep(space_s)  # be polite to NVD's keyless rate limit
        try:
            cves = search_nvd_keyword(product, max_items=max_cves_per * 3)
        except LookupUnavailable as e:
            errors.append(str(e))
            continue
        ranked = []
        for c in cves:
            cid = (c.get("cve_id") or "").upper()
            in_kev = cid in kev
            hint = _version_hint(c, version)
            try:
                score = float(c.get("cvss") or 0)
            except Exception:
                score = 0.0
            # rank: KEV first, then version-hinted, then CVSS
            ranked.append((in_kev, hint, score, c))
        ranked.sort(key=lambda t: (t[0], t[1], t[2]), reverse=True)
        for in_kev, hint, score, c in ranked[:max_cves_per]:
            cid = (c.get("cve_id") or "").upper()
            krow = kev.get(cid, {})
            conf = 0.35
            if hint:
                conf += 0.2
            if in_kev:
                conf += 0.25
            conf = round(min(conf, 0.8), 2)   # never high — this is inference, not proof
            findings.append({
                "product": product, "version": version, "cve_id": cid,
                "cvss": c.get("cvss"), "severity": c.get("severity"),
                "known_exploited": in_kev,
                "known_ransomware": (krow.get("knownRansomwareCampaignUse", "").lower() == "known"),
                "version_hint": hint,
                "summary": (c.get("description") or "")[:260],
                "evidence": p.get("evidence", ""),
                "status": "suspected",     # version-based inference — unproven on this host
                "confidence": conf,
                "refs": (c.get("refs") or "").split(";")[0].strip(),
            })
    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, None: 0, "": 0}
    findings.sort(key=lambda f: (f["known_exploited"], f["version_hint"],
                                 sev_rank.get((f["severity"] or "").upper(), 0),
                                 f["confidence"]), reverse=True)
    return {"findings": findings, "errors": errors}
