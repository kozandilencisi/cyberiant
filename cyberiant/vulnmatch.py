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


# fingerprint.py product label (lowercased) → NVD CPE (vendor, product). When a
# product is here and a version is known, we query NVD by CPE so its own version-
# range logic filters out CVEs that don't apply to the observed version — far more
# precise than a keyword search. Unknown products fall back to keyword search.
PRODUCT_CPE: dict[str, tuple[str, str]] = {
    "openssh":        ("openbsd", "openssh"),
    "apache httpd":   ("apache", "http_server"),
    "nginx":          ("nginx", "nginx"),
    "php":            ("php", "php"),
    "openssl":        ("openssl", "openssl"),
    "microsoft iis":  ("microsoft", "internet_information_services"),
    "apache tomcat":  ("apache", "tomcat"),
    "mysql":          ("oracle", "mysql"),
    "wordpress":      ("wordpress", "wordpress"),
    "drupal":         ("drupal", "drupal"),
    "exim":           ("exim", "exim"),
    "postfix":        ("postfix", "postfix"),
    "proftpd":        ("proftpd", "proftpd"),
    "jetty":          ("eclipse", "jetty"),
    "redis":          ("redis", "redis"),
}


def _cpe_version(version: str) -> str:
    """Numeric core of a version for a CPE query: '6.6.1p1' → '6.6.1'. NVD matches
    the portable-patch suffix via its range logic, so the core is what we pin."""
    m = re.match(r"\d+(?:\.\d+){0,3}", (version or "").strip())
    return m.group(0) if m else ""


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


def search_nvd_cpe(vendor: str, product: str, version: str, *, max_items: int = 10,
                   timeout: float = 45.0, use_cache: bool = True) -> list[dict]:
    """Version-aware NVD search via a CPE virtualMatchString. NVD applies its own
    version-range logic, so this returns ONLY CVEs whose affected range includes
    `version` — no ancient/unrelated CVEs. Returns [] on a genuine no-match;
    raises LookupUnavailable on a network/API failure."""
    vcore = _cpe_version(version)
    if not vcore:
        return []
    cpe = f"cpe:2.3:a:{vendor}:{product}:{vcore}:*:*:*:*:*:*:*"
    cache = INTEL_CACHE / f"nvd_cpe_{_slug(f'{vendor}_{product}_{vcore}')}.json"
    if use_cache and cache.exists():
        try:
            obj = json.loads(cache.read_text(encoding="utf-8", errors="replace"))
            if (time.time() - obj.get("_at", 0)) < _NVD_TTL:
                return parse_all({"data": obj.get("data", {})})[:max_items]
        except Exception:
            pass
    params = {"virtualMatchString": cpe, "resultsPerPage": min(max(max_items, 1), 50)}
    try:
        r = httpx.get(NVD_API, params=params, timeout=timeout, headers=_UA)
        r.raise_for_status()
        data = r.json()
        INTEL_CACHE.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps({"_at": time.time(), "data": data}, ensure_ascii=False),
                         encoding="utf-8")
        return parse_all({"data": data})[:max_items]
    except Exception as e:  # noqa: BLE001
        raise LookupUnavailable(f"NVD CPE search failed for {cpe}: {type(e).__name__}") from e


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
        cpe = PRODUCT_CPE.get(product.strip().lower())
        try:
            if cpe and _cpe_version(version):
                # Precise path: NVD version-range-filters by CPE, so unrelated/old
                # CVEs for other versions never come back. [] here means a genuine
                # 'no applicable CVE', NOT noise.
                cves = search_nvd_cpe(cpe[0], cpe[1], version, max_items=max_cves_per * 3)
                match = "cpe"
            else:
                cves = search_nvd_keyword(product, max_items=max_cves_per * 3)
                match = "keyword"
        except LookupUnavailable as e:
            errors.append(str(e))
            continue
        ranked = []
        for c in cves:
            cid = (c.get("cve_id") or "").upper()
            in_kev = cid in kev
            # a CPE result is already a real version-range match; keyword results
            # fall back to the bounded text heuristic.
            hint = True if match == "cpe" else _version_hint(c, version)
            try:
                score = float(c.get("cvss") or 0)
            except Exception:
                score = 0.0
            ranked.append((in_kev, hint, score, c))
        ranked.sort(key=lambda t: (t[0], t[1], t[2]), reverse=True)
        for in_kev, hint, score, c in ranked[:max_cves_per]:
            cid = (c.get("cve_id") or "").upper()
            krow = kev.get(cid, {})
            conf = 0.35
            if match == "cpe":
                conf += 0.30          # version-range match is strong grounding
            elif hint:
                conf += 0.20
            if in_kev:
                conf += 0.25
            cap = 0.85 if match == "cpe" else 0.8
            conf = round(min(conf, cap), 2)   # still 'suspected' — never proof of exploitability
            findings.append({
                "product": product, "version": version, "cve_id": cid,
                "cvss": c.get("cvss"), "severity": c.get("severity"),
                "known_exploited": in_kev,
                "known_ransomware": (krow.get("knownRansomwareCampaignUse", "").lower() == "known"),
                "version_hint": hint, "match": match,
                "summary": (c.get("description") or "")[:260],
                "evidence": p.get("evidence", ""),
                "status": "suspected",     # version-based inference — unproven on this host
                "confidence": conf,
                "refs": (c.get("refs") or "").split(";")[0].strip(),
            })
    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, None: 0, "": 0}
    findings.sort(key=lambda f: (f["known_exploited"], f.get("match") == "cpe", f["version_hint"],
                                 sev_rank.get((f["severity"] or "").upper(), 0),
                                 f["confidence"]), reverse=True)
    return {"findings": findings, "errors": errors}
