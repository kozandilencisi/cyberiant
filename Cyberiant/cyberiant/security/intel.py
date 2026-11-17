"""Security intelligence feeds: real public sources, cached on disk.

* OSV.dev        - vulnerabilities for a package@version (dependency scanning).
* FIRST EPSS     - probability a CVE is exploited in the wild (0..1).
* CISA KEV       - the Known Exploited Vulnerabilities catalogue.
* NIST NVD       - CVE detail (CVSS, CWE, references).

Every call is cached under ~/.cyberiant/intel-cache with a TTL, so repeated lookups are
instant and a temporary outage degrades gracefully (we use the last good copy). All
hosts are fixed constants, so there is no SSRF surface here.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from ..logs import log

OSV_API = "https://api.osv.dev/v1/query"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
EPSS_API = "https://api.first.org/data/v1/epss"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
UA = "CYBERIANT-security-assessment"


class Intel:
    def __init__(self, cache_dir: Path, ttl: float = 6 * 3600, offline: bool = False):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.ttl = ttl
        self.offline = offline
        self._kev: set[str] | None = None
        self._kev_at = 0.0

    # ------------------------------------------------------------ transport
    def _get_json(self, url: str, data: dict | None = None, timeout: float = 25) -> Any:
        opener = urllib.request.build_opener()          # honours HTTPS_PROXY in the env
        headers = {"User-Agent": UA, "Accept": "application/json"}
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=body, headers=headers)
        with opener.open(req, timeout=timeout) as resp:
            return json.loads(resp.read(8_000_000))

    def _cached(self, key: str, loader, ttl: float | None = None) -> Any:
        ttl = self.ttl if ttl is None else ttl
        path = self.cache_dir / (key + ".json")
        now = time.time()
        fresh = None
        if path.exists():
            try:
                blob = json.loads(path.read_text(encoding="utf-8"))
                if now - blob.get("_at", 0) < ttl:
                    return blob["data"]
                fresh = blob["data"]                    # stale, keep as fallback
            except (OSError, ValueError):
                pass
        if self.offline:
            return fresh
        try:
            data = loader()
        except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
            log.warning("intel fetch failed for %s: %s", key, exc)
            return fresh                                # last good copy, or None
        try:
            path.write_text(json.dumps({"_at": now, "data": data}), encoding="utf-8")
        except OSError:
            pass
        return data

    # ------------------------------------------------------------ feeds
    def osv_query(self, ecosystem: str, name: str, version: str) -> list[dict]:
        """Vulnerabilities affecting name@version in ecosystem (PyPI, npm, Go, ...)."""
        # Hash the cache key so a hostile package name can't escape the cache dir as a path.
        key = "osv_" + hashlib.sha256(f"{ecosystem}\x1f{name}\x1f{version}".encode()).hexdigest()[:40]

        def load():
            d = self._get_json(OSV_API, {"version": version,
                                         "package": {"name": name, "ecosystem": ecosystem}})
            return d.get("vulns", []) if isinstance(d, dict) else []
        return self._cached(key, load, ttl=24 * 3600) or []

    def epss(self, cves: list[str]) -> dict[str, float]:
        """EPSS score (0..1) for each CVE. Batched."""
        cves = [c for c in {c.upper().strip() for c in cves} if re.fullmatch(r"CVE-\d{4}-\d{4,19}", c)]
        if not cves:
            return {}
        out: dict[str, float] = {}
        for i in range(0, len(cves), 90):
            batch = cves[i:i + 90]
            key = "epss_" + str(hash(tuple(sorted(batch))) & 0xffffffff)

            def load(batch=batch):
                d = self._get_json(EPSS_API + "?cve=" + urllib.parse.quote(",".join(batch)))
                return d.get("data", []) if isinstance(d, dict) else []
            for rec in self._cached(key, load, ttl=24 * 3600) or []:
                try:
                    out[rec["cve"].upper()] = float(rec["epss"])
                except (KeyError, TypeError, ValueError):
                    pass
        return out

    def kev_set(self) -> set[str]:
        """The set of CVE IDs on CISA's Known Exploited Vulnerabilities list."""
        if self._kev is not None and time.time() - self._kev_at < self.ttl:
            return self._kev

        def load():
            d = self._get_json(KEV_FEED, timeout=40)
            return [v["cveID"] for v in d.get("vulnerabilities", []) if v.get("cveID")]
        ids = self._cached("cisa_kev", load, ttl=12 * 3600) or []
        self._kev = {c.upper() for c in ids}
        self._kev_at = time.time()
        return self._kev

    def nvd_cve(self, cve: str) -> dict | None:
        """CVSS score, CWE ids and references for one CVE, from NVD."""
        cve = cve.upper().strip()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,19}", cve):      # validate shape; no query injection
            return None

        def load():
            return self._get_json(f"{NVD_API}?cveId={cve}")
        data = self._cached(f"nvd_{cve}", load, ttl=7 * 24 * 3600)
        try:
            item = data["vulnerabilities"][0]["cve"]
        except (TypeError, KeyError, IndexError):
            return None
        metrics = item.get("metrics", {})
        score, vector = None, ""
        for mk in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(mk):
                cvss = metrics[mk][0]["cvssData"]
                score, vector = cvss.get("baseScore"), cvss.get("vectorString", "")
                break
        cwes = []
        for w in item.get("weaknesses", []):
            for desc in w.get("description", []):
                if desc.get("value", "").startswith("CWE-"):
                    cwes.append(desc["value"])
        return {"cve": cve, "cvss": score, "vector": vector, "cwe": sorted(set(cwes)),
                "references": [r["url"] for r in item.get("references", [])][:8],
                "description": next((d["value"] for d in item.get("descriptions", [])
                                     if d.get("lang") == "en"), "")}

    # ------------------------------------------------------------ enrichment
    def enrich(self, findings) -> None:
        """Add EPSS score and KEV flag to findings that carry CVE ids (in place)."""
        all_cves = sorted({c for f in findings for c in f.cve})
        if not all_cves:
            return
        epss = self.epss(all_cves)
        kev = self.kev_set()
        for f in findings:
            scores = [epss[c.upper()] for c in f.cve if c.upper() in epss]
            if scores:
                f.epss = max(scores)
            if any(c.upper() in kev for c in f.cve):
                f.kev = True
