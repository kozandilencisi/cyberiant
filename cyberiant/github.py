"""GitHub discovery engine for the CYBERSECURITY_ARCHIVE.

Uses the public REST API (search + repo metadata). Works unauthenticated
(60 core req/hr, 10 search req/min) and automatically uses a token from the
GITHUB_TOKEN environment variable when present (5000/hr, 30 search/min).

Design notes:
- Repository *discovery/cataloguing* is done entirely from the search API, whose
  result items already carry full metadata (name, description, stars, license,
  topics, language, pushed_at). That means hundreds of repos can be catalogued
  without spending the scarce core-API budget.
- Repository *content* is fetched later with `git clone` (archive.py), which does
  not touch the API rate limit at all.
- Rate limits are respected: every response's X-RateLimit headers are read, and
  the client sleeps until reset when the remaining budget is exhausted.
- ETags are returned so callers can make conditional requests and avoid
  re-downloading unchanged data.

No token is ever written to disk or logged.
"""
from __future__ import annotations

import os
import time

import httpx

API = "https://api.github.com"
_UA = "cyberiant-archive/0.1 (+local research tool)"


def _token() -> str | None:
    return os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or None


def _headers(etag: str | None = None) -> dict:
    h = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": _UA,
    }
    tok = _token()
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    if etag:
        h["If-None-Match"] = etag
    return h


def authenticated() -> bool:
    return _token() is not None


class RateLimited(Exception):
    pass


def _respect_rate(resp: httpx.Response, *, min_sleep: float = 0.0, cap: float = 75.0) -> None:
    """Sleep if the remaining budget is exhausted; otherwise optional min pacing."""
    remaining = resp.headers.get("X-RateLimit-Remaining")
    reset = resp.headers.get("X-RateLimit-Reset")
    if remaining is not None and remaining.isdigit() and int(remaining) <= 1:
        if reset and reset.isdigit():
            wait = max(0.0, float(reset) - time.time()) + 1.0
            time.sleep(min(wait, cap))
            return
    if min_sleep:
        time.sleep(min_sleep)


def rate_limit() -> dict:
    """Current rate-limit status for core + search."""
    with httpx.Client(timeout=20.0) as c:
        r = c.get(f"{API}/rate_limit", headers=_headers())
        r.raise_for_status()
        res = r.json().get("resources", {})
    return {
        "authenticated": authenticated(),
        "core": res.get("core", {}),
        "search": res.get("search", {}),
    }


def search_repositories(query: str, *, per_page: int = 50, pages: int = 1,
                        sort: str = "stars", order: str = "desc") -> list[dict]:
    """Search repositories. Returns raw repo items (full metadata each).

    Paces itself to respect the search rate limit (10/min unauth, 30/min auth).
    """
    out: list[dict] = []
    per_page = max(1, min(per_page, 100))
    with httpx.Client(timeout=30.0, follow_redirects=True) as c:
        for page in range(1, pages + 1):
            params = {"q": query, "per_page": per_page, "page": page,
                      "sort": sort, "order": order}
            try:
                r = c.get(f"{API}/search/repositories", headers=_headers(), params=params)
            except httpx.HTTPError:
                break
            if r.status_code == 403 and "rate limit" in r.text.lower():
                _respect_rate(r)
                try:
                    r = c.get(f"{API}/search/repositories", headers=_headers(), params=params)
                except httpx.HTTPError:
                    break
            if r.status_code != 200:
                break
            items = r.json().get("items", [])
            out.extend(items)
            # pace: unauth search is 10/min -> ~1 request / 6.5s is safe
            _respect_rate(r, min_sleep=(2.0 if authenticated() else 6.5))
            if len(items) < per_page:
                break  # no more pages
    return out


def get_repo(full_name: str, etag: str | None = None) -> tuple[int, dict | None, str | None]:
    """Fetch a single repo's metadata (core API). Returns (status, data, etag).

    status 304 means unchanged (conditional request hit the ETag).
    """
    with httpx.Client(timeout=20.0) as c:
        r = c.get(f"{API}/repos/{full_name}", headers=_headers(etag))
        _respect_rate(r)
        if r.status_code == 304:
            return 304, None, etag
        if r.status_code != 200:
            return r.status_code, None, None
        return 200, r.json(), r.headers.get("ETag")


def normalize(item: dict) -> dict:
    """Flatten a GitHub repo item into the fields the catalogue stores."""
    lic = item.get("license") or {}
    owner = item.get("owner") or {}
    return {
        "full_name": item.get("full_name"),
        "url": item.get("html_url"),
        "description": (item.get("description") or "").strip(),
        "homepage": item.get("homepage") or "",
        "language": item.get("language") or "",
        "license": (lic.get("spdx_id") or lic.get("key") or "") if lic else "",
        "topics": ",".join(item.get("topics", []) or []),
        "stars": int(item.get("stargazers_count", 0) or 0),
        "forks": int(item.get("forks_count", 0) or 0),
        "watchers": int(item.get("subscribers_count", item.get("watchers_count", 0)) or 0),
        "open_issues": int(item.get("open_issues_count", 0) or 0),
        "size_kb": int(item.get("size", 0) or 0),
        "default_branch": item.get("default_branch") or "main",
        "pushed_at": item.get("pushed_at") or "",
        "created_at": item.get("created_at") or "",
        "repo_updated_at": item.get("updated_at") or "",
        "archived_flag": 1 if item.get("archived") else 0,
        "owner": owner.get("login") or "",
        "clone_url": item.get("clone_url") or (item.get("html_url", "") + ".git"),
    }
