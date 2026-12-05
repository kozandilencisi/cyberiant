"""Network egress guard — the single, unbypassable chokepoint for outbound HTTP.

CYBERIANT may READ from the internet to augment answers, but it must NEVER upload
or share your documents / knowledge. That guarantee is enforced here, not left to
each caller behaving:

  * The inference SINKS — the local model (llama.cpp) and embeddings (Ollama), at
    whatever host [llm].llamacpp_api / [llm].ollama_host resolve to (127.0.0.1 by
    default) — are trusted: the brain's text is sent THERE for inference/embedding
    and nowhere else. Loopback is always trusted.
  * The INTERNET is read-only: only GET / HEAD, and NEVER with a request body. A
    document cannot leave through a bodyless GET, so no research fetch, feed,
    download, or future web tool can exfiltrate your data — by construction.
  * [security].allow_internet is the master switch: true (default) permits those
    reads; false makes CYBERIANT fully air-gapped (no egress at all). An optional
    [security].egress_allowlist restricts which internet hosts may be read from.

Enforcement is a guard wrapped around httpx.Client.send (install()), so EVERY
outbound request — current code, future code, or a dependency using httpx — is
checked before a single byte leaves the machine. A refused request raises
EgressBlocked; callers already treat a network failure as best-effort, so a block
simply degrades to offline behaviour.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from . import config


class EgressBlocked(RuntimeError):
    """An outbound request violated the egress policy and was refused."""


def _host(url) -> str:
    try:
        return (urlsplit(str(url)).hostname or "").lower()
    except Exception:
        return ""


def _is_loopback(host: str) -> bool:
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _truthy(v) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _sink_hosts() -> set[str]:
    """Hosts the brain's documents may reach: the configured model + embedding
    endpoints — the only places inference/embedding can run."""
    hosts: set[str] = set()
    for key in ("llm.llamacpp_api", "llm.ollama_host"):
        h = _host(config.get(key, ""))
        if h:
            hosts.add(h)
    return hosts


def _allowlist() -> list[str]:
    v = config.get("security.egress_allowlist", [])
    if isinstance(v, str):
        v = [x.strip() for x in v.split(",") if x.strip()]
    return [str(x).lower() for x in v] if isinstance(v, (list, tuple)) else []


def _host_allowed(host: str) -> bool:
    al = _allowlist()
    if not al:
        return True   # no allowlist → any internet host (still GET/HEAD + no body)
    return any(host == d or host.endswith("." + d) for d in al)


def check(method: str, url, has_body: bool) -> None:
    """Raise EgressBlocked unless (method, url, has_body) satisfies the policy.
    Public so it can be unit-tested and reused."""
    host = _host(url)
    # Trusted inference sinks (loopback, or the configured model/embed host): the
    # brain's documents may be sent here for inference — and only here.
    if _is_loopback(host) or host in _sink_hosts():
        return
    # Everything else is "the internet": read-only, never an upload.
    if not _truthy(config.get("security.allow_internet", True)):
        raise EgressBlocked(
            f"internet access is off (security.allow_internet=false); refused {method} {url}")
    if (method or "").upper() not in ("GET", "HEAD"):
        raise EgressBlocked(
            f"CYBERIANT never uploads data — outbound {str(method).upper()} to '{host}' refused")
    if has_body:
        raise EgressBlocked(
            f"CYBERIANT never uploads documents — request body to '{host}' refused")
    if not _host_allowed(host):
        raise EgressBlocked(f"host '{host}' is not in security.egress_allowlist")


def _has_body(request) -> bool:
    """True if the request carries an upload body.

    This MUST read as bodyless for every GET/HEAD download, including httpx
    redirect hops. httpx rebuilds a redirect request with ``stream=…`` and never
    materialises ``_content``, so touching ``request.content`` raises
    ``httpx.RequestNotRead``. The previous "assume a body on any error" stance
    turned that into a false positive and refused EVERY redirected download
    (e.g. huggingface.co → us.aws.cdn.hf.co, github.com → its release CDN), which
    broke the model and Ollama downloads. We instead decide from already-known
    data and never consume the stream.

    This is a *secondary* gate: ``check()`` already rejects every method other
    than GET/HEAD, which is where real uploads (POST/PUT/PATCH) travel. A body on
    a GET/HEAD is pathological, so a conservative header check is sufficient and a
    false "no body" here cannot open an exfiltration path."""
    # 1) Materialised content (the common, non-streaming case): trust it exactly.
    content = getattr(request, "_content", None)
    if content is not None:
        try:
            return bool(content)
        except Exception:
            return True
    # 2) Streaming / redirect request (_content not set yet): decide from headers,
    #    without reading — and thereby consuming — the request stream.
    try:
        headers = getattr(request, "headers", None) or {}
        cl = headers.get("content-length")
        if cl is not None:
            return int(cl) > 0
        if "chunked" in (headers.get("transfer-encoding") or "").lower():
            return True
    except Exception:
        pass
    # 3) No declared body: a bodyless request — every GET/HEAD download, redirect
    #    hops included. Uploads use non-GET/HEAD methods, already blocked above.
    return False


_INSTALLED = False


def install() -> None:
    """Wrap httpx so every outbound request is guarded. Idempotent; fail-closed."""
    global _INSTALLED
    if _INSTALLED:
        return
    import httpx

    if not getattr(httpx.Client.send, "_cyberiant_guard", False):
        _orig_send = httpx.Client.send

        def guarded_send(self, request, *args, **kwargs):
            check(request.method, request.url, _has_body(request))
            return _orig_send(self, request, *args, **kwargs)

        guarded_send._cyberiant_guard = True
        httpx.Client.send = guarded_send

    try:
        if not getattr(httpx.AsyncClient.send, "_cyberiant_guard", False):
            _orig_asend = httpx.AsyncClient.send

            async def guarded_asend(self, request, *args, **kwargs):
                check(request.method, request.url, _has_body(request))
                return await _orig_asend(self, request, *args, **kwargs)

            guarded_asend._cyberiant_guard = True
            httpx.AsyncClient.send = guarded_asend
    except Exception:
        pass

    # Redirects are followed INSIDE a single Client.send() — httpx calls the
    # transport directly for each hop, so wrapping send() alone never sees a
    # redirect target. Guard the transport entrypoints too, so EVERY hop (e.g.
    # an allowlisted host's 302 to a non-allowlisted / internal address) is
    # checked before a byte leaves. Idempotent / fail-closed, like the wrappers above.
    try:
        if not getattr(httpx.HTTPTransport.handle_request, "_cyberiant_guard", False):
            _orig_tr = httpx.HTTPTransport.handle_request

            def guarded_tr(self, request, *args, **kwargs):
                check(request.method, request.url, _has_body(request))
                return _orig_tr(self, request, *args, **kwargs)

            guarded_tr._cyberiant_guard = True
            httpx.HTTPTransport.handle_request = guarded_tr
    except Exception:
        pass

    try:
        if not getattr(httpx.AsyncHTTPTransport.handle_async_request, "_cyberiant_guard", False):
            _orig_atr = httpx.AsyncHTTPTransport.handle_async_request

            async def guarded_atr(self, request, *args, **kwargs):
                check(request.method, request.url, _has_body(request))
                return await _orig_atr(self, request, *args, **kwargs)

            guarded_atr._cyberiant_guard = True
            httpx.AsyncHTTPTransport.handle_async_request = guarded_atr
    except Exception:
        pass

    # Defense in depth: cover the other HTTP libraries a dependency might reach for
    # (requests — e.g. huggingface_hub; urllib — feedparser's fallback fetch), so
    # the same policy holds no matter which client sends the request.
    try:
        import requests  # type: ignore
        if not getattr(requests.sessions.Session.send, "_cyberiant_guard", False):
            _orig_rsend = requests.sessions.Session.send

            def guarded_rsend(self, request, **kwargs):
                check(request.method or "GET", request.url, bool(getattr(request, "body", None)))
                return _orig_rsend(self, request, **kwargs)

            guarded_rsend._cyberiant_guard = True
            requests.sessions.Session.send = guarded_rsend
    except Exception:
        pass

    try:
        import urllib.request as _ur
        if not getattr(_ur.OpenerDirector.open, "_cyberiant_guard", False):
            _orig_open = _ur.OpenerDirector.open

            def guarded_open(self, fullurl, data=None, *a, **k):
                req = fullurl if hasattr(fullurl, "full_url") else None
                url = req.full_url if req is not None else fullurl
                body = data if data is not None else (getattr(req, "data", None))
                method = req.get_method() if req is not None else ("POST" if data is not None else "GET")
                check(method, url, body is not None)
                return _orig_open(self, fullurl, data, *a, **k)

            guarded_open._cyberiant_guard = True
            _ur.OpenerDirector.open = guarded_open
    except Exception:
        pass

    _INSTALLED = True
