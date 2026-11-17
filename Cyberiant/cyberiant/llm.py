"""Minimal Ollama client (stdlib only) with streaming chat, tools and embeddings."""
from __future__ import annotations

import http.client
import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse


class OllamaError(RuntimeError):
    pass


@dataclass
class ChatResult:
    content: str = ""
    thinking: str = ""
    tool_calls: list[dict] = field(default_factory=list)
    prompt_tokens: int = 0
    eval_tokens: int = 0
    eval_seconds: float = 0.0
    prompt_seconds: float = 0.0
    first_token_seconds: float | None = None
    total_seconds: float = 0.0

    @property
    def tokens_per_second(self) -> float:
        return self.eval_tokens / self.eval_seconds if self.eval_seconds else 0.0


class Ollama:
    def __init__(self, host: str = "http://127.0.0.1:11434", timeout: float = 300):
        self.host = host.rstrip("/")
        self.timeout = timeout
        hostname = (urlparse(self.host).hostname or "").lower()
        # Never send local model traffic through a system proxy.
        if hostname in ("127.0.0.1", "localhost", "::1"):
            self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        else:
            self._opener = urllib.request.build_opener()

    # -- low level ---------------------------------------------------------
    def _request(self, path: str, payload: dict | None = None, method: str | None = None,
                 timeout: float | None = None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(
            self.host + path, data=data,
            method=method or ("POST" if data is not None else "GET"),
            headers={"Content-Type": "application/json"},
        )
        try:
            return self._opener.open(req, timeout=timeout or self.timeout)
        except urllib.error.HTTPError as exc:
            body = exc.read().decode(errors="replace")[:500]
            raise OllamaError(f"Ollama {path} failed ({exc.code}): {body}") from None
        except urllib.error.URLError as exc:
            raise OllamaError(f"Cannot reach Ollama at {self.host}: {exc.reason}") from None

    def _json(self, path: str, payload: dict | None = None, method: str | None = None,
              timeout: float | None = None) -> dict:
        with self._request(path, payload, method, timeout) as resp:
            return json.loads(resp.read() or b"{}")

    # -- info --------------------------------------------------------------
    def version(self) -> str:
        return self._json("/api/version", timeout=5).get("version", "?")

    def list_models(self) -> list[dict]:
        return self._json("/api/tags", timeout=10).get("models", [])

    def running(self) -> list[dict]:
        return self._json("/api/ps", timeout=10).get("models", [])

    def show(self, model: str) -> dict:
        return self._json("/api/show", {"model": model}, timeout=30)

    def has_model(self, model: str) -> bool:
        names = set()
        for m in self.list_models():
            names.add(m["name"])
            if m["name"].endswith(":latest"):
                names.add(m["name"][: -len(":latest")])
        return model in names or f"{model}:latest" in names

    def pull(self, model: str, progress: Callable[[str], None] | None = None) -> None:
        with self._request("/api/pull", {"model": model, "stream": True}, timeout=3600) as resp:
            last = ""
            for line in resp:
                if not line.strip():
                    continue
                evt = json.loads(line)
                if "error" in evt:
                    raise OllamaError(evt["error"])
                status = evt.get("status", "")
                if evt.get("total") and evt.get("completed"):
                    status = f"{status} {evt['completed'] * 100 // evt['total']}%"
                if progress and status != last:
                    progress(status)
                    last = status

    # -- inference ---------------------------------------------------------
    def chat(
        self,
        model: str,
        messages: list[dict],
        tools: list[dict] | None = None,
        *,
        think: bool | None = None,
        options: dict | None = None,
        keep_alive: str | None = None,
        fmt: dict | str | None = None,
        on_token: Callable[[str], None] | None = None,
        on_thinking: Callable[[str], None] | None = None,
        should_stop: Callable[[], bool] | None = None,
    ) -> ChatResult:
        payload: dict[str, Any] = {"model": model, "messages": messages, "stream": True}
        if tools:
            payload["tools"] = tools
        if think is not None:
            payload["think"] = think
        if options:
            payload["options"] = options
        if keep_alive:
            payload["keep_alive"] = keep_alive
        if fmt is not None:
            payload["format"] = fmt
        result = ChatResult()
        start = time.perf_counter()
        try:
            self._stream_chat(payload, result, start, on_token, on_thinking, should_stop)
        except OllamaError:
            raise
        except (OSError, http.client.HTTPException, json.JSONDecodeError, ValueError) as exc:
            # connection dropped / timed out / Ollama restarted mid-reply
            raise OllamaError(f"connection to Ollama lost during the reply ({type(exc).__name__}: {exc})") from None
        result.total_seconds = time.perf_counter() - start
        return result

    def _stream_chat(self, payload, result, start, on_token, on_thinking, should_stop) -> None:
        finished = stopped = False
        with self._request("/api/chat", payload) as resp:
            for line in resp:
                if not line.strip():
                    continue
                chunk = json.loads(line)
                if "error" in chunk:
                    raise OllamaError(chunk["error"])
                msg = chunk.get("message") or {}
                piece = msg.get("content") or ""
                if piece:
                    if result.first_token_seconds is None:
                        result.first_token_seconds = time.perf_counter() - start
                    result.content += piece
                    if on_token:
                        on_token(piece)
                thought = msg.get("thinking") or ""
                if thought:
                    result.thinking += thought
                    if on_thinking:
                        on_thinking(thought)
                if msg.get("tool_calls"):
                    if result.first_token_seconds is None:
                        result.first_token_seconds = time.perf_counter() - start
                    result.tool_calls.extend(msg["tool_calls"])
                if chunk.get("done"):
                    finished = True
                    result.prompt_tokens = chunk.get("prompt_eval_count", 0)
                    result.eval_tokens = chunk.get("eval_count", 0)
                    result.eval_seconds = chunk.get("eval_duration", 0) / 1e9
                    result.prompt_seconds = chunk.get("prompt_eval_duration", 0) / 1e9
                if should_stop and should_stop():
                    stopped = True
                    break
        if not finished and not stopped:
            # Ollama always ends a reply with {"done": true}; without it the reply is cut off.
            raise ConnectionError("the reply ended before Ollama finished it")

    def embed(self, model: str, texts: Iterable[str], cpu: bool = True) -> list[list[float]]:
        payload: dict[str, Any] = {"model": model, "input": list(texts), "keep_alive": "30m"}
        if cpu:
            payload["options"] = {"num_gpu": 0}
        return self._json("/api/embed", payload, timeout=120).get("embeddings", [])

    def unload(self, model: str) -> None:
        try:
            self._json("/api/generate", {"model": model, "keep_alive": 0}, timeout=10)
        except Exception:   # best effort: never block shutdown
            pass
