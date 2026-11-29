# Changelog

All notable changes to CYBERIANT are documented here.
This project adheres to [Semantic Versioning](https://semver.org).

## [1.0.0] — 2026-11

First public release.

### Added
- **Fully offline cybersecurity brain** for Windows: a local LLM (abliterated
  Qwen2.5-Coder-7B via `llama.cpp`, localhost-only) paired with a persistent
  knowledge base of 50k+ curated security records.
- **Hybrid retrieval** — RRF fusion of semantic vectors (`sqlite-vec`) + FTS5
  keyword search, NetworkX graph expansion, MMR diversification, and an optional
  FlashRank cross-encoder rerank; trust- and recency-weighted scoring.
- **Local embeddings** via Ollama `nomic-embed-text` (768-dim), independent of
  the chat model.
- **Enforced egress guard** (`net.py`): all internet access is read-only
  (`GET`/`HEAD`, no request body), so your documents can never be uploaded or
  shared. `security.allow_internet = false` makes CYBERIANT fully air-gapped.
- **One-command Windows install** (`install.ps1`): downloads the release and the
  ~4.4 GB model automatically; also available as a `.tar.xz` on the Releases page.
- Provenance-tracked investigations, memory consolidation, source feeds, and a
  GitHub security-repo archive/catalogue.

### Security
- Model server binds to `127.0.0.1` only by default; LAN access is opt-in.
- No credentials stored; optional API tokens are read from the environment at
  call time and never written to disk or logged.

[1.0.0]: https://github.com/kozandilencisi/cyberiant/releases/tag/v1.0.0
