# CYBERIANT — Local Cybersecurity Intelligence Brain

A persistent, self-learning cybersecurity knowledge system that runs **entirely
locally**. The underlying LLM can change; the brain — structured records,
semantic vectors, and a knowledge graph under `~/.cyberiant` — persists
independently of any model or conversation.

## Design (grounded in this machine)
- **Hardware:** i7-10750H · 32 GB RAM · GTX 1660 Ti **6 GB VRAM**.
- **Chat model:** **Inkling-2-Mini-Uncensored** via llama-server's OpenAI API
  (`http://127.0.0.1:8080/v1`). Already running always-on, so the brain reuses it
  with no extra VRAM. Any Ollama model is a swappable alternative.
- **Embeddings:** `nomic-embed-text` via Ollama (768-dim) — tiny, CPU-friendly,
  and **independent of the chat model**, so vectors never change when the chat
  LLM does. **No PyTorch / sentence-transformers** → near-zero RAM/VRAM overhead.
- **Structured memory:** SQLite (WAL + `busy_timeout`, which fixes the old
  "database is locked" crash) with FTS5 keyword search.
- **Semantic memory:** `sqlite-vec` vectors in the same database.
- **Knowledge graph:** NetworkX.

## Data layout (`~/.cyberiant/`)
```
db/cyberiant.db      structured records + FTS5 + sqlite-vec vectors
db/graph.json        NetworkX knowledge graph
intel-cache/         raw fetched advisories (NVD JSON, ...)
training/            verified datasets for optional fine-tuning
backups/  logs/  config.toml
```
The previous build's `knowledge.db` / `memory.db` / `security.db` are **left
intact**; reusable data (CVE cache, training set) is migrated into the new schema.

## Install / run
```
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m cyberiant status
```

## Commands
Implemented: `version`, `init`, `status`, `models`, `doctor`.
Planned (incremental build): `learn`, `search`, `research`, `cve`, `memory`,
`tools`, `investigate`, `feedback`, `backup`, `restore`, `audit`, `train`.

## Safety
Localhost-only by default · sandboxed document ingestion · prompt-injection
defenses on ingested text · explicit approval before destructive or external
actions · never fabricates CVE data or marks unverified exploits as confirmed.
