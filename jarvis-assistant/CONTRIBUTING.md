# Contributing

Thanks for helping improve Ahmet's Cyber Assistant (the `jarvis` package).

## Dev setup

```bash
cd jarvis-assistant
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"                            # editable install + ruff + pytest + fpdf2
```

Common tasks (see the `Makefile`):

```bash
make lint      # ruff check
make fmt       # ruff check --fix
make test      # offline test suite
make smoke     # CLI boots without Ollama
make serve     # run the browser app
```

## Before you open a PR

- `make lint` is clean (CI enforces ruff).
- `make test` passes. The voice / remote / process-kill / headless-browser suites need hardware
  or sockets a plain checkout may lack; CI skips those, and so can you.
- New code touching **user input, auth, the web server, tool execution, or network fetching**
  keeps the existing guardrails (authorized-scope gate, approval prompts, token/CSRF checks,
  SSRF guard, audit log). Add a test.
- Don't widen what runs without asking. HIGH-risk tools must stay approval-gated.
- Keep models limited to the approved set in `jarvis/models.py` (no new default/fallback model).

## Scope & safety

This is a **defensive and authorized-testing** tool. Contributions must not add exploitation,
credential attacks, data exfiltration, DoS, or anything that bypasses security controls. Active
testing is restricted to systems the user owns or is explicitly authorized to assess. See
`SECURITY.md`.

## Style

- Python 3.11+, 4-space indent, ruff config in `pyproject.toml` (line length 110).
- Prefer the standard library; add a dependency only when it clearly earns its place, and put it
  behind an optional extra if it isn't core to the browser app.
- User-facing text is plain and honest: never claim an action happened unless a tool result
  confirms it.
