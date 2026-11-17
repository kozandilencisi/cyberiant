# Third-party components & licences

JARVIS itself is MIT (see `LICENSE`). It bundles or depends on the components below, each under
its own licence. Versions follow `requirements.txt` / `pyproject.toml`; for an exact,
environment-specific list run `pip list` (or `pip-licenses`) in the build environment.

## Bundled in the packaged application (`JARVIS.exe`)

| Component | Purpose | Licence |
|---|---|---|
| CPython runtime | Interpreter embedded by PyInstaller | PSF License |
| psutil | Process/system metrics | BSD-3-Clause |
| python-docx | Read/write Word documents | MIT |
| pypdf | Read/parse PDFs | BSD-3-Clause |
| Security-skill references (`.claude/skills/`) | Curated reference knowledge, seeded into RAG | MIT — derived from [wshobson/agents](https://github.com/wshobson/agents) |
| Curated knowledge pack (`jarvis/security/data/knowledge/`) | Original defensive reference notes grounded in public standards (OWASP/CWE/ATT&CK/NIST) | MIT (this project) |

## Build-time tools (not shipped inside the app)

| Tool | Purpose | Licence |
|---|---|---|
| PyInstaller | Freezes the app into `JARVIS.exe` | GPL-2.0 **with the PyInstaller bootstrap exception** — the exception explicitly permits bundling and distributing apps under any licence, so JARVIS stays MIT |
| Pillow | Generates the icon/logo | MIT-CMU (HPND) |
| fpdf2 | PDF security reports (optional) | LGPL-3.0-or-later |
| Inno Setup | Builds `JARVIS_Setup.exe` | Inno Setup License (free, incl. commercial) |

## Optional voice stack (only when built with `-WithVoice`)

| Component | Licence |
|---|---|
| numpy | BSD-3-Clause |
| sounddevice | MIT |
| onnxruntime | MIT |
| faster-whisper | MIT |
| kokoro-onnx | Apache-2.0 / MIT |

## External runtimes (installed separately, NOT bundled)

| Component | Notes | Licence |
|---|---|---|
| Ollama | Local model server — installed by the user from ollama.com | MIT |
| Language models (e.g. `qwen3.5:4b`, `nomic-embed-text`) | Pulled by Ollama; each carries its **own model licence** — review before redistribution | Per-model |
| External scanners (nmap, semgrep, trivy, gitleaks, nuclei, …) | Auto-detected if installed; invoked, never bundled | Per-tool |

## Runtime-fetched content (NOT bundled, retrieval-only)

Threat-intel feeds, CVE data (NVD/CISA KEV/EPSS), and harvested bug-bounty write-ups are fetched
at runtime into your local knowledge base as **untrusted community/official material**. They are
not redistributed in the package and are never executed. Respect each source's terms of use.
