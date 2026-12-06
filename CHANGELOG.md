# Changelog

All notable changes to CYBERIANT are documented here.
This project adheres to [Semantic Versioning](https://semver.org).

## [1.0.4] — 2026-12-06

### Added
- **Remote Kali execution backend** (`remote.py`, `config.py`, `capabilities.py`,
  `ops.py`, `autops.py`, `cli.py`, `console.py`). CYBERIANT can now run the
  offensive toolset (nmap, nuclei, …) on a remote Linux/Kali host over SSH when
  the Windows machine it runs on lacks them — so "Kali-first" becomes real
  without installing anything on Windows. Configure with `cyberiant kali
  --set-host <ip> [--set-user <u>] [--set-key <path>]`; `cyberiant kali` prints
  status and the one-line authorize command, `--recheck` re-probes. The backend
  degrades gracefully: an unreachable or unauthorized box never breaks a scan,
  it just falls back to the Python-native engines. **Egress guarantee is
  preserved by construction** — the SSH transport only ever transmits an
  explicit tool argv (tool name + external-target arguments the caller built);
  it never reads the brain, knowledge, or any local document, and offers no
  file-upload/scp path. Scope stays default-deny and destructive tools stay
  gated. `capabilities`/`autops` auto-detect the remote backend and prefer it
  for nmap/nuclei only when the host is reachable and authenticated.
- **`fingerprint` — non-fabricating service/tech fingerprinting** (`fingerprint.py`,
  `cli.py`, `console.py`). `cyberiant fingerprint <host> [--ports ...] [--cve]`
  grabs TCP banners and HTTP server/header signals and extracts concrete
  product+version pairs from a conservative rule table (never guesses a version
  it did not observe). `/fingerprint` in the console. With `--cve` it correlates
  to live advisories (see below).
- **Version/CPE-aware CVE + CISA KEV correlation** (`vulnmatch.py`). Correlates
  fingerprinted `product version` pairs against the NVD, preferring a precise
  CPE version-range match (`virtualMatchString`) over a noisy keyword search,
  and cross-references the CISA Known-Exploited-Vulnerabilities catalog so
  actively-exploited issues rank first. Findings carry a `match` tag (`cpe` vs
  `kw`), a version hint, and a confidence score; status is always `suspected`
  (correlation is not confirmation). NVD/KEV lookup failures are surfaced, not
  silently swallowed. Egress-safe: all lookups are read-only `GET`s.

### Changed
- `autops` truthfulness backstops tightened: `validated`/`demonstrated` require
  transcript grounding, and a CVE claim requires nuclei confirmation before it
  can be inferred.


### Added
- **`recon` — native passive subdomain + IP mapping** (`recon.py`, `cli.py`,
  `console.py`). CYBERIANT now *performs* reconnaissance instead of only
  describing it. `cyberiant recon <domain>` discovers subdomains from
  Certificate Transparency logs (crt.sh, with backoff on rate limiting and a
  certspotter fallback) and resolves each to its A/AAAA addresses via the stdlib
  resolver, grouping hosts by shared IP to surface infrastructure clustering.
  Also available in the console as a `recon` mode and a `/recon <domain>`
  shortcut, with `--no-resolve`, `--limit`, `--json`, and `--save` (store
  findings in the brain). OSINT only — public CT + DNS data; egress-safe (CT
  lookups are read-only `GET`s and DNS is not HTTP), so the "documents never
  leave the machine" guarantee is unchanged.

## [1.0.2] — 2026-12-05

### Fixed
- **egress guard no longer refuses redirected downloads** (`net.py`) — regression
  in 1.0.1. The per-hop transport check read a redirect request (which httpx
  rebuilds with an unmaterialised body, so touching `.content` raises
  `RequestNotRead`) as if it carried an upload body, and the "assume a body on any
  error" fallback then blocked EVERY redirected `GET`. This broke first-run setup:
  the model download (`huggingface.co → us.aws.cdn.hf.co`) and the Ollama
  installer fetch (`ollama.com → githubusercontent`) both failed with "CYBERIANT
  never uploads documents". `_has_body` now decides from the request's
  materialised content, else its `Content-Length` / `Transfer-Encoding` headers,
  without consuming the stream — `GET`/`HEAD` downloads (redirect hops included)
  read as bodyless while real uploads stay refused (the method gate already blocks
  `POST`/`PUT`/`PATCH`, and a `GET` with a declared body is still refused).

## [1.0.1] — 2026-12-05

### Security — hardening (audited, each finding independently verified)
- **ops: closed a scope-gate bypass / argument-injection** (`ops.py`). Tool
  targets, wordlists and extra flags are validated before any command is built
  (no whitespace/control chars, no leading `-`); file/script/exec/output flags are
  rejected in free-form args; and EVERY host-bearing token in the final argv — not
  just `target` — is scope-checked (default-deny). Commands run as an argv list,
  never through a shell.
- **ops: destructive tools are fail-closed** — a destructive tool (e.g. `sqlmap`)
  never runs without an explicit approval callback; `ops run --yes` auto-approves
  only non-destructive tools, and the autonomous planner's free-form args are no
  longer forwarded as flags.
- **egress guard enforced per redirect hop** (`net.py`): the httpx transport
  entrypoints are wrapped, so a 3xx redirect to a non-allowlisted / internal host
  is also checked — the documented egress boundary now holds on every hop.
- **installer no longer excludes all of `%TEMP%` from Defender** (`install.ps1`):
  only the install folder and the single downloaded archive are excluded, not a
  broad, permanent, machine-wide exclusion of a malware-favoured directory.
- **arXiv fetched over HTTPS** (`sources.py`) — research queries are no longer
  sent in cleartext.
- **embeddings backend bound to loopback** (`ollama.py`): Ollama is started with
  an explicit `OLLAMA_HOST` (loopback unless `security.allow_lan`), and the status
  line reflects the real bind instead of a hardcoded string.
- **model switch no longer force-kills unrelated port-8080 processes**
  (`cli.py`): only CYBERIANT's own `llama*` engine is stopped.
- **model download supports SHA-256 verification** (`dist.py`): when a model
  profile pins a hash it is verified full-file and fails closed; the magic-byte
  check is now correctly labelled a presence pre-filter, not an integrity check.
- **models pinned to immutable HuggingFace commits + SHA-256** (`llm.py` + `dist.py`):
  chat models download from pinned commit refs and are hash-verified full-file
  (fail-closed) against their published digests, so a mutated/compromised upstream
  artifact is refused.
- **one-line installer pins + verifies the release** (`install.ps1`): it fetches the
  pinned release tag and checks the archive's SHA-256 before extracting, refusing a
  tampered or wrong asset.

### Added
- `security.allow_lan` documented in `config.example.toml` (LAN exposure is opt-in
  and the local model endpoint is unauthenticated — add your own auth/firewalling).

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
- **Domain personas** — `ask` auto-selects an expert lens (web-app, Active
  Directory, cloud, reversing, network, analyst) and can be forced with
  `--persona`.
- **Deep reasoning** — `ask --deep` decomposes a question into sub-questions,
  retrieves for each, and map-reduces the evidence into one grounded answer.
- **Evidence-bound investigations** — engagements modelled as a graph of goals,
  facts and findings that progress `hypothesis → supported → verified`; a finding
  cannot be marked verified without evidence, and dead hypotheses are ruled out.
- **Scope-gated ops engine** (`ops`) for **authorized** engagements: default-deny
  target scoping (CIDR / wildcard-domain / host / URL), a curated tool catalogue,
  destructive tools gated behind explicit approval, and an LLM next-step planner.
- **Offline secret scanner** (`scan`): regex + Shannon-entropy detection of leaked
  credentials (AWS/GitHub/GitLab/Slack/Google/Stripe/OpenAI/JWT/keys); matched
  values are **redacted**, never stored in the clear.
- **Detection-engineering exports**: turn an engagement into ATT&CK Navigator
  layers, Sigma rule stubs, and IoCs (CSV / MISP JSON).
- **Persistent entity graph** — hosts, IPs, domains, CVEs and hashes link across
  investigations so knowledge compounds between cases.
- **Prompt-injection hardening** (`net.py` sinks + nonce-framed, sanitized context):
  ingested/retrieved content is isolated from instructions.
- **Enforced egress guard** (`net.py`): all internet access is read-only
  (`GET`/`HEAD`, no request body), wrapping `httpx` / `requests` / `urllib`, so
  your documents can never be uploaded or shared. `security.allow_internet = false`
  makes CYBERIANT fully air-gapped; `security.egress_allowlist` restricts hosts.
- **One-command Windows install** (`install.ps1`): downloads the release and the
  ~4.4 GB model automatically; also available as a `.tar.xz` on the Releases page.
  The bundled engine auto-selects GPU (Vulkan) with a CPU fallback, runs hidden,
  and is tied to the console's lifetime (closes with CYBERIANT).
- Provenance-tracked memory consolidation, security source feeds (CVE/NVD, arXiv
  cs.CR, RSS), and a GitHub security-repo archive/catalogue.

### Security
- Model server binds to `127.0.0.1` only by default; LAN access is opt-in.
- No credentials stored; optional API tokens are read from the environment at
  call time and never written to disk or logged.

[1.0.3]: https://github.com/kozandilencisi/cyberiant/releases/tag/v1.0.3
[1.0.2]: https://github.com/kozandilencisi/cyberiant/releases/tag/v1.0.2
[1.0.1]: https://github.com/kozandilencisi/cyberiant/releases/tag/v1.0.1
[1.0.0]: https://github.com/kozandilencisi/cyberiant/releases/tag/v1.0.0
