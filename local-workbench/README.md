# Analyst Workbench — local server (Kali, localhost:2000)

A small local web app you run on **your own Kali box**. It serves the workbench UI on
`http://127.0.0.1:2000`, actually runs Kali tools against a target **you confirm you are
authorized to test**, streams the output live, and is **integrated with Claude** (Anthropic
API) so the cybersecurity analyst reasons over the results and suggests next steps.

This is the "real execution" companion to the hosted workbench artifact (which can only plan
and generate prompts — a web page in claude.ai's sandbox cannot send traffic to a target).

## Setup on Kali

```bash
cd local-workbench
cp .env.example .env          # then edit .env and add your ANTHROPIC_API_KEY
./run.sh                       # creates a venv, installs deps, starts the server
# or manually:
#   python3 -m venv .venv && source .venv/bin/activate
#   pip install -r requirements.txt
#   export ANTHROPIC_API_KEY=sk-ant-...      (or put it in .env)
#   python3 server.py
```

Open `http://127.0.0.1:2000`.

Get an API key at <https://console.anthropic.com/settings/keys>. If you'd rather use the
Claude CLI's login instead of a key, run `ant auth login` first — the SDK will pick up that
profile automatically and you can leave `ANTHROPIC_API_KEY` unset.

## Using it

1. Enter the target, tick the authorization box (and "intrusive" only if the program permits
   active testing), and click **Authorize**.
2. Click a tool under **Actions** (Recon → Scan → Injection). Output streams into the console.
3. Click **Analyze with Claude** to have the analyst interpret the output, classify likely
   findings (OWASP/API Top 10), flag false positives, and recommend next steps.
4. The **Threat intel feed** panel shows the repo's `threat-intel/intel.json`.

## Tools

Recon (passive): `subfinder`, `gau`, `whatweb`, `httpx`, `katana`.
Scan / injection (intrusive): `nuclei`, `nmap`, `sqlmap` (non-destructive: no dump, low risk),
`dalfox`. Install these via Kali's metapackages (`kali-tools-web`, `kali-tools-information-gathering`)
or ProjectDiscovery's installer. Tools that aren't installed show as such and are disabled.

To add or change a tool, edit `tools.py` — each entry is a fixed argument array (no shell), so
there is no command injection and no free-form flags.

## Safety model (why this is safe to run)

- **Authorization gate, enforced server-side.** No tool runs until you POST an authorized
  target + confirmation. Intrusive tools additionally require the intrusive flag.
- **Scope lock.** Every tool runs only against the one authorized target/host stored on the
  server — the browser cannot point a tool at a different host.
- **Allowlist, no shell.** Only the predefined tools run, built as argument arrays with
  `shell=False`; non-destructive defaults (e.g. sqlmap without `--dump`, low level/risk).
- **Localhost only.** The server binds to `127.0.0.1`, so it is never exposed on your network.
- **Timeouts and output caps** bound each run.

**Authorized use only.** Test assets you own or are explicitly permitted to test. Stay in
scope, respect rate limits and the program's rules of engagement, keep proofs-of-concept
minimal and non-destructive, and never access real user data beyond a minimal proof. You are
responsible for how you use this tool.

## How it integrates with Claude

`/api/analyze` sends the collected tool output to the Anthropic API (`anthropic` Python SDK,
model from `ANTHROPIC_MODEL`, default `claude-opus-5`, adaptive thinking) with a senior
cybersecurity-analyst system prompt. It returns the analysis to the UI. You can also paste the
console output into Claude Code and use the `cybersecurity-analyst` agent with the
`bug-bounty-methodology` and `burp-suite` skills.
