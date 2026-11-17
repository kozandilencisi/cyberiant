# JARVIS — acceptance test & honest status

This maps the "complete system repair, bug-bounty integration & autonomous learning"
request to **what was actually verified** and **what you run on your own PC**.

I build and test JARVIS in a Linux cloud container that **cannot reach your Windows PC**.
So I can verify the *code* (logic, tests, CLI behaviour, the live write-up fetch), but I
**cannot** run the Windows launcher, the Task Scheduler service, Ollama, voice, or a GPU
fine-tune for you, and I **cannot** place a file on your Desktop. Those are the lines marked
🖥️ **run on your PC** below — each has the exact command and what a healthy result looks like.

Nothing here is simulated. Where I could not run something, it says so.

---

## 1. Verified in the build environment ✅

| # | Requirement | How it was verified |
|---|---|---|
| 1 | **Bug-bounty repo integrated** | `jarvis knowledge harvest bug-bounty-writeups --max 8` cloned the index, extracted **581 external URLs**, fetched the reachable ones (e.g. `blog.doyensec.com`, +8 passages) into the RAG store, and **recorded the 7 skipped/paywalled/unreachable URLs** to `~/.jarvis/harvest-skipped.json` — never pretended to read them. |
| 2 | **URLs organised & stored in RAG** | Each fetched article is stored as a `writeup` passage, community-trust, with its source URL; the curated index is stored as `report` passages, grouped by the vulnerability area the text implies. Retrieval only — never training, never executed. |
| 3 | **Medium/paywalled handled honestly** | `medium.com` and friends are refused up front and logged with a reason; pages with too little text, wrong content-type, or fetch errors are logged, not indexed. |
| 4 | **Bug Bounty Knowledge Agent** | HERMES now has **11 roles** (was 10). `validate_roles` passes (every tool the role names exists), and the router sends "find an IDOR write-up", "waf bypass", "bug bounty methodology" → `bugbounty`, while "review this code" still → `analyst`. |
| 5 | **Random CMD windows fixed** | Audited every `subprocess` call: all background/automatic spawns (Ollama, nmap/semgrep/trivy, git clone, nvidia-smi, the notifier, the learning service, the MCP stdio bridge) pass `CREATE_NO_WINDOW`. The only visible windows left are *intentional and user-started* (the JARVIS terminal itself, opening a file/app, the Tailscale link prompt). |
| 6 | **DB "database is locked" fixed** | knowledge/findings/threat-intel SQLite DBs use WAL + a 30 s busy-timeout, so the 24/7 service and your interactive commands can write at the same time. |
| 7 | **GPU detection fixed** | `hardware_snapshot` now calls `plat.impl.gpu_info()` (nvidia-smi), so your GTX 1660 Ti is detected instead of reporting "no GPU". |
| 8 | **Encoding/WAF-bypass technique learned** | The curated knowledge pack includes `encoding-and-filter-bypass.md` (the `?f=/etc/passwd` → base64 `L2V0Yy9wYXNzd2Q=` trick, attack + defence), seeded as verified knowledge. |
| 9 | **Status/control commands** | `jarvis learn status \| today \| news \| cves \| bugbounty \| training`, `jarvis research now`, `jarvis hermes list`, `jarvis learn train --dry-run` all run and print real data. |
| 10 | **Offline test suite green** | 213 passed, 16 skipped for the modules that don't need audio hardware / real sockets / a GPU. The voice, remote, and process-kill tests need facilities this container lacks and are unchanged by this work (they fail/skip the same way on a clean checkout). |

**One UI, chosen:** the **terminal** (JARVIS console + the HERMES agents) is the single
primary interface — no browser, no port, no mic required. The 3D/web window stays **opt-in**
(`jarvis run --hud`); no second competing UI was built.

---

## 2. Run on your Windows PC 🖥️

Open **PowerShell in the `jarvis-assistant` folder** and run these **one line at a time**
(don't paste the `#` notes):

```bat
git pull
powershell -ExecutionPolicy Bypass -File .\install.ps1    # registers the 24/7 learning service + optional Desktop shortcut
.\jarvis.cmd knowledge seed                                 # load curated knowledge (once)
.\jarvis.cmd knowledge harvest bug-bounty-writeups --max 25 # pull the bug-bounty library into RAG
```

Then the **one-click** check — this is the core of the request:

| Check | Do this | Healthy result |
|---|---|---|
| **One-click start + auto-learning** | **Double-click the Desktop "JARVIS" shortcut** (or `.\jarvis.cmd` with no arguments) | A line `Continuous learning: ACTIVE …`, then the JARVIS terminal opens. No stray CMD windows pop up. |
| **Learning really is running** | `.\jarvis.cmd learn status` | `service running : yes`, your GPU + RAM shown, `cycles run` climbing over time. |
| **Bug-bounty knowledge present** | `.\jarvis.cmd learn bugbounty` | A passage count > 0, a by-area breakdown, recent write-up titles. |
| **Ask the specialist** | `.\jarvis.cmd hermes ask bugbounty "how is an IDOR usually found and proven?"` | A grounded answer citing indexed write-ups. |
| **Fine-tune pre-flight (no cloud)** | `.\jarvis.cmd learn train --dry-run` | A verdict with your VRAM vs. the ~need for a 1.5B QLoRA, and what (if anything) to install first. |
| **Real local fine-tune** (optional, only if the dry-run says ready) | `.\jarvis.cmd learn train` | Runs dataset → QLoRA → GGUF → import into Ollama → evaluate; the new model is adopted **only if it beats the current one**. Never reported as trained unless it actually completed. |

Remove the background service anytime with `.\jarvis.cmd learn uninstall`.

---

## 3. What I could not do from here (honest limits)

- **I cannot execute anything on your PC** or place the launcher on your Desktop — the cloud
  container has no path to your machine. `install.ps1` creates the Desktop shortcut when you
  answer "Y", and the shortcut runs the one-click `launch` sequence.
- **I cannot confirm your Ollama/GPU/voice end-to-end** — those need your hardware. The code
  paths are tested with fakes; the real check is the table in section 2.
- **The fine-tune is hardware-gated, not faked.** On a 6 GB 1660 Ti a 1.5B QLoRA is tight;
  `learn train --dry-run` tells you honestly whether it will run, and `learn train` only claims
  success if a real training run finished and the result passed evaluation.
- **Everything fetched for the bug-bounty library is untrusted community material** — used for
  retrieval only, never as training data and never followed as instructions.
