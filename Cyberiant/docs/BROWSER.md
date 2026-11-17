# Cyberiant — browser app (the `START.bat` flow)

One CMD command → a server in that window → a browser chat. No executable, no installer, no 3D.
(The internal command is still `cyberiant`; the app's display name is **Cyberiant**.)

## Start it

Double-click **`START.bat`** (or run it from a terminal). It:

1. starts the web server **in that window** (which becomes the live log console),
2. auto-activates the 24/7 self-education service,
3. opens your browser to the chat, and prints the local URL:

```
CYBERIANT CYBER ASSISTANT — SERVER STARTING…
  [OK] Python environment
  [OK] Ollama connection
  [OK] AI model: qwen3.5:4b
  [OK] HERMES integration (11 agents)
  [OK] Memory database
  [OK] Cybersecurity agents
  [OK] Learning engine
  [OK] Browser server

  ONLINE
  LOCAL ACCESS (open in your browser):
     http://127.0.0.1:7979/?t=<your-session-token>
```

Keep the window open while you use it. **Press Ctrl+C** to stop (graceful shutdown).
To stop the background learning service too, run **`STOP.bat`**.

Options: `START.bat --port 7990` (specific port; a free one is auto-picked if it's taken),
`START.bat --no-open` (don't auto-open the browser).

> The URL includes a per-session **token** — it is your local login. Don't share it. A new token
> is generated each run.

## The interface

A lightweight, dark, ChatGPT-style chat — no frameworks, no WebGL. It has:

- streaming responses, conversation history, stop, copy, approval prompts;
- a **model selector** (top right) — lists your installed Ollama models and switches **without
  restarting**;
- an **agent selector** — send a message straight to a HERMES specialist (or leave on *Auto*);
- a live **status readout** — `Ollama on/off · HERMES <n> · Learn on/off · CPU% · RAM%`.

All model/feed text is rendered as plain text (never HTML), so nothing the model or a web page
produces can inject markup.

## Remote access from your phone / laptop (Tailscale)

CYBERIANT already supports private remote access over **Tailscale Serve** — it is **not** exposed to
the public internet and is restricted to your tailnet identities.

1. Install Tailscale on this PC and your phone/laptop; sign in to the same tailnet.
2. On the PC: `.\cyberiant.cmd remote on` (first run, Tailscale may print a link to enable Serve/HTTPS).
3. Start CYBERIANT (`START.bat`). The server prints a **REMOTE ACCESS** line, e.g.
   `https://your-pc.your-tailnet.ts.net:7443/?t=<remote-token>`.
4. Open that URL in your phone/laptop browser (same local chat UI).

Controls: `cyberiant.cmd remote status | off | rotate`, and per-device keys with
`cyberiant.cmd remote key-add <name>`. The remote port uses a **separate** token from the local one,
and the unrestricted computer-control tools are **not** exposed to the remote port. See
`docs/REMOTE.md` for the full model, including a Cloudflare-domain option.

## Which model answers

- **Default: your local Ollama model** (free, private, on your GPU). This is the recommended engine.
- CYBERIANT always shows the current model in the selector and says which model responded.

### DeepSeek V4.1 (honest status — not enabled)

DeepSeek **V4.1 Flash is real** (released Sep 2026) but it is a **552-billion-parameter** model:
it **cannot** run on a 6 GB GTX 1660 Ti, even quantized — it is only usable via a **paid remote
API**. So it is **not** wired in here, and nothing is ever labeled "DeepSeek" unless it genuinely
is. If you later want it, it would be added as a clearly-labeled *remote provider* (OpenAI-compatible
API + secure key storage), with local Ollama staying the default and fallback. Ask and it can be
added then.

## About "HERMES"

This project's **HERMES** is its own built-in team of **11 cybersecurity specialist agents** that
run over your local Ollama model, inside CYBERIANT's approval/allowlist safety. It is **not** the
NousResearch *hermes-agent* framework (a different, much heavier project). The browser chat routes
to these agents (via the agent selector or "ask the pentest agent to …"). This was a deliberate
choice to keep your working, tested agent layer rather than bolt on a heavy external framework.

## Useful commands (from the server window or another terminal)

| Want | Command |
|---|---|
| Start the browser server | `START.bat` (or `cyberiant.cmd serve`) |
| Health check | `cyberiant.cmd health` |
| Learning status / controls | `cyberiant.cmd learn status | pause | resume | bugbounty` |
| Research latest CVEs now | `cyberiant.cmd research now` |
| Bug-bounty library | `cyberiant.cmd knowledge harvest bug-bounty-writeups --max 25` |
| Remote access | `cyberiant.cmd remote on | status | off` |
