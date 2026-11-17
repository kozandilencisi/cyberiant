# Installing JARVIS

Two ways: **(A)** install the packaged app with `JARVIS_Setup.exe`, or **(B)** run from source.
Either way, JARVIS needs **Ollama** for the local model.

## Prerequisites

- Windows 10/11, 64-bit.
- [Ollama](https://ollama.com/download) installed and running (it lives in the system tray).
- ~8 GB free disk (app + model). A GPU (e.g. GTX 1660 Ti) is used automatically if present.

JARVIS keeps all your data in `%USERPROFILE%\.jarvis\` — it survives upgrades and uninstalls.

---

## A. Install the packaged application (recommended)

1. Run **`JARVIS_Setup.exe`**. It installs per-user (no administrator rights), creates a Desktop
   and Start-Menu shortcut, registers the 24/7 self-education service, and checks for Ollama.
2. Double-click the **JARVIS** Desktop shortcut. The learning service activates in the background
   and the JARVIS terminal opens.
3. First run only, pull the model if you haven't: open a terminal and run `ollama pull qwen3.5:4b`
   (the installer/`health` will remind you).
4. Check everything: in JARVIS run `health` — it shows Ollama, model, learning, agents, GPU.

Upgrades: run a newer `JARVIS_Setup.exe` over the top. Your memory, knowledge base and trained
models are untouched.

Uninstall: *Settings → Apps → JARVIS → Uninstall* (or the Start-Menu uninstall shortcut). Your
`%USERPROFILE%\.jarvis` data is kept; delete it manually if you want a clean slate.

---

## B. Build the application yourself (produces the .exe + installer)

From the `jarvis-assistant\` folder, in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\packaging\build.ps1
```

This creates a build environment, compiles **`dist\JARVIS_CYBERSECURITY\JARVIS.exe`**, and — if
[Inno Setup 6](https://jrsoftware.org/isdl.php) is installed — **`installer\Output\JARVIS_Setup.exe`**.

Options:
- `-SkipInstaller` — build only `JARVIS.exe`.
- `-WithVoice` — also bundle the optional voice stack (wake word, speech-to-text, text-to-speech).

The portable app is simply the `dist\JARVIS_CYBERSECURITY\` folder — copy it anywhere and run
`JARVIS.exe`.

---

## C. Run from source (developers)

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1   # venv + deps + models + learning service
.\jarvis.cmd                                             # one-click: learning + terminal
```

See `README.md` for the full command reference.

---

## Note on SmartScreen

The executable is **unsigned**, so Windows SmartScreen may show "Windows protected your PC" on the
first run. Click **More info → Run anyway**. To remove the warning for distribution, code-sign
`JARVIS.exe` and `JARVIS_Setup.exe` with your certificate (`signtool`).
