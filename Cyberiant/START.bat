@echo off
rem ============================================================================
rem  START.bat - run Cyberiant as a browser app.
rem
rem  Starts the server in THIS window (which becomes the live log console),
rem  auto-activates 24/7 learning, and opens your browser to the chat.
rem  Keep this window open while you use it. Press Ctrl+C to stop.
rem
rem  Options pass through, e.g.:
rem    START.bat --port 7990      use a specific port
rem    START.bat --no-open        do not auto-open the browser
rem ============================================================================
setlocal
cd /d "%~dp0"
title Cyberiant
if not exist ".venv\Scripts\python.exe" (
  echo Not installed yet. Run this once in PowerShell, from this folder:
  echo     powershell -ExecutionPolicy Bypass -File install.ps1
  echo.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m cyberiant serve %*
rem serve blocks until Ctrl+C; if it exits with an error, keep the window open to read it.
if errorlevel 1 pause
