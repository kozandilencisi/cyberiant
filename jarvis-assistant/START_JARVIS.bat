@echo off
rem ============================================================================
rem  START_JARVIS.bat - the one command to run JARVIS as a browser app.
rem
rem  It starts the JARVIS server in THIS window (which becomes the live log
rem  console), auto-activates 24/7 learning, and opens your browser to the chat.
rem  Keep this window open while you use JARVIS. Press Ctrl+C to stop it.
rem
rem  Options are passed through, e.g.:
rem    START_JARVIS.bat --port 7990      use a specific port
rem    START_JARVIS.bat --no-open        do not auto-open the browser
rem ============================================================================
setlocal
cd /d "%~dp0"
title JARVIS Server
if not exist ".venv\Scripts\python.exe" (
  echo JARVIS is not installed yet. Run this once in PowerShell, from this folder:
  echo     powershell -ExecutionPolicy Bypass -File install.ps1
  echo.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m jarvis serve %*
rem serve blocks until Ctrl+C; if it exits with an error, keep the window open to read it.
if errorlevel 1 pause
