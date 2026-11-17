@echo off
rem ============================================================================
rem  Ahmet's Cyber Assistant - command wrapper (runs from the private .venv).
rem
rem  Double-click with NO arguments  -> starts the browser server (same as START.bat).
rem  Or pass a sub-command directly:
rem    jarvis.cmd health              check Ollama / model / learning / agents
rem    jarvis.cmd chat                a text terminal (developer/debug)
rem    jarvis.cmd learn status        the 24/7 self-education service
rem    jarvis.cmd knowledge harvest bug-bounty-writeups --max 25
rem ============================================================================
setlocal
cd /d "%~dp0"
title Ahmet's Cyber Assistant
if not exist ".venv\Scripts\python.exe" (
  echo Not installed yet. Run:  powershell -ExecutionPolicy Bypass -File install.ps1
  pause
  exit /b 1
)
if "%~1"=="" (
  ".venv\Scripts\python.exe" -m jarvis serve
) else (
  ".venv\Scripts\python.exe" -m jarvis %*
)
if errorlevel 1 pause
