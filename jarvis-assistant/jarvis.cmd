@echo off
rem ============================================================================
rem  JARVIS launcher.
rem
rem  Double-click this file (or the Desktop "JARVIS" shortcut) with NO arguments:
rem    -> activates the 24/7 self-education service in the background,
rem    -> then opens the JARVIS terminal (voice + text + the HERMES agents).
rem
rem  Or pass a sub-command to run it directly:
rem    jarvis.cmd chat                 text only, no microphone
rem    jarvis.cmd launch --no-voice    one-click start, text only
rem    jarvis.cmd learn status         check the learning service
rem    jarvis.cmd learn bugbounty      show the bug-bounty knowledge
rem    jarvis.cmd selftest             non-destructive capability check
rem ============================================================================
setlocal
cd /d "%~dp0"
title JARVIS
if not exist ".venv\Scripts\python.exe" (
  echo JARVIS is not installed yet. Run this once in PowerShell, from this folder:
  echo     powershell -ExecutionPolicy Bypass -File install.ps1
  echo.
  pause
  exit /b 1
)
if "%~1"=="" (
  rem No arguments: the full one-click start (learning + terminal).
  ".venv\Scripts\python.exe" -m jarvis launch
) else (
  ".venv\Scripts\python.exe" -m jarvis %*
)
if errorlevel 1 pause
