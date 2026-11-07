@echo off
rem Starts JARVIS from its private environment. Arguments are passed through:
rem   jarvis.cmd            voice + text + HUD
rem   jarvis.cmd chat       text only
rem   jarvis.cmd selftest   capability check
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo JARVIS is not installed yet. Run:  powershell -ExecutionPolicy Bypass -File install.ps1
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m jarvis %*
if errorlevel 1 pause
