@echo off
rem ============================================================================
rem  STOP.bat - stop the background services of Ahmet's Cyber Assistant.
rem
rem  The server runs in its own window (opened by START.bat): to stop it, press
rem  Ctrl+C in that window or close it. This script stops the separate 24/7
rem  self-education service that runs in the background.
rem ============================================================================
setlocal
cd /d "%~dp0"
title Stop - Ahmet's Cyber Assistant
if not exist ".venv\Scripts\python.exe" (
  echo Not installed here.
  pause
  exit /b 1
)
echo Stopping the 24/7 self-education service...
".venv\Scripts\python.exe" -m jarvis learn stop
echo.
echo If a server window is still open, press Ctrl+C in it (or close it) to stop the web server.
echo.
pause
