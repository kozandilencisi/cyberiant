@echo off
rem ============================================================================
rem  STOP_JARVIS.bat - stop JARVIS's background services.
rem
rem  The JARVIS server runs in its own window (opened by START_JARVIS.bat): to
rem  stop that, press Ctrl+C in it or close the window. This script stops the
rem  separate 24/7 self-education service that runs in the background.
rem ============================================================================
setlocal
cd /d "%~dp0"
title Stop JARVIS
if not exist ".venv\Scripts\python.exe" (
  echo JARVIS is not installed here.
  pause
  exit /b 1
)
echo Stopping the 24/7 self-education service...
".venv\Scripts\python.exe" -m jarvis learn stop
echo.
echo If a JARVIS server window is still open, press Ctrl+C in it (or close it)
echo to stop the web server.
echo.
pause
