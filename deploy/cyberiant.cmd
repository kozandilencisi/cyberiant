@echo off
REM Global launcher for CYBERIANT. No args -> interactive console; with args -> CLI.
set "CYBERIANT_HOME=A:\CYBERIANT\brain"
set CYBPY="A:\CYBERIANT\app\.venv\Scripts\python.exe"
if "%~1"=="" (
  title CYBERIANT
  %CYBPY% -m cyberiant console
) else (
  %CYBPY% -m cyberiant %*
)
