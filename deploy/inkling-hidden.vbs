' ============================================================================
'  inkling-hidden.vbs  -  zero-window launcher for the Inkling supervisor.
'
'  Task Scheduler runs an INTERACTIVE task (needed so the GTX 1660 Ti / WDDM
'  GPU is usable). An interactive powershell.exe gets a console window BEFORE
'  -WindowStyle Hidden can hide it, and the supervisor then holds that console
'  open for llama-server's whole lifetime -> a PowerShell window sits on screen
'  the entire session. WScript.Shell.Run with window style 0 (SW_HIDE) starts
'  powershell with NO visible window at all; the child cmd/llama-server inherit
'  that hidden console. bWaitOnReturn = True keeps this host alive for as long
'  as the supervisor runs, so the scheduled task stays manageable (Stop-ScheduledTask).
'
'  Launched by the 'Inkling-CyberAnalyst' scheduled task:
'      wscript.exe "A:\CyberAnalyst\scripts\inkling-hidden.vbs"
' ============================================================================
Dim sh
Set sh = CreateObject("WScript.Shell")
sh.Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""A:\CyberAnalyst\scripts\inkling-supervisor.ps1""", 0, True
