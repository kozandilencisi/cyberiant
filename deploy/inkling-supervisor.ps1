# ============================================================================
#  Model supervisor: keeps the ACTIVE chat model running and relaunches it if it
#  exits or crashes. Launched at logon by the 'Inkling-CyberAnalyst' scheduled
#  task (via inkling-hidden.vbs, so no window), in the user's interactive session
#  so CUDA/GPU works on the GTX 1660 Ti (WDDM mode).
#
#  Which model runs is read from active-model.txt EACH (re)launch: it holds the
#  path of a start-*.cmd launch script. If the file is missing or invalid we fall
#  back to Inkling, so behaviour is unchanged until a model is selected. Switch
#  models from CYBERIANT with:  cyberiant models use <key>   (writes this file and
#  frees :8080; this loop then relaunches the newly-selected model within ~5s).
#
#  To STOP the model: stop/disable the task, then kill llama-server -- otherwise
#  this loop relaunches it within ~5s (that is the whole point of it).
# ============================================================================
$ptr     = "A:\CyberAnalyst\scripts\active-model.txt"
$default = "A:\CyberAnalyst\scripts\start-inkling.cmd"
$sup = "A:\CyberAnalyst\logs\supervisor.log"
$out = "A:\CyberAnalyst\logs\llama-server.out.log"
$err = "A:\CyberAnalyst\logs\llama-server.err.log"

("[{0}] supervisor started (pid {1})" -f (Get-Date -Format s), $PID) | Add-Content -Path $sup

while ($true) {
  $cmd = $default
  if (Test-Path $ptr) {
    try {
      $sel = (Get-Content $ptr -Raw -ErrorAction Stop).Trim()
      if ($sel -and (Test-Path $sel)) { $cmd = $sel }
    } catch { }
  }
  ("[{0}] launching model via {1}" -f (Get-Date -Format s), $cmd) | Add-Content -Path $sup
  try {
    $p = Start-Process -FilePath "cmd.exe" -ArgumentList '/c', "`"$cmd`"" `
         -NoNewWindow -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
    $p.WaitForExit()
    ("[{0}] model exited (code {1}); restarting in 5s" -f (Get-Date -Format s), $p.ExitCode) | Add-Content -Path $sup
  } catch {
    ("[{0}] launch error: {1}; retrying in 5s" -f (Get-Date -Format s), $_.Exception.Message) | Add-Content -Path $sup
  }
  Start-Sleep -Seconds 5
}
