<#
  CYBERIANT installer for Windows 10/11.

  Safe to re-run. It only creates:
    * .venv\            (a private Python environment inside this folder)
    * %USERPROFILE%\.cyberiant\  (config, memory database, downloaded voice models)
  It never edits Ollama, Hermes or OpenCode settings, and asks before every download.

  Usage (PowerShell, from this folder):
    powershell -ExecutionPolicy Bypass -File .\install.ps1            # interactive
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Yes       # accept downloads
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -GpuStt    # + CUDA libs for Whisper on the GPU
#>
param(
    [switch]$Yes,
    [switch]$GpuStt,
    [switch]$NoShortcut
)
$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

function Write-Step($text) { Write-Host "`n== $text" -ForegroundColor Cyan }
function Ask($question) {
    if ($Yes) { return $true }
    $answer = Read-Host "$question [Y/n]"
    return ($answer -eq "" -or $answer -match "^(y|yes)$")
}

function Test-PythonVersion($exe, $extraArgs) {
    try {
        $v = & $exe @extraArgs -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
        if ($LASTEXITCODE -eq 0 -and $v -match "^3\.(11|12|13)$") { return $v }
    } catch { }
    return $null
}

Write-Step "Looking for a compatible Python (3.11 - 3.13)"
$python = $null; $pyArgs = @()
if (Get-Command py -ErrorAction SilentlyContinue) {
    foreach ($ver in @("3.12", "3.13", "3.11")) {
        if (Test-PythonVersion "py" @("-$ver")) { $python = "py"; $pyArgs = @("-$ver"); break }
    }
}
if (-not $python -and (Get-Command python -ErrorAction SilentlyContinue)) {
    if (Test-PythonVersion "python" @()) { $python = "python" }
}
$uv = $null
if (-not $python) {
    # Reuse uv if it is already installed (Hermes Agent ships one).
    $candidates = @((Get-Command uv -ErrorAction SilentlyContinue).Source,
                    "$env:LOCALAPPDATA\hermes\bin\uv.exe", "$env:USERPROFILE\.local\bin\uv.exe")
    foreach ($c in $candidates) { if ($c -and (Test-Path $c)) { $uv = $c; break } }
}

if (Test-Path ".venv\Scripts\python.exe") {
    Write-Host "Using existing .venv"
} elseif ($python) {
    Write-Host "Found Python $(& $python @pyArgs --version)"
    & $python @pyArgs -m venv .venv
} elseif ($uv) {
    Write-Host "No suitable Python found; using uv at $uv to create a private Python 3.12 environment."
    & $uv venv --seed --python 3.12 .venv   # --seed: include pip in the environment
    if ($LASTEXITCODE -ne 0) { throw "uv could not create the environment" }
} else {
    Write-Host "Python 3.11-3.13 was not found." -ForegroundColor Yellow
    if ((Get-Command winget -ErrorAction SilentlyContinue) -and (Ask "Install Python 3.12 with winget (per-user)?")) {
        winget install --id Python.Python.3.12 --scope user --accept-package-agreements --accept-source-agreements
        Write-Host "Python installed. Close this window, open a new PowerShell and run install.ps1 again."
        exit 0
    }
    throw "Install Python 3.12 from https://www.python.org/downloads/ (tick 'Add to PATH') and re-run."
}

$venvPy = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"

Write-Step "Installing Python packages into .venv"
& $venvPy -m pip install --upgrade pip --quiet
& $venvPy -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }
if ($GpuStt) {
    Write-Host "Installing CUDA 12 + cuDNN 9 runtime libraries for Whisper on the GPU (~1 GB)..."
    & $venvPy -m pip install "nvidia-cublas-cu12" "nvidia-cudnn-cu12==9.*"
}

Write-Step "Checking this computer (read-only)"
& $venvPy -m cyberiant doctor

Write-Step "Models (asks before each download)"
if ($Yes) { & $venvPy -m cyberiant setup --yes } else { & $venvPy -m cyberiant setup }

Write-Step "24/7 self-education service"
Write-Host "Registering the background learning service (refreshes threat intel, CVEs and the"
Write-Host "knowledge base while you work; runs headless, no microphone). Remove anytime with"
Write-Host "'.\cyberiant.cmd learn uninstall'."
& $venvPy -m cyberiant learn install

if (-not $NoShortcut -and (Ask "Create a Desktop shortcut to start the assistant?")) {
    $desktop = [Environment]::GetFolderPath("Desktop")
    $shell = New-Object -ComObject WScript.Shell
    $lnk = $shell.CreateShortcut((Join-Path $desktop "Cyberiant.lnk"))
    $lnk.TargetPath = Join-Path $PSScriptRoot "START.bat"
    $lnk.WorkingDirectory = $PSScriptRoot
    $lnk.Description = "Start Cyberiant (browser app)"
    $lnk.IconLocation = "$env:SystemRoot\System32\cmd.exe,0"
    $lnk.Save()
    Write-Host "Desktop shortcut created - double-click it to start the browser app."
}

Write-Step "Done"
Write-Host "Start the browser app:  double-click START.bat (or the Desktop shortcut)"
Write-Host "                        -> it opens your browser to the chat and prints the local URL"
Write-Host "Health check:           .\cyberiant.cmd health"
Write-Host "Learning status:        .\cyberiant.cmd learn status"
Write-Host "Bug-bounty library:     .\cyberiant.cmd knowledge harvest bug-bounty-writeups --max 25"
Write-Host "Remote access (phone):  .\cyberiant.cmd remote on    (see docs/BROWSER.md)"
