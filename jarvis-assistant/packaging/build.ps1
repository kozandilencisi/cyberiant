<#
  JARVIS production build - one command, run on Windows from the jarvis-assistant\ folder:

      powershell -ExecutionPolicy Bypass -File .\packaging\build.ps1

  It:
    1. creates a private build environment (.venv-build),
    2. installs JARVIS + its build tools (PyInstaller, Pillow, fpdf2),
    3. regenerates the branding icon,
    4. compiles JARVIS.exe (onedir) -> dist\JARVIS_CYBERSECURITY\JARVIS.exe,
    5. compiles the installer -> installer\Output\JARVIS_Setup.exe (if Inno Setup is installed).

  It does NOT bundle Ollama or AI models (those stay local, installed once). Nothing here
  needs administrator rights. User data in %USERPROFILE%\.jarvis is never touched.
#>
param(
    [switch]$SkipInstaller,   # build only JARVIS.exe
    [switch]$WithVoice        # also bundle the optional voice stack (larger, needs the voice extras)
)
$ErrorActionPreference = "Stop"
Set-Location -LiteralPath (Join-Path $PSScriptRoot "..")
$root = (Get-Location).Path
function Step($t) { Write-Host "`n== $t" -ForegroundColor Cyan }

Step "Locating Python 3.11-3.13"
$python = $null; $pyArgs = @()
if (Get-Command py -ErrorAction SilentlyContinue) {
    foreach ($v in @("3.12","3.13","3.11")) {
        & py "-$v" -c "import sys" 2>$null
        if ($LASTEXITCODE -eq 0) { $python = "py"; $pyArgs = @("-$v"); break }
    }
}
if (-not $python -and (Get-Command python -ErrorAction SilentlyContinue)) { $python = "python" }
if (-not $python) { throw "Python 3.11-3.13 not found. Install it from https://www.python.org/downloads/ (tick 'Add to PATH')." }

Step "Creating build environment (.venv-build)"
if (-not (Test-Path ".venv-build\Scripts\python.exe")) { & $python @pyArgs -m venv .venv-build }
$venvPy = Join-Path $root ".venv-build\Scripts\python.exe"
& $venvPy -m pip install --upgrade pip --quiet

Step "Installing JARVIS + build tools"
& $venvPy -m pip install -r requirements.txt
& $venvPy -m pip install "pyinstaller>=6.0" "pillow>=10" "fpdf2>=2.7"
if ($WithVoice) {
    Write-Host "Including the optional voice stack..."
    & $venvPy -m pip install "numpy>=1.26" "sounddevice>=0.4.7" "onnxruntime>=1.18" "faster-whisper>=1.1" "kokoro-onnx>=0.4"
}

Step "Generating branding (JARVIS.ico)"
& $venvPy packaging\make_branding.py

Step "Compiling JARVIS.exe (PyInstaller, onedir)"
& $venvPy -m PyInstaller packaging\jarvis.spec --noconfirm --clean
$exe = Join-Path $root "dist\JARVIS_CYBERSECURITY\JARVIS.exe"
if (-not (Test-Path $exe)) { throw "Build failed: $exe was not produced." }
Write-Host "Built: $exe" -ForegroundColor Green

Step "Smoke-testing the executable"
& $exe --help | Out-Null
if ($LASTEXITCODE -ne 0) { throw "JARVIS.exe failed its --help smoke test." }
Write-Host "JARVIS.exe responds to --help." -ForegroundColor Green

if (-not $SkipInstaller) {
    Step "Compiling the installer (Inno Setup)"
    $iscc = $null
    foreach ($c in @("${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
                     "${env:ProgramFiles}\Inno Setup 6\ISCC.exe")) {
        if (Test-Path $c) { $iscc = $c; break }
    }
    if (-not $iscc -and (Get-Command iscc -ErrorAction SilentlyContinue)) { $iscc = "iscc" }
    if ($iscc) {
        & $iscc "installer\JARVIS.iss"
        $setup = Join-Path $root "installer\Output\JARVIS_Setup.exe"
        if (Test-Path $setup) { Write-Host "Built: $setup" -ForegroundColor Green }
        else { Write-Host "Inno Setup ran but JARVIS_Setup.exe was not found." -ForegroundColor Yellow }
    } else {
        Write-Host "Inno Setup 6 not found - skipping installer." -ForegroundColor Yellow
        Write-Host "Install it from https://jrsoftware.org/isdl.php, then re-run, or ship the"
        Write-Host "dist\JARVIS_CYBERSECURITY\ folder as a portable app."
    }
}

Step "Done"
Write-Host "Executable : dist\JARVIS_CYBERSECURITY\JARVIS.exe"
if (-not $SkipInstaller) { Write-Host "Installer  : installer\Output\JARVIS_Setup.exe (if Inno Setup was present)" }
Write-Host "`nNOTE: the executable is unsigned. Windows SmartScreen may warn on first run"
Write-Host "('More info' -> 'Run anyway'). Code-sign it with your certificate to remove the warning."
