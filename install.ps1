<#
  CYBERIANT - one-line Windows installer
  ---------------------------------------
  Run from PowerShell OR cmd:

    powershell -ExecutionPolicy Bypass -c "irm https://raw.githubusercontent.com/kozandilencisi/cyberiant/main/install.ps1 | iex"

  It downloads the latest release, unpacks it to %LOCALAPPDATA%\CYBERIANT, and
  runs first-run setup (which downloads the AI model + embedding backend).

  Override defaults with env vars before running:
    $env:CYBERIANT_REPO = "kozandilencisi/cyberiant"   # the GitHub repo to pull from
    $env:CYBERIANT_DIR  = "C:\CYBERIANT"       # where to install
#>
$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

# --- GitHub "owner/repo" this installer pulls from -------------------------
$Repo = if ($env:CYBERIANT_REPO) { $env:CYBERIANT_REPO } else { 'kozandilencisi/cyberiant' }
$Dest = if ($env:CYBERIANT_DIR)  { $env:CYBERIANT_DIR }  else { Join-Path $env:LOCALAPPDATA 'CYBERIANT' }

function Say($m, $c = 'White') { Write-Host $m -ForegroundColor $c }

Say ""
Say "===========================================================" Cyan
Say "  CYBERIANT installer" Cyan
Say "===========================================================" Cyan
Say "  source : github.com/$Repo"
Say "  target : $Dest"
Say ""
Say "  NOTE: antivirus/SmartScreen may flag CYBERIANT (uncensored model + security" Yellow
Say "  content) as a hacktool - this is a FALSE POSITIVE. If blocked, choose" Yellow
Say "  'More info -> Run anyway' or allow it in Windows Security. Trust the source." Yellow
Say ""

if ($Repo -like 'OWNER/*') {
  Say "[!] This installer still points at the placeholder 'OWNER/cyberiant'." Yellow
  Say "    Set `$env:CYBERIANT_REPO to your real repo, or edit install.ps1." Yellow
  throw "repo not configured"
}

# 1. locate the latest release's Setup archive -------------------------------
Say "-> finding the latest release..."
$rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" `
       -Headers @{ 'User-Agent' = 'cyberiant-installer'; 'Accept' = 'application/vnd.github+json' }
$asset = $rel.assets | Where-Object { $_.name -like 'CYBERIANT-Setup*.tar.xz' } | Select-Object -First 1
if (-not $asset) { throw "No 'CYBERIANT-Setup*.tar.xz' asset found in the latest release of $Repo" }

$tmp = Join-Path $env:TEMP $asset.name
Say ("-> downloading {0} ({1} MB)..." -f $asset.name, [math]::Round($asset.size / 1MB))
Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $tmp -UseBasicParsing

# 2. extract (Windows' built-in tar unpacks .tar.xz on Win10 1803+ / 11) ------
if (-not (Get-Command tar -ErrorAction SilentlyContinue)) {
  throw "Need Windows' built-in 'tar' (Windows 10 1803+ or 11) to unpack $($asset.name). Update Windows, or extract it manually with a tool like 7-Zip."
}
Say "-> extracting to $Dest ..."
New-Item -ItemType Directory -Force -Path $Dest | Out-Null
tar -xf "$tmp" -C "$Dest"
if ($LASTEXITCODE -ne 0) { throw "extraction failed (tar exit code $LASTEXITCODE)" }
Remove-Item $tmp -ErrorAction SilentlyContinue

# the archive contains a top-level CYBERIANT\ folder
$root = Join-Path $Dest 'CYBERIANT'
if (-not (Test-Path (Join-Path $root 'Start CYBERIANT.bat'))) { $root = $Dest }

# 3. optional Start-Menu + Desktop shortcuts ---------------------------------
try {
  $ws = New-Object -ComObject WScript.Shell
  $lnk = $ws.CreateShortcut((Join-Path ([Environment]::GetFolderPath('Desktop')) 'CYBERIANT.lnk'))
  $lnk.TargetPath = Join-Path $root 'Start CYBERIANT.bat'
  $lnk.WorkingDirectory = $root
  $lnk.IconLocation = Join-Path $root 'python\python.exe'
  $lnk.Save()
  Say "-> created a Desktop shortcut"
} catch { }

# 4. first-run setup (downloads model + embedding backend) -------------------
Say ""
Say "-> running first-run setup (downloads the AI model, ~4.4 GB)..." Cyan
Say "   You can also add the smaller 'mini' model when prompted." DarkGray
& (Join-Path $root 'Install CYBERIANT.bat')

Say ""
Say "===========================================================" Green
Say "  CYBERIANT is installed." Green
Say "  Start it any time:  `"$root\Start CYBERIANT.bat`"" Green
Say "  (or use the Desktop shortcut)" Green
Say "===========================================================" Green
