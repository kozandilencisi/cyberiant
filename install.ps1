<#
  CYBERIANT - one-line Windows installer
  ---------------------------------------
  In a POWERSHELL window (prompt starts with 'PS'):

    irm https://raw.githubusercontent.com/kozandilencisi/cyberiant/main/install.ps1 | iex

  In COMMAND PROMPT / cmd (prompt starts with 'C:\'):

    powershell -NoProfile -ExecutionPolicy Bypass -c "irm https://raw.githubusercontent.com/kozandilencisi/cyberiant/main/install.ps1 | iex"

  Do NOT paste the 'powershell ...' form INTO a PowerShell window - that launches a
  second powershell.exe, which some antivirus blocks with "Access is denied". Use the
  short 'irm ... | iex' form when you are already in PowerShell.

  It downloads a PINNED release, verifies the archive's SHA-256 before unpacking
  it to %LOCALAPPDATA%\CYBERIANT, then runs first-run setup (which downloads the
  AI model + embedding backend; the model itself is hash-verified too).

  Antivirus note: CYBERIANT is an uncensored security tool, so Defender/SmartScreen
  may flag it (a FALSE POSITIVE). If a file is blocked, re-run in an ADMIN PowerShell
  (it auto-adds a Defender exclusion), or install manually from the Releases page.

  Override defaults with env vars before running:
    $env:CYBERIANT_REPO        = "kozandilencisi/cyberiant"  # repo to pull from
    $env:CYBERIANT_TAG         = "v1.0.2"  # release tag (opts out of the pinned hash check)
    $env:CYBERIANT_DIR         = "C:\CYBERIANT"              # where to install
    $env:CYBERIANT_NO_FIRSTRUN = "1"   # unpack only; skip the AI-model download
    $env:CYBERIANT_NO_SHORTCUT = "1"   # don't create a Desktop shortcut
#>
$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

# --- GitHub "owner/repo" this installer pulls from -------------------------
$Repo = if ($env:CYBERIANT_REPO) { $env:CYBERIANT_REPO } else { 'kozandilencisi/cyberiant' }
$Dest = if ($env:CYBERIANT_DIR)  { $env:CYBERIANT_DIR }  else { Join-Path $env:LOCALAPPDATA 'CYBERIANT' }
$SkipFirstRun = [bool]$env:CYBERIANT_NO_FIRSTRUN
$NoShortcut   = [bool]$env:CYBERIANT_NO_SHORTCUT

# --- supply-chain pinning ---------------------------------------------------
# This installer is PINNED to one release: with the default repo and tag it
# fetches that exact release and verifies the archive's SHA-256 before trusting
# it, so a tampered or swapped asset is refused rather than extracted+run.
# Overriding the repo OR the tag opts out of the hash check (the hash is specific
# to this build); an override of the tag alone still fetches by tag.
$Tag = if ($env:CYBERIANT_TAG) { $env:CYBERIANT_TAG } else { 'v1.0.2' }
$Pinned = (-not $env:CYBERIANT_REPO) -and (-not $env:CYBERIANT_TAG)
$ExpectedSha256 = 'b5da5802478d603965f01bd6955508f64345f2a177f0ff2da70d0bc7cd41c284'   # SHA-256 of CYBERIANT-Setup-v1.0.2.tar.xz

function Say($m, $c = 'White') { Write-Host $m -ForegroundColor $c }

function Test-Admin {
  try {
    return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
  } catch { return $false }
}

# Tell Windows Defender to leave a path alone (needs admin; silently ignored if
# Defender is absent / a 3rd-party AV is in charge). Stops a false-positive
# quarantine from breaking the download or extract with "Access is denied".
function Add-AvExclusion($path) {
  if (-not $path) { return }
  try { Add-MpPreference -ExclusionPath $path -ErrorAction Stop; Say "   Defender exclusion added: $path" DarkGray } catch { }
}

$IsAdmin = Test-Admin

Say ""
Say "===========================================================" Cyan
Say "  CYBERIANT installer" Cyan
Say "===========================================================" Cyan
Say "  source : github.com/$Repo"
Say "  target : $Dest"
Say ""
Say "  NOTE: antivirus/SmartScreen may flag CYBERIANT (uncensored model + security" Yellow
Say "  content) as a hacktool - this is a FALSE POSITIVE. If you get 'Access is" Yellow
Say "  denied', re-run this SAME command in an ADMIN PowerShell (it auto-allows it)." Yellow
Say ""

if ($Repo -like 'OWNER/*') {
  Say "[!] This installer still points at the placeholder 'OWNER/cyberiant'." Yellow
  Say "    Set `$env:CYBERIANT_REPO to your real repo, or edit install.ps1." Yellow
  throw "repo not configured"
}

# If we're elevated, pre-authorize ONLY the install folder with Defender so a
# false-positive quarantine can't break the extract with "Access denied". We do
# NOT exclude all of %TEMP% (a malware-favoured drop location) — the single
# downloaded archive gets its own narrow, per-file exclusion below instead.
if ($IsAdmin) {
  Say "-> administrator: adding a Defender exclusion for the install folder (false-positive guard)..." DarkGray
  Add-AvExclusion $Dest
}

try {
  # 1. locate the release's Setup archive ------------------------------------
  $ghHdr = @{ 'User-Agent' = 'cyberiant-installer'; 'Accept' = 'application/vnd.github+json' }
  if ($Pinned -or $env:CYBERIANT_TAG) {
    Say "-> finding release $Tag of $Repo..."
    $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/tags/$Tag" -Headers $ghHdr
  } else {
    Say "-> finding the latest release of $Repo..."
    $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $ghHdr
  }
  $asset = $rel.assets | Where-Object { $_.name -like 'CYBERIANT-Setup*.tar.xz' } | Select-Object -First 1
  if (-not $asset) { throw "No 'CYBERIANT-Setup*.tar.xz' asset found in release $($rel.tag_name) of $Repo" }

  $tmp = Join-Path $env:TEMP $asset.name
  if ($IsAdmin) { Add-AvExclusion $tmp }
  Say ("-> downloading {0} ({1} MB)..." -f $asset.name, [math]::Round($asset.size / 1MB))
  Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $tmp -UseBasicParsing

  # 1b. verify the archive's SHA-256 BEFORE extracting (pinned installs only) -
  # On the default (pinned) path we know exactly which bytes to expect, so we
  # refuse to unpack+run anything else — a swapped/tampered release asset, a
  # truncated download, or a MITM'd transfer all fail closed here.
  if ($Pinned -and $ExpectedSha256 -and $ExpectedSha256 -notmatch '__') {
    Say "-> verifying download integrity (SHA-256)..."
    $got = (Get-FileHash -Algorithm SHA256 -Path $tmp).Hash.ToUpperInvariant()
    $want = $ExpectedSha256.ToUpperInvariant()
    if ($got -ne $want) {
      Remove-Item $tmp -ErrorAction SilentlyContinue
      throw "SHA-256 mismatch for $($asset.name): expected $want but got $got. Refusing to extract a possibly-tampered archive. (If you deliberately want a different build, set `$env:CYBERIANT_TAG to its tag to skip this pinned check.)"
    }
    Say "   [ok] integrity verified: $got" DarkGray
  } elseif ($Pinned) {
    Say "   [!] no pinned SHA-256 embedded - skipping integrity check." Yellow
  }

  # 2. extract (Windows' built-in tar unpacks .tar.xz on Win10 1803+ / 11) ----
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

  # 3. optional Start-Menu + Desktop shortcuts -------------------------------
  if (-not $NoShortcut) {
    try {
      $ws = New-Object -ComObject WScript.Shell
      $lnk = $ws.CreateShortcut((Join-Path ([Environment]::GetFolderPath('Desktop')) 'CYBERIANT.lnk'))
      $lnk.TargetPath = Join-Path $root 'Start CYBERIANT.bat'
      $lnk.WorkingDirectory = $root
      $lnk.IconLocation = Join-Path $root 'python\python.exe'
      $lnk.Save()
      Say "-> created a Desktop shortcut"
    } catch { }
  }

  # 4. first-run setup (downloads model + embedding backend) -----------------
  if ($SkipFirstRun) {
    Say ""
    Say "-> skipping first-run setup (CYBERIANT_NO_FIRSTRUN set)." DarkGray
    Say "   Finish later by running:  `"$root\Install CYBERIANT.bat`"" DarkGray
  } else {
    Say ""
    Say "-> downloading the AI model (~4.4 GB) + embedding backend..." Cyan
    Say "   This is the long step - leave it running; progress is shown below." DarkGray
    # Run setup directly (non-interactive) so the ONE command installs everything -
    # no prompt, no 'pause'. (Manual users can still double-click Install CYBERIANT.bat,
    # which runs the interactive setup with the optional 'mini' model.)
    $env:CYBERIANT_ROOT = $root
    $env:CYBERIANT_HOME = Join-Path $root 'brain'
    & (Join-Path $root 'python\python.exe') -m cyberiant setup --yes
    if ($LASTEXITCODE -ne 0) {
      Say "[!] Model setup hit a problem - re-run `"$root\Install CYBERIANT.bat`" to finish it." Yellow
    }
  }

  Say ""
  Say "===========================================================" Green
  Say "  CYBERIANT is installed." Green
  Say "  Start it any time:  `"$root\Start CYBERIANT.bat`"" Green
  Say "  (or use the Desktop shortcut)" Green
  Say "===========================================================" Green
}
catch {
  $msg = "$($_.Exception.Message)"
  Say ""
  Say "===========================================================" Red
  Say "  Install failed." Red
  Say "  $msg" Red
  Say "===========================================================" Red
  if ($msg -match 'denied|virus|threat|quarantin|Operation did not complete|could not find|cannot find|being used by another process|0x800') {
    Say ""
    Say "  This looks like ANTIVIRUS blocking CYBERIANT - a FALSE POSITIVE for an" Yellow
    Say "  uncensored security tool (flagged the same way as Mimikatz/Metasploit)." Yellow
    Say "  To fix it:" Yellow
    Say ""
    if (-not $IsAdmin) {
      Say "   1) Close this window." Yellow
      Say "   2) Open PowerShell as ADMINISTRATOR" Yellow
      Say "      (Start -> type 'powershell' -> right-click -> Run as administrator)." Yellow
      Say "   3) Paste the SAME install command again. Run as admin it will" Yellow
      Say "      auto-add a Defender exclusion and install cleanly." Yellow
    } else {
      Say "   Add the install folder under Windows Security -> Virus & threat protection" Yellow
      Say "   -> Manage settings -> Exclusions, then re-run this command:" Yellow
      Say "      $Dest" Yellow
    }
    Say ""
    Say "  (Alternative: turn Real-time protection off briefly, install, turn it back on.)" DarkGray
  }
  exit 1
}
