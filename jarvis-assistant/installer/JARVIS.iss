; Inno Setup script for JARVIS - the local cybersecurity AI workstation.
; Compile on Windows with Inno Setup 6:  iscc installer\JARVIS.iss
; Produces: installer\Output\JARVIS_Setup.exe
;
; Per-user install (no administrator rights required). User data lives in
; %USERPROFILE%\.jarvis and is deliberately NOT installed or removed here, so
; memory, the knowledge base and trained models survive upgrades and uninstalls.

#define AppName "JARVIS Cybersecurity AI"
#define AppShortName "JARVIS"
#define AppPublisher "JARVIS Project"
#define AppExeName "JARVIS.exe"
; Read the version from the VERSION file at the repo root.
#define AppVersion Trim(FileRead(FileOpen("..\VERSION")))

[Setup]
; A stable, random AppId keeps upgrades recognised. Do not change it between releases.
AppId={{B9F4E2A1-7C3D-4E8F-9A6B-2D5C1F0E7A34}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
AppContact=
VersionInfoVersion={#AppVersion}
WizardStyle=modern
DefaultDirName={autopf}\JARVIS_CYBERSECURITY
DefaultGroupName={#AppShortName}
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\{#AppExeName}
UninstallDisplayName={#AppName}
OutputDir=Output
OutputBaseFilename=JARVIS_Setup
Compression=lzma2/max
SolidCompression=yes
; No administrator rights: install per-user into the user's Program Files.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=..\packaging\JARVIS.ico
LicenseFile=..\LICENSE

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &Desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "startlearning"; Description: "Activate the 24/7 self-education service after install"; GroupDescription: "Options:"

[Files]
; The entire PyInstaller onedir output.
Source: "..\dist\JARVIS_CYBERSECURITY\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{group}\{#AppShortName}"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"
Name: "{group}\{#AppShortName} (text only)"; Filename: "{app}\{#AppExeName}"; Parameters: "launch --no-voice"; WorkingDir: "{app}"
Name: "{group}\Uninstall {#AppShortName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppShortName}"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
; Register the background learning service (per-user Task Scheduler job), if chosen.
Filename: "{app}\{#AppExeName}"; Parameters: "learn install"; Flags: runhidden skipifsilent; Tasks: startlearning; StatusMsg: "Registering the 24/7 self-education service..."
; Offer to launch JARVIS at the end.
Filename: "{app}\{#AppExeName}"; Description: "Launch {#AppShortName} now"; Flags: postinstall nowait skipifsilent

[UninstallDelete]
; Remove only app-created caches inside {app}; never touch %USERPROFILE%\.jarvis.
Type: filesandordirs; Name: "{app}\_internal\__pycache__"

[Code]
procedure CurStepChanged(CurStep: TSetupStep);
var
  OllamaPath: String;
begin
  if CurStep = ssPostInstall then
  begin
    { Non-blocking Ollama check: JARVIS needs Ollama for the local model. }
    OllamaPath := ExpandConstant('{localappdata}\Programs\Ollama\ollama.exe');
    if (not FileExists(OllamaPath)) and (not FileExists(ExpandConstant('{pf}\Ollama\ollama.exe'))) then
      MsgBox('JARVIS uses a local AI model through Ollama, which was not detected.' + #13#10 +
             'Install it from https://ollama.com/download, then start JARVIS.' + #13#10#13#10 +
             'Your personal data stays on this PC; JARVIS never sends it to the cloud.',
             mbInformation, MB_OK);
  end;
end;
