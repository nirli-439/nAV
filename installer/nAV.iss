; nAV installer - built by scripts\build_release.ps1 (Inno Setup 6)
#ifndef AppVersion
  #define AppVersion "0.6.2"
#endif
#ifndef Stage
  #define Stage "..\dist\stage"
#endif

[Setup]
AppId=nAV
AppName=nAV
AppVersion={#AppVersion}
AppVerName=nAV {#AppVersion}
AppPublisher=nir-hl
AppPublisherURL=https://github.com/nirli-439/nAV
AppSupportURL=https://github.com/nirli-439/nAV/issues
; fixed path: install.ps1, the agent and the driver all expect C:\Program Files\nAV
DefaultDirName={autopf}\nAV
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputBaseFilename=nAV-Setup-{#AppVersion}
SetupIconFile=..\gui\nav.ico
UninstallDisplayIcon={app}\gui\nav.ico
UninstallDisplayName=nAV
LicenseFile=..\LICENSE
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
CloseApplications=no

[Tasks]
Name: desktopicon; Description: "Create a desktop shortcut"

[Files]
Source: "{#Stage}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "{#Stage}\install.ps1"; Flags: dontcopy

[Icons]
Name: "{autoprograms}\nAV"; Filename: "{app}\python\nAV.exe"; Parameters: "-I ""{app}\agent\app.py"""; WorkingDir: "{app}"; IconFilename: "{app}\gui\nav.ico"; Comment: "nAV - Personal Antivirus"
Name: "{autodesktop}\nAV"; Filename: "{app}\python\nAV.exe"; Parameters: "-I ""{app}\agent\app.py"""; WorkingDir: "{app}"; IconFilename: "{app}\gui\nav.ico"; Comment: "nAV - Personal Antivirus"; Tasks: desktopicon

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\install.ps1"" -FromSetup"; StatusMsg: "Setting up real-time protection and the VPN module (WireGuard)..."; Flags: runhidden waituntilterminated
Filename: "{app}\python\nAV.exe"; Parameters: "-I ""{app}\agent\app.py"""; WorkingDir: "{app}"; Description: "Open nAV"; Flags: postinstall nowait skipifsilent runasoriginaluser

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\install.ps1"" -Uninstall -FromSetup"; Flags: runhidden waituntilterminated; RunOnceId: "StopAgent"

[UninstallDelete]
; __pycache__ and anything else created at runtime. Data in C:\ProgramData\nAV is kept.
Type: filesandordirs; Name: "{app}"

[Code]
// Stop a running agent (old script install or older setup) so its files can be replaced.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  rc: Integer;
begin
  Result := '';
  ExtractTemporaryFile('install.ps1');
  Exec('powershell.exe', '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{tmp}\install.ps1') + '" -Uninstall -FromSetup',
       '', SW_HIDE, ewWaitUntilTerminated, rc);
end;
