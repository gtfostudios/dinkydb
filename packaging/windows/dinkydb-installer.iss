; DinkyDB Windows Installer (Inno Setup 6)
; Ships dinky-client.exe (interactive SQL console) and dinky.exe (server/embedded CLI).
; Supports silent unattended install via:
;   DinkyDB-Setup-x64.exe /SILENT /NORESTART

#define MyAppName "DinkyDB"
#ifndef MyAppVersion
  #define MyAppVersion "0.4.2"
#endif
#define MyAppPublisher "GTFO Studios"
#define MyAppURL "https://github.com/gtfostudios/dinkydb"

[Setup]
AppId={{8C3A4E71-9D2B-4E1F-A6C0-3B7D2F5E8A19}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\..\dist\windows
OutputBaseFilename=DinkyDB-Setup-{#MyAppVersion}-x64
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes

[Types]
Name: "full"; Description: "Full installation (dinky-client + dinky CLI/server)"
Name: "client"; Description: "Client only (dinky-client SQL console)"
Name: "custom"; Description: "Custom installation"; Flags: iscustom

[Components]
Name: "client"; Description: "DinkyDB SQL Console Client (dinky-client.exe)"; Types: full client custom; Flags: fixed
Name: "server"; Description: "DinkyDB Engine & Server CLI (dinky.exe)"; Types: full

[Tasks]
Name: "addpath"; Description: "Add DinkyDB bin directory to User PATH"; GroupDescription: "Command-Line Access:"

[Files]
Source: "..\..\target\x86_64-pc-windows-gnu\release\dinky-client.exe"; DestDir: "{app}\bin"; Components: client; Flags: ignoreversion
Source: "..\..\target\x86_64-pc-windows-gnu\release\dinky.exe"; DestDir: "{app}\bin"; Components: server; Flags: ignoreversion
Source: "..\..\config\dinky-client.example.toml"; DestDir: "{app}\config"; Components: client; Flags: ignoreversion
Source: "..\..\config\dinkydb.example.toml"; DestDir: "{app}\config"; Components: server; Flags: ignoreversion

[Registry]
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}\bin"; Tasks: addpath; Check: NeedsAddPath(ExpandConstant('{app}\bin'))

[Icons]
Name: "{group}\DinkyDB SQL Console"; Filename: "{app}\bin\dinky-client.exe"; Components: client
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"

[Code]
function NeedsAddPath(Param: string): boolean;
var
  OrigPath: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + UpperCase(Param) + ';', ';' + UpperCase(OrigPath) + ';') = 0;
end;
