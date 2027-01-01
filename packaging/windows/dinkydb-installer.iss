; DinkyDB Windows Installer (Inno Setup 6)
; Ships dinky-client.exe (interactive SQL console) and dinky.exe (server/embedded CLI + dinky-web Studio).
; Supports silent unattended install via:
;   DinkyDB-Setup-x64.exe /SILENT /NORESTART

#define MyAppName "DinkyDB"
#ifndef MyAppVersion
  #define MyAppVersion "0.4.4"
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
Name: "full"; Description: "Full installation (dinky-client + dinky CLI/server + dinky-web Studio)"
Name: "client"; Description: "Client only (dinky-client SQL console)"
Name: "custom"; Description: "Custom installation"; Flags: iscustom

[Components]
Name: "client"; Description: "DinkyDB SQL Console Client (dinky-client.exe)"; Types: full client custom; Flags: fixed
Name: "server"; Description: "DinkyDB Engine, Server CLI & Desktop Web Studio (dinky.exe + dinky-web)"; Types: full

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
Name: "{group}\DinkyDB Studio (Web UI)"; Filename: "{app}\bin\dinky.exe"; Parameters: "web --open"; Components: server
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"

[Code]
procedure CurStepChanged(CurStep: TSetupStep);
var
  BinDir: String;
begin
  if (CurStep = ssPostInstall) and WizardIsComponentSelected('server') then
  begin
    BinDir := ExpandConstant('{app}\bin');
    SaveStringToFile(BinDir + '\dinkydump.cmd',    '@echo off' + #13#10 + '"%~dp0dinky.exe" dump %*' + #13#10, False);
    SaveStringToFile(BinDir + '\dinkyrestore.cmd', '@echo off' + #13#10 + '"%~dp0dinky.exe" restore %*' + #13#10, False);
    SaveStringToFile(BinDir + '\dinkybackup.cmd',  '@echo off' + #13#10 + '"%~dp0dinky.exe" backup %*' + #13#10, False);
    SaveStringToFile(BinDir + '\dinkyexport.cmd',  '@echo off' + #13#10 + '"%~dp0dinky.exe" export %*' + #13#10, False);
    SaveStringToFile(BinDir + '\dinkyadmin.cmd',   '@echo off' + #13#10 + '"%~dp0dinky.exe" admin %*' + #13#10, False);
    SaveStringToFile(BinDir + '\dinkycheck.cmd',   '@echo off' + #13#10 + '"%~dp0dinky.exe" check %*' + #13#10, False);
    SaveStringToFile(BinDir + '\dinkytop.cmd',     '@echo off' + #13#10 + '"%~dp0dinky.exe" top %*' + #13#10, False);
    SaveStringToFile(BinDir + '\dinkybench.cmd',   '@echo off' + #13#10 + '"%~dp0dinky.exe" bench %*' + #13#10, False);
    SaveStringToFile(BinDir + '\dinkydiff.cmd',    '@echo off' + #13#10 + '"%~dp0dinky.exe" diff %*' + #13#10, False);
    SaveStringToFile(BinDir + '\dinkykb.cmd',      '@echo off' + #13#10 + '"%~dp0dinky.exe" kb %*' + #13#10, False);
    SaveStringToFile(BinDir + '\dinkyd.cmd',       '@echo off' + #13#10 + '"%~dp0dinky.exe" serve %*' + #13#10, False);
    SaveStringToFile(BinDir + '\dinky-web.cmd',    '@echo off' + #13#10 + 'if "%~1"=="" (' + #13#10 + '  "%~dp0dinky.exe" web --open' + #13#10 + ') else (' + #13#10 + '  "%~dp0dinky.exe" web %*' + #13#10 + ')' + #13#10, False);
    SaveStringToFile(BinDir + '\dinkysync.cmd',    '@echo off' + #13#10 + '"%~dp0dinky.exe" sync %*' + #13#10, False);
    SaveStringToFile(BinDir + '\dinkypax.cmd',     '@echo off' + #13#10 + '"%~dp0dinky.exe" pax %*' + #13#10, False);
  end;
end;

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
