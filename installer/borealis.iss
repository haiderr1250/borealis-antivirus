; Built by scripts\release.ps1, which passes AppVer.
; Passing TestRoot makes a sandboxed build: everything stays in that folder,
; with no registry entry, no admin rights and no real shortcuts.
#ifndef AppVer
  #error Run scripts\release.ps1 instead of compiling this file directly
#endif
#define AppName "Borealis Anti Virus"

#ifdef TestRoot
  #define DesktopDir TestRoot + "\desktop"
  #define MenuDir TestRoot + "\startmenu"
#else
  #define DesktopDir "{autodesktop}"
  #define MenuDir "{autoprograms}"
#endif

[Setup]
#ifdef TestRoot
AppId=BorealisAntiVirusSandboxTest
DefaultDirName={#TestRoot}\app
PrivilegesRequired=lowest
CreateUninstallRegKey=no
OutputDir={#TestRoot}
OutputBaseFilename=setup-test
#else
; Never change this id: it is how a new version finds and updates the old one.
AppId={{7D0C3B52-5C0E-4B7B-9C53-1E0B6A4F2D91}
DefaultDirName={autopf}\{#AppName}
PrivilegesRequired=admin
OutputDir=..\dist
OutputBaseFilename=setup
#endif
AppName={#AppName}
AppVersion={#AppVer}
AppVerName={#AppName} {#AppVer}
VersionInfoVersion={#AppVer}
DisableProgramGroupPage=yes
DisableDirPage=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
AppMutex=Global\BorealisAntiVirusRunning
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\assets\borealis.ico
WizardImageFile=..\assets\wizard-large.bmp
WizardSmallImageFile=..\assets\wizard-small.bmp
UninstallDisplayName={#AppName}
UninstallDisplayIcon={app}\borealis.ico

[Tasks]
Name: "shortcut"; Description: "Shortcut on the desktop"; GroupDescription: "Do you want a desktop shortcut?"; Flags: exclusive
Name: "noshortcut"; Description: "No shortcut"; GroupDescription: "Do you want a desktop shortcut?"; Flags: exclusive unchecked
#ifndef TestRoot
Name: "explorer"; Description: "Add ""Scan with {#AppName}"" to the right-click menu"; GroupDescription: "Windows Explorer:"
#endif

[Files]
Source: "..\dist\Borealis.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\borealis-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\borealis.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\THIRD-PARTY-NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion

[InstallDelete]
; Older versions used lower case; this gives the program its new name.
Type: files; Name: "{app}\borealis.exe"
; Choosing "No shortcut" during an update removes the earlier one.
Type: files; Name: "{#DesktopDir}\{#AppName}.lnk"; Tasks: noshortcut

[Icons]
Name: "{#MenuDir}\{#AppName}"; Filename: "{app}\Borealis.exe"; IconFilename: "{app}\borealis.ico"
Name: "{#DesktopDir}\{#AppName}"; Filename: "{app}\Borealis.exe"; IconFilename: "{app}\borealis.ico"; Tasks: shortcut

#ifndef TestRoot
[Registry]
Root: HKLM; Subkey: "Software\Classes\*\shell\BorealisAntiVirus"; Flags: deletekey; Tasks: not explorer
Root: HKLM; Subkey: "Software\Classes\Directory\shell\BorealisAntiVirus"; Flags: deletekey; Tasks: not explorer
Root: HKLM; Subkey: "Software\Classes\*\shell\BorealisAntiVirus"; ValueType: string; ValueData: "Scan with {#AppName}"; Flags: uninsdeletekey; Tasks: explorer
Root: HKLM; Subkey: "Software\Classes\*\shell\BorealisAntiVirus"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\borealis.ico"; Tasks: explorer
Root: HKLM; Subkey: "Software\Classes\*\shell\BorealisAntiVirus\command"; ValueType: string; ValueData: """{app}\Borealis.exe"" --scan ""%1"""; Tasks: explorer
Root: HKLM; Subkey: "Software\Classes\Directory\shell\BorealisAntiVirus"; ValueType: string; ValueData: "Scan with {#AppName}"; Flags: uninsdeletekey; Tasks: explorer
Root: HKLM; Subkey: "Software\Classes\Directory\shell\BorealisAntiVirus"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\borealis.ico"; Tasks: explorer
Root: HKLM; Subkey: "Software\Classes\Directory\shell\BorealisAntiVirus\command"; ValueType: string; ValueData: """{app}\Borealis.exe"" --scan ""%1"""; Tasks: explorer
#endif

[Run]
Filename: "{app}\Borealis.exe"; Description: "Open {#AppName}"; Flags: postinstall nowait skipifsilent runasoriginaluser

[Code]
const
  // Exact folder name. Never use a wildcard: other apps also start with "Borealis".
  DataName = 'Borealis Anti Virus';
  ProfileList = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList';

var
  Leftovers: String;

function InitializeUninstall(): Boolean;
begin
  Result := SuppressibleMsgBox('Uninstalling deletes Borealis Anti Virus and its settings and history, for every user of this PC.'
    + #13#10#13#10 + 'Quarantined files are NOT deleted. To get one back, choose No and restore it first, or install Borealis again later.'
    + #13#10#13#10 + 'Continue?', mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDYES) = IDYES;
end;

// Quarantined files can be somebody's real files, so they always stay, with their key.
function KeepQuarantine(Dir: String): Boolean;
var
  F: TFindRec;
begin
  Result := FindFirst(Dir + '\quarantine\*.bqf', F);
  if not Result then Exit;
  FindClose(F);
  if FindFirst(Dir + '\*', F) then
  try
    repeat
      if (F.Name <> '.') and (F.Name <> '..') and (CompareText(F.Name, 'quarantine') <> 0) then
        if not DelTree(Dir + '\' + F.Name, F.Attributes and FILE_ATTRIBUTE_DIRECTORY <> 0, True, True) then
          Leftovers := Leftovers + #13#10 + Dir + '\' + F.Name;
    until not FindNext(F);
  finally
    FindClose(F);
  end;
end;

procedure RemoveData(Dir: String);
begin
  Log('Data folder: ' + Dir);
  if DirExists(Dir) and not KeepQuarantine(Dir) then
    if not DelTree(Dir, True, True, True) then
      Leftovers := Leftovers + #13#10 + Dir;
end;

procedure RemoveAllData();
var
  Sids: TArrayOfString;
  Profile: String;
  I: Integer;
begin
#ifdef TestRoot
  RemoveData('{#TestRoot}\data');
#else
  RemoveData(ExpandConstant('{localappdata}\') + DataName);
#endif
  if RegGetSubkeyNames(HKLM64, ProfileList, Sids) then
    for I := 0 to GetArrayLength(Sids) - 1 do
      // S-1-5-21 and S-1-12-1 are real people; the rest are system accounts.
      if (Pos('S-1-5-21-', Sids[I]) = 1) or (Pos('S-1-12-1-', Sids[I]) = 1) then
        if RegQueryStringValue(HKLM64, ProfileList + '\' + Sids[I], 'ProfileImagePath', Profile) then
          if (Profile <> '') and (Pos('%', Profile) = 0) then
#ifdef TestRoot
            Log('Would remove: ' + AddBackslash(Profile) + 'AppData\Local\' + DataName);
#else
            RemoveData(AddBackslash(Profile) + 'AppData\Local\' + DataName);
#endif
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
#ifndef TestRoot
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', DataName);
#endif
    RemoveAllData();
    if Leftovers <> '' then
      SuppressibleMsgBox('Some data could not be deleted. You can delete it yourself:' + Leftovers, mbError, MB_OK, IDOK);
  end;
end;
