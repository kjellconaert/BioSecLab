; Inno Setup script for a single BioSecLab Setup .exe.
; Build on Windows after creating release\windows\BioSecLab-0.1.0rc1-windows-x64:
;   ISCC.exe packaging\windows\BioSecLab.iss
; Output: release\windows\BioSecLab-Setup-0.1.0rc1.exe
; This script was not run in the Linux build environment.

#define AppName "BioSecLab"
#define AppVersion "0.1.0rc1"
#define AppPublisher "BioSecLab contributors"
#define AppExeName "BioSecLab.exe"

[Setup]
AppId={{8E2A3C5D-4B7A-4D6B-9D2F-7B2C1A9E6F10}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={localappdata}\Programs\BioSecLab
DefaultGroupName=BioSecLab
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\release\windows
OutputBaseFilename=BioSecLab-Setup-{#AppVersion}
SetupIconFile=..\assets\bioseclab.ico
UninstallDisplayIcon={app}\{#AppExeName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"

[Files]
Source: "..\..\release\windows\BioSecLab-0.1.0rc1-windows-x64\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{userprograms}\BioSecLab"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\{#AppExeName}"
Name: "{userdesktop}\BioSecLab"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExeName}"; Description: "Start BioSecLab"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}"
