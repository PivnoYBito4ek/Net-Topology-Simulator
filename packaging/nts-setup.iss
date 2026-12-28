#ifndef MyAppVersion
  #define MyAppVersion "2.0.0"
#endif

[Setup]
AppId={{B7D2F5A1-8E4C-4A9D-9F3B-1C2E4D6A8B0F}
AppName=Net Topology Simulator (NTS)
AppVerName=Net Topology Simulator (NTS) {#MyAppVersion}
AppVersion={#MyAppVersion}
AppPublisher=Net Topology Simulator (NTS) Contributors
AppPublisherURL=https://github.com/PivnoYBito4ek/Net-Topology-Simulator
AppSupportURL=https://github.com/PivnoYBito4ek/Net-Topology-Simulator/issues
DefaultDirName={autopf}\Net Topology Simulator
DefaultGroupName=Net Topology Simulator (NTS)
AllowNoIcons=yes
LicenseFile=..\LICENSE
OutputDir=..\dist-win
OutputBaseFilename=NTS-Setup
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\NTS.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ChangesAssociations=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "assoc_ept"; Description: "Ассоциировать файлы топологий (.ept) с Net Topology Simulator (NTS)"; GroupDescription: "Дополнительно:"

[Files]
Source: "..\target\release\NTS.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\icon.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\icon.png"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\demos\*.ept"; DestDir: "{app}\demos"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\Net Topology Simulator (NTS)"; Filename: "{app}\NTS.exe"; IconFilename: "{app}\icon.ico"
Name: "{group}\Демо-топологии"; Filename: "{app}\demos"
Name: "{group}\{cm:UninstallProgram,Net Topology Simulator (NTS)}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Net Topology Simulator (NTS)"; Filename: "{app}\NTS.exe"; IconFilename: "{app}\icon.ico"; Tasks: desktopicon

[Registry]
Root: HKA; Subkey: "Software\Classes\.ept"; ValueType: string; ValueName: ""; ValueData: "NTS.TopologyFile"; Flags: uninsdeletevalue; Tasks: assoc_ept
Root: HKA; Subkey: "Software\Classes\NTS.TopologyFile"; ValueType: string; ValueName: ""; ValueData: "Net Topology Simulator Project"; Flags: uninsdeletekey; Tasks: assoc_ept
Root: HKA; Subkey: "Software\Classes\NTS.TopologyFile\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\icon.ico,0"; Tasks: assoc_ept
Root: HKA; Subkey: "Software\Classes\NTS.TopologyFile\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\NTS.exe"" ""%1"""; Tasks: assoc_ept

[Run]
Filename: "{app}\NTS.exe"; Description: "{cm:LaunchProgram,Net Topology Simulator (NTS)}"; Flags: nowait postinstall skipifsilent
