; The installer for pqc-gui, built by the release workflow with Inno Setup:
;   iscc /DVersion=0.9.6 /DExe=path\to\pqc-gui.exe /DOut=dist pqc.iss
; It installs for the current user (no administrator needed) unless the person
; chooses to install for everyone, and adds a Start menu entry.

#ifndef Version
  #error Give the version: /DVersion=1.2.3
#endif
#ifndef Exe
  #error Give the program: /DExe=path\to\pqc-gui.exe
#endif
#ifndef Out
  #define Out "."
#endif

[Setup]
AppId={{06FBB7B3-694F-4339-817C-D70B52F60002}
AppName=pqc
AppVersion={#Version}
AppPublisher=eljake
AppPublisherURL=https://github.com/eljake/pqc
AppSupportURL=https://github.com/eljake/pqc/issues
DefaultDirName={autopf}\pqc
DefaultGroupName=pqc
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\pqc-gui.exe
SetupIconFile=..\..\assets\icon.ico
LicenseFile=..\..\..\LICENSE
OutputDir={#Out}
OutputBaseFilename=pqc-gui-v{#Version}-x86_64-windows-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "{#Exe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\pqc"; Filename: "{app}\pqc-gui.exe"
Name: "{autodesktop}\pqc"; Filename: "{app}\pqc-gui.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\pqc-gui.exe"; Description: "Start pqc"; Flags: nowait postinstall skipifsilent
