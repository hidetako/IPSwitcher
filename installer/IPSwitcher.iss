; IP切替 インストーラー (Inno Setup 6)
; ISCC installer\IPSwitcher.iss  (先に build.bat を実行)
#define AppVer GetVersionNumbersString("..\bin\IPSwitcher.exe")
#define AppVer Copy(AppVer, 1, RPos(".", AppVer) - 1)

[Setup]
AppId={{7D1C0E52-6B0B-4A57-9C53-0B6A1B6E4F21}
AppName=IP切替
AppVersion={#AppVer}
AppPublisher=hidetako
AppPublisherURL=https://github.com/hidetako/IPSwitcher
VersionInfoVersion={#AppVer}
DefaultDirName={autopf}\IPSwitcher
; 管理者権限で動くアプリのため、一般ユーザーが書き込める場所には置かせない
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
CloseApplications=force
RestartApplications=no
SetupIconFile=..\src\app.ico
UninstallDisplayIcon={app}\IPSwitcher.exe
OutputDir=..\dist
OutputBaseFilename=IPSwitcher-Setup-{#AppVer}
WizardStyle=modern

[Languages]
Name: "ja"; MessagesFile: "compiler:Languages\Japanese.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"

[Files]
Source: "..\bin\IPSwitcher.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\docs\IPSwitcher-manual.pdf"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\IP切替\IP切替"; Filename: "{app}\IPSwitcher.exe"
Name: "{autoprograms}\IP切替\取扱説明書"; Filename: "{app}\IPSwitcher-manual.pdf"
Name: "{autodesktop}\IP切替"; Filename: "{app}\IPSwitcher.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\IPSwitcher.exe"; Description: "{cm:LaunchProgram,IP切替}"; Flags: nowait postinstall skipifsilent shellexec
Filename: "{app}\IPSwitcher.exe"; Flags: nowait; Check: IsUpdate

[UninstallDelete]
Type: filesandordirs; Name: "{app}\update"

[Code]
function IsUpdate: Boolean;
begin
  Result := ExpandConstant('{param:relaunch|0}') = '1';
end;

function InitializeUninstall: Boolean;
begin
  Result := True;
  while Result and CheckForMutexes('IPSwitcher') do
    Result := SuppressibleMsgBox('IP切替が起動しています。画面右下のアイコンを右クリックして「終了」を選んでから、「再試行」を押してください。', mbError, MB_RETRYCANCEL, IDCANCEL) = IDRETRY;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Config: String;
begin
  Config := ExpandConstant('{app}\profiles.xml');
  if (CurUninstallStep = usPostUninstall) and FileExists(Config) then
    if SuppressibleMsgBox('登録したIPアドレスの設定も削除しますか。', mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES then
    begin
      DeleteFile(Config);
      DeleteFile(Config + '.bak');
      DeleteFile(Config + '.broken');
      RemoveDir(ExpandConstant('{app}'));
    end;
end;
